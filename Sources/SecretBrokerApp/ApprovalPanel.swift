import AppKit
import SecretBrokerCore

/// The panel returns an explicit choice. Authentication and decision delivery stay with the caller.
final class ApprovalPanel: NSObject, NSWindowDelegate {
  enum Grant: String, CaseIterable {
    case once, window

    static func available(for request: ApprovalRequest) -> [Grant] {
      // Only older daemons offer "session". They could also list both kinds of
      // reuse when policy would ignore the choice, so none of it is shown.
      let reusable =
        request.kind == "release" && request.defaultWindowSecs > 0
        && !request.allowedGrants.contains("session")
      return allCases.filter {
        request.allowedGrants.contains($0.rawValue) && ($0 == .once || reusable)
      }
    }

    func title(windowSeconds: Int) -> String {
      switch self {
      case .once: return "Once"
      case .window:
        let units = [
          (windowSeconds / 3600, "hour"),
          ((windowSeconds / 60) % 60, "minute"),
          (windowSeconds % 60, "second"),
        ]
        let parts = units.compactMap { value, unit in
          value > 0 ? "\(value) \(unit)\(value == 1 ? "" : "s")" : nil
        }
        return parts.isEmpty ? "\(windowSeconds) seconds" : parts.joined(separator: ", ")
      }
    }
  }

  static func releaseTitle(for mode: String) -> String? {
    switch mode {
    case "proxy": return "Loopback Proxy Request"
    case "exec": return "Run a Command"
    case "state": return "Create a Plaintext State File"
    case "raw": return "Reveal a Credential"
    default: return nil
    }
  }

  /// Keeps both ends of a long name, where similar names usually differ. The
  /// panel then lists the complete name with the request details.
  static func shortened(_ name: String) -> String {
    let scalars = name.unicodeScalars
    guard scalars.count > 60 else { return name }
    return String(scalars.prefix(32)) + "…" + String(scalars.suffix(24))
  }

  private static let bodySpacing: CGFloat = 16

  let panel: NSPanel
  private let denyButton = NSButton(title: "Deny", target: nil, action: nil)
  private let grants: [Grant]
  private var durationPicker: NSPopUpButton?
  private var onDecision: ((Grant?) -> Void)?

  init(
    request: ApprovalRequest, title: String, approveTitle: String, summary: String?,
    executesCode: Bool
  ) {
    grants = Grant.available(for: request)
    panel = NSPanel(
      contentRect: NSRect(x: 0, y: 0, width: 600, height: 1),
      styleMask: [.titled, .closable], backing: .buffered, defer: false)
    super.init()
    panel.title = "SecretBroker Approval"
    panel.delegate = self
    panel.isReleasedWhenClosed = false
    panel.isFloatingPanel = true
    panel.autorecalculatesKeyViewLoop = true

    let width: CGFloat = 552
    let scope = sanitizedDisplay(request.scope)
    let isRelease = request.kind == "release"
    let isProxy = isRelease && request.mode == "proxy"
    let name = sanitizedDisplay(request.credentialName)
    let header: NSStackView
    let several = isRelease ? request.credentials : nil
    if isRelease, !request.credentialName.isEmpty {
      let kind = UI.label(title, size: 12, weight: .medium, color: .secondaryLabelColor)
      let headline = UI.label(
        several.map { "Use \($0.count) credentials?" } ?? "Use \(Self.shortened(name))?",
        size: 26, weight: .semibold)
      // Word wrapping would clip a long unbroken part at the panel's edge.
      if several == nil,
        name.split(whereSeparator: \.isWhitespace).contains(where: { $0.count > 20 })
      {
        headline.lineBreakMode = .byCharWrapping
      }
      headline.preferredMaxLayoutWidth = width
      header = UI.verticalStack([kind, headline], spacing: 5)
    } else {
      header = NSStackView(views: [
        UI.symbol(
          executesCode ? "terminal.fill" : "lock.shield", size: 22, color: .secondaryLabelColor),
        UI.label(title, size: 23, weight: .semibold),
      ])
      header.orientation = .horizontal
      header.alignment = .centerY
      header.spacing = 10
    }

    let target = UI.label(scope)
    target.font = .monospacedSystemFont(ofSize: 17, weight: .medium)
    target.lineBreakMode = .byCharWrapping
    target.isSelectable = true
    target.preferredMaxLayoutWidth = isProxy ? width - 24 : width
    let scopeLabel = UI.label("Scope", size: 12, weight: .medium, color: .secondaryLabelColor)
    target.setAccessibilityTitleUIElement(scopeLabel)
    let destination = UI.verticalStack([scopeLabel, target], spacing: 4)
    destination.widthAnchor.constraint(equalToConstant: isProxy ? width - 24 : width).isActive =
      true

    let caller = field(
      request.clientIdentity == nil ? "Caller identity" : "Verified caller",
      value: sanitizedDisplay(request.clientIdentity ?? "Unverified caller"),
      width: width, weight: .semibold)
    let grant = isProxy ? proxyGrant(request, destination: destination, width: width) : destination
    var fields: [NSView] =
      several.map { [credentialList($0, width: width), caller] } ?? [caller, grant]
    if several == nil, isRelease, Self.shortened(name) != name {
      fields.insert(field("Credential", value: name, width: width), at: 0)
    }
    if let label = request.clientLabel, !label.isEmpty {
      fields.append(
        field(
          "Self-reported label", value: sanitizedDisplay(label), width: width,
          color: .secondaryLabelColor))
    }
    if isRelease, Self.releaseTitle(for: request.mode) == nil {
      fields.append(field("Delivery", value: sanitizedDisplay(request.mode), width: width))
    }
    let details = UI.verticalStack(fields, spacing: 10)
    details.setCustomSpacing(13, after: several == nil ? caller : fields[0])

    // Warnings stay outside the scroll area, so a long command cannot hide them.
    let warnings = Warnings(summary: summary ?? "")
    let pinned = warnings.map { warningList($0, width: width) }
    let operation = warnings?.remainingSummary ?? summary
    let brief =
      several == nil
      ? nil
      : operation.map {
        BriefOperation.fitting(
          $0, beside: pinned.map { $0.fittingSize.height + Self.bodySpacing } ?? 0,
          textWidth: width - 24)
      }
    let pinnedOperation = brief.map { briefOperation($0, width: width) }
    if let summary = operation, !summary.isEmpty, brief?.isComplete != true {
      // Preserve the daemon's summary, including argument and recipe line breaks.
      if isProxy, !summary.contains("\n") {
        let operation = UI.label(summary, color: .secondaryLabelColor)
        operation.preferredMaxLayoutWidth = width
        details.addArrangedSubview(operation)
      } else {
        details.addArrangedSubview(operationDetails(summary, width: width))
      }
      if let lastField = fields.last { details.setCustomSpacing(13, after: lastField) }
    }
    if isRelease, !isProxy, let seconds = request.grantTTLSeconds, seconds > 0 {
      details.addArrangedSubview(
        field("Material lifetime", value: Grant.window.title(windowSeconds: seconds), width: width))
    }
    details.frame.size = details.fittingSize
    let detailsLimit =
      brief?.detailsLimit ?? max(340 - (pinned?.fittingSize.height ?? 0), 180)
    let detailsHeight = min(details.fittingSize.height, detailsLimit)

    var body = [header as NSView]
    if let pinned { body.append(pinned) }
    if let pinnedOperation { body.append(pinnedOperation) }
    if detailsHeight < details.fittingSize.height {
      let scroll = KeyboardScrollView()
      scroll.drawsBackground = false
      scroll.hasVerticalScroller = true
      scroll.autohidesScrollers = true
      scroll.scrollerStyle = .overlay
      scroll.focusRingType = .exterior
      scroll.documentView = details
      scroll.setAccessibilityLabel("Request details")
      scroll.widthAnchor.constraint(equalToConstant: width).isActive = true
      scroll.heightAnchor.constraint(equalToConstant: detailsHeight).isActive = true
      scroll.contentView.scroll(to: NSPoint(x: 0, y: details.bounds.height - detailsHeight))
      scroll.reflectScrolledClipView(scroll.contentView)
      body += [
        scroll,
        UI.label(
          several.map {
            "Scroll to review all \($0.count) credentials and the request details."
          } ?? "Scroll to review all request details.", color: .secondaryLabelColor),
      ]
    } else {
      body.append(details)
    }
    if executesCode || (request.kind == "release" && request.sensitive) {
      let warning =
        executesCode
        ? "Approved code runs as your macOS user without a sandbox."
        : "\(several == nil ? "Sensitive credential" : "Sensitive credentials"). "
          + "Approve only if you initiated this request."
      let caution = NSStackView(views: [
        UI.symbol("exclamationmark.triangle.fill", size: 14, color: .systemOrange),
        UI.label(warning, size: 12, weight: .medium),
      ])
      caution.orientation = .horizontal
      caution.spacing = 8
      body.append(caution)
    }

    let divider = NSBox()
    divider.boxType = .separator
    divider.widthAnchor.constraint(equalToConstant: width).isActive = true
    body.append(divider)
    if request.kind == "release", !grants.isEmpty {
      body.append(duration(for: request))
    } else if !grants.isEmpty {
      body.append(
        UI.label("Approval requires authentication.", size: 12, color: .secondaryLabelColor))
    }
    denyButton.target = self
    denyButton.action = #selector(deny)
    denyButton.bezelStyle = .rounded
    denyButton.keyEquivalent = "\u{1b}"
    let buttons = NSStackView(views: [denyButton])
    buttons.orientation = .horizontal
    buttons.spacing = 8
    if !grants.isEmpty {
      let approve = NSButton(title: approveTitle, target: self, action: #selector(approve))
      approve.bezelStyle = .rounded
      approve.bezelColor = .controlAccentColor
      // Leave Return unassigned. Tab and Space can still deliberately activate this button.
      approve.keyEquivalent = ""
      buttons.addArrangedSubview(approve)
    }
    var footerViews: [NSView] = []
    if let deadline = request.deadline {
      let time = DateFormatter.localizedString(from: deadline, dateStyle: .none, timeStyle: .medium)
      footerViews.append(UI.label("Respond by \(time)", size: 12, color: .secondaryLabelColor))
    }
    let footer = NSStackView(views: footerViews + [NSView(), buttons])
    footer.orientation = .horizontal
    footer.alignment = .centerY
    footer.widthAnchor.constraint(equalToConstant: width).isActive = true
    body.append(footer)

    let content = UI.verticalStack(body, spacing: Self.bodySpacing)
    content.edgeInsets = NSEdgeInsets(top: 18, left: 24, bottom: 20, right: 24)
    Self.clipText(in: content)
    panel.contentView = content
    panel.setContentSize(NSSize(width: width + 48, height: content.fittingSize.height))
    panel.defaultButtonCell = nil
    panel.initialFirstResponder = denyButton
  }

  /// Marks stacked on one letter would otherwise be drawn over other parts,
  /// such as a warning.
  private static func clipText(in view: NSView) {
    if view is NSTextField { view.clipsToBounds = true }
    for subview in view.subviews { clipText(in: subview) }
  }

  func show(onDecision: @escaping (Grant?) -> Void) {
    self.onDecision = onDecision
    if let visible = WindowPlacement.activeDisplay()?.visibleFrame {
      panel.setFrameOrigin(
        WindowPlacement.centeredOrigin(size: panel.frame.size, around: visible, within: visible))
    }
    NSApp.activate(ignoringOtherApps: true)
    panel.makeKeyAndOrderFront(nil)
  }

  func dismiss() {
    onDecision = nil
    panel.orderOut(nil)
  }

  func windowShouldClose(_ sender: NSWindow) -> Bool {
    deny()
    return false
  }

  @objc private func deny() {
    complete(with: nil)
  }

  @objc private func approve() {
    let index = durationPicker?.indexOfSelectedItem ?? 0
    guard grants.indices.contains(index) else { return }
    complete(with: grants[index])
  }

  private func complete(with grant: Grant?) {
    let handler = onDecision
    dismiss()
    handler?(grant)
  }

  private func field(
    _ name: String, value: String, width: CGFloat, weight: NSFont.Weight = .regular,
    color: NSColor = .labelColor
  ) -> NSStackView {
    let caption = UI.label(name, size: 12, weight: .medium, color: .secondaryLabelColor)
    caption.widthAnchor.constraint(equalToConstant: 128).isActive = true
    let label = UI.label(value, weight: weight, color: color)
    label.lineBreakMode = .byCharWrapping
    label.isSelectable = true
    label.setAccessibilityTitleUIElement(caption)
    label.preferredMaxLayoutWidth = width - 140
    label.widthAnchor.constraint(equalToConstant: width - 140).isActive = true
    let row = NSStackView(views: [caption, label])
    row.orientation = .horizontal
    row.alignment = .firstBaseline
    row.spacing = 12
    return row
  }

  /// The command and its directory, which stay above a list of credentials.
  struct BriefOperation {
    /// Height for the warnings, this text, and the details below them. The
    /// panel then leaves room for the menu bar and Dock at 900 points.
    private static let room: CGFloat = 436
    /// Shows about four credentials.
    private static let comfortableDetails: CGFloat = 190
    static let font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)

    let text: String
    /// False when the details must repeat the complete operation.
    let isComplete: Bool
    let isShortened: Bool
    let detailsLimit: CGFloat

    /// The most text that leaves enough room for the credentials.
    static func fitting(
      _ operation: String, beside warningsHeight: CGFloat, textWidth: CGFloat
    ) -> BriefOperation {
      let lines = operation.components(separatedBy: "\n")
      // The warnings are above. They are still here when some were left out there.
      let other = lines.filter { !$0.hasPrefix(approvalWarningPrefix) }
      func brief(_ text: String, shortened: Bool) -> BriefOperation {
        let isComplete = text == operation
        let note = isComplete ? 0 : height(of: "x", width: textWidth) + 6
        let used = height(of: text, width: textWidth) + 24 + note + bodySpacing
        return BriefOperation(
          text: text, isComplete: isComplete, isShortened: shortened,
          detailsLimit: max(room - warningsHeight - used, 110))
      }
      let whole = brief(other.joined(separator: "\n"), shortened: false)
      if whole.detailsLimit >= comfortableDetails { return whole }

      let shown = [other.first, other.dropFirst().first { $0.hasPrefix("Directory: ") }]
        .compactMap { $0 }
      func shortened(commandLines: Int) -> BriefOperation {
        let texts = shown.enumerated().map { index, line in
          shorten(line, lines: index == 0 ? commandLines : 2, width: textWidth)
        }
        return brief(texts.joined(separator: "\n"), shortened: texts != shown)
      }
      for commandLines in [4, 3] {
        let result = shortened(commandLines: commandLines)
        if result.detailsLimit >= comfortableDetails { return result }
      }
      return shortened(commandLines: 2)
    }

    /// Keeps both ends of a line and says how much is missing between them.
    private static func shorten(_ line: String, lines: Int, width: CGFloat) -> String {
      let limit = height(
        of: Array(repeating: "x", count: lines).joined(separator: "\n"), width: width)
      guard height(of: line, width: width) > limit else { return line }
      let characters = Array(line)
      func keeping(_ count: Int) -> String {
        let end = count / 3
        return String(characters.prefix(count - end))
          + "…[\(characters.count - count) characters not shown]…" + String(characters.suffix(end))
      }
      var (fits, tooLong) = (0, characters.count)
      while tooLong - fits > 1 {
        let middle = (fits + tooLong) / 2
        if height(of: keeping(middle), width: width) <= limit {
          fits = middle
        } else {
          tooLong = middle
        }
      }
      return keeping(fits)
    }

    private static func height(of text: String, width: CGFloat) -> CGFloat {
      let label = ApprovalPanel.operationLabel(text, width: width)
      return label.fittingSize.height
    }
  }

  private func briefOperation(_ brief: BriefOperation, width: CGFloat) -> NSView {
    var rows: [NSView] = [Self.operationLabel(brief.text, width: width - 24)]
    if !brief.isComplete {
      rows.append(
        UI.label(
          (brief.isShortened ? "Shortened. " : "")
            + "Scroll to Operation for the complete text.", size: 12, weight: .semibold))
    }
    return surface(UI.verticalStack(rows, spacing: 6), width: width)
  }

  private static func operationLabel(_ text: String, width: CGFloat) -> NSTextField {
    let label = UI.label(text, size: 12)
    label.font = BriefOperation.font
    label.lineBreakMode = .byCharWrapping
    label.isSelectable = true
    label.preferredMaxLayoutWidth = width
    label.widthAnchor.constraint(equalToConstant: width).isActive = true
    return label
  }

  /// Every credential with its full name, its scope, and how the command gets it.
  private func credentialList(_ uses: [CredentialUse], width: CGFloat) -> NSView {
    let textWidth = width - 24 - 26
    let rows = uses.enumerated().map { index, use -> NSView in
      let number = UI.label("\(index + 1)", weight: .semibold, color: .secondaryLabelColor)
      number.widthAnchor.constraint(equalToConstant: 16).isActive = true
      let name = UI.label(sanitizedDisplay(use.name), weight: .semibold)
      let scope = sanitizedDisplay(use.scope)
      let delivery = ActivityText.delivery(use)
      let details = UI.label(
        scope + ", " + delivery.prefix(1).lowercased() + delivery.dropFirst(), size: 12,
        color: .secondaryLabelColor)
      let text = NSMutableAttributedString(attributedString: details.attributedStringValue)
      text.addAttributes(
        [
          .font: NSFont.monospacedSystemFont(ofSize: 12, weight: .regular),
          .foregroundColor: NSColor.labelColor,
        ], range: NSRange(location: 0, length: scope.utf16.count))
      details.attributedStringValue = text
      for label in [name, details] {
        // Word wrapping would clip a long unbroken part at the panel's edge.
        let words = label.stringValue.split(whereSeparator: \.isWhitespace)
        label.lineBreakMode =
          words.contains { $0.count > 30 } ? .byCharWrapping : .byWordWrapping
        label.isSelectable = true
        label.preferredMaxLayoutWidth = textWidth
        label.widthAnchor.constraint(equalToConstant: textWidth).isActive = true
      }
      let row = NSStackView(views: [number, UI.verticalStack([name, details], spacing: 2)])
      row.orientation = .horizontal
      row.alignment = .top
      row.spacing = 10
      row.setAccessibilityElement(true)
      row.setAccessibilityRole(.group)
      row.setAccessibilityLabel("Credential \(index + 1) of \(uses.count)")
      return row
    }
    return surface(UI.verticalStack(rows, spacing: 9), width: width)
  }

  /// The warning lines of a summary, reduced to what fits above the details.
  struct Warnings {
    static let maxShown = 4
    static let maxShownLength = 160

    let shown: [String]
    let total: Int
    /// The summary for the details area. It repeats the warnings only when
    /// `shown` leaves something out.
    let remainingSummary: String
    let isComplete: Bool

    init?(summary: String) {
      let lines = summary.components(separatedBy: "\n")
      let warnings = lines.filter { $0.hasPrefix(approvalWarningPrefix) }
        .map { String($0.dropFirst(approvalWarningPrefix.count)) }
      guard let last = warnings.last else { return nil }
      // A client that shortens its list ends it with "… and 3 more".
      let words = last.split(separator: " ")
      let omitted =
        words.count == 4 && words[0] == "…" && words[3] == "more" && words[2].count < 7
        ? Int(words[2]) : nil
      total = omitted.map { warnings.count - 1 + max($0, 0) } ?? warnings.count
      shown = warnings.prefix(Self.maxShown).map {
        $0.count > Self.maxShownLength ? $0.prefix(Self.maxShownLength - 1) + "…" : $0
      }
      isComplete = shown == warnings
      remainingSummary =
        isComplete
        ? lines.filter { !$0.hasPrefix(approvalWarningPrefix) }.joined(separator: "\n") : summary
    }

    var title: String {
      let count = total == 1 ? "1 warning" : "\(total) warnings"
      return isComplete ? count : "\(count), more under Operation"
    }
  }

  private func warningList(_ warnings: Warnings, width: CGFloat) -> NSView {
    let title = NSStackView(views: [
      UI.symbol("exclamationmark.triangle.fill", size: 14, color: .systemOrange),
      UI.label(warnings.title, weight: .semibold),
    ])
    title.orientation = .horizontal
    title.spacing = 8
    let rows = warnings.shown.map { warning in
      let row = UI.label(warning, size: 12, weight: .medium)
      row.isSelectable = true
      row.preferredMaxLayoutWidth = width - 24
      row.widthAnchor.constraint(equalToConstant: width - 24).isActive = true
      return row
    }
    return surface(UI.verticalStack([title] + rows, spacing: 6), width: width)
  }

  static func emphasizingWarnings(in summary: String) -> NSAttributedString {
    let text = NSMutableAttributedString()
    for (index, line) in summary.components(separatedBy: "\n").enumerated() {
      let isWarning = line.hasPrefix(approvalWarningPrefix)
      text.append(
        NSAttributedString(
          string: (index == 0 ? "" : "\n") + line,
          attributes: [
            .font: NSFont.monospacedSystemFont(ofSize: 12, weight: isWarning ? .bold : .regular),
            .foregroundColor: isWarning ? NSColor.systemOrange : NSColor.labelColor,
          ]))
    }
    return text
  }

  private func operationDetails(_ summary: String, width: CGFloat) -> NSView {
    let operation = UI.label(summary, size: 12)
    operation.attributedStringValue = Self.emphasizingWarnings(in: summary)
    operation.lineBreakMode = .byCharWrapping
    operation.isSelectable = true
    operation.preferredMaxLayoutWidth = width - 24
    operation.widthAnchor.constraint(equalToConstant: width - 24).isActive = true
    return surface(
      UI.verticalStack([UI.label("Operation", weight: .semibold), operation], spacing: 6),
      width: width)
  }

  private func proxyGrant(_ request: ApprovalRequest, destination: NSStackView, width: CGFloat)
    -> NSView
  {
    var limits: [(String, String)] = []
    if let seconds = request.grantTTLSeconds, seconds > 0 {
      limits.append(("Grant lifetime", Grant.window.title(windowSeconds: seconds)))
    }
    if let uses = request.grantMaxUses, uses > 0 {
      limits.append(("Use limit", uses == 1 ? "1 request" : "\(uses) requests"))
    }
    var rows: [NSView] = [destination]
    if !limits.isEmpty {
      let gap: CGFloat = 18
      let columnWidth = (width - 24 - CGFloat(limits.count - 1) * gap) / CGFloat(limits.count)
      let metrics = limits.map { name, value in
        let caption = UI.label(name, size: 12, color: .secondaryLabelColor)
        let label = UI.label(value, size: 15, weight: .semibold)
        label.preferredMaxLayoutWidth = columnWidth
        label.setAccessibilityTitleUIElement(caption)
        let column = UI.verticalStack([caption, label], spacing: 3)
        column.widthAnchor.constraint(equalToConstant: columnWidth).isActive = true
        return column
      }
      let row = NSStackView(views: metrics)
      row.orientation = .horizontal
      row.alignment = .top
      row.spacing = gap
      rows.append(row)
    }
    return surface(UI.verticalStack(rows, spacing: 13), width: width)
  }

  private func surface(_ content: NSStackView, width: CGFloat) -> NSBox {
    content.edgeInsets = NSEdgeInsets(top: 12, left: 12, bottom: 12, right: 12)
    let box = UI.surface()
    box.contentView = content
    box.widthAnchor.constraint(equalToConstant: width).isActive = true
    box.heightAnchor.constraint(equalToConstant: content.fittingSize.height).isActive = true
    return box
  }

  private func duration(for request: ApprovalRequest) -> NSStackView {
    let windowSeconds = request.defaultWindowSecs
    let caption = UI.label(
      "Approval Reuse", size: 13, weight: .semibold)
    let options: NSView
    if grants.count > 1 {
      let picker = NSPopUpButton()
      picker.addItems(withTitles: grants.map { $0.title(windowSeconds: windowSeconds) })
      picker.setAccessibilityLabel(caption.stringValue)
      durationPicker = picker
      options = picker
    } else {
      options = UI.label(grants[0].title(windowSeconds: windowSeconds), weight: .medium)
    }
    var note = "Approval requires authentication."
    if grants.contains(.window) {
      switch request.reuseShared {
      case true?: note = "Covers identical requests from any program that uses the CLI. " + note
      case false?: note = "Covers identical requests. Each MCP server asks for itself. " + note
      case nil: note = "Covers identical requests. " + note
      }
    }
    let choice = NSStackView(views: [caption, options])
    choice.orientation = .horizontal
    choice.alignment = .centerY
    choice.spacing = 10
    return UI.verticalStack(
      [choice, UI.label(note, size: 12, color: .secondaryLabelColor)], spacing: 7)
  }
}
