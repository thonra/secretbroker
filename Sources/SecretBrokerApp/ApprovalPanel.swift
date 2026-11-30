import AppKit
import SecretBrokerCore

/// The panel returns an explicit choice. Authentication and decision delivery stay with the caller.
final class ApprovalPanel: NSObject, NSWindowDelegate {
  enum Grant: String, CaseIterable {
    case once, window, session

    static func available(for request: ApprovalRequest) -> [Grant] {
      let offered = allCases.filter { request.allowedGrants.contains($0.rawValue) }
      // Older daemons listed both reuse modes even when policy would ignore the choice.
      if request.kind != "release" || (offered.contains(.window) && offered.contains(.session)) {
        return offered.filter { $0 == .once }
      }
      return offered.filter { $0 != .window || request.defaultWindowSecs > 0 }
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
      case .session: return "This Session"
      }
    }
  }

  private let panel: NSPanel
  private let denyButton = NSButton(title: "Deny", target: nil, action: nil)
  private let grants: [Grant]
  private var durationPicker: NSSegmentedControl?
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

    let width: CGFloat = 552
    let scope = sanitizedDisplay(request.scope)
    let titleLabel = UI.label(title, size: 22, weight: .semibold)
    let header = NSStackView(views: [
      UI.symbol(
        executesCode ? "terminal.fill" : "lock.shield", size: 24, color: .controlAccentColor),
      titleLabel,
    ])
    header.orientation = .horizontal
    header.alignment = .centerY
    header.spacing = 12

    var fields = [
      field("Scope", value: scope, width: width, monospaced: true),
      field(
        request.clientIdentity == nil ? "Caller identity" : "Verified caller",
        value: sanitizedDisplay(request.clientIdentity ?? "Unverified caller"), width: width),
    ]
    if let label = request.clientLabel, !label.isEmpty {
      fields.append(field("Self-reported label", value: sanitizedDisplay(label), width: width))
    }
    if request.kind == "release" {
      fields.insert(
        field("Credential", value: sanitizedDisplay(request.credentialName), width: width),
        at: 1)
      fields.insert(field("Delivery", value: delivery(request.mode), width: width), at: 2)
    }
    if let seconds = request.grantTTLSeconds, seconds > 0 {
      fields.append(
        field("Grant lifetime", value: Grant.window.title(windowSeconds: seconds), width: width))
    }
    if let uses = request.grantMaxUses, uses > 0 {
      fields.append(field("Grant use limit", value: String(uses), width: width))
    }

    let details = UI.verticalStack(fields, spacing: 9)
    if let summary, !summary.isEmpty {
      // The daemon sanitizes the values and supplies deliberate line breaks in its summary.
      let operation = UI.label(summary, size: 12)
      operation.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
      operation.lineBreakMode = .byCharWrapping
      operation.isSelectable = true
      operation.preferredMaxLayoutWidth = width - 24
      operation.widthAnchor.constraint(equalToConstant: width - 24).isActive = true
      let heading = UI.label("Operation", size: 13, weight: .semibold)
      let operationStack = UI.verticalStack([heading, operation], spacing: 6)
      operationStack.edgeInsets = NSEdgeInsets(top: 12, left: 12, bottom: 12, right: 12)
      let surface = NSBox()
      surface.boxType = .custom
      surface.borderWidth = 0
      surface.cornerRadius = 10
      surface.fillColor = .labelColor.withAlphaComponent(0.055)
      surface.contentViewMargins = .zero
      surface.contentView = operationStack
      surface.widthAnchor.constraint(equalToConstant: width).isActive = true
      surface.heightAnchor.constraint(equalToConstant: operationStack.fittingSize.height).isActive =
        true
      details.addArrangedSubview(surface)
      if let lastField = fields.last { details.setCustomSpacing(16, after: lastField) }
    }
    details.frame.size = details.fittingSize
    let detailsHeight = min(details.fittingSize.height, 310)

    var body = [header as NSView]
    if detailsHeight < details.fittingSize.height {
      let scroll = NSScrollView()
      scroll.drawsBackground = false
      scroll.hasVerticalScroller = true
      scroll.autohidesScrollers = true
      scroll.scrollerStyle = .overlay
      scroll.documentView = details
      scroll.setAccessibilityLabel("Request details")
      scroll.widthAnchor.constraint(equalToConstant: width).isActive = true
      scroll.heightAnchor.constraint(equalToConstant: detailsHeight).isActive = true
      scroll.contentView.scroll(to: NSPoint(x: 0, y: details.bounds.height - detailsHeight))
      scroll.reflectScrolledClipView(scroll.contentView)
      body += [
        scroll, UI.label("Scroll to review all request details.", color: .secondaryLabelColor),
      ]
    } else {
      body.append(details)
    }
    if executesCode || (request.kind == "release" && request.sensitive) {
      let warning =
        executesCode
        ? "Approved code runs as your macOS user without a sandbox."
        : "Sensitive credential. Approve only if you initiated this request."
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
      body.append(duration(windowSeconds: request.defaultWindowSecs))
    } else if !grants.isEmpty {
      body.append(
        UI.label("Approval requires authentication.", size: 12, color: .secondaryLabelColor))
    }
    if let deadline = request.deadline {
      let time = DateFormatter.localizedString(from: deadline, dateStyle: .none, timeStyle: .medium)
      body.append(UI.label("Respond by \(time).", size: 12, color: .secondaryLabelColor))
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
      // Leave Return unassigned. Tab and Space can still deliberately activate this button.
      approve.keyEquivalent = ""
      buttons.addArrangedSubview(approve)
    }
    let footer = NSStackView(views: [NSView(), buttons])
    footer.orientation = .horizontal
    footer.widthAnchor.constraint(equalToConstant: width).isActive = true
    body.append(footer)

    let content = UI.verticalStack(body, spacing: 16)
    content.edgeInsets = NSEdgeInsets(top: 18, left: 24, bottom: 20, right: 24)
    panel.contentView = content
    panel.setContentSize(NSSize(width: width + 48, height: content.fittingSize.height))
    panel.defaultButtonCell = nil
    panel.initialFirstResponder = denyButton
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
    let index = durationPicker?.selectedSegment ?? 0
    guard grants.indices.contains(index) else { return }
    complete(with: grants[index])
  }

  private func complete(with grant: Grant?) {
    let handler = onDecision
    dismiss()
    handler?(grant)
  }

  private func field(
    _ name: String, value: String, width: CGFloat, monospaced: Bool = false
  ) -> NSStackView {
    let caption = UI.label(name, size: 12, weight: .medium, color: .secondaryLabelColor)
    caption.widthAnchor.constraint(equalToConstant: 128).isActive = true
    let label = UI.label(value)
    if monospaced { label.font = .monospacedSystemFont(ofSize: 13, weight: .medium) }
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

  private func delivery(_ mode: String) -> String {
    switch mode {
    case "exec": return "Run a command (exec)"
    case "proxy": return "Loopback proxy (proxy)"
    case "state": return "Plaintext state file (state)"
    case "raw": return "Plaintext reveal (raw)"
    default: return sanitizedDisplay(mode)
    }
  }

  private func duration(windowSeconds: Int) -> NSStackView {
    let caption = UI.label(
      "Approval duration", size: 12, weight: .medium, color: .secondaryLabelColor)
    let options: NSView
    if grants.count > 1 {
      let picker = NSSegmentedControl(
        labels: grants.map { $0.title(windowSeconds: windowSeconds) },
        trackingMode: .selectOne, target: nil, action: nil)
      picker.selectedSegment = 0
      picker.setAccessibilityLabel(caption.stringValue)
      durationPicker = picker
      options = picker
    } else {
      options = UI.label(grants[0].title(windowSeconds: windowSeconds), weight: .medium)
    }
    let reusable = grants.contains(.window) || grants.contains(.session)
    let note =
      reusable
      ? "Reuse applies to the same request under the current policy. Approval requires authentication."
      : "Approval requires authentication."
    return UI.verticalStack(
      [caption, options, UI.label(note, size: 12, color: .secondaryLabelColor)], spacing: 6)
  }
}
