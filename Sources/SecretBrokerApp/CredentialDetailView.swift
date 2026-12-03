import AppKit
import SecretBrokerCore

extension CredentialMeta {
  fileprivate var sourcePresentation: (title: String, symbol: String) {
    if externalSecret == true { return ("External Secret", "externaldrive") }
    if commandProvider == true { return ("On-Demand Command", "terminal") }
    if live { return ("Live Browser Session", "globe") }
    if type == .cookieSet { return ("Browser Cookie Snapshot", "archivebox") }
    return ("Local Secret", "key")
  }
}

final class CredentialSelectionRowView: NSTableRowView {
  override var isSelected: Bool {
    didSet {
      for case let cell as CredentialRowView in subviews { cell.setSelected(isSelected) }
    }
  }

  override var interiorBackgroundStyle: NSView.BackgroundStyle { .normal }

  override func didAddSubview(_ subview: NSView) {
    super.didAddSubview(subview)
    (subview as? CredentialRowView)?.setSelected(isSelected)
  }

  override func drawSelection(in dirtyRect: NSRect) {
    let color: NSColor = isEmphasized ? .controlAccentColor : .secondaryLabelColor
    color.setFill()
    let marker = NSRect(x: 17, y: bounds.midY - 11, width: 3, height: 22)
    NSBezierPath(roundedRect: marker, xRadius: 1.5, yRadius: 1.5).fill()
  }
}

final class CredentialRowView: NSTableCellView {
  private let sourceLabel = NSTextField(labelWithString: "")

  init(credential: CredentialMeta) {
    super.init(frame: .zero)
    let source = credential.sourcePresentation
    let name = NSTextField(labelWithString: sanitizedDisplay(credential.name))
    name.font = .systemFont(ofSize: 13, weight: .medium)
    textField = name
    sourceLabel.stringValue = source.title
    sourceLabel.font = .systemFont(ofSize: 11)
    sourceLabel.textColor = .secondaryLabelColor
    for label in [name, sourceLabel] {
      label.lineBreakMode = .byTruncatingTail
      label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
    }
    let icon = UI.symbol(source.symbol, size: 15, color: .secondaryLabelColor)
    imageView = icon
    let labels = UI.verticalStack([name, sourceLabel], spacing: 2)
    let row = NSStackView(views: [icon, labels])
    row.orientation = .horizontal
    row.alignment = .centerY
    row.spacing = 11
    row.translatesAutoresizingMaskIntoConstraints = false
    addSubview(row)
    NSLayoutConstraint.activate([
      icon.widthAnchor.constraint(equalToConstant: 20),
      row.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 28),
      row.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -12),
      row.centerYAnchor.constraint(equalTo: centerYAnchor),
    ])
  }

  required init?(coder: NSCoder) { nil }

  func setSelected(_ selected: Bool) {
    textField?.font = .systemFont(ofSize: 13, weight: selected ? .semibold : .medium)
  }
}

final class CredentialDetailView: NSView {
  private static let compactHeight: CGFloat = 350
  private var details: NSStackView?

  init(
    credential: CredentialMeta, valueActions: [NSButton],
    sourceActions: [NSButton], delete: NSButton
  ) {
    super.init(frame: .zero)

    let source = credential.sourcePresentation
    let name = UI.label(sanitizedDisplay(credential.name), size: 27, weight: .semibold)
    name.lineBreakMode = .byCharWrapping
    let kind = UI.label(source.title, size: 12, weight: .medium, color: .secondaryLabelColor)
    let header = UI.verticalStack([kind, name], spacing: 4)

    let scopeText =
      credential.scopes.isEmpty
      ? "No request scopes configured"
      : credential.scopes.map(sanitizedDisplay).joined(separator: "\n")
    let scopeSection = section(
      "Request Scopes", value: scopeText, monospace: !credential.scopes.isEmpty)

    let valueSection: NSStackView
    if credential.externalSecret == true {
      valueSection = section(
        "External Status", value: sanitizedDisplay(credential.maskedPreview), actions: valueActions)
    } else if credential.commandProvider == true {
      let detail =
        credential.mayRequireInteraction == true
        ? "Generated on demand. May require interactive sign-in." : "Generated on demand."
      valueSection = section("Value Availability", value: detail)
    } else {
      valueSection = section(
        credential.live ? "Browser Profile" : "Masked Value",
        value: sanitizedDisplay(credential.live ? credential.source : credential.maskedPreview),
        monospace: true, actions: valueActions)
    }
    var metadata: [NSView] = [valueSection]
    if credential.sensitive {
      let sensitive = NSStackView(views: [
        UI.symbol("lock.shield", size: 13, color: .secondaryLabelColor),
        UI.label("Sensitive credential", size: 12, color: .secondaryLabelColor),
      ])
      sensitive.orientation = .horizontal
      sensitive.alignment = .centerY
      sensitive.spacing = 6
      metadata.append(sensitive)
    }
    if let environment = credential.injectEnv, !environment.isEmpty {
      metadata.append(
        section(
          "Configured Environment Variables",
          value: environment.map(sanitizedDisplay).joined(separator: "\n"),
          monospace: true))
    }
    if let proxyHeader = credential.injectHeader, !proxyHeader.isEmpty {
      metadata.append(
        section("Configured Proxy Header", value: sanitizedDisplay(proxyHeader), monospace: true))
    }

    let divider = NSBox()
    divider.boxType = .separator
    var sections: [NSView] = [header]
    if !sourceActions.isEmpty { sections.append(actionRow(sourceActions)) }
    sections += [divider, scopeSection] + metadata
    let details = UI.verticalStack(sections, spacing: 17)
    if !valueActions.isEmpty {
      valueSection.widthAnchor.constraint(equalTo: details.widthAnchor, constant: -56).isActive =
        true
    }
    self.details = details
    let document = TopAlignedView()
    document.addSubview(details)
    details.translatesAutoresizingMaskIntoConstraints = false
    let scroll = KeyboardScrollView()
    scroll.drawsBackground = false
    scroll.hasVerticalScroller = true
    scroll.autohidesScrollers = true
    scroll.scrollerStyle = .overlay
    scroll.focusRingType = .exterior
    scroll.documentView = document
    scroll.setAccessibilityLabel("Credential details")
    let footerDivider = NSBox()
    footerDivider.boxType = .separator
    for view in [scroll, footerDivider, delete] {
      view.translatesAutoresizingMaskIntoConstraints = false
      addSubview(view)
    }
    document.translatesAutoresizingMaskIntoConstraints = false
    NSLayoutConstraint.activate([
      details.topAnchor.constraint(equalTo: document.topAnchor),
      details.leadingAnchor.constraint(equalTo: document.leadingAnchor),
      details.trailingAnchor.constraint(equalTo: document.trailingAnchor),
      details.bottomAnchor.constraint(equalTo: document.bottomAnchor),
      divider.widthAnchor.constraint(equalTo: details.widthAnchor, constant: -56),
      document.widthAnchor.constraint(equalTo: scroll.contentView.widthAnchor),
      document.topAnchor.constraint(equalTo: scroll.contentView.topAnchor),
      document.leadingAnchor.constraint(equalTo: scroll.contentView.leadingAnchor),
      scroll.topAnchor.constraint(equalTo: topAnchor),
      scroll.leadingAnchor.constraint(equalTo: leadingAnchor),
      scroll.trailingAnchor.constraint(equalTo: trailingAnchor),
      scroll.bottomAnchor.constraint(equalTo: footerDivider.topAnchor),
      footerDivider.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 28),
      footerDivider.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -28),
      footerDivider.bottomAnchor.constraint(equalTo: delete.topAnchor, constant: -11),
      delete.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 28),
      delete.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -11),
    ])
  }

  required init?(coder: NSCoder) { nil }

  override func layout() {
    if let details {
      let compact = bounds.height < Self.compactHeight
      let spacing: CGFloat = compact ? 10 : 17
      let insets = NSEdgeInsets(
        top: compact ? 14 : 26, left: 28, bottom: compact ? 10 : 22, right: 28)
      if details.spacing != spacing || details.edgeInsets.top != insets.top {
        details.spacing = spacing
        details.edgeInsets = insets
      }
    }
    super.layout()
  }

  private func section(
    _ title: String, value: String, monospace: Bool = false, actions: [NSButton] = []
  ) -> NSStackView {
    let heading = UI.label(title, size: 12, weight: .semibold, color: .secondaryLabelColor)
    let description = UI.label(value)
    description.lineBreakMode = .byCharWrapping
    if monospace { description.font = .monospacedSystemFont(ofSize: 13, weight: .regular) }
    guard !actions.isEmpty else { return UI.verticalStack([heading, description], spacing: 5) }
    description.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
    for button in actions {
      button.isBordered = false
      button.font = .systemFont(ofSize: 12, weight: .semibold)
    }
    let row = NSStackView()
    row.orientation = .horizontal
    row.alignment = .centerY
    row.spacing = 10
    row.setViews([description], in: .leading)
    row.setViews(actions, in: .trailing)
    row.edgeInsets = NSEdgeInsets(top: 8, left: 12, bottom: 8, right: 12)
    let box = UI.surface()
    box.contentView = row
    box.heightAnchor.constraint(equalToConstant: row.fittingSize.height).isActive = true
    let section = UI.verticalStack([heading, box], spacing: 5)
    box.widthAnchor.constraint(equalTo: section.widthAnchor).isActive = true
    return section
  }

  private func actionRow(_ views: [NSView]) -> NSStackView {
    let row = NSStackView(views: views)
    row.orientation = .horizontal
    row.alignment = .centerY
    row.spacing = 8
    return row
  }
}

private final class TopAlignedView: NSView {
  override var isFlipped: Bool { true }
}
