import AppKit

@MainActor
final class AddForm: NSObject {
  struct Draft {
    let name: String
    let scopes: [String]
    let envNames: [String]
    let header: String
    let value: String
  }

  private static let width: CGFloat = 420
  private let window = UI.formWindow(title: "Add Secret", width: AddForm.width)
  private let name = NSTextField()
  private let value = NSSecureTextField()
  private let scope = NSTextField()
  private let env = NSTextField()
  private let header = NSTextField()
  private let disclosure = DisclosureButton(title: "Advanced", target: nil, action: nil)
  private let cancel = NSButton(title: "Cancel", target: nil, action: nil)
  private let add = NSButton(title: "Add", target: nil, action: nil)
  private let body = UI.verticalStack([], spacing: 12)
  private let advanced = UI.verticalStack([], spacing: 12)

  static func run(on parent: NSWindow) async -> Draft? {
    guard parent.isVisible, !parent.isMiniaturized else { return nil }
    let form = AddForm()
    guard await parent.beginSheet(form.window) == .OK else { return nil }
    return form.draft
  }

  private override init() {
    super.init()
    let title = UI.label("Add Secret", size: 19, weight: .semibold)
    let rows = [
      row("Name", name, placeholder: "example-local"),
      row("Value", value, placeholder: "Paste or enter a secret"),
      row(
        "Scope", scope, placeholder: "api.example.com",
        help: "Optional. Separate request scopes with commas."),
      row(
        "Environment variables", env, placeholder: "SERVICE_TOKEN, API_KEY",
        help: "Variable names for approved commands, separated by commas."),
      row(
        "Proxy header", header, placeholder: "X-API-Key",
        help: "Defaults to Authorization: Bearer."),
    ]
    UI.sizeFormFields([name, value, scope, env, header])
    for row in rows.suffix(2) { append(row, to: advanced) }

    disclosure.setButtonType(.pushOnPushOff)
    disclosure.isBordered = false
    disclosure.imagePosition = .imageLeading
    disclosure.alignment = .left
    disclosure.target = self
    disclosure.action = #selector(toggleAdvanced)
    disclosure.setAccessibilityRole(.disclosureTriangle)
    disclosure.setAccessibilityLabel("Advanced")

    cancel.target = self
    cancel.action = #selector(cancelSheet)
    cancel.bezelStyle = .rounded
    cancel.keyEquivalent = "\u{1b}"
    cancel.keyEquivalentModifierMask = []
    add.target = self
    add.action = #selector(submit)
    add.bezelStyle = .rounded
    add.keyEquivalent = "\r"
    add.keyEquivalentModifierMask = []
    window.defaultButtonCell = add.cell as? NSButtonCell

    let buttons = NSStackView(views: [NSView(), cancel, add])
    buttons.spacing = 8
    buttons.alignment = .centerY

    body.edgeInsets = NSEdgeInsets(top: 20, left: 22, bottom: 18, right: 22)
    body.addArrangedSubview(title)
    for row in rows.prefix(3) { append(row, to: body) }
    body.addArrangedSubview(disclosure)
    append(advanced, to: body)
    append(buttons, to: body)
    body.setCustomSpacing(16, after: title)

    let content = NSView()
    content.addSubview(body)
    body.translatesAutoresizingMaskIntoConstraints = false
    NSLayoutConstraint.activate([
      body.topAnchor.constraint(equalTo: content.topAnchor),
      body.leadingAnchor.constraint(equalTo: content.leadingAnchor),
      body.trailingAnchor.constraint(equalTo: content.trailingAnchor),
    ])
    window.contentView = content
    window.initialFirstResponder = name
    updateAdvanced()
  }

  private func row(
    _ title: String, _ field: NSTextField, placeholder: String, help: String? = nil
  ) -> NSStackView {
    let label = UI.label(title, weight: .medium)
    field.placeholderString = placeholder
    field.font = .systemFont(ofSize: NSFont.systemFontSize(for: .regular))
    field.setAccessibilityTitleUIElement(label)
    field.target = self
    field.action = #selector(submit)
    field.cell?.sendsActionOnEndEditing = false

    let row = UI.verticalStack([label], spacing: 4)
    if let help {
      row.addArrangedSubview(UI.label(help, size: 11, color: .secondaryLabelColor))
      field.setAccessibilityHelp(help)
    }
    append(field, to: row)
    return row
  }

  private func append(_ view: NSView, to stack: NSStackView) {
    stack.addArrangedSubview(view)
    view.leadingAnchor.constraint(equalTo: stack.leadingAnchor, constant: stack.edgeInsets.left)
      .isActive = true
    view.trailingAnchor.constraint(equalTo: stack.trailingAnchor, constant: -stack.edgeInsets.right)
      .isActive = true
  }

  @objc private func toggleAdvanced() {
    if disclosure.state == .off, env.currentEditor() != nil || header.currentEditor() != nil {
      window.makeFirstResponder(disclosure)
    }
    updateAdvanced()
  }

  private func updateAdvanced() {
    let expanded = disclosure.state == .on
    advanced.isHidden = !expanded
    disclosure.image = NSImage(
      systemSymbolName: expanded ? "chevron.down" : "chevron.right", accessibilityDescription: nil)?
      .withSymbolConfiguration(.init(pointSize: 10, weight: .semibold))
    disclosure.setAccessibilityExpanded(expanded)

    let order: [NSView] =
      [name, value, scope, disclosure] + (expanded ? [env, header] : []) + [cancel, add]
    for (view, next) in zip(order, order.dropFirst() + [name]) { view.nextKeyView = next }

    window.setContentSize(NSSize(width: Self.width, height: body.fittingSize.height))
  }

  @objc private func cancelSheet() {
    window.sheetParent?.endSheet(window, returnCode: .cancel)
  }

  @objc private func submit() {
    guard window.makeFirstResponder(window) else { return }
    window.sheetParent?.endSheet(window, returnCode: .OK)
  }

  private var draft: Draft {
    Draft(
      name: name.stringValue.trimmingCharacters(in: .whitespaces),
      scopes: splitList(scope.stringValue), envNames: splitList(env.stringValue),
      header: header.stringValue.trimmingCharacters(in: .whitespaces), value: value.stringValue)
  }

  private func splitList(_ value: String) -> [String] {
    value.split(whereSeparator: { $0 == "," || $0 == " " })
      .map { String($0).trimmingCharacters(in: .whitespaces) }
      .filter { !$0.isEmpty }
  }

  private final class DisclosureButton: NSButton {
    override var canBecomeKeyView: Bool { window != nil && !isHiddenOrHasHiddenAncestor }
  }
}
