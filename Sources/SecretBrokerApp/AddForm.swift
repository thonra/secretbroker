import AppKit
import SecretBrokerCore

/// Adds a stored Secret or edits one. The sheet closes only after a successful save.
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
  private let window: NSWindow
  private let storedName: String?
  private var isEditing: Bool { storedName != nil }
  private let save: @MainActor (Draft) async -> String?
  private let name = NSTextField()
  private let value = NSSecureTextField()
  private let scope = NSTextField()
  private let env = NSTextField()
  private let header = NSTextField()
  private let disclosure = DisclosureButton(title: "Advanced", target: nil, action: nil)
  private let cancel = NSButton(title: "Cancel", target: nil, action: nil)
  private let add = NSButton(title: "Add", target: nil, action: nil)
  private let problem = UI.label("", size: 12, color: .systemRed)
  private let body = UI.verticalStack([], spacing: 12)
  private let advanced = UI.verticalStack([], spacing: 12)

  /// `save` returns a message to show in the form, or nil when the change was stored.
  static func run(
    on parent: NSWindow, editing credential: CredentialMeta? = nil,
    save: @escaping @MainActor (Draft) async -> String?
  ) async -> Draft? {
    guard parent.isVisible, !parent.isMiniaturized else { return nil }
    let form = AddForm(editing: credential, save: save)
    guard await parent.beginSheet(form.window) == .OK else { return nil }
    return form.draft
  }

  private init(
    editing credential: CredentialMeta?, save: @escaping @MainActor (Draft) async -> String?
  ) {
    let heading = credential == nil ? "Add Secret" : "Edit Secret"
    window = UI.formWindow(title: heading, width: Self.width)
    storedName = credential?.name
    self.save = save
    super.init()
    if isEditing { add.title = "Save" }
    let title = UI.label(heading, size: 19, weight: .semibold)
    var primaryRows = [row("Name", name, placeholder: "example-local")]
    if let credential {
      name.stringValue = credential.name
      env.stringValue = (credential.injectEnv ?? []).joined(separator: ", ")
      header.stringValue = credential.injectHeader ?? ""
      disclosure.state = .on
      primaryRows.append(
        row(
          "New value", value, placeholder: "Leave blank to keep the current value",
          help: "The current value is never shown here."))
    } else {
      primaryRows += [
        row("Value", value, placeholder: "Paste or enter a secret"),
        row(
          "Scope", scope, placeholder: "api.example.com",
          help: "Optional. Separate request scopes with commas."),
      ]
    }
    let advancedRows = [
      row(
        "Environment variables", env, placeholder: "SERVICE_TOKEN, API_KEY",
        help: "Variable names for approved commands, separated by commas."),
      row(
        "Proxy header", header, placeholder: "X-API-Key",
        help: "Defaults to Authorization: Bearer."),
    ]
    UI.sizeFormFields([name, value, scope, env, header])
    for row in advancedRows { append(row, to: advanced) }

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
    for row in primaryRows { append(row, to: body) }
    body.addArrangedSubview(disclosure)
    append(advanced, to: body)
    if isEditing {
      append(
        UI.label(
          "Changing the value, environment variables, or proxy header ends this credential’s "
            + "active grants.", size: 11, color: .secondaryLabelColor), to: body)
    }
    problem.setAccessibilityIdentifier("form-problem")
    problem.isHidden = true
    append(problem, to: body)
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

    var order: [NSView] = [name, value]
    if !isEditing { order.append(scope) }
    order.append(disclosure)
    if expanded { order += [env, header] }
    order += [cancel, add]
    for (view, next) in zip(order, order.dropFirst() + [name]) { view.nextKeyView = next }

    resize()
  }

  private func resize() {
    window.setContentSize(NSSize(width: Self.width, height: body.fittingSize.height))
  }

  @objc private func cancelSheet() {
    window.sheetParent?.endSheet(window, returnCode: .cancel)
  }

  @objc private func submit() {
    guard add.isEnabled, window.makeFirstResponder(window) else { return }
    let draft = draft
    if draft.name.isEmpty { return show("Enter a name.", focus: name) }
    if draft.value.isEmpty, !isEditing || !value.stringValue.isEmpty {
      return show("Enter a value.", focus: value)
    }
    if draft.value.rangeOfCharacter(from: .newlines) != nil {
      return show("The value contains a line break. Enter it as a single line.", focus: value)
    }
    show(nil)
    setSaving(true)
    Task {
      let message = await save(draft)
      setSaving(false)
      if let message { return show(message, focus: name) }
      window.sheetParent?.endSheet(window, returnCode: .OK)
    }
  }

  private func setSaving(_ saving: Bool) {
    for control in [name, value, scope, env, header, disclosure, cancel, add] {
      control.isEnabled = !saving
    }
  }

  private func show(_ message: String?, focus field: NSTextField? = nil) {
    problem.stringValue = message ?? ""
    problem.isHidden = message == nil
    resize()
    if let field { window.makeFirstResponder(field) }
    guard let message else { return }
    NSAccessibility.post(
      element: window, notification: .announcementRequested,
      userInfo: [
        .announcement: message, .priority: NSAccessibilityPriorityLevel.high.rawValue,
      ])
  }

  private var draft: Draft {
    // Trimming an untouched name would turn a value change into a rename.
    let enteredName = name.stringValue
    // Copied text often ends with a line break that is not part of the Secret.
    var enteredValue = value.stringValue
    while let last = enteredValue.unicodeScalars.last, CharacterSet.newlines.contains(last) {
      enteredValue.unicodeScalars.removeLast()
    }
    return Draft(
      name: enteredName == storedName
        ? enteredName : enteredName.trimmingCharacters(in: .whitespaces),
      scopes: splitList(scope.stringValue), envNames: splitList(env.stringValue),
      header: header.stringValue.trimmingCharacters(in: .whitespaces), value: enteredValue)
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
