import AppKit
import SecretBrokerCore

extension NSToolbarItem.Identifier {
  fileprivate static let sbAdd = NSToolbarItem.Identifier("sb.add")
  fileprivate static let sbReveal = NSToolbarItem.Identifier("sb.reveal")
  fileprivate static let sbCopy = NSToolbarItem.Identifier("sb.copy")
  fileprivate static let sbDelete = NSToolbarItem.Identifier("sb.delete")
  fileprivate static let sbRefresh = NSToolbarItem.Identifier("sb.refresh")
  fileprivate static let sbPolicies = NSToolbarItem.Identifier("sb.policies")
}

/// Credential-manager window: a native toolbar + table, with an empty state and
/// selection-driven actions. Follows macOS HIG rather than a web aesthetic.
final class ManagerWindowController: NSObject, NSTableViewDataSource, NSTableViewDelegate,
  NSWindowDelegate, NSToolbarDelegate
{
  private let client: ApproverClient
  private var window: NSWindow!
  private var table: NSTableView!
  private var statusLabel: NSTextField!
  private var emptyView: NSView!
  private var toolbarItems: [NSToolbarItem.Identifier: NSToolbarItem] = [:]
  private var rows: [CredentialMeta] = []
  private lazy var policyWindow = PolicyWindowController(client: client)

  init(client: ApproverClient) {
    self.client = client
    super.init()
    buildWindow()
  }

  func show() {
    reload()
    NSApp.activate(ignoringOtherApps: true)
    window.makeKeyAndOrderFront(nil)
  }

  // MARK: - construction

  private func buildWindow() {
    let w: CGFloat = 680
    let h: CGFloat = 440
    window = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: w, height: h),
      styleMask: [.titled, .closable, .miniaturizable, .resizable],
      backing: .buffered, defer: false)
    window.title = "SecretBroker Credentials"
    window.isReleasedWhenClosed = false
    window.delegate = self
    window.setContentSize(NSSize(width: w, height: h))
    window.contentMinSize = NSSize(width: 520, height: 280)
    window.center()

    let toolbar = NSToolbar(identifier: "sb.manager")
    toolbar.delegate = self
    toolbar.displayMode = .iconOnly
    toolbar.allowsUserCustomization = false
    window.toolbar = toolbar
    window.toolbarStyle = .unified

    let content = NSView(frame: NSRect(x: 0, y: 0, width: w, height: h))
    content.autoresizingMask = [.width, .height]

    // table
    let scroll = NSScrollView(frame: NSRect(x: 0, y: 28, width: w, height: h - 28))
    scroll.autoresizingMask = [.width, .height]
    scroll.hasVerticalScroller = true
    scroll.borderType = .noBorder
    table = NSTableView(frame: scroll.bounds)
    table.style = .inset
    table.usesAlternatingRowBackgroundColors = true
    table.rowHeight = 26
    table.allowsMultipleSelection = false
    table.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
    for (id, title, width) in [
      ("name", "Name", CGFloat(150)), ("type", "Type", 84),
      ("scope", "Scope", 200), ("preview", "Value (masked)", 210),
    ] {
      let col = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(id))
      col.title = title
      col.width = width
      table.addTableColumn(col)
    }
    table.dataSource = self
    table.delegate = self
    table.target = self
    table.doubleAction = #selector(reveal)
    scroll.documentView = table
    content.addSubview(scroll)

    // status line
    statusLabel = NSTextField(labelWithString: "")
    statusLabel.frame = NSRect(x: 14, y: 6, width: w - 28, height: 16)
    statusLabel.autoresizingMask = [.width, .maxYMargin]
    statusLabel.font = .systemFont(ofSize: 11)
    statusLabel.textColor = .secondaryLabelColor
    content.addSubview(statusLabel)

    // empty state (centered, shown when there are no credentials)
    emptyView = makeEmptyView()
    emptyView.frame.origin = NSPoint(
      x: (w - emptyView.frame.width) / 2,
      y: (h - emptyView.frame.height) / 2)
    emptyView.autoresizingMask = [.minXMargin, .maxXMargin, .minYMargin, .maxYMargin]
    content.addSubview(emptyView)

    window.contentView = content
  }

  private func makeEmptyView() -> NSView {
    let icon = NSImageView()
    icon.image = NSImage(systemSymbolName: "key.slash", accessibilityDescription: nil)?
      .withSymbolConfiguration(.init(pointSize: 40, weight: .light))
    icon.contentTintColor = .tertiaryLabelColor

    let title = NSTextField(labelWithString: "No Credentials")
    title.font = .systemFont(ofSize: 15, weight: .semibold)
    title.alignment = .center
    title.textColor = .secondaryLabelColor

    let hint = NSTextField(labelWithString: "Import browser cookies or use + to add a token.")
    hint.font = .systemFont(ofSize: 12)
    hint.alignment = .center
    hint.textColor = .tertiaryLabelColor

    let stack = NSStackView(views: [icon, title, hint])
    stack.orientation = .vertical
    stack.alignment = .centerX
    stack.spacing = 8
    stack.frame = NSRect(x: 0, y: 0, width: 320, height: 110)
    return stack
  }

  // MARK: - toolbar

  func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
    [.sbAdd, .sbRefresh, .sbPolicies, .flexibleSpace, .sbReveal, .sbCopy, .sbDelete]
  }
  func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
    toolbarDefaultItemIdentifiers(toolbar) + [.space]
  }

  func toolbar(
    _ toolbar: NSToolbar, itemForItemIdentifier id: NSToolbarItem.Identifier,
    willBeInsertedIntoToolbar flag: Bool
  ) -> NSToolbarItem? {
    let spec: (String, String, Selector)?
    switch id {
    case .sbAdd: spec = ("Add", "plus", #selector(add))
    case .sbReveal: spec = ("Reveal", "eye", #selector(reveal))
    case .sbCopy: spec = ("Copy", "doc.on.doc", #selector(copyVal))
    case .sbDelete: spec = ("Delete", "trash", #selector(remove))
    case .sbRefresh: spec = ("Refresh", "arrow.clockwise", #selector(refresh))
    case .sbPolicies: spec = ("Policies", "slider.horizontal.3", #selector(openPolicies))
    default: spec = nil
    }
    guard let (label, symbol, action) = spec else { return nil }
    let item = NSToolbarItem(itemIdentifier: id)
    item.label = label
    item.paletteLabel = label
    item.toolTip = label
    item.image = NSImage(systemSymbolName: symbol, accessibilityDescription: label)
    item.isBordered = true
    item.target = self
    item.action = action
    toolbarItems[id] = item
    return item
  }

  private func updateToolbarEnabled() {
    let hasSelection = selected != nil
    for id in [NSToolbarItem.Identifier.sbReveal, .sbCopy, .sbDelete] {
      toolbarItems[id]?.isEnabled = hasSelection
    }
  }

  // MARK: - data

  private func reload() {
    rows = client.oneShot(RPCRequest(op: "list"))?.credentials ?? []
    table.reloadData()
    emptyView.isHidden = !rows.isEmpty
    updateToolbarEnabled()
    if client.isConnected {
      statusLabel.stringValue = "\(rows.count) credential(s) · Daemon connected"
      statusLabel.textColor = .secondaryLabelColor
    } else {
      statusLabel.stringValue = "Daemon unavailable — credentials could not be loaded"
      statusLabel.textColor = .systemRed
    }
  }

  private var selected: CredentialMeta? {
    let r = table.selectedRow
    return (r >= 0 && r < rows.count) ? rows[r] : nil
  }

  func numberOfRows(in tableView: NSTableView) -> Int { rows.count }

  func tableViewSelectionDidChange(_ notification: Notification) { updateToolbarEnabled() }

  func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView?
  {
    let c = rows[row]
    let text: String
    var mono = false
    switch tableColumn?.identifier.rawValue {
    case "name": text = c.name
    case "type": text = c.type.rawValue
    case "scope": text = c.scopes.isEmpty ? "—" : c.scopes.joined(separator: ", ")
    default:
      text = c.maskedPreview
      mono = true
    }
    let id = NSUserInterfaceItemIdentifier(mono ? "mono" : "cell")
    let field =
      (tableView.makeView(withIdentifier: id, owner: self) as? NSTextField)
      ?? {
        let f = NSTextField(labelWithString: "")
        f.identifier = id
        f.lineBreakMode = .byTruncatingTail
        if mono { f.font = .monospacedSystemFont(ofSize: 11, weight: .regular) }
        return f
      }()
    field.stringValue = text
    field.textColor =
      (tableColumn?.identifier.rawValue == "scope" && c.scopes.isEmpty)
      ? .tertiaryLabelColor : .labelColor
    return field
  }

  // MARK: - actions

  @objc private func refresh() { reload() }

  @objc private func openPolicies() { policyWindow.show() }

  @objc private func reveal() {
    guard let c = selected else {
      NSSound.beep()
      return
    }
    UI.authenticate(reason: "Reveal the value of “\(c.name)”") { [weak self] ok in
      guard let self, ok, let v = self.fetchReveal(c.id) else { return }
      UI.showValue(v, name: c.name)
    }
  }

  @objc private func copyVal() {
    guard let c = selected else {
      NSSound.beep()
      return
    }
    UI.authenticate(reason: "Copy the value of “\(c.name)”") { [weak self] ok in
      guard let self, ok, let v = self.fetchReveal(c.id) else { return }
      UI.copyToPasteboard(v)
      self.statusLabel.stringValue = "Copied “\(c.name)” — the clipboard clears in 30 seconds"
      self.statusLabel.textColor = .secondaryLabelColor
    }
  }

  @objc private func remove() {
    guard let c = selected else {
      NSSound.beep()
      return
    }
    guard
      UI.confirm(
        "Delete credential “\(c.name)”?",
        informative: "This permanently removes the credential from the vault.",
        destructive: "Delete"
      )
    else { return }
    var req = RPCRequest(op: "rm")
    req.credentialSetID = c.id
    let resp = client.oneShot(req)
    reload()
    if resp?.ok != true {
      UI.info("Delete failed: \(resp?.error?.message ?? "daemon unavailable")")
    }
  }

  @objc private func add() {
    guard let form = AddForm.run() else { return }
    guard !form.name.isEmpty, !form.value.isEmpty else {
      UI.info("Name and value are required.")
      return
    }
    var req = RPCRequest(op: "add")
    req.name = form.name
    req.type = form.type
    req.value = form.value
    if !form.scopes.isEmpty { req.scopes = form.scopes }
    if !form.envNames.isEmpty { req.envNames = form.envNames }
    let resp = client.oneShot(req)
    reload()
    if resp?.ok != true { UI.info("Add failed: \(resp?.error?.message ?? "daemon unavailable")") }
  }

  private func fetchReveal(_ id: String) -> String? {
    var req = RPCRequest(op: "reveal")
    req.credentialSetID = id
    guard let resp = client.oneShot(req) else {
      UI.info("The daemon did not respond.")
      return nil
    }
    guard resp.ok, let v = resp.rawValue else {
      UI.info("Reveal failed: \(resp.error?.message ?? "unknown error")")
      return nil
    }
    return v
  }

  func windowShouldClose(_ sender: NSWindow) -> Bool {
    window.orderOut(nil)
    return false
  }
}

/// The "add credential" modal form (grid-aligned).
enum AddForm {
  static func run() -> (
    name: String, type: String, scopes: [String], envNames: [String], value: String
  )? {
    NSApp.activate(ignoringOtherApps: true)

    let name = NSTextField()
    name.placeholderString = "For example, openai"
    let type = NSPopUpButton()
    type.addItems(withTitles: ["token", "api-key"])
    let scope = NSTextField()
    scope.placeholderString = "api.openai.com (comma-separated; optional)"
    let env = NSTextField()
    env.placeholderString = "Environment variable names, such as OPENAI_API_KEY"
    let value = NSSecureTextField()
    value.placeholderString = "Value"
    for f in [name, scope, env, value, type] as [NSView] {
      f.translatesAutoresizingMaskIntoConstraints = false
      f.widthAnchor.constraint(equalToConstant: 280).isActive = true
    }
    func lbl(_ s: String) -> NSTextField {
      let l = NSTextField(labelWithString: s)
      l.alignment = .right
      return l
    }
    let grid = NSGridView(views: [
      [lbl("Name"), name], [lbl("Type"), type],
      [lbl("Scope"), scope], [lbl("Environment variables"), env],
      [lbl("Value"), value],
    ])
    grid.rowSpacing = 10
    grid.columnSpacing = 10
    grid.column(at: 0).xPlacement = .trailing
    grid.layoutSubtreeIfNeeded()
    grid.frame = NSRect(origin: .zero, size: grid.fittingSize)

    let alert = NSAlert()
    alert.messageText = "Add Credential"
    alert.informativeText =
      "Add a token or API key. Scopes match agent requests. "
      + "Environment variable names control token injection for exec requests."
    alert.icon = NSImage(systemSymbolName: "key.fill", accessibilityDescription: nil)
    alert.accessoryView = grid
    alert.addButton(withTitle: "Add")
    alert.addButton(withTitle: "Cancel")
    alert.window.initialFirstResponder = name
    guard alert.runModal() == .alertFirstButtonReturn else { return nil }

    func splitList(_ s: String) -> [String] {
      s.split(whereSeparator: { $0 == "," || $0 == " " })
        .map { String($0).trimmingCharacters(in: .whitespaces) }
        .filter { !$0.isEmpty }
    }
    return (
      name.stringValue.trimmingCharacters(in: .whitespaces),
      type.titleOfSelectedItem ?? "token",
      splitList(scope.stringValue),
      splitList(env.stringValue),
      value.stringValue
    )
  }
}
