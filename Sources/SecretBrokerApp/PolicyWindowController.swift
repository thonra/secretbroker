import AppKit
import SecretBrokerCore

extension NSToolbarItem.Identifier {
  fileprivate static let pAdd = NSToolbarItem.Identifier("policy.add")
  fileprivate static let pDelete = NSToolbarItem.Identifier("policy.delete")
  fileprivate static let pRefresh = NSToolbarItem.Identifier("policy.refresh")
}

extension Policy {
  /// How often a matching request asks, without the CLI's mode names.
  var frequencyTitle: String {
    Self.frequencyTitle(for: mode)
      + (replacedMode.map { " (was “\(Self.frequencyTitle(for: $0))”)" } ?? "")
  }

  /// The reuse period, which only time-limited policies have.
  var periodTitle: String {
    guard mode == .window, let window, window > 0 else { return "—" }
    return ApprovalPanel.Grant.window.title(windowSeconds: window)
  }

  static func frequencyTitle(for mode: PolicyMode) -> String {
    switch mode {
    case .eachTime: return "Every time"
    case .window: return "Once per period"
    // No longer offered. These name what an earlier version saved.
    case .session: return "Once per session"
    case .auto: return "Without asking"
    }
  }

  /// Explains policies whose saved mode is no longer available.
  static func changeNotice(_ policies: [Policy]) -> String? {
    let replaced = policies.compactMap(\.replacedMode)
    guard !replaced.isEmpty else { return nil }
    return
      (replaced.count == 1
      ? "1 policy asks every time." : "\(replaced.count) policies ask every time.")
      + " “Once per session” and “Without asking” are no longer available."
      + (replaced.contains(.auto) ? " “Without asking” already asked every time." : "")
      + " To reuse an approval for a limited time, select the policy, choose Add, and set "
      + "“Once per period”. Keep the same Scope and Client."
  }
}

/// Approval-policy manager: which (scope × client) asks every time, or reuses an
/// approval for a period. Mirrors `secretbroker policy set/rm/list`.
final class PolicyWindowController: NSObject, NSTableViewDataSource, NSTableViewDelegate,
  NSWindowDelegate, NSToolbarDelegate
{
  private let client: ApproverClient
  private let change: PolicyChangeNotice
  private(set) var window: NSWindow!
  private let notice = UI.label("", size: 12)
  private var table: NSTableView!
  private var toolbarItems: [NSToolbarItem.Identifier: NSToolbarItem] = [:]
  private var hasPresented = false
  private var rows: [Policy] = []

  init(client: ApproverClient, change: PolicyChangeNotice = PolicyChangeNotice()) {
    self.client = client
    self.change = change
    super.init()
    buildWindow()
  }

  func show(from parent: NSWindow) {
    if !hasPresented {
      WindowPlacement.position(window, relativeTo: parent)
      hasPresented = true
    }
    reload()
    NSApp.activate(ignoringOtherApps: true)
    window.makeKeyAndOrderFront(nil)
    didShow()
  }

  func didShow() {
    if !notice.isHidden { change.markSeen() }
  }

  private func buildWindow() {
    let w: CGFloat = 740
    let h: CGFloat = 380
    window = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: w, height: h),
      styleMask: [.titled, .closable, .miniaturizable, .resizable],
      backing: .buffered, defer: false)
    window.title = "Approval Policies"
    window.isReleasedWhenClosed = false
    window.delegate = self
    window.contentMinSize = NSSize(width: 480, height: 240)

    let toolbar = NSToolbar(identifier: "sb.policy")
    toolbar.delegate = self
    toolbar.displayMode = .iconOnly
    window.toolbar = toolbar
    window.toolbarStyle = .unified

    let content = NSView(frame: NSRect(x: 0, y: 0, width: w, height: h))
    let scroll = NSScrollView(frame: content.bounds)
    scroll.hasVerticalScroller = true
    scroll.borderType = .noBorder
    table = NSTableView(frame: scroll.bounds)
    table.style = .inset
    table.usesAlternatingRowBackgroundColors = true
    table.rowHeight = 26
    for (id, title, width) in [
      ("scope", "Scope", CGFloat(160)), ("client", "Client", 160),
      ("mode", "Asks", 235), ("window", "Period", 90),
    ] {
      let col = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(id))
      col.title = title
      col.width = width
      table.addTableColumn(col)
    }
    table.dataSource = self
    table.delegate = self
    scroll.documentView = table

    let hint = UI.label(
      "Policies control approval prompts by scope and client. "
        + "Use * for any client; specific rules take precedence.",
      size: 11, color: .secondaryLabelColor)
    let footer = UI.verticalStack([notice, hint], spacing: 6)
    for view in [scroll, footer] {
      view.translatesAutoresizingMaskIntoConstraints = false
      content.addSubview(view)
    }
    for label in [notice, hint] {
      label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
      label.widthAnchor.constraint(equalTo: footer.widthAnchor).isActive = true
    }
    NSLayoutConstraint.activate([
      scroll.topAnchor.constraint(equalTo: content.topAnchor),
      scroll.leadingAnchor.constraint(equalTo: content.leadingAnchor),
      scroll.trailingAnchor.constraint(equalTo: content.trailingAnchor),
      scroll.bottomAnchor.constraint(equalTo: footer.topAnchor, constant: -8),
      footer.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 14),
      footer.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -14),
      footer.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -8),
    ])

    window.contentView = content
  }

  func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
    [.pAdd, .pRefresh, .flexibleSpace, .pDelete]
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
    case .pAdd: spec = ("Add", "plus", #selector(add))
    case .pDelete: spec = ("Delete", "trash", #selector(remove))
    case .pRefresh: spec = ("Refresh", "arrow.clockwise", #selector(refresh))
    default: spec = nil
    }
    guard let (label, symbol, action) = spec else { return nil }
    let item = NSToolbarItem(itemIdentifier: id)
    item.label = label
    item.toolTip = label
    item.image = NSImage(systemSymbolName: symbol, accessibilityDescription: label)
    item.isBordered = true
    item.target = self
    item.action = action
    toolbarItems[id] = item
    return item
  }

  private func reload() {
    display(client.oneShot(RPCRequest(op: "policy_list"))?.policies ?? [])
  }

  func display(_ policies: [Policy]) {
    rows = policies
    let change = Policy.changeNotice(policies)
    notice.stringValue = change ?? ""
    notice.isHidden = change == nil
    table.reloadData()
    toolbarItems[.pDelete]?.isEnabled = selected != nil
  }

  private var selected: Policy? {
    let r = table.selectedRow
    return (r >= 0 && r < rows.count) ? rows[r] : nil
  }

  func numberOfRows(in tableView: NSTableView) -> Int { rows.count }
  func tableViewSelectionDidChange(_ notification: Notification) {
    toolbarItems[.pDelete]?.isEnabled = selected != nil
  }

  func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView?
  {
    let p = rows[row]
    let text: String
    switch tableColumn?.identifier.rawValue {
    case "scope": text = p.scope
    case "client": text = p.clientLabel
    case "mode": text = p.frequencyTitle
    default: text = p.periodTitle
    }
    let id = NSUserInterfaceItemIdentifier("cell")
    let field =
      (tableView.makeView(withIdentifier: id, owner: self) as? NSTextField)
      ?? {
        let f = NSTextField(labelWithString: "")
        f.identifier = id
        f.lineBreakMode = .byTruncatingTail
        return f
      }()
    field.stringValue = text
    return field
  }

  @objc private func refresh() { reload() }

  @objc private func remove() {
    guard let p = selected else {
      NSSound.beep()
      return
    }
    Task { @MainActor in
      guard
        await UI.confirm(
          "Delete policy “\(p.scope) [\(p.clientLabel)]”?",
          informative:
            "Requests for this scope and client will use the next matching policy, which may ask less often.",
          destructive: "Delete", on: window
        )
      else { return }
      var req = RPCRequest(op: "policy_rm")
      req.scope = p.scope
      req.policyClient = p.clientLabel
      _ = client.oneShot(req)
      reload()
    }
  }

  @objc private func add() {
    Task { @MainActor in
      guard
        let (scope, clientLabel, mode, duration) = await PolicyForm.run(
          on: window, replacing: selected)
      else { return }
      guard !scope.isEmpty else {
        UI.notify("Scope is required.", on: window)
        return
      }
      var req = RPCRequest(op: "policy_set")
      req.scope = scope
      req.policyClient = clientLabel.isEmpty ? "*" : clientLabel
      req.policyMode = mode
      if mode == "window", !duration.isEmpty { req.window = duration }
      let resp = client.oneShot(req)
      reload()
      if resp?.ok != true {
        UI.notify("Save failed: \(resp?.error?.message ?? "daemon unavailable")", on: window)
      }
    }
  }

  func windowShouldClose(_ sender: NSWindow) -> Bool {
    window.orderOut(nil)
    return false
  }
}

enum PolicyForm {
  @MainActor
  static func run(on parent: NSWindow, replacing policy: Policy?) async -> (
    scope: String, client: String, mode: String, window: String
  )? {
    let scope = NSTextField()
    scope.stringValue = policy?.scope ?? ""
    scope.placeholderString = "For example, api.github.com"
    let client = NSTextField()
    client.stringValue = policy?.clientLabel ?? "*"
    client.placeholderString = "* = any client"
    let mode = NSPopUpButton()
    let modes = PolicyMode.offered
    mode.addItems(withTitles: modes.map(Policy.frequencyTitle(for:)))
    let window = NSTextField()
    window.placeholderString = "For example, 5m (Once per period only)"
    for f in [scope, client, window, mode] as [NSView] {
      f.translatesAutoresizingMaskIntoConstraints = false
      f.widthAnchor.constraint(equalToConstant: 240).isActive = true
    }
    func lbl(_ s: String) -> NSTextField {
      let l = NSTextField(labelWithString: s)
      l.alignment = .right
      return l
    }
    let grid = NSGridView(views: [
      [lbl("Scope"), scope], [lbl("Client"), client],
      [lbl("Asks"), mode], [lbl("Period"), window],
    ])
    grid.rowSpacing = 10
    grid.columnSpacing = 10
    grid.column(at: 0).xPlacement = .trailing
    grid.layoutSubtreeIfNeeded()
    grid.frame = NSRect(origin: .zero, size: grid.fittingSize)

    let alert = NSAlert()
    alert.messageText = "Add or Update Policy"
    alert.informativeText =
      "Once per period reuses an approval for identical requests. Each running MCP server asks "
      + "for itself.\n\nClient is the verified identifier of the calling program, such as "
      + "com.secretbroker.mcp or com.secretbroker.cli, not a name that an agent reports."
    alert.icon = NSImage(systemSymbolName: "slider.horizontal.3", accessibilityDescription: nil)
    alert.accessoryView = grid
    alert.addButton(withTitle: "Save")
    alert.addButton(withTitle: "Cancel")
    alert.window.initialFirstResponder = scope
    guard await UI.sheet(alert, on: parent) == .alertFirstButtonReturn else { return nil }
    return (
      scope.stringValue.trimmingCharacters(in: .whitespaces),
      client.stringValue.trimmingCharacters(in: .whitespaces),
      (modes.indices.contains(mode.indexOfSelectedItem)
        ? modes[mode.indexOfSelectedItem] : .eachTime).rawValue,
      window.stringValue.trimmingCharacters(in: .whitespaces)
    )
  }
}
