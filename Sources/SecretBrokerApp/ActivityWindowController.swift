import AppKit
import SecretBrokerCore

/// Shows which grants are active, ends one of them, and pages through the
/// audit history.
final class ActivityWindowController: NSObject, NSTableViewDataSource, NSTableViewDelegate,
  NSWindowDelegate
{
  enum Tab: Int { case active, history }

  private static let pageSize = 100
  private static let listWidth: CGFloat = 370

  /// Sends one request and may block; always called off the main thread.
  private let send: (RPCRequest) -> RPCResponse?
  private(set) var window: NSWindow!
  private var tabs: NSSegmentedControl!
  private var filters: NSStackView!
  private(set) var credentialFilter: NSPopUpButton!
  private var outcomeFilter: NSPopUpButton!
  private var banner: NSView!
  private var bannerText: NSTextField!
  private(set) var table: NSTableView!
  private var detail: NSView!
  private var detailContent: NSView?
  private var status: NSTextField!
  private var refreshTimer: Timer?

  private var tab = Tab.active
  private(set) var items: [ActivityItem] = []
  private var shownItem: ActivityItem?
  private var events: [AuditEvent] = []
  private var nextCursor: String?
  /// Identifies the current list; replies for an earlier one are ignored.
  private var generation = 0
  private var loading = false
  private(set) var loadFailed = false
  private var credentialNames: [String: String] = [:]
  private var chain: AuditChain?
  private var coverage: AuditCoverage?
  private var chainChecked = false
  /// The result of ending access. A failure stays until the user does something.
  private var actionResult: (text: String, failed: Bool)?
  private var endedID: String?
  /// The selected grant ended by itself. Selecting another one could make a
  /// click on End Access end the wrong grant.
  private var selectionEnded = false
  private var updatingSelection = false
  var statusText: String { status.stringValue }

  /// The notices the menu shows, repeated here without another alert.
  var notices: [String] = [] {
    didSet { updateBanner() }
  }

  /// Why the service is stopped, or nil while it runs or starts.
  var problem: String? {
    didSet {
      guard problem != oldValue, window.isVisible else { return }
      shownItem = nil
      reload()
    }
  }

  init(send: @escaping (RPCRequest) -> RPCResponse?) {
    self.send = send
    super.init()
    buildWindow()
  }

  func show(_ tab: Tab) {
    if !window.isVisible { window.center() }
    select(tab)
    NSApp.activate(ignoringOtherApps: true)
    window.makeKeyAndOrderFront(nil)
    window.makeFirstResponder(table)
  }

  /// Loads again after the service was unavailable.
  func connected() {
    if window.isVisible, loadFailed { reload() }
  }

  func grantsChanged() {
    if window.isVisible, tab == .active { loadGrants() }
  }

  // MARK: - construction

  private func buildWindow() {
    window = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 880, height: 560),
      styleMask: [.titled, .closable, .miniaturizable, .resizable],
      backing: .buffered, defer: false)
    window.title = "SecretBroker Activity"
    window.isReleasedWhenClosed = false
    window.delegate = self
    window.autorecalculatesKeyViewLoop = true
    window.contentMinSize = NSSize(width: 760, height: 380)

    tabs = NSSegmentedControl(
      labels: ["Active Grants", "History"], trackingMode: .selectOne, target: self,
      action: #selector(changeTab))
    tabs.setAccessibilityLabel("View")
    credentialFilter = NSPopUpButton()
    credentialFilter.setAccessibilityLabel("Filter by credential")
    credentialFilter.widthAnchor.constraint(lessThanOrEqualToConstant: 220).isActive = true
    outcomeFilter = NSPopUpButton()
    outcomeFilter.setAccessibilityLabel("Filter by result")
    outcomeFilter.addItem(withTitle: "All Results")
    for outcome in AuditOutcome.allCases {
      outcomeFilter.addItem(withTitle: outcome.title)
      outcomeFilter.lastItem?.representedObject = outcome.rawValue
    }
    for filter in [credentialFilter!, outcomeFilter!] {
      filter.target = self
      filter.action = #selector(changeFilter)
    }
    updateCredentialFilter()
    filters = NSStackView(views: [credentialFilter, outcomeFilter])
    filters.spacing = 8
    let reload = NSButton(title: "Reload", target: self, action: #selector(reloadByUser))
    reload.bezelStyle = .rounded
    reload.image = NSImage(systemSymbolName: "arrow.clockwise", accessibilityDescription: nil)
    reload.imagePosition = .imageLeading
    reload.keyEquivalent = "r"
    reload.keyEquivalentModifierMask = .command
    reload.toolTip = "Reload (⌘R)"
    let bar = NSStackView()
    bar.setViews([tabs, filters], in: .leading)
    bar.setViews([reload], in: .trailing)
    bar.spacing = 16
    bar.edgeInsets = NSEdgeInsets(top: 12, left: 16, bottom: 12, right: 16)

    bannerText = UI.label("", size: 12)
    bannerText.isSelectable = true
    let bannerRow = NSStackView(views: [
      UI.symbol("exclamationmark.triangle.fill", size: 14, color: .systemOrange), bannerText,
    ])
    bannerRow.alignment = .top
    bannerRow.spacing = 9
    bannerRow.edgeInsets = NSEdgeInsets(top: 10, left: 12, bottom: 10, right: 12)
    let surface = UI.surface()
    surface.contentView = bannerRow
    banner = NSView()
    surface.translatesAutoresizingMaskIntoConstraints = false
    bannerRow.translatesAutoresizingMaskIntoConstraints = false
    banner.addSubview(surface)

    table = NSTableView()
    table.headerView = nil
    table.style = .plain
    table.backgroundColor = .clear
    table.rowHeight = 50
    table.intercellSpacing = NSSize(width: 0, height: 4)
    table.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
    let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("activity"))
    column.resizingMask = .autoresizingMask
    table.addTableColumn(column)
    table.dataSource = self
    table.delegate = self
    let scroll = NSScrollView()
    scroll.drawsBackground = false
    scroll.hasVerticalScroller = true
    scroll.autohidesScrollers = true
    scroll.documentView = table
    detail = NSView()
    let body = NSView()

    status = NSTextField(wrappingLabelWithString: "")
    status.isSelectable = false
    status.font = .systemFont(ofSize: 11)
    status.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

    func line() -> NSBox {
      let box = NSBox()
      box.boxType = .separator
      return box
    }
    let (top, middle, bottom) = (line(), line(), line())
    let content = NSView()
    for view in [scroll, middle, detail!] {
      view.translatesAutoresizingMaskIntoConstraints = false
      body.addSubview(view)
    }
    let stack = NSStackView(views: [bar, banner, top, body, bottom])
    stack.orientation = .vertical
    stack.alignment = .leading
    stack.spacing = 0
    for view in [stack, status!] {
      view.translatesAutoresizingMaskIntoConstraints = false
      content.addSubview(view)
    }
    for view in stack.arrangedSubviews {
      view.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
    }
    NSLayoutConstraint.activate([
      stack.leadingAnchor.constraint(equalTo: content.leadingAnchor),
      stack.trailingAnchor.constraint(equalTo: content.trailingAnchor),
      stack.topAnchor.constraint(equalTo: content.topAnchor),
      stack.bottomAnchor.constraint(equalTo: status.topAnchor, constant: -8),
      status.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 16),
      status.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -16),
      status.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -8),
      surface.leadingAnchor.constraint(equalTo: banner.leadingAnchor, constant: 16),
      surface.trailingAnchor.constraint(equalTo: banner.trailingAnchor, constant: -16),
      surface.topAnchor.constraint(equalTo: banner.topAnchor),
      surface.bottomAnchor.constraint(equalTo: banner.bottomAnchor, constant: -12),
      bannerRow.leadingAnchor.constraint(equalTo: surface.leadingAnchor),
      bannerRow.trailingAnchor.constraint(equalTo: surface.trailingAnchor),
      bannerRow.topAnchor.constraint(equalTo: surface.topAnchor),
      bannerRow.bottomAnchor.constraint(equalTo: surface.bottomAnchor),
      scroll.leadingAnchor.constraint(equalTo: body.leadingAnchor),
      scroll.topAnchor.constraint(equalTo: body.topAnchor, constant: 6),
      scroll.bottomAnchor.constraint(equalTo: body.bottomAnchor),
      scroll.widthAnchor.constraint(equalToConstant: Self.listWidth),
      middle.leadingAnchor.constraint(equalTo: scroll.trailingAnchor),
      middle.topAnchor.constraint(equalTo: body.topAnchor),
      middle.bottomAnchor.constraint(equalTo: body.bottomAnchor),
      middle.widthAnchor.constraint(equalToConstant: 1),
      detail.leadingAnchor.constraint(equalTo: middle.trailingAnchor),
      detail.trailingAnchor.constraint(equalTo: body.trailingAnchor),
      detail.topAnchor.constraint(equalTo: body.topAnchor),
      detail.bottomAnchor.constraint(equalTo: body.bottomAnchor),
    ])
    window.contentView = content
    window.initialFirstResponder = table
    updateBanner()
  }

  private func updateBanner() {
    bannerText.stringValue = notices.joined(separator: "\n\n")
    banner.isHidden = notices.isEmpty || tab != .history
  }

  /// Offers every credential seen so far, including ones deleted since.
  private func updateCredentialFilter() {
    let selected = credentialFilter.selectedItem?.representedObject as? String
    credentialFilter.removeAllItems()
    credentialFilter.addItem(withTitle: "All Credentials")
    let sorted = credentialNames.sorted {
      ($0.value.lowercased(), $0.key) < ($1.value.lowercased(), $1.key)
    }
    for (id, name) in sorted {
      // `addItem(withTitle:)` would replace an item with the same title.
      let item = NSMenuItem(title: sanitizedDisplay(name), action: nil, keyEquivalent: "")
      item.representedObject = id
      credentialFilter.menu?.addItem(item)
      if id == selected { credentialFilter.select(item) }
    }
  }

  // MARK: - loading

  @objc private func changeTab() { select(Tab(rawValue: tabs.selectedSegment) ?? .active) }

  @objc private func changeFilter() { reload() }

  func select(_ tab: Tab) {
    self.tab = tab
    tabs.selectedSegment = tab.rawValue
    filters.isHidden = tab != .history
    table.setAccessibilityLabel(tab == .active ? "Active grants" : "History")
    updateBanner()
    items = []
    events = []
    clearAction()
    // The new list starts with a selection.
    selectionEnded = false
    updatingSelection = true
    table.reloadData()
    updatingSelection = false
    refreshTimer?.invalidate()
    refreshTimer = nil
    if tab == .active {
      // Remaining uses change without a message from the daemon.
      let timer = Timer(timeInterval: 2, repeats: true) { [weak self] _ in
        guard let self, self.window.isVisible else { return }
        self.loadGrants()
      }
      RunLoop.main.add(timer, forMode: .common)
      refreshTimer = timer
    }
    reload()
  }

  private func clearAction() {
    actionResult = nil
    endedID = nil
  }

  @objc private func reloadByUser() {
    clearAction()
    reload()
  }

  private func reload() {
    generation += 1
    loading = false
    if tab == .active {
      loadGrants()
    } else {
      nextCursor = nil
      loadNames()
      loadHistory()
      verifyChain()
    }
  }

  private func request(_ request: RPCRequest, then handle: @escaping (RPCResponse?) -> Void) {
    let generation = generation
    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
      let response = self?.send(request)
      DispatchQueue.main.async {
        guard let self, self.generation == generation else { return }
        handle(response?.ok == true ? response : nil)
      }
    }
  }

  private func loadGrants() {
    guard !loading else { return }
    loading = true
    request(RPCRequest(op: "list_grants")) { [weak self] response in
      guard let self else { return }
      self.loading = false
      self.loadFailed = response?.activeGrants == nil
      let now = Date()
      let items = (response?.activeGrants?.grants ?? []).map { ActivityItem(grant: $0, now: now) }
      self.replaceItems(items)
      let hidden = (response?.activeGrants?.count ?? 0) - items.count
      if let result = self.actionResult, result.failed || !self.loadFailed {
        self.setStatus(result.text, failed: result.failed)
      } else if self.loadFailed {
        self.setStatus("Could not load active grants from the daemon", failed: true)
      } else {
        self.showGrantStatus(hidden: hidden)
      }
    }
  }

  private func showGrantStatus(hidden: Int = 0) {
    setStatus(
      hidden > 0
        ? "Showing the newest \(items.count). \(hidden) more are active; "
          + "Revoke All Grants in the menu ends them too."
        : "SecretBroker asks again before anything not listed here, unless a policy allows it.")
  }

  private func loadHistory() {
    guard !loading else { return }
    loading = true
    let first = nextCursor == nil
    var query = RPCRequest(op: "audit")
    query.limit = Self.pageSize
    query.cursor = nextCursor
    query.credentialSetID = credentialFilter.selectedItem?.representedObject as? String
    query.outcome = outcomeFilter.selectedItem?.representedObject as? String
    request(query) { [weak self] response in
      guard let self else { return }
      self.loading = false
      self.loadFailed = response?.auditPage == nil
      let page = response?.auditPage
      if first || page != nil {
        self.nextCursor = page?.nextCursor
        self.coverage = page?.coverage
      }
      let new = page?.events ?? []
      self.events = first ? new : self.events + new
      let known = self.credentialNames.count
      for event in new {
        if let id = event.credentialSetID, self.credentialNames[id] == nil,
          let name = event.details?.credentialName
        {
          self.credentialNames[id] = name
        }
        for use in event.details?.credentials ?? [] where self.credentialNames[use.id] == nil {
          self.credentialNames[use.id] = use.name
        }
      }
      if self.credentialNames.count != known { self.updateCredentialFilter() }
      if first {
        self.replaceItems(new.map(self.item(for:)))
      } else {
        self.items += new.map(self.item(for:))
        self.table.noteNumberOfRowsChanged()
      }
      self.updateHistoryStatus()
    }
  }

  private func item(for event: AuditEvent) -> ActivityItem {
    ActivityItem(
      event: event, credentialName: event.credentialSetID.flatMap { credentialNames[$0] })
  }

  /// Names for records written before names were saved.
  private func loadNames() {
    request(RPCRequest(op: "list")) { [weak self] response in
      guard let self, let credentials = response?.credentials else { return }
      for credential in credentials { self.credentialNames[credential.id] = credential.name }
      self.updateCredentialFilter()
      self.replaceItems(self.events.map(self.item(for:)))
    }
  }

  private func verifyChain() {
    chainChecked = false
    var query = RPCRequest(op: "audit")
    query.verify = true
    request(query) { [weak self] response in
      self?.chain = response?.auditChain
      self?.chainChecked = true
      self?.updateHistoryStatus()
    }
  }

  private func updateHistoryStatus() {
    let start = coverage.flatMap(ActivityText.coverage).map { " " + $0 } ?? ""
    if loadFailed {
      setStatus("Could not load the history from the daemon", failed: true)
    } else if !chainChecked {
      setStatus("Checking the record chain…")
    } else if let chain {
      let records = "\(chain.verifiedEvents) record\(chain.verifiedEvents == 1 ? "" : "s")"
      setStatus(
        chain.intact
          ? "The record chain is intact: \(records) checked." + start
          : "The record chain is broken after \(records). Later records may have been altered."
            + start,
        failed: !chain.intact)
    } else {
      setStatus("The record chain could not be checked", failed: true)
    }
  }

  private func setStatus(_ text: String, failed: Bool = false) {
    status.stringValue = text
    status.toolTip = text
    status.textColor = failed ? .systemRed : .secondaryLabelColor
  }

  // MARK: - list and details

  private func replaceItems(_ new: [ActivityItem]) {
    guard new != items || shownItem == nil else { return }
    let index = table.selectedRow
    let selected = items.indices.contains(index) ? items[index].id : nil
    let sameRows = new.map(\.id) == items.map(\.id)
    items = new
    updatingSelection = true
    defer {
      updatingSelection = false
      updateDetail()
    }
    if sameRows, !new.isEmpty {
      // Keep the scroll position and keyboard focus while times change.
      table.reloadData(
        forRowIndexes: IndexSet(integersIn: new.indices), columnIndexes: IndexSet(integer: 0))
    } else {
      table.reloadData()
      let row = new.firstIndex { $0.id == selected }
      if tab == .active, let selected, row == nil, selected != endedID { selectionEnded = true }
      if selectionEnded {
        table.deselectAll(nil)
      } else if !new.isEmpty {
        // Without the selected item, stay near an ended grant or show the newest event.
        let fallback = tab == .active ? min(max(index, 0), new.count - 1) : 0
        table.selectRowIndexes(IndexSet(integer: row ?? fallback), byExtendingSelection: false)
        table.scrollRowToVisible(row ?? fallback)
      }
    }
  }

  func numberOfRows(in tableView: NSTableView) -> Int { items.count }

  func tableViewSelectionDidChange(_ notification: Notification) {
    // `replaceItems` updates the details itself.
    guard !updatingSelection else { return }
    selectionEnded = false
    if actionResult?.failed == true {
      clearAction()
      showGrantStatus()
    }
    updateDetail()
  }

  func tableView(_ tableView: NSTableView, viewFor column: NSTableColumn?, row: Int) -> NSView? {
    if tab == .history, nextCursor != nil, row >= items.count - 20 {
      DispatchQueue.main.async { [weak self] in
        guard let self, self.tab == .history, self.nextCursor != nil else { return }
        self.loadHistory()
      }
    }
    return ActivityRowView(item: items[row])
  }

  func tableView(_ tableView: NSTableView, rowViewForRow row: Int) -> NSTableRowView? {
    CredentialSelectionRowView()
  }

  private func updateDetail() {
    let item = items.indices.contains(table.selectedRow) ? items[table.selectedRow] : nil
    // An unchanged view keeps its text selection and scroll position.
    if let item, item == shownItem { return }
    shownItem = item
    let view: NSView
    if let item {
      var end: NSButton?
      if tab == .active {
        let button = NSButton(title: "End Access", target: self, action: #selector(endAccess))
        button.bezelStyle = .rounded
        button.keyEquivalent = "\u{7f}"
        button.keyEquivalentModifierMask = .command
        button.toolTip = "End Access (⌘⌫)"
        end = button
      }
      view = ActivityDetailView(item: item, action: end)
    } else {
      view = emptyView()
    }
    detailContent?.removeFromSuperview()
    detailContent = view
    view.translatesAutoresizingMaskIntoConstraints = false
    detail.addSubview(view)
    NSLayoutConstraint.activate([
      view.leadingAnchor.constraint(equalTo: detail.leadingAnchor),
      view.trailingAnchor.constraint(equalTo: detail.trailingAnchor),
      view.topAnchor.constraint(equalTo: detail.topAnchor),
      view.bottomAnchor.constraint(equalTo: detail.bottomAnchor),
    ])
  }

  private func emptyView() -> NSView {
    let filtered =
      credentialFilter.indexOfSelectedItem > 0 || outcomeFilter.indexOfSelectedItem > 0
    let (symbol, title, message) =
      switch (tab, loadFailed) {
      case (_, true) where problem != nil:
        (
          "exclamationmark.triangle", problem ?? "",
          "Choose Show Problem in the menu. This window loads when SecretBroker runs again."
        )
      case (_, true):
        ("exclamationmark.circle", "Nothing to show", "Reload to try the daemon again.")
      case (.active, _) where !items.isEmpty:
        ("lock", "No grant selected", "The access shown before is no longer listed.")
      case (.active, _):
        (
          "lock", "No active grants",
          "SecretBroker asks before a credential is used, unless a policy allows it."
        )
      case (.history, _) where filtered:
        ("line.3.horizontal.decrease.circle", "No matching activity", "Choose other filters.")
      case (.history, _):
        ("clock", "No activity yet", "Credential use and changes appear here.")
      }
    let hint = UI.label(message, color: .secondaryLabelColor)
    hint.alignment = .center
    let stack = UI.verticalStack(
      [
        UI.symbol(symbol, size: 32, color: .secondaryLabelColor),
        UI.label(title, size: 22, weight: .semibold), hint,
      ], spacing: 11)
    stack.alignment = .centerX
    stack.translatesAutoresizingMaskIntoConstraints = false
    let view = NSView()
    view.addSubview(stack)
    NSLayoutConstraint.activate([
      stack.centerXAnchor.constraint(equalTo: view.centerXAnchor),
      stack.centerYAnchor.constraint(equalTo: view.centerYAnchor),
      stack.widthAnchor.constraint(lessThanOrEqualTo: view.widthAnchor, constant: -40),
    ])
    return view
  }

  // MARK: - ending one grant

  @objc func endAccess() {
    guard tab == .active, let item = shownItem else {
      NSSound.beep()
      return
    }
    clearAction()
    var release = RPCRequest(op: "release")
    release.grantID = item.id
    // A list requested before this change must not bring the item back.
    generation += 1
    loading = true
    request(release) { [weak self] response in
      guard let self else { return }
      self.loading = false
      if response == nil {
        let text = "Could not end access to \(item.title). Use Revoke All Grants in the menu."
        self.actionResult = (text, true)
        self.setStatus(text, failed: true)
        return
      }
      self.actionResult = ("Ended access to \(item.title).", false)
      self.endedID = item.id
      self.loadGrants()
    }
  }

  func windowWillClose(_ notification: Notification) {
    refreshTimer?.invalidate()
    refreshTimer = nil
  }
}
