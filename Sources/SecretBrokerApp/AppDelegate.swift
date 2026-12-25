import AppKit
import SecretBrokerCore

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
  private var statusItem: NSStatusItem!
  private let daemon = DaemonController()
  private let client = ApproverClient()
  private let feedbackPopover = NSPopover()
  private var clientStarted = false
  private var problemShown = false
  private var panicInProgress = false
  private var lastPanicResult: (status: String, detail: String)?
  private var lastApprovalNotice: String?
  private var auditNotices: [String] = [] {
    didSet {
      updateStatusIcon()
      activity.notices = auditNotices
    }
  }
  private let policyChange = PolicyChangeNotice()
  private weak var policyItem: NSMenuItem?
  private var grantCount = 0
  /// One line about the task that ended last, until another one starts.
  private var endedTask: String?
  /// Follows `grantCount`, but leaves out grants that last under a second.
  private var iconGrantCount = 0 {
    didSet { if iconGrantCount != oldValue { updateStatusIcon() } }
  }
  private var grantExpiryTimer: Timer?
  private lazy var approvals = ApprovalController(
    client: client,
    onRequestEnded: { [weak self] title in
      guard let self, !self.panicInProgress else { return }
      let detail = "Ask the requester to submit the request again."
      self.lastApprovalNotice = "\(title). \(detail)"
      self.showFeedback(title, detail: detail)
    })
  private var manager: ManagerWindowController?
  private lazy var activity = ActivityWindowController { [client] in client.oneShot($0) }
  private lazy var agentConnection = AgentConnectionWindowController()
  private lazy var providerSessions = ProviderSessionController(client: client)

  func applicationDidFinishLaunching(_ notification: Notification) {
    statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    updateStatusIcon()

    let menu = NSMenu()
    menu.delegate = self
    statusItem.menu = menu
    feedbackPopover.behavior = .transient

    client.onRequest = { [weak self] request, deadline in
      self?.lastApprovalNotice = nil
      self?.approvals.enqueue(request, deadline: deadline)
    }
    client.onCancellation = { [weak self] cancellation in
      self?.approvals.cancel(cancellation)
    }
    client.onConnectionChange = { [weak self] connected in
      if !connected { self?.approvals.disconnect() }
      // The daemon sends its current notices after every connection.
      if connected {
        self?.auditNotices = []
        self?.daemon.confirmConnection()
        self?.manager?.serviceChanged()
        self?.activity.connected()
        self?.checkPolicies(announce: true)
      }
      self?.updateGrants(GrantsChanged(count: 0, nextExpiry: nil))
    }
    client.onGrantsChanged = { [weak self] in self?.updateGrants($0) }
    client.onAuditNotices = { [weak self] notices in
      guard let self else { return }
      let isNew = !Set(notices).isSubset(of: self.auditNotices)
      self.auditNotices = notices
      if isNew {
        // The popover needs a reachable menu bar icon; otherwise use the window.
        if let button = self.statusItem.button, !self.canAnchorFeedback(to: button) {
          self.openManager()
        }
        self.showFeedback(Self.auditTitle, detail: notices.joined(separator: "\n\n"))
      }
    }
    client.onProviderLaunch = { [weak self] request in
      self?.providerSessions.launch(request)
    }
    daemon.onChange = { [weak self] in self?.daemonChanged() }
    daemon.start()
  }

  private func daemonChanged() {
    var showsProblem = false
    switch daemon.state {
    case .starting: break
    case .running:
      activity.problem = nil
      problemShown = false
      startClient()
      agentConnection.introduceIfNeeded()
    case .stopped(let problem):
      NSLog("%@", "Could not start SecretBroker. \(problem.title). \(problem.reason)")
      activity.problem = problem.title
      // The service may still answer, for example after a keychain prompt.
      if problem.kind == .notResponding { startClient() }
      showsProblem = !problemShown
      problemShown = true
    }
    if showsProblem { openManager() } else { manager?.serviceChanged() }
  }

  private func startClient() {
    guard !clientStarted else { return }
    clientStarted = true
    client.start()
  }

  func applicationWillTerminate(_ notification: Notification) {
    daemon.stop()
  }

  func menuNeedsUpdate(_ menu: NSMenu) {
    menu.removeAllItems()
    let connected = client.isConnected
    let status: String
    switch daemon.state {
    case .stopped(let problem): status = problem.title
    case .running where connected: status = "Daemon connected"
    case .starting, .running: status = "Starting SecretBroker…"
    }
    let header = menu.addItem(withTitle: status, action: nil, keyEquivalent: "")
    header.isEnabled = false
    let dot = NSImage.SymbolConfiguration(pointSize: 9, weight: .bold)
      .applying(.init(paletteColors: [connected ? .systemGreen : .systemRed]))
    header.image = NSImage(systemSymbolName: "circle.fill", accessibilityDescription: nil)?
      .withSymbolConfiguration(dot)
    if case .stopped = daemon.state {
      add(menu, "Show Problem…", #selector(openManager), symbol: "exclamationmark.triangle")
      add(menu, "Try Again", #selector(retryDaemon), symbol: "arrow.clockwise")
    }
    if !auditNotices.isEmpty {
      add(
        menu, "\(Self.auditTitle)…", #selector(showAuditNotices),
        symbol: "exclamationmark.triangle.fill")
    }
    if policyChange.isInMenu {
      policyItem = add(
        menu, "\(PolicyChangeNotice.title)…", #selector(openPolicies),
        symbol: "slider.horizontal.3")
      // The policies can have been set again from the command line.
      checkPolicies()
    }
    menu.addItem(.separator())
    add(menu, "Open Credential Manager", #selector(openManager), key: "o", symbol: "macwindow")
    add(menu, "Connect Agents", #selector(openAgentConnection), symbol: "link")
    if Bundle.main.bundleIdentifier == "com.secretbroker.app", connected {
      add(menu, "Copy CLI Path", #selector(copyCLIPath), key: "", symbol: "doc.on.doc")
      add(menu, "Copy MCP Server Path", #selector(copyMCPPath), key: "", symbol: "doc.on.doc")
    }
    menu.addItem(.separator())
    add(
      menu, grantCount == 0 ? "No Active Grants" : "Active Grants (\(grantCount))…",
      #selector(openActiveGrants), symbol: "checkmark.shield")
    if let endedTask {
      let item = menu.addItem(withTitle: endedTask, action: nil, keyEquivalent: "")
      item.toolTip = endedTask
    }
    add(menu, "History…", #selector(openHistory), symbol: "clock")
    menu.addItem(.separator())
    if panicInProgress {
      menu.addItem(withTitle: "Revoking all grants…", action: nil, keyEquivalent: "")
    } else {
      add(menu, "Revoke All Grants", #selector(runPanic), symbol: "exclamationmark.octagon")
      if let lastPanicResult {
        let item = menu.addItem(withTitle: lastPanicResult.status, action: nil, keyEquivalent: "")
        let details = NSMenu()
        for line in lastPanicResult.detail.split(whereSeparator: \.isNewline) {
          details.addItem(withTitle: String(line), action: nil, keyEquivalent: "")
        }
        item.submenu = details
      }
    }
    if let lastApprovalNotice {
      menu.addItem(withTitle: lastApprovalNotice, action: nil, keyEquivalent: "")
    }
    add(menu, "Quit SecretBroker", #selector(quit), key: "q", symbol: "power")
  }

  @discardableResult
  private func add(
    _ menu: NSMenu, _ title: String, _ sel: Selector, key: String = "", symbol: String? = nil
  ) -> NSMenuItem {
    let it = menu.addItem(withTitle: title, action: sel, keyEquivalent: key)
    it.target = self
    if let symbol { it.image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil) }
    return it
  }

  private static let auditTitle = "Audit Log Needs Attention"

  private func updateStatusIcon() {
    guard let button = statusItem?.button else { return }
    let warning = !auditNotices.isEmpty
    var description = warning ? "SecretBroker: \(Self.auditTitle)" : "SecretBroker"
    if iconGrantCount > 0 { description += ", active grants: \(iconGrantCount)" }
    button.toolTip = warning || iconGrantCount > 0 ? description : nil
    button.title = iconGrantCount > 0 ? "\(iconGrantCount)" : ""
    button.imagePosition = iconGrantCount > 0 ? .imageLeading : .imageOnly
    let symbol = warning ? "exclamationmark.triangle.fill" : "key.fill"
    if let icon = NSImage(systemSymbolName: symbol, accessibilityDescription: description) {
      icon.isTemplate = true
      button.image = icon
    } else {
      button.title = "🔑" + button.title
    }
  }

  @objc private func showAuditNotices() {
    UI.info("\(Self.auditTitle)\n\n" + auditNotices.joined(separator: "\n\n"))
  }

  @objc private func openManager() {
    let manager = manager ?? ManagerWindowController(client: client, daemon: daemon)
    self.manager = manager
    manager.show()
  }

  /// Reads the policies again, and removes the menu item if none needs it.
  private func checkPolicies(announce: Bool = false) {
    DispatchQueue.global().async { [client] in
      guard let policies = client.oneShot(RPCRequest(op: "policy_list"))?.policies else { return }
      DispatchQueue.main.async { [weak self] in
        guard let self else { return }
        self.policyChange.update(policies)
        if !self.policyChange.isInMenu, let item = self.policyItem {
          item.menu?.removeItem(item)
        }
        guard announce else { return }
        self.policyChange.announce { notice in
          NSLog("%@", notice)
          // As for audit notices, use a window if the menu bar icon is hidden.
          if let button = self.statusItem.button, !self.canAnchorFeedback(to: button) {
            self.openPolicies()
            return true
          }
          return self.showFeedback(PolicyChangeNotice.title, detail: notice)
        }
      }
    }
  }

  @objc private func openPolicies() {
    openManager()
    manager?.openPolicies()
  }

  private func updateGrants(_ change: GrantsChanged) {
    endedTask = change.endedTask.map { shortenedText(sanitizedDisplay($0), bytes: 160) }
    grantCount = change.count
    if change.count < iconGrantCount { iconGrantCount = change.count }
    DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in
      guard let self else { return }
      self.iconGrantCount = self.grantCount
    }
    grantExpiryTimer?.invalidate()
    grantExpiryTimer = nil
    if let expiry = change.nextExpiry {
      // Wire dates have whole seconds, so wait until the grant has ended.
      let timer = Timer(fire: expiry.addingTimeInterval(1), interval: 0, repeats: false) {
        [weak self] _ in self?.refreshGrantCount()
      }
      RunLoop.main.add(timer, forMode: .common)
      grantExpiryTimer = timer
    }
    activity.grantsChanged()
  }

  /// The daemon answers any request by announcing a changed count, in order
  /// with its other announcements, so the response itself is not needed.
  private func refreshGrantCount() {
    DispatchQueue.global().async { [client] in _ = client.oneShot(RPCRequest(op: "list_grants")) }
  }

  @objc private func openActiveGrants() { activity.show(.active) }

  @objc private func openHistory() { activity.show(.history) }

  @objc private func retryDaemon() {
    // Asked for by the user, so report the outcome again even if it is the same.
    problemShown = false
    daemon.retry()
  }

  @objc private func openAgentConnection() { agentConnection.show() }

  @objc private func copyCLIPath() {
    copyPath(Contract.installedCLIPath)
  }

  @objc private func copyMCPPath() {
    copyPath("\(Contract.supportDir)/bin/secretbroker-mcp")
  }

  private func copyPath(_ path: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(path, forType: .string)
  }

  @objc private func runPanic() {
    guard !panicInProgress else { return }
    panicInProgress = true
    DispatchQueue.main.async { [weak self] in
      self?.showFeedback("Revoking all grants…", detail: "Waiting for the daemon to confirm.")
    }
    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
      guard let self else { return }
      let response = self.client.oneShot(RPCRequest(op: "panic"))
      DispatchQueue.main.async { [weak self] in self?.showPanicResult(response) }
    }
  }

  private func showPanicResult(_ response: RPCResponse?) {
    panicInProgress = false
    guard let response, response.ok else {
      let detail = response?.error?.message ?? "The daemon did not confirm revocation."
      lastPanicResult = ("Last revocation failed", detail)
      showFeedback("Revocation failed", detail: detail)
      return
    }
    let detail: String
    if let result = response.panic {
      detail = """
        Grants revoked: \(result.revokedGrants) (proxy: \(result.revokedProxyGrants))
        Acquisitions cancelled: \(result.cancelledAcquisitions)
        Cached External Secrets cleared: \(result.clearedExternalSecrets)
        """
    } else {
      detail = response.message ?? "The daemon confirmed revocation."
    }
    lastPanicResult = ("Last revocation succeeded", detail)
    showFeedback("Revocation complete", detail: detail)
  }

  /// Returns whether the message is on screen.
  @discardableResult
  private func showFeedback(_ title: String, detail: String) -> Bool {
    guard let button = statusItem.button, canAnchorFeedback(to: button) else {
      feedbackPopover.close()
      return manager?.showFeedback(title, detail: detail) ?? false
    }
    let heading = UI.label(title, size: 14, weight: .semibold)
    let message = UI.label(detail, size: 12, color: .secondaryLabelColor)
    message.preferredMaxLayoutWidth = 280
    let content = UI.verticalStack([heading, message], spacing: 6)
    content.edgeInsets = NSEdgeInsets(top: 12, left: 14, bottom: 12, right: 14)
    let controller = NSViewController()
    controller.view = content
    feedbackPopover.contentViewController = controller
    feedbackPopover.contentSize = content.fittingSize
    feedbackPopover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
    return feedbackPopover.isShown
  }

  private func canAnchorFeedback(to button: NSStatusBarButton) -> Bool {
    guard statusItem.isVisible, !button.isHiddenOrHasHiddenAncestor,
      let window = button.window, window.isVisible
    else { return false }
    let anchor = window.convertToScreen(button.convert(button.bounds, to: nil))
    guard let screen = NSScreen.screens.first(where: { $0.frame.contains(anchor) }) else {
      return false
    }
    return WindowPlacement.canAnchorMenuBarPopover(
      to: anchor, on: screen.frame,
      topLeft: screen.auxiliaryTopLeftArea, topRight: screen.auxiliaryTopRightArea)
  }

  @objc private func quit() { NSApp.terminate(nil) }
}
