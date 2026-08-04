import AppKit
import SecretBrokerCore

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
  private var statusItem: NSStatusItem!
  private let client = ApproverClient()
  private lazy var manager = ManagerWindowController(client: client)

  func applicationDidFinishLaunching(_ notification: Notification) {
    statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    if let icon = NSImage(systemSymbolName: "key.fill", accessibilityDescription: "SecretBroker") {
      icon.isTemplate = true
      statusItem.button?.image = icon
    } else {
      statusItem.button?.title = "🔑"
    }

    let menu = NSMenu()
    menu.delegate = self
    statusItem.menu = menu

    client.onRequest = { [weak self] req in self?.present(req) }
    client.start()
  }

  func menuNeedsUpdate(_ menu: NSMenu) {
    menu.removeAllItems()
    let connected = client.isConnected
    let header = menu.addItem(
      withTitle: connected ? "Daemon connected" : "Daemon unavailable",
      action: nil, keyEquivalent: "")
    header.isEnabled = false
    let dot = NSImage.SymbolConfiguration(pointSize: 9, weight: .bold)
      .applying(.init(paletteColors: [connected ? .systemGreen : .systemRed]))
    header.image = NSImage(systemSymbolName: "circle.fill", accessibilityDescription: nil)?
      .withSymbolConfiguration(dot)
    menu.addItem(.separator())
    add(menu, "Open Credential Manager", #selector(openManager), key: "o", symbol: "macwindow")
    menu.addItem(.separator())
    add(menu, "Revoke All Grants", #selector(runPanic), symbol: "exclamationmark.octagon")
    add(menu, "Quit SecretBroker", #selector(quit), key: "q", symbol: "power")
  }

  private func add(
    _ menu: NSMenu, _ title: String, _ sel: Selector, key: String = "", symbol: String? = nil
  ) {
    let it = menu.addItem(withTitle: title, action: sel, keyEquivalent: key)
    it.target = self
    if let symbol { it.image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil) }
  }

  @objc private func openManager() { manager.show() }
  @objc private func runPanic() { _ = client.oneShot(RPCRequest(op: "panic")) }
  @objc private func quit() { NSApp.terminate(nil) }

  // MARK: - approval panel (contract §4.2)

  private func present(_ req: ApprovalRequest) {
    NSApp.activate(ignoringOtherApps: true)
    let scope = sanitizedDisplay(req.scope)
    let clientIdentity = sanitizedDisplay(req.clientIdentity ?? "Unverified caller")
    let clientLabel = sanitizedDisplay(req.clientLabel ?? "none")
    // The daemon builds this multiline text from fields it has already
    // sanitized. Preserve its deliberate line breaks.
    let summary = req.summary

    // Import (provisioning) request: yes/no + Touch ID, showing exactly which cookies.
    if req.kind == "import" {
      let a = NSAlert()
      a.icon = NSImage(systemSymbolName: "person.badge.key.fill", accessibilityDescription: nil)
      a.messageText = "Login Session Import Request"
      a.informativeText =
        "Verified caller: \(clientIdentity)\nSelf-reported label: \(clientLabel)\n"
        + (summary ?? "Requests the \(scope) login session.")
      a.addButton(withTitle: "Import")
      a.addButton(withTitle: "Deny")
      if a.runModal() == .alertFirstButtonReturn {
        UI.authenticate(reason: "Import the \(scope) login session") { [weak self] ok in
          self?.client.sendDecision(ApprovalDecision(id: req.id, approved: ok))
        }
      } else {
        client.sendDecision(ApprovalDecision(id: req.id, approved: false))
      }
      return
    }

    let alert = NSAlert()
    alert.icon = NSImage(
      systemSymbolName: req.sensitive ? "lock.shield.fill" : "lock.shield",
      accessibilityDescription: nil)
    alert.messageText = "Access request for \(scope)"
    var text =
      "Verified caller: \(clientIdentity)\n"
      + "Self-reported label: \(clientLabel)\n"
      + "Credential: \(sanitizedDisplay(req.credentialName))"
      + " · Mode: \(sanitizedDisplay(req.mode))"
    if let summary, !summary.isEmpty {
      text += "\n\(summary)"
    }
    if req.sensitive {
      text += "\n⚠️ Sensitive credential — approve only if you initiated this request."
    }
    alert.informativeText = text
    alert.addButton(withTitle: "Approve Once")
    alert.addButton(withTitle: "Approve for \(max(1, req.defaultWindowSecs / 60)) Minutes")
    alert.addButton(withTitle: "Approve for Session")
    alert.addButton(withTitle: "Deny")

    let grantScope: String
    switch alert.runModal() {
    case .alertFirstButtonReturn: grantScope = "once"
    case .alertSecondButtonReturn: grantScope = "window"
    case .alertThirdButtonReturn: grantScope = "session"
    default:
      client.sendDecision(ApprovalDecision(id: req.id, approved: false))
      return
    }
    UI.authenticate(reason: "Approve access to \(scope)") { [weak self] ok in
      self?.client.sendDecision(
        ok
          ? ApprovalDecision(
            id: req.id, approved: true, grantScope: grantScope,
            windowSecs: grantScope == "window" ? req.defaultWindowSecs : nil)
          : ApprovalDecision(id: req.id, approved: false))
    }
  }
}
