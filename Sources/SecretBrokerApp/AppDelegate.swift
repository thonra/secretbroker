import AppKit
import SecretBrokerCore

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
  private struct ProvisioningApprovalDescriptor {
    let title: String
    let approveTitle: String
    let authenticationReason: String
    let fallbackSummary: String
    let executesCode: Bool
  }

  private var statusItem: NSStatusItem!
  private let daemon = DaemonController()
  private let client = ApproverClient()
  private lazy var manager = ManagerWindowController(client: client)
  private lazy var providerSessions = ProviderSessionController(client: client)

  func applicationDidFinishLaunching(_ notification: Notification) {
    var daemonStarted = false
    do {
      try daemon.start()
      daemonStarted = true
    } catch {
      UI.info("Could not start the SecretBroker daemon: \(error.localizedDescription)")
    }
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
    client.onProviderLaunch = { [weak self] request in
      self?.providerSessions.launch(request)
    }
    if daemonStarted { client.start() }
  }

  func applicationWillTerminate(_ notification: Notification) {
    daemon.stop()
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

    if req.kind != "release" {
      guard let descriptor = provisioningDescriptor(for: req.kind, scope: scope) else {
        client.sendDecision(ApprovalDecision(id: req.id, approved: false))
        return
      }
      let a = NSAlert()
      a.icon = NSImage(
        systemSymbolName: descriptor.executesCode ? "terminal.fill" : "person.badge.key.fill",
        accessibilityDescription: nil)
      a.messageText = descriptor.title
      a.informativeText =
        "Verified caller: \(clientIdentity)\nSelf-reported label: \(clientLabel)\n"
        + (summary ?? descriptor.fallbackSummary)
      if descriptor.executesCode {
        a.informativeText +=
          "\n⚠️ This approved code runs as your macOS user and is not sandboxed."
      }
      a.addButton(withTitle: descriptor.approveTitle)
      a.addButton(withTitle: "Deny")
      if a.runModal() == .alertFirstButtonReturn {
        UI.authenticate(reason: descriptor.authenticationReason) { [weak self] ok in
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
    let reusable = req.allowedGrants.contains("window") || req.allowedGrants.contains("session")
    if reusable {
      alert.addButton(withTitle: "Approve for \(max(1, req.defaultWindowSecs / 60)) Minutes")
      alert.addButton(withTitle: "Approve for Session")
    }
    alert.addButton(withTitle: "Deny")

    let grantScope: String
    let response = alert.runModal()
    if response == .alertFirstButtonReturn {
      grantScope = "once"
    } else if reusable && response == .alertSecondButtonReturn {
      grantScope = "window"
    } else if reusable && response == .alertThirdButtonReturn {
      grantScope = "session"
    } else {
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

  private func provisioningDescriptor(
    for kind: String, scope: String
  ) -> ProvisioningApprovalDescriptor? {
    switch kind {
    case "import":
      return ProvisioningApprovalDescriptor(
        title: "Login Session Import Request", approveTitle: "Import",
        authenticationReason: "Import the \(scope) login session",
        fallbackSummary: "Requests the \(scope) login session.", executesCode: false)
    case "provider-add":
      return ProvisioningApprovalDescriptor(
        title: "Add Command Provider?", approveTitle: "Add Provider",
        authenticationReason: "Add the command provider for \(scope)",
        fallbackSummary: "Requests permission to register commands for \(scope).",
        executesCode: true)
    case "provider-test":
      return ProvisioningApprovalDescriptor(
        title: "Test Command Provider?", approveTitle: "Run Test",
        authenticationReason: "Test the unsaved command provider",
        fallbackSummary: "Requests permission to test commands for \(scope).",
        executesCode: true)
    case "external-add":
      return ProvisioningApprovalDescriptor(
        title: "Connect External Secret?", approveTitle: "Connect",
        authenticationReason: "Connect the external secret for \(scope)",
        fallbackSummary: "Requests permission to connect an external secret for \(scope).",
        executesCode: true)
    case "external-test":
      return ProvisioningApprovalDescriptor(
        title: "Test External Secret Loader?", approveTitle: "Run Test",
        authenticationReason: "Test the unsaved external secret loader",
        fallbackSummary: "Requests permission to test an external Loader for \(scope).",
        executesCode: true)
    case "external-refresh":
      return ProvisioningApprovalDescriptor(
        title: "Refresh External Secret?", approveTitle: "Refresh",
        authenticationReason: "Refresh the external secret for \(scope)",
        fallbackSummary: "Requests permission to refresh the external secret for \(scope).",
        executesCode: true)
    case "external-update":
      return ProvisioningApprovalDescriptor(
        title: "Update External Secret?", approveTitle: "Update",
        authenticationReason: "Update the external secret for \(scope)",
        fallbackSummary: "Requests permission to update the external secret for \(scope).",
        executesCode: true)
    case "external-loader-add":
      return ProvisioningApprovalDescriptor(
        title: "Add Reusable Loader?", approveTitle: "Add Loader",
        authenticationReason: "Add the reusable external Loader",
        fallbackSummary: "Requests permission to add a reusable External Loader.",
        executesCode: true)
    case "external-loader-update":
      return ProvisioningApprovalDescriptor(
        title: "Update Reusable Loader?", approveTitle: "Update Loader",
        authenticationReason: "Update the reusable external Loader",
        fallbackSummary: "Requests permission to update a reusable External Loader.",
        executesCode: true)
    default:
      return nil
    }
  }
}
