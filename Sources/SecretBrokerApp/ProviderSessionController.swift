import AppKit
import SecretBrokerCore

/// Launches the signed CLI helper in Terminal and presents non-secret progress
/// for an on-demand credential acquisition.
final class ProviderSessionController {
  private let client: ApproverClient
  private var sessions: [String: ProviderSessionWindow] = [:]

  init(client: ApproverClient) { self.client = client }

  func launch(_ request: ProviderLaunchRequest) {
    guard sessions[request.acquisitionID] == nil else { return }
    do {
      let launcher = try makeLauncher(request)
      let window = ProviderSessionWindow(
        request: request, client: client,
        onFinish: { [weak self] id in self?.sessions[id] = nil })
      sessions[request.acquisitionID] = window
      window.show()
      try openInTerminal(launcher, request: request)
      window.beginPolling()
    } catch {
      cancel(request.acquisitionID, message: "Terminal launch failed")
      UI.info("Could not open the credential provider in Terminal: \(error.localizedDescription)")
    }
  }

  private func makeLauncher(_ request: ProviderLaunchRequest) throws -> URL {
    guard
      request.acquisitionID.hasPrefix("aq_")
        || request.acquisitionID.hasPrefix("xl_"),
      request.acquisitionID.dropFirst(3).allSatisfy({ $0.isHexDigit })
    else { throw SBError(.invalidArgs, "invalid acquisition id") }
    let cli = Contract.installedCLIPath
    guard FileManager.default.isExecutableFile(atPath: cli) else {
      throw SBError(
        .daemonUnavailable,
        "the installed SecretBroker CLI was not found at \(cli)")
    }
    let directory = "\(Contract.materialDir)/\(request.acquisitionID)"
    try FileManager.default.createDirectory(
      atPath: directory, withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
    try FileManager.default.setAttributes(
      [.posixPermissions: 0o700], ofItemAtPath: directory)
    let path = "\(directory)/continue.command"
    let script = """
      #!/bin/zsh
      /usr/bin/env SECRETBROKER_HOME=\(quoted(Contract.supportDir)) SECRETBROKER_SOCK=\(quoted(Contract.socketPath)) \
        \(quoted(cli)) provider-session --id \(quoted(request.acquisitionID)) --challenge \(quoted(request.challenge))
      status=$?
      /bin/rm -f -- "$0"
      exit $status
      """
    try script.write(toFile: path, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: path)
    return URL(fileURLWithPath: path)
  }

  private func openInTerminal(_ launcher: URL, request: ProviderLaunchRequest) throws {
    let candidates = [
      "/System/Applications/Utilities/Terminal.app",
      "/Applications/Utilities/Terminal.app",
    ]
    guard let terminal = candidates.first(where: FileManager.default.fileExists(atPath:)) else {
      throw SBError(.daemonUnavailable, "Terminal.app is unavailable")
    }
    let configuration = NSWorkspace.OpenConfiguration()
    configuration.activates = true
    NSWorkspace.shared.open(
      [launcher], withApplicationAt: URL(fileURLWithPath: terminal),
      configuration: configuration
    ) { [weak self] _, error in
      guard let self, let error else { return }
      self.cancel(request.acquisitionID, message: "Terminal launch failed")
      DispatchQueue.main.async {
        UI.info("Could not open Terminal: \(error.localizedDescription)")
      }
    }
  }

  private func cancel(_ id: String, message: String) {
    DispatchQueue.global().async { [client] in
      var request = RPCRequest(op: "acquisition_cancel")
      request.acquisitionID = id
      request.acquisitionMessage = message
      _ = client.oneShot(request)
    }
  }

  private func quoted(_ value: String) -> String {
    "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
  }
}

private final class ProviderSessionWindow: NSObject, NSWindowDelegate {
  private let request: ProviderLaunchRequest
  private let client: ApproverClient
  private let onFinish: (String) -> Void
  private let window: NSWindow
  private let status = NSTextField(labelWithString: "Waiting for Terminal…")
  private let progress = NSProgressIndicator()
  private let cancelButton = NSButton(title: "Cancel", target: nil, action: nil)
  private var polling = false

  init(
    request: ProviderLaunchRequest, client: ApproverClient,
    onFinish: @escaping (String) -> Void
  ) {
    self.request = request
    self.client = client
    self.onFinish = onFinish
    self.window = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 460, height: 190),
      styleMask: [.titled, .closable], backing: .buffered, defer: false)
    super.init()
    window.delegate = self
    build()
  }

  func show() {
    NSApp.activate(ignoringOtherApps: true)
    window.center()
    window.makeKeyAndOrderFront(nil)
  }

  func beginPolling() {
    polling = true
    poll()
  }

  private func build() {
    let isExternal = request.sessionKind == .external
    window.title = isExternal ? "External Secret" : "Credential Provider"
    window.isReleasedWhenClosed = false
    let title = NSTextField(
      labelWithString:
        isExternal
        ? "Authenticate “\(sanitizedDisplay(request.credentialName))” in Terminal"
        : "Continue “\(sanitizedDisplay(request.credentialName))” in Terminal")
    title.font = .systemFont(ofSize: 15, weight: .semibold)
    title.lineBreakMode = .byTruncatingTail
    let detail = NSTextField(
      wrappingLabelWithString:
        isExternal
        ? "SecretBroker opened the approved external loader in Terminal. "
          + "After authentication, the daemon will retry the non-interactive load."
        : "SecretBroker opened the approved login commands in Terminal. "
          + "The final credential will be captured privately and will not appear here.")
    detail.textColor = .secondaryLabelColor
    progress.style = .spinning
    progress.startAnimation(nil)
    cancelButton.target = self
    cancelButton.action = #selector(cancel)
    let statusRow = NSStackView(views: [progress, status, NSView(), cancelButton])
    statusRow.orientation = .horizontal
    statusRow.spacing = 10
    let stack = NSStackView(views: [title, detail, statusRow])
    stack.orientation = .vertical
    stack.alignment = .leading
    stack.spacing = 14
    stack.translatesAutoresizingMaskIntoConstraints = false
    window.contentView?.addSubview(stack)
    NSLayoutConstraint.activate([
      stack.leadingAnchor.constraint(equalTo: window.contentView!.leadingAnchor, constant: 24),
      stack.trailingAnchor.constraint(equalTo: window.contentView!.trailingAnchor, constant: -24),
      stack.topAnchor.constraint(equalTo: window.contentView!.topAnchor, constant: 24),
      stack.bottomAnchor.constraint(
        lessThanOrEqualTo: window.contentView!.bottomAnchor, constant: -20),
      detail.widthAnchor.constraint(equalTo: stack.widthAnchor),
    ])
  }

  @objc private func cancel() {
    cancelButton.isEnabled = false
    status.stringValue = "Cancelling…"
    DispatchQueue.global().async { [weak self] in
      guard let self else { return }
      var cancel = RPCRequest(op: "acquisition_cancel")
      cancel.acquisitionID = self.request.acquisitionID
      cancel.acquisitionMessage = "Cancelled by user"
      _ = self.client.oneShot(cancel)
    }
  }

  func windowWillClose(_ notification: Notification) {
    guard polling else { return }
    polling = false
    DispatchQueue.global().async { [client, request] in
      var cancel = RPCRequest(op: "acquisition_cancel")
      cancel.acquisitionID = request.acquisitionID
      cancel.acquisitionMessage = "Cancelled when the provider window closed"
      _ = client.oneShot(cancel)
    }
    onFinish(request.acquisitionID)
  }

  private func poll() {
    guard polling else { return }
    DispatchQueue.global().async { [weak self] in
      guard let self else { return }
      var query = RPCRequest(op: "acquisition_status")
      query.acquisitionID = self.request.acquisitionID
      let response = self.client.oneShot(query)
      DispatchQueue.main.async { [weak self] in
        guard let self, self.polling else { return }
        if let info = response?.acquisition {
          self.update(info)
        } else if response?.error?.code == .scopeNotFound {
          self.finish(message: "Session completed", success: true)
        } else {
          self.status.stringValue = "Waiting for daemon…"
        }
        if self.polling {
          DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in self?.poll() }
        }
      }
    }
  }

  private func update(_ info: AcquisitionInfo) {
    status.stringValue = info.message ?? info.state.rawValue
    switch info.state {
    case .ready: finish(message: "Credential ready", success: true)
    case .failed, .cancelled, .timedOut:
      finish(message: info.message ?? "Credential acquisition failed", success: false)
    default: break
    }
  }

  private func finish(message: String, success: Bool) {
    polling = false
    status.stringValue = message
    progress.stopAnimation(nil)
    progress.isHidden = true
    cancelButton.isHidden = true
    if !success { NSSound.beep() }
    DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in
      guard let self else { return }
      self.window.orderOut(nil)
      self.onFinish(self.request.acquisitionID)
    }
  }
}
