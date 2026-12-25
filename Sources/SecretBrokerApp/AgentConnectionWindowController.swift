import AppKit
import SecretBrokerCore

/// What the window says about one agent. "Ready" needs both a correct entry and
/// a completed handshake, never the entry alone.
struct AgentSummary {
  enum Level { case ready, attention, neutral }

  let level: Level
  let title: String
  let details: [String]
  /// Title of the button that changes the agent's setup, when that is possible.
  var action: String?
  var offersCopy = false

  init(_ status: AgentStatus, server: MCPServerCheck) {
    let agent = status.agent.name
    let path = status.configurationPath
    // Never register a program that was just seen failing.
    var serverWorks = true
    if case .failed = server { serverWorks = false }

    switch status.state {
    case .registered:
      switch server {
      case .ready(let toolCount):
        level = .ready
        title = "Ready"
        details =
          [
            "Checked just now: the entry in \(path) is correct, and the MCP program started, "
              + "listed \(toolCount) tools, and reached SecretBroker.",
            "Start a new \(agent) session to use it. Sessions that are already open were not "
              + "checked and may not see the change.",
          ] + status.notes
      case .serviceUnavailable:
        level = .attention
        title = "Registered, but SecretBroker did not answer"
        details = [
          "The MCP program started but could not reach the SecretBroker service. "
            + "Quit and reopen SecretBroker, then check again."
        ]
      case .failed(let failure):
        level = .attention
        title = "Registered, but the MCP program is not working"
        details = [Self.explanation(failure)]
      }
    case .notConnected:
      level = .neutral
      title = "Not connected"
      details = serverWorks ? ["There is no SecretBroker entry in \(path)."] : []
      action = serverWorks ? "Connect…" : nil
    case .needsRepair:
      level = .attention
      title = "Needs repair"
      details = status.problems + status.notes
      let canRun = serverWorks && status.executable != nil
      action = canRun ? "Repair…" : nil
      offersCopy = serverWorks && !canRun
    case .commandNotFound:
      level = .neutral
      title = "Command not found"
      details = [
        "SecretBroker could not find the \(status.agent.command) command. If you use \(agent), "
          + "copy the command below and run it in Terminal, then check again."
      ]
      offersCopy = serverWorks
    case .unreadable:
      level = .attention
      title = "Settings could not be read"
      details = [
        "SecretBroker could not read the \(agent) settings in \(path). Nothing was changed. "
          + "Make sure \(agent) itself starts without errors, then check again."
      ]
    }
  }

  static func explanation(_ failure: MCPServerCheck.Failure) -> String {
    switch failure {
    case .missing:
      return "The SecretBroker MCP program is not installed. Quit and reopen SecretBroker."
    case .couldNotStart: return "The SecretBroker MCP program could not start."
    case .timedOut: return "The SecretBroker MCP program did not answer in time."
    case .unexpectedReply:
      return "The SecretBroker MCP program did not complete the handshake. "
        + "Quit and reopen SecretBroker, then check again."
    }
  }
}

/// Shows whether Claude Code and Codex can use SecretBroker, and sets them up
/// through their own commands after the user confirms the exact change.
final class AgentConnectionWindowController: NSObject {
  private static let width: CGFloat = 560

  private let connector = AgentConnector()
  private let window: NSWindow
  private let content = NSStackView()
  private var hasPresented = false
  private var isBusy = false

  override init() {
    window = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: Self.width, height: 1),
      styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
    super.init()
    window.title = "Connect Agents"
    window.isReleasedWhenClosed = false
    content.orientation = .vertical
    content.alignment = .leading
    content.spacing = 14
    content.edgeInsets = NSEdgeInsets(top: 20, left: 24, bottom: 20, right: 24)
    window.contentView = content
    content.widthAnchor.constraint(equalToConstant: Self.width).isActive = true
  }

  /// Opens the window once for a user whose agents are not connected yet.
  func introduceIfNeeded() {
    let marker = "\(Contract.supportDir)/agent-setup-shown"
    guard connector.isServerInstalled, !FileManager.default.fileExists(atPath: marker) else {
      return
    }
    let connector = connector
    Task { @MainActor in
      let connected = await Self.background {
        Agent.allCases.contains { connector.inspect($0).state == .registered }
      }
      FileManager.default.createFile(
        atPath: marker, contents: nil, attributes: [.posixPermissions: 0o600])
      if !connected { show(isIntroduction: true) }
    }
  }

  func show(isIntroduction: Bool = false) {
    if !isBusy { check(isIntroduction: isIntroduction) }
    if !hasPresented {
      window.center()
      hasPresented = true
    }
    NSApp.activate(ignoringOtherApps: true)
    window.makeKeyAndOrderFront(nil)
  }

  private func check(isIntroduction: Bool = false) {
    isBusy = true
    render([UI.label("Checking Claude Code and Codex…", color: .secondaryLabelColor)])
    let connector = connector
    Task { @MainActor in
      let (server, statuses) = await Self.background {
        (connector.checkServer(), Agent.allCases.map(connector.inspect))
      }
      isBusy = false
      showResults(statuses, server: server, isIntroduction: isIntroduction)
    }
  }

  private func showResults(
    _ statuses: [AgentStatus], server: MCPServerCheck, isIntroduction: Bool
  ) {
    var views: [NSView] = []
    if case .failed(let failure) = server {
      views.append(UI.label(AgentSummary.explanation(failure), color: .systemRed))
    }
    views += statuses.map { card($0, summary: AgentSummary($0, server: server)) }
    let again = ActionButton("Check Again") { [weak self] in self?.check() }
    let close = ActionButton(isIntroduction ? "Skip for Now" : "Done") { [weak self] in
      self?.window.close()
    }
    close.keyEquivalent = "\u{1b}"
    let spacer = NSView()
    spacer.setContentHuggingPriority(.init(1), for: .horizontal)
    views.append(fullWidth(NSStackView(views: [again, spacer, close])))
    render(views)
  }

  private func render(_ views: [NSView]) {
    let heading = UI.label("Connect your AI agent", size: 18, weight: .semibold)
    let introduction = UI.label(
      "Agents use SecretBroker through an MCP entry in their own settings. "
        + "You see and confirm every change first. You can return here from the menu bar.",
      color: .secondaryLabelColor)
    for view in content.arrangedSubviews { view.removeFromSuperview() }
    for view in [heading, introduction] + views {
      content.addArrangedSubview(view)
      (view as? NSTextField)?.preferredMaxLayoutWidth = Self.width - 48
    }
    // Keep the title bar in place while the content changes height.
    let top = window.frame.maxY
    window.setContentSize(content.fittingSize)
    if hasPresented {
      window.setFrameTopLeftPoint(NSPoint(x: window.frame.minX, y: top))
    }
  }

  private func fullWidth(_ view: NSView) -> NSView {
    view.widthAnchor.constraint(equalToConstant: Self.width - 48).isActive = true
    return view
  }

  private func card(_ status: AgentStatus, summary: AgentSummary) -> NSView {
    let (symbol, color): (String, NSColor)
    switch summary.level {
    case .ready: (symbol, color) = ("checkmark.circle.fill", .systemGreen)
    case .attention: (symbol, color) = ("exclamationmark.triangle.fill", .systemOrange)
    case .neutral: (symbol, color) = ("circle.dashed", .secondaryLabelColor)
    }
    var lines: [NSView] = [
      UI.label(status.agent.name, size: 14, weight: .semibold),
      UI.label(summary.title, weight: .medium),
    ]
    lines += summary.details.map { UI.label($0, size: 12, color: .secondaryLabelColor) }
    if summary.offersCopy {
      lines.append(commandText(status.commandLines))
      lines.append(
        ActionButton(status.steps.count == 1 ? "Copy Command" : "Copy Commands") {
          NSPasteboard.general.clearContents()
          NSPasteboard.general.setString(
            status.commandLines.joined(separator: "\n"), forType: .string)
        })
    }
    if let action = summary.action {
      let button = ActionButton(action) { [weak self] in self?.confirm(status) }
      button.setAccessibilityLabel("\(action) \(status.agent.name)")
      lines.append(button)
    }
    let text = UI.verticalStack(lines, spacing: 6)
    for case let label as NSTextField in lines {
      label.preferredMaxLayoutWidth = Self.width - 48 - 64
    }
    let icon = UI.symbol(symbol, size: 18, color: color)
    icon.widthAnchor.constraint(equalToConstant: 22).isActive = true
    let row = NSStackView(views: [icon, text])
    row.alignment = .top
    row.spacing = 12
    let box = UI.surface()
    row.translatesAutoresizingMaskIntoConstraints = false
    box.contentView?.addSubview(row)
    NSLayoutConstraint.activate([
      row.topAnchor.constraint(equalTo: box.topAnchor, constant: 14),
      row.bottomAnchor.constraint(equalTo: box.bottomAnchor, constant: -14),
      text.bottomAnchor.constraint(equalTo: row.bottomAnchor),
      row.leadingAnchor.constraint(equalTo: box.leadingAnchor, constant: 14),
      row.trailingAnchor.constraint(lessThanOrEqualTo: box.trailingAnchor, constant: -14),
    ])
    return fullWidth(box)
  }

  private func commandText(_ lines: [String]) -> NSTextField {
    let label = UI.label(lines.joined(separator: "\n\n"))
    label.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
    label.isSelectable = true
    return label
  }

  private func confirm(_ status: AgentStatus) {
    guard !isBusy else { return }
    let path = status.configurationPath
    let single = status.steps.count == 1
    let alert = NSAlert()
    alert.messageText = "Change \(status.agent.name) settings?"
    let introduction =
      "SecretBroker will run \(single ? "this command, which changes" : "these commands, which change") "
      + "\(path):"
    alert.informativeText = (status.notes + [introduction]).joined(separator: "\n\n")
    let commands = commandText(status.commandLines)
    commands.preferredMaxLayoutWidth = 400
    commands.frame = NSRect(
      origin: .zero, size: NSSize(width: 400, height: commands.intrinsicContentSize.height))
    alert.accessoryView = commands
    alert.addButton(withTitle: single ? "Run Command" : "Run Commands")
    alert.addButton(withTitle: "Cancel")
    Task { @MainActor in
      guard await UI.sheet(alert, on: window) == .alertFirstButtonReturn, !isBusy else { return }
      isBusy = true
      render([UI.label("Updating \(status.agent.name)…", color: .secondaryLabelColor)])
      let connector = connector
      let failure = await Self.background { () -> String? in
        do {
          try connector.apply(status)
          return nil
        } catch {
          return (error as? SBError)?.message ?? error.localizedDescription
        }
      }
      check()
      if let failure { await UI.info("Setup did not finish. \(failure)", on: window) }
    }
  }

  private static func background<Value: Sendable>(
    _ work: @escaping @Sendable () -> Value
  ) async -> Value {
    await withCheckedContinuation { continuation in
      DispatchQueue.global(qos: .userInitiated).async { continuation.resume(returning: work()) }
    }
  }
}

private final class ActionButton: NSButton {
  private let handler: () -> Void

  init(_ title: String, handler: @escaping () -> Void) {
    self.handler = handler
    super.init(frame: .zero)
    self.title = title
    bezelStyle = .rounded
    target = self
    action = #selector(run)
  }

  @available(*, unavailable)
  required init?(coder: NSCoder) { nil }

  @objc private func run() { handler() }
}
