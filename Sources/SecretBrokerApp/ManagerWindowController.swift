import AppKit
import SecretBrokerCore

/// Credential list, selected metadata, and the existing broker management actions.
final class ManagerWindowController: NSObject, NSTableViewDataSource, NSTableViewDelegate,
  NSWindowDelegate
{
  private static let sidebarWidth: CGFloat = 226

  private let client: ApproverClient
  private let daemon: DaemonController
  private var window: NSWindow!
  private var table: NSTableView!
  private var statusLabel: NSTextField!
  private var sidebar: NSView!
  private var sidebarWidthConstraint: NSLayoutConstraint!
  private var workspace: NSView!
  private var workspaceContent: NSView?
  private var listLoaded = false
  private var rows: [CredentialMeta] = []
  private lazy var policyWindow = PolicyWindowController(client: client)
  private lazy var loaderWindow = ExternalLoaderManagerWindowController(
    client: client, onChange: { [weak self] in self?.reload() })

  init(client: ApproverClient, daemon: DaemonController) {
    self.client = client
    self.daemon = daemon
    super.init()
    buildWindow()
  }

  func show() {
    reload()
    NSApp.activate(ignoringOtherApps: true)
    window.makeKeyAndOrderFront(nil)
  }

  func serviceChanged() {
    if window.isVisible { reload() }
  }

  @discardableResult
  func showFeedback(_ title: String, detail: String) -> Bool {
    guard window.isVisible, !window.isMiniaturized else { return false }
    statusLabel.stringValue = "\(title) · \(detail.split(separator: "\n").first ?? "")"
    statusLabel.toolTip = detail
    statusLabel.textColor = .secondaryLabelColor
    return true
  }

  // MARK: - construction

  private func buildWindow() {
    window = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 850, height: 520),
      styleMask: [.titled, .closable, .miniaturizable, .resizable],
      backing: .buffered, defer: false)
    window.title = "SecretBroker Credentials"
    window.isReleasedWhenClosed = false
    window.delegate = self
    window.autorecalculatesKeyViewLoop = true
    window.contentMinSize = NSSize(width: 720, height: 370)
    window.center()

    let content = NSView()
    let tools = NSTitlebarAccessoryViewController()
    tools.layoutAttribute = .right
    tools.view = makeGlobalActions()
    tools.view.frame.size = tools.view.fittingSize
    window.addTitlebarAccessoryViewController(tools)
    sidebar = makeSidebar()
    sidebarWidthConstraint = sidebar.widthAnchor.constraint(equalToConstant: Self.sidebarWidth)
    workspace = NSView()
    statusLabel = NSTextField(labelWithString: "")
    statusLabel.lineBreakMode = .byTruncatingTail
    statusLabel.font = .systemFont(ofSize: 11)
    statusLabel.textColor = .secondaryLabelColor
    statusLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
    let statusDivider = NSBox()
    statusDivider.boxType = .separator
    for view in [sidebar!, workspace!, statusDivider, statusLabel!] {
      view.translatesAutoresizingMaskIntoConstraints = false
      content.addSubview(view)
    }
    NSLayoutConstraint.activate([
      sidebar.leadingAnchor.constraint(equalTo: content.leadingAnchor),
      sidebar.topAnchor.constraint(equalTo: content.topAnchor),
      sidebar.bottomAnchor.constraint(equalTo: statusDivider.topAnchor),
      sidebarWidthConstraint,
      workspace.leadingAnchor.constraint(equalTo: sidebar.trailingAnchor),
      workspace.trailingAnchor.constraint(equalTo: content.trailingAnchor),
      workspace.topAnchor.constraint(equalTo: sidebar.topAnchor),
      workspace.bottomAnchor.constraint(equalTo: sidebar.bottomAnchor),
      statusDivider.leadingAnchor.constraint(equalTo: content.leadingAnchor),
      statusDivider.trailingAnchor.constraint(equalTo: content.trailingAnchor),
      statusDivider.heightAnchor.constraint(equalToConstant: 1),
      statusDivider.bottomAnchor.constraint(equalTo: statusLabel.topAnchor, constant: -8),
      statusLabel.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 16),
      statusLabel.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -16),
      statusLabel.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -8),
    ])
    window.contentView = content
    window.initialFirstResponder = table
  }

  private func makeSidebar() -> NSView {
    let sidebar = NSView()

    let heading = UI.label("Credentials", size: 13, weight: .semibold, color: .secondaryLabelColor)
    let sidebarAdd = addButton()
    sidebarAdd.image = NSImage(systemSymbolName: "plus", accessibilityDescription: nil)
    sidebarAdd.imagePosition = .imageOnly
    sidebarAdd.isBordered = false
    sidebarAdd.contentTintColor = .secondaryLabelColor
    sidebarAdd.setAccessibilityLabel("Add Credential")

    table = NSTableView()
    table.headerView = nil
    table.style = .plain
    table.backgroundColor = .clear
    table.usesAlternatingRowBackgroundColors = false
    table.rowHeight = 50
    table.intercellSpacing = NSSize(width: 0, height: 4)
    table.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
    let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("credential"))
    column.resizingMask = .autoresizingMask
    table.addTableColumn(column)
    table.setAccessibilityLabel("Credentials")
    table.dataSource = self
    table.delegate = self
    table.target = self
    table.doubleAction = #selector(primaryAction)

    let scroll = NSScrollView()
    scroll.drawsBackground = false
    scroll.hasVerticalScroller = true
    scroll.autohidesScrollers = true
    scroll.documentView = table

    for view in [heading, sidebarAdd, scroll] {
      view.translatesAutoresizingMaskIntoConstraints = false
      sidebar.addSubview(view)
    }
    NSLayoutConstraint.activate([
      heading.topAnchor.constraint(equalTo: sidebar.topAnchor, constant: 17),
      heading.leadingAnchor.constraint(equalTo: sidebar.leadingAnchor, constant: 18),
      sidebarAdd.centerYAnchor.constraint(equalTo: heading.centerYAnchor),
      sidebarAdd.trailingAnchor.constraint(equalTo: sidebar.trailingAnchor, constant: -16),
      sidebarAdd.widthAnchor.constraint(equalToConstant: 28),
      sidebarAdd.heightAnchor.constraint(equalToConstant: 24),
      scroll.topAnchor.constraint(equalTo: heading.bottomAnchor, constant: 9),
      scroll.leadingAnchor.constraint(equalTo: sidebar.leadingAnchor),
      scroll.trailingAnchor.constraint(equalTo: sidebar.trailingAnchor),
      scroll.bottomAnchor.constraint(equalTo: sidebar.bottomAnchor),
    ])
    return sidebar
  }

  private func makeGlobalActions() -> NSStackView {
    let reload = globalAction("Reload", symbol: "arrow.clockwise", action: #selector(reloadList))
    let loaders = globalAction("Loaders", symbol: "terminal", action: #selector(openLoaders))
    let policies = globalAction(
      "Policies", symbol: "slider.horizontal.3", action: #selector(openPolicies))
    let stack = NSStackView(views: [reload, loaders, policies])
    stack.orientation = .horizontal
    stack.alignment = .centerY
    stack.spacing = 13
    stack.edgeInsets = NSEdgeInsets(top: 4, left: 8, bottom: 4, right: 14)
    return stack
  }

  private func globalAction(_ title: String, symbol: String, action: Selector) -> NSButton {
    let button = detailAction(title, action)
    button.image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil)
    button.imagePosition = .imageLeading
    button.isBordered = false
    button.contentTintColor = .secondaryLabelColor
    button.font = .systemFont(ofSize: 12, weight: .medium)
    button.toolTip = title
    return button
  }

  // MARK: - data and selection

  private func reload() {
    statusLabel.toolTip = nil
    let previousID = selected?.id
    // Without its own daemon the app would only reach one that belongs to another.
    let response = daemon.state == .running ? client.oneShot(RPCRequest(op: "list")) : nil
    listLoaded = response?.ok == true && response?.credentials != nil
    rows = listLoaded ? (response?.credentials ?? []) : []
    table.reloadData()
    if rows.isEmpty {
      table.deselectAll(nil)
    } else {
      let index = rows.firstIndex(where: { $0.id == previousID }) ?? 0
      table.selectRowIndexes(IndexSet(integer: index), byExtendingSelection: false)
      table.scrollRowToVisible(index)
    }
    if listLoaded {
      statusLabel.stringValue =
        client.isConnected ? "Daemon connected" : "Approval connection unavailable"
      statusLabel.textColor = .secondaryLabelColor
    } else {
      let isStarting = daemon.state == .starting
      statusLabel.stringValue =
        isStarting ? "Starting SecretBroker…" : "SecretBroker is not available"
      statusLabel.textColor = isStarting ? .secondaryLabelColor : .systemRed
    }
    updateWorkspace()
  }

  private var selected: CredentialMeta? {
    let index = table.selectedRow
    return rows.indices.contains(index) ? rows[index] : nil
  }

  func numberOfRows(in tableView: NSTableView) -> Int { rows.count }

  func tableViewSelectionDidChange(_ notification: Notification) { updateWorkspace() }

  func tableView(_ tableView: NSTableView, viewFor column: NSTableColumn?, row: Int) -> NSView? {
    CredentialRowView(credential: rows[row])
  }

  func tableView(_ tableView: NSTableView, rowViewForRow row: Int) -> NSTableRowView? {
    CredentialSelectionRowView()
  }

  private func updateWorkspace() {
    let isEmpty = rows.isEmpty
    sidebar.isHidden = isEmpty
    sidebarWidthConstraint.constant = isEmpty ? 0 : Self.sidebarWidth
    let view: NSView
    if let credential = selected {
      let valueActions =
        canReveal(credential)
        ? [detailAction("Reveal", #selector(reveal)), detailAction("Copy", #selector(copyVal))]
        : []
      var sourceActions: [NSButton] = []
      if credential.externalSecret == true {
        sourceActions.append(detailAction("Refresh Secret…", #selector(refreshSecret)))
      }
      if credential.externalSecret == true || isStoredSecret(credential) {
        sourceActions.append(detailAction("Edit…", #selector(edit)))
      }
      let delete = detailAction("Delete Credential…", #selector(remove))
      delete.hasDestructiveAction = true
      delete.image = NSImage(systemSymbolName: "trash", accessibilityDescription: nil)
      delete.imagePosition = .imageLeading
      delete.isBordered = false
      delete.contentTintColor = .secondaryLabelColor
      delete.font = .systemFont(ofSize: 12)
      view = CredentialDetailView(
        credential: credential, valueActions: valueActions, sourceActions: sourceActions,
        delete: delete)
    } else if case .stopped(let problem) = daemon.state {
      view = DaemonProblemView(problem: problem) { [weak self] in self?.daemon.retry() }
    } else if daemon.state == .starting {
      view = emptyWorkspace(
        symbol: "hourglass", title: "Starting SecretBroker…",
        message: "This can take a few seconds after you quit and reopen the app.")
    } else if !listLoaded {
      view = emptyWorkspace(
        symbol: "exclamationmark.circle", title: "Credentials couldn’t be loaded",
        message: "The SecretBroker service did not answer. Try Again restarts it.",
        action: detailAction("Try Again", #selector(retryService)))
    } else if isEmpty {
      let add = addButton()
      add.bezelColor = .controlAccentColor
      view = emptyWorkspace(
        symbol: "key", title: "No credentials yet",
        message:
          "Add a local secret, connect an external secret, or configure an on-demand command.",
        action: add,
        help: detailAction("Browser Import Help…", #selector(showBrowserImportHelp)))
    } else {
      view = emptyWorkspace(
        symbol: "key", title: "Select a credential",
        message: "Choose a credential to see its scopes and available actions.")
    }

    workspaceContent?.removeFromSuperview()
    workspaceContent = view
    view.translatesAutoresizingMaskIntoConstraints = false
    workspace.addSubview(view)
    NSLayoutConstraint.activate([
      view.leadingAnchor.constraint(equalTo: workspace.leadingAnchor),
      view.trailingAnchor.constraint(equalTo: workspace.trailingAnchor),
      view.topAnchor.constraint(equalTo: workspace.topAnchor),
      view.bottomAnchor.constraint(equalTo: workspace.bottomAnchor),
    ])
  }

  private func detailAction(_ title: String, _ action: Selector) -> NSButton {
    let button = NSButton(title: title, target: self, action: action)
    button.bezelStyle = .rounded
    return button
  }

  private func addButton() -> NSButton {
    let button = detailAction("Add Credential…", #selector(add(_:)))
    button.keyEquivalent = "n"
    button.keyEquivalentModifierMask = .command
    button.toolTip = "Add Credential (⌘N)"
    return button
  }

  private func emptyWorkspace(
    symbol: String, title: String, message: String, action: NSButton? = nil, help: NSButton? = nil
  ) -> NSView {
    let heading = UI.label(title, size: 22, weight: .semibold)
    let hint = UI.label(message, color: .secondaryLabelColor)
    hint.alignment = .center
    hint.preferredMaxLayoutWidth = 290
    let stack = UI.verticalStack(
      [UI.symbol(symbol, size: 32, color: .secondaryLabelColor), heading, hint], spacing: 11)
    if let action {
      stack.addArrangedSubview(action)
      stack.setCustomSpacing(17, after: hint)
    }
    if let help {
      help.isBordered = false
      help.contentTintColor = .secondaryLabelColor
      stack.addArrangedSubview(help)
    }
    stack.alignment = .centerX
    let view = NSView()
    stack.translatesAutoresizingMaskIntoConstraints = false
    view.addSubview(stack)
    NSLayoutConstraint.activate([
      stack.centerXAnchor.constraint(equalTo: view.centerXAnchor),
      stack.centerYAnchor.constraint(equalTo: view.centerYAnchor),
    ])
    return view
  }

  // MARK: - actions

  @objc private func reloadList() { reload() }

  @objc private func retryService() {
    reload()
    // Restarting revokes grants, so do it only if the service still fails to answer.
    if !listLoaded { daemon.retry() }
  }

  @objc private func showBrowserImportHelp() {
    let alert = NSAlert()
    alert.messageText = "Import a Browser Session"
    alert.informativeText =
      "Run the command in Terminal with your site’s scope, browser, and profile. "
      + "A live import reads the profile’s current cookies on each request. "
      + "Add --snapshot to save a copy of the current cookies. "
      + "An MCP agent can request a live import with sb_request_scope."
    let example = UI.label(
      "secretbroker import --scope example.test --browser chrome --profile Default")
    example.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
    example.isSelectable = true
    example.preferredMaxLayoutWidth = 380
    example.frame.size = example.fittingSize
    alert.accessoryView = example
    alert.addButton(withTitle: "Done")
    alert.beginSheetModal(for: window)
  }

  @objc private func refreshSecret() {
    guard let credential = selected, credential.externalSecret == true else {
      NSSound.beep()
      return
    }
    var request = RPCRequest(op: "refresh_external")
    request.credentialSetID = credential.id
    statusLabel.stringValue = "Waiting for refresh approval…"
    DispatchQueue.global().async { [weak self] in
      guard let self else { return }
      do {
        let response = try BrokerRPCClient.sendResolvingAcquisition(
          request, clientLabel: "SecretBroker.app",
          capabilities: Contract.appCapabilities,
          progress: { [weak self] info in
            DispatchQueue.main.async {
              self?.statusLabel.stringValue = info.message ?? "Refreshing external secret…"
            }
          })
        DispatchQueue.main.async { [weak self] in
          self?.reload()
          if !response.ok {
            self?.notify("Refresh failed: \(response.error?.message ?? "unknown error")")
          }
        }
      } catch let error as SBError {
        DispatchQueue.main.async { [weak self] in
          self?.reload()
          self?.notify("Refresh failed: \(error.message)")
        }
      } catch {
        DispatchQueue.main.async { [weak self] in
          self?.reload()
          self?.notify("Refresh failed: the daemon became unavailable.")
        }
      }
    }
  }

  @objc func openPolicies() { policyWindow.show(from: window) }
  @objc private func openLoaders() { loaderWindow.show(from: window) }

  @objc private func primaryAction() {
    if selected?.externalSecret == true {
      edit()
    } else {
      reveal()
    }
  }

  private func isStoredSecret(_ credential: CredentialMeta) -> Bool {
    credential.type == .token && credential.externalSecret != true
      && credential.commandProvider != true
  }

  @objc private func edit() {
    if let credential = selected, isStoredSecret(credential) {
      Task { await editSecretValue(credential) }
      return
    }
    guard let credential = selected, credential.externalSecret == true else {
      NSSound.beep()
      return
    }
    statusLabel.stringValue = "Waiting for authentication…"
    DispatchQueue.global().async { [weak self] in
      guard let self else { return }
      var request = RPCRequest(op: "get_external")
      request.credentialSetID = credential.id
      let response = self.client.oneShot(request)
      Task { @MainActor [weak self] in
        guard let self else { return }
        guard response?.ok == true, let source = response?.externalSource,
          let recordRevision = response?.externalRecordRevision
        else {
          self.reload()
          self.notify("Could not load the external secret definition.")
          return
        }
        let configurationData = try? JSONSerialization.data(
          withJSONObject: source.configuration, options: [.prettyPrinted, .sortedKeys])
        let configuration = configurationData.flatMap { String(data: $0, encoding: .utf8) } ?? ""
        let initial = ExternalSecretFormResult(
          name: credential.name, scopes: credential.scopes,
          envNames: credential.injectEnv ?? [], header: credential.injectHeader ?? "",
          provider: source.provider, reference: source.reference,
          configurationJSON: configuration,
          loaderID: source.loader.loaderID,
          loaderRevision: source.loader.approvedRevision,
          parseMode: source.parseMode,
          parseCommand: source.parse.map(formatCommandLine) ?? "",
          loadOnStart: source.refresh.loadOnStart,
          loadOnDemand: source.refresh.loadOnDemand,
          refreshInterval: source.refresh.intervalSeconds.map { "\($0)s" } ?? "",
          maxStaleness:
            source.refresh.maxStalenessSeconds == 0
            ? "" : "\(source.refresh.maxStalenessSeconds)s")
        await self.addExternalSecret(
          initial: initial, updatingID: credential.id,
          expectedRevision: recordRevision)
      }
    }
  }

  @objc private func reveal() {
    guard let c = selected, canReveal(c) else {
      NSSound.beep()
      return
    }
    UI.authenticate(reason: "Reveal the value of “\(c.name)”", on: window) { [weak self] ok in
      guard let self, ok, let v = self.fetchReveal(c.id) else { return }
      Task { await UI.showValue(v, name: c.name, on: self.window) }
    }
  }

  @objc private func copyVal() {
    guard let c = selected, canReveal(c) else {
      NSSound.beep()
      return
    }
    UI.authenticate(reason: "Copy the value of “\(c.name)”", on: window) { [weak self] ok in
      guard let self, ok, let v = self.fetchReveal(c.id) else { return }
      UI.copyToPasteboard(v)
      self.statusLabel.stringValue = "Copied “\(c.name)” — the clipboard clears in 30 seconds"
      self.statusLabel.textColor = .secondaryLabelColor
    }
  }

  private func canReveal(_ credential: CredentialMeta) -> Bool {
    guard credential.commandProvider != true else { return false }
    guard credential.externalSecret == true else { return true }
    return credential.externalRuntime?.state == .ready
      || credential.externalRuntime?.state == .stale
  }

  @objc private func remove() {
    guard let c = selected else {
      NSSound.beep()
      return
    }
    Task { @MainActor in
      guard
        await UI.confirm(
          "Delete credential “\(c.name)”?",
          informative: "This permanently removes the credential from the vault.",
          destructive: "Delete", on: window
        )
      else { return }
      var req = RPCRequest(op: "rm")
      req.credentialSetID = c.id
      let resp = client.oneShot(req)
      reload()
      if resp?.ok != true {
        notify("Delete failed: \(resp?.error?.message ?? "daemon unavailable")")
      }
    }
  }

  @objc private func add(_ sender: NSButton) {
    let menu = NSMenu()
    let actions: [(String, Selector)] = [
      ("Enter a Secret", #selector(addLocalSecret)),
      ("Connect an External Secret", #selector(connectExternalSecret)),
      ("Configure On-Demand Commands", #selector(configureCommandProvider)),
    ]
    for (title, action) in actions {
      menu.addItem(withTitle: title, action: action, keyEquivalent: "").target = self
    }
    let bottom = sender.isFlipped ? sender.bounds.maxY : sender.bounds.minY
    menu.popUp(positioning: nil, at: NSPoint(x: sender.bounds.minX, y: bottom), in: sender)
  }

  @objc private func addLocalSecret() {
    Task { await addSecretValue() }
  }

  @objc private func connectExternalSecret() {
    Task { await addExternalSecret() }
  }

  @objc private func configureCommandProvider() {
    Task { await addCommandProvider() }
  }

  @MainActor
  private func addExternalSecret(
    initial: ExternalSecretFormResult? = nil, updatingID: String? = nil,
    expectedRevision: String? = nil, previousLoaders: [ExternalLoaderMeta] = []
  ) async {
    let loaders =
      client.oneShot(RPCRequest(op: "list_external_loaders"))?.externalLoaders ?? previousLoaders
    guard !loaders.isEmpty || initial != nil else {
      await UI.info("Create a reusable Loader first. The Loader Manager will open now.", on: window)
      if window.isVisible, !window.isMiniaturized { loaderWindow.show(from: window) }
      return
    }
    let action = await ExternalSecretForm.run(
      on: window, loaders: loaders, initial: initial, editing: updatingID != nil)
    let form: ExternalSecretFormResult
    let operation: String
    switch action {
    case .add(let value):
      form = value
      operation = updatingID == nil ? "add_external" : "update_external"
    case .test(let value):
      form = value
      operation = "test_external"
    case .cancel:
      return
    }
    let reopen: @MainActor (ManagerWindowController) async -> Void = { manager in
      await manager.addExternalSecret(
        initial: form, updatingID: updatingID, expectedRevision: expectedRevision,
        previousLoaders: loaders)
    }
    do {
      if operation != "test_external", form.name.isEmpty || form.scopes.isEmpty {
        throw SBError(.invalidArgs, "Name and at least one scope are required.")
      }
      guard !form.provider.isEmpty, !form.reference.isEmpty else {
        throw SBError(.invalidArgs, "Provider and reference are required.")
      }
      let parse =
        form.parseMode == .custom
        ? try commandStep(from: form.parseCommand) : nil
      let refreshInterval = try optionalDuration(form.refreshInterval, label: "refresh interval")
      let maxStaleness = try duration(
        form.maxStaleness, defaultValue: 0, label: "maximum staleness")
      let configuration = try configuration(from: form.configurationJSON)
      let source = ExternalSecretSource(
        provider: form.provider, reference: form.reference, configuration: configuration,
        loader: ExternalLoaderBinding(
          loaderID: form.loaderID, approvedRevision: form.loaderRevision),
        parseMode: form.parseMode, parse: parse,
        refresh: ExternalRefreshPolicy(
          loadOnStart: form.loadOnStart, loadOnDemand: form.loadOnDemand,
          intervalSeconds: refreshInterval, maxStalenessSeconds: maxStaleness))
      var request = RPCRequest(op: operation)
      request.name = form.name
      request.scopes = form.scopes
      request.envNames = form.envNames.isEmpty ? nil : form.envNames
      request.header = form.header.isEmpty ? nil : form.header
      request.credentialSetID = updatingID
      request.expectedRevision = expectedRevision
      request.externalSource = source
      statusLabel.stringValue =
        operation == "test_external"
        ? "Waiting for connection-test approval…" : "Waiting for external-secret approval…"
      submitExternal(request, reopen: reopen)
    } catch let error as SBError {
      await UI.info(error.message, on: window)
      await reopen(self)
    } catch {
      await UI.info("The external secret definition is invalid.", on: window)
      await reopen(self)
    }
  }

  private func submitExternal(
    _ request: RPCRequest, reopen: @escaping @MainActor (ManagerWindowController) async -> Void
  ) {
    DispatchQueue.global().async { [weak self] in
      guard let self else { return }
      if request.op == "test_external" {
        do {
          let response = try BrokerRPCClient.sendResolvingAcquisition(
            request, clientLabel: "SecretBroker.app",
            capabilities: Contract.appCapabilities,
            progress: { [weak self] info in
              DispatchQueue.main.async {
                self?.statusLabel.stringValue = info.message ?? "Testing external loader…"
              }
            })
          Task { @MainActor [weak self] in
            guard let self else { return }
            if response.ok {
              await UI.info(
                "Connection test succeeded. The loaded value was validated and discarded; "
                  + "nothing was saved.", on: self.window)
            } else {
              await UI.info(
                "Connection test failed: \(response.error?.message ?? "unknown error")",
                on: self.window)
            }
            await reopen(self)
          }
        } catch let error as SBError {
          Task { @MainActor [weak self] in
            guard let self else { return }
            await UI.info("Connection test failed: \(error.message)", on: self.window)
            await reopen(self)
          }
        } catch {
          Task { @MainActor [weak self] in
            guard let self else { return }
            await UI.info(
              "Connection test failed: the daemon became unavailable.", on: self.window)
            await reopen(self)
          }
        }
      } else {
        let response = self.client.oneShot(request)
        Task { @MainActor [weak self] in
          guard let self else { return }
          self.reload()
          if response?.ok != true {
            await UI.info(
              "Save failed: \(response?.error?.message ?? "daemon unavailable")", on: self.window)
            await reopen(self)
          }
        }
      }
    }
  }

  private func configuration(from value: String) throws -> [String: String] {
    guard !value.isEmpty else { return [:] }
    let object = try JSONSerialization.jsonObject(with: Data(value.utf8))
    guard let dictionary = object as? [String: Any] else {
      throw SBError(.invalidArgs, "Configuration must be a JSON object.")
    }
    var result: [String: String] = [:]
    for (key, value) in dictionary {
      guard let string = value as? String else {
        throw SBError(.invalidArgs, "Configuration values must be strings.")
      }
      result[key] = string
    }
    return result
  }

  private func duration(_ value: String, defaultValue: Int, label: String) throws -> Int {
    guard !value.isEmpty else { return defaultValue }
    guard let parsed = parseDuration(value) else {
      throw SBError(.invalidArgs, "The \(label) is invalid.")
    }
    return parsed
  }

  private func optionalDuration(_ value: String, label: String) throws -> Int? {
    guard !value.isEmpty else { return nil }
    guard let parsed = parseDuration(value) else {
      throw SBError(.invalidArgs, "The \(label) is invalid.")
    }
    return parsed
  }

  @MainActor
  private func addSecretValue() async {
    var warnings: [String] = []
    let saved = await AddForm.run(on: window) { draft in
      var request = RPCRequest(op: "add")
      request.name = draft.name
      request.value = draft.value
      if !draft.scopes.isEmpty { request.scopes = draft.scopes }
      if !draft.envNames.isEmpty { request.envNames = draft.envNames }
      request.header = draft.header.isEmpty ? nil : draft.header
      let response = await self.send(request)
      warnings = response?.warnings ?? []
      return Self.saveProblem(response)
    }
    reload()
    if let saved, !warnings.isEmpty { showSaved(saved.name, warnings: warnings) }
  }

  @MainActor
  private func editSecretValue(_ credential: CredentialMeta) async {
    var warnings: [String] = []
    let saved = await AddForm.run(on: window, editing: credential) { draft in
      var request = RPCRequest(op: "update_credential")
      request.credentialSetID = credential.id
      request.name = draft.name
      request.value = draft.value.isEmpty ? nil : draft.value
      request.envNames = draft.envNames
      request.header = draft.header
      let response = await self.send(request)
      warnings = response?.warnings ?? []
      return Self.saveProblem(response)
    }
    reload()
    if let saved { showSaved(saved.name, warnings: warnings) }
  }

  /// Repeats warnings such as a failed audit write, because reloading replaces a notice
  /// that arrived in the status line while the form was open.
  private func showSaved(_ name: String, warnings: [String]) {
    let message = (["Saved “\(sanitizedDisplay(name))”"] + warnings).joined(separator: ". ")
    statusLabel.stringValue = message
    statusLabel.toolTip = warnings.isEmpty ? nil : message
  }

  private func send(_ request: RPCRequest) async -> RPCResponse? {
    await Task.detached { [client] in client.oneShot(request) }.value
  }

  private static func saveProblem(_ response: RPCResponse?) -> String? {
    guard response?.ok != true else { return nil }
    let reason = response?.error?.message ?? "the daemon is unavailable. Try again in a moment."
    return "Not saved: \(reason)"
  }

  @MainActor
  private func addCommandProvider(initial: CommandProviderFormResult? = nil) async {
    let action = await CommandProviderForm.run(on: window, initial: initial)
    let form: CommandProviderFormResult
    let operation: String
    switch action {
    case .add(let value):
      form = value
      operation = "add_command"
    case .testCommand(let value):
      form = value
      operation = "test_command"
    case .cancel:
      return
    }
    do {
      if operation == "add_command", form.name.isEmpty || form.scopes.isEmpty {
        throw SBError(.invalidArgs, "Name and at least one scope are required.")
      }
      let capture = try commandStep(from: form.capture)
      let interactive = try form.interactive.map(commandStep)
      let parse: CommandStep?
      if form.parse.isEmpty {
        parse = nil
      } else {
        parse = try commandStep(from: form.parse)
      }
      let timeout: Int
      if form.timeout.isEmpty {
        timeout = Contract.acquisitionTimeoutSecs
      } else if let parsed = parseDuration(form.timeout) {
        timeout = parsed
      } else {
        throw SBError(.invalidArgs, "The provider timeout is invalid.")
      }
      var request = RPCRequest(op: operation)
      request.name = form.name
      request.scopes = form.scopes
      if !form.envNames.isEmpty { request.envNames = form.envNames }
      request.header = form.header.isEmpty ? nil : form.header
      request.commandSource = CommandCredentialSource(
        capture: capture,
        interactive: interactive,
        parse: parse,
        workingDirectory: form.workingDirectory.isEmpty ? nil : form.workingDirectory,
        timeoutSeconds: timeout)
      statusLabel.stringValue =
        operation == "test_command"
        ? "Waiting for command-test approval…" : "Waiting for command-provider approval…"
      statusLabel.textColor = .secondaryLabelColor
      submitCommandProvider(request, form: form)
    } catch let error as SBError {
      await UI.info(error.message, on: window)
      await addCommandProvider(initial: form)
    } catch {
      await UI.info("The provider recipe is invalid.", on: window)
      await addCommandProvider(initial: form)
    }
  }

  private func submitCommandProvider(_ request: RPCRequest, form: CommandProviderFormResult) {
    DispatchQueue.global().async { [weak self] in
      guard let self else { return }
      if request.op == "test_command" {
        let result: Result<RPCResponse, Error>
        do {
          let response = try BrokerRPCClient.sendResolvingAcquisition(
            request, clientLabel: "SecretBroker.app",
            progress: { [weak self] info in
              DispatchQueue.main.async {
                self?.statusLabel.stringValue = info.message ?? "Testing command flow…"
              }
            })
          result = .success(response)
        } catch {
          result = .failure(error)
        }
        Task { @MainActor [weak self] in
          guard let self else { return }
          switch result {
          case .success(let response) where response.ok:
            await UI.info(
              "Command test succeeded. The final credential was validated and discarded. "
                + "No provider was saved.", on: self.window)
          case .success(let response):
            await UI.info(
              "Command test failed: \(response.error?.message ?? "daemon unavailable")",
              on: self.window)
          case .failure(let error as SBError):
            await UI.info("Command test failed: \(error.message)", on: self.window)
          case .failure:
            await UI.info("Command test failed: the daemon became unavailable.", on: self.window)
          }
          await self.addCommandProvider(initial: form)
        }
      } else {
        let response = self.client.oneShot(request)
        Task { @MainActor [weak self] in
          guard let self else { return }
          self.reload()
          if response?.ok != true {
            await UI.info(
              "Save failed: \(response?.error?.message ?? "daemon unavailable")", on: self.window)
            await self.addCommandProvider(initial: form)
          }
        }
      }
    }
  }

  private func fetchReveal(_ id: String) -> String? {
    var req = RPCRequest(op: "reveal")
    req.credentialSetID = id
    guard let resp = client.oneShot(req) else {
      notify("The daemon did not respond.")
      return nil
    }
    guard resp.ok, let v = resp.rawValue else {
      notify("Reveal failed: \(resp.error?.message ?? "unknown error")")
      return nil
    }
    return v
  }

  private func notify(_ message: String) {
    UI.notify(message, on: window)
  }

  func windowShouldClose(_ sender: NSWindow) -> Bool {
    window.orderOut(nil)
    return false
  }
}
