import AppKit
import SecretBrokerCore

extension NSToolbarItem.Identifier {
  fileprivate static let sbAdd = NSToolbarItem.Identifier("sb.add")
  fileprivate static let sbReveal = NSToolbarItem.Identifier("sb.reveal")
  fileprivate static let sbCopy = NSToolbarItem.Identifier("sb.copy")
  fileprivate static let sbEdit = NSToolbarItem.Identifier("sb.edit")
  fileprivate static let sbDelete = NSToolbarItem.Identifier("sb.delete")
  fileprivate static let sbRefresh = NSToolbarItem.Identifier("sb.refresh")
  fileprivate static let sbRefreshSecret = NSToolbarItem.Identifier("sb.refresh-secret")
  fileprivate static let sbPolicies = NSToolbarItem.Identifier("sb.policies")
  fileprivate static let sbLoaders = NSToolbarItem.Identifier("sb.loaders")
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
  private lazy var loaderWindow = ExternalLoaderManagerWindowController(
    client: client, onChange: { [weak self] in self?.reload() })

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
      ("name", "Name", CGFloat(150)), ("type", "Source", 110),
      ("scope", "Scope", 200), ("preview", "Status / Value", 184),
    ] {
      let col = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(id))
      col.title = title
      col.width = width
      table.addTableColumn(col)
    }
    table.dataSource = self
    table.delegate = self
    table.target = self
    table.doubleAction = #selector(primaryAction)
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

    let hint = NSTextField(labelWithString: "Import browser cookies or use + to add a secret.")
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
    [
      .sbAdd, .sbRefresh, .sbLoaders, .sbPolicies, .flexibleSpace, .sbRefreshSecret, .sbEdit,
      .sbReveal,
      .sbCopy, .sbDelete,
    ]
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
    case .sbEdit: spec = ("Edit", "pencil", #selector(edit))
    case .sbDelete: spec = ("Delete", "trash", #selector(remove))
    case .sbRefresh: spec = ("Reload List", "arrow.clockwise", #selector(reloadList))
    case .sbRefreshSecret:
      spec = ("Refresh Secret", "arrow.triangle.2.circlepath", #selector(refreshSecret))
    case .sbPolicies: spec = ("Policies", "slider.horizontal.3", #selector(openPolicies))
    case .sbLoaders: spec = ("Loaders", "terminal", #selector(openLoaders))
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
    let hasStoredValue = selected.map(canReveal) ?? false
    toolbarItems[.sbReveal]?.isEnabled = hasStoredValue
    toolbarItems[.sbCopy]?.isEnabled = hasStoredValue
    toolbarItems[.sbDelete]?.isEnabled = hasSelection
    toolbarItems[.sbEdit]?.isEnabled = selected?.externalSecret == true
    toolbarItems[.sbRefreshSecret]?.isEnabled = selected?.externalSecret == true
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
    case "type":
      if c.externalSecret == true {
        text = "External"
      } else if c.commandProvider == true {
        text = "On demand"
      } else if c.live {
        text = "Browser"
      } else {
        text = c.type == .cookieSet ? "Cookies" : "Local"
      }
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

  @objc private func reloadList() { reload() }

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
            UI.info("Refresh failed: \(response.error?.message ?? "unknown error")")
          }
        }
      } catch let error as SBError {
        DispatchQueue.main.async { [weak self] in
          self?.reload()
          UI.info("Refresh failed: \(error.message)")
        }
      } catch {
        DispatchQueue.main.async { [weak self] in
          self?.reload()
          UI.info("Refresh failed: the daemon became unavailable.")
        }
      }
    }
  }

  @objc private func openPolicies() { policyWindow.show() }
  @objc private func openLoaders() { loaderWindow.show() }

  @objc private func primaryAction() {
    if selected?.externalSecret == true {
      edit()
    } else {
      reveal()
    }
  }

  @objc private func edit() {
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
      DispatchQueue.main.async { [weak self] in
        guard let self else { return }
        guard response?.ok == true, let source = response?.externalSource,
          let recordRevision = response?.externalRecordRevision
        else {
          self.reload()
          UI.info("Could not load the external secret definition.")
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
        self.addExternalSecret(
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
    UI.authenticate(reason: "Reveal the value of “\(c.name)”") { [weak self] ok in
      guard let self, ok, let v = self.fetchReveal(c.id) else { return }
      UI.showValue(v, name: c.name)
    }
  }

  @objc private func copyVal() {
    guard let c = selected, canReveal(c) else {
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
    let choice = NSAlert()
    choice.messageText = "Add Credential"
    choice.informativeText =
      "Choose where the secret comes from. External secrets are loaded into daemon memory; "
      + "on-demand commands produce a new value for each approved request."
    choice.icon = NSImage(systemSymbolName: "key.fill", accessibilityDescription: nil)
    choice.addButton(withTitle: "Enter a Secret")
    choice.addButton(withTitle: "Connect an External Secret")
    choice.addButton(withTitle: "Configure On-Demand Commands")
    choice.addButton(withTitle: "Cancel")
    choice.buttons[3].keyEquivalent = "\u{1b}"
    switch choice.runModal().rawValue {
    case NSApplication.ModalResponse.alertFirstButtonReturn.rawValue: addSecretValue()
    case NSApplication.ModalResponse.alertSecondButtonReturn.rawValue: addExternalSecret()
    case NSApplication.ModalResponse.alertThirdButtonReturn.rawValue: addCommandProvider()
    default: break
    }
  }

  private func addExternalSecret(
    initial: ExternalSecretFormResult? = nil, updatingID: String? = nil,
    expectedRevision: String? = nil
  ) {
    let loaders = client.oneShot(RPCRequest(op: "list_external_loaders"))?.externalLoaders ?? []
    guard !loaders.isEmpty else {
      UI.info("Create a reusable Loader first. The Loader Manager will open now.")
      loaderWindow.show()
      return
    }
    let action = ExternalSecretForm.run(loaders: loaders, initial: initial)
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
      DispatchQueue.global().async { [weak self] in
        guard let self else { return }
        if operation == "test_external" {
          do {
            let response = try BrokerRPCClient.sendResolvingAcquisition(
              request, clientLabel: "SecretBroker.app",
              capabilities: Contract.appCapabilities,
              progress: { [weak self] info in
                DispatchQueue.main.async {
                  self?.statusLabel.stringValue = info.message ?? "Testing external loader…"
                }
              })
            DispatchQueue.main.async { [weak self] in
              guard let self else { return }
              if response.ok {
                UI.info(
                  "Connection test succeeded. The loaded value was validated and discarded; "
                    + "nothing was saved.")
              } else {
                UI.info("Connection test failed: \(response.error?.message ?? "unknown error")")
              }
              self.addExternalSecret(
                initial: form, updatingID: updatingID,
                expectedRevision: expectedRevision)
            }
          } catch let error as SBError {
            DispatchQueue.main.async { [weak self] in
              UI.info("Connection test failed: \(error.message)")
              self?.addExternalSecret(
                initial: form, updatingID: updatingID,
                expectedRevision: expectedRevision)
            }
          } catch {
            DispatchQueue.main.async { [weak self] in
              UI.info("Connection test failed: the daemon became unavailable.")
              self?.addExternalSecret(
                initial: form, updatingID: updatingID,
                expectedRevision: expectedRevision)
            }
          }
        } else {
          let response = self.client.oneShot(request)
          DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.reload()
            if response?.ok != true {
              UI.info("Connect failed: \(response?.error?.message ?? "daemon unavailable")")
            }
          }
        }
      }
    } catch let error as SBError {
      UI.info(error.message)
      DispatchQueue.main.async { [weak self] in
        self?.addExternalSecret(
          initial: form, updatingID: updatingID,
          expectedRevision: expectedRevision)
      }
    } catch {
      UI.info("The external secret definition is invalid.")
      DispatchQueue.main.async { [weak self] in
        self?.addExternalSecret(
          initial: form, updatingID: updatingID,
          expectedRevision: expectedRevision)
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

  private func addSecretValue() {
    guard let form = AddForm.run() else { return }
    guard !form.name.isEmpty, !form.value.isEmpty else {
      UI.info("Name and value are required.")
      return
    }
    var req = RPCRequest(op: "add")
    req.name = form.name
    req.value = form.value
    if !form.scopes.isEmpty { req.scopes = form.scopes }
    if !form.envNames.isEmpty { req.envNames = form.envNames }
    req.header = form.header.isEmpty ? nil : form.header
    let resp = client.oneShot(req)
    reload()
    if resp?.ok != true { UI.info("Add failed: \(resp?.error?.message ?? "daemon unavailable")") }
  }

  private func addCommandProvider(initial: CommandProviderFormResult? = nil) {
    let action = CommandProviderForm.run(initial: initial)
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
      DispatchQueue.global().async { [weak self] in
        guard let self else { return }
        if operation == "test_command" {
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
          DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            switch result {
            case .success(let response) where response.ok:
              UI.info(
                "Command test succeeded. The final credential was validated and discarded. "
                  + "No provider was saved.")
            case .success(let response):
              UI.info("Command test failed: \(response.error?.message ?? "daemon unavailable")")
            case .failure(let error as SBError):
              UI.info("Command test failed: \(error.message)")
            case .failure:
              UI.info("Command test failed: the daemon became unavailable.")
            }
            self.addCommandProvider(initial: form)
          }
        } else {
          let response = self.client.oneShot(request)
          DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.reload()
            if response?.ok != true {
              UI.info("Add failed: \(response?.error?.message ?? "daemon unavailable")")
            }
          }
        }
      }
    } catch let error as SBError {
      UI.info(error.message)
      DispatchQueue.main.async { [weak self] in self?.addCommandProvider(initial: form) }
    } catch {
      UI.info("The provider recipe is invalid.")
      DispatchQueue.main.async { [weak self] in self?.addCommandProvider(initial: form) }
    }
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
    name: String, scopes: [String], envNames: [String], header: String, value: String
  )? {
    NSApp.activate(ignoringOtherApps: true)

    let name = NSTextField()
    name.placeholderString = "For example, openai"
    let scope = NSTextField()
    scope.placeholderString = "api.openai.com (comma-separated; optional)"
    let env = NSTextField()
    env.placeholderString = "Environment variable names, such as OPENAI_API_KEY"
    let header = NSTextField()
    header.placeholderString = "Optional proxy header, such as X-API-Key"
    let value = NSSecureTextField()
    value.placeholderString = "Value"
    for f in [name, scope, env, header, value] as [NSView] {
      f.translatesAutoresizingMaskIntoConstraints = false
      f.widthAnchor.constraint(equalToConstant: 280).isActive = true
    }
    func lbl(_ s: String) -> NSTextField {
      let l = NSTextField(labelWithString: s)
      l.alignment = .right
      return l
    }
    let grid = NSGridView(views: [
      [lbl("Name"), name], [lbl("Scope"), scope],
      [lbl("Environment variables"), env], [lbl("Proxy header"), header],
      [lbl("Value"), value],
    ])
    grid.rowSpacing = 10
    grid.columnSpacing = 10
    grid.column(at: 0).xPlacement = .trailing
    grid.layoutSubtreeIfNeeded()
    grid.frame = NSRect(origin: .zero, size: grid.fittingSize)

    let alert = NSAlert()
    alert.messageText = "Add Secret"
    alert.informativeText =
      "Scopes match agent requests. Environment variable names control exec injection. "
      + "Set a proxy header for APIs that do not use Authorization: Bearer."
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
      splitList(scope.stringValue),
      splitList(env.stringValue),
      header.stringValue.trimmingCharacters(in: .whitespaces),
      value.stringValue
    )
  }
}
