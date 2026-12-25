import AppKit
import SecretBrokerCore

/// Manages reusable Loader definitions independently from the External Secrets
/// that select them.
final class ExternalLoaderManagerWindowController: NSObject, NSTableViewDataSource,
  NSTableViewDelegate, NSWindowDelegate
{
  private let client: ApproverClient
  private let onChange: () -> Void
  private var window: NSWindow!
  private var table: NSTableView!
  private var status: NSTextField!
  private var editButton: NSButton!
  private var duplicateButton: NSButton!
  private var deleteButton: NSButton!
  private var hasPresented = false
  private var rows: [ExternalLoaderMeta] = []

  init(client: ApproverClient, onChange: @escaping () -> Void) {
    self.client = client
    self.onChange = onChange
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
  }

  private func buildWindow() {
    window = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 620, height: 380),
      styleMask: [.titled, .closable, .miniaturizable, .resizable],
      backing: .buffered, defer: false)
    window.title = "External Loaders"
    window.isReleasedWhenClosed = false
    window.delegate = self
    window.contentMinSize = NSSize(width: 500, height: 280)

    let content = NSView(frame: window.contentView?.bounds ?? .zero)
    content.autoresizingMask = [.width, .height]
    let scroll = NSScrollView(frame: NSRect(x: 0, y: 48, width: 620, height: 332))
    scroll.autoresizingMask = [.width, .height]
    scroll.hasVerticalScroller = true
    table = NSTableView(frame: scroll.bounds)
    table.style = .inset
    table.usesAlternatingRowBackgroundColors = true
    table.rowHeight = 26
    for (id, title, width) in [
      ("name", "Name", CGFloat(290)), ("used", "Used By", 100),
      ("updated", "Updated", 180),
    ] {
      let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(id))
      column.title = title
      column.width = width
      table.addTableColumn(column)
    }
    table.dataSource = self
    table.delegate = self
    table.doubleAction = #selector(edit)
    table.target = self
    scroll.documentView = table
    content.addSubview(scroll)

    let add = NSButton(title: "Add…", target: self, action: #selector(addLoader))
    editButton = NSButton(title: "Edit…", target: self, action: #selector(edit))
    duplicateButton = NSButton(
      title: "Duplicate…", target: self, action: #selector(duplicate))
    deleteButton = NSButton(title: "Delete", target: self, action: #selector(remove))
    let buttons = NSStackView(views: [add, editButton, duplicateButton, deleteButton])
    buttons.orientation = .horizontal
    buttons.spacing = 8
    buttons.frame = NSRect(x: 12, y: 10, width: 330, height: 28)
    content.addSubview(buttons)
    status = NSTextField(labelWithString: "")
    status.alignment = .right
    status.lineBreakMode = .byTruncatingTail
    status.textColor = .secondaryLabelColor
    status.frame = NSRect(x: 350, y: 15, width: 255, height: 18)
    status.autoresizingMask = [.minXMargin]
    content.addSubview(status)
    window.contentView = content
    updateButtons()
  }

  private var selected: ExternalLoaderMeta? {
    let row = table.selectedRow
    return row >= 0 && row < rows.count ? rows[row] : nil
  }

  private func reload() {
    let response = client.oneShot(RPCRequest(op: "list_external_loaders"))
    rows = response?.externalLoaders ?? []
    table.reloadData()
    status.stringValue = Self.statusText(for: response)
    status.toolTip = status.stringValue
    updateButtons()
  }

  static func statusText(for response: RPCResponse?) -> String {
    guard let response else { return "SecretBroker is not available" }
    guard response.ok else {
      return "Could not load Loaders: \(response.error?.message ?? "unknown error")"
    }
    return "\(response.externalLoaders?.count ?? 0) Loader(s)"
  }

  private func updateButtons() {
    let hasSelection = selected != nil
    editButton?.isEnabled = hasSelection
    duplicateButton?.isEnabled = hasSelection
    deleteButton?.isEnabled = hasSelection
  }

  func numberOfRows(in tableView: NSTableView) -> Int { rows.count }

  func tableViewSelectionDidChange(_ notification: Notification) { updateButtons() }

  func tableView(
    _ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int
  ) -> NSView? {
    let loader = rows[row]
    let value: String
    switch tableColumn?.identifier.rawValue {
    case "name": value = loader.name
    case "used":
      value = loader.dependentCount == 1 ? "1 secret" : "\(loader.dependentCount) secrets"
    default: value = Self.dateFormatter.string(from: loader.updatedAt)
    }
    let field = NSTextField(labelWithString: value)
    field.lineBreakMode = .byTruncatingTail
    return field
  }

  @objc private func addLoader() {
    Task { @MainActor in
      guard let form = await ExternalLoaderForm.run(on: window) else { return }
      submit(form: form, existing: nil)
    }
  }

  @objc private func edit() {
    guard let selected else { return }
    loadDefinition(selected) { [weak self] definition in
      guard let self, let definition else { return }
      let initial = self.formResult(definition)
      Task { @MainActor in
        guard
          let form = await ExternalLoaderForm.run(on: self.window, initial: initial, editing: true)
        else { return }
        self.submit(form: form, existing: selected)
      }
    }
  }

  @objc private func duplicate() {
    guard let selected else { return }
    loadDefinition(selected) { [weak self] definition in
      guard let self, let definition else { return }
      var initial = self.formResult(definition)
      initial.name += " Copy"
      Task { @MainActor in
        guard let form = await ExternalLoaderForm.run(on: self.window, initial: initial)
        else { return }
        self.submit(form: form, existing: nil)
      }
    }
  }

  private func loadDefinition(
    _ meta: ExternalLoaderMeta, completion: @escaping (ExternalLoaderDefinition?) -> Void
  ) {
    status.stringValue = "Waiting for authentication…"
    DispatchQueue.global().async { [weak self] in
      guard let self else { return }
      var request = RPCRequest(op: "get_external_loader")
      request.credentialSetID = meta.id
      let response = self.client.oneShot(request)
      DispatchQueue.main.async { [weak self] in
        guard let self else { return }
        self.reload()
        guard response?.ok == true, let definition = response?.externalLoader else {
          UI.notify("Could not load the external Loader definition.", on: self.window)
          completion(nil)
          return
        }
        completion(definition)
      }
    }
  }

  private func submit(form: ExternalLoaderFormResult, existing: ExternalLoaderMeta?) {
    do {
      guard !form.name.isEmpty else {
        throw SBError(.invalidArgs, "Loader name is required.")
      }
      let command = try commandStep(from: form.command)
      let defaultParse =
        form.defaultParse.isEmpty
        ? nil : try commandStep(from: form.defaultParse)
      let timeout: Int
      if form.timeout.isEmpty {
        timeout = 60
      } else if let parsed = parseDuration(form.timeout) {
        timeout = parsed
      } else {
        throw SBError(.invalidArgs, "The Loader timeout is invalid.")
      }
      let draft = ExternalLoaderDraft(
        name: form.name,
        program: ExternalLoaderProgram(
          command: command, managedSource: ExternalLoaderForm.managedSource(for: form),
          artifacts: form.artifactPaths.map { ExternalArtifactBinding(path: $0) },
          workingDirectory: form.workingDirectory.isEmpty ? nil : form.workingDirectory,
          timeoutSeconds: timeout),
        defaultParse: defaultParse)
      var request = RPCRequest(
        op: existing == nil ? "add_external_loader" : "update_external_loader")
      request.credentialSetID = existing?.id
      request.expectedRevision = existing?.revision
      request.externalLoader = draft
      status.stringValue = "Waiting for Loader approval…"
      DispatchQueue.global().async { [weak self] in
        guard let self else { return }
        let response = self.client.oneShot(request)
        Task { @MainActor [weak self] in
          guard let self else { return }
          self.reload()
          self.onChange()
          if response?.ok != true {
            await self.retrySave(
              form, existing: existing,
              message: "Save failed: \(response?.error?.message ?? "daemon unavailable")")
          }
        }
      }
    } catch let error as SBError {
      Task { await retrySave(form, existing: existing, message: error.message) }
    } catch {
      Task {
        await retrySave(form, existing: existing, message: "The Loader definition is invalid.")
      }
    }
  }

  @MainActor
  private func retrySave(
    _ draft: ExternalLoaderFormResult, existing: ExternalLoaderMeta?, message: String
  ) async {
    await UI.info(message, on: window)
    guard
      let form = await ExternalLoaderForm.run(
        on: window, initial: draft, editing: existing != nil)
    else { return }
    submit(form: form, existing: existing)
  }

  @objc private func remove() {
    guard let selected else { return }
    let used = selected.dependentCount
    guard used == 0 else {
      UI.notify(
        "This Loader is used by \(used) External Secret(s). Reassign or delete those secrets first.",
        on: window)
      return
    }
    Task { @MainActor in
      guard
        await UI.confirm(
          "Delete Loader “\(selected.name)” ?",
          informative: "The approved Loader definition will be permanently removed.",
          destructive: "Delete", on: window)
      else { return }
      var request = RPCRequest(op: "rm_external_loader")
      request.credentialSetID = selected.id
      request.expectedRevision = selected.revision
      let response = client.oneShot(request)
      reload()
      onChange()
      if response?.ok != true {
        UI.notify("Delete failed: \(response?.error?.message ?? "daemon unavailable")", on: window)
      }
    }
  }

  private func formResult(_ definition: ExternalLoaderDefinition) -> ExternalLoaderFormResult {
    ExternalLoaderFormResult(
      name: definition.name, preset: ExternalLoaderForm.preset(for: definition),
      command: formatCommandLine(definition.program.command),
      managedCode: definition.program.managedSource?.contents ?? "",
      artifactPaths: definition.program.artifacts.map(\.path),
      defaultParse: definition.defaultParse.map(formatCommandLine) ?? "",
      workingDirectory: definition.program.workingDirectory ?? "",
      timeout: "\(definition.program.timeoutSeconds)s")
  }

  func windowShouldClose(_ sender: NSWindow) -> Bool {
    window.orderOut(nil)
    return false
  }

  private static let dateFormatter: DateFormatter = {
    let formatter = DateFormatter()
    formatter.dateStyle = .medium
    formatter.timeStyle = .short
    return formatter
  }()
}
