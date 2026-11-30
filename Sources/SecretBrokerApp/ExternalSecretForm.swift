import AppKit
import SecretBrokerCore

struct ExternalSecretFormResult {
  var name: String
  var scopes: [String]
  var envNames: [String]
  var header: String
  var provider: String
  var reference: String
  var configurationJSON: String
  var loaderID: String
  var loaderRevision: String
  var parseMode: ExternalParseMode
  var parseCommand: String
  var loadOnStart: Bool
  var loadOnDemand: Bool
  var refreshInterval: String
  var maxStaleness: String
}

enum ExternalSecretFormAction {
  case add(ExternalSecretFormResult)
  case test(ExternalSecretFormResult)
  case cancel
}

enum ExternalSecretForm {
  @MainActor
  static func run(
    on parent: NSWindow, loaders: [ExternalLoaderMeta],
    initial: ExternalSecretFormResult? = nil, editing: Bool
  ) async -> ExternalSecretFormAction {
    let name = field("For example, production-payments")
    let scopes = field("api.example.com (comma-separated)")
    let env = field("For example, SERVICE_TOKEN")
    let header = field("Optional, such as X-API-Key")
    let provider = field("For example, AWS Secrets Manager or 1Password")
    let reference = field("Provider-specific secret ID, path, or URI")
    let config = field("Optional JSON object, for example {\"region\":\"us-east-1\"}")
    let loader = NSPopUpButton()
    loader.addItems(
      withTitles: loaders.map { meta in
        meta.dependentCount == 1
          ? meta.name + " · 1 secret" : meta.name + " · \(meta.dependentCount) secrets"
      })
    let previousLoaderIndex = initial.flatMap { draft in
      loaders.firstIndex { $0.id == draft.loaderID && $0.revision == draft.loaderRevision }
    }
    let needsLoader = loaders.isEmpty || (initial != nil && previousLoaderIndex == nil)
    if needsLoader {
      loader.insertItem(
        withTitle: loaders.isEmpty ? "No Loaders available" : "Choose a Loader", at: 0)
      loader.selectItem(at: 0)
    }
    let parseMode = NSPopUpButton()
    parseMode.addItems(withTitles: ["Use Loader Default", "No Parsing", "Custom Command"])
    let parse = field("Receives Loader stdout on stdin")
    parse.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
    parse.isEnabled = false
    let interval = field("Optional, for example 15m")
    let stale = field("Optional, for example 5m; default is 0")
    let start = NSButton(checkboxWithTitle: "Load when the app starts", target: nil, action: nil)
    let demand = NSButton(
      checkboxWithTitle: "Load when first requested", target: nil, action: nil)
    start.state = .on
    demand.state = .on
    let coordinator = ParseCoordinator(popup: parseMode, command: parse)
    parseMode.target = coordinator
    parseMode.action = #selector(ParseCoordinator.changed)

    for control in [
      name, scopes, env, header, provider, reference, config, loader, parseMode, parse,
      interval, stale,
    ] as [NSView] {
      control.translatesAutoresizingMaskIntoConstraints = false
      control.widthAnchor.constraint(equalToConstant: 430).isActive = true
    }
    if let initial {
      name.stringValue = initial.name
      scopes.stringValue = initial.scopes.joined(separator: ", ")
      env.stringValue = initial.envNames.joined(separator: ", ")
      header.stringValue = initial.header
      provider.stringValue = initial.provider
      reference.stringValue = initial.reference
      config.stringValue = initial.configurationJSON
      if let previousLoaderIndex { loader.selectItem(at: previousLoaderIndex) }
      parseMode.selectItem(at: modeIndex(initial.parseMode))
      parse.stringValue = initial.parseCommand
      start.state = initial.loadOnStart ? .on : .off
      demand.state = initial.loadOnDemand ? .on : .off
      interval.stringValue = initial.refreshInterval
      stale.stringValue = initial.maxStaleness
      coordinator.changed()
    }

    let loading = NSStackView(views: [start, demand])
    loading.orientation = .vertical
    loading.alignment = .leading
    loading.spacing = 4
    let grid = NSGridView(views: [
      [label("Name"), name], [label("Scopes"), scopes],
      [label("Environment variables"), env], [label("Proxy header"), header],
      [label("Provider"), provider], [label("Reference"), reference],
      [label("Configuration"), config], [label("Loader"), loader],
      [label("Result processing"), parseMode], [label("Custom parse command"), parse],
      [label("Loading"), loading], [label("Refresh interval"), interval],
      [label("Maximum staleness"), stale],
    ])
    grid.rowSpacing = 8
    grid.columnSpacing = 10
    grid.column(at: 0).xPlacement = .trailing
    grid.layoutSubtreeIfNeeded()
    grid.frame = NSRect(origin: .zero, size: grid.fittingSize)
    let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 610, height: 460))
    scroll.hasVerticalScroller = true
    scroll.borderType = .noBorder
    scroll.documentView = grid

    let alert = NSAlert()
    alert.messageText = editing ? "Edit External Secret" : "Connect an External Secret"
    alert.informativeText =
      "Choose an approved reusable Loader. Provider, reference, and configuration are passed "
      + "to it only while loading. Loaded plaintext stays in daemon memory."
    if needsLoader, !loaders.isEmpty {
      alert.informativeText += " The previous Loader revision changed. Choose a Loader to review."
    }
    alert.icon = NSImage(systemSymbolName: "externaldrive.badge.key", accessibilityDescription: nil)
    alert.accessoryView = scroll
    alert.addButton(withTitle: editing ? "Review & Save" : "Review & Connect")
    alert.addButton(withTitle: "Test Connection")
    alert.addButton(withTitle: "Cancel")
    alert.buttons[0].isEnabled = !loaders.isEmpty
    alert.buttons[1].isEnabled = !loaders.isEmpty
    alert.buttons[2].keyEquivalent = "\u{1b}"
    alert.window.initialFirstResponder = name
    var response: NSApplication.ModalResponse
    var selectedIndex: Int
    repeat {
      response = await UI.sheet(alert, on: parent)
      guard response == .alertFirstButtonReturn || response == .alertSecondButtonReturn else {
        return .cancel
      }
      selectedIndex = loader.indexOfSelectedItem - (needsLoader ? 1 : 0)
      if !loaders.indices.contains(selectedIndex) {
        await UI.info("Choose an approved Loader first.", on: parent)
      }
    } while !loaders.indices.contains(selectedIndex)
    _ = coordinator
    let selectedLoader = loaders[selectedIndex]
    let result = ExternalSecretFormResult(
      name: trimmed(name.stringValue), scopes: splitList(scopes.stringValue),
      envNames: splitList(env.stringValue), header: trimmed(header.stringValue),
      provider: trimmed(provider.stringValue), reference: trimmed(reference.stringValue),
      configurationJSON: trimmed(config.stringValue), loaderID: selectedLoader.id,
      loaderRevision: selectedLoader.revision, parseMode: mode(at: parseMode.indexOfSelectedItem),
      parseCommand: trimmed(parse.stringValue), loadOnStart: start.state == .on,
      loadOnDemand: demand.state == .on, refreshInterval: trimmed(interval.stringValue),
      maxStaleness: trimmed(stale.stringValue))
    return response == .alertFirstButtonReturn ? .add(result) : .test(result)
  }

  private static func modeIndex(_ mode: ExternalParseMode) -> Int {
    switch mode {
    case .loaderDefault: return 0
    case .none: return 1
    case .custom: return 2
    }
  }

  private static func mode(at index: Int) -> ExternalParseMode {
    switch index {
    case 1: return .none
    case 2: return .custom
    default: return .loaderDefault
    }
  }

  private static func field(_ placeholder: String) -> NSTextField {
    let result = NSTextField()
    result.placeholderString = placeholder
    return result
  }

  private static func label(_ value: String) -> NSTextField {
    let result = NSTextField(labelWithString: value)
    result.alignment = .right
    return result
  }

  private static func splitList(_ value: String) -> [String] {
    value.split(whereSeparator: { $0 == "," || $0 == "\n" })
      .map { trimmed(String($0)) }.filter { !$0.isEmpty }
  }

  private static func trimmed(_ value: String) -> String {
    value.trimmingCharacters(in: .whitespacesAndNewlines)
  }

  private final class ParseCoordinator: NSObject {
    let popup: NSPopUpButton
    let command: NSTextField

    init(popup: NSPopUpButton, command: NSTextField) {
      self.popup = popup
      self.command = command
    }

    @objc func changed() {
      command.isEnabled = popup.indexOfSelectedItem == 2
    }
  }
}
