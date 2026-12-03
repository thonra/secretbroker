import AppKit
import SecretBrokerCore

struct ExternalLoaderFormResult {
  var name: String
  var preset: String
  var command: String
  var managedCode: String
  var artifactPaths: [String]
  var defaultParse: String
  var workingDirectory: String
  var timeout: String
}

enum ExternalLoaderForm {
  private struct Preset {
    let name: String
    let command: String
    let extensionName: String?
    let sample: String
  }

  private static let presets = [
    Preset(
      name: "Bash", command: "/bin/bash {source}", extensionName: "sh",
      sample: "#!/bin/bash\n# Print the secret only for operation=load.\n"),
    Preset(
      name: "Zsh", command: "/bin/zsh {source}", extensionName: "zsh",
      sample: "#!/bin/zsh\n# Print the secret only for operation=load.\n"),
    Preset(
      name: "Python", command: "/usr/bin/python3 {source}", extensionName: "py",
      sample: "import os\n# Print the secret only for operation=load.\n"),
    Preset(
      name: "Java source", command: "/usr/bin/java {source}", extensionName: "java",
      sample: "// Java 11+ source-file mode. Print the secret only for operation=load.\n"),
    Preset(
      name: "JAR", command: "/usr/bin/java -jar /absolute/path/loader.jar",
      extensionName: nil, sample: ""),
    Preset(
      name: "Custom", command: "/absolute/path/to/loader",
      extensionName: nil, sample: ""),
  ]

  @MainActor
  static func run(
    on parent: NSWindow, initial: ExternalLoaderFormResult? = nil, editing: Bool = false
  ) async -> ExternalLoaderFormResult? {
    let name = field("For example, Company Vault Loader")
    let preset = NSPopUpButton()
    preset.addItems(withTitles: presets.map(\.name))
    let command = field(presets[0].command)
    command.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
    let artifacts = field("Extra code files; primary scripts and JARs are bound automatically")
    let parse = field("Optional default; receives Loader stdout on stdin")
    parse.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
    let directory = field("Optional absolute working directory")
    let timeout = field("60s (5s to 5m)")
    let code = NSTextView(frame: NSRect(x: 0, y: 0, width: 430, height: 120))
    code.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
    code.isRichText = false
    code.string = presets[0].sample
    let codeScroll = NSScrollView()
    codeScroll.documentView = code
    codeScroll.hasVerticalScroller = true
    codeScroll.borderType = .bezelBorder
    codeScroll.translatesAutoresizingMaskIntoConstraints = false
    codeScroll.widthAnchor.constraint(equalToConstant: 430).isActive = true
    codeScroll.heightAnchor.constraint(equalToConstant: 120).isActive = true
    let codeLabel = label("Managed code")
    let coordinator = PresetCoordinator(
      popup: preset, command: command, code: code, codeScroll: codeScroll,
      codeLabel: codeLabel)
    preset.target = coordinator
    preset.action = #selector(PresetCoordinator.presetChanged)

    for control in [name, preset, command, artifacts, parse, directory, timeout] as [NSView] {
      control.translatesAutoresizingMaskIntoConstraints = false
      control.widthAnchor.constraint(equalToConstant: 430).isActive = true
    }
    if let initial {
      name.stringValue = initial.name
      preset.selectItem(withTitle: initial.preset)
      command.stringValue = initial.command
      code.string = initial.managedCode
      artifacts.stringValue = initial.artifactPaths.joined(separator: ", ")
      parse.stringValue = initial.defaultParse
      directory.stringValue = initial.workingDirectory
      timeout.stringValue = initial.timeout
    }
    coordinator.applyPreset(replaceDefaults: initial == nil)

    let grid = NSGridView(views: [
      [label("Name"), name], [label("Language preset"), preset],
      [label("Command"), command], [codeLabel, codeScroll],
      [label("Bound artifacts"), artifacts], [label("Default parse command"), parse],
      [label("Working directory"), directory], [label("Timeout"), timeout],
    ])
    grid.rowSpacing = 8
    grid.columnSpacing = 10
    grid.column(at: 0).xPlacement = .trailing
    grid.row(at: 3).yPlacement = .top
    grid.layoutSubtreeIfNeeded()
    grid.frame = NSRect(origin: .zero, size: grid.fittingSize)

    let alert = NSAlert()
    alert.messageText = editing ? "Edit Reusable Loader" : "Add Reusable Loader"
    alert.informativeText =
      "A Loader is approved user code shared by External Secrets. It runs as your macOS user. "
      + "Secret-specific provider, reference, and configuration arrive through environment variables."
    alert.icon = NSImage(systemSymbolName: "terminal", accessibilityDescription: nil)
    alert.accessoryView = grid
    alert.addButton(withTitle: editing ? "Review & Save" : "Review & Add")
    alert.addButton(withTitle: "Cancel")
    alert.window.initialFirstResponder = name
    _ = coordinator
    guard await UI.sheet(alert, on: parent) == .alertFirstButtonReturn else { return nil }
    return ExternalLoaderFormResult(
      name: trimmed(name.stringValue), preset: preset.titleOfSelectedItem ?? "Custom",
      command: trimmed(command.stringValue), managedCode: code.string,
      artifactPaths: splitList(artifacts.stringValue), defaultParse: trimmed(parse.stringValue),
      workingDirectory: trimmed(directory.stringValue), timeout: trimmed(timeout.stringValue))
  }

  static func managedSource(for result: ExternalLoaderFormResult) -> ManagedLoaderSource? {
    guard let preset = presets.first(where: { $0.name == result.preset }),
      let extensionName = preset.extensionName
    else { return nil }
    return ManagedLoaderSource(
      language: result.preset, fileExtension: extensionName,
      contents: result.managedCode)
  }

  static func preset(for definition: ExternalLoaderDefinition) -> String {
    definition.program.managedSource?.language
      ?? {
        let command = definition.program.command
        if URL(fileURLWithPath: command.executable).lastPathComponent == "java",
          command.arguments.contains("-jar")
        {
          return "JAR"
        }
        return "Custom"
      }()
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

  private final class PresetCoordinator: NSObject {
    let popup: NSPopUpButton
    let command: NSTextField
    let code: NSTextView
    let codeScroll: NSScrollView
    let codeLabel: NSTextField
    var lastCommand = presets[0].command
    var lastSample = presets[0].sample

    init(
      popup: NSPopUpButton, command: NSTextField, code: NSTextView,
      codeScroll: NSScrollView, codeLabel: NSTextField
    ) {
      self.popup = popup
      self.command = command
      self.code = code
      self.codeScroll = codeScroll
      self.codeLabel = codeLabel
    }

    @objc func presetChanged() { applyPreset(replaceDefaults: true) }

    func applyPreset(replaceDefaults: Bool) {
      guard let title = popup.titleOfSelectedItem,
        let preset = presets.first(where: { $0.name == title })
      else { return }
      if replaceDefaults && (command.stringValue.isEmpty || command.stringValue == lastCommand) {
        command.stringValue = preset.command
      }
      if replaceDefaults && (code.string.isEmpty || code.string == lastSample) {
        code.string = preset.sample
      }
      let usesManagedCode = preset.extensionName != nil
      code.isEditable = usesManagedCode
      codeScroll.alphaValue = usesManagedCode ? 1 : 0.45
      codeLabel.stringValue = usesManagedCode ? "Managed code" : "Managed code (not used)"
      lastCommand = preset.command
      lastSample = preset.sample
    }
  }
}
