import AppKit

struct CommandProviderFormResult {
  var name: String
  var scopes: [String]
  var envNames: [String]
  var header: String
  var interactive: [String]
  var capture: String
  var parse: String
  var workingDirectory: String
  var timeout: String
}

enum CommandProviderFormAction {
  case add(CommandProviderFormResult)
  case testCommand(CommandProviderFormResult)
  case cancel
}

enum CommandProviderForm {
  @MainActor
  static func run(on parent: NSWindow, initial: CommandProviderFormResult? = nil) async
    -> CommandProviderFormAction
  {
    let name = NSTextField()
    name.placeholderString = "For example, github-cli"
    let scopes = NSTextField()
    scopes.placeholderString = "api.github.com (comma-separated)"
    let env = NSTextField()
    env.placeholderString = "For example, GH_TOKEN"
    let header = NSTextField()
    header.placeholderString = "Optional proxy header, such as X-API-Key"
    let capture = NSTextField()
    capture.placeholderString = "/opt/homebrew/bin/gh auth token"
    let parse = NSTextField()
    parse.placeholderString = "Optional, for example /opt/homebrew/bin/jq -er .access_token"
    let directory = NSTextField()
    directory.placeholderString = "Optional absolute working directory"
    let timeout = NSTextField()
    timeout.placeholderString = "10m (30s to 1h)"

    let interactiveText = NSTextView(frame: NSRect(x: 0, y: 0, width: 400, height: 70))
    interactiveText.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
    interactiveText.isRichText = false
    interactiveText.string = ""
    let interactiveScroll = NSScrollView()
    interactiveScroll.documentView = interactiveText
    interactiveScroll.hasVerticalScroller = true
    interactiveScroll.borderType = .bezelBorder
    interactiveScroll.translatesAutoresizingMaskIntoConstraints = false
    interactiveScroll.widthAnchor.constraint(equalToConstant: 400).isActive = true
    interactiveScroll.heightAnchor.constraint(equalToConstant: 70).isActive = true

    let fields = [name, scopes, env, header, capture, parse, directory, timeout]
    UI.sizeFormFields(fields)
    for field in fields {
      field.translatesAutoresizingMaskIntoConstraints = false
      field.widthAnchor.constraint(equalToConstant: 400).isActive = true
    }
    if let initial {
      name.stringValue = initial.name
      scopes.stringValue = initial.scopes.joined(separator: ", ")
      env.stringValue = initial.envNames.joined(separator: ", ")
      header.stringValue = initial.header
      interactiveText.string = initial.interactive.joined(separator: "\n")
      capture.stringValue = initial.capture
      parse.stringValue = initial.parse
      directory.stringValue = initial.workingDirectory
      timeout.stringValue = initial.timeout
    }

    func label(_ value: String) -> NSTextField {
      let field = NSTextField(labelWithString: value)
      field.alignment = .right
      return field
    }
    let grid = NSGridView(views: [
      [label("Name"), name],
      [label("Scopes"), scopes],
      [label("Environment variables"), env],
      [label("Proxy header"), header],
      [label("Sign-in commands"), interactiveScroll],
      [label("Credential command"), capture],
      [label("Parse command"), parse],
      [label("Working directory"), directory],
      [label("Overall timeout"), timeout],
    ])
    grid.rowSpacing = 9
    grid.columnSpacing = 10
    grid.column(at: 0).xPlacement = .trailing
    grid.row(at: 4).yPlacement = .top
    let guide =
      "Commands are stored as argv and run as your macOS user. Enter one sign-in command per line. "
      + "The credential command runs privately. If set, the parse command reads its output and "
      + "prints only the secret. Test Command may run sign-in and retry. It never saves or shows the secret. "
      + "Name and scopes are required to add."
    let response = await FormSheet.run(
      on: parent, title: "Configure On-Demand Commands", message: guide, grid: grid,
      initial: name, actions: .init(primary: "Review & Add", secondary: "Test Command"))
    guard response == .alertFirstButtonReturn || response == .alertSecondButtonReturn else {
      return .cancel
    }

    let result = CommandProviderFormResult(
      name: name.stringValue.trimmingCharacters(in: .whitespaces),
      scopes: splitList(scopes.stringValue),
      envNames: splitList(env.stringValue),
      header: header.stringValue.trimmingCharacters(in: .whitespaces),
      interactive: interactiveText.string.components(separatedBy: .newlines)
        .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty },
      capture: capture.stringValue.trimmingCharacters(in: .whitespaces),
      parse: parse.stringValue.trimmingCharacters(in: .whitespaces),
      workingDirectory: directory.stringValue.trimmingCharacters(in: .whitespaces),
      timeout: timeout.stringValue.trimmingCharacters(in: .whitespaces))
    return response == .alertFirstButtonReturn ? .add(result) : .testCommand(result)
  }

  private static func splitList(_ value: String) -> [String] {
    value.split(whereSeparator: { $0 == "," || $0 == " " })
      .map { String($0).trimmingCharacters(in: .whitespaces) }
      .filter { !$0.isEmpty }
  }
}
