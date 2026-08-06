import Foundation

/// Parse a user-entered command line into argv without invoking a shell.
/// Supports whitespace, single/double quotes, and backslash escaping only.
public func parseCommandLine(_ input: String) throws -> [String] {
  enum Quote { case single, double }
  var quote: Quote?
  var escaped = false
  var current = ""
  var args: [String] = []
  var started = false

  func finish() {
    if started {
      args.append(current)
      current = ""
      started = false
    }
  }

  for character in input {
    if escaped {
      current.append(character)
      started = true
      escaped = false
      continue
    }
    switch quote {
    case .single:
      if character == "'" { quote = nil } else { current.append(character) }
      started = true
    case .double:
      if character == "\"" {
        quote = nil
      } else if character == "\\" {
        escaped = true
      } else {
        current.append(character)
      }
      started = true
    case nil:
      if character == "\\" {
        escaped = true
        started = true
      } else if character == "'" {
        quote = .single
        started = true
      } else if character == "\"" {
        quote = .double
        started = true
      } else if character.isWhitespace {
        finish()
      } else {
        current.append(character)
        started = true
      }
    }
  }

  guard quote == nil, !escaped else {
    throw SBError(.invalidArgs, "unterminated quote or escape in command")
  }
  finish()
  guard !args.isEmpty else { throw SBError(.invalidArgs, "command is empty") }
  return args
}

public func commandStep(from input: String) throws -> CommandStep {
  let argv = try parseCommandLine(input)
  return CommandStep(executable: argv[0], arguments: Array(argv.dropFirst()))
}

/// Render a command step so `parseCommandLine` recovers the same argv without
/// invoking a shell.
public func formatCommandLine(_ step: CommandStep) -> String {
  ([step.executable] + step.arguments).map(formatCommandArgument).joined(separator: " ")
}

private func formatCommandArgument(_ value: String) -> String {
  guard !value.isEmpty else { return "''" }
  let safe = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "_-./:{}"))
  if value.unicodeScalars.allSatisfy({ safe.contains($0) }) { return value }
  return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
}
