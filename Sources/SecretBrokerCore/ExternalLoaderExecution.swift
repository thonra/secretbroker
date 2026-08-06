import CryptoKit
import Foundation

public enum ExternalLoaderOperation: String, Sendable {
  case load
  case authenticate
}

public enum ExternalLoaderTrigger: String, Sendable {
  case startup
  case scheduled
  case manual
  case demand
  case test
}

public enum ExternalLoaderFailureKind: String, Sendable {
  case authenticationRequired = "authentication-required"
  case temporarilyUnavailable = "temporarily-unavailable"
  case notFound = "not-found"
  case accessDenied = "access-denied"
  case invalidResponse = "invalid-response"
  case failed
}

/// A loader's versioned control result. Keep this typed inside the process so
/// refresh and interaction policy never depends on parsing RPC error details.
public struct ExternalLoaderFailure: Error, Sendable {
  public let kind: ExternalLoaderFailureKind
  public let exitCode: Int32

  public init(kind: ExternalLoaderFailureKind, exitCode: Int32) {
    self.kind = kind
    self.exitCode = exitCode
  }

  public var responseError: SBError {
    let message: String
    switch kind {
    case .authenticationRequired:
      message = "external secret authentication is required"
    case .temporarilyUnavailable:
      message = "external secret source is temporarily unavailable"
    case .notFound:
      message = "external secret was not found"
    case .accessDenied:
      message = "external secret access was denied"
    case .invalidResponse:
      message = "external secret source returned an invalid response"
    case .failed:
      message = "external secret loader failed"
    }
    return SBError(.credentialExpired, message)
  }
}

/// Runs an approved External Secret loader as an isolated child process. The
/// daemon and signed Terminal helper share this implementation so hash checks,
/// managed-source handling, limits, and exit-code semantics remain identical.
public enum ExternalLoaderExecution {
  public static let authenticationRequiredExit: Int32 = 20
  public static let temporarilyUnavailableExit: Int32 = 21
  public static let notFoundExit: Int32 = 22
  public static let accessDeniedExit: Int32 = 23
  public static let invalidResponseExit: Int32 = 24

  public static func environment(
    reference: String, configuration: [String: String],
    operation: ExternalLoaderOperation, trigger: ExternalLoaderTrigger,
    interactionAllowed: Bool
  ) throws -> [String: String] {
    var environment = CommandExecution.minimalEnvironment()
    environment["SECRETBROKER_EXTERNAL_PROTOCOL"] = Contract.externalLoaderProtocol
    environment["SECRETBROKER_EXTERNAL_OPERATION"] = operation.rawValue
    environment["SECRETBROKER_EXTERNAL_TRIGGER"] = trigger.rawValue
    environment["SECRETBROKER_EXTERNAL_INTERACTION"] = interactionAllowed ? "1" : "0"
    environment["SECRETBROKER_EXTERNAL_REFERENCE"] = reference
    let data = try WireJSON.encoder.encode(configuration)
    guard let json = String(data: data, encoding: .utf8) else {
      throw SBError(.internal, "external loader configuration could not be encoded")
    }
    environment["SECRETBROKER_EXTERNAL_CONFIG_JSON"] = json
    return environment
  }

  public static func load(
    program: ResolvedExternalLoaderProgram, parse: ResolvedCommandStep?,
    environment: [String: String], deadline: Date,
    cancellation: CommandCancellation
  ) throws -> String {
    try withMaterializedProgram(program) { command in
      let loaded = try CommandExecution.run(
        command, interactive: false, workingDirectory: program.workingDirectory,
        deadline: deadline, cancellation: cancellation, environment: environment)
      try validateLoadResult(loaded)
      guard let parse else {
        return try CommandExecution.credential(from: loaded, commandName: "loader")
      }
      let raw = try CommandExecution.capturedOutput(from: loaded, commandName: "loader")
      let parsed = try CommandExecution.run(
        parse, interactive: false, workingDirectory: program.workingDirectory,
        deadline: deadline, cancellation: cancellation, input: raw,
        environment: environment)
      return try CommandExecution.credential(from: parsed, commandName: "parse")
    }
  }

  public static func authenticate(
    program: ResolvedExternalLoaderProgram, environment: [String: String],
    deadline: Date, cancellation: CommandCancellation
  ) throws -> CommandExecutionResult {
    try withMaterializedProgram(program) { command in
      try CommandExecution.run(
        command, interactive: true, workingDirectory: program.workingDirectory,
        deadline: deadline, cancellation: cancellation, environment: environment)
    }
  }

  public static func contentSHA256(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }

  private static func validateLoadResult(_ result: CommandExecutionResult) throws {
    if result.exitCode == 0 { return }
    if result.cancelled {
      throw SBError(.approvalDenied, "external secret loading was cancelled")
    }
    if result.timedOut {
      throw SBError(.approvalTimeout, "external secret loader timed out")
    }
    let kind: ExternalLoaderFailureKind
    switch result.exitCode {
    case authenticationRequiredExit:
      kind = .authenticationRequired
    case temporarilyUnavailableExit:
      kind = .temporarilyUnavailable
    case notFoundExit:
      kind = .notFound
    case accessDeniedExit:
      kind = .accessDenied
    case invalidResponseExit:
      kind = .invalidResponse
    default:
      kind = .failed
    }
    throw ExternalLoaderFailure(kind: kind, exitCode: result.exitCode)
  }

  private static func withMaterializedProgram<T>(
    _ program: ResolvedExternalLoaderProgram,
    _ body: (ResolvedCommandStep) throws -> T
  ) throws -> T {
    try verify(program)
    guard let source = program.managedSource else {
      guard !program.command.arguments.contains("{source}") else {
        throw SBError(.invalidArgs, "loader uses {source} without managed code")
      }
      return try body(program.command)
    }
    let directory = FileManager.default.temporaryDirectory
      .appendingPathComponent("secretbroker-loader-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(
      at: directory, withIntermediateDirectories: false,
      attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let sourceURL = directory.appendingPathComponent("loader.\(source.fileExtension)")
    try Data(source.contents.utf8).write(to: sourceURL, options: [.atomic])
    try FileManager.default.setAttributes(
      [.posixPermissions: 0o600], ofItemAtPath: sourceURL.path)
    var command = program.command
    command.arguments = command.arguments.map { $0 == "{source}" ? sourceURL.path : $0 }
    return try body(command)
  }

  private static func verify(_ program: ResolvedExternalLoaderProgram) throws {
    if let source = program.managedSource {
      guard let expected = program.managedSourceSHA256,
        contentSHA256(Data(source.contents.utf8)) == expected
      else {
        throw SBError(.policyForbidden, "managed loader code changed after approval")
      }
    }
    for artifact in program.artifacts {
      guard try CommandExecution.executableSHA256(artifact.path) == artifact.sha256 else {
        throw SBError(.policyForbidden, "loader artifact changed after approval")
      }
    }
  }
}
