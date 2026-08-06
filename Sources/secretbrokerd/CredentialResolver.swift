import CryptoKit
import Darwin
import Foundation
import SecretBrokerChrome
import SecretBrokerCore

struct ResolvedCredential {
  let credential: CredentialSet
  let cookies: [Cookie]
  let token: String?
  let fingerprint: String
}

struct ResolvedCommandRecipe {
  let credential: CredentialSet
  let interactive: [ResolvedCommandStep]
  let capture: ResolvedCommandStep
  let parse: ResolvedCommandStep?
  let workingDirectory: String?
  let timeoutSeconds: Int
  let fingerprint: String
  let summary: String
}

struct ResolvedExternalSecretRecipe {
  let record: ExternalSecretRecord
  let program: ResolvedExternalLoaderProgram
  let parse: ResolvedCommandStep?
  let fingerprint: String
  let summary: String
}

struct ResolvedExternalLoaderDefinition {
  let definition: ExternalLoaderDefinition
  let program: ResolvedExternalLoaderProgram
  let defaultParse: ResolvedCommandStep?
  let fingerprint: String
  let summary: String
}

enum PreparedCredentialSource {
  case ready(ResolvedCredential)
  case command(ResolvedCommandRecipe)

  var credential: CredentialSet {
    switch self {
    case .ready(let resolved): return resolved.credential
    case .command(let recipe): return recipe.credential
    }
  }

  var fingerprint: String {
    switch self {
    case .ready(let resolved): return resolved.fingerprint
    case .command(let recipe): return recipe.fingerprint
    }
  }
}

/// Resolves stored, browser-backed, and command-backed credentials into a
/// common representation. Preparing a command source validates and fingerprints
/// its recipe but never executes it; execution begins only after approval.
final class CredentialResolver {
  func prepareExternalLoaderRegistration(
    loader: ExternalLoaderDefinition
  ) throws -> ResolvedExternalLoaderDefinition {
    let source = ExternalSecretSource(
      provider: "Reusable Loader", reference: loader.name,
      loader: ExternalLoaderBinding(
        loaderID: loader.id, approvedRevision: loader.revision),
      parseMode: .loaderDefault)
    let record = ExternalSecretRecord(
      id: "loader-definition", revision: loader.revision, name: loader.name,
      scopes: ["loader.invalid"], createdAt: loader.createdAt, source: source)
    let resolved = try resolveExternal(
      record: record, loader: loader, bindProgramHashes: true,
      bindArtifactHashes: true, bindCustomParseHash: false)
    let bound = ExternalLoaderDefinition(
      id: loader.id, revision: loader.revision, name: loader.name,
      program: ExternalLoaderProgram(
        command: storedStep(resolved.program.command),
        managedSource: resolved.program.managedSource,
        artifacts: resolved.program.artifacts.map {
          ExternalArtifactBinding(path: $0.path, sha256: $0.sha256)
        }, workingDirectory: resolved.program.workingDirectory,
        timeoutSeconds: resolved.program.timeoutSeconds),
      defaultParse: resolved.parse.map(storedStep), createdAt: loader.createdAt,
      updatedAt: loader.updatedAt)
    return ResolvedExternalLoaderDefinition(
      definition: bound, program: resolved.program,
      defaultParse: resolved.parse, fingerprint: resolved.fingerprint,
      summary: loaderSummary(
        name: bound.name, program: resolved.program, parse: resolved.parse))
  }

  func prepareExternalRegistration(
    record: ExternalSecretRecord, loader: ExternalLoaderDefinition
  ) throws -> (record: ExternalSecretRecord, recipe: ResolvedExternalSecretRecipe) {
    let unbound = try resolveExternal(
      record: record, loader: loader, bindProgramHashes: false,
      bindArtifactHashes: false, bindCustomParseHash: true)
    var boundRecord = record
    if boundRecord.source.parseMode == .custom {
      boundRecord.source.parse = unbound.parse.map(storedStep)
    }
    let recipe = ResolvedExternalSecretRecipe(
      record: boundRecord, program: unbound.program, parse: unbound.parse,
      fingerprint: unbound.fingerprint, summary: unbound.summary)
    return (boundRecord, recipe)
  }

  func resolveExternal(
    record: ExternalSecretRecord, loader: ExternalLoaderDefinition
  ) throws -> ResolvedExternalSecretRecipe {
    try resolveExternal(
      record: record, loader: loader, bindProgramHashes: false,
      bindArtifactHashes: false, bindCustomParseHash: false)
  }

  func prepareCommandRegistration(
    credential: CredentialSet
  ) throws -> (credential: CredentialSet, recipe: ResolvedCommandRecipe) {
    guard let source = credential.commandSource else {
      throw SBError(.invalidArgs, "command source required")
    }
    let unbound = try resolveCommand(
      credential: credential, source: source, bindExecutableHashes: true)
    var boundCredential = credential
    boundCredential.commandSource = CommandCredentialSource(
      capture: storedStep(unbound.capture),
      interactive: unbound.interactive.map(storedStep),
      parse: unbound.parse.map(storedStep),
      workingDirectory: unbound.workingDirectory,
      timeoutSeconds: unbound.timeoutSeconds)
    let boundRecipe = ResolvedCommandRecipe(
      credential: boundCredential, interactive: unbound.interactive,
      capture: unbound.capture, parse: unbound.parse,
      workingDirectory: unbound.workingDirectory,
      timeoutSeconds: unbound.timeoutSeconds, fingerprint: unbound.fingerprint,
      summary: unbound.summary)
    return (boundCredential, boundRecipe)
  }

  func prepare(credential: CredentialSet, scope: Scope) throws -> PreparedCredentialSource {
    if let commandSource = credential.commandSource {
      return .command(
        try resolveCommand(
          credential: credential, source: commandSource, bindExecutableHashes: false))
    }

    let cookies: [Cookie]
    if let live = credential.live {
      let result = try ChromeCookieStore.fetchResult(
        scope: scope, profile: live.profile,
        browser: Browser(rawValue: live.browser) ?? .chrome)
      if result.decryptionFailures > 0 {
        log(
          "WARNING: skipped \(result.decryptionFailures) undecryptable cookie(s) "
            + "for \(scope.raw) from \(live.browser):\(live.profile)")
      }
      cookies = result.cookies
    } else {
      cookies = credential.cookies.filter {
        scope.matches(cookieHost: $0.host, cookiePath: $0.path) && !$0.isExpired
      }
    }
    if credential.type == .cookieSet && cookies.isEmpty {
      throw SBError(.credentialExpired, "no live cookies for '\(scope.raw)'")
    }
    return .ready(
      ResolvedCredential(
        credential: credential, cookies: cookies, token: credential.tokenValue,
        fingerprint: credentialFingerprint(
          credential, cookies: cookies, token: credential.tokenValue)))
  }

  func withToken(_ recipe: ResolvedCommandRecipe, token: String) -> ResolvedCredential {
    ResolvedCredential(
      credential: recipe.credential, cookies: [], token: token,
      fingerprint: credentialFingerprint(recipe.credential, cookies: [], token: token))
  }

  func withToken(_ recipe: ResolvedExternalSecretRecipe, token: String) -> ResolvedCredential {
    let record = recipe.record
    let credential = CredentialSet(
      id: record.id, name: record.name, type: .token, scopes: record.scopes,
      source: "external", sensitive: true, createdAt: record.createdAt,
      lastUsedAt: record.lastUsedAt, injectEnv: record.injectEnv,
      injectHeader: record.injectHeader)
    return ResolvedCredential(
      credential: credential, cookies: [], token: token,
      fingerprint: credentialFingerprint(credential, cookies: [], token: token))
  }

  private func resolveExternal(
    record: ExternalSecretRecord, loader: ExternalLoaderDefinition,
    bindProgramHashes: Bool, bindArtifactHashes: Bool,
    bindCustomParseHash: Bool
  ) throws -> ResolvedExternalSecretRecipe {
    let source = record.source
    guard source.loader.loaderID == loader.id,
      source.loader.approvedRevision == loader.revision
    else {
      throw SBError(.policyForbidden, "external secret loader revision is not approved")
    }
    try validateText(loader.name, label: "external loader name", limit: 256)
    try validateText(source.provider, label: "external provider", limit: 256)
    try validateText(source.reference, label: "external reference", limit: 4_096)
    guard source.configuration.count <= 64 else {
      throw SBError(.invalidArgs, "external configuration may contain at most 64 entries")
    }
    var configurationBytes = 0
    for (key, value) in source.configuration {
      try validateText(key, label: "external configuration key", limit: 256)
      guard value.utf8.count <= 16_384, !value.contains("\0") else {
        throw SBError(.invalidArgs, "invalid external configuration value")
      }
      configurationBytes += key.utf8.count + value.utf8.count
    }
    guard configurationBytes <= 65_536 else {
      throw SBError(.invalidArgs, "external configuration exceeds 64 KiB")
    }
    guard (5...300).contains(loader.program.timeoutSeconds) else {
      throw SBError(.invalidArgs, "external loader timeout must be between 5 and 300 seconds")
    }
    if let interval = source.refresh.intervalSeconds, !(60...604_800).contains(interval) {
      throw SBError(.invalidArgs, "refresh interval must be between 60 seconds and 7 days")
    }
    guard (0...2_592_000).contains(source.refresh.maxStalenessSeconds) else {
      throw SBError(.invalidArgs, "maximum staleness must be between 0 and 30 days")
    }
    guard loader.program.artifacts.count <= 32 else {
      throw SBError(.invalidArgs, "external loader may bind at most 32 artifacts")
    }

    let command = try resolveStep(
      loader.program.command, bindExecutableHash: bindProgramHashes)
    let selectedParse: CommandStep?
    switch source.parseMode {
    case .loaderDefault:
      guard source.parse == nil else {
        throw SBError(.invalidArgs, "custom parse command requires custom parse mode")
      }
      selectedParse = loader.defaultParse
    case .none:
      guard source.parse == nil else {
        throw SBError(.invalidArgs, "parse command must be empty when parsing is disabled")
      }
      selectedParse = nil
    case .custom:
      guard source.parse != nil else {
        throw SBError(.invalidArgs, "custom parse command required")
      }
      selectedParse = source.parse
    }
    let parse = try selectedParse.map {
      try resolveStep(
        $0,
        bindExecutableHash: source.parseMode == .custom
          ? bindCustomParseHash : bindProgramHashes)
    }
    let workingDirectory = try resolveWorkingDirectory(loader.program.workingDirectory)
    let managedHash: String?
    if let managed = loader.program.managedSource {
      try validateText(managed.language, label: "loader language", limit: 64)
      guard managed.fileExtension.count <= 16,
        managed.fileExtension.allSatisfy({ $0.isLetter || $0.isNumber })
      else {
        throw SBError(.invalidArgs, "managed source file extension must be alphanumeric")
      }
      guard !managed.contents.isEmpty, managed.contents.utf8.count <= 262_144,
        !managed.contents.contains("\0")
      else {
        throw SBError(.invalidArgs, "managed loader source must be 1 byte to 256 KiB")
      }
      guard command.arguments.filter({ $0 == "{source}" }).count == 1 else {
        throw SBError(
          .invalidArgs,
          "managed loader command must contain exactly one {source} argument")
      }
      managedHash = ExternalLoaderExecution.contentSHA256(Data(managed.contents.utf8))
    } else {
      guard !command.arguments.contains("{source}") else {
        throw SBError(.invalidArgs, "{source} requires managed loader source")
      }
      managedHash = nil
    }

    var artifactBindings = loader.program.artifacts
    let requiredArtifacts = try requiredCodeArtifacts(
      command: command, managedSource: loader.program.managedSource,
      workingDirectory: workingDirectory)
    let declaredCanonical = Set(
      artifactBindings.map {
        URL(fileURLWithPath: $0.path).resolvingSymlinksInPath().standardizedFileURL.path
      })
    if bindArtifactHashes {
      for path in requiredArtifacts where !declaredCanonical.contains(path) {
        artifactBindings.append(ExternalArtifactBinding(path: path))
      }
    } else if !requiredArtifacts.allSatisfy(declaredCanonical.contains) {
      throw SBError(
        .policyForbidden,
        "interpreted loader code is missing its approved artifact binding; register it again")
    }
    guard artifactBindings.count <= 32 else {
      throw SBError(.invalidArgs, "external loader may bind at most 32 artifacts")
    }
    let artifacts = try artifactBindings.map {
      try resolveArtifact($0, bindHash: bindArtifactHashes)
    }
    var components = [
      record.id, record.revision, record.name,
      record.scopes.sorted().joined(separator: ","), source.provider,
      source.reference, loader.id, loader.revision, loader.name,
      "\(loader.program.timeoutSeconds)", workingDirectory ?? "-",
      source.refresh.loadOnStart ? "1" : "0",
      source.refresh.loadOnDemand ? "1" : "0",
      source.refresh.intervalSeconds.map(String.init) ?? "-",
      "\(source.refresh.maxStalenessSeconds)", command.executable,
      command.executableSHA256,
    ]
    components += command.arguments
    for key in source.configuration.keys.sorted() {
      components += [key, source.configuration[key] ?? ""]
    }
    components.append(managedHash ?? "-")
    for artifact in artifacts.sorted(by: { $0.path < $1.path }) {
      components += [artifact.path, artifact.sha256]
    }
    if let parse {
      components += [parse.executable, parse.executableSHA256]
      components += parse.arguments
    }
    let fingerprint = sha256(components.joined(separator: "\u{1f}"))

    var lines = [
      "Provider: \(sanitizedDisplay(source.provider))",
      "Reference: \(sanitizedDisplay(source.reference))",
      "Scopes: \(record.scopes.map(sanitizedDisplay).joined(separator: ", "))",
      "Loader: \(sanitizedDisplay(loader.name)) (revision \(loader.revision))",
      "Command: \(display(command))",
      "  SHA-256: \(command.executableSHA256)",
      "Timeout: \(loader.program.timeoutSeconds)s",
      "Load when app starts: \(source.refresh.loadOnStart ? "yes" : "no")",
      "Load when requested: \(source.refresh.loadOnDemand ? "yes" : "no")",
      "Scheduled refresh: \(source.refresh.intervalSeconds.map { "\($0)s" } ?? "off")",
      "Maximum staleness: \(source.refresh.maxStalenessSeconds)s",
      "Exec environment aliases: \(record.injectEnv?.joined(separator: ", ") ?? "none")",
      "Exec always injects: SECRETBROKER_TOKEN",
      "Proxy header injection: \(record.injectHeader ?? "Authorization: Bearer (default)")",
    ]
    if let managedHash {
      lines.append("Managed source SHA-256: \(managedHash)")
    }
    for artifact in artifacts {
      lines.append("Artifact: \(sanitizedDisplay(artifact.path))")
      lines.append("  SHA-256: \(artifact.sha256)")
    }
    if let parse {
      lines.append("Parse: \(display(parse))")
      lines.append("  SHA-256: \(parse.executableSHA256)")
    }
    if let workingDirectory {
      lines.append("Working directory: \(sanitizedDisplay(workingDirectory))")
    }
    let summary = lines.joined(separator: "\n")
    guard summary.utf8.count <= 8_192 else {
      throw SBError(.invalidArgs, "external loader display exceeds 8192 bytes")
    }
    let program = ResolvedExternalLoaderProgram(
      command: command, managedSource: loader.program.managedSource,
      managedSourceSHA256: managedHash, artifacts: artifacts,
      workingDirectory: workingDirectory, timeoutSeconds: loader.program.timeoutSeconds)
    return ResolvedExternalSecretRecipe(
      record: record, program: program, parse: parse,
      fingerprint: fingerprint, summary: summary)
  }

  private func loaderSummary(
    name: String, program: ResolvedExternalLoaderProgram,
    parse: ResolvedCommandStep?
  ) -> String {
    var lines = [
      "Loader: \(sanitizedDisplay(name))",
      "Command: \(display(program.command))",
      "  SHA-256: \(program.command.executableSHA256)",
      "Timeout: \(program.timeoutSeconds)s",
    ]
    if let hash = program.managedSourceSHA256 {
      lines.append("Managed source SHA-256: \(hash)")
    }
    for artifact in program.artifacts {
      lines.append("Artifact: \(sanitizedDisplay(artifact.path))")
      lines.append("  SHA-256: \(artifact.sha256)")
    }
    if let parse {
      lines.append("Default parse: \(display(parse))")
      lines.append("  SHA-256: \(parse.executableSHA256)")
    }
    if let workingDirectory = program.workingDirectory {
      lines.append("Working directory: \(sanitizedDisplay(workingDirectory))")
    }
    return lines.joined(separator: "\n")
  }

  /// Bind the primary code file when an approved interpreter invocation names
  /// one. Inline programs (`-c`, `-e`) are already bound by the approved argv.
  private func requiredCodeArtifacts(
    command: ResolvedCommandStep, managedSource: ManagedLoaderSource?,
    workingDirectory: String?
  ) throws -> [String] {
    guard managedSource == nil else { return [] }
    let executable = URL(fileURLWithPath: command.executable).lastPathComponent.lowercased()
    let interpreted = [
      "bash", "zsh", "sh", "dash", "ksh", "fish", "python", "python3",
      "ruby", "perl", "node", "deno", "java",
    ]
    guard interpreted.contains(executable) else { return [] }

    let arguments = command.arguments
    let candidate: String?
    if executable == "java", let jarIndex = arguments.firstIndex(of: "-jar") {
      guard arguments.indices.contains(jarIndex + 1) else {
        throw SBError(.invalidArgs, "java -jar requires a JAR path")
      }
      candidate = arguments[jarIndex + 1]
    } else if ["bash", "zsh", "sh", "dash", "ksh", "fish"].contains(executable),
      arguments.contains(where: { $0 == "-c" || $0 == "-lc" })
    {
      candidate = nil
    } else if ["python", "python3"].contains(executable),
      arguments.contains(where: { $0 == "-c" || $0 == "-m" })
    {
      candidate = nil
    } else if ["ruby", "perl", "node"].contains(executable),
      arguments.contains(where: { $0 == "-e" || $0 == "-p" })
    {
      candidate = nil
    } else if executable == "deno", let runIndex = arguments.firstIndex(of: "run") {
      candidate = arguments.dropFirst(runIndex + 1).first(where: { !$0.hasPrefix("-") })
    } else {
      candidate = arguments.first(where: { !$0.hasPrefix("-") })
    }
    guard let candidate else { return [] }
    let looksLikeCodePath =
      candidate.contains("/")
      || ["sh", "zsh", "py", "rb", "pl", "js", "mjs", "java", "jar"]
        .contains(URL(fileURLWithPath: candidate).pathExtension.lowercased())
    guard looksLikeCodePath else { return [] }
    let absolute: String
    if candidate.hasPrefix("/") {
      absolute = candidate
    } else if let workingDirectory {
      absolute =
        URL(fileURLWithPath: workingDirectory)
        .appendingPathComponent(candidate).path
    } else {
      throw SBError(
        .invalidArgs,
        "interpreted loader code must use an absolute path or an approved working directory")
    }
    return [
      URL(fileURLWithPath: absolute).resolvingSymlinksInPath().standardizedFileURL.path
    ]
  }

  private func resolveArtifact(
    _ artifact: ExternalArtifactBinding, bindHash: Bool
  ) throws -> ResolvedExternalArtifact {
    try validateText(artifact.path, label: "external artifact path", limit: 4_096)
    guard artifact.path.hasPrefix("/") else {
      throw SBError(.invalidArgs, "external artifact path must be absolute")
    }
    let canonical = URL(fileURLWithPath: artifact.path)
      .resolvingSymlinksInPath().standardizedFileURL.path
    let attributes: [FileAttributeKey: Any]
    do {
      attributes = try FileManager.default.attributesOfItem(atPath: canonical)
    } catch {
      throw SBError(.invalidArgs, "external artifact does not exist")
    }
    guard attributes[.type] as? FileAttributeType == .typeRegular else {
      throw SBError(.invalidArgs, "external artifact must be a regular file")
    }
    let owner = (attributes[.ownerAccountID] as? NSNumber)?.uint32Value
    let mode = (attributes[.posixPermissions] as? NSNumber)?.uint16Value ?? 0
    guard owner == 0 || owner == getuid(), mode & 0o022 == 0 else {
      throw SBError(
        .policyForbidden,
        "external artifacts must be owned by root/current user and not group/world writable")
    }
    let digest: String
    if bindHash {
      digest = try CommandExecution.executableSHA256(canonical)
    } else {
      guard canonical == artifact.path, let stored = artifact.sha256,
        stored.count == 64, stored.allSatisfy({ $0.isHexDigit })
      else {
        throw SBError(
          .policyForbidden,
          "external artifact is missing its approved content binding; register it again")
      }
      digest = stored.lowercased()
    }
    return ResolvedExternalArtifact(path: canonical, sha256: digest)
  }

  private func resolveCommand(
    credential: CredentialSet, source: CommandCredentialSource,
    bindExecutableHashes: Bool
  ) throws -> ResolvedCommandRecipe {
    guard credential.type == .token else {
      throw SBError(.invalidArgs, "command providers support non-cookie secrets only")
    }
    guard credential.tokenValue == nil, credential.live == nil, credential.cookies.isEmpty else {
      throw SBError(.invalidArgs, "command provider cannot also store credential material")
    }
    guard source.interactive.count <= 8 else {
      throw SBError(.invalidArgs, "at most 8 Sign-in commands are allowed")
    }
    guard (30...3_600).contains(source.timeoutSeconds) else {
      throw SBError(.invalidArgs, "provider timeout must be between 30 and 3600 seconds")
    }
    let interactive = try source.interactive.map {
      try resolveStep($0, bindExecutableHash: bindExecutableHashes)
    }
    let capture = try resolveStep(source.capture, bindExecutableHash: bindExecutableHashes)
    let parse = try source.parse.map {
      try resolveStep($0, bindExecutableHash: bindExecutableHashes)
    }
    let workingDirectory = try resolveWorkingDirectory(source.workingDirectory)

    var components = [
      credential.id, credential.type.rawValue,
      credential.scopes.sorted().joined(separator: ","),
      workingDirectory ?? "-", "\(source.timeoutSeconds)",
    ]
    for step in interactive + [capture] + (parse.map { [$0] } ?? []) {
      components += [step.executable, step.executableSHA256]
      components += step.arguments
      components.append("\u{0}")
    }
    let fingerprint = sha256(components.joined(separator: "\u{1f}"))

    var lines = interactive.enumerated().flatMap {
      [
        "Sign-in \($0.offset + 1): \(display($0.element))",
        "  SHA-256: \($0.element.executableSHA256)",
      ]
    }
    lines.append("Credential: \(display(capture))")
    lines.append("  SHA-256: \(capture.executableSHA256)")
    if let parse {
      lines.append("Parse: \(display(parse))")
      lines.append("  SHA-256: \(parse.executableSHA256)")
    }
    if let workingDirectory {
      lines.append("Working directory: \(sanitizedDisplay(workingDirectory))")
    }
    let summary = lines.joined(separator: "\n")
    guard summary.utf8.count <= 4_096 else {
      throw SBError(.invalidArgs, "provider recipe display exceeds 4096 bytes")
    }
    return ResolvedCommandRecipe(
      credential: credential, interactive: interactive, capture: capture, parse: parse,
      workingDirectory: workingDirectory, timeoutSeconds: source.timeoutSeconds,
      fingerprint: fingerprint, summary: summary)
  }

  private func resolveStep(
    _ step: CommandStep, bindExecutableHash: Bool
  ) throws -> ResolvedCommandStep {
    try validateText(step.executable, label: "provider executable", limit: 4_096)
    guard step.executable.hasPrefix("/") else {
      throw SBError(.invalidArgs, "provider executable must be an absolute path")
    }
    guard step.arguments.count <= 64 else {
      throw SBError(.invalidArgs, "provider command may have at most 64 arguments")
    }
    var total = step.executable.utf8.count
    for argument in step.arguments {
      try validateText(argument, label: "provider argument", limit: 4_096)
      total += argument.utf8.count
    }
    guard total <= 65_536 else {
      throw SBError(.invalidArgs, "provider command exceeds 64 KiB")
    }

    let canonical = URL(fileURLWithPath: step.executable)
      .resolvingSymlinksInPath().standardizedFileURL.path
    let attributes: [FileAttributeKey: Any]
    do {
      attributes = try FileManager.default.attributesOfItem(atPath: canonical)
    } catch {
      throw SBError(.invalidArgs, "provider executable does not exist")
    }
    guard attributes[.type] as? FileAttributeType == .typeRegular,
      FileManager.default.isExecutableFile(atPath: canonical)
    else {
      throw SBError(.invalidArgs, "provider executable is not an executable regular file")
    }
    let owner = (attributes[.ownerAccountID] as? NSNumber)?.uint32Value
    let mode = (attributes[.posixPermissions] as? NSNumber)?.uint16Value ?? 0
    guard owner == 0 || owner == getuid() else {
      throw SBError(
        .policyForbidden, "provider executable must be owned by root or the current user")
    }
    guard mode & 0o022 == 0 else {
      throw SBError(.policyForbidden, "provider executable must not be group/world writable")
    }
    let executableHash: String
    if bindExecutableHash {
      executableHash = try CommandExecution.executableSHA256(canonical)
    } else {
      guard canonical == step.executable, let stored = step.executableSHA256,
        stored.count == 64,
        stored.allSatisfy({ $0.isHexDigit })
      else {
        throw SBError(
          .policyForbidden,
          "command provider is missing its approved executable binding; register it again")
      }
      executableHash = stored.lowercased()
    }
    return ResolvedCommandStep(
      executable: canonical, arguments: step.arguments,
      executableSHA256: executableHash)
  }

  private func storedStep(_ step: ResolvedCommandStep) -> CommandStep {
    CommandStep(
      executable: step.executable, arguments: step.arguments,
      executableSHA256: step.executableSHA256)
  }

  private func resolveWorkingDirectory(_ value: String?) throws -> String? {
    guard let value, !value.isEmpty else { return nil }
    try validateText(value, label: "provider working directory", limit: 4_096)
    guard value.hasPrefix("/") else {
      throw SBError(.invalidArgs, "provider working directory must be an absolute path")
    }
    let canonical = URL(fileURLWithPath: value)
      .resolvingSymlinksInPath().standardizedFileURL.path
    var directory: ObjCBool = false
    guard FileManager.default.fileExists(atPath: canonical, isDirectory: &directory),
      directory.boolValue
    else {
      throw SBError(.invalidArgs, "provider working directory does not exist")
    }
    return canonical
  }

  private func validateText(_ value: String, label: String, limit: Int) throws {
    guard !value.isEmpty, value.utf8.count <= limit,
      !value.unicodeScalars.contains(where: {
        switch $0.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator: return true
        default: return false
        }
      })
    else { throw SBError(.invalidArgs, "invalid \(label)") }
  }

  private func display(_ step: ResolvedCommandStep) -> String {
    ([step.executable] + step.arguments).map(shellQuoted).joined(separator: " ")
  }

  private func shellQuoted(_ raw: String) -> String {
    let value = sanitizedDisplay(raw)
    guard !value.isEmpty else { return "''" }
    let safe = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "_-./:"))
    if value.unicodeScalars.allSatisfy({ safe.contains($0) }) { return value }
    return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
  }

  private func credentialFingerprint(
    _ credential: CredentialSet, cookies: [Cookie], token: String?
  ) -> String {
    var components = [
      credential.id, credential.type.rawValue,
      credential.scopes.sorted().joined(separator: ","), token ?? "",
    ]
    components.append(
      contentsOf:
        cookies
        .sorted { ($0.host, $0.path, $0.name) < ($1.host, $1.path, $1.name) }
        .map { "\($0.host)\u{0}\($0.path)\u{0}\($0.name)\u{0}\($0.value)" })
    return sha256(components.joined(separator: "\u{1f}"))
  }

  private func sha256(_ value: String) -> String {
    SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
  }
}
