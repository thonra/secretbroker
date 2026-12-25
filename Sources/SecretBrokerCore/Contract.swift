import Foundation

public enum Contract {
  public static let version = "0.1"
  public static let serverName = "secretbrokerd/0.1"
  public static let commandProviderCapability = "command-provider-v1"
  public static let externalSecretCapability = "external-secret-v1"
  public static let externalLoaderLibraryCapability = "external-loader-library-v1"
  public static let managementApprovalCapability = "management-approval-v1"
  public static let activeGrantsCapability = "active-grants-v1"
  /// One command with several credentials. Also declared by the daemon.
  public static let multipleCredentialsCapability = "multiple-credentials-v1"
  /// A window that shows a task before it starts. Also declared by the daemon.
  public static let taskApprovalCapability = "task-approval-v1"
  /// The same for tasks that do more than push.
  public static let taskPullRequestCapability = "task-pull-request-v1"
  public static let daemonCapabilities = [
    multipleCredentialsCapability, taskApprovalCapability, taskPullRequestCapability,
  ]
  public static let maxCredentialsPerCommand = 8
  public static let maxEnvironmentNames = 32
  public static let appCapabilities = [
    commandProviderCapability, externalSecretCapability, externalLoaderLibraryCapability,
    managementApprovalCapability, activeGrantsCapability, multipleCredentialsCapability,
    taskApprovalCapability, taskPullRequestCapability,
  ]
  public static let externalLoaderProtocol = "secretbroker.external-loader.v1"
  public static let maxCommandOutputBytes = 65_536
  public static let acquisitionLeaseSecs = 5
  public static let acquisitionTombstoneSecs = 30

  /// Reads a SecretBroker setting, falling back to its pre-rename KeyBroker
  /// spelling. The new name always wins when both are present.
  public static func environmentValue(_ name: String, legacy legacyName: String) -> String? {
    let environment = ProcessInfo.processInfo.environment
    return environment[name] ?? environment[legacyName]
  }

  /// `~/Library/Application Support/SecretBroker`
  public static var supportDir: String {
    if let override = environmentValue("SECRETBROKER_HOME", legacy: "KEYBROKER_HOME") {
      return override
    }
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let current = "\(home)/Library/Application Support/SecretBroker"
    let legacy = "\(home)/Library/Application Support/KeyBroker"
    if !FileManager.default.fileExists(atPath: current),
      FileManager.default.fileExists(atPath: legacy)
    {
      return legacy
    }
    return current
  }

  public static var socketPath: String {
    if let s = environmentValue("SECRETBROKER_SOCK", legacy: "KEYBROKER_SOCK"), !s.isEmpty {
      return s
    }
    return "\(supportDir)/\(usesLegacySupportNaming ? "keybrokerd" : "secretbrokerd").sock"
  }

  private static var usesLegacySupportNaming: Bool {
    let environment = ProcessInfo.processInfo.environment
    if environment["SECRETBROKER_HOME"] != nil { return false }
    if environment["KEYBROKER_HOME"] != nil { return true }
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let current = "\(home)/Library/Application Support/SecretBroker"
    let legacy = "\(home)/Library/Application Support/KeyBroker"
    return !FileManager.default.fileExists(atPath: current)
      && FileManager.default.fileExists(atPath: legacy)
  }

  public static var vaultPath: String { "\(supportDir)/vault.enc" }
  public static var externalSecretsPath: String { "\(supportDir)/external-secrets.enc" }
  public static var auditPath: String { "\(supportDir)/audit.log" }
  public static var policyPath: String { "\(supportDir)/policies.json" }
  public static var materialDir: String { "\(supportDir)/material" }

  public static var installedCLIPath: String {
    environmentValue("SECRETBROKER_CLI", legacy: "KEYBROKER_CLI")
      ?? "\(supportDir)/bin/secretbroker"
  }

  /// The app-owned daemon executable. Release builds always use the installed
  /// support-directory binary; debug builds may select an isolated staged
  /// binary when unsigned development mode is explicitly enabled.
  public static var installedDaemonPath: String {
    #if DEBUG
      if devAllowUnsigned,
        let override = environmentValue("SECRETBROKER_DAEMON", legacy: "KEYBROKER_DAEMON"),
        !override.isEmpty
      {
        return override
      }
    #endif
    return "\(supportDir)/bin/secretbrokerd"
  }

  /// App-owned daemons receive a lifetime pipe on stdin and exit when the app
  /// disappears. Standalone test and advanced invocations leave this disabled.
  public static var appBoundDaemon: Bool {
    environmentValue("SECRETBROKER_APP_BOUND", legacy: "KEYBROKER_APP_BOUND") == "1"
  }

  public static var acquisitionTimeoutSecs: Int {
    if let value = environmentValue(
      "SECRETBROKER_ACQUISITION_TIMEOUT", legacy: "KEYBROKER_ACQUISITION_TIMEOUT"),
      let seconds = Int(value), (30...3_600).contains(seconds)
    {
      return seconds
    }
    return 600
  }

  public static var captureTimeoutSecs: Int {
    if let value = environmentValue(
      "SECRETBROKER_CAPTURE_TIMEOUT", legacy: "KEYBROKER_CAPTURE_TIMEOUT"),
      let seconds = Int(value), (1...300).contains(seconds)
    {
      return seconds
    }
    return 30
  }

  /// Dev-only escape hatch: bypass the biometric approval prompt so the
  /// daemon is testable from an unsigned `swift run` build. Never ship enabled.
  public static var devApprove: Bool {
    #if DEBUG
      environmentValue("SECRETBROKER_DEV_APPROVE", legacy: "KEYBROKER_DEV_APPROVE") == "1"
    #else
      false
    #endif
  }

  /// Debug-only: fail instead of opening the system authentication dialog, so
  /// that a test whose approver is missing never asks for a real fingerprint.
  public static var devNoPrompt: Bool {
    #if DEBUG
      environmentValue("SECRETBROKER_DEV_NO_PROMPT", legacy: "KEYBROKER_DEV_NO_PROMPT") == "1"
    #else
      false
    #endif
  }

  /// Debug-only escape hatch for isolated integration tests that use unsigned
  /// SwiftPM binaries. Release builds always return false.
  public static var devAllowUnsigned: Bool {
    #if DEBUG
      environmentValue(
        "SECRETBROKER_DEV_ALLOW_UNSIGNED", legacy: "KEYBROKER_DEV_ALLOW_UNSIGNED") == "1"
    #else
      false
    #endif
  }

  /// Where tasks push and look up the repository. Only debug builds that accept
  /// unsigned clients can use a loopback stand-in instead of GitHub.
  public static var gitHub: (git: String, api: String) {
    #if DEBUG
      if devAllowUnsigned, let url = ProcessInfo.processInfo.environment["SECRETBROKER_DEV_GITHUB"],
        url.hasPrefix("http://127.0.0.1:")
      {
        return (url, url + "/api")
      }
    #endif
    return ("https://github.com", "https://api.github.com")
  }

  /// Debug-only: logs of the loopback stand-in for GitHub.
  public static func isDevLogAddress(_ url: URL) -> Bool {
    #if DEBUG
      let base = gitHub.git
      return base.hasPrefix("http://127.0.0.1:") && url.absoluteString.hasPrefix(base + "/logs/")
    #else
      return false
    #endif
  }

  /// Debug-only: a shorter life for tasks, so that a test can see one end.
  public static var devTaskSeconds: Int? {
    #if DEBUG
      devAllowUnsigned
        ? ProcessInfo.processInfo.environment["SECRETBROKER_DEV_TASK_SECONDS"].flatMap(Int.init)
        : nil
    #else
      nil
    #endif
  }

  /// How long the daemon waits for an approval decision (contract §4.2).
  public static var approvalTimeoutSecs: Int {
    if let s = environmentValue(
      "SECRETBROKER_APPROVAL_TIMEOUT", legacy: "KEYBROKER_APPROVAL_TIMEOUT"),
      let n = Int32(s), n > 0
    {
      return Int(n)
    }
    return 60
  }

  /// Client socket timeout, with enough margin for the approval exchange.
  public static var requestTimeoutSecs: Int {
    let approval = approvalTimeoutSecs
    return approval > Int.max - 15 ? approval : approval + 15
  }

  /// How often the daemon sweeps expired grants and shreds their material.
  public static var reapIntervalSecs: Int {
    if let s = environmentValue("SECRETBROKER_REAP_INTERVAL", legacy: "KEYBROKER_REAP_INTERVAL"),
      let n = Int(s), n > 0
    {
      return n
    }
    return 30
  }

  /// Audit log rotates to `audit.log.1` once it exceeds this many bytes.
  public static var auditMaxBytes: Int {
    if let s = environmentValue(
      "SECRETBROKER_AUDIT_MAX_BYTES", legacy: "KEYBROKER_AUDIT_MAX_BYTES"),
      let n = Int(s), n > 0
    {
      return n
    }
    return 2_000_000
  }
}

/// Shared JSON coders so the daemon and CLI serialize identically.
public enum WireJSON {
  public static let encoder: JSONEncoder = {
    let e = JSONEncoder()
    e.dateEncodingStrategy = .iso8601
    return e
  }()
  public static let decoder: JSONDecoder = {
    let d = JSONDecoder()
    d.dateDecodingStrategy = .iso8601
    return d
  }()
}

/// Parse contract duration strings: "5m", "30s", "2h", or bare seconds "90".
public func parseDuration(_ s: String) -> Int? {
  let t = s.trimmingCharacters(in: .whitespaces)
  guard let last = t.last else { return nil }
  let valueText = last.isNumber ? t[...] : t.dropLast()
  guard let value = Int(valueText), value > 0 else { return nil }

  let multiplier: Int
  switch last {
  case "s": multiplier = 1
  case "m": multiplier = 60
  case "h": multiplier = 3_600
  default:
    guard last.isNumber else { return nil }
    multiplier = 1
  }

  let (seconds, overflow) = value.multipliedReportingOverflow(by: multiplier)
  return overflow ? nil : seconds
}
