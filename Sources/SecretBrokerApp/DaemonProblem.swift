import Foundation
import SecretBrokerCore

/// Why the app has no working daemon, in terms a user can act on.
struct DaemonProblem: Error, Equatable {
  enum Kind: Equatable {
    /// The daemon named the cause in its log.
    case reported(StartupFailure)
    case toolMissing, toolSignature, setup, notResponding, stopped

    var name: String {
      if case .reported(let failure) = self { return failure.rawValue }
      return "\(self)"
    }
  }

  let kind: Kind
  /// One line from the app or daemon. It never holds credential data.
  let reason: String

  init(_ kind: Kind, _ reason: String) {
    self.kind = kind
    self.reason = reason
  }

  /// Reads the cause from what an exited daemon wrote to its log. Only the
  /// daemon's own `CODE: message` form is quoted; any other error text stays
  /// in the log.
  init(daemonOutput: String, exitDescription: String) {
    let line = daemonOutput.split(whereSeparator: \.isNewline).last { $0.hasPrefix("fatal") } ?? ""
    let parts = line.split(separator: ":", maxSplits: 2).map {
      $0.trimmingCharacters(in: .whitespaces)
    }
    let failure = StartupFailure.allCases.first { parts.first == "fatal (\($0.rawValue))" }
    kind = failure.map(Kind.reported) ?? .stopped
    if parts.count == 3, SBErrorCode(rawValue: parts[1]) != nil {
      reason = "\(sanitizedDisplay(String(parts[2].prefix(300)))) (\(exitDescription))"
    } else {
      reason = "The service ended with \(exitDescription)"
    }
  }

  /// False when a restart may be all that is needed.
  var isExplained: Bool { kind != .stopped }

  var title: String {
    switch kind {
    case .reported(.vault): return "The credential vault can’t be opened"
    case .reported(.externalSecrets): return "The External Secret settings can’t be opened"
    case .reported(.policies): return "The approval policies can’t be read"
    case .reported(.auditLog): return "The damaged audit log can’t be set aside"
    case .reported(.keychain): return "The vault key can’t be read"
    case .reported(.anotherInstance): return "Another SecretBroker is already running"
    case .toolMissing: return "Part of SecretBroker is missing"
    case .toolSignature: return "SecretBroker’s signature can’t be verified"
    case .setup: return "SecretBroker couldn’t be set up"
    case .notResponding: return "The SecretBroker service isn’t responding"
    case .stopped: return "The SecretBroker service stopped unexpectedly"
    }
  }

  var explanation: String {
    switch kind {
    case .reported(.vault):
      return "vault.enc is damaged, or it no longer matches its key in your login keychain. "
        + "SecretBroker has not changed or deleted it."
    case .reported(.externalSecrets):
      return "external-secrets.enc is damaged, was saved by a newer version, or no longer matches "
        + "its key in your login keychain. SecretBroker has not changed or deleted it."
    case .reported(.policies):
      return "policies.json is damaged or can’t be read. SecretBroker has not changed it."
    case .reported(.auditLog):
      return "SecretBroker keeps a damaged audit log under a new name and starts a new one, but it "
        + "could not rename audit.log."
    case .reported(.keychain):
      return "macOS did not give SecretBroker the key for your credentials."
    case .reported(.anotherInstance):
      return "Only one SecretBroker can use your credentials at a time."
    case .toolMissing, .toolSignature, .setup: return reason
    case .notResponding: return "The service started but has not answered."
    case .stopped: return "\(reason)."
    }
  }

  var nextStep: String {
    switch kind {
    case .reported(.vault):
      return "Restore vault.enc from a backup, such as Time Machine, then choose Try Again. If you "
        + "reset your login keychain or changed Macs, restore that keychain too."
    case .reported(.externalSecrets):
      return "Restore external-secrets.enc from a backup, then choose Try Again. If you went back "
        + "to an older version of SecretBroker, install the newer one again."
    case .reported(.policies):
      return "Restore policies.json from a backup, or move it to another folder to be asked for "
        + "every approval. Then choose Try Again."
    case .reported(.auditLog):
      return "Check that audit.log and its folder are not locked or read-only, then choose Try "
        + "Again."
    case .reported(.keychain):
      return "Unlock your login keychain in Keychain Access, then choose Try Again."
    case .reported(.anotherInstance):
      return "Quit the other SecretBroker, then choose Try Again. If you can’t see one, look for "
        + "secretbrokerd in Activity Monitor."
    case .toolMissing, .toolSignature:
      return "Download a new copy of the app from GitHub Releases and replace this one. Your "
        + "credentials stay where they are."
    case .setup: return "Fix this, then choose Try Again."
    case .notResponding:
      return "If macOS is asking for keychain access, answer it. Otherwise choose Try Again to "
        + "restart the service."
    case .stopped:
      return "Choose Try Again. If it stops again, open the log or copy the diagnostics to look "
        + "for the cause."
    }
  }

  /// The stored file to look at, if there is one.
  var filePath: String? {
    switch kind {
    case .reported(.vault): return Contract.vaultPath
    case .reported(.externalSecrets): return Contract.externalSecretsPath
    case .reported(.policies): return Contract.policyPath
    case .reported(.auditLog): return Contract.auditPath
    default: return nil
    }
  }

  static var logPath: String { "\(Contract.supportDir)/daemon.log" }

  /// Text the user can share. It is built from fixed fields and leaves out log
  /// contents, credential names, and the account name in home paths.
  var diagnostics: String {
    let version =
      Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
    let text = """
      SecretBroker diagnostics
      App version: \(version ?? "unknown")
      macOS: \(ProcessInfo.processInfo.operatingSystemVersionString)
      Problem: \(kind.name)
      Summary: \(title)
      Reason: \(reason)
      Log: \(Self.logPath)
      """
    return text.replacingOccurrences(of: NSHomeDirectory(), with: "~")
  }
}
