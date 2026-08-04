import Foundation
import SecretBrokerCore

/// Chromium-family browsers. They share the cookie format (AES-128-CBC with a
/// PBKDF2 key from a Keychain "… Safe Storage" item); only the profile path and
/// Keychain service/account differ.
public enum Browser: String, CaseIterable, Sendable {
  case chrome, chromium, brave, edge, vivaldi, arc

  /// Path under ~/Library/Application Support that holds the browser profiles.
  public var userDataDir: String {
    switch self {
    case .chrome: return "Google/Chrome"
    case .chromium: return "Chromium"
    case .brave: return "BraveSoftware/Brave-Browser"
    case .edge: return "Microsoft Edge"
    case .vivaldi: return "Vivaldi"
    case .arc: return "Arc/User Data"
    }
  }

  /// Keychain generic-password "service" holding the AES safe-storage key.
  public var safeStorageService: String {
    switch self {
    case .chrome: return "Chrome Safe Storage"
    case .chromium: return "Chromium Safe Storage"
    case .brave: return "Brave Safe Storage"
    case .edge: return "Microsoft Edge Safe Storage"
    case .vivaldi: return "Vivaldi Safe Storage"
    case .arc: return "Arc Safe Storage"
    }
  }

  /// Keychain account: the vendor name (the service minus " Safe Storage").
  public var safeStorageAccount: String {
    String(safeStorageService.dropLast(" Safe Storage".count))
  }

  public func cookiesPath(profile: String) -> String {
    #if DEBUG
      // Dev/test override: point at a synthetic browser tree.
      if let dir = Contract.environmentValue(
        "SECRETBROKER_DEV_COOKIE_DIR", legacy: "KEYBROKER_DEV_COOKIE_DIR")
      {
        return "\(dir)/\(rawValue)/\(profile)/Cookies"
      }
    #endif
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    return "\(home)/Library/Application Support/\(userDataDir)/\(profile)/Cookies"
  }
}
