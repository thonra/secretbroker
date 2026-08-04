import Foundation
import SecretBrokerCore
import Security

/// Stores the vault master key as a generic-password item in the login keychain.
///
/// MVP note: the item is protected with `WhenUnlockedThisDeviceOnly` (no iCloud
/// sync, no migration). Production must additionally bind the item's ACL to the
/// signed daemon's code identity so other processes can't read it directly.
public enum Keychain {
  static let service = "com.secretbroker.vault"
  static let legacyService = "com.keybroker.vault"
  static let account = "master-key"

  public static func loadMasterKey() throws -> Data? {
    if let key = try loadMasterKey(service: service) {
      return key
    }
    guard let legacyKey = try loadMasterKey(service: legacyService) else {
      return nil
    }
    try storeMasterKey(legacyKey)
    return legacyKey
  }

  private static func loadMasterKey(service: String) throws -> Data? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var out: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &out)
    switch status {
    case errSecSuccess: return out as? Data
    case errSecItemNotFound: return nil
    default:
      throw SBError(
        .internal, "keychain read failed for service '\(service)' (OSStatus \(status))")
    }
  }

  public static func storeMasterKey(_ key: Data) throws {
    // Remove any prior item first for idempotency.
    let base: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
    SecItemDelete(base as CFDictionary)

    var add = base
    add[kSecValueData as String] = key
    add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    let status = SecItemAdd(add as CFDictionary, nil)
    guard status == errSecSuccess else {
      throw SBError(.internal, "keychain write failed (OSStatus \(status))")
    }
  }
}
