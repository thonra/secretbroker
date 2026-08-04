import CCommonCrypto
import Foundation
import SecretBrokerCore
import Security

/// Reads the Chrome "Safe Storage" password from the login Keychain and
/// decrypts `v10`/`v11` cookie values. See interface-contract.md §10 and
/// the Chrome cookie encryption scheme (AES-128-CBC, PBKDF2-HMAC-SHA1).
public enum ChromeCrypto {

  /// The keychain generic-password item Chromium stores its safe-storage key in.
  /// Reading it triggers a one-time "always allow" prompt for our app.
  public static func safeStoragePassword(
    service: String = "Chrome Safe Storage",
    account: String = "Chrome"
  ) throws -> Data {
    #if DEBUG
      // Dev/test override: supply the safe-storage password directly.
      if let p = Contract.environmentValue(
        "SECRETBROKER_DEV_SAFE_STORAGE", legacy: "KEYBROKER_DEV_SAFE_STORAGE")
      {
        return Data(p.utf8)
      }
    #endif
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var out: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &out)
    guard status == errSecSuccess, let data = out as? Data else {
      throw SBError(
        .internal,
        "cannot read \(service) keychain item (OSStatus \(status))",
        detail: ["hint": "approve the keychain access prompt for secretbrokerd"])
    }
    return data
  }

  /// PBKDF2-HMAC-SHA1(password, salt="saltysalt", rounds=1003, len=16).
  public static func deriveKey(password: Data) -> Data {
    var derived = [UInt8](repeating: 0, count: kCCKeySizeAES128)
    let salt = [UInt8]("saltysalt".utf8)
    let pw = [UInt8](password)
    _ = pw.withUnsafeBytes { rawPw in
      salt.withUnsafeBytes { rawSalt in
        CCKeyDerivationPBKDF(
          CCPBKDFAlgorithm(kCCPBKDF2),
          rawPw.bindMemory(to: CChar.self).baseAddress, pw.count,
          rawSalt.bindMemory(to: UInt8.self).baseAddress, salt.count,
          CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1),
          1003,
          &derived, derived.count)
      }
    }
    return Data(derived)
  }

  /// Decrypt a single `encrypted_value` blob. IV is 16 space bytes (0x20).
  /// Values without the `v10`/`v11` prefix are assumed plaintext (old Chrome).
  public static func decrypt(_ encrypted: Data, key: Data) throws -> String {
    guard encrypted.count > 3 else {
      return String(decoding: encrypted, as: UTF8.self)
    }
    let version = String(decoding: encrypted.prefix(3), as: UTF8.self)
    guard version == "v10" || version == "v11" else {
      return String(decoding: encrypted, as: UTF8.self)
    }

    let ct = [UInt8](encrypted.dropFirst(3))
    guard ct.count >= kCCBlockSizeAES128, ct.count.isMultiple(of: kCCBlockSizeAES128) else {
      throw SBError(.internal, "cookie decrypt failed (malformed encrypted value)")
    }
    let iv = [UInt8](repeating: 0x20, count: kCCBlockSizeAES128)
    let keyBytes = [UInt8](key)
    var out = [UInt8](repeating: 0, count: ct.count + kCCBlockSizeAES128)
    var moved = 0

    let status = ct.withUnsafeBytes { ctPtr in
      keyBytes.withUnsafeBytes { keyPtr in
        iv.withUnsafeBytes { ivPtr in
          CCCrypt(
            CCOperation(kCCDecrypt),
            CCAlgorithm(kCCAlgorithmAES),
            CCOptions(kCCOptionPKCS7Padding),
            keyPtr.baseAddress, keyBytes.count,
            ivPtr.baseAddress,
            ctPtr.baseAddress, ct.count,
            &out, out.count, &moved)
        }
      }
    }
    guard status == CCCryptorStatus(kCCSuccess) else {
      throw SBError(.internal, "cookie decrypt failed (CCCryptorStatus \(status))")
    }

    var plain = Array(out.prefix(moved))
    // Newer Chromium builds may prepend a 32-byte SHA-256(host) tag to the
    // plaintext. Detect heuristically: if the decoded text isn't valid UTF-8
    // but dropping 32 bytes makes it valid, strip the tag.
    if String(bytes: plain, encoding: .utf8) == nil, plain.count > 32,
      String(bytes: plain.dropFirst(32), encoding: .utf8) != nil
    {
      plain = Array(plain.dropFirst(32))
    }
    return String(decoding: plain, as: UTF8.self)
  }
}
