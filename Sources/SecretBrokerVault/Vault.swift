import CryptoKit
import Darwin
import Foundation
import SecretBrokerCore

/// Encrypted-at-rest credential store. The blob on disk is AES-GCM sealed with a
/// 256-bit master key held in the Keychain; the key never touches disk in the clear.
public final class Vault {
  private let path: String
  private var key: SymmetricKey
  private var sets: [CredentialSet]

  private struct Blob: Codable { var sets: [CredentialSet] }

  public init(path: String = Contract.vaultPath) throws {
    self.path = path
    self.key = try Vault.loadOrCreateMasterKey()

    guard FileManager.default.fileExists(atPath: path) else {
      self.sets = []
      return
    }

    let sealed = try Self.readEncrypted(path, failure: .vaultUnreadable)
    do {
      let box = try AES.GCM.SealedBox(combined: sealed)
      let plain = try AES.GCM.open(box, using: key)
      self.sets = try WireJSON.decoder.decode(Blob.self, from: plain).sets
    } catch {
      throw SBError(
        .vaultLocked,
        "vault could not be decrypted; the key changed or the file is corrupt",
        detail: ["path": path]
      )
    }
  }

  /// Reads a file without judging its contents, so that a permission problem is
  /// never mistaken for damage.
  static func readEncrypted(_ path: String, failure: StartupFailure) throws -> Data {
    do {
      return try Data(contentsOf: URL(fileURLWithPath: path))
    } catch {
      throw SBError(
        .vaultLocked, error.localizedDescription,
        detail: ["path": path, StartupFailure.detailKey: failure.rawValue])
    }
  }

  /// A new key could never open existing files and would hide that the old one
  /// is gone, so only an installation without encrypted files gets one.
  private static func newMasterKey() throws -> SymmetricKey {
    for path in [Contract.vaultPath, Contract.externalSecretsPath] {
      var attributes = stat()
      // Anything other than a clear "not there" counts as an existing file.
      guard lstat(path, &attributes) != 0, errno == ENOENT else {
        throw SBError(
          .vaultLocked, "encrypted files exist but the key that opens them is missing",
          detail: ["path": path, StartupFailure.detailKey: StartupFailure.keyMissing.rawValue])
      }
    }
    return SymmetricKey(size: .bits256)
  }

  /// Master key source. Normally the Keychain; the `SECRETBROKER_DEV_FILEKEY=1`
  /// dev flag stores it in a 0600 file instead so the daemon can run headless
  /// (unsigned builds can't raise the Keychain UI). Never enable in production.
  static func loadOrCreateMasterKey() throws -> SymmetricKey {
    #if DEBUG
      if Contract.environmentValue(
        "SECRETBROKER_DEV_FILEKEY", legacy: "KEYBROKER_DEV_FILEKEY") == "1"
      {
        let p = "\(Contract.supportDir)/dev-master.key"
        if let existing = try? Data(contentsOf: URL(fileURLWithPath: p)), existing.count == 32 {
          return SymmetricKey(data: existing)
        }
        let fresh = try newMasterKey()
        let raw = fresh.withUnsafeBytes { Data($0) }
        try raw.write(to: URL(fileURLWithPath: p), options: [.atomic])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: p)
        return fresh
      }
    #endif
    if let existing = try Keychain.loadMasterKey() {
      return SymmetricKey(data: existing)
    }
    let fresh = try newMasterKey()
    let raw = fresh.withUnsafeBytes { Data($0) }
    try Keychain.storeMasterKey(raw)
    return fresh
  }

  /// Publish a change only after it reaches disk, so a failed write leaves both unchanged.
  private func commit(_ candidate: [CredentialSet]) throws {
    let plain = try WireJSON.encoder.encode(Blob(sets: candidate))
    let sealed = try AES.GCM.seal(plain, using: key)
    guard let combined = sealed.combined else {
      throw SBError(.internal, "AES-GCM seal produced no combined box")
    }
    try combined.write(to: URL(fileURLWithPath: path), options: [.atomic])
    // Owner-only.
    try? FileManager.default.setAttributes(
      [.posixPermissions: 0o600],
      ofItemAtPath: path)
    sets = candidate
  }

  // MARK: - CRUD

  public var all: [CredentialSet] { sets }
  public var count: Int { sets.count }

  public func add(_ cs: CredentialSet) throws {
    try commit(sets.filter { $0.id != cs.id } + [cs])
  }

  /// Mutate a stored credential in place and persist. Returns false if not found.
  @discardableResult
  public func update(id: String, _ body: (inout CredentialSet) -> Void) throws -> Bool {
    guard let i = sets.firstIndex(where: { $0.id == id }) else { return false }
    var candidate = sets
    body(&candidate[i])
    try commit(candidate)
    return true
  }

  public func remove(id: String) throws -> Bool {
    let candidate = sets.filter { $0.id != id }
    guard candidate.count != sets.count else { return false }
    try commit(candidate)
    return true
  }

  public func touchUsed(id: String) {
    guard let i = sets.firstIndex(where: { $0.id == id }) else { return }
    var candidate = sets
    candidate[i].lastUsedAt = Date()
    try? commit(candidate)
  }

  /// First credential set whose declared scope covers `scope`.
  public func match(scope: Scope) -> CredentialSet? {
    matchingAll(scope: scope).first
  }

  /// All credential sets whose declared scope covers `scope` (for same-site
  /// multi-account disambiguation by name).
  public func matchingAll(scope: Scope) -> [CredentialSet] {
    sets.filter { cs in
      cs.scopes.contains { declared in
        (try? Scope(declared))?.covers(scope) ?? false
      }
    }
  }
}
