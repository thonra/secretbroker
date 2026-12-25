import CryptoKit
import Foundation
import SecretBrokerCore

/// Encrypted registry for External Secret configuration and reusable loaders.
/// Both collections share one blob so loader revisions and every dependent
/// secret binding are committed atomically. Loaded plaintext never enters this
/// store.
public final class ExternalSecretStore {
  private struct VersionEnvelope: Decodable {
    var schemaVersion: Int
  }

  private struct BlobV2: Codable {
    var schemaVersion: Int
    var records: [ExternalSecretRecord]
    var loaders: [ExternalLoaderDefinition]
  }

  /// Frozen schema-v1 types. They intentionally do not depend on the evolving
  /// Core source model so old encrypted registries remain migratable.
  private struct LegacyBlobV1: Decodable {
    var schemaVersion: Int
    var records: [LegacyExternalSecretRecord]
  }

  private struct LegacyExternalSecretSource: Decodable {
    var provider: String
    var reference: String
    var configuration: [String: String]
    var loader: ExternalLoaderProgram
    var parse: CommandStep?
    var refresh: ExternalRefreshPolicy
  }

  private struct LegacyExternalSecretRecord: Decodable {
    var id: String
    var revision: String
    var name: String
    var scopes: [String]
    var createdAt: Date
    var lastUsedAt: Date?
    var injectEnv: [String]?
    var injectHeader: String?
    var source: LegacyExternalSecretSource
  }

  private let path: String
  private let key: SymmetricKey
  private let lock = NSLock()
  private var records: [ExternalSecretRecord]
  private var loaders: [ExternalLoaderDefinition]

  public init(path: String = Contract.externalSecretsPath) throws {
    self.path = path
    self.key = try Vault.loadOrCreateMasterKey()
    guard FileManager.default.fileExists(atPath: path) else {
      self.records = []
      self.loaders = []
      return
    }
    let sealed = try Vault.readEncrypted(path, failure: .externalSecretsUnreadable)
    do {
      let box = try AES.GCM.SealedBox(combined: sealed)
      let plain = try AES.GCM.open(box, using: key)
      let envelope = try WireJSON.decoder.decode(VersionEnvelope.self, from: plain)
      switch envelope.schemaVersion {
      case 1:
        let legacy = try WireJSON.decoder.decode(LegacyBlobV1.self, from: plain)
        let migrated = Self.migrate(legacy.records)
        self.records = migrated.records
        self.loaders = migrated.loaders
        try persist(records: migrated.records, loaders: migrated.loaders)
      case 2:
        let blob = try WireJSON.decoder.decode(BlobV2.self, from: plain)
        try Self.validateGraph(records: blob.records, loaders: blob.loaders)
        try Self.verifyOwnerOnly(path)
        self.records = blob.records
        self.loaders = blob.loaders
      default:
        throw SBError(.vaultLocked, "unsupported external secret store version")
      }
    } catch let error as SBError {
      throw error
    } catch {
      throw SBError(
        .vaultLocked,
        "external secret configuration could not be decrypted or is corrupt",
        detail: ["path": path])
    }
  }

  public var all: [ExternalSecretRecord] {
    lock.lock()
    defer { lock.unlock() }
    return records
  }

  public var allLoaders: [ExternalLoaderDefinition] {
    lock.lock()
    defer { lock.unlock() }
    return loaders
  }

  public var count: Int {
    lock.lock()
    defer { lock.unlock() }
    return records.count
  }

  public func record(id: String) -> ExternalSecretRecord? {
    lock.lock()
    defer { lock.unlock() }
    return records.first { $0.id == id }
  }

  public func loader(id: String) -> ExternalLoaderDefinition? {
    lock.lock()
    defer { lock.unlock() }
    return loaders.first { $0.id == id }
  }

  public func loaderMetas() -> [ExternalLoaderMeta] {
    lock.lock()
    defer { lock.unlock() }
    return loaders.map { loader in
      ExternalLoaderMeta(
        from: loader,
        dependentCount: records.count { $0.source.loader.loaderID == loader.id })
    }
  }

  public func dependentRecords(loaderID: String) -> [ExternalSecretRecord] {
    lock.lock()
    defer { lock.unlock() }
    return records.filter { $0.source.loader.loaderID == loaderID }
  }

  public func addLoader(_ loader: ExternalLoaderDefinition) throws {
    lock.lock()
    defer { lock.unlock() }
    guard !loaders.contains(where: { $0.id == loader.id }) else {
      throw SBError(.invalidArgs, "external loader already exists")
    }
    var candidate = loaders
    candidate.append(loader)
    try commit(records: records, loaders: candidate)
  }

  /// Replaces a loader and advances every dependent Secret to the exact new
  /// loader revision in the same encrypted write. The returned records are the
  /// new revisions whose runtime state must be invalidated by the broker.
  public func updateLoader(
    _ loader: ExternalLoaderDefinition, expectedRevision: String
  ) throws -> [ExternalSecretRecord] {
    lock.lock()
    defer { lock.unlock() }
    guard let loaderIndex = loaders.firstIndex(where: { $0.id == loader.id }) else {
      throw SBError(.scopeNotFound, "external loader not found")
    }
    guard loaders[loaderIndex].revision == expectedRevision else {
      throw SBError(.policyForbidden, "external loader changed; reload it before saving")
    }
    guard loader.revision != expectedRevision else {
      throw SBError(.invalidArgs, "external loader update requires a new revision")
    }
    var candidateLoaders = loaders
    candidateLoaders[loaderIndex] = loader
    var candidateRecords = records
    var affected: [ExternalSecretRecord] = []
    for index in candidateRecords.indices
    where candidateRecords[index].source.loader.loaderID == loader.id {
      candidateRecords[index].source.loader.approvedRevision = loader.revision
      candidateRecords[index].revision = Self.newRevision(prefix: "xr_")
      affected.append(candidateRecords[index])
    }
    try commit(records: candidateRecords, loaders: candidateLoaders)
    return affected
  }

  public func removeLoader(id: String) throws -> Bool {
    lock.lock()
    defer { lock.unlock() }
    guard loaders.contains(where: { $0.id == id }) else { return false }
    guard !records.contains(where: { $0.source.loader.loaderID == id }) else {
      throw SBError(.policyForbidden, "external loader is still used by one or more secrets")
    }
    let candidate = loaders.filter { $0.id != id }
    try commit(records: records, loaders: candidate)
    return true
  }

  public func upsert(_ record: ExternalSecretRecord) throws {
    lock.lock()
    defer { lock.unlock() }
    try Self.validateBinding(record, loaders: loaders)
    var candidate = records
    candidate.removeAll { $0.id == record.id }
    candidate.append(record)
    try commit(records: candidate, loaders: loaders)
  }

  public func updateRecord(
    _ record: ExternalSecretRecord, expectedRevision: String
  ) throws {
    lock.lock()
    defer { lock.unlock() }
    guard let index = records.firstIndex(where: { $0.id == record.id }) else {
      throw SBError(.scopeNotFound, "external secret not found")
    }
    guard records[index].revision == expectedRevision else {
      throw SBError(.policyForbidden, "external secret changed; reload it before saving")
    }
    try Self.validateBinding(record, loaders: loaders)
    var candidate = records
    candidate[index] = record
    try commit(records: candidate, loaders: loaders)
  }

  public func remove(id: String) throws -> Bool {
    lock.lock()
    defer { lock.unlock() }
    var candidate = records
    candidate.removeAll { $0.id == id }
    guard candidate.count != records.count else { return false }
    try commit(records: candidate, loaders: loaders)
    return true
  }

  public func touchUsed(id: String) {
    lock.lock()
    defer { lock.unlock() }
    guard let index = records.firstIndex(where: { $0.id == id }) else { return }
    var candidate = records
    candidate[index].lastUsedAt = Date()
    guard (try? persist(records: candidate, loaders: loaders)) != nil else { return }
    records = candidate
  }

  public func matchingAll(scope: Scope) -> [ExternalSecretRecord] {
    lock.lock()
    defer { lock.unlock() }
    return records.filter { record in
      record.scopes.contains { declared in
        (try? Scope(declared))?.covers(scope) ?? false
      }
    }
  }

  private func commit(
    records candidateRecords: [ExternalSecretRecord],
    loaders candidateLoaders: [ExternalLoaderDefinition]
  ) throws {
    try Self.validateGraph(records: candidateRecords, loaders: candidateLoaders)
    try persist(records: candidateRecords, loaders: candidateLoaders)
    records = candidateRecords
    loaders = candidateLoaders
  }

  private func persist(
    records candidateRecords: [ExternalSecretRecord],
    loaders candidateLoaders: [ExternalLoaderDefinition]
  ) throws {
    let plain = try WireJSON.encoder.encode(
      BlobV2(schemaVersion: 2, records: candidateRecords, loaders: candidateLoaders))
    let sealed = try AES.GCM.seal(plain, using: key)
    guard let combined = sealed.combined else {
      throw SBError(.internal, "AES-GCM seal produced no combined box")
    }
    try combined.write(to: URL(fileURLWithPath: path), options: [.atomic])
    try FileManager.default.setAttributes(
      [.posixPermissions: 0o600], ofItemAtPath: path)
    let attributes = try FileManager.default.attributesOfItem(atPath: path)
    guard (attributes[.posixPermissions] as? NSNumber)?.intValue == 0o600 else {
      throw SBError(.internal, "external secret registry is not owner-only")
    }
  }

  private static func validateGraph(
    records: [ExternalSecretRecord], loaders: [ExternalLoaderDefinition]
  ) throws {
    guard Set(records.map(\.id)).count == records.count,
      Set(loaders.map(\.id)).count == loaders.count
    else {
      throw SBError(.vaultLocked, "external secret registry contains duplicate identifiers")
    }
    guard records.allSatisfy({ !$0.id.isEmpty && !$0.revision.isEmpty }),
      loaders.allSatisfy({ !$0.id.isEmpty && !$0.revision.isEmpty })
    else {
      throw SBError(.vaultLocked, "external secret registry contains an empty identifier")
    }
    for record in records {
      try validateBinding(record, loaders: loaders)
    }
  }

  private static func validateBinding(
    _ record: ExternalSecretRecord, loaders: [ExternalLoaderDefinition]
  ) throws {
    guard let loader = loaders.first(where: { $0.id == record.source.loader.loaderID }) else {
      throw SBError(.vaultLocked, "external secret references a missing loader")
    }
    guard loader.revision == record.source.loader.approvedRevision else {
      throw SBError(.vaultLocked, "external secret loader revision is not approved")
    }
    guard record.source.parseMode == .custom || record.source.parse == nil else {
      throw SBError(.vaultLocked, "external secret has a parse command in the wrong mode")
    }
    guard record.source.parseMode != .custom || record.source.parse != nil else {
      throw SBError(.vaultLocked, "external secret custom parse command is missing")
    }
  }

  private static func migrate(
    _ legacyRecords: [LegacyExternalSecretRecord]
  ) -> (records: [ExternalSecretRecord], loaders: [ExternalLoaderDefinition]) {
    var records: [ExternalSecretRecord] = []
    var loaders: [ExternalLoaderDefinition] = []
    for legacy in legacyRecords {
      let loaderID = newRevision(prefix: "xlr_")
      let loaderRevision = newRevision(prefix: "xlrv_")
      let loader = ExternalLoaderDefinition(
        id: loaderID, revision: loaderRevision,
        name: migratedLoaderName(for: legacy.name), program: legacy.source.loader,
        defaultParse: legacy.source.parse, createdAt: legacy.createdAt,
        updatedAt: legacy.createdAt)
      let source = ExternalSecretSource(
        provider: legacy.source.provider, reference: legacy.source.reference,
        configuration: legacy.source.configuration,
        loader: ExternalLoaderBinding(
          loaderID: loaderID, approvedRevision: loaderRevision),
        parseMode: .loaderDefault, refresh: legacy.source.refresh)
      loaders.append(loader)
      records.append(
        ExternalSecretRecord(
          id: legacy.id, revision: legacy.revision, name: legacy.name,
          scopes: legacy.scopes, createdAt: legacy.createdAt,
          lastUsedAt: legacy.lastUsedAt, injectEnv: legacy.injectEnv,
          injectHeader: legacy.injectHeader, source: source))
    }
    return (records, loaders)
  }

  private static func newRevision(prefix: String) -> String {
    prefix + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
  }

  private static func migratedLoaderName(for secretName: String) -> String {
    let suffix = " Loader"
    let maximumBaseBytes = 256 - suffix.utf8.count
    var base = ""
    for character in secretName {
      let candidate = base + String(character)
      guard candidate.utf8.count <= maximumBaseBytes else { break }
      base = candidate
    }
    return base + suffix
  }

  private static func verifyOwnerOnly(_ path: String) throws {
    let attributes = try FileManager.default.attributesOfItem(atPath: path)
    guard (attributes[.posixPermissions] as? NSNumber)?.intValue == 0o600 else {
      throw SBError(
        .vaultLocked, "external secret registry is not owner-only",
        detail: [
          "path": path,
          StartupFailure.detailKey: StartupFailure.externalSecretsUnreadable.rawValue,
        ])
    }
  }
}
