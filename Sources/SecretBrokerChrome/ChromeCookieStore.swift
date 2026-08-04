import CSQLite
import Foundation
import SecretBrokerCore

public enum ChromeCookieStore {

  public struct ReadResult: Sendable {
    public let cookies: [Cookie]
    public let decryptionFailures: Int

    public init(cookies: [Cookie], decryptionFailures: Int) {
      self.cookies = cookies
      self.decryptionFailures = decryptionFailures
    }
  }

  /// Read + decrypt cookies matching `scope` from the given browser + profile.
  ///
  /// To get the *latest* cookies we copy the main DB plus its `-wal`/`-shm`
  /// sidecars (Chrome runs the cookie DB in WAL mode — recent writes live in the
  /// WAL, not yet checkpointed into the main file) and open the private copy
  /// read-write so SQLite applies the WAL. Copying avoids touching the live DB
  /// the browser holds open.
  public static func fetch(scope: Scope, profile: String, browser: Browser = .chrome) throws
    -> [Cookie]
  {
    try requireComplete(
      fetchResult(scope: scope, profile: profile, browser: browser))
  }

  /// Variant used by the daemon when it must surface partial decryption
  /// failures without discarding otherwise usable cookies.
  public static func fetchResult(
    scope: Scope, profile: String, browser: Browser = .chrome
  ) throws -> ReadResult {
    let dbPath = browser.cookiesPath(profile: profile)
    guard FileManager.default.fileExists(atPath: dbPath) else {
      throw SBError(
        .scopeNotFound, "no \(browser.rawValue) cookie DB for profile \(profile)",
        detail: ["path": dbPath])
    }
    let password = try ChromeCrypto.safeStoragePassword(
      service: browser.safeStorageService,
      account: browser.safeStorageAccount)
    let key = ChromeCrypto.deriveKey(password: password)
    return try readResult(dbPath: dbPath, scope: scope, key: key)
  }

  /// Read + decrypt cookies from a specific cookie DB with an already-derived
  /// AES key. Split out from `fetch` so it's testable without the Keychain.
  public static func read(dbPath: String, scope: Scope, key: Data) throws -> [Cookie] {
    try requireComplete(readResult(dbPath: dbPath, scope: scope, key: key))
  }

  public static func readResult(dbPath: String, scope: Scope, key: Data) throws -> ReadResult {
    guard FileManager.default.fileExists(atPath: dbPath) else {
      throw SBError(.scopeNotFound, "no cookie DB", detail: ["path": dbPath])
    }

    let tmp = "\(NSTemporaryDirectory())sb-cookies-\(UUID().uuidString).sqlite"
    let fm = FileManager.default
    try fm.copyItem(atPath: dbPath, toPath: tmp)
    for suffix in ["-wal", "-shm"] where fm.fileExists(atPath: dbPath + suffix) {
      try? fm.copyItem(atPath: dbPath + suffix, toPath: tmp + suffix)
    }
    defer {
      for p in [tmp, tmp + "-wal", tmp + "-shm"] { try? fm.removeItem(atPath: p) }
    }

    var db: OpaquePointer?
    guard sqlite3_open_v2(tmp, &db, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK else {
      let msg = String(cString: sqlite3_errmsg(db))
      sqlite3_close(db)
      throw SBError(.internal, "sqlite open failed: \(msg)")
    }
    defer { sqlite3_close(db) }

    let sql = """
      SELECT host_key, name, encrypted_value, path, expires_utc, \
      is_secure, is_httponly, samesite FROM cookies
      """
    var stmt: OpaquePointer?
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
      throw SBError(.internal, "sqlite prepare failed: \(String(cString: sqlite3_errmsg(db)))")
    }
    defer { sqlite3_finalize(stmt) }

    var cookies: [Cookie] = []
    var decryptionFailures = 0
    while sqlite3_step(stmt) == SQLITE_ROW {
      let host = colText(stmt, 0)
      let name = colText(stmt, 1)
      let path = colText(stmt, 3)
      guard scope.matches(cookieHost: host, cookiePath: path) else { continue }

      let expiresUnix = chromeTimeToUnix(sqlite3_column_int64(stmt, 4))
      if let expiresUnix, expiresUnix <= Date().timeIntervalSince1970 { continue }

      let blob = colBlob(stmt, 2)
      let value: String
      do {
        value = try ChromeCrypto.decrypt(blob, key: key)
      } catch {
        decryptionFailures += 1
        continue
      }

      let secure = sqlite3_column_int(stmt, 5) != 0
      let httpOnly = sqlite3_column_int(stmt, 6) != 0
      let sameSite = sameSiteString(sqlite3_column_int(stmt, 7))

      let cookie = Cookie(
        host: host, name: name, value: value, path: path,
        expiresUnix: expiresUnix, secure: secure,
        httpOnly: httpOnly, sameSite: sameSite)
      cookies.append(cookie)
    }
    if cookies.isEmpty, decryptionFailures > 0 {
      throw SBError(
        .credentialExpired,
        "no usable cookies remain after \(decryptionFailures) decryption failure(s)",
        detail: ["hint": "the browser encryption key or cookie format may have changed"])
    }
    return ReadResult(cookies: cookies, decryptionFailures: decryptionFailures)
  }

  private static func requireComplete(_ result: ReadResult) throws -> [Cookie] {
    guard result.decryptionFailures == 0 else {
      throw SBError(
        .credentialExpired,
        "cookie read was partial due to \(result.decryptionFailures) decryption failure(s)")
    }
    return result.cookies
  }

  // MARK: - column helpers

  private static func colText(_ stmt: OpaquePointer?, _ i: Int32) -> String {
    guard let c = sqlite3_column_text(stmt, i) else { return "" }
    return String(cString: c)
  }

  private static func colBlob(_ stmt: OpaquePointer?, _ i: Int32) -> Data {
    let n = sqlite3_column_bytes(stmt, i)
    guard n > 0, let p = sqlite3_column_blob(stmt, i) else { return Data() }
    return Data(bytes: p, count: Int(n))
  }

  /// Chrome timestamps: microseconds since 1601-01-01. 0 = session cookie.
  private static func chromeTimeToUnix(_ t: Int64) -> Double? {
    guard t > 0 else { return nil }
    return Double(t) / 1_000_000 - 11_644_473_600
  }

  private static func sameSiteString(_ v: Int32) -> String? {
    switch v {
    case 0: return "None"
    case 1: return "Lax"
    case 2: return "Strict"
    default: return nil
    }
  }
}
