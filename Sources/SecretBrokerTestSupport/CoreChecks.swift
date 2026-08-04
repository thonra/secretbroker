import CCommonCrypto
import CSQLite
import Darwin
import Foundation
import SecretBrokerChrome
import SecretBrokerCore
import SecretBrokerVault

let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

public func runCoreChecks() -> [String] {
  var failures: [String] = []

  func check(_ name: String, _ cond: () throws -> Bool) {
    do {
      if try !cond() {
        failures.append("\(name): condition was false")
      }
    } catch {
      failures.append("\(name): threw \(error)")
    }
  }

  func checkThrows(_ name: String, _ body: () throws -> Void) {
    do {
      try body()
      failures.append("\(name): expected an error")
    } catch {
      // Expected.
    }
  }

  // MARK: - Scope

  check("exact host matches host + domain cookie") {
    let s = try Scope("github.com")
    return s.matches(cookieHost: "github.com", cookiePath: "/")
      && s.matches(cookieHost: ".github.com", cookiePath: "/")
  }
  check("exact host rejects other domain") {
    try !Scope("github.com").matches(cookieHost: "evil.com", cookiePath: "/")
  }
  check("exact host rejects subdomain-only cookie") {
    try !Scope("github.com").matches(cookieHost: "api.github.com", cookiePath: "/")
  }
  check(".host includes subdomains") {
    let s = try Scope(".github.com")
    return s.matches(cookieHost: "github.com", cookiePath: "/")
      && s.matches(cookieHost: "api.github.com", cookiePath: "/")
  }
  check("path prefix filters") {
    let s = try Scope("example.com/api")
    return s.matches(cookieHost: "example.com", cookiePath: "/api")
      && !s.matches(cookieHost: "example.com", cookiePath: "/other")
  }
  check("cookie paths require an RFC 6265 boundary") {
    let s = try Scope("example.com/apiv2")
    return !s.matches(cookieHost: "example.com", cookiePath: "/api")
  }
  check("declared scope coverage is directional") {
    let narrow = try Scope("app.example.com/reports")
    let child = try Scope("app.example.com/reports/daily")
    let parent = try Scope("example.com/reports")
    let wildcard = try Scope(".example.com/reports")
    let siblingPath = try Scope("app.example.com/admin")
    return narrow.covers(child)
      && !narrow.covers(parent)
      && !narrow.covers(wildcard)
      && !narrow.covers(siblingPath)
  }
  check("subdomain declaration covers only equal or narrower requests") {
    let declared = try Scope(".example.com/api")
    let child = try Scope("api.example.com/api/v1")
    let childWildcard = try Scope(".internal.example.com/api")
    let unrelated = try Scope("other.com/api")
    return declared.covers(child)
      && declared.covers(childWildcard)
      && !declared.covers(unrelated)
  }
  check("scope paths remain case-sensitive") {
    try Scope("example.com/Reports").pathPrefix == "/Reports"
      && !Scope("example.com/Reports").covers(Scope("example.com/reports"))
  }
  checkThrows("empty scope throws") { _ = try Scope("") }
  checkThrows("dotless host throws") { _ = try Scope("nodots") }
  checkThrows("scope rejects a URL") { _ = try Scope("https://example.com") }
  checkThrows("scope rejects a remote port") { _ = try Scope("example.com:8443") }
  check("scope accepts a loopback port") {
    try Scope("127.0.0.1:8443").host == "127.0.0.1:8443"
      && Scope("127.0.0.1:8443").isLoopback
      && Scope("localhost:8443").isLoopback
  }
  check("loopback classification rejects prefix lookalikes") {
    try !Scope("localhost.evil.com").isLoopback
      && !Scope("127.0.0.1.evil.com").isLoopback
  }
  checkThrows("scope rejects malformed labels") { _ = try Scope("-bad.example.com") }
  checkThrows("scope rejects invisible control and format scalars") {
    _ = try Scope("example.com/safe\u{1}\u{202E}text")
  }
  checkThrows("scope rejects input over 4096 bytes") {
    _ = try Scope("example.com/" + String(repeating: "a", count: 4_096))
  }

  // MARK: - Display safety

  check("display sanitizer escapes invisible control and format scalars") {
    sanitizedDisplay("safe\n\u{202E}text") == "safe\\u{A}\\u{202E}text"
  }

  // MARK: - Duration + errors

  check("30s") { parseDuration("30s") == 30 }
  check("5m") { parseDuration("5m") == 300 }
  check("2h") { parseDuration("2h") == 7200 }
  check("bare seconds") { parseDuration("90") == 90 }
  check("garbage -> nil") { parseDuration("abc") == nil }
  check("zero and negative durations -> nil") {
    parseDuration("0") == nil && parseDuration("-1m") == nil
  }
  check("overflowing duration -> nil") { parseDuration("\(Int.max)m") == nil }
  check("exit codes") {
    SBErrorCode.ok.exitCode == 0 && SBErrorCode.approvalDenied.exitCode == 10
      && SBErrorCode.approvalTimeout.exitCode == 11 && SBErrorCode.usesExhausted.exitCode == 18
  }
  do {
    let currentHome = ProcessInfo.processInfo.environment["SECRETBROKER_HOME"]
    let legacyHome = ProcessInfo.processInfo.environment["KEYBROKER_HOME"]
    defer {
      if let currentHome {
        setenv("SECRETBROKER_HOME", currentHome, 1)
      } else {
        unsetenv("SECRETBROKER_HOME")
      }
      if let legacyHome {
        setenv("KEYBROKER_HOME", legacyHome, 1)
      } else {
        unsetenv("KEYBROKER_HOME")
      }
    }
    unsetenv("SECRETBROKER_HOME")
    setenv("KEYBROKER_HOME", "/tmp/legacy-secretbroker-check", 1)
    check("legacy environment names remain readable") {
      Contract.supportDir == "/tmp/legacy-secretbroker-check"
        && Contract.socketPath == "/tmp/legacy-secretbroker-check/keybrokerd.sock"
    }
    setenv("SECRETBROKER_HOME", "/tmp/current-secretbroker-check", 1)
    check("SecretBroker environment names take precedence") {
      Contract.supportDir == "/tmp/current-secretbroker-check"
        && Contract.socketPath == "/tmp/current-secretbroker-check/secretbrokerd.sock"
    }
  }

  // MARK: - Socket framing

  check("socket framing round-trips a complete payload") {
    var sockets = [Int32](repeating: -1, count: 2)
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else { return false }
    defer {
      close(sockets[0])
      close(sockets[1])
    }
    let payload = Data(repeating: 0x41, count: 4_096)
    return sbWriteLine(sockets[0], payload) && sbReadLine(sockets[1]) == payload
  }
  check("socket framing rejects oversized input") {
    var sockets = [Int32](repeating: -1, count: 2)
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else { return false }
    defer {
      close(sockets[0])
      close(sockets[1])
    }
    let payload = Data(repeating: 0x41, count: 33)
    guard sbWriteLine(sockets[0], payload) else { return false }
    errno = 0
    return sbReadLine(sockets[1], maxBytes: 32) == nil && errno == EMSGSIZE
  }
  check("socket reads honor configured timeouts") {
    var sockets = [Int32](repeating: -1, count: 2)
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0 else { return false }
    defer {
      close(sockets[0])
      close(sockets[1])
    }
    guard sbSetSocketTimeouts(sockets[0], seconds: 1) else { return false }
    let started = Date()
    let result = sbReadLine(sockets[0])
    let elapsed = Date().timeIntervalSince(started)
    return result == nil && elapsed >= 0.5 && elapsed < 3
  }

  // MARK: - Cookie / masking

  check("live cookie not expired") {
    Cookie(
      host: "x", name: "n", value: "v", path: "/",
      expiresUnix: Date().timeIntervalSince1970 + 3600,
      secure: true, httpOnly: true, sameSite: nil
    ).isExpired == false
  }
  check("past cookie expired") {
    Cookie(
      host: "x", name: "n", value: "v", path: "/", expiresUnix: 1,
      secure: true, httpOnly: true, sameSite: nil
    ).isExpired
  }
  check("session cookie not expired") {
    Cookie(
      host: "x", name: "n", value: "v", path: "/", expiresUnix: nil,
      secure: true, httpOnly: true, sameSite: nil
    ).isExpired == false
  }
  check("masked preview hides secret") {
    let cs = CredentialSet(
      id: "1", name: "n", type: .token, scopes: [], source: "manual",
      sensitive: true, createdAt: Date(), tokenValue: "supersecretvalue")
    return cs.maskedPreview.hasPrefix("••••") && !cs.maskedPreview.contains("supersecret")
  }

  // MARK: - Browser resolution

  check("chrome names") {
    Browser.chrome.safeStorageService == "Chrome Safe Storage"
      && Browser.chrome.safeStorageAccount == "Chrome"
  }
  check("edge account derived") { Browser.edge.safeStorageAccount == "Microsoft Edge" }
  check("brave path") {
    Browser.brave.cookiesPath(profile: "Default").hasSuffix(
      "BraveSoftware/Brave-Browser/Default/Cookies")
  }
  check("chrome profile path") {
    Browser.chrome.cookiesPath(profile: "Profile 1").hasSuffix("Google/Chrome/Profile 1/Cookies")
  }
  check("all browsers have distinct dirs") {
    Set(Browser.allCases.map { $0.userDataDir }).count == Browser.allCases.count
  }

  // MARK: - Chrome crypto round-trip

  func aesCBCEncrypt(_ plaintext: String, key: Data) -> Data {
    let pt = [UInt8](plaintext.utf8)
    let iv = [UInt8](repeating: 0x20, count: 16)
    let keyBytes = [UInt8](key)
    var out = [UInt8](repeating: 0, count: pt.count + 16)
    var moved = 0
    let status = pt.withUnsafeBytes { p in
      keyBytes.withUnsafeBytes { k in
        iv.withUnsafeBytes { i in
          CCCrypt(
            CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES),
            CCOptions(kCCOptionPKCS7Padding),
            k.baseAddress, keyBytes.count, i.baseAddress, p.baseAddress, pt.count, &out,
            out.count,
            &moved)
        }
      }
    }
    precondition(status == CCCryptorStatus(kCCSuccess))
    return Data(out.prefix(moved))
  }
  check("derived key is 16 bytes (AES-128)") {
    ChromeCrypto.deriveKey(password: Data("peanuts".utf8)).count == 16
  }
  check("key derivation deterministic + salted") {
    let a = ChromeCrypto.deriveKey(password: Data("same".utf8))
    let b = ChromeCrypto.deriveKey(password: Data("same".utf8))
    let c = ChromeCrypto.deriveKey(password: Data("diff".utf8))
    return a == b && a != c
  }
  check("v10 decrypt round-trip") {
    let key = ChromeCrypto.deriveKey(password: Data("s3cr3t".utf8))
    let secret = "session=abc123; theme=dark"
    var blob = Data("v10".utf8)
    blob.append(aesCBCEncrypt(secret, key: key))
    return (try ChromeCrypto.decrypt(blob, key: key)) == secret
  }

  // MARK: - Vault round-trip

  let home = NSTemporaryDirectory() + "sbcheck-\(UUID().uuidString)"
  try? FileManager.default.createDirectory(atPath: home, withIntermediateDirectories: true)
  setenv("SECRETBROKER_HOME", home, 1)
  setenv("SECRETBROKER_DEV_FILEKEY", "1", 1)
  let vpath = home + "/vault.enc"
  check("add / match / remove") {
    let v = try Vault(path: vpath)
    try v.add(
      CredentialSet(
        id: "cs_1", name: "gh", type: .token, scopes: ["github.com"],
        source: "manual", sensitive: true, createdAt: Date(), tokenValue: "secret"))
    let matched = v.match(scope: try Scope("github.com")) != nil
    let missed = v.match(scope: try Scope("other.com")) == nil
    let removed = try v.remove(id: "cs_1")
    return matched && missed && removed && v.count == 0
  }
  check("blob on disk is ciphertext, reopen decrypts") {
    let v = try Vault(path: vpath)
    try v.add(
      CredentialSet(
        id: "cs_9", name: "n", type: .token, scopes: ["x.com"],
        source: "manual", sensitive: true, createdAt: Date(), tokenValue: "persisted-secret"))
    let raw = try Data(contentsOf: URL(fileURLWithPath: vpath))
    let onDiskOpaque = !String(decoding: raw, as: UTF8.self).contains("persisted-secret")
    let reopened = try Vault(path: vpath)
    return onDiskOpaque
      && reopened.all.first(where: { $0.id == "cs_9" })?.tokenValue == "persisted-secret"
  }
  checkThrows("corrupt vault data fails closed") {
    try Data("not-a-valid-vault".utf8).write(to: URL(fileURLWithPath: vpath))
    _ = try Vault(path: vpath)
  }
  try? FileManager.default.removeItem(atPath: home)

  // MARK: - Live cookie source

  check("live credential preview shows 🔄, not values") {
    let cs = CredentialSet(
      id: "1", name: "gh", type: .cookieSet, scopes: ["github.com"],
      source: "chrome:Default (live)", sensitive: true, createdAt: Date(),
      cookies: [], live: LiveCookieSource(browser: "chrome", profile: "Default"))
    return cs.maskedPreview.contains("🔄") && CredentialMeta(from: cs).live
  }
  check("snapshot credential is not live") {
    let cs = CredentialSet(
      id: "2", name: "x", type: .cookieSet, scopes: ["x.com"],
      source: "chrome:Default (snapshot)", sensitive: true, createdAt: Date(),
      cookies: [
        Cookie(
          host: "x.com", name: "s", value: "v", path: "/",
          expiresUnix: nil, secure: true, httpOnly: true, sameSite: nil)
      ])
    return CredentialMeta(from: cs).live == false
  }

  // Write a synthetic Chrome cookie DB (v10 + AES-CBC) and read it back with a known key.
  func writeCookieDB(_ path: String, key: Data, host: String, name: String, value: String) {
    try? FileManager.default.removeItem(atPath: path)
    var db: OpaquePointer?
    sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil)
    defer { sqlite3_close(db) }
    sqlite3_exec(
      db,
      """
      CREATE TABLE cookies (host_key TEXT, name TEXT, encrypted_value BLOB, path TEXT,
      expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, samesite INTEGER)
      """, nil, nil, nil)
    var blob = Data("v10".utf8)
    blob.append(aesCBCEncrypt(value, key: key))
    var stmt: OpaquePointer?
    sqlite3_prepare_v2(db, "INSERT INTO cookies VALUES (?,?,?,?,0,1,1,0)", -1, &stmt, nil)
    sqlite3_bind_text(stmt, 1, host, -1, sqliteTransient)
    sqlite3_bind_text(stmt, 2, name, -1, sqliteTransient)
    blob.withUnsafeBytes {
      _ = sqlite3_bind_blob(stmt, 3, $0.baseAddress, Int32(blob.count), sqliteTransient)
    }
    sqlite3_bind_text(stmt, 4, "/", -1, sqliteTransient)
    sqlite3_step(stmt)
    sqlite3_finalize(stmt)
  }

  let dbKey = ChromeCrypto.deriveKey(password: Data("synthetic-safe-storage".utf8))
  let dbDir = NSTemporaryDirectory() + "sbcheck-cookies-\(UUID().uuidString)"
  try? FileManager.default.createDirectory(atPath: dbDir, withIntermediateDirectories: true)
  let dbPath = dbDir + "/Cookies"

  check("reads + decrypts a synthetic cookie") {
    writeCookieDB(dbPath, key: dbKey, host: "example.com", name: "sid", value: "FRESH-1")
    let c = try ChromeCookieStore.read(
      dbPath: dbPath, scope: try Scope("example.com"), key: dbKey)
    return c.first?.name == "sid" && c.first?.value == "FRESH-1"
  }
  check("re-read reflects the CURRENT db value (live, not cached)") {
    writeCookieDB(dbPath, key: dbKey, host: "example.com", name: "sid", value: "FRESH-2")
    let c = try ChromeCookieStore.read(
      dbPath: dbPath, scope: try Scope("example.com"), key: dbKey)
    return c.first?.value == "FRESH-2"
  }
  check("scope filters foreign cookies out") {
    writeCookieDB(dbPath, key: dbKey, host: "other.com", name: "sid", value: "X")
    let c = try ChromeCookieStore.read(
      dbPath: dbPath, scope: try Scope("example.com"), key: dbKey)
    return c.isEmpty
  }
  check("one undecryptable cookie does not hide usable cookies") {
    writeCookieDB(dbPath, key: dbKey, host: "example.com", name: "sid", value: "usable")
    var db: OpaquePointer?
    sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE, nil)
    sqlite3_exec(
      db,
      """
      INSERT INTO cookies VALUES \
      ('example.com','broken',X'76313000','/',0,1,1,0)
      """, nil, nil, nil)
    sqlite3_close(db)
    let result = try ChromeCookieStore.readResult(
      dbPath: dbPath, scope: Scope("example.com"), key: dbKey)
    return result.cookies.map(\.name) == ["sid"] && result.decryptionFailures == 1
  }
  checkThrows("encrypted cookie decryption failure is reported") {
    writeCookieDB(dbPath, key: dbKey, host: "example.com", name: "sid", value: "valid")
    var db: OpaquePointer?
    sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE, nil)
    sqlite3_exec(db, "UPDATE cookies SET encrypted_value=X'76313000'", nil, nil, nil)
    sqlite3_close(db)
    _ = try ChromeCookieStore.read(
      dbPath: dbPath, scope: Scope("example.com"), key: dbKey)
  }
  try? FileManager.default.removeItem(atPath: dbDir)

  // MARK: - Multi-scope + injection config

  let mHome = NSTemporaryDirectory() + "sbcheck-multi-\(UUID().uuidString)"
  try? FileManager.default.createDirectory(atPath: mHome, withIntermediateDirectories: true)
  setenv("SECRETBROKER_HOME", mHome, 1)
  setenv("SECRETBROKER_DEV_FILEKEY", "1", 1)
  check("one token matches several declared scopes, rejects others") {
    let v = try Vault(path: mHome + "/v.enc")
    try v.add(
      CredentialSet(
        id: "llm", name: "llm-key", type: .token,
        scopes: ["api.openai.com", "oai.azure.com"],
        source: "manual", sensitive: true, createdAt: Date(),
        tokenValue: "sk-xxx", injectEnv: ["OPENAI_API_KEY", "OPENAI_TOKEN"]))
    let openai = try Scope("api.openai.com")
    let azure = try Scope("oai.azure.com")
    let evil = try Scope("evil.com")
    return v.match(scope: openai) != nil && v.match(scope: azure) != nil
      && v.match(scope: evil) == nil
  }
  check("multi-value injectEnv round-trips through the vault") {
    let v = try Vault(path: mHome + "/v.enc")
    let cs = v.all.first { $0.id == "llm" }
    return cs?.injectEnv == ["OPENAI_API_KEY", "OPENAI_TOKEN"] && cs?.injectHeader == nil
  }
  check("same-scope multi-account: matchingAll returns both, pick by name") {
    let v = try Vault(path: mHome + "/v2.enc")
    try v.add(
      CredentialSet(
        id: "work", name: "work", type: .cookieSet, scopes: [".bilibili.com"],
        source: "chrome:P1 (live)", sensitive: true, createdAt: Date(),
        live: LiveCookieSource(browser: "chrome", profile: "Profile 1")))
    try v.add(
      CredentialSet(
        id: "personal", name: "personal", type: .cookieSet, scopes: [".bilibili.com"],
        source: "chrome:Default (live)", sensitive: true, createdAt: Date(),
        live: LiveCookieSource(browser: "chrome", profile: "Default")))
    let all = v.matchingAll(scope: try Scope("api.bilibili.com"))
    let work = all.first { $0.name == "work" }
    return all.count == 2 && work?.live?.profile == "Profile 1"
  }
  check("narrow credential cannot satisfy a broader or sibling scope") {
    let v = try Vault(path: mHome + "/v3.enc")
    try v.add(
      CredentialSet(
        id: "narrow", name: "narrow", type: .token,
        scopes: ["app.example.com/reports"],
        source: "manual", sensitive: true, createdAt: Date(), tokenValue: "secret"))
    let child = try Scope("app.example.com/reports/daily")
    let parent = try Scope("example.com/reports")
    let sibling = try Scope("admin.example.com/reports")
    return v.match(scope: child) != nil
      && v.match(scope: parent) == nil
      && v.match(scope: sibling) == nil
  }
  check("scope add/remove mutates the list") {
    let v = try Vault(path: mHome + "/v.enc")
    _ = try v.update(id: "llm") { $0.scopes.append("api.deepseek.com") }
    let after = v.all.first { $0.id == "llm" }?.scopes ?? []
    _ = try v.update(id: "llm") { c in c.scopes.removeAll { $0 == "oai.azure.com" } }
    let final = v.all.first { $0.id == "llm" }?.scopes ?? []
    return after.contains("api.deepseek.com") && !final.contains("oai.azure.com")
  }
  try? FileManager.default.removeItem(atPath: mHome)

  return failures
}
