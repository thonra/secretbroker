import CryptoKit
import Darwin
import Foundation
import SecretBrokerCore

/// Append-only, hash-chained audit log (JSONL). Each event's `hash` =
/// SHA256(prevHash + canonical(event with hash="")).
///
/// A log that fails verification at startup is renamed, never edited or
/// deleted, and a new chain starts with an event that records the interruption.
final class AuditLog {
  /// Called with every current notice whenever the list changes.
  var onNotices: (([String]) -> Void)?

  private let path: String
  private var lastHash: String = "genesis"
  private var needsNewline = false
  private var preservedNotices: [String] = []
  private var lostEvents = 0
  private var everLost = false
  private var writeError: String?
  private let queue = DispatchQueue(label: "com.secretbroker.audit")

  private enum Damage: String, CaseIterable {
    /// Only the last record is bad and it has no line ending.
    case incomplete
    case invalid

    func notice(file: String) -> String {
      let finding =
        self == .incomplete
        ? "The audit log ended in an incomplete record. A power loss or full disk can cause "
          + "this, but SecretBroker cannot rule out that someone edited the file."
        : "The audit log failed verification. Its records may have been altered."
      return finding + " The record chain is interrupted: SecretBroker started a new log and "
        + "kept the old one as \(file). Review that file, then move it elsewhere to dismiss "
        + "this notice."
    }
  }

  private struct Inspection {
    var count = 0
    var lastHash = "genesis"
    var damage: Damage?
    var endsWithNewline = true
  }

  private static let canonical: JSONEncoder = {
    let e = JSONEncoder()
    e.outputFormatting = [.sortedKeys]
    e.dateEncodingStrategy = .iso8601
    return e
  }()

  init(path: String = Contract.auditPath) throws {
    self.path = path
    // `fileExists` is false for a dangling link; the first append reports that.
    if FileManager.default.fileExists(atPath: path) {
      let data = try? Data(contentsOf: URL(fileURLWithPath: path))
      let found = data.map(inspect) ?? Inspection(damage: .invalid)
      if let damage = found.damage {
        try preserve(damage, data: data, validCount: found.count)
      } else {
        lastHash = found.lastHash
        needsNewline = !found.endsWithNewline
      }
    }
    preservedNotices = Self.preservedNotices(besides: path)
  }

  /// Problems the user should see: interrupted chains and lost records.
  var notices: [String] { queue.sync { currentNotices } }

  /// Set while records cannot be written, for the callers affected by it.
  var writeWarning: String? {
    queue.sync {
      writeError.map {
        "The audit log could not be written (\($0)). This operation may not be recorded."
      }
    }
  }

  func append(
    client: ClientIdentity, scope: String, mode: String, decision: String,
    issuedVia: String?, grantID: String?, credentialSetID: String?,
    rawExposure: Bool, result: String, requestID: String
  ) {
    queue.sync {
      let before = currentNotices
      defer { if currentNotices != before { onNotices?(currentNotices) } }
      rotateIfNeeded()
      if lostEvents > 0,
        write(
          internalEvent(
            mode: "audit-gap", scope: "\(lostEvents) event(s) could not be recorded",
            result: "WRITE_FAILED"))
      {
        lostEvents = 0
      }
      let event = AuditEvent(
        ts: Date(), requestID: requestID, client: client, scope: scope,
        mode: mode, decision: decision, issuedVia: issuedVia,
        grantID: grantID, credentialSetID: credentialSetID,
        rawExposure: rawExposure, result: result,
        prevHash: "", hash: "")
      // Never record an event after a gap that is itself unrecorded.
      if lostEvents > 0 || !write(event) {
        lostEvents += 1
        everLost = true
      }
    }
  }

  func read(sinceSeconds: Int?) -> [AuditEvent] {
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else { return [] }
    let cutoff = sinceSeconds.map { Date().addingTimeInterval(TimeInterval(-$0)) }
    var events: [AuditEvent] = []
    for line in data.split(separator: UInt8(ascii: "\n")) {
      guard let ev = try? WireJSON.decoder.decode(AuditEvent.self, from: line) else { continue }
      if let cutoff, ev.ts < cutoff { continue }
      events.append(ev)
    }
    return events
  }

  /// Recompute the hash chain and detect tampering. Returns the number of
  /// valid events and the 0-based index of the first broken link (if any).
  func verify() -> (ok: Bool, count: Int, brokenAt: Int?) {
    queue.sync {
      guard FileManager.default.fileExists(atPath: path) else {
        return lastHash == "genesis" ? (true, 0, nil) : (false, 0, 0)
      }
      guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else {
        return (false, 0, 0)
      }
      let found = inspect(data)
      return (found.damage == nil, found.count, found.damage == nil ? nil : found.count)
    }
  }

  private func inspect(_ data: Data) -> Inspection {
    var found = Inspection()
    found.endsWithNewline = data.isEmpty || data.last == UInt8(ascii: "\n")
    let lines = data.split(separator: UInt8(ascii: "\n"))
    for (index, line) in lines.enumerated() {
      guard let event = try? WireJSON.decoder.decode(AuditEvent.self, from: line) else {
        found.damage =
          index == lines.count - 1 && !found.endsWithNewline ? .incomplete : .invalid
        return found
      }
      guard event.prevHash == found.lastHash,
        computeHash(prev: found.lastHash, event: event) == event.hash
      else {
        found.damage = .invalid
        return found
      }
      found.lastHash = event.hash
      found.count += 1
    }
    return found
  }

  private func preserve(_ damage: Damage, data: Data?, validCount: Int) throws {
    let stamp = ISO8601DateFormatter.string(
      from: Date(), timeZone: .gmt, formatOptions: [.withYear, .withMonth, .withDay, .withTime])
    var kept = "\(path).\(damage.rawValue)-\(stamp)"
    if FileManager.default.fileExists(atPath: kept) { kept += "-" + shortID() }
    do {
      // Fails rather than replacing an existing file.
      try FileManager.default.moveItem(atPath: path, toPath: kept)
    } catch {
      throw SBError(
        .internal, "the damaged audit log could not be moved aside", detail: ["path": path])
    }
    try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: kept)
    let name = (kept as NSString).lastPathComponent
    let digest = data.map(Self.sha256) ?? "unreadable"
    log("WARNING: audit chain interrupted (\(damage.rawValue)); kept the old log as \(name)")
    let event = internalEvent(
      mode: "audit-recovery",
      scope: "\(name): \(validCount) valid event(s) before the damage; file \(digest)",
      result: "CHAIN_INTERRUPTED")
    if !write(event) {
      lostEvents += 1
      everLost = true
    }
  }

  /// The file name keeps the finding, so the notice survives daemon restarts.
  private static func preservedNotices(besides path: String) -> [String] {
    let url = URL(fileURLWithPath: path)
    let names =
      (try? FileManager.default.contentsOfDirectory(
        atPath: url.deletingLastPathComponent().path)) ?? []
    return names.sorted().compactMap { name in
      Damage.allCases.first { name.hasPrefix("\(url.lastPathComponent).\($0.rawValue)-") }?
        .notice(file: name)
    }
  }

  private var currentNotices: [String] {
    var notices = preservedNotices
    if let writeError {
      notices.append(
        "The audit log cannot be written (\(writeError)). Operations continue but are not "
          + "recorded.")
    } else if everLost {
      notices.append(
        "Some operations were not recorded because the audit log could not be written. "
          + "Recording works again.")
    }
    return notices
  }

  private func internalEvent(mode: String, scope: String, result: String) -> AuditEvent {
    let client = ClientIdentity(
      declaredLabel: "secretbrokerd", uid: Int(getuid()), pid: Int(getpid()),
      exePath: CommandLine.arguments.first ?? "secretbrokerd",
      codeSignature: "daemon-internal", trusted: true, sessionID: nil, role: .other)
    return AuditEvent(
      ts: Date(), requestID: shortID(), client: client, scope: scope, mode: mode,
      decision: "n/a", issuedVia: "daemon", grantID: nil, credentialSetID: nil,
      rawExposure: false, result: result, prevHash: "", hash: "")
  }

  private func computeHash(prev: String, event: AuditEvent) -> String {
    var e = event
    e.hash = ""
    let body = (try? AuditLog.canonical.encode(e)) ?? Data()
    return Self.sha256(Data(prev.utf8) + body)
  }

  private static func sha256(_ data: Data) -> String {
    "sha256:" + SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }

  /// Roll the log to `audit.log.1` once it passes the size cap and start a
  /// fresh chain (each file is independently chain-verifiable).
  private func rotateIfNeeded() {
    let size = ((try? FileManager.default.attributesOfItem(atPath: path))?[.size] as? Int) ?? 0
    guard size > Contract.auditMaxBytes else { return }
    guard rename(path, path + ".1") == 0 else { return }
    lastHash = "genesis"
    needsNewline = false
  }

  /// Links the event to the chain and writes it whole or not at all. The chain
  /// advances only when the record is on disk.
  private func write(_ event: AuditEvent) -> Bool {
    var event = event
    event.prevHash = lastHash
    event.hash = computeHash(prev: lastHash, event: event)
    do {
      var line = needsNewline ? Data("\n".utf8) : Data()
      line += try AuditLog.canonical.encode(event)
      line += Data("\n".utf8)
      try appendLine(line)
      lastHash = event.hash
      needsNewline = false
      writeError = nil
      return true
    } catch {
      let reason = (error as? POSIXError).map { String(cString: strerror($0.code.rawValue)) }
      if writeError == nil { log("WARNING: audit log write failed: \(error)") }
      writeError = reason ?? "unknown error"
      return false
    }
  }

  private func appendLine(_ line: Data) throws {
    func failure() -> POSIXError { POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    let fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NONBLOCK, 0o600)
    guard fd >= 0 else { throw failure() }
    defer { close(fd) }
    let start = lseek(fd, 0, SEEK_END)
    guard start >= 0 else { throw failure() }
    var written = 0
    while written < line.count {
      let count = line.withUnsafeBytes {
        Darwin.write(fd, $0.baseAddress! + written, line.count - written)
      }
      if count < 0, errno == EINTR { continue }
      guard count > 0 else {
        let error = failure()
        // Drop a partial record so the next one still follows a complete line.
        ftruncate(fd, start)
        throw error
      }
      written += count
    }
  }
}
