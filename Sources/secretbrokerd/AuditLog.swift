import CryptoKit
import Foundation
import SecretBrokerCore

/// Append-only, hash-chained audit log (JSONL). Each event's `hash` =
/// SHA256(prevHash + canonical(event with hash="")).
final class AuditLog {
  private let path: String
  private var lastHash: String = "genesis"
  private let queue = DispatchQueue(label: "com.secretbroker.audit")

  private static let canonical: JSONEncoder = {
    let e = JSONEncoder()
    e.outputFormatting = [.sortedKeys]
    e.dateEncodingStrategy = .iso8601
    return e
  }()

  init(path: String = Contract.auditPath) throws {
    self.path = path
    guard FileManager.default.fileExists(atPath: path) else { return }

    let text = try String(contentsOfFile: path, encoding: .utf8)
    let lines = text.split(separator: "\n")
    if let last = lines.last, let data = last.data(using: .utf8) {
      lastHash = try WireJSON.decoder.decode(AuditEvent.self, from: data).hash
    }
    let verification = verify()
    guard verification.ok else {
      throw SBError(
        .internal,
        "audit log verification failed at event #\(verification.brokenAt ?? -1)",
        detail: ["path": path])
    }
  }

  @discardableResult
  func append(
    client: ClientIdentity, scope: String, mode: String, decision: String,
    issuedVia: String?, grantID: String?, credentialSetID: String?,
    rawExposure: Bool, result: String, requestID: String
  ) -> AuditEvent {
    queue.sync {
      rotateIfNeeded()
      let prev = lastHash
      var ev = AuditEvent(
        ts: Date(), requestID: requestID, client: client, scope: scope,
        mode: mode, decision: decision, issuedVia: issuedVia,
        grantID: grantID, credentialSetID: credentialSetID,
        rawExposure: rawExposure, result: result,
        prevHash: prev, hash: "")
      ev.hash = computeHash(prev: prev, event: ev)
      lastHash = ev.hash
      if let data = try? AuditLog.canonical.encode(ev),
        var line = String(data: data, encoding: .utf8)
      {
        line += "\n"
        appendLine(line)
      }
      return ev
    }
  }

  func read(sinceSeconds: Int?) -> [AuditEvent] {
    guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return [] }
    let cutoff = sinceSeconds.map { Date().addingTimeInterval(TimeInterval(-$0)) }
    var events: [AuditEvent] = []
    for line in text.split(separator: "\n") {
      guard let d = line.data(using: .utf8),
        let ev = try? WireJSON.decoder.decode(AuditEvent.self, from: d)
      else { continue }
      if let cutoff, ev.ts < cutoff { continue }
      events.append(ev)
    }
    return events
  }

  /// Recompute the hash chain and detect tampering. Returns the number of
  /// valid events and the 0-based index of the first broken link (if any).
  func verify() -> (ok: Bool, count: Int, brokenAt: Int?) {
    guard let text = try? String(contentsOfFile: path, encoding: .utf8) else {
      return (true, 0, nil)
    }
    var prev = "genesis"
    var index = 0
    for line in text.split(separator: "\n") {
      guard let d = line.data(using: .utf8),
        let ev = try? WireJSON.decoder.decode(AuditEvent.self, from: d)
      else {
        return (false, index, index)
      }
      if ev.prevHash != prev { return (false, index, index) }
      if computeHash(prev: prev, event: ev) != ev.hash { return (false, index, index) }
      prev = ev.hash
      index += 1
    }
    return (true, index, nil)
  }

  private func computeHash(prev: String, event: AuditEvent) -> String {
    var e = event
    e.hash = ""
    let body = (try? AuditLog.canonical.encode(e)) ?? Data()
    var input = Data(prev.utf8)
    input.append(body)
    let digest = SHA256.hash(data: input)
    return "sha256:" + digest.map { String(format: "%02x", $0) }.joined()
  }

  /// Roll the log to `audit.log.1` once it passes the size cap and start a
  /// fresh chain (each file is independently chain-verifiable).
  private func rotateIfNeeded() {
    let size = ((try? FileManager.default.attributesOfItem(atPath: path))?[.size] as? Int) ?? 0
    guard size > Contract.auditMaxBytes else { return }
    try? FileManager.default.removeItem(atPath: path + ".1")
    try? FileManager.default.moveItem(atPath: path, toPath: path + ".1")
    lastHash = "genesis"
  }

  private func appendLine(_ line: String) {
    let url = URL(fileURLWithPath: path)
    if let handle = try? FileHandle(forWritingTo: url) {
      defer { try? handle.close() }
      handle.seekToEndOfFile()
      handle.write(Data(line.utf8))
    } else {
      try? line.write(toFile: path, atomically: true, encoding: .utf8)
      try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
    }
  }
}
