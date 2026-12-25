import CryptoKit
import Darwin
import Foundation
import SecretBrokerCore

/// Append-only, hash-chained audit log (JSONL). Each event's `hash` =
/// SHA256(prevHash + canonical(event with hash="")).
///
/// `detail` is outside that hash, so versions that do not know the field still
/// verify the log. It has its own chain: `detailHash` =
/// SHA256(previous detailHash + hash + detail), skipping events without details.
///
/// A log that fails verification at startup or when it rotates is renamed, never
/// edited or deleted, and an event records the interruption.
///
/// A full log becomes `audit.log.1`. The log it replaces there is condensed into
/// `audit.log.kept`, a chain of its own with a separate size limit for each
/// `AuditKept` kind. Files are ordered in time: kept, `.1`, current.
///
/// A log that replaces another starts with an `audit-retention` event naming the
/// last hash of the one before; the kept log names the first hash of the one
/// after. A missing or replaced file is noticed that way, and `coverage` then
/// claims only what follows it.
final class AuditLog {
  /// Called with every current notice whenever the list changes.
  var onNotices: (([String]) -> Void)?

  private let path: String
  private var rotatedPath: String { path + ".1" }
  private var keptPath: String { path + ".kept" }
  /// Raised after a failed rotation, so that not every record repeats it.
  private var rotationSize = Contract.auditMaxBytes
  private var rotating = false
  private let rotationQueue = DispatchQueue(label: "com.secretbroker.audit.rotation")
  /// The current log. Its chain advances only when a record is on disk.
  private var chain = Inspection()
  private var needsNewline = false
  /// Results for the older logs, which change only when they are replaced.
  private var olderLogs: [String: (file: FileState, found: Inspection)] = [:]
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
    var firstHash: String?
    var lastHash = "genesis"
    var lastDetailHash = "genesis"
    var damage: Damage?
    var endsWithNewline = true
    /// Time of the first event, and of the first that is not a retention event.
    var start: Date?
    var oldestRecord: Date?
    var link: Link?
    /// Records are missing before this time.
    var gapEnd: Date?

    mutating func add(_ event: AuditEvent) {
      if count == 0 {
        firstHash = event.hash
        start = event.ts
        if event.mode == AuditEvent.retentionMode {
          link =
            event.detail.flatMap {
              try? WireJSON.decoder.decode(Link.self, from: Data($0.utf8))
            } ?? Link()
        }
      }
      if oldestRecord == nil, event.mode != AuditEvent.retentionMode { oldestRecord = event.ts }
      if ["audit-gap", "audit-recovery"].contains(event.mode) {
        gapEnd = AuditLog.after(event.ts)
      }
      count += 1
      lastHash = event.hash
      lastDetailHash = event.detailHash ?? lastDetailHash
    }
  }

  /// Detail of a retention event.
  private struct Link: Codable {
    /// In a log that replaced another. Absent when that one was not there.
    var previousLog: String?
    /// In the kept log.
    var nextLog: String?
    var coverage: AuditCoverage?
  }

  private struct FileState: Equatable {
    let inode: UInt64
    let size: Int64
    let seconds: Int
    let nanoseconds: Int

    init?(_ path: String) {
      var info = stat()
      guard stat(path, &info) == 0 else { return nil }
      inode = UInt64(info.st_ino)
      size = Int64(info.st_size)
      seconds = info.st_mtimespec.tv_sec
      nanoseconds = info.st_mtimespec.tv_nsec
    }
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
      let found = data.map { inspect($0) } ?? Inspection(damage: .invalid)
      if let damage = found.damage {
        record(try setAside(path, damage, data: data, validCount: found.count))
      } else {
        chain = found
        needsNewline = !found.endsWithNewline
      }
    }
    if chain.count == 0, lostEvents == 0,
      [rotatedPath, keptPath].contains(where: FileManager.default.fileExists(atPath:))
    {
      // The log that followed these is gone.
      record(linkEvent(previousLog: nil))
    }
    preservedNotices = Self.preservedNotices(besides: path)
    // Reading them takes a while, and the first page of the history needs it.
    rotationQueue.async { [weak self] in _ = self?.coverage() }
  }

  /// Problems the user should see: interrupted chains and lost records.
  var notices: [String] { queue.sync { currentNotices } }
  /// Whether a record would probably succeed, without writing one.
  var isWritable: Bool {
    queue.sync {
      let fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC | O_NONBLOCK)
      guard fd >= 0 else { return false }
      defer { close(fd) }
      var volume = statvfs()
      return lostEvents == 0 && fstatvfs(fd, &volume) == 0 && volume.f_bavail > 16
    }
  }

  /// Set while records cannot be written, for the callers affected by it.
  var writeWarning: String? {
    queue.sync {
      writeError.map {
        "The audit log could not be written (\($0)). This operation may not be recorded."
      }
    }
  }

  /// Returns whether the event was recorded.
  @discardableResult
  func append(
    client: ClientIdentity, scope: String, mode: String, decision: String,
    issuedVia: String?, grantID: String?, credentialSetID: String?,
    rawExposure: Bool, result: String, requestID: String, details: AuditDetails? = nil
  ) -> Bool {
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
      let event = Self.bounded(
        AuditEvent(
          ts: Date(), requestID: requestID, client: client, scope: scope,
          mode: mode, decision: decision, issuedVia: issuedVia,
          grantID: grantID, credentialSetID: credentialSetID,
          rawExposure: rawExposure, result: result,
          prevHash: "", hash: "", detail: details.flatMap(Self.encoded)))
      // Never record an event after a gap that is itself unrecorded.
      if lostEvents > 0 || !write(event) {
        lostEvents += 1
        everLost = true
        return false
      }
      return true
    }
  }

  /// Records why the daemon is about to exit. The app restarts it a few times,
  /// so a repeated cause is recorded once until something else happens.
  func recordFailedStart(_ failure: StartupFailure) {
    let latest = try? page(
      limit: 1, cursor: nil, sinceSeconds: nil, credentialID: nil, outcome: nil
    ).events.first
    guard latest?.mode != "start-failed" || latest?.scope != failure.rawValue else { return }
    queue.sync {
      record(
        internalEvent(mode: "start-failed", scope: failure.rawValue, result: "START_FAILED"))
    }
  }

  func read(sinceSeconds: Int?) -> [AuditEvent] {
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else { return [] }
    let cutoff = sinceSeconds.map { Date().addingTimeInterval(TimeInterval(-$0)) }
    var events: [AuditEvent] = []
    for line in data.split(separator: UInt8(ascii: "\n")) {
      guard var ev = try? WireJSON.decoder.decode(AuditEvent.self, from: line),
        ev.mode != AuditEvent.retentionMode
      else { continue }
      if let cutoff, ev.ts < cutoff { continue }
      // This unpaged form must stay as small as it was before details existed.
      ev.detail = nil
      ev.detailHash = nil
      events.append(ev)
    }
    return events
  }

  /// Reads backwards from the newest record, or from `cursor`, and continues
  /// into the rotated log. A cursor names a file by its inode, so new records
  /// and a rotation between pages do not shift it.
  func page(
    limit: Int, cursor: String?, sinceSeconds: Int?, credentialID: String?, outcome: AuditOutcome?
  ) throws -> AuditPage {
    var position: (inode: UInt64, offset: UInt64)?
    var resumeAt: Date?
    if let cursor {
      let parts = cursor.split(separator: ":").compactMap { UInt64($0) }
      guard parts.count == 3 else { throw SBError(.invalidArgs, "invalid audit cursor") }
      position = (parts[0], parts[1])
      let files = [path, rotatedPath, keptPath].compactMap {
        (try? FileManager.default.attributesOfItem(atPath: $0))?[.systemFileNumber] as? UInt64
      }
      if !files.contains(parts[0]) {
        // The file was condensed meanwhile. Continue by time: records from the
        // same second can repeat, but none is skipped.
        position = nil
        resumeAt = Date(timeIntervalSince1970: TimeInterval(parts[2]))
      }
    }
    let cutoff = sinceSeconds.map { Date().addingTimeInterval(TimeInterval(-$0)) }
    var events: [AuditEvent] = []
    var bytes = 0
    var seen: Set<UInt64> = []
    for file in [path, rotatedPath, keptPath] {
      let fd = open(file, O_RDONLY | O_CLOEXEC | O_NONBLOCK)
      if fd < 0, errno == ENOENT { continue }
      var info = stat()
      guard fd >= 0, fstat(fd, &info) == 0 else {
        let reason = String(cString: strerror(errno))
        if fd >= 0 { close(fd) }
        throw SBError(.internal, "the audit log could not be read (\(reason))")
      }
      defer { close(fd) }
      let inode = UInt64(info.st_ino)
      // A rotation between the two opens would show the same file twice.
      guard seen.insert(inode).inserted else { continue }
      if let position, position.inode != inode { continue }
      let end = position.map { min($0.offset, UInt64(info.st_size)) } ?? UInt64(info.st_size)
      position = nil
      var next: UInt64?
      try Self.forEachLineBackwards(fd: fd, end: end) { line, offset in
        guard events.count < limit, bytes < Self.pageBytes else {
          next = offset + UInt64(line.count)
          return false
        }
        guard var event = try? WireJSON.decoder.decode(AuditEvent.self, from: line),
          event.mode != AuditEvent.retentionMode,
          cutoff.map({ event.ts >= $0 }) ?? true,
          resumeAt.map({ event.ts <= $0 }) ?? true,
          credentialID == nil || event.uses(credentialID: credentialID!),
          outcome == nil || event.outcome == outcome
        else { return true }
        if line.count > Self.maxPageLineBytes { event = Self.shortened(event) }
        bytes += min(line.count, Self.maxPageLineBytes)
        events.append(event)
        return true
      }
      if let next {
        let time = UInt64(max(0, (events.last?.ts ?? Date()).timeIntervalSince1970))
        return AuditPage(
          events: events, nextCursor: "\(inode):\(next):\(time)", coverage: coverage())
      }
    }
    return AuditPage(events: events, nextCursor: nil, coverage: coverage())
  }

  /// Keeps a page well below the wire frame limit.
  private static let pageBytes = 400_000
  private static let maxPageLineBytes = 32_768

  /// Limits text that a request can choose, so that no event needs much space.
  private static func bounded(_ event: AuditEvent) -> AuditEvent {
    var event = event
    let name = ActivityText.maxNameBytes
    event.client.declaredLabel = event.client.declaredLabel.map { shortenedText($0, bytes: name) }
    event.client.exePath = shortenedText(event.client.exePath, bytes: 1_024)
    event.client.codeSignature = shortenedText(event.client.codeSignature, bytes: 512)
    event.client.codeIdentifier = event.client.codeIdentifier.map { shortenedText($0, bytes: name) }
    event.client.capabilities = event.client.capabilities.map {
      $0.prefix(16).map { shortenedText($0, bytes: 64) }
    }
    event.scope = shortenedText(event.scope, bytes: 2_048)
    event.grantID = event.grantID.map { shortenedText($0, bytes: 128) }
    event.credentialSetID = event.credentialSetID.map { shortenedText($0, bytes: 128) }
    return event
  }

  /// Logs from earlier versions can hold events that are too large to send.
  private static func shortened(_ event: AuditEvent) -> AuditEvent {
    var event = bounded(event)
    event.client.capabilities = nil
    if let detail = event.detail, detail.utf8.count > maxPageLineBytes / 2 {
      event.detail = nil
      event.detailHash = nil
    }
    return event
  }

  /// Calls `body` with each line before `end` and its offset, last line first,
  /// until it returns false.
  private static func forEachLineBackwards(
    fd: Int32, end: UInt64, _ body: (Data, UInt64) -> Bool
  ) throws {
    let newline = UInt8(ascii: "\n")
    var start = end
    var pending = Data()
    while start > 0 {
      let count = Int(min(start, 65_536))
      start -= UInt64(count)
      var chunk = Data(count: count)
      let received = chunk.withUnsafeMutableBytes { pread(fd, $0.baseAddress, count, off_t(start)) }
      guard received == count else {
        throw SBError(.internal, "the audit log could not be read")
      }
      pending = chunk + pending
      // Without the start of the file, the first line may be incomplete.
      let complete: Data.Index
      if start == 0 {
        complete = pending.startIndex
      } else if let first = pending.firstIndex(of: newline) {
        complete = first + 1
      } else {
        continue
      }
      for line in pending[complete...].split(separator: newline).reversed()
      where !body(Data(line), start + UInt64(line.startIndex - pending.startIndex)) {
        return
      }
      pending = Data(pending[..<complete])
    }
  }

  /// Recompute the hash chain and detect tampering. Returns the number of
  /// valid events and the 0-based index of the first broken link (if any).
  func verify() -> (ok: Bool, count: Int, brokenAt: Int?) {
    // Hash outside the queue, so that a long log does not delay new records.
    let (data, expected) = queue.sync {
      (try? Data(contentsOf: URL(fileURLWithPath: path)), chain.lastHash)
    }
    guard let data else {
      let missing = !FileManager.default.fileExists(atPath: path)
      return missing && expected == "genesis" ? (true, 0, nil) : (false, 0, 0)
    }
    let found = inspect(data)
    return (found.damage == nil, found.count, found.damage == nil ? nil : found.count)
  }

  /// Verifies the logs kept by rotation.
  func verifyOlder() -> [(name: String, ok: Bool, count: Int)] {
    let logs = queue.sync {
      [rotatedPath, keptPath].filter(FileManager.default.fileExists(atPath:)).map {
        (($0 as NSString).lastPathComponent, try? Data(contentsOf: URL(fileURLWithPath: $0)))
      }
    }
    return logs.map { name, data in
      let found = data.map { inspect($0) } ?? Inspection(damage: .invalid)
      return (name, found.damage == nil, found.count)
    }
  }

  private func inspect(
    _ data: Data, after start: Inspection = Inspection(),
    each: ((AuditEvent, Int) -> Void)? = nil
  ) -> Inspection {
    var found = start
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
      if event.detail != nil || event.detailHash != nil {
        guard let detail = event.detail,
          event.detailHash
            == Self.detailHash(prev: found.lastDetailHash, hash: event.hash, detail: detail)
        else {
          found.damage = .invalid
          return found
        }
      }
      found.add(event)
      each?(event, line.count + 1)
    }
    return found
  }

  /// Renames a damaged log and returns the event that records it.
  private func setAside(
    _ file: String, _ damage: Damage, data: Data?, validCount: Int
  ) throws -> AuditEvent {
    let stamp = ISO8601DateFormatter.string(
      from: Date(), timeZone: .gmt, formatOptions: [.withYear, .withMonth, .withDay, .withTime])
    var kept = "\(path).\(damage.rawValue)-\(stamp)"
    if FileManager.default.fileExists(atPath: kept) { kept += "-" + shortID() }
    do {
      // Fails rather than replacing an existing file.
      try FileManager.default.moveItem(atPath: file, toPath: kept)
    } catch {
      throw SBError(
        .internal, "the damaged audit log could not be moved aside", detail: ["path": file])
    }
    try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: kept)
    let name = (kept as NSString).lastPathComponent
    let digest = data.map(Self.sha256) ?? "unreadable"
    log("WARNING: audit chain interrupted (\(damage.rawValue)); kept the old log as \(name)")
    return internalEvent(
      mode: "audit-recovery",
      scope: "\(name): \(validCount) valid event(s) before the damage; file \(digest)",
      result: "CHAIN_INTERRUPTED")
  }

  private func record(_ event: AuditEvent) {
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
    e.detail = nil
    e.detailHash = nil
    let body = (try? AuditLog.canonical.encode(e)) ?? Data()
    return Self.sha256(Data(prev.utf8) + body)
  }

  private static func detailHash(prev: String, hash: String, detail: String) -> String {
    sha256(Data((prev + hash + detail).utf8))
  }

  private static func encoded(_ details: AuditDetails) -> String? {
    (try? canonical.encode(details)).map { String(decoding: $0, as: UTF8.self) }
  }

  private static func sha256(_ data: Data) -> String {
    "sha256:" + SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }

  // MARK: - rotation

  private static func keptBytes(_ kind: AuditKept) -> Int {
    switch kind {
    case .approval: return Contract.auditMaxBytes
    case .refusal, .credential, .change: return Contract.auditMaxBytes / 4
    case .use: return Contract.auditMaxBytes / 2
    }
  }

  /// Starts to verify a full log and condense the one it will replace. New
  /// records are written meanwhile, so that no request waits for this.
  private func rotateIfNeeded() {
    let size = ((try? FileManager.default.attributesOfItem(atPath: path))?[.size] as? Int) ?? 0
    guard size > rotationSize, !rotating else { return }
    rotating = true
    rotationQueue.async { [self] in
      let data = (try? Data(contentsOf: URL(fileURLWithPath: path))) ?? Data()
      // A record may be half written.
      let checked = data[..<(data.lastIndex(of: UInt8(ascii: "\n")).map { $0 + 1 } ?? 0)]
      let found = inspect(checked)
      let condensed = Result {
        found.damage == nil ? try condenseRotated(before: found) : (damaged: [], prepared: false)
      }
      queue.sync {
        let before = currentNotices
        finishRotation(found, checkedBytes: checked.count, condensed: condensed)
        rotating = false
        if currentNotices != before { onNotices?(currentNotices) }
      }
    }
  }

  /// Verifies the records written since, moves the log to `audit.log.1`, and
  /// starts a new chain. When this fails the log keeps growing, rather than
  /// losing records.
  private func finishRotation(
    _ checked: Inspection, checkedBytes: Int,
    condensed: Result<(damaged: [AuditEvent], prepared: Bool), Error>
  ) {
    do {
      var (damaged, prepared) = try condensed.get()
      let data = try? Data(contentsOf: URL(fileURLWithPath: path))
      var found = checked
      if found.damage == nil {
        found = data.map { inspect($0.dropFirst(checkedBytes), after: found) } ?? found
        // Catches missing records at the end, too.
        if found.damage == nil, data == nil || found.lastHash != chain.lastHash {
          found.damage = .invalid
        }
      }
      if let damage = found.damage {
        damaged.append(try setAside(path, damage, data: data, validCount: found.count))
      } else {
        if prepared { try Self.move(keptPath + ".new", to: keptPath) }
        try Self.move(path, to: rotatedPath)
        olderLogs[rotatedPath] = FileState(rotatedPath).map { ($0, found) }
      }
      chain = Inspection()
      needsNewline = false
      rotationSize = Contract.auditMaxBytes
      if found.damage == nil { record(linkEvent(previousLog: found.lastHash)) }
      damaged.forEach(record)
    } catch {
      let size = ((try? FileManager.default.attributesOfItem(atPath: path))?[.size] as? Int) ?? 0
      rotationSize = size + Contract.auditMaxBytes / 8
      log("WARNING: audit log rotation failed, so the log keeps growing: \(error)")
    }
    // A log can have been set aside even if a later step failed.
    preservedNotices = Self.preservedNotices(besides: path)
  }

  private static func move(_ source: String, to target: String) throws {
    guard rename(source, target) == 0 else {
      throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
  }

  /// Prepares `audit.log.kept.new` with what must outlive `audit.log.1`, which
  /// this rotation replaces. Also returns events for logs found damaged.
  private func condenseRotated(
    before current: Inspection
  ) throws -> (damaged: [AuditEvent], prepared: Bool) {
    let prepared = keptPath + ".new"
    unlink(prepared)
    typealias Record = (event: AuditEvent, bytes: Int)
    var damaged: [AuditEvent] = []
    func load(_ file: String) throws -> (records: [Record], found: Inspection)? {
      guard FileManager.default.fileExists(atPath: file) else { return nil }
      var records: [Record] = []
      let data = try? Data(contentsOf: URL(fileURLWithPath: file))
      let found =
        data.map { inspect($0) { records.append(($0, $1)) } } ?? Inspection(damage: .invalid)
      guard let damage = found.damage else { return (records, found) }
      damaged.append(try setAside(file, damage, data: data, validCount: found.count))
      return nil
    }
    guard let retired = try load(rotatedPath) else { return (damaged, false) }
    let older = try load(keptPath)
    var coverage = Self.reach(kept: older?.found, rotated: retired.found, current: current).kinds

    var records = older?.records ?? []
    // Both logs hold the same records if an earlier attempt stopped halfway.
    let known = Set(records.map { Self.identity($0.event) })
    records += retired.records.map { record in
      // An earlier version did not limit the text.
      guard record.bytes > 8_192 else { return record }
      let event = Self.bounded(record.event)
      return (event, (try? Self.canonical.encode(event).count + 1) ?? record.bytes)
    }.filter { !known.contains(Self.identity($0.event)) }
    var used: [AuditKept: Int] = [:]
    var full: Set<AuditKept> = []
    var newestFirst: [AuditEvent] = []
    for (event, bytes) in records.reversed() {
      guard let kind = event.kept else { continue }
      used[kind, default: 0] += bytes
      if !full.contains(kind), used[kind, default: 0] <= Self.keptBytes(kind) {
        newestFirst.append(event)
      } else if full.insert(kind).inserted {
        coverage[kind] = max(coverage[kind] ?? event.ts, Self.after(event.ts))
      }
    }

    let header = retentionEvent(
      "records kept from older logs", Link(nextLog: current.firstHash, coverage: coverage))
    var output = Data()
    var hash = "genesis"
    var detailHash = "genesis"
    for event in [header] + newestFirst.reversed() {
      let event = linked(event, hash: hash, detailHash: detailHash)
      output += try Self.canonical.encode(event) + Data("\n".utf8)
      hash = event.hash
      detailHash = event.detailHash ?? detailHash
    }
    do {
      try Self.append(output, to: prepared)
    } catch {
      unlink(prepared)
      throw error
    }
    return (damaged, true)
  }

  private static func identity(_ event: AuditEvent) -> [String] {
    [
      event.requestID, event.mode, event.scope, event.decision, event.result,
      event.grantID ?? "", String(event.ts.timeIntervalSince1970),
    ]
  }

  private func retentionEvent(_ scope: String, _ link: Link) -> AuditEvent {
    var event = internalEvent(mode: AuditEvent.retentionMode, scope: scope, result: "OK")
    event.detail = (try? Self.canonical.encode(link)).map { String(decoding: $0, as: UTF8.self) }
    return event
  }

  private func linkEvent(previousLog: String?) -> AuditEvent {
    retentionEvent(
      previousLog == nil ? "the previous log is missing" : "continues audit.log.1",
      Link(previousLog: previousLog))
  }

  // MARK: - coverage

  /// The start of the next second. Records hold whole seconds, so a missing one
  /// can share its time with one that is present.
  private static func after(_ time: Date) -> Date {
    Date(timeIntervalSince1970: time.timeIntervalSince1970.rounded(.down) + 1)
  }

  /// Since when every record is present, and since when for each kind. What
  /// happened before the oldest log is unknown and counts as missing.
  private static func reach(
    kept: Inspection?, rotated: Inspection?, current: Inspection
  ) -> (all: Date, kinds: AuditCoverage) {
    var oldest = current
    var gap = current.gapEnd ?? .distantPast
    var next = [current.firstHash]
    var isFirst = rotated == nil
    // Versions that did not name the previous log replaced it only by rotation.
    if let rotated, rotated.damage == nil, rotated.count > 0,
      current.link == nil || current.link?.previousLog == rotated.lastHash
    {
      oldest = rotated
      gap = max(gap, rotated.gapEnd ?? .distantPast)
      next.append(rotated.firstHash)
      isFirst = true
    }
    var older = AuditCoverage()
    if let kept {
      isFirst = false
      if kept.damage == nil, let link = kept.link, let first = link.nextLog, next.contains(first) {
        older = link.coverage ?? older
      }
    }
    let start = oldest.start ?? Date()
    let all = isFirst && oldest.link == nil ? start : after(start)
    var kinds = AuditCoverage()
    for kind in AuditKept.allCases { kinds[kind] = max(older[kind] ?? all, gap) }
    return (max(all, gap), kinds)
  }

  private func coverage() -> AuditCoverage {
    for _ in 0..<5 {
      let coverage = queue.sync { knownCoverage() }
      if let coverage { return coverage }
      // Not on the queue, so that a long log does not delay new records.
      for file in [rotatedPath, keptPath] {
        guard let state = FileState(file) else { continue }
        let data = try? Data(contentsOf: URL(fileURLWithPath: file))
        let found = data.map { inspect($0) } ?? Inspection(damage: .invalid)
        queue.sync { if FileState(file) == state { olderLogs[file] = (state, found) } }
      }
    }
    // The files keep changing.
    var coverage = AuditCoverage()
    coverage.recordsSince = Date()
    return coverage
  }

  /// Nil until the older logs have been inspected.
  private func knownCoverage() -> AuditCoverage? {
    var older: [Inspection?] = []
    for file in [keptPath, rotatedPath] {
      let state = FileState(file)
      guard state == nil || olderLogs[file]?.file == state else { return nil }
      older.append(state == nil ? nil : olderLogs[file]?.found)
    }
    var current = chain
    if lostEvents > 0 || (chain.count > 0 && Self.firstHash(in: path) != chain.firstHash) {
      current.gapEnd = Self.after(Date())
    }
    var (all, coverage) = Self.reach(kept: older[0], rotated: older[1], current: current)
    coverage.recordsSince = (older + [current]).compactMap { $0?.oldestRecord }.first
    guard let oldest = coverage.recordsSince, oldest < all else {
      // Nothing older is on hand, so the start of the records says it all.
      var whole = AuditCoverage()
      whole.recordsSince = coverage.recordsSince
      return whole
    }
    for kind in AuditKept.allCases { coverage[kind] = min(coverage[kind] ?? all, all) }
    coverage.completeSince = all
    return coverage
  }

  private static func firstHash(in file: String) -> String? {
    guard let handle = FileHandle(forReadingAtPath: file) else { return nil }
    defer { try? handle.close() }
    // Longer than a record can be, unless an earlier version wrote it.
    var data = (try? handle.read(upToCount: 65_536)) ?? Data()
    if !data.contains(UInt8(ascii: "\n")) { data += (try? handle.readToEnd()) ?? Data() }
    return data.split(separator: UInt8(ascii: "\n"), maxSplits: 1).first.flatMap {
      try? WireJSON.decoder.decode(AuditEvent.self, from: $0).hash
    }
  }

  private func linked(_ event: AuditEvent, hash: String, detailHash: String) -> AuditEvent {
    var event = event
    event.prevHash = hash
    event.hash = computeHash(prev: hash, event: event)
    event.detailHash = event.detail.map {
      Self.detailHash(prev: detailHash, hash: event.hash, detail: $0)
    }
    return event
  }

  /// Links the event to the chain and writes it whole or not at all.
  private func write(_ event: AuditEvent) -> Bool {
    let event = linked(event, hash: chain.lastHash, detailHash: chain.lastDetailHash)
    do {
      var line = needsNewline ? Data("\n".utf8) : Data()
      line += try AuditLog.canonical.encode(event)
      line += Data("\n".utf8)
      try Self.append(line, to: path)
      chain.add(event)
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

  private static func append(_ line: Data, to path: String) throws {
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
