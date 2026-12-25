import Darwin
import Foundation
import SecretBrokerCore

/// Owns the App socket and accepts decisions only for a currently pending ID.
final class Approver {
  private let fd: Int32
  private let lock = NSLock()
  private let writeLock = NSLock()
  private var connected = true
  private var pendingID: String?
  private var decision: ApprovalDecision?
  let capabilities: Set<String>

  init(fd: Int32, capabilities: [String]) {
    self.fd = fd
    self.capabilities = Set(capabilities)
  }

  var alive: Bool { lock.withLock { connected } }

  func startReading() {
    Thread.detachNewThread { self.readLoop() }
  }

  func disconnect() {
    lock.withLock {
      guard connected else { return }
      connected = false
      shutdown(fd, SHUT_RDWR)
    }
  }

  func ask(_ request: ApprovalRequest, prompt: BrokerState.Prompt) -> ApprovalDecision? {
    guard !prompt.cancelled, !prompt.expired,
      let data = try? WireJSON.encoder.encode(request)
    else { return nil }
    lock.withLock { pendingID = request.id }
    defer {
      lock.withLock {
        pendingID = nil
        decision = nil
      }
    }
    guard write(data) else { return nil }
    prompt.markShown()

    while !prompt.cancelled && !prompt.expired && alive {
      if let result = lock.withLock({ decision }), !prompt.cancelled, !prompt.expired {
        return result
      }
      Thread.sleep(forTimeInterval: 0.05)
    }
    // Retire the ID before notifying the UI, even if a reply is already in flight.
    lock.withLock { pendingID = nil }
    let event = ApprovalCancelled(
      id: request.id, reason: prompt.cancelled ? "cancelled" : "timeout")
    if let data = try? WireJSON.encoder.encode(event) { _ = write(data) }
    return nil
  }

  func launchProvider(_ request: ProviderLaunchRequest) -> Bool {
    let capability =
      request.sessionKind == .external
      ? Contract.externalSecretCapability : Contract.commandProviderCapability
    guard capabilities.contains(capability),
      let data = try? WireJSON.encoder.encode(request)
    else { return false }
    return write(data)
  }

  func showNotices(_ notices: [String]) {
    guard let data = try? WireJSON.encoder.encode(AuditNotice(notices: notices)) else { return }
    _ = write(data)
  }

  func showGrants(_ change: GrantsChanged) {
    guard capabilities.contains(Contract.activeGrantsCapability),
      let data = try? WireJSON.encoder.encode(change)
    else { return }
    _ = write(data)
  }

  private func write(_ data: Data) -> Bool {
    writeLock.withLock {
      guard alive else { return false }
      if sbWriteLine(fd, data) { return true }
      disconnect()
      return false
    }
  }

  private func readLoop() {
    while let line = sbReadLine(fd) {
      guard let reply = try? WireJSON.decoder.decode(ApprovalDecision.self, from: line),
        reply.op == "approval_decision"
      else { continue }
      lock.withLock {
        if connected, pendingID == reply.id, decision == nil { decision = reply }
      }
    }
    disconnect()
    log("approver disconnected")
    writeLock.withLock { _ = close(fd) }
  }
}

/// Holds the current approver connection (last App to connect wins).
final class ApproverRegistry {
  private var current: Approver?
  private let lock = NSLock()
  private var notices: [String] = []
  private var grants = GrantsChanged(count: 0, nextExpiry: nil)
  /// Keeps notices in order without blocking the audit log on the App socket.
  private let noticeQueue = DispatchQueue(label: "com.secretbroker.notices")

  /// Sends audit notices now and to every App that connects later.
  func publish(_ notices: [String]) {
    noticeQueue.async {
      self.notices = notices
      self.active()?.showNotices(notices)
    }
  }

  /// Tells the App when the number of active grants or their next expiry changes.
  func publish(_ grants: GrantsChanged) {
    noticeQueue.async {
      guard self.grants != grants else { return }
      self.grants = grants
      self.active()?.showGrants(grants)
    }
  }

  func set(_ approver: Approver) {
    lock.withLock {
      current?.disconnect()
      current = approver
    }
    approver.startReading()
    noticeQueue.async {
      if !self.notices.isEmpty { approver.showNotices(self.notices) }
      if self.grants.count > 0 { approver.showGrants(self.grants) }
    }
  }

  func active() -> Approver? {
    lock.withLock {
      if let current, current.alive { return current }
      current = nil
      return nil
    }
  }

  func launchProvider(_ request: ProviderLaunchRequest) -> Bool {
    active()?.launchProvider(request) ?? false
  }
}
