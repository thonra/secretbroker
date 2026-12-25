import Darwin
import Foundation
import SecretBrokerCore

/// Maintains the long-lived "approver" connection to secretbrokerd: connects with
/// `hello_approver`, receives pushed `ApprovalRequest`s, and sends decisions back.
/// Reconnects automatically if the daemon restarts.
final class ApproverClient {
  private static let capabilities = Contract.appCapabilities

  var onRequest: ((ApprovalRequest, Date) -> Void)?
  var onCancellation: ((ApprovalCancelled) -> Void)?
  var onProviderLaunch: ((ProviderLaunchRequest) -> Void)?
  var onAuditNotices: (([String]) -> Void)?
  var onGrantsChanged: ((GrantsChanged) -> Void)?
  var onConnectionChange: ((Bool) -> Void)?

  private var fd: Int32 = -1
  private let lock = NSLock()
  private var approvalDeadlines: [String: Date] = [:]

  func start() {
    Thread.detachNewThread { [weak self] in self?.loop() }
  }

  private func loop() {
    while true {
      if connect() {
        notify(true)
        readLoop()
        notify(false)
      }
      usleep(2_000_000)  // retry every 2s
    }
  }

  private func connect() -> Bool {
    guard let f = try? sbConnectUnix(path: Contract.socketPath) else { return false }
    guard
      let hello = try? WireJSON.encoder.encode(
        Hello(
          op: "hello_approver", clientLabel: "SecretBroker.app",
          capabilities: Self.capabilities))
    else {
      close(f)
      return false
    }
    guard sbWriteLine(f, hello), sbReadLine(f) != nil else {
      close(f)
      return false
    }
    guard sbSetSocketTimeouts(f, seconds: nil) else {
      close(f)
      return false
    }
    lock.lock()
    fd = f
    lock.unlock()
    return true
  }

  private func readLoop() {
    let f = currentFD
    while let line = sbReadLine(f) {
      let op = (try? WireJSON.decoder.decode(OpPeek.self, from: line))?.op
      switch op {
      case "approval_request":
        guard let req = try? WireJSON.decoder.decode(ApprovalRequest.self, from: line) else {
          continue
        }
        // Legacy app-owned daemons use the same timeout setting as the app.
        let now = Date()
        let deadline =
          req.deadline
          ?? now.addingTimeInterval(TimeInterval(Contract.approvalTimeoutSecs))
        lock.lock()
        approvalDeadlines = approvalDeadlines.filter { $0.value > now }
        approvalDeadlines[req.id] = deadline
        lock.unlock()
        DispatchQueue.main.async { [weak self] in self?.onRequest?(req, deadline) }
      case "approval_cancelled":
        guard let cancellation = try? WireJSON.decoder.decode(ApprovalCancelled.self, from: line)
        else { continue }
        lock.lock()
        approvalDeadlines[cancellation.id] = nil
        lock.unlock()
        DispatchQueue.main.async { [weak self] in self?.onCancellation?(cancellation) }
      case "provider_launch":
        guard
          let request = try? WireJSON.decoder.decode(
            ProviderLaunchRequest.self, from: line)
        else { continue }
        DispatchQueue.main.async { [weak self] in self?.onProviderLaunch?(request) }
      case "audit_notice":
        guard let notice = try? WireJSON.decoder.decode(AuditNotice.self, from: line)
        else { continue }
        DispatchQueue.main.async { [weak self] in self?.onAuditNotices?(notice.notices) }
      case "grants_changed":
        guard let change = try? WireJSON.decoder.decode(GrantsChanged.self, from: line)
        else { continue }
        DispatchQueue.main.async { [weak self] in self?.onGrantsChanged?(change) }
      default:
        continue
      }
    }
    lock.lock()
    if fd >= 0 {
      close(fd)
      fd = -1
    }
    approvalDeadlines.removeAll()
    lock.unlock()
  }

  func isPending(_ approvalID: String) -> Bool {
    lock.lock()
    defer { lock.unlock() }
    return fd >= 0 && approvalDeadlines[approvalID].map { $0 > Date() } == true
  }

  @discardableResult
  func sendDecision(_ decision: ApprovalDecision) -> Bool {
    guard let data = try? WireJSON.encoder.encode(decision) else { return false }
    lock.lock()
    defer { lock.unlock() }
    guard fd >= 0,
      let deadline = approvalDeadlines.removeValue(forKey: decision.id), deadline > Date()
    else { return false }
    return sbWriteLine(fd, data)
  }

  /// One-shot request on a fresh connection, for menu actions (e.g. panic).
  func oneShot(_ req: RPCRequest) -> RPCResponse? {
    guard let f = try? sbConnectUnix(path: Contract.socketPath) else { return nil }
    defer { close(f) }
    guard
      let hello = try? WireJSON.encoder.encode(
        Hello(
          clientLabel: "SecretBroker.app",
          capabilities: Self.capabilities)),
      let reqData = try? WireJSON.encoder.encode(req)
    else { return nil }
    guard sbWriteLine(f, hello), sbReadLine(f) != nil, sbWriteLine(f, reqData) else {
      return nil
    }
    guard let resp = sbReadLine(f) else { return nil }
    return try? WireJSON.decoder.decode(RPCResponse.self, from: resp)
  }

  var isConnected: Bool {
    lock.lock()
    defer { lock.unlock() }
    return fd >= 0
  }
  private var currentFD: Int32 {
    lock.lock()
    defer { lock.unlock() }
    return fd
  }

  private func notify(_ up: Bool) {
    DispatchQueue.main.async { [weak self] in self?.onConnectionChange?(up) }
  }
}
