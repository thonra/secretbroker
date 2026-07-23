import Darwin
import Foundation
import KeyBrokerCore

/// Maintains the long-lived "approver" connection to keybrokerd: connects with
/// `hello_approver`, receives pushed `ApprovalRequest`s, and sends decisions back.
/// Reconnects automatically if the daemon restarts.
final class ApproverClient {
  var onRequest: ((ApprovalRequest) -> Void)?
  var onConnectionChange: ((Bool) -> Void)?

  private var fd: Int32 = -1
  private let lock = NSLock()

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
    guard let f = try? kbConnectUnix(path: Contract.socketPath) else { return false }
    guard
      let hello = try? WireJSON.encoder.encode(
        Hello(op: "hello_approver", clientLabel: "KeyBroker.app"))
    else {
      close(f)
      return false
    }
    guard kbWriteLine(f, hello), kbReadLine(f) != nil else {
      close(f)
      return false
    }
    guard kbSetSocketTimeouts(f, seconds: nil) else {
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
    while let line = kbReadLine(f) {
      guard let req = try? WireJSON.decoder.decode(ApprovalRequest.self, from: line) else {
        continue
      }
      DispatchQueue.main.async { [weak self] in self?.onRequest?(req) }
    }
    lock.lock()
    if fd >= 0 {
      close(fd)
      fd = -1
    }
    lock.unlock()
  }

  func sendDecision(_ decision: ApprovalDecision) {
    lock.lock()
    let f = fd
    lock.unlock()
    guard f >= 0, let data = try? WireJSON.encoder.encode(decision) else { return }
    kbWriteLine(f, data)
  }

  /// One-shot request on a fresh connection, for menu actions (e.g. panic).
  func oneShot(_ req: RPCRequest) -> RPCResponse? {
    guard let f = try? kbConnectUnix(path: Contract.socketPath) else { return nil }
    defer { close(f) }
    guard let hello = try? WireJSON.encoder.encode(Hello(clientLabel: "KeyBroker.app")),
      let reqData = try? WireJSON.encoder.encode(req)
    else { return nil }
    guard kbWriteLine(f, hello), kbReadLine(f) != nil, kbWriteLine(f, reqData) else {
      return nil
    }
    guard let resp = kbReadLine(f) else { return nil }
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
