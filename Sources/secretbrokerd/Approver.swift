import Darwin
import Foundation
import SecretBrokerCore

/// A connected menu-bar app acting as the approval UI. Owns the socket fd and
/// runs a reader thread that correlates `approval_decision` frames back to the
/// broker thread waiting in `ask(...)`.
final class Approver {
  private let fd: Int32
  private let lock = NSLock()
  private let writeLock = NSLock()
  private var waiters: [String: DispatchSemaphore] = [:]
  private var results: [String: ApprovalDecision] = [:]
  private(set) var alive = true
  let supportsCommandProviders: Bool
  let supportsExternalSecrets: Bool
  let supportsExternalLoaderLibrary: Bool

  init(fd: Int32, capabilities: [String]) {
    self.fd = fd
    self.supportsCommandProviders = capabilities.contains(Contract.commandProviderCapability)
    self.supportsExternalSecrets = capabilities.contains(Contract.externalSecretCapability)
    self.supportsExternalLoaderLibrary = capabilities.contains(
      Contract.externalLoaderLibraryCapability)
    Thread.detachNewThread { [weak self] in self?.readLoop() }
  }

  /// Push a request to the app and block (up to `timeoutSecs`) for its decision.
  /// Returns nil on timeout or if the app disconnected.
  func ask(_ req: ApprovalRequest, timeoutSecs: Int) -> ApprovalDecision? {
    guard alive else { return nil }
    let sem = DispatchSemaphore(value: 0)
    lock.lock()
    waiters[req.id] = sem
    lock.unlock()

    guard let data = try? WireJSON.encoder.encode(req), write(data) else {
      lock.lock()
      waiters[req.id] = nil
      lock.unlock()
      return nil
    }

    let outcome = sem.wait(timeout: .now() + .seconds(timeoutSecs))
    lock.lock()
    defer { lock.unlock() }
    waiters[req.id] = nil
    if outcome == .timedOut { return nil }
    return results.removeValue(forKey: req.id)
  }

  /// Push a provider launch request. Completion arrives through the dedicated
  /// signed CLI helper channel rather than the approval connection.
  func launchProvider(_ request: ProviderLaunchRequest) -> Bool {
    let supported =
      request.sessionKind == .external
      ? supportsExternalSecrets : supportsCommandProviders
    guard alive, supported,
      let data = try? WireJSON.encoder.encode(request)
    else { return false }
    return write(data)
  }

  private func write(_ data: Data) -> Bool {
    writeLock.lock()
    defer { writeLock.unlock() }
    return sbWriteLine(fd, data)
  }

  private func readLoop() {
    while let line = sbReadLine(fd) {
      guard let dec = try? WireJSON.decoder.decode(ApprovalDecision.self, from: line) else {
        continue
      }
      lock.lock()
      results[dec.id] = dec
      let sem = waiters[dec.id]
      lock.unlock()
      sem?.signal()
    }
    // EOF: app disconnected. Fail any outstanding waiters.
    lock.lock()
    alive = false
    let pending = Array(waiters.values)
    waiters.removeAll()
    lock.unlock()
    for waiter in pending {
      waiter.signal()
    }
    close(fd)
  }
}

/// Holds the current approver connection (last app to connect wins).
final class ApproverRegistry {
  private var current: Approver?
  private let lock = NSLock()

  func set(_ approver: Approver) {
    lock.lock()
    current = approver
    lock.unlock()
  }

  /// The live approver, or nil if none connected / it disconnected.
  func active() -> Approver? {
    lock.lock()
    defer { lock.unlock() }
    if let c = current, !c.alive { current = nil }
    return current
  }

  func launchProvider(_ request: ProviderLaunchRequest) -> Bool {
    active()?.launchProvider(request) ?? false
  }

  var supportsCommandProviders: Bool {
    active()?.supportsCommandProviders == true
  }

  var supportsExternalSecrets: Bool {
    active()?.supportsExternalSecrets == true
  }

  var supportsExternalLoaderLibrary: Bool {
    active()?.supportsExternalLoaderLibrary == true
  }
}
