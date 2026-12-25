import Foundation
import SecretBrokerCore

/// Serializes broker requests and publication of grants. Prompting runs on the
/// request thread with the state lock released, including while waiting its turn.
final class BrokerState {
  fileprivate final class Revocation {
    private let lock = NSLock()
    private var revoked = false

    var isRevoked: Bool { lock.withLock { revoked } }

    func revoke() { lock.withLock { revoked = true } }
  }

  fileprivate final class Display {
    var wasShown = false
  }

  struct Request {
    fileprivate let state: BrokerState
    fileprivate let revocation: Revocation
    let disconnected: () -> Bool
    /// Used only on the request's own thread.
    fileprivate let display = Display()

    /// Whether the user saw a prompt for this request, rather than it ending
    /// while another prompt was open.
    var wasShown: Bool { display.wasShown }

    var isCancelled: Bool { revocation.isRevoked || disconnected() }

    func check() throws {
      guard !isCancelled else { throw SBError(.approvalDenied, "request was cancelled") }
    }

    func prepare<T>(_ action: () throws -> T) throws -> T {
      state.lock.unlock()
      let result = Result(catching: action)
      state.lock.lock()
      try check()
      return try result.get()
    }

    func prompt<T>(
      validate: () throws -> Void = {}, _ action: (Prompt) throws -> T?
    ) throws -> T? {
      try state.prompt(self, validate: validate, action)
    }
  }

  struct Prompt {
    let request: Request
    let deadline: Date
    let expiresAt: DispatchTime

    var expired: Bool { DispatchTime.now() >= expiresAt }
    var cancelled: Bool { request.isCancelled }

    func markShown() { request.display.wasShown = true }
  }

  private let lock = NSLock()
  private let promptLock = NSLock()
  private var revocation = Revocation()

  func withLock<T>(_ action: () throws -> T) rethrows -> T {
    try lock.withLock(action)
  }

  func request(disconnected: @escaping () -> Bool = { false }) -> Request {
    Request(state: self, revocation: revocation, disconnected: disconnected)
  }

  func revokeAll(shuttingDown: Bool = false) {
    revocation.revoke()
    if !shuttingDown { revocation = Revocation() }
  }

  private func prompt<T>(
    _ request: Request, validate: () throws -> Void, _ action: (Prompt) throws -> T?
  ) throws -> T? {
    let timeout = Contract.approvalTimeoutSecs
    let prompt = Prompt(
      request: request, deadline: Date().addingTimeInterval(TimeInterval(timeout)),
      expiresAt: .now() + .seconds(timeout))
    lock.unlock()
    var ownsPrompt = false
    defer { if ownsPrompt { promptLock.unlock() } }
    let result = Result<T?, Error> {
      while !prompt.expired && !prompt.cancelled {
        if promptLock.try() {
          ownsPrompt = true
          try lock.withLock {
            try request.check()
            try validate()
          }
          guard !prompt.expired else { return nil }
          return try action(prompt)
        }
        Thread.sleep(forTimeInterval: 0.05)
      }
      return nil
    }
    lock.lock()
    try request.check()
    let decision = try result.get()
    if decision != nil { try validate() }
    return decision
  }
}
