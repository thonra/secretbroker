import Darwin
import Foundation

/// Shared one-shot daemon client used by the CLI and MCP bridge.
public enum BrokerRPCClient {
  public static let acquisitionCapabilities = [
    Contract.commandProviderCapability, Contract.externalSecretCapability,
  ]

  public static func send(
    _ request: RPCRequest, clientLabel: String?,
    capabilities: [String] = acquisitionCapabilities, cancelled: (() -> Bool)? = nil
  ) throws -> RPCResponse {
    try exchange(
      request, clientLabel: clientLabel, capabilities: capabilities, cancelled: cancelled)
  }

  private static func exchange(
    _ request: RPCRequest, clientLabel: String?, capabilities: [String],
    timeout: Int = Contract.requestTimeoutSecs, cancelled: (() -> Bool)? = nil
  ) throws -> RPCResponse {
    if cancelled?() == true { throw cancellationError }
    let fd = try sbConnectUnix(path: Contract.socketPath, timeoutSeconds: timeout)
    defer { close(fd) }
    let lock = NSLock()
    var exchanging = true
    let timer = cancelled.map { isCancelled in
      let timer = DispatchSource.makeTimerSource(queue: .global())
      timer.schedule(deadline: .now(), repeating: .milliseconds(50))
      timer.setEventHandler {
        guard isCancelled() else { return }
        lock.withLock {
          if exchanging { _ = shutdown(fd, SHUT_RDWR) }
        }
      }
      timer.resume()
      return timer
    }
    defer {
      lock.withLock { exchanging = false }
      timer?.cancel()
    }
    let hello = Hello(clientLabel: clientLabel, capabilities: capabilities)
    guard sbWriteLine(fd, try WireJSON.encoder.encode(hello)), let greeting = sbReadLine(fd)
    else {
      if cancelled?() == true { throw cancellationError }
      throw SBError(.daemonUnavailable, "daemon handshake failed")
    }
    if request.credentials != nil {
      let daemon = try? WireJSON.decoder.decode(HelloOK.self, from: greeting)
      guard daemon?.capabilities?.contains(Contract.multipleCredentialsCapability) == true else {
        return .failure(
          SBError(
            .invalidArgs,
            "the running SecretBroker service does not support several credentials for one "
              + "command. Update SecretBroker and reopen the app. The command was not run."),
          requestID: "-")
      }
    }
    if request.op.hasPrefix("task_") {
      let daemon = try? WireJSON.decoder.decode(HelloOK.self, from: greeting)
      guard daemon?.capabilities?.contains(Contract.taskApprovalCapability) == true else {
        return .failure(
          SBError(
            .invalidArgs,
            "the running SecretBroker service does not support tasks. Update SecretBroker and "
              + "reopen the app. Single operations still work."),
          requestID: "-")
      }
      // An older service would start a task that only pushes.
      let needsMore =
        ["task_pull_request", "task_checks"].contains(request.op)
        || request.task?.onlyPushes == false
      if needsMore, daemon?.capabilities?.contains(Contract.taskPullRequestCapability) != true {
        return .failure(
          SBError(
            .invalidArgs,
            "the running SecretBroker service supports only tasks that push. Update SecretBroker "
              + "and reopen the app. Nothing was started or changed."),
          requestID: "-")
      }
    }
    guard sbWriteLine(fd, try WireJSON.encoder.encode(request)) else {
      if cancelled?() == true { throw cancellationError }
      throw SBError(.daemonUnavailable, "daemon handshake failed")
    }
    guard let response = sbReadLine(fd) else {
      if cancelled?() == true { throw cancellationError }
      throw SBError(.daemonUnavailable, "no response from daemon")
    }
    let result: RPCResponse
    do {
      result = try WireJSON.decoder.decode(RPCResponse.self, from: response)
    } catch {
      if cancelled?() == true { throw cancellationError }
      throw error
    }
    if cancelled?() == true {
      if let grant = result.grant {
        var release = RPCRequest(op: "release")
        release.grantID = grant.grantID
        _ = try? exchange(release, clientLabel: clientLabel, capabilities: capabilities, timeout: 2)
      } else if request.op == "task_start", result.task != nil {
        // The agent no longer expects this task.
        _ = try? exchange(
          RPCRequest(op: "task_end"), clientLabel: clientLabel, capabilities: capabilities,
          timeout: 2)
      } else if let ticket = result.pushTicket {
        var end = RPCRequest(op: "task_push_result")
        end.pushID = ticket.id
        _ = try? exchange(end, clientLabel: clientLabel, capabilities: capabilities, timeout: 2)
      } else if let acquisition = result.acquisition, request.op != "acquisition_status" {
        cancelAcquisition(acquisition.id, clientLabel: clientLabel, capabilities: capabilities)
      }
      throw cancellationError
    }
    return result
  }

  /// Transparently waits for a command provider and then resumes the exact
  /// original operation. The agent-facing request remains one logical call.
  public static func sendResolvingAcquisition(
    _ request: RPCRequest, clientLabel: String?,
    capabilities: [String] = acquisitionCapabilities,
    progress: ((AcquisitionInfo) -> Void)? = nil,
    cancelled: (() -> Bool)? = nil
  ) throws -> RPCResponse {
    var response = try exchange(
      request, clientLabel: clientLabel, capabilities: capabilities, cancelled: cancelled)
    guard response.ok, let initial = response.acquisition else { return response }
    let id = initial.id
    var lastState: AcquisitionState?
    var deadline = initial.deadline
    var finished = false
    defer {
      if !finished {
        cancelAcquisition(id, clientLabel: clientLabel, capabilities: capabilities)
      }
    }

    while true {
      if cancelled?() == true { throw cancellationError }
      if Date() > deadline.addingTimeInterval(2) {
        throw SBError(.approvalTimeout, "credential acquisition timed out")
      }

      var statusRequest = RPCRequest(op: "acquisition_status")
      statusRequest.acquisitionID = id
      response = try exchange(
        statusRequest, clientLabel: clientLabel, capabilities: capabilities,
        timeout: 2, cancelled: cancelled)
      guard response.ok else { return response }
      guard let info = response.acquisition else {
        throw SBError(.internal, "daemon omitted acquisition status")
      }
      deadline = info.deadline
      if info.state != lastState {
        progress?(info)
        lastState = info.state
      }
      if info.state.isTerminal {
        var resume = request
        resume.acquisitionID = id
        response = try exchange(
          resume, clientLabel: clientLabel, capabilities: capabilities, cancelled: cancelled)
        finished = true
        return response
      }
      Thread.sleep(forTimeInterval: 0.25)
    }
  }

  private static var cancellationError: SBError {
    SBError(.approvalDenied, "request cancelled")
  }

  private static func cancelAcquisition(_ id: String, clientLabel: String?, capabilities: [String])
  {
    var cancel = RPCRequest(op: "acquisition_cancel")
    cancel.acquisitionID = id
    cancel.acquisitionMessage = "cancelled by client"
    _ = try? exchange(cancel, clientLabel: clientLabel, capabilities: capabilities, timeout: 2)
  }
}
