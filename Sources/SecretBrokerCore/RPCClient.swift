import Darwin
import Foundation

/// Shared one-shot daemon client used by the CLI and MCP bridge.
public enum BrokerRPCClient {
  public static let acquisitionCapabilities = [
    Contract.commandProviderCapability, Contract.externalSecretCapability,
  ]

  public static func send(
    _ request: RPCRequest, clientLabel: String?,
    capabilities: [String] = acquisitionCapabilities
  ) throws -> RPCResponse {
    let fd = try sbConnectUnix(path: Contract.socketPath)
    defer { close(fd) }
    let hello = Hello(clientLabel: clientLabel, capabilities: capabilities)
    guard sbWriteLine(fd, try WireJSON.encoder.encode(hello)),
      sbReadLine(fd) != nil,
      sbWriteLine(fd, try WireJSON.encoder.encode(request))
    else { throw SBError(.daemonUnavailable, "daemon handshake failed") }
    guard let response = sbReadLine(fd) else {
      throw SBError(.daemonUnavailable, "no response from daemon")
    }
    return try WireJSON.decoder.decode(RPCResponse.self, from: response)
  }

  /// Transparently waits for a command provider and then resumes the exact
  /// original operation. The agent-facing request remains one logical call.
  public static func sendResolvingAcquisition(
    _ request: RPCRequest, clientLabel: String?,
    capabilities: [String] = acquisitionCapabilities,
    progress: ((AcquisitionInfo) -> Void)? = nil,
    cancelled: (() -> Bool)? = nil
  ) throws -> RPCResponse {
    var response = try send(request, clientLabel: clientLabel, capabilities: capabilities)
    guard response.ok, let initial = response.acquisition else { return response }
    let id = initial.id
    var lastState: AcquisitionState?
    var deadline = initial.deadline

    while true {
      if cancelled?() == true {
        var cancel = RPCRequest(op: "acquisition_cancel")
        cancel.acquisitionID = id
        cancel.acquisitionMessage = "cancelled by client"
        _ = try? send(cancel, clientLabel: clientLabel, capabilities: capabilities)
        throw SBError(.approvalDenied, "credential acquisition cancelled")
      }
      if Date() > deadline.addingTimeInterval(2) {
        throw SBError(.approvalTimeout, "credential acquisition timed out")
      }

      var statusRequest = RPCRequest(op: "acquisition_status")
      statusRequest.acquisitionID = id
      response = try send(statusRequest, clientLabel: clientLabel, capabilities: capabilities)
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
        return try send(resume, clientLabel: clientLabel, capabilities: capabilities)
      }
      Thread.sleep(forTimeInterval: 0.25)
    }
  }
}
