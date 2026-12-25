import Foundation
import SecretBrokerCore

enum CLIClient {
  nonisolated(unsafe) private static var printedWarnings: Set<String> = []

  static func send(_ req: RPCRequest, clientLabel: String?) throws -> RPCResponse {
    let response = try BrokerRPCClient.sendResolvingAcquisition(
      req, clientLabel: clientLabel,
      progress: { info in
        let message = info.message ?? info.state.rawValue
        FileHandle.standardError.write(Data("SecretBroker: \(message)…\n".utf8))
      })
    // Commands that also send a release would repeat the same warning.
    for warning in response.warnings ?? [] where printedWarnings.insert(warning).inserted {
      FileHandle.standardError.write(Data("secretbroker: WARNING: \(warning)\n".utf8))
    }
    return response
  }
}
