import Foundation
import SecretBrokerCore

enum CLIClient {
  static func send(_ req: RPCRequest, clientLabel: String?) throws -> RPCResponse {
    try BrokerRPCClient.sendResolvingAcquisition(
      req, clientLabel: clientLabel,
      progress: { info in
        let message = info.message ?? info.state.rawValue
        FileHandle.standardError.write(Data("SecretBroker: \(message)…\n".utf8))
      })
  }
}
