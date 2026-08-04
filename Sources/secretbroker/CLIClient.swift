import Darwin
import Foundation
import SecretBrokerCore

enum CLIClient {
  static func send(_ req: RPCRequest, clientLabel: String?) throws -> RPCResponse {
    let fd = try sbConnectUnix(path: Contract.socketPath)
    defer { close(fd) }

    guard sbWriteLine(fd, try WireJSON.encoder.encode(Hello(clientLabel: clientLabel))),
      sbReadLine(fd) != nil,
      sbWriteLine(fd, try WireJSON.encoder.encode(req))
    else {
      throw SBError(.daemonUnavailable, "daemon handshake failed")
    }

    guard let respData = sbReadLine(fd) else {
      throw SBError(.daemonUnavailable, "no response from daemon")
    }
    return try WireJSON.decoder.decode(RPCResponse.self, from: respData)
  }
}
