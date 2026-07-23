import Darwin
import Foundation
import KeyBrokerCore

enum CLIClient {
  static func send(_ req: RPCRequest, clientLabel: String?) throws -> RPCResponse {
    let fd = try kbConnectUnix(path: Contract.socketPath)
    defer { close(fd) }

    guard kbWriteLine(fd, try WireJSON.encoder.encode(Hello(clientLabel: clientLabel))),
      kbReadLine(fd) != nil,
      kbWriteLine(fd, try WireJSON.encoder.encode(req))
    else {
      throw KBError(.daemonUnavailable, "daemon handshake failed")
    }

    guard let respData = kbReadLine(fd) else {
      throw KBError(.daemonUnavailable, "no response from daemon")
    }
    return try WireJSON.decoder.decode(RPCResponse.self, from: respData)
  }
}
