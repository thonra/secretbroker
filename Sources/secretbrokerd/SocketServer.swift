import Darwin
import Foundation
import SecretBrokerCore

/// Unix-domain-socket server. Request clients get one request per connection;
/// the menu-bar app connects once with `hello_approver` and is kept alive as the
/// approval channel. Broker calls are serialized so approvals don't overlap.
final class SocketServer {
  private let path: String
  private let broker: Broker
  private let registry: ApproverRegistry
  private let brokerQueue = DispatchQueue(label: "com.secretbroker.broker")
  private var listenFD: Int32 = -1

  init(path: String, broker: Broker, registry: ApproverRegistry) {
    self.path = path
    self.broker = broker
    self.registry = registry
  }

  func run() throws {
    listenFD = try makeListener()
    log("secretbrokerd listening on \(path)")
    while true {
      let cfd = accept(listenFD, nil, nil)
      if cfd < 0 { continue }
      guard sbSetSocketTimeouts(cfd, seconds: 30) else {
        close(cfd)
        continue
      }
      let teamID = Contract.environmentValue(
        "SECRETBROKER_APPROVER_ID", legacy: "KEYBROKER_APPROVER_ID")
      DispatchQueue.global().async { [weak self] in
        guard let self else {
          close(cfd)
          return
        }
        let peer = PeerIdentity.inspect(fd: cfd, teamID: teamID)
        self.serve(cfd, peer: peer)
      }
    }
  }

  private func makeListener() throws -> Int32 {
    unlink(path)
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw SBError(.internal, "socket() failed errno \(errno)") }

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8)
    let cap = MemoryLayout.size(ofValue: addr.sun_path)
    guard bytes.count < cap else { throw SBError(.internal, "socket path too long") }
    withUnsafeMutablePointer(to: &addr.sun_path) { raw in
      raw.withMemoryRebound(to: UInt8.self, capacity: cap) { dst in
        for (i, b) in bytes.enumerated() { dst[i] = b }
        dst[bytes.count] = 0
      }
    }
    let size = socklen_t(MemoryLayout<sockaddr_un>.size)
    let bound = withUnsafePointer(to: &addr) { p in
      p.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, size) }
    }
    guard bound == 0 else {
      close(fd)
      throw SBError(.internal, "bind() failed errno \(errno)")
    }
    guard listen(fd, 16) == 0 else {
      close(fd)
      throw SBError(.internal, "listen() failed errno \(errno)")
    }
    chmod(path, 0o600)
    return fd
  }

  private func serve(_ fd: Int32, peer: InspectedPeer) {
    let identity = peer.identity
    guard let firstLine = sbReadLine(fd) else {
      close(fd)
      return
    }
    let op = (try? WireJSON.decoder.decode(OpPeek.self, from: firstLine))?.op ?? ""

    if op == "hello_approver" {
      guard peer.approverTrusted else {
        log("rejected approver from \(identity.exePath) [\(identity.codeSignature)] — untrusted")
        sbWriteLine(
          fd, encode(.failure(SBError(.policyForbidden, "approver not trusted"), requestID: "-")))
        close(fd)
        return
      }
      // Menu-bar app: keep the connection; Approver owns the fd from here.
      guard sbSetSocketTimeouts(fd, seconds: nil) else {
        close(fd)
        return
      }
      sbWriteLine(fd, encode(HelloOK(vaultState: "unlocked")))
      registry.set(Approver(fd: fd))
      log("approver connected: \(identity.exePath) [\(identity.codeSignature)]")
      return
    }

    // Request client.
    defer { close(fd) }
    guard let hello = try? WireJSON.decoder.decode(Hello.self, from: firstLine), hello.op == "hello"
    else {
      sbWriteLine(fd, encode(.failure(SBError(.invalidArgs, "expected hello"), requestID: "-")))
      return
    }
    guard hello.contract == Contract.version else {
      sbWriteLine(
        fd,
        encode(
          .failure(
            SBError(.invalidArgs, "unsupported contract '\(hello.contract)'"),
            requestID: "-")))
      return
    }
    var client = identity
    client.declaredLabel = hello.clientLabel
    sbWriteLine(fd, encode(HelloOK(vaultState: "unlocked")))

    guard let reqLine = sbReadLine(fd),
      let req = try? WireJSON.decoder.decode(RPCRequest.self, from: reqLine)
    else {
      sbWriteLine(fd, encode(.failure(SBError(.invalidArgs, "malformed request"), requestID: "-")))
      return
    }

    let response = brokerQueue.sync { broker.handle(req, client: client) }
    sbWriteLine(fd, encode(response))
  }

  private func encode(_ resp: RPCResponse) -> Data {
    (try? WireJSON.encoder.encode(resp)) ?? Data()
  }

  private func encode(_ ok: HelloOK) -> Data {
    (try? WireJSON.encoder.encode(ok)) ?? Data()
  }
}
