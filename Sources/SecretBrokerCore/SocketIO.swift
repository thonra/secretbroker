import Darwin
import Foundation

/// Shared unix-socket helpers used by the CLI, the daemon, and the app.
/// Framing is newline-delimited JSON (JSONL): one message per line.

public let sbMaxFrameBytes = 1_048_576

public func sbReadLine(_ fd: Int32, maxBytes: Int = sbMaxFrameBytes) -> Data? {
  guard maxBytes > 0 else { return nil }
  var buf = Data()
  var byte: UInt8 = 0
  while true {
    let n = read(fd, &byte, 1)
    if n < 0 && errno == EINTR { continue }
    if n <= 0 { return buf.isEmpty ? nil : buf }
    if byte == 0x0A { return buf }
    guard buf.count < maxBytes else {
      errno = EMSGSIZE
      return nil
    }
    buf.append(byte)
  }
}

@discardableResult
public func sbWriteAll(_ fd: Int32, _ data: Data) -> Bool {
  data.withUnsafeBytes { raw -> Bool in
    guard var p = raw.baseAddress else { return true }
    var remaining = raw.count
    while remaining > 0 {
      let n = write(fd, p, remaining)
      if n < 0 && errno == EINTR { continue }
      guard n > 0 else { return false }
      p = p.advanced(by: n)
      remaining -= n
    }
    return true
  }
}

@discardableResult
public func sbWriteLine(_ fd: Int32, _ data: Data) -> Bool {
  var out = data
  out.append(0x0A)
  return sbWriteAll(fd, out)
}

@discardableResult
public func sbSetSocketTimeouts(_ fd: Int32, seconds: Int?) -> Bool {
  let value = timeval(tv_sec: seconds.map { max(1, $0) } ?? 0, tv_usec: 0)
  let size = socklen_t(MemoryLayout<timeval>.size)
  let receive = withUnsafePointer(to: value) {
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, $0, size)
  }
  let send = withUnsafePointer(to: value) {
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, $0, size)
  }
  var enabled: Int32 = 1
  let noSIGPIPE = setsockopt(
    fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
  return receive == 0 && send == 0 && noSIGPIPE == 0
}

/// Connect to a unix-domain socket as a client. Returns the connected fd.
public func sbConnectUnix(path: String, timeoutSeconds: Int? = Contract.requestTimeoutSecs) throws
  -> Int32
{
  let fd = socket(AF_UNIX, SOCK_STREAM, 0)
  guard fd >= 0 else { throw SBError(.daemonUnavailable, "socket() failed") }

  var addr = sockaddr_un()
  addr.sun_family = sa_family_t(AF_UNIX)
  let bytes = Array(path.utf8)
  let cap = MemoryLayout.size(ofValue: addr.sun_path)
  guard bytes.count < cap else {
    close(fd)
    throw SBError(.invalidArgs, "socket path too long")
  }
  withUnsafeMutablePointer(to: &addr.sun_path) { raw in
    raw.withMemoryRebound(to: UInt8.self, capacity: cap) { dst in
      for (i, b) in bytes.enumerated() { dst[i] = b }
      dst[bytes.count] = 0
    }
  }
  let size = socklen_t(MemoryLayout<sockaddr_un>.size)
  let connected = withUnsafePointer(to: &addr) { p in
    p.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, size) }
  }
  guard connected == 0 else {
    close(fd)
    throw SBError(.daemonUnavailable, "cannot connect to \(path); is secretbrokerd running?")
  }
  guard sbSetSocketTimeouts(fd, seconds: timeoutSeconds) else {
    close(fd)
    throw SBError(.daemonUnavailable, "cannot configure socket timeouts")
  }
  return fd
}
