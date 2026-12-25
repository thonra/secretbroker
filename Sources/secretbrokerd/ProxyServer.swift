import Darwin
import Foundation
import SecretBrokerCore

/// Scope-locked authenticating reverse proxy (contract §7).
///
/// `GET http://127.0.0.1:<port>/g/<grant_id>/<path>` with header
/// `X-SecretBroker-Token: <token>` → validates the grant, injects the scope's
/// cookies / Authorization, and forwards to the grant's fixed origin. The client
/// can never target another host (origin comes from the grant, not the request),
/// and redirects are not auto-followed. An upstream response can still echo
/// credential material, so callers must trust the fixed origin.
final class ProxyServer {
  private let store: ProxyGrantStore
  private var listenFD: Int32 = -1
  private(set) var port: Int = 0
  private let session: URLSession
  private let blocker = RedirectBlocker()
  /// Handles pushes of tasks. Set before any task can start.
  var taskPushes: TaskPushServer?

  init(store: ProxyGrantStore) {
    self.store = store
    let cfg = URLSessionConfiguration.ephemeral
    cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    cfg.timeoutIntervalForRequest = 30
    // One session serves every grant. An ephemeral session still keeps an
    // in-memory jar, so origin cookies must be neither stored nor replayed.
    cfg.httpCookieStorage = nil
    cfg.httpCookieAcceptPolicy = .never
    cfg.httpShouldSetCookies = false
    self.session = URLSession(configuration: cfg, delegate: blocker, delegateQueue: nil)
  }

  func start() throws {
    listenFD = try makeListener()
    port = boundPort(listenFD)
    log("proxy listening on http://127.0.0.1:\(port)")
    Thread.detachNewThread { [weak self] in self?.acceptLoop() }
  }

  // MARK: - listener

  private func makeListener() throws -> Int32 {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw SBError(.internal, "proxy socket() failed errno \(errno)") }
    var yes: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = in_port_t(0).bigEndian  // ephemeral port
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")  // loopback only
    let size = socklen_t(MemoryLayout<sockaddr_in>.size)
    let bound = withUnsafePointer(to: &addr) { p in
      p.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, size) }
    }
    guard bound == 0 else {
      close(fd)
      throw SBError(.internal, "proxy bind() failed errno \(errno)")
    }
    guard listen(fd, 16) == 0 else {
      close(fd)
      throw SBError(.internal, "proxy listen() failed errno \(errno)")
    }
    return fd
  }

  private func boundPort(_ fd: Int32) -> Int {
    var addr = sockaddr_in()
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &addr) { p in
      p.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
    }
    return Int(UInt16(bigEndian: addr.sin_port))
  }

  private func acceptLoop() {
    while true {
      let cfd = accept(listenFD, nil, nil)
      if cfd < 0 { continue }
      // A write to a client that has left must fail, not end the daemon. If the
      // option cannot be set, serve nothing on this connection.
      var enabled: Int32 = 1
      guard
        setsockopt(
          cfd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0
      else {
        close(cfd)
        continue
      }
      DispatchQueue.global().async { [weak self] in self?.handle(cfd) }
    }
  }

  // MARK: - per-connection

  private func handle(_ fd: Int32) {
    defer { close(fd) }
    guard let head = readHead(fd) else { return }
    if head.path.hasPrefix(TaskPushServer.pathPrefix), let taskPushes {
      taskPushes.handle(fd, head)
      return
    }
    let body = readBody(fd, head)

    guard head.path.hasPrefix("/g/") else {
      writeStatus(fd, 404, "expected /g/<grant_id>/<path>")
      return
    }
    let afterG = String(head.path.dropFirst(3))
    let grantID: String
    let rest: String
    if let slash = afterG.firstIndex(of: "/") {
      grantID = String(afterG[..<slash])
      rest = String(afterG[slash...])
    } else {
      grantID = afterG
      rest = "/"
    }

    guard let target = normalizedTarget(rest) else {
      writeStatus(fd, 400, "invalid proxy path")
      return
    }

    let token =
      head.value("x-secretbroker-token") ?? head.value("x-keybroker-token") ?? ""
    switch store.consume(grantID: grantID, token: token, requestPath: target.path) {
    case .notFound: writeStatus(fd, 404, "unknown grant")
    case .unauthorized: writeStatus(fd, 401, "missing or invalid X-SecretBroker-Token")
    case .forbidden: writeStatus(fd, 403, "path is outside the approved scope")
    case .gone: writeStatus(fd, 410, "grant expired or uses exhausted")
    case .ok(let g):
      forward(
        fd, grant: g, method: head.method, rest: target.forwardTarget,
        headers: head.headers, body: body)
    }
  }

  private func normalizedTarget(_ raw: String) -> (path: String, forwardTarget: String)? {
    let pieces = raw.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
    guard let decoded = String(pieces[0]).removingPercentEncoding,
      decoded.hasPrefix("/"),
      !decoded.contains("%"),
      !decoded.contains("\\"),
      !decoded.unicodeScalars.contains(where: {
        $0.properties.generalCategory == .control
      })
    else { return nil }

    var segments: [Substring] = []
    for segment in decoded.split(separator: "/", omittingEmptySubsequences: true) {
      if segment == "." { continue }
      if segment == ".." {
        guard !segments.isEmpty else { return nil }
        segments.removeLast()
      } else {
        segments.append(segment)
      }
    }
    let path = "/" + segments.joined(separator: "/")
    var allowed = CharacterSet.urlPathAllowed
    allowed.remove(charactersIn: "?#")
    guard let encoded = path.addingPercentEncoding(withAllowedCharacters: allowed) else {
      return nil
    }
    if pieces.count == 1 { return (path, encoded) }
    let query = String(pieces[1])
    guard
      !query.unicodeScalars.contains(where: {
        $0.properties.generalCategory == .control || $0 == "#"
      })
    else { return nil }
    return (path, encoded + "?" + query)
  }

  private func forward(
    _ fd: Int32, grant: ProxyGrant, method: String, rest: String,
    headers: [(String, String)], body: Data
  ) {
    guard let url = URL(string: "\(grant.upstreamScheme)://\(grant.host)\(rest)") else {
      writeStatus(fd, 502, "cannot build upstream URL")
      return
    }

    var request = URLRequest(url: url)
    request.httpMethod = method
    var drop: Set<String> = [
      "host", "x-secretbroker-token", "x-keybroker-token", "cookie", "authorization",
      "connection", "content-length", "accept-encoding",
      "transfer-encoding", "keep-alive", "proxy-connection",
    ]
    if let name = grant.authHeaderName { drop.insert(name.lowercased()) }
    for (k, v) in headers where !drop.contains(k.lowercased()) {
      request.setValue(v, forHTTPHeaderField: k)
    }
    // Inject credential material after stripping caller-provided auth headers.
    let cookieHeader = grant.cookies.map { "\($0.name)=\($0.value)" }.joined(separator: "; ")
    if !cookieHeader.isEmpty { request.setValue(cookieHeader, forHTTPHeaderField: "Cookie") }
    if let name = grant.authHeaderName, let value = grant.authHeaderValue {
      request.setValue(value, forHTTPHeaderField: name)
    }
    if !body.isEmpty { request.httpBody = body }

    let sem = DispatchSemaphore(value: 0)
    var data = Data()
    var http: HTTPURLResponse?
    var failure: Error?
    session.dataTask(with: request) { d, r, e in
      data = d ?? Data()
      http = r as? HTTPURLResponse
      failure = e
      sem.signal()
    }.resume()
    _ = sem.wait(timeout: .now() + .seconds(31))

    guard let resp = http else {
      writeStatus(fd, 502, "upstream error: \(failure?.localizedDescription ?? "no response")")
      return
    }
    writeResponse(fd, status: resp.statusCode, headers: resp.allHeaderFields, body: data)
  }

  // MARK: - HTTP framing

  private func readHead(_ fd: Int32) -> HTTPHead? {
    var raw = [UInt8]()
    var byte: UInt8 = 0
    while true {
      let n = read(fd, &byte, 1)
      if n <= 0 { return nil }
      raw.append(byte)
      let c = raw.count
      if c >= 4 && raw[c - 4] == 13 && raw[c - 3] == 10 && raw[c - 2] == 13 && raw[c - 1] == 10 {
        break
      }
      if c > 65_536 { return nil }
    }
    let text = String(decoding: raw, as: UTF8.self)
    var lines = text.components(separatedBy: "\r\n")
    guard let requestLine = lines.first else { return nil }
    let parts = requestLine.components(separatedBy: " ")
    guard parts.count >= 2 else { return nil }
    let method = parts[0]
    let path = parts[1]

    lines.removeFirst()
    var headers: [(String, String)] = []
    for line in lines {
      if line.isEmpty { break }
      guard let colon = line.firstIndex(of: ":") else { continue }
      let name = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
      let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
      headers.append((name, value))
    }
    return HTTPHead(method: method, path: path, headers: headers)
  }

  private func readBody(_ fd: Int32, _ head: HTTPHead) -> Data {
    var body = Data()
    if let clStr = head.value("content-length"), let cl = Int(clStr), cl > 0 {
      var remaining = cl
      var chunk = [UInt8](repeating: 0, count: 8192)
      while remaining > 0 {
        let want = min(remaining, chunk.count)
        let n = chunk.withUnsafeMutableBytes { read(fd, $0.baseAddress, want) }
        if n <= 0 { break }
        body.append(contentsOf: chunk[0..<n])
        remaining -= n
      }
    }
    return body
  }

  private func writeResponse(_ fd: Int32, status: Int, headers: [AnyHashable: Any], body: Data) {
    var out = "HTTP/1.1 \(status) \(reason(status))\r\n"
    let drop: Set<String> = [
      "content-length", "transfer-encoding", "connection", "content-encoding",
    ]
    for (k, v) in headers {
      let name = "\(k)"
      if drop.contains(name.lowercased()) { continue }
      out += "\(name): \(v)\r\n"
    }
    out += "Content-Length: \(body.count)\r\n"
    out += "Connection: close\r\n\r\n"
    var data = Data(out.utf8)
    data.append(body)
    sbWriteAll(fd, data)
  }

  private func writeStatus(_ fd: Int32, _ status: Int, _ message: String) {
    let body = Data("\(status) \(message)\n".utf8)
    var out = "HTTP/1.1 \(status) \(reason(status))\r\n"
    out += "Content-Type: text/plain\r\n"
    out += "Content-Length: \(body.count)\r\n"
    out += "Connection: close\r\n\r\n"
    var data = Data(out.utf8)
    data.append(body)
    sbWriteAll(fd, data)
  }

  private func reason(_ status: Int) -> String {
    switch status {
    case 400: return "Bad Request"
    case 200: return "OK"
    case 401: return "Unauthorized"
    case 403: return "Forbidden"
    case 404: return "Not Found"
    case 410: return "Gone"
    case 500: return "Internal Server Error"
    case 502: return "Bad Gateway"
    default: return "Status"
    }
  }
}

/// Prevents URLSession from auto-following redirects (contract §7.3): a 3xx to
/// another host is returned to the client verbatim rather than followed with the
/// injected credential.
final class RedirectBlocker: NSObject, URLSessionTaskDelegate {
  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) {
    completionHandler(nil)
  }
}
