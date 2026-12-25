import Darwin
import Foundation
import SecretBrokerCore

struct HTTPHead {
  let method: String
  let path: String
  let headers: [(String, String)]

  func value(_ name: String) -> String? { headers.first { $0.0.lowercased() == name }?.1 }
}

/// The loopback end of one push. Git sends its data here with a password that
/// works for this push only. GitHub is contacted after the whole upload was
/// received and checked, so an incomplete or different push never reaches it.
final class TaskPushServer {
  static let pathPrefix = "/t/"

  private let broker: Broker
  private let gitHub = GitHubClient()

  init(broker: Broker) { self.broker = broker }

  func handle(_ fd: Int32, _ head: HTTPHead) {
    // Also limits how long a silent client can hold this connection.
    guard sbSetSocketTimeouts(fd, seconds: 60) else { return }
    let parts = head.path.dropFirst(Self.pathPrefix.count).split(
      separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
    guard parts.count == 2,
      let permit = broker.pushPermit(id: String(parts[0]), password: password(head))
    else {
      reply(fd, 403, "this push is not permitted")
      return
    }
    let base = "\(permit.repository.name).git/"
    let stop = { _ = shutdown(fd, SHUT_RDWR) }
    do {
      switch (head.method, String(parts[1])) {
      case ("GET", base + "info/refs?service=git-receive-pack"):
        try permit.interruption.during(stop: stop) { try sendBranches(fd, permit) }
      case ("POST", base + "git-receive-pack"):
        try permit.interruption.during(stop: stop) { try receive(fd, head, permit) }
      default:
        throw SBError(.policyForbidden, "Git asked for something other than the approved push")
      }
    } catch {
      let message = (error as? SBError)?.message ?? "\(error)"
      broker.refusePush(permit, message: message)
      reply(fd, 403, message)
    }
  }

  private func password(_ head: HTTPHead) -> String {
    guard let value = head.value("authorization"), value.hasPrefix("Basic "),
      let data = Data(base64Encoded: String(value.dropFirst(6))),
      let text = String(data: data, encoding: .utf8), let colon = text.firstIndex(of: ":")
    else { return "" }
    return String(text[text.index(after: colon)...])
  }

  private func sendBranches(_ fd: Int32, _ permit: PushPermit) throws {
    let token = try broker.tokenForPush(permit)
    let response: GitHubClient.Response
    do {
      response = try gitHub.branches(
        of: permit.repository, token: token, interruption: permit.interruption)
    } catch let failure as GitHubClient.Failure {
      throw SBError(.internal, "GitHub could not be reached (\(failure.message))")
    }
    guard response.status == 200 else { throw refusal(response.status) }
    guard !contains(response.data, token) else { throw Self.repeatedCredential }
    broker.noteCurrentCommit(
      try PushRef.commit(of: permit.ref, inAdvertisement: response.data), permit)
    reply(
      fd, 200, type: "application/x-git-receive-pack-advertisement", response.data)
  }

  private func receive(_ fd: Int32, _ head: HTTPHead, _ permit: PushPermit) throws {
    guard head.value("content-encoding") == nil else {
      throw SBError(.invalidArgs, "this kind of push is not supported")
    }
    let body = try readBody(fd, head)
    // Git sends this before a large upload to see whether it is allowed.
    if body == Data("0000".utf8) {
      reply(fd, 200, type: "application/x-git-receive-pack-result", Data())
      return
    }
    let update = try PushUpdate(pushData: body)
    let token = try broker.admitPush(permit, update)

    let response: GitHubClient.Response
    do {
      response = try gitHub.push(
        body, to: permit.repository, token: token, interruption: permit.interruption)
    } catch {
      let failure = error as? GitHubClient.Failure
      let unsent = failure?.certainlyNotSent == true
      let message = failure?.message ?? "\(error)"
      broker.finishPush(permit, unsent ? .notSent : .unknown, message: message)
      reply(fd, 502, "no answer from GitHub: \(message)")
      return
    }
    guard response.status == 200 else {
      // A server error can follow a change that was already made.
      let result: TaskPushResult = response.status >= 500 ? .unknown : .rejected
      let message = refusal(response.status).message
      broker.finishPush(permit, result, message: message)
      reply(fd, 502, message)
      return
    }
    let report = PushReport(
      responseData: response.data, ref: update.ref, sideBand: update.sideBand)
    let details = [report.reason, report.messages].compactMap { $0 }.joined(separator: "\n")
    broker.finishPush(permit, report.result, message: details.isEmpty ? nil : details)
    // The result is recorded and masked. Git must not see the credential, even
    // if the server repeats it.
    guard !contains(response.data, token), !contains(Data(details.utf8), token) else {
      reply(fd, 502, Self.repeatedCredential.message)
      return
    }
    reply(fd, 200, type: "application/x-git-receive-pack-result", response.data)
  }

  private static let repeatedCredential = SBError(
    .internal, "GitHub's answer contained the credential, so it was not passed on")

  private func contains(_ data: Data, _ token: String) -> Bool {
    data.range(of: Data(token.utf8)) != nil
  }

  private func refusal(_ status: Int) -> SBError {
    switch status {
    case 300..<400:
      return SBError(.policyForbidden, "the repository was renamed or moved; use its current name")
    case 401, 403, 404:
      return SBError(
        .policyForbidden,
        "GitHub does not let this credential push to the repository (HTTP \(status))")
    default: return SBError(.internal, "GitHub answered with an error (HTTP \(status))")
    }
  }

  // MARK: - HTTP

  /// Reads a complete body or fails.
  private func readBody(_ fd: Int32, _ head: HTTPHead) throws -> Data {
    let tooLarge = SBError(
      .policyForbidden,
      "the push is larger than \(TaskLimits.maxUploadBytes / 1_048_576) MB, the limit for tasks. "
        + "Push it with a separate approval instead.")
    var reader = SocketReader(fd: fd)
    var body = Data()
    if let encoding = head.value("transfer-encoding") {
      guard encoding.lowercased() == "chunked", head.value("content-length") == nil else {
        throw SBError(.invalidArgs, "this kind of upload is not supported")
      }
      while true {
        let size = try reader.line().split(separator: ";").first.map(String.init) ?? ""
        guard let count = Int(size.trimmingCharacters(in: .whitespaces), radix: 16), count >= 0
        else { throw SocketReader.interrupted }
        if count == 0 { break }
        guard count <= TaskLimits.maxUploadBytes - body.count else { throw tooLarge }
        try reader.append(count, to: &body)
        guard try reader.line().isEmpty else { throw SocketReader.interrupted }
      }
      // Optional trailers end with an empty line.
      while try !reader.line().isEmpty {}
    } else {
      guard let count = head.value("content-length").flatMap(Int.init), count >= 0 else {
        throw SBError(.invalidArgs, "the upload has no length")
      }
      guard count <= TaskLimits.maxUploadBytes else { throw tooLarge }
      try reader.append(count, to: &body)
    }
    return body
  }

  private func reply(_ fd: Int32, _ status: Int, _ message: String) {
    reply(fd, status, type: "text/plain", Data((message + "\n").utf8))
  }

  private func reply(_ fd: Int32, _ status: Int, type: String, _ body: Data) {
    let reason = [200: "OK", 403: "Forbidden", 502: "Bad Gateway"][status] ?? "Status"
    let head =
      "HTTP/1.1 \(status) \(reason)\r\nContent-Type: \(type)\r\nCache-Control: no-cache\r\n"
      + "Content-Length: \(body.count)\r\nConnection: close\r\n\r\n"
    sbWriteAll(fd, Data(head.utf8) + body)
  }
}

private struct SocketReader {
  static let interrupted = SBError(
    .internal, "the upload stopped before it was complete, so nothing was sent to GitHub")

  let fd: Int32
  private var buffer = [UInt8](repeating: 0, count: 65_536)
  private var position = 0
  private var end = 0

  init(fd: Int32) { self.fd = fd }

  private mutating func fill() throws {
    let count = buffer.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
    if count < 0, errno == EINTR { return try fill() }
    guard count > 0 else { throw Self.interrupted }
    position = 0
    end = count
  }

  mutating func line() throws -> String {
    var bytes: [UInt8] = []
    while true {
      if position == end { try fill() }
      let byte = buffer[position]
      position += 1
      if byte == 0x0A { break }
      bytes.append(byte)
      guard bytes.count <= 1_024 else { throw Self.interrupted }
    }
    if bytes.last == 0x0D { bytes.removeLast() }
    return String(decoding: bytes, as: UTF8.self)
  }

  mutating func append(_ count: Int, to data: inout Data) throws {
    var missing = count
    while missing > 0 {
      if position == end { try fill() }
      let taken = min(missing, end - position)
      data.append(contentsOf: buffer[position..<(position + taken)])
      position += taken
      missing -= taken
    }
  }
}
