import Foundation
import SecretBrokerCore

/// Stops work on other threads when a task ends.
final class Interruption {
  private let lock = NSLock()
  private var interrupted = false
  private var actions: [Int: () -> Void] = [:]
  private var next = 0

  /// Runs `body`. `stop` is called at most once, and never after this returns.
  func during<T>(stop: @escaping () -> Void, _ body: () throws -> T) rethrows -> T {
    let id = lock.withLock {
      next += 1
      if interrupted { stop() } else { actions[next] = stop }
      return next
    }
    defer { lock.withLock { actions[id] = nil } }
    return try body()
  }

  func interrupt() {
    lock.withLock {
      interrupted = true
      for stop in actions.values { stop() }
      actions = [:]
    }
  }
}

/// Sends the few requests that a task needs to fixed GitHub addresses. The
/// credential goes nowhere else: redirects are not followed.
struct GitHubClient {
  struct Response {
    let status: Int
    let data: Data
    let header: (String) -> String?
  }

  struct Failure: Error {
    let message: String
    /// False when GitHub may have received the request.
    let certainlyNotSent: Bool
  }

  private static let maxListBytes = 64 * 1_024 * 1_024

  /// The name of the default branch, asked from GitHub and not from the agent.
  func defaultBranch(of repository: GitHubRepository, token: String) throws -> String {
    var request = try request("\(Contract.gitHub.api)/repos/\(repository.name)")
    request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
    request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
    let response: Response
    do {
      response = try send(request, timeout: 10, limit: 1_048_576, interruption: nil)
    } catch let failure as Failure {
      throw SBError(.internal, "GitHub could not be reached (\(failure.message)); try again")
    }
    switch response.status {
    case 200: break
    case 300..<400:
      throw SBError(
        .invalidArgs, "\(repository) was renamed or moved; use its current name on GitHub")
    case 401:
      throw SBError(
        .credentialExpired,
        "GitHub did not accept the credential; it may have expired. Ask the user to replace it.")
    case 404:
      throw SBError(
        .invalidArgs, "GitHub has no repository \(repository) that this credential can use")
    default:
      throw SBError(
        .policyForbidden, "GitHub did not answer for \(repository) (HTTP \(response.status))")
    }
    struct Repository: Decodable {
      let fullName: String
      let defaultBranch: String

      enum CodingKeys: String, CodingKey {
        case fullName = "full_name"
        case defaultBranch = "default_branch"
      }
    }
    guard let found = try? JSONDecoder().decode(Repository.self, from: response.data),
      let actual = try? GitHubRepository(found.fullName), actual == repository,
      !found.defaultBranch.isEmpty
    else {
      throw SBError(.policyForbidden, "GitHub's description of \(repository) could not be used")
    }
    return found.defaultBranch
  }

  /// One request to the API about a repository. `path` follows the name of the
  /// repository, and its variable parts are already escaped.
  func api(
    _ method: String = "GET", _ path: String, body: [String: String]? = nil,
    of repository: GitHubRepository, token: String, interruption: Interruption
  ) throws -> Response {
    var request = try request("\(Contract.gitHub.api)/repos/\(repository.name)/\(path)")
    request.httpMethod = method
    request.httpBody = try body.map { try JSONEncoder().encode($0) }
    if body != nil { request.setValue("application/json", forHTTPHeaderField: "Content-Type") }
    request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
    request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
    request.setValue("2022-11-28", forHTTPHeaderField: "X-GitHub-Api-Version")
    return try send(request, timeout: 30, limit: 16 * 1_024 * 1_024, interruption: interruption)
  }

  /// Downloads a log without the credential. The limit applies to the data
  /// after decompression.
  func download(_ url: URL, interruption: Interruption) throws -> Response {
    try send(
      URLRequest(url: url), timeout: 60, limit: TaskLimits.maxLogBytes, interruption: interruption)
  }

  /// Lists the branches as Git needs them before a push.
  func branches(
    of repository: GitHubRepository, token: String, interruption: Interruption
  ) throws -> Response {
    var request = try gitRequest(repository, "info/refs?service=git-receive-pack", token: token)
    request.setValue("*/*", forHTTPHeaderField: "Accept")
    return try send(request, timeout: 60, limit: Self.maxListBytes, interruption: interruption)
  }

  func push(
    _ data: Data, to repository: GitHubRepository, token: String, interruption: Interruption
  ) throws -> Response {
    var request = try gitRequest(repository, "git-receive-pack", token: token)
    request.httpMethod = "POST"
    request.httpBody = data
    request.setValue("application/x-git-receive-pack-request", forHTTPHeaderField: "Content-Type")
    request.setValue("application/x-git-receive-pack-result", forHTTPHeaderField: "Accept")
    return try send(
      request, timeout: TimeInterval(TaskLimits.pushTimeout), limit: 1_048_576,
      interruption: interruption)
  }

  private func gitRequest(
    _ repository: GitHubRepository, _ path: String, token: String
  ) throws -> URLRequest {
    var request = try request("\(Contract.gitHub.git)/\(repository.name).git/\(path)")
    let login = Data("x-access-token:\(token)".utf8).base64EncodedString()
    request.setValue("Basic \(login)", forHTTPHeaderField: "Authorization")
    request.setValue("git/2.0 (SecretBroker)", forHTTPHeaderField: "User-Agent")
    return request
  }

  private func request(_ address: String) throws -> URLRequest {
    guard let url = URL(string: address) else {
      throw SBError(.internal, "cannot build the GitHub address")
    }
    return URLRequest(url: url)
  }

  private func send(
    _ request: URLRequest, timeout: TimeInterval, limit: Int, interruption: Interruption?
  ) throws -> Response {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    configuration.timeoutIntervalForRequest = timeout
    configuration.timeoutIntervalForResource = timeout
    configuration.httpCookieStorage = nil
    configuration.httpCookieAcceptPolicy = .never
    configuration.httpShouldSetCookies = false
    configuration.urlCredentialStorage = nil
    let exchange = Exchange(limit: limit)
    let session = URLSession(configuration: configuration, delegate: exchange, delegateQueue: nil)
    defer { session.finishTasksAndInvalidate() }
    let task = session.dataTask(with: request)
    let wait = {
      task.resume()
      _ = exchange.done.wait(timeout: .now() + timeout + 5)
    }
    if let interruption {
      interruption.during(stop: { task.cancel() }, wait)
    } else {
      wait()
    }
    if let error = exchange.error {
      throw Failure(
        message: exchange.tooLarge ? "the answer was too large" : error.localizedDescription,
        certainlyNotSent: PushRef.isUnsent(
          (error as? URLError)?.code, bodyBytes: task.countOfBytesSent))
    }
    guard let http = task.response as? HTTPURLResponse else {
      throw Failure(message: "no response", certainlyNotSent: false)
    }
    return Response(
      status: http.statusCode, data: exchange.data,
      header: { http.value(forHTTPHeaderField: $0) })
  }

  /// Collects one response. Read only after `done`.
  private final class Exchange: NSObject, URLSessionDataDelegate {
    let done = DispatchSemaphore(value: 0)
    private(set) var data = Data()
    private(set) var error: Error?
    private(set) var tooLarge = false
    private let limit: Int

    init(limit: Int) { self.limit = limit }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
      guard self.data.count + data.count <= limit else {
        tooLarge = true
        dataTask.cancel()
        return
      }
      self.data.append(data)
    }

    func urlSession(
      _ session: URLSession, task: URLSessionTask,
      willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
      completionHandler: @escaping (URLRequest?) -> Void
    ) {
      completionHandler(nil)
    }

    func urlSession(
      _ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?
    ) {
      self.error = error
      done.signal()
    }
  }
}
