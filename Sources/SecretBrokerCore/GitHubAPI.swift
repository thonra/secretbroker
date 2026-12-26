import Foundation

/// What a task may read about its branch.
public struct TaskReport: Codable, Sendable, Equatable {
  /// `passed`, `failed`, `not_passed`, `in_progress`, `none`, or `unknown`.
  public var ci: String?
  /// The latest commit of the branch on GitHub.
  public var commit: String?
  public var pulls: [Pull]?
  public var runs: [Run]?
  public var log: Log?
  /// The pull request was opened, but with the text of an earlier attempt.
  public var hasEarlierText: Bool?
  /// Plain sentences for the agent.
  public var notes: [String] = []

  public init() {}

  public struct Pull: Codable, Sendable, Equatable {
    public var number: Int
    public var title: String
    /// `open`, `closed`, or `merged`.
    public var state: String
    public var draft: Bool
    public var base: String
    public var ownedByTask: Bool

    public init(
      number: Int, title: String, state: String, draft: Bool, base: String, ownedByTask: Bool
    ) {
      self.number = number
      self.title = title
      self.state = state
      self.draft = draft
      self.base = base
      self.ownedByTask = ownedByTask
    }
  }

  public struct Run: Codable, Sendable, Equatable {
    public var id: Int
    public var name: String
    public var event: String
    public var status: String
    public var conclusion: String?
    /// Jobs that did not succeed, or not yet.
    public var jobs: [Job]?

    public init(
      id: Int, name: String, event: String, status: String, conclusion: String?, jobs: [Job]?
    ) {
      self.id = id
      self.name = name
      self.event = event
      self.status = status
      self.conclusion = conclusion
      self.jobs = jobs
    }
  }

  public struct Job: Codable, Sendable, Equatable {
    public var id: Int
    public var name: String
    public var status: String
    public var conclusion: String?
    public var failedSteps: [String]

    public init(id: Int, name: String, status: String, conclusion: String?, failedSteps: [String]) {
      self.id = id
      self.name = name
      self.status = status
      self.conclusion = conclusion
      self.failedSteps = failedSteps
    }
  }

  public struct Log: Codable, Sendable, Equatable {
    public var job: Int
    public var name: String
    public var text: String
    public var shortened: Bool

    public init(job: Int, name: String, text: String, shortened: Bool) {
      self.job = job
      self.name = name
      self.text = text
      self.shortened = shortened
    }
  }

  /// Applies `change` to every text that comes from GitHub.
  public func mapTexts(_ change: (String) -> String) -> TaskReport {
    var report = self
    report.pulls = pulls?.map {
      var pull = $0
      pull.title = change(pull.title)
      pull.base = change(pull.base)
      return pull
    }
    report.runs = runs?.map {
      var run = $0
      run.name = change(run.name)
      run.event = change(run.event)
      run.status = change(run.status)
      run.conclusion = run.conclusion.map(change)
      run.jobs = run.jobs?.map {
        var job = $0
        job.name = change(job.name)
        job.status = change(job.status)
        job.conclusion = job.conclusion.map(change)
        job.failedSteps = job.failedSteps.map(change)
        return job
      }
      return run
    }
    if let name = log?.name { report.log?.name = change(name) }
    return report
  }
}

/// The parts of GitHub's answers that tasks use.
public enum GitHubAPI {
  public struct Reference: Decodable {
    public struct Target: Decodable { public let sha: String }
    public let ref: String
    public let object: Target
  }

  public struct Side: Decodable {
    public struct Repository: Decodable {
      public let fullName: String
      enum CodingKeys: String, CodingKey { case fullName = "full_name" }
    }
    public let ref: String
    /// Absent when a fork was deleted.
    public let repo: Repository?
  }

  public struct Pull: Decodable {
    public let number: Int
    public let title: String
    public let body: String?
    public let state: String
    public let draft: Bool?
    public let mergedAt: String?
    public let head: Side
    public let base: Side

    enum CodingKeys: String, CodingKey {
      case number, title, body, state, draft, head, base
      case mergedAt = "merged_at"
    }

    /// Whether it comes from this branch of this repository, and not of a fork.
    public func isFrom(_ repository: GitHubRepository, _ branch: String) -> Bool {
      GitHubAPI.isSame(head.repo, repository) && PushRef.same(head.ref, branch)
    }
  }

  public struct Run: Decodable {
    public let id: Int
    public let name: String?
    public let event: String?
    public let status: String?
    public let conclusion: String?
    public let headBranch: String?
    public let headCommit: String
    public let headRepository: Side.Repository?
    public let repository: Side.Repository?

    enum CodingKeys: String, CodingKey {
      case id, name, event, status, conclusion, repository
      case headBranch = "head_branch"
      case headCommit = "head_sha"
      case headRepository = "head_repository"
    }

    public func isFrom(_ repository: GitHubRepository, _ branch: String) -> Bool {
      GitHubAPI.isSame(self.repository, repository) && GitHubAPI.isSame(headRepository, repository)
        && headBranch.map { PushRef.same($0, branch) } == true
    }

    public var succeeded: Bool {
      status == "completed" && ["success", "skipped", "neutral"].contains(conclusion)
    }
  }

  public struct Runs: Decodable {
    public let count: Int
    public let runs: [Run]
    enum CodingKeys: String, CodingKey {
      case count = "total_count"
      case runs = "workflow_runs"
    }
  }

  public struct Job: Decodable {
    public struct Step: Decodable {
      public let name: String
      public let conclusion: String?
    }
    public let id: Int
    public let run: Int
    public let name: String
    public let status: String
    public let conclusion: String?
    public let steps: [Step]?
    enum CodingKeys: String, CodingKey {
      case id, name, status, conclusion, steps
      case run = "run_id"
    }
  }

  public struct Jobs: Decodable {
    public let count: Int
    public let jobs: [Job]
    enum CodingKeys: String, CodingKey {
      case jobs
      case count = "total_count"
    }
  }

  public struct Count: Decodable {
    public let count: Int
    enum CodingKeys: String, CodingKey { case count = "total_count" }
  }

  private struct Problem: Decodable {
    struct Item: Decodable {
      let message: String?
      let field: String?
      let code: String?
      init(from decoder: Decoder) throws {
        // Some errors are plain strings.
        if let text = try? decoder.singleValueContainer().decode(String.self) {
          (message, field, code) = (text, nil, nil)
          return
        }
        let values = try decoder.container(keyedBy: Keys.self)
        message = try? values.decode(String.self, forKey: .message)
        field = try? values.decode(String.self, forKey: .field)
        code = try? values.decode(String.self, forKey: .code)
      }
      enum Keys: String, CodingKey { case message, field, code }
    }
    let message: String?
    let errors: [Item]?
  }

  private static func isSame(_ found: Side.Repository?, _ repository: GitHubRepository) -> Bool {
    guard let found, let actual = try? GitHubRepository(found.fullName) else { return false }
    return actual == repository
  }

  /// A part of an address in which nothing has a special meaning.
  public static func escaped(_ text: String) -> String {
    let plain = CharacterSet(
      charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
    return text.addingPercentEncoding(withAllowedCharacters: plain) ?? ""
  }

  /// GitHub's own explanation, such as why a pull request cannot be opened.
  public static func reason(_ data: Data) -> (text: String, missingHead: Bool) {
    guard let problem = try? JSONDecoder().decode(Problem.self, from: data) else {
      return ("", false)
    }
    let items = problem.errors ?? []
    let details = items.compactMap { item in
      item.message ?? item.field.map { "\($0): \(item.code ?? "invalid")" }
    }
    let text = ([problem.message].compactMap { $0 } + details).joined(separator: ". ")
    return (text, items.contains { $0.field == "head" && $0.code == "invalid" })
  }

  /// Seconds to wait when GitHub limits requests, or nil for any other answer.
  public static func rateLimit(
    status: Int, retryAfter: String?, remaining: String?, reset: String?, message: String,
    now: Date = Date()
  ) -> Int? {
    guard [403, 429].contains(status) else { return nil }
    if let seconds = retryAfter.flatMap(Int.init), seconds >= 0 { return min(seconds, 86_400) }
    if remaining == "0" {
      let start = Int(now.timeIntervalSince1970)
      let end = min(max(reset.flatMap(Int.init) ?? 0, start + 60), start + 86_400)
      return end - start
    }
    return status == 429 || message.lowercased().contains("rate limit") ? 60 : nil
  }

  /// One word for all runs. Says `passed` only when every run was seen and
  /// succeeded.
  public static func summary(_ runs: [Run], complete: Bool) -> String {
    let failures = ["failure", "timed_out", "startup_failure"]
    if runs.contains(where: { $0.status == "completed" && failures.contains($0.conclusion ?? "") })
    {
      return "failed"
    }
    guard complete else { return "unknown" }
    if runs.isEmpty { return "none" }
    if runs.contains(where: { $0.status != "completed" }) { return "in_progress" }
    return runs.allSatisfy(\.succeeded) ? "passed" : "not_passed"
  }

  /// Whether a log may be downloaded from an address that GitHub named. The
  /// request carries no credential.
  public static func isLogAddress(_ url: URL) -> Bool {
    guard url.scheme?.lowercased() == "https", url.user == nil, url.password == nil,
      url.port == nil || url.port == 443, let host = url.host?.lowercased()
    else { return false }
    return [".actions.githubusercontent.com", ".blob.core.windows.net"]
      .contains { host.hasSuffix($0) && host.count > $0.count }
  }

  /// The part of a log that ends shortly after the last error. `mask` runs
  /// before the final cut and after characters that could split a value are
  /// gone, so that no part of a value remains.
  public static func excerpt(
    _ data: Data, limit: Int = 48_000, mask: (String) -> String
  ) -> (text: String, shortened: Bool) {
    let newline = UInt8(ascii: "\n")
    var end = data.endIndex
    if let error = data.range(of: Data("##[error]".utf8), options: .backwards) {
      // Later steps only clean up.
      var lines = 0
      if let index = data[error.upperBound...].firstIndex(where: {
        if $0 == newline { lines += 1 }
        return lines > 20
      }) {
        end = index + 1
      }
    }
    var start = max(data.startIndex, end - limit * 4)
    var isCut = start > data.startIndex
    if isCut, let line = data[start..<end].firstIndex(of: newline), line + 1 < end {
      start = line + 1
      isCut = false
    }
    let raw = String(decoding: data[start..<end], as: UTF8.self)
    var text = mask(withoutControls(raw))
    // One very long line can begin with the rest of a value.
    if isCut { text = String(text.dropFirst(limit)) }
    var shortened = start > data.startIndex || end < data.endIndex
    if text.utf8.count > limit {
      let tail = text.utf8.suffix(limit)
      let rest = tail.firstIndex(of: newline).map { tail[tail.index(after: $0)...] } ?? tail
      text = String(decoding: rest.isEmpty ? tail : rest, as: UTF8.self)
      shortened = true
    }
    return (text, shortened)
  }

  /// Removes terminal colors, invisible characters, and GitHub's time stamps.
  static func withoutControls(_ text: String) -> String {
    let plain = text.replacingOccurrences(
      of: "\u{1B}\\[[0-9;?]*[ -/]*[@-~]", with: "", options: .regularExpression)
    var scalars = String.UnicodeScalarView()
    for scalar in plain.unicodeScalars {
      let isPlain =
        scalar.value < 0x80
        ? scalar.value >= 0x20 && scalar.value != 0x7F
        : ![.control, .format].contains(scalar.properties.generalCategory)
          && !scalar.properties.isDefaultIgnorableCodePoint
      if isPlain || scalar == "\n" || scalar == "\t" { scalars.append(scalar) }
    }
    return String(scalars).replacingOccurrences(
      of: "(?m)^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d\\.\\d+Z ?", with: "",
      options: .regularExpression)
  }
}
