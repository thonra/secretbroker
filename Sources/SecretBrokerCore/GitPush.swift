import Foundation

/// A repository on github.com, the only service that tasks support.
public struct GitHubRepository: Sendable, Equatable, CustomStringConvertible {
  public let owner: String
  public let repository: String

  /// Accepts `owner/name`, optionally with the host, as copied from a browser.
  public init(_ text: String) throws {
    var rest = Substring(text)
    for prefix in ["https://", "github.com/"] where rest.hasPrefix(prefix) {
      rest = rest.dropFirst(prefix.count)
    }
    let hostMissing = text.hasPrefix("https://") && !text.hasPrefix("https://github.com/")
    let parts = rest.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
    guard !hostMissing, parts.count == 2 else { throw Self.invalid(text) }
    owner = parts[0]
    repository = parts[1].hasSuffix(".git") ? String(parts[1].dropLast(4)) : parts[1]
    func isPlain(_ name: String, _ extra: String) -> Bool {
      name.utf8.count <= 100 && !name.isEmpty
        && name.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || extra.contains($0)) }
    }
    guard isPlain(owner, "-_"), !owner.hasPrefix("-"), isPlain(repository, "-_."),
      ![".", ".."].contains(repository), !repository.lowercased().hasSuffix(".git")
    else { throw Self.invalid(text) }
  }

  private static func invalid(_ text: String) -> SBError {
    SBError(
      .invalidArgs,
      "'\(shortenedText(sanitizedDisplay(text), bytes: 200))' is not a GitHub repository; "
        + "write it as owner/name")
  }

  public var name: String { "\(owner)/\(repository)" }
  /// As shown to the user and recorded.
  public var description: String { "github.com/\(name)" }

  /// GitHub does not distinguish case.
  public static func == (lhs: Self, rhs: Self) -> Bool {
    lhs.name.lowercased() == rhs.name.lowercased()
  }
}

public enum PushRef {
  private static let headsPrefix = "refs/heads/"

  public static func full(_ branch: String) -> String { headsPrefix + branch }

  /// Git compares names by their bytes. Swift's `==` also accepts names that are
  /// written with different characters and only look the same.
  public static func same(_ first: String, _ second: String) -> Bool {
    first.utf8.elementsEqual(second.utf8)
  }

  /// A branch name that Git accepts and in which every character is visible.
  public static func branch(_ name: String) throws -> String {
    let parts = name.split(separator: "/", omittingEmptySubsequences: false)
    guard !name.isEmpty, name.utf8.count <= 200, sanitizedDisplay(name) == name,
      !["HEAD", "@"].contains(name), !name.hasPrefix("-"), !name.hasPrefix("refs/"),
      !name.hasSuffix("."), !name.contains(".."), !name.contains("@{"),
      !name.contains(where: { $0.isWhitespace || "~^:?*[\\".contains($0) }), isVisible(name),
      parts.allSatisfy({ !$0.isEmpty && !$0.hasPrefix(".") && !$0.hasSuffix(".lock") })
    else {
      throw SBError(
        .invalidArgs,
        "'\(shortenedText(sanitizedDisplay(name), bytes: 200))' is not a branch name; "
          + "use a plain name such as fix-login. Tags cannot be pushed by a task.")
    }
    return name
  }

  /// False for characters that show as nothing or as a placeholder, and for
  /// marks that have no letter of their own and could cover other text.
  private static func isVisible(_ name: String) -> Bool {
    let blank: Set<UInt32> = [0x2800, 0xFFFC, 0xFFFD, 0x1D159]
    var canCarryMark = false
    for scalar in name.unicodeScalars {
      let properties = scalar.properties
      if properties.isDefaultIgnorableCodePoint || blank.contains(scalar.value) { return false }
      switch properties.generalCategory {
      case .unassigned, .privateUse, .surrogate, .spaceSeparator: return false
      case .nonspacingMark, .enclosingMark:
        guard canCarryMark else { return false }
        canCarryMark = false
      default:
        canCarryMark = properties.isAlphabetic || properties.numericType != nil
      }
    }
    return true
  }

  /// Whether a failed push certainly sent nothing. Other errors can also happen
  /// after data has left, so they do not count.
  public static func isUnsent(_ error: URLError.Code?, bodyBytes: Int64) -> Bool {
    let beforeConnecting: [URLError.Code] = [
      .cannotFindHost, .dnsLookupFailed, .cannotConnectToHost, .serverCertificateUntrusted,
      .serverCertificateHasBadDate, .serverCertificateHasUnknownRoot,
      .serverCertificateNotYetValid,
    ]
    return bodyBytes == 0 && error.map(beforeConnecting.contains) == true
  }

  public static func isCommit(_ text: some StringProtocol) -> Bool {
    text.utf8.count == 40
      && text.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
  }

  /// The commit that a branch has in the server's list, or nil for a new branch.
  public static func commit(of ref: String, inAdvertisement data: Data) throws -> String? {
    var reader = PacketReader(data)
    guard let service = try reader.next(), case .line(let title) = service,
      title.starts(with: Data("# service=git-receive-pack".utf8)), try reader.next() == .flush
    else { throw PacketReader.malformed }
    var found: String?
    while true {
      guard let packet = try reader.next() else { throw PacketReader.malformed }
      guard case .line(let line) = packet else { return found }
      let entry = line.prefix { $0 != 0 && $0 != 0x0A }
      let commit = String(decoding: entry.prefix(40), as: UTF8.self)
      if isCommit(commit), entry.dropFirst(40).elementsEqual(" \(ref)".utf8) { found = commit }
    }
  }
}

/// Reads Git's length-prefixed lines.
struct PacketReader {
  enum Packet: Equatable {
    case line(Data)
    case flush
  }

  static let malformed = SBError(.invalidArgs, "the Git data could not be read")

  private(set) var rest: Data

  init(_ data: Data) { rest = data }

  /// Nil at the end of the data.
  mutating func next() throws -> Packet? {
    if rest.isEmpty { return nil }
    let prefix = rest.prefix(4)
    guard prefix.count == 4, prefix.allSatisfy({ Character(UnicodeScalar($0)).isHexDigit }),
      let length = Int(String(decoding: prefix, as: UTF8.self), radix: 16)
    else { throw Self.malformed }
    if length == 0 {
      rest = rest.dropFirst(4)
      return .flush
    }
    guard length > 4, rest.count >= length else { throw Self.malformed }
    let line = Data(rest.dropFirst(4).prefix(length - 4))
    rest = rest.dropFirst(length)
    return .line(line)
  }
}

/// The only change that a push asks for. Reading fails unless the data updates
/// exactly one branch in a way whose result the server will report.
public struct PushUpdate: Sendable, Equatable {
  /// All zeros when the branch is new.
  public let old: String
  public let new: String
  public let ref: String
  /// Whether the server wraps its report in side-band packets.
  public let sideBand: Bool

  public static let noCommit = String(repeating: "0", count: 40)

  public init(old: String, new: String, ref: String, sideBand: Bool) {
    self.old = old
    self.new = new
    self.ref = ref
    self.sideBand = sideBand
  }

  public init(pushData: Data) throws {
    func refuse(_ reason: String) -> SBError { SBError(.policyForbidden, reason) }
    var reader = PacketReader(pushData)
    var commands: [Data] = []
    while let packet = try reader.next(), case .line(let line) = packet {
      // A shallow clone names where its history ends. This changes no branch.
      if line.starts(with: Data("shallow ".utf8)) {
        let commit = String(decoding: line.dropFirst(8), as: UTF8.self)
        guard PushRef.isCommit(commit.trimmingCharacters(in: .newlines)) else {
          throw PacketReader.malformed
        }
        continue
      }
      commands.append(line)
      guard commands.count == 1 else {
        throw refuse("a push may update only one branch")
      }
    }
    guard let command = commands.first, let end = command.firstIndex(of: 0),
      let text = String(data: command[..<end], encoding: .utf8)
    else { throw PacketReader.malformed }
    let fields = text.components(separatedBy: " ")
    guard fields.count == 3, PushRef.isCommit(fields[0]), PushRef.isCommit(fields[1]) else {
      throw PacketReader.malformed
    }
    guard fields[1] != Self.noCommit else { throw refuse("a push may not delete a branch") }
    guard fields[2].hasPrefix(PushRef.full("")) else {
      throw refuse("a push may update only a branch, not a tag or another reference")
    }
    let capabilities = Set(
      String(decoding: command[(end + 1)...], as: UTF8.self).split(whereSeparator: \.isWhitespace)
        .map(String.init))
    guard !capabilities.isDisjoint(with: ["report-status", "report-status-v2"]),
      !capabilities.contains("push-options"),
      capabilities.allSatisfy({
        !$0.hasPrefix("object-format=") || $0 == "object-format=sha1"
      }),
      reader.rest.starts(with: Data("PACK".utf8))
    else { throw refuse("this kind of push is not supported") }
    self.init(
      old: fields[0], new: fields[1], ref: fields[2],
      sideBand: capabilities.contains("side-band-64k") || capabilities.contains("side-band"))
  }
}

/// What the server says about a push. Git's exit status and an HTTP 200 do not
/// show whether the branch changed.
public struct PushReport: Sendable, Equatable {
  public var result: TaskPushResult
  public var reason: String?
  /// Text the server sent for the person who pushes.
  public var messages: String?

  public init(responseData: Data, ref: String, sideBand: Bool) {
    var report = Data()
    var messages = Data()
    var failed = false
    if sideBand {
      var reader = PacketReader(responseData)
      do {
        while case .line(let line)? = try reader.next() {
          switch line.first {
          case 1: report.append(line.dropFirst())
          case 2: messages.append(line.dropFirst())
          default: failed = true
          }
        }
      } catch {
        failed = true
      }
    } else {
      report = responseData
    }
    let text = String(decoding: messages, as: UTF8.self)
      .trimmingCharacters(in: .whitespacesAndNewlines)
    self.messages = text.isEmpty ? nil : text

    var lines: [String] = []
    var names: [Data] = []
    var reader = PacketReader(report)
    while case .line(let line)? = try? reader.next() {
      lines.append(String(decoding: line, as: UTF8.self).trimmingCharacters(in: .newlines))
      names.append(line.last == 0x0A ? line.dropLast() : line)
    }
    result = .unknown
    guard !failed, let unpack = lines.first, unpack.hasPrefix("unpack ") else { return }
    if unpack != "unpack ok" {
      result = .rejected
      reason = String(unpack.dropFirst(7))
      return
    }
    let answers = names.dropFirst().filter { !$0.starts(with: "option ".utf8) }
    guard answers.count == 1, !lines.contains(where: { $0.hasPrefix("option refname ") }) else {
      return
    }
    let refusal = "ng \(ref) "
    if answers[0].elementsEqual("ok \(ref)".utf8) {
      result = .pushed
    } else if answers[0].starts(with: refusal.utf8) {
      result = .rejected
      reason = String(decoding: answers[0].dropFirst(refusal.utf8.count), as: UTF8.self)
    }
  }
}
