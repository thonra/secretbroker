import Foundation

/// A request unit: `host`, `.host` (include subdomains), or `host/path-prefix`.
/// See interface-contract.md §1.1.
public struct Scope: Codable, Sendable, Equatable {
  public let raw: String
  public let host: String
  public let includeSubdomains: Bool
  public let pathPrefix: String

  public init(_ raw: String) throws {
    guard raw.utf8.count <= 4_096 else {
      throw SBError(.invalidArgs, "scope exceeds 4096 bytes")
    }
    let trimmed = raw.trimmingCharacters(in: .whitespaces)
    guard !trimmed.isEmpty else {
      throw SBError(.invalidArgs, "empty scope")
    }
    guard !trimmed.contains("://"),
      !trimmed.contains(where: \.isWhitespace),
      !trimmed.contains("?"),
      !trimmed.contains("#"),
      !trimmed.contains("@"),
      !trimmed.unicodeScalars.contains(where: {
        switch $0.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator:
          return true
        default:
          return false
        }
      })
    else {
      throw SBError(.invalidArgs, "scope must be a host with an optional path: \(raw)")
    }

    var s = trimmed
    var subs = false
    if s.hasPrefix(".") {
      subs = true
      s.removeFirst()
    }
    var path = "/"
    if let slash = s.firstIndex(of: "/") {
      path = String(s[slash...])
      s = String(s[..<slash])
    }
    s = s.lowercased()
    let validationHost: String
    if let colon = s.lastIndex(of: ":") {
      let candidateHost = String(s[..<colon])
      let portText = s[s.index(after: colon)...]
      guard Self.isLoopback(candidateHost),
        let port = Int(portText),
        (1...65_535).contains(port)
      else {
        throw SBError(.invalidArgs, "ports are allowed only for loopback scopes: \(raw)")
      }
      validationHost = candidateHost
    } else {
      validationHost = s
    }
    guard Self.isValidHost(validationHost) else {
      throw SBError(.invalidArgs, "invalid host in scope: \(raw)")
    }
    self.raw = (subs ? "." : "") + s + (path == "/" ? "" : path)
    self.host = s
    self.includeSubdomains = subs
    self.pathPrefix = path
  }

  /// True only for an exact localhost or 127/8 host, with an optional port.
  public var isLoopback: Bool {
    let bareHost = host.split(separator: ":", maxSplits: 1)[0]
    return Self.isLoopback(String(bareHost))
  }

  /// True if a cookie with the given host_key/path would be sent to
  /// `https://<scope>/`. Pragmatic RFC-6265-style domain + path match.
  public func matches(cookieHost: String, cookiePath: String) -> Bool {
    let bare = cookieHost.hasPrefix(".") ? String(cookieHost.dropFirst()) : cookieHost
    let h = host.lowercased()
    let b = bare.lowercased()

    let domainOK: Bool
    if includeSubdomains {
      // ".github.com" also selects api.github.com etc. (both directions).
      domainOK = (b == h) || b.hasSuffix("." + h) || h.hasSuffix("." + b)
    } else {
      // exact host or a domain cookie covering it.
      domainOK = (b == h) || h.hasSuffix("." + b)
    }
    guard domainOK else { return false }

    guard pathPrefix != "/", cookiePath != "/" else { return true }
    guard pathPrefix.hasPrefix(cookiePath) else { return false }
    guard pathPrefix.count > cookiePath.count, !cookiePath.hasSuffix("/") else { return true }
    let boundary = pathPrefix.index(pathPrefix.startIndex, offsetBy: cookiePath.count)
    return pathPrefix[boundary] == "/"
  }

  /// True when this declared credential scope contains the requested scope.
  ///
  /// This is deliberately directional. Cookie domain matching answers a
  /// different question and must not be reused for authorization: a credential
  /// declared for `app.example.com` does not cover a request for `example.com`
  /// or `.example.com`.
  public func covers(_ request: Scope) -> Bool {
    let hostCovered: Bool
    if includeSubdomains {
      hostCovered = request.host == host || request.host.hasSuffix("." + host)
    } else {
      hostCovered = request.host == host && !request.includeSubdomains
    }
    return hostCovered && contains(path: request.pathPrefix)
  }

  /// True when `requestPath` is equal to or below this scope's path prefix.
  public func contains(path requestPath: String) -> Bool {
    Self.pathPrefix(pathPrefix, contains: requestPath)
  }

  /// Match paths that have already been parsed for their respective callers.
  public static func pathPrefix(_ pathPrefix: String, contains requestPath: String) -> Bool {
    guard pathPrefix != "/" else { return requestPath.hasPrefix("/") }
    guard requestPath.hasPrefix(pathPrefix) else { return false }
    guard requestPath.count > pathPrefix.count else { return true }
    if pathPrefix.hasSuffix("/") { return true }
    let boundary = requestPath.index(requestPath.startIndex, offsetBy: pathPrefix.count)
    return requestPath[boundary] == "/"
  }

  private static func isValidHost(_ host: String) -> Bool {
    guard !host.isEmpty, host.count <= 253 else { return false }
    if host == "localhost" { return true }
    guard host.contains("."), !host.hasPrefix("."), !host.hasSuffix(".") else { return false }

    let labels = host.split(separator: ".", omittingEmptySubsequences: false)
    guard labels.allSatisfy({ !$0.isEmpty && $0.count <= 63 }) else { return false }
    return labels.allSatisfy { label in
      guard label.first != "-", label.last != "-" else { return false }
      return label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
    }
  }

  private static func isLoopback(_ host: String) -> Bool {
    if host == "localhost" { return true }
    let octets = host.split(separator: ".", omittingEmptySubsequences: false)
    guard octets.count == 4, octets.first == "127" else { return false }
    return octets.allSatisfy { Int($0).map { (0...255).contains($0) } ?? false }
  }
}
