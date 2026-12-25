import Foundation

/// Escapes invisible Unicode scalars before protocol-provided text is rendered
/// in trusted UI or logs. Callers may still apply their own length limit.
public func sanitizedDisplay(_ value: String) -> String {
  value.unicodeScalars.map { scalar in
    switch scalar.properties.generalCategory {
    case .control, .format, .lineSeparator, .paragraphSeparator:
      return "\\u{\(String(scalar.value, radix: 16, uppercase: true))}"
    default:
      return String(scalar)
    }
  }.joined()
}

/// Shortens text to at most `bytes` of UTF-8. Keeps the start and the end, and
/// says between them how much is missing.
public func shortenedText(_ value: String, bytes limit: Int) -> String {
  let total = value.utf8.count
  guard total > limit else { return value }
  // Counts scalars, because one visible character can be of any length.
  func fitting(_ scalars: some Sequence<Unicode.Scalar>, _ room: Int) -> [Unicode.Scalar] {
    var used = 0
    return scalars.prefix {
      used += $0.utf8.count
      return used <= room
    }
  }
  let room = max(limit - "…[\(total) bytes omitted]…".utf8.count, 0)
  let head = fitting(value.unicodeScalars, room - room / 3)
  let tail = fitting(value.unicodeScalars.reversed(), room / 3)
  let omitted = total - (head + tail).reduce(0) { $0 + $1.utf8.count }
  var text = String.UnicodeScalarView()
  text.append(contentsOf: head)
  text.append(contentsOf: "…[\(omitted) bytes omitted]…".unicodeScalars)
  text.append(contentsOf: tail.reversed())
  return String(text)
}
