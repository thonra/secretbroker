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
