import CryptoKit
import Darwin
import Foundation
import SecretBrokerCore
import Security

struct InspectedPeer {
  var identity: ClientIdentity
  let approverTrusted: Bool
}

/// Resolves and validates the identity of a connected Unix-socket peer from its
/// kernel-issued audit token. PID-only lookup is intentionally avoided because
/// the PID can be reused between lookup and validation.
enum PeerIdentity {
  private static let solLocal: Int32 = 0
  private static let localPeerPID: Int32 = 2
  private static let localPeerToken: Int32 = 6
  private static let approverIdentifiers: Set<String> = [
    "com.secretbroker.app",
    "com.keybroker.app",
  ]
  private static let clientIdentifiers: Set<String> = [
    "com.secretbroker.app",
    "com.secretbroker.cli",
    "com.secretbroker.mcp",
    "com.keybroker.app",
    "com.keybroker.cli",
    "com.keybroker.mcp",
  ]

  static func inspect(fd: Int32, teamID: String?) -> InspectedPeer {
    guard let token = auditToken(fd: fd) else {
      return InspectedPeer(identity: unknownIdentity(), approverTrusted: false)
    }

    guard let credentials = peerCredentials(fd: fd) else {
      return InspectedPeer(identity: unknownIdentity(), approverTrusted: false)
    }
    let pid = credentials.pid
    let uid = credentials.uid
    let path = exePath(token: token)
    let tokenID = auditTokenFingerprint(token)

    guard let code = dynamicCode(token: token),
      let signing = signingInfo(code: code)
    else {
      return debugOrUntrusted(
        pid: pid, uid: uid, path: path, tokenID: tokenID,
        signature: "unverified")
    }

    let summary =
      "team:\(signing.teamID ?? "-");id:\(signing.identifier ?? "-");cdhash:\(signing.cdhash)"
    guard let expectedTeam = normalizedTeamID(teamID),
      let identifier = signing.identifier,
      signing.teamID == expectedTeam
    else {
      return debugOrUntrusted(
        pid: pid, uid: uid, path: path, tokenID: tokenID,
        signature: summary)
    }

    let approverTrusted =
      approverIdentifiers.contains(identifier)
      && satisfiesAnchoredRequirement(code: code, teamID: expectedTeam, identifier: identifier)
    let clientTrusted =
      clientIdentifiers.contains(identifier)
      && satisfiesAnchoredRequirement(code: code, teamID: expectedTeam, identifier: identifier)
    let identity = ClientIdentity(
      declaredLabel: nil, uid: Int(uid), pid: Int(pid), exePath: path,
      codeSignature: summary, trusted: clientTrusted,
      codeIdentifier: clientTrusted ? identifier : nil, sessionID: tokenID,
      role: clientTrusted ? role(forIdentifier: identifier) : .other)
    return InspectedPeer(identity: identity, approverTrusted: approverTrusted)
  }

  private static func debugOrUntrusted(
    pid: pid_t, uid: uid_t, path: String, tokenID: String, signature: String
  ) -> InspectedPeer {
    if Contract.devAllowUnsigned {
      let identifier = "debug." + ((path as NSString).lastPathComponent)
      let identity = ClientIdentity(
        declaredLabel: nil, uid: Int(uid), pid: Int(pid), exePath: path,
        codeSignature: "debug-unsigned:\(identifier)", trusted: true,
        codeIdentifier: identifier, sessionID: tokenID,
        role: debugRole(forExecutablePath: path))
      return InspectedPeer(identity: identity, approverTrusted: true)
    }
    let identity = ClientIdentity(
      declaredLabel: nil, uid: Int(uid), pid: Int(pid), exePath: path,
      codeSignature: signature, trusted: false, codeIdentifier: nil, sessionID: tokenID,
      role: .other)
    return InspectedPeer(identity: identity, approverTrusted: false)
  }

  private static func auditToken(fd: Int32) -> audit_token_t? {
    var token = audit_token_t()
    var len = socklen_t(MemoryLayout<audit_token_t>.size)
    let result = withUnsafeMutablePointer(to: &token) {
      getsockopt(fd, solLocal, localPeerToken, $0, &len)
    }
    guard result == 0, len == MemoryLayout<audit_token_t>.size else { return nil }
    return token
  }

  private static func peerCredentials(fd: Int32) -> (pid: pid_t, uid: uid_t)? {
    var uid: uid_t = 0
    var gid: gid_t = 0
    guard getpeereid(fd, &uid, &gid) == 0 else { return nil }
    var pid: pid_t = 0
    var len = socklen_t(MemoryLayout<pid_t>.size)
    guard getsockopt(fd, solLocal, localPeerPID, &pid, &len) == 0,
      len == MemoryLayout<pid_t>.size,
      pid > 0
    else { return nil }
    return (pid, uid)
  }

  private static func dynamicCode(token: audit_token_t) -> SecCode? {
    var copy = token
    let tokenData = withUnsafeBytes(of: &copy) { Data($0) }
    let attrs = [kSecGuestAttributeAudit as String: tokenData] as CFDictionary
    var code: SecCode?
    guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess else {
      return nil
    }
    return code
  }

  private struct SigningInfo {
    let teamID: String?
    let identifier: String?
    let cdhash: String
  }

  private static func signingInfo(code: SecCode) -> SigningInfo? {
    var staticCode: SecStaticCode?
    guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess,
      let staticCode
    else { return nil }
    var info: CFDictionary?
    let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
    guard SecCodeCopySigningInformation(staticCode, flags, &info) == errSecSuccess,
      let dict = info as? [String: Any]
    else { return nil }
    let team = dict[kSecCodeInfoTeamIdentifier as String] as? String
    let identifier = dict[kSecCodeInfoIdentifier as String] as? String
    let hash =
      (dict[kSecCodeInfoUnique as String] as? Data)?.map {
        String(format: "%02x", $0)
      }.joined() ?? "-"
    return SigningInfo(teamID: team, identifier: identifier, cdhash: hash)
  }

  private static func satisfiesAnchoredRequirement(
    code: SecCode, teamID: String, identifier: String
  ) -> Bool {
    let text =
      "anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\" "
      + "and identifier \"\(identifier)\""
    var requirement: SecRequirement?
    guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
      let requirement
    else { return false }
    return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
  }

  private static func exePath(token: audit_token_t) -> String {
    var copy = token
    var buffer = [CChar](repeating: 0, count: 4_096)
    let count = proc_pidpath_audittoken(&copy, &buffer, UInt32(buffer.count))
    guard count > 0 else { return "" }
    return String(cString: buffer)
  }

  private static func auditTokenFingerprint(_ token: audit_token_t) -> String {
    var copy = token
    let digest = withUnsafeBytes(of: &copy) { SHA256.hash(data: Data($0)) }
    return digest.prefix(12).map { String(format: "%02x", $0) }.joined()
  }

  private static func normalizedTeamID(_ value: String?) -> String? {
    guard let value, value.count == 10,
      value.allSatisfy({ $0.isASCII && ($0.isUppercase || $0.isNumber) })
    else { return nil }
    return value
  }

  private static func role(forIdentifier identifier: String) -> ClientRole {
    switch identifier {
    case "com.secretbroker.app", "com.keybroker.app": return .app
    case "com.secretbroker.cli", "com.keybroker.cli": return .cli
    case "com.secretbroker.mcp", "com.keybroker.mcp": return .mcp
    default: return .other
    }
  }

  private static func debugRole(forExecutablePath path: String) -> ClientRole {
    switch (path as NSString).lastPathComponent {
    case "SecretBrokerApp", "SecretBroker", "SecretBrokerDev": return .app
    case "secretbroker": return .cli
    case "secretbroker-mcp": return .mcp
    default: return .other
    }
  }

  private static func unknownIdentity() -> ClientIdentity {
    ClientIdentity(
      declaredLabel: nil, uid: -1, pid: -1, exePath: "",
      codeSignature: "unverified", trusted: false, codeIdentifier: nil, sessionID: nil,
      role: .other)
  }
}
