import Darwin
import Foundation
import SecretBrokerCore
import Security

/// One running process. The start time tells it from a later process that has
/// the same ID.
struct RunningProcess: Equatable {
  let pid: pid_t
  let parentPID: pid_t
  let startedAt: Date

  init?(pid: pid_t) {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    guard pid > 0, proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
      info.pbi_status != UInt32(SZOMB)
    else { return nil }
    self.pid = pid
    parentPID = pid_t(info.pbi_ppid)
    startedAt = Date(
      timeIntervalSince1970: TimeInterval(info.pbi_start_tvsec)
        + TimeInterval(info.pbi_start_tvusec) / 1_000_000)
  }

  var isRunning: Bool { RunningProcess(pid: pid)?.startedAt == startedAt }

  var directory: String? {
    var info = proc_vnodepathinfo()
    let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
    guard proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &info, size) == size else { return nil }
    let path = withUnsafeBytes(of: &info.pvi_cdir.vip_path) {
      String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self)
    }
    return path.isEmpty ? nil : path
  }

  /// The program that started this one, for the user to recognize.
  var launcher: TaskLauncher? {
    guard parentPID > 1 else { return nil }
    var buffer = [CChar](repeating: 0, count: 4_096)
    guard proc_pidpath(parentPID, &buffer, UInt32(buffer.count)) > 0 else { return nil }
    let path = String(cString: buffer)
    let app = path.components(separatedBy: "/").first { $0.hasSuffix(".app") }
    let file = app.map { String($0.dropLast(4)) } ?? (path as NSString).lastPathComponent
    guard let signature = Self.signature(pid: parentPID) else { return TaskLauncher(name: file) }
    // Some command-line programs are installed under their version number.
    let name =
      file.contains(where: \.isLetter)
      ? file : signature.identifier.components(separatedBy: ".").last ?? file
    return TaskLauncher(name: name, signer: signature.signer)
  }

  private static func signature(pid: pid_t) -> (identifier: String, signer: String)? {
    var code: SecCode?
    var requirement: SecRequirement?
    var staticCode: SecStaticCode?
    var info: CFDictionary?
    let attributes = [kSecGuestAttributePid as String: pid] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code,
      SecRequirementCreateWithString("anchor apple generic" as CFString, [], &requirement)
        == errSecSuccess,
      SecCodeCheckValidity(code, [], requirement) == errSecSuccess,
      SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
      SecCodeCopySigningInformation(
        staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
      let info = info as? [String: Any],
      let identifier = info[kSecCodeInfoIdentifier as String] as? String,
      let leaf = (info[kSecCodeInfoCertificates as String] as? [SecCertificate])?.first,
      let subject = SecCertificateCopySubjectSummary(leaf) as String?
    else { return nil }
    // "Developer ID Application: Example Inc. (TEAMID)"
    let signer = subject.components(separatedBy: ": ").last ?? subject
    return (identifier, signer)
  }
}
