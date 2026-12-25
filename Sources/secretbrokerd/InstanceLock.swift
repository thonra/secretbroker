import Darwin
import Foundation
import SecretBrokerCore

/// Lets one daemon at a time use a support directory. The kernel releases the
/// lock when the process ends, so a successor never overlaps a daemon that is
/// still revoking grants or removing its socket.
enum InstanceLock {
  private static let waitSeconds: TimeInterval = 5

  /// Waits briefly for an exiting daemon and returns false if one stays. The descriptor stays open for the
  /// life of the process and is not inherited by commands the daemon runs.
  static func acquire() throws -> Bool {
    let path = "\(Contract.supportDir)/daemon.lock"
    let descriptor = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard descriptor >= 0 else {
      throw SBError(
        .internal, "could not open daemon.lock: \(reason())",
        detail: [StartupFailure.detailKey: StartupFailure.lockFile.rawValue])
    }
    let deadline = Date().addingTimeInterval(waitSeconds)
    while flock(descriptor, LOCK_EX | LOCK_NB) != 0 {
      guard errno == EWOULDBLOCK || errno == EINTR else {
        let message = "could not take the instance lock: \(reason())"
        close(descriptor)
        throw SBError(.internal, message)
      }
      guard Date() < deadline else {
        close(descriptor)
        return false
      }
      usleep(50_000)
    }
    return true
  }

  private static func reason() -> String { String(cString: strerror(errno)) }
}
