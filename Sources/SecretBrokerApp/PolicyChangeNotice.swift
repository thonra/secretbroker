import Foundation
import SecretBrokerCore

/// Tells the user which policies an update changed. The announcement appears
/// once. The menu item stays until the Policies window has shown the policies,
/// or until none of them is left.
final class PolicyChangeNotice {
  static let title = "Some Policies Ask Every Time"

  private let directory: String
  private var text: String?

  init(directory: String = Contract.supportDir) { self.directory = directory }

  private var announced: String { "\(directory)/policy-change-announced" }
  private var seen: String { "\(directory)/policy-change-seen" }

  var isInMenu: Bool { text != nil && !FileManager.default.fileExists(atPath: seen) }

  func update(_ policies: [Policy]) { text = Policy.changeNotice(policies) }

  /// `show` returns whether the user could see the announcement. If not, the
  /// next call tries again.
  func announce(_ show: (String) -> Bool) {
    guard isInMenu, let text, !FileManager.default.fileExists(atPath: announced) else { return }
    if show(text) { mark(announced) }
  }

  func markSeen() { mark(seen) }

  private func mark(_ path: String) {
    FileManager.default.createFile(
      atPath: path, contents: nil, attributes: [.posixPermissions: 0o600])
  }
}
