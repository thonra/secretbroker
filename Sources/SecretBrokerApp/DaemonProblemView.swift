import AppKit
import SecretBrokerCore

/// Explains why the service is not running and offers the ways out.
final class DaemonProblemView: NSView {
  private let problem: DaemonProblem
  private let onRetry: () -> Void

  init(problem: DaemonProblem, onRetry: @escaping () -> Void) {
    self.problem = problem
    self.onRetry = onRetry
    super.init(frame: .zero)

    let heading = UI.label(problem.title, size: 22, weight: .semibold)
    let explanation = UI.label(problem.explanation, color: .secondaryLabelColor)
    let nextStep = UI.label(problem.nextStep)
    for label in [heading, explanation, nextStep] {
      label.alignment = .center
      label.preferredMaxLayoutWidth = 460
      // A label sized to its text can measure one line too few and lose the last words.
      label.widthAnchor.constraint(equalToConstant: 460).isActive = true
    }
    let retry = button("Try Again", #selector(tryAgain))
    retry.bezelColor = .controlAccentColor
    var actions = [retry]
    // Unlike `fileExists`, this also finds a link whose target is gone.
    if let path = problem.filePath,
      (try? FileManager.default.attributesOfItem(atPath: path)) != nil
    {
      actions.append(button("Show in Finder", #selector(showFile)))
    }
    // A link in place of the log is one of the setup problems, so never follow it.
    let log = try? FileManager.default.attributesOfItem(atPath: DaemonProblem.logPath)
    if log?[.type] as? FileAttributeType == .typeRegular {
      actions.append(button("Open Log", #selector(openLog)))
    }
    actions.append(button("Copy Diagnostics", #selector(copyDiagnostics)))
    let row = NSStackView(views: actions)
    row.orientation = .horizontal
    row.spacing = 8

    let stack = UI.verticalStack(
      [
        UI.symbol("exclamationmark.triangle", size: 32, color: .secondaryLabelColor), heading,
        explanation, nextStep, row,
      ], spacing: 11)
    stack.setCustomSpacing(17, after: nextStep)
    stack.alignment = .centerX
    stack.translatesAutoresizingMaskIntoConstraints = false
    addSubview(stack)
    NSLayoutConstraint.activate([
      stack.centerXAnchor.constraint(equalTo: centerXAnchor),
      stack.centerYAnchor.constraint(equalTo: centerYAnchor),
    ])
  }

  required init?(coder: NSCoder) { nil }

  private func button(_ title: String, _ action: Selector) -> NSButton {
    let button = NSButton(title: title, target: self, action: action)
    button.bezelStyle = .rounded
    return button
  }

  @objc private func tryAgain() { onRetry() }

  @objc private func showFile() {
    guard let path = problem.filePath else { return }
    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
  }

  @objc private func openLog() {
    NSWorkspace.shared.open(URL(fileURLWithPath: DaemonProblem.logPath))
  }

  @objc private func copyDiagnostics() {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(problem.diagnostics, forType: .string)
  }
}
