import AppKit
import SecretBrokerCore

/// Asks for a task, or for one push outside of it. Every text is fixed; only
/// names, numbers, and the marked purpose come from the request.
final class TaskApprovalPanel: NSObject, NSWindowDelegate {
  struct Choice: Equatable {
    /// Only for a new task.
    var seconds: Int?
    var operations: [String]?
  }

  /// A task with more operations has more text, but must still fit the screen.
  private let fullWidth: CGFloat

  let panel: NSPanel
  var onChoice: ((Choice?) -> Void)?
  private let durations: [Int]
  private let period = UI.label("", weight: .semibold)
  private let picker = NSPopUpButton()
  private var operations: [(id: String, box: NSButton)] = []
  private let denyButton = NSButton(title: "Deny", target: nil, action: nil)
  private let approveButton = NSButton(title: "Approve…", target: nil, action: nil)

  init(request: ApprovalRequest, credential: String) {
    var task = request.task ?? TaskInfo(id: "", repository: request.scope, branch: "")
    let isNew = request.kind == "task-start"
    // The rest of the task does not matter for one push outside of it.
    if !isNew { (task.operations, task.base) = (nil, nil) }
    durations = isNew ? request.taskDurations ?? [] : []
    fullWidth = isNew && !task.onlyPushes ? 632 : 552
    panel = NSPanel(
      contentRect: NSRect(x: 0, y: 0, width: 600, height: 1),
      styleMask: [.titled, .closable], backing: .buffered, defer: false)
    super.init()
    panel.title = "SecretBroker Approval"
    panel.delegate = self
    panel.isReleasedWhenClosed = false
    panel.isFloatingPanel = true
    panel.autorecalculatesKeyViewLoop = true

    let name = ApprovalPanel.shortened(sanitizedDisplay(credential))
    let headline = text(
      isNew ? "Allow a task to use \(name)?" : "Allow one push outside the task?", size: 22,
      weight: .semibold, width: fullWidth)
    var body: [NSView] = [headline]
    if let replaced = request.taskReplaces {
      body.append(
        text(
          "This ends the current task for \(task.onlyPushes ? sanitizedDisplay(replaced) : Self.brief(sanitizedDisplay(replaced), limit: 60)).",
          width: fullWidth))
    }

    let inner = fullWidth - 24
    var target = [
      field("Repository", sanitizedDisplay(task.repository), width: inner, emphasized: true),
      field("Branch", sanitizedDisplay(task.branch), width: inner, emphasized: true),
    ]
    if isNew, let base = task.base {
      target.append(
        field("Target branch", sanitizedDisplay(base), width: inner, emphasized: true))
    }
    if !isNew, let push = task.push {
      target.append(
        field("Commit", TaskText.short(sanitizedDisplay(push.newCommit)), width: inner))
      target.append(field("Credential", name, width: inner))
    }
    body.append(surface(target))
    if task.hasUnusualNames {
      body.append(
        warning(
          "Check the branch name\(task.base == nil ? "" : "s"). "
            + "Some non-English letters look exactly like others.",
          width: fullWidth))
    }
    body += isNew ? permissions(task) : reason(task)
    body.append(warnings(task, isNew: isNew))

    var origin: [NSView] = []
    func add(_ name: String, _ value: String?) {
      guard let value, !value.isEmpty else { return }
      origin.append(
        field(
          name, Self.brief(value, limit: task.onlyPushes ? 150 : 80), width: fullWidth,
          small: true))
    }
    if isNew {
      add("Started by", task.launcher.map(TaskText.launcher) ?? "Unknown program")
      add(
        "Connected since",
        task.connectedAt.map {
          DateFormatter.localizedString(from: $0, dateStyle: .none, timeStyle: .short)
        })
    }
    add(isNew ? "Directory" : "Pushes from", task.directory.map(sanitizedDisplay))
    if isNew {
      add("Unverified purpose", task.purpose.map { "“\(TaskText.quotable($0))”" })
    }
    body.append(UI.verticalStack(origin, spacing: 5))
    body.append(separator())
    body.append(footer(request))

    let content = UI.verticalStack(body, spacing: 13)
    content.edgeInsets = NSEdgeInsets(top: 18, left: 24, bottom: 20, right: 24)
    panel.contentView = content
    panel.setContentSize(NSSize(width: fullWidth + 48, height: content.fittingSize.height))
    panel.defaultButtonCell = nil
    panel.initialFirstResponder = denyButton
    update()
  }

  func show() {
    if let visible = WindowPlacement.activeDisplay()?.visibleFrame {
      panel.setFrameOrigin(
        WindowPlacement.centeredOrigin(size: panel.frame.size, around: visible, within: visible))
    }
    NSApp.activate(ignoringOtherApps: true)
    panel.makeKeyAndOrderFront(nil)
  }

  func dismiss() {
    onChoice = nil
    panel.orderOut(nil)
  }

  func windowShouldClose(_ sender: NSWindow) -> Bool {
    deny()
    return false
  }

  // MARK: - content

  private func permissions(_ task: TaskInfo) -> [NSView] {
    // The complete names are above. Here they would only make the text longer.
    func name(_ branch: String) -> String {
      let name = sanitizedDisplay(branch)
      return task.onlyPushes ? name : ApprovalPanel.shortened(name)
    }
    let boxes = (task.operations ?? []).map { operation -> NSView in
      let box = NSButton(
        checkboxWithTitle: TaskText.operation(
          operation, branch: name(task.branch), base: task.base.map(name)),
        target: self, action: #selector(changed))
      box.state = .on
      box.cell?.wraps = true
      box.cell?.lineBreakMode = .byCharWrapping
      box.widthAnchor.constraint(equalToConstant: fullWidth).isActive = true
      let size = box.cell?.cellSize(
        forBounds: NSRect(x: 0, y: 0, width: fullWidth, height: 1_000))
      box.heightAnchor.constraint(equalToConstant: ceil(size?.height ?? 18)).isActive = true
      operations.append((operation.id, box))
      return box
    }
    period.preferredMaxLayoutWidth = fullWidth
    return [
      UI.verticalStack([period] + boxes, spacing: 7),
      text(
        "The task allows nothing else. Other pushes, merging, "
          + (task.onlyPushes ? "" : "comments, running CI again, ")
          + "and deleting follow your usual approval rules. A task never pushes to the default branch. Helpers of the same "
          + "agent share the task.", size: 12, color: .secondaryLabelColor,
        width: fullWidth),
    ]
  }

  private func reason(_ task: TaskInfo) -> [NSView] {
    [
      field(
        "Why it asks",
        task.exception.map { TaskText.reason($0, permitted: task.permitted) }
          ?? "The push is outside the task.", width: fullWidth),
      text(
        "This approval is for one push. The task and its limits stay the same.", size: 12,
        color: .secondaryLabelColor, width: fullWidth),
    ]
  }

  private func warnings(_ task: TaskInfo, isNew: Bool) -> NSView {
    let requested = Set((isNew ? task.operations ?? [] : []).map(\.id))
    var texts: [String] = []
    if !isNew { texts.append("The push can overwrite the branch.") }
    if !isNew || requested.contains(TaskLimits.pushOperation) {
      texts += [
        "The agent can push any file it can read. Everyone who can see the repository can see "
          + "what is pushed. In a public repository, that is anyone.",
        "A push can start CI, which runs code that the agent wrote and may give it the "
          + "repository's secrets.",
      ]
    }
    if requested.contains(TaskLimits.pullRequestOperation) {
      texts.append(
        "The agent writes the title and description of the pull request. You do not see them "
          + "before they are published. Opening it can start CI.")
    }
    if texts.isEmpty {
      texts.append(
        "Titles and CI logs can contain text from others, which the agent then reads.")
    }
    return surface(texts.map { warning($0, width: fullWidth - 24) }, spacing: 7)
  }

  private func warning(_ value: String, width: CGFloat) -> NSView {
    let row = NSStackView(views: [
      UI.symbol("exclamationmark.triangle.fill", size: 13, color: .systemOrange),
      text(value, size: 12, weight: .medium, width: width - 26),
    ])
    row.orientation = .horizontal
    row.alignment = .top
    row.spacing = 8
    return row
  }

  private func footer(_ request: ApprovalRequest) -> NSView {
    var views: [NSView] = []
    if !durations.isEmpty {
      let caption = UI.label("Duration", weight: .semibold)
      picker.addItems(withTitles: durations.map { ActivityText.duration(seconds: $0) })
      picker.selectItem(at: durations.count - 1)
      picker.target = self
      picker.action = #selector(changed)
      picker.setAccessibilityLabel("Duration")
      views += [caption, picker]
    }
    denyButton.target = self
    denyButton.action = #selector(deny)
    denyButton.bezelStyle = .rounded
    denyButton.keyEquivalent = "\u{1b}"
    approveButton.target = self
    approveButton.action = #selector(approve)
    approveButton.bezelStyle = .rounded
    approveButton.bezelColor = .controlAccentColor
    // Leave Return unassigned. Tab and Space can still deliberately activate this button.
    approveButton.keyEquivalent = ""
    let row = NSStackView(views: views + [NSView(), denyButton, approveButton])
    row.orientation = .horizontal
    row.alignment = .centerY
    row.spacing = 8
    row.widthAnchor.constraint(equalToConstant: fullWidth).isActive = true
    var note = "Approval requires authentication."
    if let deadline = request.deadline {
      let time = DateFormatter.localizedString(from: deadline, dateStyle: .none, timeStyle: .medium)
      note += " Respond by \(time)."
    }
    return UI.verticalStack(
      [row, UI.label(note, size: 12, color: .secondaryLabelColor)], spacing: 8)
  }

  // MARK: - building blocks

  /// Keeps both ends of text that does not decide what is approved.
  private static func brief(_ value: String, limit: Int = 150) -> String {
    let characters = Array(value)
    guard characters.count > limit else { return value }
    let part = limit / 2 - 5
    return String(characters.prefix(part)) + "…" + String(characters.suffix(part))
  }

  private func text(
    _ value: String, size: CGFloat = 13, weight: NSFont.Weight = .regular,
    color: NSColor = .labelColor, width: CGFloat
  ) -> NSTextField {
    let label = UI.label(value, size: size, weight: weight, color: color)
    // Word wrapping would clip a long unbroken part at the panel's edge.
    if value.split(whereSeparator: \.isWhitespace).contains(where: { $0.count > 20 }) {
      label.lineBreakMode = .byCharWrapping
    }
    label.isSelectable = true
    label.preferredMaxLayoutWidth = width
    label.widthAnchor.constraint(equalToConstant: width).isActive = true
    return label
  }

  private func field(
    _ name: String, _ value: String, width: CGFloat, emphasized: Bool = false, small: Bool = false
  ) -> NSView {
    let caption = UI.label(name, size: 12, weight: .medium, color: .secondaryLabelColor)
    caption.widthAnchor.constraint(equalToConstant: 112).isActive = true
    let label = text(value, size: small ? 12 : 13, width: width - 124)
    if emphasized {
      label.font = .monospacedSystemFont(ofSize: value.count > 60 ? 12 : 15, weight: .semibold)
    }
    label.setAccessibilityTitleUIElement(caption)
    let row = NSStackView(views: [caption, label])
    row.orientation = .horizontal
    row.alignment = .firstBaseline
    row.spacing = 12
    return row
  }

  private func surface(_ rows: [NSView], spacing: CGFloat = 8) -> NSView {
    let content = UI.verticalStack(rows, spacing: spacing)
    content.edgeInsets = NSEdgeInsets(top: 12, left: 12, bottom: 12, right: 12)
    let box = UI.surface()
    box.contentView = content
    box.widthAnchor.constraint(equalToConstant: fullWidth).isActive = true
    box.heightAnchor.constraint(equalToConstant: content.fittingSize.height).isActive = true
    return box
  }

  private func separator() -> NSView {
    let line = NSBox()
    line.boxType = .separator
    line.widthAnchor.constraint(equalToConstant: fullWidth).isActive = true
    return line
  }

  // MARK: - actions

  private var seconds: Int? {
    durations.indices.contains(picker.indexOfSelectedItem)
      ? durations[picker.indexOfSelectedItem] : nil
  }

  private var checked: [String] { operations.filter { $0.box.state == .on }.map(\.id) }

  @objc private func changed() { update() }

  private func update() {
    if let seconds {
      period.stringValue = "For \(ActivityText.duration(seconds: seconds)), without asking again:"
    }
    approveButton.isEnabled = durations.isEmpty ? operations.isEmpty : !checked.isEmpty
  }

  @objc private func deny() { complete(nil) }

  @objc private func approve() {
    complete(durations.isEmpty ? Choice() : Choice(seconds: seconds, operations: checked))
  }

  private func complete(_ choice: Choice?) {
    let handler = onChoice
    dismiss()
    handler?(choice)
  }
}
