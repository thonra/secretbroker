import AppKit
import SecretBrokerCore

/// What the activity window shows about one grant or history event, separate
/// from its layout.
struct ActivityItem: Equatable {
  struct Field: Equatable {
    let title: String
    let value: String
    var monospaced = false
  }

  let id: String
  let symbol: String
  let title: String
  /// List only: the credential and scope, or the kind of access.
  let subtitle: String
  let trailing: String
  let trailingDetail: String
  let heading: String
  let fields: [Field]
  let note: String?

  init(grant: ActiveGrant, now: Date = Date()) {
    if let task = grant.task {
      self.init(task: task, grant: grant, now: now)
    } else {
      self.init(access: grant, now: now)
    }
  }

  private init(access grant: ActiveGrant, now: Date) {
    let remembered = grant.kind == ActiveGrant.rememberedKind
    let name = grant.credentials.map(ActivityText.names) ?? sanitizedDisplay(grant.credentialName)
    let scope = sanitizedDisplay(grant.scope)
    let action = ActivityText.action(mode: grant.mode)
    let uses = ActivityText.uses(grant.limits)
    id = grant.id
    symbol = remembered ? "arrow.triangle.2.circlepath" : "key"
    title = name
    subtitle = "\(remembered ? "Remembered approval" : action), \(scope)"
    trailing = ActivityText.remaining(grant, now: now)
    trailingDetail = uses ?? ""
    heading = grant.credentials.map { "\($0.count) credentials" } ?? name

    var fields =
      [Field(title: "Access", value: action)]
      + (grant.credentials.map(Self.credentials)
        ?? [Field(title: "Scope", value: scope, monospaced: true)])
    fields += [
      Field(
        title: "Time left",
        value: ActivityText.remaining(grant, now: now)
          + (grant.expiresAt.map { ", ends at \(Self.clock.string(from: $0))" } ?? ""))
    ]
    if let uses { fields.append(Field(title: "Uses", value: uses)) }
    if let operation = grant.operation { fields += Self.request(operation) }
    fields += Self.caller(grant.client)
    fields.append(Field(title: "Started", value: Self.full.string(from: grant.startedAt)))
    self.fields = fields

    if remembered {
      let requests =
        grant.client.role == .mcp
        ? "Identical requests from the same running MCP server" : "Identical requests"
      note =
        "\(requests) proceed without asking. After you end this, SecretBroker asks again. "
        + "Access already issued is listed separately."
    } else {
      switch grant.mode {
      case "proxy":
        note = "Ending this rejects new requests. A request already sent can still finish."
      case "state":
        note =
          "Ending this deletes the file. A program that already read it keeps the login session."
      case _ where grant.credentials != nil:
        note = "A running command keeps the values it already received."
      default:
        note =
          "Ending this deletes the temporary files. A running command keeps the values it "
          + "already received."
      }
    }
  }

  private init(task: TaskInfo, grant: ActiveGrant, now: Date) {
    let finishing = task.finishing == true
    let uses = finishing ? nil : ActivityText.uses(grant.limits)
    let credential = sanitizedDisplay(grant.credentialName)
    id = grant.id
    symbol = "arrow.up.circle"
    title = sanitizedDisplay(task.target)
    subtitle = "Task, \(credential)"
    trailing = ActivityText.remaining(grant, now: now)
    // The list has room for one limit. The details have all of them.
    trailingDetail = finishing ? "" : ActivityText.uses(Array(grant.limits.prefix(1))) ?? ""
    heading = title
    var fields = [
      Field(
        title: finishing ? "Was allowed without asking" : "Allowed without asking",
        value: TaskText.summary(task).components(separatedBy: "\n").map(sanitizedDisplay)
          .joined(separator: "\n")),
      Field(
        title: "Time left",
        value: trailing
          + (grant.expiresAt.map {
            (finishing ? ", the time ended at " : ", ends at ")
              + Self.clock.string(from: $0)
          } ?? "")),
    ]
    if let uses { fields.append(Field(title: "Uses", value: uses)) }
    if let push = task.push {
      let time = push.at.map { " at \(Self.clock.string(from: $0))" } ?? ""
      fields.append(
        Field(
          title: "Latest push",
          value: "\(TaskText.short(sanitizedDisplay(push.newCommit)))\(time). "
            + (push.result.map(ActivityText.push) ?? "")))
    }
    if let change = task.pullRequest {
      let time = change.at.map { " at \(Self.clock.string(from: $0))" } ?? ""
      fields.append(
        Field(
          title: "Pull request",
          value: (change.number.map { "#\($0)" } ?? "Not opened yet") + "\(time). "
            + (change.result.map { ActivityText.pullRequest($0, change.change) }
              ?? "A change is being sent.")))
      if let title = change.title {
        fields.append(Field(title: "Title from the agent", value: TaskText.quotable(title)))
      }
    }
    fields.append(Field(title: "Credential", value: credential))
    fields += Self.origin(task) + Self.caller(grant.client)
    fields.append(Field(title: "Started", value: Self.full.string(from: grant.startedAt)))
    self.fields = fields
    note =
      (finishing
        ? "The time is over, so the task allows no new \(task.onlyPushes ? "pushes" : "actions"). "
        : "")
      + "Ending the task stops \(task.onlyPushes ? "a push" : "an action") in progress. "
      + "Changes that already reached GitHub stay there."
  }

  /// Who asked for a task.
  private static func origin(_ task: TaskInfo) -> [Field] {
    [
      task.launcher.map { Field(title: "Started by", value: TaskText.launcher($0)) },
      task.directory.map {
        Field(title: "Directory", value: sanitizedDisplay($0), monospaced: true)
      },
      task.purpose.map {
        Field(title: "Purpose the agent gave (not verified)", value: TaskText.quotable($0))
      },
    ].compactMap { $0 }
  }

  init(event: AuditEvent, credentialName: String?, now: Date = Date()) {
    let details = event.details
    let several = details?.credentials
    let name =
      several.map(ActivityText.names)
      ?? (details?.credentialName ?? credentialName).map(sanitizedDisplay)
    let task = details?.task
    let subject = task.map { sanitizedDisplay($0.target) } ?? ActivityText.subject(event)
    let describesChange = ActivityText.describesChange(event)
    let outcome = event.outcome
    id = event.hash
    symbol =
      switch outcome {
      case .allowed: "checkmark.circle"
      case .denied: "xmark.circle"
      case .noAnswer: "clock"
      case .failed: "exclamationmark.triangle"
      case .ended: "stop.circle"
      }
    // Written before the push, which has an event of its own afterwards.
    let edits = task?.pullRequest?.change == TaskPullRequest.edit
    title =
      switch (event.mode, event.result) {
      case ("task-push", "STARTED"): "Push approved"
      case ("task-pull-request", "STARTED"):
        edits ? "Pull request edit approved" : "Pull request approved"
      case ("task-pull-request", _): edits ? "Edit a pull request" : "Open a pull request"
      default: ActivityText.action(mode: event.mode)
      }
    subtitle =
      describesChange
      ? subject ?? "" : [name, subject].compactMap { $0 }.joined(separator: ", ")
    trailing =
      Calendar.current.isDate(event.ts, inSameDayAs: now)
      ? Self.clock.string(from: event.ts) : Self.day.string(from: event.ts)
    trailingDetail = outcome.title
    heading = title

    var fields = [
      Field(title: "Result", value: ActivityText.result(event)),
      Field(title: "Time", value: Self.full.string(from: event.ts)),
    ]
    if let several {
      fields += Self.credentials(several)
    } else if let name {
      fields.append(Field(title: "Credential", value: name))
    } else if event.credentialSetID != nil, !describesChange {
      fields.append(Field(title: "Credential", value: "Name not recorded"))
    }
    if let subject, several == nil {
      fields.append(
        Field(
          title: describesChange ? "What changed" : task == nil ? "Scope" : "Repository",
          value: subject, monospaced: !describesChange))
    }
    if let push = task?.push, event.mode == "task-push" {
      if let old = push.oldCommit {
        fields.append(
          Field(title: "Commit before", value: sanitizedDisplay(old), monospaced: true))
      }
      fields.append(
        Field(
          title: push.result == .pushed || push.result == .rejected ? "Commit pushed" : "Commit",
          value: sanitizedDisplay(push.newCommit), monospaced: true))
      if let message = push.message {
        fields.append(
          Field(
            title: push.result == .pushed || push.result == .rejected
              ? "Answer from GitHub" : "Details",
            value: message.components(separatedBy: "\n").map(sanitizedDisplay)
              .joined(separator: "\n")))
      }
    }
    if let change = task?.pullRequest, event.mode == "task-pull-request" {
      if let number = change.number {
        fields.append(Field(title: "Pull request", value: "#\(number)"))
      }
      if let base = task?.base {
        fields.append(Field(title: "Target branch", value: sanitizedDisplay(base)))
      }
      if let title = change.title {
        fields.append(Field(title: "Title from the agent", value: TaskText.quotable(title)))
      }
      for (name, hash) in [
        ("Title fingerprint", change.titleHash),
        ("Description fingerprint", change.descriptionHash),
      ] {
        guard let hash else { continue }
        fields.append(Field(title: name, value: sanitizedDisplay(hash), monospaced: true))
      }
      if let message = change.message {
        fields.append(
          Field(
            title: change.result == .rejected ? "Answer from GitHub" : "Details",
            value: sanitizedDisplay(message)))
      }
    }
    if let task, let exception = task.exception {
      fields.append(
        Field(
          title: "Why it asked", value: TaskText.reason(exception, permitted: task.permitted)))
    }
    if let seconds = task?.seconds, event.mode == "task-start" {
      fields.append(Field(title: "Duration", value: ActivityText.duration(seconds: seconds)))
    }
    if let pushed = task?.pushed, event.mode == "task-end" {
      fields.append(Field(title: "Successful pushes", value: "\(pushed)"))
    }
    if let number = task?.pullRequest?.number, event.mode == "task-end" {
      fields.append(Field(title: "Pull request", value: "#\(number)"))
    }
    if let views = task?.views, ["task-end", "task-view"].contains(event.mode) {
      fields.append(
        Field(
          title: event.mode == "task-end" ? "Views" : "Views so far",
          value: "\(views.status) of pull requests and CI, \(views.logs) of CI logs"))
    }
    if let failure = StartupFailure(rawValue: event.scope), event.mode == "start-failed" {
      let problem = DaemonProblem(.reported(failure), "")
      fields.append(Field(title: "Reason", value: "\(problem.title)."))
    }
    if let operation = details?.operation { fields += Self.request(operation) }
    if let task { fields += Self.origin(task) }
    if let approval = ActivityText.approval(event) {
      fields.append(Field(title: "Approval", value: approval))
    }
    if let limits = details?.limits, let uses = ActivityText.uses(limits) {
      fields.append(Field(title: "Uses", value: uses))
    }
    if let expiresAt = details?.expiresAt {
      fields.append(
        Field(
          title: outcome == .ended ? "Time limit" : "Valid until",
          value: Self.full.string(from: expiresAt)))
    }
    fields += Self.caller(event.client)
    self.fields = fields
    let recordsOperation = ["exec", "state", "proxy"].contains(event.mode)
    note =
      recordsOperation && details?.operation == nil
      ? "This record has no operation details. Earlier versions did not save them." : nil
  }

  private static func credentials(_ uses: [CredentialUse]) -> [Field] {
    uses.enumerated().map { index, use in
      Field(
        title: "Credential \(index + 1) of \(uses.count)",
        value: [
          sanitizedDisplay(use.name), sanitizedDisplay(use.scope), ActivityText.delivery(use),
        ].joined(separator: "\n"))
    }
  }

  /// Separates the warnings, as the approval prompt does.
  private static func request(_ operation: String) -> [Field] {
    let lines = operation.components(separatedBy: "\n")
    let warnings = lines.filter { $0.hasPrefix(approvalWarningPrefix) }
      .map { String($0.dropFirst(approvalWarningPrefix.count)) }
    let rest = lines.filter { !$0.hasPrefix(approvalWarningPrefix) }
    var fields: [Field] = []
    if !warnings.isEmpty {
      fields.append(
        Field(
          title: warnings.count == 1 ? "Warning" : "Warnings",
          value: warnings.joined(separator: "\n")))
    }
    fields.append(
      Field(title: "Request details", value: rest.joined(separator: "\n"), monospaced: true))
    return fields
  }

  private static func caller(_ client: ClientIdentity) -> [Field] {
    [
      Field(title: "Verified caller", value: ActivityText.verifiedCaller(client)),
      ActivityText.reportedName(client).map {
        Field(title: "Name the caller gave (not verified)", value: $0)
      },
    ].compactMap { $0 }
  }

  // The interface is in English, so dates do not follow the system language.
  private static func formatter(_ format: String) -> DateFormatter {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.dateFormat = format
    return formatter
  }
  private static let clock = formatter("HH:mm")
  private static let day = formatter("MMM d")
  private static let full = formatter("MMM d, yyyy 'at' HH:mm:ss")
}

final class ActivityRowView: NSTableCellView {
  init(item: ActivityItem) {
    super.init(frame: .zero)
    func line(_ text: String, size: CGFloat, color: NSColor = .labelColor) -> NSTextField {
      let label = NSTextField(labelWithString: text)
      label.font = .systemFont(ofSize: size, weight: color == .labelColor ? .medium : .regular)
      label.textColor = color
      label.lineBreakMode = .byTruncatingTail
      return label
    }
    let title = line(item.title, size: 13)
    let subtitle = line(item.subtitle, size: 11, color: .secondaryLabelColor)
    let trailing = line(item.trailing, size: 11, color: .secondaryLabelColor)
    let trailingDetail = line(item.trailingDetail, size: 11, color: .secondaryLabelColor)
    textField = title
    for label in [title, subtitle] {
      label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
      label.setContentHuggingPriority(.defaultLow, for: .horizontal)
    }
    let icon = UI.symbol(item.symbol, size: 15, color: .secondaryLabelColor)
    imageView = icon
    for label in [trailing, trailingDetail] {
      label.setContentCompressionResistancePriority(.required, for: .horizontal)
      label.setContentHuggingPriority(.required, for: .horizontal)
    }
    for view in [icon, title, subtitle, trailing, trailingDetail] {
      view.translatesAutoresizingMaskIntoConstraints = false
      addSubview(view)
    }
    NSLayoutConstraint.activate([
      icon.widthAnchor.constraint(equalToConstant: 20),
      icon.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 28),
      icon.centerYAnchor.constraint(equalTo: centerYAnchor),
      title.bottomAnchor.constraint(equalTo: centerYAnchor),
      subtitle.topAnchor.constraint(equalTo: centerYAnchor, constant: 2),
    ])
    for (label, status) in [(title, trailing), (subtitle, trailingDetail)] {
      NSLayoutConstraint.activate([
        label.leadingAnchor.constraint(equalTo: icon.trailingAnchor, constant: 11),
        status.leadingAnchor.constraint(equalTo: label.trailingAnchor, constant: 11),
        status.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -14),
        status.firstBaselineAnchor.constraint(equalTo: label.firstBaselineAnchor),
      ])
    }
    setAccessibilityLabel(
      [item.title, item.subtitle, item.trailing, item.trailingDetail]
        .filter { !$0.isEmpty }.joined(separator: ", "))
  }

  required init?(coder: NSCoder) { nil }
}

final class ActivityDetailView: NSView {
  init(item: ActivityItem, action: NSButton?) {
    super.init(frame: .zero)
    let heading = UI.label(item.heading, size: 22, weight: .semibold)
    heading.lineBreakMode = .byCharWrapping
    let sections: [NSView] = item.fields.map { field in
      let title = UI.label(
        field.title, size: 12, weight: .semibold, color: .secondaryLabelColor)
      let value = UI.label(field.value)
      value.lineBreakMode = field.monospaced ? .byCharWrapping : .byWordWrapping
      value.isSelectable = true
      if field.monospaced { value.font = .monospacedSystemFont(ofSize: 12, weight: .regular) }
      value.setAccessibilityTitleUIElement(title)
      return UI.verticalStack([title, value], spacing: 4)
    }
    var note: [NSView] = []
    if let text = item.note {
      note.append(UI.label(text, size: 12, color: .secondaryLabelColor))
    }
    var views: [NSView] = [heading]
    if let action {
      // The action and its effect stay visible above details of any length.
      views += note
      views.append(action)
      views += sections
    } else {
      views += sections
      views += note
    }
    let content = UI.verticalStack(views, spacing: 14)
    if action == nil { content.setCustomSpacing(18, after: heading) }

    let document = FlippedView()
    let scroll = KeyboardScrollView()
    scroll.drawsBackground = false
    scroll.hasVerticalScroller = true
    scroll.autohidesScrollers = true
    scroll.documentView = document
    scroll.setAccessibilityLabel("Details")
    for (view, parent) in [(content as NSView, document as NSView), (document, scroll.contentView)]
    {
      view.translatesAutoresizingMaskIntoConstraints = false
      if view.superview == nil { parent.addSubview(view) }
    }
    scroll.translatesAutoresizingMaskIntoConstraints = false
    addSubview(scroll)
    NSLayoutConstraint.activate([
      scroll.leadingAnchor.constraint(equalTo: leadingAnchor),
      scroll.trailingAnchor.constraint(equalTo: trailingAnchor),
      scroll.topAnchor.constraint(equalTo: topAnchor),
      scroll.bottomAnchor.constraint(equalTo: bottomAnchor),
      document.leadingAnchor.constraint(equalTo: scroll.contentView.leadingAnchor),
      document.topAnchor.constraint(equalTo: scroll.contentView.topAnchor),
      document.widthAnchor.constraint(equalTo: scroll.contentView.widthAnchor),
      content.leadingAnchor.constraint(equalTo: document.leadingAnchor, constant: 26),
      content.trailingAnchor.constraint(equalTo: document.trailingAnchor, constant: -26),
      content.topAnchor.constraint(equalTo: document.topAnchor, constant: 18),
      content.bottomAnchor.constraint(equalTo: document.bottomAnchor, constant: -22),
    ])
    for view in content.arrangedSubviews where view !== action {
      view.widthAnchor.constraint(equalTo: content.widthAnchor).isActive = true
    }
  }

  required init?(coder: NSCoder) { nil }
}

private final class FlippedView: NSView {
  override var isFlipped: Bool { true }
}
