import AppKit
import LocalAuthentication
import SecretBrokerCore

/// Keeps the review and authentication associated with a single live daemon request.
final class ApprovalController {
  struct ProvisioningApprovalDescriptor {
    let title: String
    let approveTitle: String
    let authenticationReason: String
    let fallbackSummary: String
    let executesCode: Bool
  }

  private final class Presentation {
    let request: ApprovalRequest
    let deadline: Date
    let dismiss: () -> Void
    var timer: Timer?
    var authentication: LAContext?

    init(request: ApprovalRequest, deadline: Date, dismiss: @escaping () -> Void) {
      self.request = request
      self.deadline = deadline
      self.dismiss = dismiss
    }
  }

  private let client: ApproverClient
  private let onRequestEnded: (String) -> Void
  private var queue: [(request: ApprovalRequest, deadline: Date)] = []
  private var active: Presentation?

  init(client: ApproverClient, onRequestEnded: @escaping (String) -> Void) {
    self.client = client
    self.onRequestEnded = onRequestEnded
  }

  func enqueue(_ request: ApprovalRequest, deadline: Date) {
    queue.append((request, deadline))
    presentNext()
  }

  func cancel(_ cancellation: ApprovalCancelled) {
    queue.removeAll { $0.request.id == cancellation.id }
    guard active?.request.id == cancellation.id else { return }
    finish(notice: cancellation.reason == "timeout" ? "Approval expired" : "Approval cancelled")
  }

  func disconnect() {
    queue.removeAll()
    if active != nil { finish(notice: "Approval connection ended") }
  }

  private func presentNext() {
    guard active == nil else { return }
    while !queue.isEmpty {
      let (request, deadline) = queue.removeFirst()
      guard client.isPending(request.id) else { continue }
      let scope = sanitizedDisplay(request.scope)
      if ["task-start", "task-push"].contains(request.kind), request.task != nil {
        let panel = TaskApprovalPanel(request: request, credential: request.credentialName)
        present(request, deadline: deadline, dismiss: panel.dismiss)
        panel.onChoice = { [weak self] choice in self?.choose(choice, request: request) }
        panel.show()
        return
      }
      let panel: ApprovalPanel
      let reason: String
      if request.kind == "release" {
        panel = ApprovalPanel(
          request: request,
          title: ApprovalPanel.releaseTitle(for: request.mode) ?? "Credential Access Request",
          approveTitle: "Approve…",
          summary: request.summary, executesCode: false)
        reason =
          request.credentials.map { "Approve the use of \($0.count) credentials" }
          ?? "Approve access to \(scope)"
      } else if let descriptor = Self.provisioningDescriptor(for: request) {
        panel = ApprovalPanel(
          request: request, title: descriptor.title, approveTitle: descriptor.approveTitle,
          summary: request.summary ?? descriptor.fallbackSummary,
          executesCode: descriptor.executesCode)
        reason = descriptor.authenticationReason
      } else {
        client.sendDecision(ApprovalDecision(id: request.id, approved: false))
        continue
      }

      present(request, deadline: deadline, dismiss: panel.dismiss)
      panel.show { [weak self] grant in
        self?.choose(grant, requestID: request.id, reason: reason)
      }
      return
    }
  }

  private func present(
    _ request: ApprovalRequest, deadline: Date, dismiss: @escaping () -> Void
  ) {
    let presentation = Presentation(request: request, deadline: deadline, dismiss: dismiss)
    let timer = Timer(fire: deadline, interval: 0, repeats: false) { [weak self] _ in
      guard let self, self.active?.request.id == request.id else { return }
      self.finish(notice: "Approval expired")
    }
    presentation.timer = timer
    active = presentation
    RunLoop.main.add(timer, forMode: .common)
    RunLoop.main.add(timer, forMode: .modalPanel)
  }

  private func choose(_ choice: TaskApprovalPanel.Choice?, request: ApprovalRequest) {
    guard let presentation = active, presentation.request.id == request.id else { return }
    guard client.isPending(request.id) else {
      finish(notice: unavailableMessage(for: presentation))
      return
    }
    guard let choice else {
      resolve(ApprovalDecision(id: request.id, approved: false))
      return
    }
    let target = sanitizedDisplay(request.task?.target ?? request.scope)
    let reason =
      request.kind != "task-start"
      ? "Allow one push to \(target)"
      : request.task?.onlyPushes == false
        ? "Allow a task on \(target)" : "Allow a task to push to \(target)"
    presentation.authentication = UI.authenticate(reason: reason) { [weak self] authorized in
      self?.resolve(
        ApprovalDecision(
          id: request.id, approved: authorized, windowSecs: authorized ? choice.seconds : nil,
          operations: authorized ? choice.operations : nil))
    }
  }

  private func choose(_ grant: ApprovalPanel.Grant?, requestID: String, reason: String) {
    guard let presentation = active, presentation.request.id == requestID else { return }
    guard client.isPending(requestID) else {
      finish(notice: unavailableMessage(for: presentation))
      return
    }
    guard let grant else {
      resolve(ApprovalDecision(id: requestID, approved: false))
      return
    }
    let windowSeconds = presentation.request.defaultWindowSecs
    presentation.authentication = UI.authenticate(reason: reason) { [weak self] authorized in
      self?.resolve(
        ApprovalDecision(
          id: requestID, approved: authorized,
          grantScope: authorized ? grant.rawValue : "once",
          windowSecs: authorized && grant == .window ? windowSeconds : nil))
    }
  }

  private func resolve(_ decision: ApprovalDecision) {
    guard let presentation = active, presentation.request.id == decision.id else { return }
    let sent = client.sendDecision(decision)
    finish(notice: sent ? nil : unavailableMessage(for: presentation))
  }

  private func unavailableMessage(for presentation: Presentation) -> String {
    presentation.deadline <= Date() ? "Approval expired" : "Approval is no longer pending"
  }

  private func finish(notice: String?) {
    let presentation = active
    active = nil
    presentation?.timer?.invalidate()
    presentation?.dismiss()
    presentation?.authentication?.invalidate()
    if let notice { onRequestEnded(notice) }
    presentNext()
  }

  static func provisioningDescriptor(
    for request: ApprovalRequest
  ) -> ProvisioningApprovalDescriptor? {
    let scope = sanitizedDisplay(request.scope)
    // Both provider changes share a kind on the wire; the mode tells them apart.
    let expandsProvider = request.kind == "provider-add" && request.mode == "provider-scope-add"
    switch request.kind {
    case "import":
      return ProvisioningApprovalDescriptor(
        title: "Login Session Import Request", approveTitle: "Import",
        authenticationReason: "Import the \(scope) login session",
        fallbackSummary: "Requests the \(scope) login session.", executesCode: false)
    case "scope-add",
      "provider-add" where expandsProvider:
      return ProvisioningApprovalDescriptor(
        title: "Expand Credential Scope?", approveTitle: "Add Scope",
        authenticationReason: "Allow a credential to be used for \(scope)",
        fallbackSummary: "Requests permission to use a credential for \(scope).",
        executesCode: expandsProvider)
    case "policy-relax":
      return ProvisioningApprovalDescriptor(
        title: "Relax Approval Policy?", approveTitle: "Change Policy",
        authenticationReason: "Relax the approval policy for \(scope)",
        fallbackSummary: "Requests a less strict approval policy for \(scope).",
        executesCode: false)
    case "credential-remove":
      return ProvisioningApprovalDescriptor(
        title: "Delete Credential?", approveTitle: "Delete",
        authenticationReason: "Delete a credential for \(scope)",
        fallbackSummary: "Requests permission to delete a credential for \(scope).",
        executesCode: false)
    case "provider-add":
      return ProvisioningApprovalDescriptor(
        title: "Add Command Provider?", approveTitle: "Add Provider",
        authenticationReason: "Add the command provider for \(scope)",
        fallbackSummary: "Requests permission to register commands for \(scope).",
        executesCode: true)
    case "provider-test":
      return ProvisioningApprovalDescriptor(
        title: "Test Command Provider?", approveTitle: "Run Test",
        authenticationReason: "Test the unsaved command provider",
        fallbackSummary: "Requests permission to test commands for \(scope).",
        executesCode: true)
    case "external-add":
      return ProvisioningApprovalDescriptor(
        title: "Connect External Secret?", approveTitle: "Connect",
        authenticationReason: "Connect the external secret for \(scope)",
        fallbackSummary: "Requests permission to connect an external secret for \(scope).",
        executesCode: true)
    case "external-test":
      return ProvisioningApprovalDescriptor(
        title: "Test External Secret Loader?", approveTitle: "Run Test",
        authenticationReason: "Test the unsaved external secret loader",
        fallbackSummary: "Requests permission to test an external Loader for \(scope).",
        executesCode: true)
    case "external-refresh":
      return ProvisioningApprovalDescriptor(
        title: "Refresh External Secret?", approveTitle: "Refresh",
        authenticationReason: "Refresh the external secret for \(scope)",
        fallbackSummary: "Requests permission to refresh the external secret for \(scope).",
        executesCode: true)
    case "external-update":
      return ProvisioningApprovalDescriptor(
        title: "Update External Secret?", approveTitle: "Update",
        authenticationReason: "Update the external secret for \(scope)",
        fallbackSummary: "Requests permission to update the external secret for \(scope).",
        executesCode: true)
    case "external-loader-add":
      return ProvisioningApprovalDescriptor(
        title: "Add Reusable Loader?", approveTitle: "Add Loader",
        authenticationReason: "Add the reusable external Loader",
        fallbackSummary: "Requests permission to add a reusable External Loader.",
        executesCode: true)
    case "external-loader-update":
      return ProvisioningApprovalDescriptor(
        title: "Update Reusable Loader?", approveTitle: "Update Loader",
        authenticationReason: "Update the reusable external Loader",
        fallbackSummary: "Requests permission to update a reusable External Loader.",
        executesCode: true)
    default:
      return nil
    }
  }
}
