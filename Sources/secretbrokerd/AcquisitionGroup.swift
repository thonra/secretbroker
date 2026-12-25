import Foundation
import SecretBrokerCore

/// Loads several credentials for one command after a single approval. Clients
/// see one acquisition. Either every value is delivered, or none is.
///
/// The values and the check of who may use them stay with the two managers.
final class AcquisitionGroups {
  static let idPrefix = "ag_"

  struct Member {
    let use: CredentialUse
    let jobID: String
    /// Set for an External Secret.
    let externalRevision: String?
    /// What to do when loading took too long.
    let timeoutAdvice: String
  }

  struct Group {
    let id: String
    let members: [Member]
    let requestFingerprint: String
    /// Each credential as the user approved it, by ID. Names the one that changed.
    let approvedUses: [String: String]
    /// Values that were already loaded when the user approved, by credential ID.
    /// They must not change while the others load.
    let approvedValues: [String: String]
    let createdAt = Date()
    let deadline: Date
    /// The member that stopped the others.
    var failed: Member?
  }

  enum Consumed {
    case pending(AcquisitionInfo)
    /// Values by credential ID.
    case ready([String: String], group: Group, issuedVia: String)
  }

  private let acquisitions: AcquisitionManager
  private let external: ExternalSecretManager
  /// Status requests arrive outside the broker lock.
  private let lock = NSLock()
  private var groups: [String: Group] = [:]

  init(acquisitions: AcquisitionManager, external: ExternalSecretManager) {
    self.acquisitions = acquisitions
    self.external = external
  }

  func start(
    _ jobs: [(member: Member, deadline: Date)], requestFingerprint: String,
    approvedUses: [String: String], approvedValues: [String: String], client: ClientIdentity
  ) throws -> AcquisitionInfo {
    let now = Date()
    let group = Group(
      id: Self.idPrefix + shortID(), members: jobs.map(\.member),
      requestFingerprint: requestFingerprint, approvedUses: approvedUses,
      approvedValues: approvedValues,
      deadline: jobs.map(\.deadline).max() ?? now)
    lock.withLock {
      groups = groups.filter {
        $0.value.deadline.addingTimeInterval(TimeInterval(Contract.acquisitionTombstoneSecs)) > now
      }
      groups[group.id] = group
    }
    return try status(id: group.id, client: client)
  }

  /// Renews the lease of every member and combines their states.
  func status(id: String, client: ClientIdentity) throws -> AcquisitionInfo {
    let group = try group(id)
    var infos: [AcquisitionInfo] = []
    do {
      for member in group.members {
        infos.append(
          member.externalRevision == nil
            ? try acquisitions.status(id: member.jobID, client: client, keepUntil: group.deadline)
            : try external.status(id: member.jobID, client: client, keepUntil: group.deadline))
      }
    } catch {
      cancelMembers(of: group, client: client, message: "another credential is unavailable")
      throw error
    }
    let failures = infos.indices.filter { infos[$0].state.isTerminal && infos[$0].state != .ready }
    let shown: Int
    if let index = failures.first(where: { infos[$0].state != .cancelled }) ?? failures.first {
      let first = lock.withLock { () -> Member in
        let failed = groups[id]?.failed ?? group.members[index]
        groups[id]?.failed = failed
        return failed
      }
      cancelMembers(
        of: group, client: client,
        message: "another credential for the same command is unavailable")
      shown = group.members.firstIndex { $0.jobID == first.jobID } ?? index
    } else {
      // What needs the user comes first.
      let order: [AcquisitionState] = [.interactive, .awaitingTerminal, .capturing, .ready]
      shown =
        order.lazy.compactMap { state in infos.firstIndex { $0.state == state } }.first ?? 0
    }
    let info = infos[shown]
    return AcquisitionInfo(
      id: id, state: info.state, credentialName: info.credentialName,
      mayRequireInteraction: infos.contains(where: \.mayRequireInteraction),
      createdAt: group.createdAt, deadline: group.deadline, message: info.message)
  }

  /// Hands over every value, once. The caller holds the broker lock, so
  /// credentials cannot change between the values.
  func consume(
    id: String, client: ClientIdentity, requestFingerprint: String,
    uses: [(use: CredentialUse, fingerprint: String)]
  ) throws -> Consumed {
    let info = try status(id: id, client: client)
    let group = try group(id)
    for (use, fingerprint) in uses {
      if let approved = group.approvedUses[use.id], approved != fingerprint {
        throw SBError(.approvalDenied, "it changed after the approval").stoppingCommand(use)
      }
    }
    guard group.requestFingerprint == requestFingerprint else {
      throw SBError(
        .approvalDenied,
        "the request differs from the approved one. The command was not run. Retry it.")
    }
    guard info.state.isTerminal else { return .pending(info) }
    var values: [String: String] = [:]
    var issuedVia = ""
    // The failed member explains itself. The others only report being cancelled.
    for member in group.failed.map({ [$0] }) ?? group.members {
      let id = member.use.id
      do {
        if let revision = member.externalRevision {
          guard
            case .ready(let value, let via) = try external.consume(
              id: member.jobID, client: client, credentialID: id, revision: revision,
              requestFingerprint: requestFingerprint)
          else { throw SBError(.internal, "the credential is not ready") }
          (values[id], issuedVia) = (value, via)
        } else {
          guard
            case .ready(let value, let via) = try acquisitions.consume(
              id: member.jobID, client: client, credentialID: id,
              requestFingerprint: requestFingerprint)
          else { throw SBError(.internal, "the credential is not ready") }
          (values[id], issuedVia) = (value, via)
        }
      } catch {
        throw error.stoppingCommand(member.use, timeoutAdvice: member.timeoutAdvice)
      }
    }
    guard values.count == group.members.count else {
      throw SBError(.internal, "not every credential was loaded")
    }
    lock.withLock { groups[id] = nil }
    return .ready(values, group: group, issuedVia: issuedVia)
  }

  func cancel(id: String, client: ClientIdentity, message: String) throws -> AcquisitionInfo {
    cancelMembers(of: try group(id), client: client, message: message)
    return try status(id: id, client: client)
  }

  private func group(_ id: String) throws -> Group {
    guard let group = lock.withLock({ groups[id] }) else {
      throw SBError(.scopeNotFound, "unknown acquisition")
    }
    return group
  }

  /// Has no effect for another client's group: the managers refuse it.
  private func cancelMembers(of group: Group, client: ClientIdentity, message: String) {
    for member in group.members {
      if member.externalRevision == nil {
        _ = try? acquisitions.cancel(id: member.jobID, client: client, message: message)
      } else {
        _ = try? external.cancel(id: member.jobID, client: client, message: message)
      }
    }
  }
}

extension Error {
  /// Says which credential stopped a command that uses several, and what to do.
  func stoppingCommand(_ use: CredentialUse, timeoutAdvice: String = "Retry.") -> SBError {
    stoppingCommand(
      "“\(sanitizedDisplay(use.name))” (\(sanitizedDisplay(use.scope)))",
      timeoutAdvice: timeoutAdvice)
  }

  func stoppingCommand(_ subject: String, timeoutAdvice: String = "Retry.") -> SBError {
    guard let error = self as? SBError else {
      return SBError(.internal, "\(subject): could not be prepared. The command was not run.")
    }
    let next: String
    switch error.code {
    case .scopeNotFound:
      next =
        " Correct the scope or account, or add the credential in the SecretBroker app, and retry."
    case .credentialExpired:
      next = " Refresh or replace it in the SecretBroker app and retry."
    case .approvalDenied, .policyForbidden:
      next = " Check it in the SecretBroker app and retry."
    case .approvalTimeout:
      next = " " + timeoutAdvice
    default: next = ""
    }
    return SBError(
      error.code, "\(subject): \(error.message). The command was not run.\(next)",
      detail: error.detail)
  }
}
