import Foundation
import SecretBrokerCore

enum CLIClient {
  nonisolated(unsafe) private static var printedWarnings: Set<String> = []

  static func send(_ req: RPCRequest, clientLabel: String?) throws -> RPCResponse {
    let response = try BrokerRPCClient.sendResolvingAcquisition(
      req, clientLabel: clientLabel,
      progress: { info in
        let message = info.message ?? info.state.rawValue
        FileHandle.standardError.write(Data("SecretBroker: \(message)…\n".utf8))
      })
    // Commands that also send a release would repeat the same warning.
    for warning in response.warnings ?? [] where printedWarnings.insert(warning).inserted {
      FileHandle.standardError.write(Data("secretbroker: WARNING: \(warning)\n".utf8))
    }
    return response
  }

  /// Collects every page, because a full log does not fit in one response.
  /// Returns the events oldest first.
  static func readAudit(_ request: RPCRequest, json: Bool) throws -> RPCResponse {
    var request = request
    request.limit = 200
    var events: [AuditEvent] = []
    while true {
      var response = try send(request, clientLabel: nil)
      // An older daemon ignores `limit` and answers in one piece.
      guard response.ok, let page = response.auditPage else { return response }
      events += page.events
      guard let next = page.nextCursor else {
        response.auditPage = nil
        response.audit = events.reversed()
        if let coverage = page.coverage, !json || coverage.completeSince != nil {
          response.message = ActivityText.coverage(coverage)
        }
        return response
      }
      request.cursor = next
    }
  }
}
