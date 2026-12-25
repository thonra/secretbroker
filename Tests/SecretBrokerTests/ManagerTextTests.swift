import SecretBrokerCore
import XCTest

@testable import SecretBrokerApp

final class ManagerTextTests: XCTestCase {
  func testPoliciesReadWithoutInternalNames() {
    func texts(_ mode: PolicyMode, _ window: Int? = nil) -> [String] {
      let policy = Policy(scope: "a.test", clientLabel: "*", mode: mode, window: window)
      return [policy.frequencyTitle, policy.periodTitle]
    }
    XCTAssertEqual(texts(.window, 900), ["Once per period", "15 minutes"])
    XCTAssertEqual(texts(.eachTime), ["Every time", "—"])
    XCTAssertEqual(texts(.session), ["Once per session", "—"])
    XCTAssertEqual(texts(.auto), ["Without asking", "—"])
  }

  func testLoaderStatusSeparatesErrorsFromAnUnavailableService() {
    typealias Loaders = ExternalLoaderManagerWindowController
    XCTAssertEqual(Loaders.statusText(for: nil), "SecretBroker is not available")
    let refused = RPCResponse.failure(
      SBError(.policyForbidden, "caller is not trusted"), requestID: "-")
    XCTAssertEqual(
      Loaders.statusText(for: refused), "Could not load Loaders: caller is not trusted")
    var loaded = RPCResponse(ok: true, requestID: "-")
    loaded.externalLoaders = []
    XCTAssertEqual(Loaders.statusText(for: loaded), "0 Loader(s)")
  }
}
