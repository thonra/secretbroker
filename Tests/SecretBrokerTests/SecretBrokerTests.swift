import SecretBrokerTestSupport
import XCTest

final class SecretBrokerTests: XCTestCase {
  func testCoreBehavior() {
    let failures = runCoreChecks()
    XCTAssertTrue(failures.isEmpty, failures.joined(separator: "\n"))
  }
}
