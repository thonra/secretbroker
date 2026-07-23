import KeyBrokerTestSupport
import XCTest

final class KeyBrokerTests: XCTestCase {
  func testCoreBehavior() {
    let failures = runCoreChecks()
    XCTAssertTrue(failures.isEmpty, failures.joined(separator: "\n"))
  }
}
