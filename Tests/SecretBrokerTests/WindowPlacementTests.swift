import AppKit
import XCTest

@testable import SecretBrokerApp

final class WindowPlacementTests: XCTestCase {
  func testApprovalCentersInVisibleAreaWithNegativeDisplayOrigin() {
    let visible = NSRect(x: -1600, y: 80, width: 1600, height: 900)
    XCTAssertEqual(
      WindowPlacement.centeredOrigin(
        size: NSSize(width: 600, height: 548), around: visible, within: visible),
      NSPoint(x: -1100, y: 256))
  }

  func testChildWindowStaysVisibleNearScreenEdge() {
    let visible = NSRect(x: -1600, y: 80, width: 1600, height: 900)
    let parent = NSRect(x: -100, y: 80, width: 735, height: 430)
    XCTAssertEqual(
      WindowPlacement.centeredOrigin(
        size: NSSize(width: 620, height: 464), around: parent, within: visible),
      NSPoint(x: -620, y: 80))
  }

  func testMenuBarPopoverRejectsCameraHousingAndOffscreenAnchor() {
    let display = NSRect(x: 0, y: 0, width: 1728, height: 1117)
    let left = NSRect(x: 0, y: 1085, width: 771, height: 32)
    let right = NSRect(x: 956, y: 1085, width: 772, height: 32)
    XCTAssertFalse(
      WindowPlacement.canAnchorMenuBarPopover(
        to: NSRect(x: 833, y: 1085, width: 28, height: 31), on: display,
        topLeft: left, topRight: right))
    XCTAssertTrue(
      WindowPlacement.canAnchorMenuBarPopover(
        to: NSRect(x: 1000, y: 1085, width: 28, height: 31), on: display,
        topLeft: left, topRight: right))
    XCTAssertFalse(
      WindowPlacement.canAnchorMenuBarPopover(
        to: NSRect(x: 0, y: -33, width: 28, height: 31), on: display,
        topLeft: nil, topRight: nil))
    XCTAssertTrue(
      WindowPlacement.canAnchorMenuBarPopover(
        to: NSRect(x: 833, y: 1085, width: 28, height: 31), on: display,
        topLeft: nil, topRight: nil))
  }
}
