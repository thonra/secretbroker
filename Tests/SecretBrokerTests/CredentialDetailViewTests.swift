import AppKit
import SecretBrokerCore
import XCTest

@testable import SecretBrokerApp

final class CredentialDetailViewTests: XCTestCase {
  func testShortFieldsFitAtMinimumManagerHeight() async throws {
    try await MainActor.run {
      let (window, scroll, delete) = try makeDetail(
        scopes: ["api.fleet.example.test", "metrics.fleet.example.test"])
      let document = try XCTUnwrap(scroll.documentView)
      let labels = descendants(of: document).compactMap { $0 as? NSTextField }
      for text in ["••••2026", "Sensitive credential"] {
        let label = try XCTUnwrap(labels.first { $0.stringValue == text })
        XCTAssertTrue(
          scroll.documentVisibleRect.contains(label.convert(label.bounds, to: document)))
      }
      XCTAssertGreaterThanOrEqual(
        scroll.convert(scroll.bounds, to: window.contentView).minY,
        delete.convert(delete.bounds, to: window.contentView).maxY)
    }
  }

  func testLongDetailOverflowsAndAcceptsKeyboardFocus() async throws {
    try await MainActor.run {
      let scopes = (1...32).map { "service-\($0).fixture.example.test" }
      let (window, scroll, _) = try makeDetail(scopes: scopes)
      let document = try XCTUnwrap(scroll.documentView)
      XCTAssertGreaterThan(document.bounds.height, scroll.documentVisibleRect.height)
      XCTAssertTrue(scroll.canBecomeKeyView)
      XCTAssertTrue(window.makeFirstResponder(scroll))
      XCTAssertTrue(window.firstResponder === scroll)
    }
  }

  @MainActor
  private func makeDetail(scopes: [String]) throws -> (NSWindow, NSScrollView, NSButton) {
    _ = NSApplication.shared
    let window = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 465, height: 297), styleMask: .titled,
      backing: .buffered, defer: false)
    let credential = CredentialMeta(
      from: CredentialSet(
        id: "fixture", name: "Fleet Status API", type: .token, scopes: scopes,
        source: "manual", sensitive: true, createdAt: Date(), tokenValue: "fictional-2026"))
    let reveal = NSButton(title: "Reveal", target: nil, action: nil)
    let copy = NSButton(title: "Copy", target: nil, action: nil)
    let delete = NSButton(title: "Delete Credential…", target: nil, action: nil)
    for button in [reveal, copy, delete] { button.bezelStyle = .rounded }
    delete.isBordered = false
    let view = CredentialDetailView(
      credential: credential, actions: [reveal, copy], delete: delete)
    window.contentView = view
    view.layoutSubtreeIfNeeded()
    return (window, try XCTUnwrap(view.subviews.compactMap { $0 as? NSScrollView }.first), delete)
  }

  @MainActor
  private func descendants(of view: NSView) -> [NSView] {
    [view] + view.subviews.flatMap(descendants)
  }
}
