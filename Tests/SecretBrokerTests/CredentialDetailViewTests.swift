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

  func testValueActionsShareTheMaskedValueRow() async throws {
    try await MainActor.run {
      let (window, scroll, _) = try makeDetail(scopes: ["api.fleet.example.test"])
      let document = try XCTUnwrap(scroll.documentView)
      let views = descendants(of: document)
      let value = try XCTUnwrap(
        views.compactMap { $0 as? NSTextField }.first { $0.stringValue == "••••2026" })
      let valueFrame = value.convert(value.bounds, to: window.contentView)
      for name in ["Reveal", "Copy"] {
        let button = try XCTUnwrap(
          views.compactMap { $0 as? NSButton }.first { $0.title == name })
        let frame = button.convert(button.bounds, to: window.contentView)
        XCTAssertEqual(frame.midY, valueFrame.midY, accuracy: 1)
        XCTAssertGreaterThan(frame.minX, valueFrame.maxX)
      }
    }
  }

  func testSelectionCanPrecedeCellAttachment() async {
    await MainActor.run {
      let row = CredentialSelectionRowView()
      row.isSelected = true
      let cell = CredentialRowView(credential: makeCredential(scopes: ["api.fleet.example.test"]))
      row.addSubview(cell)
      XCTAssertEqual(cell.textField?.font, .systemFont(ofSize: 13, weight: .semibold))
      row.isSelected = false
      XCTAssertEqual(cell.textField?.font, .systemFont(ofSize: 13, weight: .medium))
    }
  }

  @MainActor
  private func makeDetail(scopes: [String]) throws -> (NSWindow, NSScrollView, NSButton) {
    _ = NSApplication.shared
    let window = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 465, height: 297), styleMask: .titled,
      backing: .buffered, defer: false)
    let reveal = NSButton(title: "Reveal", target: nil, action: nil)
    let copy = NSButton(title: "Copy", target: nil, action: nil)
    let delete = NSButton(title: "Delete Credential…", target: nil, action: nil)
    for button in [reveal, copy, delete] { button.bezelStyle = .rounded }
    delete.isBordered = false
    let view = CredentialDetailView(
      credential: makeCredential(scopes: scopes), valueActions: [reveal, copy],
      sourceActions: [], delete: delete)
    window.contentView = view
    view.layoutSubtreeIfNeeded()
    return (window, try XCTUnwrap(view.subviews.compactMap { $0 as? NSScrollView }.first), delete)
  }

  private func makeCredential(scopes: [String]) -> CredentialMeta {
    CredentialMeta(
      from: CredentialSet(
        id: "fixture", name: "Fleet Status API", type: .token, scopes: scopes,
        source: "manual", sensitive: true, createdAt: Date(), tokenValue: "fictional-2026"))
  }

  @MainActor
  private func descendants(of view: NSView) -> [NSView] {
    [view] + view.subviews.flatMap(descendants)
  }
}
