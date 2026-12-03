import AppKit
import XCTest

@testable import SecretBrokerApp

final class AddFormTests: XCTestCase {
  @MainActor
  func testExpandedFieldsMatchSecureFieldAndKeepTheirDraft() async throws {
    let secret = "  " + String(repeating: "synthetic", count: 60) + "  "
    let draft = try await useSheet { sheet in
      let initial = inputs(in: sheet)
      XCTAssertEqual(Set(initial.keys), ["Name", "Value", "Scope"])
      XCTAssertTrue(initial["Value"] is NSSecureTextField)

      let advanced = try XCTUnwrap(button("Advanced", in: sheet))
      advanced.performClick(nil)
      sheet.contentView?.layoutSubtreeIfNeeded()
      let expanded = inputs(in: sheet)
      XCTAssertEqual(
        Set(expanded.keys), ["Name", "Value", "Scope", "Environment variables", "Proxy header"])
      XCTAssertEqual(Set(expanded.values.map(\.frame.height)).count, 1)
      for field in expanded.values {
        let rect = try XCTUnwrap(field.cell).titleRect(forBounds: field.bounds)
        XCTAssertGreaterThan(field.bounds.height, rect.height)
        XCTAssertEqual(rect.midY, field.bounds.midY, accuracy: 0.5)
      }

      expanded["Name"]?.stringValue = "  fixture  "
      expanded["Value"]?.stringValue = secret
      expanded["Scope"]?.stringValue = "api.example.test, lab.example.test assets.example.test"
      expanded["Environment variables"]?.stringValue = "DEMO_TOKEN, DEMO_KEY EXTRA"
      expanded["Proxy header"]?.stringValue = "  X-API-Key  "
      advanced.performClick(nil)
      XCTAssertEqual(Set(inputs(in: sheet).keys), ["Name", "Value", "Scope"])
      advanced.performClick(nil)
      XCTAssertEqual(inputs(in: sheet)["Proxy header"]?.stringValue, "  X-API-Key  ")
      advanced.performClick(nil)
      try XCTUnwrap(button("Add", in: sheet)).performClick(nil)
    }
    let submitted = try XCTUnwrap(draft)
    XCTAssertEqual(submitted.name, "fixture")
    XCTAssertEqual(submitted.value, secret)
    XCTAssertEqual(
      submitted.scopes, ["api.example.test", "lab.example.test", "assets.example.test"])
    XCTAssertEqual(submitted.envNames, ["DEMO_TOKEN", "DEMO_KEY", "EXTRA"])
    XCTAssertEqual(submitted.header, "X-API-Key")
  }

  @MainActor
  func testCancelDiscardsAnUnsubmittedValue() async throws {
    let draft = try await useSheet { sheet in
      inputs(in: sheet)["Value"]?.stringValue = "unsaved synthetic value"
      try XCTUnwrap(button("Cancel", in: sheet)).performClick(nil)
    }
    XCTAssertNil(draft)
  }

  @MainActor
  func testFocusingAFieldInAFormWindowScrollsItFullyIntoView() async {
    _ = NSApplication.shared
    let size = NSSize(width: 380, height: 140)
    let window = UI.formWindow(title: "Fixture", width: size.width)
    let scroll = NSScrollView(frame: NSRect(origin: .zero, size: size))
    let document = NSView(frame: NSRect(x: 0, y: 0, width: 380, height: 300))
    let field = NSTextField(frame: NSRect(x: 10, y: 8, width: 300, height: 24))
    document.addSubview(field)
    scroll.documentView = document
    window.contentView = scroll
    window.setContentSize(size)
    scroll.contentView.scroll(to: NSPoint(x: 0, y: 160))
    XCTAssertFalse(field.visibleRect.contains(field.bounds))

    XCTAssertTrue(window.makeFirstResponder(field))

    XCTAssertTrue(field.visibleRect.contains(field.bounds))
  }

  @MainActor
  private func useSheet(_ interact: (NSWindow) throws -> Void) async throws -> AddForm.Draft? {
    _ = NSApplication.shared
    let parent = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 720, height: 520),
      styleMask: [.titled], backing: .buffered, defer: false)
    parent.isReleasedWhenClosed = false
    parent.orderFront(nil)
    defer { parent.orderOut(nil) }

    let task = Task { await AddForm.run(on: parent) }
    for _ in 0..<100 where parent.attachedSheet == nil {
      try await Task.sleep(for: .milliseconds(10))
    }
    let sheet = try XCTUnwrap(parent.attachedSheet)
    defer {
      if sheet.sheetParent != nil { parent.endSheet(sheet, returnCode: .cancel) }
    }
    sheet.contentView?.layoutSubtreeIfNeeded()
    try interact(sheet)
    if sheet.sheetParent != nil {
      XCTFail("Form action did not close the sheet")
      parent.endSheet(sheet, returnCode: .cancel)
    }
    return await task.value
  }

  @MainActor
  private func inputs(in window: NSWindow) -> [String: NSTextField] {
    let fields = descendants(window.contentView).compactMap { view -> (String, NSTextField)? in
      guard let field = view as? NSTextField, field.isEditable, !field.isHiddenOrHasHiddenAncestor,
        let label = field.accessibilityTitleUIElement() as? NSTextField
      else { return nil }
      return (label.stringValue, field)
    }
    return Dictionary(uniqueKeysWithValues: fields)
  }

  @MainActor
  private func button(_ title: String, in window: NSWindow) -> NSButton? {
    descendants(window.contentView).compactMap { $0 as? NSButton }.first { $0.title == title }
  }

  @MainActor
  private func descendants(_ view: NSView?) -> [NSView] {
    guard let view else { return [] }
    return [view] + view.subviews.flatMap { descendants($0) }
  }
}
