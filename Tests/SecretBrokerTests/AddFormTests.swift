import AppKit
import SecretBrokerCore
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
  func testMissingFieldsKeepTheSheetOpenWithTheDraft() async throws {
    let draft = try await useSheet { sheet in
      let fields = inputs(in: sheet)
      fields["Value"]?.stringValue = "synthetic value"
      try XCTUnwrap(button("Add", in: sheet)).performClick(nil)
      XCTAssertNotNil(sheet.sheetParent)
      XCTAssertEqual(message(in: sheet), "Enter a name.")
      XCTAssertEqual(fields["Value"]?.stringValue, "synthetic value")

      fields["Name"]?.stringValue = "fixture"
      fields["Value"]?.stringValue = ""
      try XCTUnwrap(button("Add", in: sheet)).performClick(nil)
      XCTAssertNotNil(sheet.sheetParent)
      XCTAssertEqual(message(in: sheet), "Enter a value.")

      fields["Value"]?.stringValue = "synthetic value"
      try XCTUnwrap(button("Add", in: sheet)).performClick(nil)
    }
    XCTAssertEqual(draft?.name, "fixture")
  }

  @MainActor
  func testFailedSaveKeepsTheDraftForAnotherAttempt() async throws {
    var attempts: [String] = []
    let save: @MainActor (AddForm.Draft) async -> String? = { draft in
      attempts.append(draft.value)
      return attempts.count == 1 ? "The disk is full." : nil
    }
    let draft = try await useSheet(save: save) { sheet in
      let fields = inputs(in: sheet)
      fields["Name"]?.stringValue = "fixture"
      fields["Value"]?.stringValue = "synthetic value"
      let add = try XCTUnwrap(button("Add", in: sheet))
      add.performClick(nil)
      XCTAssertFalse(add.isEnabled)
      try await settle { add.isEnabled }
      XCTAssertNotNil(sheet.sheetParent)
      XCTAssertEqual(message(in: sheet), "The disk is full.")
      XCTAssertEqual(fields["Value"]?.stringValue, "synthetic value")
      add.performClick(nil)
    }
    XCTAssertNotNil(draft)
    XCTAssertEqual(attempts, ["synthetic value", "synthetic value"])
  }

  @MainActor
  func testEditingShowsSettingsButNeverTheStoredValue() async throws {
    let stored = CredentialMeta(
      from: CredentialSet(
        id: "fixture", name: "before", type: .token, scopes: ["api.example.test"],
        source: "manual", sensitive: true, createdAt: Date(), tokenValue: "fictional-2026",
        injectEnv: ["DEMO_TOKEN"]))
    let draft = try await useSheet(editing: stored) { sheet in
      let fields = inputs(in: sheet)
      XCTAssertEqual(
        Set(fields.keys), ["Name", "New value", "Environment variables", "Proxy header"])
      XCTAssertEqual(fields["Name"]?.stringValue, "before")
      XCTAssertEqual(fields["Environment variables"]?.stringValue, "DEMO_TOKEN")
      XCTAssertEqual(fields["New value"]?.stringValue, "")
      XCTAssertTrue(fields["New value"] is NSSecureTextField)
      for view in descendants(sheet.contentView) {
        guard let text = view as? NSTextField else { continue }
        XCTAssertFalse((text.stringValue + (text.placeholderString ?? "")).contains("2026"))
      }
      fields["Name"]?.stringValue = "after"
      try XCTUnwrap(button("Save", in: sheet)).performClick(nil)
    }
    XCTAssertEqual(draft?.name, "after")
    XCTAssertEqual(draft?.value, "")
    XCTAssertEqual(draft?.envNames, ["DEMO_TOKEN"])
  }

  @MainActor
  func testRejectedRenameIsShownAndKeepsTheDraft() async throws {
    let stored = CredentialMeta(
      from: CredentialSet(
        id: "fixture", name: "before", type: .token, scopes: [], source: "manual",
        sensitive: true, createdAt: Date(), tokenValue: "fictional-2026"))
    let problem = "Not saved: a credential named 'taken' already exists; choose another name"
    let save: @MainActor (AddForm.Draft) async -> String? = { $0.name == "taken" ? problem : nil }
    let draft = try await useSheet(editing: stored, save: save) { sheet in
      let fields = inputs(in: sheet)
      let entered = [
        "Name": "taken", "New value": "synthetic value", "Environment variables": "DEMO_TOKEN",
        "Proxy header": "X-API-Key",
      ]
      for (label, text) in entered { fields[label]?.stringValue = text }
      let save = try XCTUnwrap(button("Save", in: sheet))
      save.performClick(nil)
      try await settle { save.isEnabled }
      XCTAssertNotNil(sheet.sheetParent)
      XCTAssertEqual(message(in: sheet), problem)
      XCTAssertEqual(fields.mapValues(\.stringValue), entered)
      fields["Name"]?.stringValue = "free"
      save.performClick(nil)
    }
    XCTAssertEqual(draft?.name, "free")
    XCTAssertEqual(draft?.value, "synthetic value")
  }

  @MainActor
  func testAnUntouchedNameIsSavedExactlyAsStored() async throws {
    let stored = CredentialMeta(
      from: CredentialSet(
        id: "fixture", name: " legacy ", type: .token, scopes: [], source: "manual",
        sensitive: true, createdAt: Date(), tokenValue: "fictional-2026"))
    let draft = try await useSheet(editing: stored) { sheet in
      inputs(in: sheet)["New value"]?.stringValue = "synthetic value"
      try XCTUnwrap(button("Save", in: sheet)).performClick(nil)
    }
    XCTAssertEqual(draft?.name, " legacy ")
  }

  @MainActor
  func testNewValuesLoseTrailingLineBreaksAndMustBeOneLine() async throws {
    let stored = CredentialMeta(
      from: CredentialSet(
        id: "fixture", name: "before", type: .token, scopes: [], source: "manual",
        sensitive: true, createdAt: Date(), tokenValue: "fictional-2026"))
    for (editing, label, action) in [(nil, "Value", "Add"), (stored, "New value", "Save")] {
      var saved: [String] = []
      let save: @MainActor (AddForm.Draft) async -> String? = { draft in
        saved.append(draft.value)
        return nil
      }
      let draft = try await useSheet(editing: editing, save: save) { sheet in
        let fields = inputs(in: sheet)
        fields["Name"]?.stringValue = "fixture"
        let submit = try XCTUnwrap(button(action, in: sheet))
        for entered in ["first\nsecond", "first\r\nsecond\n", "\nfirst", "first\u{2028}second"] {
          fields[label]?.stringValue = entered
          submit.performClick(nil)
          XCTAssertEqual(
            message(in: sheet), "The value contains a line break. Enter it as a single line.")
          XCTAssertEqual(fields[label]?.stringValue, entered)
          try await settle { submit.isEnabled }
        }
        // A blank field keeps the current value, but a pasted line break is not blank.
        fields[label]?.stringValue = "\n"
        submit.performClick(nil)
        XCTAssertEqual(message(in: sheet), "Enter a value.")
        try await settle { submit.isEnabled }
        XCTAssertEqual(saved, [])
        guard sheet.sheetParent != nil else { return }
        fields[label]?.stringValue = " synthetic value \r\n\n"
        submit.performClick(nil)
      }
      XCTAssertEqual(draft?.value, " synthetic value ")
      XCTAssertEqual(saved, [" synthetic value "])
    }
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
  private func useSheet(
    editing: CredentialMeta? = nil,
    save: @escaping @MainActor (AddForm.Draft) async -> String? = { _ in nil },
    _ interact: (NSWindow) async throws -> Void
  ) async throws -> AddForm.Draft? {
    _ = NSApplication.shared
    let parent = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 720, height: 520),
      styleMask: [.titled], backing: .buffered, defer: false)
    parent.isReleasedWhenClosed = false
    parent.orderFront(nil)
    defer { parent.orderOut(nil) }

    let task = Task { await AddForm.run(on: parent, editing: editing, save: save) }
    for _ in 0..<100 where parent.attachedSheet == nil {
      try await Task.sleep(for: .milliseconds(10))
    }
    let sheet = try XCTUnwrap(parent.attachedSheet)
    defer {
      if sheet.sheetParent != nil { parent.endSheet(sheet, returnCode: .cancel) }
    }
    sheet.contentView?.layoutSubtreeIfNeeded()
    try await interact(sheet)
    try await settle { sheet.sheetParent == nil }
    if sheet.sheetParent != nil {
      XCTFail("Form action did not close the sheet")
      parent.endSheet(sheet, returnCode: .cancel)
    }
    return await task.value
  }

  @MainActor
  private func settle(_ condition: () -> Bool) async throws {
    for _ in 0..<100 where !condition() { try await Task.sleep(for: .milliseconds(10)) }
  }

  @MainActor
  private func message(in window: NSWindow) -> String? {
    descendants(window.contentView).compactMap { $0 as? NSTextField }.first {
      $0.accessibilityIdentifier() == "form-problem" && !$0.isHiddenOrHasHiddenAncestor
    }?.stringValue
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
