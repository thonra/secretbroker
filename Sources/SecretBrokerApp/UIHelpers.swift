import AppKit
import LocalAuthentication
import SecretBrokerCore

/// Shared UI helpers used by both the approval panel and the manager window.
enum UI {
  static func verticalStack(_ views: [NSView], spacing: CGFloat) -> NSStackView {
    let stack = NSStackView(views: views)
    stack.orientation = .vertical
    stack.alignment = .leading
    stack.spacing = spacing
    return stack
  }

  static func label(
    _ text: String, size: CGFloat = 13, weight: NSFont.Weight = .regular,
    color: NSColor = .labelColor
  ) -> NSTextField {
    let label = NSTextField(wrappingLabelWithString: text)
    label.font = .systemFont(ofSize: size, weight: weight)
    label.textColor = color
    return label
  }

  static func symbol(_ name: String, size: CGFloat, color: NSColor) -> NSImageView {
    let view = NSImageView()
    view.image = NSImage(systemSymbolName: name, accessibilityDescription: nil)?
      .withSymbolConfiguration(.init(pointSize: size, weight: .medium))
    view.contentTintColor = color
    view.setAccessibilityElement(false)
    return view
  }

  static func surface() -> NSBox {
    let box = NSBox()
    box.boxType = .custom
    box.borderWidth = 0
    box.cornerRadius = 7
    box.fillColor = NSColor(name: nil) { appearance in
      var color = NSColor.labelColor
      appearance.performAsCurrentDrawingAppearance {
        color = NSColor.labelColor.usingColorSpace(.sRGB) ?? .labelColor
      }
      return color.withAlphaComponent(0.055)
    }
    box.contentViewMargins = .zero
    return box
  }

  /// Touch ID / password prompt. `SECRETBROKER_DEV_APPROVE=1` short-circuits for dev.
  @discardableResult
  static func authenticate(
    reason: String, on window: NSWindow? = nil, completion: @escaping (Bool) -> Void
  ) -> LAContext? {
    if Contract.devApprove {
      completion(true)
      return nil
    }
    let ctx = LAContext()
    var err: NSError?
    guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else {
      let message =
        "Touch ID or password authentication is unavailable: \(err?.localizedDescription ?? "unknown error")"
      if let window { notify(message, on: window) } else { info(message) }
      completion(false)
      return nil
    }
    ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, _ in
      _ = ctx  // keep the context alive until the callback fires
      DispatchQueue.main.async { completion(ok) }
    }
    return ctx
  }

  /// Copy to the clipboard and auto-clear after 30s (unless something else was copied).
  static func copyToPasteboard(_ value: String) {
    let pb = NSPasteboard.general
    pb.clearContents()
    pb.setString(value, forType: .string)
    let stamp = pb.changeCount
    DispatchQueue.main.asyncAfter(deadline: .now() + 30) {
      if pb.changeCount == stamp { pb.clearContents() }
    }
  }

  @MainActor
  static func showValue(_ value: String, name: String, on window: NSWindow) async {
    let alert = NSAlert()
    alert.icon = NSImage(systemSymbolName: "eye.fill", accessibilityDescription: nil)
    alert.messageText = "Credential Value — \(name)"
    alert.informativeText =
      "Sensitive information. SecretBroker clears copied values after 30 seconds."
    let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 360, height: 60))
    field.stringValue = value
    field.isEditable = false
    field.isSelectable = true
    field.isBordered = true
    field.cell?.wraps = true
    field.cell?.isScrollable = false
    field.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
    alert.accessoryView = field
    alert.addButton(withTitle: "Copy")
    alert.addButton(withTitle: "Close")
    if await sheet(alert, on: window) == .alertFirstButtonReturn { copyToPasteboard(value) }
  }

  @MainActor
  static func sheet(_ alert: NSAlert, on window: NSWindow) async -> NSApplication.ModalResponse {
    guard window.isVisible, !window.isMiniaturized else { return .cancel }
    return await alert.beginSheetModal(for: window)
  }

  @MainActor
  static func info(_ message: String, on window: NSWindow) async {
    _ = await sheet(infoAlert(message), on: window)
  }

  static func notify(_ message: String, on window: NSWindow) {
    guard window.isVisible, !window.isMiniaturized else { return }
    infoAlert(message).beginSheetModal(for: window)
  }

  static func info(_ message: String) {
    NSApp.activate(ignoringOtherApps: true)
    infoAlert(message).runModal()
  }

  private static func infoAlert(_ message: String) -> NSAlert {
    let alert = NSAlert()
    alert.messageText = "SecretBroker"
    alert.informativeText = message
    alert.addButton(withTitle: "OK")
    return alert
  }

  @MainActor
  static func confirm(
    _ message: String, informative: String, destructive: String, on window: NSWindow
  ) async -> Bool {
    let alert = NSAlert()
    alert.messageText = message
    alert.informativeText = informative
    alert.alertStyle = .warning
    alert.addButton(withTitle: "Cancel")
    alert.addButton(withTitle: destructive).hasDestructiveAction = true
    return await sheet(alert, on: window) == .alertSecondButtonReturn
  }
}

final class KeyboardScrollView: NSScrollView {
  override var acceptsFirstResponder: Bool { true }

  // Keep the scroll area in the key-view loop with the standard keyboard setting.
  override var canBecomeKeyView: Bool { window != nil && !isHiddenOrHasHiddenAncestor }

  override func becomeFirstResponder() -> Bool { true }

  override var focusRingMaskBounds: NSRect { bounds.insetBy(dx: 3, dy: 3) }

  override func drawFocusRingMask() {
    focusRingMaskBounds.fill()
  }
}
