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

  /// Touch ID / password prompt. `SECRETBROKER_DEV_APPROVE=1` short-circuits for dev.
  @discardableResult
  static func authenticate(reason: String, completion: @escaping (Bool) -> Void) -> LAContext? {
    if Contract.devApprove {
      completion(true)
      return nil
    }
    let ctx = LAContext()
    var err: NSError?
    guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else {
      info(
        "Touch ID or password authentication is unavailable: \(err?.localizedDescription ?? "unknown error")"
      )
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

  static func showValue(_ value: String, name: String) {
    NSApp.activate(ignoringOtherApps: true)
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
    if alert.runModal() == .alertFirstButtonReturn { copyToPasteboard(value) }
  }

  static func info(_ message: String) {
    NSApp.activate(ignoringOtherApps: true)
    let alert = NSAlert()
    alert.messageText = "SecretBroker"
    alert.informativeText = message
    alert.addButton(withTitle: "OK")
    alert.runModal()
  }

  static func confirm(_ message: String, informative: String, destructive: String) -> Bool {
    NSApp.activate(ignoringOtherApps: true)
    let alert = NSAlert()
    alert.messageText = message
    alert.informativeText = informative
    alert.alertStyle = .warning
    alert.addButton(withTitle: "Cancel")
    alert.addButton(withTitle: destructive).hasDestructiveAction = true
    return alert.runModal() == .alertSecondButtonReturn
  }
}
