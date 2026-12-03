import AppKit

enum WindowPlacement {
  static func centeredOrigin(size: NSSize, around anchor: NSRect, within visible: NSRect)
    -> NSPoint
  {
    NSPoint(
      x: max(visible.minX, min(anchor.midX - size.width / 2, visible.maxX - size.width)),
      y: max(visible.minY, min(anchor.midY - size.height / 2, visible.maxY - size.height)))
  }

  static func canAnchorMenuBarPopover(
    to anchor: NSRect, on display: NSRect, topLeft: NSRect?, topRight: NSRect?
  ) -> Bool {
    guard !anchor.isEmpty, display.contains(anchor) else { return false }
    let menuBarAreas = [topLeft, topRight].compactMap { $0 }
    return menuBarAreas.isEmpty || menuBarAreas.contains { $0.contains(anchor) }
  }

  static func position(_ window: NSWindow, relativeTo parent: NSWindow) {
    guard let visible = parent.screen?.visibleFrame else {
      window.center()
      return
    }
    window.setFrameOrigin(
      centeredOrigin(size: window.frame.size, around: parent.frame, within: visible))
  }

  static func activeDisplay() -> NSScreen? {
    if NSApp.isActive, let screen = NSApp.keyWindow?.screen { return screen }
    let pointer = NSEvent.mouseLocation
    return NSScreen.screens.first { $0.frame.contains(pointer) } ?? NSScreen.main
  }
}
