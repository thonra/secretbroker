import AppKit

/// Native sheets for credential forms whose details can exceed the available height.
@MainActor
final class FormSheet: NSObject {
  struct Actions {
    let primary: String
    var secondary: String?
    var enabled = true
  }

  private let window: NSWindow
  private let actions: Actions

  static func run(
    on parent: NSWindow, title: String, message: String, grid: NSGridView, initial: NSTextField,
    actions: Actions
  ) async -> NSApplication.ModalResponse {
    guard parent.isVisible, !parent.isMiniaturized else { return .cancel }
    let sheet = FormSheet(
      parent: parent, title: title, message: message, grid: grid, initial: initial,
      actions: actions)
    let response = await parent.beginSheet(sheet.window)
    return withExtendedLifetime(sheet) { response }
  }

  private init(
    parent: NSWindow, title: String, message: String, grid: NSGridView, initial: NSTextField,
    actions: Actions
  ) {
    grid.layoutSubtreeIfNeeded()
    let gridSize = grid.fittingSize
    let contentWidth = gridSize.width + 16
    let width = contentWidth + NSScroller.scrollerWidth(for: .regular, scrollerStyle: .legacy)
    window = UI.formWindow(title: title, width: width + 44)
    self.actions = actions
    super.init()

    let heading = UI.label(title, size: 19, weight: .semibold)
    let guide = UI.label(message, size: 12, color: .secondaryLabelColor)
    guide.preferredMaxLayoutWidth = width
    let intro = UI.verticalStack([heading, guide], spacing: 5)
    guide.widthAnchor.constraint(equalToConstant: width).isActive = true

    let primary = NSButton(title: actions.primary, target: self, action: #selector(submit))
    primary.keyEquivalent = "\r"
    primary.keyEquivalentModifierMask = []
    primary.isEnabled = actions.enabled
    let cancel = NSButton(title: "Cancel", target: self, action: #selector(close))
    cancel.keyEquivalent = "\u{1b}"
    cancel.keyEquivalentModifierMask = []
    var buttons = [cancel, primary]
    if let title = actions.secondary {
      let secondary = NSButton(title: title, target: self, action: #selector(test))
      secondary.isEnabled = actions.enabled
      buttons.insert(secondary, at: 0)
    }
    let footer = NSStackView(views: [NSView()] + buttons)
    footer.spacing = 8
    footer.alignment = .centerY
    footer.widthAnchor.constraint(equalToConstant: width).isActive = true

    // Keep the instructions and actions visible even when the fields need to scroll.
    let availableHeight = min(
      (parent.screen?.visibleFrame.height ?? 560) - 32,
      max(parent.contentLayoutRect.height + 28, 510))
    let chromeHeight = intro.fittingSize.height + footer.fittingSize.height + 64
    let formHeight = min(gridSize.height + 16, max(160, availableHeight - chromeHeight))
    let fields = makeScroll(grid, size: gridSize, width: width, height: formHeight)
    let body = UI.verticalStack([intro, fields, footer], spacing: 12)
    body.edgeInsets = NSEdgeInsets(top: 20, left: 22, bottom: 20, right: 22)
    window.contentView = body
    window.setContentSize(body.fittingSize)
    window.initialFirstResponder = initial
    window.defaultButtonCell = primary.cell as? NSButtonCell

    var keyViews: [NSView] = []
    for row in 0..<grid.numberOfRows {
      let label = grid.cell(atColumnIndex: 0, rowIndex: row).contentView
      guard let control = grid.cell(atColumnIndex: 1, rowIndex: row).contentView else { continue }
      control.setAccessibilityTitleUIElement(label)
      if let editor = (control as? NSScrollView)?.documentView {
        editor.setAccessibilityTitleUIElement(label)
        keyViews.append(editor)
      } else if let group = control as? NSStackView {
        keyViews.append(contentsOf: group.arrangedSubviews)
      } else {
        keyViews.append(control)
      }
      guard let field = control as? NSTextField, field.isEditable else { continue }
      field.target = self
      field.action = #selector(submit)
      field.cell?.sendsActionOnEndEditing = false
    }
    keyViews.append(contentsOf: buttons)
    for (view, next) in zip(keyViews, keyViews.dropFirst() + [initial]) { view.nextKeyView = next }
  }

  private func makeScroll(_ grid: NSGridView, size: NSSize, width: CGFloat, height: CGFloat)
    -> NSScrollView
  {
    let document = NSView(
      frame: NSRect(x: 0, y: 0, width: size.width + 16, height: size.height + 16))
    grid.frame = NSRect(origin: NSPoint(x: 8, y: 8), size: size)
    grid.autoresizingMask = []
    document.addSubview(grid)
    let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: width, height: height))
    scroll.drawsBackground = false
    scroll.scrollerStyle = .legacy
    scroll.hasVerticalScroller = document.frame.height > height
    scroll.autohidesScrollers = false
    scroll.documentView = document
    scroll.contentView.scroll(to: NSPoint(x: 0, y: max(0, document.bounds.height - height)))
    scroll.reflectScrolledClipView(scroll.contentView)
    scroll.setAccessibilityLabel("Form fields")
    scroll.translatesAutoresizingMaskIntoConstraints = false
    scroll.widthAnchor.constraint(equalToConstant: width).isActive = true
    scroll.heightAnchor.constraint(equalToConstant: height).isActive = true
    return scroll
  }

  @objc private func close() {
    window.sheetParent?.endSheet(window, returnCode: .cancel)
  }

  @objc private func submit() {
    finish(.alertFirstButtonReturn)
  }

  @objc private func test() {
    finish(.alertSecondButtonReturn)
  }

  private func finish(_ response: NSApplication.ModalResponse) {
    guard actions.enabled, window.makeFirstResponder(window) else { return }
    window.sheetParent?.endSheet(window, returnCode: response)
  }
}
