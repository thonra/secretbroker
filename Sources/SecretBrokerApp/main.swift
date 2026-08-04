import AppKit

// Menu-bar-only agent app (no dock icon). Approval UI + Touch ID live here,
// in a real GUI context, instead of in the headless daemon.
let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
