import Cocoa
import FlutterMacOS

#if !ELARNI_CONTROL_CHECKS
@main
#endif
class AppDelegate: FlutterAppDelegate {
  // Set once log out, restart or shut down begins, and cleared again 60 s later.
  private var sessionEnding = false
  private var sessionEndingReset: DispatchWorkItem?
  private var powerOffObserver: NSObjectProtocol?

  override func applicationWillFinishLaunching(_ notification: Notification) {
    if ProcessInfo.processInfo.environment["ELARNI_HEADLESS"] == "1" {
      NSApp.setActivationPolicy(.prohibited)
    }
    // Posted when the user asks to log out, restart or shut down. Without a queue the flag is set as
    // the notification is posted, not in a later turn of the run loop.
    powerOffObserver = NSWorkspace.shared.notificationCenter.addObserver(
      forName: NSWorkspace.willPowerOffNotification, object: nil, queue: .main
    ) { [weak self] _ in
      self?.sessionEndingBegan()
    }
    super.applicationWillFinishLaunching(notification)
  }

  private func sessionEndingBegan() {
    sessionEnding = true
    // Another app can cancel the log out, and no notification says so. Without a reset the flag
    // would stay set and every later Cmd+Q would skip the draft check. A log out that goes on has
    // quit this app long before 60 s, since it quits at once. A repeated notification starts the
    // 60 s again.
    sessionEndingReset?.cancel()
    let reset = DispatchWorkItem { [weak self] in self?.sessionEnding = false }
    sessionEndingReset = reset
    DispatchQueue.main.asyncAfter(deadline: .now() + 60, execute: reset)
  }

  // A quit asks Dart first, which saves unsaved per-app edits and keeps the app running when it
  // cannot. Log out, restart and shut down quit at once instead, as before that step: the end of
  // the session is not held up for a draft. A log out another app cancels skips that step for
  // quits in the next 60 s.
  override func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    if sessionEnding { return .terminateNow }
    return super.applicationShouldTerminate(sender)
  }
  override func application(_ application: NSApplication, open urls: [URL]) {
    for url in urls where ["elarni", "happ", "incy", "vless", "vmess", "trojan", "ss", "socks", "socks5", "hy2", "hysteria2", "tuic", "sq", "shadowquic", "vpn", "wireguard"].contains(url.scheme?.lowercased() ?? "") {
      RoutingDeepLinkInbox.push(url.absoluteString)
    }
  }

  // Closing the window keeps Elarni running in the Dock and menu bar, so recovery, subscription
  // refresh and reminders go on; Quit (Cmd+Q) ends it.
  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return false
  }

  // A Dock click brings the closed window back, as does opening Elarni again while a close took it
  // out of the Dock.
  override func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
    guard ProcessInfo.processInfo.environment["ELARNI_HEADLESS"] != "1" else { return false }
    if !flag { (mainFlutterWindow as? MainFlutterWindow)?.desktopShow() }
    return true
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }
}

enum RoutingDeepLinkInbox {
  static let notification = Notification.Name("ElarniRoutingDeepLink")
  private static let lock = NSLock()
  private static var pending: [String] = []

  static func push(_ value: String) {
    guard value.utf8.count <= 4 * 1024 * 1024 else { return }
    lock.lock()
    guard pending.count < 16 else { lock.unlock(); return }
    pending.append(value)
    lock.unlock()
    NotificationCenter.default.post(name: notification, object: value)
  }

  static func takeAll() -> [String] {
    lock.lock()
    defer { lock.unlock() }
    let values = pending
    pending.removeAll()
    return values
  }
}
