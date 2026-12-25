import Cocoa
import FlutterMacOS
import ServiceManagement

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
  // quits in the next 60 s. Only a log out waits, for 3 s at most, to take the On Demand rule away
  // from the other accounts.
  override func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    guard sessionEnding else { return super.applicationShouldTerminate(sender) }
    guard Self.logsOut(NSAppleEventManager.shared().currentAppleEvent),
          let channel = TunnelMethodChannel.shared else { return .terminateNow }
    var replied = false
    let reply = {
      guard !replied else { return }
      replied = true
      sender.reply(toApplicationShouldTerminate: true)
    }
    Task { @MainActor in
      await channel.releaseOnDemandForLogout()
      reply()
    }
    DispatchQueue.main.asyncAfter(deadline: .now() + 3, execute: reply)
    return .terminateLater
  }

  /// Whether the quit event comes from a log out, not from a restart or shut down.
  static func logsOut(_ event: NSAppleEventDescriptor?) -> Bool {
    let keyword = AEKeyword(kAEQuitReason)
    let reason = event?.attributeDescriptor(forKeyword: keyword) ?? event?.paramDescriptor(forKeyword: keyword)
    return [OSType(kAELogOut), OSType(kAEReallyLogOut)].contains(reason?.enumCodeValue ?? 0)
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

  // Start hidden in the menu bar: the open-application event tells a start by the login item only
  // while this runs. FlutterAppDelegate does not implement it, so there is no super to call.
  override func applicationDidFinishLaunching(_ notification: Notification) {
    (mainFlutterWindow as? MainFlutterWindow)?.finishStart(event: NSAppleEventManager.shared().currentAppleEvent)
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

/// "Start hidden in the menu bar" under "Launch app at login". The login item starts the app with no
/// argument, so the choice is kept in the defaults, and the login item's open-application event marks
/// its start. A start by the user always shows the window.
enum LoginStart {
  static let hiddenKey = "ElarniLaunchHiddenV1"

  static func chosen(in defaults: UserDefaults) -> Bool { defaults.bool(forKey: hiddenKey) }

  /// Settings' `launchHidden`: the choice, while the login item starts the app or awaits approval.
  static func reported(in defaults: UserDefaults, loginItem: SMAppService.Status) -> Bool {
    chosen(in: defaults) && (loginItem == .enabled || loginItem == .requiresApproval)
  }

  /// Makes the login item change and stores the choice once macOS took it: a registration keeps
  /// `hidden`, or the current choice without it (as from elarni-cli); a removal clears it.
  @MainActor
  static func apply(enabled: Bool, hidden: Bool?, in defaults: UserDefaults,
                    change: @MainActor () async throws -> Void) async rethrows {
    try await change()
    if !enabled {
      defaults.set(false, forKey: hiddenKey)
    } else if let hidden {
      defaults.set(hidden, forKey: hiddenKey)
    }
  }

  /// Whether the window waits for the launch event instead of showing at once: only with the choice
  /// on, the menu bar item there to show it, and the login item enabled.
  static func waits(chosen: Bool, loginItem: @autoclosure () -> SMAppService.Status, menuBarItem: Bool) -> Bool {
    chosen && menuBarItem && loginItem() == .enabled
  }

  /// Whether the event is the login item's open-application event.
  static func launchedAsLoginItem(_ event: NSAppleEventDescriptor?) -> Bool {
    event?.eventID == AEEventID(kAEOpenApplication)
      && event?.paramDescriptor(forKeyword: AEKeyword(keyAEPropData))?.enumCodeValue == OSType(keyAELaunchedAsLogInItem)
  }

  /// Ends a start that waited for the launch event. The login item's start keeps the window hidden,
  /// so it runs the engine itself, which Flutter otherwise starts when the window first appears, and
  /// then tells Dart the window is hidden. Any other start, or an engine that did not start, shows
  /// the window.
  static func finish(loginItem: Bool, run: () -> Bool, hidden: () -> Void, show: () -> Void) {
    guard loginItem, run() else { return show() }
    hidden()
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
