import Cocoa
import Darwin
import FlutterMacOS
import ServiceManagement
import UserNotifications

class MainFlutterWindow: NSWindow, UNUserNotificationCenterDelegate {
  private var headlessEngine: FlutterEngine?
  private var catalogOwner: Int32 = -1
  private var tunnelChannel: TunnelMethodChannel?
  private var desktopChannel: FlutterMethodChannel?
  private var statusItem: NSStatusItem?
  private var statusItemVisibility: NSKeyValueObservation?
  /// The look Dart chose for the menu bar mark, and the timer that pulses it while busy.
  private var statusLook = ""
  private var busyTimer: Timer?
  /// Set in Settings: a closed window takes Elarni out of the Dock until the window opens again.
  static let hideDockWhenClosedKey = "hideDockWhenClosed"
  let statusLabel = NSMenuItem(title: "Elarni", action: nil, keyEquivalent: "")
  let showItem = NSMenuItem(title: String(localized: "Show Elarni"), action: #selector(desktopShow), keyEquivalent: "")
  let connectItem = NSMenuItem(title: String(localized: "Connect"), action: #selector(desktopConnect), keyEquivalent: "")
  let disconnectItem = NSMenuItem(title: String(localized: "Disconnect"), action: #selector(desktopDisconnect), keyEquivalent: "")
  let quitItem = NSMenuItem(title: String(localized: "Quit Elarni"), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "")
  /// Test hook overriding `UNUserNotificationCenter.current().add(...)` in standalone checks.
  var postNotification: (UNNotificationRequest, @escaping (Error?) -> Void) -> Void = { request, completion in
    UNUserNotificationCenter.current().add(request, withCompletionHandler: completion)
  }

  /// Test hook: a check copies to a pasteboard of its own, not to the user's.
  var pasteboard = NSPasteboard.general

  /// Copies a secret for the user to paste. It stays on this Mac, out of Universal Clipboard, and
  /// carries the mark by which clipboard managers know a confidential text (nspasteboard.org).
  static func copySecret(_ text: String, to pasteboard: NSPasteboard) -> Bool {
    let item = NSPasteboardItem()
    guard item.setString(text, forType: .string),
          item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")) else { return false }
    pasteboard.prepareForNewContents(with: .currentHostOnly)
    return pasteboard.writeObjects([item])
  }

  /// Accepts a non-empty Flutter-localized string within `maxBytes` UTF-8 bytes and free of control characters.
  static func validLocalizedText(_ value: Any?, maxBytes: Int) -> String? {
    guard let text = value as? String, !text.isEmpty, text.utf8.count <= maxBytes,
          !text.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7f }) else {
      return nil
    }
    return text
  }
  // The window waits for the launch event, which AppDelegate passes to finishStart.
  private var startWaits = false

  override func awakeFromNib() {
#if DEBUG
    // Hosted integration tests own the channel; do not start a second controller.
    if ProcessInfo.processInfo.environment["ELARNI_EXTENSION_TEST_HOST"] == "1" {
      super.awakeFromNib()
      return
    }
#endif
    // The native catalog has one owner, even with different control endpoints.
    catalogOwner = open(NSHomeDirectory() + "/.elarni-owner.lock", O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, S_IRUSR | S_IWUSR)
    guard catalogOwner >= 0, flock(catalogOwner, LOCK_EX | LOCK_NB) == 0 else { exit(1) }
    if ProcessInfo.processInfo.environment["ELARNI_HEADLESS"] == "1" {
      // Retain the signed host's Keychain and NetworkExtension identity, with no view.
      let engine = FlutterEngine(name: "elarni-control", project: nil, allowHeadlessExecution: true)
      headlessEngine = engine
      guard engine.run(withEntrypoint: nil) else { exit(1) }
      tunnelChannel = TunnelMethodChannel(messenger: engine.binaryMessenger)
      TunnelMethodChannel.shared = tunnelChannel
      super.awakeFromNib()
      return
    }
#if DEBUG && ELARNI_DIAGNOSTICS
    let collecting = DiagnosticLog.start(role: "host")
    DiagnosticLog.record("app_state", ["launched": 1])
#endif
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)
    // A close only hides the window; the Dock and the menu bar item show it again.
    isReleasedWhenClosed = false

#if !ELARNI_CONTROL_CHECKS
    RegisterGeneratedPlugins(registry: flutterViewController)
#endif
    tunnelChannel = TunnelMethodChannel(messenger: flutterViewController.engine.binaryMessenger)
    TunnelMethodChannel.shared = tunnelChannel
    installDesktop(messenger: flutterViewController.engine.binaryMessenger)

    super.awakeFromNib()
    // Start hidden in the menu bar: a start that may be the login item's waits for the launch event.
    startWaits = LoginStart.waits(chosen: LoginStart.chosen(in: .standard),
      loginItem: SMAppService.mainApp.status, menuBarItem: statusItem?.isVisible == true)
    if !startWaits { makeKeyAndOrderFront(nil) }
#if DEBUG && ELARNI_DIAGNOSTICS
    // Wait until the main nib has finished installing the application menu.
    DispatchQueue.main.async { [weak self] in self?.installDiagnostics(collecting: collecting) }
#endif
  }

#if DEBUG && ELARNI_DIAGNOSTICS
  private func installDiagnostics(collecting: Bool) {
    let menu = NSMenu(title: "Diagnostics")
    let status = NSMenuItem(title: collecting ? "Recording locally · 72 hours / 256 MB" : "Recorder unavailable", action: nil, keyEquivalent: "")
    menu.addItem(status)
    for (title, action, key) in [("Mark a Stall", #selector(markDiagnosticStall), "m"), ("Export Diagnostic Logs…", #selector(exportDiagnosticLogs), "e")] {
      let item = NSMenuItem(title: title, action: action, keyEquivalent: key)
      item.keyEquivalentModifierMask = [.command, .option, .shift]
      item.target = self
      menu.addItem(item)
    }
    let item = NSMenuItem(title: "Diagnostics", action: nil, keyEquivalent: "")
    item.submenu = menu
    NSApp.mainMenu?.addItem(item)
  }

  @objc private func markDiagnosticStall() {
    Task { @MainActor in
      do {
        try await DiagnosticLog.perform("mark")
        _ = await tunnelChannel?.diagnosticProvider(mark: true)
      } catch { diagnosticFailure() }
    }
  }

  @objc private func exportDiagnosticLogs() {
    let panel = NSSavePanel()
    panel.title = "Export Diagnostic Logs"
    panel.nameFieldStringValue = "Elarni-diagnostics-\(Int(Date().timeIntervalSince1970)).zip"
    panel.message = "Local connection events and counters. Includes up to 72 hours, within the 256 MB retention budget."
    panel.beginSheetModal(for: self) { [weak self] result in
      guard let self, result == .OK, let destination = panel.url else { return }
      Task { @MainActor in
        _ = await self.tunnelChannel?.diagnosticProvider(mark: false)
        do {
          try await DiagnosticLog.perform("export", destination: destination)
          NSWorkspace.shared.activateFileViewerSelecting([destination])
        } catch { self.diagnosticFailure() }
      }
    }
  }

  private func diagnosticFailure() {
    let alert = NSAlert()
    alert.messageText = "Diagnostics could not be saved"
    alert.informativeText = "Check free disk space and choose a new export filename. Existing files are preserved."
    alert.beginSheetModal(for: self)
  }
#endif

  private func installDesktop(messenger: FlutterBinaryMessenger) {
    UNUserNotificationCenter.current().delegate = self
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    statusItem = item
    item.button?.image = MenuBarMark.image(archAlpha: 1, problem: false)
    item.button?.toolTip = "Elarni"
    item.button?.setAccessibilityLabel("Elarni")
    let menu = NSMenu()
    menu.autoenablesItems = false
    statusLabel.isEnabled = false
    menu.addItem(statusLabel); menu.addItem(.separator())
    showItem.target = self; menu.addItem(showItem)
    connectItem.target = self; disconnectItem.target = self
    connectItem.isEnabled = false; disconnectItem.isEnabled = false
    menu.addItem(connectItem); menu.addItem(disconnectItem); menu.addItem(.separator())
    quitItem.target = NSApp; menu.addItem(quitItem)
    item.menu = menu
    // A Cmd-drag out of the menu bar removes the icon and Settings brings it back; the system keeps
    // the choice across launches.
    item.behavior = .removalAllowed
    statusItemVisibility = item.observe(\.isVisible) { [weak self] _, _ in
      DispatchQueue.main.async { self?.appPresenceChanged() }
    }
    installDesktopChannel(messenger: messenger)
  }

  func installDesktopChannel(messenger: FlutterBinaryMessenger) {
    let channel = FlutterMethodChannel(name: "com.elarni/desktop", binaryMessenger: messenger)
    desktopChannel = channel
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self else { return result(FlutterError(code: "unavailable", message: "Desktop unavailable.", details: nil)) }
      let arguments = call.arguments as? [String: Any] ?? [:]
      switch call.method {
      case "routingApplications":
        // The list reads every app's bundle and draws its icon, so it is made off the main thread.
        let running = NSWorkspace.shared.runningApplications.compactMap { app in
          (app.bundleURL ?? app.executableURL).map { (url: $0, name: app.localizedName) }
        }
        let selected = arguments["processes"] as? [String] ?? []
        DispatchQueue.global(qos: .userInitiated).async {
          let applications = RoutingApplications.list(running: running, selected: selected)
          DispatchQueue.main.async { result(applications) }
        }
      case "routingApplicationRule":
        // The rule the app list gives one program's path when it is another, such as its folder of
        // versions: "Add to list" saves it. It may list a folder, so it is read off the main thread.
        guard let path = arguments["path"] as? String, path.hasPrefix("/"), path.utf8.count <= 1024 else { return result(nil) }
        DispatchQueue.global(qos: .userInitiated).async {
          let suggested = RoutingApplicationRule.suggestion(forSaved: path)
          DispatchQueue.main.async { result(suggested) }
        }
      case "pickRoutingApplications":
        let panel = NSOpenPanel()
        panel.title = String(localized: "Choose applications or executables")
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.treatsFilePackagesAsDirectories = false
        panel.directoryURL = FileManager.default.urls(for: .applicationDirectory, in: .localDomainMask).first
        guard panel.runModal() == .OK else { return result([]) }
        let entries = panel.urls.compactMap { RoutingApplications.entry($0) }
        guard entries.count == panel.urls.count, entries.count <= 256 else {
          return result(FlutterError(code: "invalid_applications", message: "Select up to 256 applications or executable files.", details: nil))
        }
        result(entries)
      case "getPreferences":
        result(UserDefaults.standard.string(forKey: "desktopPreferencesV1") ?? "{}")
      case "setPreferences":
        guard let json = arguments["json"] as? String, json.utf8.count <= 32768 else {
          return result(FlutterError(code: "invalid_request", message: "Invalid desktop preferences.", details: nil))
        }
        UserDefaults.standard.set(json, forKey: "desktopPreferencesV1")
        result(nil)
      case "copySecret":
        guard let text = arguments["text"] as? String, Self.copySecret(text, to: self.pasteboard) else {
          return result(FlutterError(code: "copy_failed", message: "The text could not be copied.", details: nil))
        }
        result(true)
      case "setStatus":
        guard let state = arguments["state"] as? String, !state.isEmpty, state.utf8.count <= 32,
              state.allSatisfy({ $0.isASCII && ($0.isLowercase || $0 == " " || $0 == ",") }),
              let look = arguments["icon"] as? String, ["off", "busy", "on", "warning", "failed"].contains(look) else {
          return result(FlutterError(code: "invalid_request", message: "Invalid desktop status.", details: nil))
        }
        self.showStatusLook(look)
        let stateText = Self.validLocalizedText(arguments["stateLabel"], maxBytes: 128)
          ?? String(localized: String.LocalizationValue(state))
        self.statusLabel.title = "Elarni — \(stateText)"
        self.statusItem?.button?.toolTip = self.statusLabel.title
        self.connectItem.isEnabled = arguments["canConnect"] as? Bool == true
        self.disconnectItem.isEnabled = arguments["canDisconnect"] as? Bool == true
        let labels = arguments["labels"] as? [String: Any]
        self.showItem.title = Self.validLocalizedText(labels?["open"], maxBytes: 64)
          ?? String(localized: "Show Elarni")
        self.connectItem.title = Self.validLocalizedText(labels?["connect"], maxBytes: 64)
          ?? String(localized: "Connect")
        self.disconnectItem.title = Self.validLocalizedText(labels?["disconnect"], maxBytes: 64)
          ?? String(localized: "Disconnect")
        self.quitItem.title = Self.validLocalizedText(labels?["quit"], maxBytes: 64)
          ?? String(localized: "Quit Elarni")
        result(nil)
      case "getAppPresence":
        result(self.appPresence())
      case "setAppPresence":
        if let shown = arguments["menuBarIcon"] as? Bool { self.statusItem?.isVisible = shown }
        if let hide = arguments["hideDockWhenClosed"] as? Bool {
          UserDefaults.standard.set(hide, forKey: Self.hideDockWhenClosedKey)
        }
        result(self.appPresence())
      case "requestNotifications":
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert]) { allowed, _ in
          DispatchQueue.main.async { result(allowed) }
        }
      case "showWindow", "quitCancelled":
        // Dart kept the app for edits it could not save, or needs a discard confirmation in view.
        self.desktopShow()
        result(nil)
      case "showExpiryReminder":
        guard let raw = arguments["count"] as? NSNumber,
              CFGetTypeID(raw) != CFBooleanGetTypeID(),
              !CFNumberIsFloatType(raw),
              let count = arguments["count"] as? Int,
              (1...1024).contains(count) else {
          return result(FlutterError(code: "invalid_request", message: "Invalid reminder.", details: nil))
        }
        let content = UNMutableNotificationContent()
        content.title = Self.validLocalizedText(arguments["title"], maxBytes: 128)
          ?? String(localized: "Subscription expires soon")
        content.body = Self.validLocalizedText(arguments["body"], maxBytes: 512)
          ?? String(localized: "\(count) subscription(s) expire within three days. Open Elarni for details.")
        self.postNotification(UNNotificationRequest(identifier: "subscription-expiry", content: content, trigger: nil)) { error in
          DispatchQueue.main.async {
            result(error == nil ? nil : FlutterError(code: "notifications_failed", message: "Notification unavailable.", details: nil))
          }
        }
      default: result(FlutterMethodNotImplemented)
      }
    }
  }

  /// Dims the arch when off, pulses it while busy, and puts "!" in place of the dot for a warning or a failure.
  private func showStatusLook(_ look: String) {
    guard look != statusLook, let button = statusItem?.button else { return }
    statusLook = look
    busyTimer?.invalidate(); busyTimer = nil
    guard look == "busy", !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion else {
      button.image = MenuBarMark.image(archAlpha: look == "off" ? 0.3 : look == "busy" ? 0.6 : 1,
                                       problem: look == "warning" || look == "failed")
      return
    }
    // Uptime, not the wall clock: a clock set back must not move the pulse before its start.
    let start = ProcessInfo.processInfo.systemUptime, frames = MenuBarMark.busyFrames
    button.image = frames[0]
    let timer = Timer(timeInterval: MenuBarMark.frameInterval, repeats: true) { [weak self] _ in
      self?.statusItem?.button?.image = frames[MenuBarMark.busyFrame(elapsed: ProcessInfo.processInfo.systemUptime - start)]
    }
    RunLoop.main.add(timer, forMode: .common)
    busyTimer = timer
  }

  deinit { busyTimer?.invalidate() }

  private func appPresence() -> [String: Bool] {
    ["menuBarIcon": statusItem?.isVisible == true,
     "hideDockWhenClosed": UserDefaults.standard.bool(forKey: Self.hideDockWhenClosedKey)]
  }

  private func appPresenceChanged() {
    desktopChannel?.invokeMethod("appPresence", arguments: appPresence())
  }

  // A close only hides the window. With the Settings choice on, Elarni leaves the Dock too and runs on
  // in the menu bar.
  override func close() {
    super.close()
    if NSApp.activationPolicy() == .regular, UserDefaults.standard.bool(forKey: Self.hideDockWhenClosedKey) {
      NSApp.setActivationPolicy(.accessory)
    }
  }

  // Any way the window comes back brings the Dock icon and the app menu back with it, such as a link
  // that asks for confirmation.
  override func becomeKey() {
    super.becomeKey()
    returnToDock()
  }

  private func returnToDock() {
    if NSApp.activationPolicy() == .accessory { NSApp.setActivationPolicy(.regular) }
  }

  /// Ends a start that waited for the launch event: the login item's start keeps the window hidden,
  /// any other shows it. The menu bar item, the Dock and another launch show it later.
  func finishStart(event: NSAppleEventDescriptor?) {
    guard startWaits else { return }
    startWaits = false
    let engine = (contentViewController as? FlutterViewController)?.engine
    LoginStart.finish(loginItem: LoginStart.launchedAsLoginItem(event),
      // The menu bar item's actions and the control socket are Dart's: they need the engine now.
      run: { engine?.run(withEntrypoint: nil) == true },
      // As on Windows and Linux: the engine reports a state only when activation or visibility
      // changes, and without one Dart takes the window as shown and polls rates for nobody.
      hidden: {
        engine?.binaryMessenger.send(onChannel: "flutter/lifecycle", message: Data("AppLifecycleState.hidden".utf8))
        // A hidden start leaves the window closed, so it follows Hide from the Dock as a close does.
        if UserDefaults.standard.bool(forKey: Self.hideDockWhenClosedKey) { NSApp.setActivationPolicy(.accessory) }
      },
      show: { makeKeyAndOrderFront(nil) })
  }

  // The Dock icon comes back before the app activates, so the app menu shows at once.
  @objc func desktopShow() {
    returnToDock()
    deminiaturize(nil); makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps: true)
  }

  @objc func showPreferences(_ sender: Any?) {
    desktopShow()
    desktopChannel?.invokeMethod("action", arguments: "settings")
  }

  func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
    withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
    completionHandler([.banner])
  }
  @objc private func desktopConnect() { desktopChannel?.invokeMethod("action", arguments: "connect") }
  @objc private func desktopDisconnect() { desktopChannel?.invokeMethod("action", arguments: "disconnect") }
}

/// The apps a per-app rule can name. Not bound to the main thread: the list is made on a background queue.
private enum RoutingApplications {
  /// Running apps, the apps of the application directories and the saved rules, by rule. A running app
  /// is marked "running" until an application directory lists it as installed.
  static func list(running: [(url: URL, name: String?)], selected: [String]) -> [[String: Any]] {
    var applications: [String: [String: Any]] = [:]
    for app in running {
      if var entry = entry(app.url, name: app.name) {
        entry["running"] = true
        applications[entry["process"] as! String] = entry
      }
    }
    // Application directories only; do not walk user documents or app contents.
    for directory in FileManager.default.urls(for: .applicationDirectory, in: .allDomainsMask) {
      let children = (try? FileManager.default.contentsOfDirectory(at: directory,
        includingPropertiesForKeys: [.isDirectoryKey], options: [.skipsHiddenFiles])) ?? []
      for url in children {
        if url.pathExtension == "app", let entry = entry(url) {
          applications[entry["process"] as! String] = entry
        } else if (try? url.resourceValues(forKeys: [.isDirectoryKey]))?.isDirectory == true {
          for nested in (try? FileManager.default.contentsOfDirectory(at: url,
            includingPropertiesForKeys: nil, options: [.skipsHiddenFiles])) ?? [] where nested.pathExtension == "app" {
            if let entry = entry(nested) { applications[entry["process"] as! String] = entry }
          }
        }
      }
    }
    if selected.count <= 256 {
      for path in selected where path.hasPrefix("/") && path.utf8.count <= 1024 {
        if applications[path] == nil, let suggested = RoutingApplicationRule.suggestion(forSaved: path) {
          let name = URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent
          applications[path] = ["name": name, "process": path, "suggested": suggested]
          continue
        }
        if let entry = entry(URL(fileURLWithPath: path), followsUpdates: false) {
          let process = entry["process"] as! String
          if applications[process] == nil { applications[process] = entry }
        }
      }
    }
    return Array(applications.values)
  }

  // Running, installed and chosen apps get a rule that follows updates; a saved rule is listed as saved.
  static func entry(_ url: URL, name: String? = nil, followsUpdates: Bool = true) -> [String: Any]? {
    let bundle = url.pathExtension == "app" ? Bundle(url: url) : nil
    guard url.pathExtension == "app" ? bundle?.executableURL != nil :
      ((try? url.resourceValues(forKeys: [.isRegularFileKey]))?.isRegularFile == true &&
       FileManager.default.isExecutableFile(atPath: url.path)) else { return nil }
    let path = (followsUpdates ? RoutingApplicationRule.versionsFolder(of: url.path) : nil)
      ?? url.path + (bundle == nil ? "" : "/")
    guard path.utf8.count <= 1024, !path.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else { return nil }
    var entry: [String: Any] = ["name": name ?? (bundle?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
      ?? url.deletingPathExtension().lastPathComponent, "process": path]
    if let png = icon(url) { entry["iconPng"] = FlutterStandardTypedData(bytes: png) }
    return entry
  }

  // An app's icon is drawn once and kept until the app changes: the tab asks for the whole list each time it opens.
  private static let icons: NSCache<NSString, NSData> = {
    let cache = NSCache<NSString, NSData>(); cache.countLimit = 2048; return cache
  }()

  private static func icon(_ url: URL) -> Data? {
    let changed = (try? url.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate
    let key = "\(url.path)\n\(changed?.timeIntervalSince1970 ?? 0)" as NSString
    if let kept = icons.object(forKey: key) { return kept as Data }
    // Fixed-size native artwork; never include icons in saved routing profiles.
    let image = NSWorkspace.shared.icon(forFile: url.path)
    guard let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 64, pixelsHigh: 64,
      bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
      colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0),
      let context = NSGraphicsContext(bitmapImageRep: bitmap) else { return nil }
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = context
    context.cgContext.clear(CGRect(x: 0, y: 0, width: 64, height: 64))
    image.draw(in: NSRect(x: 0, y: 0, width: 64, height: 64), from: .zero,
      operation: .copy, fraction: 1)
    NSGraphicsContext.restoreGraphicsState()
    guard let png = bitmap.representation(using: .png, properties: [:]), png.count <= 65536 else { return nil }
    icons.setObject(png as NSData, forKey: key)
    return png
  }
}
