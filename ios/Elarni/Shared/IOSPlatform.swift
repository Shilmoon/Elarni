import Foundation
import Security
import UserNotifications
import os

enum IOSPlatform {
  static var appGroup: String {
    Bundle.main.object(forInfoDictionaryKey: "ElarniAppGroup") as? String ?? "group.com.elarni.ios"
  }

  static var containerURL: URL? {
    FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
  }

  static func keychainAccessGroup() throws -> String {
    guard let value = Bundle.main.object(forInfoDictionaryKey: "ElarniKeychainGroup") as? String,
          !value.isEmpty, !value.contains("$"), value.hasSuffix(".com.elarni.ios.shared") else {
      throw IOSPlatformError.signingRequired
    }
    return value
  }
}

/// The system's notification service, or a stand-in in unit tests.
protocol NotificationService {
  func add(_ request: UNNotificationRequest, withCompletionHandler completionHandler: (@Sendable (Error?) -> Void)?)
  func removePendingNotificationRequests(withIdentifiers identifiers: [String])
  func removeDeliveredNotifications(withIdentifiers identifiers: [String])
  func setNotificationCategories(_ categories: Set<UNNotificationCategory>)
  func getPendingNotificationRequests(completionHandler: @escaping @Sendable ([UNNotificationRequest]) -> Void)
}
extension UNUserNotificationCenter: NotificationService {}

/// Every call to the notification service goes through here. A removal holds its thread until the service
/// answers, which a busy system does late or not at all. So the calls run in their order on a queue of their
/// own, and neither the app's main thread nor the tunnel waits for them.
enum IOSNotifications {
  // Settable so unit tests can put a service in its place that does not answer.
  static var service: @Sendable () -> any NotificationService {
    get { current.withLock { $0 } }
    set { current.withLock { $0 = newValue } }
  }
  private static let current = OSAllocatedUnfairLock<@Sendable () -> any NotificationService>(initialState: { UNUserNotificationCenter.current() })
  private static let queue = DispatchQueue(label: "com.elarni.notifications", qos: .userInitiated)
  private static let unanswered = DispatchGroup()
  private static let unsent = DispatchGroup()

  static func add(_ request: UNNotificationRequest, answered: (@Sendable (Error?) -> Void)? = nil) {
    unanswered.enter()
    queue.async(group: unsent) {
      service().add(request) { error in
        unanswered.leave()
        answered?(error)
      }
    }
  }

  /// `wanted` is asked when the removal's turn comes.
  static func removePending(_ identifiers: [String], if wanted: @escaping @Sendable () -> Bool = { true }) {
    queue.async(group: unanswered) { if wanted() { service().removePendingNotificationRequests(withIdentifiers: identifiers) } }
  }

  static func removeDelivered(_ identifiers: [String], if wanted: @escaping @Sendable () -> Bool = { true }) {
    queue.async(group: unanswered) { if wanted() { service().removeDeliveredNotifications(withIdentifiers: identifiers) } }
  }

  static func setCategories(_ categories: Set<UNNotificationCategory>) {
    queue.async(group: unanswered) { service().setNotificationCategories(categories) }
  }

  static func pendingIdentifiers() async throws -> [String] {
    try await answer { found in
      queue.async { service().getPendingNotificationRequests { found(.success($0.map(\.identifier))) } }
    }
  }

  /// For the calls the app alone makes, about its permission.
  static func ask(_ question: @escaping @Sendable (UNUserNotificationCenter) -> Void) {
    queue.async { question(.current()) }
  }

  /// Waits for what `question` hands on. Cancelling ends the wait: Stop cancels the commands ahead of it.
  static func answer<Value: Sendable>(
    to question: @escaping (@escaping @Sendable (Result<Value, Error>) -> Void) -> Void
  ) async throws -> Value {
    let answers = AsyncThrowingStream<Value, Error> { waiting in
      question { answer in
        waiting.yield(with: answer)
        waiting.finish()
      }
    }
    for try await value in answers { return value }
    throw CancellationError()
  }

  /// Runs `done` once the service has answered every call so far, or after `limit` seconds. For the extension,
  /// which iOS may end or suspend as soon as it reports a stop or a sleep: a call still queued then would be lost.
  /// `sent`: once every alert so far is handed to the service, answered or not.
  static func afterAnswers(sent: Bool = false, within limit: TimeInterval = 2, _ done: @escaping () -> Void) {
    let lock = NSLock()
    var waiting: (() -> Void)? = done
    let finish = {
      let done = lock.withLock { defer { waiting = nil }; return waiting }
      done?()
    }
    (sent ? unsent : unanswered).notify(queue: .global(qos: .userInitiated), execute: finish)
    DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + limit, execute: finish)
  }
}

/// Tells the user when the VPN stops without their action. While the tunnel runs, the
/// extension keeps a delayed alert pending and pushes it back, so an extension that iOS
/// ends (memory limit, crash, update) still alerts unless a restarted tunnel clears it.
enum IOSConnectionAlerts {
  static let identifier = "elarni.connection.lost"
  // The pending alert must outlive several refreshes; a missed one is not a disconnect.
  static let refreshSeconds: TimeInterval = 60
  private static let armSeconds: TimeInterval = 180
  // Settable so unit tests can use their own folder; a build without the App Group has none.
  static var directory: URL? = IOSPlatform.containerURL

  static func arm() {
    schedule(String(localized: "Elarni disconnected"), String(localized: "The VPN stopped unexpectedly. Open Elarni to reconnect."), after: armSeconds)
  }

  // Whether the app is starting a tunnel, whether a removal's turn came meanwhile, and how many tunnels came up.
  private static let tunnels = OSAllocatedUnfairLock(initialState: (starting: false, leftOut: false, up: 0))

  /// For the app, before the tunnel it starts can arm its alert. That one replaces any older alert, and a removal
  /// still queued would take it: the removal is left out when the tunnel comes up, and only then.
  static func tunnelStarts() { tunnels.withLock { $0.starting = true } }

  static func tunnelStarted(_ up: Bool) {
    let leftOut = tunnels.withLock { now in
      defer { now = (false, false, now.up + (up ? 1 : 0)) }
      return now.leftOut && !up
    }
    if leftOut { disarm() }
  }

  static func disarm() {
    let up = tunnels.withLock { $0.up }
    IOSNotifications.removePending([identifier]) { tunnels.withLock { now in
      guard now.up == up else { return false }
      if now.starting { now.leftOut = true }
      return !now.starting
    } }
  }

  /// A new tunnel's alert replaces any pending one, and goes first: nothing may hold it up. Then shown alerts go.
  static func connected() {
    forgetUserStop()
    arm()
    IOSNotifications.removeDelivered([identifier])
  }

  /// For the app, before it starts a tunnel the user asked for.
  static func clear() {
    disarm()
    forgetUserStop()
    // What a tunnel that came up since has shown stays.
    let up = tunnels.withLock { $0.up }
    IOSNotifications.removeDelivered([identifier]) { tunnels.withLock { $0.up == up } }
    IOSOnDemandRestart.forget()
  }

  /// For the extension, when the user stops the tunnel. A stop with iOS's own VPN switch
  /// (Settings, Control Center) is the user's, as Stop in the app is: the app reports no lost connection.
  static func userStopped() {
    guard let file = directory?.appendingPathComponent("user-stop") else { return }
    try? Data().write(to: file, options: .atomic)
  }

  /// Whether the user stopped the last tunnel outside the app.
  static func stoppedByUser() -> Bool {
    guard let directory else { return false }
    return FileManager.default.fileExists(atPath: directory.appendingPathComponent("user-stop").path)
  }

  /// With a new tunnel and after the app's own stop: neither is a stop with iOS's switch.
  static func forgetUserStop() {
    if let file = directory?.appendingPathComponent("user-stop") { try? FileManager.default.removeItem(at: file) }
  }

  /// Short delay so an On Demand restart can clear the alert before it shows.
  static func stopped(_ cause: String) {
    schedule(String(localized: "Elarni disconnected"), String(localized: "iOS stopped the VPN because \(cause). Open Elarni to reconnect."), after: 15)
  }

  static func failed() {
    schedule(String(localized: "Elarni connection lost"), String(localized: "Traffic inside the VPN’s routes is blocked until the VPN reconnects. Open Elarni to reconnect."), after: 1)
  }

  // One identifier: each alert replaces the pending one instead of stacking.
  private static func schedule(_ title: String, _ body: String, after seconds: TimeInterval) {
    let content = UNMutableNotificationContent()
    content.title = title
    content.body = body
    content.sound = .default
    let trigger = UNTimeIntervalNotificationTrigger(timeInterval: seconds, repeats: false)
    IOSNotifications.add(UNNotificationRequest(identifier: identifier, content: content, trigger: trigger))
  }
}

/// iOS starts a VPN with On Demand again when its own VPN switch (Settings, Control Center) stops it,
/// and only the app can turn On Demand off. The app notes whether On Demand is armed, the extension
/// notes such a stop, and the restarted extension tells the user how to turn the VPN off.
enum IOSOnDemandRestart {
  static let identifier = "elarni.ondemand.restart"
  static let category = "elarni.ondemand"
  static let turnOff = "elarni.ondemand.turnoff"
  /// On Demand restarts a stopped VPN with the next connection an app opens; a later start is the user's own.
  static let window: TimeInterval = 60
  // Settable so unit tests can use their own folder; a build without the App Group has none.
  static var directory: URL? = IOSPlatform.containerURL

  static func armed(in directory: URL? = IOSOnDemandRestart.directory) -> Bool {
    guard let directory else { return false }
    return FileManager.default.fileExists(atPath: directory.appendingPathComponent("on-demand-armed").path)
  }

  /// For the app, with each change of the VPN configuration's On Demand state.
  static func setArmed(_ armed: Bool, in directory: URL? = IOSOnDemandRestart.directory) {
    guard let file = directory?.appendingPathComponent("on-demand-armed") else { return }
    if armed { try? Data().write(to: file, options: .atomic) } else { try? FileManager.default.removeItem(at: file) }
  }

  /// For the extension, when the user stops the tunnel. The app turns On Demand off before its own stop.
  static func userStopped(now: Date = Date(), in directory: URL? = IOSOnDemandRestart.directory) {
    guard armed(in: directory), let file = directory?.appendingPathComponent("on-demand-user-stop") else { return }
    try? Data(String(now.timeIntervalSince1970).utf8).write(to: file, options: .atomic)
  }

  /// For the extension, when a tunnel has started: whether On Demand undid the user's stop.
  static func restarted(now: Date = Date(), in directory: URL? = IOSOnDemandRestart.directory) -> Bool {
    guard let file = directory?.appendingPathComponent("on-demand-user-stop"),
          let text = try? String(contentsOf: file, encoding: .utf8), let stopped = Double(text) else { return false }
    try? FileManager.default.removeItem(at: file)
    return armed(in: directory) && (0..<window).contains(now.timeIntervalSince1970 - stopped)
  }

  /// For the app, before it starts a tunnel the user asked for and after its own stop.
  static func forget(in directory: URL? = IOSOnDemandRestart.directory) {
    if let file = directory?.appendingPathComponent("on-demand-user-stop") { try? FileManager.default.removeItem(at: file) }
    IOSNotifications.removeDelivered([identifier])
  }

  /// The app handles Turn Off; the extension registers it too, for an app not opened since its update.
  static func registerActions() {
    // Not from a locked iPhone: whoever holds it could otherwise take the VPN down.
    let action = UNNotificationAction(identifier: turnOff, title: String(localized: "Turn Off"), options: [.authenticationRequired])
    IOSNotifications.setCategories([
      UNNotificationCategory(identifier: category, actions: [action], intentIdentifiers: [])])
  }

  static func notify() {
    registerActions()
    let content = UNMutableNotificationContent()
    content.title = String(localized: "Elarni reconnected")
    content.body = String(localized: "iOS’s VPN switch cannot stop Elarni while On Demand is on. Touch and hold this notification and tap Turn Off, or stop the VPN in Elarni.")
    content.sound = .default
    content.categoryIdentifier = category
    IOSNotifications.add(UNNotificationRequest(identifier: identifier, content: content, trigger: nil))
  }
}

enum IOSPlatformError: LocalizedError {
  case signingRequired
  var errorDescription: String? {
    String(localized: "Configure the app and VPN extension with the same Apple Developer team, App Group, and Keychain group in Xcode.")
  }
}
