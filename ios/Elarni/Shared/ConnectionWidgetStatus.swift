import Darwin
import Foundation
import NetworkExtension
import WidgetKit

/// The Home Screen and Lock Screen widget's state and texts, built into the app, tunnel extension and widget extension.
/// The app and tunnel extension save the selected server's name and live VPN state with a verifiable boot session ID
/// and monotonic heartbeat timestamp in the App Group; the widget and Control Center toggle verify freshness instead
/// of calling `NETunnelProviderManager.loadAllFromPreferences()` or trusting an expired `.connected` state after
/// an unclean provider exit or reboot.
enum ConnectionWidgetStatus {
  static let kind = "ConnectionStatus"
  static let controlKind = "com.elarni.ios.connection"
  private static let serverKey = "ElarniSelectedServerName"
  private static let stateKey = "ElarniConnectionState"
  private static let bootIDKey = "ElarniConnectionBootID"
  private static let uptimeKey = "ElarniConnectionUptime"

  /// How often the running iOS PacketTunnelProvider refreshes its shared lease in UserDefaults (no WidgetKit reload).
  static let heartbeatInterval: TimeInterval = 60
  /// Maximum awake age before an unrefreshed active state is treated as stale/unknown after an unclean provider exit.
  static let connectedTTL: TimeInterval = 5 * 60
  static let connectingTTL: TimeInterval = 2 * 60

  /// `serverUnused`: connected, but the configuration sends everything Direct and the user did not choose that.
  enum State: String, Equatable { case connected, serverUnused, connecting, disconnected, unknown }

  struct Presentation: Equatable {
    let status: String
    let server: String
    let action: String
    /// What the button asks for: true connects, false disconnects.
    let connects: Bool
  }

  /// Kernel boot session UUID (changes on every device reboot); readable from app, tunnel, and widget extensions.
  static let currentBootID: String = {
    var size = 0
    guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 1 else {
      return "boot-unavailable"
    }
    var buffer = [CChar](repeating: 0, count: size)
    guard sysctlbyname("kern.bootsessionuuid", &buffer, &size, nil, 0) == 0 else {
      return "boot-unavailable"
    }
    return String(cString: buffer)
  }()

  private static func ttl(for state: State) -> TimeInterval {
    switch state {
    case .connected, .serverUnused: connectedTTL
    case .connecting: connectingTTL
    case .disconnected, .unknown: .infinity
    }
  }

  /// As the Control Center toggle: a VPN that runs or starts counts, a stopping one does not.
  static func state(_ statuses: [NEVPNStatus]) -> State {
    if statuses.contains(.connected) { return .connected }
    return statuses.contains { $0 == .connecting || $0 == .reasserting } ? .connecting : .disconnected
  }

  /// A running provider's reserve group whose core found no server that answers is not connected: it shows as a
  /// failed provider does, until its core has a server again (IOSVPNController.groupExhausted).
  static func state(_ statuses: [NEVPNStatus], groupExhausted: Bool, serverUnused: Bool = false) -> State {
    let state = state(statuses)
    guard state == .connected else { return state }
    return groupExhausted ? .connecting : serverUnused ? .serverUnused : .connected
  }

  /// Whether the VPN runs or starts, which Disconnect ends.
  private static func active(_ state: State) -> Bool { [.connected, .serverUnused, .connecting].contains(state) }

  static func presentation(state: State, server: String?) -> Presentation {
    let name = server.flatMap { $0.isEmpty ? nil : $0 } ?? String(localized: "No server selected")
    switch state {
    case .connected: return Presentation(status: String(localized: "Connected"), server: name, action: String(localized: "Disconnect"), connects: false)
    case .serverUnused: return Presentation(status: String(localized: "Server not used"), server: name, action: String(localized: "Disconnect"), connects: false)
    case .connecting: return Presentation(status: String(localized: "Connecting…"), server: name, action: String(localized: "Disconnect"), connects: false)
    case .disconnected: return Presentation(status: String(localized: "Disconnected"), server: name, action: String(localized: "Connect"), connects: true)
    case .unknown: return Presentation(status: String(localized: "Status unavailable"), server: name, action: String(localized: "Connect"), connects: true)
    }
  }

  private static var defaults: UserDefaults? {
    UserDefaults(suiteName: Bundle.main.object(forInfoDictionaryKey: "ElarniAppGroup") as? String ?? "group.com.elarni.ios")
  }

  static var serverName: String? { defaults?.string(forKey: serverKey) }

  static var currentState: State {
    state(in: defaults)
  }

  static var isActive: Bool { active(currentState) }

  static func state(
    in store: UserDefaults?,
    nowUptime: TimeInterval = ProcessInfo.processInfo.systemUptime,
    bootID: String = currentBootID
  ) -> State {
    guard let store, let raw = store.string(forKey: stateKey),
          let stored = State(rawValue: raw) else {
      return .disconnected
    }
    switch stored {
    case .disconnected, .unknown:
      return stored
    case .connected, .serverUnused, .connecting:
      guard let storedBoot = store.string(forKey: bootIDKey), storedBoot == bootID,
            let publishedUptime = store.object(forKey: uptimeKey) as? Double else {
        return .unknown
      }
      let age = nowUptime - publishedUptime
      guard age >= -5, age <= ttl(for: stored) else {
        return .unknown
      }
      return stored
    }
  }

  /// The app's side: saves a changed name, nil for none, and has the widget redraw.
  static func publish(serverName name: String?, in store: UserDefaults? = defaults) {
    guard let store, store.string(forKey: serverKey) != name else { return }
    store.set(name, forKey: serverKey)
    WidgetCenter.shared.reloadTimelines(ofKind: kind)
  }

  /// Refreshes the active lease timestamp without consuming WidgetKit's daily timeline reload budget.
  static func heartbeat(
    state current: State,
    in store: UserDefaults? = defaults,
    nowUptime: TimeInterval = ProcessInfo.processInfo.systemUptime,
    bootID: String = currentBootID
  ) {
    publish(state: current, in: store, nowUptime: nowUptime, bootID: bootID, reload: false)
  }

  /// The app and tunnel extension's side: saves live connection state with boot & uptime freshness metadata.
  static func publish(
    state next: State,
    in store: UserDefaults? = defaults,
    nowUptime: TimeInterval = ProcessInfo.processInfo.systemUptime,
    bootID: String = currentBootID,
    reload: Bool = true
  ) {
    guard let store else { return }
    let previousEffective = state(in: store, nowUptime: nowUptime, bootID: bootID)
    store.set(next.rawValue, forKey: stateKey)
    store.set(bootID, forKey: bootIDKey)
    store.set(nowUptime, forKey: uptimeKey)
    guard reload, previousEffective != next else { return }
    WidgetCenter.shared.reloadTimelines(ofKind: kind)
    if active(previousEffective) != active(next) {
      ControlCenter.shared.reloadControls(ofKind: controlKind)
    }
  }
}
