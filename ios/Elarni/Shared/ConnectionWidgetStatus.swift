import Foundation
import NetworkExtension
import WidgetKit

/// The Home Screen and Lock Screen widget's state and texts, built into the app, tunnel extension and widget extension.
/// The app and tunnel extension save the selected server's name and live VPN state in the App Group; the widget and
/// Control Center toggle read from that shared state rather than calling `NETunnelProviderManager.loadAllFromPreferences()`.
enum ConnectionWidgetStatus {
  static let kind = "ConnectionStatus"
  static let controlKind = "com.elarni.ios.connection"
  private static let serverKey = "ElarniSelectedServerName"
  private static let stateKey = "ElarniConnectionState"

  enum State: String, Equatable { case connected, connecting, disconnected }

  struct Presentation: Equatable {
    let status: String
    let server: String
    let action: String
    /// What the button asks for: true connects, false disconnects.
    let connects: Bool
  }

  /// As the Control Center toggle: a VPN that runs or starts counts, a stopping one does not.
  static func state(_ statuses: [NEVPNStatus]) -> State {
    if statuses.contains(.connected) { return .connected }
    return statuses.contains { $0 == .connecting || $0 == .reasserting } ? .connecting : .disconnected
  }

  static func presentation(state: State, server: String?) -> Presentation {
    let name = server.flatMap { $0.isEmpty ? nil : $0 } ?? String(localized: "No server selected")
    switch state {
    case .connected: return Presentation(status: String(localized: "Connected"), server: name, action: String(localized: "Disconnect"), connects: false)
    case .connecting: return Presentation(status: String(localized: "Connecting…"), server: name, action: String(localized: "Disconnect"), connects: false)
    case .disconnected: return Presentation(status: String(localized: "Disconnected"), server: name, action: String(localized: "Connect"), connects: true)
    }
  }

  private static var defaults: UserDefaults? {
    UserDefaults(suiteName: Bundle.main.object(forInfoDictionaryKey: "ElarniAppGroup") as? String ?? "group.com.elarni.ios")
  }

  static var serverName: String? { defaults?.string(forKey: serverKey) }

  static var currentState: State {
    state(in: defaults)
  }

  static var isActive: Bool {
    currentState != .disconnected
  }

  static func state(in store: UserDefaults?) -> State {
    store?.string(forKey: stateKey).flatMap(State.init(rawValue:)) ?? .disconnected
  }

  /// The app's side: saves a changed name, nil for none, and has the widget redraw.
  static func publish(serverName name: String?, in store: UserDefaults? = defaults) {
    guard let store, store.string(forKey: serverKey) != name else { return }
    store.set(name, forKey: serverKey)
    WidgetCenter.shared.reloadTimelines(ofKind: kind)
  }

  /// The app and tunnel extension's side: saves live connection state and refreshes widgets & Control Center.
  static func publish(state next: State, in store: UserDefaults? = defaults) {
    guard let store else { return }
    let previous = store.string(forKey: stateKey).flatMap(State.init(rawValue:))
    guard previous != next else { return }
    store.set(next.rawValue, forKey: stateKey)
    WidgetCenter.shared.reloadTimelines(ofKind: kind)
    let wasActive = (previous ?? .disconnected) != .disconnected
    let nowActive = next != .disconnected
    if wasActive != nowActive {
      ControlCenter.shared.reloadControls(ofKind: controlKind)
    }
  }
}
