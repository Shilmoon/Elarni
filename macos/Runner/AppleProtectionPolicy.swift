import Foundation
import NetworkExtension

/// Apple kill switch level derived from `includeAllNetworks` (Strict) and `protectOnFailure` (Standard).
/// Legacy saved records with `includeAllNetworks == true` always resolve to `.strict` regardless of
/// `protectOnFailure`.
enum AppleKillSwitchLevel: String, Codable, Equatable, CaseIterable {
  case off
  case standard
  case strict

  static func level(includeAllNetworks: Bool, protectOnFailure: Bool?) -> AppleKillSwitchLevel {
    AppleProtectionPolicy.level(
      includeAllNetworks: includeAllNetworks,
      protectOnFailure: protectOnFailure
    )
  }

  static func flags(for level: AppleKillSwitchLevel) -> (includeAllNetworks: Bool, protectOnFailure: Bool?) {
    AppleProtectionPolicy.flags(for: level)
  }

  static func retainsProtection(includeAllNetworks: Bool, protectOnFailure: Bool?) -> Bool {
    AppleProtectionPolicy.retainsProtection(
      includeAllNetworks: includeAllNetworks,
      protectOnFailure: protectOnFailure
    )
  }
}

/// Shared protection, route-enforcement, sleep, and On Demand settings projected identically onto
/// `NETunnelProviderProtocol` / `NEVPNProtocol` on macOS and iOS.
struct AppleProtectionSettings: Equatable {
  var includeAllNetworks: Bool
  var protectOnFailure: Bool?
  var enforceRoutes: Bool
  var disconnectOnSleep: Bool
  var onDemandEnabled: Bool
  var connectOnUntrustedWiFi: Bool
  var trustedWiFiNetworks: [String]

  var killSwitchLevel: AppleKillSwitchLevel {
    AppleProtectionPolicy.level(
      includeAllNetworks: includeAllNetworks,
      protectOnFailure: protectOnFailure
    )
  }

  var retainsProtection: Bool {
    AppleProtectionPolicy.retainsProtection(
      includeAllNetworks: includeAllNetworks,
      protectOnFailure: protectOnFailure
    )
  }

  /// Projects `includeAllNetworks`, `enforceRoutes`, and `disconnectOnSleep` identically on macOS and iOS.
  func apply(to tunnel: NEVPNProtocol) {
    tunnel.includeAllNetworks = includeAllNetworks
    tunnel.enforceRoutes = enforceRoutes
    tunnel.disconnectOnSleep = disconnectOnSleep
  }

  /// Whether `tunnel` already carries the projected protection flags.
  func matches(_ tunnel: NEVPNProtocol) -> Bool {
    tunnel.includeAllNetworks == includeAllNetworks &&
      tunnel.enforceRoutes == enforceRoutes &&
      tunnel.disconnectOnSleep == disconnectOnSleep
  }
}

/// Pure-Swift (FFI-free) protection, On Demand rule selection, and Wi-Fi trust policy shared by macOS and iOS.
enum AppleProtectionPolicy {
  /// Derives the single kill switch level from the persisted flags.
  /// `includeAllNetworks == true` is always `.strict`, preserving legacy records regardless of `protectOnFailure`.
  static func level(includeAllNetworks: Bool, protectOnFailure: Bool?) -> AppleKillSwitchLevel {
    includeAllNetworks ? .strict : protectOnFailure == true ? .standard : .off
  }

  /// Maps a single kill switch level back to the persisted flags.
  /// `.off` clears `protectOnFailure` to `nil` so older builds omit the key on save.
  static func flags(for level: AppleKillSwitchLevel) -> (includeAllNetworks: Bool, protectOnFailure: Bool?) {
    switch level {
    case .off: return (false, nil)
    case .standard: return (false, true)
    case .strict: return (true, true)
    }
  }

  /// Whether failure protection is retained at either level (`.strict` or `.standard`).
  static func retainsProtection(includeAllNetworks: Bool, protectOnFailure: Bool?) -> Bool {
    includeAllNetworks || protectOnFailure == true
  }

  /// Whether automatic provider teardown/restart is safe: never while failure protection is enabled in
  /// settings or `includeAllNetworks` is active on the installed VPN profile.
  static func allowsAutomaticProviderRestart(
    includeAllNetworks: Bool,
    protectOnFailure: Bool?,
    installedIncludeAllNetworks: Bool
  ) -> Bool {
    !retainsProtection(includeAllNetworks: includeAllNetworks, protectOnFailure: protectOnFailure)
      && !installedIncludeAllNetworks
  }

  /// Whether Connect on untrusted Wi-Fi may arm its On Demand rules right now:
  /// - Requires `connectOnUntrustedWiFi` enabled and the command coordinator armed (manual Stop disarms until
  ///   the next Connect or toggle-on, surviving relaunch via persisted revision).
  /// - While the user intends to be connected and automatic recovery is enabled, recovery owns tunnel restarts
  ///   so Wi-Fi On Demand stands down.
  static func isUntrustedWiFiArmed(
    connectOnUntrustedWiFi: Bool,
    coordinatorArmed: Bool,
    intentConnected: Bool,
    recoveryEnabled: Bool
  ) -> Bool {
    connectOnUntrustedWiFi && coordinatorArmed && (!intentConnected || !recoveryEnabled)
  }

  /// Selects the `NEOnDemandRule` list for the current connection intent, protection flags, and Wi-Fi policy.
  /// - When `allowOnDemand` is true and either `onDemandEnabled` or `retainsProtection` holds, installs one
  ///   unconditional `.connect` rule matching `.any` interface so the OS replaces a dead provider.
  /// - Otherwise, when `connectOnUntrustedWiFi` and `untrustedWiFiArmed` hold, installs
  ///   `TunnelCommandCoordinator.untrustedWiFiRules(trusted:)`.
  /// - Otherwise installs no On Demand rules (On Demand disabled).
  static func onDemandRules(
    allowOnDemand: Bool,
    onDemandEnabled: Bool,
    retainsProtection: Bool,
    connectOnUntrustedWiFi: Bool,
    untrustedWiFiArmed: Bool,
    trustedWiFiNetworks: [String]
  ) -> [NEOnDemandRule] {
    if allowOnDemand && (onDemandEnabled || retainsProtection) {
      let rule = NEOnDemandRuleConnect()
      rule.interfaceTypeMatch = .any
      return [rule]
    }
    if connectOnUntrustedWiFi && untrustedWiFiArmed {
      return TunnelCommandCoordinator.untrustedWiFiRules(trusted: trustedWiFiNetworks)
    }
    return []
  }

  static func onDemandRules(
    allowOnDemand: Bool,
    settings: AppleProtectionSettings,
    untrustedWiFiArmed: Bool
  ) -> [NEOnDemandRule] {
    onDemandRules(
      allowOnDemand: allowOnDemand,
      onDemandEnabled: settings.onDemandEnabled,
      retainsProtection: settings.retainsProtection,
      connectOnUntrustedWiFi: settings.connectOnUntrustedWiFi,
      untrustedWiFiArmed: untrustedWiFiArmed,
      trustedWiFiNetworks: settings.trustedWiFiNetworks
    )
  }

  /// Whether joining a Wi-Fi network with `ssid` should trigger a connection.
  /// An unavailable/hidden SSID (`nil`) counts as untrusted; an empty `trusted` list trusts nothing.
  static func shouldConnectOnWiFi(ssid: String?, trusted: [String]) -> Bool {
    guard let ssid else { return true }
    return !trusted.contains(ssid)
  }
}
