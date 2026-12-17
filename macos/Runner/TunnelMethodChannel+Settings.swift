import CryptoKit
import AppKit
import Darwin
import FlutterMacOS
import Foundation
import Network
import NetworkExtension
import ServiceManagement

// Tunnel settings, their persistence and on-demand rules.
extension TunnelMethodChannel {
  @MainActor
  func apply(settings: AppTunnelSettings) async throws -> [String: Any] {
    try Task.checkCancellation()
    try settings.validateRoutePolicy()
    let previous = settingsStore.current
    // Neither the refresh interval nor the log level is part of the tunnel plan.
    var previousWithNewPreferences = previous
    previousWithNewPreferences.subscriptionAutoUpdateHours = settings.subscriptionAutoUpdateHours
    previousWithNewPreferences.logLevel = settings.logLevel
    if settings != previous, settings == previousWithNewPreferences {
      try settingsStore.save(settings)
      writeLogLevel(settings.logLevel)
      return settings.channelMap
    }
    let selected = try? await loadManager()
    try Task.checkCancellation()
    let status = selected?.connection.status
    let active = status == .connected || status == .reasserting
    let settling = status == .connecting || status == .disconnecting
    var connectionSettings = settings
    connectionSettings.onDemandEnabled = previous.onDemandEnabled
    connectionSettings.connectOnUntrustedWiFi = previous.connectOnUntrustedWiFi
    connectionSettings.trustedWiFiNetworks = previous.trustedWiFiNetworks
    connectionSettings.subscriptionAutoUpdateHours = previous.subscriptionAutoUpdateHours
    connectionSettings.logLevel = previous.logLevel
    connectionSettings.protectOnFailure = previous.protectOnFailure
    // A change of On Demand, trusted networks or protectOnFailure alone leaves the plan and the listeners to a
    // tunnel that runs, starts or stops: a starting core may already hold its port, and may be reading the plan.
    let policyOnly = (active || settling) && connectionSettings == previous
    // The provider reads its plan only when it starts, so a reconnecting tunnel restarts as a connected one does.
    let reconnect = active && !policyOnly
    if active && commands.intent != .connected { throw RunnerTunnelError.connectionIntentRequired }
    // Whether a tunnel that is starting or stopping reads the new plan depends on timing. A start can go on
    // failing, so that refusal says the way out: wait until it connects, or disconnect first.
    if settling && !policyOnly {
      throw status == .connecting ? RunnerTunnelError.settingsBusyConnecting : RunnerTunnelError.busy
    }
    // Settings the new plan cannot carry (missing/chained per-app server, oversized plan, or
    // newly chosen occupied listener port) fail before the tunnel stops.
    if reconnect {
      let store = try subscriptionStore()
      _ = try connectionPlanSettings(settings, store: store)
      if let selectedID = store.selectedNodeID(),
         let secretRef = try? store.outboundRef(nodeID: selectedID) {
        let revision = try? store.routing.runtimeRevision(subscriptionID: store.subscriptionID(nodeID: selectedID))
        _ = try makePlan(secretRef: secretRef, routingRevision: revision, settings: settings)
      }
      var occupied: Set<Int> = [previous.socksPort]
      if previous.httpInboundEnabled { occupied.insert(previous.httpPort) }
      try settings.checkListenerPorts(excluding: occupied)
    }
    if reconnect, selected != nil {
      // Cancel any in-flight health check and drop stale core failover before stopping the tunnel,
      // then suppress spurious recovery while intentionally stopped and reschedule once back up.
      coreFailover = nil
      invalidateAutomation()
      providerRestartDepth += 1
    }
    defer {
      if reconnect, selected != nil {
        providerRestartDepth -= 1
        coreFailover = nil
        invalidateAutomation()
        if providerRestartDepth == 0 { scheduleAutomation(immediate: true) }
      }
    }
    if reconnect, let selected { try await stopForRestart(selected) }
    if settings.connectOnUntrustedWiFi && !previous.connectOnUntrustedWiFi { commands.armUntrustedWiFi() }
    do {
      if !policyOnly { try settings.checkListenerPorts() }
      try settingsStore.save(settings)
      writeLogLevel(settings.logLevel)
      // The selected server's plan carries its own IP preference and backend; rewriting it with global settings breaks both.
      var synchronized = false
      if !policyOnly, let store = try? subscriptionStore(), store.selectedNodeID() != nil {
        try await synchronizeSelectedPlan(store)
        synchronized = true
      }
      try await applyOnDemand(settings.onDemandEnabled, updatePlan: !policyOnly && !synchronized)
      if reconnect {
        try await connect(automatic: false)
        // A tunnel that was reconnecting is waited for too: a new plan that fails to start restores the old settings.
        try await waitForConnected()
      }
      return settings.channelMap
    } catch {
      try Task.checkCancellation()
      try? settingsStore.save(previous)
      writeLogLevel(previous.logLevel)
      var restored = false
      if !policyOnly, let store = try? subscriptionStore(), store.selectedNodeID() != nil {
        restored = (try? await synchronizeSelectedPlan(store)) != nil
      }
      try? await applyOnDemand(previous.onDemandEnabled, updatePlan: !policyOnly && !restored)
      if reconnect {
        try? await connect(automatic: false)
        try? await waitForConnected()
      }
      throw error
    }
  }

  /// The provider's settings: a per-app server target names its server's keychain entry. Without
  /// one of those servers, the error names every rule routed through one that is gone. A server that
  /// dials through another one cannot be a target, since the provider builds a target's outbound alone;
  /// that error names every rule routed through such a server. A catalog that cannot be read fails as it is.
  func connectionPlanSettings(_ settings: AppTunnelSettings,
                              store: @autoclosure () throws -> SubscriptionStore) throws -> [String: Any] {
    try settings.validate()
    var map = settings.connectionPlanMap
    guard (settings.perAppMode ?? "off") != "off", !settings.perAppTargets.isEmpty else { return map }
    var targets = settings.perAppTargets.filter { !$0.value.hasPrefix("node:") }
    let servers = settings.perAppTargets.filter { $0.value.hasPrefix("node:") }.mapValues { String($0.dropFirst(5)) }
    guard !servers.isEmpty else {
      map["perAppTargets"] = targets
      return map
    }
    // Read once, before the rules: an unreadable catalog is no server that is gone.
    let catalog = try store()
    var missing: Set<String> = []
    for (rule, node) in servers {
      do { targets[rule] = "server:" + (try catalog.outboundRef(nodeID: node)) }
      catch SubscriptionError.notFound { missing.insert(rule) }
    }
    // In the order of the app list, each rule once.
    func named(_ rules: Set<String>) -> [String] {
      var named: Set<String> = []
      return (settings.perAppProcesses ?? []).filter { rules.contains($0) && named.insert($0).inserted }
    }
    guard missing.isEmpty else { throw RunnerTunnelError.perAppTargetMissing(named(missing)) }
    var loadedServers: [String: Any] = [:]
    var failedNodes: Set<String> = []
    var eligibilityRules: [(id: String, serverID: String)] = []
    for (rule, node) in servers {
      if failedNodes.contains(node) { continue }
      if loadedServers[node] == nil {
        guard let config = try? catalog.outbound(nodeID: node) else {
          failedNodes.insert(node)
          continue
        }
        loadedServers[node] = config
      }
      eligibilityRules.append((id: rule, serverID: node))
    }
    let chained = Set(
      try RoutingDomainDecoder.perAppTargetEligibility(
        servers: loadedServers,
        rules: eligibilityRules
      ).chained
    )
    guard chained.isEmpty else { throw RunnerTunnelError.perAppTargetChained(named(chained)) }
    map["perAppTargets"] = targets
    return map
  }

  /// Whether `config`'s first outbound dials through another server, delegated to the shared
  /// `SubscriptionStore.outboundDialsThrough(_:)` classifier used on both macOS and iOS.
  static func outboundDialsThrough(_ config: [String: Any]) -> Bool {
    SubscriptionStore.outboundDialsThrough(config)
  }
  /// Per-app server targets whose server is missing or dials through another server.
  func perAppBrokenTargets(store: SubscriptionStore) -> (missing: Set<String>, chained: Set<String>) {
    let settings = settingsStore.current
    guard (settings.perAppMode ?? "off") != "off", !settings.perAppTargets.isEmpty else { return ([], []) }
    var missing: Set<String> = []
    var loadedServers: [String: Any] = [:]
    var failedNodes: Set<String> = []
    var eligibilityRules: [(id: String, serverID: String)] = []
    for (rule, target) in settings.perAppTargets where target.hasPrefix("node:") {
      let node = String(target.dropFirst(5))
      do { _ = try store.outboundRef(nodeID: node) }
      catch SubscriptionError.notFound { missing.insert(rule); continue }
      catch { continue }
      if failedNodes.contains(node) { continue }
      if loadedServers[node] == nil {
        guard let config = try? store.outbound(nodeID: node) else {
          failedNodes.insert(node)
          continue
        }
        loadedServers[node] = config
      }
      eligibilityRules.append((id: rule, serverID: node))
    }
    let chained = (try? RoutingDomainDecoder.perAppTargetEligibility(
      servers: loadedServers,
      rules: eligibilityRules
    ).chained) ?? []
    return (missing, Set(chained))
  }

  @MainActor
  private func applyOnDemand(_ enabled: Bool, updatePlan: Bool = true) async throws {
    try Task.checkCancellation()
    let manager = try await loadManager()
    try Task.checkCancellation()
    var configurationChanged = false
    if let tunnelProtocol = manager.protocolConfiguration {
      if updatePlan, let provider = tunnelProtocol as? NETunnelProviderProtocol,
         let payload = provider.providerConfiguration?["planPayload"] as? Data,
         var plan = try JSONSerialization.jsonObject(with: payload) as? [String: Any] {
        plan["settings"] = try connectionPlanSettings(settingsStore.current, store: subscriptionStore())
        plan["socksPort"] = settingsStore.current.socksPort
        plan["backend"] = settingsStore.current.xrayTunEnabled ? "xrayTun" : "nativeTun2Proxy"
        let updated = try JSONSerialization.data(withJSONObject: plan, options: [.sortedKeys])
        guard updated.count <= AppTunnelSettings.maxPlanPayloadBytes else {
          throw RunnerTunnelError.invalidSettings
        }
        var configuration = provider.providerConfiguration ?? [:]
        configuration["planPayload"] = updated
        configuration["planDigest"] = Data(SHA256.hash(data: updated))
        configurationChanged = (provider.providerConfiguration as NSDictionary?)?
          .isEqual(to: configuration) != true
        provider.providerConfiguration = configuration
      }
      configurationChanged = configurationChanged ||
        !settingsStore.current.protectionSettings.matches(tunnelProtocol)
      settingsStore.current.apply(to: tunnelProtocol)
    }
    try await setOnDemand(manager,
      enabled: enabled && commands.intent == .connected && !automationConfiguration.enabled,
      retainingProtection: commands.intent == .connected && settingsStore.current.retainsProtection,
      configurationChanged: configurationChanged, untrustedWiFi: untrustedWiFiArmed)
  }
}

struct AppTunnelSettings: Codable, Equatable {
  static let defaults = AppTunnelSettings()
  /// Matches TunnelPlanEnvelope's 64 KiB cap in the packet tunnel provider.
  static let maxPlanPayloadBytes = 64 * 1024
  /// Leaves headroom for TunnelPlan wrapper fields and failover metadata inside the 64 KiB envelope.
  static let maxSettingsPayloadBytes = 60 * 1024

  var schemaVersion = 1
  var fragmentationEnabled = false
  var fragmentPackets: String?
  var fragmentLength: String?
  var fragmentInterval: String?
  var muxEnabled = false
  /// The TLS hello of server connections; nil keeps the one each server's link names.
  var tlsFingerprint: String?
  var preferredIP = "ipv4"
  var profilePreferredIP: String?
  var profileDNSMode: String?
  /// Settings > DNS's own resolvers as the domain's checked JSON text; in force only while profileDNSMode
  /// is "custom", and kept as a draft under another choice.
  var customDNS: String?
  var httpInboundEnabled = false
  var socksPort = 10_890
  var httpPort = 10_891
  var allowLAN = false
  var inboundAuthEnabled = false
  var inboundCredentialRef: String?
  var onDemandEnabled = false
  /// Joining a Wi-Fi network whose name is not in trustedWiFiNetworks connects, through On Demand.
  var connectOnUntrustedWiFi = false
  var trustedWiFiNetworks: [String] = []
  var subscriptionAutoUpdateHours = 4
  var enforceRoutes = false
  var includeAllNetworks = false
  /// A failed tunnel keeps its routes and its On Demand Connect rule, and the app never stops it by itself,
  /// without Include all networks. Not part of the plan: turning it on or off changes only On Demand.
  var protectOnFailure = false
  var disconnectOnSleep = false
  var useDNSFromJSON = true
  var resolveServer = false
  var xrayTunEnabled = false
  var perAppMode: String?
  var perAppProcesses: [String]?
  /// A listed app's own target: direct, routing, block, node:<server ID> or proxy:<URL>. Apps without one take the mode's.
  var perAppTargets: [String: String] = [:]
  var memoryLimitMB = 0
  var idleTimeoutSeconds = 1800
  var tcpMaxConnections = 2_048
  var udpMaxConnections = 1_024
  var sniffingEnabled = true
  var monitoringEnabled = false
  /// The extension reads it from the shared container, so it is not part of the plan.
  var logLevel = "warning"
  var recordDiagnostics = false
  var hideVPNIcon = false
  var includedRoutes = ["0.0.0.0/0", "::/0"]
  var excludedRoutes: [String] = []

  init() {}

  var protectionSettings: AppleProtectionSettings {
    AppleProtectionSettings(
      includeAllNetworks: includeAllNetworks,
      protectOnFailure: protectOnFailure,
      enforceRoutes: enforceRoutes,
      disconnectOnSleep: disconnectOnSleep,
      onDemandEnabled: onDemandEnabled,
      connectOnUntrustedWiFi: connectOnUntrustedWiFi,
      trustedWiFiNetworks: trustedWiFiNetworks
    )
  }

  var killSwitchLevel: AppleKillSwitchLevel { protectionSettings.killSwitchLevel }

  /// Failure protection at either level: Include all networks (strict) or protectOnFailure (standard). What needs
  /// the OS to force every socket into the tunnel reads includeAllNetworks alone.
  var retainsProtection: Bool { protectionSettings.retainsProtection }

  init(arguments: [String: Any], base: Self? = nil) throws {
    self.init()
    var arguments = arguments
    if base != nil { arguments.removeValue(forKey: "inboundCredentialRef") }
    // Custom DNS arrives as fields and is saved only as the tunnel reads it. An update with anything
    // else, such as text from headless control, is refused rather than read as no resolvers; only a
    // load (no base) reads the stored text.
    switch arguments["customDNS"] {
    case let fields as [String: Any]:
      guard JSONSerialization.isValidJSONObject(fields),
            let data = try? JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys]),
            let text = String(data: data, encoding: .utf8) else {
        throw RunnerTunnelError.invalidSettings
      }
      arguments["customDNS"] = text
    case .none, is NSNull: break
    case is String where base == nil: break
    default: throw RunnerTunnelError.invalidSettings
    }
    var defaultsMap = (base ?? Self.resolvedDefaults()).planMap
    if base == nil,
       arguments["profileDNSMode"] == nil || arguments["profileDNSMode"] is NSNull,
       let legacyDNS = arguments["useDNSFromJSON"] as? NSNumber,
       CFGetTypeID(legacyDNS) == CFBooleanGetTypeID(),
       !legacyDNS.boolValue {
      defaultsMap.removeValue(forKey: "profileDNSMode")
    }
    let merged = defaultsMap.merging(arguments) { _, supplied in supplied }
    guard let data = try? JSONSerialization.data(withJSONObject: merged),
          var value = try? JSONDecoder().decode(Self.self, from: data) else {
      throw RunnerTunnelError.invalidSettings
    }
    if base == nil {
      value.includedRoutes = Self.normalizeLegacyPersistedRoutes(value.includedRoutes)
      value.excludedRoutes = Self.normalizeLegacyPersistedRoutes(value.excludedRoutes)
    }
    guard let routePlan = Self.routePlan(
      includedRoutes: value.includedRoutes,
      excludedRoutes: value.excludedRoutes,
      includeAllNetworks: false,
      hideVPNIcon: value.hideVPNIcon,
      keepDiscovery: value.includeAllNetworks,
      enforceRoutes: false
    ) else {
      throw RunnerTunnelError.invalidSettings
    }
    let legacyUnsupported = base == nil && routePlan.error == "invalidCidr" &&
      Self.allowLegacyUnsupportedRoutes(
        included: value.includedRoutes,
        excluded: value.excludedRoutes,
        hideVPNIcon: value.hideVPNIcon,
        keepDiscovery: value.includeAllNetworks
      )
    guard routePlan.ok || (base == nil && routePlan.error == "noEffectiveRoutes") || legacyUnsupported else {
      throw RunnerTunnelError.invalidSettings
    }
    self = value
    // Migrate inactive legacy per-app rules (e.g. Windows `service:BITS` saved under `perAppMode == "off"`
    // before platform rule validation tightened) without resetting unrelated settings or changing active routing.
    if base == nil, (perAppMode ?? "off") == "off", let existing = perAppProcesses, !existing.isEmpty {
      let kept = existing.filter { rule in
        guard let reply = try? Self.perAppDomainRequest([
          "op": "validateSettings",
          "platform": "macos",
          "mode": "off",
          "processes": [rule],
          "targets": [:],
          "xrayTunEnabled": xrayTunEnabled,
          "socksPort": socksPort,
          "httpPort": httpPort,
          "httpInboundEnabled": httpInboundEnabled,
        ]) else { return true }
        return (reply["ok"] as? Bool) == true
      }
      if kept.count != existing.count {
        let keptSet = Set(kept)
        perAppProcesses = kept
        perAppTargets = perAppTargets.filter { keptSet.contains($0.key) }
      }
    }
    if !legacyUnsupported {
      includedRoutes = routePlan.canonicalIncluded
      excludedRoutes = routePlan.canonicalExcluded
    }
    try validateAndMigrate(initialLoad: base == nil, requireEffectiveRoutes: base != nil, allowLegacyRoutes: legacyUnsupported)
  }

  var routesIPv6: Bool {
    Self.routePlan(
      includedRoutes: includedRoutes,
      excludedRoutes: excludedRoutes,
      includeAllNetworks: false,
      hideVPNIcon: hideVPNIcon,
      keepDiscovery: includeAllNetworks,
      enforceRoutes: false
    )?.routesIPv6 == true
  }

  func validateRoutePolicy() throws {
    guard enforceRoutes else { return }
    guard !includeAllNetworks,
          let plan = Self.routePlan(
            includedRoutes: includedRoutes,
            excludedRoutes: excludedRoutes,
            includeAllNetworks: false,
            hideVPNIcon: hideVPNIcon,
            keepDiscovery: false,
            enforceRoutes: true
          ),
          plan.error != "invalidRouteEnforcement" else {
      throw RunnerTunnelError.invalidRouteEnforcement
    }
  }

  func applyingIPPreference(_ preference: String?) -> AppTunnelSettings {
    guard let preference else { return self }
    var result = self
    result.preferredIP = preference
    result.profilePreferredIP = preference
    return result
  }

  private static func isSchemaV1(_ reply: [String: Any]) -> Bool {
    guard let version = reply["schemaVersion"] as? NSNumber,
          CFGetTypeID(version) != CFBooleanGetTypeID() else { return false }
    return version.intValue == 1 && Double(version.intValue) == version.doubleValue
  }

  private static func isBoolTrue(_ value: Any?) -> Bool {
    guard let flag = value as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID() else { return false }
    return flag.boolValue
  }

  /// Injectable test hook for `settingsPlan`; production defaults to live Rust FFI.
  static var domainPlan: (([String: Any]) throws -> [String: Any])?

  /// Portable settings keys allowed across the Rust `settingsPlan` boundary.
  static let portableKeys: Set<String> = [
    "schemaVersion", "socksPort", "httpPort", "httpInboundEnabled", "allowLAN", "inboundAuthEnabled",
    "subscriptionAutoUpdateHours", "preferredIP", "profilePreferredIP", "profileDNSMode", "useDNSFromJSON",
    "customDNS", "probeMode", "sniffingEnabled", "fragmentationEnabled", "fragmentPackets", "fragmentLength",
    "fragmentInterval", "muxEnabled", "tlsFingerprint", "memoryLimitMB", "idleTimeoutSeconds",
    "tcpMaxConnections", "udpMaxConnections", "logLevel", "includedRoutes", "excludedRoutes", "trustedWiFiNetworks",
  ]

  /// Calls the shared Rust `"settingsPlan"` operation and enforces `schemaVersion == 1`.
  static func settingsPlan(_ payload: [String: Any]) throws -> [String: Any] {
    let reply: [String: Any]
    if let hook = domainPlan {
      reply = try hook(payload)
    } else if let live = try? RoutingDomainDecoder.request("settingsPlan", payload: payload) {
      reply = live
    } else {
      throw RunnerTunnelError.invalidSettings
    }
    guard isSchemaV1(reply) else {
      throw RunnerTunnelError.invalidSettings
    }
    return reply
  }

  /// Resolves portable defaults from Rust `settingsPlan(op: "defaults")`, keeping macOS-only defaults local.
  static func resolvedDefaults() -> AppTunnelSettings {
    var base = AppTunnelSettings()
    guard let portable = try? settingsPlan(["op": "defaults"]) else { return base }
    if let v = portable["socksPort"] as? Int { base.socksPort = v }
    if let v = portable["httpPort"] as? Int { base.httpPort = v }
    if let v = portable["httpInboundEnabled"] as? Bool { base.httpInboundEnabled = v }
    if let v = portable["allowLAN"] as? Bool { base.allowLAN = v }
    if let v = portable["inboundAuthEnabled"] as? Bool { base.inboundAuthEnabled = v }
    if let v = portable["subscriptionAutoUpdateHours"] as? Int { base.subscriptionAutoUpdateHours = v }
    if let v = portable["preferredIP"] as? String { base.preferredIP = v }
    if let v = portable["profilePreferredIP"] as? String, v != "inherit" { base.profilePreferredIP = v }
    if let v = portable["profileDNSMode"] as? String { base.profileDNSMode = v }
    if let v = portable["useDNSFromJSON"] as? Bool { base.useDNSFromJSON = v }
    if let v = portable["sniffingEnabled"] as? Bool { base.sniffingEnabled = v }
    if let v = portable["fragmentationEnabled"] as? Bool { base.fragmentationEnabled = v }
    if let v = portable["fragmentPackets"] as? String { base.fragmentPackets = v }
    if let v = portable["fragmentLength"] as? String { base.fragmentLength = v }
    if let v = portable["fragmentInterval"] as? String { base.fragmentInterval = v }
    if let v = portable["muxEnabled"] as? Bool { base.muxEnabled = v }
    if let v = portable["tlsFingerprint"] as? String, v != "server" { base.tlsFingerprint = v }
    if let v = portable["memoryLimitMB"] as? Int { base.memoryLimitMB = v }
    if let v = portable["idleTimeoutSeconds"] as? Int { base.idleTimeoutSeconds = v }
    if let v = portable["tcpMaxConnections"] as? Int { base.tcpMaxConnections = v }
    if let v = portable["udpMaxConnections"] as? Int { base.udpMaxConnections = v }
    if let v = portable["logLevel"] as? String { base.logLevel = v }
    if let v = portable["includedRoutes"] as? [String] { base.includedRoutes = v }
    if let v = portable["excludedRoutes"] as? [String] { base.excludedRoutes = v }
    if let v = portable["trustedWiFiNetworks"] as? [String] { base.trustedWiFiNetworks = v }
    return base
  }

  /// Portable settings payload with credentials and OS-only fields stripped locally.
  func portableSettingsPayload(allowInvalidCustomDNS: Bool = false) -> [String: Any] {
    var map = planMap.filter { Self.portableKeys.contains($0.key) }
    if let customDNS {
      if let fields = RoutingDomainDecoder.customDNSFields(customDNS) {
        map["customDNS"] = fields
      } else if allowInvalidCustomDNS {
        map["customDNS"] = customDNS
      } else {
        map.removeValue(forKey: "customDNS")
      }
    }
    return map
  }

  private mutating func validateAndMigrate(
    initialLoad: Bool,
    requireEffectiveRoutes: Bool,
    allowLegacyRoutes: Bool = false
  ) throws {
    let reply = try Self.settingsPlan([
      "op": "validate",
      "platform": "macos",
      "settings": portableSettingsPayload(allowInvalidCustomDNS: true),
      "hasCredentials": inboundCredentialRef != nil,
      "initialLoad": initialLoad,
    ])
    guard Self.isBoolTrue(reply["ok"]),
          let normalized = reply["normalized"] as? [String: Any] else {
      throw RunnerTunnelError.invalidSettings
    }
    if initialLoad, Self.isBoolTrue(reply["migratedMemoryLimit"]),
       let migrated = normalized["memoryLimitMB"] as? Int {
      memoryLimitMB = migrated
    }
    if let derived = normalized["useDNSFromJSON"] as? NSNumber,
       CFGetTypeID(derived) == CFBooleanGetTypeID() {
      useDNSFromJSON = derived.boolValue
    }
    if initialLoad, profileDNSMode == nil, !useDNSFromJSON,
       let mode = normalized["profileDNSMode"] as? String {
      profileDNSMode = mode
    }
    if normalized["profilePreferredIP"] == nil {
      profilePreferredIP = nil
    }
    try validateLocal(requireEffectiveRoutes: requireEffectiveRoutes, allowLegacyRoutes: allowLegacyRoutes)
  }

  func validate(requireEffectiveRoutes: Bool = true, allowLegacyRoutes: Bool = false) throws {
    let reply = try Self.settingsPlan([
      "op": "validate",
      "platform": "macos",
      "settings": portableSettingsPayload(allowInvalidCustomDNS: true),
      "hasCredentials": inboundCredentialRef != nil,
      "initialLoad": false,
    ])
    guard Self.isBoolTrue(reply["ok"]) else {
      throw RunnerTunnelError.invalidSettings
    }
    try validateLocal(requireEffectiveRoutes: requireEffectiveRoutes, allowLegacyRoutes: allowLegacyRoutes)
  }

  private func validateLocal(requireEffectiveRoutes: Bool, allowLegacyRoutes: Bool = false) throws {
    guard Set(includedRoutes).count == includedRoutes.count,
          Set(excludedRoutes).count == excludedRoutes.count else {
      throw RunnerTunnelError.invalidSettings
    }
    let perAppReply = try Self.perAppDomainRequest([
      "op": "validateSettings",
      "platform": "macos",
      "mode": perAppMode ?? "off",
      "processes": perAppProcesses ?? [],
      "targets": perAppTargets,
      "xrayTunEnabled": xrayTunEnabled,
      "socksPort": socksPort,
      "httpPort": httpPort,
      "httpInboundEnabled": httpInboundEnabled,
    ])
    let perAppOK = (perAppReply["ok"] as? Bool) == true
    let perAppCause = perAppReply["cause"] as? String
    if !perAppOK && perAppCause != "ownPort" {
      throw RunnerTunnelError.invalidSettings
    }
    guard let routePlan = Self.routePlan(
      includedRoutes: includedRoutes,
      excludedRoutes: excludedRoutes,
      includeAllNetworks: false,
      hideVPNIcon: hideVPNIcon,
      keepDiscovery: includeAllNetworks,
      enforceRoutes: false
    ) else {
      throw RunnerTunnelError.invalidSettings
    }
    let legacyUnsupported = allowLegacyRoutes && routePlan.error == "invalidCidr" &&
      Self.allowLegacyUnsupportedRoutes(
        included: includedRoutes,
        excluded: excludedRoutes,
        hideVPNIcon: hideVPNIcon,
        keepDiscovery: includeAllNetworks
      )
    guard routePlan.ok || (!requireEffectiveRoutes && routePlan.error == "noEffectiveRoutes") || legacyUnsupported else {
      throw RunnerTunnelError.invalidSettings
    }
    if let ref = inboundCredentialRef {
      guard ref.hasPrefix("inbound."), ref.count <= 64,
            ref.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || ".-_".contains($0)) })
      else { throw RunnerTunnelError.invalidSettings }
    }
    var sizedSettings = connectionPlanMap
    if (perAppMode ?? "off") != "off", !perAppTargets.isEmpty {
      sizedSettings["perAppTargets"] = perAppTargets
    }
    guard !sizedSettings.isEmpty,
          let encodedSettings = try? JSONSerialization.data(withJSONObject: sizedSettings, options: [.sortedKeys]),
          encodedSettings.count <= Self.maxSettingsPayloadBytes else {
      throw RunnerTunnelError.invalidSettings
    }
    if !perAppOK {
      guard let ownPortRules = perAppReply["ownPortRules"] as? [String], !ownPortRules.isEmpty else {
        throw RunnerTunnelError.invalidSettings
      }
      throw RunnerTunnelError.perAppProxyOwnPort(ownPortRules)
    }
  }

  /// Validates that a `perAppRouting` reply carries integer `schemaVersion == 1`.
  static func validatePerAppSchemaVersion(_ reply: [String: Any]) throws {
    guard let version = reply["schemaVersion"] as? NSNumber,
          CFGetTypeID(version) != CFBooleanGetTypeID(),
          version.intValue == 1,
          version.doubleValue == 1.0 else {
      throw RunnerTunnelError.invalidSettings
    }
  }

  static func perAppDomainRequest(_ payload: [String: Any]) throws -> [String: Any] {
    let reply: [String: Any]
    do {
      reply = try RoutingDomainDecoder.request("perAppRouting", payload: payload)
    } catch {
      throw RunnerTunnelError.invalidSettings
    }
    try validatePerAppSchemaVersion(reply)
    return reply
  }

  /// These settings after a restore renumbered servers ([nodeIDs] from the old IDs to the new ones). A
  /// server target that did not come back follows the routing rules, as after a delete: with no target,
  /// Bypass would send its app around the VPN.
  func remappingPerAppServers(_ nodeIDs: [String: String]) -> AppTunnelSettings {
    guard !perAppTargets.isEmpty else { return self }
    var payload: [String: Any] = [
      "op": "remapTargets",
      "targets": perAppTargets,
      "nodeIdMap": nodeIDs,
    ]
    if let processes = perAppProcesses { payload["processes"] = processes }
    guard let reply = try? Self.perAppDomainRequest(payload),
          let updated = reply["targets"] as? [String: String] else {
      preconditionFailure("perAppRouting remapTargets returned an invalid response")
    }
    var result = self
    result.perAppTargets = updated
    return result
  }

  /// These settings after servers [nodeIDs] are deleted or hidden: apps routed through them follow
  /// the routing rules instead of pointing at a server that is no longer available.
  func routingPerAppServersInstead(_ nodeIDs: Set<String>) -> AppTunnelSettings {
    guard !nodeIDs.isEmpty, !perAppTargets.isEmpty else { return self }
    var payload: [String: Any] = [
      "op": "deleteTargets",
      "targets": perAppTargets,
      "deletedNodeIds": Array(nodeIDs),
    ]
    if let processes = perAppProcesses { payload["processes"] = processes }
    guard let reply = try? Self.perAppDomainRequest(payload),
          let updated = reply["targets"] as? [String: String] else {
      preconditionFailure("perAppRouting deleteTargets returned an invalid response")
    }
    var result = self
    result.perAppTargets = updated
    return result
  }

  func checkListenerPorts(excluding occupied: Set<Int> = []) throws {
    let listeners: [(Int, Int32)] = ([(socksPort, SOCK_STREAM), (socksPort, SOCK_DGRAM)]
      + (httpInboundEnabled ? [(httpPort, SOCK_STREAM)] : []))
      .filter { !occupied.contains($0.0) }
    guard !listeners.isEmpty else { return }
    let primaryAddress = allowLAN ? INADDR_ANY : inet_addr("127.0.0.1")
    var addresses: Set<in_addr_t> = [primaryAddress, INADDR_ANY]
    if allowLAN {
      var interfaces: UnsafeMutablePointer<ifaddrs>?
      guard getifaddrs(&interfaces) == 0 else {
        throw RunnerTunnelError.listenerUnavailable(socksPort)
      }
      defer { if let interfaces { freeifaddrs(interfaces) } }
      var cursor = interfaces
      while let interface = cursor {
        if let address = interface.pointee.ifa_addr,
           address.pointee.sa_family == sa_family_t(AF_INET) {
          addresses.insert(UnsafeRawPointer(address)
            .assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr.s_addr)
        }
        cursor = interface.pointee.ifa_next
      }
    }
    var descriptors: [Int32] = []
    defer { for descriptor in descriptors { close(descriptor) } }
    // Darwin permits wildcard/specific TCP sharing with SO_REUSEADDR. Probe
    // concrete addresses too, retaining reuse for connections in TIME_WAIT.
    let probes = listeners.flatMap { port, kind in
      (kind == SOCK_STREAM ? Array(addresses) : [primaryAddress]).map { (port, kind, $0) }
    }
    for (port, kind, bindAddress) in probes {
      let descriptor = socket(AF_INET, kind, 0)
      guard descriptor >= 0 else { throw RunnerTunnelError.listenerUnavailable(port) }
      descriptors.append(descriptor)
      if kind == SOCK_STREAM {
        var enabled: Int32 = 1
        _ = setsockopt(descriptor, SOL_SOCKET, SO_REUSEADDR, &enabled, socklen_t(MemoryLayout<Int32>.size))
      }
      var address = sockaddr_in()
      address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
      address.sin_family = sa_family_t(AF_INET)
      address.sin_port = UInt16(port).bigEndian
      address.sin_addr.s_addr = bindAddress
      let bound = withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
          bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
      }
      guard bound == 0, kind != SOCK_STREAM || listen(descriptor, 1) == 0 else {
        throw RunnerTunnelError.listenerUnavailable(port)
      }
    }
  }

  var planMap: [String: Any] {
    let data = try! JSONEncoder().encode(self)
    return try! JSONSerialization.jsonObject(with: data) as! [String: Any]
  }

  var channelMap: [String: Any] {
    var map = planMap
    map["customDNS"] = RoutingDomainDecoder.customDNSFields(customDNS)
    map.removeValue(forKey: "inboundCredentialRef")
    map["inboundCredentialsConfigured"] = inboundCredentialRef != nil
    return map
  }

  var connectionPlanMap: [String: Any] {
    guard let reply = try? Self.settingsPlan([
      "op": "runtime", "platform": "macos", "settings": portableSettingsPayload(),
    ]), var map = reply["runtimeSettings"] as? [String: Any] else {
      return [:]
    }
    map["enforceRoutes"] = enforceRoutes
    map["includeAllNetworks"] = includeAllNetworks
    map["resolveServer"] = resolveServer
    map["xrayTunEnabled"] = xrayTunEnabled
    if let perAppMode { map["perAppMode"] = perAppMode }
    if let perAppProcesses { map["perAppProcesses"] = perAppProcesses }
    map["monitoringEnabled"] = monitoringEnabled
    map["recordDiagnostics"] = recordDiagnostics
    map["hideVPNIcon"] = hideVPNIcon
    if let ref = inboundCredentialRef { map["inboundCredentialRef"] = ref }
    // Rust omits customDNS unless profileDNSMode == "custom"; TunnelRuntimeSettings decodes JSON text.
    if map["customDNS"] != nil { map["customDNS"] = customDNS }
    return map
  }

  func apply(to tunnelProtocol: NEVPNProtocol) {
    protectionSettings.apply(to: tunnelProtocol)
  }

  var compilerRuntime: [String: Any] {
    guard let reply = try? Self.settingsPlan([
      "op": "runtime", "platform": "macos", "settings": portableSettingsPayload(),
    ]), var runtime = reply["compilerRuntime"] as? [String: Any] else {
      return [:]
    }
    runtime["perAppMode"] = perAppMode ?? "off"
    runtime["perAppProcesses"] = perAppProcesses ?? []
    return runtime
  }

  private struct RoutePlanReply {
    let ok: Bool
    let error: String?
    let canonicalIncluded: [String]
    let canonicalExcluded: [String]
    let routesIPv6: Bool
  }

  private static func routePlan(
    includedRoutes: [String],
    excludedRoutes: [String],
    includeAllNetworks: Bool,
    hideVPNIcon: Bool,
    keepDiscovery: Bool,
    enforceRoutes: Bool
  ) -> RoutePlanReply? {
    guard let reply = try? RoutingDomainDecoder.request("routePlan", payload: [
      "platform": "macos",
      "includedRoutes": includedRoutes,
      "excludedRoutes": excludedRoutes,
      "includeAllNetworks": includeAllNetworks,
      "hideVpnIcon": hideVPNIcon,
      "keepDiscovery": keepDiscovery,
      "enforceRoutes": enforceRoutes,
    ]),
    let schemaVersion = reply["schemaVersion"] as? NSNumber,
    CFGetTypeID(schemaVersion) != CFBooleanGetTypeID(),
    !CFNumberIsFloatType(schemaVersion),
    { var v: Int64 = 0; return CFNumberGetValue(schemaVersion, .sInt64Type, &v) && v == 1 }(),
    let okRaw = reply["ok"] as? NSNumber, CFGetTypeID(okRaw) == CFBooleanGetTypeID(),
    let canonicalIncluded = reply["canonicalIncluded"] as? [String],
    let canonicalExcluded = reply["canonicalExcluded"] as? [String],
    let routesIPv6Raw = reply["routesIpv6"] as? NSNumber, CFGetTypeID(routesIPv6Raw) == CFBooleanGetTypeID() else {
      return nil
    }
    let ok = okRaw.boolValue
    let routesIPv6 = routesIPv6Raw.boolValue
    return RoutePlanReply(
      ok: ok,
      error: reply["error"] as? String,
      canonicalIncluded: canonicalIncluded,
      canonicalExcluded: canonicalExcluded,
      routesIPv6: routesIPv6
    )
  }

  /// Normalizes safely equivalent leading-zero decimal prefix lengths (e.g. `10.0.0.0/08` ->
  /// `10.0.0.0/8`) at persisted-settings load while leaving all other syntax untouched.
  private static func normalizeLegacyPersistedRoutes(_ routes: [String]) -> [String] {
    var out: [String] = []
    var seen = Set<String>()
    for raw in routes {
      let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
      let normalized: String
      if let slash = trimmed.firstIndex(of: "/"),
         trimmed.lastIndex(of: "/") == slash {
        let host = trimmed[..<slash]
        let prefix = trimmed[trimmed.index(after: slash)...]
        if prefix.count > 1, prefix.hasPrefix("0"),
           prefix.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) {
          let stripped = prefix.drop(while: { $0 == "0" })
          normalized = "\(host)/\(stripped.isEmpty ? "0" : String(stripped))"
        } else {
          normalized = trimmed
        }
      } else {
        normalized = trimmed
      }
      if seen.insert(normalized).inserted {
        out.append(normalized)
      }
    }
    return out
  }

  /// Identifies legacy IPv4-mapped IPv6 CIDR syntax (both dotted `::ffff:192.0.2.1/128` and
  /// hexadecimal `::ffff:c000:201/128`) accepted by the former `inet_pton` parser so persisted
  /// settings load intact without falling back to `.defaults`, while strict save and connect still
  /// refuse it via Rust `routePlan`.
  private static func isLegacyMappedIPv6CIDR(_ entry: String) -> Bool {
    let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, trimmed.utf8.count <= 64,
          trimmed.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value < 0x7f }),
          let slash = trimmed.firstIndex(of: "/"),
          trimmed.lastIndex(of: "/") == slash else {
      return false
    }
    let addr = String(trimmed[..<slash])
    let prefix = trimmed[trimmed.index(after: slash)...]
    guard !prefix.isEmpty, prefix.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
          let bits = Int(prefix), (0...128).contains(bits) else {
      return false
    }
    var raw = in6_addr()
    guard inet_pton(AF_INET6, addr, &raw) == 1 else { return false }
    return withUnsafeBytes(of: &raw) { bytes in
      bytes.count == 16 &&
        bytes[0..<10].allSatisfy({ $0 == 0 }) &&
        bytes[10] == 0xff && bytes[11] == 0xff
    }
  }

  private static func allowLegacyUnsupportedRoutes(
    included: [String],
    excluded: [String],
    hideVPNIcon: Bool,
    keepDiscovery: Bool
  ) -> Bool {
    var sawLegacy = false
    func sanitize(_ list: [String]) -> [String] {
      var out: [String] = []
      var seen = Set<String>()
      var index = 0
      for item in list {
        let replacement: String
        if isLegacyMappedIPv6CIDR(item) {
          sawLegacy = true
          index += 1
          replacement = "2001:db8::\(index)/128"
        } else {
          replacement = item
        }
        if seen.insert(replacement).inserted { out.append(replacement) }
      }
      return out
    }
    let safeIncluded = sanitize(included)
    let safeExcluded = sanitize(excluded)
    guard sawLegacy, !safeIncluded.isEmpty,
          let plan = Self.routePlan(
            includedRoutes: safeIncluded,
            excludedRoutes: safeExcluded,
            includeAllNetworks: false,
            hideVPNIcon: hideVPNIcon,
            keepDiscovery: keepDiscovery,
            enforceRoutes: false
          ) else {
      return false
    }
    return plan.ok || plan.error == "noEffectiveRoutes"
  }
}
final class TunnelSettingsStore {
  private static let key = "ElarniTunnelSettingsV1"
  private static let sessionLimitsKey = "ElarniSessionLimitsMigrated"
  private let defaults: UserDefaults
  private(set) var current: AppTunnelSettings
  /// No settings were ever saved: a fresh install.
  let isFresh: Bool

  init(defaults: UserDefaults = .standard) {
    self.defaults = defaults
    isFresh = defaults.data(forKey: Self.key) == nil
    if let data = defaults.data(forKey: Self.key),
       let arguments = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
       let saved = try? AppTunnelSettings(arguments: arguments) {
      current = saved
    } else {
      current = AppTunnelSettings.resolvedDefaults()
    }
    // The old 256 TCP / 128 UDP defaults refuse new flows under daily load.
    // Raise them once; a value the user picks afterwards is kept.
    if !defaults.bool(forKey: Self.sessionLimitsKey) {
      var raised = current
      if raised.tcpMaxConnections == 256 { raised.tcpMaxConnections = 2_048 }
      if raised.udpMaxConnections == 128 { raised.udpMaxConnections = 1_024 }
      if raised == current || (try? save(raised)) != nil {
        defaults.set(true, forKey: Self.sessionLimitsKey)
      }
    }
  }

  func save(_ value: AppTunnelSettings) throws {
    try value.validate()
    defaults.set(try JSONEncoder().encode(value), forKey: Self.key)
    current = value
  }

  /// Restores original per-app server targets saved in a deletion journal on rollback or recovery.
  func restorePerAppTargets(_ targets: [String: String]) throws {
    var restored = current
    let listed = Set(restored.perAppProcesses ?? [])
    for (rule, target) in targets where listed.contains(rule) { restored.perAppTargets[rule] = target }
    if restored != current { try save(restored) }
  }
}
