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
    do {
      if reconnect, let selected { try await stopForRestart(selected) }
      if settings.connectOnUntrustedWiFi && !previous.connectOnUntrustedWiFi { commands.armUntrustedWiFi() }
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
      if case RunnerTunnelError.disconnectTimedOut = error { try? await waitForLateDisconnect() }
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
      value.includedRoutes = DomainBridge.normalizeLegacyPersistedRoutes(value.includedRoutes)
      value.excludedRoutes = DomainBridge.normalizeLegacyPersistedRoutes(value.excludedRoutes)
    }
    guard let routePlan = DomainBridge.routePlan(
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
      DomainBridge.allowLegacyUnsupportedRoutes(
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
    DomainBridge.routePlan(
      includedRoutes: includedRoutes,
      excludedRoutes: excludedRoutes,
      includeAllNetworks: false,
      hideVPNIcon: hideVPNIcon,
      keepDiscovery: includeAllNetworks,
      enforceRoutes: false
    )?.routesIpv6 == true
  }

  func validateRoutePolicy() throws {
    guard enforceRoutes else { return }
    guard !includeAllNetworks,
          let plan = DomainBridge.routePlan(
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

  /// Calls the shared Rust `"settingsPlan"` operation and enforces `schemaVersion == 1`.
  static func settingsPlan(_ payload: [String: Any]) throws -> [String: Any] {
    try SettingsPlanDomain.request(payload, failure: RunnerTunnelError.invalidSettings)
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
    SettingsPlanDomain.portable(planMap, customDNS: customDNS, allowInvalidCustomDNS: allowInvalidCustomDNS)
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
    guard SettingsPlanDomain.isBoolTrue(reply["ok"]),
          let normalized = reply["normalized"] as? [String: Any] else {
      throw RunnerTunnelError.invalidSettings
    }
    if initialLoad, SettingsPlanDomain.isBoolTrue(reply["migratedMemoryLimit"]),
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
    guard SettingsPlanDomain.isBoolTrue(reply["ok"]) else {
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
    guard let routePlan = DomainBridge.routePlan(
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
      DomainBridge.allowLegacyUnsupportedRoutes(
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

  #if ELARNI_CONTROL_CHECKS
  /// Ports the checks do not probe: a connected Elarni on the same Mac holds the default one.
  nonisolated(unsafe) static var unprobedPorts: Set<Int> = []
  #endif

  func checkListenerPorts(excluding occupied: Set<Int> = []) throws {
    #if ELARNI_CONTROL_CHECKS
    let occupied = occupied.union(Self.unprobedPorts)
    #endif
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
}
final class TunnelSettingsStore {
  private static let key = "ElarniTunnelSettingsV1"
  private static let refusedKey = "ElarniTunnelSettingsV1.unreadable"
  private static let sessionLimitsKey = "ElarniSessionLimitsMigrated"
  private let defaults: UserDefaults
  private(set) var current: AppTunnelSettings
  /// The saved settings as they were read, while they hold one that this version refuses.
  private var refused: Data?
  /// Nothing says whether other apps need a login: a fresh install, or a saved choice that this version refuses.
  let loginUndecided: Bool
  /// What Home says was reset; written with the settings.
  private(set) var reset: ResetSettings

  init(defaults: UserDefaults = .standard) {
    self.defaults = defaults
    reset = ResetSettings(defaults: defaults)
    if let data = defaults.data(forKey: Self.key) {
      let arguments = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
      if let arguments, let saved = try? AppTunnelSettings(arguments: arguments) {
        current = saved
        loginUndecided = false
      } else {
        let kept = SettingsPlanDomain.acceptedPart(of: arguments ?? [:]) { (try? AppTunnelSettings(arguments: $0)) != nil }
        current = (try? AppTunnelSettings(arguments: kept)) ?? AppTunnelSettings.resolvedDefaults()
        refused = data
        loginUndecided = SettingsPlanDomain.loginUndecided(saved: arguments, kept: kept)
        if loginUndecided, current.inboundCredentialRef != nil { current.inboundAuthEnabled = true }
        reset.leaveOut(saved: arguments, kept: kept, current: current.planMap)
      }
    } else {
      current = AppTunnelSettings.resolvedDefaults()
      loginUndecided = true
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
    try write(value)
  }

  private func write(_ value: AppTunnelSettings) throws {
    let data = try JSONEncoder().encode(value)
    if let refused {
      defaults.set(refused, forKey: Self.refusedKey)
      self.refused = nil
    }
    defaults.set(data, forKey: Self.key)
    reset.save(to: defaults)
    current = value
  }

  /// The user's change from [previous] is in force: what it set again is no longer said to be reset.
  func userSet(since previous: AppTunnelSettings) {
    // The interface sends every setting, and names the default where the saved settings name none.
    func chosen(_ settings: AppTunnelSettings) -> [String: Any] {
      let unnamed: [String: Any] = ["perAppMode": "off", "perAppProcesses": [String](), "tlsFingerprint": "server"]
      return settings.planMap.merging(unnamed) { set, _ in set }
    }
    reset.userSet(from: chosen(previous), to: chosen(current))
    reset.save(to: defaults)
  }

  /// The user hid the notice. The settings are written as they are, or the next launch would name the same ones again.
  /// Not without the login that a refused choice asks for: written so, it would stay off, and the next launch makes it.
  func hideReset() throws {
    let named = reset
    reset = ResetSettings()
    if loginUndecided, current.inboundCredentialRef == nil { return reset.save(to: defaults) }
    do { try write(current) } catch { reset = named; throw error }
  }

  /// The settings for the interface, with the names of those that were reset.
  var channelMap: [String: Any] {
    var map = current.channelMap
    map["resetSettings"] = reset.names
    return map
  }

  /// Restores original per-app server targets saved in a deletion journal on rollback or recovery.
  func restorePerAppTargets(_ targets: [String: String]) throws {
    var restored = current
    let listed = Set(restored.perAppProcesses ?? [])
    for (rule, target) in targets where listed.contains(rule) { restored.perAppTargets[rule] = target }
    if restored != current { try save(restored) }
  }
}
