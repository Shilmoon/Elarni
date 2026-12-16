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
    var chained: Set<String> = []
    for (rule, node) in servers {
      guard let config = try? catalog.outbound(nodeID: node) else { continue }
      if Self.outboundDialsThrough(config) { chained.insert(rule) }
    }
    guard chained.isEmpty else { throw RunnerTunnelError.perAppTargetChained(named(chained)) }
    map["perAppTargets"] = targets
    return map
  }

  /// Whether `config`'s first outbound dials through another server, matching
  /// `native/elarni-domain/src/compiler.rs`. Empty `""` and `null` are unchained;
  /// non-null non-string values return `false` so the compiler rejects them as `unsupported_profile`.
  static func outboundDialsThrough(_ config: [String: Any]) -> Bool {
    let outbound = config["outbounds"] == nil ? config : (config["outbounds"] as? [Any])?.first as? [String: Any]
    guard let stream = outbound?["streamSettings"] as? [String: Any] else { return false }
    func dialer(_ sockopt: Any?) -> Any? { (sockopt as? [String: Any])?["dialerProxy"] }
    func invalid(_ value: Any?) -> Bool {
      guard let value else { return false }
      return !(value is NSNull) && !(value is String)
    }
    func chained(_ value: Any?) -> Bool { (value as? String)?.isEmpty == false }
    let sockopt = stream["sockopt"] as? [String: Any]
    let mainDialer = dialer(sockopt)
    let echDialer = dialer((stream["tlsSettings"] as? [String: Any])?["echSockopt"])
    let download = downloadSettings(stream)
    let downloadDialer = dialer(download?["sockopt"])
    let downloadEchDialer = dialer((download?["tlsSettings"] as? [String: Any])?["echSockopt"])
    if invalid(mainDialer) || invalid(echDialer) || invalid(downloadDialer) || invalid(downloadEchDialer) {
      return false
    }
    if chained(mainDialer) || chained(echDialer) { return true }
    let penetrate = (sockopt?["penetrate"] as? NSNumber)
      .map { CFGetTypeID($0) == CFBooleanGetTypeID() && $0.boolValue } == true
    return (!penetrate && chained(downloadDialer)) || chained(downloadEchDialer)
  }

  private static func downloadSettings(_ stream: [String: Any]) -> [String: Any]? {
    let rawMethod = stream["method"].flatMap { $0 is NSNull ? nil : $0 }
    let rawNetwork = rawMethod ?? stream["network"]
    let network = (rawNetwork as? String)?.lowercased() ?? "raw"
    guard network == "xhttp" || network == "splithttp" else { return nil }
    let key = stream["xhttpSettings"] is [String: Any] ? "xhttpSettings" : "splithttpSettings"
    guard let transport = stream[key] as? [String: Any] else { return nil }
    let rawExtra = transport["extra"].flatMap { $0 is NSNull ? nil : $0 }
    let container = rawExtra != nil ? (rawExtra as? [String: Any]) : transport
    return container?["downloadSettings"] as? [String: Any]
  }

  /// Per-app server targets whose server is missing or dials through another server.
  func perAppBrokenTargets(store: SubscriptionStore) -> (missing: Set<String>, chained: Set<String>) {
    let settings = settingsStore.current
    guard (settings.perAppMode ?? "off") != "off", !settings.perAppTargets.isEmpty else { return ([], []) }
    var missing: Set<String> = [], chained: Set<String> = []
    for (rule, target) in settings.perAppTargets where target.hasPrefix("node:") {
      let node = String(target.dropFirst(5))
      do { _ = try store.outboundRef(nodeID: node) }
      catch SubscriptionError.notFound { missing.insert(rule); continue }
      catch { continue }
      if let config = try? store.outbound(nodeID: node), Self.outboundDialsThrough(config) { chained.insert(rule) }
    }
    return (missing, chained)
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
        tunnelProtocol.enforceRoutes != settingsStore.current.enforceRoutes ||
        tunnelProtocol.includeAllNetworks != settingsStore.current.includeAllNetworks ||
        tunnelProtocol.disconnectOnSleep != settingsStore.current.disconnectOnSleep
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

  /// Failure protection at either level: Include all networks (strict) or protectOnFailure (standard). What needs
  /// the OS to force every socket into the tunnel reads includeAllNetworks alone.
  var retainsProtection: Bool { includeAllNetworks || protectOnFailure }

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
          let value = try? JSONDecoder().decode(Self.self, from: data) else {
      throw RunnerTunnelError.invalidSettings
    }
    guard let included = Self.canonicalRoutes(value.includedRoutes),
          let excluded = Self.canonicalRoutes(value.excludedRoutes) else {
      throw RunnerTunnelError.invalidSettings
    }
    self = value
    includedRoutes = included
    excludedRoutes = excluded
    try validateAndMigrate(initialLoad: base == nil, requireEffectiveRoutes: base != nil)
  }

  private var effectiveExcludedRoutes: [String] {
    excludedRoutes
      + (includeAllNetworks ? [] : ["224.0.0.0/4", "255.255.255.255/32", "ff00::/8"])
      + (hideVPNIcon ? ["0.0.0.0/8", "::/128"] : [])
  }

  var routesIPv6: Bool {
    let ipv6 = includedRoutes.filter { $0.contains(":") }
    return !ipv6.isEmpty && Self.hasEffectiveUserRoutes(included: ipv6, excluded: effectiveExcludedRoutes)
  }

  func validateRoutePolicy() throws {
    guard !enforceRoutes || (!includeAllNetworks && !includedRoutes.contains(where: { $0.hasSuffix("/0") })) else {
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

  private mutating func validateAndMigrate(initialLoad: Bool, requireEffectiveRoutes: Bool) throws {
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
    try validateLocal(requireEffectiveRoutes: requireEffectiveRoutes)
  }

  func validate(requireEffectiveRoutes: Bool = true) throws {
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
    try validateLocal(requireEffectiveRoutes: requireEffectiveRoutes)
  }

  private func validateLocal(requireEffectiveRoutes: Bool) throws {
    guard ["off", "bypass", "proxyOnly"].contains(perAppMode ?? "off"),
          (perAppMode ?? "off") == "off" || (xrayTunEnabled && !(perAppProcesses ?? []).isEmpty),
          (perAppProcesses ?? []).count <= 256,
          (perAppProcesses ?? []).allSatisfy({ !$0.isEmpty && $0.utf8.count <= 1024 &&
            $0 == $0.trimmingCharacters(in: .whitespacesAndNewlines) &&
            $0.rangeOfCharacter(from: .controlCharacters) == nil }),
          Set(includedRoutes).count == includedRoutes.count,
          Set(excludedRoutes).count == excludedRoutes.count,
          includedRoutes.allSatisfy(Self.validCIDR),
          excludedRoutes.allSatisfy(Self.validCIDR),
          !requireEffectiveRoutes || Self.hasEffectiveUserRoutes(
            included: includedRoutes.isEmpty ? ["0.0.0.0/0", "::/0"] : includedRoutes,
            excluded: effectiveExcludedRoutes
          ),
          perAppTargets.allSatisfy({ process, target in
            (perAppProcesses ?? []).contains(process) && (["direct", "routing", "block"].contains(target) ||
              target.hasPrefix("node:") && (6...133).contains(target.count) ||
              target.hasPrefix("proxy:") && proxyPort(String(target.dropFirst(6))) != nil)
          }) else {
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
    var seen: Set<String> = []
    let ownPortRules = (perAppProcesses ?? []).filter { process in
      guard seen.insert(process).inserted,
            let target = perAppTargets[process], target.hasPrefix("proxy:"),
            let port = proxyPort(String(target.dropFirst(6))) else { return false }
      return port == socksPort || (httpInboundEnabled && port == httpPort)
    }
    guard ownPortRules.isEmpty else { throw RunnerTunnelError.perAppProxyOwnPort(ownPortRules) }
  }

  /// A per-app proxy's port when it is SOCKS5 or HTTP on this Mac without a login, else nil.
  private func proxyPort(_ text: String) -> Int? {
    guard let url = URLComponents(string: text), let scheme = url.scheme?.lowercased(),
          ["socks", "socks5", "http"].contains(scheme),
          let host = url.host?.trimmingCharacters(in: CharacterSet(charactersIn: "[]")),
          host.lowercased() == "localhost" || IPv4Address(host)?.isLoopback == true || IPv6Address(host)?.isLoopback == true,
          // HTTP defaults to port 80; SOCKS has no default.
          let port = url.port ?? (scheme == "http" ? 80 : nil), (1...65_535).contains(port),
          url.user == nil, url.password == nil, url.query == nil, url.fragment == nil, ["", "/"].contains(url.path)
    else { return nil }
    return port
  }

  /// These settings after a restore renumbered servers ([nodeIDs] from the old IDs to the new ones). A
  /// server target that did not come back follows the routing rules, as after a delete: with no target,
  /// Bypass would send its app around the VPN.
  func remappingPerAppServers(_ nodeIDs: [String: String]) -> AppTunnelSettings {
    var result = self
    result.perAppTargets = perAppTargets.mapValues { target in
      guard target.hasPrefix("node:") else { return target }
      return nodeIDs[String(target.dropFirst(5))].map { "node:" + $0 } ?? "routing"
    }
    return result
  }

  /// These settings after servers [nodeIDs] are deleted or hidden: apps routed through them follow
  /// the routing rules instead of pointing at a server that is no longer available.
  func routingPerAppServersInstead(_ nodeIDs: Set<String>) -> AppTunnelSettings {
    guard !nodeIDs.isEmpty, !perAppTargets.isEmpty else { return self }
    var result = self
    result.perAppTargets = perAppTargets.mapValues { target in
      guard target.hasPrefix("node:"), nodeIDs.contains(String(target.dropFirst(5))) else { return target }
      return "routing"
    }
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
    tunnelProtocol.enforceRoutes = enforceRoutes
    tunnelProtocol.includeAllNetworks = includeAllNetworks
    tunnelProtocol.disconnectOnSleep = disconnectOnSleep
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

  private static func validCIDR(_ value: String) -> Bool { canonicalCIDR(value) != nil }

  private static func canonicalRoutes(_ values: [String]) -> [String]? {
    let normalized = values.compactMap(canonicalCIDR)
    guard normalized.count == values.count else { return nil }
    var seen = Set<String>()
    return normalized.filter { seen.insert($0).inserted }
  }

  private static func canonicalCIDR(_ value: String) -> String? {
    let parts = value.split(separator: "/", omittingEmptySubsequences: false)
    guard parts.count == 2, let prefix = Int(parts[1]) else { return nil }
    if parts[0].contains(":"), (0...128).contains(prefix),
       let address = IPv6Address(String(parts[0])),
       let data = masked(address.rawValue, prefix: prefix),
       let network = IPv6Address(data) {
      return "\(network)/\(prefix)"
    }
    guard (0...32).contains(prefix), let address = IPv4Address(String(parts[0])),
          let data = masked(address.rawValue, prefix: prefix),
          let network = IPv4Address(data) else { return nil }
    return "\(network)/\(prefix)"
  }

  private static func masked(_ data: Data, prefix: Int) -> Data? {
    guard (0...(data.count * 8)).contains(prefix) else { return nil }
    var bytes = [UInt8](data)
    for index in bytes.indices {
      let remaining = prefix - index * 8
      if remaining <= 0 { bytes[index] = 0 }
      else if remaining < 8 { bytes[index] &= UInt8((0xff << (8 - remaining)) & 0xff) }
    }
    return Data(bytes)
  }

  private struct ParsedCIDR {
    let bytes: [UInt8]
    let bits: Int
    init?(_ value: String) {
      let parts = value.split(separator: "/", omittingEmptySubsequences: false)
      guard parts.count == 2, let bits = Int(parts[1]) else { return nil }
      let raw = parts[0].contains(":")
        ? IPv6Address(String(parts[0])).flatMap { AppTunnelSettings.masked($0.rawValue, prefix: bits) }
        : IPv4Address(String(parts[0])).flatMap { AppTunnelSettings.masked($0.rawValue, prefix: bits) }
      guard let raw else { return nil }
      self.bytes = [UInt8](raw)
      self.bits = bits
    }
    private init(bytes: [UInt8], bits: Int) { self.bytes = bytes; self.bits = bits }
    func overlaps(_ other: ParsedCIDR) -> Bool {
      guard bytes.count == other.bytes.count else { return false }
      return (0..<min(bits, other.bits)).allSatisfy {
        ((bytes[$0 / 8] ^ other.bytes[$0 / 8]) & (0x80 >> UInt8($0 % 8))) == 0
      }
    }
    func covers(_ other: ParsedCIDR) -> Bool { bytes.count == other.bytes.count && bits <= other.bits && overlaps(other) }
    func subtracting(_ removed: ParsedCIDR) -> [ParsedCIDR] {
      guard overlaps(removed) else { return [self] }
      if removed.covers(self) { return [] }
      return (bits..<removed.bits).map { bit in
        var sibling = [UInt8](repeating: 0, count: bytes.count)
        for i in 0..<bit where (removed.bytes[i / 8] & (0x80 >> UInt8(i % 8))) != 0 {
          sibling[i / 8] |= 0x80 >> UInt8(i % 8)
        }
        let flip: UInt8 = 0x80 >> UInt8(bit % 8)
        if (removed.bytes[bit / 8] & flip) == 0 { sibling[bit / 8] |= flip }
        return ParsedCIDR(bytes: sibling, bits: bit + 1)
      }
    }
  }

  private static func hasEffectiveUserRoutes(included: [String], excluded: [String]) -> Bool {
    let parsedIncluded = included.compactMap(ParsedCIDR.init)
    let parsedExcluded = excluded.compactMap(ParsedCIDR.init)
    guard parsedIncluded.count == included.count, !parsedIncluded.isEmpty,
          parsedExcluded.count == excluded.count else { return false }
    func hasRemainder(_ prefix: ParsedCIDR, from start: Int) -> Bool {
      for i in start..<parsedExcluded.count where prefix.overlaps(parsedExcluded[i]) {
        let removed = parsedExcluded[i]
        return !removed.covers(prefix) && prefix.subtracting(removed).contains { hasRemainder($0, from: i + 1) }
      }
      return true
    }
    return parsedIncluded.contains { hasRemainder($0, from: 0) }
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
