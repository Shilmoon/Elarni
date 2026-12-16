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
      guard let text = RoutingDomainDecoder.customDNSText(fields) else { throw RunnerTunnelError.invalidSettings }
      arguments["customDNS"] = text
    case .none, is NSNull: break
    case is String where base == nil: break
    default: throw RunnerTunnelError.invalidSettings
    }
    let merged = (base ?? Self.defaults).planMap.merging(arguments) { _, supplied in supplied }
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
    // Migrate the former 40–50 MiB-only setting: it forces continuous GC on desktop workloads, and
    // the extension runs plans saved with it unlimited. A new choice in that range is refused below.
    if base == nil, (40...50).contains(memoryLimitMB) { memoryLimitMB = 0 }
    if !legacyUnsupported {
      includedRoutes = routePlan.canonicalIncluded
      excludedRoutes = routePlan.canonicalExcluded
    }
    try validate(requireEffectiveRoutes: base != nil, allowLegacyRoutes: legacyUnsupported)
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

  func validate(requireEffectiveRoutes: Bool = true, allowLegacyRoutes: Bool = false) throws {
    func range(_ value: String, _ min: Int, _ max: Int) -> Bool {
      let parts = value.split(separator: "-", omittingEmptySubsequences: false)
      guard value.utf8.count <= 11, (1...2).contains(parts.count),
            parts.allSatisfy({ !$0.isEmpty && $0.allSatisfy({ $0.isASCII && $0.isNumber }) }),
            let low = Int(parts[0]), let high = Int(parts[parts.count - 1]) else { return false }
      return low >= min && low <= high && high <= max
    }
    guard schemaVersion == 1,
          (1...168).contains(subscriptionAutoUpdateHours),
          ["off", "bypass", "proxyOnly"].contains(perAppMode ?? "off"),
          (perAppMode ?? "off") == "off" || (xrayTunEnabled && !(perAppProcesses ?? []).isEmpty),
          (perAppProcesses ?? []).count <= 256,
          (perAppProcesses ?? []).allSatisfy({ !$0.isEmpty && $0.utf8.count <= 1024 &&
            $0 == $0.trimmingCharacters(in: .whitespacesAndNewlines) &&
            $0.rangeOfCharacter(from: .controlCharacters) == nil }),
          fragmentPackets == nil || fragmentPackets == "tlshello" || range(fragmentPackets!, 1, 65535),
          range(fragmentLength ?? "100-200", 1, 65535), range(fragmentInterval ?? "0-1", 0, 1000),
          (1...65_535).contains(socksPort), (1...65_535).contains(httpPort),
          ["none", "error", "warning", "info", "debug"].contains(logLevel),
          !httpInboundEnabled || socksPort != httpPort,
          !inboundAuthEnabled || inboundCredentialRef != nil,
          !allowLAN || inboundAuthEnabled,
          ["ipv4", "ipv6", "automatic"].contains(preferredIP),
          profilePreferredIP == nil || ["ipv4", "ipv6", "automatic"].contains(profilePreferredIP!),
          profileDNSMode == nil || ["inherit", "routing", "default", "custom"].contains(profileDNSMode!),
          tlsFingerprint == nil || ["server", "chrome", "firefox", "safari", "random", "randomized"].contains(tlsFingerprint!),
          (memoryLimitMB == 0 || (51...4096).contains(memoryLimitMB)),
          (30...3_600).contains(idleTimeoutSeconds),
          (1...4_096).contains(tcpMaxConnections),
          (1...4_096).contains(udpMaxConnections),
          (1...64).contains(includedRoutes.count),
          excludedRoutes.count <= 64,
          trustedWiFiNetworks.count <= 64,
          trustedWiFiNetworks.allSatisfy({ (1...32).contains($0.utf8.count) &&
            $0.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7f }) }),
          Set(includedRoutes).count == includedRoutes.count,
          Set(excludedRoutes).count == excludedRoutes.count,
          perAppTargets.allSatisfy({ process, target in
            (perAppProcesses ?? []).contains(process) && (["direct", "routing", "block"].contains(target) ||
              target.hasPrefix("node:") && (6...133).contains(target.count) ||
              target.hasPrefix("proxy:") && proxyPort(String(target.dropFirst(6))) != nil)
          }) else {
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
    guard let encodedSettings = try? JSONSerialization.data(withJSONObject: sizedSettings, options: [.sortedKeys]),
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
    var map = planMap
    map.removeValue(forKey: "subscriptionAutoUpdateHours")
    map.removeValue(forKey: "logLevel")
    // On Demand rules, not the provider, carry the Wi-Fi rule.
    map.removeValue(forKey: "connectOnUntrustedWiFi")
    map.removeValue(forKey: "trustedWiFiNetworks")
    map.removeValue(forKey: "protectOnFailure")
    // The channel adds them with each server's keychain entry.
    map.removeValue(forKey: "perAppTargets")
    // A Custom DNS draft changes the tunnel only while it is chosen.
    if profileDNSMode != "custom" { map.removeValue(forKey: "customDNS") }
    return map
  }

  func apply(to tunnelProtocol: NEVPNProtocol) {
    tunnelProtocol.enforceRoutes = enforceRoutes
    tunnelProtocol.includeAllNetworks = includeAllNetworks
    tunnelProtocol.disconnectOnSleep = disconnectOnSleep
  }

  var compilerRuntime: [String: Any] {
    var runtime: [String: Any] = [
      "fragmentationEnabled": fragmentationEnabled,
      "fragmentPackets": fragmentPackets ?? "tlshello",
      "fragmentLength": fragmentLength ?? "100-200",
      "fragmentInterval": fragmentInterval ?? "0-1",
      "muxEnabled": muxEnabled,
      "tlsFingerprint": tlsFingerprint ?? "server",
      "preferredIp": preferredIP,
      "connectionIdleSeconds": idleTimeoutSeconds,
      "sniffingEnabled": sniffingEnabled,
      "httpInboundEnabled": httpInboundEnabled,
      "httpPort": httpPort,
      "allowLan": allowLAN,
      "useDnsFromJson": useDNSFromJSON,
      "profileDnsMode": profileDNSMode ?? "inherit",
      "perAppMode": perAppMode ?? "off",
      "perAppProcesses": perAppProcesses ?? [],
    ]
    if profileDNSMode == "custom", let custom = RoutingDomainDecoder.customDNSFields(customDNS) {
      runtime["customDns"] = custom
    }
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

  /// Identifies legacy IPv4-mapped IPv6 CIDR syntax (e.g. `::ffff:192.0.2.1/128`) accepted by the
  /// former `inet_pton` parser so persisted settings load intact without falling back to `.defaults`,
  /// while strict save and connect still refuse it via Rust `routePlan`.
  private static func isLegacyMappedIPv6CIDR(_ entry: String) -> Bool {
    let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, trimmed.utf8.count <= 64,
          trimmed.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value < 0x7f }),
          let slash = trimmed.firstIndex(of: "/"),
          trimmed.lastIndex(of: "/") == slash else {
      return false
    }
    let addr = trimmed[..<slash]
    let prefix = trimmed[trimmed.index(after: slash)...]
    guard !prefix.isEmpty, prefix.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
          let bits = Int(prefix), (0...128).contains(bits),
          addr.contains(":"), addr.contains("."),
          let lastColon = addr.lastIndex(of: ":") else {
      return false
    }
    let ipv6Head = addr[..<lastColon]
    let ipv4Tail = addr[addr.index(after: lastColon)...]
    guard ipv6Head.allSatisfy({ $0 == ":" || $0.isHexDigit }) else { return false }
    let octets = ipv4Tail.split(separator: ".", omittingEmptySubsequences: false)
    guard octets.count == 4 else { return false }
    return octets.allSatisfy { part in
      !part.isEmpty && part.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) &&
        (part.count == 1 || !part.hasPrefix("0")) &&
        (Int(part).map { (0...255).contains($0) } ?? false)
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
      current = .defaults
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
