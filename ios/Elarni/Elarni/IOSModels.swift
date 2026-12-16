import Foundation

struct ServerNode: Identifiable {
  var probeKeys: Set<String> {
    Set(raw["probeKeys"] as? [String] ?? [])
  }
  let raw: [String: Any]
  let subscriptionID: String
  var id: String { raw["id"] as? String ?? "" }
  var name: String { raw["name"] as? String ?? String(localized: "Server") }
  var protocolName: String { raw["protocol"] as? String ?? "" }
  var transport: String { raw["transport"] as? String ?? "" }
  var security: String { raw["security"] as? String ?? "" }
  var format: String { raw["format"] as? String ?? "xrayProfile" }
  var serverRouting: Bool { raw["serverRouting"] as? Bool ?? false }
  var favorite: Bool { raw["favorite"] as? Bool == true }
  var revision: String { raw["configurationRevision"] as? String ?? "" }
  var ipPreference: String { raw["ipPreference"] as? String ?? "inherit" }
  var lastSuccess: Date? { (raw["lastSuccessAt"] as? Double).map(Date.init(timeIntervalSince1970:)) }
  var successCurrent: Bool { raw["lastSuccessCurrent"] as? Bool == true }
  var groups: [[String: Any]] { raw["groups"] as? [[String: Any]] ?? [] }
  /// As on desktop and Android: name, country, protocol, transport, security or provider.
  func matches(_ search: String, provider: String) -> Bool {
    search.isEmpty || [name, ServerLocation.of(self)?.name ?? "", protocolName, transport, security, provider]
      .contains { $0.localizedCaseInsensitiveContains(search) }
  }
}

struct HiddenServer: Identifiable {
  let id: String
  let name: String
}

struct ServerSubscription: Identifiable {
  let raw: [String: Any]
  var id: String { raw["id"] as? String ?? "" }
  var name: String { raw["name"] as? String ?? String(localized: "Subscription") }
  var status: String { raw["status"] as? String ?? "unknown" }
  var local: Bool { raw["isLocal"] as? Bool == true }
  var nodes: [ServerNode] { (raw["nodes"] as? [[String: Any]] ?? []).map { ServerNode(raw: $0, subscriptionID: id) } }
  /// Provider servers the user hid; a refresh keeps them out.
  var hiddenNodes: [HiddenServer] { (raw["hiddenNodes"] as? [[String: Any]] ?? []).map { HiddenServer(id: $0["id"] as? String ?? "", name: $0["name"] as? String ?? String(localized: "Server")) } }
  /// The provider's message lines of the last refresh, such as the traffic left; shown as text, never as servers.
  var notices: [String] { raw["notices"] as? [String] ?? [] }
  var metadata: [String: Any] { raw["metadata"] as? [String: Any] ?? [:] }
  var actions: [String] { raw["actions"] as? [String] ?? [] }
  var lastRefresh: Date? { (raw["lastSuccessfulFetch"] as? Double).map(Date.init(timeIntervalSince1970:)) }
  var format: String { raw["format"] as? String ?? "original" }
  var statusText: String {
    if local { return String(localized: "Local group") }
    switch status {
    case "ready": return String(localized: "Ready")
    case "refreshing": return String(localized: "Refreshing")
    case "approval_required": return String(localized: "Needs your approval")
    case "refresh_failed": return String(localized: "Last update failed")
    case "device_required": return String(localized: "Provider requires device registration")
    case "device_limit": return String(localized: "Provider device limit reached")
    default: return String(localized: "Unavailable")
    }
  }
  /// Whether a provider needs the user; a working one shows no status in lists. Failures are severe.
  var attention: (needed: Bool, severe: Bool) {
    if local { return (false, false) }
    switch status {
    case "approval_required", "device_required": return (true, false)
    case "refresh_failed", "device_limit": return (true, true)
    default: return (false, false)
    }
  }
  var refreshErrorText: String? {
    switch raw["refreshError"] as? String {
    case nil: return nil
    // Approval and device registration pause automatic refresh.
    case "authorization": return String(localized: "Automatic refresh is paused until this is resolved.")
    case "routing": return String(localized: "The provider’s routing profile could not be applied.")
    case "secret": return String(localized: "Secure storage is unavailable.")
    default: return String(localized: "The last download failed. Servers from the previous download are kept.")
    }
  }
}

struct RecentIssue: Identifiable {
  let id = UUID()
  let code: String
  let message: String
  let date: Date
}

struct RoutingProfile: Identifiable {
  let raw: [String: Any]
  var id: String { raw["id"] as? String ?? "" }
  var name: String { raw["name"] as? String ?? String(localized: "Routing") }
  var enabled: Bool { raw["enabled"] as? Bool == true }
  var edited: Bool { raw["edited"] as? Bool == true }
  var source: String { raw["source"] as? String ?? "local" }
  var owner: String? { raw["providerSubscriptionId"] as? String }
  var json: String { raw["json"] as? String ?? "{}" }
  var geofiles: [[String: Any]] { raw["geofiles"] as? [[String: Any]] ?? [] }
  /// RoutingStore publishes sizes as Int, which `as? Int64` never matches.
  static func bytes(_ file: [String: Any]) -> Int64? { (file["bytes"] as? NSNumber)?.int64Value }
  var geofileError: String? { raw["geofileError"] as? String }
  var managedError: String? { (raw["managedStatus"] as? [[String: Any]] ?? []).compactMap { $0["error"] as? String }.first }
  var managedSources: [[String: Any]] { ((try? JSONSerialization.jsonObject(with: Data(json.utf8))) as? [String: Any])?["ManagedSources"] as? [[String: Any]] ?? [] }
  func managedStatus(_ id: String?) -> [String: Any] { (raw["managedStatus"] as? [[String: Any]] ?? []).first { $0["id"] as? String == id } ?? [:] }
  var reductionText: String {
    switch raw["reductionStatus"] as? String {
    case nil, "disabled": String(localized: "Off")
    case "ready", "reduced": String(localized: "Reduced to the codes in use")
    case "fullFileFallback": String(localized: "Using complete files: reduction could not preserve every reference.")
    case let message?: message
    }
  }
  var geofileStatusText: String { Self.geofileStatusText(raw["geofileStatus"] as? String) }
  static func geofileStatusText(_ status: String?) -> String {
    switch status {
    case nil: String(localized: "Not downloaded")
    case "pending": String(localized: "routing.geofile.pending", defaultValue: "Pending")
    case "ready": String(localized: "routing.geofile.ready", defaultValue: "Ready")
    case "failed": String(localized: "routing.geofile.failed", defaultValue: "Failed")
    case let other?: other
    }
  }
  static func geofileSourceText(_ source: String?) -> String {
    guard let source, !source.isEmpty else { return String(localized: "Not configured") }
    return source
  }
  static func geofileUpdatedText(_ updatedAt: String?, format: Date.FormatStyle = Date.FormatStyle(date: .abbreviated, time: .shortened)) -> String {
    guard let updatedAt, !updatedAt.isEmpty else { return String(localized: "Never") }
    if let date = ISO8601DateFormatter().date(from: updatedAt) { return format.format(date) }
    let fractional = ISO8601DateFormatter()
    fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let date = fractional.date(from: updatedAt) { return format.format(date) }
    return updatedAt
  }
}

struct ProbeResult {
  let milliseconds: Int?
  let status: String
  let revision: String
  let date: Date
  var mode = "proxy"
  var failure: String?
  /// Whether a failed test failed to reach the server, rather than not running against it.
  var serverFailure = false
  /// The status is state ("Passed", "Failed"); this is its text.
  var statusLabel: String { String(localized: String.LocalizationValue(status)) }
  var scope: String {
    switch mode {
    case "tcp": String(localized: "TCP endpoint")
    case "icmp": String(localized: "ICMP endpoint")
    case "activeProxy": String(localized: "Active connection HTTP")
    default: String(localized: "Proxy HTTP")
    }
  }
  func current(for node: ServerNode, now: Date = Date()) -> Bool { revision == node.revision && now.timeIntervalSince(date) < 300 }
  /// What Select unreachable ticks: a current test that failed to reach the server.
  func unreachable(for node: ServerNode, now: Date = Date()) -> Bool { status == "Failed" && serverFailure && current(for: node, now: now) }
  func currentMilliseconds(for node: ServerNode) -> Int? {
    guard current(for: node), status == "Passed", let milliseconds, milliseconds >= 0 else { return nil }
    return milliseconds
  }
}

/// Where a server reached the internet, from Cloudflare's trace through it.
struct ExitResult {
  let ip: String
  let country: String
  let revision: String
  var countryName: String { country == "XX" ? String(localized: "unknown country") : country == "T1" ? "Tor" : ServerLocation.fromCode(country)?.name ?? country }
  /// The name's country and the exit's, when they disagree. A provider's label is not evidence; the trace is.
  func mismatch(name: String) -> (named: ServerLocation, exit: ServerLocation)? {
    guard let named = ServerLocation.fromName(name), named.code != "EU", let exit = ServerLocation.fromCode(country), exit.code != named.code else { return nil }
    return (named, exit)
  }
  func mismatch(for node: ServerNode) -> (named: ServerLocation, exit: ServerLocation)? {
    guard let named = ServerLocation.of(node), named.code != "EU", let exit = ServerLocation.fromCode(country), exit.code != named.code else { return nil }
    return (named, exit)
  }
}

/// Home's servers as its three lists show them, rebuilt only when what they show changes.
@MainActor final class ServerListCache {
  struct Key: Equatable {
    // "all" groups by subscription and country, "country" by country alone, "favorites" not at all.
    var catalog: Int, filter: String, order: String, favoritesFirst: Bool, pinned: [String]
    // Latency order follows results; the other orders ignore them.
    var latencies: [String: Int]
  }
  /// A country's servers. `id` is what a closed group is remembered by: `<subscription>:<code>`
  /// under a subscription, `:<code>` in the list by country.
  struct Country: Identifiable { let id: String, code: String, location: ServerLocation?, nodes: [ServerNode] }
  struct Source: Identifiable { let id: String, name: String, countries: [Country], notices: [String] }
  static let maxClosedGroups = 256
  private var key: Key?
  private(set) var builds = 0
  /// Every server of the list, in the order shown; the whole list for "favorites".
  private(set) var visible: [ServerNode] = []
  /// The subscriptions of "all", pinned ones first.
  private(set) var sources: [Source] = []
  /// The countries of "country", across subscriptions.
  private(set) var countries: [Country] = []

  // shortcut: a latency order keeps results that age past five minutes until anything else changes.
  func update(_ key: Key, subscriptions: [ServerSubscription], probes: [String: ProbeResult]) {
    guard key != self.key else { return }
    self.key = key
    builds += 1
    func score(_ node: ServerNode) -> Int { guard let p = probes[node.id], p.current(for: node), let ms = p.milliseconds else { return .max }; return ms }
    let ordered = subscriptions.filter { key.pinned.contains($0.id) } + subscriptions.filter { !key.pinned.contains($0.id) }
    // Snapshot nodes already carry domain-parsed raw["location"]; batch-resolve only nodes without it.
    let unlocated = ordered.flatMap(\.nodes).filter { ServerLocation.parsed(from: $0.raw) == nil }.map(\.name)
    let fallbackLocations = unlocated.isEmpty ? [:] : ServerLocation.resolve(unlocated)
    func location(of node: ServerNode) -> ServerLocation? {
      if let entry = ServerLocation.parsed(from: node.raw) { return ServerLocation.location(for: entry) }
      if let entry = fallbackLocations[node.name] { return ServerLocation.location(for: entry) }
      return ServerLocation.fromName(node.name)
    }
    let positions = Dictionary(ordered.flatMap(\.nodes).enumerated().map { ($0.element.id, $0.offset) }, uniquingKeysWith: { first, _ in first })
    func sorted(_ nodes: [ServerNode]) -> [ServerNode] {
      nodes.sorted { a, b in
        let aPinned = key.pinned.contains(a.subscriptionID), bPinned = key.pinned.contains(b.subscriptionID)
        if aPinned != bPinned { return aPinned }
        if key.favoritesFirst && a.favorite != b.favorite { return a.favorite }
        if key.order == "name" {
          let compared = a.name.localizedStandardCompare(b.name)
          if compared != .orderedSame { return compared == .orderedAscending }
        }
        if key.order == "latency" && score(a) != score(b) { return score(a) < score(b) }
        return (positions[a.id] ?? .max) < (positions[b.id] ?? .max)
      }
    }
    func grouped(_ nodes: [ServerNode], under source: String) -> [Country] {
      Dictionary(grouping: nodes, by: { location(of: $0)?.code ?? "other" }).map { code, nodes in
        Country(id: "\(source):\(code)", code: code, location: nodes.first.flatMap(location(of:)), nodes: sorted(nodes))
      }.sorted { a, b in
        if a.code == "other" { return false }; if b.code == "other" { return true }
        return (a.location?.name ?? "").localizedStandardCompare(b.location?.name ?? "") == .orderedAscending
      }
    }
    sources = []; countries = []
    switch key.filter {
    case "favorites": visible = sorted(ordered.flatMap(\.nodes).filter(\.favorite))
    case "country":
      countries = grouped(ordered.flatMap(\.nodes), under: "")
      visible = countries.flatMap(\.nodes)
    default:
      // A provider whose feed holds only messages keeps its header, so the messages show.
      sources = ordered.filter { !$0.nodes.isEmpty || !$0.notices.isEmpty }
        .map { Source(id: $0.id, name: $0.name, countries: grouped($0.nodes, under: $0.id), notices: $0.notices) }
      visible = sources.flatMap { $0.countries.flatMap(\.nodes) }
    }
  }

  /// The closed groups after `group` is opened or closed. Groups of a subscription that is gone
  /// are dropped, so the list cannot grow without end.
  static func toggled(_ group: String, closed: [String], subscriptions: [String]) -> [String] {
    var next = Set(closed.filter { $0.hasPrefix(":") || subscriptions.contains(String($0.prefix { $0 != ":" })) })
    if next.remove(group) == nil { next.insert(group) }
    return Array(next.sorted().prefix(maxClosedGroups))
  }
}

/// Download and upload speed from two growing byte counters, sampled at times the caller supplies.
struct TrafficRate: Equatable {
  struct Speed: Equatable { let down: Double; let up: Double }
  private struct Sample: Equatable { let down: UInt64; let up: UInt64; let time: TimeInterval }
  private var last: Sample?
  /// Bytes per second between the last two samples; nil until there are two.
  private(set) var speed: Speed?

  /// A counter that went back (the core restarted), a missing one or no time passed gives no speed.
  mutating func record(down: UInt64?, up: UInt64?, at time: TimeInterval) {
    guard let down, let up else { reset(); return }
    defer { last = Sample(down: down, up: up, time: time) }
    guard let previous = last, time > previous.time, down >= previous.down, up >= previous.up else { speed = nil; return }
    let elapsed = time - previous.time
    speed = Speed(down: Double(down - previous.down) / elapsed, up: Double(up - previous.up) / elapsed)
  }

  mutating func reset() { last = nil; speed = nil }
}

struct IOSPreferences: Codable, Equatable {
  var version = 1
  var theme = "system"
  var accent = "evergreen"
  var serverOrder = "provider"
  // Optional, so that preferences saved before it still decode; nil is on.
  var favoritesFirst: Bool?
  var pinned: [String] = []
  // The subscriptions and countries closed on Home; all others show their servers. Optional,
  // as `favoritesFirst` is.
  var closedGroups: [String]?
  var expiryReminders = false
  var autoUpdateHours = 4
  var probeMode = "proxy"
  var probeURL = "https://www.gstatic.com/generate_204"
  var probeMethod = "GET"
  var probeVariant = "default"
  var probeTimeout = 5
  var probeExpectedStatus = 204
  var probeExpectedBody = ""
  var automation = AutomationConfiguration()
}

struct IOSTunnelSettings: Codable, Equatable {
  var version = 1
  var socksPort = 10890
  var httpPort = 10891
  var httpInboundEnabled = false
  var allowLAN = false
  var inboundAuthEnabled = false
  var inboundCredentialRef: String?
  /// On for a new install: iOS starts no killed extension again without it. Saved settings keep their choice.
  var onDemandEnabled = true
  /// Joining a Wi-Fi network outside trustedWiFiNetworks connects, through On Demand. Optional: older saved settings lack them.
  var connectOnUntrustedWiFi: Bool?
  var trustedWiFiNetworks: [String]?
  var includeAllNetworks = false
  /// A failed tunnel keeps its routes and its On Demand Connect rule, and the app never stops it by itself, without
  /// Include all networks; nil is off. Optional: older saved settings lack it. Not part of the plan.
  var protectOnFailure: Bool?
  var enforceRoutes = false
  /// The route exclusions of the hide-icon workaround; nil is off. Optional: older saved settings lack it.
  var hideVPNIcon: Bool?
  var disconnectOnSleep = false
  var preferredIP = "ipv4"
  var profilePreferredIP = "inherit"
  var profileDNSMode = "inherit"
  /// Settings > DNS's own resolvers as the domain's checked JSON text (RoutingDomainDecoder.customDNSText); in
  /// force only while profileDNSMode is "custom", and kept as a draft under another choice.
  var customDNS: String?
  var resolveServer = false
  var fragmentationEnabled = false
  var fragmentPackets = "tlshello"
  var fragmentLength = "100-200"
  var fragmentInterval = "0-1"
  var muxEnabled = false
  /// The TLS hello of server connections; nil keeps the one each server's link names. Optional: older saved settings lack it.
  var tlsFingerprint: String?
  var sniffingEnabled = true
  var monitoringEnabled = false
  var recordDiagnostics: Bool? // optional, so settings saved by older builds still decode
  var idleTimeoutSeconds = 1800
  var tcpMaxConnections = 2_048
  var udpMaxConnections = 1_024
  var includedRoutes = ["0.0.0.0/0", "::/0"]
  var excludedRoutes: [String] = []

  /// Custom DNS's resolvers in a line, as the Routing tab's DNS card names them; nil when it is not set up.
  var customDNSSummary: String? {
    guard let fields = RoutingDomainDecoder.customDNSFields(customDNS) else { return nil }
    func resolver(_ role: String) -> String {
      let doh = fields["\(role)DNSType"] as? String == "DoH"
      let host = doh ? URL(string: fields["\(role)DNSDomain"] as? String ?? "")?.host ?? "" : ""
      return "\(host.isEmpty ? fields["\(role)DNSIP"] as? String ?? "" : host) · \(doh ? "DoH" : "UDP")"
    }
    let remote = resolver("Remote"), domestic = resolver("Domestic")
    return remote == domestic ? remote : "\(remote), \(domestic)"
  }
  var protectionSettings: AppleProtectionSettings {
    AppleProtectionSettings(
      includeAllNetworks: includeAllNetworks,
      protectOnFailure: protectOnFailure,
      enforceRoutes: enforceRoutes,
      disconnectOnSleep: disconnectOnSleep,
      onDemandEnabled: onDemandEnabled,
      connectOnUntrustedWiFi: connectOnUntrustedWiFi == true,
      trustedWiFiNetworks: trustedWiFiNetworks ?? []
    )
  }

  /// Failure protection at either level: Include all networks (strict) or protectOnFailure (standard). What needs
  /// the OS to force every socket into the tunnel reads includeAllNetworks alone.
  var retainsProtection: Bool {
    AppleProtectionPolicy.retainsProtection(includeAllNetworks: includeAllNetworks, protectOnFailure: protectOnFailure)
  }

  typealias KillSwitch = AppleKillSwitchLevel
  /// The level Settings shows, derived from both fields and never stored: Strict whatever protectOnFailure says.
  /// Picking one writes both as one choice.
  var killSwitch: KillSwitch {
    get { AppleProtectionPolicy.level(includeAllNetworks: includeAllNetworks, protectOnFailure: protectOnFailure) }
    set {
      let flags = AppleProtectionPolicy.flags(for: newValue)
      includeAllNetworks = flags.includeAllNetworks
      protectOnFailure = flags.protectOnFailure
    }
  }

  /// Under Strict, what `directSources` says goes Direct, which iOS then drops; nil for another level, a list not known
  /// or an empty one.
  func strictDirectWarning(_ sources: [DirectSource]?) -> String? {
    guard killSwitch == .strict, let sources, !sources.isEmpty else { return nil }
    let names = sources.map { source in
      let name = switch source.id {
      case .rules: String(localized: "routing rules")
      case .defaultRoute: String(localized: "the default route")
      case .dns: String(localized: "DNS")
      case .perApp: String(localized: "per-app rules")
      case .profileOwn: String(localized: "the provider profile’s own rules")
      }
      return source.certainty == .possible ? String(localized: "\(name) (possibly)") : name
    }
    return String(localized: "In Strict mode iOS blocks Direct connections. Going Direct now: \(names.joined(separator: ", ")). Standard removes the system-level block and keeps Direct working.")
  }

  static func validRange(_ text: String, low: Int, high: Int) -> Bool {
    let parts = text.split(separator: "-", omittingEmptySubsequences: false)
    guard (1...2).contains(parts.count), parts.allSatisfy({ !$0.isEmpty && $0.allSatisfy(\.isNumber) }),
          let a = Int(parts[0]), let b = Int(parts[parts.count - 1]) else { return false }
    return a >= low && a <= b && b <= high
  }

  static func validFragmentPackets(_ text: String) -> Bool {
    text == "tlshello" || validRange(text, low: 1, high: 65535)
  }

  var effectiveExcludedRoutes: [String] {
    excludedRoutes
      + (includeAllNetworks ? [] : TunnelSettingsFactory.discoveryRoutes)
      + (hideVPNIcon == true ? TunnelSettingsFactory.hideVPNIconRoutes : [])
  }

  mutating func normalizeLegacyPersistedRoutes() {
    includedRoutes = TunnelSettingsFactory.normalizeLegacyPersistedRoutes(includedRoutes)
    excludedRoutes = TunnelSettingsFactory.normalizeLegacyPersistedRoutes(excludedRoutes)
  }

  func validate(requireEffectiveRoutes: Bool = true, allowLegacyRoutes: Bool = false) throws {
    guard version == 1, (1...65535).contains(socksPort), (1...65535).contains(httpPort),
          !httpInboundEnabled || socksPort != httpPort, !allowLAN || inboundAuthEnabled,
          !inboundAuthEnabled || inboundCredentialRef != nil,
          ["inherit", "automatic", "ipv4", "ipv6"].contains(profilePreferredIP),
          ["inherit", "routing", "default", "custom"].contains(profileDNSMode),
          customDNS == nil || RoutingDomainDecoder.customDNSFields(customDNS).flatMap(RoutingDomainDecoder.customDNSText) != nil,
          tlsFingerprint == nil || TunnelRuntimeSettings.tlsFingerprints.contains(tlsFingerprint!),
          Self.validFragmentPackets(fragmentPackets),
          Self.validRange(fragmentLength, low: 1, high: 65535), Self.validRange(fragmentInterval, low: 0, high: 1000),
          (trustedWiFiNetworks ?? []).count <= 64,
          (trustedWiFiNetworks ?? []).allSatisfy({ (1...32).contains($0.utf8.count) &&
            $0.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7f }) }),
          !(enforceRoutes && includeAllNetworks)
    else { throw IOSAppError.invalidSettings }
    guard let routePlan = TunnelSettingsFactory.routePlan(
      platform: "ios",
      includedRoutes: includedRoutes,
      excludedRoutes: excludedRoutes,
      includeAllNetworks: false,
      hideVPNIcon: hideVPNIcon == true,
      keepDiscovery: includeAllNetworks,
      enforceRoutes: enforceRoutes
    ) else {
      throw IOSAppError.invalidSettings
    }
    let legacyUnsupported = allowLegacyRoutes && routePlan.error == "invalidCidr" &&
      TunnelSettingsFactory.allowLegacyUnsupportedRoutes(
        platform: "ios",
        included: includedRoutes,
        excluded: excludedRoutes,
        hideVPNIcon: hideVPNIcon == true,
        keepDiscovery: includeAllNetworks
      )
    guard routePlan.ok || (!requireEffectiveRoutes && routePlan.error == "noEffectiveRoutes") || legacyUnsupported else {
      throw IOSAppError.invalidSettings
    }
    try runtime().validate()
  }

  func runtime(nodePreference: String? = nil) throws -> TunnelRuntimeSettings {
    var map = try JSONSerialization.jsonObject(with: JSONEncoder().encode(TunnelRuntimeSettings.defaults)) as! [String: Any]
    let own = try JSONSerialization.jsonObject(with: JSONEncoder().encode(self)) as! [String: Any]
    for (key, value) in own where map[key] != nil || ["fragmentPackets", "fragmentLength", "fragmentInterval", "httpPort", "allowLAN", "inboundAuthEnabled", "inboundCredentialRef", "resolveServer", "profileDNSMode", "tlsFingerprint", "recordDiagnostics"].contains(key) {
      map[key] = value
    }
    if profilePreferredIP != "inherit" { map["profilePreferredIP"] = profilePreferredIP }
    if let nodePreference { map["profilePreferredIP"] = nodePreference; map["preferredIP"] = nodePreference }
    map["useDNSFromJSON"] = profileDNSMode != "default"
    // A Custom DNS draft reaches the tunnel only while it is chosen.
    if profileDNSMode == "custom", let customDNS { map["customDNS"] = customDNS }
    return try JSONDecoder().decode(TunnelRuntimeSettings.self, from: JSONSerialization.data(withJSONObject: map))
  }

  var compilerRuntime: [String: Any] {
    var runtime: [String: Any] = ["fragmentationEnabled": fragmentationEnabled, "fragmentPackets": fragmentPackets,
     "fragmentLength": fragmentLength, "fragmentInterval": fragmentInterval, "muxEnabled": muxEnabled,
     "tlsFingerprint": tlsFingerprint ?? "server",
     "preferredIp": preferredIP, "connectionIdleSeconds": idleTimeoutSeconds, "sniffingEnabled": sniffingEnabled,
     "httpInboundEnabled": httpInboundEnabled, "httpPort": httpPort, "allowLan": allowLAN,
     "useDnsFromJson": profileDNSMode != "default", "profileDnsMode": profileDNSMode,
     "perAppMode": "off", "perAppProcesses": []]
    if profileDNSMode == "custom", let custom = RoutingDomainDecoder.customDNSFields(customDNS) { runtime["customDns"] = custom }
    return runtime
  }
}
