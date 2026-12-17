import Foundation
import UIKit

// What a routing profile does, as the Rust domain crate explains it (native/elarni-domain/src/routing_explain.rs
// documents each request and response). The app only renders and localizes these answers.

enum RuleAction: String, Decodable, CaseIterable, Sendable {
  case block, direct, proxy
}

enum RuleListKind: String, Decodable, Sendable {
  case sites, networks
}

/// How the app names a rule, as data it localizes (RuleLabel in routing_explain.rs).
struct RuleLabel: Decodable, Equatable, Sendable {
  let kind: String
  let value: String
}

struct RuleListView: Decodable, Equatable, Sendable {
  let kind: RuleListKind
  let code: String
  /// Null when the file is not read or has no such list.
  let count: Int?
}

struct RuleViewKey: Hashable, Sendable {
  let field: String
  let text: String
}

struct RuleView: Decodable, Equatable, Sendable {
  let text: String
  /// "sites" or "ips".
  let field: String
  let label: RuleLabel
  let list: RuleListView?
  let inverted: Bool
  let plain: Bool
  private enum CodingKeys: String, CodingKey { case text, field, label, list, inverted, plain }
  init(text: String, field: String, label: RuleLabel, list: RuleListView?, inverted: Bool, plain: Bool = false) {
    self.text = text; self.field = field; self.label = label; self.list = list; self.inverted = inverted; self.plain = plain
  }
  init(from decoder: Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    text = try container.decode(String.self, forKey: .text)
    field = try container.decode(String.self, forKey: .field)
    label = try container.decode(RuleLabel.self, forKey: .label)
    list = try container.decodeIfPresent(RuleListView.self, forKey: .list)
    inverted = try container.decode(Bool.self, forKey: .inverted)
    plain = try container.decodeIfPresent(Bool.self, forKey: .plain) ?? false
  }
}

struct RuleGroupView: Decodable, Equatable, Sendable {
  let action: RuleAction
  let rules: [RuleView]
}

struct ManagedListView: Decodable, Equatable, Sendable {
  let action: RuleAction
  let url: String
}

/// A resolver in the order the core asks them.
struct ResolverView: Decodable, Equatable, Sendable {
  /// "DoH" or "DoU".
  let type: String
  let address: String
  let host: String
  let route: RuleAction?
  let forced: Bool
  /// "all" (every name no resolver has as its own, in turn), "sites" (its `sites` and `lists` only) or "none".
  let answers: String
  let sites: [RuleView]
  let lists: [String]
}

/// A fixed address: `name` exact, or a "*." name for the names below it.
struct HostView: Decodable, Equatable, Sendable {
  let name: String
  let address: String
  var wildcard = false
}

struct DNSSystemView: Decodable, Equatable, Sendable {
  let names: [String]
}

struct DNSView: Decodable, Equatable, Sendable {
  let resolvers: [ResolverView]
  /// The names the network is asked for first; nil when System DNS is off.
  let system: DNSSystemView?
  let hosts: [HostView]
  let fakeDns: Bool
}

/// How a checked name is looked up: the `fixed` address that answers it without a lookup, else the System DNS name
/// that takes it first and the resolvers (indexes into `DNSView.resolvers`) asked in turn.
struct DNSCheckView: Decodable, Equatable, Sendable {
  let fixed: HostView?
  let system: String?
  /// Apps get a Fake DNS address first.
  let fake: Bool
  let resolvers: [Int]
  /// A list not read yet may change it.
  let uncertain: Bool
}

/// One name or network an earlier group takes, with the rule that takes it.
struct OverlapExampleView: Decodable, Equatable, Sendable {
  let item: String
  let action: RuleAction
  let rule: String
}

struct OverlapView: Decodable, Equatable, Sendable {
  let action: RuleAction
  let rule: String
  let sites: Bool
  let taken: Int
  let never: Bool
  /// Up to three.
  var examples: [OverlapExampleView] = []
  private enum CodingKeys: String, CodingKey { case action, rule, sites, taken, never, examples }
  init(action: RuleAction, rule: String, sites: Bool, taken: Int, never: Bool, examples: [OverlapExampleView] = []) {
    self.action = action; self.rule = rule; self.sites = sites; self.taken = taken; self.never = never; self.examples = examples
  }
  init(from decoder: Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    action = try container.decode(RuleAction.self, forKey: .action)
    rule = try container.decode(String.self, forKey: .rule)
    sites = try container.decode(Bool.self, forKey: .sites)
    taken = try container.decode(Int.self, forKey: .taken)
    never = try container.decode(Bool.self, forKey: .never)
    examples = try container.decodeIfPresent([OverlapExampleView].self, forKey: .examples) ?? []
  }
}

/// `routingOverview` response.
struct RoutingOverviewData: Decodable, Equatable, Sendable {
  let groups: [RuleGroupView]
  let managed: [ManagedListView]
  let proxyFallback: Bool
  let domainStrategy: String
  /// The domain strategy, only when the profile has network rules.
  let networkNote: String?
  let dns: DNSView
  /// Null while a list rule's file is not read.
  let overlaps: [OverlapView]?

  /// The rules and downloaded lists, as the picker counts them.
  var ruleCount: Int { groups.reduce(0) { $0 + $1.rules.count } + managed.count }
  func overlap(_ action: RuleAction, _ rule: String) -> OverlapView? {
    overlaps?.first { $0.action == action && $0.rule == rule }
  }
}

struct RuleHit: Decodable, Equatable, Sendable {
  let action: RuleAction
  let rule: String
}

/// `routingCheck` response.
struct RoutingCheckData: Decodable, Equatable, Sendable {
  enum Target: Decodable, Equatable, Sendable {
    case name(String), address(String)
    private enum Keys: String, CodingKey { case name, address }
    init(from decoder: Decoder) throws {
      let container = try decoder.container(keyedBy: Keys.self)
      if let name = try container.decodeIfPresent(String.self, forKey: .name) { self = .name(name) }
      else { self = .address(try container.decode(String.self, forKey: .address)) }
    }
  }
  let target: Target?
  let outsideVpn: Bool
  let action: RuleAction?
  let hit: RuleHit?
  let alsoMatch: [RuleHit]
  let unchecked: [String]
  /// "addressNext" or "addressFirst".
  let note: String?
  /// True when an earlier unread rule/list or a resolved-address check could change `action`.
  let uncertain: Bool
  /// How the name is looked up; nil for an address.
  let dns: DNSCheckView?
  private enum CodingKeys: String, CodingKey { case target, outsideVpn, action, hit, alsoMatch, unchecked, note, uncertain, dns }
  init(from decoder: Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    target = try container.decodeIfPresent(Target.self, forKey: .target)
    outsideVpn = try container.decode(Bool.self, forKey: .outsideVpn)
    action = try container.decodeIfPresent(RuleAction.self, forKey: .action)
    hit = try container.decodeIfPresent(RuleHit.self, forKey: .hit)
    alsoMatch = try container.decodeIfPresent([RuleHit].self, forKey: .alsoMatch) ?? []
    unchecked = try container.decodeIfPresent([String].self, forKey: .unchecked) ?? []
    note = try container.decodeIfPresent(String.self, forKey: .note)
    uncertain = try container.decodeIfPresent(Bool.self, forKey: .uncertain) ?? false
    dns = try container.decodeIfPresent(DNSCheckView.self, forKey: .dns)
  }
}

/// What a typed rule means (`routingDescribe`, RuleMeaning in routing_explain.rs): `form` names the branch.
struct RuleMeaning: Decodable, Equatable, Sendable {
  let form: String
  var url: String?
  var matchMode: String?
  var kind: RuleListKind?
  var code: String?
  var inverted: Bool?
  /// "read", "missing" or "unread".
  var state: String?
  var count: Int?
  var examples: [String]?
  var file: String?
  var network: String?
  var address: String?
  /// Whether the compiler takes an address or a network.
  var valid: Bool?
  var pattern: String?
  var tld: String?
  var domain: String?
  var name: String?
  var keyword: String?
  var value: String?
  var text: String?
  /// The rule to use instead of a plain one (domain:<text>).
  var suggestion: String?

  init(form: String, text: String? = nil, suggestion: String? = nil) {
    self.form = form
    self.text = text
    self.suggestion = suggestion
  }

  /// Whether the rule goes into a group's network rules (…Ip) rather than its site rules.
  var isNetwork: Bool {
    switch form {
    case "address", "network", "notNetwork": true
    case "list", "extFile": kind == .networks
    default: false
    }
  }
  /// An address or a network the compiler refuses.
  var invalidAddress: Bool { ["address", "network", "notNetwork"].contains(form) && valid == false }
}

/// A list of the profile's files to add (`routingLists`).
struct RuleListItem: Decodable, Equatable, Sendable, Identifiable {
  let rule: String
  let code: String
  let label: RuleLabel
  let count: Int
  var id: String { rule }
}

/// `routingLists`: each file's lists sorted by code; nil for a file not read.
struct RoutingListsData: Decodable, Equatable, Sendable {
  let sites: [RuleListItem]?
  let networks: [RuleListItem]?
}

/// `routingEntries`: a list's size and first entries; `unread` when its file is not read.
struct RoutingEntriesData: Decodable, Equatable, Sendable {
  var unread: Bool?
  var kind: RuleListKind?
  var code: String?
  var inverted: Bool?
  var missing: Bool?
  var count: Int?
  var examples: [String]?
}

/// Where the selected server's traffic goes Direct (`directSources`, native/elarni-domain/src/direct_sources.rs).
struct DirectSource: Equatable, Sendable {
  enum ID: String, Sendable { case rules, defaultRoute, dns, perApp, profileOwn }
  enum Certainty: String, Decodable, Sendable { case certain, possible }
  let id: ID
  let certainty: Certainty
}

/// `directSources`, in the domain's order (empty: nothing goes Direct). Another schema or an unknown certainty fails
/// it, so the answer is not known; a source this version does not know is left out.
struct DirectSourcesData: Decodable, Sendable {
  let sources: [DirectSource]
  let policyVersion: Int?
  private struct Item: Decodable { let id: String; let certainty: DirectSource.Certainty }
  private enum Keys: CodingKey { case schemaVersion, policyVersion, sources }
  init(sources: [DirectSource], policyVersion: Int? = nil) {
    self.sources = sources
    self.policyVersion = policyVersion
  }
  init(from decoder: Decoder) throws {
    let container = try decoder.container(keyedBy: Keys.self)
    guard try container.decode(Int.self, forKey: .schemaVersion) == 1 else {
      throw DecodingError.dataCorruptedError(forKey: .schemaVersion, in: container, debugDescription: "unsupported schemaVersion")
    }
    policyVersion = try container.decodeIfPresent(Int.self, forKey: .policyVersion)
    sources = try container.decode([Item].self, forKey: .sources).compactMap { item in
      DirectSource.ID(rawValue: item.id).map { DirectSource(id: $0, certainty: item.certainty) }
    }
  }
}

/// The full original geofiles of a profile; either may be missing, and its lists are then unread.
struct RoutingFiles: Hashable, Sendable {
  var sites: String?
  var networks: String?
  var payload: [String: Any] {
    var files: [String: Any] = [:]
    if let sites { files["sites"] = sites }
    if let networks { files["networks"] = networks }
    return files
  }
}

/// The VPN's network routes, as Settings › Apps & routes saves them.
struct RoutingNetworkRoutes: Hashable, Sendable {
  private static let discoveryRoutes = ["224.0.0.0/4", "255.255.255.255/32", "ff00::/8"]
  private static let hideVPNIconRoutes = ["0.0.0.0/8", "::/128"]
  private static let requiredV4 = ["198.18.0.0/15"]
  private static let requiredV6 = ["fc00::/18", "2001:2::1/128"]

  var included: [String]
  var excluded: [String]
  var includeAll: Bool
  var hideVPNIcon: Bool
  init(_ settings: IOSTunnelSettings) {
    included = settings.includedRoutes
    excluded = settings.excludedRoutes
    includeAll = settings.includeAllNetworks
    hideVPNIcon = settings.hideVPNIcon == true
  }
  /// Effective tunnel routes matching TunnelSettingsFactory: discovery exclusions (unless
  /// includeAllNetworks keeps everything inside), hide-icon exclusions, and FakeDNS/DNS pools.
  var payload: [String: Any] {
    let rawExcluded = excluded + (includeAll ? [] : Self.discoveryRoutes) + (hideVPNIcon ? Self.hideVPNIconRoutes : [])
    let routesIPv6 = TunnelSettingsFactory.routesIPv6(includedRoutes: included, excludedRoutes: rawExcluded)
    let effectiveIncluded = includeAll
      ? ["0.0.0.0/0", "::/0"]
      : included + Self.requiredV4 + (routesIPv6 ? Self.requiredV6 : [])
    var effectiveExcluded = TunnelSettingsFactory.protectedExclusions(excluded, routesIPv6: routesIPv6)
    if !includeAll { effectiveExcluded += Self.discoveryRoutes }
    if hideVPNIcon { effectiveExcluded += Self.hideVPNIconRoutes }
    return ["included": effectiveIncluded, "excluded": effectiveExcluded, "includeAll": includeAll]
  }
  /// Whether every address goes into the VPN.
  var all: Bool { includeAll || Set(included).isSuperset(of: ["0.0.0.0/0", "::/0"]) }
}

extension RoutingProfile {
  /// The complete lists the interface reads: each geofile's original.
  var explainFiles: RoutingFiles {
    func original(_ name: String) -> String? { geofiles.first { $0["name"] as? String == name }?["original"] as? String }
    return RoutingFiles(sites: original("geosite"), networks: original("geoip"))
  }
}

enum RoutingExplain {
  enum Failure: Error, Equatable {
    /// The crate refuses the profile (PARSE_ERROR invalidRouting).
    case invalidRouting
    /// `routingEntries` of a rule that names no list.
    case notAList
    /// Domain crate or payload reported an unsupported policy explain version.
    case unsupportedVersion
    case failed
  }

  // Reading a list file can take 100 ms or more: requests run here, never on the main actor.
  private static let queue = DispatchQueue(label: "elarni.ios.routing-explain", qos: .userInitiated)

  /// One request through the domain crate's JSON envelope; blocks, so call it off the main actor.
  nonisolated static func request(_ operation: String, payload: [String: Any]) throws -> Data {
    guard elarni_abi_version() == ELARNI_ABI_VERSION,
          JSONSerialization.isValidJSONObject(payload),
          let request = try? JSONSerialization.data(withJSONObject: ["schemaVersion": 1, "operation": operation, "payload": payload]),
          let handle = elarni_handle_new() else { throw Failure.failed }
    defer { elarni_handle_free(handle) }
    var output = ElarniBuffer(data: nil, len: 0, capacity: 0)
    let status = request.withUnsafeBytes { bytes in
      elarni_request(handle, bytes.bindMemory(to: UInt8.self).baseAddress, request.count, &output)
    }
    defer { elarni_buffer_free(output) }
    guard let bytes = output.data else { throw Failure.failed }
    let data = Data(bytes: bytes, count: output.len)
    guard status == ELARNI_STATUS_OK else {
      let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
      if status == ELARNI_STATUS_UNSUPPORTED_VERSION { throw Failure.unsupportedVersion }
      guard status == ELARNI_STATUS_PARSE_ERROR else { throw Failure.failed }
      switch body?["code"] as? String {
      case "invalidRouting": throw Failure.invalidRouting
      case "notAListRule": throw Failure.notAList
      default: throw Failure.failed
      }
    }
    return data
  }

  /// Policy-aware Rust domain explain request routed through `RoutingDomainDecoder`.
  nonisolated static func policyRequest(_ operation: String, payload: [String: Any]) throws -> Data {
    let reply: (status: ElarniStatus, response: [String: Any]?)
    do { reply = try RoutingDomainDecoder.requestStatus(operation, payload: payload) }
    catch { throw Failure.failed }
    guard reply.status == ELARNI_STATUS_OK, let response = reply.response,
          JSONSerialization.isValidJSONObject(response),
          let data = try? JSONSerialization.data(withJSONObject: response) else {
      if reply.status == ELARNI_STATUS_UNSUPPORTED_VERSION { throw Failure.unsupportedVersion }
      if reply.status == ELARNI_STATUS_PARSE_ERROR, reply.response?["code"] as? String == "invalidRouting" {
        throw Failure.invalidRouting
      }
      throw Failure.failed
    }
    return data
  }

  static func decode<Value: Decodable>(_ data: Data, as type: Value.Type = Value.self) throws -> Value {
    do { return try JSONDecoder().decode(Value.self, from: data) }
    catch let failure as Failure { throw failure }
    catch { throw Failure.failed }
  }

  private static func perform<Value: Decodable & Sendable>(
    _ operation: String,
    _ payload: [String: Any],
    as type: Value.Type,
    policy: Bool = false
  ) async throws -> Value {
    let body = try JSONSerialization.data(withJSONObject: payload)
    let value: Value = try await withCheckedThrowingContinuation { continuation in
      queue.async {
        continuation.resume(with: Result {
          guard let payload = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else { throw Failure.failed }
          let data = policy ? try policyRequest(operation, payload: payload) : try request(operation, payload: payload)
          return try decode(data, as: Value.self)
        })
      }
    }
    try Task.checkCancellation()
    return value
  }

  static func overview(profile: String, files: RoutingFiles, serverCarriesUdp: Bool) async throws -> RoutingOverviewData {
    try await perform("routingOverview", ["profile": profile, "files": files.payload, "serverCarriesUdp": serverCarriesUdp],
      as: RoutingOverviewData.self)
  }

  /// Policy-aware v2 `routingOverview` (`policyVersion: 1`, secret-free).
  static func policyOverview(_ payload: [String: Any]) async throws -> PolicyOverviewData {
    try await perform("routingOverview", payload, as: PolicyOverviewData.self, policy: true)
  }

  /// Policy-aware v2 `routingCheck` (`policyVersion: 1`, secret-free).
  static func policyCheck(_ payload: [String: Any]) async throws -> PolicyCheckData {
    try await perform("routingCheck", payload, as: PolicyCheckData.self, policy: true)
  }

  /// `directSources` of a compile payload with its `files`; fails when the domain refuses the compile.
  static func directSources(_ payload: [String: Any]) async throws -> DirectSourcesData {
    try await perform("directSources", payload, as: DirectSourcesData.self)
  }

  static func lists(files: RoutingFiles) async throws -> RoutingListsData {
    try await perform("routingLists", ["files": files.payload], as: RoutingListsData.self)
  }

  /// A list rule's size and first `limit` entries; nil when the rule names no list.
  static func entries(rule: String, files: RoutingFiles, limit: Int = 4) async throws -> RoutingEntriesData? {
    do { return try await perform("routingEntries", ["rule": rule, "files": files.payload, "limit": limit], as: RoutingEntriesData.self) }
    catch Failure.notAList { return nil }
  }

  static func describe(rule: String, files: RoutingFiles) async throws -> RuleMeaning {
    try await perform("routingDescribe", ["rule": rule, "files": files.payload], as: RuleMeaning.self)
  }

  /// Where a connection to `target` goes; `profile` nil when no profile runs.
  /// Without `routes` nothing is outside the VPN, as the editor checks the rules alone.
  static func check(profile: String?, files: RoutingFiles, target: String, routes: RoutingNetworkRoutes?) async throws -> RoutingCheckData {
    var payload: [String: Any] = ["files": files.payload, "target": target]
    if let routes { payload["routes"] = routes.payload }
    if let profile { payload["profile"] = profile }
    return try await perform("routingCheck", payload, as: RoutingCheckData.self)
  }
}

/// The overview of a profile, as the page has it.
enum RoutingOverviewState: Equatable {
  case loading
  case ready(RoutingOverviewData)
  /// The crate refuses the profile: the path shows no rules.
  case invalid
  case failed
  var data: RoutingOverviewData? { if case .ready(let data) = self { data } else { nil } }
}

/// The v2 policy-aware overview of a profile, as the Routing page renders it.
enum PolicyOverviewState: Equatable {
  case loading
  case ready(PolicyOverviewData)
  case invalid
  case unsupportedVersion
  case failed
  var data: PolicyOverviewData? { if case .ready(let data) = self { data } else { nil } }
}

/// What the page has asked the crate, kept while the app runs so going back to a profile or retyping a check does
/// not read its lists again. Keys hold the profile text and the files' paths, which change with every download.
@MainActor @Observable
final class RoutingExplainCache {
  struct OverviewKey: Hashable { let profile: String; let files: RoutingFiles; let udp: Bool }
  /// Lightweight scalar identity for cached v2 policy overviews; computed without building FFI payloads
  /// or reading Keychain during SwiftUI body evaluation.
  struct PolicyKey: Hashable {
    let profileID: String
    let profileJSON: String
    let files: RoutingFiles
    let isViewedOnly: Bool
    let catalogRevision: Int
    let coordinatedRevision: UInt64
    let selectedID: String?
    let serverCarriesUdp: Bool
    let serverRouting: Bool
    let systemDNSUnavailable: Bool
    let liveSession: String?
    let liveRevision: UInt64?
    let livePolicySequence: UInt64?
    let liveUnknown: Bool
    let usingPreviousConfig: Bool
  }
  private(set) var overviews: [OverviewKey: RoutingOverviewState] = [:]
  private(set) var policyOverviews: [PolicyKey: PolicyOverviewState] = [:]
  /// Rule counts by profile text, for the picker; nil for a profile the crate refuses.
  private(set) var counts: [String: Int?] = [:]

  func overview(_ key: OverviewKey) -> RoutingOverviewState? { overviews[key] }
  func policyOverview(_ key: PolicyKey) -> PolicyOverviewState? { policyOverviews[key] }

  func load(_ key: OverviewKey) async {
    if let known = overviews[key], known != .failed { return }
    overviews[key] = .loading
    let state: RoutingOverviewState
    do { state = .ready(try await RoutingExplain.overview(profile: key.profile, files: key.files, serverCarriesUdp: key.udp)) }
    catch RoutingExplain.Failure.invalidRouting { state = .invalid }
    catch is CancellationError { overviews[key] = nil; return }
    catch { state = .failed }
    // Only the newest few stay: a profile is re-read when its text or files change.
    if overviews.count > 24 { overviews = overviews.filter { $0.key == key || $0.value == .loading } }
    overviews[key] = state
    if case .ready(let data) = state { counts[key.profile] = data.ruleCount }
    if state == .invalid { counts[key.profile] = .some(nil) }
  }

  func loadPolicy(_ key: PolicyKey, profileJSON: String, payload: () -> [String: Any]) async {
    if let known = policyOverviews[key], known != .failed { return }
    policyOverviews[key] = .loading
    let builtPayload = payload()
    let state: PolicyOverviewState
    do { state = .ready(try await RoutingExplain.policyOverview(builtPayload)) }
    catch RoutingExplain.Failure.invalidRouting { state = .invalid }
    catch RoutingExplain.Failure.unsupportedVersion { state = .unsupportedVersion }
    catch is CancellationError { policyOverviews[key] = nil; return }
    catch { state = .failed }
    if policyOverviews.count > 24 { policyOverviews = policyOverviews.filter { $0.key == key || $0.value == .loading } }
    policyOverviews[key] = state
    if case .ready(let data) = state { counts[profileJSON] = data.ruleCount }
    if state == .invalid { counts[profileJSON] = .some(nil) }
  }

  /// The picker's rule counts; without files, so no list is read.
  func loadCounts(_ profiles: [String]) async {
    for profile in profiles where counts[profile] == nil {
      do { counts[profile] = try await RoutingExplain.overview(profile: profile, files: RoutingFiles(), serverCarriesUdp: true).ruleCount }
      catch RoutingExplain.Failure.invalidRouting { counts[profile] = .some(nil) }
      catch { return }
    }
    let kept = Set(profiles)
    counts = counts.filter { kept.contains($0.key) }
  }
}

// MARK: - Words

enum RoutingWords {
  static func action(_ action: RuleAction) -> String {
    switch action {
    case .block: String(localized: "routing.group.block", defaultValue: "Block")
    case .direct: String(localized: "routing.group.direct", defaultValue: "Direct")
    case .proxy: String(localized: "routing.group.proxy", defaultValue: "Proxy")
    }
  }

  /// A rule's readable name, as the desktop's ruleLabel writes it.
  static func label(_ label: RuleLabel, locale: Locale = .current) -> String {
    switch label.kind {
    case "private": String(localized: "Local network")
    case "country": locale.localizedString(forRegionCode: label.value) ?? label.value
    case "tld": String(localized: "All .\(label.value) sites")
    default: label.value
    }
  }

  /// Resolves a draft rule's cached overview view by its stored field ("sites" vs "ips"), so identical text in a
  /// site field and an IP field never overwrite each other.
  static func editorView(rule: String, sites: Set<String>, labels: [RuleViewKey: RuleView]) -> RuleView? {
    labels[RuleViewKey(field: sites.contains(rule) ? "sites" : "ips", text: rule)]
  }

  /// Effective chip-sheet meaning: a plain rule stored in a site field (including IP-shaped text) always describes a
  /// substring site match rather than letting text-only `routingDescribe` classify it as an IP address.
  static func chipMeaning(rule: String, view: RuleView?, described: RuleMeaning?) -> RuleMeaning? {
    if view?.plain == true {
      return RuleMeaning(form: "plain", text: rule, suggestion: "domain:\(rule)")
    }
    return described
  }

  /// A rule's readable name, wrapping inverted geoip lists as "Not <name>".
  static func label(_ rule: RuleView, locale: Locale = .current) -> String {
    let base = label(rule.label, locale: locale)
    return rule.inverted && rule.list != nil ? String(localized: "Not \(base)") : base
  }

  /// What a list holds, with its size when its file is read; nil for a rule that names no list.
  static func size(_ list: RuleListView?) -> String? {
    guard let list else { return nil }
    switch (list.kind, list.count) {
    case (.sites, let count?): return String(localized: "\(count) sites")
    case (.networks, let count?): return String(localized: "\(count) networks")
    case (.sites, nil): return String(localized: "sites")
    case (.networks, nil): return String(localized: "networks")
    }
  }

  /// "name · size", or the name alone.
  static func name(_ rule: RuleView) -> String {
    let name = label(rule)
    return size(rule.list).map { "\(name) · \($0)" } ?? name
  }

  /// A downloaded list, by the host it comes from.
  static func managedList(_ url: String) -> String {
    let host = URL(string: url)?.host ?? ""
    return String(localized: "List from \(host.isEmpty ? url : host)")
  }

  /// A short list of names: all of them up to three, else the first two and how many more.
  static func join(_ items: [String]) -> String {
    items.count <= 3 ? items.joined(separator: ", ") : String(localized: "\(items.prefix(2).joined(separator: ", ")) and \(items.count - 2) more")
  }

  /// What resolver `index` is asked for, under its address; nil for the first asked for every name.
  static func resolverCaption(_ resolvers: [ResolverView], _ index: Int) -> String? {
    let resolver = resolvers[index]
    switch resolver.answers {
    // A site list set but empty leaves it no site, and the core skips it as a fallback too.
    case "none": return String(localized: "Used for no site: its site list is empty")
    case "sites":
      let names = resolver.sites.map(name) + resolver.lists.map(managedList)
      return names.isEmpty ? nil : String(format: String(localized: "routing.dns.for %@", defaultValue: "For %@"), join(names))
    default:
      // A later one asked for every name stands in for those before it.
      switch resolvers.prefix(index).filter({ $0.answers == "all" }).count {
      case 0: return nil
      case 1: return String(localized: "Used when the first fails or takes over 2 s")
      default: return String(localized: "Used when the ones before fail or take over 2 s")
      }
    }
  }

  /// How a checked name is looked up, in one line: the fixed address that answers it, else the network (System DNS)
  /// and the resolvers asked in turn, named as `view` lists them.
  static func checkDNS(_ dns: DNSCheckView, _ view: DNSView?, systemDNSUnavailable: Bool) -> String {
    if let fixed = dns.fixed { return String(localized: "DNS: \(fixed.address) from the fixed address \(fixed.name); nothing is asked.") }
    let servers = view?.resolvers ?? []
    let names = dns.resolvers.map { index in
      servers.indices.contains(index) ? (servers[index].host.isEmpty ? servers[index].address : servers[index].host) : String(localized: "Resolver \(index + 1)")
    }.joined(separator: " → ")
    let system = systemDNSUnavailable ? nil : dns.system
    var lines = [system.map { String(localized: "DNS: your network first (\($0)), then \(names).") } ?? String(localized: "DNS: \(names).")]
    if dns.fake { lines.append(String(localized: "Apps get a Fake DNS address first.")) }
    if dns.uncertain { lines.append(String(localized: "A list not read yet may change this.")) }
    return lines.joined(separator: " ")
  }

  /// A list's size: "1,234 sites".
  static func size(_ kind: RuleListKind, _ count: Int) -> String {
    kind == .sites ? String(localized: "\(count) sites") : String(localized: "\(count) networks")
  }

  /// What a rule matches, in words (the desktop's describeRule).
  static func meaning(_ meaning: RuleMeaning) -> String {
    func value(_ text: String?) -> String { text ?? "" }
    switch meaning.form {
    case "managedList":
      return String(localized: "A list downloaded from \(value(meaning.url)) (\(meaning.matchMode == "exact" ? String(localized: "Exact domains") : String(localized: "Include subdomains"))).")
    case "list":
      let sites = meaning.kind != .networks
      let words: String
      switch meaning.state {
      case "read":
        let size = size(meaning.kind ?? .sites, meaning.count ?? 0), examples = (meaning.examples ?? []).joined(separator: ", ")
        words = switch (sites, examples.isEmpty) {
        case (true, false): String(localized: "A list in the profile’s site file: \(size), such as \(examples).")
        case (true, true): String(localized: "A list in the profile’s site file: \(size).")
        case (false, false): String(localized: "A list in the profile’s network file: \(size), such as \(examples).")
        case (false, true): String(localized: "A list in the profile’s network file: \(size).")
        }
      case "missing":
        words = String(localized: "The profile’s file has no list named \(value(meaning.code)), so this rule matches nothing.")
      default:
        words = sites ? String(localized: "A list in the profile’s site file, which is not downloaded yet.")
          : String(localized: "A list in the profile’s network file, which is not downloaded yet.")
      }
      return meaning.inverted == true ? "\(String(localized: "Every address outside this list.")) \(words)" : words
    case "extFile": return String(localized: "A list from the file \(value(meaning.file)).")
    case "notNetwork": return String(localized: "Every address outside \(value(meaning.network)).")
    case "network": return String(localized: "Addresses in \(value(meaning.network)).")
    case "address": return String(localized: "The address \(value(meaning.address)).")
    case "regexp": return String(localized: "Names that match the pattern \(value(meaning.pattern)).")
    case "tld": return String(localized: "Every name that ends in .\(value(meaning.tld)).")
    case "domain": return String(localized: "\(value(meaning.domain)) and its subdomains.")
    case "full": return String(localized: "Only \(value(meaning.name)), not its subdomains.")
    case "keyword": return String(localized: "Names that contain “\(value(meaning.keyword))”.")
    case "dotless": return String(localized: "Names without a dot that contain “\(value(meaning.value))”.")
    default:
      let text = value(meaning.text)
      return String(localized: "Names that contain “\(text)”, such as www.\(text), and also \(text).example.net.")
    }
  }

  /// What a group checked earlier takes of a rule: a heading, then each example with where it goes and by which rule.
  static func overlapHeading(_ overlap: OverlapView) -> String {
    if overlap.never { return String(localized: "Never applies: a group above takes all of it.") }
    return overlap.sites ? String(localized: "\(overlap.taken) sites go elsewhere first:") : String(localized: "\(overlap.taken) networks go elsewhere first:")
  }

  static func networkNote(_ strategy: String) -> String {
    switch strategy {
    case "AsIs": String(localized: "Network lists match only connections made to an address")
    case "IPOnDemand": String(localized: "Network lists match a site's address, looked up when they are checked")
    default: String(localized: "Network lists also match a site's address when no rule matches its name")
    }
  }
}

// MARK: - Chips

/// A rule as its chip shows it.
struct RuleChip: Identifiable, Equatable {
  let rule: String
  let name: String
  let detail: String?
  let overlap: OverlapView?
  let policyOverlap: PolicyOverlapView?
  let field: String
  let normalized: String
  init(rule: String, name: String, detail: String?, overlap: OverlapView?,
       policyOverlap: PolicyOverlapView? = nil, field: String = "sites", normalized: String? = nil) {
    self.rule = rule; self.name = name; self.detail = detail
    self.overlap = overlap; self.policyOverlap = policyOverlap
    self.field = field; self.normalized = normalized ?? rule
  }
  var id: String { "\(field):\(rule)" }
  var text: String { detail.map { "\(name) · \($0)" } ?? name }
  var hasOverlap: Bool { overlap != nil || policyOverlap != nil }
}

enum RuleChips {
  /// A group's chips: named lists and labels first, then single sites and addresses, as the desktop lane orders them.
  static func chips(_ group: RuleGroupView, overview: RoutingOverviewData) -> [RuleChip] {
    var named: [RuleChip] = [], single: [RuleChip] = []
    for rule in group.rules {
      let name = RoutingWords.label(rule), detail = RoutingWords.size(rule.list)
      let chip = RuleChip(rule: rule.text, name: name, detail: detail, overlap: overview.overlap(group.action, rule.text))
      if detail == nil && name == plain(rule.text) { single.append(chip) } else { named.append(chip) }
    }
    return named + single
  }

  private static func plain(_ rule: String) -> String {
    for prefix in ["domain:", "full:"] where rule.lowercased().hasPrefix(prefix) { return String(rule.dropFirst(prefix.count)) }
    return rule
  }

  /// Which chips fit in `rows` rows of `width`, with an "N more" chip for the rest. A chip in `pinned` (the one a
  /// check stops at) is pulled out of "N more" and shown in place of the last chip that fits.
  static func fold(widths: [CGFloat], moreWidth: (Int) -> CGFloat, width: CGFloat, spacing: CGFloat, rows: Int,
                   pinned: Set<Int> = []) -> (shown: [Int], more: Int) {
    func fits(_ items: [CGFloat]) -> Bool {
      var row = 1, used: CGFloat = 0
      for item in items {
        let item = min(item, width)
        if used > 0 && used + spacing + item > width { row += 1; used = item } else { used += (used > 0 ? spacing : 0) + item }
        if row > rows { return false }
      }
      return true
    }
    let all = Array(widths.indices)
    if fits(widths) { return (all, 0) }
    var count = widths.count - 1
    while count > 0 {
      var shown = Array(all.prefix(count))
      for index in pinned.sorted() where !shown.contains(index) && widths.indices.contains(index) {
        if let last = shown.lastIndex(where: { !pinned.contains($0) }) { shown.remove(at: last) }
        shown.append(index)
      }
      shown.sort()
      if fits(shown.map { widths[$0] } + [moreWidth(widths.count - shown.count)]) { return (shown, widths.count - shown.count) }
      count -= 1
    }
    let shown = pinned.filter { widths.indices.contains($0) }.sorted()
    return (shown, widths.count - shown.count)
  }

  /// A chip's width in the caption font the page draws it with.
  @MainActor static func width(_ text: String, badge: String? = nil) -> CGFloat {
    let font = UIFont.preferredFont(forTextStyle: .caption1)
    var width = ceil((text as NSString).size(withAttributes: [.font: font]).width) + 18
    if let badge {
      let small = UIFont.preferredFont(forTextStyle: .caption2)
      width += ceil((badge as NSString).size(withAttributes: [.font: small]).width) + 24
    }
    return width
  }
}

// MARK: - The check

/// Where a checked connection stops, as the iOS path numbers its steps: 1 Network routes, 2 Rules, 3 Everything else.
enum RoutingCheckOutcome: Equatable {
  /// A word without a dot is a service's name, not a site: the first rule named like it.
  case named(RuleHit)
  /// No rule is named like the word.
  case nothingNamed(String)
  /// What the crate answered for a site or an address.
  case site(RoutingCheckData)

  var step: Int? {
    switch self {
    case .named: 2
    case .nothingNamed: nil
    case .site(let check):
      check.target == nil ? nil : check.outsideVpn ? 1 : check.hit == nil ? 3 : 2
    }
  }
  /// The rule the path marks.
  var marked: RuleHit? {
    switch self {
    case .named(let hit): hit
    case .site(let check): check.hit
    case .nothingNamed: nil
    }
  }

  /// Whether the text is a word, so a name rather than a site (desktop `_find`).
  static func isWord(_ text: String) -> Bool { text.rangeOfCharacter(from: CharacterSet(charactersIn: ".:/\\")) == nil }

  /// The first rule whose name or value holds `word`, in the order the groups are checked; downloaded lists come
  /// after every rule. Inverted rules name what they leave out.
  static func namedRule(_ word: String, in overview: RoutingOverviewData) -> RuleHit? {
    let query = word.lowercased()
    let prefix = try! NSRegularExpression(pattern: "^(geosite|geoip|domain|full|keyword|regexp|ext:[^:]*):", options: .caseInsensitive)
    for group in overview.groups {
      for rule in group.rules where !rule.inverted {
        let range = NSRange(rule.text.startIndex..., in: rule.text)
        let value = prefix.stringByReplacingMatches(in: rule.text, range: range, withTemplate: "")
        if value.lowercased().contains(query) || RoutingWords.name(rule).lowercased().contains(query) {
          return RuleHit(action: group.action, rule: rule.text)
        }
      }
    }
    return overview.managed.first { RoutingWords.managedList($0.url).lowercased().contains(query) }
      .map { RuleHit(action: $0.action, rule: $0.url) }
  }
}

// MARK: - Policy v2 Explain DTOs (`policyVersion: 1`, Plan §3.5)

enum PolicyExplainGroupState: String, Decodable, Equatable, Sendable { case inactive, checking, ready, degraded, blocked }
enum PolicyExplainMemberState: String, Decodable, Equatable, Sendable { case available, active, unavailable }

enum PolicyExplainRuleOrigin: Decodable, Equatable, Sendable {
  case builtin(action: RuleAction, index: Int)
  case custom(index: Int)
  case managed(sourceId: String, url: String?, index: Int)
  case fallback
  private enum Keys: String, CodingKey { case kind, action, index, sourceId, url }
  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: Keys.self)
    switch try c.decode(String.self, forKey: .kind) {
    case "builtin": self = .builtin(action: try c.decode(RuleAction.self, forKey: .action), index: try c.decode(Int.self, forKey: .index))
    case "custom": self = .custom(index: try c.decode(Int.self, forKey: .index))
    case "managed": self = .managed(sourceId: try c.decode(String.self, forKey: .sourceId), url: try c.decodeIfPresent(String.self, forKey: .url), index: try c.decode(Int.self, forKey: .index))
    case "fallback": self = .fallback
    case let other: throw DecodingError.dataCorruptedError(forKey: .kind, in: c, debugDescription: "unknown origin: \(other)")
    }
  }
}

struct PolicyExplainGroupMember: Decodable, Equatable, Sendable {
  let memberId: String?; let slot: Int?; let server: PolicyServerRef?
  let label: String?; let sourceLabel: String?
  let state: PolicyExplainMemberState?; let reason: String?
  let latencyMs: Int64?; let sampleAgeMs: Int64?
}

indirect enum PolicyExplainTarget: Decodable, Equatable, Sendable {
  case block
  case direct
  case proxy(defaultProxyKind: String, label: String?, sourceLabel: String?)
  case server(slot: Int?, server: PolicyServerRef?, label: String?, sourceLabel: String?, available: Bool, blocked: Bool, reason: String?)
  case group(slot: Int?, groupId: String?, name: String?, strategy: PolicyGroupStrategy?, state: PolicyExplainGroupState,
             blocked: Bool, reason: String?, generation: UInt64?, activeMember: PolicyExplainGroupMember?,
             intendedMember: PolicyExplainGroupMember?, members: [PolicyExplainGroupMember], memberCount: Int?)
  case unavailable(reason: String, blocked: Bool)

  private enum Keys: String, CodingKey {
    case kind, defaultProxyKind, label, sourceLabel, slot, server, available, blocked, reason
    case groupId, name, strategy, state, generation, activeMember, intendedMember, members, memberCount
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: Keys.self)
    switch try c.decode(String.self, forKey: .kind) {
    case "block": self = .block
    case "direct": self = .direct
    case "proxy":
      self = .proxy(defaultProxyKind: try c.decodeIfPresent(String.self, forKey: .defaultProxyKind) ?? "node",
                    label: try c.decodeIfPresent(String.self, forKey: .label),
                    sourceLabel: try c.decodeIfPresent(String.self, forKey: .sourceLabel))
    case "server":
      self = .server(slot: try c.decodeIfPresent(Int.self, forKey: .slot),
                     server: try c.decodeIfPresent(PolicyServerRef.self, forKey: .server),
                     label: try c.decodeIfPresent(String.self, forKey: .label),
                     sourceLabel: try c.decodeIfPresent(String.self, forKey: .sourceLabel),
                     available: try c.decode(Bool.self, forKey: .available),
                     blocked: try c.decode(Bool.self, forKey: .blocked),
                     reason: try c.decodeIfPresent(String.self, forKey: .reason))
    case "group":
      self = .group(slot: try c.decodeIfPresent(Int.self, forKey: .slot),
                    groupId: try c.decodeIfPresent(String.self, forKey: .groupId),
                    name: try c.decodeIfPresent(String.self, forKey: .name),
                    strategy: try c.decodeIfPresent(PolicyGroupStrategy.self, forKey: .strategy),
                    state: try c.decode(PolicyExplainGroupState.self, forKey: .state),
                    blocked: try c.decode(Bool.self, forKey: .blocked),
                    reason: try c.decodeIfPresent(String.self, forKey: .reason),
                    generation: try c.decodeIfPresent(UInt64.self, forKey: .generation),
                    activeMember: try c.decodeIfPresent(PolicyExplainGroupMember.self, forKey: .activeMember),
                    intendedMember: try c.decodeIfPresent(PolicyExplainGroupMember.self, forKey: .intendedMember),
                    members: try c.decodeIfPresent([PolicyExplainGroupMember].self, forKey: .members) ?? [],
                    memberCount: try c.decodeIfPresent(Int.self, forKey: .memberCount))
    case "unavailable":
      self = .unavailable(reason: try c.decode(String.self, forKey: .reason), blocked: try c.decode(Bool.self, forKey: .blocked))
    case let other:
      throw DecodingError.dataCorruptedError(forKey: .kind, in: c, debugDescription: "unknown target: \(other)")
    }
  }

  var isBlocked: Bool {
    switch self {
    case .block, .unavailable: true
    case .server(_, _, _, _, _, let blocked, _), .group(_, _, _, _, _, let blocked, _, _, _, _, _, _): blocked
    case .direct, .proxy: false
    }
  }
  var blockedReason: String? {
    switch self {
    case .unavailable(let r, _): r
    case .server(_, _, _, _, _, true, let r), .group(_, _, _, _, _, true, let r, _, _, _, _, _): r
    default: nil
    }
  }
  var ruleAction: RuleAction? {
    switch self { case .block: .block; case .direct: .direct; case .proxy: .proxy; default: nil }
  }
}

enum PolicyExplainChoice: Decodable, Equatable, Sendable {
  case block, direct
  case proxy(defaultProxyKind: String, label: String?, sourceLabel: String?)
  case server(label: String?, sourceLabel: String?)
  case groupMember(groupId: String?, groupName: String?, member: PolicyExplainGroupMember)
  case blocked(reason: String?, groupId: String?, groupName: String?)
  private enum Keys: String, CodingKey { case kind, defaultProxyKind, label, sourceLabel, groupId, groupName, member, reason }
  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: Keys.self)
    switch try c.decode(String.self, forKey: .kind) {
    case "block": self = .block
    case "direct": self = .direct
    case "proxy": self = .proxy(defaultProxyKind: try c.decodeIfPresent(String.self, forKey: .defaultProxyKind) ?? "node",
                                label: try c.decodeIfPresent(String.self, forKey: .label),
                                sourceLabel: try c.decodeIfPresent(String.self, forKey: .sourceLabel))
    case "server": self = .server(label: try c.decodeIfPresent(String.self, forKey: .label), sourceLabel: try c.decodeIfPresent(String.self, forKey: .sourceLabel))
    case "groupMember": self = .groupMember(groupId: try c.decodeIfPresent(String.self, forKey: .groupId),
                                            groupName: try c.decodeIfPresent(String.self, forKey: .groupName),
                                            member: try c.decode(PolicyExplainGroupMember.self, forKey: .member))
    case "blocked": self = .blocked(reason: try c.decodeIfPresent(String.self, forKey: .reason),
                                    groupId: try c.decodeIfPresent(String.self, forKey: .groupId),
                                    groupName: try c.decodeIfPresent(String.self, forKey: .groupName))
    case let other: throw DecodingError.dataCorruptedError(forKey: .kind, in: c, debugDescription: "unknown choice: \(other)")
    }
  }
}

struct PolicyListView: Decodable, Equatable, Sendable { let kind: RuleListKind; let code: String; let state: String; let count: Int? }

struct PolicyMatcherView: Decodable, Equatable, Sendable {
  let text: String; let normalized: String; let field: String; let label: RuleLabel
  let list: PolicyListView?; let inverted: Bool; let plain: Bool
  var legacyView: RuleView {
    RuleView(text: text, field: field, label: label,
             list: list.map { RuleListView(kind: $0.kind, code: $0.code, count: $0.count) }, inverted: inverted, plain: plain)
  }
}

struct PolicyRuleOverview: Decodable, Equatable, Sendable, Identifiable {
  let id: String; let origin: PolicyExplainRuleOrigin; let target: PolicyExplainTarget
  let matchers: [PolicyMatcherView]; let matcherCount: Int; let managedStatus: String?
}

struct PolicyOverlapExampleView: Decodable, Equatable, Sendable {
  let item: String; let ruleId: String; let origin: PolicyExplainRuleOrigin
  let target: PolicyExplainTarget; let matcher: String; let normalizedMatcher: String
}

struct PolicyOverlapView: Decodable, Equatable, Sendable {
  let ruleId: String; let origin: PolicyExplainRuleOrigin; let target: PolicyExplainTarget
  let field: String; let matcher: String; let normalizedMatcher: String
  let kind: String; let identicalMatcher: Bool; let sites: Bool
  let taken: Int; let whole: Int; let checked: Int; let complete: Bool; let never: Bool
  let examples: [PolicyOverlapExampleView]
}

struct PolicyExplainDiagnostic: Decodable, Equatable, Sendable {
  let code: String; let ruleId: String?; let groupId: String?; let sourceId: String?; let domain: String?
}
struct PolicyDnsWarningView: Decodable, Equatable, Sendable { let code: String; let domain: String; let ruleId: String }
struct PolicyResolverView: Decodable, Equatable, Sendable {
  let type: String; let address: String; let host: String; let route: PolicyExplainTarget?
  let forced: Bool; let answers: String; let sites: [PolicyMatcherView]; let lists: [String]
}

struct PolicyDnsOverview: Decodable, Equatable, Sendable {
  let resolvers: [PolicyResolverView]; let system: DNSSystemView?
  let systemSuppressed: [PolicyDnsWarningView]; let systemDisabledByStrict: Bool
  let hosts: [HostView]; let fakeDns: Bool; let preliminaryLookupPossible: Bool
  private enum CodingKeys: String, CodingKey { case resolvers, system, systemSuppressed, systemDisabledByStrict, hosts, fakeDns, preliminaryLookupPossible }
  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    resolvers = try c.decode([PolicyResolverView].self, forKey: .resolvers)
    system = try c.decodeIfPresent(DNSSystemView.self, forKey: .system)
    systemSuppressed = try c.decodeIfPresent([PolicyDnsWarningView].self, forKey: .systemSuppressed) ?? []
    systemDisabledByStrict = try c.decodeIfPresent(Bool.self, forKey: .systemDisabledByStrict) ?? false
    hosts = try c.decodeIfPresent([HostView].self, forKey: .hosts) ?? []
    fakeDns = try c.decode(Bool.self, forKey: .fakeDns)
    preliminaryLookupPossible = try c.decodeIfPresent(Bool.self, forKey: .preliminaryLookupPossible) ?? false
  }
}

struct PolicyRuntimeOverviewMeta: Decodable, Equatable, Sendable {
  let revision: UInt64?; let policySequence: UInt64?; let routeGeneration: UInt64?; let usingPreviousConfig: Bool
}

struct PolicyOverviewData: Decodable, Equatable, Sendable {
  let policyVersion: Int; let rules: [PolicyRuleOverview]; let fallback: PolicyExplainTarget
  let domainStrategy: String; let networkNote: String?; let dns: PolicyDnsOverview
  let overlaps: [PolicyOverlapView]; let overlapsComplete: Bool
  let warnings: [PolicyExplainDiagnostic]; let runtime: PolicyRuntimeOverviewMeta?; let cacheKey: String
  private enum CodingKeys: String, CodingKey {
    case policyVersion, rules, fallback, domainStrategy, networkNote, dns, overlaps, overlapsComplete, warnings, runtime, cacheKey
  }
  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    let version = try c.decode(Int.self, forKey: .policyVersion)
    guard version == 1 else { throw RoutingExplain.Failure.unsupportedVersion }
    policyVersion = version; rules = try c.decode([PolicyRuleOverview].self, forKey: .rules)
    fallback = try c.decode(PolicyExplainTarget.self, forKey: .fallback)
    domainStrategy = try c.decode(String.self, forKey: .domainStrategy)
    networkNote = try c.decodeIfPresent(String.self, forKey: .networkNote)
    dns = try c.decode(PolicyDnsOverview.self, forKey: .dns)
    overlaps = try c.decodeIfPresent([PolicyOverlapView].self, forKey: .overlaps) ?? []
    overlapsComplete = try c.decodeIfPresent(Bool.self, forKey: .overlapsComplete) ?? false
    warnings = try c.decodeIfPresent([PolicyExplainDiagnostic].self, forKey: .warnings) ?? []
    runtime = try c.decodeIfPresent(PolicyRuntimeOverviewMeta.self, forKey: .runtime)
    cacheKey = try c.decode(String.self, forKey: .cacheKey)
  }
  var ruleCount: Int { rules.reduce(0) { sum, r in if case .managed = r.origin { sum + 1 } else { sum + r.matcherCount } } }
  func overlap(ruleID: String, field: String, normalized: String) -> PolicyOverlapView? {
    overlaps.first { $0.ruleId == ruleID && $0.field == field && $0.normalizedMatcher == normalized }
  }
}

struct PolicyRuleHit: Decodable, Equatable, Sendable {
  let ruleId: String; let origin: PolicyExplainRuleOrigin; let target: PolicyExplainTarget
  let field: String; let matcher: String; let normalizedMatcher: String
}
struct PolicyAlternateHit: Decodable, Equatable, Sendable {
  let ruleId: String; let origin: PolicyExplainRuleOrigin; let target: PolicyExplainTarget
  let field: String; let matcher: String; let normalizedMatcher: String; let kind: String; let identicalMatcher: Bool
}
struct PolicyUncheckedEntry: Decodable, Equatable, Sendable {
  let ruleId: String; let origin: PolicyExplainRuleOrigin; let target: PolicyExplainTarget; let matcher: String; let reason: String
}

struct PolicyDnsCheckView: Decodable, Equatable, Sendable {
  let fixed: HostView?; let system: String?; let systemSuppressed: Bool; let systemSuppressedByRuleId: String?
  let systemDisabledByStrict: Bool; let fake: Bool; let resolvers: [Int]; let path: String
  let preliminaryLookup: Bool; let pinnedTarget: PolicyExplainTarget?; let uncertain: Bool; let warnings: [PolicyExplainDiagnostic]
  private enum CodingKeys: String, CodingKey {
    case fixed, system, systemSuppressed, systemSuppressedByRuleId, systemDisabledByStrict
    case fake, resolvers, path, preliminaryLookup, pinnedTarget, uncertain, warnings
  }
  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    fixed = try c.decodeIfPresent(HostView.self, forKey: .fixed)
    system = try c.decodeIfPresent(String.self, forKey: .system)
    systemSuppressed = try c.decodeIfPresent(Bool.self, forKey: .systemSuppressed) ?? false
    systemSuppressedByRuleId = try c.decodeIfPresent(String.self, forKey: .systemSuppressedByRuleId)
    systemDisabledByStrict = try c.decodeIfPresent(Bool.self, forKey: .systemDisabledByStrict) ?? false
    fake = try c.decodeIfPresent(Bool.self, forKey: .fake) ?? false
    resolvers = try c.decodeIfPresent([Int].self, forKey: .resolvers) ?? []
    path = try c.decode(String.self, forKey: .path)
    preliminaryLookup = try c.decodeIfPresent(Bool.self, forKey: .preliminaryLookup) ?? false
    pinnedTarget = try c.decodeIfPresent(PolicyExplainTarget.self, forKey: .pinnedTarget)
    uncertain = try c.decodeIfPresent(Bool.self, forKey: .uncertain) ?? false
    warnings = try c.decodeIfPresent([PolicyExplainDiagnostic].self, forKey: .warnings) ?? []
  }
}

struct PolicyCheckDecision: Decodable, Equatable, Sendable {
  let target: PolicyExplainTarget; let blocked: Bool; let blockedReason: String?
  let origin: PolicyExplainRuleOrigin; let actualChoice: PolicyExplainChoice?
  let intendedChoice: PolicyExplainChoice?; let possibleChoices: [PolicyExplainChoice]
  private enum CodingKeys: String, CodingKey { case target, blocked, blockedReason, origin, actualChoice, intendedChoice, possibleChoices }
  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    target = try c.decode(PolicyExplainTarget.self, forKey: .target)
    blocked = try c.decode(Bool.self, forKey: .blocked)
    blockedReason = try c.decodeIfPresent(String.self, forKey: .blockedReason)
    origin = try c.decode(PolicyExplainRuleOrigin.self, forKey: .origin)
    actualChoice = try c.decodeIfPresent(PolicyExplainChoice.self, forKey: .actualChoice)
    intendedChoice = try c.decodeIfPresent(PolicyExplainChoice.self, forKey: .intendedChoice)
    possibleChoices = try c.decodeIfPresent([PolicyExplainChoice].self, forKey: .possibleChoices) ?? []
  }
}

struct PolicyCheckData: Decodable, Equatable, Sendable {
  let policyVersion: Int; let target: RoutingCheckData.Target?; let outsideVpn: Bool
  let decision: PolicyCheckDecision?; let hit: PolicyRuleHit?; let alsoMatch: [PolicyAlternateHit]
  let unchecked: [PolicyUncheckedEntry]; let note: String?; let uncertain: Bool
  let uncertaintyReasons: [String]; let dns: PolicyDnsCheckView?
  let runtime: PolicyRuntimeOverviewMeta?; let cacheKey: String
  private enum CodingKeys: String, CodingKey {
    case policyVersion, target, outsideVpn, decision, hit, alsoMatch, unchecked, note, uncertain, uncertaintyReasons, dns, runtime, cacheKey
  }
  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    let version = try c.decode(Int.self, forKey: .policyVersion)
    guard version == 1 else { throw RoutingExplain.Failure.unsupportedVersion }
    policyVersion = version
    target = try c.decodeIfPresent(RoutingCheckData.Target.self, forKey: .target)
    outsideVpn = try c.decode(Bool.self, forKey: .outsideVpn)
    decision = try c.decodeIfPresent(PolicyCheckDecision.self, forKey: .decision)
    hit = try c.decodeIfPresent(PolicyRuleHit.self, forKey: .hit)
    alsoMatch = try c.decodeIfPresent([PolicyAlternateHit].self, forKey: .alsoMatch) ?? []
    unchecked = try c.decodeIfPresent([PolicyUncheckedEntry].self, forKey: .unchecked) ?? []
    note = try c.decodeIfPresent(String.self, forKey: .note)
    uncertain = try c.decodeIfPresent(Bool.self, forKey: .uncertain) ?? false
    uncertaintyReasons = try c.decodeIfPresent([String].self, forKey: .uncertaintyReasons) ?? []
    dns = try c.decodeIfPresent(PolicyDnsCheckView.self, forKey: .dns)
    runtime = try c.decodeIfPresent(PolicyRuntimeOverviewMeta.self, forKey: .runtime)
    cacheKey = try c.decode(String.self, forKey: .cacheKey)
  }
}

/// Checked site/address/word result backed by Rust `PolicyCheckData` (no Swift matcher).
enum PolicyCheckOutcome: Equatable {
  case named(PolicyRuleHit)
  case nothingNamed(String)
  case site(PolicyCheckData)

  var step: Int? {
    switch self {
    case .named: 2
    case .nothingNamed: nil
    case .site(let check): check.target == nil ? nil : check.outsideVpn ? 1 : check.hit == nil ? 3 : 2
    }
  }
  var markedHit: PolicyRuleHit? {
    switch self { case .named(let h): h; case .site(let c): c.hit; case .nothingNamed: nil }
  }
  /// Display-label search for a single word (not a site/IP) over Rust-resolved rules.
  static func namedRule(_ word: String, in overview: PolicyOverviewData) -> PolicyRuleHit? {
    let query = word.lowercased()
    let prefix = try! NSRegularExpression(pattern: "^(geosite|geoip|domain|full|keyword|regexp|ext:[^:]*):", options: .caseInsensitive)
    for rule in overview.rules {
      if case .managed(_, let url, _) = rule.origin {
        if let url, RoutingWords.managedList(url).lowercased().contains(query) {
          return PolicyRuleHit(ruleId: rule.id, origin: rule.origin, target: rule.target, field: "sites", matcher: url, normalizedMatcher: url)
        }
        continue
      }
      for matcher in rule.matchers where !matcher.inverted {
        let range = NSRange(matcher.text.startIndex..., in: matcher.text)
        let value = prefix.stringByReplacingMatches(in: matcher.text, range: range, withTemplate: "")
        if value.lowercased().contains(query) || RoutingWords.name(matcher.legacyView).lowercased().contains(query) {
          return PolicyRuleHit(ruleId: rule.id, origin: rule.origin, target: rule.target,
                               field: matcher.field, matcher: matcher.text, normalizedMatcher: matcher.normalized)
        }
      }
    }
    return nil
  }
}

extension RuleChips {
  static func policyChips(_ rule: PolicyRuleOverview, overview: PolicyOverviewData) -> [RuleChip] {
    if case .managed(_, let url, _) = rule.origin {
      let label = RoutingWords.managedList(url ?? rule.id)
      let detail: String? = switch rule.managedStatus {
      case "missing": String(localized: "Not downloaded")
      case "empty": String(localized: "Empty")
      case "ready": rule.matcherCount > 0 ? String(localized: "\(rule.matcherCount) sites") : String(localized: "Empty")
      default: nil
      }
      return [RuleChip(rule: url ?? rule.id, name: label, detail: detail, overlap: nil,
                       policyOverlap: nil, field: "sites", normalized: url ?? rule.id)]
    }
    var named: [RuleChip] = [], single: [RuleChip] = []
    for matcher in rule.matchers {
      let legacy = matcher.legacyView
      let name = RoutingWords.label(legacy), detail = RoutingWords.size(legacy.list)
      let policyOverlap = overview.overlap(ruleID: rule.id, field: matcher.field, normalized: matcher.normalized)
      let chip = RuleChip(rule: matcher.text, name: name, detail: detail, overlap: nil,
                          policyOverlap: policyOverlap, field: matcher.field, normalized: matcher.normalized)
      if detail == nil && name == plainPrefix(matcher.text) { single.append(chip) } else { named.append(chip) }
    }
    return named + single
  }

  private static func plainPrefix(_ rule: String) -> String {
    for prefix in ["domain:", "full:"] where rule.lowercased().hasPrefix(prefix) { return String(rule.dropFirst(prefix.count)) }
    return rule
  }
}

extension IOSTunnelSettings {
  /// Under Standard kill switch, what `directSources` says leaves outside the VPN; nil for Off/Strict or empty/unknown.
  func standardDirectWarning(_ sources: [DirectSource]?) -> String? {
    guard killSwitch == .standard, let sources, !sources.isEmpty else { return nil }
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
    return String(localized: "In Standard mode, Direct connections leave outside the VPN. Going Direct now: \(names.joined(separator: ", ")).")
  }

  /// Unified Direct warning for BOTH Standard and Strict kill-switch modes.
  func directWarning(_ sources: [DirectSource]?) -> (mode: KillSwitch, text: String)? {
    if let strict = strictDirectWarning(sources) { return (.strict, strict) }
    if let standard = standardDirectWarning(sources) { return (.standard, standard) }
    return nil
  }
}

extension RoutingWords {
  static func targetLabel(_ target: PolicyExplainTarget) -> String {
    switch target {
    case .block: return action(.block)
    case .direct: return action(.direct)
    case .proxy(let kind, let label, _):
      if kind == "providerProfile" { return String(localized: "By the server configuration’s rules") }
      return label.map { "\(String(localized: "Default proxy")) · \($0)" } ?? action(.proxy)
    case .server(_, _, let label, let source, _, _, _):
      let base = label ?? String(localized: "Server")
      return source.map { "\(base) · \($0)" } ?? base
    case .group(_, _, let name, _, let state, _, _, _, let active, let intended, _, _):
      let base = name ?? String(localized: "Server group")
      if (state == .ready || state == .degraded), let member = active?.label { return "\(base) · \(member)" }
      if state == .inactive, let member = intended?.label { return "\(base) · \(member)" }
      return base
    case .unavailable: return String(localized: "Unavailable")
    }
  }

  static func choiceLabel(_ choice: PolicyExplainChoice) -> String {
    switch choice {
    case .block: return action(.block)
    case .direct: return action(.direct)
    case .proxy(let kind, let label, _):
      return kind == "providerProfile" ? String(localized: "By the server configuration’s rules") : (label ?? String(localized: "Default proxy"))
    case .server(let label, _): return label ?? String(localized: "Server")
    case .groupMember(_, let groupName, let member):
      let memberName = member.label ?? String(localized: "Server")
      return groupName.map { "\($0) · \(memberName)" } ?? memberName
    case .blocked(let reason, _, let groupName): return blockedReason(reason, groupName: groupName)
    }
  }

  static func groupState(_ state: String) -> String {
    switch state {
    case "ready": String(localized: "Ready")
    case "degraded": String(localized: "Degraded")
    case "blocked": String(localized: "Blocked")
    case "checking": String(localized: "Checking")
    case "inactive": String(localized: "Inactive")
    default: String(localized: "Unknown")
    }
  }

  static func memberState(_ state: String) -> String {
    switch state {
    case "active": String(localized: "Active server")
    case "available": String(localized: "Available")
    case "unavailable": String(localized: "Unavailable")
    default: String(localized: "Unknown")
    }
  }

  /// Group-level blocked explanation mapping exact Go wire codes (`Vendor/libXray/xray/policy.go`)
  /// and Rust explain/unavailable codes (`native/elarni-domain/src/routing_explain.rs`).
  static func blockedReason(_ reason: String?, groupName: String? = nil) -> String {
    switch reason {
    case "empty_group", "empty":
      if let groupName, !groupName.isEmpty { return String(localized: "\(groupName) has no servers. Traffic is blocked.") }
      return String(localized: "Group has no servers. Traffic is blocked.")
    case "no_available_members", "noAvailableServers", "allUnavailable":
      if let groupName, !groupName.isEmpty { return String(localized: "\(groupName) has no available servers. Traffic is blocked.") }
      return String(localized: "No available servers. Traffic is blocked.")
    case "all_members_failed":
      if let groupName, !groupName.isEmpty { return String(localized: "All servers in \(groupName) failed health checks. Traffic is blocked.") }
      return String(localized: "All servers failed health checks. Traffic is blocked.")
    case "member_unavailable", "selectedMemberLost", "missingSelection":
      return String(localized: "Selected server is no longer available. Traffic is blocked.")
    case "unselected":
      if let groupName, !groupName.isEmpty { return String(localized: "No server is selected in \(groupName). Traffic is blocked.") }
      return String(localized: "No server is selected. Traffic is blocked.")
    case "higher_priority_unavailable":
      return degradedReason(reason)
    case "missing": return String(localized: "Server is missing. Traffic is blocked.")
    case "identityChanged": return String(localized: "Server identity changed and awaits confirmation. Traffic is blocked.")
    case "unsupportedChain": return String(localized: "Chained server is unsupported as a routing target. Traffic is blocked.")
    case "excluded": return String(localized: "Server was excluded during restore. Traffic is blocked.")
    case "unresolved": return String(localized: "Server address could not be resolved. Traffic is blocked.")
    case "unprepared": return String(localized: "Server is not prepared for this session. Traffic is blocked.")
    default:
      if let groupName, !groupName.isEmpty { return String(localized: "\(groupName) is unavailable. Traffic is blocked.") }
      return String(localized: "Traffic is blocked.")
    }
  }

  /// Group-level non-blocked degraded explanation (traffic still flows via a fallback server).
  static func degradedReason(_ reason: String?) -> String {
    switch reason {
    case "higher_priority_unavailable":
      return String(localized: "Higher-priority server is unavailable; using fallback server.")
    default:
      return String(localized: "Using a fallback server.")
    }
  }

  /// Individual member failure reason; never implies whole-group traffic is blocked.
  static func memberReason(_ reason: String) -> String {
    switch reason {
    case "unprepared": return String(localized: "Not prepared for this session")
    case "unavailable": return String(localized: "Unavailable")
    case "probe": return String(localized: "Health check failed")
    case "stalled": return String(localized: "Transfer check stalled")
    case "dial": return String(localized: "Connection failed")
    case "silent": return String(localized: "No response from server")
    case "timeout": return String(localized: "Health check timed out")
    case "cooldown": return String(localized: "Waiting before retrying")
    case "unresolved": return String(localized: "Address could not be resolved")
    case "missing": return String(localized: "Server is missing")
    case "identityChanged": return String(localized: "Server identity changed")
    case "unsupportedChain": return String(localized: "Chained server is unsupported")
    case "excluded": return String(localized: "Excluded during restore")
    default: return String(localized: "Unavailable")
    }
  }

  static func sampleAgeText(_ sampleAgeMs: Int64) -> String {
    let seconds = max(0, sampleAgeMs / 1000)
    return seconds < 60 ? String(localized: "\(seconds)s ago") : String(localized: "\(seconds / 60)m ago")
  }

  static func overlapDescription(_ overlap: PolicyOverlapView) -> String {
    switch overlap.kind {
    case "identicalTextDifferentTarget": String(localized: "An earlier rule with the same matcher goes to another destination.")
    case "duplicateSameTarget": String(localized: "Duplicate of an earlier rule with the same destination.")
    default: overlap.never ? String(localized: "Never applies: an earlier rule takes all of it.") : String(localized: "Earlier rules take some of it.")
    }
  }

  static func uncertaintyNotes(_ reasons: [String]) -> [String] {
    reasons.compactMap { reason in
      switch reason {
      case "unreadGeofile": String(localized: "An earlier routing list file is not downloaded yet.")
      case "externalFile": String(localized: "An earlier external list file cannot be inspected here.")
      case "missingManagedList": String(localized: "An earlier downloaded domain list is not downloaded yet.")
      default: nil
      }
    }
  }

  static func policyResolverCaption(_ resolvers: [PolicyResolverView], _ index: Int) -> String? {
    let resolver = resolvers[index]
    switch resolver.answers {
    case "none": return String(localized: "Used for no site: its site list is empty")
    case "sites":
      let names = resolver.sites.map { name($0.legacyView) } + resolver.lists.map(managedList)
      return names.isEmpty ? nil : String(format: String(localized: "routing.dns.for %@", defaultValue: "For %@"), join(names))
    default:
      switch resolvers.prefix(index).filter({ $0.answers == "all" }).count {
      case 0: return nil
      case 1: return String(localized: "Used when the first fails or takes over 2 s")
      default: return String(localized: "Used when the ones before fail or take over 2 s")
      }
    }
  }

  /// Surfaces protected DNS egress, pinning, suppression, Strict mode, preliminary lookup, and F6 warnings.
  static func policyCheckDNS(_ dns: PolicyDnsCheckView, _ view: PolicyDnsOverview?, systemDNSUnavailable: Bool) -> [String] {
    var lines: [String] = []
    if let fixed = dns.fixed {
      lines.append(String(localized: "DNS: \(fixed.address) from the fixed address \(fixed.name); nothing is asked."))
      return lines
    }
    let servers = view?.resolvers ?? []
    let names = dns.resolvers.map { idx in
      servers.indices.contains(idx) ? (servers[idx].host.isEmpty ? servers[idx].address : servers[idx].host) : String(localized: "Resolver \(idx + 1)")
    }.joined(separator: " → ")

    switch dns.path {
    case "blocked":
      lines.append(String(localized: "Protected DNS: blocked because the destination has no available server."))
    case "pinnedToTarget":
      let exitName = dns.pinnedTarget.map(targetLabel) ?? String(localized: "the selected target")
      let resolverSuffix = names.isEmpty ? "" : " (\(names))"
      lines.append(String(localized: "Protected DNS: pinned via \(exitName)\(resolverSuffix)."))
    case "fakeDns":
      if let pinned = dns.pinnedTarget {
        let exitName = targetLabel(pinned)
        let resolverSuffix = names.isEmpty ? "" : " (\(names))"
        lines.append(String(localized: "Protected DNS: pinned via \(exitName)\(resolverSuffix)."))
      } else if !names.isEmpty {
        lines.append(String(localized: "DNS: \(names)."))
      }
    case "preliminaryPrimaryRemote":
      let resolverSuffix = names.isEmpty ? "" : " (\(names))"
      lines.append(String(localized: "Protected DNS: preliminary lookup via primary remote resolver\(resolverSuffix) before IP rules."))
    case "systemThenResolvers":
      let sys = systemDNSUnavailable ? nil : dns.system
      if let sys { lines.append(String(localized: "DNS: your network first (\(sys)), then \(names).")) }
      else if !names.isEmpty { lines.append(String(localized: "DNS: \(names).")) }
    default:
      if !names.isEmpty { lines.append(String(localized: "DNS: \(names).")) }
    }
    if dns.systemSuppressed { lines.append(String(localized: "System DNS suppressed for this protected domain.")) }
    else if dns.systemDisabledByStrict { lines.append(String(localized: "System DNS is disabled under Strict kill switch.")) }
    if dns.fake { lines.append(String(localized: "Apps get a Fake DNS address first.")) }
    if dns.uncertain { lines.append(String(localized: "A list not read yet may change this.")) }
    if dns.warnings.contains(where: { $0.code == "policy_dns_conflict" }) {
      lines.append(String(localized: "DNS conflict: TCP-only target requires a TCP or DoH resolver."))
    }
    return lines
  }
}
