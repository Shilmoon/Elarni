import CryptoKit
import Foundation

struct SecretValue {
  private(set) var bytes: Data

  mutating func clear() {
    bytes.resetBytes(in: 0..<bytes.count)
    bytes.removeAll(keepingCapacity: false)
  }
}

struct TunnelPlan: Codable, Sendable {
  static let schemaVersion = 1
  static let policySchemaVersion = 2

  let schemaVersion: Int
  let secretRef: String
  let socksPort: UInt16
  let mtu: UInt16
  let dnsServers: [String]
  let controlledRoutes: [ControlledRoute]
  let staticHosts: [String: [String]]
  let outboundFormat: OutboundFormat?
  let fallbackAction: ControlledRoute.Action?
  let routingRevision: String?
  let routingDigest: String?
  let assetRevision: String?
  let backend: TunnelBackend?
  let settings: TunnelRuntimeSettings?
  /// The servers the core changes to by itself when this plan's own fails; none without it.
  var failover: TunnelFailover? = nil
  /// Policy routing metadata for v2 plans (`schemaVersion == 2`); references Keychain secrets only.
  var policy: TunnelPolicyRouting? = nil
  /// What of the plan's routing the user chose, for the compile's "serverUse" alone; plans saved before it have none.
  var choices: TunnelChoices? = nil

  /// How long the provider gives this plan's start or switch. A provider's reserve group starts only once its core
  /// has a verdict (libXray's failoverVerdictBudget, 62 s), after the servers' lookups; the app waits as long
  /// (AutomationPolicy.startSeconds).
  var startSeconds: Int { failover?.reserve?.isEmpty == false ? 90 : 15 }

  /// How long the provider gives a switch to this plan from `running`, which a failed switch starts again: both
  /// starts when either waits for a group's verdict, else this plan's own (AutomationPolicy.switchSeconds).
  func switchSeconds(from running: TunnelPlan?) -> Int {
    let back = running?.startSeconds ?? 15
    return startSeconds == 15 && back == 15 ? 15 : startSeconds + (running == nil ? 0 : back)
  }

  var effectiveBackend: TunnelBackend { backend ?? .nativeTun2Proxy }
  var runtimeSettings: TunnelRuntimeSettings { settings ?? .defaults }
  var effectivePreferredIP: String {
    outboundFormat == .xrayProfile ? runtimeSettings.profilePreferredIP ?? "automatic" : runtimeSettings.preferredIP
  }
  var isPolicyV2: Bool { schemaVersion == Self.policySchemaVersion }

  /// Applies a live `select` group choice to the running plan and recomputes `policy.catalogDigest`
  /// so subsequent validation and path/endpoint re-preparation never fail with `staleDigest`.
  @discardableResult
  mutating func applyLiveSelection(groupSlot: Int, memberSlot: Int) -> Bool {
    guard var policy,
          let routingDigest,
          let idx = policy.groups.firstIndex(where: { $0.slot == UInt32(groupSlot) }),
          policy.groups[idx].strategy == "select",
          policy.groups[idx].members.indices.contains(memberSlot) else {
      return false
    }
    policy.groups[idx].selected = UInt32(memberSlot)
    guard let nextDigest = try? TunnelPolicyRouting.canonicalCatalogDigest(
      revision: policy.revision,
      primarySecretRef: secretRef,
      primaryRoutingDigest: routingDigest,
      failover: failover,
      servers: policy.servers,
      groups: policy.groups
    ) else {
      return false
    }
    policy.catalogDigest = nextDigest
    self.policy = policy
    return true
  }

  /// Preserves live `select` choices from `runningPolicy` when adopting a Recovery plan on the
  /// same policy revision, recomputing `policy.catalogDigest` so re-preparation stays valid.
  mutating func preservingLiveSelections(from runningPolicy: TunnelPolicyRouting?) {
    guard let runningPolicy,
          var nextPolicy = policy,
          nextPolicy.revision == runningPolicy.revision else {
      return
    }
    var changed = false
    for idx in nextPolicy.groups.indices where nextPolicy.groups[idx].strategy == "select" {
      if let live = runningPolicy.groups.first(where: { $0.slot == nextPolicy.groups[idx].slot }),
         live.strategy == "select",
         live.members == nextPolicy.groups[idx].members,
         nextPolicy.groups[idx].selected != live.selected {
        nextPolicy.groups[idx].selected = live.selected
        changed = true
      }
    }
    guard changed,
          let routingDigest,
          let nextDigest = try? TunnelPolicyRouting.canonicalCatalogDigest(
            revision: nextPolicy.revision,
            primarySecretRef: secretRef,
            primaryRoutingDigest: routingDigest,
            failover: failover,
            servers: nextPolicy.servers,
            groups: nextPolicy.groups
          ) else {
      return
    }
    nextPolicy.catalogDigest = nextDigest
    self.policy = nextPolicy
  }

  /// All Keychain secret references referenced by this plan (primary, failover, policy, per-app, inbound).
  var allSecretRefs: Set<String> {
    var refs: Set<String> = [secretRef]
    if let failover { refs.formUnion(failover.servers) }
    if let policy { refs.formUnion(policy.servers.map(\.secretRef)) }
    refs.formUnion(runtimeSettings.perAppServerRefs)
    if let inbound = runtimeSettings.inboundCredentialRef, !inbound.isEmpty { refs.insert(inbound) }
    return refs
  }

  func validate(budget: TunnelPolicyBudget = .current) throws {
#if os(iOS)
    guard effectiveBackend == .nativeTun2Proxy else { throw TunnelPlanError.invalidBounds }
#endif
    guard schemaVersion == Self.schemaVersion || schemaVersion == Self.policySchemaVersion else {
      throw TunnelPlanError.unsupportedSchema
    }
    guard Self.validRef(secretRef) else { throw TunnelPlanError.invalidSecretRef }
    guard socksPort != 0, (1280...9000).contains(mtu) else { throw TunnelPlanError.invalidBounds }
    guard (1...4).contains(dnsServers.count), controlledRoutes.count <= 128,
          staticHosts.count <= 32 else {
      throw TunnelPlanError.invalidBounds
    }
    guard staticHosts.allSatisfy({ key, addresses in
      !key.isEmpty && key.count <= 253 && key.allSatisfy(\.isASCII) &&
        (1...4).contains(addresses.count) && addresses.allSatisfy { !$0.isEmpty && $0.count <= 64 }
    }) else { throw TunnelPlanError.invalidBounds }
    try Self.validateRouting(revision: routingRevision, digest: routingDigest, assets: assetRevision)
    try runtimeSettings.validate()
    if schemaVersion == Self.schemaVersion {
      guard policy == nil else { throw TunnelPlanError.invalidBounds }
      if let members = failover?.members {
        guard members.allSatisfy({ $0.routingVersion == nil || $0.routingVersion == 1 }) else {
          throw TunnelPlanError.invalidBounds
        }
      }
    } else {
      guard let policy else { throw TunnelPlanError.invalidBounds }
      // Policy v2 plans always reference immutable digest-verified RouteModelV2 files, never inline rules.
      guard routingRevision != nil, let routingDigest else { throw TunnelPlanError.invalidRoutingRevision }
      guard controlledRoutes.isEmpty else { throw TunnelPlanError.invalidBounds }
      try policy.validate(
        primarySecretRef: secretRef,
        primaryRoutingDigest: routingDigest,
        failover: failover,
        budget: budget
      )
      if let members = failover?.members {
        guard members.allSatisfy({ $0.routingVersion == nil || $0.routingVersion == 1 || $0.routingVersion == 2 }) else {
          throw TunnelPlanError.invalidBounds
        }
      }
    }
    let routesIPv6 = TunnelSettingsFactory.routesIPv6(
      includedRoutes: runtimeSettings.includedRoutes,
      excludedRoutes: runtimeSettings.excludedRoutes + (runtimeSettings.hideVPNIcon ? TunnelSettingsFactory.hideVPNIconRoutes : [])
    )
    let hasReachableDNS = dnsServers.contains { server in
      var ipv4 = in_addr()
      var ipv6 = in6_addr()
      if server.contains(":") {
        return routesIPv6 && inet_pton(AF_INET6, server, &ipv6) == 1
      }
      return inet_pton(AF_INET, server, &ipv4) == 1
    }
    guard hasReachableDNS else { throw TunnelPlanError.invalidBounds }
    if let failover {
      // Only a profile compiles with servers behind its first one, and only the tun2proxy tunnel
      // is checked through (TunnelMethodChannel.requireProbePolicy, IOSAppModel.requireRecoveryPolicy).
      guard effectiveBackend == .nativeTun2Proxy, outboundFormat == .xrayProfile else { throw TunnelPlanError.invalidBounds }
      try failover.validate(own: secretRef)
    }
  }

  /// The names of a route model's file and of a copy of the geofiles, as a plan gives them.
  static func validateRouting(revision: String?, digest: String?, assets: String?) throws {
    guard (revision == nil) == (digest == nil) else { throw TunnelPlanError.invalidRoutingRevision }
    if let revision, let digest {
      guard revision.count <= 96,
            revision.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || ".-_".contains($0)) }),
            digest.count == 64,
            digest.allSatisfy({ $0.isHexDigit }) else {
        throw TunnelPlanError.invalidRoutingRevision
      }
    }
    if let assets {
      guard Self.validAssetRevision(assets) else {
        throw TunnelPlanError.invalidRoutingRevision
      }
    }
  }

  /// A 64-hex revision from libXray/geo or a legacy canonical lowercase UUID revision.
  static func validAssetRevision(_ value: String) -> Bool {
    AssetRevision.isValid(value)
  }

  /// A keychain entry's name.
  static func validRef(_ ref: String) -> Bool {
    (1...128).contains(ref.count) && ref.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || ".-_".contains($0)) }
  }

  /// Returns `true` if `configObject` (primary `routing.rules` or any `elarniRuleSets.sets[*].routing.rules`)
  /// contains any non-empty `process` matcher. Matches Xray's case-insensitive JSON keys and `StringList`
  /// semantics (accepting either a single string or an array of strings).
  static func containsProcessRules(in configObject: [String: Any]) -> Bool {
    func valuesCI(_ object: [String: Any], key needle: String) -> [Any] {
      var result: [Any] = []
      for (k, v) in object where k.lowercased() == needle {
        result.append(v)
      }
      return result
    }
    func ruleHasProcess(_ rule: [String: Any]) -> Bool {
      for (k, value) in rule where k.lowercased() == "process" {
        if value is NSNull { continue }
        if let text = value as? String {
          if !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return true }
        } else if let list = value as? [Any] {
          if list.contains(where: { item in
            if let s = item as? String {
              return !s.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            }
            return !(item is NSNull)
          }) {
            return true
          }
        } else {
          // Unexpected non-null `process` value fails closed on iOS.
          return true
        }
      }
      return false
    }
    func routingHasProcess(_ routingAny: Any) -> Bool {
      guard let routing = routingAny as? [String: Any] else { return false }
      for rawRules in valuesCI(routing, key: "rules") {
        guard let list = rawRules as? [Any] else { continue }
        for entry in list {
          if let rule = entry as? [String: Any], ruleHasProcess(rule) { return true }
        }
      }
      return false
    }
    for routingAny in valuesCI(configObject, key: "routing") {
      if routingHasProcess(routingAny) { return true }
    }
    for ruleSetsAny in valuesCI(configObject, key: "elarnirulesets") {
      guard let ruleSets = ruleSetsAny as? [String: Any] else { continue }
      for rawSets in valuesCI(ruleSets, key: "sets") {
        guard let sets = rawSets as? [Any] else { continue }
        for item in sets {
          guard let set = item as? [String: Any] else { continue }
          for routingAny in valuesCI(set, key: "routing") {
            if routingHasProcess(routingAny) { return true }
          }
        }
      }
    }
    return false
  }

  /// Whether this plan is `running`'s tunnel with its servers in other roles: the core that runs
  /// `running` has this plan's server as an outbound, and all else is equal, so that core is this
  /// plan's too once it has moved to this plan's server. Which copy of the geofiles the rules read
  /// is not the tunnel: each routing profile downloads its own, and two profiles that say the same
  /// (the same route model, which the app offers only over the same links) differ in it alone.
  ///
  /// A plan that names its backups' rules (`TunnelFailover.members`) is `running`'s when every server of the two runs
  /// under the same rules in both: the same route model, the same copy of the geofiles and the same IP preference,
  /// whichever of them is the plan's own. A profile whose files were made again is another tunnel: what its rules
  /// find in them may have changed.
  func adopts(_ running: TunnelPlan) -> Bool {
    guard schemaVersion == running.schemaVersion,
          schemaVersion == Self.schemaVersion || schemaVersion == Self.policySchemaVersion else { return false }
    // A provider's reserve group is never adopted: the app keeps its selection on the group's entry (docs/PROVIDERS.md).
    guard let failover, let was = running.failover, failover.targets == was.targets, failover.reserve == nil, was.reserve == nil,
          Set(failover.servers + [secretRef]) == Set(was.servers + [running.secretRef]),
          (failover.members == nil) == (was.members == nil) else { return false }
    let ruled = failover.members != nil
    guard ruled ? serverRules == running.serverRules : (assetRevision == nil) == (running.assetRevision == nil) else { return false }
    if schemaVersion == Self.policySchemaVersion {
      guard let myPolicy = policy, let runningPolicy = running.policy,
            myPolicy.version == runningPolicy.version,
            myPolicy.revision >= runningPolicy.revision,
            myPolicy.servers == runningPolicy.servers,
            myPolicy.groups.count == runningPolicy.groups.count else { return false }
      for (lhs, rhs) in zip(myPolicy.groups, runningPolicy.groups) {
        guard lhs.slot == rhs.slot, lhs.strategy == rhs.strategy, lhs.members == rhs.members else {
          return false
        }
      }
    }
    func rest(_ plan: TunnelPlan) -> Data? {
      guard let data = try? JSONEncoder().encode(plan),
            var object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
      object["secretRef"] = nil
      object["failover"] = nil
      object["assetRevision"] = nil
      object["choices"] = nil
      if plan.schemaVersion == Self.policySchemaVersion {
        object["policy"] = nil
      }
      if var settings = object["settings"] as? [String: Any] {
        // UI-only preference never read by the provider.
        settings["monitoringEnabled"] = nil
        if ruled {
          // A profile is compiled and its addresses chosen by `profilePreferredIP` alone (effectivePreferredIP).
          settings["preferredIP"] = nil
          settings["profilePreferredIP"] = nil
        }
        object["settings"] = settings
      }
      if ruled {
        object["routingRevision"] = nil
        object["routingDigest"] = nil
      }
      return try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }
    guard let mine = rest(self), let its = rest(running) else { return false }
    return mine == its
  }

  /// Whether two serialized plans represent the same running tunnel topology up to live manual
  /// policy selection (`policy.revision`, `policy.catalogDigest`, and `select` group `selected` slots).
  static func sameTopologyForLiveSelect(_ a: Data?, _ b: Data) -> Bool {
    if sameEffectivePlan(a, b) { return true }
    guard let a else { return false }
    func normalized(_ data: Data) -> Data? {
      guard var object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
            (object["schemaVersion"] as? NSNumber)?.intValue == Self.policySchemaVersion,
            var policy = object["policy"] as? [String: Any],
            var groups = policy["groups"] as? [[String: Any]] else { return nil }
      policy["revision"] = nil
      policy["catalogDigest"] = nil
      for index in groups.indices {
        if groups[index]["strategy"] as? String == "select" {
          groups[index]["selected"] = nil
        }
      }
      policy["groups"] = groups
      object["policy"] = policy
      object["choices"] = nil
      if var settings = object["settings"] as? [String: Any] {
        settings["monitoringEnabled"] = nil
        object["settings"] = settings
      }
      return try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }
    guard let left = normalized(a), let right = normalized(b) else { return false }
    return left == right
  }

  /// Whether two serialized plans are identical for the provider (ignoring UI-only `monitoringEnabled` and `choices`).
  static func sameEffectivePlan(_ a: Data?, _ b: Data) -> Bool {
    guard let a else { return false }
    if a == b { return true }
    func normalized(_ data: Data) -> Data? {
      guard var object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
      object["choices"] = nil
      if var settings = object["settings"] as? [String: Any] {
        settings["monitoringEnabled"] = nil
        object["settings"] = settings
      }
      return try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }
    guard let left = normalized(a), let right = normalized(b) else { return false }
    return left == right
  }

  /// The rules each server of a plan that names them runs under, by server: the plan's own and its backups'.
  private var serverRules: [String: [String?]] {
    var rules: [String: [String?]]
    if isPolicyV2 {
      rules = [secretRef: [routingDigest, assetRevision, runtimeSettings.profilePreferredIP, "2"]]
      for (server, member) in zip(failover?.servers ?? [], failover?.members ?? []) {
        let ver = member.routingVersion.map(String.init) ?? (member.routingDigest == routingDigest ? "2" : "1")
        rules[server] = [member.routingDigest, member.assetRevision, member.preferredIP, ver]
      }
    } else {
      rules = [secretRef: [routingDigest, assetRevision, runtimeSettings.profilePreferredIP]]
      for (server, member) in zip(failover?.servers ?? [], failover?.members ?? []) {
        rules[server] = [member.routingDigest, member.assetRevision, member.preferredIP]
      }
    }
    return rules
  }

  /// How the compiler is given the plan's backups, each list in the plan's order. `shared` run under the plan's own
  /// rules (the same route model, copy of the geofiles and IP preference): the compiler holds them behind the plan's
  /// server with nothing of their own but the server, as it does every backup of a plan that names no rules. `ruled`
  /// are each the request its own tunnel would be compiled by, with a copy of its route model: they are counted by
  /// their bytes into what the plan's own server and model (`own`, and its model's) leave of `budget`, and one that
  /// does not fit beside the ones before it is passed over, as one that cannot be read is. `servers`: the bytes of a
  /// configuration, by keychain entry, of those that can be read; `model`: those of a route model, by its revision.
  func backupRequests(own: Int, servers: [String: Int], model: (String) -> Int?, budget: Int = TunnelFailover.maxBytes)
    -> (shared: [String], ruled: [(ref: String, member: TunnelFailover.Member)]) {
    guard let failover else { return ([], []) }
    guard let members = failover.members else { return (failover.servers.filter { servers[$0] != nil }, []) }
    // A profile compiled without an IP preference is compiled as "automatic".
    let mine = [routingDigest, assetRevision, runtimeSettings.profilePreferredIP ?? "automatic"]
    var left = budget - own - (routingRevision.flatMap(model) ?? 0)
    var shared: [String] = [], ruled: [(ref: String, member: TunnelFailover.Member)] = []
    for (ref, member) in zip(failover.servers, members) {
      guard var size = servers[ref] else { continue }
      if [member.routingDigest, member.assetRevision, member.preferredIP ?? "automatic"] == mine {
        shared.append(ref)
        continue
      }
      if let revision = member.routingRevision {
        guard let bytes = model(revision) else { continue }
        size += bytes
      }
      guard size <= left else { continue }
      left -= size
      ruled.append((ref, member))
    }
    return (shared, ruled)
  }

  func runtimeRouteModel(containerURL: () -> URL? = {
#if os(iOS)
    IOSPlatform.containerURL
#else
    FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.com.elarni.mac")
#endif
  }) throws -> [String: Any]? {
    guard let routingRevision, let routingDigest else { return nil }
    guard let container = containerURL() else { throw TunnelPlanError.invalidRoutingRevision }
    return try Self.routeModel(revision: routingRevision, digest: routingDigest, container: container)
  }

  /// Where the route model a plan names by `revision` is kept.
  static func routeModelURL(revision: String, container: URL) -> URL {
    container
      .appendingPathComponent("Routing", isDirectory: true)
      .appendingPathComponent("Revisions", isDirectory: true)
      .appendingPathComponent(revision, isDirectory: false)
  }

  static func routeModel(revision: String, digest: String, container: URL, maxBytes: Int? = nil) throws -> [String: Any] {
    let data = try Data(contentsOf: routeModelURL(revision: revision, container: container), options: [.mappedIfSafe])
#if os(iOS)
    let limit = maxBytes ?? TunnelPolicyBudget.ios.maxEffectiveRouteModelBytes
#else
    let limit = maxBytes ?? TunnelPolicyBudget.desktop.maxEffectiveRouteModelBytes
#endif
    guard data.count <= limit,
          SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == digest,
          let model = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw TunnelPlanError.invalidRoutingRevision
    }
    return model
  }

  static var routingContainer: URL? {
#if os(iOS)
    IOSPlatform.containerURL
#else
    FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.com.elarni.mac")
#endif
  }

  func assetDirectory(containerURL: () -> URL? = {
#if os(iOS)
    IOSPlatform.containerURL
#else
    FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.com.elarni.mac")
#endif
  }) throws -> String? {
    guard let assetRevision else { return nil }
    guard Self.validAssetRevision(assetRevision) else { throw TunnelPlanError.invalidRoutingRevision }
    guard let container = containerURL() else { throw TunnelPlanError.invalidRoutingRevision }
    let url = container
      .appendingPathComponent("Routing", isDirectory: true)
      .appendingPathComponent("Assets", isDirectory: true)
      .appendingPathComponent(assetRevision, isDirectory: true)
    var isDirectory: ObjCBool = false
    guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory),
          isDirectory.boolValue else { throw TunnelPlanError.invalidRoutingRevision }
    return url.path
  }
}

/// What of a plan's routing the user chose themselves; the compiler tells by it whether a tunnel that sends
/// everything Direct is their choice (native/elarni-domain/src/server_use.rs).
struct TunnelChoices: Codable, Sendable, Equatable {
  /// Whether the routing profile the plan runs is theirs: they assigned it, and it is not the provider's or they edited it.
  let routing: Bool
  /// Their options in the profile's groups, by group.
  let groups: [String: String]
}

/// The servers the running core moves new connections to by itself (libXray's xray/failover.go),
/// without the restart a change of server is otherwise: keychain entries in the order they are
/// tried, and the pages a server must fetch to count as working.
struct TunnelFailover: Codable, Sendable, Equatable {
  /// As many as the desktop apps send: the compiler takes the first 8 servers that can stand in
  /// for the plan's own, and the core 8 pages.
  static let maxServers = 16, maxTargets = 8
  /// What the compiler is given of the plan's own server and route model and of the backups under other rules
  /// together, their configurations and route models (`TunnelPlan.backupRequests`): its request repeats a model for
  /// each server under it.
#if os(iOS)
  // The extension lives within 50 MB, and what it holds follows the bytes of route models in the request, however
  // they are split among servers (ElarniTests.testCoreRuleSetsMemoryMeasurement, simulator): the core's heap is
  // about 2.4 MiB + 13 times them, a start peaks at 1.5 MiB + 19 times, and a live switch, which prepares and
  // starts the next core in the place of the one that ran, at 2.5 MiB + 22 times. 768 KiB keeps that worst moment
  // under half the limit, and the core's heap under half of what Go is given.
  static let maxBytes = 768 * 1024
#else
  // The compiler reads 64 MiB. The desktop apps' `coreServersBytes`.
  static let maxBytes = 8 * 1024 * 1024
#endif
  let servers: [String]
  let targets: [String]
  /// The rules each of `servers` runs under, in their order: a backup is then held as its own tunnel, under its own
  /// routing profile and IP preference, and the core changes rules with the server. Nil in a plan whose backups all
  /// run under the plan's own rules, which is all an app that does not name them can ask for.
  var members: [Member]? = nil
  /// A provider's reserve group's metered servers among `servers` (docs/PROVIDERS.md): the core takes them only when no
  /// other server qualifies, and checks every server strictly by the app's own pages. Nil without a group.
  var reserve: [String]? = nil

  /// The rules of a backup: its routing profile's route model (none without a profile that is on), that profile's
  /// copy of the geofiles, and the IP preference its profile is compiled and its addresses are chosen by. The core
  /// reads the geofiles of the plan's own server for every server: `sameGeofiles` says that this one's rules find
  /// in them what they find in its own, without which the compiler leaves out a backup whose rules read geofiles.
  struct Member: Codable, Sendable, Equatable {
    var routingRevision: String? = nil
    var routingDigest: String? = nil
    var assetRevision: String? = nil
    var preferredIP: String? = nil
    let sameGeofiles: Bool
    /// Route model schema version for this backup (`nil` or `1` = v1 `routes`, `2` = v2 `routesV2`).
    var routingVersion: Int? = nil
  }

  func validate(own: String) throws {
    if let members {
      guard members.count == servers.count,
            members.allSatisfy({ $0.preferredIP == nil || ["ipv4", "ipv6", "automatic"].contains($0.preferredIP!) }) else {
        throw TunnelPlanError.invalidBounds
      }
      for member in members {
        try TunnelPlan.validateRouting(revision: member.routingRevision, digest: member.routingDigest, assets: member.assetRevision)
      }
    }
    if let reserve {
      guard (1...2).contains(reserve.count), Set(reserve).count == reserve.count, !reserve.contains(own),
            Set(reserve).isSubset(of: servers) else { throw TunnelPlanError.invalidBounds }
    }
    guard (1...Self.maxServers).contains(servers.count), Set(servers).count == servers.count, !servers.contains(own),
          servers.allSatisfy(TunnelPlan.validRef),
          (1...Self.maxTargets).contains(targets.count),
          // No narrower than a recovery target (AutomationConfiguration.Target), which these are.
          targets.allSatisfy({ target in
            guard target.utf8.count <= 4096, let url = URL(string: target) else { return false }
            return ["http", "https"].contains(url.scheme ?? "") && !(url.host ?? "").isEmpty
          }) else { throw TunnelPlanError.invalidBounds }
  }
}

struct TunnelRuntimeSettings: Codable, Sendable, Equatable {
  var perAppMode: String? = nil
  var perAppProcesses: [String]? = nil
  /// A listed app's own target: direct, routing, block, proxy:<URL> or server:<keychain entry>.
  var perAppTargets: [String: String]? = nil
  var fragmentPackets: String? = nil
  var fragmentLength: String? = nil
  var fragmentInterval: String? = nil
  var profilePreferredIP: String? = nil
  var profileDNSMode: String? = nil
  /// Settings > DNS's own resolvers as JSON text, checked by the domain when saved; in force only while
  /// profileDNSMode is "custom".
  var customDNS: String? = nil
  /// The TLS hello of server connections; nil keeps the one each server's link names.
  var tlsFingerprint: String? = nil
  static let tlsFingerprints = ["server", "chrome", "firefox", "safari", "random", "randomized"]
  var httpPort: Int?
  var allowLAN: Bool?
  var inboundAuthEnabled: Bool?
  var inboundCredentialRef: String?
  var useDNSFromJSON: Bool?
  var resolveServer: Bool?
  var recordDiagnostics: Bool?
  static let defaults = TunnelRuntimeSettings(
    schemaVersion: 1,
    fragmentationEnabled: false,
    muxEnabled: false,
    preferredIP: "ipv4",
    httpInboundEnabled: false,
    xrayTunEnabled: false,
    memoryLimitMB: 0,
    idleTimeoutSeconds: 1800,
    tcpMaxConnections: 256,
    udpMaxConnections: 128,
    sniffingEnabled: true,
    monitoringEnabled: false,
    hideVPNIcon: false,
    includedRoutes: ["0.0.0.0/0", "::/0"],
    excludedRoutes: []
  )

  let schemaVersion: Int
  let fragmentationEnabled: Bool
  let muxEnabled: Bool
  let preferredIP: String
  let httpInboundEnabled: Bool
  let xrayTunEnabled: Bool
  let memoryLimitMB: Int
  let idleTimeoutSeconds: Int
  let tcpMaxConnections: Int
  let udpMaxConnections: Int
  let sniffingEnabled: Bool
  var monitoringEnabled: Bool
  let hideVPNIcon: Bool

  /// Whether `other` can replace this plan's core in place without restarting the provider.
  /// `monitoringEnabled` is a UI-only preference never read by the provider.
  func matchesForLiveSwitch(_ other: TunnelRuntimeSettings) -> Bool {
    var lhs = self
    var rhs = other
    lhs.monitoringEnabled = false
    rhs.monitoringEnabled = false
    return lhs == rhs
  }
  let includedRoutes: [String]
  let excludedRoutes: [String]

  var memoryLimitBytes: Int {
#if os(iOS)
    // Match libXray's iOS initialization on every start. This is a Go heap
    // target, not a promise about the complete extension's resident memory.
    30 * 1_024 * 1_024
#else
    // Old saved provider plans can start before the host migrates their settings.
    // Automatic uses Go's normal GC pacing, as on Windows; zero bytes would force GC.
    memoryLimitMB == 0 || (40...50).contains(memoryLimitMB)
      ? Int.max : memoryLimitMB * 1_024 * 1_024
#endif
  }

  func validate() throws {
#if os(iOS)
    guard (perAppMode ?? "off") == "off", (perAppProcesses ?? []).isEmpty, (perAppTargets ?? [:]).isEmpty,
          !xrayTunEnabled, memoryLimitMB == 0 else {
      throw TunnelPlanError.invalidBounds
    }
#endif
    guard schemaVersion == 1,
          ["off", "bypass", "proxyOnly"].contains(perAppMode ?? "off"),
          (perAppMode ?? "off") == "off" || (xrayTunEnabled && !(perAppProcesses ?? []).isEmpty),
          (perAppProcesses ?? []).count <= 256,
          (perAppProcesses ?? []).allSatisfy({ !$0.isEmpty && $0.utf8.count <= 1024 &&
            $0 == $0.trimmingCharacters(in: .whitespacesAndNewlines) &&
            $0.rangeOfCharacter(from: .controlCharacters) == nil }),
          (perAppTargets ?? [:]).allSatisfy({ process, target in
            (perAppProcesses ?? []).contains(process) && Self.validTarget(target) }),
          httpPort == nil || (1...65_535).contains(httpPort!),
          inboundAuthEnabled != true || inboundCredentialRef != nil,
          allowLAN != true || inboundAuthEnabled == true,
          ["ipv4", "ipv6", "automatic"].contains(preferredIP),
          profilePreferredIP == nil || ["ipv4", "ipv6", "automatic"].contains(profilePreferredIP!),
          profileDNSMode == nil || ["inherit", "routing", "default", "custom"].contains(profileDNSMode!),
          tlsFingerprint == nil || Self.tlsFingerprints.contains(tlsFingerprint!),
          (memoryLimitMB == 0 || (40...4096).contains(memoryLimitMB)),
          (30...3_600).contains(idleTimeoutSeconds),
          (1...4_096).contains(tcpMaxConnections),
          (1...4_096).contains(udpMaxConnections),
          (1...64).contains(includedRoutes.count),
          excludedRoutes.count <= 64,
          Set(includedRoutes).count == includedRoutes.count,
          Set(excludedRoutes).count == excludedRoutes.count else {
      throw TunnelPlanError.invalidBounds
    }
    if let ref = inboundCredentialRef {
      guard ref.hasPrefix("inbound."), ref.count <= 64,
            ref.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || ".-_".contains($0)) })
      else { throw TunnelPlanError.invalidBounds }
    }
  }

  /// Custom DNS's fields for the compiler while it is chosen; nil under any other choice.
  var customDNSFields: [String: Any]? {
    guard profileDNSMode == "custom", let customDNS else { return nil }
    return (try? JSONSerialization.jsonObject(with: Data(customDNS.utf8))) as? [String: Any]
  }

  /// The core checks a proxy URL itself; a server target names only a subscription's keychain entry.
  private static func validTarget(_ target: String) -> Bool {
    if ["direct", "routing", "block"].contains(target) { return true }
    if target.hasPrefix("proxy:") { return target.count <= 256 }
    guard target.hasPrefix("server:") else { return false }
    let ref = target.dropFirst(7)
    return ref.hasPrefix("subscription.") && ref.count <= 128 &&
      ref.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || ".-_".contains($0)) })
  }

  /// The keychain entries of the per-app server targets, which the provider resolves before compiling.
  var perAppServerRefs: [String] {
    guard (perAppMode ?? "off") != "off" else { return [] }
    return Set((perAppTargets ?? [:]).values.filter { $0.hasPrefix("server:") }.map { String($0.dropFirst(7)) }).sorted()
  }

  /// The compiler's per-app targets, each server target with its configuration.
  func compilerPerAppTargets(servers: [String: SecretValue]) throws -> [[String: Any]] {
    guard (perAppMode ?? "off") != "off" else { return [] }
    return try (perAppTargets ?? [:]).sorted { $0.key < $1.key }.map { process, target -> [String: Any] in
      if target.hasPrefix("server:") {
        guard let secret = servers[String(target.dropFirst(7))],
              let server = try JSONSerialization.jsonObject(with: secret.bytes) as? [String: Any]
        else { throw TunnelPlanError.invalidBounds }
        return ["process": process, "target": "server", "server": server]
      }
      if target.hasPrefix("proxy:") { return ["process": process, "target": "proxy", "proxy": String(target.dropFirst(6))] }
      return ["process": process, "target": target]
    }
  }
}

struct InboundCredentials: Sendable {
  var username: Data
  var password: Data

  init(data: Data) throws {
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: String],
          let username = object["username"], let password = object["password"],
          (1...255).contains(username.utf8.count), (1...255).contains(password.utf8.count)
    else { throw TunnelPlanError.invalidBounds }
    self.username = Data(username.utf8)
    self.password = Data(password.utf8)
  }

  var compilerMap: [String: Any] {
    ["username": String(decoding: username, as: UTF8.self),
     "password": String(decoding: password, as: UTF8.self)]
  }

  mutating func clear() {
    username.resetBytes(in: 0..<username.count)
    password.resetBytes(in: 0..<password.count)
    username.removeAll(keepingCapacity: false)
    password.removeAll(keepingCapacity: false)
  }
}

enum OutboundFormat: String, Codable, Sendable {
  case xrayOutbound
  case xrayProfile
}

enum TunnelBackend: String, Codable, Sendable {
  case nativeTun2Proxy
  case xrayTun
}

struct ControlledRoute: Codable, Sendable {
  enum Action: String, Codable, Sendable { case proxy, direct, block }

  let action: Action
  let domains: [String]
  let ipRanges: [String]
}

/// Policy routing metadata embedded in TunnelPlan v2 (`schemaVersion == 2`).
/// Never carries inline server credentials or route payloads; references Keychain `secretRef`s
/// bound to the active catalog snapshot and verified by optional `configDigest`s.
struct TunnelPolicyRouting: Codable, Sendable, Equatable {
  static let supportedVersion = 1

  let version: Int
  let revision: UInt64
  var catalogDigest: String
  let servers: [Server]
  var groups: [Group]

  struct Server: Codable, Sendable, Equatable {
    let slot: UInt32
    let secretRef: String
    var preferredIP: String? = nil
    var configDigest: String? = nil
    var dnsHosts: [String: [String]]? = nil
  }

  struct Group: Codable, Sendable, Equatable {
    let slot: UInt32
    let strategy: String
    let members: [UInt32]
    var selected: UInt32? = nil
  }

  static func isValidSHA256Hex(_ value: String) -> Bool {
    let bytes = Array(value.utf8)
    return bytes.count == 64 && bytes.allSatisfy {
      ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66)
    }
  }

  func additionalUniqueServerCount(primarySecretRef: String) -> Int {
    var unique = Set<String>()
    for server in servers where server.secretRef != primarySecretRef {
      unique.insert(server.secretRef)
    }
    return unique.count
  }

  func server(forSlot slot: UInt32) -> Server? {
    let index = Int(slot)
    guard servers.indices.contains(index), servers[index].slot == slot else {
      return servers.first(where: { $0.slot == slot })
    }
    return servers[index]
  }

  func group(forSlot slot: UInt32) -> Group? {
    let index = Int(slot)
    guard groups.indices.contains(index), groups[index].slot == slot else {
      return groups.first(where: { $0.slot == slot })
    }
    return groups[index]
  }

  static func canonicalCatalogDigest(
    revision: UInt64,
    primarySecretRef: String,
    primaryRoutingDigest: String,
    failover: TunnelFailover?,
    servers: [Server],
    groups: [Group]
  ) throws -> String {
    let failoverEntries: [[String: Any]] = (failover?.servers ?? []).enumerated().map { idx, ref in
      let member = failover?.members.flatMap { $0.indices.contains(idx) ? $0[idx] : nil }
      return [
        "secretRef": ref,
        "routingDigest": member?.routingDigest ?? "",
        "routingVersion": member?.routingVersion ?? 0,
        "preferredIP": member?.preferredIP ?? "",
      ]
    }
    let serverEntries: [[String: Any]] = servers.map { server in
      var hosts: [String: [String]] = [:]
      if let rawHosts = server.dnsHosts {
        for (k, v) in rawHosts { hosts[k] = v }
      }
      return [
        "slot": server.slot,
        "secretRef": server.secretRef,
        "preferredIP": server.preferredIP ?? "",
        "configDigest": server.configDigest ?? "",
        "dnsHosts": hosts,
      ]
    }
    let groupEntries: [[String: Any]] = groups.map { group in
      return [
        "slot": group.slot,
        "strategy": group.strategy,
        "members": group.members,
        "selected": group.selected.map { NSNumber(value: $0) } ?? NSNull(),
      ]
    }
    let payload: [String: Any] = [
      "v": 1,
      "revision": revision,
      "primarySecretRef": primarySecretRef,
      "primaryRoutingDigest": primaryRoutingDigest,
      "failover": failoverEntries,
      "servers": serverEntries,
      "groups": groupEntries,
    ]
    let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys, .withoutEscapingSlashes])
    return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }

  func validate(
    primarySecretRef: String,
    primaryRoutingDigest: String? = nil,
    failover: TunnelFailover? = nil,
    budget: TunnelPolicyBudget = .current
  ) throws {
    guard version == Self.supportedVersion else { throw TunnelPlanError.unsupportedSchema }
    guard Self.isValidSHA256Hex(catalogDigest) else { throw TunnelPlanError.staleDigest }
    for (index, server) in servers.enumerated() {
      guard server.slot == UInt32(index) else { throw TunnelPlanError.invalidBounds }
      guard TunnelPlan.validRef(server.secretRef) else { throw TunnelPlanError.invalidSecretRef }
      if let preferredIP = server.preferredIP {
        guard ["ipv4", "ipv6", "automatic"].contains(preferredIP) else { throw TunnelPlanError.invalidBounds }
      }
      if let digest = server.configDigest {
        guard Self.isValidSHA256Hex(digest) else { throw TunnelPlanError.staleDigest }
      }
      if let dnsHosts = server.dnsHosts {
        guard dnsHosts.count <= 32,
              dnsHosts.allSatisfy({ key, addresses in
                !key.isEmpty && key.count <= 253 && key.allSatisfy(\.isASCII) &&
                  (1...4).contains(addresses.count) && addresses.allSatisfy { !$0.isEmpty && $0.count <= 64 }
              }) else {
          throw TunnelPlanError.invalidBounds
        }
      }
    }
    for (index, group) in groups.enumerated() {
      guard group.slot == UInt32(index) else { throw TunnelPlanError.invalidBounds }
      guard ["select", "fallback", "url-test"].contains(group.strategy) else { throw TunnelPlanError.invalidBounds }
      guard !group.members.isEmpty, Set(group.members).count == group.members.count else {
        throw TunnelPlanError.invalidBounds
      }
      for memberSlot in group.members {
        guard Int(memberSlot) < servers.count else { throw TunnelPlanError.invalidBounds }
      }
      if group.strategy == "select" {
        if let selected = group.selected {
          guard Int(selected) < group.members.count else { throw TunnelPlanError.invalidBounds }
        }
      } else {
        guard group.selected == nil else { throw TunnelPlanError.invalidBounds }
      }
    }
    if let primaryRoutingDigest {
      let expectedDigest = try Self.canonicalCatalogDigest(
        revision: revision,
        primarySecretRef: primarySecretRef,
        primaryRoutingDigest: primaryRoutingDigest,
        failover: failover,
        servers: servers,
        groups: groups
      )
      guard catalogDigest == expectedDigest else { throw TunnelPlanError.staleDigest }
    }
    try budget.validatePolicyTopology(primarySecretRef: primarySecretRef, policy: self)
  }
}

/// Active-policy resource bounds per device class (Plan §2.2; matches `native/elarni-domain/src/policy_budget.rs`).
/// Legacy v1 plans retain their existing budgets untouched.
struct TunnelPolicyBudget: Equatable, Sendable {
  let budgetClass: String
  let maxInputBytes: Int
  let maxFinalConfigBytes: Int
  let maxFinalOutbounds: Int
  let maxEffectiveRouteModelBytes: Int
  let maxAdditionalPolicyServers: Int
  let maxReachableGroups: Int
  let maxMembersPerGroup: Int

  static let ios = TunnelPolicyBudget(
    budgetClass: "ios",
    maxInputBytes: 768 * 1024,             // 786_432 bytes
    maxFinalConfigBytes: 1 * 1024 * 1024,  // 1_048_576 bytes
    maxFinalOutbounds: 32,
    maxEffectiveRouteModelBytes: 2 * 1024 * 1024, // 2_097_152 bytes
    maxAdditionalPolicyServers: 8,
    maxReachableGroups: 4,
    maxMembersPerGroup: 4
  )

  static let desktop = TunnelPolicyBudget(
    budgetClass: "desktop",
    maxInputBytes: 8 * 1024 * 1024,
    maxFinalConfigBytes: 8 * 1024 * 1024,
    maxFinalOutbounds: 1_024,
    maxEffectiveRouteModelBytes: 8 * 1024 * 1024,
    maxAdditionalPolicyServers: 64,
    maxReachableGroups: 24,
    maxMembersPerGroup: 16
  )

  static var current: TunnelPolicyBudget {
#if os(iOS)
    .ios
#else
    .desktop
#endif
  }

  func validatePolicyTopology(primarySecretRef: String, policy: TunnelPolicyRouting) throws {
    if policy.additionalUniqueServerCount(primarySecretRef: primarySecretRef) > maxAdditionalPolicyServers {
      throw TunnelPlanError.budgetExceeded("policyServers")
    }
    if policy.groups.count > maxReachableGroups {
      throw TunnelPlanError.budgetExceeded("policyGroups")
    }
    if policy.groups.contains(where: { $0.members.count > maxMembersPerGroup }) {
      throw TunnelPlanError.budgetExceeded("membersPerGroup")
    }
  }

  /// Validates the combined pre-allocation input byte budget for primary, extra policy servers,
  /// primary route model, and materialized backup models/servers.
  /// Shared inputs are counted once ONLY when they actually share storage (identical key and shared storage).
  @discardableResult
  func validateCombinedInputBytes(
    primarySecretKey: String,
    primarySecretBytes: Int,
    primaryRouteModelKey: String?,
    primaryRouteModelBytes: Int,
    extraPolicyServers: [(key: String, bytes: Int)],
    backupServers: [(key: String, bytes: Int)] = [],
    backupModels: [(key: String?, bytes: Int, sharesStorageWithPrimary: Bool)] = []
  ) throws -> Int {
    guard primarySecretBytes >= 0, primaryRouteModelBytes >= 0 else {
      throw TunnelPlanError.invalidBounds
    }
    if primaryRouteModelBytes > maxEffectiveRouteModelBytes {
      throw TunnelPlanError.budgetExceeded("effectiveRouteModelBytes")
    }
    var total = primarySecretBytes + primaryRouteModelBytes
    var chargedSecrets: Set<String> = [primarySecretKey]
    for server in extraPolicyServers {
      guard server.bytes >= 0 else { throw TunnelPlanError.invalidBounds }
      if chargedSecrets.insert(server.key).inserted {
        total += server.bytes
      }
    }
    for server in backupServers {
      guard server.bytes >= 0 else { throw TunnelPlanError.invalidBounds }
      if chargedSecrets.insert(server.key).inserted {
        total += server.bytes
      }
    }
    for model in backupModels {
      guard model.bytes >= 0 else { throw TunnelPlanError.invalidBounds }
      if model.bytes > maxEffectiveRouteModelBytes {
        throw TunnelPlanError.budgetExceeded("effectiveRouteModelBytes")
      }
      if model.sharesStorageWithPrimary, let key = model.key, key == primaryRouteModelKey {
        continue
      }
      total += model.bytes
    }
    guard total <= maxInputBytes else {
      throw TunnelPlanError.budgetExceeded("inputBytes")
    }
    return total
  }

  /// Rechecks final Xray JSON size and outbound count AFTER inserting helpers.
  func validateFinalConfig(configBytes: Int, outboundsCount: Int) throws {
    guard configBytes >= 0, outboundsCount >= 0 else { throw TunnelPlanError.invalidBounds }
    guard configBytes <= maxFinalConfigBytes else {
      throw TunnelPlanError.budgetExceeded("finalConfigBytes")
    }
    guard outboundsCount <= maxFinalOutbounds else {
      throw TunnelPlanError.budgetExceeded("finalOutbounds")
    }
  }
}

struct TunnelPlanEnvelope: Codable, Sendable {
  static let maxPayloadBytes = 64 * 1024
  let payload: Data
  let digest: Data

  private static let allowedTopLevelKeys: Set<String> = [
    "schemaVersion", "secretRef", "socksPort", "mtu", "dnsServers", "controlledRoutes",
    "staticHosts", "outboundFormat", "fallbackAction", "routingRevision", "routingDigest",
    "assetRevision", "backend", "settings", "failover", "policy", "choices",
  ]
  private static let allowedPolicyKeys: Set<String> = [
    "version", "revision", "catalogDigest", "servers", "groups",
  ]
  private static let allowedPolicyServerKeys: Set<String> = [
    "slot", "secretRef", "preferredIP", "configDigest", "dnsHosts",
  ]
  private static let allowedPolicyGroupKeys: Set<String> = [
    "slot", "strategy", "members", "selected",
  ]
  private static let allowedChoicesKeys: Set<String> = ["routing", "groups"]
  private static let allowedFailoverKeys: Set<String> = [
    "servers", "targets", "members", "reserve",
  ]
  private static let allowedFailoverMemberKeys: Set<String> = [
    "routingRevision", "routingDigest", "assetRevision", "preferredIP", "sameGeofiles", "routingVersion",
  ]
  private static let allowedSettingsKeys: Set<String> = [
    "schemaVersion", "perAppMode", "perAppProcesses", "perAppTargets",
    "fragmentationEnabled", "fragmentPackets", "fragmentLength", "fragmentInterval",
    "muxEnabled", "preferredIP", "profilePreferredIP", "profileDNSMode", "customDNS",
    "tlsFingerprint", "httpInboundEnabled", "httpPort", "allowLAN", "inboundAuthEnabled",
    "inboundCredentialRef", "useDNSFromJSON", "resolveServer", "recordDiagnostics",
    "xrayTunEnabled", "memoryLimitMB", "idleTimeoutSeconds", "tcpMaxConnections",
    "udpMaxConnections", "sniffingEnabled", "monitoringEnabled", "hideVPNIcon",
    "includedRoutes", "excludedRoutes",
  ]
  /// Additional `AppTunnelSettings` keys serialized by macOS `connectionPlanSettings` (including
  /// `applyOnDemand` plan rewrites) that remain ignored by `TunnelRuntimeSettings` decoding.
  private static let allowedDesktopManagerSettingsKeys: Set<String> = [
    "disconnectOnSleep", "enforceRoutes", "includeAllNetworks", "onDemandEnabled", "socksPort",
  ]

  private static func strictInt(_ value: Any?) -> Int? {
    guard let number = value as? NSNumber,
          CFGetTypeID(number) != CFBooleanGetTypeID(),
          !CFNumberIsFloatType(number),
          number.doubleValue.isFinite,
          number.doubleValue == Double(number.intValue) else { return nil }
    return number.intValue
  }

  private static func validateClosedObject(_ object: [String: Any], allowed: Set<String>) throws {
    for key in object.keys where !allowed.contains(key) {
      throw TunnelPlanError.unknownField(key)
    }
  }

  private static func validateV2ClosedSchema(_ root: [String: Any], budget: TunnelPolicyBudget) throws {
    try validateClosedObject(root, allowed: allowedTopLevelKeys)
    guard let policy = root["policy"] as? [String: Any] else {
      throw TunnelPlanError.invalidBounds
    }
    try validateClosedObject(policy, allowed: allowedPolicyKeys)
    guard strictInt(policy["version"]) == TunnelPolicyRouting.supportedVersion else {
      throw TunnelPlanError.unsupportedSchema
    }
    guard let servers = policy["servers"] as? [[String: Any]],
          let groups = policy["groups"] as? [[String: Any]] else {
      throw TunnelPlanError.invalidBounds
    }
    for server in servers {
      try validateClosedObject(server, allowed: allowedPolicyServerKeys)
    }
    for group in groups {
      try validateClosedObject(group, allowed: allowedPolicyGroupKeys)
    }
    if let failoverRaw = root["failover"], !(failoverRaw is NSNull) {
      guard let failover = failoverRaw as? [String: Any] else { throw TunnelPlanError.invalidBounds }
      try validateClosedObject(failover, allowed: allowedFailoverKeys)
      if let membersRaw = failover["members"], !(membersRaw is NSNull) {
        guard let members = membersRaw as? [[String: Any]] else { throw TunnelPlanError.invalidBounds }
        for member in members {
          try validateClosedObject(member, allowed: allowedFailoverMemberKeys)
        }
      }
    }
    if let choicesRaw = root["choices"], !(choicesRaw is NSNull) {
      guard let choices = choicesRaw as? [String: Any] else { throw TunnelPlanError.invalidBounds }
      try validateClosedObject(choices, allowed: allowedChoicesKeys)
    }
    if let settingsRaw = root["settings"], !(settingsRaw is NSNull) {
      guard let settings = settingsRaw as? [String: Any] else { throw TunnelPlanError.invalidBounds }
      let allowed = budget.budgetClass == "desktop"
        ? allowedSettingsKeys.union(allowedDesktopManagerSettingsKeys)
        : allowedSettingsKeys
      try validateClosedObject(settings, allowed: allowed)
    }
  }

  func validatedPlan(budget: TunnelPolicyBudget = .current) throws -> TunnelPlan {
    guard !payload.isEmpty, payload.count <= Self.maxPayloadBytes, digest.count == SHA256.byteCount else {
      throw TunnelPlanError.invalidBounds
    }
    guard Data(SHA256.hash(data: payload)) == digest else { throw TunnelPlanError.digestMismatch }
    guard let rawObject = try JSONSerialization.jsonObject(with: payload) as? [String: Any] else {
      throw TunnelPlanError.invalidBounds
    }
    guard let version = Self.strictInt(rawObject["schemaVersion"]) else {
      throw TunnelPlanError.unsupportedSchema
    }
    guard version == TunnelPlan.schemaVersion || version == TunnelPlan.policySchemaVersion else {
      throw TunnelPlanError.unsupportedSchema
    }
    if version == TunnelPlan.policySchemaVersion {
      try Self.validateV2ClosedSchema(rawObject, budget: budget)
    }
    let plan = try JSONDecoder().decode(TunnelPlan.self, from: payload)
    try plan.validate(budget: budget)
    return plan
  }
}

enum TunnelPlanError: Error, Equatable {
  case unsupportedSchema
  case invalidSecretRef
  case invalidBounds
  case digestMismatch
  case invalidRoutingRevision
  case unknownField(String)
  case budgetExceeded(String)
  case staleDigest
}
