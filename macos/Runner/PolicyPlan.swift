import CryptoKit
import Foundation

/// A tunnel under the routing policies of its server and backups: the servers and groups its plan names by slot, their
/// route models, and what the compiler is given of them. The domain resolves the rules (`policyPlan`), so macOS and
/// iOS send the same and differ in the budget alone.
@MainActor
struct PolicyPlan {
  /// Rules as the extension reads them from the file `name`.
  struct RouteModel {
    let object: [String: Any]
    let data: Data
    let digest: String
    var name: String { "route-model-\(digest).json" }

    fileprivate init(_ object: [String: Any], limit: Int = .max) throws {
      self.object = object
      data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
      guard data.count <= limit else { throw RoutingStoreError.routeModelTooLarge }
      digest = hex(data)
    }
  }

  /// A server the core moves to by itself. `sameRoutes`: under the rules of the tunnel's own.
  struct Backup {
    let secretRef: String
    let preferredIP: String?
    let sameRoutes: Bool
    let serverBytes, modelBytes: Int
    let candidate: [String: Any]
  }

  let secretRef: String
  let server: [String: Any]
  let routes: RouteModel
  let routing: TunnelPolicyRouting
  /// `failover` with the route model of each backup that has a policy.
  let failover: TunnelFailover?
  let backups: [Backup]
  let mapping: PolicyRevisionMapping
  private let budget: TunnelPolicyBudget
  private let serverBytes: Int
  private let policyServerBytes: [(key: String, bytes: Int)]
  private let policyRouting: [String: Any]
  private let models: [RouteModel]

  /// Nil when neither the server nor a backup has a policy.
  init?(store: SubscriptionStore, nodeID: String, failover: TunnelFailover?, budget: TunnelPolicyBudget = .current) throws {
    let own = try store.subscriptionID(nodeID: nodeID)
    // A backup that cannot be read is left to the extension, which passes it over.
    let backupNodes = (failover?.servers ?? []).map { ref -> (id: String, source: String)? in
      guard let id = try? store.nodeID(secretRef: ref), let source = try? store.subscriptionID(nodeID: id) else { return nil }
      return (id, source)
    }
    func hasPolicy(_ source: String) -> Bool { store.routing.assignedProfilePolicy(subscriptionID: source) != nil }
    var sources = [own]
    for case let node? in backupNodes where !sources.contains(node.source) && hasPolicy(node.source) { sources.append(node.source) }
    guard sources.count > 1 || hasPolicy(own) else { return nil }

    let groups = store.routing.policyGroupsSnapshot()
    let reply = try RoutingDomainDecoder.requestPolicy("policyPlan", payload: [
      "policyVersion": 1,
      "routes": try sources.map { try store.routing.planRoute(subscriptionID: $0) },
      "groups": try RoutingDomainDecoder.encodeJSONArray(groups),
    ])
    let models = try (reply["routes"] as? [[String: Any]] ?? []).map {
      try RouteModel($0["routesV2"] as? [String: Any] ?? [:], limit: budget.maxEffectiveRouteModelBytes)
    }
    guard models.count == sources.count else { throw RoutingStoreError.invalidImport }
    var modelBySource = Dictionary(uniqueKeysWithValues: zip(sources, models))

    var servers: [TunnelPolicyRouting.Server] = [], runtimeServers: [[String: Any]] = []
    var policyServerBytes: [(key: String, bytes: Int)] = []
    func label(_ ref: PolicyServerRef) -> String {
      store.nodeDisplayName(subscriptionID: ref.subscriptionId, nodeID: ref.nodeId) ?? ref.nodeId
    }
    for (slot, ref) in try RoutingDomainDecoder.decodeJSONObject([PolicyServerRef].self, from: reply["servers"] ?? []).enumerated() {
      guard (try? store.subscriptionID(nodeID: ref.nodeId)) == ref.subscriptionId else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_reference_missing"))
      }
      let config = try store.outbound(nodeID: ref.nodeId), data = try Self.canonical(config)
      let secretRef = try store.outboundRef(nodeID: ref.nodeId)
      // Its own IP preference, never the one of the tunnel's server.
      let preference = try store.ipPreference(nodeID: ref.nodeId)
      servers.append(.init(slot: UInt32(slot), secretRef: secretRef, preferredIP: preference, configDigest: hex(data)))
      runtimeServers.append(["slot": slot, "server": config, "preferredIp": preference ?? "automatic"])
      policyServerBytes.append((secretRef, data.count))
    }
    var groupMappings: [Int: PolicyRevisionMapping.GroupMapping] = [:]
    for (slot, id) in (reply["groupIds"] as? [String] ?? []).enumerated() {
      guard let group = groups.first(where: { $0.id == id }) else { throw RoutingStoreError.invalidImport }
      let members = group.members.enumerated().map { index, member in
        (index, PolicyRevisionMapping.MemberMapping(slot: index, memberID: member.id, subscriptionID: member.server.subscriptionId,
                                                    nodeID: member.server.nodeId, serverLabel: label(member.server)))
      }
      groupMappings[slot] = .init(slot: slot, groupID: id, name: group.name, strategy: group.strategy.rawValue,
                                  membersBySlot: Dictionary(uniqueKeysWithValues: members))
    }

    var held = failover, backups: [Backup] = []
    if let failover {
      var members = failover.members ?? failover.servers.map { _ in .init(sameGeofiles: true) }
      for (index, node) in backupNodes.enumerated() {
        guard let node, let config = try? store.outbound(nodeID: node.id) else { continue }
        let sameRoutes = node.source == own, planned = sources.contains(node.source)
        var candidate: [String: Any] = ["server": config, "sameGeofiles": sameRoutes || members[index].sameGeofiles]
        candidate["preferredIp"] = members[index].preferredIP
        let routes = try modelBySource[node.source] ?? RouteModel((try? store.routing.previewRoutes(subscriptionID: node.source)) ?? [
          "rules": [[String: Any]](), "dnsServers": ["1.1.1.1"], "staticHosts": [String: [String]](), "fallbackAction": "proxy",
        ])
        modelBySource[node.source] = routes
        if sameRoutes { candidate["sameRoutes"] = true } else { candidate[planned ? "routesV2" : "routes"] = routes.object }
        if planned {
          members[index].routingRevision = routes.name
          members[index].routingDigest = routes.digest
          members[index].routingVersion = 2
        }
        backups.append(Backup(secretRef: failover.servers[index], preferredIP: members[index].preferredIP, sameRoutes: sameRoutes,
                              serverBytes: try Self.canonical(config).count, modelBytes: routes.data.count, candidate: candidate))
      }
      held?.members = members
    }

    secretRef = try store.outboundRef(nodeID: nodeID)
    server = try store.outbound(nodeID: nodeID)
    serverBytes = try Self.canonical(server).count
    let planGroups = try RoutingDomainDecoder.decodeJSONObject([TunnelPolicyRouting.Group].self, from: reply["groups"] ?? [])
    routing = TunnelPolicyRouting(
      version: TunnelPolicyRouting.supportedVersion, revision: store.coordinatedRevision,
      catalogDigest: try TunnelPolicyRouting.canonicalCatalogDigest(
        revision: store.coordinatedRevision, primarySecretRef: secretRef, primaryRoutingDigest: models[0].digest,
        failover: held, servers: servers, groups: planGroups),
      servers: servers, groups: planGroups)
    policyRouting = ["version": routing.version, "revision": routing.revision, "budgetClass": budget.budgetClass,
                     "servers": runtimeServers, "groups": reply["groups"] ?? []]
    mapping = PolicyRevisionMapping(
      policyRevision: routing.revision, groupsBySlot: groupMappings,
      rulesBySlot: PolicyRevisionMapping.groupRuleMappings(fromRouteModelV2Rules: models[0].object["rules"] as? [[String: Any]] ?? []))
    routes = models[0]
    self.failover = held
    self.backups = backups
    self.budget = budget
    self.policyServerBytes = policyServerBytes
    self.models = models
  }

  /// The bytes the extension reads before the backups; refuses a group without servers and a plan over the budget.
  func inputBytes() throws -> Int {
    guard !routing.groups.contains(where: \.members.isEmpty) else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_group_empty"))
    }
    return try Self.withinBudget {
      try routing.validate(primarySecretRef: secretRef, primaryRoutingDigest: routes.digest, failover: failover, budget: budget)
      return try budget.validateCombinedInputBytes(
        primarySecretKey: secretRef, primarySecretBytes: serverBytes,
        primaryRouteModelBytes: routes.data.count, extraPolicyServers: policyServerBytes)
    }
  }

  /// The extension's own limits, refused with the code the apps show.
  private static func withinBudget<T>(_ check: () throws -> T) throws -> T {
    do { return try check() } catch TunnelPlanError.budgetExceeded {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_budget_exceeded"))
    }
  }

  /// `request`, which compiles the server without policies, under this plan.
  func request(_ request: [String: Any]) -> [String: Any] {
    var request = request, runtime = request["runtime"] as? [String: Any] ?? [:]
    runtime["policyRouting"] = policyRouting
    if request["packetBackend"] as? String == "nativeTun2Proxy" { runtime["udpSocketFlows"] = true }
    request["runtime"] = runtime
    request["routes"] = nil
    request["routesV2"] = routes.object
    request["policyVersion"] = 1
    return request
  }

  /// Compiles the tunnel as the extension will and holds it to the budget. `assets`: the geofiles the extension adds.
  func check(_ operation: String, _ request: [String: Any], assets: URL? = nil) throws {
    let reply = try RoutingDomainDecoder.requestPolicy(operation, payload: request, unnamed: RoutingStoreError.invalidImport)
    guard let config = reply["configUtf8"] as? String,
          var compiled = try JSONSerialization.jsonObject(with: Data(config.utf8)) as? [String: Any] else {
      throw RoutingStoreError.invalidImport
    }
#if os(iOS)
    guard !TunnelPlan.containsProcessRules(in: compiled) else { throw IOSAppError.unsupportedProcessRouting }
#endif
    var bytes = config.utf8.count
    if let assets {
      compiled["env"] = ["xray.location.asset": assets.path]
      bytes = try Self.canonical(compiled).count
    }
    try Self.withinBudget {
      try budget.validateFinalConfig(configBytes: bytes, outboundsCount: (compiled["outbounds"] as? [Any])?.count ?? 0)
    }
  }

  /// Refuses by name a plan with rules for a server or a group in a build that does not run them, before anything is
  /// started: its core would only say that it did not start. Such rules come from another build; plans still carry them, so
  /// that every other change is saved.
  static func requireRuns(_ plan: Data, store: SubscriptionStore) throws {
    guard let policy = (try JSONSerialization.jsonObject(with: plan) as? [String: Any])?["policy"] as? [String: Any] else { return }
    try requireRuns(groups: !(policy["groups"] as? [Any] ?? []).isEmpty, store: store)
  }

  /// Refuses rules for a server, and for a group when `groups`, in a build that does not run them.
  static func requireRuns(groups: Bool, store: SubscriptionStore) throws {
    guard store.trustedFixedTargetsEnabled else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "fixedTargetsDisabled"))
    }
    guard !groups || store.trustedPolicyGroupsEnabled else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "policyGroupsDisabled"))
    }
  }

  /// Keeps the route models where the extension reads them.
  func writeRouteModels(to directory: URL) throws {
    for model in models {
      let url = directory.appendingPathComponent(model.name, isDirectory: false)
      if !FileManager.default.fileExists(atPath: url.path) { try model.data.write(to: url, options: [.atomic]) }
    }
  }

  /// `liveState` of `directSources` while `snapshot` is of this plan's groups.
  func liveState(_ snapshot: PolicyLiveSnapshot?) -> [String: Any]? {
    guard let snapshot, snapshot.groups.count == routing.groups.count,
          zip(snapshot.groups, routing.groups).allSatisfy({ $0.strategy == $1.strategy && $0.members.count == $1.members.count }) else {
      return nil
    }
    return ["groups": snapshot.directSourcesLiveStateGroups()]
  }

  /// A server's configuration as its digest and size are taken; iOS cannot tell which app a connection belongs to.
  private static func canonical(_ config: [String: Any]) throws -> Data {
#if os(iOS)
    guard !TunnelPlan.containsProcessRules(in: config) else { throw IOSAppError.unsupportedProcessRouting }
#endif
    return try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys])
  }
}

private func hex(_ data: Data) -> String {
  SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}
