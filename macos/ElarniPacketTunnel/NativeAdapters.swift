import CryptoKit
import Darwin
import Foundation
import CFNetwork
import dnssd

enum NativeAdapterError: Error {
  case abiMismatch
  case invalidResponse
  case operationFailed
  case xrayFailure(ProviderBoundaryReason, ProviderBoundaryPath)
  case resolutionFailed
  /// Explicit non-retryable DNS denial/block (e.g. blocked static mapping or policy refusal).
  case dnsDenied
  case notRunning
  case stopTimeout
}

struct CompiledEndpoint: Sendable {
  let config: String
  let endpoints: [NativeProfileEndpoint]
  /// The compile's "failover" (the balancer and the outbounds of the servers that stand in for the
  /// plan's own) as JSON, and the keychain entries of the servers it was given, in their order.
  var failover: Data? = nil
  var backups: [String] = []
  /// The keychain entries of the servers it was given as tunnels of their own (the compile's "candidate"), in their order.
  var candidates: [String] = []
  /// Closed v1 `PolicyManifest` JSON from `compileProfile` v2 (paired with unmutated `config`).
  var policyManifest: Data? = nil
  /// Asset directory to inject into `env["xray.location.asset"]` AFTER `prepareConfig`.
  var assetDirectory: String? = nil
  /// Primary `RouteModelV2` bytes for resolving hash-tagged `elarni-policy-fixed-<hash>` rule owners.
  var primaryRouteModelV2: Data? = nil
  /// Distinct backup `RouteModelV2` bytes keyed by candidate index in `candidates`.
  var backupRouteModelsV2: [Int: Data] = [:]

  /// Endpoint `addressPath`s owned by optional policy/per-app/backup outbounds: DNS failure on
  /// these paths closes only the affected outbound/member rather than blocking default startup.
  var optionalAddressPaths: Set<String> {
    autoreleasepool {
      var paths = Set<String>()
      for endpoint in endpoints where endpoint.physical {
        if let owner = endpoint.ownerKind,
           ["policyFixed", "policyGroup", "perApp", "recovery"].contains(owner) {
          paths.insert(endpoint.addressPath)
        } else if let tag = endpoint.outboundTag, tag.hasPrefix("elarni-policy-") {
          paths.insert(endpoint.addressPath)
        }
      }
      guard let data = config.data(using: .utf8),
            let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
            let outbounds = object["outbounds"] as? [[String: Any]]
      else { return paths }
      var optionalTags = PreparedXray.perAppOnlyOutboundTags(config: object)
      if let failover,
         let named = (try? JSONSerialization.jsonObject(with: failover) as? [String: Any])?["members"] as? [[String: Any]] {
        optionalTags.formUnion(named.dropFirst().compactMap { $0["tag"] as? String })
      }
      for set in (object["elarniRuleSets"] as? [String: Any])?["sets"] as? [[String: Any]] ?? [] {
        optionalTags.formUnion(set["members"] as? [String] ?? [])
      }
      for endpoint in endpoints where endpoint.physical {
        let index = endpoint.addressPath.split(separator: "/").dropFirst().first.flatMap { Int($0) }
        let tag = endpoint.outboundTag ?? index.flatMap { outbounds.indices.contains($0) ? outbounds[$0]["tag"] as? String : nil }
        if let tag, optionalTags.contains(tag) || tag.hasPrefix("elarni-policy-") {
          paths.insert(endpoint.addressPath)
        }
      }
      return paths
    }
  }

  /// The names only servers that stand in for the plan's own, policy exits, or per-app routing use:
  /// the tunnel starts without one of them, as a closed outbound.
  var standInHosts: Set<String> {
    let optional = optionalAddressPaths
    guard !optional.isEmpty else { return [] }
    var hosts: Set<String> = [], needed: Set<String> = []
    for endpoint in endpoints where endpoint.physical {
      if optional.contains(endpoint.addressPath) { hosts.insert(endpoint.host) }
      else { needed.insert(endpoint.host) }
    }
    return hosts.subtracting(needed)
  }

  /// The outbound an endpoint's address is in ("/outbounds/<index>/…"), by the endpoint's address path.
  private func outboundTags(_ object: [String: Any]) -> [String: String] {
    let outbounds = object["outbounds"] as? [[String: Any]] ?? []
    var tags: [String: String] = [:]
    for endpoint in endpoints {
      if let tag = endpoint.outboundTag, !tag.isEmpty {
        tags[endpoint.addressPath] = tag
        continue
      }
      let parts = endpoint.addressPath.split(separator: "/")
      guard parts.first == "outbounds", let index = parts.dropFirst().first.flatMap({ Int($0) }), outbounds.indices.contains(index),
            let tag = outbounds[index]["tag"] as? String, !tag.isEmpty else { continue }
      tags[endpoint.addressPath] = tag
    }
    return tags
  }

  /// The tunnel's DNS with a backup's own addresses of its server's names that the tunnel's hosts do not name (a key
  /// equal to the name in any case, with or without "full:"). A backup's own hosts give only its own address and never
  /// join the DNS the apps ask: this section only finds that backup's endpoints.
  private static func joined(_ dns: Any, backup: [String: Any]) -> Any {
    var dns = dns as? [String: Any] ?? [:]
    if dns["hosts"] == nil || dns["hosts"] is NSNull { dns["hosts"] = [String: Any]() }
    guard var hosts = dns["hosts"] as? [String: Any] else { return dns }
    func name(_ key: String) -> String { (key.hasPrefix("full:") ? String(key.dropFirst(5)) : key).lowercased() }
    let named = Set(hosts.keys.map(name))
    for (key, addresses) in backup where !named.contains(name(key)) { hosts[key] = addresses }
    dns["hosts"] = hosts
    return dns
  }

  /// Overlays target-scoped `elarniPolicyHosts` over tunnel `dns.hosts` (policy host wins on conflict,
  /// matching `native/elarni-domain/src/profile.rs`).
  private static func joined(_ dns: Any, overriding policyHosts: [String: Any]) -> Any {
    var dns = dns as? [String: Any] ?? [:]
    if dns["hosts"] == nil || dns["hosts"] is NSNull { dns["hosts"] = [String: Any]() }
    guard var hosts = dns["hosts"] as? [String: Any] else { return dns }
    func name(_ key: String) -> String { (key.hasPrefix("full:") ? String(key.dropFirst(5)) : key).lowercased() }
    let overrideKeys = Set(policyHosts.keys.map(name))
    hosts = hosts.filter { !overrideKeys.contains(name($0.key)) }
    for (key, addresses) in policyHosts { hosts[key] = addresses }
    dns["hosts"] = hosts
    return dns
  }

  private static func strategyToPreferredIP(_ strategy: String?) -> String? {
    guard let lower = strategy?.lowercased() else { return nil }
    switch lower {
    case "forceipv6", "useipv6": return "ipv6"
    case "forceipv4", "useipv4": return "ipv4"
    default: return nil
    }
  }

  /// Extracts `<idx>` from `elarni-policy-fixed-rule-<idx>-*`, ignoring UDP drop companion rules.
  private static func parsePolicyFixedRuleIndex(_ ruleTag: String) -> Int? {
    let prefix = "elarni-policy-fixed-rule-"
    guard ruleTag.hasPrefix(prefix), !ruleTag.hasSuffix("-udp-drop") else { return nil }
    let rest = ruleTag.dropFirst(prefix.count)
    guard let dash = rest.firstIndex(of: "-") else { return nil }
    return Int(rest[..<dash])
  }

  /// Maps logical rule `origin.index` -> policy `server.slot` for every `target.kind == "server"` rule in a `RouteModelV2`.
  private static func fixedServerSlotsByOriginIndex(from routeModelV2: [String: Any]?) -> [Int: UInt32] {
    guard let rules = routeModelV2?["rules"] as? [[String: Any]] else { return [:] }
    var result: [Int: UInt32] = [:]
    for (arrayIndex, rule) in rules.enumerated() {
      guard let target = rule["target"] as? [String: Any],
            target["kind"] as? String == "server",
            let slotNumber = target["slot"] as? NSNumber else { continue }
      let originIndex = ((rule["origin"] as? [String: Any])?["index"] as? NSNumber)?.intValue ?? arrayIndex
      result[originIndex] = slotNumber.uint32Value
    }
    return result
  }

  /// Resolves per-endpoint IP preference (`addressPath -> preferredIP`) so every `policyFixed`,
  /// `policyGroup` member, and Recovery backup resolves from its OWN server's `ipPreference`,
  /// NEVER inheriting the primary server's `ipPreference`.
  /// Resolves hash-tagged `elarni-policy-fixed-<hash>` outbounds from `elarni-policy-fixed-rule-<idx>-*`
  /// rules in BOTH primary `config.routing.rules` AND backup `config.elarniRuleSets.sets[i].routing.rules`
  /// (linked via `failover.members` `candidate` / `set` / `tag`).
  static func resolveEndpointIPPreferences(
    configObject: [String: Any],
    endpoints: [NativeProfileEndpoint],
    tags: [String: String],
    plan: TunnelPlan,
    policyManifestObject: [String: Any]?,
    failoverObject: [String: Any]?,
    candidates: [String],
    primaryRouteModelV2: [String: Any]?,
    backupRouteModelsV2: [Int: [String: Any]]
  ) -> [String: String] {
    var byTag: [String: String] = [:]
    var candidateBySetName: [String: Int] = [:]
    var candidateByMemberTag: [String: Int] = [:]
    let policyStrategies = configObject["elarniPolicyStrategies"] as? [String: String] ?? [:]

    // 1. Recovery backup candidates (`failover.members`).
    if let failoverMembers = failoverObject?["members"] as? [[String: Any]] {
      let planMembers = plan.failover?.members
      let planServers = plan.failover?.servers
      for member in failoverMembers.dropFirst() {
        guard let tag = member["tag"] as? String else { continue }
        if let candidate = (member["candidate"] as? NSNumber)?.intValue {
          candidateByMemberTag[tag] = candidate
          if let setName = member["set"] as? String, !setName.isEmpty {
            candidateBySetName[setName] = candidate
          }
          if let planMembers, let planServers, candidates.indices.contains(candidate),
             let place = planServers.firstIndex(of: candidates[candidate]), planMembers.indices.contains(place) {
            byTag[tag] = planMembers[place].preferredIP ?? "automatic"
          } else {
            byTag[tag] = "automatic"
          }
        }
      }
    }

    if let policy = plan.policy {
      // 2. `policyGroup` members from `policyManifest.owners` (tag -> (group, member) -> serverSlot -> server.preferredIP).
      if let owners = policyManifestObject?["owners"] as? [[String: Any]] {
        for owner in owners {
          guard let tag = owner["tag"] as? String,
                let groupNum = owner["group"] as? NSNumber,
                let memberNum = owner["member"] as? NSNumber,
                let group = policy.group(forSlot: groupNum.uint32Value),
                group.members.indices.contains(memberNum.intValue),
                let server = policy.server(forSlot: group.members[memberNum.intValue]) else { continue }
          byTag[tag] = server.preferredIP ?? strategyToPreferredIP(policyStrategies[tag]) ?? "automatic"
        }
      }

      // 3a. Hash-tagged `elarni-policy-fixed-<hash>` outbounds in primary `config.routing.rules`.
      let primaryFixedSlots = fixedServerSlotsByOriginIndex(from: primaryRouteModelV2)
      let primaryRules = (configObject["routing"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []
      for rule in primaryRules {
        guard let ruleTag = rule["ruleTag"] as? String,
              let originIndex = parsePolicyFixedRuleIndex(ruleTag),
              let outboundTag = rule["outboundTag"] as? String,
              outboundTag.hasPrefix("elarni-policy-fixed-"),
              let serverSlot = primaryFixedSlots[originIndex],
              let server = policy.server(forSlot: serverSlot) else { continue }
        byTag[outboundTag] = server.preferredIP ?? strategyToPreferredIP(policyStrategies[outboundTag]) ?? "automatic"
      }

      // 3b. Hash-tagged `elarni-policy-fixed-<hash>` outbounds in backup `config.elarniRuleSets.sets[i].routing.rules`,
      // linked back to each backup candidate's `RouteModelV2` via `failover.members` (`candidate` / `set` / `tag`).
      let ruleSets = (configObject["elarniRuleSets"] as? [String: Any])?["sets"] as? [[String: Any]] ?? []
      for set in ruleSets {
        let setName = set["name"] as? String
        let setMembers = set["members"] as? [String] ?? []
        let linkedCandidate = setName.flatMap { candidateBySetName[$0] }
          ?? setMembers.compactMap { candidateByMemberTag[$0] }.first
        let setRouteModelV2 = linkedCandidate.flatMap { backupRouteModelsV2[$0] } ?? primaryRouteModelV2
        let setFixedSlots = fixedServerSlotsByOriginIndex(from: setRouteModelV2)
        let setRules = (set["routing"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []
        for rule in setRules {
          guard let ruleTag = rule["ruleTag"] as? String,
                let originIndex = parsePolicyFixedRuleIndex(ruleTag),
                let outboundTag = rule["outboundTag"] as? String,
                outboundTag.hasPrefix("elarni-policy-fixed-"),
                let serverSlot = setFixedSlots[originIndex],
                let server = policy.server(forSlot: serverSlot) else { continue }
          byTag[outboundTag] = server.preferredIP ?? strategyToPreferredIP(policyStrategies[outboundTag]) ?? "automatic"
        }
      }
    }

    var preferences: [String: String] = [:]
    for endpoint in endpoints {
      let tag = tags[endpoint.addressPath]
      if let tag, let resolved = byTag[tag] {
        preferences[endpoint.addressPath] = resolved
        continue
      }
      // Also resolve from endpoint `memberSlots` directly when present.
      if let policy = plan.policy, let slot = endpoint.memberSlots?.first,
         let group = policy.group(forSlot: slot.group),
         group.members.indices.contains(Int(slot.member)),
         let server = policy.server(forSlot: group.members[Int(slot.member)]) {
        preferences[endpoint.addressPath] = server.preferredIP
          ?? strategyToPreferredIP(endpoint.domainStrategy)
          ?? tag.flatMap { strategyToPreferredIP(policyStrategies[$0]) }
          ?? "automatic"
        continue
      }
      // Policy and backup endpoints NEVER inherit the primary server's `ipPreference`.
      let isPolicyOrBackup = endpoint.ownerKind.map { ["policyFixed", "policyGroup", "recovery"].contains($0) } == true
        || (tag?.hasPrefix("elarni-policy-") == true)
      if isPolicyOrBackup {
        preferences[endpoint.addressPath] = strategyToPreferredIP(endpoint.domainStrategy)
          ?? tag.flatMap { strategyToPreferredIP(policyStrategies[$0]) }
          ?? "automatic"
      }
    }
    return preferences
  }

  /// How the physical endpoints are found, by address path: what the hosts of the DNS each is found under say of its
  /// name, and the IP preference of the backup or policy server it belongs to.
  func lookups(plan: TunnelPlan, mappings: (_ section: String, _ hosts: [String]) throws -> [String: Any])
    throws -> (mappings: [String: [String: Any]], preferences: [String: String], failed: Set<String>) {
    try autoreleasepool {
      guard let data = config.data(using: .utf8), let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
      else { throw NativeAdapterError.invalidResponse }
      let tags = outboundTags(object)
      let sets = (object["elarniRuleSets"] as? [String: Any])?["sets"] as? [[String: Any]] ?? []
      let backups = object["elarniFailoverHosts"] as? [String: Any] ?? [:]
      let policyHosts = object["elarniPolicyHosts"] as? [String: Any] ?? [:]
      let optionalPaths = optionalAddressPaths
      var sections: [String: [NativeProfileEndpoint]] = [:]
      for endpoint in endpoints where endpoint.physical {
        let tag = tags[endpoint.addressPath]
        let own = sets.last { set in
          guard let tag else { return false }
          return (set["members"] as? [String] ?? []).contains(tag)
        }
        var dns = own?["dns"] ?? object["dns"] ?? NSNull()
        if let tag, let hosts = policyHosts[tag] as? [String: Any] {
          dns = Self.joined(dns, overriding: hosts)
        } else if own == nil, let tag, let hosts = backups[tag] as? [String: Any] {
          dns = Self.joined(dns, backup: hosts)
        }
        let section = try JSONSerialization.data(withJSONObject: ["dns": dns], options: [.sortedKeys])
        sections[String(decoding: section, as: UTF8.self), default: []].append(endpoint)
      }
      var found: [String: [String: Any]] = [:]
      var failed: Set<String> = []
      for (section, its) in sections {
        let allOptional = its.allSatisfy { optionalPaths.contains($0.addressPath) }
        do {
          let answered = try mappings(section, Set(its.map(\.host)).sorted())
          for endpoint in its { if let mapping = answered[endpoint.host] as? [String: Any] { found[endpoint.addressPath] = mapping } }
        } catch {
          if !allOptional { throw error }
          for endpoint in its { failed.insert(endpoint.addressPath) }
        }
      }
      let manifestObj = policyManifest.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
      let failoverObj = failover.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
      let primaryV2 = primaryRouteModelV2.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
      var backupV2: [Int: [String: Any]] = [:]
      for (idx, raw) in backupRouteModelsV2 {
        if let obj = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] {
          backupV2[idx] = obj
        }
      }
      let preferences = Self.resolveEndpointIPPreferences(
        configObject: object,
        endpoints: endpoints,
        tags: tags,
        plan: plan,
        policyManifestObject: manifestObj,
        failoverObject: failoverObj,
        candidates: candidates,
        primaryRouteModelV2: primaryV2,
        backupRouteModelsV2: backupV2
      )
      return (found, preferences, failed)
    }
  }

  struct PreparedResult: Sendable {
    let config: String
    let failover: PreparedFailover?
    let perAppTargetUnresolved: Bool
    let addressesByTag: [String: Set<String>]
    let standbyTags: Set<String>
    let policyManifest: Data?
    let preparationDigest: String?
    let readiness: PreparationReadiness?
    let pathOutcomes: [EndpointPreparationOutcome]
    let retryableOptionalPaths: [String]
  }

  /// The configuration with its addresses resolved, F2 readiness validated, platform helpers injected,
  /// post-helper budgets rechecked, and `policyManifest.configDigest` bound to the final JSON bytes.
  func prepared(plan: TunnelPlan, resolved: [String: String], unavailable: [String], pin: Bool,
                pinHosts: [String], excluded: Set<String> = [], candidatesByPath: [String: Set<String>] = [:],
                budget: TunnelPolicyBudget = .current,
                nonRetryableUnavailable: Set<String> = []) throws -> PreparedResult {
    try autoreleasepool {
      guard let data = config.data(using: .utf8),
            let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
      else { throw NativeAdapterError.invalidResponse }
      let compiled = failover.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
      let isReserve = plan.failover?.reserve?.isEmpty == false
      var payload: [String: Any] = [
        "resolved": resolved,
        "unavailable": unavailable,
        "pin": pin,
        "pinHosts": pinHosts,
      ]
      let hasPolicyManifest = policyManifest != nil
      if let manifestData = policyManifest,
         let manifestObj = try JSONSerialization.jsonObject(with: manifestData) as? [String: Any] {
        // Send exact unmutated `configUtf8` matching `policyManifest.configDigest`.
        payload["configUtf8"] = config
        payload["policyManifest"] = manifestObj
        payload["allowRecoveryFallback"] = !isReserve
        if let compiled {
          payload["failover"] = compiled
          if isReserve {
            payload["preserveFailoverMembers"] = true
          }
        }
      } else {
        payload["config"] = object
        // A provider's reserve group keeps its balancer while its entry's name has no address: the core starts on another.
        if isReserve, let compiled, let balancer = compiled["balancer"] as? String,
           let members = compiled["members"] as? [[String: Any]] {
          payload["failover"] = ["balancer": balancer, "members": members.compactMap { $0["tag"] as? String }]
        }
      }
      let (status, result) = try ElarniDomainCompiler.requestWithStatus("prepareConfig", payload: payload)
      if status != ELARNI_STATUS_OK {
        if result["code"] as? String == "connection_failed" {
          throw NativeAdapterError.resolutionFailed
        }
        throw NativeAdapterError.operationFailed
      }

      let decoder = JSONDecoder()
      let readiness: PreparationReadiness? = try result["readiness"].flatMap { raw in
        try decoder.decode(PreparationReadiness.self, from: JSONSerialization.data(withJSONObject: raw))
      }
      let pathOutcomes: [EndpointPreparationOutcome] = try result["pathOutcomes"].flatMap { raw in
        try decoder.decode([EndpointPreparationOutcome].self, from: JSONSerialization.data(withJSONObject: raw))
      } ?? []
      let preparationDigest = result["preparationDigest"] as? String

      // F2 Readiness: a working optional policy server can NEVER mask a dead default proxy.
      if let readiness {
        guard readiness.defaultReady else { throw NativeAdapterError.resolutionFailed }
        if !isReserve && readiness.requiresDefaultProxy && !readiness.primaryUsable && readiness.selectedRecoveryTag == nil {
          throw NativeAdapterError.resolutionFailed
        }
      }

      var finalConfigText: String
      var finalConfigObject: [String: Any]
      var repreparedManifestObj: [String: Any]?
      if hasPolicyManifest {
        guard let preparedUtf8 = result["configUtf8"] as? String, !preparedUtf8.isEmpty,
              let parsed = try JSONSerialization.jsonObject(with: Data(preparedUtf8.utf8)) as? [String: Any],
              let manifestObj = result["policyManifest"] as? [String: Any] else {
          throw NativeAdapterError.invalidResponse
        }
        finalConfigText = preparedUtf8
        finalConfigObject = parsed
        repreparedManifestObj = manifestObj
      } else {
        guard let configObj = result["config"] as? [String: Any] else {
          throw NativeAdapterError.invalidResponse
        }
        let rewritten = try JSONSerialization.data(withJSONObject: configObj, options: [.sortedKeys])
        finalConfigText = String(decoding: rewritten, as: UTF8.self)
        finalConfigObject = configObj
      }

      // Inject platform helpers (`env`) AFTER `prepareConfig`, then recompute `policyManifest.configDigest`
      // and recheck iOS/desktop active-policy final JSON and outbound caps AFTER inserting helpers.
      if assetDirectory != nil || plan.effectiveBackend == .xrayTun {
        var environment = finalConfigObject["env"] as? [String: Any] ?? [:]
        if let assetDirectory { environment["xray.location.asset"] = assetDirectory }
        if plan.effectiveBackend == .xrayTun {
          environment["xray.tun.fd"] = String(try UtunDescriptorResolver.resolve().descriptor)
        }
        finalConfigObject["env"] = environment
        let rewritten = try JSONSerialization.data(withJSONObject: finalConfigObject, options: [.sortedKeys])
        guard let text = String(data: rewritten, encoding: .utf8) else {
          throw NativeAdapterError.invalidResponse
        }
        finalConfigText = text
        if var manifestObj = repreparedManifestObj {
          manifestObj["configDigest"] = SHA256.hash(data: rewritten).map { String(format: "%02x", $0) }.joined()
          repreparedManifestObj = manifestObj
        }
      }

      let enforceIOSProcessBan: Bool = {
#if os(iOS)
        return true
#else
        return budget.budgetClass == "ios"
#endif
      }()
      if enforceIOSProcessBan && TunnelPlan.containsProcessRules(in: finalConfigObject) {
        throw TunnelPlanError.invalidBounds
      }
      if plan.isPolicyV2 {
        let finalBytes = finalConfigText.utf8.count
        let outboundsCount = (finalConfigObject["outbounds"] as? [Any])?.count ?? 0
        let additionalPhysical = Self.countAdditionalPolicyPhysicalEndpoints(endpoints: endpoints)
        try budget.validateFinalConfig(
          configBytes: finalBytes,
          outboundsCount: outboundsCount,
          additionalPhysicalEndpoints: additionalPhysical
        )
      }

      let tags = outboundTags(object)
      var addressesByTag: [String: Set<String>] = [:]
      for (path, candidates) in candidatesByPath {
        if let tag = tags[path] { addressesByTag[tag, default: []].formUnion(candidates) }
      }
      let finalManifestData: Data? = try repreparedManifestObj.map {
        try JSONSerialization.data(withJSONObject: $0, options: [.sortedKeys])
      }
      let selector = plan.failover.flatMap { asked in
        PreparedFailover(
          compiled: compiled,
          config: finalConfigObject,
          selected: plan.secretRef,
          backups: backups,
          candidates: candidates,
          order: asked.servers,
          targets: asked.targets,
          transfers: ProviderTransferCheck.targets,
          reserve: asked.reserve ?? [],
          excluded: Set(excluded.compactMap { tags[$0] }),
          selectedRecoveryTag: readiness?.selectedRecoveryTag
        )
      }
      if selector == nil, isReserve,
         let entry = (compiled?["members"] as? [[String: Any]])?.first?["tag"] as? String {
        guard let outbounds = finalConfigObject["outbounds"] as? [[String: Any]],
              outbounds.contains(where: { $0["tag"] as? String == entry && $0["protocol"] as? String != "blackhole" })
        else { throw NativeAdapterError.resolutionFailed }
      }
      // Keep every compiled provider standby, even if the group was incomplete.
      var standbyTags = Set<String>()
      if isReserve, let members = compiled?["members"] as? [[String: Any]] {
        standbyTags = Set(members.dropFirst().compactMap { $0["tag"] as? String })
      }
      let optionalPaths = optionalAddressPaths
      // Reserve-group missing members are restored in place by `restoreMissing`; never arm F3 restart retries for them.
      let reserveMissingTags = Set(selector?.missing ?? [])
      var retryable = Set<String>()
      for outcome in pathOutcomes where outcome.physical && outcome.isOptionalPolicyOrBackup
        && outcome.status == "failed" && !nonRetryableUnavailable.contains(outcome.addressPath) {
        let tag = outcome.outboundTag.isEmpty ? tags[outcome.addressPath] : outcome.outboundTag
        if let tag, reserveMissingTags.contains(tag) { continue }
        retryable.insert(outcome.addressPath)
      }
      for path in unavailable where optionalPaths.contains(path) && !nonRetryableUnavailable.contains(path) {
        if let tag = tags[path], reserveMissingTags.contains(tag) { continue }
        retryable.insert(path)
      }
      return PreparedResult(
        config: finalConfigText,
        failover: selector,
        perAppTargetUnresolved: PreparedXray.perAppOnlyEndpoint(config: object, unavailablePaths: unavailable),
        addressesByTag: addressesByTag,
        standbyTags: standbyTags,
        policyManifest: finalManifestData,
        preparationDigest: preparationDigest,
        readiness: readiness,
        pathOutcomes: pathOutcomes,
        retryableOptionalPaths: retryable.sorted()
      )
    }
  }

  static func countAdditionalPolicyPhysicalEndpoints(endpoints: [NativeProfileEndpoint]) -> Int {
    var unique = Set<String>()
    for endpoint in endpoints where endpoint.physical {
      let isPolicy = endpoint.ownerKind == "policyFixed" || endpoint.ownerKind == "policyGroup"
        || (endpoint.outboundTag?.hasPrefix("elarni-policy-") == true)
      if isPolicy {
        unique.insert(endpoint.addressPath)
      }
    }
    return unique.count
  }
}

struct NativeProfileEndpoint: Decodable, Sendable {
  let host: String
  let port: UInt16
  let physical: Bool
  let addresses: [String]
  let addressPath: String
  let domainStrategy: String
  let supportsTcpProbe: Bool?
  let outboundTag: String?
  let ownerKind: String?
  let groupSlots: [UInt32]?
  let memberSlots: [EndpointPreparationOutcome.MemberSlot]?
}

private enum ElarniDomainCompiler {
  static func compile(
    plan: TunnelPlan,
    endpoint: inout SecretValue,
    servers: [String: SecretValue],
    inboundCredentials: InboundCredentials?,
    routing: URL?,
    systemDNSUnavailable: Bool,
    budget: TunnelPolicyBudget = .current,
    attempt: ProviderBoundaryAttempt
  ) throws -> CompiledEndpoint {
    ProviderBoundaryEvidence.begin(.domainCompile, attempt: attempt)
    do {
      let result = try autoreleasepool {
        try compileUnchecked(plan: plan, endpoint: &endpoint, servers: servers,
          inboundCredentials: inboundCredentials, routing: routing,
          systemDNSUnavailable: systemDNSUnavailable, budget: budget)
      }
      ProviderBoundaryEvidence.success(.domainCompile, attempt: attempt)
      return result
    } catch NativeAdapterError.abiMismatch {
      ProviderBoundaryEvidence.failure(
        .domainCompile,
        code: .domainAbiMismatch,
        attempt: attempt
      )
      throw NativeAdapterError.abiMismatch
    } catch NativeAdapterError.invalidResponse {
      ProviderBoundaryEvidence.failure(
        .domainCompile,
        code: .domainResponseInvalid,
        attempt: attempt
      )
      throw NativeAdapterError.invalidResponse
    } catch {
      ProviderBoundaryEvidence.failure(
        .domainCompile,
        code: .domainCompileFailed,
        attempt: attempt
      )
      throw error
    }
  }

  private static func loadVerifiedRouteModel(
    revision: String,
    digest: String,
    container: URL,
    maxBytes: Int
  ) throws -> (data: Data, object: [String: Any]) {
    let url = TunnelPlan.routeModelURL(revision: revision, container: container)
    if let fileSize = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize, fileSize > maxBytes {
      throw TunnelPlanError.budgetExceeded("effectiveRouteModelBytes")
    }
    let data = try Data(contentsOf: url, options: [.mappedIfSafe])
    guard data.count <= maxBytes else {
      throw TunnelPlanError.budgetExceeded("effectiveRouteModelBytes")
    }
    let actualDigest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    guard actualDigest == digest,
          let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw TunnelPlanError.invalidRoutingRevision
    }
    return (data, object)
  }

  private static func compileUnchecked(
    plan: TunnelPlan,
    endpoint: inout SecretValue,
    servers: [String: SecretValue],
    inboundCredentials: InboundCredentials?,
    routing: URL?,
    systemDNSUnavailable: Bool,
    budget: TunnelPolicyBudget
  ) throws -> CompiledEndpoint {
    guard elarni_abi_version() == ELARNI_ABI_VERSION else {
      throw NativeAdapterError.abiMismatch
    }
    let operation: String
    var runtime = compilerRuntime(plan.runtimeSettings)
    // The kill switch holds every lookup in the tunnel: System DNS is left out, its names go to the
    // profile's resolvers, and the route model keeps them for when it is off.
    if systemDNSUnavailable { runtime["systemDnsUnavailable"] = true }
    if let inboundCredentials { runtime["inboundAuth"] = inboundCredentials.compilerMap }
    let perAppTargets = try plan.runtimeSettings.compilerPerAppTargets(servers: servers)
    if !perAppTargets.isEmpty { runtime["perAppTargets"] = perAppTargets }
    // The packet bridge relays each app socket's UDP over one association; the core then keeps that
    // socket's destinations on one public port (STUN, WebRTC).
    if plan.effectiveBackend == .nativeTun2Proxy { runtime["udpSocketFlows"] = true }
    guard plan.runtimeSettings.inboundAuthEnabled != true || inboundCredentials != nil else {
      throw NativeAdapterError.invalidResponse
    }
    var operationPayload: [String: Any]
    // What a server without a routing profile is compiled with, where the plan asks for routes at all.
    var plain: [String: Any] = [
      "rules": plan.controlledRoutes.map {
        ["action": $0.action.rawValue, "domains": $0.domains, "ips": $0.ipRanges]
      },
      "dnsServers": ["1.1.1.1"],
      "staticHosts": plan.staticHosts,
    ]
    if let fallbackAction = plan.fallbackAction {
      plain["fallbackAction"] = fallbackAction.rawValue
    }
    let plainRoutes = !plan.controlledRoutes.isEmpty || plan.fallbackAction != nil
    let isPolicyV2 = plan.isPolicyV2
    let enforceIOSProcessBan: Bool = {
#if os(iOS)
      return true
#else
      return budget.budgetClass == "ios"
#endif
    }()
    var primaryRouteModelV2Data: Data?
    var primaryRouteModelV2Object: [String: Any]?
    var backupRouteModelsV2: [Int: Data] = [:]
    var requiredInputBytes = endpoint.bytes.count
    var chargedSecretRefs: Set<String> = [plan.secretRef]

    let routes: [String: Any]
    if isPolicyV2 {
      guard let policy = plan.policy,
            let routing,
            let routingRevision = plan.routingRevision,
            let routingDigest = plan.routingDigest else {
        throw TunnelPlanError.invalidRoutingRevision
      }
      try policy.validate(
        primarySecretRef: plan.secretRef,
        primaryRoutingDigest: routingDigest,
        failover: plan.failover,
        budget: budget
      )
      let loadedV2 = try loadVerifiedRouteModel(
        revision: routingRevision,
        digest: routingDigest,
        container: routing,
        maxBytes: budget.maxEffectiveRouteModelBytes
      )
      guard (loadedV2.object["version"] as? NSNumber)?.intValue == 2 else {
        throw TunnelPlanError.invalidRoutingRevision
      }
      primaryRouteModelV2Data = loadedV2.data
      primaryRouteModelV2Object = loadedV2.object
      routes = loadedV2.object

      // Enforce exact pre-allocation combined input budget (768 KiB on iOS) and verify every
      // policy server's Keychain secret + optional digest BEFORE allocating the compiled request.
      var extraPolicyInputs: [(key: String, bytes: Int)] = []
      var policyServersPayload: [[String: Any]] = []
      policyServersPayload.reserveCapacity(policy.servers.count)
      for server in policy.servers {
        let secretBytes: Data
        if server.secretRef == plan.secretRef {
          secretBytes = endpoint.bytes
        } else if let resolved = servers[server.secretRef] {
          secretBytes = resolved.bytes
        } else {
          throw TunnelPlanError.invalidSecretRef
        }
        if let expectedDigest = server.configDigest {
          let rawDigest = SHA256.hash(data: secretBytes).map { String(format: "%02x", $0) }.joined()
          let canonicalDigest: String? = (try? JSONSerialization.jsonObject(with: secretBytes))
            .flatMap { try? JSONSerialization.data(withJSONObject: $0, options: [.sortedKeys]) }
            .map { SHA256.hash(data: $0).map { String(format: "%02x", $0) }.joined() }
          guard rawDigest == expectedDigest || canonicalDigest == expectedDigest else {
            throw TunnelPlanError.staleDigest
          }
        }
        extraPolicyInputs.append((key: server.secretRef, bytes: secretBytes.count))
        chargedSecretRefs.insert(server.secretRef)
      }
      requiredInputBytes = try budget.validateCombinedInputBytes(
        primarySecretKey: plan.secretRef,
        primarySecretBytes: endpoint.bytes.count,
        primaryRouteModelKey: routingDigest,
        primaryRouteModelBytes: loadedV2.data.count,
        extraPolicyServers: extraPolicyInputs
      )
      for server in policy.servers {
        let secretBytes = server.secretRef == plan.secretRef ? endpoint.bytes : servers[server.secretRef]!.bytes
        guard let serverObj = try JSONSerialization.jsonObject(with: secretBytes) as? [String: Any] else {
          throw NativeAdapterError.invalidResponse
        }
        if enforceIOSProcessBan && TunnelPlan.containsProcessRules(in: serverObj) {
          throw TunnelPlanError.invalidBounds
        }
        var entry: [String: Any] = [
          "slot": server.slot,
          "server": serverObj,
          "preferredIp": server.preferredIP ?? "automatic",
        ]
        if let dnsHosts = server.dnsHosts, !dnsHosts.isEmpty { entry["dnsHosts"] = dnsHosts }
        policyServersPayload.append(entry)
      }
      let policyGroupsPayload: [[String: Any]] = policy.groups.map { group in
        var entry: [String: Any] = [
          "slot": group.slot,
          "strategy": group.strategy,
          "members": group.members,
        ]
        if group.strategy == "select", let selected = group.selected {
          entry["selected"] = selected
        }
        return entry
      }
      runtime["policyRouting"] = [
        "version": TunnelPolicyRouting.supportedVersion,
        "revision": policy.revision,
        "budgetClass": budget.budgetClass,
        "servers": policyServersPayload,
        "groups": policyGroupsPayload,
      ]
    } else {
      routes = try plan.runtimeRouteModel(containerURL: { routing }) ?? plain
    }

    // The servers the core may move to, in the user's configured order; one whose keychain entry is gone or
    // unreadable is passed over. Backups that share the plan's routing profile and IP preference use `sameRoutes`
    // (avoiding duplicating large route models in the request) while still compiling as rule sets when their own
    // provider DNS or rules differ, and competing for the 8-backup limit in the user's configured order.
    let backups: [String] = []
    var ruled: [String] = [], candidates: [[String: Any]] = []
    var ruleSetBudget: Int?
    if plan.outboundFormat == .xrayProfile, let failover = plan.failover {
      // Sizes are read before anything of a backup is: the request repeats a route model for each server under it.
      let modelBytes: (String) -> Int? = { revision in
        routing.flatMap { (try? TunnelPlan.routeModelURL(revision: revision, container: $0).resourceValues(forKeys: [.fileSizeKey]))?.fileSize }
      }
      let activeBudgetLimit = isPolicyV2 ? budget.maxInputBytes : TunnelFailover.maxBytes
      let ownModelBytes = plan.routingRevision.flatMap(modelBytes) ?? 0
      let remainingForBackups = isPolicyV2
        ? max(0, activeBudgetLimit - requiredInputBytes)
        : max(0, activeBudgetLimit - endpoint.bytes.count - ownModelBytes)
      ruleSetBudget = remainingForBackups
      if isPolicyV2 {
        var remaining = remainingForBackups
        let mine = [plan.routingDigest, plan.assetRevision, plan.runtimeSettings.profilePreferredIP ?? "automatic"]
        let members = failover.members
        for (index, ref) in failover.servers.enumerated() {
          guard let secret = servers[ref],
                let server = try? JSONSerialization.jsonObject(with: secret.bytes) as? [String: Any] else { continue }
          if enforceIOSProcessBan && TunnelPlan.containsProcessRules(in: server) {
            throw TunnelPlanError.invalidBounds
          }
          let secretCharge = chargedSecretRefs.contains(ref) ? 0 : secret.bytes.count
          let member = members.flatMap { $0.indices.contains(index) ? $0[index] : nil }
          let sharesPrimary = member == nil
            || ([member!.routingDigest, member!.assetRevision, member!.preferredIP ?? "automatic"] == mine
                && (member!.routingVersion == nil || member!.routingVersion == 2))
          if sharesPrimary {
            guard secretCharge <= remaining else { continue }
            remaining -= secretCharge
            chargedSecretRefs.insert(ref)
            var candidate: [String: Any] = ["server": server, "sameRoutes": true, "sameGeofiles": true]
            if let preference = plan.runtimeSettings.profilePreferredIP { candidate["preferredIp"] = preference }
            let candidateIndex = candidates.count
            if let primaryRouteModelV2Data { backupRouteModelsV2[candidateIndex] = primaryRouteModelV2Data }
            ruled.append(ref)
            candidates.append(candidate)
          } else if let member {
            var modelCharge = 0
            if let revision = member.routingRevision {
              guard let bytes = modelBytes(revision), bytes <= budget.maxEffectiveRouteModelBytes else { continue }
              modelCharge = bytes
            }
            guard secretCharge + modelCharge <= remaining else { continue }
            var candidate: [String: Any] = ["server": server, "sameGeofiles": member.sameGeofiles]
            var candidateV2Data: Data?
            if let revision = member.routingRevision, let digest = member.routingDigest {
              guard let routing,
                    let loaded = try? loadVerifiedRouteModel(
                      revision: revision,
                      digest: digest,
                      container: routing,
                      maxBytes: budget.maxEffectiveRouteModelBytes
                    ) else { continue }
              if member.routingVersion == 2 || (loaded.object["version"] as? NSNumber)?.intValue == 2 {
                candidate["routesV2"] = loaded.object
                candidateV2Data = loaded.data
              } else {
                candidate["routes"] = loaded.object
              }
            } else if plainRoutes {
              candidate["routes"] = plain
            }
            if let preference = member.preferredIP { candidate["preferredIp"] = preference }
            remaining -= (secretCharge + modelCharge)
            chargedSecretRefs.insert(ref)
            let candidateIndex = candidates.count
            if let candidateV2Data { backupRouteModelsV2[candidateIndex] = candidateV2Data }
            ruled.append(ref)
            candidates.append(candidate)
          }
        }
      } else {
        let asked = plan.backupRequests(own: endpoint.bytes.count, servers: servers.mapValues(\.bytes.count), model: modelBytes)
        let shared = Set(asked.shared)
        let ruledByRef = Dictionary(uniqueKeysWithValues: asked.ruled.map { ($0.ref, $0.member) })
        for ref in failover.servers {
          guard let secret = servers[ref], let server = try? JSONSerialization.jsonObject(with: secret.bytes) as? [String: Any] else { continue }
          if enforceIOSProcessBan && TunnelPlan.containsProcessRules(in: server) {
            throw TunnelPlanError.invalidBounds
          }
          if shared.contains(ref) {
            var candidate: [String: Any] = ["server": server, "sameRoutes": true, "sameGeofiles": true]
            if let preference = plan.runtimeSettings.profilePreferredIP { candidate["preferredIp"] = preference }
            ruled.append(ref)
            candidates.append(candidate)
          } else if let member = ruledByRef[ref] {
            var candidate: [String: Any] = ["server": server, "sameGeofiles": member.sameGeofiles]
            if let revision = member.routingRevision, let digest = member.routingDigest {
              guard let routing, let its = try? TunnelPlan.routeModel(revision: revision, digest: digest, container: routing) else { continue }
              candidate["routes"] = its
            } else if plainRoutes {
              candidate["routes"] = plain
            }
            if let preference = member.preferredIP { candidate["preferredIp"] = preference }
            ruled.append(ref)
            candidates.append(candidate)
          }
        }
      }
    }
    if !candidates.isEmpty {
      runtime["failoverCandidates"] = candidates
      if let ruleSetBudget {
        let configCap = isPolicyV2 ? budget.maxFinalConfigBytes : (8 << 20)
        let outboundCap = isPolicyV2 ? budget.maxFinalOutbounds : 1024
        runtime["failoverBudget"] = ["configBytes": configCap, "outbounds": outboundCap, "ruleSetBytes": ruleSetBudget]
      }
    }
    if plan.outboundFormat == .xrayProfile {
      guard let profile = try JSONSerialization.jsonObject(with: endpoint.bytes) as? [String: Any]
      else { throw NativeAdapterError.invalidResponse }
      if enforceIOSProcessBan && TunnelPlan.containsProcessRules(in: profile) {
        throw TunnelPlanError.invalidBounds
      }
      operation = "compileProfile"
      operationPayload = ["profile": profile, "socksPort": plan.socksPort,
        "packetBackend": plan.effectiveBackend.rawValue, "tunMtu": plan.mtu, "runtime": runtime]
      if isPolicyV2 {
        operationPayload["policyVersion"] = 1
        operationPayload["routesV2"] = primaryRouteModelV2Object
      } else if plan.routingRevision != nil || !plan.controlledRoutes.isEmpty || plan.fallbackAction != nil {
        operationPayload["routes"] = routes
      }
      if let preference = plan.runtimeSettings.profilePreferredIP { operationPayload["preferredIp"] = preference }
    } else if plan.outboundFormat == .xrayOutbound {
      guard let outbound = try JSONSerialization.jsonObject(with: endpoint.bytes) as? [String: Any]
      else { throw NativeAdapterError.invalidResponse }
      if enforceIOSProcessBan && TunnelPlan.containsProcessRules(in: outbound) {
        throw TunnelPlanError.invalidBounds
      }
      operation = "compileOutbound"
      operationPayload = [
        "outbound": outbound,
        "socksPort": plan.socksPort,
        "packetBackend": plan.effectiveBackend.rawValue,
        "tunMtu": plan.mtu,
        "runtime": runtime,
      ]
      if isPolicyV2 {
        operationPayload["policyVersion"] = 1
        operationPayload["routesV2"] = primaryRouteModelV2Object
      } else {
        operationPayload["routes"] = routes
      }
    } else {
      operation = "compileHy2Uri"
      operationPayload = [
        "uri": String(decoding: endpoint.bytes, as: UTF8.self),
        "authenticationRef": ["id": plan.secretRef],
        "obfuscationRef": ["id": "\(plan.secretRef).obfuscation"],
        "socksPort": plan.socksPort,
        "packetBackend": plan.effectiveBackend.rawValue,
        "tunMtu": plan.mtu,
        "runtime": runtime,
      ]
      if isPolicyV2 {
        operationPayload["policyVersion"] = 1
        operationPayload["routesV2"] = primaryRouteModelV2Object
      } else {
        operationPayload["routes"] = routes
      }
    }
    let response = try request(operation, payload: operationPayload)
    guard
      let compiledConfig = response["configUtf8"] as? String,
      !compiledConfig.isEmpty,
      let configObject = try JSONSerialization.jsonObject(with: Data(compiledConfig.utf8)) as? [String: Any]
    else { throw NativeAdapterError.invalidResponse }
    if enforceIOSProcessBan && TunnelPlan.containsProcessRules(in: configObject) {
      throw TunnelPlanError.invalidBounds
    }

    let policyManifestObj = response["policyManifest"] as? [String: Any]
    let policyManifestData = try policyManifestObj.map {
      try JSONSerialization.data(withJSONObject: $0, options: [.sortedKeys])
    }
    let failoverObj = response["failover"] as? [String: Any]
    let failoverData = try failoverObj.map { try JSONSerialization.data(withJSONObject: $0) }

    var endpointsPayload: [String: Any]
    if let policyManifestObj {
      endpointsPayload = ["configUtf8": compiledConfig, "policyManifest": policyManifestObj]
      if let failoverObj { endpointsPayload["failover"] = failoverObj }
    } else {
      endpointsPayload = ["config": configObject]
    }
    let manifest = try request("profileEndpoints", payload: endpointsPayload)
    let endpoints = try JSONDecoder().decode([NativeProfileEndpoint].self,
      from: JSONSerialization.data(withJSONObject: manifest["endpoints"] ?? []))
    let assetDirectory = try plan.assetDirectory(containerURL: { routing })
    if isPolicyV2 {
      let additionalPhysical = CompiledEndpoint.countAdditionalPolicyPhysicalEndpoints(endpoints: endpoints)
      try budget.validatePolicyTopology(
        primarySecretRef: plan.secretRef,
        policy: plan.policy!,
        additionalPhysicalEndpoints: additionalPhysical
      )
    }
    // Keep `config` unmutated here so `policyManifest.configDigest` remains valid for `prepareConfig`;
    // `env` (`xray.location.asset` / `xray.tun.fd`) is injected AFTER `prepareConfig` and re-digested.
    return CompiledEndpoint(
      config: compiledConfig,
      endpoints: endpoints,
      failover: failoverData,
      backups: backups,
      candidates: ruled,
      policyManifest: policyManifestData,
      assetDirectory: assetDirectory,
      primaryRouteModelV2: primaryRouteModelV2Data,
      backupRouteModelsV2: backupRouteModelsV2
    )
  }

  static func requestWithStatus(_ operation: String, payload: [String: Any]) throws -> (status: ElarniStatus, body: [String: Any]) {
    try autoreleasepool {
      let reply: DomainBridge.RawReply
      do {
        reply = try DomainBridge.request(
          operation,
          payload: payload,
          schemaVersion: TunnelPlan.schemaVersion,
          checkABI: false
        )
      } catch {
        throw NativeAdapterError.operationFailed
      }
      guard let result = reply.jsonObject()
      else { throw NativeAdapterError.operationFailed }
      return (reply.status, result)
    }
  }

  static func request(_ operation: String, payload: [String: Any]) throws -> [String: Any] {
    let (status, result) = try requestWithStatus(operation, payload: payload)
    guard status == ELARNI_STATUS_OK else {
      if result["code"] as? String == "policy_budget_exceeded" {
        throw TunnelPlanError.budgetExceeded(result["dimension"] as? String ?? "policyBudget")
      }
      throw NativeAdapterError.operationFailed
    }
    return result
  }

  private static func compilerRuntime(_ settings: TunnelRuntimeSettings) -> [String: Any] {
    var result: [String: Any] = [
      "fragmentationEnabled": settings.fragmentationEnabled,
      "fragmentPackets": settings.fragmentPackets ?? "tlshello",
      "fragmentLength": settings.fragmentLength ?? "100-200",
      "fragmentInterval": settings.fragmentInterval ?? "0-1",
      "muxEnabled": settings.muxEnabled,
      "tlsFingerprint": settings.tlsFingerprint ?? "server",
      "preferredIp": settings.preferredIP,
      "connectionIdleSeconds": settings.idleTimeoutSeconds,
      "sniffingEnabled": settings.sniffingEnabled,
      "httpInboundEnabled": settings.httpInboundEnabled,
      "allowLan": settings.allowLAN == true,
      "useDnsFromJson": settings.useDNSFromJSON != false,
      "profileDnsMode": settings.profileDNSMode ?? "inherit",
      "perAppMode": settings.perAppMode ?? "off",
      "perAppProcesses": settings.perAppProcesses ?? [],
    ]
    if let port = settings.httpPort { result["httpPort"] = port }
    if let custom = settings.customDNSFields { result["customDns"] = custom }
    return result
  }
}

enum SystemEndpointResolver {
  /// The addresses of one name. It records no evidence of the start: a tunnel starts without a name that
  /// has no address when only a stand-in server is reached by it, which the caller knows
  /// (NativeXrayCore.prepare).
  static func resolve(_ host: String, preferredIP: String) async throws -> [String] {
    let lookup = Lookup(host: host, preferredIP: preferredIP)
    let result = try await withTaskCancellationHandler {
      try Task.checkCancellation()
      return try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.main.async { lookup.start(continuation) }
      }
    } onCancel: {
      DispatchQueue.main.async { lookup.finish(.failure(CancellationError())) }
    }
    try Task.checkCancellation()
    return result
  }

  /// Classifies CFHost / DNSService errors into non-retryable explicit DNS denials
  /// (`NativeAdapterError.dnsDenied`) vs transient lookup failures (`NativeAdapterError.resolutionFailed`).
  static func classifyResolutionError(domain: CFIndex, code: Int32) -> NativeAdapterError {
    if domain == CFIndex(kCFStreamErrorDomainNetDB) {
      switch code {
      case Int32(HOST_NOT_FOUND), Int32(NO_DATA), Int32(EAI_NONAME), Int32(EAI_NODATA):
        return .dnsDenied
      default:
        return .resolutionFailed
      }
    }
    // Explicit DNSServiceErrorType denials from <dns_sd.h>; transient errors such as
    // kDNSServiceErr_Timeout and kDNSServiceErr_DefunctConnection stay retryable.
    switch code {
    case Int32(kDNSServiceErr_NoSuchName),
         Int32(kDNSServiceErr_NoSuchRecord),
         Int32(kDNSServiceErr_Refused),
         Int32(kDNSServiceErr_PolicyDenied):
      return .dnsDenied
    default:
      return .resolutionFailed
    }
  }

  /// Filters resolved numeric addresses by IP preference and treats unspecified sinkhole
  /// replies (`0.0.0.0`, `::`) as explicit non-retryable DNS denials when no valid address remains.
  static func classifyResolvedAddresses(
    _ rawAddresses: [(family: Int32, address: String)],
    preferredIP: String
  ) -> Result<[String], Error> {
    var addresses = Set<String>()
    var sawDeniedAddress = false
    for entry in rawAddresses {
      guard entry.family == AF_INET || entry.family == AF_INET6 else { continue }
      if entry.address == "0.0.0.0" || entry.address == "::" {
        sawDeniedAddress = true
        continue
      }
      guard preferredIP != "ipv4" || entry.family == AF_INET,
            preferredIP != "ipv6" || entry.family == AF_INET6 else { continue }
      addresses.insert(entry.address)
    }
    if !addresses.isEmpty {
      return .success(addresses.sorted())
    }
    return .failure(sawDeniedAddress ? NativeAdapterError.dnsDenied : NativeAdapterError.resolutionFailed)
  }

  // Endpoint route exclusions require addresses before the core can connect.
  // CFHost provides cancellable system resolution, including scoped/local DNS;
  // a timed-out getaddrinfo worker would still outlive provider cleanup.
  private final class Lookup: @unchecked Sendable {
    private let host: CFHost
    private let preferredIP: String
    // All mutable state and CFHost callbacks run on the main run loop.
    private var continuation: CheckedContinuation<[String], Error>?
    private var result: Result<[String], Error>?
    private var scheduled = false

    init(host: String, preferredIP: String) {
      self.host = CFHostCreateWithName(nil, host as CFString).takeRetainedValue()
      self.preferredIP = preferredIP
    }

    func start(_ continuation: CheckedContinuation<[String], Error>) {
      if let result { continuation.resume(with: result); return }
      self.continuation = continuation
      var context = CFHostClientContext(version: 0, info: Unmanaged.passUnretained(self).toOpaque(),
        retain: { info in
          guard let info else { return nil }
          _ = Unmanaged<Lookup>.fromOpaque(info).retain()
          return info
        }, release: { info in
          if let info { Unmanaged<Lookup>.fromOpaque(info).release() }
        }, copyDescription: nil)
      guard CFHostSetClient(host, { _, _, error, info in
        guard let info else { return }
        let lookup = Unmanaged<Lookup>.fromOpaque(info).takeUnretainedValue()
        if let error, error.pointee.error != 0 {
          lookup.finish(.failure(SystemEndpointResolver.classifyResolutionError(domain: error.pointee.domain, code: error.pointee.error)))
        } else {
          lookup.completed()
        }
      }, &context) else {
        finish(.failure(NativeAdapterError.resolutionFailed)); return
      }
      CFHostScheduleWithRunLoop(host, CFRunLoopGetMain(), CFRunLoopMode.commonModes.rawValue)
      scheduled = true
      var error = CFStreamError()
      guard CFHostStartInfoResolution(host, .addresses, &error) else {
        finish(.failure(SystemEndpointResolver.classifyResolutionError(domain: error.domain, code: error.error))); return
      }
      DispatchQueue.main.asyncAfter(deadline: .now() + 10) { [weak self] in
        self?.finish(.failure(NativeAdapterError.resolutionFailed))
      }
    }

    private func completed() {
      var resolved = DarwinBoolean(false)
      guard let values = CFHostGetAddressing(host, &resolved)?.takeUnretainedValue() as? [Data],
            resolved.boolValue else { finish(.failure(NativeAdapterError.resolutionFailed)); return }
      var rawAddresses: [(family: Int32, address: String)] = []
      for value in values {
        value.withUnsafeBytes { bytes in
          guard let address = bytes.baseAddress?.assumingMemoryBound(to: sockaddr.self),
                bytes.count >= MemoryLayout<sockaddr>.size else { return }
          let family = Int32(address.pointee.sa_family)
          guard family == AF_INET || family == AF_INET6 else { return }
          var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
          if getnameinfo(address, socklen_t(bytes.count), &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 {
            rawAddresses.append((family: family, address: String(cString: buffer)))
          }
        }
      }
      finish(SystemEndpointResolver.classifyResolvedAddresses(rawAddresses, preferredIP: preferredIP))
    }

    func finish(_ result: Result<[String], Error>) {
      guard self.result == nil else { return }
      self.result = result
      if scheduled {
        CFHostCancelInfoResolution(host, .addresses)
        CFHostUnscheduleFromRunLoop(host, CFRunLoopGetMain(), CFRunLoopMode.commonModes.rawValue)
        scheduled = false
      }
      CFHostSetClient(host, nil, nil)
      continuation?.resume(with: result)
      continuation = nil
    }
  }
}

final class NativeXrayCore: XrayCore, @unchecked Sendable {
  private static let listening: Void = { CGoSetCoreListener { ProviderMonitorWake.shared.signal() } }()
  private let lock = NSLock()
  private let moveOpened = MoveOpenedCoordinator {
    _ = try? NativeXrayCore.invokeObject(method: "moveOpenedConnections", payload: ["tunnel": TunnelSettingsFactory.tunnelPrefixes])
  }
  private var running = false
  // The compile's endpoints and host mappings, keyed by its inputs: small, and all a restart needs
  // to resolve again. The compiled configuration itself is not kept.
  private var manifest: (inputs: Data, endpoints: [NativeProfileEndpoint], mappings: [String: [String: Any]], standInHosts: Set<String>,
                         optionalPaths: Set<String>, preferences: [String: String], failed: Set<String>)?
  // The configuration the core runs. A restart with the same inputs and the same resolved addresses
  // gets it back without compiling while the old core still holds its memory.
  private var started: PreparedXray?
  /// Active-policy resource budget class (defaults to `.ios` on iOS, `.desktop` on macOS).
  var policyBudget: TunnelPolicyBudget = .current
  /// The addresses of a server's name. A check gives its own answers for names that must have none: the
  /// system's resolver may make one up, or take its whole limit to say so.
  var lookup: @Sendable (_ name: String, _ preferredIP: String) async throws -> [String] = {
    try await SystemEndpointResolver.resolve($0, preferredIP: $1)
  }
  /// Where the route models a plan names are kept (`TunnelPlan.routingContainer`).
  var routingContainer: @Sendable () -> URL? = { TunnelPlan.routingContainer }
  /// Whether System DNS cannot be used: the kill switch (includeAllNetworks) holds every lookup in the tunnel.
  /// The provider sets it.
  var systemDNSUnavailable: @Sendable () -> Bool = { false }
  /// Policy-control invoke hook (defaults to `CGoInvoke` with exact policy error classification).
  var invokePolicy: @Sendable (_ method: String, _ payloadJSON: Data) throws -> Data = { method, payloadJSON in
    guard let payload = try JSONSerialization.jsonObject(with: payloadJSON) as? [String: Any] else {
      throw ProviderPolicyError.code("policy_invalid")
    }
    let data = try NativeXrayCore.invokePolicyObject(method: method, payload: payload)
    return try JSONSerialization.data(withJSONObject: data, options: [.sortedKeys])
  }

  func prepare(
    plan: TunnelPlan,
    endpoint: inout SecretValue,
    servers: [String: SecretValue],
    inboundCredentials: InboundCredentials?,
    attempt: ProviderBoundaryAttempt
  ) async throws -> PreparedXray {
    let endpointValue = endpoint
    let container = routingContainer()
    let systemDNSUnavailable = systemDNSUnavailable()
    let budget = policyBudget
    func compile() async throws -> CompiledEndpoint {
      let compiled = try await ProviderLifecycleRuntime.runBlocking {
        var endpointCopy = endpointValue
        return try ElarniDomainCompiler.compile(
          plan: plan,
          endpoint: &endpointCopy,
          servers: servers,
          inboundCredentials: inboundCredentials,
          routing: container,
          systemDNSUnavailable: systemDNSUnavailable,
          budget: budget,
          attempt: attempt
        )
      }
      try Task.checkCancellation()
      return compiled
    }
    // Xray's own TUN takes a descriptor the compile resolves each time.
    let inputs = plan.effectiveBackend == .xrayTun ? nil :
      try Self.inputDigest(plan: plan, endpoint: endpoint, servers: servers, credentials: inboundCredentials,
                           systemDNSUnavailable: systemDNSUnavailable)
    var compiled: CompiledEndpoint?
    let manifest: (endpoints: [NativeProfileEndpoint], mappings: [String: [String: Any]], standInHosts: Set<String>,
                   optionalPaths: Set<String>, preferences: [String: String], failed: Set<String>)
    if let inputs, let saved = lock.withLock({ self.manifest?.inputs == inputs ? self.manifest : nil }) {
      manifest = (saved.endpoints, saved.mappings, saved.standInHosts, saved.optionalPaths, saved.preferences, saved.failed)
    } else {
      let fresh = try await compile()
      compiled = fresh
      let endpoints = fresh.endpoints.filter(\.physical)
      let assetDirectory = try plan.assetDirectory(containerURL: { container })
      let found = try fresh.lookups(plan: plan) { section, hosts in
        try Self.invokeObject(method: "profileHostMappings", payload: [
          "configJSON": section,
          "hosts": hosts,
          "assetDirectory": assetDirectory ?? "",
        ])
      }
      let optionalPaths = fresh.optionalAddressPaths
      manifest = (endpoints, found.mappings, fresh.standInHosts, optionalPaths, found.preferences, found.failed)
      if let inputs {
        lock.withLock {
          self.manifest = (inputs, manifest.endpoints, manifest.mappings, manifest.standInHosts,
                           manifest.optionalPaths, manifest.preferences, manifest.failed)
        }
      } else {
        lock.withLock { self.manifest = nil }
      }
    }
    var addresses = Set<String>()
    var resolved: [String: String] = [:]
    var unavailable: [String] = []
    var excludedPaths = manifest.failed
    var candidatesByPath: [String: Set<String>] = [:]
    var nonRetryableUnavailable = Set<String>()
    let endpoints = manifest.endpoints
    var pinHosts: Set<String> = []
    // The hosts resolve at the same time. One after another, each with its 10 s limit, a profile with several
    // servers on a network whose DNS does not answer outlasted the 15 s a switch has.
    try Task.checkCancellation()
    /// The IP preference an endpoint is reached by: its own policy/backup server's preference, or the plan's.
    func preference(_ endpoint: NativeProfileEndpoint) -> String { manifest.preferences[endpoint.addressPath] ?? plan.effectivePreferredIP }
    /// A name asked under an IP preference: a lookup's answer is that preference's.
    func asked(_ name: String, _ preferredIP: String) -> String { preferredIP + " " + name }
    var lookups: [(host: String, name: String, preferredIP: String, required: Bool)] = []
    var queuedIndex: [String: Int] = [:]
    for endpoint in endpoints where !manifest.failed.contains(endpoint.addressPath) {
      let mapping = manifest.mappings[endpoint.addressPath]
      guard mapping?["blocked"] as? Bool != true, mapping?["addresses"] as? [String] == nil else { continue }
      let name = mapping?["alias"] as? String ?? endpoint.host
      let pref = preference(endpoint)
      let key = asked(name, pref)
      let required = !manifest.optionalPaths.contains(endpoint.addressPath) && !manifest.standInHosts.contains(endpoint.host)
      if let existing = queuedIndex[key] {
        if required { lookups[existing].required = true }
      } else {
        queuedIndex[key] = lookups.count
        lookups.append((endpoint.host, name, pref, required))
      }
    }
    // The lookups have one verdict in the start's evidence, whose first failure is the one reported: a
    // stand-in or optional policy server without an address is closed without failing default startup.
    if !lookups.isEmpty { ProviderBoundaryEvidence.begin(.endpointResolver, attempt: attempt) }
    func unanswered() { ProviderBoundaryEvidence.failure(.endpointResolver, code: .endpointResolutionFailed, attempt: attempt) }
    let found: [String: [String]]
    let deniedKeys: Set<String>
    let resolve = lookup
    do {
      (found, deniedKeys) = try await withThrowingTaskGroup(of: (asked: String, candidates: [String]?, denied: Bool).self) { group -> ([String: [String]], Set<String>) in
        for lookup in lookups {
          let key = asked(lookup.name, lookup.preferredIP), name = lookup.name, preferredIP = lookup.preferredIP
          group.addTask {
            do {
              let candidates = try await resolve(name, preferredIP)
              return (key, candidates, false)
            } catch NativeAdapterError.dnsDenied {
              return (key, nil, true)
            } catch NativeAdapterError.resolutionFailed {
              return (key, nil, false)
            }
          }
        }
        var found: [String: [String]] = [:]
        var denied = Set<String>()
        for try await result in group {
          if let candidates = result.candidates { found[result.asked] = candidates }
          else if result.denied { denied.insert(result.asked) }
        }
        return (found, denied)
      }
    } catch {
      unanswered()
      throw error
    }
    if lookups.contains(where: { found[asked($0.name, $0.preferredIP)] == nil && $0.required }) {
      unanswered()
    } else if !lookups.isEmpty {
      ProviderBoundaryEvidence.success(.endpointResolver, attempt: attempt)
    }
    for endpoint in endpoints {
      if manifest.failed.contains(endpoint.addressPath) {
        unavailable.append(endpoint.addressPath)
        nonRetryableUnavailable.insert(endpoint.addressPath)
        continue
      }
      let mapping = manifest.mappings[endpoint.addressPath]
      if mapping?["blocked"] as? Bool == true {
        // Explicit DNS denial from static/policy hosts stays closed and NEVER enters transient F3 retry.
        unavailable.append(endpoint.addressPath)
        excludedPaths.insert(endpoint.addressPath)
        nonRetryableUnavailable.insert(endpoint.addressPath)
        continue
      }
      let pref = preference(endpoint)
      if let staticAddresses = mapping?["addresses"] as? [String] {
        pinHosts.insert(endpoint.host)
        let candidates = TunnelSettingsFactory.endpointAddresses(staticAddresses, strategy: endpoint.domainStrategy, preferredIP: pref)
        guard let first = candidates.first else {
          // Deterministic static host vs IP-family mismatch will not change on network retry.
          unavailable.append(endpoint.addressPath)
          excludedPaths.insert(endpoint.addressPath)
          nonRetryableUnavailable.insert(endpoint.addressPath)
          continue
        }
        candidatesByPath[endpoint.addressPath] = Set(candidates)
        resolved[endpoint.addressPath] = first
        addresses.formUnion(candidates)
        continue
      }
      let key = asked(mapping?["alias"] as? String ?? endpoint.host, pref)
      if deniedKeys.contains(key) {
        // Explicit DNS denial stays unavailable without scheduling transient F3 retry.
        unavailable.append(endpoint.addressPath)
        nonRetryableUnavailable.insert(endpoint.addressPath)
        continue
      }
      var known: [String] = []
      if let answer = found[key] {
        known = answer
        if mapping != nil { pinHosts.insert(endpoint.host) }
      }
      let candidates = TunnelSettingsFactory.endpointAddresses(known, strategy: endpoint.domainStrategy, preferredIP: pref)
      guard let first = candidates.first else {
        unavailable.append(endpoint.addressPath)
        let host = mapping?["alias"] as? String ?? endpoint.host
        var address = in6_addr()
        if mapping?["blocked"] as? Bool == true || mapping?["addresses"] != nil ||
           inet_pton(AF_INET, host, &address) == 1 || inet_pton(AF_INET6, host, &address) == 1 {
          excludedPaths.insert(endpoint.addressPath)
        }
        continue
      }
      candidatesByPath[endpoint.addressPath] = Set(candidates)
      resolved[endpoint.addressPath] = first
      addresses.formUnion(candidates)
    }
    try Task.checkCancellation()
    let pin = plan.runtimeSettings.resolveServer == true
    let source = try inputs.map { inputs -> Data in
      var digest = SHA256()
      digest.update(data: inputs)
      digest.update(data: try JSONSerialization.data(withJSONObject: [
        "resolved": resolved,
        "unavailable": unavailable.sorted(),
        "nonRetryable": nonRetryableUnavailable.sorted(),
        "pin": pin,
        "pinHosts": pinHosts.sorted(),
      ], options: [.sortedKeys]))
      // Route exclusions depend on every answer for each member, even when the first IP stays the same.
      if plan.failover?.reserve?.isEmpty == false {
        digest.update(data: try JSONSerialization.data(withJSONObject: candidatesByPath.mapValues { $0.sorted() },
                                                       options: [.sortedKeys]))
      }
      return Data(digest.finalize())
    }
    if let source, let current = lock.withLock({ started }), current.source == source {
      return PreparedXray(
        config: current.config,
        addresses: addresses.sorted(),
        memoryLimitBytes: plan.runtimeSettings.memoryLimitBytes,
        source: source,
        failover: current.failover,
        perAppTargetUnresolved: current.perAppTargetUnresolved,
        addressesByTag: current.addressesByTag,
        standbyTags: current.standbyTags,
        policyManifest: current.policyManifest,
        preparationDigest: current.preparationDigest,
        readiness: current.readiness,
        pathOutcomes: current.pathOutcomes,
        retryableOptionalPaths: current.retryableOptionalPaths
      )
    }
    // The same inputs resolved to other addresses: compile again, as a first start does.
    let base: CompiledEndpoint
    if let compiled { base = compiled } else { base = try await compile() }
    let prepared = try base.prepared(
      plan: plan,
      resolved: resolved,
      unavailable: unavailable,
      pin: pin,
      pinHosts: pinHosts.sorted(),
      excluded: excludedPaths,
      candidatesByPath: candidatesByPath,
      budget: budget,
      nonRetryableUnavailable: nonRetryableUnavailable
    )
    return PreparedXray(
      config: prepared.config,
      addresses: addresses.sorted(),
      memoryLimitBytes: plan.runtimeSettings.memoryLimitBytes,
      source: source,
      failover: prepared.failover,
      perAppTargetUnresolved: prepared.perAppTargetUnresolved,
      addressesByTag: prepared.addressesByTag,
      standbyTags: prepared.standbyTags,
      policyManifest: prepared.policyManifest,
      preparationDigest: prepared.preparationDigest,
      readiness: prepared.readiness,
      pathOutcomes: prepared.pathOutcomes,
      retryableOptionalPaths: prepared.retryableOptionalPaths
    )
  }

  /// Everything the compile reads besides files the plan names by digest or revision.
  private static func inputDigest(plan: TunnelPlan, endpoint: SecretValue, servers: [String: SecretValue],
                                  credentials: InboundCredentials?, systemDNSUnavailable: Bool) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    var digest = SHA256()
    func add(_ data: Data) {
      withUnsafeBytes(of: UInt64(data.count).littleEndian) { digest.update(bufferPointer: $0) }
      digest.update(data: data)
    }
    add(try encoder.encode(plan))
    add(endpoint.bytes)
    for (ref, server) in servers.sorted(by: { $0.key < $1.key }) { add(Data(ref.utf8)); add(server.bytes) }
    add(credentials?.username ?? Data())
    add(credentials?.password ?? Data())
    add(Data([systemDNSUnavailable ? 1 : 0]))
    return Data(digest.finalize())
  }

  func start(_ prepared: PreparedXray, attempt: ProviderBoundaryAttempt) async throws {
    _ = Self.listening
    ProviderBoundaryEvidence.begin(.libXrayRun, attempt: attempt)
    let response: Bool
    do {
      response = try await ProviderLifecycleRuntime.runBlocking {
        _ = try self.invoke(
          method: "setMemoryLimit",
          payload: ["bytes": prepared.memoryLimitBytes]
        )
        // With the servers it may move to by itself and optional policy manifest; a core that cannot take failover runs without.
        var request: [String: Any] = ["configJSON": prepared.config]
        if let failover = prepared.failover { request["failover"] = failover.spec }
        if let manifestData = prepared.policyManifest,
           let manifestObj = try JSONSerialization.jsonObject(with: manifestData) as? [String: Any] {
          request["policyManifest"] = manifestObj
          if let groups = manifestObj["groups"] as? [[String: Any]] {
            let probeTargets = (prepared.failover?.targets ?? ProviderLiveness.targets).map { ["url": $0] }
            let transfers = (prepared.failover?.transfers ?? ProviderTransferCheck.targets).map { ["url": $0] }
            var probeSpec: [String: Any] = ["targets": probeTargets]
            if !transfers.isEmpty { probeSpec["transfers"] = transfers }
            if groups.contains(where: { $0["strategy"] as? String == "fallback" }) {
              request["policyFallback"] = probeSpec
            }
            if groups.contains(where: { $0["strategy"] as? String == "url-test" }) {
              request["policyLatency"] = probeSpec
            }
          }
        }
        return try self.invoke(method: "runXrayFromJson", payload: request)
      }
    } catch NativeAdapterError.xrayFailure(let reason, let path) {
      ProviderBoundaryEvidence.failure(
        .libXrayRun,
        code: .libXrayRunFailed,
        reason: reason,
        path: path,
        attempt: attempt
      )
      throw NativeAdapterError.xrayFailure(reason, path)
    } catch {
      ProviderBoundaryEvidence.failure(
        .libXrayRun,
        code: .libXrayRunFailed,
        attempt: attempt
      )
      throw error
    }
    guard response else {
      ProviderBoundaryEvidence.failure(
        .libXrayRun,
        code: .libXrayRunRejected,
        attempt: attempt
      )
      throw NativeAdapterError.operationFailed
    }
    ProviderBoundaryEvidence.success(.libXrayRun, attempt: attempt)
    lock.withLock { running = true }
    moveOpened.activate()

    ProviderBoundaryEvidence.begin(.libXrayState, attempt: attempt)
    let stateConfirmed: Bool
    do {
      stateConfirmed = try await ProviderLifecycleRuntime.runBlocking {
        try self.invoke(method: "getXrayState", payload: [:])
      }
    } catch {
      ProviderBoundaryEvidence.failure(
        .libXrayState,
        code: .libXrayStateFailed,
        attempt: attempt
      )
      try? await stop()
      throw error
    }
    guard stateConfirmed else {
      ProviderBoundaryEvidence.failure(
        .libXrayState,
        code: .libXrayNotRunning,
        attempt: attempt
      )
      try? await stop()
      throw NativeAdapterError.notRunning
    }
    ProviderBoundaryEvidence.success(.libXrayState, attempt: attempt)
    lock.withLock { started = prepared }
  }

  func stop() async throws {
    // Fence and drain any queued or in-flight moveOpenedConnections pass (bounded) before stopping the core,
    // and only clear running/started after stopXray succeeds so a failed stop preserves observable running state.
    let wasRunning = lock.withLock { running }
    try await moveOpened.stopQuiescing(wasRunning: wasRunning) {
      _ = try await ProviderLifecycleRuntime.runBlocking {
        try self.invoke(method: "stopXray", payload: [:])
      }
    }
    lock.withLock {
      running = false
      started = nil
    }
  }

  func clearPreparedCache() {
    lock.withLock {
      manifest = nil
    }
  }

  func runningState() async -> CoreRunningState {
    guard lock.withLock({ running }) else { return .stopped }
    do {
      let data = try await ProviderLifecycleRuntime.runBlocking {
        try Self.invokeObject(method: "getXrayState", payload: [:])
      }
      guard let active = data["running"] as? Bool else { return .unknown }
      return active ? .running : .stopped
    } catch {
      return .unknown
    }
  }

  func metrics() async -> [String: UInt64] {
    (try? await ProviderLifecycleRuntime.runBlocking {
      let values = try Self.invokeObject(method: "getRuntimeMetrics", payload: [:])
      return values.reduce(into: [String: UInt64]()) { result, item in
        if let value = item.value as? NSNumber, value.int64Value >= 0 {
          result[item.key] = value.uint64Value
        }
      }
    }) ?? [:]
  }

  func passesTraffic(url: String, timeout: Int) async -> Bool {
    (try? await ProviderLifecycleRuntime.runBlocking {
      try Self.invokeObject(method: "ping", payload: ["runningCore": true, "url": url, "method": "GET",
        "timeout": timeout, "expectedStatus": 204, "expectedBody": ""])
    }) != nil
  }

  func transfer(url: String, timeout: Int, idleMs: Int?) async -> String {
    // A check that could not run says nothing about a freeze.
    guard let verdict = try? await ProviderLifecycleRuntime.runBlocking({ () -> String? in
      var payload: [String: Any] = ["runningCore": true, "url": url, "method": "GET", "timeout": timeout, "transfer": true]
      if let idleMs { payload["transferIdleMs"] = idleMs }
      return try Self.invokeObject(method: "ping", payload: payload)["verdict"] as? String
    }), [ProviderTransferCheck.ok, ProviderTransferCheck.stalled].contains(verdict) else {
      return ProviderTransferCheck.inconclusive
    }
    return verdict
  }

  func failover() async -> ProviderFailoverStatus? {
    guard let asked = lock.withLock({ running ? started?.failover : nil }) else { return nil }
    return try? await ProviderLifecycleRuntime.runBlocking { () -> ProviderFailoverStatus? in
      let read = try Self.invokeObject(method: "readFailover", payload: [:])
      guard read["running"] as? Bool == true, let status = read["status"] as? [String: Any] else { return nil }
      return asked.status(status)
    }
  }

  func restoreFailover(_ outbounds: [Data], token: String) async throws {
    guard lock.withLock({ running }) else { throw NativeAdapterError.notRunning }
    let objects = try outbounds.map { try JSONSerialization.jsonObject(with: $0) }
    _ = try await ProviderLifecycleRuntime.runBlocking {
      try Self.invokeObject(method: "restoreFailover", payload: ["outbounds": objects, "restoreToken": token])
    }
  }

  func socketPathChanged() async -> Bool {
    guard lock.withLock({ running }) else { return false }
    return (try? await ProviderLifecycleRuntime.runBlocking {
      try Self.invokeObject(method: "socketPathChanged", payload: [:])
    }) != nil
  }

  func moveOpenedConnections(shouldRun: @escaping @Sendable () -> Bool) async {
    guard lock.withLock({ running }) else { return }
    await moveOpened.run(shouldRun: shouldRun)
  }

  func policyCapabilities() async throws -> ProviderPolicyCapabilities {
    let raw = try await ProviderLifecycleRuntime.runBlocking {
      try self.invokePolicy("policyCapabilities", Data("{}".utf8))
    }
    guard let object = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
      throw ProviderPolicyError.code("policy_invalid")
    }
    return try ProviderPolicyCapabilities.parseStrict(object)
  }

  func readPolicyGroups() async throws -> ProviderPolicySnapshot {
    guard lock.withLock({ running }) else {
      throw ProviderPolicyError.code("policy_session_changed")
    }
    let raw = try await ProviderLifecycleRuntime.runBlocking {
      try self.invokePolicy("readPolicyGroups", Data("{}".utf8))
    }
    guard let object = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
      throw ProviderPolicyError.code("policy_invalid")
    }
    return try ProviderPolicySnapshot.parseStrict(object)
  }

  func selectPolicyMember(
    session: String,
    revision: UInt64,
    expectedGroupGeneration: UInt64,
    requestID: String,
    groupSlot: Int,
    memberSlot: Int
  ) async throws -> ProviderPolicySnapshot {
    guard lock.withLock({ running }) else {
      throw ProviderPolicyError.code("policy_session_changed")
    }
    let payload: [String: Any] = [
      "session": session,
      "revision": revision,
      "expectedGroupGeneration": expectedGroupGeneration,
      "requestId": requestID,
      "group": groupSlot,
      "member": memberSlot,
    ]
    let payloadData = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
    let raw = try await ProviderLifecycleRuntime.runBlocking {
      try self.invokePolicy("selectPolicyMember", payloadData)
    }
    guard let object = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
      throw ProviderPolicyError.code("policy_invalid")
    }
    return try ProviderPolicySnapshot.parseStrict(object)
  }

  func checkPolicyGroup(
    session: String,
    revision: UInt64,
    expectedGroupGeneration: UInt64,
    groupSlot: Int
  ) async throws -> ProviderPolicySnapshot {
    guard lock.withLock({ running }) else {
      throw ProviderPolicyError.code("policy_session_changed")
    }
    // Unconditionally verify against a fresh native `readPolicyGroups()` snapshot before checking.
    let fresh = try await readPolicyGroups()
    guard fresh.session == session else {
      throw ProviderPolicyError.code("policy_session_changed")
    }
    guard fresh.revision == revision else {
      throw ProviderPolicyError.code("policy_revision_conflict")
    }
    guard let group = fresh.groups.first(where: { $0.slot == groupSlot }) else {
      throw ProviderPolicyError.code("policy_invalid")
    }
    guard group.strategy == "fallback" || group.strategy == "url-test" else {
      throw ProviderPolicyError.code("policy_strategy_unsupported")
    }
    guard group.generation == expectedGroupGeneration else {
      throw ProviderPolicyError.code("policy_revision_conflict")
    }
    let payloadData = try JSONSerialization.data(withJSONObject: [
      "session": session,
      "revision": revision,
      "group": groupSlot,
    ], options: [.sortedKeys])
    let raw = try await ProviderLifecycleRuntime.runBlocking {
      try self.invokePolicy("checkPolicyGroup", payloadData)
    }
    guard let object = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
      throw ProviderPolicyError.code("policy_invalid")
    }
    return try ProviderPolicySnapshot.parseStrict(object)
  }

  func reloadRoutingWithPolicy(
    configJSON: String,
    policyManifest: Data,
    session: String,
    expectedRevision: UInt64
  ) async throws -> ProviderPolicySnapshot {
    guard lock.withLock({ running }) else {
      throw ProviderPolicyError.code("policy_session_changed")
    }
    guard let manifestObj = try? JSONSerialization.jsonObject(with: policyManifest) as? [String: Any] else {
      throw ProviderPolicyError.code("policy_invalid")
    }
    let payloadData = try JSONSerialization.data(withJSONObject: [
      "configJSON": configJSON,
      "policyManifest": manifestObj,
      "session": session,
      "expectedRevision": expectedRevision,
    ], options: [.sortedKeys])
    let raw = try await ProviderLifecycleRuntime.runBlocking {
      try self.invokePolicy("reloadRoutingWithPolicy", payloadData)
    }
    guard let object = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
      throw ProviderPolicyError.code("policy_invalid")
    }
    let snapshot = try ProviderPolicySnapshot.parseStrict(object)
    lock.withLock {
      if let current = started {
        started = PreparedXray(
          config: configJSON,
          addresses: current.addresses,
          memoryLimitBytes: current.memoryLimitBytes,
          source: nil,
          failover: current.failover,
          perAppTargetUnresolved: current.perAppTargetUnresolved,
          policyManifest: policyManifest,
          preparationDigest: current.preparationDigest,
          readiness: current.readiness,
          pathOutcomes: current.pathOutcomes,
          retryableOptionalPaths: current.retryableOptionalPaths
        )
      }
    }
    return snapshot
  }

  func readConnections(epoch: Int64, after: UInt64) async throws -> Data {
    let payloadData = try JSONSerialization.data(withJSONObject: [
      "epoch": epoch,
      "after": after,
    ], options: [.sortedKeys])
    return try await ProviderLifecycleRuntime.runBlocking {
      try self.invokePolicy("readConnections", payloadData)
    }
  }

  static func classifyPolicyError(_ nativeError: String) -> String {
    let lowered = nativeError.lowercased()
    let known = [
      "policy_session_changed",
      "policy_revision_conflict",
      "policy_strategy_unsupported",
      "policy_member_unavailable",
      "policy_manifest_required",
      "policy_manifest_oversized",
      "policy_manifest_unsupported_version",
      "policy_install_failed",
      "policy_runtime_unsupported",
      "restart_needed",
      "policy_invalid",
    ]
    for code in known where lowered.contains(code) { return code }
    if lowered.contains("unknown method") || lowered.contains("unsupported") {
      return "policy_runtime_unsupported"
    }
    if lowered.contains("not running") {
      return "policy_session_changed"
    }
    return "policy_invalid"
  }

  static func invokePolicyObject(method: String, payload: [String: Any]) throws -> [String: Any] {
    let request = try JSONSerialization.data(withJSONObject: [
      "apiVersion": 1,
      "method": method,
      "payload": payload,
    ])
    guard let requestText = String(data: request, encoding: .utf8),
          let requestPointer = strdup(requestText) else {
      throw ProviderPolicyError.code("policy_invalid")
    }
    defer { free(requestPointer) }
    guard let responsePointer = CGoInvoke(requestPointer) else {
      throw ProviderPolicyError.code("policy_invalid")
    }
    defer { CGoFree(responsePointer) }
    let responseData = Data(bytes: responsePointer, count: strlen(responsePointer))
    guard let response = try JSONSerialization.jsonObject(with: responseData) as? [String: Any] else {
      throw ProviderPolicyError.code("policy_invalid")
    }
    guard response["success"] as? Bool == true else {
      let nativeError = response["error"] as? String ?? ""
      throw ProviderPolicyError.code(classifyPolicyError(nativeError))
    }
    return response["data"] as? [String: Any] ?? [:]
  }

  #if DEBUG
  func injectExit() {
    _ = try? invoke(method: "stopXray", payload: [:])
    // A stop by the host is not told by the core; this fault stands for a core that failed by itself, which is.
    ProviderMonitorWake.shared.signal()
  }
  #endif

  private func invoke(method: String, payload: [String: Any]) throws -> Bool {
    let data = try Self.invokeObject(method: method, payload: payload)
    if method == "getXrayState" {
      return data["running"] as? Bool == true
    }
    return true
  }

  static func invokeObject(method: String, payload: [String: Any]) throws -> [String: Any] {
    let request = try JSONSerialization.data(withJSONObject: [
      "apiVersion": 1,
      "method": method,
      "payload": payload,
    ])
    guard let requestText = String(data: request, encoding: .utf8),
          let requestPointer = strdup(requestText) else {
      throw NativeAdapterError.xrayFailure(.xrayBridgeFailed, .root)
    }
    defer { free(requestPointer) }
    guard let responsePointer = CGoInvoke(requestPointer) else {
      throw NativeAdapterError.xrayFailure(.xrayBridgeFailed, .root)
    }
    defer { CGoFree(responsePointer) }
    let responseData = Data(bytes: responsePointer, count: strlen(responsePointer))
    guard let response = try JSONSerialization.jsonObject(with: responseData) as? [String: Any]
    else { throw NativeAdapterError.xrayFailure(.xrayBridgeFailed, .root) }
    guard response["success"] as? Bool == true else {
      let nativeError = (response["error"] as? String)?.lowercased() ?? ""
      let diagnostic = ProviderBoundaryReason.xrayDiagnostic(nativeError)
      throw NativeAdapterError.xrayFailure(diagnostic.0, diagnostic.1)
    }
    return response["data"] as? [String: Any] ?? [:]
  }

}

/// The core log, redacted where libXray records it. The app writes the level to the shared
/// container; the lines the extension kept when it last stopped stay readable there.
enum CoreLog {
  static var directory: URL? {
#if os(iOS)
    IOSPlatform.containerURL?.appendingPathComponent("Logs", isDirectory: true)
#else
    FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.com.elarni.mac")?
      .appendingPathComponent("Logs", isDirectory: true)
#endif
  }

  static func applyLevel(from directory: URL? = CoreLog.directory) {
    guard let url = directory?.appendingPathComponent("level"),
          let level = try? String(contentsOf: url, encoding: .utf8) else { return }
    _ = try? NativeXrayCore.invokeObject(method: "setLogLevel",
                                         payload: ["level": level.trimmingCharacters(in: .whitespacesAndNewlines)])
  }

  static func read(after: Int64) throws -> [String: Any] {
    try NativeXrayCore.invokeObject(method: "readLogs", payload: ["after": after])
  }

  static func persist(to directory: URL? = CoreLog.directory) {
    guard let directory, let lines = try? read(after: 0),
          let data = try? JSONSerialization.data(withJSONObject: lines) else { return }
    try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    var target = directory
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try? target.setResourceValues(values)
    try? data.write(to: directory.appendingPathComponent("last.json"), options: .atomic)
  }
}

final class NativePacketBridge: PacketBridge, @unchecked Sendable {
  private let lock = NSLock()
  // Held while a thread waits in the bridge, so stop frees it only after that thread returns.
  private let waitLock = NSLock()
  // Held across a native submit, which waits up to 10 ms for room in a full input queue, for the
  // same reason. Holding `lock` there instead would stall receive, and so packet delivery, behind it.
  private let submitLock = NSLock()
  private var bridge: OpaquePointer?
  private var receiveBuffer = [UInt8](repeating: 0, count: 65_535)

  func start(
    socksPort: UInt16,
    mtu: UInt16,
    tcpMaxConnections: Int,
    udpMaxConnections: Int,
    inboundCredentials: InboundCredentials?,
    attempt: ProviderBoundaryAttempt
  ) async throws {
    try await ProviderLifecycleRuntime.runBlocking {
      try self.startBlocking(
        socksPort: socksPort,
        mtu: mtu,
        tcpMaxConnections: tcpMaxConnections,
        udpMaxConnections: udpMaxConnections,
        inboundCredentials: inboundCredentials,
        attempt: attempt
      )
    }
  }

  private func startBlocking(
    socksPort: UInt16,
    mtu: UInt16,
    tcpMaxConnections: Int,
    udpMaxConnections: Int,
    inboundCredentials: InboundCredentials?,
    attempt: ProviderBoundaryAttempt
  ) throws {
    ProviderBoundaryEvidence.begin(.packetBridge, attempt: attempt)
    guard elarni_packet_abi_version() == ELARNI_PACKET_ABI_VERSION else {
      ProviderBoundaryEvidence.failure(
        .packetBridge,
        code: .packetBridgeAbiMismatch,
        attempt: attempt
      )
      throw NativeAdapterError.abiMismatch
    }
    let created: OpaquePointer?
    if let credentials = inboundCredentials {
      created = credentials.username.withUnsafeBytes { username in
        credentials.password.withUnsafeBytes { password in
          elarni_packet_bridge_new_authenticated(
            socksPort, mtu, tcpMaxConnections, udpMaxConnections, 256, 65_535,
            username.bindMemory(to: UInt8.self).baseAddress, username.count,
            password.bindMemory(to: UInt8.self).baseAddress, password.count
          )
        }
      }
    } else {
      created = elarni_packet_bridge_new(
        socksPort, mtu, tcpMaxConnections, udpMaxConnections, 256, 65_535
      )
    }
    guard let created else {
      ProviderBoundaryEvidence.failure(
        .packetBridge,
        code: .packetBridgeCreateFailed,
        attempt: attempt
      )
      throw NativeAdapterError.operationFailed
    }
    let deadline = ProcessInfo.processInfo.systemUptime + 2
    var state = elarni_packet_bridge_state(created)
    while state.rawValue == 0, ProcessInfo.processInfo.systemUptime < deadline {
      Thread.sleep(forTimeInterval: 0.005)
      state = elarni_packet_bridge_state(created)
    }
    guard state.rawValue == 1 else {
      elarni_packet_bridge_free(created)
      ProviderBoundaryEvidence.failure(
        .packetBridge,
        code: .packetBridgeCreateFailed,
        attempt: attempt
      )
      throw NativeAdapterError.operationFailed
    }
    let accepted = lock.withLock { () -> Bool in
      guard bridge == nil else { return false }
      bridge = created
      return true
    }
    if !accepted {
      elarni_packet_bridge_free(created)
      ProviderBoundaryEvidence.failure(
        .packetBridge,
        code: .packetBridgeAlreadyRunning,
        attempt: attempt
      )
      throw NativeAdapterError.operationFailed
    }
    ProviderBoundaryEvidence.success(.packetBridge, attempt: attempt)
  }

  func submit(_ packet: Data) throws {
    try submitLock.withLock {
      guard let active = lock.withLock({ bridge }) else { throw NativeAdapterError.notRunning }
      guard !packet.isEmpty else { return }
      let status = packet.withUnsafeBytes { bytes in
        elarni_packet_bridge_submit(
          active,
          bytes.bindMemory(to: UInt8.self).baseAddress,
          packet.count
        )
      }
      // A full queue or a malformed packet (counted by the bridge) drops this
      // packet like a congested or noisy link; the tunnel stays up.
      guard status == ELARNI_PACKET_STATUS_OK || status == ELARNI_PACKET_STATUS_QUEUE_OVERFLOW ||
              status == ELARNI_PACKET_STATUS_MALFORMED_PACKET else {
        throw NativeAdapterError.operationFailed
      }
    }
  }

  func receive() -> Data? {
    lock.withLock {
      guard let active = bridge else { return nil }
      let capacity = receiveBuffer.count
      var written = 0
      return receiveBuffer.withUnsafeMutableBytes { bytes in
        let status = elarni_packet_bridge_receive(
          active,
          bytes.bindMemory(to: UInt8.self).baseAddress,
          capacity,
          &written
        )
        guard status.rawValue == 0 else { return nil }
        return Data(bytes: bytes.baseAddress!, count: written)
      }
    }
  }

  func awaitOutput(timeout: Duration) -> Bool? {
    waitLock.withLock {
      guard let active = lock.withLock({ bridge }) else { return nil }
      let (seconds, attoseconds) = timeout.components
      let status = elarni_packet_bridge_wait(active, UInt32(clamping: seconds * 1000 + attoseconds / 1_000_000_000_000_000))
      return status == ELARNI_PACKET_STATUS_OK ? true : status == ELARNI_PACKET_STATUS_EMPTY ? false : nil
    }
  }

  func stop(deadline _: Duration) async throws {
    try await ProviderLifecycleRuntime.runBlocking {
      try self.stopBlocking()
    }
  }

  private func stopBlocking() throws {
    let stopped = try lock.withLock { () -> OpaquePointer? in
      guard let active = bridge else { return nil }
      // Native stop owns the deadline and reports StopTimeout itself. It also wakes a waiting pump.
      let status = elarni_packet_bridge_stop(active)
      guard status.rawValue == 0 else { throw NativeAdapterError.stopTimeout }
      bridge = nil
      return active
    }
    if let stopped { waitLock.withLock { submitLock.withLock { elarni_packet_bridge_free(stopped) } } }
  }

  var counters: [String: UInt64] {
    lock.withLock {
      guard let active = bridge else { return [:] }
      var value = ElarniPacketCounters()
      guard elarni_packet_bridge_counters(active, &value).rawValue == 0 else { return [:] }
      return [
      "packetsIn": value.packets_in,
      "bytesIn": value.bytes_in,
      "packetsOut": value.packets_out,
      "bytesOut": value.bytes_out,
      "malformed": value.malformed,
      "overflows": value.overflows,
      "activeTcpSessions": value.active_tcp_sessions,
      "activeUdpSessions": value.active_udp_sessions,
      "droppedTcpSessions": value.dropped_tcp_sessions,
      "droppedUdpSessions": value.dropped_udp_sessions,
      ]
    }
  }

  deinit {
    lock.withLock {
      if let active = bridge {
        _ = elarni_packet_bridge_stop(active)
        elarni_packet_bridge_free(active)
        bridge = nil
      }
    }
  }
}

private extension NSLock {
  func withLock<T>(_ body: () throws -> T) rethrows -> T {
    lock()
    defer { unlock() }
    return try body()
  }
}
