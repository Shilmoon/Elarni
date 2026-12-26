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
  /// An XDNS server under Strict (includeAllNetworks), which drops the provider's own sockets to all but its servers:
  /// its resolvers could only be reached through route exclusions any app could use, so it does not start there.
  case unsupportedProtection
  /// An ordinary server's route exclusion is at an XDNS resolver's address: every app could reach that resolver past
  /// the tunnel, so the profile does not start.
  case exposedResolver
}

struct CompiledEndpoint: Sendable {
  let config: String
  let endpoints: [NativeProfileEndpoint]
  /// What the endpoints are found under (`NativeProfileEndpoint.dnsSection`): a configuration of only the DNS hosts.
  var dnsSections: [String] = []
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
  /// The compile's answer that no traffic reaches a server: "unused", or "chosen" when the user chose that.
  var serverUse: String? = nil

  /// How the physical endpoints are found, by address path: what the hosts of the DNS each is found under say of its
  /// name, and the IP preference of the backup it belongs to. A policy server's own is in its configuration.
  func lookups(plan: TunnelPlan, mappings: (_ section: String, _ hosts: [String]) throws -> [String: Any])
    throws -> (mappings: [String: [String: Any]], preferences: [String: String], failed: Set<String>) {
    let physical = endpoints.filter(\.physical)
    var found: [String: [String: Any]] = [:]
    var failed: Set<String> = []
    for (index, section) in dnsSections.enumerated() {
      let its = physical.filter { $0.dnsSection == index }
      do {
        let answered = try mappings(section, Set(its.map(\.host)).sorted())
        for endpoint in its { found[endpoint.addressPath] = answered[endpoint.host] as? [String: Any] }
      } catch {
        guard its.allSatisfy(\.isOptional) else { throw error }
        failed.formUnion(its.map(\.addressPath))
      }
    }
    // A backup's own addresses count where the hosts say nothing of it.
    for endpoint in physical where found[endpoint.addressPath] == nil && !failed.contains(endpoint.addressPath) &&
      !endpoint.addresses.isEmpty && !endpoint.isAddress { found[endpoint.addressPath] = ["addresses": endpoint.addresses] }
    var backupPreferences: [String: String] = [:]
    let named = try failover.flatMap { try JSONSerialization.jsonObject(with: $0) as? [String: Any] }?["members"] as? [[String: Any]]
    for member in named ?? [] {
      guard let tag = member["tag"] as? String, let candidate = member["candidate"] as? Int, candidates.indices.contains(candidate),
            let place = plan.failover?.servers.firstIndex(of: candidates[candidate]),
            let members = plan.failover?.members, members.indices.contains(place) else { continue }
      backupPreferences[tag] = members[place].preferredIP ?? "automatic"
    }
    let forced = ["forceipv4": "ipv4", "forceipv6": "ipv6"]
    var preferences: [String: String] = [:]
    for endpoint in physical {
      let isPolicy = endpoint.ownerKind == "policyFixed" || endpoint.ownerKind == "policyGroup"
      preferences[endpoint.addressPath] = isPolicy ? forced[endpoint.domainStrategy.lowercased()] ?? "automatic"
        : endpoint.outboundTag.flatMap { backupPreferences[$0] }
    }
    return (found, preferences, failed)
  }

  struct PreparedResult: Sendable {
    let config: String
    let failover: PreparedFailover?
    let perAppTargetUnresolved: Bool
    let checkRoute: CoreCheckRoute
    let resolversOnly: Bool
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
        try budget.validateFinalConfig(
          configBytes: finalConfigText.utf8.count,
          outboundsCount: (finalConfigObject["outbounds"] as? [Any])?.count ?? 0
        )
      }

      let tags = Dictionary(endpoints.compactMap { endpoint in endpoint.outboundTag.map { (endpoint.addressPath, $0) } }) { first, _ in first }
      var addressesByTag: [String: Set<String>] = [:]
      for (path, candidates) in candidatesByPath {
        if let tag = tags[path] { addressesByTag[tag, default: []].formUnion(candidates) }
      }
      let finalManifestData: Data? = try repreparedManifestObj.map {
        try JSONSerialization.data(withJSONObject: $0, options: [.sortedKeys])
      }
      // An XDNS server with a resolver left is not closed: only its other resolvers leave the runtime copy.
      let resolvers = endpoints.filter(\.xdnsResolver)
      let closing = unavailable.filter { path in
        guard let tag = tags[path], resolvers.contains(where: { $0.addressPath == path }) else { return true }
        return !resolvers.contains { tags[$0.addressPath] == tag && !unavailable.contains($0.addressPath) }
      }
      // One with none left is blocked by the configuration, as an ordinary server whose address the IP preference rules
      // out: it is no missing member a reserve group may start without.
      let closedXDNS = Set(closing.compactMap { path in resolvers.contains { $0.addressPath == path } ? tags[path] : nil })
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
          excluded: Set(excluded.compactMap { tags[$0] }).union(closedXDNS),
          promoted: readiness?.selectedRecoveryTag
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
      // Reserve-group missing members are restored in place by `restoreMissing`; never arm F3 restart retries for them.
      let reserveMissingTags = Set(selector?.missing ?? [])
      let failedPaths = Set(unavailable + pathOutcomes.filter { $0.physical && $0.status == "failed" }.map(\.addressPath))
        .subtracting(nonRetryableUnavailable)
      let retryable = endpoints.filter {
        $0.isOptional && failedPaths.contains($0.addressPath) && !reserveMissingTags.contains($0.outboundTag ?? "")
      }
      return PreparedResult(
        config: finalConfigText,
        failover: selector,
        perAppTargetUnresolved: endpoints.contains { $0.ownerKind == "perApp" && closing.contains($0.addressPath) },
        checkRoute: CoreCheckRoute.of(config: finalConfigObject, profile: plan.outboundFormat == .xrayProfile,
                                      carriesXDNS: !resolvers.isEmpty, selects: selector != nil),
        resolversOnly: !resolvers.isEmpty && !endpoints.contains { $0.physical && !$0.xdnsResolver },
        addressesByTag: addressesByTag,
        standbyTags: standbyTags,
        policyManifest: finalManifestData,
        preparationDigest: preparationDigest,
        readiness: readiness,
        pathOutcomes: pathOutcomes,
        retryableOptionalPaths: retryable.map(\.addressPath).sorted()
      )
    }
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
  /// Present when the tunnel starts without this endpoint: only its own outbound is closed.
  let optional: Bool?
  /// Its place in `CompiledEndpoint.dnsSections`; none: no DNS hosts are asked about it.
  let dnsSection: Int?

  var isOptional: Bool { optional == true }

  /// Its host is an address, not a name.
  var isAddress: Bool {
    var address = in6_addr()
    return inet_pton(AF_INET, host, &address) == 1 || inet_pton(AF_INET6, host, &address) == 1
  }
  /// "xdnsResolver": a resolver an XDNS outbound reaches its server through. Absent for every other endpoint.
  var role: String? = nil

  var xdnsResolver: Bool { role == "xdnsResolver" }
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
    reply: (@Sendable (TunnelPlan) throws -> [String: Any])?,
    attempt: ProviderBoundaryAttempt
  ) throws -> CompiledEndpoint {
    ProviderBoundaryEvidence.begin(.domainCompile, attempt: attempt)
    do {
      let result = try autoreleasepool {
        try compileUnchecked(plan: plan, endpoint: &endpoint, servers: servers,
          inboundCredentials: inboundCredentials, routing: routing,
          systemDNSUnavailable: systemDNSUnavailable, budget: budget, reply: reply)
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
    budget: TunnelPolicyBudget,
    reply: (@Sendable (TunnelPlan) throws -> [String: Any])?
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
    var primaryRouteModelV2Object: [String: Any]?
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
              } else {
                candidate["routes"] = loaded.object
              }
            } else if plainRoutes {
              candidate["routes"] = plain
            }
            if let preference = member.preferredIP { candidate["preferredIp"] = preference }
            remaining -= (secretCharge + modelCharge)
            chargedSecretRefs.insert(ref)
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
    if let choices = plan.choices { operationPayload["choices"] = ["routing": choices.routing, "groups": choices.groups] }
    let response = try reply?(plan) ?? request(operation, payload: operationPayload)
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

    var endpointsPayload: [String: Any] = policyManifestObj.map { ["configUtf8": compiledConfig, "policyManifest": $0] }
      ?? ["config": configObject]
    if let failoverObj { endpointsPayload["failover"] = failoverObj }
    let manifest = try request("profileEndpoints", payload: endpointsPayload)
    let endpoints = try JSONDecoder().decode([NativeProfileEndpoint].self,
      from: JSONSerialization.data(withJSONObject: manifest["endpoints"] ?? []))
    // A role this build does not know could be an address it must not rewrite or exclude.
    guard endpoints.allSatisfy({ $0.role == nil || $0.xdnsResolver }) else { throw NativeAdapterError.invalidResponse }
    // The kill switch (includeAllNetworks) is the same fact as for System DNS: it holds the resolvers' queries too.
    if systemDNSUnavailable, endpoints.contains(where: \.xdnsResolver) { throw NativeAdapterError.unsupportedProtection }
    let assetDirectory = try plan.assetDirectory(containerURL: { routing })
    // Keep `config` unmutated here so `policyManifest.configDigest` remains valid for `prepareConfig`;
    // `env` (`xray.location.asset` / `xray.tun.fd`) is injected AFTER `prepareConfig` and re-digested.
    return CompiledEndpoint(
      config: compiledConfig,
      endpoints: endpoints,
      dnsSections: manifest["dnsSections"] as? [String] ?? [],
      failover: failoverData,
      backups: backups,
      candidates: ruled,
      policyManifest: policyManifestData,
      assetDirectory: assetDirectory,
      serverUse: response["serverUse"] as? String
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
      // CFHost also gives EAI_NONAME when it reaches no resolver, so that code is no answer about the name.
      case Int32(HOST_NOT_FOUND), Int32(NO_DATA), Int32(EAI_NODATA):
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
  private var manifest: (inputs: Data, endpoints: [NativeProfileEndpoint], mappings: [String: [String: Any]],
                         preferences: [String: String], failed: Set<String>)?
  // The configuration the core runs. A restart with the same inputs and the same resolved addresses
  // gets it back without compiling while the old core still holds its memory.
  private var started: PreparedXray?
  /// Active-policy resource budget class (defaults to `.ios` on iOS, `.desktop` on macOS).
  var policyBudget: TunnelPolicyBudget = .current
  /// How checks reach a server of the core that runs: its plan's route as far as the library binds checks to it.
  private var runningRoute: CoreCheckRoute?
  /// Counts the cores' confirmed starts and their stops: a check goes out only to the core it was asked of (admitCheck).
  private var coreEpoch: UInt64 = 0
  /// Already-admitted native checks currently running outside `lock`. `stop()` and `start()` drain this to zero
  /// (bounded by `checkDrainTimeout`) so an admitted check from core A cannot dispatch `ping` against core B.
  private var activeChecks = 0
  private var checkDrainWaiters: [UUID: (continuation: CheckedContinuation<Bool, Never>, timer: DispatchWorkItem)] = [:]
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
  /// Checks only, never set by the provider: the domain library's compile reply for a plan, so a check can give a
  /// configuration the library does not compile yet (XDNS). Nil asks the library.
  var compileReply: (@Sendable (TunnelPlan) throws -> [String: Any])?
  /// Checks only, never set by the provider: the library's getXrayState answer at a start as a check gives it, so a
  /// check can stand in for a library that does or does not bind checks to an outbound. Nil takes the library's.
  var stateReply: (@Sendable ([String: Any]) -> [String: Any])?
  /// Checks only, never set by the provider: runs inside the queued native work right before a check dispatches `ping`,
  /// so a check can cancel or replace the core while the work is queued. Nil does nothing.
  var beforeCheckDispatch: (@Sendable () -> Void)?
  /// Checks only, never set by the provider: runs after epoch validation admitted a native check and before
  /// `invokeObject("ping", ...)`, so a check can stop or replace the core across the post-admission gap. Nil does nothing.
  var afterCheckAdmission: (@Sendable () -> Void)?
  /// How long `stop()` and `start()` wait for already-admitted native checks to finish before failing closed.
  var checkDrainTimeout: Duration = .seconds(2)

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
    let reply = compileReply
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
          reply: reply,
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
    let manifest: (endpoints: [NativeProfileEndpoint], mappings: [String: [String: Any]],
                   preferences: [String: String], failed: Set<String>)
    if let inputs, let saved = lock.withLock({ self.manifest?.inputs == inputs ? self.manifest : nil }) {
      manifest = (saved.endpoints, saved.mappings, saved.preferences, saved.failed)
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
      manifest = (endpoints, found.mappings, found.preferences, found.failed)
      lock.withLock { self.manifest = inputs.map { ($0, manifest.endpoints, manifest.mappings, manifest.preferences, manifest.failed) } }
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
    for endpoint in endpoints where !manifest.failed.contains(endpoint.addressPath) && !endpoint.xdnsResolver {
      let mapping = manifest.mappings[endpoint.addressPath]
      guard mapping?["blocked"] as? Bool != true, mapping?["addresses"] as? [String] == nil else { continue }
      let name = mapping?["alias"] as? String ?? endpoint.host
      let pref = preference(endpoint)
      let key = asked(name, pref)
      let required = !endpoint.isOptional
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
      // An XDNS resolver is a literal the provider dials itself: never looked up, pinned or made a route exclusion,
      // which would let every app reach it directly. One of the family the IP preference rules out leaves the
      // runtime copy; its server closes only when it has none left (prepareConfig).
      if endpoint.xdnsResolver {
        if TunnelSettingsFactory.endpointAddresses([endpoint.host], strategy: "AsIs", preferredIP: preference(endpoint)).isEmpty {
          unavailable.append(endpoint.addressPath)
          nonRetryableUnavailable.insert(endpoint.addressPath)
        }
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
        pinHosts.insert(endpoint.addressPath)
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
        if mapping != nil { pinHosts.insert(endpoint.addressPath) }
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
    // An ordinary server's exclusion lets every app reach its address past the tunnel, so no resolver the core dials
    // may share it, however written or reached by a name.
    let excluded = Set(addresses.compactMap(TunnelSettingsFactory.hostBytes))
    if endpoints.contains(where: { endpoint in
      endpoint.xdnsResolver && !unavailable.contains(endpoint.addressPath)
        && TunnelSettingsFactory.hostBytes(endpoint.host).map(excluded.contains) == true
    }) {
      throw NativeAdapterError.exposedResolver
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
    if let source, var current = lock.withLock({ started }), current.source == source {
      current.addresses = addresses.sorted()
      current.memoryLimitBytes = plan.runtimeSettings.memoryLimitBytes
      return current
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
      checkRoute: prepared.checkRoute,
      resolversOnly: prepared.resolversOnly,
      addressesByTag: prepared.addressesByTag,
      standbyTags: prepared.standbyTags,
      policyManifest: prepared.policyManifest,
      preparationDigest: prepared.preparationDigest,
      readiness: prepared.readiness,
      pathOutcomes: prepared.pathOutcomes,
      retryableOptionalPaths: prepared.retryableOptionalPaths,
      serverUse: base.serverUse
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
    lock.withLock { runningRoute = nil; coreEpoch &+= 1 }
    ProviderBoundaryEvidence.begin(.libXrayRun, attempt: attempt)
    guard await drainChecks(timeout: checkDrainTimeout) else {
      ProviderBoundaryEvidence.failure(.libXrayRun, code: .libXrayRunFailed, attempt: attempt)
      throw NativeAdapterError.stopTimeout
    }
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
    let state: [String: Any]
    do {
      let reply = stateReply
      state = try await ProviderLifecycleRuntime.runBlocking {
        let state = try Self.invokeObject(method: "getXrayState", payload: [:])
        return reply?(state) ?? state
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
    guard state["running"] as? Bool == true else {
      ProviderBoundaryEvidence.failure(
        .libXrayState,
        code: .libXrayNotRunning,
        attempt: attempt
      )
      try? await stop()
      throw NativeAdapterError.notRunning
    }
    ProviderBoundaryEvidence.success(.libXrayState, attempt: attempt)
    let route = prepared.checkRoute.running(state: state)
    lock.withLock {
      started = prepared
      runningRoute = route
      coreEpoch &+= 1
    }
  }

  func stop() async throws {
    // Fence and drain any queued or in-flight moveOpenedConnections pass (bounded) before stopping the core,
    // and only clear running/started after stopXray succeeds so a failed stop preserves observable running state.
    let wasRunning = lock.withLock { runningRoute = nil; coreEpoch &+= 1; return running }
    try await moveOpened.stopQuiescing(wasRunning: wasRunning) {
      _ = try await ProviderLifecycleRuntime.runBlocking {
        try self.invoke(method: "stopXray", payload: [:])
      }
    }
    lock.withLock {
      running = false
      started = nil
      runningRoute = nil
    }
    guard await drainChecks(timeout: checkDrainTimeout) else { throw NativeAdapterError.stopTimeout }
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

  private final class CheckCancellation: @unchecked Sendable {
    private let lock = NSLock(); private var cancelled = false
    var isCancelled: Bool { lock.withLock { cancelled } }
    func cancel() { lock.withLock { cancelled = true } }
  }

  /// Dispatches one running-core check off-actor, rechecking cancellation and the captured core epoch/route inside
  /// the queued work and fencing admitted checks across stop/start without holding a lock around network I/O.
  private func dispatchCheck<T: Sendable>(
    _ payload: @escaping @Sendable () -> [String: Any], _ extract: @escaping @Sendable ([String: Any]) -> T
  ) async -> T? {
    guard !Task.isCancelled, let asked = askedCore() else { return nil }
    let cancelled = CheckCancellation(), before = beforeCheckDispatch, after = afterCheckAdmission
    return await withTaskCancellationHandler {
      try? await ProviderLifecycleRuntime.runBlocking {
        before?()
        guard !cancelled.isCancelled, let request = self.admitCheck(payload(), asked: asked) else { throw NativeAdapterError.notRunning }
        defer { self.finishCheck() }
        after?()
        return extract(try Self.invokeObject(method: "ping", payload: request))
      }
    } onCancel: { cancelled.cancel() }
  }

  func passesTraffic(url: String, timeout: Int) async -> Bool {
    await dispatchCheck({ ["runningCore": true, "url": url, "method": "GET",
                           "timeout": timeout, "expectedStatus": 204, "expectedBody": ""] }, { _ in true }) == true
  }

  /// The core a check is asked of: nil while none has its route confirmed (none runs, or one starts or stops).
  private func askedCore() -> UInt64? { lock.withLock { runningRoute == nil ? nil : coreEpoch } }

  /// Admits a check `payload` on the route of `asked` and increments `activeChecks` under `lock`: nil once that core
  /// stopped or another replaced it, or when its route sends none. Releases `lock` before network I/O.
  private func admitCheck(_ payload: [String: Any], asked: UInt64) -> [String: Any]? {
    lock.withLock {
      guard coreEpoch == asked, let request = runningRoute?.request(payload) else { return nil }
      activeChecks += 1
      return request
    }
  }

  private func finishCheck() {
    let waiters: [(continuation: CheckedContinuation<Bool, Never>, timer: DispatchWorkItem)] = lock.withLock {
      activeChecks -= 1
      guard activeChecks == 0, !checkDrainWaiters.isEmpty else { return [] }
      defer { checkDrainWaiters.removeAll() }
      return Array(checkDrainWaiters.values)
    }
    for waiter in waiters { waiter.timer.cancel(); waiter.continuation.resume(returning: true) }
  }

  /// Waits up to `timeout` for all already-admitted native checks to finish; returns `false` on timeout or cancellation.
  private func drainChecks(timeout: Duration) async -> Bool {
    if lock.withLock({ activeChecks == 0 }) { return true }
    let id = UUID(), (seconds, attoseconds) = timeout.components
    let delayNanos = Int(max(0, min(Double(seconds) * 1e9 + Double(attoseconds) / 1e9, Double(Int.max / 2))))
    return await withTaskCancellationHandler {
      await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
        let immediate: Bool? = self.lock.withLock {
          if self.activeChecks == 0 { return true }
          if Task.isCancelled { return false }
          let timer = DispatchWorkItem { [weak self] in
            if let self, let waiter = self.lock.withLock({ self.checkDrainWaiters.removeValue(forKey: id) }) {
              waiter.continuation.resume(returning: false)
            }
          }
          self.checkDrainWaiters[id] = (continuation, timer)
          DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + .nanoseconds(delayNanos), execute: timer)
          return nil
        }
        if let immediate { continuation.resume(returning: immediate) }
      }
    } onCancel: {
      if let waiter = self.lock.withLock({ self.checkDrainWaiters.removeValue(forKey: id) }) {
        waiter.timer.cancel(); waiter.continuation.resume(returning: false)
      }
    }
  }

  /// How checks reach a server of the core that runs (PreparedXray.checkRoute, CoreCheckRoute.running).
  /// Without a confirmed running route, no check is attributable.
  var checkRoute: CoreCheckRoute { lock.withLock { runningRoute } ?? .unattributable }

  func transfer(url: String, timeout: Int, idleMs: Int?) async -> String {
    // A check that could not run says nothing about a freeze.
    guard let verdict = await dispatchCheck({
      var payload: [String: Any] = ["runningCore": true, "url": url, "method": "GET", "timeout": timeout, "transfer": true]
      if let idleMs { payload["transferIdleMs"] = idleMs }
      return payload
    }, { $0["verdict"] as? String }) ?? nil, [ProviderTransferCheck.ok, ProviderTransferCheck.stalled].contains(verdict) else {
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
    try await policyReply("policyCapabilities", Data("{}".utf8))
  }

  func runPolicyCommand(_ method: String, payload: Data) async throws -> ProviderPolicySnapshot {
    guard lock.withLock({ running }) else {
      throw ProviderPolicyError.code("policy_session_changed")
    }
    return try await policyReply(method, payload)
  }

  private func policyReply<Reply: Decodable & Sendable>(_ method: String, _ payload: Data) async throws -> Reply {
    let raw = try await ProviderLifecycleRuntime.runBlocking { try self.invokePolicy(method, payload) }
    guard let reply = try? JSONDecoder().decode(Reply.self, from: raw) else {
      throw ProviderPolicyError.code("policy_invalid")
    }
    return reply
  }

  func reloadRoutingWithPolicy(
    configJSON: String,
    policyManifest: Data,
    session: String,
    expectedRevision: UInt64
  ) async throws -> ProviderPolicySnapshot {
    guard let manifestObj = try? JSONSerialization.jsonObject(with: policyManifest) as? [String: Any] else {
      throw ProviderPolicyError.code("policy_invalid")
    }
    let payloadData = try JSONSerialization.data(withJSONObject: [
      "configJSON": configJSON,
      "policyManifest": manifestObj,
      "session": session,
      "expectedRevision": expectedRevision,
    ], options: [.sortedKeys])
    let snapshot = try await runPolicyCommand("reloadRoutingWithPolicy", payload: payloadData)
    lock.withLock {
      started?.config = configJSON
      started?.source = nil
      started?.policyManifest = policyManifest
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
    _ = try Self.invokeObject(method: method, payload: payload)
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
