import CryptoKit
import Foundation
import Security

struct PolicyDomainError: Error, Equatable {
  let code: String
  var reason: String? = nil
  var dimension: String? = nil
  var actual: UInt64? = nil
  var allowed: UInt64? = nil

  var details: [String: Any]? {
    var map: [String: Any] = [:]
    if let reason { map["reason"] = reason }
    if let dimension { map["dimension"] = dimension }
    if let actual { map["actual"] = actual }
    if let allowed { map["allowed"] = allowed }
    return map.isEmpty ? nil : map
  }
}

enum RoutingStoreError: Error {
  case invalidCatalog
  case unsupportedSchemaVersion(Int)
  case invalidImport
  case notFound
  case noSelectedSubscription
  case sharedContainerUnavailable
  // Selectors whose codes the geofiles lack although a Proxy rule or another reference needs them.
  case missingGeodata([String])
  case routeModelTooLarge
  case responseTooLarge
  // A geofile the core would load whole is over 64 MiB.
  case geofileTooLarge
  case policy(PolicyDomainError)
}

struct PolicyServerRef: Codable, Equatable, Hashable {
  var subscriptionId: String
  var nodeId: String
}

enum PolicyGroupStrategy: String, Codable, Equatable {
  case select
  case fallback
  case urlTest = "url-test"
}

enum PolicyUnavailableReason: String, Codable, Equatable {
  case missing
  case identityChanged
  case unsupportedChain
  case excluded
}

struct PolicyGroupMember: Codable, Equatable {
  var id: String
  var server: PolicyServerRef
}

struct PolicyGroup: Codable, Equatable {
  var id: String
  var name: String
  var strategy: PolicyGroupStrategy
  var members: [PolicyGroupMember]
  var selectedMemberId: String?
  var blockedReason: PolicyUnavailableReason?

  enum CodingKeys: String, CodingKey {
    case id, name, strategy, members, selectedMemberId, blockedReason
  }
}

private func requireClosedKeys(_ decoder: Decoder, allowed: Set<String>, exact: Int? = nil) throws -> KeyedDecodingContainer<AnyCodingKey> {
  let raw = try decoder.container(keyedBy: AnyCodingKey.self)
  guard raw.allKeys.allSatisfy({ allowed.contains($0.stringValue) }),
        exact == nil || raw.allKeys.count == exact else {
    throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "unexpected policy field"))
  }
  return raw
}

enum PolicyTarget: Codable, Equatable {
  case block, direct, proxy
  case server(PolicyServerRef)
  case group(String)
  case unavailable(PolicyUnavailableReason)
  private enum CodingKeys: String, CodingKey { case kind, server, groupId, reason }

  init(from decoder: Decoder) throws {
    _ = try requireClosedKeys(decoder, allowed: ["kind", "server", "groupId", "reason"])
    let c = try decoder.container(keyedBy: CodingKeys.self)
    let kind = try c.decode(String.self, forKey: .kind)
    let server = try c.decodeIfPresent(PolicyServerRef.self, forKey: .server)
    let groupId = try c.decodeIfPresent(String.self, forKey: .groupId)
    let reason = try c.decodeIfPresent(PolicyUnavailableReason.self, forKey: .reason)
    switch kind {
    case "block" where server == nil && groupId == nil && reason == nil: self = .block
    case "direct" where server == nil && groupId == nil && reason == nil: self = .direct
    case "proxy" where server == nil && groupId == nil && reason == nil: self = .proxy
    case "server" where server != nil && groupId == nil && reason == nil: self = .server(server!)
    case "group" where server == nil && groupId != nil && reason == nil: self = .group(groupId!)
    case "unavailable" where server == nil && groupId == nil && reason != nil: self = .unavailable(reason!)
    default: throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "invalid policy target"))
    }
  }

  func encode(to encoder: Encoder) throws {
    var c = encoder.container(keyedBy: CodingKeys.self)
    switch self {
    case .block: try c.encode("block", forKey: .kind)
    case .direct: try c.encode("direct", forKey: .kind)
    case .proxy: try c.encode("proxy", forKey: .kind)
    case .server(let ref): try c.encode("server", forKey: .kind); try c.encode(ref, forKey: .server)
    case .group(let id): try c.encode("group", forKey: .kind); try c.encode(id, forKey: .groupId)
    case .unavailable(let r): try c.encode("unavailable", forKey: .kind); try c.encode(r, forKey: .reason)
    }
  }
}

enum PolicyRule: Codable, Equatable {
  case builtin(action: String)
  case custom(id: String, domains: [String], ips: [String], target: PolicyTarget)
  case managed(sourceId: String, target: PolicyTarget)
  private enum CodingKeys: String, CodingKey { case kind, action, id, domains, ips, sourceId, target }

  init(from decoder: Decoder) throws {
    let raw = try requireClosedKeys(decoder, allowed: ["kind", "action", "id", "domains", "ips", "sourceId", "target"])
    let c = try decoder.container(keyedBy: CodingKeys.self)
    switch try c.decode(String.self, forKey: .kind) {
    case "builtin":
      let action = try c.decode(String.self, forKey: .action)
      guard ["block", "direct", "proxy"].contains(action), raw.allKeys.count == 2 else {
        throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "invalid builtin rule"))
      }
      self = .builtin(action: action)
    case "custom":
      guard !raw.contains(AnyCodingKey(stringValue: "action")!),
            !raw.contains(AnyCodingKey(stringValue: "sourceId")!) else {
        throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "unexpected custom rule field"))
      }
      self = .custom(id: try c.decode(String.self, forKey: .id),
                     domains: try c.decodeIfPresent([String].self, forKey: .domains) ?? [],
                     ips: try c.decodeIfPresent([String].self, forKey: .ips) ?? [],
                     target: try c.decode(PolicyTarget.self, forKey: .target))
    case "managed":
      guard raw.allKeys.count == 3 else {
        throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "unexpected managed rule field"))
      }
      self = .managed(sourceId: try c.decode(String.self, forKey: .sourceId), target: try c.decode(PolicyTarget.self, forKey: .target))
    default: throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "unknown policy rule kind"))
    }
  }

  func encode(to encoder: Encoder) throws {
    var c = encoder.container(keyedBy: CodingKeys.self)
    switch self {
    case .builtin(let action): try c.encode("builtin", forKey: .kind); try c.encode(action, forKey: .action)
    case .custom(let id, let domains, let ips, let target):
      try c.encode("custom", forKey: .kind); try c.encode(id, forKey: .id)
      try c.encode(domains, forKey: .domains); try c.encode(ips, forKey: .ips); try c.encode(target, forKey: .target)
    case .managed(let sid, let target):
      try c.encode("managed", forKey: .kind); try c.encode(sid, forKey: .sourceId); try c.encode(target, forKey: .target)
    }
  }
}

struct RoutingPolicyDocument: Codable, Equatable {
  var version: Int = 1
  var rules: [PolicyRule]
  init(version: Int = 1, rules: [PolicyRule]) { self.version = version; self.rules = rules }
  init(from decoder: Decoder) throws {
    _ = try requireClosedKeys(decoder, allowed: ["version", "rules"])
    let c = try decoder.container(keyedBy: CodingKeys.self)
    version = try c.decode(Int.self, forKey: .version)
    guard version == 1 else {
      throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "unsupported policy version"))
    }
    rules = try c.decode([PolicyRule].self, forKey: .rules)
  }

  var referencedGroupIDs: Set<String> {
    Set(rules.compactMap { switch $0 { case .custom(_, _, _, .group(let g)), .managed(_, .group(let g)): g; default: nil } })
  }
  var referencedServers: [PolicyServerRef] {
    rules.compactMap { switch $0 { case .custom(_, _, _, .server(let s)), .managed(_, .server(let s)): s; default: nil } }
  }
  var builtinRouteOrder: String? {
    let actions = rules.compactMap { if case .builtin(let a) = $0 { return a }; return nil }
    return actions.count == 3 && Set(actions) == ["block", "proxy", "direct"] ? actions.joined(separator: "-") : nil
  }
}

enum PolicyBindingLocator: Codable, Equatable, Hashable {
  case customRule(profileId: String, ruleId: String)
  case managedRule(profileId: String, sourceId: String)
  case groupMember(groupId: String, memberId: String)
  private enum CodingKeys: String, CodingKey { case kind, profileId, ruleId, sourceId, groupId, memberId }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    switch try c.decode(String.self, forKey: .kind) {
    case "customRule": self = .customRule(profileId: try c.decode(String.self, forKey: .profileId), ruleId: try c.decode(String.self, forKey: .ruleId))
    case "managedRule": self = .managedRule(profileId: try c.decode(String.self, forKey: .profileId), sourceId: try c.decode(String.self, forKey: .sourceId))
    case "groupMember": self = .groupMember(groupId: try c.decode(String.self, forKey: .groupId), memberId: try c.decode(String.self, forKey: .memberId))
    default: throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "unknown locator kind"))
    }
  }

  func encode(to encoder: Encoder) throws {
    var c = encoder.container(keyedBy: CodingKeys.self)
    switch self {
    case .customRule(let p, let r): try c.encode("customRule", forKey: .kind); try c.encode(p, forKey: .profileId); try c.encode(r, forKey: .ruleId)
    case .managedRule(let p, let s): try c.encode("managedRule", forKey: .kind); try c.encode(p, forKey: .profileId); try c.encode(s, forKey: .sourceId)
    case .groupMember(let g, let m): try c.encode("groupMember", forKey: .kind); try c.encode(g, forKey: .groupId); try c.encode(m, forKey: .memberId)
    }
  }
}

struct PolicyBindingEvidence: Codable, Equatable {
  var server: PolicyServerRef; var identityDigest: String; var stableIdentityDigest: String; var label: String?
}
struct PolicyPendingIdentityChange: Codable, Equatable {
  var candidateServer: PolicyServerRef; var candidateIdentityDigest: String; var candidateStableIdentityDigest: String
  var reason: String; var detectedRevision: UInt64; var candidateLabel: String?
}
struct TrackedPolicyBinding: Codable, Equatable {
  var locator: PolicyBindingLocator; var evidence: PolicyBindingEvidence
  var pending: PolicyPendingIdentityChange?; var wasSelected: Bool; var memberIndex: Int?
  private enum CodingKeys: String, CodingKey { case locator, evidence, pending, wasSelected, memberIndex }
  init(locator: PolicyBindingLocator, evidence: PolicyBindingEvidence, pending: PolicyPendingIdentityChange? = nil,
       wasSelected: Bool = false, memberIndex: Int? = nil) {
    self.locator = locator; self.evidence = evidence; self.pending = pending; self.wasSelected = wasSelected; self.memberIndex = memberIndex
  }
  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    locator = try c.decode(PolicyBindingLocator.self, forKey: .locator)
    evidence = try c.decode(PolicyBindingEvidence.self, forKey: .evidence)
    pending = try c.decodeIfPresent(PolicyPendingIdentityChange.self, forKey: .pending)
    wasSelected = try c.decodeIfPresent(Bool.self, forKey: .wasSelected) ?? false
    memberIndex = try c.decodeIfPresent(Int.self, forKey: .memberIndex)
  }
  func encode(to encoder: Encoder) throws {
    var c = encoder.container(keyedBy: CodingKeys.self)
    try c.encode(locator, forKey: .locator); try c.encode(evidence, forKey: .evidence)
    try c.encodeIfPresent(pending, forKey: .pending)
    if wasSelected { try c.encode(true, forKey: .wasSelected) }
    try c.encodeIfPresent(memberIndex, forKey: .memberIndex)
  }
}

enum PolicyConfirmationDecision: Codable, Equatable {
  case acceptCandidate, replaceWith(PolicyServerRef), block
  private enum CodingKeys: String, CodingKey { case kind, server }
  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    switch try c.decode(String.self, forKey: .kind) {
    case "acceptCandidate": self = .acceptCandidate
    case "replaceWith": self = .replaceWith(try c.decode(PolicyServerRef.self, forKey: .server))
    case "block": self = .block
    default: throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "invalid decision"))
    }
  }
  func encode(to encoder: Encoder) throws {
    var c = encoder.container(keyedBy: CodingKeys.self)
    switch self {
    case .acceptCandidate: try c.encode("acceptCandidate", forKey: .kind)
    case .replaceWith(let ref): try c.encode("replaceWith", forKey: .kind); try c.encode(ref, forKey: .server)
    case .block: try c.encode("block", forKey: .kind)
    }
  }
}

struct PolicyIdentityConfirmation: Codable, Equatable {
  var locator: PolicyBindingLocator; var expectedRevision: UInt64
  var candidateServer: PolicyServerRef; var candidateIdentityDigest: String; var decision: PolicyConfirmationDecision
}

enum PolicyCatalogMutation: Equatable {
  case deleteServer(PolicyServerRef), hideServer(PolicyServerRef), removeSubscription(String), deleteGroup(String)
  var jsonObject: [String: Any] {
    switch self {
    case .deleteServer(let r): ["kind": "deleteServer", "server": ["subscriptionId": r.subscriptionId, "nodeId": r.nodeId]]
    case .hideServer(let r): ["kind": "hideServer", "server": ["subscriptionId": r.subscriptionId, "nodeId": r.nodeId]]
    case .removeSubscription(let id): ["kind": "removeSubscription", "subscriptionId": id]
    case .deleteGroup(let id): ["kind": "deleteGroup", "groupId": id]
    }
  }
}

struct PolicyNodeDependencyInfo: Equatable {
  let outboundRef: String; let format: String; let ipPreference: String; let hidden: Bool; let identityDigest: String
}

private struct AnyCodingKey: CodingKey {
  var stringValue: String; var intValue: Int?
  init?(stringValue: String) { self.stringValue = stringValue; self.intValue = nil }
  init?(intValue: Int) { self.stringValue = String(intValue); self.intValue = intValue }
}
struct RuntimeRoutingRevision: Equatable {
  let name: String
  let digest: String
  let assetRevision: String?
}
@MainActor
final class RoutingStore {
#if os(iOS)
  // The iOS extension parses and copies the route model several times within about 50 MB.
  // shortcut: estimated, not measured on a device; measure the extension's peak memory at connect and adjust.
  static let maxRouteModelBytes = 2 * 1024 * 1024
#else
  static let maxRouteModelBytes = 8 * 1024 * 1024
#endif
  nonisolated static let geofileTooLargeMessage = "A geofile is over 64 MB, which the core cannot load whole. " +
    "Turn on Reduce routing-data size for this profile or use a smaller geofile."
  private var staging = false
  private var stagedBaseRevision: UInt64 = 0

  func beginStaging() throws -> Data {
    guard !staging else { throw RoutingStoreError.invalidCatalog }
    let before = try checkpoint()
    stagedBaseRevision = currentRevision
    staging = true
    return before
  }

  func endStaging(_ before: Data) throws {
    catalog = try JSONDecoder().decode(RoutingCatalog.self, from: before)
    currentRevision = catalog.revision ?? stagedBaseRevision
    staging = false
  }

  func previewRoutes(subscriptionID: String) throws -> [String: Any]? {
    guard let id = catalog.assignments[subscriptionID],
          let record = catalog.profiles.first(where: { $0.id == id && $0.enabled }) else { return nil }
    return try JSONSerialization.jsonObject(with: record.routeModel) as? [String: Any]
  }

  /// The routes previewRoutes returns, as sorted-key JSON with its digest: what the revisions of a subscription's
  /// servers hash. A route model may be megabytes, so it is parsed and written again only after it changed.
  func previewRouteKey(subscriptionID: String) throws -> (sorted: Data, digest: String) {
    guard let id = catalog.assignments[subscriptionID],
          let record = catalog.profiles.first(where: { $0.id == id && $0.enabled }) else { return Self.noRoutes }
    if let kept = routeKeys[id], kept.model == record.routeModel { return (kept.sorted, kept.digest) }
    let routes = try JSONSerialization.jsonObject(with: record.routeModel) as? [String: Any]
    let sorted = try JSONSerialization.data(withJSONObject: routes ?? [:], options: [.sortedKeys])
    let digest = Data(SHA256.hash(data: sorted)).base64EncodedString()
    routeKeys = routeKeys.filter { key, _ in catalog.profiles.contains { $0.id == key } }
    routeKeys[id] = (record.routeModel, sorted, digest)
    return (sorted, digest)
  }
  private var routeKeys: [String: (model: Data, sorted: Data, digest: String)] = [:]
  private static let noRoutes = (sorted: Data("{}".utf8), digest: Data(SHA256.hash(data: Data("{}".utf8))).base64EncodedString())

  /// The complete original geofiles of the routing previewRoutes returns (each profile's `original` in
  /// snapshot()), as the explain operations and `directSources` take them (`GeoFiles`); empty without one.
  func geoFiles(subscriptionID: String) -> [String: String] {
    guard let id = catalog.assignments[subscriptionID],
          let record = catalog.profiles.first(where: { $0.id == id && $0.enabled }) else { return [:] }
    var files: [String: String] = [:]
    if let sites = originalAssetURL(for: record, name: "geosite") { files["sites"] = sites.path }
    if let networks = originalAssetURL(for: record, name: "geoip") { files["networks"] = networks.path }
    return files
  }

  func previewAssetRevision(subscriptionID: String) -> String? {
    guard let id = catalog.assignments[subscriptionID],
          let record = catalog.profiles.first(where: { $0.id == id && $0.enabled }) else { return nil }
    return record.assetRevision
  }
#if os(iOS)
  private static var appGroup: String { IOSPlatform.appGroup }
#else
  private static let appGroup = "group.com.elarni.mac"
#endif
  private var catalog: RoutingCatalog
  private(set) var currentRevision: UInt64 = 0
  private(set) var persistedRoutingRevision: UInt64 = 0
  private let catalogURL: URL
  private let revisionsURL: URL
  var revisionsDirectory: URL { revisionsURL }
  private let assetsURL: URL
  var catalogSchemaVersion: Int { catalog.schemaVersion }
  var hasV2PolicyState: Bool {
    !(catalog.policyGroups ?? []).isEmpty ||
      catalog.profiles.contains { $0.policy != nil } ||
      !(catalog.policyBindings ?? []).isEmpty
  }
  private final class GeofileJob {
    let token = UUID()
    let generation: UUID?
    var task: Task<Void, Never>?
    var result: Result<ManagedCandidate?, Error>?
    var waiters: [UUID: CheckedContinuation<ManagedCandidate?, Error>] = [:]
    var activeCallers = 0
    var published = false
    init(generation: UUID?) { self.generation = generation }
  }
  private var refreshingGeofiles = Set<String>()
  private var geofileJobs: [String: GeofileJob] = [:]
  // A failed publication restores the old record, which is due again at once;
  // without this backoff maintenance re-downloads the geofiles in a tight loop.
  private var geofileRetryAfter: [String: Date] = [:]
  private var pendingAssetRevisions: [UUID: Set<String>] = [:]
  private var managedTasks: [String: Task<Void, Error>] = [:]
  var publishManaged: ((ManagedCandidate) async throws -> Void)?
  var now: () -> Date = Date.init
  var jitter: () -> Double = { Double.random(in: -1...1) }
  // Prepares the profile's geoip/geosite files in the core; tests may intercept the invoke request.
  var prepareRoutingAssets: ([String: Any]) async throws -> [String: Any] = { request in
    try await RoutingResourceFetcher.prepareRoutingAssets(request)
  }
  // The server configs of these subscriptions; their own rules may name geodata codes.
  var serverConfigs: ([String]) throws -> [Any] = { _ in [] }
  // Their secret references, which change whenever a config does; reading them costs nothing.
  var serverRefs: ([String]) -> [String] = { _ in [] }
  // Host-owned check whether a subscription has Hide-Url restriction (Plan §3.4).
  var isSubscriptionRestricted: (String) -> Bool = { _ in false }
  // Coordinated revision bridge with SubscriptionStore (Plan §3.1).
  var nextCoordinatedRevision: (() -> UInt64)?
  var activeTransactionTargetRevision: (() -> UInt64?)?
  var onRevisionCommitted: ((UInt64) throws -> Void)?

  private static func excludeFromBackup(_ url: URL) {
    var target = url
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try? target.setResourceValues(values)
  }

  init(directory: URL? = nil) throws {
    let root: URL
    if let directory {
      root = directory
    } else {
      guard let container = FileManager.default.containerURL(
        forSecurityApplicationGroupIdentifier: Self.appGroup
      ) else { throw RoutingStoreError.sharedContainerUnavailable }
      root = container.appendingPathComponent("Routing", isDirectory: true)
    }
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    revisionsURL = root.appendingPathComponent("Revisions", isDirectory: true)
    try FileManager.default.createDirectory(at: revisionsURL, withIntermediateDirectories: true)
    Self.excludeFromBackup(revisionsURL)
    assetsURL = root.appendingPathComponent("Assets", isDirectory: true)
    try FileManager.default.createDirectory(at: assetsURL, withIntermediateDirectories: true)
    Self.excludeFromBackup(assetsURL)
    catalogURL = root.appendingPathComponent("routing-v1.json")
    if FileManager.default.fileExists(atPath: catalogURL.path) {
      let data = try Data(contentsOf: catalogURL, options: [.mappedIfSafe])
      let decoded: RoutingCatalog
      do {
        decoded = try JSONDecoder().decode(RoutingCatalog.self, from: data)
      } catch let error as RoutingStoreError {
        throw error
      } catch {
        throw RoutingStoreError.invalidCatalog
      }
      try Self.validateCatalogSchema(decoded)
      catalog = decoded
      currentRevision = decoded.revision ?? 0
      persistedRoutingRevision = decoded.routingMutationRevision ?? decoded.revision ?? 0
      // Assets/ is excluded from backup; after an iOS device restore, reconcile any missing asset
      // directories back to pending so plans are never published with dangling asset revisions.
      try reconcileAllMissingAssets()
    } else {
      catalog = RoutingCatalog(schemaVersion: 1, profiles: [], assignments: [:])
      try save()
    }
  }

  private static func validateCatalogSchema(_ candidate: RoutingCatalog) throws {
    if candidate.schemaVersion > 2 {
      throw RoutingStoreError.unsupportedSchemaVersion(candidate.schemaVersion)
    }
    guard candidate.schemaVersion == 1 || candidate.schemaVersion == 2 else {
      throw RoutingStoreError.invalidCatalog
    }
    if candidate.schemaVersion == 1 {
      guard candidate.policyGroups == nil,
            candidate.policyBindings == nil,
            candidate.profiles.allSatisfy({ $0.policy == nil }) else {
        throw RoutingStoreError.invalidCatalog
      }
    }
    if candidate.profiles.contains(where: { $0.policy?.version != nil && $0.policy?.version != 1 }) {
      throw RoutingStoreError.invalidCatalog
    }
  }

  func setCoordinatedRevision(_ revision: UInt64) {
    currentRevision = max(currentRevision, revision)
    if hasV2PolicyState || catalog.schemaVersion == 2 {
      catalog.schemaVersion = 2
      catalog.revision = currentRevision
    }
  }

  func restoreCoordinatedRevision(_ revision: UInt64) {
    currentRevision = revision
    if hasV2PolicyState || catalog.schemaVersion == 2 {
      catalog.schemaVersion = 2
      catalog.revision = currentRevision
    }
  }

  func catalogFileDigest() -> String? {
    guard let data = try? Data(contentsOf: catalogURL) else { return nil }
    return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }

  func onDiskRevision() -> UInt64? {
    guard let data = try? Data(contentsOf: catalogURL),
          let decoded = try? JSONDecoder().decode(RoutingCatalog.self, from: data),
          (try? Self.validateCatalogSchema(decoded)) != nil else { return nil }
    return decoded.revision ?? 0
  }

  func pendingIdentityChangeDetails(forProfileID profileID: String? = nil) -> [[String: Any]] {
    (catalog.policyBindings ?? []).compactMap { binding -> [String: Any]? in
      guard let pending = binding.pending else { return nil }
      if let profileID {
        switch binding.locator {
        case .customRule(let pid, _), .managedRule(let pid, _):
          guard pid == profileID else { return nil }
        case .groupMember:
          return nil
        }
      }
      guard let locator = try? RoutingDomainDecoder.encodeJSONObject(binding.locator),
            let evidence = try? RoutingDomainDecoder.encodeJSONObject(binding.evidence),
            let candidateServer = try? RoutingDomainDecoder.encodeJSONObject(pending.candidateServer) else {
        return nil
      }
      var item: [String: Any] = [
        "expectedRevision": currentRevision,
        "locator": locator,
        "evidence": evidence,
        "candidateServer": candidateServer,
        "candidateIdentityDigest": pending.candidateIdentityDigest,
        "candidateStableIdentityDigest": pending.candidateStableIdentityDigest,
        "reason": pending.reason,
        "detectedRevision": pending.detectedRevision,
      ]
      if let label = pending.candidateLabel { item["candidateLabel"] = label }
      return item
    }
  }

  func snapshot() -> [String: Any] {
    var map: [String: Any] = [
      "profiles": catalog.profiles.map(profileMap),
      "assignments": catalog.assignments,
    ]
    if hasV2PolicyState || catalog.schemaVersion == 2 {
      let pendingDetails = pendingIdentityChangeDetails()
      map["schemaVersion"] = catalog.schemaVersion
      map["revision"] = currentRevision
      map["policyGroups"] = (try? RoutingDomainDecoder.encodeJSONArray(catalog.policyGroups ?? [])) ?? []
      map["pendingIdentityChanges"] = pendingDetails.count
      map["pendingIdentityChangeDetails"] = pendingDetails
    }
    return map
  }

  func policyGroupsSnapshot() -> [PolicyGroup] { catalog.policyGroups ?? [] }

  func policyBindingsSnapshot() -> [TrackedPolicyBinding] { catalog.policyBindings ?? [] }

  struct PolicyRepairSummary {
    let pendingIdentityChanges: Int
    let pendingIdentityChangeDetails: [[String: Any]]
    let unavailableRules: Int
    let blockedGroups: Int
    let emptyGroups: Int

    var affectedCount: Int {
      pendingIdentityChanges + unavailableRules + blockedGroups + emptyGroups
    }
    var hasRepairs: Bool { affectedCount > 0 }
  }

  /// Computes current catalog policy repair items across pending identity changes, unavailable rules,
  /// blocked manual groups, and empty groups (optionally scoped to one subscription's active profile).
  func policyRepairSummary(forSubscriptionID subscriptionID: String? = nil) -> PolicyRepairSummary {
    let targetProfiles: [RoutingRecord]
    if let subscriptionID {
      if let active = enabledProfile(subscriptionID) {
        targetProfiles = [active]
      } else {
        targetProfiles = []
      }
    } else {
      targetProfiles = catalog.profiles
    }
    let profileIDs = Set(targetProfiles.map(\.id))
    let referencedGroups: Set<String>? = subscriptionID == nil ? nil : Set(targetProfiles.flatMap {
      $0.policy?.referencedGroupIDs ?? []
    })
    let pendingDetails = pendingIdentityChangeDetails().filter { item in
      guard subscriptionID != nil else { return true }
      guard let locator = item["locator"] as? [String: Any],
            let kind = locator["kind"] as? String else { return false }
      switch kind {
      case "customRule", "managedRule":
        return (locator["profileId"] as? String).map { profileIDs.contains($0) } ?? false
      case "groupMember":
        guard let gid = locator["groupId"] as? String else { return false }
        return referencedGroups?.contains(gid) ?? true
      default:
        return false
      }
    }
    var unavailableRules = 0
    for record in targetProfiles {
      guard let policy = record.policy else { continue }
      for rule in policy.rules {
        switch rule {
        case .custom(_, _, _, .unavailable), .managed(_, .unavailable):
          unavailableRules += 1
        default:
          break
        }
      }
    }
    var blockedGroups = 0
    var emptyGroups = 0
    for group in catalog.policyGroups ?? [] {
      if let referencedGroups, !referencedGroups.contains(group.id) { continue }
      if group.members.isEmpty {
        emptyGroups += 1
      } else if group.blockedReason != nil || (group.strategy == .select && group.selectedMemberId == nil) {
        blockedGroups += 1
      }
    }
    return PolicyRepairSummary(
      pendingIdentityChanges: pendingDetails.count,
      pendingIdentityChangeDetails: pendingDetails,
      unavailableRules: unavailableRules,
      blockedGroups: blockedGroups,
      emptyGroups: emptyGroups
    )
  }

  func profilePolicy(id: String) -> RoutingPolicyDocument? {
    catalog.profiles.first(where: { $0.id == id })?.policy
  }

  func assignedProfilePolicy(subscriptionID: String) -> RoutingPolicyDocument? {
    enabledProfile(subscriptionID)?.policy
  }

  /// A subscription's rules as `policyPlan` takes them: its enabled profile, the lists downloaded for it and its policy.
  func planRoute(subscriptionID: String) throws -> [String: Any] {
    guard let record = enabledProfile(subscriptionID) else { return [:] }
    var route: [String: Any] = ["profile": try JSONSerialization.jsonObject(with: record.workingProfile)]
    route["lists"] = Dictionary((record.managedSources ?? []).filter { $0.lastSuccessfulFetch != nil }
      .map { ($0.source.id, $0.domains) }) { first, _ in first }
    if let policy = record.policy { route["policy"] = try RoutingDomainDecoder.encodeJSONObject(policy) }
    return route
  }

  func profileWorkingJSON(id: String) throws -> String {
    guard let record = catalog.profiles.first(where: { $0.id == id }) else {
      throw RoutingStoreError.notFound
    }
    return String(decoding: record.workingProfile, as: UTF8.self)
  }

  func managedListStates(profileID: String) throws -> [String: [String: Any]] {
    guard let record = catalog.profiles.first(where: { $0.id == profileID }) else {
      throw RoutingStoreError.notFound
    }
    var result: [String: [String: Any]] = [:]
    for state in record.managedSources ?? [] {
      if state.lastSuccessfulFetch != nil {
        result[state.source.id] = ["state": "ready", "domains": state.domains]
      } else {
        result[state.source.id] = ["state": "missing"]
      }
    }
    return result
  }

  /// Serialized byte size of the effective `RouteModelV2` projected from `profile`, `legacyModel`,
  /// `policy`, `managedLists`, and Rust `routingOverview` normalized matchers for `routingPolicyBudget`
  /// admission (Plan §2.2/§3.1, matching Rust `policy.rs:1634` normalization & numeric slot encoding).
  static func effectiveRouteModelBytes(
    profile: [String: Any],
    legacyModel: [String: Any],
    policy: RoutingPolicyDocument,
    managedLists: [String: [String: Any]],
    overview: [String: Any]
  ) throws -> UInt64 {
    var normalizedByRuleID: [String: (domains: [String], ips: [String], targetSlot: Int?)] = [:]
    for row in overview["rules"] as? [[String: Any]] ?? [] {
      guard let rid = row["id"] as? String else { continue }
      var domains: [String] = []
      var ips: [String] = []
      for matcher in row["matchers"] as? [[String: Any]] ?? [] {
        guard let text = matcher["text"] as? String, let field = matcher["field"] as? String else { continue }
        if field == "sites" { domains.append(text) }
        else if field == "ips" { ips.append(text) }
      }
      let targetSlot: Int?
      if let num = (row["target"] as? [String: Any])?["slot"] as? NSNumber,
         CFGetTypeID(num) != CFBooleanGetTypeID() {
        targetSlot = num.intValue
      } else {
        targetSlot = nil
      }
      normalizedByRuleID[rid] = (domains, ips, targetSlot)
    }
    var serverSlots: [PolicyServerRef: Int] = [:]
    var groupSlots: [String: Int] = [:]
    func encodeTarget(_ target: PolicyTarget, overviewSlot: Int?) -> [String: Any] {
      switch target {
      case .block: return ["kind": "block"]
      case .proxy: return ["kind": "proxy"]
      case .direct: return ["kind": "direct"]
      case .server(let ref):
        let slot: Int
        if let overviewSlot {
          slot = overviewSlot
          serverSlots[ref] = overviewSlot
        } else if let existing = serverSlots[ref] {
          slot = existing
        } else {
          slot = serverSlots.count
          serverSlots[ref] = slot
        }
        return ["kind": "server", "slot": slot]
      case .group(let gid):
        let slot: Int
        if let overviewSlot {
          slot = overviewSlot
          groupSlots[gid] = overviewSlot
        } else if let existing = groupSlots[gid] {
          slot = existing
        } else {
          slot = groupSlots.count
          groupSlots[gid] = slot
        }
        return ["kind": "group", "slot": slot]
      case .unavailable(let reason):
        return ["kind": "unavailable", "reason": reason.rawValue]
      }
    }
    var effectiveRules: [[String: Any]] = []
    for (idx, rule) in policy.rules.enumerated() {
      switch rule {
      case .builtin(let action):
        let rid = "builtin:\(action)"
        if let norm = normalizedByRuleID[rid], (!norm.domains.isEmpty || !norm.ips.isEmpty) {
          effectiveRules.append([
            "id": rid,
            "target": ["kind": action],
            "domains": norm.domains,
            "ips": norm.ips,
            "origin": ["kind": "builtin", "action": action, "index": idx],
          ])
        }
      case .custom(let id, let rawDomains, let rawIps, let target):
        let norm = normalizedByRuleID[id]
        effectiveRules.append([
          "id": id,
          "target": encodeTarget(target, overviewSlot: norm?.targetSlot),
          "domains": norm?.domains ?? rawDomains,
          "ips": norm?.ips ?? rawIps,
          "origin": ["kind": "custom", "index": idx],
        ])
      case .managed(let sid, let target):
        if let state = managedLists[sid],
           state["state"] as? String == "ready",
           let rawDomains = state["domains"] as? [String], !rawDomains.isEmpty {
          let rid = "managed:\(sid)"
          let norm = normalizedByRuleID[rid]
          let domains = norm?.domains ?? rawDomains
          effectiveRules.append([
            "id": rid,
            "target": encodeTarget(target, overviewSlot: norm?.targetSlot),
            "domains": domains,
            "ips": [String](),
            "origin": ["kind": "managed", "sourceId": sid, "index": idx],
          ])
        }
      }
    }
    var routeModelV2: [String: Any] = [
      "version": 2,
      "rules": effectiveRules,
      "fallbackAction": (profile["GlobalProxy"] as? String) == "false" ? "direct" : "proxy",
      "domainStrategy": (profile["DomainStrategy"] as? String) ?? "IPIfNonMatch",
    ]
    if let dnsServers = legacyModel["dnsServers"] as? [Any], !dnsServers.isEmpty {
      routeModelV2["dnsServers"] = dnsServers
    }
    if let staticHosts = legacyModel["staticHosts"] as? [String: Any], !staticHosts.isEmpty {
      routeModelV2["staticHosts"] = staticHosts
    }
    if legacyModel["fakeDns"] as? Bool == true {
      routeModelV2["fakeDns"] = true
    }
    if let dnsPolicy = legacyModel["dnsPolicy"], !(dnsPolicy is NSNull) {
      routeModelV2["dnsPolicy"] = dnsPolicy
    }
    let data = try JSONSerialization.data(withJSONObject: routeModelV2, options: [.sortedKeys, .withoutEscapingSlashes])
    return UInt64(data.count)
  }

  func effectiveRouteModelBytes(
    profileID: String,
    policy: RoutingPolicyDocument,
    managedLists: [String: [String: Any]],
    overview: [String: Any]
  ) throws -> UInt64 {
    guard let record = catalog.profiles.first(where: { $0.id == profileID }) else {
      throw RoutingStoreError.notFound
    }
    guard let profile = try JSONSerialization.jsonObject(with: record.workingProfile) as? [String: Any],
          let legacyModel = try JSONSerialization.jsonObject(with: record.routeModel) as? [String: Any] else {
      throw RoutingStoreError.invalidCatalog
    }
    return try Self.effectiveRouteModelBytes(
      profile: profile,
      legacyModel: legacyModel,
      policy: policy,
      managedLists: managedLists,
      overview: overview
    )
  }

  func impactProfilesSnapshot() throws -> [[String: Any]] {
    var rows: [[String: Any]] = []
    for record in catalog.profiles {
      var entry: [String: Any] = ["id": record.id, "enabled": record.enabled]
      if let subID = record.providerSubscriptionID { entry["subscriptionId"] = subID }
      if let policy = record.policy {
        entry["policy"] = try RoutingDomainDecoder.encodeJSONObject(policy)
      }
      rows.append(entry)
      if record.providerProfile != nil, let subID = record.providerSubscriptionID {
        rows.append([
          "id": record.id,
          "enabled": record.enabled,
          "isProviderOriginal": true,
          "subscriptionId": subID,
        ])
      }
    }
    return rows
  }

  func sourceAssignmentsForImpact() -> [[String: Any]] {
    catalog.assignments.keys.sorted().compactMap { subID in
      guard let profileID = catalog.assignments[subID] else { return nil }
      return ["subscriptionId": subID, "profileId": profileID]
    }
  }

  func policyProfileEntriesForReconcile() throws -> [[String: Any]] {
    try catalog.profiles.compactMap { record in
      guard let policy = record.policy else { return nil }
      return ["id": record.id, "policy": try RoutingDomainDecoder.encodeJSONObject(policy)]
    }
  }

  func previewPolicyDependencyDigest(
    subscriptionID: String,
    nodeInfo: (PolicyServerRef) throws -> PolicyNodeDependencyInfo?
  ) throws -> String? {
    guard let record = enabledProfile(subscriptionID), let policy = record.policy else { return nil }
    let groupsByID = Dictionary(uniqueKeysWithValues: (catalog.policyGroups ?? []).map { ($0.id, $0) })
    let referencedGroupIDs = policy.referencedGroupIDs.sorted()
    let groups = referencedGroupIDs.compactMap { groupsByID[$0] }
    var serverRefs = Set(policy.referencedServers)
    for group in groups {
      for member in group.members { serverRefs.insert(member.server) }
    }
    let sortedRefs = serverRefs.sorted {
      ($0.subscriptionId, $0.nodeId) < ($1.subscriptionId, $1.nodeId)
    }
    let serverDependencies: [[String: Any]] = try sortedRefs.map { ref in
      if let info = try nodeInfo(ref) {
        return [
          "subscriptionId": ref.subscriptionId,
          "nodeId": ref.nodeId,
          "present": true,
          "outboundRef": info.outboundRef,
          "format": info.format,
          "ipPreference": info.ipPreference,
          "hidden": info.hidden,
          "identityDigest": info.identityDigest,
        ]
      }
      return ["subscriptionId": ref.subscriptionId, "nodeId": ref.nodeId, "present": false]
    }
    let payload: [String: Any] = [
      "policy": try RoutingDomainDecoder.encodeJSONObject(policy),
      "groups": try RoutingDomainDecoder.encodeJSONArray(groups),
      "servers": serverDependencies,
    ]
    let encoded = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
    return SHA256.hash(data: encoded).map { String(format: "%02x", $0) }.joined()
  }

  func resetPreview(id: String) throws -> [String: Any] {
    guard let record = catalog.profiles.first(where: { $0.id == id }),
          record.providerProfile != nil else { throw RoutingStoreError.notFound }
    var customRules = 0
    var managedBindings = 0
    if let policy = record.policy {
      for rule in policy.rules {
        switch rule {
        case .custom: customRules += 1
        case .managed(_, let target):
          switch target {
          case .server, .group, .unavailable: managedBindings += 1
          default: break
          }
        case .builtin: break
        }
      }
    }
    return [
      "profileId": id,
      "hasPolicy": record.policy != nil,
      "removedCustomRules": customRules,
      "removedManagedBindings": managedBindings,
    ]
  }

  func applyPolicyState(
    groups: [PolicyGroup],
    profilePolicies: [String: RoutingPolicyDocument?],
    bindings: [TrackedPolicyBinding],
    revision: UInt64,
    markEditedProfileIDs: Set<String> = [],
    persist: Bool = true
  ) throws {
    let previous = catalog
    let previousRevision = currentRevision
    do {
      catalog.policyGroups = groups.isEmpty ? nil : groups
      catalog.policyBindings = bindings.isEmpty ? nil : bindings
      for (profileID, policy) in profilePolicies {
        guard let index = catalog.profiles.firstIndex(where: { $0.id == profileID }) else {
          throw RoutingStoreError.notFound
        }
        let priorRecord = catalog.profiles[index]
        catalog.profiles[index].policy = policy
        if markEditedProfileIDs.contains(profileID) {
          catalog.profiles[index].edited = true
          catalog.profiles[index].updatedAt = now()
        }
        if let policy {
          try synchronizeWorkingProfileWithPolicy(index: index, policy: policy)
          if let profileObj = try JSONSerialization.jsonObject(with: catalog.profiles[index].workingProfile) as? [String: Any] {
            invalidateReduction(index: index, profile: profileObj, previous: priorRecord)
          }
        }
        catalog.profiles[index].publicationGeneration = UUID()
      }
      currentRevision = max(currentRevision, revision)
      if hasV2PolicyState || catalog.schemaVersion == 2 {
        catalog.schemaVersion = 2
        catalog.revision = currentRevision
        catalog.routingMutationRevision = currentRevision
      } else {
        catalog.schemaVersion = 1
        catalog.revision = nil
        catalog.routingMutationRevision = nil
      }
      if persist { try save() }
    } catch {
      catalog = previous
      currentRevision = previousRevision
      throw error
    }
  }

  private func synchronizeWorkingProfileWithPolicy(index: Int, policy: RoutingPolicyDocument) throws {
    guard var profile = try JSONSerialization.jsonObject(with: catalog.profiles[index].workingProfile) as? [String: Any] else {
      throw RoutingStoreError.invalidCatalog
    }
    var changed = false
    if let routeOrder = policy.builtinRouteOrder, profile["RouteOrder"] as? String != routeOrder {
      profile["RouteOrder"] = routeOrder
      changed = true
    }
    var boundManagedIDs: Set<String> = []
    for rule in policy.rules {
      if case .managed(let sourceID, let target) = rule {
        switch target {
        case .server, .group, .unavailable: boundManagedIDs.insert(sourceID)
        default: break
        }
      }
    }
    if !boundManagedIDs.isEmpty, var sources = profile["ManagedSources"] as? [[String: Any]] {
      for idx in sources.indices {
        if let sid = sources[idx]["id"] as? String, boundManagedIDs.contains(sid),
           sources[idx]["destination"] as? String != "block" {
          sources[idx]["destination"] = "block"
          changed = true
        }
      }
      profile["ManagedSources"] = sources
    }
    if changed {
      let encoded = try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys])
      let decoded = try RoutingDomainDecoder.decode(String(decoding: encoded, as: UTF8.self), keepSystemDns: true)
      guard let normalized = decoded.profile, let routeModel = decoded.routeModel else {
        throw RoutingStoreError.invalidImport
      }
      catalog.profiles[index].workingProfile = try JSONSerialization.data(withJSONObject: normalized, options: [.sortedKeys])
      catalog.profiles[index].routeModel = try JSONSerialization.data(withJSONObject: routeModel, options: [.sortedKeys])
      try rebuildManaged(index: index)
    }
  }

  func exportProfile(
    id: String,
    mode: String = "export",
    format: String = "json",
    acceptLoss: Bool = false,
    allowManagedSnapshot: Bool = false,
    hideURL: Bool = false,
    restrictedURLs: [String] = []
  ) throws -> [String: Any] {
    guard let record = catalog.profiles.first(where: { $0.id == id }),
          let profile = try JSONSerialization.jsonObject(with: record.workingProfile) as? [String: Any] else {
      throw RoutingStoreError.notFound
    }
    let cleanedProfile = profile.filter { !($0.value is NSNull) }
    var payload: [String: Any] = [
      "policyVersion": 1,
      "profile": cleanedProfile,
      "mode": mode,
      "format": format,
      "acceptLoss": acceptLoss,
      "allowManagedSnapshot": allowManagedSnapshot,
      "hideUrl": hideURL,
    ]
    if let policy = record.policy {
      payload["policy"] = try RoutingDomainDecoder.encodeJSONObject(policy)
    }
    let lists = try managedListStates(profileID: id)
    if !lists.isEmpty { payload["managedLists"] = lists }
    if !restrictedURLs.isEmpty { payload["restrictedUrls"] = restrictedURLs }
    return try RoutingDomainDecoder.exportRoutingProfile(payload)
  }

  func isProfileRestrictedLineage(id: String) -> Bool {
    catalog.profiles.first(where: { $0.id == id })?.restrictedLineage == true
  }

  func hasExcludedBackupRoutes(
    excludedSubscriptionIDs: Set<String>,
    validSubscriptionIDs: Set<String>? = nil
  ) -> Bool {
    catalog.profiles.contains { record in
      if record.restrictedLineage == true { return true }
      let derived = profileDerivedSubscriptionIDs(id: record.id)
      if derived.contains(where: excludedSubscriptionIDs.contains) { return true }
      if let validSubscriptionIDs, derived.contains(where: { !validSubscriptionIDs.contains($0) }) {
        return true
      }
      return false
    }
  }

  func profileDerivedSubscriptionIDs(id: String) -> [String] {
    guard let record = catalog.profiles.first(where: { $0.id == id }) else { return [] }
    var ids: [String] = []
    if let owner = record.providerSubscriptionID { ids.append(owner) }
    for derived in record.derivedFromSubscriptionIDs ?? [] where !ids.contains(derived) {
      ids.append(derived)
    }
    return ids
  }

  private func bumpRevisionForMutation() {
    if let txTarget = activeTransactionTargetRevision?() {
      currentRevision = max(currentRevision, txTarget)
      catalog.revision = currentRevision
    } else {
      let base = max(currentRevision, nextCoordinatedRevision?() ?? currentRevision)
      currentRevision = base + 1
      catalog.revision = currentRevision
    }
    if hasV2PolicyState || catalog.schemaVersion == 2 {
      catalog.schemaVersion = 2
      catalog.routingMutationRevision = currentRevision
    }
  }

  func persistCoordinatedRevision(_ revision: UInt64, recordRoutingMutation: Bool = true) throws {
    let target = max(currentRevision, revision)
    let priorMutationRev = catalog.routingMutationRevision ?? persistedRoutingRevision
    currentRevision = target
    if target > 0 { catalog.revision = target }
    if hasV2PolicyState || catalog.schemaVersion == 2 {
      catalog.routingMutationRevision = recordRoutingMutation ? target : priorMutationRev
    }
    try save(notifyRevision: false)
  }

  private func preparedForPersistence() -> RoutingCatalog {
    var snapshot = catalog
    if hasV2PolicyState || catalog.schemaVersion == 2 {
      snapshot.schemaVersion = 2
      snapshot.revision = currentRevision
      snapshot.routingMutationRevision = catalog.routingMutationRevision ?? currentRevision
    } else {
      snapshot.schemaVersion = 1
      snapshot.revision = currentRevision > 0 ? currentRevision : catalog.revision
      snapshot.routingMutationRevision = nil
      snapshot.policyGroups = nil
      snapshot.policyBindings = nil
    }
    return snapshot
  }

  func checkpoint() throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    return try encoder.encode(preparedForPersistence())
  }

  func backupCatalog(
    excludedSubscriptionIDs: Set<String> = [],
    validSubscriptionIDs: Set<String>? = nil
  ) throws -> [String: Any] {
    let keptProfiles = catalog.profiles.filter { record in
      if record.restrictedLineage == true { return false }
      let derived = profileDerivedSubscriptionIDs(id: record.id)
      if derived.contains(where: excludedSubscriptionIDs.contains) { return false }
      if let validSubscriptionIDs, derived.contains(where: { !validSubscriptionIDs.contains($0) }) {
        return false
      }
      return true
    }
    let keptIDs = Set(keptProfiles.map(\.id))
    let routes: [[String: Any]] = try keptProfiles.map { record in
      var result: [String: Any] = ["id": record.id, "enabled": record.enabled, "edited": record.edited,
        "profile": try JSONSerialization.jsonObject(with: record.workingProfile)]
      if let source = record.providerSubscriptionID, let original = record.providerProfile {
        result["providerSubscriptionId"] = source
        result["providerProfile"] = try JSONSerialization.jsonObject(with: original)
      }
      return result
    }
    let assignments = catalog.assignments.filter {
      !excludedSubscriptionIDs.contains($0.key) && keptIDs.contains($0.value)
    }
    return ["routes": routes, "assignments": assignments]
  }

  func backupExportCatalogV2(
    excludedSubscriptionIDs: Set<String>,
    validSubscriptionIDs: Set<String>? = nil
  ) throws -> [String: Any] {
    let routes: [[String: Any]] = try catalog.profiles.map { record in
      var result: [String: Any] = [
        "id": record.id,
        "enabled": record.enabled,
        "edited": record.edited,
        "profile": try JSONSerialization.jsonObject(with: record.workingProfile),
      ]
      if let source = record.providerSubscriptionID, let original = record.providerProfile {
        result["providerSubscriptionId"] = source
        result["providerProfile"] = try JSONSerialization.jsonObject(with: original)
      }
      if let policy = record.policy {
        result["policy"] = try RoutingDomainDecoder.encodeJSONObject(policy)
      }
      let derived = profileDerivedSubscriptionIDs(id: record.id)
      let knownDerived: [String]
      let hasMissingOwner: Bool
      if let validSubscriptionIDs {
        knownDerived = derived.filter { validSubscriptionIDs.contains($0) }
        hasMissingOwner = derived.contains { !validSubscriptionIDs.contains($0) }
      } else {
        knownDerived = derived
        hasMissingOwner = false
      }
      if !knownDerived.isEmpty {
        result["derivedFromSubscriptionIds"] = knownDerived
      }
      if record.restrictedLineage == true || hasMissingOwner ||
         knownDerived.contains(where: { excludedSubscriptionIDs.contains($0) }) {
        result["hideURL"] = true
      }
      return result
    }
    return [
      "routes": routes,
      "assignments": catalog.assignments,
      "policyGroups": try RoutingDomainDecoder.encodeJSONArray(catalog.policyGroups ?? []),
    ]
  }

  func stageBackupV2(
    routes: [[String: Any]],
    assignments: [String: String],
    policyGroups: [PolicyGroup],
    bindings: [TrackedPolicyBinding],
    manual: [String],
    revision: UInt64
  ) throws -> Data {
    let previous = catalog
    let previousRevision = currentRevision
    defer { catalog = previous; currentRevision = previousRevision }
    catalog = RoutingCatalog(schemaVersion: 1, profiles: [], assignments: [:])
    for entry in routes {
      guard let routeID = entry["id"] as? String,
            let enabled = entry["enabled"] as? Bool,
            let edited = entry["edited"] as? Bool,
            let raw = entry["profile"] as? [String: Any] else { throw RoutingStoreError.invalidImport }
      let decoded = try RoutingDomainDecoder.decode(
        String(decoding: JSONSerialization.data(withJSONObject: raw), as: UTF8.self),
        keepSystemDns: true
      )
      guard let profile = decoded.profile, let model = decoded.routeModel else { throw RoutingStoreError.invalidImport }
      var originalProfile: Data?, originalModel: Data?
      if let rawOrig = entry["providerProfile"] as? [String: Any] {
        let original = try RoutingDomainDecoder.decode(
          String(decoding: JSONSerialization.data(withJSONObject: rawOrig), as: UTF8.self)
        )
        guard let p = original.profile, let m = original.routeModel else { throw RoutingStoreError.invalidImport }
        originalProfile = try JSONSerialization.data(withJSONObject: p, options: [.sortedKeys])
        originalModel = try JSONSerialization.data(withJSONObject: m, options: [.sortedKeys])
      }
      let policy: RoutingPolicyDocument? = try entry["policy"].map {
        try RoutingDomainDecoder.decodeJSONObject(RoutingPolicyDocument.self, from: $0)
      }
      let hasGeo = ["Geoipurl", "Geositeurl"].contains { (profile[$0] as? String)?.isEmpty == false }
      catalog.profiles.append(RoutingRecord(
        id: routeID,
        name: profile["Name"] as? String ?? "Routing Profile",
        providerSubscriptionID: entry["providerSubscriptionId"] as? String,
        providerProfile: originalProfile,
        providerRouteModel: originalModel,
        workingProfile: try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys]),
        routeModel: try JSONSerialization.data(withJSONObject: model, options: [.sortedKeys]),
        edited: edited,
        enabled: enabled,
        updatedAt: Date(),
        geofileStatus: hasGeo ? "pending" : "ready",
        geoipURL: profile["Geoipurl"] as? String,
        geositeURL: profile["Geositeurl"] as? String,
        reductionStatus: "disabled",
        policy: policy
      ))
      try rebuildManaged(index: catalog.profiles.count - 1)
      if let policy {
        try synchronizeWorkingProfileWithPolicy(index: catalog.profiles.count - 1, policy: policy)
      }
    }
    catalog.assignments = assignments
    catalog.manualAssignments = manual.isEmpty ? nil : manual
    catalog.policyGroups = policyGroups.isEmpty ? nil : policyGroups
    catalog.policyBindings = bindings.isEmpty ? nil : bindings
    currentRevision = revision
    if hasV2PolicyState || catalog.schemaVersion == 2 {
      catalog.routingMutationRevision = revision
    }
    return try checkpoint()
  }

  func stageBackup(
    _ routes: [[String: Any]],
    routeIDs: [String: String],
    routeProviderMap: [String: String],
    assignments: [String: String],
    manualRoutingSourceIDs: [String] = []
  ) throws -> Data {
    let previous = catalog
    defer { catalog = previous }
    catalog = RoutingCatalog(schemaVersion: 1, profiles: [], assignments: [:])
    for entry in routes {
      guard let oldID = entry["id"] as? String, let id = routeIDs[oldID],
            let enabled = entry["enabled"] as? Bool, let edited = entry["edited"] as? Bool,
            let raw = entry["profile"] as? [String: Any] else { throw RoutingStoreError.invalidImport }
      // The user's own backup keeps the names its System DNS asks the network for; a provider's original has none.
      let decoded = try RoutingDomainDecoder.decode(String(decoding: JSONSerialization.data(withJSONObject: raw), as: UTF8.self), keepSystemDns: true)
      guard let profile = decoded.profile, let model = decoded.routeModel else { throw RoutingStoreError.invalidImport }
      var originalProfile: Data?, originalModel: Data?
      if let raw = entry["providerProfile"] as? [String: Any] {
        let original = try RoutingDomainDecoder.decode(String(decoding: JSONSerialization.data(withJSONObject: raw), as: UTF8.self))
        guard let profile = original.profile, let model = original.routeModel else { throw RoutingStoreError.invalidImport }
        originalProfile = try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys])
        originalModel = try JSONSerialization.data(withJSONObject: model, options: [.sortedKeys])
      }
      let hasGeo = ["Geoipurl", "Geositeurl"].contains { (profile[$0] as? String)?.isEmpty == false }
      catalog.profiles.append(RoutingRecord(id: id, name: profile["Name"] as? String ?? "Routing Profile",
        providerSubscriptionID: routeProviderMap[id],
        providerProfile: originalProfile, providerRouteModel: originalModel,
        workingProfile: try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys]),
        routeModel: try JSONSerialization.data(withJSONObject: model, options: [.sortedKeys]),
        edited: edited, enabled: enabled, updatedAt: Date(), geofileStatus: hasGeo ? "pending" : "ready",
        geoipURL: profile["Geoipurl"] as? String, geositeURL: profile["Geositeurl"] as? String,
        reductionStatus: "disabled"))
      try rebuildManaged(index: catalog.profiles.count - 1)
    }
    catalog.assignments = assignments
    catalog.manualAssignments = manualRoutingSourceIDs
    return try checkpoint()
  }

  func restore(_ checkpoint: Data, publishedRevision: String? = nil) throws {
    var restored = try JSONDecoder().decode(RoutingCatalog.self, from: checkpoint)
    try Self.validateCatalogSchema(restored)
    if let publishedRevision { restored.publishedRevision = publishedRevision }
    for index in restored.profiles.indices { restored.profiles[index].publicationGeneration = UUID() }
    let previous = catalog
    let previousRevision = currentRevision
    catalog = restored
    currentRevision = restored.revision ?? 0
    do { try save() } catch { catalog = previous; currentRevision = previousRevision; throw error }
  }

  /// New profile's save: one more local profile, under a free name when another has its name. It never replaces or
  /// assigns a profile, so a link that turns routing off or assigns its profile is refused. Returns the new ID.
  func create(_ content: String) throws -> String {
    // The user's own new profile: its System DNS names stay.
    let decoded = try RoutingDomainDecoder.decode(content, keepSystemDns: true)
    guard decoded.action != "off", !decoded.activate else { throw RoutingStoreError.invalidImport }
    let known = Set(catalog.profiles.map(\.id))
    _ = try importContent(content, selectedSubscriptionID: nil, asNew: true)
    guard let id = catalog.profiles.map(\.id).first(where: { !known.contains($0) }) else { throw RoutingStoreError.invalidImport }
    return id
  }

  func stageProvider(_ content: String, subscriptionID: String) throws -> Data {
    let previous = catalog
    let previousRevision = currentRevision
    defer { catalog = previous; currentRevision = previousRevision }
    try importProvider(content, subscriptionID: subscriptionID, persist: false)
    return try checkpoint()
  }

  /// A repeated import replaces the manual profile that has its name. `asNew` is the editor's "New profile",
  /// whose drafts all start under one name: it takes a free name instead, and keeps its System DNS names, which an
  /// imported profile cannot bring.
  func importContent(_ content: String, selectedSubscriptionID: String?, asNew: Bool = false) throws -> [String: Any] {
    let decoded = try RoutingDomainDecoder.decode(content, keepSystemDns: asNew)
    let previousCatalog = catalog
    let previousRevision = currentRevision
    if decoded.action == "off" {
      guard let selectedSubscriptionID else { throw RoutingStoreError.noSelectedSubscription }
      assignByUser(selectedSubscriptionID, nil)
      bumpRevisionForMutation()
      do { try save(notifyRevision: true) } catch {
        catalog = previousCatalog; currentRevision = previousRevision; throw error
      }
      return snapshot()
    }
    guard var profile = decoded.profile,
          let routeModel = decoded.routeModel else {
      throw RoutingStoreError.invalidImport
    }
    var name = (profile["Name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
      ?? "Routing Profile"
    // A same-name import must never silently overwrite local policy bindings (Plan §2.1).
    let protectedSameName = !asNew && catalog.profiles.contains {
      $0.providerSubscriptionID == nil && $0.name == name && $0.policy != nil
    }
    if asNew || protectedSameName {
      let base = name
      var suffix = 2
      while catalog.profiles.contains(where: { $0.name == name }) {
        name = "\(base) \(suffix)"
        suffix += 1
      }
      profile["Name"] = name
    }
    let profileData = try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys])
    let routeData = try JSONSerialization.data(withJSONObject: routeModel, options: [.sortedKeys])
    let id: String
    let previous: RoutingRecord?
    if !asNew, !protectedSameName, let index = catalog.profiles.firstIndex(where: {
      $0.providerSubscriptionID == nil && $0.name == name && $0.policy == nil
    }) {
      previous = catalog.profiles[index]
      id = catalog.profiles[index].id
      catalog.profiles[index].workingProfile = profileData
      catalog.profiles[index].routeModel = routeData
      catalog.profiles[index].edited = true
      catalog.profiles[index].enabled = true
      catalog.profiles[index].updatedAt = Date()
    } else {
      previous = nil
      id = UUID().uuidString.lowercased()
      catalog.profiles.append(RoutingRecord(
        id: id,
        name: name,
        providerSubscriptionID: nil,
        providerProfile: nil,
        providerRouteModel: nil,
        workingProfile: profileData,
        routeModel: routeData,
        edited: true,
        enabled: true,
        updatedAt: Date(),
        geofileStatus: "pending",
        geoipURL: profile["Geoipurl"] as? String,
        geositeURL: profile["Geositeurl"] as? String,
        lastGeoRefresh: nil,
        assetRevision: nil,
        reductionStatus: "disabled"
      ))
    }
    do {
      if decoded.activate {
        guard let selectedSubscriptionID else { throw RoutingStoreError.noSelectedSubscription }
        assignByUser(selectedSubscriptionID, id)
      }
      if let index = catalog.profiles.firstIndex(where: { $0.id == id }) {
        try rebuildManaged(index: index)
        if let previous { invalidateReduction(index: index, profile: profile, previous: previous) }
      }
      bumpRevisionForMutation()
      try save(notifyRevision: true)
      return snapshot()
    } catch {
      catalog = previousCatalog
      currentRevision = previousRevision
      throw error
    }
  }

  func importProvider(_ content: String, subscriptionID: String, persist: Bool = true) throws {
    let decoded = try RoutingDomainDecoder.decode(content)
    let previousCatalog = catalog
    let previousRevision = currentRevision
    if decoded.action == "off" {
      let assignedHasPolicy = catalog.assignments[subscriptionID]
        .flatMap { assignedID in catalog.profiles.first(where: { $0.id == assignedID }) }?
        .policy != nil
      if !isManual(subscriptionID: subscriptionID) && !assignedHasPolicy,
         catalog.assignments.removeValue(forKey: subscriptionID) != nil {
        if persist {
          bumpRevisionForMutation()
          do { try save(notifyRevision: true) } catch {
            catalog = previousCatalog; currentRevision = previousRevision; throw error
          }
        }
      }
      return
    }
    guard let profile = decoded.profile,
          let routeModel = decoded.routeModel else {
      throw RoutingStoreError.invalidImport
    }
    let name = (profile["Name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
      ?? "Routing Profile"
    let profileData = try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys])
    let routeData = try JSONSerialization.data(withJSONObject: routeModel, options: [.sortedKeys])
    var previous: RoutingRecord?
    do {
      if let index = catalog.profiles.firstIndex(where: {
        $0.providerSubscriptionID == subscriptionID
      }) {
        previous = catalog.profiles[index]
        catalog.profiles[index].providerProfile = profileData
        catalog.profiles[index].providerRouteModel = routeData
        catalog.profiles[index].updatedAt = Date()
        if !catalog.profiles[index].edited && catalog.profiles[index].policy == nil {
          catalog.profiles[index].name = name
          catalog.profiles[index].workingProfile = profileData
          catalog.profiles[index].routeModel = routeData
        }
      } else {
        let id = UUID().uuidString.lowercased()
        catalog.profiles.append(RoutingRecord(
          id: id,
          name: name,
          providerSubscriptionID: subscriptionID,
          providerProfile: profileData,
          providerRouteModel: routeData,
          workingProfile: profileData,
          routeModel: routeData,
          edited: false,
          enabled: true,
          updatedAt: Date(),
          geofileStatus: "pending",
          geoipURL: profile["Geoipurl"] as? String,
          geositeURL: profile["Geositeurl"] as? String,
          lastGeoRefresh: nil,
          assetRevision: nil,
          reductionStatus: "disabled"
        ))
        if catalog.assignments[subscriptionID] == nil, !isManual(subscriptionID: subscriptionID) {
          catalog.assignments[subscriptionID] = id
        }
      }
      for index in catalog.profiles.indices where catalog.profiles[index].providerSubscriptionID == subscriptionID {
        try rebuildManaged(index: index)
        if let previous, !previous.edited && previous.policy == nil {
          invalidateReduction(index: index, profile: profile, previous: previous)
        }
      }
      if persist {
        bumpRevisionForMutation()
        try save(notifyRevision: true)
      }
    } catch {
      catalog = previousCatalog
      currentRevision = previousRevision
      throw error
    }
  }

  func update(id: String, content: String, discardRemovedPolicyRules: Bool = false) throws -> [String: Any] {
    guard let index = catalog.profiles.firstIndex(where: { $0.id == id }) else {
      throw RoutingStoreError.notFound
    }
    // The editor's save: the user's own System DNS names stay.
    let decoded = try RoutingDomainDecoder.decode(content, keepSystemDns: true)
    guard decoded.action == "add", var profile = decoded.profile,
          let routeModel = decoded.routeModel else {
      throw RoutingStoreError.invalidImport
    }
    let name = (profile["Name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
      ?? "Routing Profile"
    let previous = catalog.profiles[index]
    let previousCatalog = catalog
    let previousRevision = currentRevision
    do {
      if var existingPolicy = catalog.profiles[index].policy {
        let rawSources = profile["ManagedSources"] as? [[String: Any]] ?? []
        let nonDNSSourceIDs = rawSources.compactMap { entry -> String? in
          guard entry["destination"] as? String != "dns" else { return nil }
          return entry["id"] as? String
        }
        let nonDNSSet = Set(nonDNSSourceIDs)
        var removedBoundManaged = false
        var filteredRules: [PolicyRule] = []
        var seenManaged: Set<String> = []
        for rule in existingPolicy.rules {
          if case .managed(let sourceID, let target) = rule {
            if !nonDNSSet.contains(sourceID) {
              switch target {
              case .server, .group, .unavailable: removedBoundManaged = true
              default: break
              }
              continue
            }
            seenManaged.insert(sourceID)
          }
          filteredRules.append(rule)
        }
        if removedBoundManaged && !discardRemovedPolicyRules {
          throw RoutingStoreError.policy(PolicyDomainError(code: "policy_reference_missing", reason: "managedSourceRemoved"))
        }
        for entry in rawSources where entry["destination"] as? String != "dns" {
          guard let sourceID = entry["id"] as? String, !seenManaged.contains(sourceID) else { continue }
          let target: PolicyTarget
          switch entry["destination"] as? String {
          case "direct": target = .direct
          case "proxy": target = .proxy
          default: target = .block
          }
          filteredRules.append(.managed(sourceId: sourceID, target: target))
        }
        existingPolicy.rules = filteredRules
        if let routeOrder = existingPolicy.builtinRouteOrder {
          profile["RouteOrder"] = routeOrder
        }
        catalog.profiles[index].policy = existingPolicy
        if var bindings = catalog.policyBindings {
          bindings.removeAll { binding in
            if case .managedRule(let pid, let sid) = binding.locator, pid == id, !nonDNSSet.contains(sid) {
              return true
            }
            return false
          }
          catalog.policyBindings = bindings.isEmpty ? nil : bindings
        }
      }
      catalog.profiles[index].name = name
      catalog.profiles[index].workingProfile = try JSONSerialization.data(
        withJSONObject: profile,
        options: [.sortedKeys]
      )
      catalog.profiles[index].routeModel = try JSONSerialization.data(
        withJSONObject: routeModel,
        options: [.sortedKeys]
      )
      catalog.profiles[index].edited = true
      catalog.profiles[index].updatedAt = Date()
      try rebuildManaged(index: index)
      if let syncedPolicy = catalog.profiles[index].policy {
        try synchronizeWorkingProfileWithPolicy(index: index, policy: syncedPolicy)
      }
      let finalProfile = (try? JSONSerialization.jsonObject(with: catalog.profiles[index].workingProfile) as? [String: Any]) ?? profile
      invalidateReduction(index: index, profile: finalProfile, previous: previous)
      bumpRevisionForMutation()
      try save(notifyRevision: true)
      return snapshot()
    } catch {
      catalog = previousCatalog
      currentRevision = previousRevision
      throw error
    }
  }

  private func invalidateReduction(index: Int, profile: [String: Any], previous: RoutingRecord) {
    let oldProfile = (try? JSONSerialization.jsonObject(with: previous.workingProfile)) as? [String: Any] ?? [:]
    func reduced(_ value: [String: Any]) -> Bool {
      value["UseChunkFiles"] as? Bool == true || value["UseChunkFiles"] as? String == "true"
    }
    guard catalog.profiles[index].routeModel != previous.routeModel ||
      profile["Geoipurl"] as? String != previous.geoipURL ||
      profile["Geositeurl"] as? String != previous.geositeURL ||
      reduced(profile) != reduced(oldProfile) else { return }
    catalog.profiles[index].publicationGeneration = UUID()
    catalog.profiles[index].geoipURL = profile["Geoipurl"] as? String
    catalog.profiles[index].geositeURL = profile["Geositeurl"] as? String
    catalog.profiles[index].geofileStatus = "pending"
    // The active plan keeps its usable revision until preparation succeeds.
  }

  func duplicate(id: String) throws -> [String: Any] {
    guard let source = catalog.profiles.first(where: { $0.id == id }) else {
      throw RoutingStoreError.notFound
    }
    var copy = source
    copy.id = UUID().uuidString.lowercased()
    copy.name = "\(source.name) Copy"
    if var profile = try JSONSerialization.jsonObject(with: copy.workingProfile) as? [String: Any] {
      profile["Name"] = copy.name
      copy.workingProfile = try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys])
    }
    // Track source subscription lineage so Hide-Url backup/export sanitization excludes derivatives (Plan §3.4).
    let derived = profileDerivedSubscriptionIDs(id: source.id)
    copy.derivedFromSubscriptionIDs = derived.isEmpty ? nil : derived
    if source.restrictedLineage == true || derived.contains(where: { isSubscriptionRestricted($0) }) {
      copy.restrictedLineage = true
    }
    copy.providerSubscriptionID = nil
    copy.providerProfile = nil
    copy.providerRouteModel = nil
    copy.edited = true
    copy.updatedAt = Date()
    var ruleIDMap: [String: String] = [:]
    if var policy = copy.policy {
      policy.rules = policy.rules.map { rule in
        if case .custom(let oldRuleID, let domains, let ips, let target) = rule {
          let newRuleID = UUID().uuidString.lowercased()
          ruleIDMap[oldRuleID] = newRuleID
          return .custom(id: newRuleID, domains: domains, ips: ips, target: target)
        }
        return rule
      }
      copy.policy = policy
    }
    let previous = catalog
    let previousRevision = currentRevision
    catalog.profiles.append(copy)
    if let existingBindings = catalog.policyBindings {
      var extraBindings: [TrackedPolicyBinding] = []
      for binding in existingBindings {
        switch binding.locator {
        case .customRule(let pid, let rid) where pid == source.id:
          if let newRID = ruleIDMap[rid] {
            var cloned = binding
            cloned.locator = .customRule(profileId: copy.id, ruleId: newRID)
            extraBindings.append(cloned)
          }
        case .managedRule(let pid, let sid) where pid == source.id:
          var cloned = binding
          cloned.locator = .managedRule(profileId: copy.id, sourceId: sid)
          extraBindings.append(cloned)
        default: break
        }
      }
      if !extraBindings.isEmpty {
        catalog.policyBindings = existingBindings + extraBindings
      }
    }
    bumpRevisionForMutation()
    do { try save(notifyRevision: true) } catch { catalog = previous; currentRevision = previousRevision; throw error }
    var result = snapshot()
    result["duplicatedId"] = copy.id
    return result
  }

  func delete(id: String) throws -> [String: Any] {
    guard let index = catalog.profiles.firstIndex(where: { $0.id == id }) else {
      throw RoutingStoreError.notFound
    }
    let previous = catalog
    let previousRevision = currentRevision
    catalog.profiles.remove(at: index)
    catalog.assignments = catalog.assignments.filter { $0.value != id }
    removePolicyBindings(forProfileIDs: [id])
    bumpRevisionForMutation()
    do { try save(notifyRevision: true) } catch { catalog = previous; currentRevision = previousRevision; throw error }
    return snapshot()
  }

  func removeSubscription(id: String, restricted: Bool? = nil) throws {
    let previous = catalog
    let previousRevision = currentRevision
    let ownerRestricted = restricted ?? isSubscriptionRestricted(id)
    let removed = Set(catalog.profiles.filter { $0.providerSubscriptionID == id }.map(\.id))
    catalog.profiles.removeAll { removed.contains($0.id) }
    for idx in catalog.profiles.indices {
      if var derived = catalog.profiles[idx].derivedFromSubscriptionIDs, derived.contains(id) {
        if ownerRestricted { catalog.profiles[idx].restrictedLineage = true }
        derived.removeAll { $0 == id }
        catalog.profiles[idx].derivedFromSubscriptionIDs = derived.isEmpty ? nil : derived
      }
    }
    catalog.assignments = catalog.assignments.filter { $0.key != id && !removed.contains($0.value) }
    catalog.manualAssignments?.removeAll { $0 == id }
    removePolicyBindings(forProfileIDs: removed)
    if !staging { bumpRevisionForMutation() }
    do { try save(notifyRevision: !staging) } catch { catalog = previous; currentRevision = previousRevision; throw error }
  }

  private func removePolicyBindings(forProfileIDs ids: Set<String>) {
    guard !ids.isEmpty, var bindings = catalog.policyBindings else { return }
    bindings.removeAll { binding in
      switch binding.locator {
      case .customRule(let pid, _), .managedRule(let pid, _): return ids.contains(pid)
      case .groupMember: return false
      }
    }
    catalog.policyBindings = bindings.isEmpty ? nil : bindings
  }

  func reset(id: String) throws -> [String: Any] {
    guard let index = catalog.profiles.firstIndex(where: { $0.id == id }),
          let providerProfile = catalog.profiles[index].providerProfile,
          let providerRouteModel = catalog.profiles[index].providerRouteModel else {
      throw RoutingStoreError.notFound
    }
    let previousCatalog = catalog
    let previousRevision = currentRevision
    let previous = catalog.profiles[index]
    do {
      catalog.profiles[index].workingProfile = providerProfile
      catalog.profiles[index].routeModel = providerRouteModel
      guard let profile = try JSONSerialization.jsonObject(with: providerProfile) as? [String: Any]
      else { throw RoutingStoreError.invalidCatalog }
      catalog.profiles[index].name = (profile["Name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        ?? "Routing Profile"
      catalog.profiles[index].policy = nil
      catalog.profiles[index].edited = false
      catalog.profiles[index].updatedAt = Date()
      removePolicyBindings(forProfileIDs: [id])
      try rebuildManaged(index: index)
      invalidateReduction(index: index, profile: profile, previous: previous)
      bumpRevisionForMutation()
      try save(notifyRevision: true)
      return snapshot()
    } catch {
      catalog = previousCatalog
      currentRevision = previousRevision
      throw error
    }
  }

  func setEnabled(id: String, enabled: Bool) throws -> [String: Any] {
    guard let index = catalog.profiles.firstIndex(where: { $0.id == id }) else {
      throw RoutingStoreError.notFound
    }
    let previous = catalog
    let previousRevision = currentRevision
    catalog.profiles[index].enabled = enabled
    catalog.profiles[index].publicationGeneration = UUID()
    bumpRevisionForMutation()
    do { try save(notifyRevision: true) } catch { catalog = previous; currentRevision = previousRevision; throw error }
    return snapshot()
  }

  func assign(subscriptionID: String, profileID: String?, enable: Bool = false) throws -> [String: Any] {
    let previous = catalog
    let previousRevision = currentRevision
    if let profileID {
      guard let index = catalog.profiles.firstIndex(where: { $0.id == profileID }) else {
        throw RoutingStoreError.notFound
      }
      if enable {
        catalog.profiles[index].enabled = true
        catalog.profiles[index].updatedAt = Date()
      }
    }
    assignByUser(subscriptionID, profileID)
    bumpRevisionForMutation()
    do { try save(notifyRevision: true) } catch { catalog = previous; currentRevision = previousRevision; throw error }
    return snapshot()
  }

  func isManual(subscriptionID: String) -> Bool { catalog.manualAssignments?.contains(subscriptionID) == true }

  private func assignByUser(_ subscriptionID: String, _ profileID: String?) {
    catalog.assignments[subscriptionID] = profileID
    if !isManual(subscriptionID: subscriptionID) { catalog.manualAssignments = (catalog.manualAssignments ?? []) + [subscriptionID] }
  }

  func runtimeRevision(subscriptionID: String?) throws -> RuntimeRoutingRevision? {
    guard let subscriptionID,
          let profileID = catalog.assignments[subscriptionID],
          let profile = catalog.profiles.first(where: { $0.id == profileID }),
          profile.enabled else { return nil }
    guard profile.routeModel.count <= Self.maxRouteModelBytes else { throw RoutingStoreError.routeModelTooLarge }
    // Callers ask on every poll and a model may be megabytes: one is hashed again only after it changed.
    let digest: String
    if let kept = modelDigests[profileID], kept.model == profile.routeModel { digest = kept.digest } else {
      digest = SHA256.hash(data: profile.routeModel).map { String(format: "%02x", $0) }.joined()
      modelDigests = modelDigests.filter { key, _ in catalog.profiles.contains { $0.id == key } }
      modelDigests[profileID] = (profile.routeModel, digest)
    }
    let name = "route-model-\(digest).json"
    let url = revisionsURL.appendingPathComponent(name, isDirectory: false)
    if !FileManager.default.fileExists(atPath: url.path) {
      try profile.routeModel.write(to: url, options: [.atomic])
    }
    return RuntimeRoutingRevision(
      name: name,
      digest: digest,
      assetRevision: profile.assetRevision
    )
  }

  /// The profile that is on for a subscription's servers.
  private func enabledProfile(_ subscriptionID: String) -> RoutingRecord? {
    guard let id = catalog.assignments[subscriptionID], let profile = catalog.profiles.first(where: { $0.id == id }),
          profile.enabled else { return nil }
    return profile
  }

  private nonisolated static func decodeRouteModel(_ data: Data, policy: RoutingPolicyDocument? = nil) throws -> [String: Any] {
    guard var object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw RoutingStoreError.invalidImport
    }
    if let policy {
      var rules = object["rules"] as? [Any] ?? []
      for rule in policy.rules {
        if case .custom(_, let domains, let ips, let target) = rule {
          let action: String
          switch target {
          case .direct: action = "direct"
          case .block: action = "block"
          case .proxy, .server, .group, .unavailable: action = "proxy"
          }
          rules.append(["action": action, "domains": domains, "ips": ips])
        }
      }
      object["rules"] = rules
    }
    return object
  }

  /// Whether the rules of a server of `subscriptionID` find in the geofiles of `own`'s tunnel what they find in their
  /// own profile's: the core of that tunnel holds the server as a tunnel of its own, under its own rules, and reads
  /// one copy of the geofiles for all it holds. They do when both profiles take the files from the same links, the
  /// server's own were prepared for the lists its rules name now, `own`'s reduced files were made with those lists,
  /// and each of them is in both profiles' files or in neither: a profile's files keep the lists of the others over
  /// the same links (`otherSelectors`), with an empty one for a list the link's file lacks, where a rule matches
  /// nothing and a negated one everything.
  func sameLists(subscriptionID: String, as own: String) -> Bool {
    let held = enabledProfile(own), its = enabledProfile(subscriptionID)
    if held?.id == its?.id { return true }
    func links(_ profile: RoutingRecord?) -> [String] { [profile?.geoipURL ?? "", profile?.geositeURL ?? ""] }
    guard links(held) == links(its) else { return false }
    guard let its else { return true }
    guard its.geofileStatus == "ready" else { return false }
    // Its servers' own rules, as its files' preparation read them: of the servers it has now. Their configs are read
    // only after one changed, as a preparation reads them (prepareAssets).
    guard serverRefs(assignedSubscriptions(its.id)) == (its.serverGeodataRefs ?? []) ||
          (try? serverSelectors(its.id)) == (its.serverGeodata ?? []) else { return false }
    guard let named = try? RoutingDomainDecoder.geodataRequirements(
      routeModel: Self.decodeRouteModel(its.routeModel, policy: its.policy),
      servers: its.serverGeodata ?? [],
      includeRelated: false
    ) else { return false }
    // Without lists to read its rules find the same in any files, and in none.
    if !named.hasExternal && named.lists.isEmpty { return true }
    // The files `own`'s tunnel has: made for the rules it has now, and when reduced, holding the lists they were made
    // for and no other, which are the profile's own and the other profiles' of that time.
    guard let held, held.geofileStatus == "ready" else { return false }
    // Files fetched at different times from the same link can hold different entries for the same list name:
    // require matching source-file digests before sharing across different asset revisions.
    let wantedFiles: [String] = [("geoip", held.geoipURL), ("geosite", held.geositeURL)].compactMap { name, url in
      url?.isEmpty == false ? name : nil
    }
    if !wantedFiles.isEmpty {
      let sameOriginal = held.originalAssetRevision != nil && held.originalAssetRevision == its.originalAssetRevision
      if !sameOriginal {
        guard let heldDigests = held.originalGeofileDigests, let itsDigests = its.originalGeofileDigests,
              wantedFiles.allSatisfy({ name in
                guard let a = heldDigests[name], !a.isEmpty, let b = itsDigests[name], !b.isEmpty else { return false }
                return a == b
              }) else { return false }
      }
    }
    if held.reductionStatus == "ready" {
      if named.hasExternal { return false }
      guard let heldRequirements = try? RoutingDomainDecoder.geodataRequirements(
        routeModel: Self.decodeRouteModel(held.routeModel, policy: held.policy),
        servers: (held.serverGeodata ?? []) + (held.otherGeodata ?? []),
        includeRelated: false
      ) else { return false }
      if !named.lists.isSubset(of: heldRequirements.lists) { return false }
    }
    // The lists only one of the two profiles' files have.
    return named.lists.isDisjoint(with: Set(held.skippedGeodata ?? []).symmetricDifference(its.skippedGeodata ?? []))
  }

  /// The lists the other profiles that are on name over the geofile links of profile `id`: its files keep them, for
  /// the servers of those profiles that a core under this one holds behind its own (`sameLists`). None of them is
  /// needed here, and each is asked for by its name alone: a preparation refuses files that lack a list a rule
  /// negates, and this profile's must not fail for another's rule. Each related profile is queried individually so
  /// large multi-profile catalogs stay well below `elarni-domain`'s 64 MiB request limit.
  private func otherSelectors(_ id: String) -> [String] {
#if os(macOS)
    guard let record = catalog.profiles.first(where: { $0.id == id }), record.enabled else { return [] }
    let links = [record.geoipURL ?? "", record.geositeURL ?? ""]
    var lists: Set<String> = []
    for other in catalog.profiles where other.enabled && other.id != record.id &&
      [other.geoipURL ?? "", other.geositeURL ?? ""] == links {
      guard let model = try? Self.decodeRouteModel(other.routeModel, policy: other.policy),
            let req = try? RoutingDomainDecoder.geodataRequirements(
              routeModel: model,
              servers: other.serverGeodata ?? [],
              includeRelated: false
            ) else { continue }
      lists.formUnion(req.lists)
    }
    return lists.sorted()
#else
    // The iPhone's extension holds a backup under other rules only when its rules find in the selected server's
    // files what they find in their own (`sameLists`): lists kept for the others would be read into its memory.
    return []
#endif
  }

  // The caller must first stop the provider and retain its persisted plan.
  func reclaimUnusedFiles(routeNames: Set<String>, assetRevisions: Set<String>) throws {
    let keptRoutes = routeNames.union(catalog.profiles.map {
      "route-model-" + SHA256.hash(data: $0.routeModel).map { String(format: "%02x", $0) }.joined() + ".json"
    })
    let keptAssets = assetRevisions
      .union(catalog.profiles.flatMap { [$0.assetRevision, $0.originalAssetRevision].compactMap { $0 } })
      .union(pendingAssetRevisions.values.flatMap { $0 })
    let keys: Set<URLResourceKey> = [.isRegularFileKey, .isSymbolicLinkKey]
    for url in try FileManager.default.contentsOfDirectory(at: revisionsURL, includingPropertiesForKeys: Array(keys), options: [.skipsHiddenFiles]) {
      let name = url.lastPathComponent
      guard !keptRoutes.contains(name) else { continue }
      let values = try url.resourceValues(forKeys: keys)
      guard values.isSymbolicLink != true, values.isRegularFile == true,
            name.hasPrefix("route-model-"), name.hasSuffix(".json") else { continue }
      let digest = name.dropFirst("route-model-".count).dropLast(".json".count)
      guard digest.count == 64, digest.allSatisfy(\.isHexDigit) else { continue }
      try FileManager.default.removeItem(at: url)
    }
    try RoutingResourceFetcher.retireRoutingAssets(root: assetsURL, keep: keptAssets.sorted(), legacyUUID: true)
  }

  /// Whether the routes a probe would get leave every connection to the proxy, which nested probes need; nil
  /// without routes. Kept per route revision: a status poll asks every few seconds, and the answer otherwise
  /// costs the stored model read, hashed and parsed.
  func runtimeProbeProxiesAll(subscriptionID: String) throws -> Bool? {
    guard let revision = try runtimeRevision(subscriptionID: subscriptionID) else { return nil }
    if let kept = probePolicies[revision.digest] {
      // The answer holds for the model; a probe would still fail without its geofiles.
      if let assets = revision.assetRevision { _ = try assetDirectory(assets) }
      return kept
    }
    guard let routes = try runtimeProbeConfiguration(subscriptionID: subscriptionID).routes else { return nil }
    let proxiesAll = routes["fallbackAction"] as? String == "proxy" && (routes["rules"] as? [[String: Any]])?.isEmpty == true
    if probePolicies.count >= 16 { probePolicies.removeAll() }
    probePolicies[revision.digest] = proxiesAll
    return proxiesAll
  }
  private var probePolicies: [String: Bool] = [:]
  private var modelDigests: [String: (model: Data, digest: String)] = [:]

  nonisolated static func isHexAssetRevision(_ value: String) -> Bool {
    AssetRevision.isHex(value)
  }

  nonisolated static func isLegacyUUIDAssetRevision(_ value: String) -> Bool {
    AssetRevision.isLegacyUUID(value)
  }

  nonisolated static func isValidAssetRevision(_ value: String) -> Bool {
    AssetRevision.isValid(value)
  }

  nonisolated static func normalizeReductionStatus(_ raw: String?) -> String? {
    switch raw {
    case nil: return "disabled"
    case "ready", "disabled", "fullFileFallback": return raw
    case "reduced": return "ready"
    case let value? where value.hasPrefix("Using complete files"): return "fullFileFallback"
    case let value? where value.hasPrefix("Awaiting"): return nil
    default: return raw
    }
  }

  private nonisolated static func randomHexRevision() throws -> String {
    var bytes = [UInt8](repeating: 0, count: 32)
    guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
      throw RoutingStoreError.invalidCatalog
    }
    return bytes.map { String(format: "%02x", $0) }.joined()
  }

  private func assetDirectory(_ revision: String) throws -> String {
    guard Self.isValidAssetRevision(revision) else { throw RoutingStoreError.invalidCatalog }
    let url = assetsURL.appendingPathComponent(revision, isDirectory: true)
    var isDirectory: ObjCBool = false
    guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory),
          isDirectory.boolValue else { throw RoutingStoreError.invalidCatalog }
    return url.path
  }

  func runtimeProbeConfiguration(subscriptionID: String) throws
    -> (routes: [String: Any]?, assetDirectory: String?) {
    guard let revision = try runtimeRevision(subscriptionID: subscriptionID) else {
      return (nil, nil)
    }
    let data = try Data(contentsOf: revisionsURL.appendingPathComponent(revision.name))
    guard data.count <= 8 * 1024 * 1024,
          SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == revision.digest,
          let routes = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw RoutingStoreError.invalidCatalog
    }
    let directory = try revision.assetRevision.map { try assetDirectory($0) }
    return (routes, directory)
  }

  func refreshGeofiles(id: String, force: Bool = false, file: String? = nil) async throws -> [String: Any] {
    try await refreshGeofiles(id: id, force: force, file: file, publish: publishManaged)
  }

  private func requiredGeofileNames(for record: RoutingRecord) -> [String] {
    var files: [String] = []
    if let url = record.geoipURL, !url.isEmpty { files.append("geoip.dat") }
    if let url = record.geositeURL, !url.isEmpty { files.append("geosite.dat") }
    return files
  }

  private func assetDirectoryPresent(_ revision: String, requiredFiles: [String]) -> Bool {
    guard let path = try? assetDirectory(revision) else { return false }
    let base = URL(fileURLWithPath: path, isDirectory: true)
    return requiredFiles.allSatisfy { FileManager.default.fileExists(atPath: base.appendingPathComponent($0).path) }
  }

  private func originalAssetDirectoryPresent(_ revision: String, requiredFiles: [String]) -> Bool {
    guard let path = try? assetDirectory(revision) else { return false }
    let base = URL(fileURLWithPath: path, isDirectory: true)
    if Self.isHexAssetRevision(revision) {
      return requiredFiles.allSatisfy { file in
        let stem = file.hasSuffix(".dat") ? String(file.dropLast(4)) : file
        return FileManager.default.fileExists(atPath: base.appendingPathComponent(stem + ".original.dat").path)
      }
    }
    return requiredFiles.allSatisfy { FileManager.default.fileExists(atPath: base.appendingPathComponent($0).path) }
  }

  @discardableResult
  private func reconcileMissingAssets(at index: Int) -> Bool {
    var record = catalog.profiles[index]
    let requiredFiles = requiredGeofileNames(for: record)
    var changed = false
    if let rev = record.assetRevision, !assetDirectoryPresent(rev, requiredFiles: requiredFiles) {
      record.assetRevision = nil
      changed = true
    }
    if let orig = record.originalAssetRevision, !originalAssetDirectoryPresent(orig, requiredFiles: requiredFiles) {
      record.originalAssetRevision = nil
      record.originalGeofileDigests = nil
      record.geoipValidators = nil
      record.geositeValidators = nil
      changed = true
    }
    if !requiredFiles.isEmpty && record.assetRevision == nil {
      if record.geofileStatus == "ready" {
        record.geofileStatus = "pending"
        changed = true
      }
      if record.originalAssetRevision == nil && record.lastGeoRefresh != nil {
        record.lastGeoRefresh = nil
        changed = true
      }
    }
    if changed { catalog.profiles[index] = record }
    return changed
  }

  private func reconcileAllMissingAssets() throws {
    var changed = false
    for index in catalog.profiles.indices {
      if reconcileMissingAssets(at: index) { changed = true }
    }
    if changed { try save() }
  }

  // Called inside the existing catalog transaction, before changing the active plan.
  func prepareAssets(subscriptionID: String?) async throws {
    guard let subscriptionID else { return }
    for pass in 0..<2 {
      guard let id = catalog.assignments[subscriptionID],
            let index = catalog.profiles.firstIndex(where: { $0.id == id }),
            catalog.profiles[index].enabled else { return }
      // Reconcile missing on-disk Assets/ before checking readiness (e.g. restored backup or removed directory).
      if !refreshingGeofiles.contains(id), reconcileMissingAssets(at: index) {
        try save()
      }
      let record = catalog.profiles[index]
      // Servers whose own rules name other codes need the geofiles reduced again. Their configs
      // are read only after one changed, so connecting reads no secrets of servers it does not use.
      var reapply = false
      let refs = serverRefs(assignedSubscriptions(id))
      if record.geofileStatus == "ready", record.originalAssetRevision != nil, !refreshingGeofiles.contains(id),
         refs != (record.serverGeodataRefs ?? []) {
        reapply = try serverSelectors(id) != (record.serverGeodata ?? [])
        if !reapply, let index = catalog.profiles.firstIndex(where: { $0.id == id }) {
          catalog.profiles[index].serverGeodataRefs = refs
          try save()
        }
      }
      // The other profiles over the same links name other lists than the files were made for.
      if record.geofileStatus == "ready", record.originalAssetRevision != nil, !refreshingGeofiles.contains(id),
         otherSelectors(id) != (record.otherGeodata ?? []) { reapply = true }
      // Also retry a failed profile that still lacks any usable asset revision (e.g. after backup restore).
      let missingAssets = !requiredGeofileNames(for: record).isEmpty && record.assetRevision == nil
      guard record.geofileStatus == "pending" || missingAssets || reapply else { return }
      if let job = geofileJobs[id] {
        // An in-flight download for an earlier profile generation is obsolete and must not block or publish.
        guard job.generation == record.publicationGeneration else { throw RoutingStoreError.invalidImport }
        try await joinGeofileJob(job, id: id) { candidate in
          try self.publish(candidate)
        }
        if pass == 0 { continue }
        return
      }
      guard !refreshingGeofiles.contains(id) else { throw RoutingStoreError.invalidImport }
      _ = try await refreshGeofiles(id: id, force: false, file: nil, reapply: reapply) { candidate in
        try self.publish(candidate)
      }
      return
    }
  }

  private func serverSelectors(_ id: String) throws -> [String] {
    let configs = try serverConfigs(assignedSubscriptions(id))
    guard !configs.isEmpty else { return [] }
    return try RoutingDomainDecoder.geodataRequirements(
      routeModel: [:],
      servers: configs,
      includeRelated: false
    ).selectors
  }

  private func assignedSubscriptions(_ id: String) -> [String] {
    catalog.assignments.filter { $0.value == id }.map(\.key).sorted()
  }

  private func recordGeofileFailure(id: String, generation: UUID?, error: Error) {
    geofileRetryAfter[id] = now().addingTimeInterval(15 * 60)
    if let currentIndex = catalog.profiles.firstIndex(where: { $0.id == id }),
       catalog.profiles[currentIndex].publicationGeneration == generation {
      catalog.profiles[currentIndex].geofileStatus = "failed"
      catalog.profiles[currentIndex].geofileError = "Refresh failed; the previous usable revision is retained."
      if case RoutingStoreError.missingGeodata(let missing) = error {
        catalog.profiles[currentIndex].geofileError = "Proxy rules and servers need codes the geofiles lack: " +
          "\(missing.joined(separator: ", ")). Fix the profile or its geofile links."
      }
      if case RoutingStoreError.geofileTooLarge = error { catalog.profiles[currentIndex].geofileError = Self.geofileTooLargeMessage }
      try? save()
    }
  }

  private func finishGeofileJob(_ job: GeofileJob, id: String, outcome: Result<ManagedCandidate?, Error>) {
    job.result = outcome
    job.task = nil
    refreshingGeofiles.remove(id)
    if geofileJobs[id] === job {
      geofileJobs.removeValue(forKey: id)
    }
    let waiters = job.waiters
    job.waiters.removeAll()
    if job.activeCallers == 0 {
      pendingAssetRevisions.removeValue(forKey: job.token)
    }
    for continuation in waiters.values {
      continuation.resume(with: outcome)
    }
  }

  private func awaitGeofileJob(_ job: GeofileJob, id: String) async throws -> ManagedCandidate? {
    if let result = job.result {
      return try result.get()
    }
    let waiterID = UUID()
    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { continuation in
        if let result = job.result {
          continuation.resume(with: result)
          return
        }
        if Task.isCancelled {
          if job.waiters.isEmpty {
            // Last/only waiter: cancel the underlying job and wait for its cleanup to finish.
            job.waiters[waiterID] = continuation
            job.task?.cancel()
          } else {
            continuation.resume(throwing: CancellationError())
          }
          return
        }
        job.waiters[waiterID] = continuation
      }
    } onCancel: {
      Task { @MainActor [weak job] in
        guard let job, job.result == nil, job.waiters[waiterID] != nil else { return }
        if job.waiters.count > 1 {
          job.waiters.removeValue(forKey: waiterID)?.resume(throwing: CancellationError())
        } else {
          // Last waiter: cancel the underlying job and let its completion resume after stage cleanup.
          job.task?.cancel()
        }
      }
    }
  }

  private func joinGeofileJob(
    _ job: GeofileJob,
    id: String,
    publish: (ManagedCandidate) async throws -> Void
  ) async throws {
    job.activeCallers += 1
    defer {
      job.activeCallers -= 1
      if job.activeCallers == 0, job.result != nil {
        pendingAssetRevisions.removeValue(forKey: job.token)
      }
    }
    guard let candidate = try await awaitGeofileJob(job, id: id) else { return }
    try Task.checkCancellation()
    guard let current = catalog.profiles.first(where: { $0.id == id }) else {
      throw CancellationError()
    }
    if current.publicationGeneration == candidate.generation {
      do {
        try await publish(candidate)
        job.published = true
        geofileRetryAfter.removeValue(forKey: id)
      } catch is CancellationError {
        if !Task.isCancelled && job.published { return }
        throw CancellationError()
      } catch {
        recordGeofileFailure(id: id, generation: candidate.generation, error: error)
        throw error
      }
    } else if job.published {
      return
    } else {
      throw CancellationError()
    }
  }

  private func startGeofileJob(
    id: String,
    previous: RoutingRecord,
    force: Bool,
    file: String?,
    reapply: Bool,
    fresh: Bool,
    sources: [(name: String, url: String, downloadedSource: String?, validators: GeofileValidators?)]
  ) -> GeofileJob {
    let job = GeofileJob(generation: previous.publicationGeneration)
    geofileJobs[id] = job
    refreshingGeofiles.insert(id)
    pendingAssetRevisions[job.token] = Set([previous.assetRevision, previous.originalAssetRevision].compactMap { $0 })
    job.task = Task { @MainActor [weak self] in
      guard let self else { return }
      do {
        try Task.checkCancellation()
        let profile = try JSONSerialization.jsonObject(with: previous.workingProfile) as? [String: Any]
        let chunked = profile?["UseChunkFiles"] as? Bool == true || profile?["UseChunkFiles"] as? String == "true"
        let refs = serverRefs(assignedSubscriptions(id))
        let servers = try serverSelectors(id)
        let others = otherSelectors(id)
        let related: [[String: Any]] = others.isEmpty ? [] : [["routeModel": [:] as [String: Any], "servers": others]]
        let collected = try RoutingDomainDecoder.geodataRequirements(
          routeModel: Self.decodeRouteModel(previous.routeModel, policy: previous.policy),
          servers: servers,
          relatedProfiles: related,
          includeRelated: !others.isEmpty
        )

        var previousHex = "", seededLegacy = false
        if let legacyBase = previous.originalAssetRevision ?? previous.assetRevision {
          if Self.isHexAssetRevision(legacyBase) {
            previousHex = legacyBase
          } else if Self.isLegacyUUIDAssetRevision(legacyBase) {
            let seedRevision = try Self.randomHexRevision()
            pendingAssetRevisions[job.token, default: []].insert(seedRevision)
            let assets = assetsURL
            let seeded = try await Self.offMain {
              try Self.seedLegacyAssets(assets: assets, legacyRevision: legacyBase, seedRevision: seedRevision, sources: sources)
            }
            try Task.checkCancellation()
            guard catalog.profiles.first(where: { $0.id == id })?.publicationGeneration == previous.publicationGeneration else {
              throw CancellationError()
            }
            if seeded { previousHex = seedRevision; seededLegacy = true }
          }
        }

        // Named before its files exist, so a concurrent reclaimUnusedFiles never removes the in-flight stage.
        let reservedRevision = try Self.randomHexRevision()
        pendingAssetRevisions[job.token, default: []].insert(reservedRevision)

        let files = Dictionary(uniqueKeysWithValues: sources.map { ($0.name, $0.url) })
        let changedFiles = sources.filter { $0.downloadedSource != nil && $0.url != $0.downloadedSource }.map(\.name)
        let requestRefresh: Bool
        let requestFile: String
        if force || !fresh || previous.geofileStatus == "failed" {
          requestRefresh = true
          requestFile = file.flatMap { name in changedFiles.contains(where: { $0 != name }) ? nil : name } ?? ""
        } else if !changedFiles.isEmpty {
          requestRefresh = true
          requestFile = changedFiles.count == 1 ? changedFiles[0] : ""
        } else {
          requestRefresh = false
          requestFile = ""
        }
        let request: [String: Any] = [
          "root": assetsURL.standardizedFileURL.path,
          "revision": reservedRevision,
          "allowReuse": !seededLegacy && !previousHex.isEmpty,
          "previous": previousHex,
          "files": files,
          "selectors": collected.selectors,
          "optional": collected.optional,
          "reduce": chunked,
          "dropUnreferenced": true,
          "refresh": requestRefresh,
          "file": requestFile,
        ]
        let prepared = try await prepareRoutingAssets(request)
        try Task.checkCancellation()
        guard let currentIndex = catalog.profiles.firstIndex(where: { $0.id == id }),
              catalog.profiles[currentIndex].publicationGeneration == previous.publicationGeneration else {
          throw CancellationError()
        }
        guard let revision = prepared["assetRevision"] as? String,
              Self.isHexAssetRevision(revision),
              let preparedFiles = prepared["geofiles"] as? [[String: Any]],
              let reductionStatus = prepared["reductionStatus"] as? String,
              ["ready", "disabled", "fullFileFallback"].contains(reductionStatus) else {
          throw RoutingStoreError.invalidImport
        }

        var updated = catalog.profiles[currentIndex]
        let completedAt = now()
        var digests: [String: String] = [:]
        for entry in preparedFiles {
          guard let name = entry["name"] as? String,
                let sha = entry["originalSha256"] as? String, !sha.isEmpty else {
            throw RoutingStoreError.invalidImport
          }
          digests[name] = sha
          let downloaded = entry["downloaded"] as? Bool == true
          if name == "geoip" {
            if downloaded {
              updated.geoipUpdatedAt = completedAt
              updated.geoipDownloadedSource = files["geoip"]
            } else if updated.geoipDownloadedSource == nil {
              updated.geoipDownloadedSource = files["geoip"]
            }
          } else if name == "geosite" {
            if downloaded {
              updated.geositeUpdatedAt = completedAt
              updated.geositeDownloadedSource = files["geosite"]
            } else if updated.geositeDownloadedSource == nil {
              updated.geositeDownloadedSource = files["geosite"]
            }
          }
        }
        guard Set(digests.keys) == Set(files.keys) else { throw RoutingStoreError.invalidImport }
        if files["geoip"] == nil { updated.geoipDownloadedSource = nil }
        if files["geosite"] == nil { updated.geositeDownloadedSource = nil }
        updated.assetRevision = revision
        updated.originalAssetRevision = revision
        updated.originalGeofileDigests = digests.isEmpty ? nil : digests
        // Validators now live in each revision's <name>.source.json.
        updated.geoipValidators = nil
        updated.geositeValidators = nil
        updated.reductionStatus = reductionStatus
        updated.skippedGeodata = prepared["skippedGeodata"] as? [String] ?? []
        updated.serverGeodataRefs = refs
        updated.serverGeodata = servers
        updated.otherGeodata = others
        updated.lastGeoRefresh = completedAt
        updated.geofileStatus = "ready"
        updated.geofileError = nil
        updated.publicationGeneration = UUID()
        let candidate = ManagedCandidate(record: updated, generation: previous.publicationGeneration)
        finishGeofileJob(job, id: id, outcome: .success(candidate))
      } catch is CancellationError {
        finishGeofileJob(job, id: id, outcome: .failure(CancellationError()))
      } catch {
        recordGeofileFailure(id: id, generation: previous.publicationGeneration, error: error)
        finishGeofileJob(job, id: id, outcome: .failure(error))
      }
    }
    return job
  }

  private func refreshGeofiles(id: String, force: Bool, file: String?, reapply: Bool = false,
    publish: ((ManagedCandidate) async throws -> Void)?) async throws -> [String: Any] {
    guard let index = catalog.profiles.firstIndex(where: { $0.id == id }) else {
      throw RoutingStoreError.notFound
    }
    guard file == nil || file == "geoip" || file == "geosite" else {
      throw RoutingStoreError.invalidImport
    }
    guard !refreshingGeofiles.contains(id) else { return snapshot() }
    try Task.checkCancellation()
    if catalog.profiles[index].publicationGeneration == nil { catalog.profiles[index].publicationGeneration = UUID() }
    let previous = catalog.profiles[index]
    // Fresh until due, by the rule dueGeofiles applies; otherwise a refresh it finds due would do nothing.
    let started = now()
    let fresh = Self.nextGeofileRefresh(last: previous.lastGeoRefresh, now: started).map { $0 > started } ?? false
    // A failed refresh runs again when it is retried, also within the week of an earlier success.
    if !force, !reapply, fresh, previous.geofileStatus == "ready" {
      return snapshot()
    }
    guard let publish else { throw RoutingStoreError.invalidImport }
    let sources: [(name: String, url: String, downloadedSource: String?, validators: GeofileValidators?)] = [
      ("geoip", previous.geoipURL, previous.geoipDownloadedSource, previous.geoipValidators),
      ("geosite", previous.geositeURL, previous.geositeDownloadedSource, previous.geositeValidators),
    ].compactMap { name, source, downloaded, validators in
      guard let source, !source.isEmpty else { return nil }
      return (name, source, downloaded, validators)
    }
    if sources.isEmpty {
      refreshingGeofiles.insert(id)
      defer { refreshingGeofiles.remove(id) }
      var updated = previous
      updated.geofileStatus = "ready"
      updated.lastGeoRefresh = now()
      updated.assetRevision = nil
      updated.originalAssetRevision = nil
      updated.originalGeofileDigests = nil
      updated.geoipDownloadedSource = nil
      updated.geositeDownloadedSource = nil
      updated.geoipValidators = nil
      updated.geositeValidators = nil
      updated.reductionStatus = "disabled"
      updated.skippedGeodata = nil
      try await publish(ManagedCandidate(record: updated, generation: previous.publicationGeneration))
      return snapshot()
    }
    let job = startGeofileJob(
      id: id,
      previous: previous,
      force: force,
      file: file,
      reapply: reapply,
      fresh: fresh,
      sources: sources
    )
    try await joinGeofileJob(job, id: id, publish: publish)
    return snapshot()
  }

  /// Copies a legacy UUID directory's originals and stored validators into a temporary 64-hex directory
  /// so the first Go preparation reuses them without re-downloading.
  private nonisolated static func seedLegacyAssets(
    assets: URL,
    legacyRevision: String,
    seedRevision: String,
    sources: [(name: String, url: String, downloadedSource: String?, validators: GeofileValidators?)]
  ) throws -> Bool {
    let legacyDir = assets.appendingPathComponent(legacyRevision, isDirectory: true)
    let dirValues = try? legacyDir.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
    guard dirValues?.isSymbolicLink != true, dirValues?.isDirectory == true else { return false }
    let seedDir = assets.appendingPathComponent(seedRevision, isDirectory: true)
    var copied = false
    do {
      for item in sources where item.downloadedSource == nil || item.downloadedSource == item.url {
        let sourceFile = legacyDir.appendingPathComponent(item.name + ".dat")
        let values = try? sourceFile.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        guard values?.isSymbolicLink != true, values?.isRegularFile == true else { continue }
        if !copied {
          try FileManager.default.createDirectory(at: seedDir, withIntermediateDirectories: false)
          copied = true
        }
        try FileManager.default.copyItem(at: sourceFile, to: seedDir.appendingPathComponent(item.name + ".original.dat"))
        if let downloadedSource = item.downloadedSource, !downloadedSource.isEmpty, let validators = item.validators,
           (validators.etag?.isEmpty == false || validators.lastModified?.isEmpty == false) {
          var meta: [String: String] = ["url": downloadedSource]
          if let etag = validators.etag, !etag.isEmpty { meta["etag"] = etag }
          if let lastModified = validators.lastModified, !lastModified.isEmpty { meta["lastModified"] = lastModified }
          try JSONSerialization.data(withJSONObject: meta, options: [.sortedKeys])
            .write(to: seedDir.appendingPathComponent(item.name + ".source.json"), options: [.atomic])
        }
      }
      return copied
    } catch {
      if copied { try? FileManager.default.removeItem(at: seedDir) }
      throw error
    }
  }

  /// Disk I/O during one-time legacy asset seeding runs off the main actor, which draws the window.
  private nonisolated static func offMain<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
    try await Task.detached(priority: .userInitiated, operation: work).value
  }

  // A failed refresh is due again after its retry delay, like a pending one: one failure (offline at the
  // weekly refresh, a server error) used to end automatic refreshes for the profile.
  func dueGeofiles() -> [String] {
    let current = now()
    return catalog.profiles.filter { record in
      !refreshingGeofiles.contains(record.id) && record.enabled &&
        (geofileRetryAfter[record.id].map { $0 <= current } ?? true) &&
        (record.geofileStatus == "pending" || record.geofileStatus == "failed" || (record.geofileStatus == "ready" &&
          Self.nextGeofileRefresh(last: record.lastGeoRefresh, now: current).map { $0 <= current } == true))
    }.map(\.id)
  }

  func nextGeofileDate() -> Date? {
    let current = now()
    return catalog.profiles.filter { $0.enabled && !refreshingGeofiles.contains($0.id) }.compactMap { record in
      let due = record.geofileStatus == "pending" || record.geofileStatus == "failed" ? current :
        (record.geofileStatus == "ready" ? Self.nextGeofileRefresh(last: record.lastGeoRefresh, now: current) : nil)
      return due.map { max($0, geofileRetryAfter[record.id] ?? $0) }
    }.min()
  }

  // A week after the last success. A last success more than an hour ahead was written while the clock ran ahead.
  private static func nextGeofileRefresh(last: Date?, now: Date) -> Date? {
    RefreshSchedule.deadline(last?.addingTimeInterval(7 * 86400), now: now, longest: 7 * 86400)
  }

  private func managedSources(_ profile: Data) throws -> [ManagedSourceConfiguration] {
    guard let object = try JSONSerialization.jsonObject(with: profile) as? [String: Any] else {
      throw RoutingStoreError.invalidImport
    }
    return try JSONDecoder().decode([ManagedSourceConfiguration].self,
      from: JSONSerialization.data(withJSONObject: object["ManagedSources"] ?? []))
  }

  private func rebuildManaged(index: Int) throws {
    let sources = try managedSources(catalog.profiles[index].workingProfile)
    let previous = catalog.profiles[index].managedSources
    catalog.profiles[index].managedSources = sources.map { source in
      if let unchanged = previous?.first(where: { $0.source == source }) { return unchanged }
      // Reuse verified contents and schedule only when ID, URL, and matchMode all match (Plan §3.1).
      if let sameContent = previous?.first(where: {
        $0.source.id == source.id && $0.source.url == source.url && $0.source.matchMode == source.matchMode
      }) {
        return ManagedSourceState(source: source, domains: sameContent.domains, revision: sameContent.revision,
          lastSuccessfulFetch: sameContent.lastSuccessfulFetch, schedule: sameContent.schedule)
      }
      // Changing URL or matchMode invalidates cached domains, revision, and fetch timestamp until refetched.
      return ManagedSourceState(source: source, domains: [], revision: nil,
        lastSuccessfulFetch: nil,
        schedule: .initial(last: nil, now: now(), interval: Self.managedInterval))
    }
    catalog.profiles[index].routeModel = try effectiveManagedRoute(catalog.profiles[index])
  }

  private func effectiveManagedRoute(_ record: RoutingRecord) throws -> Data {
    let profile = try JSONSerialization.jsonObject(with: record.workingProfile)
    let lists = Dictionary(uniqueKeysWithValues: (record.managedSources ?? []).map { ($0.source.id, $0.domains) })
    let response = try RoutingDomainDecoder.request("mergeManagedRouting", payload: ["profile": profile, "lists": lists])
    guard let route = response["routeModel"] as? [String: Any] else { throw RoutingStoreError.invalidImport }
    let data = try JSONSerialization.data(withJSONObject: route, options: [.sortedKeys])
    guard data.count <= Self.maxRouteModelBytes else { throw RoutingStoreError.routeModelTooLarge }
    return data
  }

  // Managed lists refresh daily; the due checks need the interval their schedules are written with.
  private static let managedInterval: Double = 86400

  func dueManagedSources() -> [(profileID: String, sourceID: String)] {
    let current = now()
    return catalog.profiles.filter { $0.enabled && managedTasks[$0.id] == nil }.flatMap { record in
      (record.managedSources ?? []).filter { $0.schedule.due(now: current, interval: Self.managedInterval).map { $0 <= current } == true }
        .map { (record.id, $0.source.id) }
    }
  }

  /// The managed lists of a profile, for a refresh of all of them.
  func managedSourceIDs(profileID: String) throws -> [String] {
    guard let record = catalog.profiles.first(where: { $0.id == profileID }) else { throw RoutingStoreError.notFound }
    return (record.managedSources ?? []).map(\.source.id)
  }

  /// The lists that were never downloaded of the profile a connection with this subscription uses, when it is
  /// on: their rules are not in its route model yet. One whose last download needed approval waits for the
  /// user or its two-hour retry: a schedule no longer pauses for it, so its error names it.
  func missingManagedSources(subscriptionID: String?) -> [(profileID: String, sourceID: String)] {
    guard let subscriptionID, let profileID = catalog.assignments[subscriptionID],
          let record = catalog.profiles.first(where: { $0.id == profileID }), record.enabled else { return [] }
    return (record.managedSources ?? []).filter { $0.lastSuccessfulFetch == nil && $0.schedule.errorCategory != "authorization" }
      .map { (record.id, $0.source.id) }
  }

  /// Connect downloads the lists `missingManagedSources` names first, for at most `seconds` in total. A list
  /// still missing fails no connection: a failed download is scheduled again like any other, one cut off by the
  /// bound stays due, so the scheduled refresh downloads it over the connection. Cancelling the caller ends the
  /// wait. Returns whether a list is still missing.
  @discardableResult
  func downloadMissingManaged(subscriptionID: String?, within seconds: Double = 10) async -> Bool {
    let sources = missingManagedSources(subscriptionID: subscriptionID)
    guard !sources.isEmpty else { return false }
    var made: AsyncStream<Void>.Continuation?
    let finished = AsyncStream<Void> { made = $0 }
    guard let finish = made else { return true }
    let work = Task { @MainActor in
      for source in sources {
        if Task.isCancelled { break }
        do { try await self.refreshManaged(id: source.profileID, sourceID: source.sourceID) }
        catch { /* Recorded on the list's schedule; a cancelled one is left as it was. */ }
      }
      finish.finish()
    }
    let bound = Task {
      try? await Task.sleep(nanoseconds: UInt64(max(0, seconds) * 1_000_000_000))
      finish.finish()
    }
    // Ends when the work does, at the bound, or when the caller is cancelled. A list another refresh is
    // already downloading is waited for through that refresh, which a cancellation does not stop at once.
    for await _ in finished {}
    work.cancel(); bound.cancel()
    return !missingManagedSources(subscriptionID: subscriptionID).isEmpty
  }

  func nextManagedDate() -> Date? {
    let current = now()
    return catalog.profiles.filter { $0.enabled && managedTasks[$0.id] == nil }
      .flatMap { $0.managedSources ?? [] }.compactMap { $0.schedule.due(now: current, interval: Self.managedInterval) }.min()
  }

  func cancelManagedRefreshes() {
    managedTasks.values.forEach { $0.cancel() }
    // Advance generations so even a dependency ignoring cancellation cannot publish.
    for index in catalog.profiles.indices { catalog.profiles[index].publicationGeneration = UUID() }
  }

  func refreshManaged(id: String, sourceID: String) async throws {
    if let task = managedTasks[id] { return try await task.value }
    let task = Task { @MainActor in try await self.prepareManaged(id: id, sourceID: sourceID) }
    managedTasks[id] = task
    defer { managedTasks.removeValue(forKey: id) }
    try await withTaskCancellationHandler { try await task.value } onCancel: { task.cancel() }
  }

  private func prepareManaged(id: String, sourceID: String) async throws {
    guard let index = catalog.profiles.firstIndex(where: { $0.id == id }),
          let sourceIndex = catalog.profiles[index].managedSources?.firstIndex(where: { $0.source.id == sourceID }) else {
      throw RoutingStoreError.notFound
    }
    if catalog.profiles[index].publicationGeneration == nil { catalog.profiles[index].publicationGeneration = UUID() }
    var candidate = catalog.profiles[index]
    let generation = candidate.publicationGeneration
    let previousRevision = candidate.managedRevision
    let source = candidate.managedSources![sourceIndex].source
    do {
      guard let url = URL(string: source.url) else { throw RoutingStoreError.invalidImport }
      let fetched = try await RoutingResourceFetcher.fetch(url, maxBytes: 4 * 1024 * 1024)
      try Task.checkCancellation()
      guard catalog.profiles.first(where: { $0.id == id })?.publicationGeneration == generation else { throw CancellationError() }
      guard let text = String(data: fetched, encoding: .utf8),
            let domains = try RoutingDomainDecoder.request("parseManagedDomains",
              payload: ["text": text, "matchMode": source.matchMode])["domains"] as? [String] else {
        throw RoutingStoreError.invalidImport
      }
      candidate.managedSources![sourceIndex].domains = domains
      candidate.managedSources![sourceIndex].revision = UUID().uuidString.lowercased()
      candidate.managedSources![sourceIndex].lastSuccessfulFetch = now()
      candidate.managedSources![sourceIndex].schedule.succeeded(now: now(), interval: Self.managedInterval, jitter: jitter())
      candidate.routeModel = try effectiveManagedRoute(candidate)
      candidate.managedRevision = UUID().uuidString.lowercased()
      guard let publishManaged else { throw RoutingStoreError.invalidImport }
      try await publishManaged(ManagedCandidate(record: candidate, generation: generation))
    } catch is CancellationError { throw CancellationError() }
    catch {
      try Task.checkCancellation()
      if let index = catalog.profiles.firstIndex(where: { $0.id == id &&
          $0.workingProfile == candidate.workingProfile && $0.managedRevision == previousRevision }),
         let sourceIndex = catalog.profiles[index].managedSources?.firstIndex(where: { $0.source == source }) {
        let prior = catalog
        let authorization = error is SubscriptionApprovalRequirement
        catalog.profiles[index].managedSources![sourceIndex].schedule.failed(now: now(), interval: Self.managedInterval,
          category: authorization ? "authorization" : "refresh", failure: authorization ? .approval : .other)
        do { try save() } catch { catalog = prior; throw error }
      }
      throw error
    }
  }

  func publish(_ candidate: ManagedCandidate) throws {
    try requireCandidate(candidate)
    guard let index = catalog.profiles.firstIndex(where: { $0.id == candidate.record.id }) else {
      throw CancellationError()
    }
    let prior = catalog
    let previousRevision = currentRevision
    catalog.profiles[index] = candidate.record
    catalog.profiles[index].publicationGeneration = UUID()
    bumpRevisionForMutation()
    do { try save(notifyRevision: true) } catch { catalog = prior; currentRevision = previousRevision; throw error }
  }

  func requireCandidate(_ candidate: ManagedCandidate) throws {
    try Task.checkCancellation()
    guard catalog.profiles.contains(where: {
      $0.id == candidate.record.id && $0.publicationGeneration == candidate.generation
    }) else { throw CancellationError() }
  }

  /// Resolves the complete original geofile as `<rev>/<name>.original.dat` when present,
  /// falling back to the legacy `<orig>/<name>.dat` layout.
  private func originalAssetURL(for profile: RoutingRecord, name: String) -> URL? {
    if let rev = profile.assetRevision, Self.isValidAssetRevision(rev) {
      let current = assetsURL.appendingPathComponent(rev, isDirectory: true)
        .appendingPathComponent(name + ".original.dat")
      if FileManager.default.fileExists(atPath: current.path) {
        return current
      }
    }
    guard let legacy = profile.originalAssetRevision ?? profile.assetRevision,
          Self.isValidAssetRevision(legacy) else { return nil }
    return assetsURL.appendingPathComponent(legacy, isDirectory: true)
      .appendingPathComponent(name + ".dat")
  }

  private nonisolated static func canonicalManagedError(
    from sources: [ManagedSourceState]?
  ) -> (code: String?, message: String?) {
    guard let category = (sources ?? []).compactMap(\.schedule.errorCategory).first(where: { !$0.isEmpty }) else {
      return (nil, nil)
    }
    if category == "authorization" {
      return ("approval_required", "This source needs approval before it can be contacted.")
    }
    return ("fetch_failed", "The download failed. Check this device’s network, then retry.")
  }

  private func profileMap(_ profile: RoutingRecord) -> [String: Any] {
    let json = String(data: profile.workingProfile, encoding: .utf8) ?? "{}"
    let managed = Self.canonicalManagedError(from: profile.managedSources)
    var map: [String: Any] = [
      "id": profile.id,
      "name": profile.name,
      "source": profile.providerSubscriptionID == nil ? "manual" : "subscription",
      "providerSubscriptionId": profile.providerSubscriptionID ?? NSNull(),
      "edited": profile.edited,
      "enabled": profile.enabled,
      "updatedAt": ISO8601DateFormatter().string(from: profile.updatedAt),
      "geofileStatus": profile.geofileStatus,
      "geofileError": profile.geofileError ?? NSNull(),
      "reductionStatus": profile.reductionStatus ?? "disabled",
      "skippedGeodata": profile.skippedGeodata ?? [],
      "assetRevision": profile.assetRevision ?? NSNull(),
      "managedStatus": (profile.managedSources ?? []).map { state in
        ["id": state.source.id, "lastSuccessfulFetch": state.lastSuccessfulFetch?.timeIntervalSince1970 ?? NSNull(),
         "error": state.schedule.errorCategory ?? NSNull()] as [String: Any]
      },
      "managedErrorCode": managed.code ?? NSNull(),
      "managedError": managed.message ?? NSNull(),
      "geofiles": [("geoip", profile.geoipURL, profile.geoipUpdatedAt),
                   ("geosite", profile.geositeURL, profile.geositeUpdatedAt)].map { name, source, updated in
        func fileBytes(_ file: URL?) -> Int {
          guard let file else { return 0 }
          return (try? file.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        }
        let runtimeFile = profile.assetRevision.flatMap {
          Self.isValidAssetRevision($0)
            ? assetsURL.appendingPathComponent($0, isDirectory: true).appendingPathComponent(name + ".dat")
            : nil
        }
        let originalFile = originalAssetURL(for: profile, name: name)
        var url = source.flatMap { $0.isEmpty ? nil : URLComponents(string: $0) }
        url?.user = nil; url?.password = nil; url?.query = nil; url?.fragment = nil
        let sourceText = url?.string.flatMap { $0.isEmpty ? nil : $0 }
        // The interface reads the complete lists from the original.
        return ["name": name, "source": sourceText ?? NSNull(),
                "bytes": fileBytes(runtimeFile),
                "originalBytes": fileBytes(originalFile),
                "original": originalFile?.path ?? NSNull(),
                "updatedAt": updated.map { ISO8601DateFormatter().string(from: $0) } ?? NSNull()] as [String: Any]
      },
      "json": json,
    ]
    if let policy = profile.policy,
       let encoded = try? RoutingDomainDecoder.encodeJSONObject(policy) {
      map["policy"] = encoded
    }
    return map
  }

  private func save(notifyRevision: Bool = false) throws {
    if staging { return }
    let priorBytes = try? Data(contentsOf: catalogURL)
    let priorSchema = catalog.schemaVersion
    let priorRev = catalog.revision
    let priorMutationRev = catalog.routingMutationRevision
    let priorPersisted = persistedRoutingRevision
    let snapshot = preparedForPersistence()
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    try encoder.encode(snapshot).write(to: catalogURL, options: [.atomic])
    catalog.schemaVersion = snapshot.schemaVersion
    catalog.revision = snapshot.revision
    catalog.routingMutationRevision = snapshot.routingMutationRevision
    persistedRoutingRevision = snapshot.routingMutationRevision ?? snapshot.revision ?? 0
    if notifyRevision {
      do {
        try onRevisionCommitted?(currentRevision)
      } catch {
        if let priorBytes {
          try? priorBytes.write(to: catalogURL, options: [.atomic])
        } else {
          try? FileManager.default.removeItem(at: catalogURL)
        }
        catalog.schemaVersion = priorSchema
        catalog.revision = priorRev
        catalog.routingMutationRevision = priorMutationRev
        persistedRoutingRevision = priorPersisted
        throw error
      }
    }
  }
}
enum RoutingDomainDecoder {
  private static func foldPolicyKey(_ key: String) -> String {
    key
      .folding(options: [.caseInsensitive, .diacriticInsensitive], locale: Locale(identifier: "en_US_POSIX"))
      .replacingOccurrences(of: "ı", with: "i")
      .replacingOccurrences(of: "ſ", with: "s")
      .replacingOccurrences(of: "\u{212a}", with: "k")
  }

  private static func decodeBase64Flexible(_ raw: String) -> Data? {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, trimmed.utf8.count <= 12 * 1024 * 1024 else { return nil }
    var candidate = String(trimmed.filter { !$0.isWhitespace })
      .replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    guard !candidate.isEmpty else { return nil }
    let rem = candidate.count % 4
    if rem == 1 { return nil }
    if rem > 0 { candidate += String(repeating: "=", count: 4 - rem) }
    return Data(base64Encoded: candidate)
  }

  private static func unwrapRoutingJSONObjects(_ content: String) -> [Any] {
    var candidates: [String] = []
    let trimmed = content.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return [] }
    candidates.append(trimmed)
    let lowered = trimmed.lowercased()
    for schemePrefix in ["happ://routing/", "incy://routing/", "elarni://routing/", "://routing/"] {
      guard lowered.hasPrefix(schemePrefix) else { continue }
      let command = String(trimmed.dropFirst(schemePrefix.count))
      let loweredCmd = command.lowercased()
      for actionPrefix in ["add/", "onadd/", "add?data=", "onadd?data="] {
        guard loweredCmd.hasPrefix(actionPrefix) else { continue }
        let suffix = String(command.dropFirst(actionPrefix.count))
        candidates.append(suffix)
        if let unescaped = suffix.removingPercentEncoding, unescaped != suffix {
          candidates.append(unescaped)
        }
      }
    }
    var objects: [Any] = []
    for candidate in candidates {
      if let obj = try? JSONSerialization.jsonObject(with: Data(candidate.utf8)) {
        objects.append(obj)
      }
      if let decoded = decodeBase64Flexible(candidate),
         let obj = try? JSONSerialization.jsonObject(with: decoded) {
        objects.append(obj)
      }
    }
    return objects
  }

  private static func jsonContainsKey(_ value: Any, matching predicate: (String) -> Bool) -> Bool {
    if let dict = value as? [String: Any] {
      for (key, nested) in dict {
        if predicate(foldPolicyKey(key)) { return true }
        if jsonContainsKey(nested, matching: predicate) { return true }
      }
    } else if let array = value as? [Any] {
      for item in array {
        if jsonContainsKey(item, matching: predicate) { return true }
      }
    }
    return false
  }

  static func containsForgedPolicyGroupImportVersion(_ content: String) -> Bool {
    let matchesForged: (String) -> Bool = { folded in
      folded == "policygroupimportversion" ||
      folded == "policy_group_import_version" ||
      folded == "allowbuiltinprobesubstitution" ||
      folded == "elarnipolicy" ||
      folded == "policymanifest"
    }
    for obj in unwrapRoutingJSONObjects(content) {
      if jsonContainsKey(obj, matching: matchesForged) { return true }
    }
    func textHasForgedYAML(_ text: String) -> Bool {
      let unescaped = decodeUnicodeEscapes(text)
      for line in unescaped.split(whereSeparator: \.isNewline) {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard !trimmed.hasPrefix("#") else { continue }
        if let colon = trimmed.firstIndex(of: ":") {
          let rawKey = trimmed[..<colon].trimmingCharacters(in: CharacterSet(charactersIn: " \"'"))
          if matchesForged(foldPolicyKey(rawKey)) { return true }
        }
        let lowered = foldPolicyKey(trimmed)
        if lowered.range(
          of: #"(^|[,\{\s\-])['"]?(policygroupimportversion|policy_group_import_version|allowbuiltinprobesubstitution|elarnipolicy|policymanifest)['"]?\s*:"#,
          options: .regularExpression
        ) != nil {
          return true
        }
      }
      return false
    }
    if textHasForgedYAML(content) { return true }
    if let decoded = decodeBase64Flexible(content), let text = String(data: decoded, encoding: .utf8),
       textHasForgedYAML(text) {
      return true
    }
    return false
  }

  private static func decodeUnicodeEscapes(_ text: String) -> String {
    guard text.contains("\\u") || text.contains("\\U") else { return text }
    var out = ""
    out.reserveCapacity(text.count)
    var i = text.startIndex
    while i < text.endIndex {
      let ch = text[i]
      let next = text.index(after: i)
      if ch == "\\", next < text.endIndex, text[next] == "u" {
        let hexStart = text.index(after: next)
        if let hexEnd = text.index(hexStart, offsetBy: 4, limitedBy: text.endIndex),
           let code = UInt32(text[hexStart..<hexEnd], radix: 16),
           let scalar = UnicodeScalar(code) {
          out.unicodeScalars.append(scalar)
          i = hexEnd
          continue
        }
      }
      out.append(ch)
      i = next
    }
    return out
  }

  static func containsDisabledClashGroupsYAML(_ content: String) -> Bool {
    let autoTypes: Set<String> = ["url-test", "fallback", "load-balance", "relay"]
    func inspectJSON(_ obj: Any) -> Bool {
      guard let dict = obj as? [String: Any] else { return false }
      for (key, value) in dict {
        let folded = foldPolicyKey(key)
        if folded == "proxy-providers" || folded == "rule-providers" { return true }
        if folded == "proxy-groups", let groups = value as? [[String: Any]] {
          for group in groups {
            for (gk, gv) in group where foldPolicyKey(gk) == "type" {
              if let s = gv as? String, autoTypes.contains(foldPolicyKey(s)) { return true }
            }
          }
        }
      }
      return false
    }
    func inspect(_ text: String) -> Bool {
      if let obj = try? JSONSerialization.jsonObject(with: Data(text.utf8)), inspectJSON(obj) {
        return true
      }
      let unescaped = decodeUnicodeEscapes(text)
      var hasProxyGroups = false
      var hasAutoType = false
      for line in unescaped.split(whereSeparator: \.isNewline) {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard !trimmed.hasPrefix("#") else { continue }
        let lowered = foldPolicyKey(trimmed)
        if lowered.range(
          of: #"(^|[,\{\s\-])['"]?(proxy-providers|rule-providers)['"]?\s*:"#,
          options: .regularExpression
        ) != nil {
          return true
        }
        if lowered.range(
          of: #"(^|[,\{\s\-])['"]?proxy-groups['"]?\s*:"#,
          options: .regularExpression
        ) != nil {
          hasProxyGroups = true
        }
        if lowered.range(
          of: #"(^|[,\{\s\-])['"]?type['"]?\s*:\s*['"]?(url-test|fallback|load-balance|relay)['"]?(\s|$|,|\}|#)"#,
          options: .regularExpression
        ) != nil {
          hasAutoType = true
        }
      }
      return hasProxyGroups && hasAutoType
    }
    if inspect(content) { return true }
    if let decoded = decodeBase64Flexible(content), let text = String(data: decoded, encoding: .utf8),
       inspect(text) {
      return true
    }
    return false
  }

  static func containsElarniGroups(_ content: String) -> Bool {
    for obj in unwrapRoutingJSONObjects(content) {
      if jsonContainsKey(obj, matching: { $0 == "elarnigroups" }) { return true }
    }
    return false
  }

  static func containsAutomaticElarniGroupsJSON(_ content: String) -> Bool {
    func inspect(_ value: Any) -> Bool {
      if let dict = value as? [String: Any] {
        for (key, nested) in dict {
          if foldPolicyKey(key) == "elarnigroups" {
            guard let groups = nested as? [[String: Any]] else { return true }
            for group in groups {
              var sawSelectType = false
              for (gKey, gVal) in group {
                let folded = foldPolicyKey(gKey)
                if folded == "type" {
                  if (gVal as? String) != "select" { return true }
                  sawSelectType = true
                } else if folded == "intervalseconds" || folded == "tolerancems" {
                  return true
                }
              }
              if !sawSelectType { return true }
            }
          }
          if inspect(nested) { return true }
        }
      } else if let array = value as? [Any] {
        for item in array {
          if inspect(item) { return true }
        }
      }
      return false
    }
    for obj in unwrapRoutingJSONObjects(content) {
      if inspect(obj) { return true }
    }
    return false
  }

  static func containsForbiddenRoutingPolicyKeys(_ content: String) -> Bool {
    containsElarniGroups(content) || containsForgedPolicyGroupImportVersion(content)
  }

  // Do not classify a mixed feed by its first line. The strict decoder accepts
  // complete routing JSON, Base64, and links without mutating the saved catalog.
  static func isRoutingInput(_ value: String) -> Bool {
    (try? decode(value)) != nil
  }

  static func isRoutingLink(_ value: String) -> Bool {
    ["happ://routing/", "incy://routing/", "elarni://routing/"].contains(where: value.hasPrefix)
  }

  /// Strictly decodes a v1 `classifyLinkAction` domain reply.
  static func decodeLinkAction(_ response: [String: Any]) -> String? {
    guard let version = response["schemaVersion"] as? NSNumber,
          CFGetTypeID(version) != CFBooleanGetTypeID(),
          !CFNumberIsFloatType(version),
          version.intValue == 1,
          let kind = response["kind"] as? String else { return nil }
    guard kind == "action",
          let action = response["action"] as? String,
          ["connect", "disconnect", "toggle", "status"].contains(action) else { return nil }
    return action
  }

  /// Classifies a deep link via Rust `classifyLinkAction`, returning `"connect"`, `"disconnect"`,
  /// `"toggle"`, `"status"`, or `nil` for non-command/invalid links.
  static func classifyLinkAction(_ value: String) -> String? {
    guard value.utf8.count <= 4 * 1024 * 1024,
          let response = try? request("classifyLinkAction", payload: ["link": value]) else { return nil }
    return decodeLinkAction(response)
  }
  struct Result {
    let action: String
    let activate: Bool
    let profile: [String: Any]?
    let routeModel: [String: Any]?
  }

  struct PerAppTargetEligibility: Equatable {
    let chained: [String]
    let missing: [String]
    let chainedServers: [String]
  }

  static func decodePerAppTargetEligibility(_ response: [String: Any]) throws -> PerAppTargetEligibility {
    guard let version = response["schemaVersion"] as? NSNumber,
          CFGetTypeID(version) != CFBooleanGetTypeID(),
          version.doubleValue == 1.0,
          let chained = response["chained"] as? [String],
          let missing = response["missing"] as? [String],
          let chainedServers = response["chainedServers"] as? [String] else {
      throw RoutingStoreError.invalidImport
    }
    return PerAppTargetEligibility(chained: chained, missing: missing, chainedServers: chainedServers)
  }

  static func perAppTargetEligibility(
    servers: [String: Any],
    rules: [(id: String, serverID: String)]
  ) throws -> PerAppTargetEligibility {
    if rules.isEmpty {
      return PerAppTargetEligibility(chained: [], missing: [], chainedServers: [])
    }
    let response = try request("perAppTargetEligibility", payload: [
      "servers": servers,
      "rules": rules.map { ["id": $0.id, "serverId": $0.serverID] },
    ])
    return try decodePerAppTargetEligibility(response)
  }

  struct GeodataRequirements: Equatable {
    let selectors: [String]
    let optional: [String]
    let lists: Set<String>
    let hasExternal: Bool
    let digest: String
  }

  /// Computes canonical geodata requirements via Rust `elarni-domain` (schema v1).
  static func geodataRequirements(
    routeModel: [String: Any],
    servers: [Any],
    relatedProfiles: [[String: Any]] = [],
    includeRelated: Bool = false
  ) throws -> GeodataRequirements {
    let payload: [String: Any] = [
      "routeModel": routeModel,
      "servers": servers,
      "relatedProfiles": includeRelated ? relatedProfiles : [],
      "includeRelated": includeRelated,
      "includeRelatedExternal": false,
      "preserveExternalCase": false,
    ]
    let response = try request("geodataRequirements", payload: payload)
    guard response["schemaVersion"] as? Int == 1,
          let selectors = response["selectors"] as? [String],
          let optional = response["optional"] as? [String],
          let lists = response["lists"] as? [String],
          let hasExternal = response["hasExternal"] as? Bool,
          let digest = response["digest"] as? String, !digest.isEmpty else {
      throw RoutingStoreError.invalidImport
    }
    return GeodataRequirements(
      selectors: selectors,
      optional: optional,
      lists: Set(lists),
      hasExternal: hasExternal,
      digest: digest
    )
  }

  /// `keepSystemDns` keeps the names a profile asks the network's own resolver for: only for the user's own saves, as
  /// an imported or provider profile cannot send lookups outside the tunnel.
  static func decode(_ content: String, keepSystemDns: Bool = false) throws -> Result {
    // Reject mixed Happ + elarniGroups / forged policyGroupImportVersion inputs before calling decodeRouting (F7).
    if containsForbiddenRoutingPolicyKeys(content) {
      throw RoutingStoreError.invalidImport
    }
    let response = try request("decodeRouting", payload: ["content": content, "keepSystemDns": keepSystemDns])
    guard let decoded = response["import"] as? [String: Any],
          let action = decoded["action"] as? String else { throw RoutingStoreError.invalidImport }
    return Result(action: action, activate: decoded["activate"] as? Bool ?? false,
      profile: decoded["profile"] as? [String: Any], routeModel: decoded["routeModel"] as? [String: Any])
  }

  /// Settings > DNS's Custom DNS fields as the domain checked them, as the tunnel reads them, in JSON text
  /// with sorted keys; nil when refused.
  static func customDNSText(_ fields: [String: Any]) -> String? {
    guard let checked = try? request("customDns", payload: ["customDns": fields])["customDns"],
          let data = try? JSONSerialization.data(withJSONObject: checked, options: [.sortedKeys]) else { return nil }
    return String(data: data, encoding: .utf8)
  }

  /// The fields of saved Custom DNS text.
  static func customDNSFields(_ text: String?) -> [String: Any]? {
    text.flatMap { (try? JSONSerialization.jsonObject(with: Data($0.utf8))) as? [String: Any] }
  }

  static func request(_ operation: String, payload: [String: Any]) throws -> [String: Any] {
    let reply = try requestStatus(operation, payload: payload)
    if reply.status == ELARNI_STATUS_RESPONSE_TOO_LARGE { throw RoutingStoreError.responseTooLarge }
    guard reply.status == ELARNI_STATUS_OK, let response = reply.response else { throw RoutingStoreError.invalidImport }
    return response
  }

  static func encodeJSONObject<T: Encodable>(_ value: T) throws -> [String: Any] {
    let data = try JSONEncoder().encode(value)
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw RoutingStoreError.invalidImport
    }
    return object
  }

  static func encodeJSONArray<T: Encodable>(_ values: [T]) throws -> [[String: Any]] {
    let data = try JSONEncoder().encode(values)
    guard let array = try JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
      throw RoutingStoreError.invalidImport
    }
    return array
  }

  static func decodeJSONObject<T: Decodable>(_ type: T.Type, from object: Any) throws -> T {
    guard JSONSerialization.isValidJSONObject(object) else { throw RoutingStoreError.invalidImport }
    let data = try JSONSerialization.data(withJSONObject: object)
    return try JSONDecoder().decode(type, from: data)
  }

  /// Calls a versioned Rust FFI policy operation and enforces the required response version marker
  /// so an older binary ignoring new fields never counts as success (Plan §3.5). `unnamed`: thrown for a refusal
  /// without a code, which is not the policy's fault.
  static func requestPolicy(
    _ operation: String,
    payload: [String: Any],
    expectedVersionKey: String = "policyVersion",
    expectedVersion: Int = 1,
    unnamed: Error? = nil
  ) throws -> [String: Any] {
    let reply = try requestStatus(operation, payload: payload)
    guard reply.status == ELARNI_STATUS_OK, let response = reply.response else {
      let named = reply.response?["code"] as? String
      if named == nil, let unnamed { throw unnamed }
      let code = named ?? "policy_invalid"
      // As the core's own check of a backup (SubscriptionFeedFetcher).
      if code == "invalid_backup" { throw SubscriptionError.invalidFeed }
      throw RoutingStoreError.policy(PolicyDomainError(
        code: code,
        reason: (reply.response?["reason"] as? String) ?? (reply.response?["error"] as? String),
        dimension: reply.response?["dimension"] as? String,
        actual: (reply.response?["actual"] as? NSNumber)?.uint64Value,
        allowed: (reply.response?["allowed"] as? NSNumber)?.uint64Value
      ))
    }
    guard let actualVersion = response[expectedVersionKey] as? Int, actualVersion == expectedVersion else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported"))
    }
    return response
  }

  /// Validates and resolves a profile + local policy through Rust `routingOverview` (`policyVersion: 1`).
  static func validateAndResolvePolicy(
    profileJSON: String,
    policy: RoutingPolicyDocument,
    catalog: [String: Any],
    managedLists: [String: [String: Any]] = [:],
    validationMode: String = "userEdit"
  ) throws -> [String: Any] {
    var payload: [String: Any] = [
      "policyVersion": 1,
      "profile": profileJSON,
      "policy": try encodeJSONObject(policy),
      "catalog": catalog,
      "validationMode": validationMode,
    ]
    if !managedLists.isEmpty { payload["managedLists"] = managedLists }
    let response = try requestPolicy("routingOverview", payload: payload)
    guard response["schemaVersion"] as? Int == 1 else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported"))
    }
    return response
  }

  static func policyImpact(catalog: [String: Any], mutations: [[String: Any]]) throws -> [String: Any] {
    try requestPolicy("routingPolicyImpact", payload: [
      "policyVersion": 1,
      "catalog": catalog,
      "mutations": mutations,
    ])
  }

  static func reconcilePolicy(_ payload: [String: Any]) throws -> [String: Any] {
    try requestPolicy("reconcileRoutingPolicy", payload: payload)
  }

  static func policyBudget(_ payload: [String: Any]) throws -> [String: Any] {
    try requestPolicy("routingPolicyBudget", payload: payload)
  }

  static func exportRoutingProfile(_ payload: [String: Any]) throws -> [String: Any] {
    try requestPolicy("exportRoutingProfile", payload: payload)
  }

  static func sanitizeCatalogBackupV2(catalog: [String: Any], policyGroupImportVersion: Int) throws -> [String: Any] {
    try requestPolicy(
      "sanitizeCatalogBackupV2",
      payload: ["catalog": catalog, "policyGroupImportVersion": policyGroupImportVersion],
      expectedVersionKey: "version",
      expectedVersion: 2
    )
  }

  static func validateCatalogBackupV2(
    catalog: [String: Any],
    policyGroupImportVersion: Int,
    remapIds: Bool
  ) throws -> [String: Any] {
    try requestPolicy(
      "validateCatalogBackupV2",
      payload: [
        "catalog": catalog,
        "policyGroupImportVersion": policyGroupImportVersion,
        "remapIds": remapIds,
      ],
      expectedVersionKey: "version",
      expectedVersion: 2
    )
  }

  /// Dedicated serial queue for routing explanations: reading a geofile can take 100 ms or more,
  /// so requests run off the main actor and never read the same cold file in parallel.
  private static let explainQueue = DispatchQueue(label: "elarni.mac.routing-explain", qos: .userInitiated)

  enum ExplainError: Error, Equatable, Sendable {
    case invalidRouting, notAListRule, responseTooLarge, nativeUnavailable
    var code: String {
      switch self {
      case .invalidRouting: "invalid_routing"
      case .notAListRule: "not_a_list_rule"
      case .responseTooLarge: "response_too_large"
      case .nativeUnavailable: "native_unavailable"
      }
    }
  }

  /// Runs a routing explanation operation on the serial explain queue and maps domain statuses to
  /// the channel error codes shared with Windows and Linux.
  static func explain(_ operation: String, payload: [String: Any]) async throws -> [String: Any] {
    guard JSONSerialization.isValidJSONObject(payload),
          let payloadData = try? JSONSerialization.data(withJSONObject: payload) else {
      throw ExplainError.nativeUnavailable
    }
    let responseData: Data = try await withCheckedThrowingContinuation { continuation in
      explainQueue.async {
        do {
          guard let decodedPayload = try JSONSerialization.jsonObject(with: payloadData) as? [String: Any] else {
            throw ExplainError.nativeUnavailable
          }
          let reply = try requestStatus(operation, payload: decodedPayload)
          if reply.status == ELARNI_STATUS_OK, let response = reply.response,
             JSONSerialization.isValidJSONObject(response) {
            continuation.resume(returning: try JSONSerialization.data(withJSONObject: response))
            return
          }
          throw explainFailure(operation: operation, status: reply.status, response: reply.response)
        } catch let failure as ExplainError {
          continuation.resume(throwing: failure)
        } catch {
          continuation.resume(throwing: ExplainError.nativeUnavailable)
        }
      }
    }
    guard let response = try? JSONSerialization.jsonObject(with: responseData) as? [String: Any] else {
      throw ExplainError.nativeUnavailable
    }
    return response
  }

  static func explainFailure(operation: String, status: ElarniStatus, response: [String: Any]?) -> ExplainError {
    if status == ELARNI_STATUS_RESPONSE_TOO_LARGE && operation == "routingDraft" {
      return .responseTooLarge
    }
    guard status == ELARNI_STATUS_PARSE_ERROR else { return .nativeUnavailable }
    let code = response?["code"] as? String
    switch operation {
    case "routingOverview", "routingCheck": return code == "invalidRouting" ? .invalidRouting : .nativeUnavailable
    case "routingEntries": return code == "notAListRule" ? .notAListRule : .nativeUnavailable
    default: return .nativeUnavailable
    }
  }

  /// One request's status with its reply, for a caller that tells its failures apart.
  static func requestStatus(_ operation: String, payload: [String: Any]) throws -> (status: ElarniStatus, response: [String: Any]?) {
    let reply: DomainBridge.RawReply
    do {
      reply = try DomainBridge.request(operation, payload: payload, checkABI: true)
    } catch {
      throw RoutingStoreError.invalidImport
    }
    return (reply.status, reply.jsonObject())
  }

  struct CatalogBackupExcluded: Equatable { let id, name, reason: String }
  struct CatalogBackupExportPlan: Equatable {
    let ok: Bool; let error, selectedNodeID: String?
    let includedSourceIDs, keptRouteIDs: [String]
    let excluded: [CatalogBackupExcluded]; let keptAssignments: [String: String]
  }
  struct CatalogBackupRestorePlan: Equatable {
    let ok: Bool; let error, selectedNodeID: String?
    let sourceIDMap, shownNodeIDMap, allNodeIDMap, routeIDMap, routeProviderMap: [String: String]
    let assignments, restoredTargetNodeIDs, remappedPerAppTargets: [String: String]
    let manualRoutingSourceIDs, movedApps: [String]
  }

  private static func exactInt(_ value: Any?) -> Int? {
    guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), !CFNumberIsFloatType(n) else { return nil }
    return n.intValue
  }
  private static func exactBool(_ value: Any?) -> Bool? {
    guard let n = value as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { return nil }
    return n.boolValue
  }
  private static func optionalString(_ dict: [String: Any], _ key: String) throws -> String? {
    guard let value = dict[key], !(value is NSNull) else { return nil }
    guard let text = value as? String else { throw RoutingStoreError.invalidImport }
    return text
  }
  private static func stringArray(_ dict: [String: Any], _ key: String) throws -> [String] {
    guard let raw = dict[key] as? [Any] else { throw RoutingStoreError.invalidImport }
    return try raw.map { guard let s = $0 as? String else { throw RoutingStoreError.invalidImport }; return s }
  }
  private static func stringMap(_ dict: [String: Any], _ key: String) throws -> [String: String] {
    guard let raw = dict[key] as? [String: Any] else { throw RoutingStoreError.invalidImport }
    return try raw.mapValues { guard let s = $0 as? String else { throw RoutingStoreError.invalidImport }; return s }
  }

  static func decodeCatalogBackupExportPlan(_ r: [String: Any]) throws -> CatalogBackupExportPlan {
    guard exactInt(r["schemaVersion"]) == 1, let ok = exactBool(r["ok"]),
          let rawExc = r["excluded"] as? [Any] else { throw RoutingStoreError.invalidImport }
    let excluded: [CatalogBackupExcluded] = try rawExc.map {
      guard let o = $0 as? [String: Any], let id = o["id"] as? String,
            let name = o["name"] as? String, let reason = o["reason"] as? String else { throw RoutingStoreError.invalidImport }
      return CatalogBackupExcluded(id: id, name: name, reason: reason)
    }
    return CatalogBackupExportPlan(
      ok: ok, error: try optionalString(r, "error"), selectedNodeID: try optionalString(r, "selectedNodeId"),
      includedSourceIDs: try stringArray(r, "includedSourceIds"), keptRouteIDs: try stringArray(r, "keptRouteIds"),
      excluded: excluded, keptAssignments: try stringMap(r, "keptAssignments"))
  }

  static func decodeCatalogBackupRestorePlan(_ r: [String: Any]) throws -> CatalogBackupRestorePlan {
    guard exactInt(r["schemaVersion"]) == 1, let ok = exactBool(r["ok"]) else { throw RoutingStoreError.invalidImport }
    return CatalogBackupRestorePlan(
      ok: ok, error: try optionalString(r, "error"), selectedNodeID: try optionalString(r, "selectedNodeId"),
      sourceIDMap: try stringMap(r, "sourceIdMap"), shownNodeIDMap: try stringMap(r, "shownNodeIdMap"),
      allNodeIDMap: try stringMap(r, "allNodeIdMap"), routeIDMap: try stringMap(r, "routeIdMap"),
      routeProviderMap: try stringMap(r, "routeProviderMap"), assignments: try stringMap(r, "assignments"),
      restoredTargetNodeIDs: try stringMap(r, "restoredTargetNodeIds"), remappedPerAppTargets: try stringMap(r, "remappedPerAppTargets"),
      manualRoutingSourceIDs: try stringArray(r, "manualRoutingSourceIds"), movedApps: try stringArray(r, "movedApps"))
  }

  static func catalogBackupExportPlan(_ payload: [String: Any]) throws -> CatalogBackupExportPlan {
    try decodeCatalogBackupExportPlan(try request("catalogBackup", payload: payload))
  }
  static func catalogBackupRestorePlan(_ payload: [String: Any]) throws -> CatalogBackupRestorePlan {
    try decodeCatalogBackupRestorePlan(try request("catalogBackup", payload: payload))
  }

  static func canonicalImport(_ content: String) -> Data? {
    guard let decoded = try? decode(content) else { return nil }
    if decoded.action == "off" { return Data("off".utf8) }
    guard let profile = decoded.profile else { return nil }
    return try? JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys])
  }
}

/// The Rust `"settingsPlan"` operation shared by the iOS and macOS tunnel settings.
enum SettingsPlanDomain {
  /// Injectable test hook for `settingsPlan`; production defaults to live Rust FFI.
  static var hook: (([String: Any]) throws -> [String: Any])?

  /// Portable settings keys allowed across the Rust `settingsPlan` boundary.
  static let portableKeys: Set<String> = [
    "schemaVersion", "socksPort", "httpPort", "httpInboundEnabled", "allowLAN", "inboundAuthEnabled",
    "subscriptionAutoUpdateHours", "preferredIP", "profilePreferredIP", "profileDNSMode", "useDNSFromJSON",
    "customDNS", "probeMode", "sniffingEnabled", "fragmentationEnabled", "fragmentPackets", "fragmentLength",
    "fragmentInterval", "muxEnabled", "tlsFingerprint", "memoryLimitMB", "idleTimeoutSeconds",
    "tcpMaxConnections", "udpMaxConnections", "logLevel", "includedRoutes", "excludedRoutes", "trustedWiFiNetworks",
  ]

  /// Calls `"settingsPlan"` and enforces `schemaVersion == 1`, throwing `failure` otherwise.
  static func request(_ payload: [String: Any], failure: Error) throws -> [String: Any] {
    let reply: [String: Any]
    if let hook {
      reply = try hook(payload)
    } else if let live = try? RoutingDomainDecoder.request("settingsPlan", payload: payload) {
      reply = live
    } else {
      throw failure
    }
    guard let version = reply["schemaVersion"] as? NSNumber, CFGetTypeID(version) != CFBooleanGetTypeID(),
          version.intValue == 1, Double(version.intValue) == version.doubleValue else { throw failure }
    return reply
  }

  static func isBoolTrue(_ value: Any?) -> Bool {
    guard let flag = value as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID() else { return false }
    return flag.boolValue
  }

  /// Portable settings payload with credentials and OS-only fields stripped locally.
  static func portable(_ settings: [String: Any], customDNS: String?, allowInvalidCustomDNS: Bool) -> [String: Any] {
    var map = settings.filter { portableKeys.contains($0.key) }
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
}
private struct RoutingCatalog: Codable {
  var schemaVersion: Int
  var revision: UInt64?
  var routingMutationRevision: UInt64?
  var profiles: [RoutingRecord]
  var assignments: [String: String]
  var publishedRevision: String?
  /// Subscriptions whose routing the user chose; the provider's directives no longer change it.
  var manualAssignments: [String]?
  var policyGroups: [PolicyGroup]?
  var policyBindings: [TrackedPolicyBinding]?

  init(schemaVersion: Int, profiles: [RoutingRecord], assignments: [String: String],
       publishedRevision: String? = nil, manualAssignments: [String]? = nil,
       revision: UInt64? = nil, routingMutationRevision: UInt64? = nil,
       policyGroups: [PolicyGroup]? = nil, policyBindings: [TrackedPolicyBinding]? = nil) {
    self.schemaVersion = schemaVersion
    self.revision = revision
    self.routingMutationRevision = routingMutationRevision
    self.profiles = profiles
    self.assignments = assignments
    self.publishedRevision = publishedRevision
    self.manualAssignments = manualAssignments
    self.policyGroups = policyGroups
    self.policyBindings = policyBindings
  }

  init(from decoder: Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    schemaVersion = try container.decode(Int.self, forKey: .schemaVersion)
    if schemaVersion > 2 {
      throw RoutingStoreError.unsupportedSchemaVersion(schemaVersion)
    }
    guard schemaVersion == 1 || schemaVersion == 2 else {
      throw RoutingStoreError.invalidCatalog
    }
    revision = try container.decodeIfPresent(UInt64.self, forKey: .revision)
    routingMutationRevision = try container.decodeIfPresent(UInt64.self, forKey: .routingMutationRevision)
    var decoded = try container.decode([RoutingRecord].self, forKey: .profiles)
    for index in decoded.indices {
      decoded[index].reductionStatus = RoutingStore.normalizeReductionStatus(decoded[index].reductionStatus)
    }
    profiles = decoded
    assignments = try container.decode([String: String].self, forKey: .assignments)
    publishedRevision = try container.decodeIfPresent(String.self, forKey: .publishedRevision)
    manualAssignments = try container.decodeIfPresent([String].self, forKey: .manualAssignments)
    policyGroups = try container.decodeIfPresent([PolicyGroup].self, forKey: .policyGroups)
    policyBindings = try container.decodeIfPresent([TrackedPolicyBinding].self, forKey: .policyBindings)
  }
}
private struct ManagedSourceConfiguration: Codable, Equatable {
  let id: String
  let url: String
  let destination: String
  let matchMode: String
}
private struct ManagedSourceState: Codable {
  let source: ManagedSourceConfiguration
  var domains: [String]
  var revision: String?
  var lastSuccessfulFetch: Date?
  var schedule: RefreshSchedule
}
struct ManagedCandidate {
  fileprivate let record: RoutingRecord
  fileprivate let generation: UUID?
}
private struct RoutingRecord: Codable {
  var id: String
  var name: String
  var providerSubscriptionID: String?
  var providerProfile: Data?
  var providerRouteModel: Data?
  var workingProfile: Data
  var routeModel: Data
  var edited: Bool
  var enabled: Bool
  var updatedAt: Date
  var geofileStatus: String
  var geoipURL: String?
  var geositeURL: String?
  var lastGeoRefresh: Date?
  var assetRevision: String?
  var originalAssetRevision: String?
  var originalGeofileDigests: [String: String]?
  var geoipUpdatedAt: Date?
  var geositeUpdatedAt: Date?
  var geoipDownloadedSource: String?
  var geositeDownloadedSource: String?
  var geoipValidators: GeofileValidators?
  var geositeValidators: GeofileValidators?
  var geofileError: String?
  var reductionStatus: String?
  // Codes the geofiles lack, which Direct, Block and domestic DNS rules skip.
  var skippedGeodata: [String]?
  // The lists the other profiles over the same links named when the files were made, which they keep.
  var otherGeodata: [String]?
  // Selectors the assigned servers' own configs name; the reduced files keep them.
  var serverGeodata: [String]?
  var serverGeodataRefs: [String]?
  var managedSources: [ManagedSourceState]?
  var managedRevision: String?
  var publicationGeneration: UUID?
  var policy: RoutingPolicyDocument? = nil
  var derivedFromSubscriptionIDs: [String]? = nil
  var restrictedLineage: Bool? = nil
}

// Apps that keep each version beside the previous one, such as Claude Code that the Claude app
// installs (~/Library/Application Support/Claude/claude-code/<version>/<build>/claude.app), get a
// new path with every update. Their rule is that folder of versions when it holds nothing else: the
// nearest version among the app's four parents.
enum RoutingApplicationRule {
  static func versionsFolder(of path: String, fileManager: FileManager = .default,
                             home: String = userHome) -> String? {
    guard let candidate = candidateRoot(of: path) else { return nil }
    let directory: [String: Any]
    do {
      directory = ["status": "entries", "entries": try fileManager.contentsOfDirectory(atPath: candidate)]
    } catch let error as CocoaError where error.code == .fileReadNoPermission {
      // The App Sandbox lists no folder in the user's Library, where the Claude app keeps
      // Claude Code. A folder of versions there belongs to the app that updates it.
      directory = ["status": "permissionDenied"]
    } catch {
      directory = ["status": "unavailable"]
    }
    guard let reply = try? RoutingDomainDecoder.request("versionFolderRule", payload: [
      "action": "resolve",
      "platform": "macos",
      "path": path,
      "directory": directory,
      "home": home,
    ]) else { return nil }
    return reply["folder"] as? String
  }

  // For a saved rule that names one version, even one an update removed, the rule that
  // follows updates; otherwise nil.
  static func suggestion(forSaved rule: String, fileManager: FileManager = .default,
                         home: String = userHome) -> String? {
    guard rule.hasPrefix("/") else { return nil }
    let path = rule.hasSuffix("/") ? String(rule.dropLast()) : rule
    guard let folder = versionsFolder(of: path, fileManager: fileManager, home: home), folder != rule else { return nil }
    return folder
  }

  // NSHomeDirectory() names the app's container inside the App Sandbox.
  static let userHome: String = {
    guard let entry = getpwuid(getuid()), let directory = entry.pointee.pw_dir else { return NSHomeDirectory() }
    return String(cString: directory)
  }()

  static func isVersion(_ name: String) -> Bool {
    guard let reply = try? RoutingDomainDecoder.request("versionFolderRule", payload: [
      "action": "isVersionName",
      "name": name,
    ]) else { return false }
    return reply["isVersion"] as? Bool ?? false
  }

  private static func candidateRoot(of path: String) -> String? {
    guard let reply = try? RoutingDomainDecoder.request("versionFolderRule", payload: [
      "action": "candidateRoot",
      "platform": "macos",
      "path": path,
    ]) else { return nil }
    return reply["root"] as? String
  }
}
