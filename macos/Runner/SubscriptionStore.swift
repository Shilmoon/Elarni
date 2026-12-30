#if canImport(AppKit)
import AppKit
#endif
import CryptoKit
import Foundation
import Security

/// Build-time release checkpoint for per-rule policy routing (Plan §5.1).
/// Selected strictly at compile time via Swift active compilation conditions:
///   `-D ELARNI_POLICY_RELEASE_FIXED` -> `.fixed`
///   `-D ELARNI_POLICY_RELEASE_GROUPS` -> `.groups`
///   default (or unknown) -> `.legacy`
/// Never overridden by provider headers/bodies, user preferences, environment variables, IPC, or CLI args.
enum ApplePolicyReleaseCheckpoint: String, Equatable, Sendable {
  case legacy
  case fixed
  case groups

  static var current: ApplePolicyReleaseCheckpoint {
#if ELARNI_POLICY_RELEASE_GROUPS
    return .groups
#elseif ELARNI_POLICY_RELEASE_FIXED
    return .fixed
#else
    return .legacy
#endif
  }

  var fixedTargetsEnabled: Bool { self != .legacy }
  var policyGroupsEnabled: Bool { self == .groups }
  var policyGroupImportVersion: Int { self == .groups ? 1 : 0 }
}

/// Host-computed policy capabilities (Plan §3.6, §3.7 F7, §5.1). Never read from YAML, headers, pasted text,
/// remote directives, or untrusted IPC payloads.
struct ApplePolicyCapabilities: Equatable {
  /// Compile-time release checkpoint (Plan §5.1).
  static let releaseCheckpoint: ApplePolicyReleaseCheckpoint = .current
  /// Build-time release gate for local fixed rules and managed targets.
  static let releaseFixedTargetsEnabled: Bool = releaseCheckpoint.fixedTargetsEnabled
  /// Build-time release gate for automatic Clash group import (F7).
  static let releasePolicyGroupImportVersion: Int = releaseCheckpoint.policyGroupImportVersion
  /// Build-time release gate for local policy group creation/mutation and live selection.
  static let releasePolicyGroupsEnabled: Bool = releaseCheckpoint.policyGroupsEnabled
  var policyGroupImportVersion: Int = 0
  var policyGroupsEnabled: Bool = false
  var fixedTargetsEnabled: Bool = releaseFixedTargetsEnabled
  var corePolicyGroupImportVersion: Int = 0
  var helperPolicyGroupImportVersion: Int = 0
  static let releaseDefault = ApplePolicyCapabilities()

  static func intersect(
    releaseGate: Int = releasePolicyGroupImportVersion,
    host: Int,
    domain: Int,
    core: Int,
    helper: Int = 0
  ) -> Int {
    max(0, min(releaseGate, host, domain, core, helper))
  }

  static func intersect(
    checkpoint: ApplePolicyReleaseCheckpoint,
    host: Int,
    domain: Int,
    core: Int,
    helper: Int = 0
  ) -> Int {
    intersect(
      releaseGate: checkpoint.policyGroupImportVersion,
      host: host,
      domain: domain,
      core: core,
      helper: helper
    )
  }

  /// The group import version in a capability reply of the core or the running extension; 0 unless its manifest is known.
  static func groupImportVersion(in reply: [String: Any]?) -> Int {
    guard let reply, reply["manifest"] as? Int == 1 else { return 0 }
    return max(0, min(1, reply["clashGroupImport"] as? Int ?? 0))
  }

  /// What the release stage, the linked core and the running extension (`helper`) allow together.
  static func negotiated(checkpoint: ApplePolicyReleaseCheckpoint, helper: Int) -> ApplePolicyCapabilities {
    let host = checkpoint.policyGroupImportVersion
    let core = host > 0 ? groupImportVersion(in: SubscriptionFeedFetcher.corePolicyCapabilities()) : 0
    return ApplePolicyCapabilities(
      policyGroupImportVersion: intersect(checkpoint: checkpoint, host: host, domain: 1, core: core, helper: helper),
      policyGroupsEnabled: checkpoint.policyGroupsEnabled,
      fixedTargetsEnabled: checkpoint.fixedTargetsEnabled,
      corePolicyGroupImportVersion: core,
      helperPolicyGroupImportVersion: helper
    )
  }
}

/// Deterministic crash-injection error for journal recovery tests (Plan §6.1).
struct SimulatedCrashError: Error, Equatable {
  let phase: String
}

/// When a download refreshes next. A subscription's is written and read by the shared schedule
/// (SubscriptionStore.scheduleReply, D-2, D-3); the rules here are a managed routing list's.
struct RefreshSchedule: Codable, Equatable {
  /// What a failed refresh met, which sets when the next one runs.
  enum Failure {
    /// An answer that needs the user's approval, such as a captive portal's or a redirect to a private address.
    case approval
    /// Anything else.
    case other
  }

  var nextRefreshAt: Date
  var retryIndex = 0
  var retryAt: Date?
  var errorCategory: String?
  /// Older versions stopped refreshing after an approval requirement or a device reply; read, never set.
  var paused = false

  private static func scheduleReply(_ payload: [String: Any]) -> [String: Any] {
    guard let reply = try? RoutingDomainDecoder.request("managedRefreshSchedule", payload: payload),
          reply["schemaVersion"] as? Int == 1 else {
      preconditionFailure("managedRefreshSchedule FFI request failed")
    }
    return reply
  }

  private func encodedState(relativeTo now: Date) -> [String: Any] {
    var state: [String: Any] = [
      "nextRefreshAt": nextRefreshAt.timeIntervalSince(now),
      "retryIndex": retryIndex < 0 || retryIndex >= 3 ? 3 : retryIndex,
      "paused": paused,
    ]
    if let retryAt { state["retryAt"] = retryAt.timeIntervalSince(now) }
    if let errorCategory { state["errorCategory"] = errorCategory }
    return state
  }

  private mutating func applyState(_ state: [String: Any], relativeTo now: Date) {
    guard let nextOffset = state["nextRefreshAt"] as? Double,
          let nextRetryIndex = state["retryIndex"] as? Int,
          let nextPaused = state["paused"] as? Bool else {
      preconditionFailure("managedRefreshSchedule returned malformed appleStep state")
    }
    nextRefreshAt = Date(timeInterval: nextOffset, since: now)
    retryIndex = nextRetryIndex
    retryAt = (state["retryAt"] as? Double).map { Date(timeInterval: $0, since: now) }
    errorCategory = state["errorCategory"] as? String
    paused = nextPaused
  }

  static func interval(_ seconds: Double?, default fallback: Double) -> Double {
    guard fallback.isFinite else { return fallback }
    var payload: [String: Any] = ["op": "interval", "defaultSeconds": fallback]
    if let seconds, seconds.isFinite { payload["seconds"] = seconds }
    guard let resolved = scheduleReply(payload)["seconds"] as? Double else {
      preconditionFailure("managedRefreshSchedule interval returned malformed reply")
    }
    return resolved
  }

  static func initial(last: Date?, now: Date, interval: Double) -> Self {
    Self(nextRefreshAt: last?.addingTimeInterval(interval) ?? now)
  }

  /// A time further ahead than `longest`, the furthest its schedule writes one, and an hour for a clock
  /// corrected by minutes, was written while the clock ran ahead: it is due now, or it could take years.
  static func deadline(_ at: Date?, now: Date, longest: Double) -> Date? {
    var payload: [String: Any] = ["op": "clockCheck", "now": 0.0, "longest": longest]
    if let at {
      let offset = at.timeIntervalSince(now)
      if offset.isFinite { payload["at"] = offset }
    }
    guard let effective = scheduleReply(payload)["effectiveAt"] as? Double else { return nil }
    return Date(timeInterval: effective, since: now)
  }

  /// When it is due, under `deadline`; a schedule an older version paused is due like any other. Retries, at most
  /// 1800 s or the interval ahead, stay within its bound.
  func due(now: Date, interval: Double) -> Date? {
    let reply = Self.scheduleReply([
      "op": "appleStep",
      "action": "due",
      "state": encodedState(relativeTo: now),
      "now": 0.0,
      "interval": interval,
    ])
    guard let dueAt = reply["dueAt"] as? Double else { return nil }
    return Date(timeInterval: dueAt, since: now)
  }

  mutating func succeeded(now: Date, interval: Double, jitter: Double) {
    var payload: [String: Any] = [
      "op": "appleStep",
      "action": "succeeded",
      "state": encodedState(relativeTo: now),
      "now": 0.0,
      "interval": interval,
    ]
    if jitter.isFinite { payload["jitter"] = jitter }
    guard let state = Self.scheduleReply(payload)["state"] as? [String: Any] else {
      preconditionFailure("managedRefreshSchedule appleStep succeeded returned malformed reply")
    }
    applyState(state, relativeTo: now)
  }

  mutating func failed(now: Date, interval: Double, category: String, failure: Failure) {
    let reply = Self.scheduleReply([
      "op": "appleStep",
      "action": "failed",
      "state": encodedState(relativeTo: now),
      "now": 0.0,
      "interval": interval,
      "category": category,
      "failureKind": failure == .approval ? "approval" : "other",
    ])
    guard let state = reply["state"] as? [String: Any] else {
      preconditionFailure("managedRefreshSchedule appleStep failed returned malformed reply")
    }
    applyState(state, relativeTo: now)
  }
}

/// A domain compile's operation and payload. The payload is built once and only read after that.
struct CompileRequest: @unchecked Sendable {
  let operation: String
  let payload: [String: Any]
}

struct SubscriptionSecretAccess {
#if os(iOS)
  static let service = "com.elarni.ios.endpoint"
#else
  static let service = "com.elarni.mac.endpoint"
#endif
  var add: (CFDictionary, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus = SecItemAdd
  var copy: (CFDictionary, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus = SecItemCopyMatching
  var update: (CFDictionary, CFDictionary) -> OSStatus = SecItemUpdate
  var delete: (CFDictionary) -> OSStatus = SecItemDelete
  var accessGroup: () throws -> String = {
#if os(iOS)
    return try IOSPlatform.keychainAccessGroup()
#else
    let suffix = ".com.elarni.mac.shared"
    guard let task = SecTaskCreateFromSelf(nil),
          let groups = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil) as? [String],
          let group = groups.first(where: { $0.count > suffix.count && $0.hasSuffix(suffix) })
    else { throw SubscriptionError.keychainFailure }
    return group
#endif
  }

  /// The item `ref` of the data protection Keychain, or nil when it has none.
  func read(ref: String) throws -> Data? {
    var value: CFTypeRef?
    let status = copy([
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: Self.service,
      kSecAttrAccount: ref,
      kSecAttrAccessGroup: try accessGroup(),
      kSecUseDataProtectionKeychain: true,
      kSecReturnData: true,
      kSecMatchLimit: kSecMatchLimitOne,
    ] as CFDictionary, &value)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let data = value as? Data else {
      throw SubscriptionError.keychainFailure
    }
    return data
  }

  /// Adds an item that stays on this device, readable from its first unlock after a start on.
  func store(_ data: Data, ref: String) throws -> OSStatus {
    add([
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: Self.service,
      kSecAttrAccount: ref,
      kSecAttrAccessGroup: try accessGroup(),
      kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      kSecAttrSynchronizable: false,
      kSecUseDataProtectionKeychain: true,
      kSecValueData: data,
    ] as CFDictionary, nil)
  }
}

@MainActor
final class SubscriptionStore {
  private static let service = SubscriptionSecretAccess.service
  private nonisolated static let maxFeedBytes = 4 * 1024 * 1024
  /// The refusals of shareLinks, which the macOS window recognises to word them in its language.
  static let sharingDisabledMessage = "This provider has disabled sharing."
  static let noShareLinkSuffix = " has no share link. Share it from its own page."

  private var catalog: SubscriptionCatalog { didSet { shownChanges &+= 1 } }
  /// Moves with everything of this store that `snapshot()` shows.
  private var shownChanges: UInt64 = 0
  private let instance = UUID().uuidString
  /// Names what `snapshot()` shows: while it stays, so does the snapshot. Take it before the snapshot it is sent with: a
  /// Keychain that could not be read meanwhile moves it, so that the next one is asked for again.
  var snapshotKey: String { "\(instance) \(shownChanges) \(routing.changes) \(autoUpdateInterval()) \(previewContext())" }
  // A join or restore must not replace edits saved while the helper was running.
  private(set) var catalogRevision: UInt64 = 0
  // Tracks durable catalog edits that can invalidate an in-flight refresh candidate
  // (excluding concurrent selection/metadata updates explicitly merged at publication): those of
  // the whole catalog, and those of one subscription, which leave the others' candidates valid.
  private var durableEditRevision: UInt64 = 0
  private var subscriptionEditRevisions: [String: UInt64] = [:]
  private(set) var coordinatedRevision: UInt64 = 0
  private(set) var lastRestoreRepairSummary: [String: Any]? = nil
  private let catalogURL: URL
  private var refreshTasks: [String: [(id: UUID, scheduled: Bool, task: Task<SubscriptionOperationResult, Error>)]] = [:]
  private var refreshGenerations: [String: UUID] = [:]
  // Refreshes that merged the stored links and wait to publish: an account page teaches these subscriptions no links.
  private var mergedRefreshes: [String: UUID] = [:]
  private let transactionURL: URL
  private var transaction: RefreshTransaction?
  /// The last restore's shown server IDs, from the backup's to the new ones, and from each server of the
  /// catalog before it that a per-app target named and the backup brought back shown under another ID.
  private(set) var restoredNodeIDs: [String: String] = [:]
  var publicationInProgress: Bool { transaction != nil }
  private(set) var publicationRecoveryRequired = false
  var runtimeReconciliationRequired: Bool { catalog.runtimeReconciliationRequired == true }
  /// Secret references pinned by an active tunnel/snapshot; never reclaimed until released.
  var activeSnapshotSecretRefs: () -> Set<String> = { [] }
  /// Host-computed trusted capabilities; never sourced from untrusted inputs (Plan §3.7 F7, §5.1).
  let explicitReleaseCheckpoint: ApplePolicyReleaseCheckpoint?
  var releaseCheckpoint: ApplePolicyReleaseCheckpoint {
    explicitReleaseCheckpoint ?? ApplePolicyCapabilities.releaseCheckpoint
  }
  var policyCapabilitiesProvider: () -> ApplePolicyCapabilities = { .releaseDefault }
  var trustedFixedTargetsEnabled: Bool {
    releaseCheckpoint.fixedTargetsEnabled && policyCapabilitiesProvider().fixedTargetsEnabled
  }
  var trustedPolicyGroupImportVersion: Int {
    let checkpoint = releaseCheckpoint
    guard checkpoint.policyGroupImportVersion > 0 else { return 0 }
    let caps = policyCapabilitiesProvider()
    return ApplePolicyCapabilities.intersect(
      checkpoint: checkpoint,
      host: caps.policyGroupImportVersion,
      domain: 1,
      core: caps.corePolicyGroupImportVersion,
      helper: caps.helperPolicyGroupImportVersion
    )
  }
  var trustedPolicyGroupsEnabled: Bool {
    releaseCheckpoint.policyGroupsEnabled && policyCapabilitiesProvider().policyGroupsEnabled
  }
#if os(iOS)
  static let hostDeviceClass = "ios"
#else
  static let hostDeviceClass = "desktop"
#endif
  var budgetDeviceClass: String = SubscriptionStore.hostDeviceClass
  /// Test hook invoked at journal phases ("afterRoutingWrite", "afterCatalogWrite", "afterAcknowledge").
  var onTransactionPhase: ((String) throws -> Void)?
  /// Restores original per-app server targets when a deletion transaction rolls back or recovers on launch.
  var restorePerAppTargets: (([String: String]) throws -> Void)?
  var now: () -> Date = Date.init
  /// The schedule's draw for a successful refresh, in 0...1 (D-9e).
  var jitter: () -> Double = { Double.random(in: 0...1) }
  var autoUpdateInterval: () -> Double = { 4 * 3600 }
  /// Recovery's state: whether it is on and its list, in order. A refresh that removes the selected server
  /// hands over in that order (D-5).
  var recovery: () -> (enabled: Bool, nodeIDs: [String]) = { (false, []) }
#if !os(iOS)
  /// Answers an operation's per-server core requests in one `elarni-core` launch off the main actor; checks wrap it
  /// to hold or count the work.
  var invokeCore: @Sendable ([SubscriptionFeedFetcher.CoreRequest]) async throws -> [[String: Any]?] = { requests in
    try await SubscriptionFeedFetcher.invokeEnvelopes(requests)
  }
#endif
  var publishRefresh: ((RefreshCandidate) async throws -> Void)?
  /// The compile of one server under its routes and IP preference, whose work runs off the main actor.
  typealias ServerCompiler = ([String: Any], [String: Any]?, String?) throws -> @Sendable () throws -> [String: Any]
  /// A compiler that keeps the app's settings as they are now, however long the servers of a catalog take.
  var compilePreview: (() throws -> ServerCompiler)?
  /// The request compilePreview sends for one server, for `validate` to ask for many at once.
  typealias ServerRequest = ([String: Any], [String: Any]?, String?) throws -> CompileRequest
  var previewRequest: (() throws -> ServerRequest)?
  var previewContext: () -> String = { "" }
  /// What compilePreview reads besides previewContext; validate compiles a server again when it changes.
  var compileContext: () -> String = { "" }
  private let challengeVault = SubscriptionApprovalChallengeVault()
  private let secretAccess: SubscriptionSecretAccess
  private let seal: CatalogSeal
  /// This start found no catalog that it could open: a first one, also with the backup of another device.
  let startedEmpty: Bool
  let routing: RoutingStore

  init(directory suppliedDirectory: URL? = nil, routing suppliedRouting: RoutingStore? = nil,
       secretAccess: SubscriptionSecretAccess = SubscriptionSecretAccess(),
       restorePerAppTargets: (([String: String]) throws -> Void)? = nil,
       releaseCheckpoint: ApplePolicyReleaseCheckpoint? = nil) throws {
    self.secretAccess = secretAccess
    let seal = CatalogSeal(secretAccess)
    self.seal = seal
    self.restorePerAppTargets = restorePerAppTargets
    explicitReleaseCheckpoint = releaseCheckpoint
    let checkpoint = releaseCheckpoint ?? ApplePolicyCapabilities.releaseCheckpoint
    // Production and unnegotiated instances default core/helper import capabilities to 0 (closed)
    // until real core + helper/extension negotiation reports supported versions (Plan §3.7 F7, §5.1).
    policyCapabilitiesProvider = {
      ApplePolicyCapabilities(
        policyGroupImportVersion: checkpoint.policyGroupImportVersion,
        policyGroupsEnabled: checkpoint.policyGroupsEnabled,
        fixedTargetsEnabled: checkpoint.fixedTargetsEnabled
      )
    }
    routing = try suppliedRouting ?? RoutingStore(
      directory: suppliedDirectory?.appendingPathComponent("routing", isDirectory: true), secretAccess: secretAccess
    )
    let directory = try suppliedDirectory ?? FileManager.default.url(
      for: .applicationSupportDirectory,
      in: .userDomainMask,
      appropriateFor: nil,
      create: true
    ).appendingPathComponent("Elarni", isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    catalogURL = directory.appendingPathComponent("subscriptions-v1.json")
    transactionURL = directory.appendingPathComponent("refresh-transaction-v1.json")
    let savedCatalog = try seal.open(catalogURL, journal: transactionURL), savedJournal = try seal.open(transactionURL)
    startedEmpty = savedCatalog == nil && savedJournal == nil
    let recovery = try savedJournal.map { try JSONDecoder().decode(RefreshTransaction.self, from: $0.data) }
    let onDiskCatalog: SubscriptionCatalog?
    if let savedCatalog {
      let decoded = try JSONDecoder().decode(SubscriptionCatalog.self, from: savedCatalog.data)
      if decoded.schemaVersion > 1 { throw SubscriptionError.unsupportedSchemaVersion(decoded.schemaVersion) }
      onDiskCatalog = decoded
    } else {
      onDiskCatalog = nil
    }
    if let recovery {
      if recovery.schemaVersion > 2 { throw SubscriptionError.unsupportedSchemaVersion(recovery.schemaVersion) }
      guard recovery.schemaVersion == 1 || recovery.schemaVersion == 2 else { throw SubscriptionError.invalidCatalog }
    }
    seal.migrate(catalogURL, savedCatalog)
    seal.migrate(transactionURL, savedJournal)
    var pendingRollback: RefreshTransaction? = nil
    if let recovery {
      let onDiskSubRev = onDiskCatalog?.catalogRevision ?? 0
      let onDiskRoutingRev = routing.onDiskRevision() ?? 0
      let highestCommittedRev = max(onDiskSubRev, onDiskRoutingRev)
      let currentCatalogURL = catalogURL
      let currentRoutingDigest = routing.catalogFileDigest()
      let isStaleJournal = recovery.targetRevision.map { targetRev in
        highestCommittedRev > targetRev
      } ?? false
      let isAcknowledgedComplete: Bool = {
        guard recovery.phase == "acknowledged", onDiskCatalog != nil,
              let expSub = recovery.committedSubscriptionsDigest,
              let expRouting = recovery.committedRoutingDigest else { return false }
        return seal.digest(of: currentCatalogURL) == expSub && currentRoutingDigest == expRouting
      }()
      if isStaleJournal {
        var current = onDiskCatalog ?? SubscriptionCatalog(schemaVersion: 1, subscriptions: [], selectedNodeID: nil)
        let liveRefs = Self.catalogLiveSecretRefs(current)
        let orphaned = recovery.candidateSecretRefs.filter { !liveRefs.contains($0) }
        var needsWrite = onDiskCatalog == nil
        if !orphaned.isEmpty {
          current.detachedRetiredSecretRefs = Array(Set((current.detachedRetiredSecretRefs ?? []) + orphaned)).sorted()
          needsWrite = true
        }
        if (current.catalogRevision ?? 0) < highestCommittedRev {
          current.catalogRevision = highestCommittedRev
          needsWrite = true
        }
        if needsWrite {
          try seal.write(JSONEncoder().encode(current), to: catalogURL)
        }
        catalog = current
        try FileManager.default.removeItem(at: transactionURL)
      } else if isAcknowledgedComplete, let current = onDiskCatalog {
        catalog = current
        try FileManager.default.removeItem(at: transactionURL)
      } else {
        catalog = try JSONDecoder().decode(SubscriptionCatalog.self, from: recovery.subscriptions)
        if catalog.schemaVersion > 1 { throw SubscriptionError.unsupportedSchemaVersion(catalog.schemaVersion) }
        pendingRollback = recovery
      }
    } else if let onDiskCatalog {
      catalog = onDiskCatalog
    } else {
      catalog = SubscriptionCatalog(schemaVersion: 1, subscriptions: [], selectedNodeID: nil)
    }
    guard catalog.schemaVersion == 1,
          catalog.subscriptions.allSatisfy({ record in
            (record.riskCodes ?? []).allSatisfy { SubscriptionRiskCode(rawValue: $0) != nil }
          }) else { throw SubscriptionError.invalidCatalog }
    if let pendingRollback {
      transaction = pendingRollback
      try rollbackPublication(recoveringAfterInterruption: true)
    }
    coordinatedRevision = max(catalog.catalogRevision ?? 0, routing.currentRevision)
    routing.setCoordinatedRevision(coordinatedRevision)
    if coordinatedRevision > 0 {
      if (catalog.catalogRevision ?? 0) < coordinatedRevision {
        catalog.catalogRevision = coordinatedRevision
        try seal.write(JSONEncoder().encode(catalog), to: catalogURL)
      }
      if (routing.onDiskRevision() ?? 0) < coordinatedRevision {
        try routing.persistCoordinatedRevision(coordinatedRevision, recordRoutingMutation: false)
      }
    }
    backfillServerRouting()
    // Only full profiles carry their own rules.
    routing.serverRefs = { [weak self] subscriptions in
      self?.catalog.subscriptions.filter { subscriptions.contains($0.id) }.flatMap(\.nodes)
        .filter { $0.format == "xrayProfile" }.map(\.outboundRef).sorted() ?? []
    }
    routing.serverConfigs = { [weak self] subscriptions in
      guard let self else { return [] }
      return try self.catalog.subscriptions.filter { subscriptions.contains($0.id) }.flatMap(\.nodes)
        .filter { $0.format == "xrayProfile" }
        .map { try JSONSerialization.jsonObject(with: self.readSecret(ref: $0.outboundRef)) }
    }
    routing.isSubscriptionRestricted = { [weak self] subID in
      guard let self else { return false }
      return self.catalog.subscriptions.first(where: { $0.id == subID })?.metadata?.hideURL == true
    }
    routing.nextCoordinatedRevision = { [weak self] in
      self?.coordinatedRevision ?? 0
    }
    routing.activeTransactionTargetRevision = { [weak self] in
      self?.transaction?.targetRevision
    }
    routing.onRevisionCommitted = { [weak self] rev in
      try self?.syncCoordinatedRevisionFromRouting(rev)
    }
    // The servers that rules and groups name: the first snapshot already says when the secret of one is gone.
    let named = routing.policyServers
    _ = try? policyFacts(of: policyNodes(in: catalog).filter {
      named.contains(PolicyServerRef(subscriptionId: $0.record.id, nodeId: $0.node.id))
    }.map(\.node))
  }

  private func syncCoordinatedRevisionFromRouting(_ rev: UInt64) throws {
    guard transaction == nil else { return }
    let target = max(coordinatedRevision, rev)
    try saveCatalog(coordinatedTarget: target)
  }

  func commitRoutingRevision() throws {
    guard transaction == nil else { return }
    let target = max(coordinatedRevision + 1, routing.currentRevision)
    let previousCoordinated = coordinatedRevision
    let previousRoutingCheckpoint = try routing.checkpoint()
    do {
      try routing.persistCoordinatedRevision(target)
      try saveCatalog(coordinatedTarget: target)
    } catch {
      coordinatedRevision = previousCoordinated
      try? routing.restore(previousRoutingCheckpoint)
      throw error
    }
  }

  /// True while any legacy `xrayProfile` node still has `serverRouting == nil` due to a
  /// transient Keychain failure at launch, so `snapshot()` / `outbound(nodeID:)` retry backfill
  /// once the Keychain becomes readable.
  private var needsServerRoutingBackfill = false

  /// One-time migration for upgraded catalogs saved before `serverRouting` existed:
  /// reads each legacy `xrayProfile` node's stored config once and persists its `serverRouting`
  /// flag so warm `snapshot()` calls never touch the Keychain. Retries automatically when a
  /// transient Keychain error clears and the secret becomes readable.
  private func backfillServerRouting() {
    var changed = false
    var pending = false
    for sIndex in catalog.subscriptions.indices {
      for nIndex in catalog.subscriptions[sIndex].nodes.indices {
        let node = catalog.subscriptions[sIndex].nodes[nIndex]
        guard node.format == "xrayProfile", node.serverRouting == nil else { continue }
        do {
          let raw = try readSecret(ref: node.outboundRef)
          let config = try JSONSerialization.jsonObject(with: raw) as? [String: Any]
          catalog.subscriptions[sIndex].nodes[nIndex].serverRouting = config.map(Self.hasServerRouting) ?? false
          changed = true
        } catch SubscriptionError.keychainFailure where !secretIsMissing(ref: node.outboundRef) {
          // Transient Keychain unavailability (e.g. locked device): retry once readable.
          pending = true
        } catch {
          // Permanently missing or undecodable secret; do not hammer Keychain on every snapshot.
        }
      }
    }
    needsServerRoutingBackfill = pending
    if pending { shownChanges &+= 1 }
    if changed {
      try? saveCatalog(affectsRefreshMerge: false)
    }
  }

  func hasSubscription(id: String) -> Bool {
    catalog.subscriptions.contains { $0.id == id }
  }

  func snapshot() -> [String: Any] {
    if needsServerRoutingBackfill {
      backfillServerRouting()
    }
    let context = previewContext()
    let locations = parsedLocations(for: catalog.subscriptions.flatMap { $0.nodes.map(\.displayName) })
    let subscriptions = catalog.subscriptions.map { subscriptionMap($0, context: context, locations: locations) }
    if revisions.count > 2 * catalog.subscriptions.reduce(0, { $0 + $1.nodes.count }) + 64 {
      let nodes = Set(catalog.subscriptions.flatMap { $0.nodes.map(\.id) })
      revisions = revisions.filter { nodes.contains($0.key) }
    }
    return [
      "selectedNodeId": catalog.selectedNodeID ?? NSNull(),
      "subscriptions": subscriptions,
    ]
  }

  func register(urlText: String) throws -> String {
    let input = try normalizeClientInput(urlText)
    let url = try validatedURL(input.text)
    // Compare normalized fetch URLs, not provider labels or wrapper links. A source the
    // Keychain lacks (a catalog restored to another device) matches nothing.
    for record in catalog.subscriptions where record.isLocal != true {
      guard let saved = try? readSecret(ref: record.sourceRef), let text = String(data: saved, encoding: .utf8),
            let original = try? normalizeClientInput(text) else { continue }
      if (try? validatedURL(original.text)) == url ||
          providerLinks(record).urls["refresh"].flatMap(URL.init(string:)) == url {
        return record.id
      }
    }
    return try registerSource(Data((input.shareLink ?? url.absoluteString).utf8), local: false,
      name: input.name.flatMap(usableDisplayText))
  }

  /// A link the user typed or pasted as a subscription's (Enter subscription URL, addSubscription): only what the shared
  /// reader calls a subscription comes in, so a server's link, an HTTP proxy or a routing link never comes in as one.
  func registerSubscription(urlText: String) throws -> String {
    guard try normalizeClientInput(urlText).kind == "subscription" else { throw SubscriptionError.notSubscriptionURL }
    return try register(urlText: urlText)
  }

  private func joinIndex() -> Int? {
    catalog.subscriptions.firstIndex(where: { $0.isLocal == true && $0.metadata?.hideURL != true })
  }

  /// The question before `text`, which a link or a file brings, adds anything: what it adds and from which address.
  /// Nothing is downloaded or stored here, and a text that adds nothing fails as its import would.
  func importQuestion(_ text: String) async throws -> ImportQuestion {
    _ = try normalizeClientInput(text)
    var payload: [String: Any] = ["text": text]
    var reply = try RoutingDomainDecoder.request("importQuestion", payload: payload)
    if reply["kind"] as? String == "link" {
      // The core reads the servers of a text that is no subscription or routing profile.
      let envelope = try await coreReplies([importRequest(Data(text.utf8))])[0]
      guard let envelope, envelope["success"] as? Bool == true, let imported = envelope["data"] as? [String: Any] else {
        _ = try Self.unwrapCapabilityRefusal { try importedFeed(envelope, groupCap: trustedPolicyGroupImportVersion) }
        throw SubscriptionError.invalidFeed
      }
      payload["profiles"] = imported["profiles"]
      payload["directives"] = imported["directives"]
      reply = try RoutingDomainDecoder.request("importQuestion", payload: payload)
    }
    guard let question = ImportQuestion(reply) else { throw SubscriptionError.invalidFeed }
    return question
  }

  func registerProfiles(_ content: String) async throws -> String {
    let input = try normalizeClientInput(content)
    let text = input.text
    // The core tells a subscription from a proxy link, as on every platform: an http(s) URL is an HTTP
    // proxy at a root path unless it is a panel's https://host/#Name.
    if input.kind == "subscription" {
      return try register(urlText: content)
    }
    let data = Data(text.utf8)
    guard data.count <= Self.maxFeedBytes else { throw SubscriptionError.feedTooLarge }
    let imported = try await importProfiles(data)
    // Local imports join one group and skip servers it already has or repeats. Its
    // source becomes the current server list, which the caller's refresh publishes.
    // Hidden sharing applies to a whole group, so hidden imports keep their own.
    guard !imported.hideURL else { return try registerSource(data, local: true) }
    guard transaction == nil, !runtimeReconciliationRequired else { throw SubscriptionError.invalidState }
    let index = joinIndex()
    let revision = catalogRevision
    var known = Set<String>()
    var nodes: [[String: Any]] = try (index.map { catalog.subscriptions[$0].nodes } ?? []).map { node in
      let stored = try readSecret(ref: node.outboundRef)
      guard var config = try JSONSerialization.jsonObject(with: stored) as? [String: Any] else { throw SubscriptionError.invalidFeed }
      if node.format != "xrayProfile" && node.format != "telegram" { config = ["outbounds": [config]] }
      known.insert(try outboundIdentity(JSONSerialization.data(withJSONObject: config)))
      return ["name": node.name, "format": node.format == "telegram" ? "telegram" : "xrayProfile",
        "config": config, "groupOverrides": node.groupOverrides ?? [:]]
    }
    for node in imported.nodes {
      guard known.insert(try outboundIdentity(node.outbound)).inserted else { continue }
      nodes.append(["name": node.name, "format": node.format, "config": try JSONSerialization.jsonObject(with: node.outbound)])
    }
    // A first import keeps its own text unless it repeats a server.
    if index == nil && nodes.count == imported.nodes.count { return try registerSource(data, local: true) }
    // The refresh reads every server back as a restore does; one it would refuse must not cost the group its
    // current source, which the join replaces.
    let groupCap = trustedPolicyGroupImportVersion
    let read = try await parseBackupNodes(nodes).map { try $0.get() }
    guard transaction == nil, !runtimeReconciliationRequired, catalogRevision == revision else {
      throw SubscriptionError.invalidState
    }
    let id = try joinSource(nodes, imported: imported, into: index)
    joined = catalog.subscriptions.first { $0.id == id }.map { ($0.sourceRef, groupCap, read) }
    return id
  }

  /// The servers of the last join, as the core read them: the refresh that publishes its source, which no other join
  /// writes under the same `ref`, does not have them read a second time.
  private var joined: (ref: String, groupCap: Int, nodes: [ParsedNode])?

  private func joinSource(_ nodes: [[String: Any]], imported: ParsedImport, into index: Int?) throws -> String {
    let source = try JSONSerialization.data(withJSONObject: ["elarniLocalNodes": nodes,
      "elarniDirectives": imported.directives,
      // What this import left out, which the group's page counts as a subscription's does.
      "elarniSkippedCount": imported.skippedCount, "elarniSkippedKinds": imported.skippedKinds])
    guard source.count <= Self.maxFeedBytes else { throw SubscriptionError.feedTooLarge }
    guard let index else { return try registerSource(source, local: true) }
    let group = catalog.subscriptions[index]
    // A refresh awaiting publication still owns this source reference.
    guard refreshGenerations[group.id] == nil else { throw SubscriptionError.invalidState }
    let ref = "subscription.\(group.id).source.\(UUID().uuidString.lowercased())"
    try storeSecret(source, ref: ref)
    catalog.subscriptions[index].sourceRef = ref
    do { try saveCatalog(subscriptionID: group.id) } catch {
      catalog.subscriptions[index].sourceRef = group.sourceRef
      deleteSecret(ref)
      throw error
    }
    deleteSecret(group.sourceRef)
    return group.id
  }

  private func registerSource(_ data: Data, local: Bool, name: String? = nil) throws -> String {
    guard transaction == nil, !runtimeReconciliationRequired else { throw SubscriptionError.invalidState }
    let id = UUID().uuidString.lowercased()
    let sourceRef = "subscription.\(id).source"
    try storeSecret(data, ref: sourceRef)
    let record = SubscriptionRecord(
      id: id,
      manualName: nil,
      providerName: name ?? (local ? "Local profiles" : fallbackName()),
      sourceRef: sourceRef,
      finalURLRef: nil,
      lastSuccessfulFetch: nil,
      status: "refreshing",
      riskCodes: nil,
      nodes: [],
      isLocal: local,
      importedName: name
    )
    catalog.subscriptions.append(record)
    do {
      try saveCatalog(subscriptionID: id)
    } catch {
      catalog.subscriptions.removeAll(where: { $0.id == id })
      deleteSecret(sourceRef)
      throw error
    }
    return id
  }

  /// `explicitImport`: the user added or imported this subscription, which selects its first server when none
  /// is selected (D-6). The approval of an import's fetch carries it on, whatever `explicitImport` then says.
  func refresh(
    id: String,
    interactive: Bool = true,
    challenge: String? = nil,
    format: String? = nil,
    explicitImport: Bool = false
  ) async throws -> SubscriptionOperationResult {
    guard !publicationRecoveryRequired else { throw SubscriptionError.invalidState }
    guard catalog.subscriptions.contains(where: { $0.id == id }) else { throw SubscriptionError.notFound }
    try Task.checkCancellation()
    // The app's own refresh gives way to one that already runs, and to the user's, which would download the same again.
    if !interactive, refreshTasks[id] != nil { throw CancellationError() }
    if interactive { dropScheduledRefresh(id) }
    let generation = UUID()
    let predecessor = refreshTasks[id]?.last?.task
    let task = Task { @MainActor in
      // Each caller owns its options and cancellation. Await the previous
      // publication/rollback before assigning this request's generation.
      if let predecessor { _ = try? await predecessor.value }
      try Task.checkCancellation()
      guard !self.publicationRecoveryRequired else { throw SubscriptionError.invalidState }
      self.refreshGenerations[id] = generation
      defer {
        if self.refreshGenerations[id] == generation { self.refreshGenerations.removeValue(forKey: id) }
      }
      return try await self.prepareRefresh(id: id, generation: generation, interactive: interactive, challenge: challenge,
        format: format, explicitImport: explicitImport)
    }
    refreshTasks[id, default: []].append((generation, !interactive, task))
    defer {
      refreshTasks[id]?.removeAll { $0.id == generation }
      if refreshTasks[id]?.isEmpty == true { refreshTasks.removeValue(forKey: id) }
    }
    return try await withTaskCancellationHandler { try await task.value } onCancel: { task.cancel() }
  }

  /// Ends the app's own refresh of `id` for a change of the user, which would wait for its download or be refused.
  /// Nothing waits for that end either: without its generation it stores and publishes nothing more. One that
  /// publishes already stays.
  private func dropScheduledRefresh(_ id: String) {
    guard transaction == nil, let running = refreshTasks[id], running.allSatisfy(\.scheduled) else { return }
    running.forEach { $0.task.cancel() }
    refreshTasks.removeValue(forKey: id)
    refreshGenerations.removeValue(forKey: id)
  }

  /// Calls Rust `catalogMutation` v1 and strictly validates `schemaVersion == 1` (rejecting missing, non-integer, boolean, or mismatched versions).
  nonisolated static func catalogMutation(
    _ payload: [String: Any],
    request: (String, [String: Any]) throws -> [String: Any] = { try RoutingDomainDecoder.request($0, payload: $1) }
  ) throws -> [String: Any] {
    let reply = try request("catalogMutation", payload)
    try validateCatalogMutationSchemaVersion(reply)
    return reply
  }

  nonisolated static func validateCatalogMutationSchemaVersion(_ reply: [String: Any]) throws {
    guard let raw = reply["schemaVersion"] as? NSNumber,
          CFGetTypeID(raw) != CFBooleanGetTypeID(),
          !CFNumberIsFloatType(raw),
          raw.intValue == 1 else {
      throw SubscriptionError.invalidFeed
    }
  }

  private func requireRefresh(_ id: String, _ generation: UUID) throws -> Int {
    guard !Task.isCancelled, refreshGenerations[id] == generation,
          let index = catalog.subscriptions.firstIndex(where: { $0.id == id }) else {
      throw CancellationError()
    }
    return index
  }

  private func prepareRefresh(id: String, generation: UUID, interactive: Bool, challenge: String?,
                              format: String?, explicitImport: Bool) async throws -> SubscriptionOperationResult {
    var newRefs: [String] = []
    var explicit = explicitImport
    var pendingInstallationID: String? = nil
    do {
      let initialIndex = try requireRefresh(id, generation)
      let consumed = try challenge.map { try challengeVault.consume($0, subscriptionID: id) }
      explicit = explicit || consumed?.explicitImport == true
      let approved = try consumed?.chain ?? readApprovalChain(subscriptionID: id)
      let sourceData = try readSecret(ref: catalog.subscriptions[initialIndex].sourceRef)
      guard let sourceText = String(data: sourceData, encoding: .utf8) else {
        throw SubscriptionError.invalidURL
      }
      let requestedFormat = format ?? catalog.subscriptions[initialIndex].preferredFormat ?? "source"
      // Every fetch for this subscription sends the same device ID.
      let salt = catalog.subscriptions[initialIndex].deviceSalt
      guard ["source", "raw", "json", "clash"].contains(requestedFormat) else { throw SubscriptionError.invalidFeed }
      let fetched: FeedResponse
      var migrationSource: String?
      if catalog.subscriptions[initialIndex].isLocal == true {
        fetched = FeedResponse(data: sourceData, finalURL: URL(string: "elarni://local")!, unsafeTargetChain: [])
      } else {
      let sourceURL: URL
      if requestedFormat == "source" { sourceURL = try validatedURL(providerLinks(catalog.subscriptions[initialIndex]).urls["refresh"] ?? sourceText) }
      else {
        guard let text = providerLinks(catalog.subscriptions[initialIndex]).urls[requestedFormat] else { throw SubscriptionError.invalidURL }
        sourceURL = try validatedURL(text)
      }
      let identity: String
      if let existing = catalog.installationID {
        identity = existing
      } else {
        let created = UUID().uuidString.lowercased()
        pendingInstallationID = created
        identity = created
      }
      migrationSource = sourceURL.absoluteString
      // The core follows a 3x-ui account page to the feed it names; no refresh asks for "?format=info" (D-4).
      fetched = try await SubscriptionFeedFetcher.fetch(
        sourceURL,
        maxBytes: Self.maxFeedBytes,
        approvedChain: approved,
        installationID: identity,
        deviceSalt: salt,
        fallbackHosts: catalog.subscriptions[initialIndex].fallbackHosts ?? [],
        // The provider's backup URL stands in for its main URL, not for other formats.
        fallbackURL: requestedFormat == "source" ? providerLinks(catalog.subscriptions[initialIndex]).urls["fallback"] : nil,
        options: (catalog.subscriptions[initialIndex].fetchOptions ?? [:]).filter { $0.key != "refreshHours" }
      )
      }
      let fetchedIndex = try requireRefresh(id, generation)
      let imported: ImportedFeed
      if catalog.subscriptions[fetchedIndex].isLocal == true,
         let container = try? JSONSerialization.jsonObject(with: fetched.data) as? [String: Any],
         let nodes = container["elarniLocalNodes"] as? [[String: Any]] {
        // shortcut: a joined local import forgets the provider DNS notice; carry it in the container if local groups need it.
        let read = joined
        joined = nil
        let kept = read?.ref == catalog.subscriptions[fetchedIndex].sourceRef && read?.groupCap == trustedPolicyGroupImportVersion
        imported = ImportedFeed(nodes: try kept ? read!.nodes : await parseBackupNodes(nodes).map { try $0.get() },
          directives: container["elarniDirectives"] as? [String] ?? [],
          importSkippedCount: container["elarniSkippedCount"] as? Int ?? 0,
          importSkippedKinds: (container["elarniSkippedKinds"] as? String ?? "").components(separatedBy: ", ").filter { !$0.isEmpty })
      } else {
        // The core reads what the provider said from the headers (a local source has none) and the body.
        imported = try await readImport(fetched.data, sourceURL: migrationSource, headers: fetched.headers, preserveCapabilityRefusal: true)
      }
      if let pendingInstallationID, catalog.installationID == nil {
        catalog.installationID = pendingInstallationID
        try saveCatalog(affectsRefreshMerge: false, bumpCoordinated: false)
      }
      // The core's work suspended the refresh; it goes on only while it is still the current one.
      _ = try requireRefresh(id, generation)
      var metadata: ProviderMetadata
      if let provider = imported.provider {
        metadata = ProviderMetadata(provider: provider)
      } else {
        // A joined local group keeps its directives in its container, which no provider reply covers.
        metadata = ProviderMetadata()
        metadata.hideURL = imported.hideURL
        if imported.directives.contains(where: { !RoutingDomainDecoder.isRoutingLink($0) }) {
          metadata.directiveNotice = ProviderMetadata.unsupportedDirectives
        }
      }
      // A feed of messages alone leaves the subscription without servers.
      if imported.nodes.isEmpty && imported.refused.isEmpty && imported.notices.isEmpty {
        throw SubscriptionError.noSupportedNodes
      }
      // A moved subscription names its own formats again.
      let approvedChain = imported.newSourceURL == nil ? fetched.unsafeTargetChain : []
      let providerRouting = selectedRoutingContent(imported.provider.map { $0["routing"] as? [String] ?? [] }
        ?? Self.containerRouting(imported.directives))
      if providerRouting.refused, metadata.directiveNotice == nil {
        metadata.directiveNotice = ProviderMetadata.refusedRouting
      }
      let routingContent = providerRouting.content
      if let routingContent { _ = try routing.stageProvider(routingContent, subscriptionID: id) }
      let reads = SecretReads()
      var old: SubscriptionRecord, stored: ProviderLinks, expectedRevision: UInt64, merged: MergedFeed
      // The merge runs off the main actor; servers that were edited meanwhile are merged again.
      repeat {
        let index = try requireRefresh(id, generation)
        expectedRevision = editRevision(subscriptionID: id)
        old = catalog.subscriptions[index]
        stored = providerLinks(old)
        var links = ProviderLinks()
        if old.isLocal != true { links.urls["source"] = fetched.finalURL.absoluteString }
        for key in ["support", "account", "banner"] {
          if let link = (imported.provider?["links"] as? [String: Any])?[key] as? String { links.urls[key] = link }
        }
        if let current = imported.newSourceURL ?? stored.urls["refresh"] { links.urls["refresh"] = current }
        // Kept with the other provider URLs in the links secret: it carries the subscription token.
        if let fallback = (requestedFormat == "source" ? imported.fallbackURL : nil) ?? stored.urls["fallback"] {
          links.urls["fallback"] = fallback
        }
        let work = try await mergeWork(old: old, parsed: imported.nodes, metadata: metadata, links: links, notices: imported.notices,
          merge: MergeInput(refused: imported.refused, skippedCount: imported.importSkippedCount,
            skippedKinds: imported.importSkippedKinds, explicitImport: explicit, reserve: imported.reserve,
            providerHideURL: metadata.hideURL == true, previousHideURL: old.metadata?.hideURL == true,
            previousFormatLinks: stored.urls, feedFormatLinks: fetched.formatLinks, migratedURL: imported.newSourceURL), reads: reads)
        merged = try await away { try self.merged(work) }
        _ = try requireRefresh(id, generation)
      } while editRevision(subscriptionID: id) != expectedRevision
      mergedRefreshes[id] = generation
      defer { if mergedRefreshes[id] == generation { mergedRefreshes.removeValue(forKey: id) } }
      for (ref, secret) in merged.secrets {
        try storeSecret(secret, ref: ref)
        newRefs.append(ref)
        reads.secrets[ref] = secret
        await Task.yield()
        _ = try requireRefresh(id, generation)
      }
      let index = try requireRefresh(id, generation)
      var replacement = try buildReplacement(old: old, parsed: imported.nodes, metadata: metadata, links: merged.links,
        title: old.isLocal == true ? "Local profiles" : imported.provider?["title"] as? String,
        // A source that never refreshed has a placeholder, not a provider's title.
        previousTitle: old.lastSuccessfulFetch == nil ? nil : old.providerName,
        finalURL: fetched.finalURL, notices: imported.notices, merged: merged)
      replacement.record.preferredFormat = imported.newSourceURL == nil ? requestedFormat : "source"
      if let migrated = imported.newSourceURL, let left = try? validatedURL(stored.urls["refresh"] ?? sourceText),
         let moved = try? RoutingDomainDecoder.request("subscriptionMove", payload: [
           "from": left.absoluteString, "to": migrated,
         ])["moved"] as? [String: String], let from = moved["from"], let to = moved["to"] {
        replacement.record.moved = SubscriptionMove(from: from, to: to, at: now())
      }
      replacement.record.perApp = ProviderPerApp(imported.provider?["perApp"])
      replacement.record.isLocal = old.isLocal
      newRefs += replacement.newSecretRefs
      let succeededAt = now()
      let succeeded = try scheduleReply("success", replacement.record, ["jitter": min(1, max(0, jitter()))], at: succeededAt)
      replacement.record.refreshSchedule = refreshSchedule(succeeded, category: nil, at: succeededAt)
      replacement.record.refreshInterval = (succeeded["state"] as? [String: Any])?["refreshInterval"] as? Double
      replacement.record.lastSuccessfulFetch = succeededAt
      replacement.record.publishedRevision = UUID().uuidString.lowercased()
      replacement.record.retiredSecretRefs = (old.retiredSecretRefs ?? [])
        + old.allNodes.map(\.outboundRef) + [old.finalURLRef].compactMap { $0 }
      let removedSelection = old.nodes.contains(where: { $0.id == catalog.selectedNodeID })
        && !replacement.record.nodes.contains(where: { $0.id == catalog.selectedNodeID })
      guard let publishRefresh else { throw SubscriptionError.invalidState }
      let candidate = RefreshCandidate(record: replacement.record, generation: generation,
        expectedRevision: expectedRevision, routingContent: routingContent,
        approvedChain: approvedChain, interactive: interactive, merge: replacement.merge)
      // Compiling every server validates the candidate before publication.
      let original = catalog
      let routingStage = try routing.beginStaging()
      let unchecked: UncheckedServers
      do {
        catalog.subscriptions[index] = candidate.record
        if removedSelection { catalog.selectedNodeID = nil }
        if let content = candidate.routingContent { try routing.importProvider(content, subscriptionID: id) }
        unchecked = try uncheckedServers(reads: reads)
        catalog = original
        try routing.endStaging(routingStage)
      } catch {
        catalog = original
        try routing.endStaging(routingStage)
        throw error
      }
      try await validate(unchecked)
      try await publishRefresh(candidate)
      newRefs = []
      return SubscriptionOperationResult(
        snapshot: snapshot(),
        removedSelection: candidate.merge?.removedAtPublication ?? removedSelection,
        warning: nil
      )
    } catch let requirement as SubscriptionApprovalRequirement {
      let index = try requireRefresh(id, generation)
      var warning: SubscriptionSafetyWarning?
      do {
        if let pendingInstallationID, catalog.installationID == nil {
          catalog.installationID = pendingInstallationID
        }
        if interactive {
          warning = try challengeVault.issue(subscriptionID: id, requirement: requirement, explicitImport: explicit)
        }
        catalog.subscriptions[index].status = "approval_required"
        catalog.subscriptions[index].riskCodes = requirement.riskCodes.map(\.rawValue)
        recordFailure(index: index, op: "approval", manual: interactive, category: "authorization")
        try saveCatalog(subscriptionID: id)
      } catch {
        if let warning { challengeVault.revoke(warning.challenge) }
        catalog.subscriptions[index].status = "refresh_failed"
        catalog.subscriptions[index].riskCodes = nil
        try? saveCatalog(subscriptionID: id)
        throw error
      }
      return SubscriptionOperationResult(
        snapshot: snapshot(),
        removedSelection: false,
        warning: warning
      )
    } catch {
      // An open journal keeps what it names: this refresh's own after an incomplete rollback, or, from another change,
      // the catalog its rollback brings back.
      let journal = try? transaction.map {
        (refs: $0.candidateSecretRefs, prior: try JSONDecoder().decode(SubscriptionCatalog.self, from: $0.subscriptions))
      }
      if transaction == nil || journal != nil {
        let retained = Set((catalog.subscriptions + (journal?.prior.subscriptions ?? [])).flatMap {
          $0.allNodes.map(\.outboundRef) + ($0.retiredSecretRefs ?? []) + [$0.finalURLRef].compactMap { $0 }
        }).union(activeSnapshotSecretRefs()).union(journal?.refs ?? [])
        newRefs.filter { !retained.contains($0) }.forEach(deleteSecret)
      }
      if error is CancellationError { throw error }
      if let refusal = error as? CapabilityRefusalError {
        // F7 capability/forged-capability/unsupported-automatic-Clash refusals perform zero store writes;
        // apply an in-memory retry backoff so maintenance never busy-loops an overdue subscription.
        if catalog.subscriptions.contains(where: { $0.id == id }) {
          let attempt = (capabilityRefusalAttempts[id] ?? 0) + 1
          capabilityRefusalAttempts[id] = attempt
          let delays: [TimeInterval] = [300, 1800, 14400]
          capabilityRefusalBackoffUntil[id] = now().addingTimeInterval(delays[min(attempt - 1, delays.count - 1)])
        }
        throw refusal.publicError
      }
      let index = try requireRefresh(id, generation)
      capabilityRefusalBackoffUntil.removeValue(forKey: id)
      capabilityRefusalAttempts.removeValue(forKey: id)
      if let pendingInstallationID, catalog.installationID == nil {
        catalog.installationID = pendingInstallationID
      }
      catalog.subscriptions[index].status = (error as? SubscriptionError)?.hwidStatus ?? "refresh_failed"
      catalog.subscriptions[index].riskCodes = nil
      let device = (error as? SubscriptionError)?.hwidStatus != nil
      recordFailure(index: index, op: "failure", code: Self.failureCode(error), manual: interactive,
        category: error is RoutingStoreError ? "routing" :
          (device ? "authorization" : (error as? SubscriptionError == .keychainFailure ? "secret" : "refresh")))
      if transaction == nil { try? saveCatalog(subscriptionID: id) }
      throw error
    }
  }

  /// A joined local group's routing links, which its container keeps instead of a provider reply: links
  /// addressed to Elarni win, as the core decides for a feed.
  private static func containerRouting(_ directives: [String]) -> [String] {
    let links = directives.filter(RoutingDomainDecoder.isRoutingLink)
    let own = links.filter { $0.hasPrefix("elarni://routing/") }
    return own.isEmpty ? links : own
  }

  /// The code the shared schedule reads a failed refresh by (D-3).
  static func failureCode(_ error: Error) -> String {
    switch error as? SubscriptionError {
    case .fetchClass(let code)?: code
    case .hwidRequired?: "hwid_required"
    case .hwidLimit?: "hwid_limit"
    case .invalidFeed?: "invalid_feed"
    case .incompatibleProfile?, .noSupportedNodes?: "unsupported_profile"
    case .invalidURL?: "invalid_url"
    case .feedTooLarge?: "input_too_large"
    case .unencryptedServer?: "unencrypted_server"
    default: "fetch_failed"
    }
  }

  /// One step of the shared refresh schedule (subscriptionSchedule) for `record` at `current`. Times cross as seconds
  /// from `current`, which is 0: a Date counts from 2001, and a trip through Unix seconds adds and takes away
  /// 978,307,200 s, which can move a stored time by a rounding step. The schedule only adds to and compares times,
  /// so it answers the same (subscription_tests.rs schedule_is_the_same_from_any_now).
  private func scheduleReply(_ op: String, _ record: SubscriptionRecord, _ extra: [String: Any] = [:],
                             at current: Date) throws -> [String: Any] {
    var state: [String: Any] = [:]
    switch record.status {
    case "ready": state["status"] = "ready"
    case "approval_required": state["status"] = "needsApproval"
    case "refresh_failed", "device_required", "device_limit": state["status"] = "failed"
    default: break
    }
    if let schedule = record.refreshSchedule {
      state["nextRefreshAt"] = (schedule.retryAt ?? schedule.nextRefreshAt).timeIntervalSince(current)
      state["failures"] = min(max(0, schedule.retryIndex), 1000)
      if let category = schedule.errorCategory { state["refreshError"] = category }
    }
    if let last = record.lastSuccessfulFetch { state["lastSuccessfulFetch"] = last.timeIntervalSince(current) }
    if let interval = record.refreshInterval, interval.isFinite { state["refreshInterval"] = interval }
    var hours: [String: Any] = [:]
    if let override = record.fetchOptions?["refreshHours"] { hours["override"] = override }
    if let provider = record.metadata?.updateIntervalHours, provider > 0 { hours["provider"] = provider }
    let setting = (autoUpdateInterval() / 3600).rounded()
    if setting.isFinite { hours["setting"] = Int(min(168, max(1, setting))) }
    var request: [String: Any] = ["op": op, "state": state, "hours": hours, "now": 0]
    request.merge(extra) { _, new in new }
    return try RoutingDomainDecoder.request("subscriptionSchedule", payload: request)
  }

  /// The stored schedule for a state the shared schedule returned at `current`. The category is Apple's, which the
  /// window names.
  private func refreshSchedule(_ reply: [String: Any], category: String?, at current: Date) -> RefreshSchedule {
    let state = reply["state"] as? [String: Any] ?? [:]
    return RefreshSchedule(nextRefreshAt: (state["nextRefreshAt"] as? Double).map { Date(timeInterval: $0, since: current) } ?? current,
      retryIndex: state["failures"] as? Int ?? 0, retryAt: nil, errorCategory: category, paused: false)
  }

  /// A failed refresh (`op` "failure", with the error's `code`) or one that waits for approval ("approval").
  /// `manual`: the user's attempt, which starts the short retries again.
  private func recordFailure(index: Int, op: String, code: String? = nil, manual: Bool, category: String) {
    var extra: [String: Any] = ["manual": manual]
    if let code { extra["code"] = code }
    let current = now()
    guard let reply = try? scheduleReply(op, catalog.subscriptions[index], extra, at: current) else {
      catalog.subscriptions[index].refreshSchedule?.errorCategory = category
      return
    }
    catalog.subscriptions[index].refreshSchedule = refreshSchedule(reply, category: category, at: current)
  }

  /// When `record` refreshes next, and whether that time has come, or lies further ahead than any schedule
  /// writes one (written under a clock that ran ahead).
  private func scheduledRefresh(_ record: SubscriptionRecord, now current: Date) -> (at: Date, due: Bool)? {
    guard let at = (try? scheduleReply("next", record, at: current))?["at"] as? Double,
          let due = (try? scheduleReply("due", record, ["at": at], at: current))?["due"] as? Bool else { return nil }
    return (Date(timeInterval: at, since: current), due)
  }

  private var capabilityRefusalBackoffUntil: [String: Date] = [:]
  private var capabilityRefusalAttempts: [String: Int] = [:]

  func dueSubscriptions() -> [String] {
    guard !publicationRecoveryRequired else { return [] }
    let current = now()
    return catalog.subscriptions.filter { record in
      guard record.isLocal != true, refreshTasks[record.id] == nil else { return false }
      if let backoff = capabilityRefusalBackoffUntil[record.id], backoff > current { return false }
      return scheduledRefresh(record, now: current)?.due == true
    }.map(\.id)
  }

  func nextRefreshDate() -> Date? {
    guard !publicationRecoveryRequired else { return nil }
    let current = now()
    // A time that clock wrote is due now, not when the clock reaches it.
    return catalog.subscriptions.filter { $0.isLocal != true && refreshTasks[$0.id] == nil }
      .compactMap { record -> Date? in
        guard let scheduled = scheduledRefresh(record, now: current) else { return nil }
        let base = scheduled.due && scheduled.at > current ? current : scheduled.at
        if let backoff = capabilityRefusalBackoffUntil[record.id], backoff > base {
          return backoff
        }
        return base
      }.min()
  }

  func cancelRefreshes() {
    refreshTasks.values.forEach { $0.forEach { $0.task.cancel() } }
    refreshGenerations.removeAll()
  }

  private static func catalogLiveSecretRefs(_ catalog: SubscriptionCatalog) -> Set<String> {
    Set(catalog.subscriptions.flatMap {
      $0.allNodes.map(\.outboundRef) + [$0.sourceRef] + [$0.finalURLRef].compactMap { $0 }
    })
  }

  func beginPublication(_ candidate: RefreshCandidate) throws -> Bool {
    guard transaction == nil, !runtimeReconciliationRequired else { throw SubscriptionError.invalidState }
    let index = try requireRefresh(candidate.record.id, candidate.generation)
    guard candidate.expectedRevision == editRevision(subscriptionID: candidate.record.id) else { throw CancellationError() }
    let prior = try JSONEncoder().encode(catalog)
    let oldRouting = try routing.checkpoint()
    let oldApproval = try readApprovalChain(subscriptionID: candidate.record.id)
    let stagedBase = try candidate.routingContent.map {
      try routing.stageProvider($0, subscriptionID: candidate.record.id)
    } ?? oldRouting
    let oldRecord = catalog.subscriptions[index]
    let previous = oldRecord.nodes.first { $0.id == catalog.selectedNodeID }
    let removed = previous != nil && !candidate.record.nodes.contains { $0.id == catalog.selectedNodeID }
    var record = candidate.record
    record.manualName = oldRecord.manualName
    // The last move stays until the next one, hidden or not.
    if record.moved == nil { record.moved = oldRecord.moved }
    // Suggested app routing the user hid or saved stays hidden until the provider suggests another.
    if let known = oldRecord.perApp, known.hidden, var offer = record.perApp {
      offer.hidden = true
      if offer == known { record.perApp = offer }
    }
    // A restriction learned while this candidate waited (an account page) stays (D-9b).
    if oldRecord.metadata?.hideURL == true {
      if record.metadata == nil { record.metadata = ProviderMetadata() }
      record.metadata?.hideURL = true
    }
    let targetRevision = coordinatedRevision + 1
    var nextCatalog = catalog
    nextCatalog.subscriptions[index] = record
    if removed { nextCatalog.selectedNodeID = nil }
    // Before any journal or store is written; a locked Keychain fails closed here.
    let staged = routing.catalogSchemaVersion != 2 ? stagedBase : try stagedRouting(from: stagedBase) {
      try reconcilePolicies(in: nextCatalog, mergeEvidence: candidate.merge?.nodeEvidence ?? [:], revision: targetRevision)
    }
    let marker = RefreshTransaction(
      schemaVersion: 2,
      subscriptions: prior,
      routing: oldRouting,
      subscriptionID: candidate.record.id,
      approvedChain: oldApproval,
      candidateSecretRefs: candidate.record.allNodes.map(\.outboundRef) + [candidate.record.finalURLRef].compactMap { $0 },
      baseRevision: coordinatedRevision,
      targetRevision: targetRevision,
      phase: "prepared",
      touchesApprovalChain: true
    )
    try seal.write(JSONEncoder().encode(marker), to: transactionURL)
    transaction = marker
    do {
      candidate.merge?.removedAtPublication = removed
      catalog.subscriptions[index] = record
      if removed { catalog.selectedNodeID = nil }
      // A selected automatic entry follows the provider's new one, unless the user picked a server since the merge.
      if !removed, candidate.selection?.action == .anchor, catalog.selectedNodeID == candidate.merge?.selected,
         let first = candidate.selection?.candidates.first, record.nodes.contains(where: { $0.id == first }) {
        catalog.selectedNodeID = first
      }
      // The user's import selects its first tunnel server when nothing is selected (D-6).
      if !removed, catalog.selectedNodeID == nil, candidate.selection?.action == .select,
         let first = candidate.selection?.candidates.first,
         record.nodes.contains(where: { $0.id == first && $0.format != "telegram" }) {
        catalog.selectedNodeID = first
      }
      try routing.restore(staged)
      try onTransactionPhase?("afterRoutingWrite")
      try writeApprovalChain(candidate.approvedChain, subscriptionID: record.id)
      try saveCatalog(subscriptionID: record.id, coordinatedTarget: targetRevision)
      try onTransactionPhase?("afterCatalogWrite")
      // Read replacement secrets only after saving the feed. A failed fallback must leave the
      // published catalog intact. Use its actual IDs and the recovery list at publication time.
      if let merge = candidate.merge {
        if removed {
          // A plan that cannot be made hands over to nothing; the published catalog stays.
          merge.selection = (try? replacementSelection(old: oldRecord, candidate: record, selectionAtMerge: merge.selected,
            currentSelected: previous?.id, removing: previous)) ?? RefreshSelection(action: .replace, candidates: [])
        } else if merge.selection?.action == .replace {
          merge.selection = RefreshSelection(action: .keep, candidates: [])
        }
      }
      return removed
    } catch let crash as SimulatedCrashError {
      throw crash
    } catch {
      try rollbackPublication()
      throw error
    }
  }

  func finishPublication(_ candidate: RefreshCandidate) throws {
    _ = try requireRefresh(candidate.record.id, candidate.generation)
    guard var marker = transaction else { throw SubscriptionError.invalidState }
    marker.phase = "acknowledged"
    marker.committedSubscriptionsDigest = seal.digest(of: catalogURL)
    marker.committedRoutingDigest = routing.catalogFileDigest()
    try seal.write(JSONEncoder().encode(marker), to: transactionURL)
    transaction = marker
    try onTransactionPhase?("afterAcknowledge")
    try FileManager.default.removeItem(at: transactionURL)
    transaction = nil
    capabilityRefusalBackoffUntil.removeValue(forKey: candidate.record.id)
    capabilityRefusalAttempts.removeValue(forKey: candidate.record.id)
  }

  func rollbackPublication(recoveringAfterInterruption: Bool = false) throws {
    guard let marker = transaction else { return }
    do {
      var restored = try JSONDecoder().decode(SubscriptionCatalog.self, from: marker.subscriptions)
      if restored.schemaVersion > 1 { throw SubscriptionError.unsupportedSchemaVersion(restored.schemaVersion) }
      guard restored.schemaVersion == 1 else { throw SubscriptionError.invalidCatalog }
      if recoveringAfterInterruption { restored.runtimeReconciliationRequired = true }
      // A selection never mutates routing; avoid invalidating an unrelated
      // managed-resource generation when recovering that operation.
      if marker.selection != true { try routing.restore(marker.routing) }
      if marker.catalogReplacement != true && marker.touchesApprovalChain != false {
        try writeApprovalChain(marker.approvedChain, subscriptionID: marker.subscriptionID)
      }
      if let targets = marker.perAppTargets, !targets.isEmpty { try restorePerAppTargets?(targets) }
      if !marker.candidateSecretRefs.isEmpty {
        if marker.catalogReplacement == true {
          let liveRestored = Self.catalogLiveSecretRefs(restored)
          let activeExternal = activeSnapshotSecretRefs()
          var deferred: [String] = []
          for ref in marker.candidateSecretRefs where !liveRestored.contains(ref) {
            if activeExternal.contains(ref) || !tryDeleteSecret(ref) {
              deferred.append(ref)
            }
          }
          if !deferred.isEmpty {
            restored.detachedRetiredSecretRefs = Array(Set((restored.detachedRetiredSecretRefs ?? []) + deferred)).sorted()
          }
        } else if let index = restored.subscriptions.firstIndex(where: { $0.id == marker.subscriptionID }) {
          restored.subscriptions[index].retiredSecretRefs = (restored.subscriptions[index].retiredSecretRefs ?? []) + marker.candidateSecretRefs
        } else {
          restored.detachedRetiredSecretRefs = Array(Set((restored.detachedRetiredSecretRefs ?? []) + marker.candidateSecretRefs)).sorted()
        }
      }
      try seal.write(JSONEncoder().encode(restored), to: catalogURL)
      catalog = restored
      if marker.selection == true {
        let baseRevision = marker.baseRevision ?? max(restored.catalogRevision ?? 0, routing.persistedRoutingRevision)
        coordinatedRevision = max(baseRevision, routing.persistedRoutingRevision)
        routing.restoreCoordinatedRevision(coordinatedRevision)
      } else {
        coordinatedRevision = max(restored.catalogRevision ?? 0, routing.currentRevision)
        routing.setCoordinatedRevision(coordinatedRevision)
      }
      try FileManager.default.removeItem(at: transactionURL)
      transaction = nil
      publicationRecoveryRequired = false
    } catch {
      publicationRecoveryRequired = true
      throw error
    }
  }

  func reclaimRetiredSecrets() throws {
    guard transaction == nil, !runtimeReconciliationRequired else { throw SubscriptionError.invalidState }
    let prior = catalog
    let liveRefs = Self.catalogLiveSecretRefs(catalog)
    let activeExternal = activeSnapshotSecretRefs()
    let protected = liveRefs.union(activeExternal)
    let allRetired = Set(catalog.subscriptions.flatMap { $0.retiredSecretRefs ?? [] })
      .union(catalog.detachedRetiredSecretRefs ?? [])
    let keptPinned = allRetired.intersection(activeExternal).subtracting(liveRefs)
    let toDelete = allRetired.subtracting(protected)
    var failedDeletes: Set<String> = []
    for ref in toDelete {
      if !tryDeleteSecret(ref) { failedDeletes.insert(ref) }
    }
    let retainedDetached = keptPinned.union(failedDeletes).sorted()
    for index in catalog.subscriptions.indices { catalog.subscriptions[index].retiredSecretRefs = nil }
    catalog.detachedRetiredSecretRefs = retainedDetached.isEmpty ? nil : retainedDetached
    do { try saveCatalog(affectsRefreshMerge: false, bumpCoordinated: false) } catch { catalog = prior; throw error }
    if !failedDeletes.isEmpty {
      throw SubscriptionError.keychainFailure
    }
  }

  func finishRuntimeReconciliation() throws {
    guard transaction == nil, !publicationRecoveryRequired else { throw SubscriptionError.invalidState }
    let previous = catalog
    catalog.runtimeReconciliationRequired = nil
    do { try saveCatalog(affectsRefreshMerge: false, bumpCoordinated: false) } catch { catalog = previous; throw error }
  }

  func updateFetchOptions(id: String, options: [String: Any]) throws -> [String: Any] {
    guard let index = catalog.subscriptions.firstIndex(where: { $0.id == id }),
          catalog.subscriptions[index].isLocal != true,
          JSONSerialization.isValidJSONObject(options) else { throw SubscriptionError.invalidURL }
    let reply: [String: Any]
    do {
      reply = try RoutingDomainDecoder.request("subscriptionFetchOptions", payload: [
        "options": options,
        "requireFallbackHosts": true,
        "deduplicateFallbackHosts": false,
      ])
    } catch {
      throw SubscriptionError.invalidURL
    }
    guard reply["schemaVersion"] as? Int == 1,
          reply["ok"] as? Bool == true,
          let hosts = reply["fallbackHosts"] as? [String],
          let fetchOptions = reply["fetchOptions"] as? [String: String],
          var validation = reply["transportValidation"] as? [String: Any] else {
      throw SubscriptionError.invalidURL
    }
    guard let source = try providerLinks(catalog.subscriptions[index]).urls["refresh"] ??
      String(data: readSecret(ref: catalog.subscriptions[index].sourceRef), encoding: .utf8) else { throw SubscriptionError.invalidURL }
    validation["url"] = source
    _ = try SubscriptionFeedFetcher.invoke("validateSubscriptionFetchOptions", validation)
    let old = catalog
    refreshTasks[id]?.forEach { $0.task.cancel() }
    refreshGenerations.removeValue(forKey: id)
    catalog.subscriptions[index].fallbackHosts = hosts
    catalog.subscriptions[index].fetchOptions = fetchOptions
    do { try saveCatalog(subscriptionID: id) } catch { catalog = old; throw error }
    return snapshot()
  }

  func rename(id: String, name: String?) throws -> [String: Any] {
    guard let index = catalog.subscriptions.firstIndex(where: { $0.id == id }) else {
      throw SubscriptionError.notFound
    }
    let trimmed = name?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    let previous = catalog
    catalog.subscriptions[index].manualName = trimmed.isEmpty ? nil : try displayText(trimmed)
    do { try saveCatalog(affectsRefreshMerge: false) } catch { catalog = previous; throw error }
    return snapshot()
  }

  /// Hides Home's notice of the subscription's move to another host; the record stays.
  func hideMove(id: String) throws -> [String: Any] {
    guard let index = catalog.subscriptions.firstIndex(where: { $0.id == id }) else { throw SubscriptionError.notFound }
    let previous = catalog
    catalog.subscriptions[index].moved?.hidden = true
    do { try saveCatalog(affectsRefreshMerge: false) } catch { catalog = previous; throw error }
    return snapshot()
  }

  /// Hides Home's notice of the app routing the provider suggests; the record stays. [offer] is the one the user answered:
  /// one a refresh brought since stays on Home.
  func hidePerApp(id: String, offer: [String: Any]) throws -> [String: Any] {
    guard let index = catalog.subscriptions.firstIndex(where: { $0.id == id }) else { throw SubscriptionError.notFound }
    guard let shown = catalog.subscriptions[index].perApp, !shown.hidden, shown == ProviderPerApp(offer) else { return snapshot() }
    let previous = catalog
    catalog.subscriptions[index].perApp?.hidden = true
    do { try saveCatalog(affectsRefreshMerge: false) } catch { catalog = previous; throw error }
    return snapshot()
  }

  func delete(id: String, perAppTargets: [String: String] = [:],
              expectedRevision: UInt64? = nil, approvedImpact: Bool = false,
              policyResolution: [String: Any]? = nil,
              synchronize: () async throws -> Void = {}) async throws
    -> (snapshot: [String: Any], removedSelection: Bool) {
    guard transaction == nil else { throw SubscriptionError.invalidState }
    refreshTasks[id]?.forEach { $0.task.cancel() }
    refreshGenerations.removeValue(forKey: id)
    guard let index = catalog.subscriptions.firstIndex(where: { $0.id == id }) else {
      throw SubscriptionError.notFound
    }
    if routing.hasV2PolicyState {
      try enforceImpactApproval(
        mutations: [.removeSubscription(id)],
        expectedRevision: expectedRevision,
        approvedImpact: approvedImpact
      )
    } else if let expectedRevision, expectedRevision != coordinatedRevision {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    let record = catalog.subscriptions[index]
    let reconcilePlan = try Self.catalogMutation([
      "op": "reconcileCatalog",
      "selectedNodeId": catalog.selectedNodeID ?? NSNull(),
      "subscriptions": catalog.subscriptions.map { sub in
        ["id": sub.id, "nodeIds": sub.nodes.map(\.id)] as [String: Any]
      },
      "removedSourceId": id,
      "assignments": [:] as [String: String],
      "perAppTargets": [:] as [String: String],
      "automation": ["enabled": false, "nodeIds": [] as [String], "russianEntryNodeIds": [] as [String]],
    ])
    let nextSelected = reconcilePlan["selectedNodeId"] as? String
    let removedSelection = catalog.selectedNodeID != nil && nextSelected == nil
    let ownerRestricted = record.metadata?.hideURL == true || (record.isLocal != true && record.metadata?.hideURL == nil)
    let oldRouting = try routing.checkpoint()
    let targetRevision = coordinatedRevision + 1
    let reconciledRouting: Data? = routing.catalogSchemaVersion != 2 ? nil : try stagedRouting {
      try routing.removeSubscription(id: id, restricted: ownerRestricted)
      try removeFromPolicies(subscriptionID: id, resolution: policyResolution, approvedImpact: approvedImpact,
                             revision: targetRevision)
    }
    let marker = RefreshTransaction(
      schemaVersion: 2,
      subscriptions: try JSONEncoder().encode(catalog),
      routing: oldRouting,
      subscriptionID: id,
      approvedChain: try readApprovalChain(subscriptionID: id),
      candidateSecretRefs: [],
      perAppTargets: perAppTargets.isEmpty ? nil : perAppTargets,
      baseRevision: coordinatedRevision,
      targetRevision: targetRevision,
      phase: "prepared",
      touchesApprovalChain: false
    )
    try seal.write(JSONEncoder().encode(marker), to: transactionURL)
    transaction = marker
    challengeVault.invalidate(subscriptionID: id)
    var synced = false
    do {
      if let reconciledRouting { try routing.restore(reconciledRouting) }
      else { try routing.removeSubscription(id: id, restricted: ownerRestricted) }
      try onTransactionPhase?("afterRoutingWrite")
      catalog.subscriptions.remove(at: index)
      catalog.selectedNodeID = nextSelected
      try saveCatalog(coordinatedTarget: targetRevision)
      try onTransactionPhase?("afterCatalogWrite")
      try await synchronize()
      synced = true
      try Task.checkCancellation()
      let retired = Set([record.sourceRef, approvalRef(subscriptionID: id)] + [record.finalURLRef].compactMap { $0 } +
        record.allNodes.map(\.outboundRef) + (record.retiredSecretRefs ?? []))
      let liveRefs = Self.catalogLiveSecretRefs(catalog)
      let retiredToClean = retired.subtracting(liveRefs)
      if !retiredToClean.isEmpty {
        // Persist all retired refs BEFORE removing the journal and BEFORE deleting any Keychain item,
        // so a crash or persistence failure can never roll back onto already-deleted credentials.
        catalog.detachedRetiredSecretRefs = Array(Set((catalog.detachedRetiredSecretRefs ?? []) + retiredToClean)).sorted()
        try saveCatalog(bumpCoordinated: false)
      }
      try FileManager.default.removeItem(at: transactionURL)
      transaction = nil
      capabilityRefusalBackoffUntil.removeValue(forKey: id)
      capabilityRefusalAttempts.removeValue(forKey: id)
      deleteDetachedSecrets(retiredToClean)
    } catch let crash as SimulatedCrashError {
      throw crash
    } catch {
      try rollbackPublication(recoveringAfterInterruption: synced)
      throw error
    }
    return (snapshot(), removedSelection)
  }

  func outboundRef(nodeID: String) throws -> String {
    guard let node = catalog.subscriptions.lazy.flatMap(\.nodes).first(where: { $0.id == nodeID })
    else { throw SubscriptionError.notFound }
    guard node.format != "telegram" else { throw SubscriptionError.invalidState }
    return node.outboundRef
  }

  func outboundFormat(secretRef: String) throws -> String {
    guard let node = catalog.subscriptions.lazy.flatMap(\.nodes).first(where: { $0.outboundRef == secretRef }),
          node.format != "telegram" else { throw SubscriptionError.notFound }
    return node.format ?? "xrayOutbound"
  }

  func nodeID(secretRef: String) throws -> String {
    guard let node = catalog.subscriptions.lazy.flatMap(\.nodes).first(where: { $0.outboundRef == secretRef })
    else { throw SubscriptionError.notFound }
    return node.id
  }

  func ipPreference(nodeID: String) throws -> String? {
    guard let node = catalog.subscriptions.lazy.flatMap(\.nodes).first(where: { $0.id == nodeID }),
          node.format != "telegram" else { throw SubscriptionError.notFound }
    return node.ipPreference
  }

  /// What of the server's routing the user chose, for its plan (TunnelChoices): its groups' options, and the routing
  /// profile of its subscription when it is their own, which counts only while that profile runs.
  func choices(nodeID: String) throws -> (routing: Bool, groups: [String: String]) {
    let subscription = try subscriptionID(nodeID: nodeID)
    let node = catalog.subscriptions.lazy.flatMap(\.nodes).first { $0.id == nodeID }
    return (try routing.isOwn(subscriptionID: subscription) && routing.runtimeRevision(subscriptionID: subscription) != nil,
            node?.groupOverrides ?? [:])
  }

  /// Whether the server, a full Xray configuration, sends Direct what none of its rules takes; false when that cannot
  /// be told.
  func serverRestDirect(nodeID: String) async -> Bool {
    guard let config = try? outbound(nodeID: nodeID), config["outbounds"] != nil else { return false }
    return (try? await RoutingDomainDecoder.explain("serverDefault", payload: ["profile": config]))?["direct"] as? Bool == true
  }

  /// Whether the server's own outbound reaches it through XDNS resolvers (its stored `xdns`), with no Keychain read.
  func xdns(nodeID: String) -> Bool {
    catalog.subscriptions.lazy.flatMap(\.nodes).first(where: { $0.id == nodeID })?.xdns == true
  }

  /// The server's persisted hashed pacing lanes, with no Keychain read; `nil` for legacy records saved
  /// before `probeKeys` existed (so callers that already loaded the outbound can derive full lanes).
  func persistedPacingKeys(nodeID: String) -> Set<String>? {
    guard let node = catalog.subscriptions.lazy.flatMap(\.nodes).first(where: { $0.id == nodeID }) else { return nil }
    if node.format == "telegram" { return [] }
    return node.probeKeys.map(Set.init)
  }

  /// The persisted lanes a test without a handshake (TCP, ICMP) uses, with no Keychain read; `nil` for records saved
  /// before `probeAddressKeys` existed, whose tests keep every lane.
  func persistedAddressKeys(nodeID: String) -> Set<String>? {
    guard let node = catalog.subscriptions.lazy.flatMap(\.nodes).first(where: { $0.id == nodeID }) else { return nil }
    if node.format == "telegram" { return [] }
    return node.probeAddressKeys.map(Set.init)
  }

  /// The server's persisted hashed pacing lanes, with no Keychain read; falls back to legacy `probeKey`
  /// when saved before `probeKeys`, or empty when absent or Telegram.
  func pacingKeys(nodeID: String) -> Set<String> {
    guard let node = catalog.subscriptions.lazy.flatMap(\.nodes).first(where: { $0.id == nodeID }),
          node.format != "telegram" else { return [] }
    return Set(node.pacingKeys)
  }

  /// Full hashed pacing lanes for `nodeID`, using persisted `probeKeys` when present (zero Keychain
  /// reads) and deriving from the already-loaded `outbound` only for legacy records saved before `probeKeys`.
  func pacingKeys(nodeID: String, outbound: [String: Any]) -> Set<String> {
    persistedPacingKeys(nodeID: nodeID) ?? probeKeys(outbound: outbound)
  }

  /// A provider's reserve group (docs/PROVIDERS.md) whose automatic entry is `nodeID`: its subscription's policy while
  /// every member is still one of that subscription's shown Xray servers; nil for any other server, and once a member
  /// was hidden or deleted.
  func providerGroup(nodeID: String) -> (subscriptionID: String, primary: [String], reserve: [String])? {
    for record in catalog.subscriptions {
      guard let policy = record.reserve, policy.primary.first == nodeID else { continue }
      let shown = Set(record.nodes.filter { $0.format == "xrayProfile" }.map(\.id))
      return (policy.primary + policy.reserve).allSatisfy(shown.contains) ? (record.id, policy.primary, policy.reserve) : nil
    }
    return nil
  }

  /// The servers of `allowed`, in that order, that the core of `nodeID`'s tunnel can hold behind it, each as its own
  /// tunnel: the others of the same kind of configuration, with their subscription, whose routing profile gives a
  /// server its rules, and the IP preference of their own.
  func backups(for nodeID: String, among allowed: [String]) -> [(ref: String, subscriptionID: String, ipPreference: String?)] {
    var nodes: [String: (node: SubscriptionNode, subscription: String)] = [:]
    for record in catalog.subscriptions {
      for node in record.nodes { nodes[node.id] = (node, record.id) }
    }
    guard let own = nodes[nodeID]?.node, own.format == "xrayProfile" else { return [] }
    var seen: Set<String> = [own.outboundRef]
    return allowed.compactMap { id in
      guard let entry = nodes[id], entry.node.format == "xrayProfile", seen.insert(entry.node.outboundRef).inserted else { return nil }
      return (entry.node.outboundRef, entry.subscription, entry.node.ipPreference)
    }
  }

  func beginSelectionPublication(minimumTargetRevision: UInt64? = nil) throws {
    guard transaction == nil, !publicationRecoveryRequired, !runtimeReconciliationRequired else {
      throw SubscriptionError.invalidState
    }
    let targetRevision = max(coordinatedRevision + 1, minimumTargetRevision ?? 0)
    let marker = RefreshTransaction(schemaVersion: 2,
      subscriptions: try JSONEncoder().encode(catalog), routing: try routing.checkpoint(),
      subscriptionID: "", approvedChain: [], candidateSecretRefs: [],
      catalogReplacement: true, selection: true,
      baseRevision: coordinatedRevision, targetRevision: targetRevision,
      phase: "prepared", touchesApprovalChain: false)
    try seal.write(JSONEncoder().encode(marker), to: transactionURL)
    transaction = marker
  }

  /// Applies the pending selection inside an open selection publication journal and advances
  /// `coordinatedRevision` to the journal's `targetRevision` before plan compilation so distinct
  /// subscription/policy slot mappings never share a revision; `rollbackPublication` restores
  /// the prior selection and revision atomically on any failure.
  func applyPreparedSelectionPublication(nodeID: String) throws {
    guard let marker = transaction, marker.selection == true else { throw SubscriptionError.invalidState }
    _ = try outboundRef(nodeID: nodeID)
    let target = marker.targetRevision ?? (coordinatedRevision + 1)
    let previous = catalog.selectedNodeID
    catalog.selectedNodeID = nodeID
    do { try saveCatalog(coordinatedTarget: target) }
    catch {
      catalog.selectedNodeID = previous
      throw error
    }
  }

  func finishSelectionPublication(nodeID: String) throws {
    guard let marker = transaction, marker.selection == true else { throw SubscriptionError.invalidState }
    _ = try outboundRef(nodeID: nodeID)
    let target = marker.targetRevision ?? (coordinatedRevision + 1)
    let previous = catalog.selectedNodeID
    catalog.selectedNodeID = nodeID
    do { try saveCatalog(coordinatedTarget: target) }
    catch {
      catalog.selectedNodeID = previous
      throw error
    }
    try FileManager.default.removeItem(at: transactionURL)
    transaction = nil
  }

  func beginRoutingPublication(checkpoint: Data? = nil, minimumTargetRevision: UInt64? = nil) throws {
    guard transaction == nil, !publicationRecoveryRequired, !runtimeReconciliationRequired else {
      throw SubscriptionError.invalidState
    }
    let targetRevision = max(coordinatedRevision + 1, minimumTargetRevision ?? 0)
    let marker = RefreshTransaction(schemaVersion: 2,
      subscriptions: try JSONEncoder().encode(catalog), routing: try checkpoint ?? routing.checkpoint(),
      subscriptionID: "", approvedChain: [], candidateSecretRefs: [],
      catalogReplacement: true, selection: false,
      baseRevision: coordinatedRevision, targetRevision: targetRevision,
      phase: "prepared", touchesApprovalChain: false)
    try seal.write(JSONEncoder().encode(marker), to: transactionURL)
    transaction = marker
  }

  /// Applies staged routing inside an open routing publication journal and advances
  /// `coordinatedRevision` to the journal's `targetRevision` before tunnel synchronization,
  /// keeping the journal in `"prepared"` phase so `rollbackPublication` restores the prior
  /// catalog, routing, and revision atomically on any failure.
  func applyPreparedRoutingPublication(_ stagedRouting: Data? = nil) throws {
    guard let marker = transaction, marker.selection != true else { throw SubscriptionError.invalidState }
    let target = marker.targetRevision ?? max(coordinatedRevision + 1, routing.currentRevision)
    if let stagedRouting {
      try routing.restore(stagedRouting)
    }
    if (routing.onDiskRevision() ?? 0) < target {
      try routing.persistCoordinatedRevision(target)
    } else {
      routing.setCoordinatedRevision(target)
    }
    try saveCatalog(coordinatedTarget: target)
  }

  func finishRoutingPublication() throws {
    guard var marker = transaction, marker.selection != true else { throw SubscriptionError.invalidState }
    let target = marker.targetRevision ?? max(coordinatedRevision + 1, routing.currentRevision)
    let previousCoordinated = coordinatedRevision
    let previousRoutingCheckpoint = try routing.checkpoint()
    do {
      if (routing.onDiskRevision() ?? 0) < target {
        try routing.persistCoordinatedRevision(target)
      } else {
        routing.setCoordinatedRevision(target)
      }
      try saveCatalog(coordinatedTarget: target)
    } catch {
      coordinatedRevision = previousCoordinated
      try? routing.restore(previousRoutingCheckpoint)
      throw error
    }
    marker.phase = "acknowledged"
    marker.committedSubscriptionsDigest = seal.digest(of: catalogURL)
    marker.committedRoutingDigest = routing.catalogFileDigest()
    try seal.write(JSONEncoder().encode(marker), to: transactionURL)
    transaction = marker
    try FileManager.default.removeItem(at: transactionURL)
    transaction = nil
  }

  func commitSelection(nodeID: String) throws {
    _ = try outboundRef(nodeID: nodeID)
    let previous = catalog.selectedNodeID
    catalog.selectedNodeID = nodeID
    do { try saveCatalog(affectsRefreshMerge: false) }
    catch {
      catalog.selectedNodeID = previous
      throw error
    }
  }

  func selectedNodeID() -> String? { catalog.selectedNodeID }

  func setFavorite(nodeID: String, favorite: Bool) throws -> [String: Any] {
    try editNode(nodeID) { $0.favorite = favorite }
    return snapshot()
  }

  /// An empty name restores the provider's.
  func renameNode(id: String, name: String) throws -> [String: Any] {
    let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
    let manual = trimmed.isEmpty ? nil : try displayText(trimmed)
    try editNode(id) { $0.manualName = manual }
    return snapshot()
  }

  /// All or none, in one save: the selected server and a subscription's last one stay. A provider's server is hidden,
  /// so that its refresh keeps it out.
  func deleteNodes(ids: [String], expectedRevision: UInt64? = nil, approvedImpact: Bool = false,
                   policyResolution: [String: Any]? = nil) throws -> [String: Any] {
    try deleteNodes(ids: ids, inTransaction: false, expectedRevision: expectedRevision, approvedImpact: approvedImpact,
                    policyResolution: policyResolution)
  }

  /// Durable transactional node deletion: journals prior catalog and rewritten per-app targets before mutating.
  func deleteNodes(ids: [String], perAppTargets: [String: String] = [:],
                   expectedRevision: UInt64? = nil, approvedImpact: Bool = false,
                   policyResolution: [String: Any]? = nil,
                   synchronize: () async throws -> Void) async throws -> [String: Any] {
    guard transaction == nil else { throw SubscriptionError.invalidState }
    let hasPolicy = routing.hasV2PolicyState
    let oldRouting = hasPolicy ? try routing.checkpoint() : Data()
    let targetRevision = coordinatedRevision + 1
    let marker = RefreshTransaction(
      schemaVersion: hasPolicy ? 2 : 1,
      subscriptions: try JSONEncoder().encode(catalog),
      routing: oldRouting,
      subscriptionID: "",
      approvedChain: [],
      candidateSecretRefs: [],
      catalogReplacement: true,
      selection: !hasPolicy,
      perAppTargets: perAppTargets.isEmpty ? nil : perAppTargets,
      baseRevision: coordinatedRevision,
      targetRevision: targetRevision,
      phase: "prepared",
      touchesApprovalChain: false
    )
    try seal.write(JSONEncoder().encode(marker), to: transactionURL)
    transaction = marker
    var synced = false
    do {
      let result = try deleteNodes(ids: ids, inTransaction: true, expectedRevision: expectedRevision, approvedImpact: approvedImpact,
                                   policyResolution: policyResolution)
      try await synchronize(); synced = true; try Task.checkCancellation()
      try FileManager.default.removeItem(at: transactionURL); transaction = nil
      return result
    } catch let crash as SimulatedCrashError {
      throw crash
    } catch { try rollbackPublication(recoveringAfterInterruption: synced); throw error }
  }

  private func deleteNodes(ids: [String], inTransaction: Bool, expectedRevision: UInt64? = nil, approvedImpact: Bool = false,
                           policyResolution: [String: Any]? = nil) throws -> [String: Any] {
    guard inTransaction || transaction == nil else { throw SubscriptionError.invalidState }
    let plan = try Self.catalogMutation([
      "op": "deleteNodes",
      "selectedNodeId": catalog.selectedNodeID ?? NSNull(),
      "subscriptions": catalog.subscriptions.map { sub in
        [
          "id": sub.id,
          "isLocal": sub.isLocal == true,
          "nodeIds": sub.nodes.map(\.id),
          "hiddenNodeIds": (sub.hiddenNodes ?? []).map(\.id),
        ] as [String: Any]
      },
      "targetIds": ids,
      "perAppTargets": [:] as [String: String],
      "automation": ["enabled": false, "nodeIds": [] as [String], "russianEntryNodeIds": [] as [String]],
    ])
    if plan["ok"] as? Bool != true {
      switch plan["error"] as? String {
      case "notFound": throw SubscriptionError.notFound
      default: throw SubscriptionError.invalidState
      }
    }
    guard let changes = plan["subscriptions"] as? [[String: Any]] else { throw SubscriptionError.invalidFeed }
    var mutations: [PolicyCatalogMutation] = [], removed: [PolicyServerRef] = []
    for id in ids {
      guard let record = catalog.subscriptions.first(where: { $0.nodes.contains { $0.id == id } }) else {
        throw SubscriptionError.notFound
      }
      let ref = PolicyServerRef(subscriptionId: record.id, nodeId: id)
      removed.append(ref)
      mutations.append(record.isLocal == true ? .deleteServer(ref) : .hideServer(ref))
    }
    if routing.hasV2PolicyState {
      try enforceImpactApproval(
        mutations: mutations,
        expectedRevision: expectedRevision,
        approvedImpact: approvedImpact
      )
    } else if let expectedRevision, expectedRevision != coordinatedRevision {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    let previous = catalog
    // The only subscription the change touches, for refreshes of the others to go on.
    let touched = Set(removed.map(\.subscriptionId)), onlySubscription = touched.count == 1 ? touched.first : nil
    var nextCatalog = catalog
    for change in changes {
      guard let subID = change["id"] as? String,
            let index = nextCatalog.subscriptions.firstIndex(where: { $0.id == subID }),
            let nodeIDs = change["nodeIds"] as? [String],
            let hideIDs = change["hideIds"] as? [String],
            let removeIDs = change["removeIds"] as? [String] else { throw SubscriptionError.invalidFeed }
      let byID = Dictionary(uniqueKeysWithValues: nextCatalog.subscriptions[index].nodes.map { ($0.id, $0) })
      nextCatalog.subscriptions[index].nodes = nodeIDs.compactMap { byID[$0] }
      if nextCatalog.subscriptions[index].isLocal == true {
        // Reclaimed with refresh's retired references once no tunnel can read it.
        let retired = removeIDs.compactMap { byID[$0]?.outboundRef }
        nextCatalog.subscriptions[index].retiredSecretRefs = (nextCatalog.subscriptions[index].retiredSecretRefs ?? []) + retired
      } else {
        let newlyHidden = hideIDs.compactMap { byID[$0] }
        nextCatalog.subscriptions[index].hiddenNodes = (nextCatalog.subscriptions[index].hiddenNodes ?? []) + newlyHidden
      }
    }
    let targetRevision = coordinatedRevision + 1
    if routing.hasV2PolicyState {
      let reconciled = try stagedRouting {
        try removeFromPolicies(servers: removed, resolution: policyResolution, approvedImpact: approvedImpact,
                               revision: targetRevision)
      }
      if inTransaction {
        try routing.restore(reconciled)
        try onTransactionPhase?("afterRoutingWrite")
        catalog = nextCatalog
        try saveCatalog(subscriptionID: onlySubscription, coordinatedTarget: targetRevision)
        try onTransactionPhase?("afterCatalogWrite")
      } else {
        try commitCoordinatedStores(nextCatalog: nextCatalog, nextRouting: reconciled, targetRevision: targetRevision,
                                    subscriptionID: onlySubscription)
      }
    } else {
      catalog = nextCatalog
      do { try saveCatalog(subscriptionID: onlySubscription) } catch { catalog = previous; throw error }
    }
    return snapshot()
  }

  func showNode(id: String) throws -> [String: Any] {
    guard transaction == nil else { throw SubscriptionError.invalidState }
    let plan = try Self.catalogMutation([
      "op": "showNode",
      "subscriptions": catalog.subscriptions.map { sub in
        [
          "id": sub.id,
          "nodeIds": sub.nodes.map(\.id),
          "hiddenNodeIds": (sub.hiddenNodes ?? []).map(\.id),
        ] as [String: Any]
      },
      "nodeId": id,
    ])
    guard plan["ok"] as? Bool == true,
          let subID = plan["subscriptionId"] as? String,
          let index = catalog.subscriptions.firstIndex(where: { $0.id == subID }),
          let nodeIDs = plan["nodeIds"] as? [String],
          let hiddenIDs = plan["hiddenNodeIds"] as? [String] else { throw SubscriptionError.notFound }
    let previous = catalog
    let byID = Dictionary(uniqueKeysWithValues: catalog.subscriptions[index].allNodes.map { ($0.id, $0) })
    var nextCatalog = catalog
    nextCatalog.subscriptions[index].nodes = nodeIDs.compactMap { byID[$0] }
    nextCatalog.subscriptions[index].hiddenNodes = hiddenIDs.compactMap { byID[$0] }
    if routing.hasV2PolicyState {
      let targetRevision = coordinatedRevision + 1
      let reconciled = try stagedRouting { try reconcilePolicies(in: nextCatalog, revision: targetRevision) }
      try commitCoordinatedStores(nextCatalog: nextCatalog, nextRouting: reconciled, targetRevision: targetRevision,
                                  subscriptionID: subID)
    } else {
      catalog = nextCatalog
      do { try saveCatalog(subscriptionID: subID) } catch { catalog = previous; throw error }
    }
    return snapshot()
  }

  /// The X-HWID this subscription's refresh sends, named by the same Go code.
  func deviceID(subscriptionID: String) throws -> String {
    guard let record = catalog.subscriptions.first(where: { $0.id == subscriptionID }), record.isLocal != true,
          let source = String(data: try readSecret(ref: record.sourceRef), encoding: .utf8) else { throw SubscriptionError.notFound }
    if catalog.installationID == nil {
      catalog.installationID = UUID().uuidString.lowercased()
      try saveCatalog(affectsRefreshMerge: false)
    }
    // The URL a refresh fetches: the chosen format's link, if not the original.
    let links = providerLinks(record).urls
    let format = record.preferredFormat ?? "source"
    guard let text = format == "source" ? links["refresh"] ?? source : links[format] else { throw SubscriptionError.invalidURL }
    var request: [String: Any] = ["url": try validatedURL(text).absoluteString,
                                  "installationId": catalog.installationID ?? ""]
    if let salt = record.deviceSalt { request["deviceSalt"] = salt }
    if let host = record.fetchOptions?["httpHost"], !host.isEmpty { request["httpHost"] = host }
    guard let id = try SubscriptionFeedFetcher.invoke("subscriptionDeviceID", request)["deviceId"] as? String else {
      throw SubscriptionError.invalidState
    }
    return id
  }

  /// A new random key for this subscription only; its next refresh sends the new ID.
  func resetDeviceID(subscriptionID: String) throws -> [String: Any] {
    guard transaction == nil else { throw SubscriptionError.invalidState }
    guard let index = catalog.subscriptions.firstIndex(where: { $0.id == subscriptionID }),
          catalog.subscriptions[index].isLocal != true else { throw SubscriptionError.notFound }
    // The answer to the old ID says nothing about the new one.
    dropScheduledRefresh(subscriptionID)
    let previous = catalog
    catalog.subscriptions[index].deviceSalt = UUID().uuidString.lowercased()
    // The next scheduled refresh sends it at once: after a device reply the provider may take this one.
    var schedule = catalog.subscriptions[index].refreshSchedule ?? RefreshSchedule(nextRefreshAt: now())
    schedule.nextRefreshAt = now(); schedule.retryAt = nil
    catalog.subscriptions[index].refreshSchedule = schedule
    do { try saveCatalog(subscriptionID: subscriptionID) } catch { catalog = previous; throw error }
    return snapshot()
  }

  /// The 3x-ui account page of `subscriptionID`, asked live when its details open (D-4): whether the account is on
  /// or online changes by the minute, so only what learn(from:) keeps is stored. The request is the one a refresh of
  /// the subscription's own URL sends. Nil for a local group, a provider without an account page, or an answer that
  /// needs the user's approval, which the next refresh asks for.
  func accountPage(subscriptionID: String) async throws -> SubscriptionAccountPage? {
    guard let record = catalog.subscriptions.first(where: { $0.id == subscriptionID }) else { throw SubscriptionError.notFound }
    guard record.isLocal != true else { return nil }
    let url = try accountPageURL(record)
    // The stored approvals were given for the URL the last refresh fetched; another format's do not cover this one.
    let approved = (record.preferredFormat ?? "source") == "source" ? try readApprovalChain(subscriptionID: subscriptionID) : []
    guard let info = try await SubscriptionFeedFetcher.accountInfo(url, approvedChain: approved,
      installationID: catalog.installationID, deviceSalt: record.deviceSalt, fallbackHosts: [], fallbackURL: nil,
      options: (record.fetchOptions ?? [:]).filter { $0.key != "refreshHours" }) else { return nil }
    return SubscriptionAccountPage(info: info, subscriptionID: subscriptionID, sourceRef: record.sourceRef, url: url)
  }

  func accountPage(subscriptionID: String, info: [String: Any]) throws -> SubscriptionAccountPage {
    guard let record = catalog.subscriptions.first(where: { $0.id == subscriptionID }), record.isLocal != true else { throw SubscriptionError.notFound }
    return SubscriptionAccountPage(info: info, subscriptionID: subscriptionID, sourceRef: record.sourceRef, url: try accountPageURL(record))
  }

  /// The URL a refresh of `record`'s own link fetches, which its account page is asked at.
  private func accountPageURL(_ record: SubscriptionRecord) throws -> URL {
    guard let sourceText = String(data: try readSecret(ref: record.sourceRef), encoding: .utf8) else { throw SubscriptionError.invalidURL }
    return try validatedURL(providerLinks(record).urls["refresh"] ?? sourceText)
  }

  /// Whether learn(from:) would change the catalog, which the caller may then serialize with its other changes.
  func learns(from page: SubscriptionAccountPage) -> Bool { accountPageUpdate(page) != nil }

  /// Keeps what `page` taught its subscription (D-4, D-9b): the format links it names replace the stored ones (N-1),
  /// and a URL it hides stays hidden. Never the account's status, last visit or usage. Nothing when the subscription
  /// moved to another source since, a publication is open, or nothing is new; true when the catalog changed. A refresh
  /// about to publish keeps its own links: the page teaches them the next time.
  func learn(from page: SubscriptionAccountPage) throws -> Bool {
    guard let update = accountPageUpdate(page) else { return false }
    let previous = catalog
    var newRef: String?
    do {
      if let links = update.links {
        let ref = "subscription.\(page.subscriptionID).final.\(UUID().uuidString.lowercased())"
        try storeSecret(JSONEncoder().encode(links), ref: ref)
        newRef = ref
        catalog.subscriptions[update.index].finalURLRef = ref
      }
      if update.hideURL {
        if catalog.subscriptions[update.index].metadata == nil { catalog.subscriptions[update.index].metadata = ProviderMetadata() }
        catalog.subscriptions[update.index].metadata?.hideURL = true
      }
      try saveCatalog(affectsRefreshMerge: false)
    } catch {
      catalog = previous
      if let newRef { deleteSecret(newRef) }
      throw error
    }
    // A refresh in flight merges again: it would put the old links back.
    if newRef != nil { subscriptionEditRevisions[page.subscriptionID, default: 0] &+= 1 }
    // No journal names the old links: a refresh in flight retires them again, which deletes nothing.
    if newRef != nil, let old = previous.subscriptions[update.index].finalURLRef { deleteSecret(old) }
    return true
  }

  private func accountPageUpdate(_ page: SubscriptionAccountPage) -> (index: Int, links: ProviderLinks?, hideURL: Bool)? {
    guard transaction == nil, !publicationRecoveryRequired, !runtimeReconciliationRequired,
          let index = catalog.subscriptions.firstIndex(where: { $0.id == page.subscriptionID }),
          catalog.subscriptions[index].sourceRef == page.sourceRef,
          (try? accountPageURL(catalog.subscriptions[index])) == page.url else { return nil }
    let record = catalog.subscriptions[index]
    let stored = providerLinks(record)
    var links = stored
    if mergedRefreshes[page.subscriptionID] == nil, let formats = page.info["formatLinks"] as? [String: String], !formats.isEmpty {
      let activeFormat = record.preferredFormat ?? "source"
      for format in ["raw", "json", "clash"] {
        if let link = formats[format] { links.urls[format] = link }
        else if format != activeFormat { links.urls[format] = nil }
      }
    }
    let hideURL = page.info["hideURL"] as? Bool == true && record.metadata?.hideURL != true
    guard links.urls != stored.urls || hideURL else { return nil }
    return (index, links.urls != stored.urls ? links : nil, hideURL)
  }

  private func editNode(_ id: String, edit: (inout SubscriptionNode) -> Void) throws {
    for index in catalog.subscriptions.indices {
      if let node = catalog.subscriptions[index].nodes.firstIndex(where: { $0.id == id }) {
        let previous = catalog
        edit(&catalog.subscriptions[index].nodes[node])
        do { try saveCatalog(subscriptionID: catalog.subscriptions[index].id) } catch { catalog = previous; throw error }
        return
      }
    }
    throw SubscriptionError.notFound
  }

  func configurationRevision(nodeID: String) throws -> String {
    // A server test asks this several times for each server: nothing here copies the servers.
    for record in catalog.subscriptions {
      guard let index = record.nodes.firstIndex(where: { $0.id == nodeID }) else { continue }
      return try nodeRevision(record.nodes[index], scope: revisionScope(subscriptionID: record.id, context: previewContext()))
    }
    throw SubscriptionError.notFound
  }

  /// What a server's revision covers besides the server, the same for every server of a subscription:
  /// its routes as sorted-key JSON, its geofile revision, optional cross-source policy dependency digest,
  /// and the settings, with a key that names all of them.
  private struct RevisionScope {
    let routes: Data
    let assets: String?
    let context: String
    let policyDigest: String?
    let key: String
  }

  private func policyNodeDependencyInfo(_ ref: PolicyServerRef) -> PolicyNodeDependencyInfo? {
    guard let record = catalog.subscriptions.first(where: { $0.id == ref.subscriptionId }),
          let node = record.allNodes.first(where: { $0.id == ref.nodeId }) else { return nil }
    return PolicyNodeDependencyInfo(
      outboundRef: node.outboundRef,
      format: node.format ?? "xrayOutbound",
      ipPreference: node.ipPreference ?? "inherit",
      hidden: !record.nodes.contains { $0.id == node.id },
      identityDigest: node.policyFacts?.identityDigest ?? ""
    )
  }

  private func revisionScope(subscriptionID: String, context: String) throws -> RevisionScope {
    let routes = try routing.previewRouteKey(subscriptionID: subscriptionID)
    let assets = routing.previewAssetRevision(subscriptionID: subscriptionID)
    let policyDigest = try routing.previewPolicyDependencyDigest(subscriptionID: subscriptionID) { ref in
      self.policyNodeDependencyInfo(ref)
    }
    let revision = assets.map { "=" + $0 } ?? ""
    let policySuffix = policyDigest.map { "\n" + $0 } ?? ""
    let key = Data(SHA256.hash(data: Data("\(routes.digest)\n\(revision)\n\(context)\(policySuffix)".utf8))).base64EncodedString()
    return RevisionScope(routes: routes.sorted, assets: assets, context: context, policyDigest: policyDigest, key: key)
  }

  /// The digest of the sorted-key JSON of reference, routes, assets, ip and context, as every build has computed it.
  /// The routes may be megabytes: they are parsed and written once per subscription, not per server, and a server
  /// whose inputs did not change keeps its revision.
  private func nodeRevision(_ node: SubscriptionNode, scope: RevisionScope) throws -> String {
    // References are reused only for identical runtime configuration. Include
    // policy, local choices and runtime settings without returning secrets.
    let preference: String = node.ipPreference ?? "inherit"
    let key = "\(node.outboundRef)\n\(preference)\n\(scope.key)"
    if let kept = revisions[node.id], kept.key == key { return kept.value }
    // "routes" sorts last, so the object is its other members, then the routes.
    var others: [String: Any] = ["reference": node.outboundRef, "assets": scope.assets ?? NSNull(),
      "ip": preference, "context": scope.context]
    if let policyDigest = scope.policyDigest { others["policy"] = policyDigest }
    let head = try JSONSerialization.data(withJSONObject: others, options: [.sortedKeys])
    var hash = SHA256()
    hash.update(data: head.dropLast())
    hash.update(data: Data(",\"routes\":".utf8))
    hash.update(data: scope.routes)
    hash.update(data: Data("}".utf8))
    let value = Data(hash.finalize()).base64EncodedString()
    revisions[node.id] = (key, value)
    return value
  }
  private var revisions: [String: (key: String, value: String)] = [:]
  /// Facts of servers whose record holds none, by secret: a changed config always gets a new one.
  private var olderNodeFacts: [String: PolicyNodeFacts] = [:] { didSet { shownChanges &+= 1 } }
  /// Secrets the Keychain was found to have lost, so that a snapshot names their servers without asking it.
  private var lostSecrets: Set<String> = [] { didSet { shownChanges &+= 1 } }

  func recordSuccess(nodeID: String, revision: String, session: String? = nil) throws {
    guard try configurationRevision(nodeID: nodeID) == revision else { return }
    if let session, catalog.subscriptions.flatMap(\.nodes).first(where: { $0.id == nodeID })?.lastSuccessSession == session { return }
    try editNode(nodeID) {
      $0.lastSuccessAt = now()
      $0.lastSuccessRevision = revision
      $0.lastSuccessSession = session
    }
  }

  /// `recordSuccess` for the answers of a test of many servers, in one save of the catalog.
  func recordSuccesses(_ answers: [(nodeID: String, revision: String, at: Date)]) throws {
    var places: [String: (subscription: Int, node: Int)] = [:]
    for (index, record) in catalog.subscriptions.enumerated() {
      for (position, node) in record.nodes.enumerated() { places[node.id] = (index, position) }
    }
    let previous = catalog, context = previewContext()
    var scopes: [Int: RevisionScope] = [:], changed = Set<Int>()
    for answer in answers {
      guard let place = places[answer.nodeID] else { continue }
      let node = catalog.subscriptions[place.subscription].nodes[place.node]
      let scope = try scopes[place.subscription]
        ?? revisionScope(subscriptionID: catalog.subscriptions[place.subscription].id, context: context)
      scopes[place.subscription] = scope
      guard try nodeRevision(node, scope: scope) == answer.revision else { continue }
      catalog.subscriptions[place.subscription].nodes[place.node].lastSuccessAt = answer.at
      catalog.subscriptions[place.subscription].nodes[place.node].lastSuccessRevision = answer.revision
      catalog.subscriptions[place.subscription].nodes[place.node].lastSuccessSession = nil
      changed.insert(place.subscription)
    }
    guard !changed.isEmpty else { return }
    do { try saveCatalog(affectsRefreshMerge: false) } catch { catalog = previous; throw error }
    // A refresh under way of another subscription goes on.
    for index in changed { subscriptionEditRevisions[catalog.subscriptions[index].id, default: 0] &+= 1 }
  }

  /// The compile of a stored server, nil for a Telegram proxy, which has none.
  private func previewCompile(_ node: SubscriptionNode, routes: [String: Any]?,
                              in unchecked: UncheckedServers) throws -> (@Sendable () throws -> [String: Any])? {
    let secret = try unchecked.reads?.secrets[node.outboundRef] ?? readSecret(ref: node.outboundRef)
    guard let config = try JSONSerialization.jsonObject(with: secret) as? [String: Any] else { throw SubscriptionError.invalidFeed }
    if node.format == "telegram" { return nil }
    if let compiler = unchecked.compiler { return try compiler(config, routes, node.ipPreference) }
    let profile = config["outbounds"] != nil
    var payload: [String: Any] = [profile ? "profile" : "outbound": config, "socksPort": 1080]
    if let routes { payload["routes"] = routes }
    else if !profile { payload["routes"] = ["rules": [], "dnsServers": ["1.1.1.1"], "fallbackAction": "proxy"] }
    let request = CompileRequest(operation: profile ? "compileProfile" : "compileOutbound", payload: payload)
    return {
      let response = try RoutingDomainDecoder.request(request.operation, payload: request.payload)
      guard let text = response["configUtf8"] as? String,
            let compiled = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else { throw SubscriptionError.invalidFeed }
      return compiled
    }
  }

  /// The server secrets a refresh has read: hundreds of servers are not asked of the Keychain a second time.
  fileprivate final class SecretReads {
    var secrets: [String: Data] = [:]
  }

  /// The servers of a catalog that have not compiled with their secret, routes and settings yet, and those settings.
  struct UncheckedServers {
    fileprivate let compiler: ServerCompiler?
    fileprivate let request: ServerRequest?
    fileprivate let reads: SecretReads?
    /// Servers of one `group` differ only in their secret.
    fileprivate var servers: [(node: SubscriptionNode, routes: [String: Any]?, group: String, key: String)] = []
    var isEmpty: Bool { servers.isEmpty }
  }

  /// What `validate` has to compile for the catalog and routing as they are now, so for a candidate while it is
  /// staged. A server that compiled with the same secret, routes and settings is not in it, so a refresh or a routing
  /// change costs what it changes.
  func uncheckedServers() throws -> UncheckedServers { try uncheckedServers(reads: nil) }

  private func uncheckedServers(reads: SecretReads?) throws -> UncheckedServers {
    let context = previewContext() + "\n" + compileContext()
    var result = UncheckedServers(compiler: try compilePreview?(), request: try previewRequest?(), reads: reads)
    for source in catalog.subscriptions {
      let scope = try revisionScope(subscriptionID: source.id, context: context)
      let pending = source.nodes.map { node in
        (node: node, key: "\(node.outboundRef)\n\(node.format ?? "")\n\(node.ipPreference ?? "")\n\(scope.key)")
      }.filter { !validated.contains($0.key) }
      if pending.isEmpty { continue }
      let routes = try routing.previewRoutes(subscriptionID: source.id)
      result.servers += pending.map { ($0.node, routes, "\($0.node.ipPreference ?? "")\n\(scope.key)", $0.key) }
    }
    return result
  }

  /// Compiles the servers, which validates a catalog before it is published. Hundreds of servers under a large route
  /// list take seconds, so the main actor only reads one secret at a time and the compiles run off it, all under the
  /// settings `uncheckedServers` found, which the keys name.
  func validate(_ unchecked: UncheckedServers) async throws {
    var ahead = 0
    for (index, (node, routes, _, key)) in unchecked.servers.enumerated() {
      try Task.checkCancellation()
      if index >= ahead { ahead = try await validateTogether(unchecked, from: index) }
      if validated.contains(key) { continue }
      do {
        if let compile = try previewCompile(node, routes: routes, in: unchecked) {
          try await Task.detached(priority: .userInitiated) { _ = try autoreleasepool { try compile() } }.value
        }
      }
      // A catalog restored on another device names servers whose secrets stayed behind. Such a server cannot
      // connect until its subscription refreshes, but it must not refuse every other change until then.
      catch SubscriptionError.keychainFailure where secretIsMissing(ref: node.outboundRef) { continue }
      remember(key)
    }
  }

  /// Compiles the servers from `index` on that differ only in their secret in one request, as the rules they share cost
  /// more than the servers. Those that compile count as validated; `validate` compiles the others alone, which tells why
  /// one is refused. Returns the index after them.
  private func validateTogether(_ unchecked: UncheckedServers, from index: Int) async throws -> Int {
    let servers = unchecked.servers, first = servers[index]
    guard unchecked.compiler != nil, let request = unchecked.request else { return servers.count }
    var keys: [String] = [], profiles: [[String: Any]] = [], size = 0, next = index
    while next < servers.count, next - index < 256, size < 1 << 20, servers[next].group == first.group {
      let (node, _, _, key) = servers[next]
      next += 1
      if node.format != "telegram", let secret = try? unchecked.reads?.secrets[node.outboundRef] ?? readSecret(ref: node.outboundRef),
         let config = (try? JSONSerialization.jsonObject(with: secret)) as? [String: Any], Self.compilesTogether(config) {
        keys.append(key)
        profiles.append(config)
        size += secret.count
      }
      // The window goes on between two servers, as it does between two compiles.
      await Task.yield()
      try Task.checkCancellation()
    }
    guard keys.count > 1, var shared = try? request(profiles[0], first.routes, first.node.ipPreference).payload else { return next }
    shared["profile"] = nil
    let together = CompileRequest(operation: "compileDigests", payload: ["shared": shared, "profiles": profiles])
    let compiled = await Task.detached(priority: .userInitiated) {
      autoreleasepool {
        let reply = try? RoutingDomainDecoder.request(together.operation, payload: together.payload)
        return (reply?["servers"] as? [[String: Any]] ?? []).map { $0["digest"] is String }
      }
    }.value
    for (key, compiled) in zip(keys, compiled) where compiled { remember(key) }
    return next
  }

  /// A lone outbound has a request of its own. iOS refuses a server with a process rule, which only its whole config shows.
  private static func compilesTogether(_ config: [String: Any]) -> Bool {
    guard config["outbounds"] != nil else { return false }
#if os(iOS)
    guard let text = try? JSONSerialization.data(withJSONObject: config) else { return false }
    return !String(decoding: text, as: UTF8.self).lowercased().contains("process")
#else
    return true
#endif
  }

  private func remember(_ key: String) {
    if validated.count >= 16384 { validated.removeAll() }
    validated.insert(key)
  }

  /// The routing `mutation` leads to, as a checkpoint to restore, after every server compiled with it. `mutation`
  /// edits a staged copy, and runs again when another edit was saved during the compiles.
  func validatedRouting(_ mutation: () async throws -> Void) async throws -> Data {
    while true {
      let saved = try routing.beginStaging()
      let proposed: Data
      let unchecked: UncheckedServers
      do {
        try await mutation()
        unchecked = try uncheckedServers()
        proposed = try routing.checkpoint()
        try routing.endStaging(saved)
      } catch {
        try routing.endStaging(saved)
        throw error
      }
      let current = try routing.checkpoint()
      try await validate(unchecked)
      if try routing.checkpoint() == current { return proposed }
    }
  }
  private var validated = Set<String>()

  func selectedSubscriptionID() -> String? {
    guard let selectedNodeID = catalog.selectedNodeID else { return nil }
    return catalog.subscriptions.first(where: {
      $0.nodes.contains(where: { $0.id == selectedNodeID })
    })?.id
  }

  func subscriptionID(nodeID: String) throws -> String {
    guard let id = catalog.subscriptions.first(where: {
      $0.nodes.contains(where: { $0.id == nodeID })
    })?.id else { throw SubscriptionError.notFound }
    return id
  }

  /// The names the window shows for a server and its subscription.
  func names(nodeID: String) -> (server: String, subscription: String)? {
    for record in catalog.subscriptions {
      if let node = record.nodes.first(where: { $0.id == nodeID }) {
        return (node.displayName, record.manualName ?? record.providerName)
      }
    }
    return nil
  }

  /// Recomputes the D-5 handover list for the selection `currentSelected` that `record` removes, against its actual
  /// published node IDs and recovery as it is at publication: Rust `catalogMutation` (`refreshPlan`) orders it, recovery's
  /// list first, then this subscription's servers. Of those, this subscription's own stay only when they do not send
  /// through XDNS, and only when the `removed` selection does not either (the shared merge's XDNS rule). A server whose
  /// transport cannot be read counts as one that does: the user chose no such handover. Without recovery at publication,
  /// a removed automatic entry of a whole reserve group hands over to the published policy's new one first when it is
  /// among them (Rust `follow_anchor`).
  private func replacementSelection(old: SubscriptionRecord, candidate record: SubscriptionRecord,
                                    selectionAtMerge: String?, currentSelected: String?,
                                    removing removed: SubscriptionNode?) throws -> RefreshSelection {
    let recovery = recovery()
    let elsewhere = Set(catalog.subscriptions.filter { $0.id != record.id }
      .flatMap { $0.nodes.filter { $0.format != "telegram" }.map(\.id) })
    let eligible = recovery.nodeIDs.filter { id in
      guard elsewhere.contains(id), let ref = try? outboundRef(nodeID: id) else { return false }
      return ((try? storedSecret(ref: ref)) ?? nil) != nil
    }
    let oldHidden = Set((old.hiddenNodes ?? []).map(\.id))
    let oldIDs = Set(old.allNodes.map(\.id))
    let newHidden = Set((record.hiddenNodes ?? []).map(\.id))
    var newNodeIDs: [String] = []
    let mergedNodes: [[String: Any]] = record.allNodes.enumerated().map { position, node in
      let prevID = oldIDs.contains(node.id) ? node.id : nil
      if prevID == nil { newNodeIDs.append(node.id) }
      return [
        "position": position,
        "previousId": prevID ?? NSNull(),
        "hidden": newHidden.contains(node.id),
        "unchanged": false,
        "format": node.format == "telegram" ? "telegram" : "xrayProfile",
        "name": node.name,
      ]
    }
    let notices = (record.notices?.isEmpty == false) ? record.notices! : (mergedNodes.isEmpty ? ["handover"] : [])
    let plan = try Self.catalogMutation([
      "op": "refreshPlan",
      "outcome": "feed",
      "expectedRevision": 0,
      "currentRevision": 0,
      "feed": [
        "importedCount": mergedNodes.count,
        "notices": notices,
        "previousNodes": old.allNodes.map { node in
          [
            "id": node.id,
            "format": node.format ?? "",
            "hidden": oldHidden.contains(node.id),
            "favorite": node.favorite == true,
            "providerName": node.name,
          ] as [String: Any]
        },
        "mergedNodes": mergedNodes,
        "newNodeIds": newNodeIDs,
        "mergeSelection": ["action": "keep", "candidates": [] as [[String: Any]]],
        "selectionAtMerge": selectionAtMerge ?? NSNull(),
        "currentSelected": currentSelected ?? NSNull(),
        "recovery": ["enabled": recovery.enabled, "nodeIds": recovery.nodeIDs, "eligibleElsewhere": eligible],
        "skipped": ["count": 0, "kinds": [] as [String]],
        "providerHideURL": false,
        "previousHideURL": false,
        "previousFormatLinks": [:] as [String: String],
        "feedFormatLinks": [:] as [String: String],
        "migratedUrl": NSNull(),
      ] as [String: Any],
    ])
    let planned = plan["replacementCandidates"] as? [String] ?? []
    let fromRecovery: Set<String> = recovery.enabled ? Set(recovery.nodeIDs) : []
    let ownHandover = removed.map { sendsThroughXDNS($0) == false } ?? false
    let here = Dictionary(record.nodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
    var candidates = planned.filter { id in
      fromRecovery.contains(id) || (ownHandover && here[id].map { sendsThroughXDNS($0) == false } == true)
    }
    let shown = Set(old.nodes.filter { $0.format == "xrayProfile" }.map(\.id))
    if !recovery.enabled, let policy = old.reserve, let removed, policy.primary.first == removed.id,
       (policy.primary + policy.reserve).allSatisfy(shown.contains),
       let anchor = record.reserve?.primary.first, let index = candidates.firstIndex(of: anchor) {
      candidates.insert(candidates.remove(at: index), at: 0)
    }
    return RefreshSelection(action: .replace, candidates: candidates)
  }

  /// Whether a stored server sends through XDNS: profileEndpoints names an XDNS resolver among the endpoints of its
  /// stored profile. Nil when that cannot be read: its Keychain item is missing (a catalog restored on another
  /// device) or unreadable, or the shared domain refuses the profile.
  private func sendsThroughXDNS(_ node: SubscriptionNode) -> Bool? {
    guard let data = try? storedSecret(ref: node.outboundRef),
          let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
    let config: [String: Any] = root["outbounds"] is [Any] ? root : ["outbounds": [root]]
    guard let reply = try? RoutingDomainDecoder.request("profileEndpoints", payload: ["config": config]),
          let endpoints = reply["endpoints"] as? [[String: Any]] else { return nil }
    return endpoints.contains { $0["role"] as? String == "xdnsResolver" }
  }

  /// The servers that may replace the selected one `candidate`'s refresh removed, in the shared merge's order (D-5):
  /// recovery's list first when recovery is on, then the subscription's own servers its XDNS rule allows, each still a
  /// published tunnel server. Empty when the refresh kept the selection, or left nothing to hand over to.
  func refreshCandidates(_ candidate: RefreshCandidate) -> [String] {
    guard let selection = candidate.selection, selection.action == .replace else { return [] }
    let usable = Set(catalog.subscriptions.flatMap { $0.nodes.filter { $0.format != "telegram" }.map(\.id) })
    return selection.candidates.filter(usable.contains)
  }

  /// Whether deleting `subscriptionID` takes the secret `ref`: one of its servers', hidden and retired ones included.
  func holdsSecret(_ ref: String, subscriptionID: String) -> Bool {
    guard let record = catalog.subscriptions.first(where: { $0.id == subscriptionID }) else { return false }
    return (record.allNodes.map(\.outboundRef) + (record.retiredSecretRefs ?? [])).contains(ref)
  }

  func removesSelection(subscriptionID: String) -> Bool {
    guard let selected = catalog.selectedNodeID,
          let subscription = catalog.subscriptions.first(where: { $0.id == subscriptionID })
    else { return false }
    return subscription.nodes.contains(where: { $0.id == selected })
  }

  func nodeIDs(subscriptionID: String) -> Set<String> {
    guard let record = catalog.subscriptions.first(where: { $0.id == subscriptionID }) else { return [] }
    return Set(record.allNodes.map(\.id))
  }

  func outbound(nodeID: String) throws -> [String: Any] {
    if needsServerRoutingBackfill {
      backfillServerRouting()
    }
    let data = try readSecret(ref: outboundRef(nodeID: nodeID))
    guard let outbound = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw SubscriptionError.invalidFeed
    }
    return outbound
  }

  func telegramURL(nodeID: String) throws -> URL {
    guard let node = catalog.subscriptions.lazy.flatMap(\.nodes).first(where: { $0.id == nodeID }),
          node.format == "telegram" else { throw SubscriptionError.invalidFeed }
    let value = try telegramLink(node)
    return try checkedTelegramURL(value, parseImport(Data(value.utf8)).nodes)
  }

  private func telegramLink(_ node: SubscriptionNode) throws -> String {
    guard let payload = try JSONSerialization.jsonObject(with: readSecret(ref: node.outboundRef)) as? [String: String],
          let value = payload["url"] else { throw SubscriptionError.invalidFeed }
    return value
  }

  /// A stored Telegram link the core still reads as one Telegram proxy.
  private func checkedTelegramURL(_ value: String, _ checked: [ParsedNode]) throws -> URL {
    guard checked.count == 1, checked[0].format == "telegram", let url = URL(string: value) else { throw SubscriptionError.invalidURL }
    return url
  }

  private func sharingSourceSummary(_ record: SubscriptionRecord) -> [String: Any] {
    [
      "id": record.id,
      "name": record.manualName ?? record.providerName,
      "isLocal": record.isLocal == true,
      "metadataHideUrl": record.metadata?.hideURL as Any? ?? NSNull(),
    ]
  }

  private func sharingNodeSummary(_ node: SubscriptionNode, config: [String: Any]? = nil) -> [String: Any] {
    let format = node.format ?? ""
    var outboundCount: Any = NSNull()
    var proto: Any = NSNull()
    if format != "telegram", let config {
      let outbounds = format == "xrayProfile" ? (config["outbounds"] as? [[String: Any]] ?? []) : [config]
      outboundCount = outbounds.count
      if outbounds.count == 1, let value = outbounds[0]["protocol"] as? String, !value.isEmpty {
        proto = value
      }
    }
    return [
      "id": node.id,
      "name": node.displayName,
      "format": format,
      "hideUrl": false,
      "outboundCount": outboundCount,
      "protocol": proto,
    ]
  }

  private func sharingEligibility(_ payload: [String: Any]) throws -> [String: Any] {
    try RoutingDomainDecoder.request("sharingEligibility", payload: payload)
  }

  private func checkNodeConfigEligibility(record: SubscriptionRecord, node: SubscriptionNode) throws {
    let eligibility = try sharingEligibility([
      "action": "nodeConfig",
      "source": sharingSourceSummary(record),
      "node": sharingNodeSummary(node),
      "formatFirst": false,
    ])
    if eligibility["allowed"] as? Bool != true {
      switch eligibility["reason"] as? String {
      case "sharing_disabled": throw NodeConfigRefusal.sharingDisabled
      case "sharing_refresh_required": throw NodeConfigRefusal.refreshRequired
      case "unsupported_profile": throw NodeConfigRefusal.unsupportedProfile
      default: throw SubscriptionError.invalidState
      }
    }
  }

  func sharingText(id: String, subscription: Bool) throws -> String {
    guard let record = catalog.subscriptions.first(where: {
      subscription ? $0.id == id : $0.nodes.contains(where: { $0.id == id })
    }) else { throw SubscriptionError.notFound }
    let source = sharingSourceSummary(record)
    if subscription {
      let eligibility = try sharingEligibility(["action": "shareSubscription", "source": source])
      if eligibility["allowed"] as? Bool != true {
        switch eligibility["reason"] as? String {
        case "sharing_disabled": throw SubscriptionError.incompatibleProfile(Self.sharingDisabledMessage)
        case "sharing_refresh_required": throw SubscriptionError.incompatibleProfile("Refresh this subscription before sharing.")
        case "invalid_profile": throw SubscriptionError.invalidURL
        default: throw SubscriptionError.invalidState
        }
      }
      guard let text = String(data: try readSecret(ref: record.sourceRef), encoding: .utf8) else { throw SubscriptionError.invalidURL }
      let current = providerLinks(record).urls["refresh"] ?? text
      _ = try validatedURL(current)
      return current
    }
    guard let node = record.nodes.first(where: { $0.id == id }) else { throw SubscriptionError.notFound }
    let eligibility = try sharingEligibility([
      "action": "shareNode",
      "source": source,
      "node": sharingNodeSummary(node),
    ])
    if eligibility["allowed"] as? Bool != true {
      switch eligibility["reason"] as? String {
      case "sharing_disabled": throw SubscriptionError.incompatibleProfile(Self.sharingDisabledMessage)
      case "sharing_refresh_required": throw SubscriptionError.incompatibleProfile("Refresh this subscription before sharing.")
      default: throw SubscriptionError.invalidState
      }
    }
    if node.format == "telegram" { return try telegramURL(nodeID: id).absoluteString }
    var config = try outbound(nodeID: id)
    if node.format != "xrayProfile" { config = ["outbounds": [config]] }
    config["remarks"] = node.displayName
    return String(decoding: try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys]), as: UTF8.self)
  }

  /// A server's stored Xray JSON, refused where sharing it would be; only an Xray profile has one to show.
  func nodeConfig(nodeID: String) throws -> [String: Any] {
    guard let record = catalog.subscriptions.first(where: { $0.nodes.contains(where: { $0.id == nodeID }) }),
          let node = record.nodes.first(where: { $0.id == nodeID }) else { throw SubscriptionError.notFound }
    try checkNodeConfigEligibility(record: record, node: node)
    return try outbound(nodeID: nodeID)
  }

  /// A selected server on its way to a share link: its Telegram link or Xray JSON for the core to check or
  /// convert, a refusal, or what failed reading it.
  private enum ShareItem {
    case telegram(String)
    case convert(json: String, refusalMessage: String)
    case refuse(String)
    case failure(Error)
  }

  private enum LoadedShareNode {
    case telegram(String)
    case xray([String: Any])
  }

  /// Reads the selected servers of a local group in group order; the core then answers them all at once.
  private func shareItems(subscriptionID: String, nodeIDs: [String]) throws -> [ShareItem] {
    guard let record = catalog.subscriptions.first(where: { $0.id == subscriptionID }) else { throw SubscriptionError.notFound }
    let selected = record.nodes.filter { nodeIDs.contains($0.id) }
    let loaded: [(node: SubscriptionNode, content: Result<LoadedShareNode, Error>)] = selected.map { node in
      do {
        if node.format == "telegram" { return (node, .success(.telegram(try telegramLink(node)))) }
        return (node, .success(.xray(try outbound(nodeID: node.id))))
      } catch { return (node, .failure(error)) }
    }
    let summaries: [[String: Any]] = loaded.map { item in
      switch item.content {
      case .success(.xray(let config)): return sharingNodeSummary(item.node, config: config)
      case .success(.telegram), .failure: return sharingNodeSummary(item.node)
      }
    }
    let eligibility = try sharingEligibility([
      "action": "shareLinks",
      "source": sharingSourceSummary(record),
      "nodes": summaries,
      "checkLinkable": true,
    ])
    if eligibility["allowed"] as? Bool != true {
      switch eligibility["reason"] as? String {
      case "invalid_profile": throw SubscriptionError.notFound
      case "sharing_disabled": throw SubscriptionError.incompatibleProfile(Self.sharingDisabledMessage)
      case "no_share_link": break
      default: throw SubscriptionError.invalidState
      }
    }
    let linkable = Set(eligibility["linkableIds"] as? [String] ?? [])
    return loaded.map { item in
      let message = item.node.displayName + Self.noShareLinkSuffix
      switch item.content {
      case .failure(let error): return .failure(error)
      case .success(.telegram(let url)): return .telegram(url)
      case .success(.xray(var config)):
        guard linkable.contains(item.node.id) else { return .refuse(message) }
        if item.node.format == "xrayProfile" {
          guard let outbounds = config["outbounds"] as? [[String: Any]], outbounds.count == 1 else { return .refuse(message) }
          config = outbounds[0]
        }
        // The link takes its name from the outbound tag.
        config["tag"] = item.node.displayName
        do {
          let json = String(decoding: try JSONSerialization.data(withJSONObject: ["outbounds": [config]]), as: UTF8.self)
          return .convert(json: json, refusalMessage: message)
        } catch { return .failure(error) }
      }
    }
  }

  private func shareRequests(_ items: [ShareItem]) throws -> [SubscriptionFeedFetcher.CoreRequest] {
    try items.compactMap { item in
      switch item {
      case .telegram(let value): return try importRequest(Data(value.utf8))
      case .convert(let json, _):
        return SubscriptionFeedFetcher.CoreRequest(method: "convertXrayJsonToShareLinks", payload: ["xrayJson": json])
      case .refuse, .failure: return nil
      }
    }
  }

  /// The links in group order. As when each server was read in turn, a server that could not be read or a Telegram
  /// link the core no longer accepts fails the share first; then the first server without a link refuses it.
  private func shareText(_ items: [ShareItem], replies: [[String: Any]?]) throws -> String {
    var replies = replies.makeIterator()
    var answers: [(item: ShareItem, reply: [String: Any]?)] = []
    for item in items {
      switch item {
      case .telegram, .convert: answers.append((item, replies.next() ?? nil))
      case .refuse, .failure: answers.append((item, nil))
      }
    }
    var telegram: [Int: String] = [:]
    for (index, answer) in answers.enumerated() {
      switch answer.item {
      case .failure(let error): throw error
      case .telegram(let value):
        telegram[index] = try checkedTelegramURL(value, Self.unwrapCapabilityRefusal { try summary(importedFeed(answer.reply, groupCap: trustedPolicyGroupImportVersion)) }.nodes).absoluteString
      case .convert, .refuse: continue
      }
    }
    var links: [String] = []
    links.reserveCapacity(answers.count)
    for (index, answer) in answers.enumerated() {
      switch answer.item {
      case .telegram: links.append(telegram[index]!)
      case .refuse(let message): throw SubscriptionError.incompatibleProfile(message)
      case .convert(_, let refusalMessage):
        // An outbound whose link would lose settings comes back as the JSON it was given.
        guard let reply = answer.reply, reply["success"] as? Bool == true,
              let converted = (reply["data"] as? [String: Any])?["links"] as? String,
              !converted.hasPrefix("{") else { throw SubscriptionError.incompatibleProfile(refusalMessage) }
        links.append(converted)
      case .failure: continue
      }
    }
    return links.joined(separator: "\n")
  }

#if os(iOS)
  /// Share links for servers of a local group, which has no subscription link, in group order.
  func shareLinks(subscriptionID: String, nodeIDs: [String]) throws -> String {
    let items = try shareItems(subscriptionID: subscriptionID, nodeIDs: nodeIDs)
    let replies = try shareRequests(items).map { $0.envelopeNow() }
    return try shareText(items, replies: replies)
  }
#else
  /// Share links for servers of a local group, which has no subscription link, in group order. The servers are read
  /// on the main actor; the core checks and converts them all in one launch off it.
  func shareLinks(subscriptionID: String, nodeIDs: [String]) async throws -> String {
    let items = try shareItems(subscriptionID: subscriptionID, nodeIDs: nodeIDs)
    let requests = try shareRequests(items)
    var replies: [[String: Any]?] = []
    if !requests.isEmpty { replies = try await coreReplies(requests) }
    return try shareText(items, replies: replies)
  }
#endif

  /// Servers of a group that have a share link: a profile with several outbounds has none,
  /// nor do protocols libXray share/generate_share.go writes no link for, such as WireGuard.
  func linkableNodeIDs(subscriptionID: String) -> Set<String> {
    guard let nodes = catalog.subscriptions.first(where: { $0.id == subscriptionID })?.nodes,
          !nodes.isEmpty else { return [] }
    let summaries: [[String: Any]] = nodes.map { node in
      if node.format == "telegram" { return sharingNodeSummary(node) }
      return sharingNodeSummary(node, config: try? outbound(nodeID: node.id))
    }
    guard let reply = try? sharingEligibility(["action": "linkableNodes", "nodes": summaries]),
          let ids = reply["linkableIds"] as? [String] else { return [] }
    return Set(ids)
  }

  /// The backup `document`, without the subscriptions a backup may not hold, which `excluded` names with the reason: their
  /// provider forbids sharing (`sharing_disabled`), or they were downloaded and never refreshed, so whether it allows it is
  /// unknown (`sharing_refresh_required`). Nothing of such a subscription is saved: not its servers, its provider's routing
  /// profiles, or the assignments and selection that point at them. When that leaves nothing to save, the first refusal stands.
  func backupCatalog() throws -> (document: [String: Any], excluded: [[String: String]]) {
    guard transaction == nil, !publicationRecoveryRequired else { throw SubscriptionError.invalidState }
    var excludedIDs: Set<String> = []
    for record in catalog.subscriptions {
      if record.metadata?.hideURL == true || (record.isLocal != true && record.metadata?.hideURL == nil) {
        excludedIDs.insert(record.id)
      }
    }
    let validIDs = Set(catalog.subscriptions.map(\.id))
    let hadExcludedRoutes = routing.hasExcludedBackupRoutes(
      excludedSubscriptionIDs: excludedIDs,
      validSubscriptionIDs: validIDs
    )
    var backup = try routing.backupCatalog(
      excludedSubscriptionIDs: excludedIDs,
      validSubscriptionIDs: validIDs
    )
    let rawRoutes = backup["routes"] as? [[String: Any]] ?? []
    let plan = try RoutingDomainDecoder.catalogBackupExportPlan([
      "op": "exportPlan",
      "subscriptions": catalog.subscriptions.map { r -> [String: Any] in
        ["id": r.id, "name": r.manualName ?? r.providerName, "isLocal": r.isLocal == true,
         "hideUrl": r.metadata?.hideURL as Any? ?? NSNull(), "hasHiddenLocalNode": false, "shownNodeIds": r.nodes.map(\.id)]
      },
      "routes": rawRoutes.compactMap { r -> [String: Any]? in
        guard let id = r["id"] as? String else { return nil }
        return ["id": id, "providerSubscriptionId": r["providerSubscriptionId"] as? String ?? NSNull()]
      },
      "assignments": backup["assignments"] as? [String: String] ?? [:],
      "selectedNodeId": catalog.selectedNodeID ?? NSNull(),
    ])
    guard plan.ok else {
      throw SubscriptionError.incompatibleProfile(plan.error == "sharing_disabled"
        ? "This provider has disabled sharing and backups." : "Refresh every subscription before creating a backup.")
    }
    if plan.includedSourceIDs.isEmpty && plan.keptRouteIDs.isEmpty && hadExcludedRoutes {
      throw SubscriptionError.incompatibleProfile("This provider has disabled sharing and backups.")
    }
    let recordsByID = Dictionary(uniqueKeysWithValues: catalog.subscriptions.map { ($0.id, $0) })
    let routesByID = Dictionary(uniqueKeysWithValues: rawRoutes.compactMap { r in (r["id"] as? String).map { ($0, r) } })
    let included = plan.includedSourceIDs.compactMap { recordsByID[$0] }
    let excluded = plan.excluded.map { ["name": $0.name, "reason": $0.reason] }
    backup["routes"] = plan.keptRouteIDs.compactMap { routesByID[$0] }
    backup["assignments"] = plan.keptAssignments
    let sources: [[String: Any]] = try included.map { record in
      var source: [String: Any] = ["id": record.id, "name": record.manualName ?? record.providerName,
        "fallbackHosts": record.fallbackHosts ?? [], "fetchOptions": record.fetchOptions ?? [:]]
      if record.isLocal != true {
        let input = try normalizeClientInput(try sharingText(id: record.id, subscription: true))
        source["url"] = input.text
        if let link = input.shareLink { source["shareLink"] = link }
      }
      if routing.isManual(subscriptionID: record.id) { source["manualRouting"] = true }
      source["nodes"] = try record.nodes.map(backupNode)
      if let hidden = record.hiddenNodes, !hidden.isEmpty { source["hiddenNodes"] = try hidden.map(backupNode) }
      return source
    }
    backup["version"] = 1
    backup["subscriptions"] = sources
    if let selected = plan.selectedNodeID { backup["selectedNodeId"] = selected }
    return (backup, excluded)
  }

  private func backupNode(_ node: SubscriptionNode) throws -> [String: Any] {
    guard var config = try JSONSerialization.jsonObject(with: readSecret(ref: node.outboundRef)) as? [String: Any] else { throw SubscriptionError.invalidFeed }
    if node.format != "xrayProfile" && node.format != "telegram" { config = ["outbounds": [config]] }
    var value: [String: Any] = ["id": node.id, "name": node.displayName, "format": node.format == "telegram" ? "telegram" : "xrayProfile",
      "config": config, "groupOverrides": node.groupOverrides ?? [:],
      "ipPreference": node.ipPreference as Any? ?? NSNull()]
    // Refresh matches a renamed server on the provider's name.
    if node.manualName != nil { value["providerName"] = node.name }
    if node.favorite == true { value["favorite"] = true }
    return value
  }

  /// Backup-shaped servers read back as a restore reads them, each result at its server's place. The core reads them
  /// all together, so a group of hundreds starts one helper on the Mac.
  private func parseBackupNodes(_ nodes: [[String: Any]]) async throws -> [Result<ParsedNode, Error>] {
    let groupCap = trustedPolicyGroupImportVersion
    let (prepared, requests) = try await away {
      var requests: [SubscriptionFeedFetcher.CoreRequest] = []
      let prepared: [Result<(name: String, choices: [String: String]), Error>] = nodes.map { node in
        Result {
          guard let config = node["config"] as? [String: Any], let format = node["format"] as? String,
                let name = node["name"] as? String else { throw SubscriptionError.invalidFeed }
          let content = format == "telegram" ? Data((config["url"] as? String ?? "").utf8) :
            try JSONSerialization.data(withJSONObject: config)
          requests.append(try self.importRequest(content, groupCap: groupCap))
          return (name, node["groupOverrides"] as? [String: String] ?? [:])
        }
      }
      return (prepared, requests)
    }
    var replies: [[String: Any]?] = []
    if !requests.isEmpty { replies = try await coreReplies(requests) }
    return try await away {
      var next = replies.makeIterator()
      return prepared.map { item in
        Result {
          let (name, choices) = try item.get()
          let parsed = try Self.unwrapCapabilityRefusal { try self.summary(self.importedFeed(next.next() ?? nil, groupCap: groupCap)) }.nodes
          guard parsed.count == 1 else { throw SubscriptionError.invalidFeed }
          var result = ParsedNode(name: try self.storedName(name), protocolName: parsed[0].protocolName,
            transport: parsed[0].transport, security: parsed[0].security, outbound: parsed[0].outbound,
            format: parsed[0].format, groups: parsed[0].groups, serverRouting: parsed[0].serverRouting)
          guard choices.allSatisfy({ name, choice in result.groups?.contains(where: { $0.name == name && $0.options.contains(choice) }) == true }) else {
            throw SubscriptionError.invalidFeed
          }
          if !choices.isEmpty { result = try self.applyingGroups(result, selections: choices, groupCap: groupCap) }
          return result
        }
      }
    }
  }

  private func backupNodeV2(_ node: SubscriptionNode, excluded: Bool) throws -> [String: Any] {
    var value: [String: Any] = [
      "id": node.id,
      "name": node.displayName,
      "format": node.format == "telegram" ? "telegram" : "xrayProfile",
    ]
    if excluded {
      // Never read Keychain secrets of restricted/excluded sources into backup export inputs (Plan §3.4).
      value["config"] = [String: Any]()
      value["hideURL"] = true
    } else {
      guard var config = try JSONSerialization.jsonObject(with: readSecret(ref: node.outboundRef)) as? [String: Any] else {
        throw SubscriptionError.invalidFeed
      }
      if node.format != "xrayProfile" && node.format != "telegram" { config = ["outbounds": [config]] }
      value["config"] = config
      if let overrides = node.groupOverrides, !overrides.isEmpty { value["groupOverrides"] = overrides }
      if let pref = node.ipPreference { value["ipPreference"] = pref }
      if node.manualName != nil { value["providerName"] = node.name }
      if node.favorite == true { value["favorite"] = true }
    }
    return value
  }

  /// Normalized validated Backup v2 DTO sanitized by Rust `sanitizeCatalogBackupV2` (Plan §3.4).
  func backupCatalogV2() throws -> (document: [String: Any], excluded: [[String: String]]) {
    guard transaction == nil, !publicationRecoveryRequired else { throw SubscriptionError.invalidState }
    var excludedList: [[String: String]] = []
    var excludedIDs: Set<String> = []
    let sources: [[String: Any]] = try catalog.subscriptions.map { record in
      let reason: String? = record.metadata?.hideURL == true ? "sharing_disabled"
        : record.isLocal != true && record.metadata?.hideURL == nil ? "sharing_refresh_required" : nil
      let isExcluded = reason != nil
      if let reason {
        excludedIDs.insert(record.id)
        excludedList.append(["name": record.manualName ?? record.providerName, "reason": reason])
      }
      var source: [String: Any] = [
        "id": record.id,
        "name": record.manualName ?? record.providerName,
        "nodes": try record.nodes.map { try backupNodeV2($0, excluded: isExcluded) },
      ]
      if let hidden = record.hiddenNodes, !hidden.isEmpty {
        source["hiddenNodes"] = try hidden.map { try backupNodeV2($0, excluded: isExcluded) }
      }
      if isExcluded {
        source["hideURL"] = record.metadata?.hideURL == true
        source["sharingStatus"] = reason!
        source["confirmed"] = false
      } else {
        source["sharingStatus"] = "eligible"
        source["confirmed"] = true
        if let hosts = record.fallbackHosts, !hosts.isEmpty { source["fallbackHosts"] = hosts }
        if let opts = record.fetchOptions, !opts.isEmpty { source["fetchOptions"] = opts }
        if routing.isManual(subscriptionID: record.id) { source["manualRouting"] = true }
        if record.isLocal != true {
          let shared = try sharingText(id: record.id, subscription: true)
          let input = try normalizeClientInput(shared)
          source["url"] = input.text
          if let link = input.shareLink { source["shareLink"] = link }
        }
      }
      return source
    }
    var exportInput = try routing.backupExportCatalogV2(
      excludedSubscriptionIDs: excludedIDs,
      validSubscriptionIDs: Set(catalog.subscriptions.map(\.id))
    )
    exportInput["version"] = 2
    exportInput["subscriptions"] = sources
    if let selected = catalog.selectedNodeID { exportInput["selectedNodeId"] = selected }
    let sanitized = try RoutingDomainDecoder.sanitizeCatalogBackupV2(
      catalog: exportInput,
      policyGroupImportVersion: trustedPolicyGroupImportVersion
    )
    guard let normalized = sanitized["catalog"] as? [String: Any],
          let counts = sanitized["excluded"] as? [String: Any] else {
      throw SubscriptionError.invalidFeed
    }
    let keptSubs = normalized["subscriptions"] as? [[String: Any]] ?? []
    let keptRoutes = normalized["routes"] as? [[String: Any]] ?? []
    if keptSubs.isEmpty, keptRoutes.isEmpty {
      if let first = excludedList.first {
        throw SubscriptionError.incompatibleProfile(first["reason"] == "sharing_disabled"
          ? "This provider has disabled sharing and backups." : "Refresh every subscription before creating a backup.")
      }
      if (counts["excludedRoutes"] as? Int ?? 0) > 0 {
        throw SubscriptionError.incompatibleProfile("This provider has disabled sharing and backups.")
      }
    }
    return (normalized, excludedList)
  }

  /// The document a backup seals, v2 while the catalog holds policy state v1 cannot carry, and what it leaves out.
  func backupDocument() throws -> (document: [String: Any], excluded: [[String: String]]) {
    guard routing.hasV2PolicyState else { return try backupCatalog() }
    return try backupCatalogV2()
  }

  // The existing durable journal covers both catalog files. All restored IDs
  // and secret references are fresh, so trust decisions cannot carry across.
  /// [perAppServerIDs] are the servers per-app targets name; one the backup holds under another ID is
  /// found again by its configuration.
  func beginBackupRestore(_ payload: [String: Any], perAppServerIDs: Set<String> = []) async throws -> [String: Any] {
    guard transaction == nil, !publicationRecoveryRequired, !runtimeReconciliationRequired,
          activeSnapshotSecretRefs().isEmpty else { throw SubscriptionError.invalidState }
    guard let verNum = payload["version"] as? NSNumber,
          CFGetTypeID(verNum) != CFBooleanGetTypeID(),
          verNum.doubleValue == Double(verNum.intValue) else {
      throw SubscriptionError.invalidFeed
    }
    let catalogVersion = verNum.intValue
    guard catalogVersion == 1 || catalogVersion == 2 else {
      throw SubscriptionError.invalidFeed
    }
    if catalogVersion == 2 {
      return try await beginBackupRestoreV2(payload, perAppServerIDs: perAppServerIDs)
    }
    let revision = catalogRevision
    lastRestoreRepairSummary = nil
#if os(iOS)
    let validated = try SubscriptionFeedFetcher.invoke("validateCatalogBackup", ["catalog": payload])
#else
    let validated = try await SubscriptionFeedFetcher.invokeAsync("validateCatalogBackup", ["catalog": payload])
#endif
    guard let backup = validated["catalog"] as? [String: Any],
          let sources = backup["subscriptions"] as? [[String: Any]],
          let routes = backup["routes"] as? [[String: Any]],
          let assignments = backup["assignments"] as? [String: String] else { throw SubscriptionError.invalidFeed }
    // The core reads every server, shown and hidden, before anything changes; the restore then takes the results in
    // the order it reads the servers, so the first refusal is the one a server-by-server restore would meet.
    let parsed = try await parseBackupNodes(sources.flatMap {
      ($0["nodes"] as? [[String: Any]] ?? []) + ($0["hiddenNodes"] as? [[String: Any]] ?? [])
    })
    try Task.checkCancellation()
    guard catalogRevision == revision, transaction == nil, !publicationRecoveryRequired,
          !runtimeReconciliationRequired, activeSnapshotSecretRefs().isEmpty else { throw SubscriptionError.invalidState }
    var nextParsed = parsed.makeIterator()
    cancelRefreshes()
    let previous = catalog
    let targetRevision = coordinatedRevision + 1
    typealias PreparedNode = (oldID: String, raw: [String: Any], parsed: ParsedNode)
    typealias PreparedSource = (oldID: String, name: String, raw: [String: Any], shown: [PreparedNode], hidden: [PreparedNode])
    func unpackNodes(_ rawNodes: [[String: Any]]) throws -> [PreparedNode] {
      try rawNodes.map { raw in
        guard let oldNodeID = raw["id"] as? String, let node = try nextParsed.next()?.get() else { throw SubscriptionError.invalidFeed }
        return (oldNodeID, raw, node)
      }
    }
    let preparedSources: [PreparedSource] = try sources.map { source in
      guard let oldID = source["id"] as? String, let name = source["name"] as? String else { throw SubscriptionError.invalidFeed }
      return (oldID, try storedName(name), source, try unpackNodes(source["nodes"] as? [[String: Any]] ?? []),
              try unpackNodes(source["hiddenNodes"] as? [[String: Any]] ?? []))
    }
    let shownBackupXrayIDs = Set(preparedSources.flatMap(\.shown).filter { $0.parsed.format == "xrayProfile" }.map(\.oldID))
    let unresolved = perAppServerIDs.subtracting(shownBackupXrayIDs)
    var previousIdentities: [String: String] = [:]
    if !unresolved.isEmpty {
      for node in previous.subscriptions.flatMap(\.allNodes) where unresolved.contains(node.id) && previousIdentities[node.id] == nil {
        guard node.format != "telegram", let data = try? readSecret(ref: node.outboundRef),
              let identity = try? outboundIdentity(data), !identity.isEmpty else { continue }
        previousIdentities[node.id] = identity
      }
    }
    let needBackupIdentities = !previousIdentities.isEmpty
    var restorePayload: [String: Any] = [
      "op": "restorePlan",
      "subscriptions": preparedSources.map { s -> [String: Any] in
        ["id": s.oldID, "manualRouting": s.raw["manualRouting"] as? Bool == true,
         "nodes": s.shown.map { item -> [String: Any] in
           let ident: Any = (needBackupIdentities && item.parsed.format == "xrayProfile") ? ((try? outboundIdentity(item.parsed.outbound)) ?? NSNull()) : NSNull()
           return ["id": item.oldID, "format": item.parsed.format == "telegram" ? "telegram" : "xrayProfile", "identity": ident]
         },
         "hiddenNodes": s.hidden.map { ["id": $0.oldID, "format": $0.parsed.format == "telegram" ? "telegram" : "xrayProfile", "identity": NSNull()] }]
      },
      "routes": routes.map { r -> [String: Any] in
        ["id": r["id"] as? String ?? "", "providerSubscriptionId": r["providerSubscriptionId"] as? String ?? NSNull()]
      },
      "assignments": assignments,
      "selectedNodeId": backup["selectedNodeId"] as? String ?? NSNull(),
      "hostIds": [
        "sourceIds": preparedSources.map { _ in UUID().uuidString.lowercased() },
        "nodeIds": preparedSources.flatMap { $0.shown + $0.hidden }.map { _ in UUID().uuidString.lowercased() },
        "routeIds": routes.map { _ in UUID().uuidString.lowercased() },
      ],
      "previousNodes": previous.subscriptions.flatMap(\.allNodes).filter { unresolved.contains($0.id) }.map { node -> [String: Any] in
        ["id": node.id, "format": node.format == "telegram" ? "telegram" : "xrayProfile", "identity": previousIdentities[node.id] ?? NSNull()]
      },
    ]
    if !perAppServerIDs.isEmpty { restorePayload["perAppServerIds"] = perAppServerIDs.sorted() }
    let plan = try RoutingDomainDecoder.catalogBackupRestorePlan(restorePayload)
    guard plan.ok else { throw SubscriptionError.invalidFeed }

    var records: [SubscriptionRecord] = [], refs: [String] = []
    func restoreNodes(_ items: [PreparedNode], subscriptionID id: String) throws -> [SubscriptionNode] {
      try items.map { item in
        guard let nodeID = plan.allNodeIDMap[item.oldID] else { throw SubscriptionError.invalidFeed }
        return try restoredNode(id: nodeID, raw: item.raw, parsed: item.parsed, subscriptionID: id, refs: &refs)
      }
    }
    do {
      for source in preparedSources {
        guard let id = plan.sourceIDMap[source.oldID] else { throw SubscriptionError.invalidFeed }
        let nodes = try restoreNodes(source.shown, subscriptionID: id)
        let hidden = try restoreNodes(source.hidden, subscriptionID: id)
        records.append(try restoredRecord(id: id, name: source.name, raw: source.raw, nodes: nodes, hidden: hidden, refs: &refs))
      }
      let stagedRouting = try routing.stageBackup(routes, routeIDs: plan.routeIDMap, routeProviderMap: plan.routeProviderMap,
        assignments: plan.assignments, manualRoutingSourceIDs: plan.manualRoutingSourceIDs)
      try publishRestore(records, refs: refs, routing: stagedRouting, selectedNodeID: plan.selectedNodeID,
                         previous: previous, targetRevision: targetRevision)
      restoredNodeIDs = plan.restoredTargetNodeIDs
      return snapshot()
    } catch let crash as SimulatedCrashError {
      throw crash
    } catch {
      if transaction != nil { try rollbackPublication() }
      else { refs.forEach(deleteSecret) }
      throw error
    }
  }

  /// One backup server under its new ID, its secret stored and named in `refs`.
  private func restoredNode(id: String, raw: [String: Any], parsed node: ParsedNode, subscriptionID: String,
                            refs: inout [String]) throws -> SubscriptionNode {
    let ref = "subscription.\(subscriptionID).node.\(UUID().uuidString.lowercased())"
    try storeSecret(node.outbound, ref: ref); refs.append(ref)
    let provider = try (raw["providerName"] as? String).map(storedName)
    let facts = storedEndpointFacts(outbound: node.outbound)
    return SubscriptionNode(id: id, name: provider ?? node.name, protocolName: node.protocolName,
      transport: node.transport, security: node.security, outboundRef: ref, format: node.format,
      groups: node.groups, groupOverrides: raw["groupOverrides"] as? [String: String],
      ipPreference: raw["ipPreference"] as? String, favorite: raw["favorite"] as? Bool == true ? true : nil,
      manualName: provider == nil ? nil : node.name, probeKeys: facts.probeKeys.sorted(), probeAddressKeys: facts.addressKeys.sorted(), xdns: facts.xdns ? true : nil,
      serverRouting: node.serverRouting, policyFacts: try requestNodeFacts([(node.format, node.outbound)]).first)
  }

  /// One backup source with its restored servers, its secret stored and named in `refs`.
  private func restoredRecord(id: String, name: String, raw: [String: Any], nodes: [SubscriptionNode],
                              hidden: [SubscriptionNode], refs: inout [String]) throws -> SubscriptionRecord {
    let remote = raw["url"] as? String
    let data = try remote.map { Data((raw["shareLink"] as? String ?? $0).utf8) } ??
      JSONSerialization.data(withJSONObject: ["elarniLocalNodes": raw["nodes"] as? [[String: Any]] ?? []])
    let ref = "subscription.\(id).source"
    try storeSecret(data, ref: ref); refs.append(ref)
    var metadata = ProviderMetadata()
    if remote == nil { metadata.hideURL = false }
    let name = try storedName(name)
    return SubscriptionRecord(id: id, manualName: name, providerName: name,
      sourceRef: ref, status: remote == nil ? "ready" : "approval_required", nodes: nodes,
      metadata: metadata, preferredFormat: "source", isLocal: remote == nil,
      fallbackHosts: raw["fallbackHosts"] as? [String], fetchOptions: raw["fetchOptions"] as? [String: String],
      hiddenNodes: hidden.isEmpty ? nil : hidden)
  }

  /// Journals the restore, then writes the routing and the catalog; the caller rolls back.
  private func publishRestore(_ records: [SubscriptionRecord], refs: [String], routing stagedRouting: Data,
                              selectedNodeID: String?, previous: SubscriptionCatalog, targetRevision: UInt64) throws {
    let marker = RefreshTransaction(schemaVersion: 2, subscriptions: try JSONEncoder().encode(previous),
      routing: try routing.checkpoint(), subscriptionID: "", approvedChain: [], candidateSecretRefs: refs,
      catalogReplacement: true, baseRevision: coordinatedRevision, targetRevision: targetRevision,
      phase: "prepared", touchesApprovalChain: false)
    try seal.write(JSONEncoder().encode(marker), to: transactionURL)
    transaction = marker
    try routing.restore(stagedRouting)
    try onTransactionPhase?("afterRoutingWrite")
    catalog = SubscriptionCatalog(schemaVersion: 1, subscriptions: records,
      selectedNodeID: selectedNodeID, installationID: previous.installationID)
    try saveCatalog(coordinatedTarget: targetRevision)
    try onTransactionPhase?("afterCatalogWrite")
  }

  static func backupContainsPolicyGroups(_ backup: [String: Any]) -> Bool {
    if let groups = backup["policyGroups"] as? [Any], !groups.isEmpty { return true }
    if let routes = backup["routes"] as? [[String: Any]] {
      for route in routes {
        if let policy = route["policy"] as? [String: Any],
           let rules = policy["rules"] as? [[String: Any]],
           rules.contains(where: { ($0["target"] as? [String: Any])?["kind"] as? String == "group" }) {
          return true
        }
      }
    }
    if let subs = backup["subscriptions"] as? [[String: Any]] {
      for sub in subs {
        for key in ["nodes", "hiddenNodes"] {
          for node in sub[key] as? [[String: Any]] ?? [] {
            guard let cfg = node["config"] as? [String: Any],
                  let elarniGroups = cfg["elarniGroups"] as? [[String: Any]] else { continue }
            if elarniGroups.contains(where: { ($0["type"] as? String) != "select" }) { return true }
          }
        }
      }
    }
    return false
  }

  static func backupContainsFixedPolicy(_ backup: [String: Any]) -> Bool {
    guard let routes = backup["routes"] as? [[String: Any]] else { return false }
    return routes.contains(where: { $0["policy"] is [String: Any] })
  }

  private func beginBackupRestoreV2(_ payload: [String: Any], perAppServerIDs: Set<String>) async throws -> [String: Any] {
    if Self.backupContainsPolicyGroups(payload) && !trustedPolicyGroupsEnabled {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "policyGroupsDisabled"))
    }
    if Self.backupContainsFixedPolicy(payload) && !trustedFixedTargetsEnabled {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "fixedTargetsDisabled"))
    }
    let revision = catalogRevision
    let validated = try RoutingDomainDecoder.validateCatalogBackupV2(
      catalog: payload,
      policyGroupImportVersion: trustedPolicyGroupImportVersion,
      remapIds: true
    )
    guard let backup = validated["catalog"] as? [String: Any],
          let sources = backup["subscriptions"] as? [[String: Any]],
          let routes = backup["routes"] as? [[String: Any]],
          let assignments = backup["assignments"] as? [String: String],
          let remap = validated["remap"] as? [String: Any],
          let repair = validated["repair"] as? [String: Any] else {
      throw SubscriptionError.invalidFeed
    }
    let policyGroups: [PolicyGroup] = try (backup["policyGroups"] as? [Any] ?? []).map {
      try RoutingDomainDecoder.decodeJSONObject(PolicyGroup.self, from: $0)
    }
    let parsed = try await parseBackupNodes(sources.flatMap {
      ($0["nodes"] as? [[String: Any]] ?? []) + ($0["hiddenNodes"] as? [[String: Any]] ?? [])
    })
    try Task.checkCancellation()
    guard catalogRevision == revision, transaction == nil, !publicationRecoveryRequired,
          !runtimeReconciliationRequired, activeSnapshotSecretRefs().isEmpty else { throw SubscriptionError.invalidState }
    // Evaluate device-class policy budget for every assigned & enabled restored policy BEFORE writing secrets or stores (Plan §2.2, §3.4).
    var parsedNodeBytes: [PolicyServerRef: Int] = [:]
    var backupServersPayload: [[String: Any]] = []
    let parsedFacts = try requestNodeFacts(parsed.map { let node = try $0.get(); return (node.format, node.outbound) })
    var budgetIter = zip(parsed, parsedFacts).makeIterator()
    for source in sources {
      guard let subID = source["id"] as? String else { throw SubscriptionError.invalidFeed }
      let sourceLabel = (source["name"] as? String) ?? (source["providerName"] as? String) ?? subID
      let shownRaw = source["nodes"] as? [[String: Any]] ?? []
      let hiddenRaw = source["hiddenNodes"] as? [[String: Any]] ?? []
      for (isHidden, list) in [(false, shownRaw), (true, hiddenRaw)] {
        for raw in list {
          guard let nodeID = raw["id"] as? String, let (result, facts) = budgetIter.next() else { throw SubscriptionError.invalidFeed }
          let node = try result.get()
          parsedNodeBytes[PolicyServerRef(subscriptionId: subID, nodeId: nodeID)] = node.outbound.count
          backupServersPayload.append([
            "server": ["subscriptionId": subID, "nodeId": nodeID],
            "label": (raw["name"] as? String) ?? node.name,
            "sourceLabel": sourceLabel,
            "hidden": isHidden,
            "eligibility": facts.eligibility,
            "carriesUdp": node.protocolName.uppercased() != "HTTP",
          ])
        }
      }
    }
    let backupExplainCatalog: [String: Any] = [
      "servers": backupServersPayload,
      "groups": try RoutingDomainDecoder.encodeJSONArray(policyGroups),
    ]
    let assignedRouteIDs = Set(assignments.values)
    for entry in routes {
      guard let routeID = entry["id"] as? String,
            entry["enabled"] as? Bool == true,
            assignedRouteIDs.contains(routeID),
            let rawPolicy = entry["policy"] else { continue }
      let policy = try RoutingDomainDecoder.decodeJSONObject(RoutingPolicyDocument.self, from: rawPolicy)
      guard let rawProfile = entry["profile"] as? [String: Any] else {
        throw SubscriptionError.invalidFeed
      }
      let rawData = try JSONSerialization.data(withJSONObject: rawProfile, options: [.sortedKeys])
      let rawJSON = String(decoding: rawData, as: UTF8.self)
      let decoded = try RoutingDomainDecoder.decode(rawJSON, keepSystemDns: true)
      guard let normalizedProfile = decoded.profile else { throw SubscriptionError.invalidFeed }
      let normalizedData = try JSONSerialization.data(withJSONObject: normalizedProfile, options: [.sortedKeys])
      let normalizedJSON = String(decoding: normalizedData, as: UTF8.self)
      _ = try RoutingDomainDecoder.validateAndResolvePolicy(
        profileJSON: normalizedJSON,
        policy: policy,
        catalog: backupExplainCatalog,
        managedLists: [:]
      )
      try enforcePolicyBudget(
        route: ["profile": normalizedProfile, "policy": rawPolicy], policy: policy, groups: policyGroups,
        configBytes: { parsedNodeBytes[$0] }
      )
    }
    var nextParsed = parsed.makeIterator()
    cancelRefreshes()
    let previous = catalog
    let targetRevision = coordinatedRevision + 1
    var records: [SubscriptionRecord] = [], refs: [String] = []
    var outbounds: [String: Data] = [:]
    func restoreNodesV2(_ rawNodes: [[String: Any]], subscriptionID id: String) throws -> [SubscriptionNode] {
      try rawNodes.map { raw in
        let result = nextParsed.next()
        guard let nodeID = raw["id"] as? String else { throw SubscriptionError.invalidFeed }
        guard let node = try result?.get() else { throw SubscriptionError.invalidFeed }
        outbounds[nodeID] = node.outbound
        return try restoredNode(id: nodeID, raw: raw, parsed: node, subscriptionID: id, refs: &refs)
      }
    }
    do {
      for source in sources {
        guard let id = source["id"] as? String, let name = source["name"] as? String else { throw SubscriptionError.invalidFeed }
        let nodes = try restoreNodesV2(source["nodes"] as? [[String: Any]] ?? [], subscriptionID: id)
        let hidden = try restoreNodesV2(source["hiddenNodes"] as? [[String: Any]] ?? [], subscriptionID: id)
        records.append(try restoredRecord(id: id, name: name, raw: source, nodes: nodes, hidden: hidden, refs: &refs))
      }
      let manual = sources.filter { $0["manualRouting"] as? Bool == true }.compactMap { $0["id"] as? String }
      let restoredRouting = try routing.stageBackupV2(
        routes: routes,
        assignments: assignments,
        policyGroups: policyGroups,
        manual: manual.isEmpty ? nil : manual,
        revision: targetRevision
      )
      let stagedRouting = try self.stagedRouting(from: restoredRouting) {
        try reconcilePolicies(in: SubscriptionCatalog(schemaVersion: 1, subscriptions: records), revision: targetRevision)
      }
      try publishRestore(records, refs: refs, routing: stagedRouting, selectedNodeID: backup["selectedNodeId"] as? String,
                         previous: previous, targetRevision: targetRevision)
      let nodeIDs = remap["nodes"] as? [String: String] ?? [:]
      let shown = Set(records.flatMap(\.nodes).map(\.id))
      restoredNodeIDs = nodeIDs.merging(sameServers(perAppServerIDs.subtracting(nodeIDs.keys), previous: previous,
        outbounds: outbounds)) { backup, _ in backup }.filter { shown.contains($0.value) }
      lastRestoreRepairSummary = repair
      return snapshot()
    } catch let crash as SimulatedCrashError {
      throw crash
    } catch {
      if transaction != nil { try rollbackPublication() }
      else { refs.forEach(deleteSecret) }
      throw error
    }
  }

  private func sameServers(_ ids: Set<String>, previous: SubscriptionCatalog, outbounds: [String: Data]) -> [String: String] {
    let old = previous.subscriptions.flatMap(\.allNodes).filter { ids.contains($0.id) }
    guard !old.isEmpty else { return [:] }
    var restored: [String: String] = [:]
    for node in catalog.subscriptions.flatMap(\.nodes) {
      guard let data = outbounds[node.id], let identity = try? outboundIdentity(data), restored[identity] == nil else { continue }
      restored[identity] = node.id
    }
    var result: [String: String] = [:]
    for node in old {
      guard let data = try? readSecret(ref: node.outboundRef), let identity = try? outboundIdentity(data),
            let id = restored[identity] else { continue }
      result[node.id] = id
    }
    return result
  }

  func finishBackupRestore() throws {
    guard let marker = transaction, marker.catalogReplacement == true else { throw SubscriptionError.invalidState }
    let previous = try JSONDecoder().decode(SubscriptionCatalog.self, from: marker.subscriptions)
    var previousRefs = Set(previous.detachedRetiredSecretRefs ?? [])
    for old in previous.subscriptions {
      challengeVault.invalidate(subscriptionID: old.id)
      previousRefs.formUnion(old.allNodes.map(\.outboundRef))
      previousRefs.formUnion(old.retiredSecretRefs ?? [])
      previousRefs.insert(old.sourceRef)
      previousRefs.insert(approvalRef(subscriptionID: old.id))
      if let final = old.finalURLRef { previousRefs.insert(final) }
    }
    let liveRefs = Self.catalogLiveSecretRefs(catalog)
    let retiredToClean = previousRefs.subtracting(liveRefs)
    if !retiredToClean.isEmpty {
      // Persist all retired refs BEFORE removing the journal and BEFORE deleting any Keychain item,
      // so a crash or persistence failure can never roll back onto already-deleted credentials.
      let prior = catalog
      catalog.detachedRetiredSecretRefs = Array(Set((catalog.detachedRetiredSecretRefs ?? []) + retiredToClean)).sorted()
      do { try saveCatalog(bumpCoordinated: false) } catch { catalog = prior; throw error }
    }
    try FileManager.default.removeItem(at: transactionURL)
    transaction = nil
    capabilityRefusalBackoffUntil.removeAll()
    capabilityRefusalAttempts.removeAll()
    deleteDetachedSecrets(retiredToClean)
  }

  /// Deletes those of `refs`, all saved in `detachedRetiredSecretRefs`, that no active snapshot pins.
  private func deleteDetachedSecrets(_ refs: Set<String>) {
    let activeExternal = activeSnapshotSecretRefs()
    let deleted = refs.filter { !activeExternal.contains($0) && tryDeleteSecret($0) }
    guard !deleted.isEmpty else { return }
    let remaining = (catalog.detachedRetiredSecretRefs ?? []).filter { !deleted.contains($0) }
    catalog.detachedRetiredSecretRefs = remaining.isEmpty ? nil : remaining
    try? saveCatalog(bumpCoordinated: false)
  }

  /// What a refresh's merge needs, read on the main actor. `secrets` lacks those the Keychain no longer has.
  private struct MergeWork {
    let old: SubscriptionRecord, parsed: [ParsedNode], metadata: ProviderMetadata, links: ProviderLinks, notices: [String]
    let merge: MergeInput, secrets: [String: Data], recovery: (enabled: Bool, nodeIDs: [String]), eligible: [String]
    let anchor, selected: String?
    let revision, groupCap: Int, now: Date
  }

  /// A merged feed. Its new `secrets` are not stored yet.
  private struct MergedFeed {
    var nodes: [SubscriptionNode] = [], hidden: [SubscriptionNode] = [], secrets: [(ref: String, data: Data)] = []
    var metadata: ProviderMetadata, links: ProviderLinks, decision: MergeDecision? = nil
    var positionIDs: [String], reserve: [String: [Int]]? = nil
  }

  private func mergeWork(old: SubscriptionRecord, parsed: [ParsedNode], metadata: ProviderMetadata, links: ProviderLinks,
                         notices: [String], merge: MergeInput, reads: SecretReads) async throws -> MergeWork {
    // The window goes on between two servers.
    for node in old.allNodes where reads.secrets[node.outboundRef] == nil {
      reads.secrets[node.outboundRef] = try storedSecret(ref: node.outboundRef)
      await Task.yield()
    }
    let recovery = recovery()
    let elsewhere = Set(catalog.subscriptions.filter { $0.id != old.id }
      .flatMap { $0.nodes.filter { $0.format != "telegram" }.map(\.id) })
    // A server whose secret is missing (a restored catalog's, from another device) cannot take over. The recovery
    // list is short, so asking the Keychain for each costs little.
    let eligible = recovery.nodeIDs.filter { id in
      guard elsewhere.contains(id), let ref = try? outboundRef(nodeID: id),
            let stored = (try? storedSecret(ref: ref)) ?? nil else { return false }
      reads.secrets[ref] = stored
      return true
    }
    let anchor = old.reserve?.primary.first.flatMap { providerGroup(nodeID: $0)?.subscriptionID == old.id ? $0 : nil }
    return MergeWork(old: old, parsed: parsed, metadata: metadata, links: links, notices: notices, merge: merge,
      secrets: reads.secrets, recovery: recovery, eligible: eligible, anchor: anchor, selected: catalog.selectedNodeID,
      revision: Int(durableEditRevision), groupCap: trustedPolicyGroupImportVersion, now: now())
  }

  /// A refresh pairs its servers through `subscriptionMerge` and plans user-field preservation, revision retention, provider
  /// metadata, format links, and selection handover through `catalogMutation` (`refreshPlan`).
  private nonisolated func merged(_ work: MergeWork) throws -> MergedFeed {
    let (old, parsed, merge) = (work.old, work.parsed, work.merge)
    var feed = MergedFeed(metadata: work.metadata, links: work.links, positionIDs: Array(repeating: "", count: work.parsed.count))
    var evidenceByNodeID: [String: MergeNodeEvidenceRecord] = [:]
    var previous: [[String: Any]] = []
    var previousPlanNodes: [[String: Any]] = []
    let hiddenOld = Set((old.hiddenNodes ?? []).map(\.id))
    // Hidden servers are matched too, so that a refresh keeps them out.
    for node in old.allNodes {
      // A missing Keychain item leaves an empty config. Ordinary servers can still pair by name.
      // The stored XDNS flag prevents restoring consent by name alone. An unreadable Keychain fails the refresh.
      var config: [String: Any] = [:]
      let stored = work.secrets[node.outboundRef]
      if let stored {
        guard let decoded = try JSONSerialization.jsonObject(with: stored) as? [String: Any] else { throw SubscriptionError.invalidFeed }
        config = decoded
      }
      let isHidden = hiddenOld.contains(node.id)
      var entry: [String: Any] = ["id": node.id, "format": node.format ?? "", "config": config, "name": node.name,
        "hidden": isHidden, "groupOverrides": node.groupOverrides ?? [:]]
      if stored == nil, node.xdns == true { entry["xdns"] = true }
      if let index = node.feedIndex { entry["feedIndex"] = index }
      if let last = node.lastSuccessAt { entry["lastSuccessAt"] = last.timeIntervalSince1970 }
      previous.append(entry)
      var planPrev: [String: Any] = [
        "id": node.id,
        "format": node.format ?? "",
        "hidden": isHidden,
        "favorite": node.favorite == true,
        "providerName": node.name,
      ]
      if let overrides = node.groupOverrides { planPrev["groupOverrides"] = overrides }
      if let ip = node.ipPreference { planPrev["ipPreference"] = ip }
      if let manual = node.manualName { planPrev["manualName"] = manual }
      if let last = node.lastSuccessAt { planPrev["lastSuccessAt"] = last.timeIntervalSince1970 }
      if let rev = node.lastSuccessRevision { planPrev["lastSuccessRevision"] = rev }
      if let sess = node.lastSuccessSession { planPrev["lastSuccessSession"] = sess }
      previousPlanNodes.append(planPrev)
    }
    var imported: [[String: Any]] = try parsed.map {
      ["format": $0.format, "config": try JSONSerialization.jsonObject(with: $0.outbound), "name": $0.name, "refused": false]
    }
    // Refused servers leave before matching, so their place among the others does not matter (N-7).
    imported += merge.refused.map { ["format": "xrayProfile", "config": $0.config, "name": $0.name, "refused": true] }
    var request: [String: Any] = ["previous": previous, "imported": imported,
      "importSkipped": ["count": merge.skippedCount, "kinds": merge.skippedKinds],
      "automation": ["enabled": work.recovery.enabled, "nodeIDs": work.recovery.nodeIDs, "eligibleElsewhere": work.eligible],
      "explicitImport": merge.explicitImport, "now": work.now.timeIntervalSince1970,
      "policyVersion": 1, "policyGroupImportVersion": work.groupCap]
    // The feed's reserve policy, and the automatic entry of the last one.
    if let reserve = merge.reserve { request["reserve"] = reserve }
    if let anchor = work.anchor { request["previousAnchor"] = anchor }
    let reply = try MergeDecision.merge(request, selected: work.selected)
    // Every server refused is a failed refresh, not an empty subscription (M-13).
    if ["policy_strategy_unsupported", "policy_runtime_unsupported"].contains(reply.response?["code"] as? String) {
      throw Self.capabilityRefusal()
    }
    if reply.status == ELARNI_STATUS_COMPILE_ERROR {
      throw merge.refused.isEmpty ? SubscriptionError.invalidFeed : SubscriptionError.incompatibleProfile(
        "The profile contains an invalid or unsupported routing graph, dependency, or endpoint. The entire import was rejected.")
    }
    guard reply.status == ELARNI_STATUS_OK, let response = reply.response,
          response["policyVersion"] as? Int == 1,
          let merged = response["nodes"] as? [[String: Any]], merged.count == parsed.count else { throw SubscriptionError.invalidFeed }
    var configByPosition: [Int: Data] = [:]
    var mergeMetaByPosition: [Int: (previousID: String?, matchQuality: String?, ambiguous: Bool, unchanged: Bool,
                                    facts: PolicyNodeFacts?)] = [:]
    var mergedPlanNodes: [[String: Any]] = []
    var newNodeIDs: [String] = []
    for node in merged {
      guard let position = node["position"] as? Int, parsed.indices.contains(position) else { throw SubscriptionError.invalidFeed }
      if let config = node["config"] as? [String: Any] {
        configByPosition[position] = try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys])
      }
      let prevID = node["previousId"] as? String
      if prevID == nil { newNodeIDs.append(UUID().uuidString.lowercased()) }
      let unchanged = node["unchanged"] as? Bool == true
      mergeMetaByPosition[position] = (
        prevID,
        node["matchQuality"] as? String,
        node["ambiguous"] as? Bool == true,
        unchanged,
        PolicyNodeFacts(node)
      )
      mergedPlanNodes.append([
        "position": position,
        "previousId": prevID ?? NSNull(),
        "hidden": node["hidden"] as? Bool == true,
        "unchanged": unchanged,
        "format": parsed[position].format,
        "name": parsed[position].name,
      ])
    }
    let skipped = response["skipped"] as? [String: Any] ?? [:]
    feed.reserve = response["reserve"] as? [String: [Int]]
    let mergeSelection = response["selection"] as? [String: Any] ?? ["action": "keep", "candidates": [] as [[String: Any]]]
    let plan = try Self.catalogMutation([
      "op": "refreshPlan",
      "outcome": "feed",
      "expectedRevision": work.revision,
      "currentRevision": work.revision,
      "feed": [
        "importedCount": parsed.count + merge.refused.count,
        "notices": work.notices,
        "previousNodes": previousPlanNodes,
        "mergedNodes": mergedPlanNodes,
        "newNodeIds": newNodeIDs,
        "mergeSelection": mergeSelection,
        "selectionAtMerge": work.selected ?? NSNull(),
        "currentSelected": work.selected ?? NSNull(),
        "recovery": ["enabled": work.recovery.enabled, "nodeIds": work.recovery.nodeIDs, "eligibleElsewhere": work.eligible],
        "skipped": ["count": (skipped["count"] as? Int) ?? 0, "kinds": (skipped["kinds"] as? [String]) ?? []],
        "providerHideURL": merge.providerHideURL,
        "previousHideURL": merge.previousHideURL,
        "previousFormatLinks": merge.previousFormatLinks.filter { ["raw", "json", "clash"].contains($0.key) },
        "feedFormatLinks": merge.feedFormatLinks.filter { ["raw", "json", "clash"].contains($0.key) },
        "migratedUrl": merge.migratedURL ?? NSNull(),
      ] as [String: Any],
    ])
    guard plan["apply"] as? Bool == true, let nodePlans = plan["nodePlans"] as? [[String: Any]] else {
      switch plan["action"] as? String {
      case "rejectAllRefused":
        throw merge.refused.isEmpty ? SubscriptionError.invalidFeed : SubscriptionError.incompatibleProfile(
          "The profile contains an invalid or unsupported routing graph, dependency, or endpoint. The entire import was rejected.")
      case "rejectEmpty": throw SubscriptionError.noSupportedNodes
      default: throw SubscriptionError.invalidFeed
      }
    }
    feed.metadata.hideURL = plan["hideURL"] as? Bool == true
    if let count = plan["skippedServers"] as? Int, count > 0 {
      feed.metadata.skippedServers = count
      feed.metadata.skippedKinds = plan["skippedKinds"] as? String ?? ""
    }
    if let formatLinks = plan["formatLinks"] as? [String: String] {
      for format in ["raw", "json", "clash"] {
        if let link = formatLinks[format] { feed.links.urls[format] = link }
      }
    }
    let previousByID = Dictionary(uniqueKeysWithValues: old.allNodes.map { ($0.id, $0) })
    for nodePlan in nodePlans {
      guard let position = nodePlan["position"] as? Int, parsed.indices.contains(position),
            let nodeID = nodePlan["id"] as? String,
            let feedIndex = nodePlan["feedIndex"] as? Int,
            let providerName = nodePlan["providerName"] as? String else { throw SubscriptionError.invalidFeed }
      feed.positionIDs[position] = nodeID
      var parsedNode = parsed[position]
      // The merge's config: a group choice applied again, or REALITY values kept (M-6).
      if let config = configByPosition[position] { parsedNode.outbound = config }
      let previous = (nodePlan["previousId"] as? String).flatMap { previousByID[$0] }
      let keepRevision = nodePlan["keepRevision"] as? Bool == true
      let ref: String
      if keepRevision, let previous {
        ref = previous.outboundRef
      } else {
        ref = "subscription.\(old.id).node.\(UUID().uuidString.lowercased())"
        feed.secrets.append((ref, parsedNode.outbound))
      }
      let planFavorite = nodePlan["favorite"] as? Bool == true
      let lastSuccessAt: Date? = (nodePlan["lastSuccessAt"] as? Double).map {
        previous?.lastSuccessAt ?? Date(timeIntervalSince1970: $0)
      }
      let decodedObj = parsedNode.format == "telegram" ? nil : (try? JSONSerialization.jsonObject(with: parsedNode.outbound) as? [String: Any])
      let meta = mergeMetaByPosition[position]
      if let quality = meta?.matchQuality {
        evidenceByNodeID[nodeID] = MergeNodeEvidenceRecord(
          previousNodeID: meta?.previousID,
          matchQuality: quality,
          ambiguous: meta?.ambiguous == true,
          unchanged: meta?.unchanged == true
        )
      }
      let facts = storedEndpointFacts(outbound: parsedNode.outbound)
      let node = SubscriptionNode(
        id: nodeID,
        name: providerName,
        protocolName: parsedNode.protocolName,
        transport: parsedNode.transport,
        security: parsedNode.security,
        outboundRef: ref,
        format: parsedNode.format,
        groups: try parsedNode.format == "xrayProfile"
          ? decodedObj.flatMap(profileGroups) : parsedNode.groups,
        groupOverrides: nodePlan["groupOverrides"] as? [String: String],
        ipPreference: nodePlan["ipPreference"] as? String,
        favorite: planFavorite ? true : previous?.favorite,
        manualName: nodePlan["manualName"] as? String,
        lastSuccessAt: lastSuccessAt,
        lastSuccessRevision: nodePlan["lastSuccessRevision"] as? String,
        lastSuccessSession: nodePlan["lastSuccessSession"] as? String,
        probeKeys: facts.probeKeys.sorted(),
        probeAddressKeys: facts.addressKeys.sorted(),
        xdns: facts.xdns ? true : nil,
        feedIndex: feedIndex,
        serverRouting: parsedNode.serverRouting,
        policyFacts: meta?.facts
      )
      if nodePlan["hidden"] as? Bool == true { feed.hidden.append(node) } else { feed.nodes.append(node) }
    }
    let mergeDecision = MergeDecision(selected: work.selected)
    if let actionRaw = plan["selectedAction"] as? String,
       let action = RefreshSelection.Action(rawValue: actionRaw) {
      let candidates = plan["replacementCandidates"] as? [String] ?? []
      mergeDecision.selection = RefreshSelection(action: action, candidates: candidates)
    }
    feed.decision = mergeDecision
    mergeDecision.nodeEvidence = evidenceByNodeID
    return feed
  }

  /// The record a refresh (`merged` set) or a group choice (`merged` nil, every server keeps its place and ID) publishes.
  private func buildReplacement(
    old: SubscriptionRecord,
    parsed: [ParsedNode],
    metadata: ProviderMetadata?,
    links: ProviderLinks,
    title: String?,
    previousTitle: String? = nil,
    finalURL: URL,
    notices: [String] = [],
    merged: MergedFeed?
  ) throws -> (record: SubscriptionRecord, newSecretRefs: [String], merge: MergeDecision?) {
    var oldConfigurations: [String: Data] = [:]
    var decision: MergeDecision?
    var metadata = metadata
    var links = links
    var refs: [String] = []
    var nodes: [SubscriptionNode] = []
    var hidden: [SubscriptionNode] = []
    do {
      if let merged {
        nodes = merged.nodes; hidden = merged.hidden; metadata = merged.metadata; links = merged.links
        decision = merged.decision
      } else {
        guard old.nodes.count == parsed.count else { throw SubscriptionError.invalidState }
        for node in old.nodes { oldConfigurations[node.id] = try runtimeConfiguration(readSecret(ref: node.outboundRef)) }
        let policyFacts = try requestNodeFacts(parsed.map { ($0.format, $0.outbound) })
        for (position, parsedNode) in parsed.enumerated() {
          let previous = old.nodes[position]
          let ref: String
          if (previous.format ?? "xrayOutbound") == parsedNode.format,
             try oldConfigurations[previous.id] == runtimeConfiguration(parsedNode.outbound) {
            ref = previous.outboundRef
          } else {
            ref = "subscription.\(old.id).node.\(UUID().uuidString.lowercased())"
            try storeSecret(parsedNode.outbound, ref: ref)
            refs.append(ref)
          }
          let decodedObj = parsedNode.format == "telegram" ? nil : (try? JSONSerialization.jsonObject(with: parsedNode.outbound) as? [String: Any])
          let facts = storedEndpointFacts(outbound: parsedNode.outbound)
          nodes.append(SubscriptionNode(
            id: previous.id,
            name: parsedNode.name,
            protocolName: parsedNode.protocolName,
            transport: parsedNode.transport,
            security: parsedNode.security,
            outboundRef: ref,
            format: parsedNode.format,
            groups: try parsedNode.format == "xrayProfile"
              ? decodedObj.flatMap(profileGroups) : parsedNode.groups,
            groupOverrides: previous.groupOverrides,
            ipPreference: previous.ipPreference,
            favorite: previous.favorite,
            manualName: previous.manualName,
            lastSuccessAt: previous.lastSuccessAt,
            lastSuccessRevision: previous.lastSuccessRevision,
            lastSuccessSession: previous.lastSuccessSession,
            probeKeys: facts.probeKeys.sorted(),
            probeAddressKeys: facts.addressKeys.sorted(),
            xdns: facts.xdns ? true : nil,
            feedIndex: position,
            serverRouting: parsedNode.serverRouting,
            policyFacts: policyFacts[position]
          ))
        }
      }
      guard !nodes.isEmpty || !hidden.isEmpty || !notices.isEmpty else { throw SubscriptionError.noSupportedNodes }
      let finalRef = "subscription.\(old.id).final.\(UUID().uuidString.lowercased())"
      try storeSecret(JSONEncoder().encode(links), ref: finalRef)
      refs.append(finalRef)
      let providerName = try resolvedProviderName(
        importedName: old.importedName,
        title: title,
        previousTitle: previousTitle,
        finalURL: finalURL,
        sourceRef: old.sourceRef,
        existingID: old.id
      )
      // A group choice keeps the hidden servers as they are.
      let hiddenNodes = merged == nil ? old.hiddenNodes ?? [] : hidden
      // The provider's reserve policy, by server; each refresh replaces it, and a group choice keeps it.
      let reserve = merged == nil ? old.reserve : merged?.reserve.flatMap { answer -> ProviderReserve? in
        func ids(_ key: String) -> [String]? {
          let places = answer[key] ?? [], positionIDs = merged?.positionIDs ?? []
          let found = places.compactMap { positionIDs.indices.contains($0) && !positionIDs[$0].isEmpty ? positionIDs[$0] : nil }
          return found.count == places.count && !found.isEmpty ? found : nil
        }
        guard let primary = ids("primary"), let reserve = ids("reserve") else { return nil }
        return ProviderReserve(primary: primary, reserve: reserve)
      }
      return (
        SubscriptionRecord(
          id: old.id,
          manualName: old.manualName,
          providerName: providerName,
          sourceRef: old.sourceRef,
          finalURLRef: finalRef,
          lastSuccessfulFetch: Date(),
          status: "ready",
          riskCodes: nil,
          nodes: nodes,
          metadata: metadata,
          fallbackHosts: old.fallbackHosts,
          fetchOptions: old.fetchOptions,
          importedName: old.importedName,
          hiddenNodes: hiddenNodes.isEmpty ? nil : hiddenNodes,
          deviceSalt: old.deviceSalt,
          notices: notices.isEmpty ? nil : notices,
          reserve: reserve
        ),
        refs,
        decision
      )
    } catch {
      refs.forEach(deleteSecret)
      throw error
    }
  }

  /// The provider's routing profile to apply, and whether a profile it sent was refused. `supplied` are the
  /// candidates the core read (header first; links addressed to Elarni win; none when the provider turned its
  /// routing off).
  private func selectedRoutingContent(_ supplied: [String]) -> (content: String?, refused: Bool) {
    // The last profile the decoder accepts applies (N-4). A profile it refuses is left out and noted: it must not
    // cost the user the servers it came with.
    let accepted = supplied.filter(RoutingDomainDecoder.isRoutingInput)
    return (accepted.last, accepted.count != supplied.count)
  }

  func normalizeClientInput(_ text: String) throws -> (text: String, name: String?, shareLink: String?, kind: String?) {
    guard text.utf8.count <= Self.maxFeedBytes else { throw SubscriptionError.feedTooLarge }
#if os(iOS)
    // iOS links the core, which reads the input itself.
    let value = try? SubscriptionFeedFetcher.invoke("normalizeClientInput", ["text": text])
#else
    // The Mac app does not link the core; the shared Rust reader gives the core's answers without a launch.
    let value = try? RoutingDomainDecoder.request("normalizeClientInput", payload: ["text": text])
#endif
    guard let value, let content = value["text"] as? String else {
      throw SubscriptionError.invalidFeed
    }
    return (content, value["name"] as? String, value["shareLink"] as? String, value["kind"] as? String)
  }

  typealias ParsedImport = (nodes: [ParsedNode], directives: [String], hideURL: Bool, newSourceURL: String?,
    fallbackURL: String?, skippedCount: Int, skippedKinds: String, notices: [String])

  /// A feed's servers. `sourceURL` names the feed a refresh fetched; the core then returns a public feed's message
  /// lines ("📊 10GB left", "Device limit reached") as `notices` instead of servers. An import without it, such as a
  /// link pasted by hand, has none. Servers the compiler refuses are left out and counted with the importer's own.
  func parseImport(_ data: Data, sourceURL: String? = nil) throws -> ParsedImport {
    try Self.unwrapCapabilityRefusal {
      try summary(importedFeed(importRequest(data, sourceURL: sourceURL).envelopeNow(), groupCap: trustedPolicyGroupImportVersion))
    }
  }

  /// parseImport for an operation that may wait: the Mac app awaits its helper off the main actor.
  private func importProfiles(_ data: Data) async throws -> ParsedImport {
    let feed = try await readImport(data)
    return try summary(feed)
  }

  private nonisolated func summary(_ imported: ImportedFeed) throws -> ParsedImport {
    // With nothing left the import fails, for the reason the members were refused.
    if imported.nodes.isEmpty, let refusal = imported.refusal { throw refusal }
    var kinds: [String] = []
    for kind in imported.importSkippedKinds + imported.refused.map(\.kind) where !kind.isEmpty && !kinds.contains(kind) && kinds.count < 5 {
      kinds.append(kind)
    }
    return (imported.nodes, imported.directives, imported.hideURL, imported.newSourceURL,
      imported.fallbackURL, imported.importSkippedCount + imported.refused.count, kinds.joined(separator: ", "), imported.notices)
  }

  /// `work` off the main actor, for what takes hundreds of milliseconds with a thousand servers. The operation then
  /// checks that what it read still stands.
  private nonisolated func away<T>(_ work: () throws -> T) async throws -> T {
    try Task.checkCancellation()
    return try autoreleasepool { try work() }
  }

  /// Each request's envelope in order, nil where the core gave none, off the main actor: iOS answers in process, the Mac
  /// app awaits one helper launch. The operation then checks that what it read still stands.
  private func coreReplies(_ requests: [SubscriptionFeedFetcher.CoreRequest]) async throws -> [[String: Any]?] {
#if os(iOS)
    let replies = try await away { requests.map { $0.envelopeNow() } }
    try Task.checkCancellation()
    return replies
#else
    var replies: [[String: Any]?]
    do { replies = try await invokeCore(requests) }
    catch is CancellationError { throw CancellationError() }
    // As when each request started its own helper, a core that cannot answer fails every request the same way.
    catch { replies = [] }
    try Task.checkCancellation()
    if replies.count != requests.count { replies = Array(repeating: nil, count: requests.count) }
    return replies
#endif
  }

  private struct CapabilityRefusalError: Error {
    let publicError: SubscriptionError
  }

  private nonisolated static let unsupportedClashGroupsMessage =
    "This Clash profile contains invalid or unsupported options. Use the provider’s Xray JSON format for advanced groups, rules, or DNS."

  private nonisolated static func capabilityRefusal() -> CapabilityRefusalError {
    CapabilityRefusalError(publicError: .incompatibleProfile(Self.unsupportedClashGroupsMessage))
  }

  private nonisolated static func unwrapCapabilityRefusal<T>(_ body: () throws -> T) throws -> T {
    do { return try body() } catch let refusal as CapabilityRefusalError { throw refusal.publicError }
  }

  /// The core request that reads a feed. `headers`, the response's, ask it for what the provider said (`provider`);
  /// a refresh sends them, an import by hand does not. Always attaches host-computed `policyGroupImportVersion` (Plan §3.7 F7).
  private func importRequest(_ data: Data, sourceURL: String? = nil, headers: [String: String]? = nil) throws
    -> SubscriptionFeedFetcher.CoreRequest {
    try importRequest(data, sourceURL: sourceURL, headers: headers, groupCap: trustedPolicyGroupImportVersion)
  }

  private nonisolated func importRequest(_ data: Data, sourceURL: String? = nil, headers: [String: String]? = nil, groupCap: Int) throws
    -> SubscriptionFeedFetcher.CoreRequest {
    guard let text = String(data: data, encoding: .utf8) else {
      throw SubscriptionError.invalidFeed
    }
    var payload: [String: Any] = [
      "text": text,
      "sourceURL": sourceURL ?? "",
      "policyGroupImportVersion": groupCap,
    ]
    if let headers { payload["headers"] = headers }
    return SubscriptionFeedFetcher.CoreRequest(method: "importClientProfiles", payload: payload)
  }

  /// What the core read from a feed.
  private func readImport(
    _ data: Data,
    sourceURL: String? = nil,
    headers: [String: String]? = nil,
    preserveCapabilityRefusal: Bool = false
  ) async throws -> ImportedFeed {
    do {
      let request = try importRequest(data, sourceURL: sourceURL, headers: headers)
      let reply = try await coreReplies([request])[0], groupCap = trustedPolicyGroupImportVersion
      return try await away { try self.importedFeed(reply, groupCap: groupCap) }
    } catch let refusal as CapabilityRefusalError where !preserveCapabilityRefusal {
      throw refusal.publicError
    }
  }

  /// The core's reply to importClientProfiles; nil when it gave none.
  private nonisolated func importedFeed(_ envelope: [String: Any]?, groupCap: Int) throws -> ImportedFeed {
    guard let envelope else { throw SubscriptionError.invalidFeed }
    guard envelope["success"] as? Bool == true else {
      // Core errors may include provider-controlled keys or credentials. Only
      // fixed descriptions cross the UI boundary. The Mac helper names the kind of refusal in `category`;
      // the core iOS links gives its own text.
      let detail = envelope["error"] as? String ?? ""
      let category = envelope["category"] as? String
      if detail == "unencrypted_server" { throw SubscriptionError.unencryptedServer }
      // Automatic groups, or an internal field that would admit them, while the release leaves them out (Plan §3.7 F7).
      if detail == "policy_group_import_disabled" { throw Self.capabilityRefusal() }
      let message: String
      if category == "clash" || detail.contains("Clash") {
        message = Self.unsupportedClashGroupsMessage
      } else if category == "wireguard" || detail.contains("WireGuard") || detail.contains("Amnezia") {
        message = "The WireGuard or AmneziaWG configuration has invalid keys, endpoints, or unsupported interface options."
      } else {
        message = "The client profile is invalid or uses settings unsupported by the bundled core. The entire import was rejected."
      }
      throw SubscriptionError.incompatibleProfile(message)
    }
    guard
          let imported = envelope["data"] as? [String: Any],
          let profiles = imported["profiles"] as? [[String: Any]] else {
      throw SubscriptionError.invalidFeed
    }
    var feed = ImportedFeed(nodes: [], directives: imported["directives"] as? [String] ?? [],
      importSkippedCount: imported["skippedCount"] as? Int ?? 0,
      importSkippedKinds: (imported["skipped"] as? [[String: Any]] ?? []).compactMap { $0["kind"] as? String })
    feed.hideURL = imported["hideURL"] as? Bool == true
    feed.newSourceURL = imported["newSourceURL"] as? String
    feed.fallbackURL = imported["fallbackURL"] as? String
    feed.notices = imported["notices"] as? [String] ?? []
    feed.provider = imported["provider"] as? [String: Any]
    // Where each of the core's profiles goes in the merge's list: the accepted ones, then the refused ones.
    var places: [(refused: Bool, index: Int)?] = []
    for profile in profiles {
      places.append(nil)
      guard let format = profile["format"] as? String else { throw SubscriptionError.invalidFeed }
      if format == "telegram" {
        guard let url = profile["url"] as? String else { throw SubscriptionError.invalidFeed }
        places[places.count - 1] = (false, feed.nodes.count)
        feed.nodes.append(ParsedNode(name: "Telegram proxy", protocolName: "MTProto", transport: "Telegram", security: "MTProto",
          outbound: try JSONSerialization.data(withJSONObject: ["url": url], options: [.sortedKeys]), format: format))
        continue
      }
      guard format == "xrayProfile", let config = profile["config"] as? [String: Any],
            let outbounds = config["outbounds"] as? [[String: Any]], let outbound = outbounds.first,
            let protocolName = outbound["protocol"] as? String else { throw SubscriptionError.invalidFeed }
      // The core cleaned the name, or gave an unnamed server its generated label (N-5).
      let name = (profile["name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
      let compiledReply = try RoutingDomainDecoder.requestStatus("compileProfile", payload: [
        "profile": config, "socksPort": 1080, "policyVersion": 1, "policyGroupImportVersion": groupCap,
      ])
      if compiledReply.status != ELARNI_STATUS_OK || compiledReply.response?["policyVersion"] as? Int != 1 {
        if ["policy_strategy_unsupported", "policy_runtime_unsupported"].contains(compiledReply.response?["code"] as? String) {
          // Reject unsupported automatic groups across the entire import/refresh without partial replacement (Plan §3.7 F7).
          throw Self.capabilityRefusal()
        }
        // Left out before the merge, so it never takes a stored server's ID (N-7); the merge counts it (M-13).
        feed.refusal = .incompatibleProfile("The profile contains an invalid or unsupported routing graph, dependency, or endpoint. The entire import was rejected.")
        places[places.count - 1] = (true, feed.refused.count)
        feed.refused.append((config: config, name: name ?? "", kind: protocolName))
        continue
      }
      let stream = outbound["streamSettings"] as? [String: Any]
      let names = ["vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "shadowsocks": "Shadowsocks",
        "socks": "SOCKS", "http": "HTTP", "hysteria": "Hysteria2", "tuic": "TUIC", "shadowquic": "ShadowQUIC",
        "wireguard": "WireGuard", "amneziawg": "AmneziaWG"]
      let displayProtocol = outbounds.count > 1 ? "Xray profile" : names[protocolName] ?? protocolName
      let wireguard = ["wireguard", "amneziawg"].contains(protocolName)
      let quic = ["tuic", "shadowquic"].contains(protocolName)
      let transport = quic ? "QUIC" : (stream?["network"] as? String).flatMap(usableDisplayText) ?? (wireguard ? "UDP" : protocolName)
      let security = quic ? "TLS" : (stream?["security"] as? String).flatMap(usableDisplayText) ?? (wireguard ? "encrypted" : "none")
      let encoded = try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys])
      guard encoded.count <= Self.maxFeedBytes else { throw SubscriptionError.invalidFeed }
      places[places.count - 1] = (false, feed.nodes.count)
      feed.nodes.append(ParsedNode(
        name: name ?? "\(displayProtocol) · \(transport) · \(security)",
        protocolName: displayProtocol,
        transport: transport,
        security: security,
        outbound: encoded,
        format: format,
        groups: try profileGroups(config),
        serverRouting: Self.hasServerRouting(config)
      ))
    }
    // The provider's reserve policy names the core's profiles; the merge reads its own list.
    if let group = feed.provider?["reserve"] as? [String: Any] {
      // Every name must land; one that does not ends the policy.
      func mapped(_ key: String) -> [Int]? {
        guard let indexes = group[key] as? [Int] else { return nil }
        let found = indexes.compactMap { index -> Int? in
          guard places.indices.contains(index), let place = places[index] else { return nil }
          return place.refused ? feed.nodes.count + place.index : place.index
        }
        return found.count == indexes.count ? found : nil
      }
      if let primary = mapped("primary"), let reserve = mapped("reserve") {
        feed.reserve = ["primary": primary, "reserve": reserve]
      }
    }
    return feed
  }

  private nonisolated static func hasServerRouting(_ config: [String: Any]) -> Bool {
    let routing = config["routing"] as? [String: Any]
    let rules = routing?["rules"] as? [Any] ?? []
    let outbounds = config["outbounds"] as? [[String: Any]] ?? []
    let firstProtocol = (outbounds.first?["protocol"] as? String)?.lowercased()
    return !rules.isEmpty || outbounds.count > 1 || firstProtocol == "freedom" || firstProtocol == "blackhole"
  }

  private nonisolated func profileGroups(_ config: [String: Any]) throws -> [ProfileGroupSelection]? {
    guard let groups = config["elarniGroups"] else { return nil }
    return try JSONDecoder().decode([ProfileGroupSelection].self, from: JSONSerialization.data(withJSONObject: groups))
  }

  private nonisolated func applyingGroups(_ node: ParsedNode, selections: [String: String], groupCap: Int) throws -> ParsedNode {
    guard node.format == "xrayProfile",
          var config = try JSONSerialization.jsonObject(with: node.outbound) as? [String: Any],
          var groups = config["elarniGroups"] as? [[String: Any]] else { return node }
    for index in groups.indices {
      if let name = groups[index]["name"] as? String, let choice = selections[name],
         let options = groups[index]["options"] as? [String], options.contains(choice) { groups[index]["selected"] = choice }
    }
    config["elarniGroups"] = groups
    _ = try RoutingDomainDecoder.requestPolicy("compileProfile", payload: [
      "profile": config, "socksPort": 1080, "policyVersion": 1, "policyGroupImportVersion": groupCap,
    ], unnamed: Self.capabilityRefusal().publicError)
    var updated = node
    updated.outbound = try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys])
    updated.groups = try profileGroups(config)
    updated.serverRouting = Self.hasServerRouting(config)
    return updated
  }

  func setNodeIPPreference(nodeID: String, preference: String?) async throws -> SubscriptionOperationResult {
    if let id = catalog.subscriptions.first(where: { $0.nodes.contains(where: { $0.id == nodeID }) })?.id { dropScheduledRefresh(id) }
    guard preference == nil || ["automatic", "ipv4", "ipv6"].contains(preference!),
          transaction == nil, !publicationRecoveryRequired,
          var record = catalog.subscriptions.first(where: { $0.nodes.contains(where: { $0.id == nodeID }) }),
          refreshTasks[record.id] == nil,
          let position = record.nodes.firstIndex(where: { $0.id == nodeID }),
          record.nodes[position].format != "telegram" else { throw SubscriptionError.invalidState }
    guard record.nodes[position].ipPreference != preference else {
      return SubscriptionOperationResult(snapshot: snapshot(), removedSelection: false, warning: nil)
    }
    record.nodes[position].ipPreference = preference
    record.publishedRevision = UUID().uuidString.lowercased()
    let generation = UUID()
    refreshGenerations[record.id] = generation
    defer { if refreshGenerations[record.id] == generation { refreshGenerations.removeValue(forKey: record.id) } }
    guard let publishRefresh else { throw SubscriptionError.invalidState }
    try await publishRefresh(RefreshCandidate(record: record, generation: generation,
      expectedRevision: editRevision(subscriptionID: record.id), routingContent: nil,
      approvedChain: try readApprovalChain(subscriptionID: record.id)))
    return SubscriptionOperationResult(snapshot: snapshot(), removedSelection: false, warning: nil)
  }

  func selectProfileGroup(nodeID: String, group: String, choice: String) async throws -> SubscriptionOperationResult {
    if let id = catalog.subscriptions.first(where: { $0.nodes.contains(where: { $0.id == nodeID }) })?.id { dropScheduledRefresh(id) }
    guard transaction == nil, !publicationRecoveryRequired,
          let record = catalog.subscriptions.first(where: { $0.nodes.contains(where: { $0.id == nodeID }) }),
          refreshTasks[record.id] == nil,
          let position = record.nodes.firstIndex(where: { $0.id == nodeID }),
          record.nodes[position].groups?.contains(where: { $0.name == group && $0.options.contains(choice) }) == true else {
      throw SubscriptionError.invalidState
    }
    var parsed = try record.nodes.map { node -> ParsedNode in
      let raw = try readSecret(ref: node.outboundRef)
      let routing = node.serverRouting ?? ((try? JSONSerialization.jsonObject(with: raw) as? [String: Any]).map(Self.hasServerRouting) ?? false)
      return ParsedNode(name: node.name, protocolName: node.protocolName, transport: node.transport, security: node.security,
        outbound: raw, format: node.format ?? "xrayOutbound", groups: node.groups, serverRouting: routing)
    }
    parsed[position] = try applyingGroups(parsed[position], selections: [group: choice], groupCap: trustedPolicyGroupImportVersion)
    let links = providerLinks(record)
    let approvedChain = try readApprovalChain(subscriptionID: record.id)
    let generation = UUID()
    refreshGenerations[record.id] = generation
    defer { if refreshGenerations[record.id] == generation { refreshGenerations.removeValue(forKey: record.id) } }
    var replacement = try buildReplacement(old: record, parsed: parsed, metadata: record.metadata, links: links,
      title: record.providerName, finalURL: links.urls["source"].flatMap(URL.init(string:)) ?? URL(string: "elarni://local")!,
      notices: record.notices ?? [], merged: nil)
    replacement.record.refreshSchedule = record.refreshSchedule
    replacement.record.refreshInterval = record.refreshInterval
    replacement.record.lastSuccessfulFetch = record.lastSuccessfulFetch
    replacement.record.isLocal = record.isLocal
    replacement.record.preferredFormat = record.preferredFormat
    replacement.record.publishedRevision = UUID().uuidString.lowercased()
    replacement.record.retiredSecretRefs = (record.retiredSecretRefs ?? []) + record.nodes.map(\.outboundRef) + [record.finalURLRef].compactMap { $0 }
    var overrides = record.nodes[position].groupOverrides ?? [:]
    overrides[group] = choice
    replacement.record.nodes[position].groupOverrides = overrides
    do {
      guard let publishRefresh else { throw SubscriptionError.invalidState }
      try await publishRefresh(RefreshCandidate(record: replacement.record, generation: generation,
        expectedRevision: editRevision(subscriptionID: record.id), routingContent: nil, approvedChain: approvedChain))
    } catch {
      if transaction == nil {
        let retained = Set(catalog.subscriptions.flatMap { $0.allNodes.map(\.outboundRef) + ($0.retiredSecretRefs ?? []) + [$0.finalURLRef].compactMap { $0 } })
        replacement.newSecretRefs.filter { !retained.contains($0) }.forEach(deleteSecret)
      }
      throw error
    }
    return SubscriptionOperationResult(snapshot: snapshot(), removedSelection: false, warning: nil)
  }

  /// A hand edit must still parse as one Xray server; the provider's next refresh replaces it like any
  /// other change. As a refresh that changes a server's config does, the edit gets a new secret, and so
  /// a new configuration revision, and is published like a group choice.
  func replaceNodeConfig(nodeID: String, content: String) async throws -> [String: Any] {
    if let id = catalog.subscriptions.first(where: { $0.nodes.contains(where: { $0.id == nodeID }) })?.id { dropScheduledRefresh(id) }
    guard let found = catalog.subscriptions.first(where: { $0.nodes.contains(where: { $0.id == nodeID }) }),
          let position = found.nodes.firstIndex(where: { $0.id == nodeID }) else { throw SubscriptionError.notFound }
    guard transaction == nil, !publicationRecoveryRequired, refreshTasks[found.id] == nil else {
      throw SubscriptionError.invalidState
    }
    var record = found
    let old = record.nodes[position]
    try checkNodeConfigEligibility(record: record, node: old)
    guard content.utf8.count <= Self.maxFeedBytes else { throw NodeConfigRefusal.unsupportedProfile }
    let parsed: [ParsedNode]
    do { parsed = try parseImport(Data(content.utf8)).nodes }
    catch SubscriptionError.invalidFeed { throw NodeConfigRefusal.unsupportedProfile }
    guard parsed.count == 1, parsed[0].format == "xrayProfile" else { throw NodeConfigRefusal.unsupportedProfile }
    let edit = parsed[0]
    let oldRaw = try readSecret(ref: old.outboundRef)
    guard try runtimeConfiguration(oldRaw) != runtimeConfiguration(edit.outbound) else {
      return snapshot()
    }
    let policyFacts = try requestNodeFacts([(old.format ?? "xrayOutbound", oldRaw), (edit.format, edit.outbound)])
    let oldFacts = old.policyFacts ?? policyFacts[0]
    let ref = "subscription.\(record.id).node.\(UUID().uuidString.lowercased())"
    try storeSecret(edit.outbound, ref: ref)
    let facts = storedEndpointFacts(outbound: edit.outbound)
    record.nodes[position] = SubscriptionNode(
      id: old.id,
      name: old.name,
      protocolName: edit.protocolName,
      transport: edit.transport,
      security: edit.security,
      outboundRef: ref,
      format: edit.format,
      groups: edit.groups,
      groupOverrides: old.groupOverrides,
      ipPreference: old.ipPreference,
      favorite: old.favorite,
      manualName: old.manualName,
      lastSuccessAt: old.lastSuccessAt,
      lastSuccessRevision: old.lastSuccessRevision,
      lastSuccessSession: old.lastSuccessSession,
      probeKeys: facts.probeKeys.sorted(),
      probeAddressKeys: facts.addressKeys.sorted(),
      xdns: facts.xdns ? true : nil,
      feedIndex: old.feedIndex,
      serverRouting: edit.serverRouting,
      policyFacts: policyFacts[1]
    )
    record.retiredSecretRefs = (record.retiredSecretRefs ?? []) + [old.outboundRef]
    record.publishedRevision = UUID().uuidString.lowercased()
    let editMerge = MergeDecision(selected: catalog.selectedNodeID)
    let matchQuality = oldFacts.identityDigest == policyFacts[1].identityDigest ? "exact"
      : oldFacts.stableIdentityDigest == policyFacts[1].stableIdentityDigest ? "stableIdentity" : "uniqueName"
    editMerge.nodeEvidence[old.id] = MergeNodeEvidenceRecord(
      previousNodeID: old.id, matchQuality: matchQuality, ambiguous: false, unchanged: false
    )
    let generation = UUID()
    refreshGenerations[record.id] = generation
    defer { if refreshGenerations[record.id] == generation { refreshGenerations.removeValue(forKey: record.id) } }
    do {
      guard let publishRefresh else { throw SubscriptionError.invalidState }
      try await publishRefresh(RefreshCandidate(record: record, generation: generation,
        expectedRevision: editRevision(subscriptionID: record.id), routingContent: nil,
        approvedChain: try readApprovalChain(subscriptionID: record.id), merge: editMerge))
    } catch {
      if transaction == nil, !catalog.subscriptions.contains(where: {
        $0.allNodes.contains { $0.outboundRef == ref } || ($0.retiredSecretRefs ?? []).contains(ref)
      }) { deleteSecret(ref) }
      throw error
    }
    return snapshot()
  }

  private func outboundIdentity(_ data: Data) throws -> String {
    guard let outbound = try JSONSerialization.jsonObject(with: data) as? [String: Any],
          let identity = try RoutingDomainDecoder.request("catalogIdentity", payload: outbound)["identity"] as? String else {
      throw SubscriptionError.invalidFeed
    }
    return identity
  }

  private func runtimeConfiguration(_ data: Data) throws -> Data {
    guard var config = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw SubscriptionError.invalidFeed
    }
    config.removeValue(forKey: "remarks")
    config.removeValue(forKey: "name")
    // Unlike node identity, group selections, tags and sendThrough affect traffic.
    return try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys])
  }

  private func resolvedProviderName(
    importedName: String?,
    title: String?,
    previousTitle: String? = nil,
    finalURL: URL,
    sourceRef: String,
    existingID: String
  ) throws -> String {
    // The core checked the provider's title (D-7); the fallbacks follow it.
    if let title, !title.isEmpty { return title }
    if let importedName { return importedName }
    if let previousTitle, !previousTitle.isEmpty { return previousTitle }
    if let host = usableDisplayText(finalURL.host ?? "") { return host }
    if let source = try? readSecret(ref: sourceRef),
       let text = String(data: source, encoding: .utf8),
       let host = URL(string: text)?.host.flatMap(usableDisplayText) { return host }
    return fallbackName(excluding: existingID)
  }

  private func fallbackName(excluding id: String? = nil) -> String {
    let used = Set(catalog.subscriptions.filter { $0.id != id }.map(\.providerName))
    var number = 1
    while used.contains("Subscription \(number)") { number += 1 }
    return "Subscription \(number)"
  }

  private var locationCache: [String: [String: Any]] = [:]

  /// Batch-parses distinct uncached server names in domain calls for snapshot consumers.
  private func parsedLocations(for names: [String]) -> [String: [String: Any]] {
    var seen = Set<String>()
    let unique = names.filter { seen.insert($0).inserted }
    var result: [String: [String: Any]] = [:]
    var missing: [String] = []
    for name in unique {
      if let cached = locationCache[name] {
        result[name] = cached
      } else {
        missing.append(name)
      }
    }
    for start in stride(from: 0, to: missing.count, by: 4096) {
      let batch = Array(missing[start..<min(start + 4096, missing.count)])
      guard let reply = try? RoutingDomainDecoder.request("serverLocation", payload: ["names": batch]),
            let entries = reply["locations"] as? [[String: Any]],
            entries.count == batch.count else { break }
      if locationCache.count + batch.count > 4096 { locationCache.removeAll() }
      for (name, entry) in zip(batch, entries) {
        let parsed: [String: Any] = [
          "code": entry["code"] ?? NSNull(),
          "russianEntry": entry["russianEntry"] as? Bool ?? false,
          "displayName": entry["displayName"] ?? NSNull(),
        ]
        result[name] = parsed
        locationCache[name] = parsed
      }
    }
    return result
  }

  private func subscriptionMap(_ record: SubscriptionRecord, context: String, locations: [String: [String: Any]]) -> [String: Any] {
    let scope = try? revisionScope(subscriptionID: record.id, context: context)
    // Unscheduled or never-fetched records have no fixed deadline yet; leave nextRefreshAt null
    // in snapshots rather than emitting a live moving `now`, and anchor scheduled queries at the
    // reference epoch so repeated snapshots never drift with the wall clock.
    let hasSchedule = record.refreshSchedule != nil ||
      (record.lastSuccessfulFetch != nil &&
       !["approval_required", "refresh_failed", "device_required", "device_limit"].contains(record.status))
    let anchor = Date(timeIntervalSinceReferenceDate: 0)
    let next = (record.isLocal == true || !hasSchedule) ? nil :
      ((try? scheduleReply("next", record, at: anchor))?["at"] as? Double)
        .map { Date(timeInterval: $0, since: anchor).timeIntervalSince1970 }
    return [
      "id": record.id,
      "name": record.manualName ?? record.providerName,
      "status": record.status,
      "riskCodes": record.riskCodes ?? [],
      "lastSuccessfulFetch": record.lastSuccessfulFetch?.timeIntervalSince1970 ?? NSNull(),
      "nextRefreshAt": next ?? NSNull(),
      "refreshError": record.refreshSchedule?.errorCategory ?? NSNull(),
      "publishedRevision": record.publishedRevision ?? NSNull(),
      "metadata": record.metadata?.channelMap ?? NSNull(),
      "actions": providerLinks(record).actions,
      "format": record.preferredFormat ?? "source",
      "isLocal": record.isLocal ?? false,
      "fallbackHosts": record.fallbackHosts ?? [],
      "fetchOptions": record.fetchOptions ?? [:],
      "hiddenNodes": (record.hiddenNodes ?? []).map { ["id": $0.id, "name": $0.displayName] },
      "notices": record.notices ?? [],
      "moved": record.moved?.channelMap ?? NSNull(),
      "perApp": record.perApp?.channelMap ?? NSNull(),
      "nodes": record.nodes.map { node in
        let revision = scope.flatMap { try? nodeRevision(node, scope: $0) }
        let eligibility = lostSecrets.contains(node.outboundRef) ? "ineligible" : knownFacts(node)?.eligibility
        var map: [String: Any] = [
          "id": node.id,
          "name": node.displayName,
          "protocol": node.protocolName,
          "transport": node.transport,
          "security": node.security,
          "format": node.format ?? "xrayOutbound",
          "serverRouting": node.serverRouting ?? (node.protocolName == "Xray profile"),
          "ipPreference": node.ipPreference as Any? ?? NSNull(),
          "eligibility": eligibility as Any? ?? NSNull(),
          "groups": (node.groups ?? []).map { group in
            var item: [String: Any] = ["name": group.name, "options": group.options]
            if let selected = group.selected { item["selected"] = selected }
            if let type = group.type { item["type"] = type }
            if let interval = group.intervalSeconds { item["intervalSeconds"] = interval }
            if let tolerance = group.toleranceMs { item["toleranceMs"] = tolerance }
            return item
          },
          "selected": node.id == catalog.selectedNodeID,
          "favorite": node.favorite ?? false,
          "configurationRevision": revision ?? "unavailable",
          "lastSuccessAt": node.lastSuccessAt?.timeIntervalSince1970 ?? NSNull(),
          "lastSuccessCurrent": node.lastSuccessRevision != nil && node.lastSuccessRevision == revision,
          // Computed where the server's profile was at hand; older records name only their SNI.
          "probeKeys": node.pacingKeys,
          "location": locations[node.displayName] ?? NSNull(),
        ]
        // Only an XDNS server carries the key, so every other server's map is as before.
        if node.xdns == true { map["dnsTunnel"] = true }
        if let keys = node.probeAddressKeys { map["probeAddressKeys"] = keys }
        return map
      },
    ]
  }

  private func validatedURL(_ text: String) throws -> URL {
    // Normalize saved sources too, including labelled links stored by older builds.
    let text = try normalizeClientInput(text).text
    guard text.utf8.count <= 16 * 1024,
          !text.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
          let components = URLComponents(string: text),
          let scheme = components.scheme?.lowercased(),
          scheme == "http" || scheme == "https",
          let host = components.host,
          !host.isEmpty,
          // The feed download refuses a port outside 1-65535; a link it never fetches is not kept to retry.
          components.port.map({ (1...65535).contains($0) }) ?? true,
          let url = components.url else { throw SubscriptionError.invalidURL }
    return url
  }

  private func providerLinks(_ record: SubscriptionRecord) -> ProviderLinks {
    guard let ref = record.finalURLRef else { return ProviderLinks() }
    if let kept = linksRead[ref] { return kept }
    guard let data = try? readSecret(ref: ref),
          let links = try? JSONDecoder().decode(ProviderLinks.self, from: data) else {
      shownChanges &+= 1
      return ProviderLinks()
    }
    if linksRead.count >= 1024 { linksRead.removeAll() }
    linksRead[ref] = links
    return links
  }
  // A reference names one stored value for as long as it exists, so each snapshot need not ask the keychain again.
  private var linksRead: [String: ProviderLinks] = [:]

  func providerURL(subscriptionID: String, action: String) throws -> URL {
    guard let record = catalog.subscriptions.first(where: { $0.id == subscriptionID }),
          ["support", "account", "banner"].contains(action),
          let text = providerLinks(record).urls[action], let url = ProviderLinks.safeURL(text) else {
      throw SubscriptionError.invalidURL
    }
    return url
  }

  private func displayText(_ text: String) throws -> String {
    guard let value = usableDisplayText(text) else { throw SubscriptionError.invalidDisplayName }
    return value
  }

  private nonisolated func usableDisplayText(_ text: String) -> String? {
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, trimmed.count <= 256,
          !trimmed.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
      return nil
    }
    return trimmed
  }

  /// A name the core produced or a backup holds, read back: trimmed, 1...256 Characters (accepting what older
  /// builds stored in backups, such as flag emoji sequences, as well as the core's 1...256 code-point names) and
  /// no control character (Cc). A format character (Cf), such as the joiner inside an emoji, stays.
  private nonisolated func storedName(_ text: String) throws -> String {
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, trimmed.count <= 256,
          !trimmed.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
      throw SubscriptionError.invalidDisplayName
    }
    return trimmed
  }

  // MARK: - Coordinated Policy v2, Impact, Reconciliation, Budget & Portable Export

  /// Asks Rust `policyNodeFacts` about configs, in order.
  private func requestNodeFacts(_ nodes: [(format: String, config: Data)]) throws -> [PolicyNodeFacts] {
    guard !nodes.isEmpty else { return [] }
    let reply = try RoutingDomainDecoder.requestPolicy("policyNodeFacts", payload: [
      "policyVersion": 1,
      "nodes": try nodes.map { ["format": $0.format, "config": try JSONSerialization.jsonObject(with: $0.config)] },
    ])
    let facts = (reply["nodes"] as? [[String: Any]] ?? []).compactMap(PolicyNodeFacts.init)
    guard facts.count == nodes.count else { throw SubscriptionError.invalidFeed }
    return facts
  }

  private func knownFacts(_ node: SubscriptionNode) -> PolicyNodeFacts? {
    node.policyFacts ?? olderNodeFacts[node.outboundRef]
  }

  /// What Rust says of saved servers; nil: the server's secret is gone, as after the device's backup was restored on
  /// another one. A Keychain that cannot be read throws.
  private func policyFacts(of nodes: [SubscriptionNode]) throws -> [PolicyNodeFacts?] {
    let asked = try nodes.filter { knownFacts($0) == nil }.compactMap { node in
      try storedSecret(ref: node.outboundRef).map { (ref: node.outboundRef, format: node.format ?? "xrayOutbound", config: $0) }
    }
    for (node, facts) in zip(asked, try requestNodeFacts(asked.map { ($0.format, $0.config) })) {
      olderNodeFacts[node.ref] = facts
    }
    return try nodes.map { node in
      guard try hasSecret(ref: node.outboundRef) else { lostSecrets.insert(node.outboundRef); return nil }
      return knownFacts(node)
    }
  }

  private func policyNodes(in catalog: SubscriptionCatalog) -> [(record: SubscriptionRecord, node: SubscriptionNode, hidden: Bool)] {
    catalog.subscriptions.flatMap { record in
      record.nodes.map { (record, $0, false) } + (record.hiddenNodes ?? []).map { (record, $0, true) }
    }
  }

  /// Whether a rule may name each server: its eligibility, or "hidden" or "telegram".
  func policyEligibility() -> [PolicyServerRef: String] {
    let nodes = policyNodes(in: catalog)
    let facts = try? policyFacts(of: nodes.map(\.node))
    return Dictionary(uniqueKeysWithValues: nodes.enumerated().map { index, item in
      (PolicyServerRef(subscriptionId: item.record.id, nodeId: item.node.id), item.hidden ? "hidden"
        : item.node.format == "telegram" ? "telegram" : facts?[index]?.eligibility ?? "ineligible")
    })
  }

  /// `ExplainServerMeta` of every server: no config, address or URL.
  func explainServers() throws -> [[String: Any]] {
    let nodes = policyNodes(in: catalog)
    return zip(nodes, try policyFacts(of: nodes.map(\.node))).map { item, facts in
      let (record, node, hidden) = item
      return [
        "server": ["subscriptionId": record.id, "nodeId": node.id],
        "label": node.displayName,
        "sourceLabel": record.manualName ?? record.providerName,
        "hidden": hidden,
        "eligibility": facts?.eligibility ?? "ineligible",
        "carriesUdp": node.protocolName.uppercased() != "HTTP",
      ]
    }
  }

  func explainCatalogPayload(groups: [PolicyGroup]) throws -> [String: Any] {
    ["servers": try explainServers(), "groups": try RoutingDomainDecoder.encodeJSONArray(groups)]
  }

  private func reconcileCatalogNodesPayload(
    for targetCatalog: SubscriptionCatalog,
    mergeEvidence: [String: MergeNodeEvidenceRecord]
  ) throws -> [[String: Any]] {
    var rows: [[String: Any]] = []
    let nodes = policyNodes(in: targetCatalog)
    for ((record, node, hidden), facts) in zip(nodes, try policyFacts(of: nodes.map(\.node))) {
      guard let facts else { continue }
      var row: [String: Any] = [
        "server": ["subscriptionId": record.id, "nodeId": node.id],
        "hidden": hidden,
        "eligibility": facts.eligibility,
        "identityDigest": facts.identityDigest,
        "stableIdentityDigest": facts.stableIdentityDigest,
        "label": node.displayName,
      ]
      if let ev = mergeEvidence[node.id] {
        var evObj: [String: Any] = [
          "matchQuality": ev.matchQuality,
          "ambiguous": ev.ambiguous,
          "unchanged": ev.unchanged,
        ]
        if let prev = ev.previousNodeID { evObj["previousNodeId"] = prev }
        row["mergeEvidence"] = evObj
      }
      rows.append(row)
    }
    return rows
  }

  /// The routing after `change`, as the checkpoint that would store it.
  private func stagedRouting(from checkpoint: Data? = nil, _ change: () throws -> Void) throws -> Data {
    let before = try routing.beginStaging()
    defer { try? routing.endStaging(before) }
    if let checkpoint { try routing.restore(checkpoint) }
    try change()
    return try routing.checkpoint()
  }

  /// Settles, in a staging of `routing`, what the rules and groups of the policies are bound to among the servers of
  /// `nextCatalog`, after `edit`, one change of them (`PolicyEdit` in native/elarni-domain/src/policy_edit.rs).
  @discardableResult
  private func reconcilePolicies(
    _ edit: [String: Any]? = nil,
    in nextCatalog: SubscriptionCatalog? = nil,
    mergeEvidence: [String: MergeNodeEvidenceRecord] = [:],
    confirmations: [PolicyIdentityConfirmation] = [],
    revision: UInt64
  ) throws -> [String: Any] {
    guard edit != nil || routing.hasV2PolicyState else {
      routing.setCoordinatedRevision(revision)
      return [:]
    }
    var payload: [String: Any] = [
      "policyVersion": 1,
      // A confirmation answers what was asked at the present revision.
      "revision": confirmations.isEmpty ? revision : coordinatedRevision,
      "catalogNodes": try reconcileCatalogNodesPayload(for: nextCatalog ?? catalog, mergeEvidence: mergeEvidence),
      "profiles": try routing.policyProfileEntriesForReconcile(),
      "policyGroups": try RoutingDomainDecoder.encodeJSONArray(routing.policyGroupsSnapshot()),
      "bindings": try RoutingDomainDecoder.encodeJSONArray(routing.policyBindingsSnapshot()),
    ]
    if !confirmations.isEmpty {
      payload["confirmations"] = try RoutingDomainDecoder.encodeJSONArray(confirmations)
    }
    if let edit { payload["edit"] = edit }
    let reply = try RoutingDomainDecoder.requestPolicy("reconcileRoutingPolicy", payload: payload)
    func list<T: Decodable>(_ key: String) throws -> [T] {
      try (reply[key] as? [Any] ?? []).map { try RoutingDomainDecoder.decodeJSONObject(T.self, from: $0) }
    }
    var policies: [String: RoutingPolicyDocument?] = [:]
    for entry in reply["profiles"] as? [[String: Any]] ?? [] {
      guard let id = entry["id"] as? String, let policy = entry["policy"] else { continue }
      policies[id] = try RoutingDomainDecoder.decodeJSONObject(RoutingPolicyDocument.self, from: policy)
    }
    try routing.applyPolicyState(groups: list("policyGroups"), profilePolicies: policies, bindings: list("bindings"),
                                 revision: revision, edited: edit != nil)
    if let id = edit?["profileId"] as? String, let profile = reply["profile"] as? [String: Any] {
      try routing.storePolicyProfile(profile, id: id)
    }
    return reply
  }

  /// Saves the policy of a profile in a staging of `routing`; nil takes it away.
  private func savePolicy(_ policy: RoutingPolicyDocument?, profileID: String, revision: UInt64) throws {
    guard let policy else {
      try routing.applyPolicyState(groups: routing.policyGroupsSnapshot(), profilePolicies: [profileID: nil],
                                   bindings: routing.policyBindingsSnapshot(), revision: revision, edited: true)
      try reconcilePolicies(revision: revision)
      return
    }
    try reconcilePolicies([
      "kind": "savePolicy",
      "profileId": profileID,
      "profile": try JSONSerialization.jsonObject(with: Data(routing.profileWorkingJSON(id: profileID).utf8)),
      "policy": try RoutingDomainDecoder.encodeJSONObject(policy),
    ], revision: revision)
  }

  /// Takes the servers, or those of a subscription, that are about to be removed out of the policies in a staging of
  /// `routing`. Without a `resolution` for an approved impact the rules that name them wait for a repair.
  private func removeFromPolicies(servers: [PolicyServerRef] = [], subscriptionID: String? = nil, resolution: [String: Any]?,
                                  approvedImpact: Bool, revision: UInt64) throws {
    var edit: [String: Any] = [
      "kind": "removeServers",
      "servers": try RoutingDomainDecoder.encodeJSONArray(servers),
      "subscriptionIds": [subscriptionID].compactMap { $0 },
    ]
    edit["resolution"] = resolution ?? (approvedImpact ? ["action": "repair"] : nil)
    let touched = routing.profileIDs(servers: { servers.contains($0) || $0.subscriptionId == subscriptionID })
    // With the servers still in the catalog: a missing one would be looked for among those that are the same as it.
    try reconcilePolicies(edit, revision: revision)
    if resolution?["target"] != nil { try enforcePolicyBudgets(profileIDs: touched) }
  }

  /// `subscriptionID`: as for `saveCatalog`.
  private func commitCoordinatedStores(
    nextCatalog: SubscriptionCatalog,
    nextRouting: Data,
    targetRevision: UInt64,
    subscriptionID: String? = nil
  ) throws {
    guard transaction == nil, !publicationRecoveryRequired, !runtimeReconciliationRequired else {
      throw SubscriptionError.invalidState
    }
    let priorSub = try JSONEncoder().encode(catalog)
    let priorRouting = try routing.checkpoint()
    var marker = RefreshTransaction(
      schemaVersion: 2,
      subscriptions: priorSub,
      routing: priorRouting,
      subscriptionID: "",
      approvedChain: [],
      candidateSecretRefs: [],
      catalogReplacement: true,
      selection: false,
      baseRevision: coordinatedRevision,
      targetRevision: targetRevision,
      phase: "prepared",
      touchesApprovalChain: false
    )
    try seal.write(JSONEncoder().encode(marker), to: transactionURL)
    transaction = marker
    do {
      try routing.restore(nextRouting)
      try onTransactionPhase?("afterRoutingWrite")
      catalog = nextCatalog
      try saveCatalog(subscriptionID: subscriptionID, coordinatedTarget: targetRevision)
      try onTransactionPhase?("afterCatalogWrite")
      marker.phase = "acknowledged"
      marker.committedSubscriptionsDigest = seal.digest(of: catalogURL)
      marker.committedRoutingDigest = routing.catalogFileDigest()
      try seal.write(JSONEncoder().encode(marker), to: transactionURL)
      transaction = marker
      try onTransactionPhase?("afterAcknowledge")
      try FileManager.default.removeItem(at: transactionURL)
      transaction = nil
    } catch let crash as SimulatedCrashError {
      throw crash
    } catch {
      try rollbackPublication()
      throw error
    }
  }

  private func enforceImpactApproval(
    mutations: [PolicyCatalogMutation],
    expectedRevision: UInt64?,
    approvedImpact: Bool
  ) throws {
    if let expectedRevision, expectedRevision != coordinatedRevision {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    let report = try policyImpact(mutations: mutations)
    let impacted = ["affectedGroups", "affectedProfiles"].contains { !(report[$0] as? [Any] ?? []).isEmpty }
    // A caller that read this revision approves what leaves nothing to resolve: a group with fewer members.
    if impacted && (expectedRevision == nil || !approvedImpact && report["requiresResolution"] as? Bool != false) {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict", reason: "impactApprovalRequired"))
    }
  }

  /// What the catalog loses when all `mutations` are applied, via Rust `routingPolicyImpact`.
  func policyImpact(mutations: [PolicyCatalogMutation], perAppTargets: [String: String] = [:]) throws -> [String: Any] {
    try policyImpact(rawMutations: mutations.map(\.jsonObject), perAppTargets: perAppTargets)
  }

  func policyImpact(rawMutations: [[String: Any]], perAppTargets: [String: String]) throws -> [String: Any] {
    var perApp: [[String: Any]] = []
    for app in perAppTargets.keys.sorted() {
      guard let target = perAppTargets[app], target.hasPrefix("node:") else { continue }
      let nodeID = String(target.dropFirst(5))
      guard let subID = try? subscriptionID(nodeID: nodeID) else { continue }
      perApp.append(["appId": app, "server": ["subscriptionId": subID, "nodeId": nodeID]])
    }
    let snapshot: [String: Any] = [
      "revision": coordinatedRevision,
      "policyGroups": try RoutingDomainDecoder.encodeJSONArray(routing.policyGroupsSnapshot()),
      "profiles": try routing.impactProfilesSnapshot(),
      "perAppTargets": perApp,
      "sourceAssignments": routing.sourceAssignmentsForImpact(),
    ]
    return try RoutingDomainDecoder.policyImpact(catalog: snapshot, mutations: rawMutations)
  }

  /// Refuses a policy that is over this device's limits (native/elarni-domain/src/policy_budget.rs).
  func enforcePolicyBudget(
    route: [String: Any],
    policy: RoutingPolicyDocument,
    groups: [PolicyGroup],
    configBytes: (PolicyServerRef) throws -> Int?
  ) throws {
    var payload: [String: Any] = [
      "policyVersion": 1,
      "deviceClass": budgetDeviceClass,
      "routes": [route],
      "groups": try RoutingDomainDecoder.encodeJSONArray(groups),
    ]
    // Only iOS limits the size of the servers' configurations.
    if budgetDeviceClass == "ios" {
      let reached = policy.referencedGroupIDs
      let members = groups.filter { reached.contains($0.id) }.flatMap { $0.members.map(\.server) }
      payload["serverBytes"] = try Set(policy.referencedServers + members).compactMap { ref -> [String: Any]? in
        guard let bytes = try configBytes(ref) else { return nil }
        return ["server": try RoutingDomainDecoder.encodeJSONObject(ref), "bytes": bytes]
      }
    }
    guard let exceeded = try RoutingDomainDecoder.requestPolicy("routingPolicyBudget", payload: payload)["exceeded"] as? [[String: Any]] else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported"))
    }
    if let first = exceeded.first {
      throw RoutingStoreError.policy(PolicyDomainError(
        code: "policy_budget_exceeded",
        reason: "policyBudgetExceeded",
        dimension: first["dimension"] as? String,
        actual: (first["actual"] as? NSNumber)?.uint64Value,
        allowed: (first["allowed"] as? NSNumber)?.uint64Value
      ))
    }
  }

  /// `enforcePolicyBudget` for profiles as they are stored or staged.
  private func enforcePolicyBudgets(profileIDs: [String]) throws {
    let groups = routing.policyGroupsSnapshot()
    for id in profileIDs {
      guard let policy = routing.profilePolicy(id: id) else { continue }
      try enforcePolicyBudget(route: try routing.planRoute(profileID: id), policy: policy, groups: groups) { ref in
        try catalog.subscriptions.first { $0.id == ref.subscriptionId }?
          .nodes.first { $0.id == ref.nodeId }
          .map { try readSecret(ref: $0.outboundRef).count }
      }
    }
  }

  /// What Rust says of a profile's policy, or of `draft` in its place: one that cannot be saved throws.
  func policyReport(profileID: String, draft: RoutingPolicyDocument?) throws -> [String: Any] {
    var report: [String: Any] = [:]
    _ = try stagedRouting {
      if let draft { try savePolicy(draft, profileID: profileID, revision: coordinatedRevision) }
      guard let policy = routing.profilePolicy(id: profileID) else { throw RoutingStoreError.notFound }
      report = try RoutingDomainDecoder.validateAndResolvePolicy(
        profileJSON: try routing.profileWorkingJSON(id: profileID),
        policy: policy,
        catalog: try explainCatalogPayload(groups: routing.policyGroupsSnapshot()),
        managedLists: try routing.managedListStates(profileID: profileID)
      )
    }
    return report
  }

  /// A policy edit needs an idle store, the revision its editor read and a release stage that has what it uses.
  private func checkPolicyEdit(expectedRevision: UInt64?, policy: RoutingPolicyDocument? = nil, group: Bool = false) throws {
    guard transaction == nil, !publicationRecoveryRequired, !runtimeReconciliationRequired else {
      throw SubscriptionError.invalidState
    }
    if let expectedRevision, expectedRevision != coordinatedRevision {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    if group || policy?.referencedGroupIDs.isEmpty == false, !trustedPolicyGroupsEnabled {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "policyGroupsDisabled"))
    }
    if policy != nil, !trustedFixedTargetsEnabled {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "fixedTargetsDisabled"))
    }
  }

  /// Stages a single atomic routing + policy save (create, legacy update, policy-only update, combined update,
  /// or raw JSON update) without mutating live storage until committed. It is staged again when another edit was saved
  /// while its servers compiled.
  func stageProfileSave(
    profileID: String?,
    content: String,
    policy: RoutingPolicyDocument?,
    applyPolicyUpdate: Bool,
    jsonChanged: Bool,
    expectedRevision: UInt64,
    discardRemovedPolicyRules: Bool = false
  ) async throws -> (profileID: String, stagedRouting: Data, changed: Bool) {
    while true {
      try checkPolicyEdit(expectedRevision: expectedRevision, policy: applyPolicyUpdate ? policy : nil)
      let existingPolicy = profileID.flatMap { routing.profilePolicy(id: $0) }
      let policyChanged = applyPolicyUpdate && (profileID == nil ? policy != nil : policy != existingPolicy)
      let current = try routing.checkpoint()
      if let profileID, !jsonChanged && !policyChanged { return (profileID, current, false) }

      var savedID = profileID ?? ""
      var unchecked: UncheckedServers?
      let staged = try stagedRouting {
        if profileID == nil {
          savedID = try routing.create(content)
        } else if jsonChanged {
          _ = try routing.update(id: savedID, content: content, discardRemovedPolicyRules: discardRemovedPolicyRules,
                                 keepsPolicy: policyChanged)
        }
        let saved = policyChanged ? policy : routing.profilePolicy(id: savedID)
        if policyChanged || saved != nil { try savePolicy(saved, profileID: savedID, revision: coordinatedRevision + 1) }
        try enforcePolicyBudgets(profileIDs: [savedID])
        unchecked = try uncheckedServers()
      }
      if let unchecked { try await validate(unchecked) }
      if try routing.checkpoint() == current { return (savedID, staged, true) }
    }
  }

  /// The routing the app gets, always with the revision its next save names: the first rule with a server of its own is
  /// saved while the catalog still has schema 1, whose stored form has none.
  func routingSnapshot() -> [String: Any] {
    var snapshot = routing.snapshot()
    snapshot["revision"] = coordinatedRevision
    return snapshot
  }

  private func commitRouting(_ staged: Data) throws {
    try commitCoordinatedStores(nextCatalog: catalog, nextRouting: staged, targetRevision: coordinatedRevision + 1)
  }

  func savePolicyGroup(
    _ group: PolicyGroup,
    expectedRevision: UInt64
  ) throws -> [String: Any] {
    try checkPolicyEdit(expectedRevision: expectedRevision, group: true)
    let edit: [String: Any] = ["kind": "saveGroup", "group": try RoutingDomainDecoder.encodeJSONObject(group)]
    try commitRouting(try stagedRouting {
      try reconcilePolicies(edit, revision: coordinatedRevision + 1)
      try enforcePolicyBudgets(profileIDs: routing.profileIDs(namingGroups: [group.id]))
    })
    return routing.snapshot()
  }

  /// The routing without a group, whose rules get what `resolution` says.
  func stagePolicyGroupDeletion(id: String, expectedRevision: UInt64, resolution: [String: Any]?) throws -> Data {
    try checkPolicyEdit(expectedRevision: expectedRevision, group: true)
    var edit: [String: Any] = ["kind": "deleteGroup", "groupId": id]
    edit["resolution"] = resolution
    let touched = routing.profileIDs(namingGroups: [id])
    return try stagedRouting {
      try reconcilePolicies(edit, revision: coordinatedRevision + 1)
      // A managed list names Direct and Proxy in the profile too, where a group was Block.
      if ["direct", "proxy"].contains((resolution?["target"] as? [String: Any])?["kind"] as? String) {
        for id in touched {
          try savePolicy(routing.profilePolicy(id: id), profileID: id, revision: coordinatedRevision + 1)
        }
      }
      if resolution?["target"] != nil { try enforcePolicyBudgets(profileIDs: touched) }
    }
  }

  func deletePolicyGroup(id: String, expectedRevision: UInt64, policyResolution: [String: Any]? = nil) throws -> [String: Any] {
    try commitRouting(try stagePolicyGroupDeletion(id: id, expectedRevision: expectedRevision, resolution: policyResolution))
    return routing.snapshot()
  }

  /// The user's choice in a `select` group.
  func selectPolicyMember(
    groupID: String,
    memberID: String,
    expectedRevision: UInt64?
  ) throws -> (revision: UInt64, group: PolicyGroup, groups: [PolicyGroup]) {
    try checkPolicyEdit(expectedRevision: expectedRevision, group: true)
    try commitRouting(try stagedRouting {
      try reconcilePolicies(["kind": "selectMember", "groupId": groupID, "memberId": memberID], revision: coordinatedRevision + 1)
    })
    let groups = routing.policyGroupsSnapshot()
    guard let group = groups.first(where: { $0.id == groupID }) else { throw RoutingStoreError.notFound }
    return (coordinatedRevision, group, groups)
  }

  func nodeDisplayName(subscriptionID: String, nodeID: String) -> String? {
    catalog.subscriptions
      .first(where: { $0.id == subscriptionID })?
      .allNodes
      .first(where: { $0.id == nodeID })?
      .displayName
  }

  func updateRoutingPolicy(
    profileID: String,
    policy: RoutingPolicyDocument?,
    expectedRevision: UInt64
  ) throws -> [String: Any] {
    try checkPolicyEdit(expectedRevision: expectedRevision, policy: policy)
    try commitRouting(try stagedRouting {
      try savePolicy(policy, profileID: profileID, revision: coordinatedRevision + 1)
      try enforcePolicyBudgets(profileIDs: [profileID])
    })
    return routing.snapshot()
  }

  func confirmRoutingTarget(_ confirmation: PolicyIdentityConfirmation) throws -> [String: Any] {
    try confirmRoutingTargets([confirmation])
  }

  /// Atomically validates and commits a batch of identity confirmations against
  /// a single catalog revision (zero partial persistence on duplicate locators,
  /// stale revisions, or mismatched candidate digests).
  func confirmRoutingTargets(_ confirmations: [PolicyIdentityConfirmation]) throws -> [String: Any] {
    guard transaction == nil, !publicationRecoveryRequired, !runtimeReconciliationRequired else {
      throw SubscriptionError.invalidState
    }
    guard !confirmations.isEmpty else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
    }
    var seenLocators: Set<PolicyBindingLocator> = []
    for item in confirmations {
      guard item.expectedRevision == coordinatedRevision else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
      }
      guard seenLocators.insert(item.locator).inserted else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid", reason: "duplicateConfirmationLocator"))
      }
    }
    var reply: [String: Any] = [:]
    try commitRouting(try stagedRouting {
      reply = try reconcilePolicies(confirmations: confirmations, revision: coordinatedRevision + 1)
    })
    return [
      "revision": coordinatedRevision,
      "pendingIdentityChanges": reply["pendingIdentityChanges"] ?? 0,
      "pendingIdentityChangeDetails": routing.pendingIdentityChangeDetails(),
      "routing": routing.snapshot(),
      "subscriptions": snapshot(),
    ]
  }

  func exportRoutingProfile(
    profileID: String,
    mode: String = "export",
    format: String = "json",
    acceptLoss: Bool = false,
    allowManagedSnapshot: Bool = false
  ) throws -> [String: Any] {
    let derivedIDs = routing.profileDerivedSubscriptionIDs(id: profileID)
    let hideURL = routing.isProfileRestrictedLineage(id: profileID) || derivedIDs.contains { sid in
      guard let record = catalog.subscriptions.first(where: { $0.id == sid }) else { return true }
      return record.metadata?.hideURL == true || (record.isLocal != true && record.metadata?.hideURL == nil)
    }
    var restrictedURLs: [String] = []
    var seenRestricted: Set<String> = []
    func addRestrictedURL(_ candidate: String) {
      let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
      guard !trimmed.isEmpty, trimmed.utf8.count <= 16 * 1024,
            !trimmed.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
            seenRestricted.insert(trimmed).inserted else { return }
      restrictedURLs.append(trimmed)
    }
    // Fail closed when Keychain or secret access fails for any restricted or unrefreshed remote source (Plan §3.3, §3.4).
    for record in catalog.subscriptions where record.isLocal != true && record.metadata?.hideURL != false {
      let raw = try readSecret(ref: record.sourceRef)
      guard let text = String(data: raw, encoding: .utf8) else {
        throw SubscriptionError.keychainFailure
      }
      addRestrictedURL(text)
      if let normalized = try? normalizeClientInput(text) {
        addRestrictedURL(normalized.text)
        if let shareLink = normalized.shareLink { addRestrictedURL(shareLink) }
      }
      if let finalRef = record.finalURLRef {
        let linksData = try readSecret(ref: finalRef)
        guard let links = try? JSONDecoder().decode(ProviderLinks.self, from: linksData) else {
          throw SubscriptionError.keychainFailure
        }
        for key in ["refresh", "source", "fallback", "raw", "json", "clash"] {
          if let url = links.urls[key] { addRestrictedURL(url) }
        }
      }
    }
    return try routing.exportProfile(
      id: profileID,
      mode: mode,
      format: format,
      acceptLoss: acceptLoss,
      allowManagedSnapshot: allowManagedSnapshot,
      hideURL: hideURL,
      restrictedURLs: restrictedURLs
    )
  }

  /// Changes with an edit of the whole catalog or of this subscription.
  private func editRevision(subscriptionID: String) -> UInt64 {
    durableEditRevision &+ subscriptionEditRevisions[subscriptionID, default: 0]
  }

  /// `subscriptionID`: the only subscription this save changes, nil for a save that may change others.
  private func saveCatalog(subscriptionID: String? = nil, affectsRefreshMerge: Bool = true, coordinatedTarget: UInt64? = nil, bumpCoordinated: Bool = true) throws {
    let previousCoordinated = coordinatedRevision
    let previousCatalogRevision = catalog.catalogRevision
    if let coordinatedTarget {
      coordinatedRevision = max(coordinatedRevision, coordinatedTarget)
      if coordinatedRevision > 0 { catalog.catalogRevision = coordinatedRevision }
    } else if bumpCoordinated {
      coordinatedRevision += 1
      catalog.catalogRevision = coordinatedRevision
    }
    do {
      let data = try JSONEncoder().encode(catalog)
      try seal.write(data, to: catalogURL)
    } catch {
      coordinatedRevision = previousCoordinated
      catalog.catalogRevision = previousCatalogRevision
      throw error
    }
    catalogRevision &+= 1
    if affectsRefreshMerge {
      if let subscriptionID { subscriptionEditRevisions[subscriptionID, default: 0] &+= 1 }
      else { durableEditRevision &+= 1 }
    }
    routing.setCoordinatedRevision(coordinatedRevision)
  }

  private func storeSecret(_ data: Data, ref: String) throws {
    guard !data.isEmpty, data.count <= Self.maxFeedBytes else {
      throw SubscriptionError.keychainFailure
    }
    guard try secretAccess.store(data, ref: ref) == errSecSuccess else { throw SubscriptionError.keychainFailure }
  }

  func storeInboundCredentials(username: String, password: String) throws -> String {
    guard (1...255).contains(username.utf8.count), (1...255).contains(password.utf8.count),
          !username.contains(":"),
          !username.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
          !password.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) })
    else { throw SubscriptionError.keychainFailure }
    let ref = "inbound.\(UUID().uuidString.lowercased())"
    let data = try JSONSerialization.data(withJSONObject: ["username": username, "password": password])
    try storeSecret(data, ref: ref)
    return ref
  }

  func inboundCredentials(ref: String) throws -> [String: String] {
    guard ref.hasPrefix("inbound."),
          let value = try JSONSerialization.jsonObject(with: readSecret(ref: ref)) as? [String: String],
          let username = value["username"], let password = value["password"],
          !username.isEmpty, !password.isEmpty else { throw SubscriptionError.keychainFailure }
    return ["username": username, "password": password]
  }

  /// `inboundCredentials` that asks the Keychain once: a validation sends them with every server.
  func rememberedInboundCredentials() -> (String) throws -> [String: String] {
    var known: [String: [String: String]] = [:]
    return { ref in
      if let credentials = known[ref] { return credentials }
      let credentials = try self.inboundCredentials(ref: ref)
      known[ref] = credentials
      return credentials
    }
  }

  /// Whether the inbound credential Keychain item for `ref` is definitively absent (`errSecItemNotFound`),
  /// as on a device restored from backup without `ThisDeviceOnly` Keychain items.
  /// Throws `SubscriptionError.keychainFailure` when the Keychain is temporarily locked or unavailable.
  func inboundCredentialsMissing(ref: String) throws -> Bool {
    guard ref.hasPrefix("inbound.") else { return true }
    return try storedSecret(ref: ref) == nil
  }

  func removeInboundCredentials(ref: String) {
    guard ref.hasPrefix("inbound.") else { return }
    deleteSecret(ref)
  }

  /// Whether the Keychain holds no item for `ref`, as opposed to one it cannot read now.
  private func secretIsMissing(ref: String) -> Bool {
    guard let group = try? effectiveAccessGroup() else { return false }
    var value: CFTypeRef?
    return secretAccess.copy([
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: Self.service,
      kSecAttrAccount: ref,
      kSecAttrAccessGroup: group,
      kSecUseDataProtectionKeychain: true,
      kSecReturnData: true,
      kSecMatchLimit: kSecMatchLimitOne,
    ] as CFDictionary, &value) == errSecItemNotFound
  }

  private func readSecret(ref: String) throws -> Data {
    try secretAccess.read(ref: ref) ?? migrateLegacySecret(ref: ref)
  }

  /// The secret `ref`, or nil when neither Keychain has it (an item lost or removed); one that cannot be read fails.
  private func storedSecret(ref: String) throws -> Data? {
    if let data = try secretAccess.read(ref: ref) { return data }
    return try hasSecret(ref: ref, dataProtection: [false]) ? migrateLegacySecret(ref: ref) : nil
  }

  /// Whether the Keychain holds the secret; one that cannot be read throws.
  private func hasSecret(ref: String, dataProtection keychains: [Bool] = [true, false]) throws -> Bool {
    let accessGroup = try effectiveAccessGroup()
    for dataProtection in keychains {
      var query: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: Self.service,
        kSecAttrAccount: ref, kSecAttrAccessGroup: accessGroup, kSecMatchLimit: kSecMatchLimitOne]
      if dataProtection { query[kSecUseDataProtectionKeychain] = true }
      switch secretAccess.copy(query as CFDictionary, nil) {
      case errSecSuccess: return true
      case errSecItemNotFound: continue
      default: throw SubscriptionError.keychainFailure
      }
    }
    return false
  }

  @discardableResult
  private func tryDeleteSecret(_ ref: String) -> Bool {
    linksRead.removeValue(forKey: ref)
    guard let accessGroup = try? effectiveAccessGroup() else { return false }
    let status = secretAccess.delete([
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: Self.service,
      kSecAttrAccount: ref,
      kSecAttrAccessGroup: accessGroup,
      kSecUseDataProtectionKeychain: true,
    ] as CFDictionary)
    return status == errSecSuccess || status == errSecItemNotFound
  }

  private func deleteSecret(_ ref: String) {
    _ = tryDeleteSecret(ref)
  }

  private func approvalRef(subscriptionID: String) -> String {
    "subscription.\(subscriptionID).safety-approvals"
  }

  private func readApprovalChain(subscriptionID: String) throws -> [String] {
    var value: CFTypeRef?
    let status = secretAccess.copy([
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: Self.service,
      kSecAttrAccount: approvalRef(subscriptionID: subscriptionID),
      kSecAttrAccessGroup: try effectiveAccessGroup(),
      kSecUseDataProtectionKeychain: true,
      kSecReturnData: true,
      kSecMatchLimit: kSecMatchLimitOne,
    ] as CFDictionary, &value)
    if status == errSecItemNotFound { return [] }
    guard status == errSecSuccess,
          let data = value as? Data,
          let chain = try? JSONDecoder().decode([String].self, from: data),
          chain.count <= 64,
          chain.allSatisfy({ $0.count == 64 && $0.allSatisfy(\.isHexDigit) }) else {
      throw SubscriptionError.keychainFailure
    }
    return chain
  }

  private func writeApprovalChain(_ chain: [String], subscriptionID: String) throws {
    let ref = approvalRef(subscriptionID: subscriptionID)
    if chain.isEmpty {
      try deleteApprovalChain(subscriptionID: subscriptionID)
      return
    }
    let data = try JSONEncoder().encode(chain)
    let accessGroup = try effectiveAccessGroup()
    let query = [
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: Self.service,
      kSecAttrAccount: ref,
      kSecAttrAccessGroup: accessGroup,
      kSecUseDataProtectionKeychain: true,
    ] as CFDictionary
    let status = secretAccess.update(query, [kSecValueData: data] as CFDictionary)
    if status == errSecItemNotFound {
      try storeSecret(data, ref: ref)
    } else if status != errSecSuccess {
      throw SubscriptionError.keychainFailure
    }
  }

  private func deleteApprovalChain(subscriptionID: String) throws {
    let status = secretAccess.delete([
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: Self.service,
      kSecAttrAccount: approvalRef(subscriptionID: subscriptionID),
      kSecAttrAccessGroup: try effectiveAccessGroup(),
      kSecUseDataProtectionKeychain: true,
    ] as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw SubscriptionError.keychainFailure
    }
  }

  private func migrateLegacySecret(ref: String) throws -> Data {
    let accessGroup = try effectiveAccessGroup()
    var value: CFTypeRef?
    let status = secretAccess.copy([
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: Self.service,
      kSecAttrAccount: ref,
      kSecAttrAccessGroup: accessGroup,
      kSecReturnData: true,
      kSecMatchLimit: kSecMatchLimitOne,
    ] as CFDictionary, &value)
    guard status == errSecSuccess, let data = value as? Data else {
      throw SubscriptionError.keychainFailure
    }
    try storeSecret(data, ref: ref)
    _ = secretAccess.delete([
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: Self.service,
      kSecAttrAccount: ref,
      kSecAttrAccessGroup: accessGroup,
    ] as CFDictionary)
    return data
  }

  private func effectiveAccessGroup() throws -> String {
    try secretAccess.accessGroup()
  }
}

struct RefreshCandidate {
  fileprivate let record: SubscriptionRecord
  fileprivate let generation: UUID
  fileprivate let expectedRevision: UInt64
  fileprivate let routingContent: String?
  fileprivate let approvedChain: [String]
  let interactive: Bool
  /// The shared merge's decision for the selection; a group choice has none.
  fileprivate var merge: MergeDecision? = nil
  /// What the shared merge said about the selection.
  var selection: RefreshSelection? { merge?.selection }
  fileprivate init(record: SubscriptionRecord, generation: UUID, expectedRevision: UInt64, routingContent: String?, approvedChain: [String], interactive: Bool = true, merge: MergeDecision? = nil) {
    self.record = record
    self.generation = generation
    self.expectedRevision = expectedRevision
    self.routingContent = routingContent
    self.approvedChain = approvedChain
    self.interactive = interactive
    self.merge = merge
  }
  /// The subscription this candidate publishes.
  var subscriptionID: String { record.id }
}

/// A live answer of a subscription's 3x-ui account page (`info`: subscriptionAccountInfo's `{enabled, online?,
/// lastOnline?, usage, formatLinks, hideURL?}`) and the source it was asked for.
struct SubscriptionAccountPage {
  let info: [String: Any]
  fileprivate let subscriptionID: String
  fileprivate let sourceRef: String
  fileprivate let url: URL
}

struct MergeNodeEvidenceRecord: Equatable {
  let previousNodeID: String?
  let matchQuality: String
  let ambiguous: Bool
  let unchanged: Bool
}

/// What a refresh's shared merge (`subscriptionMerge`) and `catalogMutation` (`refreshPlan`) said about the
/// selection, kept in memory only. A class, so that beginPublication's new decision reaches the caller's
/// candidate when the user selected another server or changed recovery meanwhile.
final class MergeDecision {
  /// The selection the merge decided for.
  let selected: String?
  fileprivate(set) var selection: RefreshSelection?
  fileprivate var removedAtPublication: Bool?
  fileprivate var nodeEvidence: [String: MergeNodeEvidenceRecord] = [:]

  fileprivate init(selected: String?) {
    self.selected = selected
  }

  fileprivate static func merge(_ request: [String: Any], selected: String?) throws
    -> (status: ElarniStatus, response: [String: Any]?) {
    var request = request
    if let selected { request["selected"] = selected }
    return try RoutingDomainDecoder.requestStatus("subscriptionMerge", payload: request)
  }
}

private struct RefreshTransaction: Codable {
  let schemaVersion: Int
  let subscriptions: Data
  let routing: Data
  let subscriptionID: String
  let approvedChain: [String]
  let candidateSecretRefs: [String]
  var catalogReplacement: Bool? = nil
  var selection: Bool? = nil
  var perAppTargets: [String: String]? = nil
  var baseRevision: UInt64? = nil
  var targetRevision: UInt64? = nil
  var phase: String? = nil
  var committedSubscriptionsDigest: String? = nil
  var committedRoutingDigest: String? = nil
  var touchesApprovalChain: Bool? = nil
}

private struct SubscriptionCatalog: Codable {
  let schemaVersion: Int
  var subscriptions: [SubscriptionRecord]
  var selectedNodeID: String?
  var installationID: String?
  var runtimeReconciliationRequired: Bool?
  var catalogRevision: UInt64? = nil
  var detachedRetiredSecretRefs: [String]? = nil
}

private struct SubscriptionRecord: Codable {
  let id: String
  var manualName: String?
  var providerName: String
  var sourceRef: String
  var finalURLRef: String?
  var lastSuccessfulFetch: Date?
  var status: String
  var riskCodes: [String]?
  var nodes: [SubscriptionNode]
  var refreshSchedule: RefreshSchedule?
  var refreshInterval: Double?
  var publishedRevision: String?
  var retiredSecretRefs: [String]?
  var metadata: ProviderMetadata?
  var preferredFormat: String?
  var isLocal: Bool?
  var fallbackHosts: [String]?
  var fetchOptions: [String: String]?
  var importedName: String?
  /// Servers the user hid; refresh matches them, so the provider cannot add them back.
  var hiddenNodes: [SubscriptionNode]? = nil
  var allNodes: [SubscriptionNode] { nodes + (hiddenNodes ?? []) }
  /// Set by a device ID reset; without it the ID is the one this install always sent.
  var deviceSalt: String? = nil
  /// The provider's message lines of the last refresh, such as the traffic left; each refresh replaces them.
  var notices: [String]? = nil
  /// The provider's reserve policy (docs/PROVIDERS.md) by server ID; each refresh replaces it.
  var reserve: ProviderReserve? = nil
  /// The last time the provider moved the subscription to another host.
  var moved: SubscriptionMove? = nil
  /// The per-app routing the provider suggests for this Mac; each refresh replaces it.
  var perApp: ProviderPerApp? = nil
}

/// A provider's move of a subscription's address: the two hosts alone, as the address carries the user's token.
private struct SubscriptionMove: Codable {
  let from: String
  let to: String
  let at: Date
  /// Whether the user hid Home's notice of it.
  var hidden = false

  var channelMap: [String: Any] { ["from": from, "to": to, "at": at.timeIntervalSince1970, "hidden": hidden] }
}

/// The per-app routing a provider suggests, as the core read it (libXray's provider_per_app.go). It applies only once the
/// user saves it in the per-app editor; iPhone has no per-app routing and the core offers it none.
private struct ProviderPerApp: Codable, Equatable {
  let mode: String
  let processes: [String]
  let replace: Bool
  /// Whether the user hid Home's notice of it, or saved it.
  var hidden = false

  init?(_ raw: Any?) {
    guard let raw = raw as? [String: Any], let mode = raw["mode"] as? String, let processes = raw["processes"] as? [String],
          let replace = raw["replace"] as? Bool else { return nil }
    (self.mode, self.processes, self.replace) = (mode, processes, replace)
  }

  var channelMap: [String: Any] { ["mode": mode, "processes": processes, "replace": replace, "hidden": hidden] }
}

/// A provider's reserve policy: its ordinary servers, the first being its automatic entry, and its metered reserve ones.
struct ProviderReserve: Codable, Equatable {
  let primary: [String]
  let reserve: [String]
}

/// What Rust `policyNodeFacts` says of a server: whether a rule may name it (`eligible`, `chained`, `ambiguous`,
/// `groupCycle`, `ineligible`), and what a later catalog recognizes it by.
struct PolicyNodeFacts: Codable, Equatable {
  let eligibility: String
  let identityDigest: String
  let stableIdentityDigest: String

  init?(_ raw: [String: Any]) {
    guard let eligibility = raw["eligibility"] as? String, let identity = raw["identityDigest"] as? String,
          let stable = raw["stableIdentityDigest"] as? String else { return nil }
    (self.eligibility, identityDigest, stableIdentityDigest) = (eligibility, identity, stable)
  }
}

private struct SubscriptionNode: Codable {
  let id: String
  let name: String
  let protocolName: String
  let transport: String
  let security: String
  let outboundRef: String
  var format: String? = nil
  var groups: [ProfileGroupSelection]? = nil
  var groupOverrides: [String: String]? = nil
  var ipPreference: String? = nil
  var favorite: Bool? = nil
  /// The user's name; `name` stays the provider's, which refresh matches on.
  var manualName: String? = nil
  var lastSuccessAt: Date? = nil
  var lastSuccessRevision: String? = nil
  var lastSuccessSession: String? = nil
  /// The SNI its probes send, in records saved before `probeKeys`; read until their next refresh.
  var probeKey: String? = nil
  /// Its probes' lanes (`probeKeys(outbound:)`, hashed): computed at import, refresh and edit, so a
  /// snapshot reads no Keychain item. Nil in records saved before it until their next refresh.
  var probeKeys: [String]? = nil
  /// Those of `probeKeys` that are hosts and addresses, without the names only a handshake sends. Nil in records saved
  /// before it until their next refresh or edit.
  var probeAddressKeys: [String]? = nil
  /// True when its own outbound reaches it through XDNS resolvers (`storedEndpointFacts`), computed with `probeKeys`;
  /// nil otherwise, and in records saved before it.
  var xdns: Bool? = nil
  /// Its place in the feed it came from, the order the next refresh pairs in; nil until a refresh.
  var feedIndex: Int? = nil
  /// Whether this node's Xray config defines its own routing graph (rules, multiple outbounds, or freedom/blackhole).
  var serverRouting: Bool? = nil
  /// Nil in records saved before it until their next refresh.
  var policyFacts: PolicyNodeFacts? = nil
  var displayName: String { manualName ?? name }
  var pacingKeys: [String] { probeKeys ?? probeKey.map { [probeFingerprint($0)] } ?? [] }
}

struct ProfileGroupSelection: Codable {
  let name: String
  let options: [String]
  let selected: String?
  var type: String? = nil
  var intervalSeconds: Int? = nil
  var toleranceMs: Int? = nil
}

struct ParsedNode {
  let name: String
  let protocolName: String
  let transport: String
  let security: String
  var outbound: Data
  var format: String = "xrayProfile"
  var groups: [ProfileGroupSelection]? = nil
  var serverRouting: Bool = false
}

/// What the core read from one feed (SubscriptionStore.readImport).
struct ImportedFeed {
  var nodes: [ParsedNode]
  var directives: [String]
  /// What the importer itself could not read: its count and the servers' kinds.
  var importSkippedCount: Int
  var importSkippedKinds: [String]
  /// Servers the compiler refused, in feed order; the merge counts them (M-13).
  var refused: [(config: [String: Any], name: String, kind: String)] = []
  var refusal: SubscriptionError?
  var hideURL = false
  var newSourceURL: String?
  var fallbackURL: String?
  var notices: [String] = []
  /// What the provider said beside its servers (importClientProfiles' `provider`), when the request sent headers.
  var provider: [String: Any]?
  /// The provider's reserve policy by places in the merge's list (`nodes`, then `refused`).
  var reserve: [String: [Int]]?
}

/// What a refresh's merge and catalogMutation refreshPlan need beside the servers.
struct MergeInput {
  var refused: [(config: [String: Any], name: String, kind: String)] = []
  var skippedCount = 0
  var skippedKinds: [String] = []
  var explicitImport = false
  /// The feed's reserve policy (ImportedFeed.reserve).
  var reserve: [String: [Int]]?
  var providerHideURL = false
  var previousHideURL = false
  var previousFormatLinks: [String: String] = [:]
  var feedFormatLinks: [String: String] = [:]
  var migratedURL: String? = nil
}

/// The shared merge's answer for the selection (D-5, D-6): `replace` when the refresh removed the selected server,
/// with the servers to hand over to in order; `select` for an import into an empty selection.
struct RefreshSelection {
  /// anchor: the provider named a new automatic entry for the selected one of its last reserve policy.
  enum Action: String { case keep, replace, select, anchor }
  let action: Action
  let candidates: [String]
}

enum SubscriptionError: Error, Equatable {
  case invalidCatalog
  case unsupportedSchemaVersion(Int)
  case invalidURL
  /// Text entered as a subscription's link that the shared reader takes for something else, such as an HTTP proxy.
  case notSubscriptionURL
  case invalidFeed
  case incompatibleProfile(String)
  /// A VLESS or Trojan server without TLS, REALITY or VLESS encryption on a public address.
  case unencryptedServer
  case noSupportedNodes
  case invalidDisplayName
  case invalidState
  case notFound
  case keychainFailure
  case fetchFailed
  /// The core's class of a failed download, such as rate_limited, so the app can say whose fault it is, or of a
  /// backup that does not open (invalid_backup).
  case fetchClass(String)
  case feedTooLarge
  case hwidRequired
  case hwidLimit

  var hwidStatus: String? {
    switch self { case .hwidRequired: "device_required"; case .hwidLimit: "device_limit"; default: nil }
  }
}

/// Why a server's config cannot be shown or replaced, in the codes the Windows and Linux backends give.
enum NodeConfigRefusal: String, Error {
  case sharingDisabled = "sharing_disabled"
  case refreshRequired = "sharing_refresh_required"
  case unsupportedProfile = "unsupported_profile"
}

struct SubscriptionOperationResult {
  let snapshot: [String: Any]
  let removedSelection: Bool
  let warning: SubscriptionSafetyWarning?

  var channelMap: [String: Any] {
    [
      "subscriptions": snapshot,
      "warning": warning?.channelMap ?? NSNull(),
    ]
  }
}

