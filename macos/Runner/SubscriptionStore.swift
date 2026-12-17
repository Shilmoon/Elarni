#if canImport(AppKit)
import AppKit
#endif
import CommonCrypto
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
  var policyManifestVersion: Int = 0
  var hostCapabilitiesVersion: Int = 0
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
}

/// Deterministic crash-injection error for journal recovery tests (Plan §6.1).
struct SimulatedCrashError: Error, Equatable {
  let phase: String
}

/// Wire-compatible PBKDF2-SHA256 (600,000 rounds) + AES-256-GCM backup envelope matching
/// `Vendor/libXray/share/catalog_backup.go` for v1 (`elarni.backup.v1`) and v2 (`elarni.backup.v2`).
enum CatalogBackupEnvelope {
  private static let maxPlainBytes = 8 * 1024 * 1024
  private static let maxEnvelopeBytes = 12 * 1024 * 1024
  private static let iterations: UInt32 = 600_000

  private static func deriveKey(password: String, salt: Data) throws -> SymmetricKey {
    let pw = Array(password.utf8)
    guard password.unicodeScalars.count >= 12, pw.count <= 1024, salt.count == 16 else {
      throw SubscriptionError.invalidFeed
    }
    var derived = [UInt8](repeating: 0, count: 32)
    defer { derived.resetBytes(in: 0..<derived.count) }
    let status = pw.withUnsafeBytes { pwBytes in
      salt.withUnsafeBytes { saltBytes in
        CCKeyDerivationPBKDF(
          CCPBKDFAlgorithm(kCCPBKDF2),
          pwBytes.bindMemory(to: Int8.self).baseAddress, pw.count,
          saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count,
          CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), iterations, &derived, derived.count
        )
      }
    }
    guard status == kCCSuccess else { throw SubscriptionError.invalidFeed }
    return SymmetricKey(data: derived)
  }

  private static func randomBytes(_ count: Int) throws -> Data {
    var bytes = [UInt8](repeating: 0, count: count)
    guard SecRandomCopyBytes(kSecRandomDefault, count, &bytes) == errSecSuccess else {
      throw SubscriptionError.invalidFeed
    }
    return Data(bytes)
  }

  private static func aad(for version: Int) throws -> Data {
    switch version {
    case 1: Data("elarni.backup.v1".utf8)
    case 2: Data("elarni.backup.v2".utf8)
    default: throw SubscriptionError.invalidFeed
    }
  }

  static func seal(document: [String: Any], password: String, version: Int) throws -> String {
    guard version == 1 || version == 2, JSONSerialization.isValidJSONObject(document) else {
      throw SubscriptionError.invalidFeed
    }
    let plain = try JSONSerialization.data(withJSONObject: document, options: [.sortedKeys])
    guard !plain.isEmpty, plain.count <= maxPlainBytes else { throw SubscriptionError.invalidFeed }
    let salt = try randomBytes(16)
    let nonceData = try randomBytes(12)
    let key = try deriveKey(password: password, salt: salt)
    let sealed = try AES.GCM.seal(plain, using: key, nonce: AES.GCM.Nonce(data: nonceData), authenticating: try aad(for: version))
    var combined = Data()
    combined.reserveCapacity(sealed.ciphertext.count + sealed.tag.count)
    combined.append(sealed.ciphertext)
    combined.append(sealed.tag)
    let envelope: [String: Any] = [
      "format": "elarni-backup", "version": version,
      "salt": salt.base64EncodedString(), "nonce": nonceData.base64EncodedString(),
      "data": combined.base64EncodedString(),
    ]
    let encoded = try JSONSerialization.data(withJSONObject: envelope, options: [.sortedKeys])
    guard encoded.count <= maxEnvelopeBytes, let text = String(data: encoded, encoding: .utf8) else {
      throw SubscriptionError.invalidFeed
    }
    return text
  }

  static func envelopeVersion(_ text: String) throws -> Int {
    let rawBytes = Data(text.utf8)
    guard !rawBytes.isEmpty, rawBytes.count <= maxEnvelopeBytes,
          let obj = try? JSONSerialization.jsonObject(with: rawBytes) as? [String: Any],
          obj.count == 5,
          obj["format"] as? String == "elarni-backup",
          let verNum = obj["version"] as? NSNumber,
          CFGetTypeID(verNum) != CFBooleanGetTypeID(),
          verNum.doubleValue == Double(verNum.intValue),
          verNum.intValue == 1 || verNum.intValue == 2 else {
      throw SubscriptionError.invalidFeed
    }
    return verNum.intValue
  }

  static func open(text: String, password: String) throws -> (version: Int, catalog: [String: Any]) {
    let rawBytes = Data(text.utf8)
    guard !rawBytes.isEmpty, rawBytes.count <= maxEnvelopeBytes,
          let obj = try? JSONSerialization.jsonObject(with: rawBytes) as? [String: Any],
          obj.count == 5,
          obj["format"] as? String == "elarni-backup",
          let verNum = obj["version"] as? NSNumber,
          CFGetTypeID(verNum) != CFBooleanGetTypeID(),
          verNum.doubleValue == Double(verNum.intValue),
          verNum.intValue == 1 || verNum.intValue == 2,
          let saltStr = obj["salt"] as? String, let nonceStr = obj["nonce"] as? String, let dataStr = obj["data"] as? String,
          let salt = Data(base64Encoded: saltStr), let nonce = Data(base64Encoded: nonceStr), let data = Data(base64Encoded: dataStr),
          salt.count == 16, nonce.count == 12, data.count >= 16, data.count <= maxPlainBytes + 16 else {
      throw SubscriptionError.invalidFeed
    }
    let version = verNum.intValue
    let key = try deriveKey(password: password, salt: salt)
    let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                                    ciphertext: data.dropLast(16), tag: data.suffix(16))
    let plain: Data
    do { plain = try AES.GCM.open(box, using: key, authenticating: try aad(for: version)) }
    catch { throw SubscriptionError.invalidFeed }
    guard !plain.isEmpty, plain.count <= maxPlainBytes,
          let catalog = try? JSONSerialization.jsonObject(with: plain) as? [String: Any],
          let catVer = catalog["version"] as? NSNumber,
          CFGetTypeID(catVer) != CFBooleanGetTypeID(),
          catVer.doubleValue == Double(catVer.intValue),
          catVer.intValue == version else {
      throw SubscriptionError.invalidFeed
    }
    return (version, catalog)
  }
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

  /// A schedule an older version paused is due like any other.
  var due: Date? { retryAt ?? nextRefreshAt }

  /// `due` under `deadline`. Retries, at most 1800 s or the interval ahead, stay within its bound.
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

struct SubscriptionSecretAccess {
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
}

@MainActor
final class SubscriptionStore {
#if os(iOS)
  private static let service = "com.elarni.ios.endpoint"
#else
  private static let service = "com.elarni.mac.endpoint"
#endif
  private static let maxFeedBytes = 4 * 1024 * 1024
  /// The refusals of shareLinks, which the macOS window recognises to word them in its language.
  static let sharingDisabledMessage = "This provider has disabled sharing."
  static let noShareLinkSuffix = " has no share link. Share it from its own page."

  private var catalog: SubscriptionCatalog
  // A join or restore must not replace edits saved while the helper was running.
  private var catalogRevision: UInt64 = 0
  // Tracks durable catalog edits that can invalidate an in-flight refresh candidate
  // (excluding concurrent selection/metadata updates explicitly merged at publication).
  private var durableEditRevision: UInt64 = 0
  private(set) var coordinatedRevision: UInt64 = 0
  private(set) var lastRestoreRepairSummary: [String: Any]? = nil
  private let catalogURL: URL
  private var refreshTasks: [String: [(id: UUID, task: Task<SubscriptionOperationResult, Error>)]] = [:]
  private var refreshGenerations: [String: UUID] = [:]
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
  private var pinnedSnapshotSecretRefs: [String: Set<String>] = [:]
  /// Host-computed trusted capabilities; never sourced from untrusted inputs (Plan §3.7 F7, §5.1).
  let explicitReleaseCheckpoint: ApplePolicyReleaseCheckpoint?
  private let policyGroupsGate: Bool
  private let fixedTargetsGate: Bool
  private let policyGroupImportReleaseGate: Int
  var releaseCheckpoint: ApplePolicyReleaseCheckpoint {
    explicitReleaseCheckpoint ?? ApplePolicyCapabilities.releaseCheckpoint
  }
  var policyCapabilitiesProvider: () -> ApplePolicyCapabilities = { .releaseDefault }
  var trustedFixedTargetsEnabled: Bool {
    fixedTargetsGate && policyCapabilitiesProvider().fixedTargetsEnabled
  }
  var trustedPolicyGroupImportVersion: Int {
    guard policyGroupImportReleaseGate > 0 else { return 0 }
    let caps = policyCapabilitiesProvider()
    return ApplePolicyCapabilities.intersect(
      releaseGate: policyGroupImportReleaseGate,
      host: caps.policyGroupImportVersion,
      domain: 1,
      core: caps.corePolicyGroupImportVersion,
      helper: caps.helperPolicyGroupImportVersion
    )
  }
  var trustedPolicyGroupsEnabled: Bool {
    policyGroupsGate && policyCapabilitiesProvider().policyGroupsEnabled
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
  var compilePreview: (([String: Any], [String: Any]?, String?) throws -> [String: Any])?
  var previewContext: () -> String = { "" }
  /// What compilePreview reads besides its arguments and previewContext; validateNodes compiles a server again when it changes.
  var compileContext: () -> String = { "" }
  private let challengeVault = SubscriptionApprovalChallengeVault()
  private let secretAccess: SubscriptionSecretAccess
  let routing: RoutingStore

  init(directory suppliedDirectory: URL? = nil, routing suppliedRouting: RoutingStore? = nil,
       secretAccess: SubscriptionSecretAccess = SubscriptionSecretAccess(),
       restorePerAppTargets: (([String: String]) throws -> Void)? = nil,
       policyGroupsEnabled: Bool = ApplePolicyCapabilities.releasePolicyGroupsEnabled,
       releaseCheckpoint: ApplePolicyReleaseCheckpoint? = nil) throws {
    self.secretAccess = secretAccess
    self.restorePerAppTargets = restorePerAppTargets
    let effectiveCheckpoint: ApplePolicyReleaseCheckpoint
    if let releaseCheckpoint {
      effectiveCheckpoint = releaseCheckpoint
      self.explicitReleaseCheckpoint = releaseCheckpoint
    } else if policyGroupsEnabled && ApplePolicyCapabilities.releaseCheckpoint == .legacy {
      // Test-only opt-in when an explicit policyGroupsEnabled: true is passed to the test initializer.
      effectiveCheckpoint = .groups
      self.explicitReleaseCheckpoint = .groups
    } else {
      effectiveCheckpoint = ApplePolicyCapabilities.releaseCheckpoint
      self.explicitReleaseCheckpoint = nil
    }
    self.fixedTargetsGate = effectiveCheckpoint.fixedTargetsEnabled
    self.policyGroupsGate = effectiveCheckpoint.policyGroupsEnabled
    self.policyGroupImportReleaseGate = effectiveCheckpoint.policyGroupImportVersion
    // Production and unnegotiated instances default core/helper import capabilities to 0 (closed)
    // until real core + helper/extension negotiation reports supported versions (Plan §3.7 F7, §5.1).
    self.policyCapabilitiesProvider = {
      let coreCap: Int
      if effectiveCheckpoint.policyGroupImportVersion > 0,
         let coreCaps = SubscriptionFeedFetcher.corePolicyCapabilities(),
         (coreCaps["manifest"] as? Int) == 1 {
        let raw = (coreCaps["clashGroupImport"] as? Int)
          ?? (coreCaps["policyGroupImportVersion"] as? Int)
          ?? 0
        coreCap = max(0, min(1, raw))
      } else {
        coreCap = 0
      }
      return ApplePolicyCapabilities(
        policyGroupImportVersion: effectiveCheckpoint.policyGroupImportVersion,
        policyGroupsEnabled: effectiveCheckpoint.policyGroupsEnabled,
        fixedTargetsEnabled: effectiveCheckpoint.fixedTargetsEnabled,
        corePolicyGroupImportVersion: coreCap,
        helperPolicyGroupImportVersion: 0,
        policyManifestVersion: effectiveCheckpoint == .legacy ? 0 : 1,
        hostCapabilitiesVersion: 1
      )
    }
    routing = try suppliedRouting ?? RoutingStore(
      directory: suppliedDirectory?.appendingPathComponent("routing", isDirectory: true)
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
    let recovery = try FileManager.default.fileExists(atPath: transactionURL.path)
      ? JSONDecoder().decode(RefreshTransaction.self, from: Data(contentsOf: transactionURL)) : nil
    let onDiskCatalog: SubscriptionCatalog?
    if FileManager.default.fileExists(atPath: catalogURL.path) {
      let decoded = try JSONDecoder().decode(SubscriptionCatalog.self, from: Data(contentsOf: catalogURL))
      if decoded.schemaVersion > 1 { throw SubscriptionError.unsupportedSchemaVersion(decoded.schemaVersion) }
      onDiskCatalog = decoded
    } else {
      onDiskCatalog = nil
    }
    var pendingRollback: RefreshTransaction? = nil
    if let recovery {
      if recovery.schemaVersion > 2 { throw SubscriptionError.unsupportedSchemaVersion(recovery.schemaVersion) }
      guard recovery.schemaVersion == 1 || recovery.schemaVersion == 2 else { throw SubscriptionError.invalidCatalog }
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
        return Self.fileDigest(currentCatalogURL) == expSub && currentRoutingDigest == expRouting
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
          try JSONEncoder().encode(current).write(to: catalogURL, options: [.atomic])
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
        try JSONEncoder().encode(catalog).write(to: catalogURL, options: [.atomic])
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
    for result in try await parseBackupNodes(nodes) { _ = try result.get() }
    guard transaction == nil, !runtimeReconciliationRequired, catalogRevision == revision else {
      throw SubscriptionError.invalidState
    }
    return try joinSource(nodes, imported: imported, into: index)
  }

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
    do { try saveCatalog() } catch {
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
      contentDigest: nil,
      status: "refreshing",
      riskCodes: nil,
      nodes: [],
      isLocal: local,
      importedName: name
    )
    catalog.subscriptions.append(record)
    do {
      try saveCatalog()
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
    refreshTasks[id, default: []].append((generation, task))
    defer {
      refreshTasks[id]?.removeAll { $0.id == generation }
      if refreshTasks[id]?.isEmpty == true { refreshTasks.removeValue(forKey: id) }
    }
    return try await withTaskCancellationHandler { try await task.value } onCancel: { task.cancel() }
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
    if Task.isCancelled || refreshGenerations[id] != generation {
      let plan = try Self.catalogMutation([
        "op": "refreshPlan",
        "outcome": "cancelled",
        "expectedRevision": 0,
        "currentRevision": 1,
      ])
      if plan["apply"] as? Bool != true { throw CancellationError() }
    }
    guard let index = catalog.subscriptions.firstIndex(where: { $0.id == id }) else {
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
        imported = ImportedFeed(nodes: try await parseBackupNodes(nodes).map { try $0.get() },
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
      let index = try requireRefresh(id, generation)
      let expectedRevision = durableEditRevision
      let old = catalog.subscriptions[index]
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
        let plan = try Self.catalogMutation([
          "op": "refreshPlan",
          "outcome": "emptyFeed",
          "expectedRevision": 0,
          "currentRevision": 0,
        ])
        if plan["apply"] as? Bool != true { throw SubscriptionError.noSupportedNodes }
      }
      let stored = providerLinks(old)
      var links = ProviderLinks()
      if old.isLocal != true { links.urls["source"] = fetched.finalURL.absoluteString }
      for key in ["support", "account", "banner"] {
        if let link = (imported.provider?["links"] as? [String: Any])?[key] as? String { links.urls[key] = link }
      }
      var approvedChain = fetched.unsafeTargetChain
      if let migrated = imported.newSourceURL {
        // A moved subscription names its own formats again.
        links.urls["refresh"] = migrated
        approvedChain = []
      } else if let current = stored.urls["refresh"] {
        links.urls["refresh"] = current
      }
      // Kept with the other provider URLs in the links secret: it carries the subscription token.
      if let fallback = (requestedFormat == "source" ? imported.fallbackURL : nil) ?? stored.urls["fallback"] {
        links.urls["fallback"] = fallback
      }
      let providerRouting = selectedRoutingContent(imported.provider.map { $0["routing"] as? [String] ?? [] }
        ?? Self.containerRouting(imported.directives))
      if providerRouting.refused, metadata.directiveNotice == nil {
        metadata.directiveNotice = ProviderMetadata.refusedRouting
      }
      let routingContent = providerRouting.content
      if let routingContent { _ = try routing.stageProvider(routingContent, subscriptionID: id) }
      var replacement = try buildReplacement(old: old, parsed: imported.nodes, metadata: metadata, links: links,
        title: old.isLocal == true ? "Local profiles" : imported.provider?["title"] as? String,
        // A source that never refreshed has a placeholder, not a provider's title.
        previousTitle: old.lastSuccessfulFetch == nil ? nil : old.providerName,
        finalURL: fetched.finalURL, data: fetched.data, notices: imported.notices,
        merge: MergeInput(refused: imported.refused, skippedCount: imported.importSkippedCount,
          skippedKinds: imported.importSkippedKinds, explicitImport: explicit, reserve: imported.reserve,
          providerHideURL: metadata.hideURL == true, previousHideURL: old.metadata?.hideURL == true,
          previousFormatLinks: stored.urls, feedFormatLinks: fetched.formatLinks, migratedURL: imported.newSourceURL))
      replacement.record.preferredFormat = imported.newSourceURL == nil ? requestedFormat : "source"
      replacement.record.isLocal = old.isLocal
      newRefs = replacement.newSecretRefs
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
      do {
        catalog.subscriptions[index] = candidate.record
        if removedSelection { catalog.selectedNodeID = nil }
        if let content = candidate.routingContent { try routing.importProvider(content, subscriptionID: id) }
        try validateNodes()
        catalog = original
        try routing.endStaging(routingStage)
      } catch {
        catalog = original
        try routing.endStaging(routingStage)
        throw error
      }
      try await publishRefresh(candidate)
      newRefs = []
      return SubscriptionOperationResult(
        snapshot: snapshot(),
        removedSelection: candidate.merge?.removedAtPublication ?? removedSelection,
        warning: nil
      )
    } catch let requirement as SubscriptionApprovalRequirement {
      let index = try requireRefresh(id, generation)
      let approvalPlan = try Self.catalogMutation([
        "op": "refreshPlan",
        "outcome": "approvalRequired",
        "expectedRevision": 0,
        "currentRevision": 0,
      ])
      guard approvalPlan["action"] as? String == "awaitApproval" else { throw SubscriptionError.invalidState }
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
        try saveCatalog()
      } catch {
        if let warning { challengeVault.revoke(warning.challenge) }
        catalog.subscriptions[index].status = "refresh_failed"
        catalog.subscriptions[index].riskCodes = nil
        try? saveCatalog()
        throw error
      }
      return SubscriptionOperationResult(
        snapshot: snapshot(),
        removedSelection: false,
        warning: warning
      )
    } catch {
      // If rollback is incomplete, retain candidate secrets for conservative recovery.
      if transaction == nil {
        let retained = Set(catalog.subscriptions.flatMap {
          $0.allNodes.map(\.outboundRef) + ($0.retiredSecretRefs ?? []) + [$0.finalURLRef].compactMap { $0 }
        }).union(externalActiveSecretRefs)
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
      if transaction == nil { try? saveCatalog() }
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

  func pinActiveSnapshot(id: String, secretRefs: Set<String>) {
    if secretRefs.isEmpty { pinnedSnapshotSecretRefs.removeValue(forKey: id) }
    else { pinnedSnapshotSecretRefs[id] = secretRefs }
  }

  func releaseActiveSnapshot(id: String) {
    pinnedSnapshotSecretRefs.removeValue(forKey: id)
  }

  private static func catalogLiveSecretRefs(_ catalog: SubscriptionCatalog) -> Set<String> {
    Set(catalog.subscriptions.flatMap {
      $0.allNodes.map(\.outboundRef) + [$0.sourceRef] + [$0.finalURLRef].compactMap { $0 }
    })
  }

  private var externalActiveSecretRefs: Set<String> {
    var refs = activeSnapshotSecretRefs()
    for pinned in pinnedSnapshotSecretRefs.values { refs.formUnion(pinned) }
    return refs
  }

  var protectedSecretRefs: Set<String> {
    Self.catalogLiveSecretRefs(catalog).union(externalActiveSecretRefs)
  }

  private static func fileDigest(_ url: URL) -> String? {
    guard let data = try? Data(contentsOf: url) else { return nil }
    return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }

  func beginPublication(_ candidate: RefreshCandidate) throws -> Bool {
    guard transaction == nil, !runtimeReconciliationRequired else { throw SubscriptionError.invalidState }
    let index = try requireRefresh(candidate.record.id, candidate.generation)
    if candidate.expectedRevision != durableEditRevision {
      let plan = try Self.catalogMutation([
        "op": "refreshPlan",
        "outcome": "staleRevision",
        "expectedRevision": Int(candidate.expectedRevision),
        "currentRevision": Int(durableEditRevision),
      ])
      if plan["apply"] as? Bool != true { throw CancellationError() }
    }
    let prior = try JSONEncoder().encode(catalog)
    let oldRouting = try routing.checkpoint()
    let oldApproval = try readApprovalChain(subscriptionID: candidate.record.id)
    let stagedBase = try candidate.routingContent.map {
      try routing.stageProvider($0, subscriptionID: candidate.record.id)
    } ?? oldRouting
    let removed = catalog.subscriptions[index].nodes.contains { $0.id == catalog.selectedNodeID }
      && !candidate.record.nodes.contains { $0.id == catalog.selectedNodeID }
    var record = candidate.record
    record.manualName = catalog.subscriptions[index].manualName
    // A restriction learned while this candidate waited (an account page) stays (D-9b).
    if catalog.subscriptions[index].metadata?.hideURL == true {
      if record.metadata == nil { record.metadata = ProviderMetadata() }
      record.metadata?.hideURL = true
    }
    let targetRevision = coordinatedRevision + 1
    var nextCatalog = catalog
    nextCatalog.subscriptions[index] = record
    nextCatalog.publishedRevision = record.publishedRevision
    if removed { nextCatalog.selectedNodeID = nil }
    let staged: Data
    if routing.hasV2PolicyState {
      // Reconcile policy bindings before writing any journal or store; a locked Keychain fails closed here.
      staged = try reconcileRoutingCheckpoint(
        nextCatalog: nextCatalog,
        routingCheckpoint: stagedBase,
        mergeEvidence: candidate.merge?.nodeEvidence ?? [:],
        targetRevision: targetRevision
      )
    } else if routing.catalogSchemaVersion == 2 {
      let stageBefore = try routing.beginStaging()
      defer { try? routing.endStaging(stageBefore) }
      try routing.restore(stagedBase)
      routing.setCoordinatedRevision(targetRevision)
      staged = try routing.checkpoint()
    } else {
      staged = stagedBase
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
    try JSONEncoder().encode(marker).write(to: transactionURL, options: [.atomic])
    transaction = marker
    do {
      candidate.merge?.removedAtPublication = removed
      // The user selected another server since the merge, and this candidate removes it: ask Rust `catalogMutation`
      // (`refreshPlan`) to recompute the D-5 handover list against the candidate's actual published node IDs.
      if removed, let merge = candidate.merge,
         merge.selected != catalog.selectedNodeID || merge.selection?.action != .replace {
        merge.selection = try replacementSelection(old: catalog.subscriptions[index], candidate: candidate.record,
          selectionAtMerge: merge.selected)
      }
      catalog.subscriptions[index] = record
      catalog.publishedRevision = record.publishedRevision
      if removed { catalog.selectedNodeID = nil }
      // A selected automatic entry follows the provider's new one, unless the user picked a server since the merge.
      if !removed, candidate.selection?.action == .anchor, catalog.selectedNodeID == candidate.merge?.selected,
         let first = candidate.selection?.candidates.first, record.nodes.contains(where: { $0.id == first }) {
        catalog.selectedNodeID = first
      }
      // The user's import selects its first tunnel server when nothing is selected (D-6).
      if catalog.selectedNodeID == nil, candidate.selection?.action == .select,
         let first = candidate.selection?.candidates.first,
         record.nodes.contains(where: { $0.id == first && $0.format != "telegram" }) {
        catalog.selectedNodeID = first
      }
      try routing.restore(staged, publishedRevision: record.publishedRevision)
      try onTransactionPhase?("afterRoutingWrite")
      try writeApprovalChain(candidate.approvedChain, subscriptionID: record.id)
      try saveCatalog(coordinatedTarget: targetRevision)
      try onTransactionPhase?("afterCatalogWrite")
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
    marker.committedSubscriptionsDigest = Self.fileDigest(catalogURL)
    marker.committedRoutingDigest = routing.catalogFileDigest()
    try JSONEncoder().encode(marker).write(to: transactionURL, options: [.atomic])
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
          let activeExternal = externalActiveSecretRefs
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
      try JSONEncoder().encode(restored).write(to: catalogURL, options: [.atomic])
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
    let activeExternal = externalActiveSecretRefs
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
    do { try saveCatalog() } catch { catalog = old; throw error }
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

  struct PolicyPreDeleteRewrites {
    var groups: [PolicyGroup]
    var profilePolicies: [String: RoutingPolicyDocument]
    init(groups: [PolicyGroup] = [], profilePolicies: [String: RoutingPolicyDocument] = [:]) {
      self.groups = groups
      self.profilePolicies = profilePolicies
    }
  }

  func delete(id: String, perAppTargets: [String: String] = [:],
              expectedRevision: UInt64? = nil, approvedImpact: Bool = false,
              preDeleteRewrites: PolicyPreDeleteRewrites? = nil,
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
        perAppTargets: perAppTargets,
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
    var nextCatalog = catalog
    nextCatalog.subscriptions.remove(at: index)
    nextCatalog.selectedNodeID = nextSelected
    let reconciledRouting: Data?
    if routing.hasV2PolicyState || preDeleteRewrites != nil {
      let stageBefore = try routing.beginStaging()
      do {
        if let preDeleteRewrites {
          try applyPreDeleteRewritesInStaging(preDeleteRewrites, targetRevision: targetRevision)
        }
        try routing.removeSubscription(id: id, restricted: ownerRestricted)
        let afterRemove = try routing.checkpoint()
        try routing.endStaging(stageBefore)
        reconciledRouting = try reconcileRoutingCheckpoint(
          nextCatalog: nextCatalog,
          routingCheckpoint: afterRemove,
          mergeEvidence: [:],
          targetRevision: targetRevision
        )
      } catch {
        try? routing.endStaging(stageBefore)
        throw error
      }
    } else if routing.catalogSchemaVersion == 2 {
      let stageBefore = try routing.beginStaging()
      do {
        try routing.removeSubscription(id: id, restricted: ownerRestricted)
        routing.setCoordinatedRevision(targetRevision)
        let afterRemove = try routing.checkpoint()
        try routing.endStaging(stageBefore)
        reconciledRouting = afterRemove
      } catch {
        try? routing.endStaging(stageBefore)
        throw error
      }
    } else {
      reconciledRouting = nil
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
    try JSONEncoder().encode(marker).write(to: transactionURL, options: [.atomic])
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
      if !retiredToClean.isEmpty {
        let activeExternal = externalActiveSecretRefs
        var deleted: Set<String> = []
        for ref in retiredToClean where !activeExternal.contains(ref) {
          if tryDeleteSecret(ref) { deleted.insert(ref) }
        }
        if !deleted.isEmpty {
          let remaining = (catalog.detachedRetiredSecretRefs ?? []).filter { !deleted.contains($0) }
          catalog.detachedRetiredSecretRefs = remaining.isEmpty ? nil : remaining
          try? saveCatalog(bumpCoordinated: false)
        }
      }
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

  /// The server's persisted hashed pacing lanes, with no Keychain read; `nil` for legacy records saved
  /// before `probeKeys` existed (so callers that already loaded the outbound can derive full lanes).
  func persistedPacingKeys(nodeID: String) -> Set<String>? {
    guard let node = catalog.subscriptions.lazy.flatMap(\.nodes).first(where: { $0.id == nodeID }) else { return nil }
    if node.format == "telegram" { return [] }
    return node.probeKeys.map(Set.init)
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
    try JSONEncoder().encode(marker).write(to: transactionURL, options: [.atomic])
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
    try JSONEncoder().encode(marker).write(to: transactionURL, options: [.atomic])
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
    marker.committedSubscriptionsDigest = Self.fileDigest(catalogURL)
    marker.committedRoutingDigest = routing.catalogFileDigest()
    try JSONEncoder().encode(marker).write(to: transactionURL, options: [.atomic])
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

  /// The selected server and a subscription's last one stay. A provider's server is hidden, so that its refresh keeps it out.
  func deleteNode(id: String, expectedRevision: UInt64? = nil, approvedImpact: Bool = false) throws -> [String: Any] {
    try deleteNodes(ids: [id], expectedRevision: expectedRevision, approvedImpact: approvedImpact)
  }

  /// All or none, in one save: the selected server and a subscription's last one stay.
  func deleteNodes(ids: [String], expectedRevision: UInt64? = nil, approvedImpact: Bool = false,
                   preDeleteRewrites: PolicyPreDeleteRewrites? = nil) throws -> [String: Any] {
    try deleteNodes(ids: ids, inTransaction: false, expectedRevision: expectedRevision, approvedImpact: approvedImpact,
                    preDeleteRewrites: preDeleteRewrites)
  }

  /// Durable transactional node deletion: journals prior catalog and rewritten per-app targets before mutating.
  func deleteNodes(ids: [String], perAppTargets: [String: String] = [:],
                   expectedRevision: UInt64? = nil, approvedImpact: Bool = false,
                   preDeleteRewrites: PolicyPreDeleteRewrites? = nil,
                   synchronize: () async throws -> Void) async throws -> [String: Any] {
    guard transaction == nil else { throw SubscriptionError.invalidState }
    let hasPolicy = routing.hasV2PolicyState || preDeleteRewrites != nil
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
    try JSONEncoder().encode(marker).write(to: transactionURL, options: [.atomic])
    transaction = marker
    var synced = false
    do {
      let result = try deleteNodes(ids: ids, inTransaction: true, expectedRevision: expectedRevision, approvedImpact: approvedImpact,
                                   preDeleteRewrites: preDeleteRewrites)
      try await synchronize(); synced = true; try Task.checkCancellation()
      try FileManager.default.removeItem(at: transactionURL); transaction = nil
      return result
    } catch let crash as SimulatedCrashError {
      throw crash
    } catch { try rollbackPublication(recoveringAfterInterruption: synced); throw error }
  }

  private func deleteNodes(ids: [String], inTransaction: Bool, expectedRevision: UInt64? = nil, approvedImpact: Bool = false,
                           preDeleteRewrites: PolicyPreDeleteRewrites? = nil) throws -> [String: Any] {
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
    var mutations: [PolicyCatalogMutation] = []
    for id in ids {
      guard let record = catalog.subscriptions.first(where: { $0.nodes.contains { $0.id == id } }) else {
        throw SubscriptionError.notFound
      }
      let ref = PolicyServerRef(subscriptionId: record.id, nodeId: id)
      mutations.append(record.isLocal == true ? .deleteServer(ref) : .hideServer(ref))
    }
    if routing.hasV2PolicyState {
      try enforceImpactApproval(
        mutations: mutations,
        perAppTargets: [:],
        expectedRevision: expectedRevision,
        approvedImpact: approvedImpact
      )
    } else if let expectedRevision, expectedRevision != coordinatedRevision {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    let previous = catalog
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
    if routing.hasV2PolicyState || preDeleteRewrites != nil {
      let baseRouting: Data
      if let preDeleteRewrites {
        let stageBefore = try routing.beginStaging()
        do {
          try applyPreDeleteRewritesInStaging(preDeleteRewrites, targetRevision: targetRevision)
          baseRouting = try routing.checkpoint()
          try routing.endStaging(stageBefore)
        } catch {
          try? routing.endStaging(stageBefore)
          throw error
        }
      } else {
        baseRouting = try routing.checkpoint()
      }
      let reconciled = try reconcileRoutingCheckpoint(
        nextCatalog: nextCatalog,
        routingCheckpoint: baseRouting,
        mergeEvidence: [:],
        targetRevision: targetRevision
      )
      if inTransaction {
        try routing.restore(reconciled)
        try onTransactionPhase?("afterRoutingWrite")
        catalog = nextCatalog
        try saveCatalog(coordinatedTarget: targetRevision)
        try onTransactionPhase?("afterCatalogWrite")
      } else {
        try commitCoordinatedStores(nextCatalog: nextCatalog, nextRouting: reconciled, targetRevision: targetRevision)
      }
    } else {
      catalog = nextCatalog
      do { try saveCatalog() } catch { catalog = previous; throw error }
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
      let reconciled = try reconcileRoutingCheckpoint(
        nextCatalog: nextCatalog,
        routingCheckpoint: try routing.checkpoint(),
        mergeEvidence: [:],
        targetRevision: targetRevision
      )
      try commitCoordinatedStores(nextCatalog: nextCatalog, nextRouting: reconciled, targetRevision: targetRevision)
    } else {
      catalog = nextCatalog
      do { try saveCatalog() } catch { catalog = previous; throw error }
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
    let previous = catalog
    catalog.subscriptions[index].deviceSalt = UUID().uuidString.lowercased()
    // The next scheduled refresh sends it at once: after a device reply the provider may take this one.
    var schedule = catalog.subscriptions[index].refreshSchedule ?? RefreshSchedule(nextRefreshAt: now())
    schedule.nextRefreshAt = now(); schedule.retryAt = nil
    catalog.subscriptions[index].refreshSchedule = schedule
    do { try saveCatalog() } catch { catalog = previous; throw error }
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
  /// moved to another source since, a publication is open, or nothing is new; true when the catalog changed.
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
    if let formats = page.info["formatLinks"] as? [String: String], !formats.isEmpty {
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
        do { try saveCatalog() } catch { catalog = previous; throw error }
        return
      }
    }
    throw SubscriptionError.notFound
  }

  func configurationRevision(nodeID: String) throws -> String {
    guard let node = catalog.subscriptions.flatMap(\.nodes).first(where: { $0.id == nodeID }) else { throw SubscriptionError.notFound }
    return try nodeRevision(node)
  }

  private func nodeRevision(_ node: SubscriptionNode) throws -> String {
    try nodeRevision(node, scope: revisionScope(subscriptionID: subscriptionID(nodeID: node.id), context: previewContext()))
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
    guard let record = catalog.subscriptions.first(where: { $0.id == ref.subscriptionId }) else { return nil }
    if let node = record.nodes.first(where: { $0.id == ref.nodeId }) {
      return PolicyNodeDependencyInfo(
        outboundRef: node.outboundRef,
        format: node.format ?? "xrayOutbound",
        ipPreference: node.ipPreference ?? "inherit",
        hidden: false,
        identityDigest: node.identityDigest ?? ""
      )
    }
    if let node = record.hiddenNodes?.first(where: { $0.id == ref.nodeId }) {
      return PolicyNodeDependencyInfo(
        outboundRef: node.outboundRef,
        format: node.format ?? "xrayOutbound",
        ipPreference: node.ipPreference ?? "inherit",
        hidden: true,
        identityDigest: node.identityDigest ?? ""
      )
    }
    return nil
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

  func recordSuccess(nodeID: String, revision: String, session: String? = nil) throws {
    guard try configurationRevision(nodeID: nodeID) == revision else { return }
    if let session, catalog.subscriptions.flatMap(\.nodes).first(where: { $0.id == nodeID })?.lastSuccessSession == session { return }
    try editNode(nodeID) {
      $0.lastSuccessAt = now()
      $0.lastSuccessRevision = revision
      $0.lastSuccessSession = session
    }
  }

  private func compiledPreview(node: SubscriptionNode, routes: [String: Any]?) throws -> [String: Any] {
    guard let config = try JSONSerialization.jsonObject(with: readSecret(ref: node.outboundRef)) as? [String: Any] else { throw SubscriptionError.invalidFeed }
    if node.format == "telegram" { return config }
    if let compilePreview { return try compilePreview(config, routes, node.ipPreference) }
    let profile = config["outbounds"] != nil
    var payload: [String: Any] = [profile ? "profile" : "outbound": config, "socksPort": 1080]
    if let routes { payload["routes"] = routes }
    else if !profile { payload["routes"] = ["rules": [], "dnsServers": ["1.1.1.1"], "fallbackAction": "proxy"] }
    let response = try RoutingDomainDecoder.request(profile ? "compileProfile" : "compileOutbound", payload: payload)
    guard let text = response["configUtf8"] as? String,
          let compiled = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else { throw SubscriptionError.invalidFeed }
    return compiled
  }

  /// Compiles every server, which validates a catalog before it is published. A server that compiled with the
  /// same secret, routes and settings is not compiled again, so a refresh or a routing change costs what it changes.
  func validateNodes() throws {
    let context = previewContext() + "\n" + compileContext()
    for source in catalog.subscriptions {
      let scope = try revisionScope(subscriptionID: source.id, context: context)
      var routes: [String: Any]?
      var parsed = false
      for node in source.nodes {
        let key = "\(node.outboundRef)\n\(node.format ?? "")\n\(node.ipPreference ?? "")\n\(scope.key)"
        if validated.contains(key) { continue }
        if !parsed { routes = try routing.previewRoutes(subscriptionID: source.id); parsed = true }
        do { _ = try compiledPreview(node: node, routes: routes) }
        // A catalog restored on another device names servers whose secrets stayed behind. Such a server cannot
        // connect until its subscription refreshes, but it must not refuse every other change until then.
        catch SubscriptionError.keychainFailure where secretIsMissing(ref: node.outboundRef) { continue }
        if validated.count >= 16384 { validated.removeAll() }
        validated.insert(key)
      }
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

  /// Delegates the D-5 handover recomputation to Rust `catalogMutation` (`refreshPlan`) when the selection changed
  /// between the merge and publication.
  private func replacementSelection(old: SubscriptionRecord, candidate record: SubscriptionRecord,
                                    selectionAtMerge: String?) throws -> RefreshSelection {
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
        "currentSelected": catalog.selectedNodeID ?? NSNull(),
        "explicitImport": false,
        "recovery": ["enabled": recovery.enabled, "nodeIds": recovery.nodeIDs, "eligibleElsewhere": eligible],
        "skipped": ["count": 0, "kinds": [] as [String]],
        "providerHideURL": false,
        "previousHideURL": false,
        "previousFormatLinks": [:] as [String: String],
        "feedFormatLinks": [:] as [String: String],
        "migratedUrl": NSNull(),
      ] as [String: Any],
    ])
    let candidates = plan["replacementCandidates"] as? [String] ?? []
    return RefreshSelection(action: .replace, candidates: candidates)
  }

  /// The servers that may replace the selected one `candidate`'s refresh removed, in the shared merge's order (D-5):
  /// recovery's list first when recovery is on, then the subscription's own servers, each still a published tunnel
  /// server. Empty when the refresh kept the selection, or left nothing to hand over to.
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

  func selectedOutboundRef() -> String? {
    guard let selectedNodeID = catalog.selectedNodeID else { return nil }
    return catalog.subscriptions.lazy.flatMap(\.nodes)
      .first(where: { $0.id == selectedNodeID })?.outboundRef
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
      "hasHiddenNode": false,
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
      case .telegram(let value): return try Self.unwrapCapabilityRefusal { try importRequest(Data(value.utf8)) }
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
        telegram[index] = try checkedTelegramURL(value, Self.unwrapCapabilityRefusal { try summary(importedFeed(answer.reply)) }.nodes).absoluteString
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
    var requests: [SubscriptionFeedFetcher.CoreRequest] = []
    let prepared: [Result<(name: String, choices: [String: String]), Error>] = nodes.map { node in
      Result {
        guard let config = node["config"] as? [String: Any], let format = node["format"] as? String,
              let name = node["name"] as? String else { throw SubscriptionError.invalidFeed }
        let content = format == "telegram" ? Data((config["url"] as? String ?? "").utf8) :
          try JSONSerialization.data(withJSONObject: config)
        requests.append(try Self.unwrapCapabilityRefusal { try importRequest(content) })
        return (name, node["groupOverrides"] as? [String: String] ?? [:])
      }
    }
    var replies: [[String: Any]?] = []
    if !requests.isEmpty { replies = try await coreReplies(requests) }
    var next = replies.makeIterator()
    return prepared.map { item in
      Result {
        let (name, choices) = try item.get()
        let parsed = try Self.unwrapCapabilityRefusal { try summary(importedFeed(next.next() ?? nil)) }.nodes
        guard parsed.count == 1 else { throw SubscriptionError.invalidFeed }
        var result = ParsedNode(name: try storedName(name), protocolName: parsed[0].protocolName,
          transport: parsed[0].transport, security: parsed[0].security, outbound: parsed[0].outbound,
          format: parsed[0].format, groups: parsed[0].groups, serverRouting: parsed[0].serverRouting)
        guard choices.allSatisfy({ name, choice in result.groups?.contains(where: { $0.name == name && $0.options.contains(choice) }) == true }) else {
          throw SubscriptionError.invalidFeed
        }
        if !choices.isEmpty { result = try Self.unwrapCapabilityRefusal { try applyingGroups(result, selections: choices) } }
        return result
      }
    }
  }

  private static func stripNulls(_ value: Any) -> Any {
    if let dict = value as? [String: Any] {
      var out: [String: Any] = [:]
      out.reserveCapacity(dict.count)
      for (k, v) in dict where !(v is NSNull) { out[k] = stripNulls(v) }
      return out
    }
    if let array = value as? [Any] {
      return array.map(stripNulls)
    }
    return value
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
      value["config"] = Self.stripNulls(config)
      if let overrides = node.groupOverrides, !overrides.isEmpty { value["groupOverrides"] = overrides }
      if let pref = node.ipPreference { value["ipPreference"] = pref }
      if node.manualName != nil { value["providerName"] = node.name }
      if node.favorite == true { value["favorite"] = true }
    }
    return value
  }

  /// Normalized validated Backup v2 DTO sanitized by Rust `sanitizeCatalogBackupV2` (Plan §3.4).
  func backupCatalogV2() throws -> (document: [String: Any], excluded: [[String: String]], counts: [String: Any]) {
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
    return (normalized, excludedList, counts)
  }

  /// Seals the normalized backup using v1 when no v2 policy state is present, or v2 otherwise (Plan §3.4).
  func sealBackup(password: String, forceV2: Bool = false) throws -> (text: String, version: Int, excluded: [[String: String]], counts: [String: Any]?) {
    if routing.hasV2PolicyState || forceV2 {
      let backup = try backupCatalogV2()
      let text = try CatalogBackupEnvelope.seal(document: backup.document, password: password, version: 2)
      return (text, 2, backup.excluded, backup.counts)
    }
    let backup = try backupCatalog()
    let text = try CatalogBackupEnvelope.seal(document: backup.document, password: password, version: 1)
    return (text, 1, backup.excluded, nil)
  }

  static func openBackup(text: String, password: String) throws -> (version: Int, catalog: [String: Any]) {
    try CatalogBackupEnvelope.open(text: text, password: password)
  }

  // The existing durable journal covers both catalog files. All restored IDs
  // and secret references are fresh, so trust decisions cannot carry across.
  /// [perAppServerIDs] are the servers per-app targets name; one the backup holds under another ID is
  /// found again by its configuration.
  func beginBackupRestore(_ payload: [String: Any], expectedVersion: Int? = nil, perAppServerIDs: Set<String> = []) async throws -> [String: Any] {
    guard transaction == nil, !publicationRecoveryRequired, !runtimeReconciliationRequired,
          externalActiveSecretRefs.isEmpty else { throw SubscriptionError.invalidState }
    guard let verNum = payload["version"] as? NSNumber,
          CFGetTypeID(verNum) != CFBooleanGetTypeID(),
          verNum.doubleValue == Double(verNum.intValue) else {
      throw SubscriptionError.invalidFeed
    }
    let catalogVersion = verNum.intValue
    guard catalogVersion == 1 || catalogVersion == 2 else {
      throw SubscriptionError.invalidFeed
    }
    if let expectedVersion, catalogVersion != expectedVersion {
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
          !runtimeReconciliationRequired, externalActiveSecretRefs.isEmpty else { throw SubscriptionError.invalidState }
    var nextParsed = parsed.makeIterator()
    cancelRefreshes()
    let previous = catalog
    let targetRevision = coordinatedRevision + 1
    typealias PreparedNode = (oldID: String, raw: [String: Any], parsed: ParsedNode)
    typealias PreparedSource = (oldID: String, name: String, raw: [String: Any], rawNodes: [[String: Any]], shown: [PreparedNode], hidden: [PreparedNode])
    func unpackNodes(_ rawNodes: [[String: Any]]) throws -> [PreparedNode] {
      try rawNodes.map { raw in
        guard let oldNodeID = raw["id"] as? String, let node = try nextParsed.next()?.get() else { throw SubscriptionError.invalidFeed }
        return (oldNodeID, raw, node)
      }
    }
    let preparedSources: [PreparedSource] = try sources.map { source in
      guard let oldID = source["id"] as? String, let name = source["name"] as? String else { throw SubscriptionError.invalidFeed }
      let rawNodes = source["nodes"] as? [[String: Any]] ?? []
      return (oldID, try storedName(name), source, rawNodes, try unpackNodes(rawNodes),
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
        ["id": s.oldID, "isLocal": (s.raw["url"] as? String) == nil, "manualRouting": s.raw["manualRouting"] as? Bool == true,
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
        let node = item.parsed
        let ref = "subscription.\(id).node.\(UUID().uuidString.lowercased())"
        try storeSecret(node.outbound, ref: ref); refs.append(ref)
        let provider = try (item.raw["providerName"] as? String).map(storedName)
        let digests = try computeNodeDigests([(node.format, node.outbound)]).first
        let chained = node.format == "telegram" ? false :
          ((try? JSONSerialization.jsonObject(with: node.outbound) as? [String: Any]).map(Self.outboundDialsThrough) ?? false)
        return SubscriptionNode(id: nodeID, name: provider ?? node.name, protocolName: node.protocolName,
          transport: node.transport, security: node.security, outboundRef: ref, format: node.format,
          groups: node.groups, groupOverrides: item.raw["groupOverrides"] as? [String: String],
          ipPreference: item.raw["ipPreference"] as? String, favorite: item.raw["favorite"] as? Bool == true ? true : nil,
          manualName: provider == nil ? nil : node.name, probeKeys: probeKeys(outbound: node.outbound).sorted(),
          serverRouting: node.serverRouting, identityDigest: digests?.identity,
          stableIdentityDigest: digests?.stable, chainedOutbound: chained)
      }
    }
    do {
      for source in preparedSources {
        guard let id = plan.sourceIDMap[source.oldID] else { throw SubscriptionError.invalidFeed }
        let nodes = try restoreNodes(source.shown, subscriptionID: id)
        let hidden = try restoreNodes(source.hidden, subscriptionID: id)
        let remote = source.raw["url"] as? String
        let data = try remote.map { Data((source.raw["shareLink"] as? String ?? $0).utf8) } ??
          JSONSerialization.data(withJSONObject: ["elarniLocalNodes": source.rawNodes])
        let ref = "subscription.\(id).source"
        try storeSecret(data, ref: ref); refs.append(ref)
        var metadata = ProviderMetadata()
        if remote == nil { metadata.hideURL = false }
        records.append(SubscriptionRecord(id: id, manualName: source.name, providerName: source.name,
          sourceRef: ref, status: remote == nil ? "ready" : "approval_required", nodes: nodes,
          metadata: metadata, preferredFormat: "source", isLocal: remote == nil,
          fallbackHosts: source.raw["fallbackHosts"] as? [String], fetchOptions: source.raw["fetchOptions"] as? [String: String],
          hiddenNodes: hidden.isEmpty ? nil : hidden))
      }
      let stagedRouting = try routing.stageBackup(routes, routeIDs: plan.routeIDMap, routeProviderMap: plan.routeProviderMap,
        assignments: plan.assignments, manualRoutingSourceIDs: plan.manualRoutingSourceIDs)
      let marker = RefreshTransaction(schemaVersion: 2, subscriptions: try JSONEncoder().encode(previous),
        routing: try routing.checkpoint(), subscriptionID: "", approvedChain: [], candidateSecretRefs: refs,
        catalogReplacement: true, baseRevision: coordinatedRevision, targetRevision: targetRevision,
        phase: "prepared", touchesApprovalChain: false)
      try JSONEncoder().encode(marker).write(to: transactionURL, options: [.atomic])
      transaction = marker
      try routing.restore(stagedRouting)
      try onTransactionPhase?("afterRoutingWrite")
      catalog = SubscriptionCatalog(schemaVersion: 1, subscriptions: records,
        selectedNodeID: plan.selectedNodeID, installationID: previous.installationID)
      try saveCatalog(coordinatedTarget: targetRevision)
      try onTransactionPhase?("afterCatalogWrite")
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
          !runtimeReconciliationRequired, externalActiveSecretRefs.isEmpty else { throw SubscriptionError.invalidState }
    // Evaluate device-class policy budget for every assigned & enabled restored policy BEFORE writing secrets or stores (Plan §2.2, §3.4).
    var parsedNodeBytes: [PolicyServerRef: UInt64] = [:]
    var backupServersPayload: [[String: Any]] = []
    var budgetIter = parsed.makeIterator()
    for source in sources {
      guard let subID = source["id"] as? String else { throw SubscriptionError.invalidFeed }
      let sourceLabel = (source["name"] as? String) ?? (source["providerName"] as? String) ?? subID
      let shownRaw = source["nodes"] as? [[String: Any]] ?? []
      let hiddenRaw = source["hiddenNodes"] as? [[String: Any]] ?? []
      for (isHidden, list) in [(false, shownRaw), (true, hiddenRaw)] {
        for raw in list {
          guard let nodeID = raw["id"] as? String, let nextResult = budgetIter.next() else { throw SubscriptionError.invalidFeed }
          let node = try nextResult.get()
          parsedNodeBytes[PolicyServerRef(subscriptionId: subID, nodeId: nodeID)] = UInt64(node.outbound.count)
          let chained = node.format == "telegram" ? false :
            ((try? JSONSerialization.jsonObject(with: node.outbound) as? [String: Any]).map(Self.outboundDialsThrough) ?? false)
          let eligibility: String
          if node.format == "telegram" { eligibility = "telegram" }
          else if chained { eligibility = "chained" }
          else { eligibility = "eligible" }
          backupServersPayload.append([
            "server": ["subscriptionId": subID, "nodeId": nodeID],
            "label": (raw["name"] as? String) ?? node.name,
            "sourceLabel": sourceLabel,
            "hidden": isHidden,
            "eligibility": eligibility,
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
      guard let normalizedProfile = decoded.profile, let model = decoded.routeModel else {
        throw SubscriptionError.invalidFeed
      }
      let normalizedData = try JSONSerialization.data(withJSONObject: normalizedProfile, options: [.sortedKeys])
      let normalizedJSON = String(decoding: normalizedData, as: UTF8.self)
      let overview = try RoutingDomainDecoder.validateAndResolvePolicy(
        profileJSON: normalizedJSON,
        policy: policy,
        catalog: backupExplainCatalog,
        managedLists: [:],
        validationMode: "trustedRepair"
      )
      let routeModelBytes = try RoutingStore.effectiveRouteModelBytes(
        profile: normalizedProfile,
        legacyModel: model,
        policy: policy,
        managedLists: [:],
        overview: overview
      )
      try enforcePolicyBudget(
        policy: policy,
        groups: policyGroups,
        routeModelBytes: routeModelBytes,
        serverConfigBytes: parsedNodeBytes
      )
    }
    var nextParsed = parsed.makeIterator()
    cancelRefreshes()
    let previous = catalog
    let targetRevision = coordinatedRevision + 1
    var records: [SubscriptionRecord] = [], refs: [String] = []
    var outbounds: [String: Data] = [:]
    var evidenceByServer: [PolicyServerRef: PolicyBindingEvidence] = [:]
    func restoreNodesV2(_ rawNodes: [[String: Any]], subscriptionID id: String) throws -> [SubscriptionNode] {
      try rawNodes.map { raw in
        let result = nextParsed.next()
        guard let nodeID = raw["id"] as? String else { throw SubscriptionError.invalidFeed }
        guard let node = try result?.get() else { throw SubscriptionError.invalidFeed }
        outbounds[nodeID] = node.outbound
        let ref = "subscription.\(id).node.\(UUID().uuidString.lowercased())"
        try storeSecret(node.outbound, ref: ref); refs.append(ref)
        let provider = try (raw["providerName"] as? String).map(storedName)
        guard let digest = try computeNodeDigests([(node.format, node.outbound)]).first else {
          throw SubscriptionError.invalidFeed
        }
        let chained = node.format == "telegram" ? false :
          ((try? JSONSerialization.jsonObject(with: node.outbound) as? [String: Any]).map(Self.outboundDialsThrough) ?? false)
        let restored = SubscriptionNode(id: nodeID, name: provider ?? node.name, protocolName: node.protocolName,
          transport: node.transport, security: node.security, outboundRef: ref, format: node.format,
          groups: node.groups, groupOverrides: raw["groupOverrides"] as? [String: String],
          ipPreference: raw["ipPreference"] as? String, favorite: raw["favorite"] as? Bool == true ? true : nil,
          manualName: provider == nil ? nil : node.name, probeKeys: probeKeys(outbound: node.outbound).sorted(),
          serverRouting: node.serverRouting, identityDigest: digest.identity,
          stableIdentityDigest: digest.stable, chainedOutbound: chained)
        let serverRef = PolicyServerRef(subscriptionId: id, nodeId: nodeID)
        evidenceByServer[serverRef] = PolicyBindingEvidence(
          server: serverRef,
          identityDigest: digest.identity,
          stableIdentityDigest: digest.stable,
          label: restored.displayName
        )
        return restored
      }
    }
    do {
      for source in sources {
        guard let id = source["id"] as? String, let name = source["name"] as? String else { throw SubscriptionError.invalidFeed }
        let rawNodes = source["nodes"] as? [[String: Any]] ?? []
        let nodes = try restoreNodesV2(rawNodes, subscriptionID: id)
        let hidden = try restoreNodesV2(source["hiddenNodes"] as? [[String: Any]] ?? [], subscriptionID: id)
        let remote = source["url"] as? String
        let data = try remote.map { Data((source["shareLink"] as? String ?? $0).utf8) } ??
          JSONSerialization.data(withJSONObject: ["elarniLocalNodes": rawNodes])
        let ref = "subscription.\(id).source"
        try storeSecret(data, ref: ref); refs.append(ref)
        var metadata = ProviderMetadata()
        if remote == nil { metadata.hideURL = false }
        records.append(SubscriptionRecord(id: id, manualName: try storedName(name), providerName: try storedName(name),
          sourceRef: ref, status: remote == nil ? "ready" : "approval_required", nodes: nodes,
          metadata: metadata, preferredFormat: "source", isLocal: remote == nil,
          fallbackHosts: source["fallbackHosts"] as? [String], fetchOptions: source["fetchOptions"] as? [String: String],
          hiddenNodes: hidden.isEmpty ? nil : hidden))
      }
      var initialBindings: [TrackedPolicyBinding] = []
      for group in policyGroups {
        for (idx, member) in group.members.enumerated() {
          if let ev = evidenceByServer[member.server] {
            initialBindings.append(TrackedPolicyBinding(
              locator: .groupMember(groupId: group.id, memberId: member.id),
              evidence: ev,
              wasSelected: group.selectedMemberId == member.id,
              memberIndex: idx
            ))
          }
        }
      }
      for entry in routes {
        guard let routeID = entry["id"] as? String, let rawPolicy = entry["policy"] else { continue }
        let policy = try RoutingDomainDecoder.decodeJSONObject(RoutingPolicyDocument.self, from: rawPolicy)
        for rule in policy.rules {
          switch rule {
          case .custom(let rid, _, _, .server(let ref)):
            if let ev = evidenceByServer[ref] {
              initialBindings.append(TrackedPolicyBinding(locator: .customRule(profileId: routeID, ruleId: rid), evidence: ev))
            }
          case .managed(let sid, .server(let ref)):
            if let ev = evidenceByServer[ref] {
              initialBindings.append(TrackedPolicyBinding(locator: .managedRule(profileId: routeID, sourceId: sid), evidence: ev))
            }
          default: break
          }
        }
      }
      let stagedRouting = try routing.stageBackupV2(
        routes: routes,
        assignments: assignments,
        policyGroups: policyGroups,
        bindings: initialBindings,
        manual: sources.filter { $0["manualRouting"] as? Bool == true }.compactMap { $0["id"] as? String },
        revision: targetRevision
      )
      let marker = RefreshTransaction(schemaVersion: 2, subscriptions: try JSONEncoder().encode(previous),
        routing: try routing.checkpoint(), subscriptionID: "", approvedChain: [], candidateSecretRefs: refs,
        catalogReplacement: true, baseRevision: coordinatedRevision, targetRevision: targetRevision,
        phase: "prepared", touchesApprovalChain: false)
      try JSONEncoder().encode(marker).write(to: transactionURL, options: [.atomic])
      transaction = marker
      try routing.restore(stagedRouting)
      try onTransactionPhase?("afterRoutingWrite")
      catalog = SubscriptionCatalog(schemaVersion: 1, subscriptions: records,
        selectedNodeID: backup["selectedNodeId"] as? String, installationID: previous.installationID,
        catalogRevision: targetRevision)
      try saveCatalog(coordinatedTarget: targetRevision)
      try onTransactionPhase?("afterCatalogWrite")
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
    if !retiredToClean.isEmpty {
      let activeExternal = externalActiveSecretRefs
      var deleted: Set<String> = []
      for ref in retiredToClean where !activeExternal.contains(ref) {
        if tryDeleteSecret(ref) { deleted.insert(ref) }
      }
      if !deleted.isEmpty {
        let remaining = (catalog.detachedRetiredSecretRefs ?? []).filter { !deleted.contains($0) }
        catalog.detachedRetiredSecretRefs = remaining.isEmpty ? nil : remaining
        try? saveCatalog(bumpCoordinated: false)
      }
    }
  }

  /// The record a refresh (`merge` set) or a group choice (`merge` nil, every server keeps its place and ID)
  /// publishes. A refresh pairs its servers through `subscriptionMerge` and plans user-field preservation,
  /// revision retention, provider metadata, format links, and selection handover through `catalogMutation` (`refreshPlan`).
  private func buildReplacement(
    old: SubscriptionRecord,
    parsed: [ParsedNode],
    metadata: ProviderMetadata?,
    links: ProviderLinks,
    title: String?,
    previousTitle: String? = nil,
    finalURL: URL,
    data: Data,
    notices: [String] = [],
    merge: MergeInput?
  ) throws -> (record: SubscriptionRecord, newSecretRefs: [String], merge: MergeDecision?) {
    var oldConfigurations: [String: Data] = [:]
    var decision: MergeDecision?
    var metadata = metadata
    var links = links
    var positionIDs = Array(repeating: "", count: parsed.count)
    var reserveAnswer: [String: [Int]]?
    var refs: [String] = []
    var nodes: [SubscriptionNode] = []
    var hidden: [SubscriptionNode] = []
    var evidenceByNodeID: [String: MergeNodeEvidenceRecord] = [:]
    let groupCap = trustedPolicyGroupImportVersion
    do {
      if let merge {
        var previous: [[String: Any]] = []
        var previousPlanNodes: [[String: Any]] = []
        let hiddenOld = Set((old.hiddenNodes ?? []).map(\.id))
        // Hidden servers are matched too, so that a refresh keeps them out.
        for node in old.allNodes {
          // A server whose secret is gone (a lost Keychain item) still pairs by its name, with an empty config, and the
          // refresh stores a new secret for it; a Keychain that cannot be read fails the refresh.
          var config: [String: Any] = [:]
          if let stored = try storedSecret(ref: node.outboundRef) {
            guard let decoded = try JSONSerialization.jsonObject(with: stored) as? [String: Any] else { throw SubscriptionError.invalidFeed }
            config = decoded
          }
          let isHidden = hiddenOld.contains(node.id)
          var entry: [String: Any] = ["id": node.id, "format": node.format ?? "", "config": config, "name": node.name,
            "hidden": isHidden, "groupOverrides": node.groupOverrides ?? [:]]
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
        let recovery = recovery()
        let elsewhere = Set(catalog.subscriptions.filter { $0.id != old.id }
          .flatMap { $0.nodes.filter { $0.format != "telegram" }.map(\.id) })
        // A server whose secret is missing (a restored catalog's, from another device) cannot take over. The recovery
        // list is short, so asking the Keychain for each costs little.
        let eligible = recovery.nodeIDs.filter { id in
          guard elsewhere.contains(id), let ref = try? outboundRef(nodeID: id) else { return false }
          return ((try? storedSecret(ref: ref)) ?? nil) != nil
        }
        var request: [String: Any] = ["previous": previous, "imported": imported,
          "importSkipped": ["count": merge.skippedCount, "kinds": merge.skippedKinds],
          "automation": ["enabled": recovery.enabled, "nodeIDs": recovery.nodeIDs, "eligibleElsewhere": eligible],
          "explicitImport": merge.explicitImport, "now": now().timeIntervalSince1970,
          "policyVersion": 1, "policyGroupImportVersion": groupCap]
        // The feed's reserve policy, and the automatic entry of the last one.
        if let reserve = merge.reserve { request["reserve"] = reserve }
        if let anchor = old.reserve?.primary.first, providerGroup(nodeID: anchor)?.subscriptionID == old.id {
          request["previousAnchor"] = anchor
        }
        let reply = try MergeDecision.merge(request, selected: catalog.selectedNodeID)
        // Every server refused is a failed refresh, not an empty subscription (M-13).
        if reply.status == ELARNI_STATUS_UNSUPPORTED_VERSION ||
           reply.response?["code"] as? String == "policy_strategy_unsupported" ||
           reply.response?["code"] as? String == "policy_runtime_unsupported" {
          throw Self.capabilityRefusal()
        }
        if reply.status == ELARNI_STATUS_COMPILE_ERROR {
          _ = try Self.catalogMutation([
            "op": "refreshPlan",
            "outcome": "allRefused",
            "expectedRevision": 0,
            "currentRevision": 0,
          ])
          throw merge.refused.isEmpty ? SubscriptionError.invalidFeed : SubscriptionError.incompatibleProfile(
            "The profile contains an invalid or unsupported routing graph, dependency, or endpoint. The entire import was rejected.")
        }
        guard reply.status == ELARNI_STATUS_OK, let response = reply.response,
              response["policyVersion"] as? Int == 1,
              let merged = response["nodes"] as? [[String: Any]], merged.count == parsed.count else { throw SubscriptionError.invalidFeed }
        var configByPosition: [Int: Data] = [:]
        var mergeMetaByPosition: [Int: (previousID: String?, matchQuality: String?, ambiguous: Bool, unchanged: Bool,
                                        identityDigest: String?, stableIdentityDigest: String?)] = [:]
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
            node["identityDigest"] as? String,
            node["stableIdentityDigest"] as? String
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
        reserveAnswer = response["reserve"] as? [String: [Int]]
        let mergeSelection = response["selection"] as? [String: Any] ?? ["action": "keep", "candidates": [] as [[String: Any]]]
        let plan = try Self.catalogMutation([
          "op": "refreshPlan",
          "outcome": "feed",
          "expectedRevision": Int(durableEditRevision),
          "currentRevision": Int(durableEditRevision),
          "feed": [
            "importedCount": parsed.count + merge.refused.count,
            "notices": notices,
            "previousNodes": previousPlanNodes,
            "mergedNodes": mergedPlanNodes,
            "newNodeIds": newNodeIDs,
            "mergeSelection": mergeSelection,
            "selectionAtMerge": catalog.selectedNodeID ?? NSNull(),
            "currentSelected": catalog.selectedNodeID ?? NSNull(),
            "explicitImport": merge.explicitImport,
            "recovery": ["enabled": recovery.enabled, "nodeIds": recovery.nodeIDs, "eligibleElsewhere": eligible],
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
        if plan["hideURL"] as? Bool == true {
          if metadata == nil { metadata = ProviderMetadata() }
          metadata?.hideURL = true
        } else if metadata != nil {
          metadata?.hideURL = false
        }
        if let count = plan["skippedServers"] as? Int, count > 0 {
          if metadata == nil { metadata = ProviderMetadata() }
          metadata?.skippedServers = count
          metadata?.skippedKinds = plan["skippedKinds"] as? String ?? ""
        }
        if let formatLinks = plan["formatLinks"] as? [String: String] {
          for format in ["raw", "json", "clash"] {
            if let link = formatLinks[format] { links.urls[format] = link }
          }
        }
        let previousByID = Dictionary(uniqueKeysWithValues: old.allNodes.map { ($0.id, $0) })
        for nodePlan in nodePlans {
          guard let position = nodePlan["position"] as? Int, parsed.indices.contains(position),
                let nodeID = nodePlan["id"] as? String,
                let feedIndex = nodePlan["feedIndex"] as? Int,
                let providerName = nodePlan["providerName"] as? String else { throw SubscriptionError.invalidFeed }
          positionIDs[position] = nodeID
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
            try storeSecret(parsedNode.outbound, ref: ref)
            refs.append(ref)
          }
          let planFavorite = nodePlan["favorite"] as? Bool == true
          let lastSuccessAt: Date? = (nodePlan["lastSuccessAt"] as? Double).map {
            previous?.lastSuccessAt ?? Date(timeIntervalSince1970: $0)
          }
          let decodedObj = parsedNode.format == "telegram" ? nil : (try? JSONSerialization.jsonObject(with: parsedNode.outbound) as? [String: Any])
          let chained = decodedObj.map(Self.outboundDialsThrough) ?? false
          let meta = mergeMetaByPosition[position]
          if let quality = meta?.matchQuality {
            evidenceByNodeID[nodeID] = MergeNodeEvidenceRecord(
              previousNodeID: meta?.previousID,
              matchQuality: quality,
              ambiguous: meta?.ambiguous == true,
              unchanged: meta?.unchanged == true
            )
          }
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
            probeKeys: probeKeys(outbound: parsedNode.outbound).sorted(),
            feedIndex: feedIndex,
            serverRouting: parsedNode.serverRouting,
            identityDigest: meta?.identityDigest,
            stableIdentityDigest: meta?.stableIdentityDigest,
            chainedOutbound: chained
          )
          if nodePlan["hidden"] as? Bool == true { hidden.append(node) } else { nodes.append(node) }
        }
        let mergeDecision = MergeDecision(selected: catalog.selectedNodeID)
        if let actionRaw = plan["selectedAction"] as? String,
           let action = RefreshSelection.Action(rawValue: actionRaw) {
          let candidates = plan["replacementCandidates"] as? [String] ?? []
          mergeDecision.selection = RefreshSelection(action: action, candidates: candidates)
        }
        decision = mergeDecision
      } else {
        guard old.nodes.count == parsed.count else { throw SubscriptionError.invalidState }
        for node in old.nodes { oldConfigurations[node.id] = try runtimeConfiguration(readSecret(ref: node.outboundRef)) }
        let digests = try computeNodeDigests(parsed.map { ($0.format, $0.outbound) })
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
          let chained = decodedObj.map(Self.outboundDialsThrough) ?? false
          let digest = digests.indices.contains(position) ? digests[position] : nil
          evidenceByNodeID[previous.id] = MergeNodeEvidenceRecord(
            previousNodeID: previous.id,
            matchQuality: "exact",
            ambiguous: false,
            unchanged: ref == previous.outboundRef
          )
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
            probeKeys: probeKeys(outbound: parsedNode.outbound).sorted(),
            feedIndex: position,
            serverRouting: parsedNode.serverRouting,
            identityDigest: digest?.identity,
            stableIdentityDigest: digest?.stable,
            chainedOutbound: chained
          ))
        }
      }
      if let decision { decision.nodeEvidence = evidenceByNodeID }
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
      let hiddenNodes = merge == nil ? old.hiddenNodes ?? [] : hidden
      // The provider's reserve policy, by server; each refresh replaces it, and a group choice keeps it.
      let reserve = merge == nil ? old.reserve : reserveAnswer.flatMap { answer -> ProviderReserve? in
        func ids(_ key: String) -> [String]? {
          let places = answer[key] ?? []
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
          contentDigest: Data(SHA256.hash(data: data)).base64EncodedString(),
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
    let accepted = supplied.filter { RoutingDomainDecoder.canonicalImport($0) != nil }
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
    systemResolverDNS: Bool, fallbackURL: String?, skippedCount: Int, skippedKinds: String, notices: [String])

  /// A feed's servers. `sourceURL` names the feed a refresh fetched; the core then returns a public feed's message
  /// lines ("📊 10GB left", "Device limit reached") as `notices` instead of servers. An import without it, such as a
  /// link pasted by hand, has none. Servers the compiler refuses are left out and counted with the importer's own.
  func parseImport(_ data: Data, sourceURL: String? = nil) throws -> ParsedImport {
    try Self.unwrapCapabilityRefusal {
      try summary(importedFeed(importRequest(data, sourceURL: sourceURL).envelopeNow()))
    }
  }

  /// parseImport for an operation that may wait: the Mac app awaits its helper off the main actor.
  private func importProfiles(_ data: Data) async throws -> ParsedImport {
    let feed = try await readImport(data)
    return try summary(feed)
  }

  private func summary(_ imported: ImportedFeed) throws -> ParsedImport {
    // With nothing left the import fails, for the reason the members were refused.
    if imported.nodes.isEmpty, let refusal = imported.refusal { throw refusal }
    var kinds: [String] = []
    for kind in imported.importSkippedKinds + imported.refused.map(\.kind) where !kind.isEmpty && !kinds.contains(kind) && kinds.count < 5 {
      kinds.append(kind)
    }
    return (imported.nodes, imported.directives, imported.hideURL, imported.newSourceURL, imported.systemResolverDNS,
      imported.fallbackURL, imported.importSkippedCount + imported.refused.count, kinds.joined(separator: ", "), imported.notices)
  }

  /// Each request's envelope in order, nil where the core gave none. iOS answers in process on the main actor, as it
  /// always has, so nothing runs between an operation's reading the catalog and changing it. The Mac app awaits one
  /// helper launch off the main actor; the operation then checks that what it read still stands.
  private func coreReplies(_ requests: [SubscriptionFeedFetcher.CoreRequest]) async throws -> [[String: Any]?] {
#if os(iOS)
    return requests.map { $0.envelopeNow() }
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

  private static let unsupportedClashGroupsMessage =
    "This Clash profile contains invalid or unsupported options. Use the provider’s Xray JSON format for advanced groups, rules, or DNS."

  private static func capabilityRefusal() -> CapabilityRefusalError {
    CapabilityRefusalError(publicError: .incompatibleProfile(Self.unsupportedClashGroupsMessage))
  }

  private static func unwrapCapabilityRefusal<T>(_ body: () throws -> T) throws -> T {
    do { return try body() } catch let refusal as CapabilityRefusalError { throw refusal.publicError }
  }

  private static func isF7CapabilityRefusalDetail(_ detail: String) -> Bool {
    let lower = detail.lowercased()
    if lower.contains("clash automatic group") ||
       lower.contains("invalid or unsupported elarnigroups") ||
       lower.contains("unsupported policygroupimportversion") ||
       lower.contains("clash_probe_url_consent_required") ||
       lower.contains("automatic group") ||
       lower.contains("unsupported clash group field interval") ||
       lower.contains("unsupported clash group field tolerance") ||
       lower.contains("unsupported clash group field url") {
      return true
    }
    let topPrefix = "unsupported clash top-level field "
    if let range = lower.range(of: topPrefix) {
      let field = lower[range.upperBound...].trimmingCharacters(in: .whitespaces)
        .split { $0 == " " || $0 == ":" }.first.map(String.init) ?? ""
      return ["policygroupimportversion", "allowbuiltinprobesubstitution", "elarnipolicy",
              "policymanifest", "proxy-providers", "rule-providers"].contains(field)
    }
    return false
  }

  private static func hasAutomaticProfileGroups(_ config: [String: Any]) -> Bool {
    guard let groups = config["elarniGroups"] as? [[String: Any]] else { return false }
    return groups.contains { group in
      if let kind = group["type"] as? String, !kind.isEmpty, kind != "select" { return true }
      if group["intervalSeconds"] != nil || group["toleranceMs"] != nil { return true }
      return false
    }
  }

  /// The core request that reads a feed. `headers`, the response's, ask it for what the provider said (`provider`);
  /// a refresh sends them, an import by hand does not. Always attaches host-computed `policyGroupImportVersion` (Plan §3.7 F7).
  private func importRequest(_ data: Data, sourceURL: String? = nil, headers: [String: String]? = nil) throws
    -> SubscriptionFeedFetcher.CoreRequest {
    guard let text = String(data: data, encoding: .utf8) else {
      throw SubscriptionError.invalidFeed
    }
    let groupCap = trustedPolicyGroupImportVersion
    if RoutingDomainDecoder.containsForgedPolicyGroupImportVersion(text) ||
       (groupCap == 0 && RoutingDomainDecoder.containsAutomaticElarniGroupsJSON(text)) {
      throw Self.capabilityRefusal()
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
      let replies = try await coreReplies([request])
      return try importedFeed(replies[0], rawInputText: String(data: data, encoding: .utf8))
    } catch let refusal as CapabilityRefusalError where !preserveCapabilityRefusal {
      throw refusal.publicError
    }
  }

  /// The core's reply to importClientProfiles; nil when it gave none.
  private func importedFeed(_ envelope: [String: Any]?, rawInputText: String? = nil) throws -> ImportedFeed {
    guard let envelope else { throw SubscriptionError.invalidFeed }
    guard envelope["success"] as? Bool == true else {
      // Core errors may include provider-controlled keys or credentials. Only
      // fixed descriptions cross the UI boundary. The Mac helper names the kind of refusal in `category`;
      // the core iOS links gives its own text.
      let detail = envelope["error"] as? String ?? ""
      let category = envelope["category"] as? String
      if detail == "unencrypted_server" { throw SubscriptionError.unencryptedServer }
      let rawHasF7 = rawInputText.map {
        RoutingDomainDecoder.containsForgedPolicyGroupImportVersion($0) ||
        (trustedPolicyGroupImportVersion == 0 && (
          RoutingDomainDecoder.containsAutomaticElarniGroupsJSON($0) ||
          RoutingDomainDecoder.containsDisabledClashGroupsYAML($0)
        ))
      } ?? false
      if Self.isF7CapabilityRefusalDetail(detail) || rawHasF7 {
        throw Self.capabilityRefusal()
      }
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
    feed.systemResolverDNS = imported["systemResolverDNS"] as? Bool == true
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
      let groupCap = trustedPolicyGroupImportVersion
      if groupCap == 0 && Self.hasAutomaticProfileGroups(config) {
        throw Self.capabilityRefusal()
      }
      let compiledReply = try RoutingDomainDecoder.requestStatus("compileProfile", payload: [
        "profile": config, "socksPort": 1080, "policyVersion": 1, "policyGroupImportVersion": groupCap,
      ])
      if compiledReply.status != ELARNI_STATUS_OK || compiledReply.response?["policyVersion"] as? Int != 1 {
        let code = compiledReply.response?["code"] as? String
        if compiledReply.status == ELARNI_STATUS_UNSUPPORTED_VERSION ||
           code == "policy_strategy_unsupported" || code == "policy_runtime_unsupported" {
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

  private static func hasServerRouting(_ config: [String: Any]) -> Bool {
    let routing = config["routing"] as? [String: Any]
    let rules = routing?["rules"] as? [Any] ?? []
    let outbounds = config["outbounds"] as? [[String: Any]] ?? []
    let firstProtocol = (outbounds.first?["protocol"] as? String)?.lowercased()
    return !rules.isEmpty || outbounds.count > 1 || firstProtocol == "freedom" || firstProtocol == "blackhole"
  }

  private func profileGroups(_ config: [String: Any]) throws -> [ProfileGroupSelection]? {
    guard let groups = config["elarniGroups"] else { return nil }
    return try JSONDecoder().decode([ProfileGroupSelection].self, from: JSONSerialization.data(withJSONObject: groups))
  }

  private func applyingGroups(_ node: ParsedNode, selections: [String: String]) throws -> ParsedNode {
    guard node.format == "xrayProfile",
          var config = try JSONSerialization.jsonObject(with: node.outbound) as? [String: Any],
          var groups = config["elarniGroups"] as? [[String: Any]] else { return node }
    for index in groups.indices {
      if let name = groups[index]["name"] as? String, let choice = selections[name],
         let options = groups[index]["options"] as? [String], options.contains(choice) { groups[index]["selected"] = choice }
    }
    config["elarniGroups"] = groups
    let groupCap = trustedPolicyGroupImportVersion
    if groupCap == 0 && Self.hasAutomaticProfileGroups(config) {
      throw Self.capabilityRefusal()
    }
    let reply = try RoutingDomainDecoder.requestPolicy("compileProfile", payload: [
      "profile": config, "socksPort": 1080, "policyVersion": 1, "policyGroupImportVersion": groupCap,
    ])
    guard reply["policyVersion"] as? Int == 1 else {
      throw Self.capabilityRefusal()
    }
    var updated = node
    updated.outbound = try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys])
    updated.groups = try profileGroups(config)
    updated.serverRouting = Self.hasServerRouting(config)
    return updated
  }

  func setNodeIPPreference(nodeID: String, preference: String?) async throws -> SubscriptionOperationResult {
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
      expectedRevision: durableEditRevision, routingContent: nil,
      approvedChain: try readApprovalChain(subscriptionID: record.id)))
    return SubscriptionOperationResult(snapshot: snapshot(), removedSelection: false, warning: nil)
  }

  func selectProfileGroup(nodeID: String, group: String, choice: String) async throws -> SubscriptionOperationResult {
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
    parsed[position] = try Self.unwrapCapabilityRefusal { try applyingGroups(parsed[position], selections: [group: choice]) }
    let links = providerLinks(record)
    let approvedChain = try readApprovalChain(subscriptionID: record.id)
    let generation = UUID()
    refreshGenerations[record.id] = generation
    defer { if refreshGenerations[record.id] == generation { refreshGenerations.removeValue(forKey: record.id) } }
    var replacement = try Self.unwrapCapabilityRefusal {
      try buildReplacement(old: record, parsed: parsed, metadata: record.metadata, links: links,
        title: record.providerName, finalURL: links.urls["source"].flatMap(URL.init(string:)) ?? URL(string: "elarni://local")!,
        data: try JSONEncoder().encode(parsed.map(\.outbound)), notices: record.notices ?? [], merge: nil)
    }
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
        expectedRevision: durableEditRevision, routingContent: nil, approvedChain: approvedChain))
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
    let newDigest = try computeNodeDigests([(edit.format, edit.outbound)]).first
    let oldDigest: (identity: String, stable: String)?
    if let id = old.identityDigest, let stable = old.stableIdentityDigest {
      oldDigest = (id, stable)
    } else {
      oldDigest = try computeNodeDigests([(old.format ?? "xrayOutbound", oldRaw)]).first
    }
    let chained = (try? JSONSerialization.jsonObject(with: edit.outbound) as? [String: Any]).map(Self.outboundDialsThrough) ?? false
    let ref = "subscription.\(record.id).node.\(UUID().uuidString.lowercased())"
    try storeSecret(edit.outbound, ref: ref)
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
      probeKeys: probeKeys(outbound: edit.outbound).sorted(),
      feedIndex: old.feedIndex,
      serverRouting: edit.serverRouting,
      identityDigest: newDigest?.identity,
      stableIdentityDigest: newDigest?.stable,
      chainedOutbound: chained
    )
    record.retiredSecretRefs = (record.retiredSecretRefs ?? []) + [old.outboundRef]
    record.publishedRevision = UUID().uuidString.lowercased()
    let editMerge = MergeDecision(selected: catalog.selectedNodeID)
    let matchQuality: String
    if let oldDigest, let newDigest {
      if oldDigest.identity == newDigest.identity { matchQuality = "exact" }
      else if oldDigest.stable == newDigest.stable { matchQuality = "stableIdentity" }
      else { matchQuality = "uniqueName" }
    } else {
      matchQuality = "uniqueName"
    }
    editMerge.nodeEvidence[old.id] = MergeNodeEvidenceRecord(
      previousNodeID: old.id, matchQuality: matchQuality, ambiguous: false, unchanged: false
    )
    let generation = UUID()
    refreshGenerations[record.id] = generation
    defer { if refreshGenerations[record.id] == generation { refreshGenerations.removeValue(forKey: record.id) } }
    do {
      guard let publishRefresh else { throw SubscriptionError.invalidState }
      try await publishRefresh(RefreshCandidate(record: record, generation: generation,
        expectedRevision: durableEditRevision, routingContent: nil,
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
      "nodes": record.nodes.map { node in
        let revision = scope.flatMap { try? nodeRevision(node, scope: $0) }
        return [
          "id": node.id,
          "name": node.displayName,
          "protocol": node.protocolName,
          "transport": node.transport,
          "security": node.security,
          "format": node.format ?? "xrayOutbound",
          "serverRouting": node.serverRouting ?? (node.protocolName == "Xray profile"),
          "ipPreference": node.ipPreference as Any? ?? NSNull(),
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
        ] as [String: Any]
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
          let links = try? JSONDecoder().decode(ProviderLinks.self, from: data) else { return ProviderLinks() }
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

  private func usableDisplayText(_ text: String) -> String? {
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
  private func storedName(_ text: String) throws -> String {
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, trimmed.count <= 256,
          !trimmed.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
      throw SubscriptionError.invalidDisplayName
    }
    return trimmed
  }

  // MARK: - Coordinated Policy v2, Impact, Reconciliation, Budget & Portable Export

  /// Whether `config`'s first outbound dials through another server, matching
  /// `native/elarni-domain/src/compiler.rs`. Empty `""` and `null` are unchained.
  nonisolated static func outboundDialsThrough(_ config: [String: Any]) -> Bool {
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

  private nonisolated static func downloadSettings(_ stream: [String: Any]) -> [String: Any]? {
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

  private func computeNodeDigests(_ items: [(format: String, outbound: Data)]) throws -> [(identity: String, stable: String)] {
    guard !items.isEmpty else { return [] }
    let imported: [[String: Any]] = try items.enumerated().map { idx, item in
      guard var obj = try JSONSerialization.jsonObject(with: item.outbound) as? [String: Any] else {
        throw SubscriptionError.invalidFeed
      }
      let normalizedFormat: String
      if item.format == "telegram" {
        normalizedFormat = "telegram"
      } else {
        normalizedFormat = "xrayProfile"
        if obj["outbounds"] == nil { obj = ["outbounds": [obj]] }
      }
      return ["format": normalizedFormat, "config": obj, "name": "node-\(idx)", "refused": false]
    }
    let reply = try RoutingDomainDecoder.requestPolicy("subscriptionMerge", payload: [
      "previous": [],
      "imported": imported,
      "now": 0,
      "policyVersion": 1,
      "policyGroupImportVersion": trustedPolicyGroupImportVersion,
    ])
    guard let nodes = reply["nodes"] as? [[String: Any]], nodes.count == items.count else {
      throw SubscriptionError.invalidFeed
    }
    var result: [(String, String)] = Array(repeating: ("", ""), count: items.count)
    for node in nodes {
      guard let pos = node["position"] as? Int, result.indices.contains(pos),
            let id = node["identityDigest"] as? String,
            let stable = node["stableIdentityDigest"] as? String else {
        throw SubscriptionError.invalidFeed
      }
      result[pos] = (id, stable)
    }
    return result
  }

  private func resolveNodeMetadata(_ node: SubscriptionNode) throws -> (identity: String, stable: String, chained: Bool)? {
    if let id = node.identityDigest, !id.isEmpty,
       let stable = node.stableIdentityDigest, !stable.isEmpty,
       let chained = node.chainedOutbound {
      return (id, stable, chained)
    }
    // Fails closed with `keychainFailure` if Keychain is locked; returns nil only on `errSecItemNotFound`.
    guard let raw = try storedSecret(ref: node.outboundRef) else { return nil }
    guard let digest = try computeNodeDigests([(node.format ?? "xrayOutbound", raw)]).first else {
      throw SubscriptionError.invalidFeed
    }
    let chained = node.format == "telegram" ? false :
      ((try? JSONSerialization.jsonObject(with: raw) as? [String: Any]).map(Self.outboundDialsThrough) ?? false)
    return (digest.identity, digest.stable, chained)
  }

  private func nodeEligibility(_ node: SubscriptionNode, chained: Bool) -> String {
    if node.format == "telegram" { return "ineligible" }
    return chained ? "chained" : "eligible"
  }

  private func explainCatalogPayload(groups: [PolicyGroup]) throws -> [String: Any] {
    var servers: [[String: Any]] = []
    for record in catalog.subscriptions {
      let sourceLabel = record.manualName ?? record.providerName
      let hiddenIDs = Set((record.hiddenNodes ?? []).map(\.id))
      for node in record.allNodes {
        let meta = try resolveNodeMetadata(node)
        let eligibility = meta.map { nodeEligibility(node, chained: $0.chained) } ?? "ineligible"
        servers.append([
          "server": ["subscriptionId": record.id, "nodeId": node.id],
          "label": node.displayName,
          "sourceLabel": sourceLabel,
          "hidden": hiddenIDs.contains(node.id),
          "eligibility": eligibility,
          "carriesUdp": node.protocolName.uppercased() != "HTTP",
        ])
      }
    }
    return [
      "servers": servers,
      "groups": try RoutingDomainDecoder.encodeJSONArray(groups),
    ]
  }

  private func reconcileCatalogNodesPayload(
    for targetCatalog: SubscriptionCatalog,
    mergeEvidence: [String: MergeNodeEvidenceRecord]
  ) throws -> [[String: Any]] {
    var rows: [[String: Any]] = []
    for record in targetCatalog.subscriptions {
      let hiddenIDs = Set((record.hiddenNodes ?? []).map(\.id))
      for node in record.allNodes {
        guard let meta = try resolveNodeMetadata(node) else { continue }
        var row: [String: Any] = [
          "server": ["subscriptionId": record.id, "nodeId": node.id],
          "hidden": hiddenIDs.contains(node.id),
          "eligibility": nodeEligibility(node, chained: meta.chained),
          "identityDigest": meta.identity,
          "stableIdentityDigest": meta.stable,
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
    }
    return rows
  }

  private func reconcileRoutingCheckpoint(
    nextCatalog: SubscriptionCatalog,
    routingCheckpoint: Data,
    mergeEvidence: [String: MergeNodeEvidenceRecord],
    targetRevision: UInt64,
    confirmations: [PolicyIdentityConfirmation] = []
  ) throws -> Data {
    let stageBefore = try routing.beginStaging()
    defer { try? routing.endStaging(stageBefore) }
    try routing.restore(routingCheckpoint)
    let catalogNodes = try reconcileCatalogNodesPayload(for: nextCatalog, mergeEvidence: mergeEvidence)
    var payload: [String: Any] = [
      "policyVersion": 1,
      "revision": targetRevision,
      "catalogNodes": catalogNodes,
      "profiles": try routing.policyProfileEntriesForReconcile(),
      "policyGroups": try RoutingDomainDecoder.encodeJSONArray(routing.policyGroupsSnapshot()),
      "bindings": try RoutingDomainDecoder.encodeJSONArray(routing.policyBindingsSnapshot()),
    ]
    if !confirmations.isEmpty {
      payload["confirmations"] = try RoutingDomainDecoder.encodeJSONArray(confirmations)
    }
    let reply = try RoutingDomainDecoder.reconcilePolicy(payload)
    let groups: [PolicyGroup] = try (reply["policyGroups"] as? [Any] ?? []).map {
      try RoutingDomainDecoder.decodeJSONObject(PolicyGroup.self, from: $0)
    }
    let bindings: [TrackedPolicyBinding] = try (reply["bindings"] as? [Any] ?? []).map {
      try RoutingDomainDecoder.decodeJSONObject(TrackedPolicyBinding.self, from: $0)
    }
    var policies: [String: RoutingPolicyDocument?] = [:]
    for entry in reply["profiles"] as? [[String: Any]] ?? [] {
      guard let pid = entry["id"] as? String, let rawPolicy = entry["policy"] else { continue }
      policies[pid] = try RoutingDomainDecoder.decodeJSONObject(RoutingPolicyDocument.self, from: rawPolicy)
    }
    try routing.applyPolicyState(groups: groups, profilePolicies: policies, bindings: bindings, revision: targetRevision, persist: false)
    return try routing.checkpoint()
  }

  private func commitCoordinatedStores(
    nextCatalog: SubscriptionCatalog,
    nextRouting: Data,
    targetRevision: UInt64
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
    try JSONEncoder().encode(marker).write(to: transactionURL, options: [.atomic])
    transaction = marker
    do {
      try routing.restore(nextRouting)
      try onTransactionPhase?("afterRoutingWrite")
      catalog = nextCatalog
      try saveCatalog(coordinatedTarget: targetRevision)
      try onTransactionPhase?("afterCatalogWrite")
      marker.phase = "acknowledged"
      marker.committedSubscriptionsDigest = Self.fileDigest(catalogURL)
      marker.committedRoutingDigest = routing.catalogFileDigest()
      try JSONEncoder().encode(marker).write(to: transactionURL, options: [.atomic])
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
    perAppTargets: [String: String],
    expectedRevision: UInt64?,
    approvedImpact: Bool
  ) throws {
    if let expectedRevision, expectedRevision != coordinatedRevision {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    var impacted = false
    for mutation in mutations {
      let report = try policyImpact(mutation: mutation, perAppTargets: perAppTargets)
      let groups = report["affectedGroups"] as? [Any] ?? []
      let profiles = report["affectedProfiles"] as? [Any] ?? []
      if !groups.isEmpty || !profiles.isEmpty { impacted = true; break }
    }
    if impacted && (!approvedImpact || expectedRevision == nil) {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict", reason: "impactApprovalRequired"))
    }
  }

  func policyImpact(mutation: PolicyCatalogMutation, perAppTargets: [String: String] = [:]) throws -> [String: Any] {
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
    return try RoutingDomainDecoder.policyImpact(catalog: snapshot, mutation: mutation)
  }

  /// Evaluates a batch of catalog mutations cumulatively on an in-memory staged
  /// snapshot (matching Dart `DesktopCatalog.policyBatchImpact`) without writing
  /// to disk, so combined deletions accurately detect empty/blocked groups.
  func policyBatchImpact(
    mutations: [PolicyCatalogMutation],
    perAppTargets: [String: String] = [:]
  ) throws -> [String: Any] {
    if mutations.isEmpty {
      return [
        "policyVersion": 1,
        "revision": coordinatedRevision,
        "hasImpact": false,
        "requiresResolution": false,
        "affectedProfiles": [Any](),
        "affectedGroups": [Any](),
        "affectedPerApp": [Any](),
        "affectedAssignments": [Any](),
      ]
    }
    if mutations.count == 1 {
      return try policyImpact(mutation: mutations[0], perAppTargets: perAppTargets)
    }

    let groupSeverity: [String: Int] = [
      "continuesWithRemainingMembers": 1,
      "selectedMemberLostBlocked": 2,
      "becomesEmptyBlocked": 3,
    ]
    let ruleSeverity: [String: Int] = [
      "groupMembershipChanged": 1,
      "groupBecomesBlocked": 2,
      "requiresReplacementOrBlock": 3,
    ]

    func canonicalKey(_ value: Any) -> String {
      guard JSONSerialization.isValidJSONObject(value),
            let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]),
            let text = String(data: data, encoding: .utf8) else {
        return "\(value)"
      }
      return text
    }

    func ruleIdentityKey(_ rule: [String: Any]) -> String {
      var keyObj: [String: Any] = [:]
      for field in ["ruleKind", "position", "ruleId", "sourceId", "referenceKind", "groupId", "server"] {
        if let val = rule[field] { keyObj[field] = val }
      }
      return canonicalKey(keyObj)
    }

    var simGroups = routing.policyGroupsSnapshot()
    let simProfiles = try routing.impactProfilesSnapshot()
    var simPerApp: [[String: Any]] = []
    for app in perAppTargets.keys.sorted() {
      guard let target = perAppTargets[app], target.hasPrefix("node:") else { continue }
      let nodeID = String(target.dropFirst(5))
      guard let subID = try? subscriptionID(nodeID: nodeID) else { continue }
      simPerApp.append(["appId": app, "server": ["subscriptionId": subID, "nodeId": nodeID]])
    }
    var simAssignments = routing.sourceAssignmentsForImpact()

    let baseRevision = coordinatedRevision
    var hasImpact = false
    var requiresResolution = false
    var blockingError: String? = nil
    var profileOrder: [String] = []
    var profilesByID: [String: [String: Any]] = [:]
    var profileRuleOrder: [String: [String]] = [:]
    var profileRulesByKey: [String: [String: [String: Any]]] = [:]
    var groupOrder: [String] = []
    var groupsByID: [String: [String: Any]] = [:]
    var perAppOrder: [String] = []
    var perAppByKey: [String: [String: Any]] = [:]
    var assignmentOrder: [String] = []
    var assignmentsByKey: [String: [String: Any]] = [:]

    func advanceSimulation(_ mutation: PolicyCatalogMutation) {
      var removedRefs: Set<PolicyServerRef> = []
      var removedSubID: String? = nil
      switch mutation {
      case .deleteServer(let ref), .hideServer(let ref):
        removedRefs.insert(ref)
      case .removeSubscription(let subID):
        removedSubID = subID
        simAssignments.removeAll { ($0["subscriptionId"] as? String) == subID }
      case .deleteGroup(let groupID):
        simGroups.removeAll { $0.id == groupID }
      }
      if !removedRefs.isEmpty || removedSubID != nil {
        func matches(_ srv: PolicyServerRef) -> Bool {
          removedRefs.contains(srv) || (removedSubID != nil && srv.subscriptionId == removedSubID)
        }
        simPerApp.removeAll { entry in
          guard let srv = entry["server"] as? [String: Any],
                let sid = srv["subscriptionId"] as? String,
                let nid = srv["nodeId"] as? String else { return false }
          return matches(PolicyServerRef(subscriptionId: sid, nodeId: nid))
        }
        simGroups = simGroups.map { group in
          let nextMembers = group.members.filter { !matches($0.server) }
          if nextMembers.count == group.members.count { return group }
          var nextSelected = group.selectedMemberId
          var nextBlocked = group.blockedReason
          if nextMembers.isEmpty {
            nextSelected = nil
            nextBlocked = .missing
          } else if group.strategy == .select,
                    (nextSelected == nil || !nextMembers.contains(where: { $0.id == nextSelected })) {
            nextSelected = nil
            nextBlocked = .missing
          }
          return PolicyGroup(
            id: group.id,
            name: group.name,
            strategy: group.strategy,
            members: nextMembers,
            selectedMemberId: nextSelected,
            blockedReason: nextBlocked
          )
        }
      }
    }

    for mutation in mutations {
      let stagedSnapshot: [String: Any] = [
        "revision": baseRevision,
        "policyGroups": try RoutingDomainDecoder.encodeJSONArray(simGroups),
        "profiles": simProfiles,
        "perAppTargets": simPerApp,
        "sourceAssignments": simAssignments,
      ]
      let step = try RoutingDomainDecoder.policyImpact(catalog: stagedSnapshot, mutation: mutation)
      if step["hasImpact"] as? Bool == true { hasImpact = true }
      if step["requiresResolution"] as? Bool == true { requiresResolution = true }
      if blockingError == nil, let err = step["blockingError"] as? String, !err.isEmpty {
        blockingError = err
      }
      for rawPerApp in step["affectedPerApp"] as? [[String: Any]] ?? [] {
        let key = canonicalKey(rawPerApp)
        if perAppByKey[key] == nil { perAppOrder.append(key) }
        perAppByKey[key] = rawPerApp
      }
      for rawAssign in step["affectedAssignments"] as? [[String: Any]] ?? [] {
        let key = canonicalKey(rawAssign)
        if assignmentsByKey[key] == nil { assignmentOrder.append(key) }
        assignmentsByKey[key] = rawAssign
      }
      for rawProfile in step["affectedProfiles"] as? [[String: Any]] ?? [] {
        guard let pid = rawProfile["profileId"] as? String, !pid.isEmpty else { continue }
        if profilesByID[pid] == nil { profileOrder.append(pid) }
        var rulesMap = profileRulesByKey[pid] ?? [:]
        var rOrder = profileRuleOrder[pid] ?? []
        for rawRule in rawProfile["affectedRules"] as? [[String: Any]] ?? [] {
          let key = ruleIdentityKey(rawRule)
          if let prevRule = rulesMap[key] {
            let prevCons = prevRule["consequence"] as? String ?? ""
            let nextCons = rawRule["consequence"] as? String ?? ""
            let bestCons = (ruleSeverity[nextCons] ?? 0) >= (ruleSeverity[prevCons] ?? 0) ? nextCons : prevCons
            var merged = prevRule
            for (k, v) in rawRule { merged[k] = v }
            merged["requiresDecision"] = (prevRule["requiresDecision"] as? Bool == true) || (rawRule["requiresDecision"] as? Bool == true)
            merged["consequence"] = bestCons
            rulesMap[key] = merged
          } else {
            rOrder.append(key)
            rulesMap[key] = rawRule
          }
        }
        profileRuleOrder[pid] = rOrder
        profileRulesByKey[pid] = rulesMap
        var mergedProfile = profilesByID[pid] ?? rawProfile
        mergedProfile["profileId"] = pid
        mergedProfile["ownedByRemovedSubscription"] =
          (profilesByID[pid]?["ownedByRemovedSubscription"] as? Bool == true) ||
          (rawProfile["ownedByRemovedSubscription"] as? Bool == true)
        mergedProfile["affectedRules"] = rOrder.compactMap { rulesMap[$0] }
        profilesByID[pid] = mergedProfile
      }
      for rawGroup in step["affectedGroups"] as? [[String: Any]] ?? [] {
        guard let gid = rawGroup["groupId"] as? String, !gid.isEmpty else { continue }
        if let prev = groupsByID[gid] {
          let prevCons = prev["consequence"] as? String ?? ""
          let nextCons = rawGroup["consequence"] as? String ?? ""
          let bestCons = (groupSeverity[nextCons] ?? 0) >= (groupSeverity[prevCons] ?? 0) ? nextCons : prevCons
          let prevRem = (prev["remainingMemberCount"] as? NSNumber)?.intValue
          let nextRem = (rawGroup["remainingMemberCount"] as? NSNumber)?.intValue
          let minRem: Int?
          switch (prevRem, nextRem) {
          case (let a?, let b?): minRem = min(a, b)
          case (let a?, nil): minRem = a
          case (nil, let b?): minRem = b
          case (nil, nil): minRem = nil
          }
          var mergedMemberIDs = (prev["affectedMemberIds"] as? [String]) ?? []
          for mid in (rawGroup["affectedMemberIds"] as? [String]) ?? [] where !mergedMemberIDs.contains(mid) {
            mergedMemberIDs.append(mid)
          }
          let selectedAffected =
            (prev["selectedMemberAffected"] as? Bool == true) ||
            (rawGroup["selectedMemberAffected"] as? Bool == true)
          let wouldEmpty =
            (prev["wouldEmptyGroup"] as? Bool == true) ||
            (rawGroup["wouldEmptyGroup"] as? Bool == true) ||
            minRem == 0
          let wouldBlock =
            (prev["wouldBlockGroup"] as? Bool == true) ||
            (rawGroup["wouldBlockGroup"] as? Bool == true) ||
            bestCons == "becomesEmptyBlocked" ||
            bestCons == "selectedMemberLostBlocked"
          var merged = prev
          for (k, v) in rawGroup { merged[k] = v }
          if !mergedMemberIDs.isEmpty { merged["affectedMemberIds"] = mergedMemberIDs }
          merged["selectedMemberAffected"] = selectedAffected
          if let minRem { merged["remainingMemberCount"] = minRem }
          merged["wouldEmptyGroup"] = wouldEmpty
          merged["wouldBlockGroup"] = wouldBlock
          merged["consequence"] = bestCons
          groupsByID[gid] = merged
        } else {
          groupOrder.append(gid)
          groupsByID[gid] = rawGroup
        }
      }
      advanceSimulation(mutation)
    }

    let mergedGroups = groupOrder.compactMap { groupsByID[$0] }
    for g in mergedGroups {
      let cons = g["consequence"] as? String ?? ""
      if g["wouldBlockGroup"] as? Bool == true ||
         cons == "becomesEmptyBlocked" ||
         cons == "selectedMemberLostBlocked" {
        requiresResolution = true
      }
    }
    let mergedProfiles = profileOrder.compactMap { profilesByID[$0] }
    let mergedPerApp = perAppOrder.compactMap { perAppByKey[$0] }
    let mergedAssignments = assignmentOrder.compactMap { assignmentsByKey[$0] }
    if !mergedGroups.isEmpty || !mergedProfiles.isEmpty || !mergedPerApp.isEmpty || !mergedAssignments.isEmpty {
      hasImpact = true
    }
    var out: [String: Any] = [
      "policyVersion": 1,
      "revision": baseRevision,
      "hasImpact": hasImpact,
      "requiresResolution": requiresResolution,
      "affectedProfiles": mergedProfiles,
      "affectedGroups": mergedGroups,
      "affectedPerApp": mergedPerApp,
      "affectedAssignments": mergedAssignments,
    ]
    if let blockingError { out["blockingError"] = blockingError }
    return out
  }

  func evaluatePolicyBudget(_ request: [String: Any]) throws -> [String: Any] {
    var payload = request
    if payload["policyVersion"] == nil { payload["policyVersion"] = 1 }
    return try RoutingDomainDecoder.policyBudget(payload)
  }

  private func enforcePolicyBudget(
    policy: RoutingPolicyDocument,
    groups: [PolicyGroup],
    managedLists: [String: [String: Any]] = [:],
    routeModelBytes: UInt64,
    serverConfigBytes: [PolicyServerRef: UInt64] = [:]
  ) throws {
    let groupsByID = Dictionary(uniqueKeysWithValues: groups.map { ($0.id, $0) })
    // Match Rust `policy_budget.rs:1547-1590`: skip managed rules backed by a
    // verified empty ready list, while conservatively counting missing/unfetched lists.
    var directServers: [PolicyServerRef] = []
    var seenGroupIDs: Set<String> = []
    var reachableGroups: [PolicyGroup] = []
    for rule in policy.rules {
      let target: PolicyTarget?
      switch rule {
      case .builtin:
        target = nil
      case .custom(_, _, _, let t):
        target = t
      case .managed(let sid, let t):
        if let state = managedLists[sid],
           state["state"] as? String == "ready",
           (state["domains"] as? [Any])?.isEmpty == true {
          continue
        }
        target = t
      }
      guard let target else { continue }
      switch target {
      case .server(let ref):
        directServers.append(ref)
      case .group(let gid):
        if seenGroupIDs.insert(gid).inserted, let g = groupsByID[gid] {
          reachableGroups.append(g)
        }
      default:
        break
      }
    }
    let uniqueDirectServers = Array(Set(directServers)).sorted {
      ($0.subscriptionId, $0.nodeId) < ($1.subscriptionId, $1.nodeId)
    }
    var allRefs = Set(uniqueDirectServers)
    for group in reachableGroups {
      for member in group.members { allRefs.insert(member.server) }
    }
    let sortedAllRefs = allRefs.sorted { ($0.subscriptionId, $0.nodeId) < ($1.subscriptionId, $1.nodeId) }
    var serverItems: [[String: Any]] = []
    for ref in sortedAllRefs {
      var item: [String: Any] = ["server": ["subscriptionId": ref.subscriptionId, "nodeId": ref.nodeId]]
      if let bytes = serverConfigBytes[ref] {
        item["config"] = ["payload": ["kind": "measuredBytes", "bytes": bytes]]
      }
      serverItems.append(item)
    }
    let payload: [String: Any] = [
      "policyVersion": 1,
      "deviceClass": budgetDeviceClass,
      "policyActive": true,
      "directPolicyServers": uniqueDirectServers.map { ["subscriptionId": $0.subscriptionId, "nodeId": $0.nodeId] },
      "reachableGroups": reachableGroups.map { group in
        [
          "groupId": group.id,
          "members": group.members.map { ["subscriptionId": $0.server.subscriptionId, "nodeId": $0.server.nodeId] },
        ] as [String: Any]
      },
      "policyServers": serverItems,
      "effectiveRouteModel": ["payload": ["kind": "measuredBytes", "bytes": routeModelBytes]],
    ]
    let reply = try RoutingDomainDecoder.policyBudget(payload)
    guard let admitted = reply["admitted"] as? Bool else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported"))
    }
    guard admitted else {
      let rejected = reply["rejected"] as? [String: Any]
      throw RoutingStoreError.policy(PolicyDomainError(
        code: (reply["code"] as? String) ?? "policy_budget_exceeded",
        reason: "policyBudgetExceeded",
        dimension: rejected?["dimension"] as? String,
        actual: (rejected?["actual"] as? NSNumber)?.uint64Value,
        allowed: (rejected?["allowed"] as? NSNumber)?.uint64Value
      ))
    }
  }

  private func enforceMeasuredPolicyBudget(
    profileID: String,
    policy: RoutingPolicyDocument,
    groups: [PolicyGroup],
    validated: [String: Any]
  ) throws {
    let managedLists = try routing.managedListStates(profileID: profileID)
    let routeModelBytes = try routing.effectiveRouteModelBytes(
      profileID: profileID,
      policy: policy,
      managedLists: managedLists,
      overview: validated
    )
    let groupsByID = Dictionary(uniqueKeysWithValues: groups.map { ($0.id, $0) })
    var refs = Set(policy.referencedServers)
    for gid in policy.referencedGroupIDs {
      for member in groupsByID[gid]?.members ?? [] { refs.insert(member.server) }
    }
    var serverBytes: [PolicyServerRef: UInt64] = [:]
    for ref in refs {
      if let record = catalog.subscriptions.first(where: { $0.id == ref.subscriptionId }),
         let node = record.nodes.first(where: { $0.id == ref.nodeId }) {
        let raw = try readSecret(ref: node.outboundRef)
        serverBytes[ref] = UInt64(raw.count)
      }
    }
    try enforcePolicyBudget(
      policy: policy,
      groups: groups,
      managedLists: managedLists,
      routeModelBytes: routeModelBytes,
      serverConfigBytes: serverBytes
    )
  }

  func validatePolicyDraft(
    profileID: String,
    policy: RoutingPolicyDocument,
    groups: [PolicyGroup]? = nil,
    validationMode: String = "userEdit"
  ) throws -> [String: Any] {
    let effectiveGroups = groups ?? routing.policyGroupsSnapshot()
    let explainCatalog = try explainCatalogPayload(groups: effectiveGroups)
    return try RoutingDomainDecoder.validateAndResolvePolicy(
      profileJSON: try routing.profileWorkingJSON(id: profileID),
      policy: policy,
      catalog: explainCatalog,
      managedLists: try routing.managedListStates(profileID: profileID),
      validationMode: validationMode
    )
  }

  private func bindingEvidence(for ref: PolicyServerRef) throws -> PolicyBindingEvidence {
    guard let record = catalog.subscriptions.first(where: { $0.id == ref.subscriptionId }),
          let node = record.nodes.first(where: { $0.id == ref.nodeId }),
          let meta = try resolveNodeMetadata(node) else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_reference_missing"))
    }
    return PolicyBindingEvidence(
      server: ref,
      identityDigest: meta.identity,
      stableIdentityDigest: meta.stable,
      label: node.displayName
    )
  }

  /// Rebuilds bindings for `profileID` while preserving untouched `.unavailable` bindings
  /// (including pending `.identityChanged` candidate & original evidence).
  private func rebuiltProfileBindings(
    from existing: [TrackedPolicyBinding],
    profileID: String,
    policy: RoutingPolicyDocument?
  ) throws -> [TrackedPolicyBinding] {
    var existingForProfile: [PolicyBindingLocator: TrackedPolicyBinding] = [:]
    var bindings: [TrackedPolicyBinding] = []
    for binding in existing {
      switch binding.locator {
      case .customRule(let pid, _) where pid == profileID,
           .managedRule(let pid, _) where pid == profileID:
        existingForProfile[binding.locator] = binding
      default:
        bindings.append(binding)
      }
    }
    if let policy {
      for rule in policy.rules {
        switch rule {
        case .custom(let rid, _, _, .server(let ref)):
          bindings.append(TrackedPolicyBinding(
            locator: .customRule(profileId: profileID, ruleId: rid),
            evidence: try bindingEvidence(for: ref)
          ))
        case .managed(let sid, .server(let ref)):
          bindings.append(TrackedPolicyBinding(
            locator: .managedRule(profileId: profileID, sourceId: sid),
            evidence: try bindingEvidence(for: ref)
          ))
        case .custom(let rid, _, _, .unavailable):
          let loc = PolicyBindingLocator.customRule(profileId: profileID, ruleId: rid)
          if let preserved = existingForProfile[loc] { bindings.append(preserved) }
        case .managed(let sid, .unavailable):
          let loc = PolicyBindingLocator.managedRule(profileId: profileID, sourceId: sid)
          if let preserved = existingForProfile[loc] { bindings.append(preserved) }
        default:
          break
        }
      }
    }
    return bindings
  }

  /// Validates and applies pre-delete group and profile rewrites inside an active `routing` staging block.
  private static func isRepairBlocked(_ group: PolicyGroup) -> Bool {
    group.blockedReason != nil || group.members.isEmpty
  }

  private func validateFullGroupCatalog(
    _ groups: [PolicyGroup],
    syntheticProfile: String,
    syntheticPolicy: RoutingPolicyDocument
  ) throws {
    // Enforce full-catalog Rust caps (128 groups, 1,024 total memberships, unique IDs, member eligibility)
    // before excluding unrelated repair-blocked groups for `userEdit` validation.
    _ = try RoutingDomainDecoder.validateAndResolvePolicy(
      profileJSON: syntheticProfile,
      policy: syntheticPolicy,
      catalog: try explainCatalogPayload(groups: groups),
      validationMode: "trustedRepair"
    )
  }

  private func applyPreDeleteRewritesInStaging(
    _ rewrites: PolicyPreDeleteRewrites,
    targetRevision: UInt64
  ) throws {
    if !rewrites.groups.isEmpty && !trustedPolicyGroupsEnabled {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "policyGroupsDisabled"))
    }
    var groups = routing.policyGroupsSnapshot()
    let syntheticProfile = "{\"Name\":\"Validation\",\"GlobalProxy\":\"true\",\"RouteOrder\":\"block-proxy-direct\"}"
    let syntheticPolicy = RoutingPolicyDocument(rules: [
      .builtin(action: "block"), .builtin(action: "proxy"), .builtin(action: "direct"),
    ])
    for updatedGroup in rewrites.groups {
      guard let idx = groups.firstIndex(where: { $0.id == updatedGroup.id }) else {
        throw RoutingStoreError.notFound
      }
      groups[idx] = updatedGroup
      try validateFullGroupCatalog(groups, syntheticProfile: syntheticProfile, syntheticPolicy: syntheticPolicy)
      let groupValidationGroups = groups.filter { $0.id == updatedGroup.id || !Self.isRepairBlocked($0) }
      _ = try RoutingDomainDecoder.validateAndResolvePolicy(
        profileJSON: syntheticProfile,
        policy: syntheticPolicy,
        catalog: try explainCatalogPayload(groups: groupValidationGroups),
        validationMode: "userEdit"
      )
    }
    var bindings = routing.policyBindingsSnapshot()
    for updatedGroup in rewrites.groups {
      bindings.removeAll {
        if case .groupMember(let gid, _) = $0.locator { return gid == updatedGroup.id }
        return false
      }
      for (idx, member) in updatedGroup.members.enumerated() {
        let ev = try bindingEvidence(for: member.server)
        bindings.append(TrackedPolicyBinding(
          locator: .groupMember(groupId: updatedGroup.id, memberId: member.id),
          evidence: ev,
          wasSelected: updatedGroup.selectedMemberId == member.id,
          memberIndex: idx
        ))
      }
    }
    var policiesMap: [String: RoutingPolicyDocument?] = [:]
    for (pid, updatedPolicy) in rewrites.profilePolicies {
      let validated = try validatePolicyDraft(
        profileID: pid,
        policy: updatedPolicy,
        groups: groups,
        validationMode: "trustedRepair"
      )
      try enforceMeasuredPolicyBudget(
        profileID: pid,
        policy: updatedPolicy,
        groups: groups,
        validated: validated
      )
      bindings = try rebuiltProfileBindings(from: bindings, profileID: pid, policy: updatedPolicy)
      policiesMap[pid] = updatedPolicy
    }
    // Also check budget for any un-rewritten profile referencing a rewritten group.
    let rewrittenGroupIDs = Set(rewrites.groups.map(\.id))
    if !rewrittenGroupIDs.isEmpty {
      for profileRecord in routing.snapshot()["profiles"] as? [[String: Any]] ?? [] {
        guard let pid = profileRecord["id"] as? String,
              rewrites.profilePolicies[pid] == nil,
              let existingPolicy = routing.profilePolicy(id: pid),
              !existingPolicy.referencedGroupIDs.isDisjoint(with: rewrittenGroupIDs) else { continue }
        let validated = try RoutingDomainDecoder.validateAndResolvePolicy(
          profileJSON: try routing.profileWorkingJSON(id: pid),
          policy: existingPolicy,
          catalog: try explainCatalogPayload(groups: groups),
          managedLists: try routing.managedListStates(profileID: pid),
          validationMode: "trustedRepair"
        )
        try enforceMeasuredPolicyBudget(
          profileID: pid,
          policy: existingPolicy,
          groups: groups,
          validated: validated
        )
      }
    }
    try routing.applyPolicyState(
      groups: groups,
      profilePolicies: policiesMap,
      bindings: bindings,
      revision: targetRevision,
      markEditedProfileIDs: Set(rewrites.profilePolicies.keys),
      persist: false
    )
  }

  /// Stages a single atomic routing + policy save (create, legacy update, policy-only update, combined update,
  /// or raw JSON update) without mutating live storage until committed.
  func stageProfileSave(
    profileID: String?,
    content: String,
    policy: RoutingPolicyDocument?,
    applyPolicyUpdate: Bool,
    jsonChanged: Bool,
    expectedRevision: UInt64,
    discardRemovedPolicyRules: Bool = false,
    validationMode: String = "userEdit"
  ) throws -> (profileID: String, stagedRouting: Data, changed: Bool) {
    guard transaction == nil, !publicationRecoveryRequired, !runtimeReconciliationRequired else {
      throw SubscriptionError.invalidState
    }
    guard expectedRevision == coordinatedRevision else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    if applyPolicyUpdate, let policy {
      if !policy.referencedGroupIDs.isEmpty && !trustedPolicyGroupsEnabled {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "policyGroupsDisabled"))
      }
      if !trustedFixedTargetsEnabled {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "fixedTargetsDisabled"))
      }
    }
    let catalogGroups = routing.policyGroupsSnapshot()
    let existingPolicy = profileID.flatMap { routing.profilePolicy(id: $0) }
    let policyChanged = applyPolicyUpdate && (profileID == nil ? policy != nil : policy != existingPolicy)
    if let profileID, !jsonChanged && !policyChanged {
      return (profileID, try routing.checkpoint(), false)
    }

    let targetRevision = coordinatedRevision + 1
    let stageBefore = try routing.beginStaging()
    do {
      let targetID: String
      if let profileID {
        targetID = profileID
        if jsonChanged {
          let allowDiscard = discardRemovedPolicyRules || policyChanged
          _ = try routing.update(id: targetID, content: content, discardRemovedPolicyRules: allowDiscard)
        }
      } else {
        targetID = try routing.create(content)
      }

      if policyChanged {
        if let policy {
          let referencedIDs = policy.referencedGroupIDs
          let validationGroups = validationMode == "userEdit"
            ? catalogGroups.filter { !Self.isRepairBlocked($0) || referencedIDs.contains($0.id) }
            : catalogGroups
          if validationGroups.count < catalogGroups.count {
            _ = try validatePolicyDraft(
              profileID: targetID,
              policy: policy,
              groups: catalogGroups,
              validationMode: "trustedRepair"
            )
          }
          let validated = try validatePolicyDraft(
            profileID: targetID,
            policy: policy,
            groups: validationGroups,
            validationMode: validationMode
          )
          try enforceMeasuredPolicyBudget(
            profileID: targetID,
            policy: policy,
            groups: catalogGroups,
            validated: validated
          )
        }
        let bindings = try rebuiltProfileBindings(
          from: routing.policyBindingsSnapshot(),
          profileID: targetID,
          policy: policy
        )
        try routing.applyPolicyState(
          groups: catalogGroups,
          profilePolicies: [targetID: policy],
          bindings: bindings,
          revision: targetRevision,
          markEditedProfileIDs: [targetID],
          persist: false
        )
      } else if jsonChanged, let reconciledPolicy = routing.profilePolicy(id: targetID) {
        // Raw JSON edit on a profile with a local policy (assigned OR unassigned):
        // validate the reconciled policy via Rust and enforce measured policy budgets before committing.
        let existingHadRepairState = (existingPolicy?.rules.contains(where: { rule in
          switch rule {
          case .custom(_, _, _, .unavailable), .managed(_, .unavailable): return true
          case .custom(_, _, _, .group(let gid)), .managed(_, .group(let gid)):
            return catalogGroups.first(where: { $0.id == gid }).map(Self.isRepairBlocked) == true
          default: return false
          }
        }) == true)
        let rawMode = existingHadRepairState ? "trustedRepair" : "userEdit"
        let referencedIDs = reconciledPolicy.referencedGroupIDs
        let validationGroups = rawMode == "userEdit"
          ? catalogGroups.filter { !Self.isRepairBlocked($0) || referencedIDs.contains($0.id) }
          : catalogGroups
        if validationGroups.count < catalogGroups.count {
          _ = try validatePolicyDraft(
            profileID: targetID,
            policy: reconciledPolicy,
            groups: catalogGroups,
            validationMode: "trustedRepair"
          )
        }
        let validated = try validatePolicyDraft(
          profileID: targetID,
          policy: reconciledPolicy,
          groups: validationGroups,
          validationMode: rawMode
        )
        try enforceMeasuredPolicyBudget(
          profileID: targetID,
          policy: reconciledPolicy,
          groups: catalogGroups,
          validated: validated
        )
      }

      try validateNodes()
      let stagedRouting = try routing.checkpoint()
      try routing.endStaging(stageBefore)
      return (targetID, stagedRouting, true)
    } catch {
      try? routing.endStaging(stageBefore)
      throw error
    }
  }

  /// Stages an atomic policy group deletion together with all referencing profile rewrites without mutating live storage.
  func stageDeletePolicyGroup(
    id: String,
    expectedRevision: UInt64,
    rewrittenProfiles: [String: RoutingPolicyDocument]
  ) throws -> Data {
    guard trustedPolicyGroupsEnabled else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "policyGroupsDisabled"))
    }
    guard transaction == nil, !publicationRecoveryRequired, !runtimeReconciliationRequired else {
      throw SubscriptionError.invalidState
    }
    guard expectedRevision == coordinatedRevision else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    let existing = routing.policyGroupsSnapshot()
    guard existing.contains(where: { $0.id == id }) else { throw RoutingStoreError.notFound }
    let remainingGroups = existing.filter { $0.id != id }
    // Ensure no profile still references `id` after applying `rewrittenProfiles`.
    for profileRecord in routing.snapshot()["profiles"] as? [[String: Any]] ?? [] {
      guard let pid = profileRecord["id"] as? String else { continue }
      let effectivePolicy = rewrittenProfiles[pid] ?? routing.profilePolicy(id: pid)
      if effectivePolicy?.referencedGroupIDs.contains(id) == true {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_group_in_use", reason: "groupReferencedByProfile"))
      }
    }
    var bindings = routing.policyBindingsSnapshot().filter {
      if case .groupMember(let gid, _) = $0.locator { return gid != id }
      return true
    }
    var policiesMap: [String: RoutingPolicyDocument?] = [:]
    for (pid, updatedPolicy) in rewrittenProfiles {
      let validated = try validatePolicyDraft(
        profileID: pid,
        policy: updatedPolicy,
        groups: remainingGroups,
        validationMode: "trustedRepair"
      )
      try enforceMeasuredPolicyBudget(
        profileID: pid,
        policy: updatedPolicy,
        groups: remainingGroups,
        validated: validated
      )
      bindings = try rebuiltProfileBindings(from: bindings, profileID: pid, policy: updatedPolicy)
      policiesMap[pid] = updatedPolicy
    }
    let targetRevision = coordinatedRevision + 1
    let stageBefore = try routing.beginStaging()
    do {
      try routing.applyPolicyState(
        groups: remainingGroups,
        profilePolicies: policiesMap,
        bindings: bindings,
        revision: targetRevision,
        markEditedProfileIDs: Set(rewrittenProfiles.keys),
        persist: false
      )
      try validateNodes()
      let stagedRouting = try routing.checkpoint()
      try routing.endStaging(stageBefore)
      return stagedRouting
    } catch {
      try? routing.endStaging(stageBefore)
      throw error
    }
  }

  private func stageAndCommitPolicyState(
    groups: [PolicyGroup],
    profilePolicies: [String: RoutingPolicyDocument?] = [:],
    bindings: [TrackedPolicyBinding],
    markEditedProfileIDs: Set<String> = []
  ) throws {
    let targetRevision = coordinatedRevision + 1
    let stageBefore = try routing.beginStaging()
    let stagedRouting: Data
    do {
      try routing.applyPolicyState(
        groups: groups,
        profilePolicies: profilePolicies,
        bindings: bindings,
        revision: targetRevision,
        markEditedProfileIDs: markEditedProfileIDs,
        persist: false
      )
      stagedRouting = try routing.checkpoint()
      try routing.endStaging(stageBefore)
    } catch {
      try? routing.endStaging(stageBefore)
      throw error
    }
    try commitCoordinatedStores(nextCatalog: catalog, nextRouting: stagedRouting, targetRevision: targetRevision)
  }

  func savePolicyGroup(
    _ group: PolicyGroup,
    expectedRevision: UInt64,
    createOnly: Bool = false,
    updateOnly: Bool = false
  ) throws -> [String: Any] {
    guard trustedPolicyGroupsEnabled else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "policyGroupsDisabled"))
    }
    guard transaction == nil, !publicationRecoveryRequired, !runtimeReconciliationRequired else {
      throw SubscriptionError.invalidState
    }
    guard expectedRevision == coordinatedRevision else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    var groups = routing.policyGroupsSnapshot()
    let existingIdx = groups.firstIndex(where: { $0.id == group.id })
    if createOnly && existingIdx != nil {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid", reason: "groupIdAlreadyExists"))
    }
    if updateOnly && existingIdx == nil {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_reference_missing", reason: "groupNotFound"))
    }
    if let idx = existingIdx { groups[idx] = group }
    else { groups.append(group) }
    // Validate full catalog limits (128 groups, 1,024 total memberships, unique IDs, member eligibility)
    // via Rust `trustedRepair`, then validate the edited group in `userEdit` isolating unrelated
    // repair-blocked groups (empty OR non-empty manual groups with `blockedReason != nil`).
    let syntheticProfile = "{\"Name\":\"Validation\",\"GlobalProxy\":\"true\",\"RouteOrder\":\"block-proxy-direct\"}"
    let syntheticPolicy = RoutingPolicyDocument(rules: [
      .builtin(action: "block"), .builtin(action: "proxy"), .builtin(action: "direct"),
    ])
    try validateFullGroupCatalog(groups, syntheticProfile: syntheticProfile, syntheticPolicy: syntheticPolicy)
    let groupValidationGroups = groups.filter { $0.id == group.id || !Self.isRepairBlocked($0) }
    _ = try RoutingDomainDecoder.validateAndResolvePolicy(
      profileJSON: syntheticProfile,
      policy: syntheticPolicy,
      catalog: try explainCatalogPayload(groups: groupValidationGroups),
      validationMode: "userEdit"
    )
    // Also enforce device budget for every existing profile whose policy references this group,
    // using `trustedRepair` so another empty group or untouched unavailable rule in the same profile
    // cannot deadlock repairing this group while budgets remain strictly enforced (Plan §3.1/§3.2).
    for profileRecord in routing.snapshot()["profiles"] as? [[String: Any]] ?? [] {
      guard let pid = profileRecord["id"] as? String,
            let existingPolicy = routing.profilePolicy(id: pid),
            existingPolicy.referencedGroupIDs.contains(group.id) else { continue }
      let validated = try RoutingDomainDecoder.validateAndResolvePolicy(
        profileJSON: try routing.profileWorkingJSON(id: pid),
        policy: existingPolicy,
        catalog: try explainCatalogPayload(groups: groups),
        managedLists: try routing.managedListStates(profileID: pid),
        validationMode: "trustedRepair"
      )
      try enforceMeasuredPolicyBudget(
        profileID: pid,
        policy: existingPolicy,
        groups: groups,
        validated: validated
      )
    }
    var bindings = routing.policyBindingsSnapshot().filter {
      if case .groupMember(let gid, _) = $0.locator { return gid != group.id }
      return true
    }
    for (idx, member) in group.members.enumerated() {
      let ev = try bindingEvidence(for: member.server)
      bindings.append(TrackedPolicyBinding(
        locator: .groupMember(groupId: group.id, memberId: member.id),
        evidence: ev,
        wasSelected: group.selectedMemberId == member.id,
        memberIndex: idx
      ))
    }
    try stageAndCommitPolicyState(groups: groups, bindings: bindings)
    return routing.snapshot()
  }

  func deletePolicyGroup(
    id: String,
    expectedRevision: UInt64,
    policyResolution: [String: Any]? = nil
  ) throws -> [String: Any] {
    guard trustedPolicyGroupsEnabled else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "policyGroupsDisabled"))
    }
    guard transaction == nil, !publicationRecoveryRequired, !runtimeReconciliationRequired else {
      throw SubscriptionError.invalidState
    }
    guard expectedRevision == coordinatedRevision else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    let existing = routing.policyGroupsSnapshot()
    guard existing.contains(where: { $0.id == id }) else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_reference_missing"))
    }
    let impact = try policyImpact(mutation: .deleteGroup(id))
    let affectedProfiles = impact["affectedProfiles"] as? [[String: Any]] ?? []
    let remainingGroups = existing.filter { $0.id != id }
    var bindings = routing.policyBindingsSnapshot().filter {
      if case .groupMember(let gid, _) = $0.locator { return gid != id }
      return true
    }
    var updatedPolicies: [String: RoutingPolicyDocument?] = [:]
    var editedProfileIDs: Set<String> = []
    if !affectedProfiles.isEmpty {
      guard let resolution = policyResolution else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_group_in_use", reason: "groupReferencedByProfile"))
      }
      guard let action = resolution["action"] as? String,
            ["block", "repair", "replaceWith"].contains(action) else {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
      }
      let replacementTarget: PolicyTarget
      switch action {
      case "block":
        replacementTarget = .block
      case "repair":
        replacementTarget = .unavailable(.missing)
      default:
        guard let rawTarget = resolution["target"] as? [String: Any] else {
          throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
        }
        let decodedTarget: PolicyTarget
        do {
          decodedTarget = try RoutingDomainDecoder.decodeJSONObject(PolicyTarget.self, from: rawTarget)
        } catch {
          throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
        }
        switch decodedTarget {
        case .server(let ref):
          guard let record = catalog.subscriptions.first(where: { $0.id == ref.subscriptionId }),
                let node = record.nodes.first(where: { $0.id == ref.nodeId }),
                let meta = try resolveNodeMetadata(node),
                nodeEligibility(node, chained: meta.chained) == "eligible" else {
            throw RoutingStoreError.policy(PolicyDomainError(code: "policy_member_unavailable"))
          }
          replacementTarget = .server(ref)
        case .group(let targetGroupID):
          guard targetGroupID != id,
                remainingGroups.contains(where: { $0.id == targetGroupID }) else {
            throw RoutingStoreError.policy(PolicyDomainError(code: "policy_reference_missing"))
          }
          replacementTarget = .group(targetGroupID)
        default:
          throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid"))
        }
      }
      let affectedIDs = Set(affectedProfiles.compactMap { $0["profileId"] as? String })
      for pid in affectedIDs.sorted() {
        guard let currentPolicy = routing.profilePolicy(id: pid) else { continue }
        var newRules: [PolicyRule] = []
        var changedRuleLocators: Set<PolicyBindingLocator> = []
        var addedBindings: [TrackedPolicyBinding] = []
        for rule in currentPolicy.rules {
          switch rule {
          case .custom(let rid, let domains, let ips, .group(let gid)) where gid == id:
            newRules.append(.custom(id: rid, domains: domains, ips: ips, target: replacementTarget))
            let loc = PolicyBindingLocator.customRule(profileId: pid, ruleId: rid)
            changedRuleLocators.insert(loc)
            if case .server(let ref) = replacementTarget {
              addedBindings.append(TrackedPolicyBinding(locator: loc, evidence: try bindingEvidence(for: ref)))
            }
          case .managed(let sid, .group(let gid)) where gid == id:
            newRules.append(.managed(sourceId: sid, target: replacementTarget))
            let loc = PolicyBindingLocator.managedRule(profileId: pid, sourceId: sid)
            changedRuleLocators.insert(loc)
            if case .server(let ref) = replacementTarget {
              addedBindings.append(TrackedPolicyBinding(locator: loc, evidence: try bindingEvidence(for: ref)))
            }
          default:
            newRules.append(rule)
          }
        }
        let nextPolicy = RoutingPolicyDocument(version: currentPolicy.version, rules: newRules)
        let validationMode = action == "repair" ? "trustedRepair" : "userEdit"
        let validated = try validatePolicyDraft(
          profileID: pid,
          policy: nextPolicy,
          groups: remainingGroups,
          validationMode: validationMode
        )
        if action == "replaceWith" {
          try enforceMeasuredPolicyBudget(
            profileID: pid,
            policy: nextPolicy,
            groups: remainingGroups,
            validated: validated
          )
        }
        bindings.removeAll { changedRuleLocators.contains($0.locator) }
        bindings.append(contentsOf: addedBindings)
        updatedPolicies[pid] = nextPolicy
        editedProfileIDs.insert(pid)
      }
    }
    try stageAndCommitPolicyState(
      groups: remainingGroups,
      profilePolicies: updatedPolicies,
      bindings: bindings,
      markEditedProfileIDs: editedProfileIDs
    )
    return routing.snapshot()
  }

  /// Updates a `select` policy group's persisted `selectedMemberId` and binding `wasSelected` markers.
  /// Enforces optimistic `expectedRevision` when supplied and never accepts non-select groups or unknown members.
  func selectPolicyMember(
    groupID: String,
    memberID: String,
    expectedRevision: UInt64?
  ) throws -> (revision: UInt64, group: PolicyGroup, groups: [PolicyGroup]) {
    guard trustedPolicyGroupsEnabled else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "policyGroupsDisabled"))
    }
    guard transaction == nil, !publicationRecoveryRequired, !runtimeReconciliationRequired else {
      throw SubscriptionError.invalidState
    }
    if let expectedRevision, expectedRevision != coordinatedRevision {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    var groups = routing.policyGroupsSnapshot()
    guard let idx = groups.firstIndex(where: { $0.id == groupID }) else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_invalid", reason: "groupNotFound"))
    }
    guard groups[idx].strategy == .select else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_strategy_unsupported", reason: "notSelectGroup"))
    }
    guard groups[idx].members.contains(where: { $0.id == memberID }) else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_member_unavailable", reason: "memberNotFound"))
    }
    groups[idx].selectedMemberId = memberID
    groups[idx].blockedReason = nil
    let updatedGroup = groups[idx]
    var bindings = routing.policyBindingsSnapshot()
    for bIdx in bindings.indices {
      if case .groupMember(let gid, let mid) = bindings[bIdx].locator, gid == groupID {
        bindings[bIdx].wasSelected = (mid == memberID)
      }
    }
    try stageAndCommitPolicyState(groups: groups, bindings: bindings)
    return (coordinatedRevision, updatedGroup, groups)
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
    expectedRevision: UInt64,
    validationMode: String = "userEdit"
  ) throws -> [String: Any] {
    guard transaction == nil, !publicationRecoveryRequired, !runtimeReconciliationRequired else {
      throw SubscriptionError.invalidState
    }
    guard expectedRevision == coordinatedRevision else {
      throw RoutingStoreError.policy(PolicyDomainError(code: "policy_revision_conflict"))
    }
    if let policy {
      if !policy.referencedGroupIDs.isEmpty && !trustedPolicyGroupsEnabled {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "policyGroupsDisabled"))
      }
      if !trustedFixedTargetsEnabled {
        throw RoutingStoreError.policy(PolicyDomainError(code: "policy_runtime_unsupported", reason: "fixedTargetsDisabled"))
      }
      let catalogGroups = routing.policyGroupsSnapshot()
      let referencedIDs = policy.referencedGroupIDs
      let validationGroups = validationMode == "userEdit"
        ? catalogGroups.filter { !Self.isRepairBlocked($0) || referencedIDs.contains($0.id) }
        : catalogGroups
      if validationGroups.count < catalogGroups.count {
        _ = try validatePolicyDraft(
          profileID: profileID,
          policy: policy,
          groups: catalogGroups,
          validationMode: "trustedRepair"
        )
      }
      let validated = try validatePolicyDraft(
        profileID: profileID,
        policy: policy,
        groups: validationGroups,
        validationMode: validationMode
      )
      try enforceMeasuredPolicyBudget(
        profileID: profileID,
        policy: policy,
        groups: catalogGroups,
        validated: validated
      )
    }
    let bindings = try rebuiltProfileBindings(
      from: routing.policyBindingsSnapshot(),
      profileID: profileID,
      policy: policy
    )
    try stageAndCommitPolicyState(
      groups: routing.policyGroupsSnapshot(),
      profilePolicies: [profileID: policy],
      bindings: bindings,
      markEditedProfileIDs: [profileID]
    )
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
    let catalogNodes = try reconcileCatalogNodesPayload(for: catalog, mergeEvidence: [:])
    let payload: [String: Any] = [
      "policyVersion": 1,
      "revision": coordinatedRevision,
      "catalogNodes": catalogNodes,
      "profiles": try routing.policyProfileEntriesForReconcile(),
      "policyGroups": try RoutingDomainDecoder.encodeJSONArray(routing.policyGroupsSnapshot()),
      "bindings": try RoutingDomainDecoder.encodeJSONArray(routing.policyBindingsSnapshot()),
      "confirmations": try confirmations.map { try RoutingDomainDecoder.encodeJSONObject($0) },
    ]
    let reply = try RoutingDomainDecoder.reconcilePolicy(payload)
    let groups: [PolicyGroup] = try (reply["policyGroups"] as? [Any] ?? []).map {
      try RoutingDomainDecoder.decodeJSONObject(PolicyGroup.self, from: $0)
    }
    let bindings: [TrackedPolicyBinding] = try (reply["bindings"] as? [Any] ?? []).map {
      try RoutingDomainDecoder.decodeJSONObject(TrackedPolicyBinding.self, from: $0)
    }
    var policies: [String: RoutingPolicyDocument?] = [:]
    for entry in reply["profiles"] as? [[String: Any]] ?? [] {
      guard let pid = entry["id"] as? String, let rawPolicy = entry["policy"] else { continue }
      policies[pid] = try RoutingDomainDecoder.decodeJSONObject(RoutingPolicyDocument.self, from: rawPolicy)
    }
    try stageAndCommitPolicyState(groups: groups, profilePolicies: policies, bindings: bindings)
    return [
      "revision": coordinatedRevision,
      "outcomes": reply["outcomes"] ?? [],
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

  private func saveCatalog(affectsRefreshMerge: Bool = true, coordinatedTarget: UInt64? = nil, bumpCoordinated: Bool = true) throws {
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
      try data.write(to: catalogURL, options: [.atomic])
    } catch {
      coordinatedRevision = previousCoordinated
      catalog.catalogRevision = previousCatalogRevision
      throw error
    }
    catalogRevision &+= 1
    if affectsRefreshMerge { durableEditRevision &+= 1 }
    routing.setCoordinatedRevision(coordinatedRevision)
  }

  private func storeSecret(_ data: Data, ref: String) throws {
    guard !data.isEmpty, data.count <= Self.maxFeedBytes else {
      throw SubscriptionError.keychainFailure
    }
    let status = secretAccess.add([
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: Self.service,
      kSecAttrAccount: ref,
      kSecAttrAccessGroup: try effectiveAccessGroup(),
      kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      kSecAttrSynchronizable: false,
      kSecUseDataProtectionKeychain: true,
      kSecValueData: data,
    ] as CFDictionary, nil)
    guard status == errSecSuccess else { throw SubscriptionError.keychainFailure }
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
    var value: CFTypeRef?
    let status = secretAccess.copy([
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: Self.service,
      kSecAttrAccount: ref,
      kSecAttrAccessGroup: try effectiveAccessGroup(),
      kSecUseDataProtectionKeychain: true,
      kSecReturnData: true,
      kSecMatchLimit: kSecMatchLimitOne,
    ] as CFDictionary, &value)
    if status == errSecItemNotFound {
      return try migrateLegacySecret(ref: ref)
    }
    guard status == errSecSuccess, let data = value as? Data else {
      throw SubscriptionError.keychainFailure
    }
    return data
  }

  /// The secret `ref`, or nil when neither Keychain has it (an item lost or removed); one that cannot be read fails.
  private func storedSecret(ref: String) throws -> Data? {
    let accessGroup = try effectiveAccessGroup()
    for dataProtection in [true, false] {
      var query: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: Self.service,
        kSecAttrAccount: ref, kSecAttrAccessGroup: accessGroup, kSecMatchLimit: kSecMatchLimitOne]
      if dataProtection { query[kSecUseDataProtectionKeychain] = true }
      switch secretAccess.copy(query as CFDictionary, nil) {
      case errSecSuccess: return try readSecret(ref: ref)
      case errSecItemNotFound: continue
      default: throw SubscriptionError.keychainFailure
      }
    }
    return nil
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
/// candidate when the user selected another server meanwhile.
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
  var publishedRevision: String?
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
  var contentDigest: String?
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
}

/// A provider's reserve policy: its ordinary servers, the first being its automatic entry, and its metered reserve ones.
struct ProviderReserve: Codable, Equatable {
  let primary: [String]
  let reserve: [String]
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
  /// Its place in the feed it came from, the order the next refresh pairs in; nil until a refresh.
  var feedIndex: Int? = nil
  /// Whether this node's Xray config defines its own routing graph (rules, multiple outbounds, or freedom/blackhole).
  var serverRouting: Bool? = nil
  /// Canonical SHA-256 identity digests from Rust `subscriptionMerge` (`policyVersion: 1`).
  var identityDigest: String? = nil
  var stableIdentityDigest: String? = nil
  var chainedOutbound: Bool? = nil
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
  var systemResolverDNS = false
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
  /// The core's download failure class, such as rate_limited, so the app can say whose fault it is.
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

