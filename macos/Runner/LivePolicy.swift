import CryptoKit
import Foundation

enum PolicyLiveControlError: Error, Equatable, Sendable {
  case code(String)

  var errorCode: String {
    switch self {
    case .code(let value): value
    }
  }
}

/// The running tunnel's server groups as the shared library checks and names them (`policyLiveStatus`).
struct PolicyLiveSnapshot: Codable, Equatable, Sendable {
  struct Member: Codable, Equatable, Identifiable, Sendable {
    let slot: Int
    let memberId: String
    let label: String
    let server: PolicyServerRef
    let state: String
    let reason: String?
    let latencyMs: Int64?
    let sampleAgeMs: Int64?
    var id: String { memberId }
  }

  struct Group: Codable, Equatable, Identifiable, Sendable {
    let slot: Int
    let groupId: String
    let name: String
    let generation: UInt64
    let strategy: String
    let state: String
    let active: Int?
    let activeMemberId: String?
    let reason: String?
    let members: [Member]
    var id: String { groupId }
    var isBlockedOrLost: Bool { state == "blocked" || (strategy == "select" && active == nil) }
  }

  let policyVersion: Int
  let session: String
  let revision: UInt64
  let policySequence: UInt64
  let groups: [Group]

  static func strictInt(_ value: Any?) -> Int? {
    guard let number = value as? NSNumber,
          CFGetTypeID(number) != CFBooleanGetTypeID(),
          !CFNumberIsFloatType(number),
          number.doubleValue.isFinite,
          number.doubleValue == Double(number.intValue) else { return nil }
    return number.intValue
  }

  static func strictUInt64(_ value: Any?) -> UInt64? {
    guard let number = value as? NSNumber,
          CFGetTypeID(number) != CFBooleanGetTypeID(),
          !CFNumberIsFloatType(number),
          number.doubleValue.isFinite,
          number.int64Value >= 0,
          Double(number.uint64Value) == number.doubleValue || number.uint64Value > 9_007_199_254_740_992 else {
      return nil
    }
    return number.uint64Value
  }

  static func validToken(_ value: Any?, maxBytes: Int = 128) -> String? {
    guard let text = value as? String, !text.isEmpty, text.utf8.count <= maxBytes,
          !text.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) || CharacterSet.whitespacesAndNewlines.contains($0) }) else {
      return nil
    }
    return text
  }

  /// Projects live policy group selections into Rust `directSources` v2 `liveState.groups`.
  func directSourcesLiveStateGroups() -> [[String: Any]] {
    groups.map { group in
      if (group.state == "ready" || group.state == "degraded"), let active = group.active {
        return ["slot": group.slot, "state": "active", "activeMember": active]
      }
      if group.state == "blocked" {
        return ["slot": group.slot, "state": "blocked"]
      }
      return ["slot": group.slot, "state": "unknown"]
    }
  }
}

/// What an app knows of the server groups of its running tunnel.
struct LivePolicyState: Equatable {
  /// The last status, kept while the running groups are unknown: it tells the next one of the same tunnel from another's.
  private var last: PolicyLiveSnapshot?
  var snapshot: PolicyLiveSnapshot? { error == nil ? last : nil }
  /// Why the running groups are unknown.
  private(set) var error: String?
  /// An answer asked for under another epoch is of a tunnel or catalog that is gone.
  private(set) var epoch: UInt64 = 0

  mutating func bump() { epoch &+= 1 }

  mutating func clear() {
    last = nil
    error = nil
    bump()
  }

  mutating func fail(_ code: String) { error = code }

  /// Takes `next`, unless a later status of the same tunnel is known already.
  mutating func accept(_ next: PolicyLiveSnapshot) {
    if let last {
      if last.session != next.session || last.revision != next.revision {
        bump()
      } else if next.policySequence < last.policySequence {
        return
      }
    }
    last = next
    error = nil
  }
}

extension ConnectionSupportSnapshot {
  /// The server groups of the tunnel by their counts and known words only: no name, ID or tag of one.
  static func policy(_ live: LivePolicyState, connected: Bool, repair: PolicyRepairStatus) -> [String: Any] {
    let groups = (live.snapshot?.groups ?? []).map { group in
      var row: [String: Any] = [
        "strategy": ["select", "fallback", "url-test"].contains(group.strategy) ? group.strategy : "unknown",
        "state": ["inactive", "checking", "ready", "degraded", "blocked"].contains(group.state) ? group.state : "unknown",
        "memberCount": group.members.count,
        "availableMemberCount": group.members.filter { $0.state == "active" || $0.state == "available" }.count,
      ]
      if let reason = group.reason, DiagnosticsAllowlists.policyReasonCodes.contains(reason) { row["reason"] = reason }
      return row
    }
    var summary: [String: Any] = [
      "usingPreviousConfig": repair.usingPreviousConfig, "runningSnapshotDiverged": repair.runningSnapshotDiverged,
      "liveUnknown": connected && live.error != nil,
      "repairCounts": ["pendingIdentityChanges": repair.pendingIdentityChanges, "unavailableRules": repair.unavailableRules,
        "blockedGroups": repair.blockedGroups, "emptyGroups": repair.emptyGroups],
      "activeGroupCount": groups.count, "activeGroups": groups,
    ]
    if let code = live.error {
      summary["liveErrorCode"] = code.hasPrefix("policy_") && DiagnosticsAllowlists.commonIssueCodes.contains(code)
        ? code : "policy_invalid"
    }
    return summary
  }
}

/// Reads, selects and checks the server groups of the running tunnel, for the macOS and the iPhone app.
@MainActor
protocol LivePolicyHost: AnyObject {
  var livePolicy: LivePolicyState { get set }
  var rolledBackPlanDigests: Set<String> { get set }
  var policyRevisionHistory: PolicyRevisionHistory { get }
  var policyRepairStatus: PolicyRepairStatus { get }
  var tunnelConnected: Bool { get }
  func sendToTunnel(_ request: [String: Any], timeout: Double) async throws -> [String: Any]
  func livePolicyAccepted()
}

extension LivePolicyHost {
  nonisolated static func planDigest(_ plan: Data) -> String {
    Data(SHA256.hash(data: plan)).base64EncodedString()
  }

  func noteRolledBackPlan(_ candidate: Data, restored previous: Data?) {
    let candidateDigest = Self.planDigest(candidate)
    if let previous {
      let previousDigest = Self.planDigest(previous)
      rolledBackPlanDigests.remove(previousDigest)
      guard candidateDigest != previousDigest else { return }
    }
    rolledBackPlanDigests.insert(candidateDigest)
  }

  /// The known status of the running groups as an explanation takes it.
  var livePolicyMap: [String: Any]? {
    guard let snapshot = livePolicy.snapshot,
          var map = try? RoutingDomainDecoder.encodeJSONObject(snapshot) else { return nil }
    map["usingPreviousConfig"] = policyRepairStatus.usingPreviousConfig
    return map
  }

  func readLivePolicy() async {
    if let status = try? await askLivePolicy("readPolicyGroups", timeout: 5) { accept(status) }
  }

  /// Switches the running tunnel to another member of a manual group, then saves that with `save`. The tunnel goes back
  /// to `previous` when it cannot be saved.
  func selectLivePolicyMember<Saved>(
    _ choice: LivePolicyGuardValidator.SelectArgs, previous: String?, save: () throws -> Saved
  ) async throws -> Saved {
    guard let session = choice.session, let revision = choice.expectedRevision,
          let generation = choice.expectedGroupGeneration, let requestID = choice.requestID else {
      throw PolicyLiveControlError.code("policy_invalid")
    }
    let group = try installedGroup(choice.groupID, revision: revision)
    guard group.strategy == "select" else { throw PolicyLiveControlError.code("policy_strategy_unsupported") }
    func slot(of memberID: String) -> Int? { group.membersBySlot.values.first { $0.memberID == memberID }?.slot }
    guard let member = slot(of: choice.memberID) else { throw PolicyLiveControlError.code("policy_member_unavailable") }
    var request: [String: Any] = [
      "session": session, "revision": revision, "expectedGroupGeneration": generation,
      "requestId": requestID, "group": group.slot, "member": member,
    ]
    let chosen: PolicyLiveSnapshot
    do {
      chosen = try await askLivePolicy("selectPolicyMember", request, timeout: 10)
    } catch let lost as PolicyLiveControlError where lost.errorCode == "policy_session_changed" {
      // The core may have made the choice and only its answers are lost: then it has to be saved.
      guard let status = try? await askLivePolicy("readPolicyGroups", timeout: 5) else { throw lost }
      let running = status.groups.first { $0.groupId == choice.groupID }?.activeMemberId
      guard status.session == session, status.revision == revision, running == choice.memberID else {
        accept(status)
        throw lost
      }
      chosen = status
    }
    let saved: Saved
    do {
      saved = try save()
    } catch {
      let back = previous.flatMap(slot(of:))
        ?? livePolicy.snapshot?.groups.first { $0.groupId == choice.groupID }?.active
      var restored: PolicyLiveSnapshot?
      if let back, back != member, let switched = chosen.groups.first(where: { $0.groupId == choice.groupID }) {
        request["expectedGroupGeneration"] = switched.generation
        request["requestId"] = "compensate-\(UUID().uuidString.lowercased())"
        request["member"] = back
        restored = try? await askLivePolicy("selectPolicyMember", request, timeout: 5)
      }
      if let restored { accept(restored) } else if livePolicy.error == nil { await readLivePolicy() }
      throw error
    }
    accept(chosen)
    return saved
  }

  /// Has the running tunnel check the servers of an automatic group now.
  func checkLivePolicyGroup(_ check: LivePolicyGuardValidator.CheckArgs) async throws {
    let group = try installedGroup(check.groupID, revision: check.expectedRevision)
    accept(try await askLivePolicy("checkPolicyGroup", [
      "session": check.session, "revision": check.expectedRevision,
      "expectedGroupGeneration": check.expectedGroupGeneration, "group": group.slot,
    ], timeout: 15))
  }

  private func installedGroup(_ id: String, revision: UInt64) throws -> PolicyRevisionMapping.GroupMapping {
    guard tunnelConnected else { throw PolicyLiveControlError.code("policy_session_changed") }
    guard let mapping = policyRevisionHistory.mapping(for: revision) else {
      throw PolicyLiveControlError.code("policy_revision_conflict")
    }
    guard let slot = mapping.groupSlot(for: id), let group = mapping.groupsBySlot[slot] else {
      throw PolicyLiveControlError.code("policy_reference_missing")
    }
    return group
  }

  private func accept(_ status: PolicyLiveSnapshot) {
    updateLivePolicy { $0.accept(status) }
    livePolicyAccepted()
  }

  /// The apps read the groups every two seconds. On iOS a write redraws the screens that show them even when it is equal.
  private func updateLivePolicy(_ change: (inout LivePolicyState) -> Void) {
    var state = livePolicy
    change(&state)
    if state != livePolicy { livePolicy = state }
  }

  /// The status in the tunnel's answer. One that is lost or does not fit leaves the running groups unknown, as does a
  /// refused reading; the refusal of a choice or check says nothing about them.
  private func askLivePolicy(
    _ operation: String, _ fields: [String: Any] = [:], timeout: Double
  ) async throws -> PolicyLiveSnapshot {
    let request = fields.merging(["schemaVersion": 1, "operation": operation]) { $1 }
    let epoch = livePolicy.epoch
    func current() -> Bool { epoch == livePolicy.epoch && tunnelConnected }
    let reply: [String: Any]
    do {
      do {
        reply = try await sendToTunnel(request, timeout: timeout)
      } catch where operation == "selectPolicyMember" && current() {
        // Its answer may be lost: the core knows a repeated selection by its `requestId`.
        reply = try await sendToTunnel(request, timeout: timeout)
      }
    } catch {
      if current() { updateLivePolicy { $0.fail("policy_session_changed") } }
      throw PolicyLiveControlError.code("policy_session_changed")
    }
    guard current() else { throw PolicyLiveControlError.code("policy_session_changed") }
    do {
      return try policyRevisionHistory.liveSnapshot(reply)
    } catch let error as PolicyLiveControlError {
      if operation == "readPolicyGroups" || ["policy_runtime_unsupported", "policy_invalid"].contains(error.errorCode) {
        updateLivePolicy { $0.fail(error.errorCode) }
      }
      throw error
    }
  }
}

/// Immutable per-revision mapping between session-local numeric slots and logical catalog IDs/labels.
struct PolicyRevisionMapping: Equatable, Sendable {
  struct MemberMapping: Equatable, Sendable {
    let slot: Int
    let memberID: String
    let subscriptionID: String
    let nodeID: String
    let serverLabel: String
  }

  struct GroupMapping: Equatable, Sendable {
    let slot: Int
    let groupID: String
    let name: String
    let strategy: String
    let membersBySlot: [Int: MemberMapping]
  }

  struct RuleMapping: Equatable, Sendable {
    let slot: Int
    let ruleID: String
    let label: String
  }

  let policyRevision: UInt64
  let groupsBySlot: [Int: GroupMapping]
  let rulesBySlot: [Int: RuleMapping]

  func groupSlot(for groupID: String) -> Int? {
    groupsBySlot.values.first(where: { $0.groupID == groupID })?.slot
  }

  /// The groups by slot, as `policyLiveStatus` joins them with a status.
  var groupRows: [[String: Any]] {
    groupsBySlot.values.sorted { $0.slot < $1.slot }.map { group in
      let members: [[String: Any]] = group.membersBySlot.values.sorted { $0.slot < $1.slot }.map { member in
        ["id": member.memberID, "label": member.serverLabel,
         "server": ["subscriptionId": member.subscriptionID, "nodeId": member.nodeID]]
      }
      return ["id": group.groupID, "name": group.name, "strategy": group.strategy, "members": members]
    }
  }

  /// Derives manifest rule-slot mappings from `routesV2["rules"]` matching Rust `compiler.rs`
  /// (`PolicyRuleManifest` assigns sequential slots 0, 1, ... exclusively to `target.kind == "group"` rules).
  static func groupRuleMappings(fromRouteModelV2Rules rules: [[String: Any]]) -> [Int: RuleMapping] {
    var result: [Int: RuleMapping] = [:]
    var manifestSlot = 0
    for rule in rules {
      guard let target = rule["target"] as? [String: Any],
            target["kind"] as? String == "group",
            let ruleID = rule["id"] as? String else {
        continue
      }
      let label = ruleID.hasPrefix("managed:") ? String(ruleID.dropFirst("managed:".count)) : ruleID
      result[manifestSlot] = RuleMapping(slot: manifestSlot, ruleID: ruleID, label: label)
      manifestSlot += 1
    }
    return result
  }
}

/// Bounded immutable revision history for resolving `readConnections` dispatch-time `policyRevision`
/// slots strictly against their original revision (never falling back to a newer/pending catalog).
struct PolicyRevisionHistory: Sendable {
  static let maxRevisions = 64

  private var byRevision: [UInt64: PolicyRevisionMapping] = [:]
  private var order: [UInt64] = []

  var count: Int { order.count }

  mutating func record(_ mapping: PolicyRevisionMapping) {
    // Existing revision entries are strictly immutable once captured.
    guard byRevision[mapping.policyRevision] == nil else { return }
    if order.count >= Self.maxRevisions {
      let evicted = order.removeFirst()
      byRevision.removeValue(forKey: evicted)
    }
    order.append(mapping.policyRevision)
    byRevision[mapping.policyRevision] = mapping
  }

  func mapping(for revision: UInt64) -> PolicyRevisionMapping? {
    byRevision[revision]
  }

  mutating func clear() {
    byRevision.removeAll()
    order.removeAll()
  }

  /// The live status in the extension's reply, with the names of its revision's groups.
  func liveSnapshot(_ reply: [String: Any]) throws -> PolicyLiveSnapshot {
    if let version = reply["schemaVersion"], version as? Int != 1 {
      throw PolicyLiveControlError.code("policy_runtime_unsupported")
    }
    guard reply["code"] as? String == "ok", let status = reply["snapshot"] as? [String: Any] else {
      throw PolicyLiveControlError.code(PolicyLiveSnapshot.validToken(reply["error"]) ?? "policy_invalid")
    }
    let installed = PolicyLiveSnapshot.strictUInt64(status["revision"]).flatMap { mapping(for: $0) }
    guard installed != nil || (status["groups"] as? [Any])?.isEmpty == true else {
      throw PolicyLiveControlError.code("policy_revision_conflict")
    }
    do {
      let named = try RoutingDomainDecoder.requestPolicy("policyLiveStatus", payload: [
        "policyVersion": 1, "status": status, "groups": installed?.groupRows ?? [],
      ])
      return try RoutingDomainDecoder.decodeJSONObject(PolicyLiveSnapshot.self, from: named)
    } catch {
      throw PolicyLiveControlError.code("policy_invalid")
    }
  }

  /// Enriches raw `readConnections` entries with dispatch-time group/member/rule labels from their
  /// exact `policyRevision`. Entries whose `policyRevision` is unknown or evicted are marked
  /// `policyLabelUnavailable: true` rather than resolved against a newer/pending catalog.
  func enrichConnections(_ response: [String: Any]) -> [String: Any] {
    guard let rawConnections = response["connections"] as? [[String: Any]] else { return response }
    var out = response
    out["connections"] = rawConnections.map { entry -> [String: Any] in
      var row = entry
      guard let rev = PolicyLiveSnapshot.strictUInt64(entry["policyRevision"]), rev > 0 else {
        return row
      }
      guard let mapping = byRevision[rev] else {
        row["policyLabelUnavailable"] = true
        return row
      }
      var unresolved = false
      if let rawGroupSlot = entry["policyGroupSlot"], !(rawGroupSlot is NSNull) {
        if let gSlot = PolicyLiveSnapshot.strictInt(rawGroupSlot),
           let group = mapping.groupsBySlot[gSlot] {
          row["policyGroupId"] = group.groupID
          row["policyGroupLabel"] = group.name
          row["policyGroupName"] = group.name
          if let rawMemberSlot = entry["policyMemberSlot"], !(rawMemberSlot is NSNull) {
            if let mSlot = PolicyLiveSnapshot.strictInt(rawMemberSlot),
               let member = group.membersBySlot[mSlot] {
              row["policyMemberId"] = member.memberID
              row["policyMemberLabel"] = member.serverLabel
              row["policyTargetLabel"] = "\(group.name) · \(member.serverLabel)"
            } else {
              unresolved = true
            }
          } else {
            row["policyTargetLabel"] = group.name
          }
        } else {
          unresolved = true
        }
      }
      if let rawRuleSlot = entry["policyRuleSlot"], !(rawRuleSlot is NSNull) {
        if let rSlot = PolicyLiveSnapshot.strictInt(rawRuleSlot),
           let rule = mapping.rulesBySlot[rSlot] {
          row["policyRuleId"] = rule.ruleID
          row["policyRuleLabel"] = rule.label
        } else {
          unresolved = true
        }
      }
      if unresolved {
        row["policyLabelUnavailable"] = true
      }
      return row
    }
    return out
  }
}

/// Validates host-side arguments for `selectPolicyMember` and `checkPolicyGroup`.
enum LivePolicyGuardValidator {
  struct SelectArgs: Equatable, Sendable {
    let groupID: String
    let memberID: String
    let session: String?
    let expectedRevision: UInt64?
    let expectedGroupGeneration: UInt64?
    let requestID: String?

    var hasLiveGuards: Bool {
      session != nil || expectedGroupGeneration != nil || requestID != nil
    }
  }

  struct CheckArgs: Equatable, Sendable {
    let groupID: String
    let session: String
    let expectedRevision: UInt64
    let expectedGroupGeneration: UInt64
  }

  static func parseSelect(_ arguments: [String: Any], liveSessionActive: Bool) throws -> SelectArgs {
    let allowed: Set<String> = [
      "id", "groupId", "memberId", "session", "revision",
      "expectedRevision", "expectedGroupGeneration", "requestId",
    ]
    for key in arguments.keys where !allowed.contains(key) {
      throw PolicyLiveControlError.code("policy_invalid")
    }
    let groupID = try parseGroupID(arguments)
    guard let memberID = PolicyLiveSnapshot.validToken(arguments["memberId"]) else {
      throw PolicyLiveControlError.code("policy_invalid")
    }
    let expectedRevision = try parseOptionalRevision(arguments)
    let session = try parseOptionalToken(arguments, key: "session")
    let requestID = try parseOptionalToken(arguments, key: "requestId")
    let expectedGen = try parseOptionalUInt64(arguments, key: "expectedGroupGeneration")

    let parsed = SelectArgs(
      groupID: groupID,
      memberID: memberID,
      session: session,
      expectedRevision: expectedRevision,
      expectedGroupGeneration: expectedGen,
      requestID: requestID
    )
    if liveSessionActive {
      guard parsed.session != nil,
            parsed.expectedRevision != nil,
            parsed.expectedGroupGeneration != nil,
            parsed.requestID != nil else {
        throw PolicyLiveControlError.code("policy_invalid")
      }
    } else if parsed.hasLiveGuards {
      throw PolicyLiveControlError.code("policy_session_changed")
    }
    return parsed
  }

  /// Validates `checkPolicyGroup` arguments; rejects caller-supplied `url`, `target`, or any extra key.
  static func parseCheck(_ arguments: [String: Any]) throws -> CheckArgs {
    let allowed: Set<String> = [
      "id", "groupId", "session", "revision", "expectedRevision", "expectedGroupGeneration",
    ]
    for key in arguments.keys where !allowed.contains(key) {
      throw PolicyLiveControlError.code("policy_invalid")
    }
    let groupID = try parseGroupID(arguments)
    guard let session = PolicyLiveSnapshot.validToken(arguments["session"]),
          let expectedRevision = try parseOptionalRevision(arguments),
          let expectedGen = try parseOptionalUInt64(arguments, key: "expectedGroupGeneration") else {
      throw PolicyLiveControlError.code("policy_invalid")
    }
    return CheckArgs(
      groupID: groupID,
      session: session,
      expectedRevision: expectedRevision,
      expectedGroupGeneration: expectedGen
    )
  }

  private static func parseGroupID(_ arguments: [String: Any]) throws -> String {
    let byID = try parseOptionalToken(arguments, key: "id")
    let byGroupID = try parseOptionalToken(arguments, key: "groupId")
    if let byID, let byGroupID {
      guard byID == byGroupID else { throw PolicyLiveControlError.code("policy_invalid") }
      return byGroupID
    }
    if let resolved = byGroupID ?? byID { return resolved }
    throw PolicyLiveControlError.code("policy_invalid")
  }

  private static func parseOptionalToken(_ arguments: [String: Any], key: String) throws -> String? {
    guard let raw = arguments[key], !(raw is NSNull) else { return nil }
    guard let token = PolicyLiveSnapshot.validToken(raw) else {
      throw PolicyLiveControlError.code("policy_invalid")
    }
    return token
  }

  private static func parseOptionalUInt64(_ arguments: [String: Any], key: String) throws -> UInt64? {
    guard let raw = arguments[key], !(raw is NSNull) else { return nil }
    guard let value = PolicyLiveSnapshot.strictUInt64(raw) else {
      throw PolicyLiveControlError.code("policy_invalid")
    }
    return value
  }

  private static func parseOptionalRevision(_ arguments: [String: Any]) throws -> UInt64? {
    let revA = try parseOptionalUInt64(arguments, key: "revision")
    let revB = try parseOptionalUInt64(arguments, key: "expectedRevision")
    if let revA, let revB {
      guard revA == revB else { throw PolicyLiveControlError.code("policy_invalid") }
      return revA
    }
    return revB ?? revA
  }
}

/// Protected repair publication state surfaced when a connected catalog update introduces policy
/// repair items and keeps the live tunnel safely running on its previous configuration.
struct PolicyRepairStatus: Equatable, Sendable {
  var usingPreviousConfig: Bool = false
  var runningSnapshotDiverged: Bool = false
  var runningCatalogRevision: UInt64? = nil
  var pendingCatalogRevision: UInt64? = nil
  var installedPolicyRevision: UInt64? = nil
  var pendingIdentityChanges: Int = 0
  var unavailableRules: Int = 0
  var blockedGroups: Int = 0
  var emptyGroups: Int = 0
  var divergenceReason: String? = nil

  var affectedCount: Int {
    pendingIdentityChanges + unavailableRules + blockedGroups + emptyGroups
  }
  var hasRepairs: Bool { affectedCount > 0 }

  mutating func take(_ summary: RoutingStore.PolicyRepairSummary, catalogRevision: UInt64) {
    pendingCatalogRevision = catalogRevision
    pendingIdentityChanges = summary.pendingIdentityChanges
    unavailableRules = summary.unavailableRules
    blockedGroups = summary.blockedGroups
    emptyGroups = summary.emptyGroups
  }

  func channelMap(pendingIdentityChangeDetails: [[String: Any]] = []) -> [String: Any] {
    [
      "usingPreviousConfig": usingPreviousConfig,
      "runningSnapshotDiverged": runningSnapshotDiverged,
      "runningCatalogRevision": runningCatalogRevision.map { $0 as Any } ?? NSNull(),
      "pendingCatalogRevision": pendingCatalogRevision.map { $0 as Any } ?? NSNull(),
      "installedPolicyRevision": installedPolicyRevision.map { $0 as Any } ?? NSNull(),
      "pendingIdentityChanges": pendingIdentityChanges,
      "pendingIdentityChangeDetails": pendingIdentityChangeDetails,
      "unavailableRules": unavailableRules,
      "blockedGroups": blockedGroups,
      "emptyGroups": emptyGroups,
      "affectedCount": affectedCount,
      "hasRepairs": hasRepairs,
      "divergenceReason": divergenceReason.map { $0 as Any } ?? NSNull(),
    ]
  }
}
