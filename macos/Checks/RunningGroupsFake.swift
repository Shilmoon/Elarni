import Foundation

/// The server groups of a running core. Answers the app's messages about them with the guards of `xray.RunPolicyCommand`,
/// in the envelope of the extension.
final class RunningGroupsFake {
  struct Group {
    var strategy = "select"
    var members = 2
    /// nil: no server of the group can carry traffic.
    var active: Int? = 0
    var generation: UInt64 = 1
  }

  var session: String
  var revision: UInt64
  var sequence: UInt64 = 1
  var groups: [Group]
  /// How often the core read, made a new selection ("select") or checked, and how many messages came in all.
  private(set) var count: [String: Int] = [:]
  /// So many of the next answers to a selection are lost after the core made the choice.
  var lostSelections = 0
  /// The slots of the connections the core still knows, newest last.
  var connections: [[String: Any]] = []
  private var choices: [String: (request: NSDictionary, generation: UInt64)] = [:]

  init(session: String, revision: UInt64, groups: [Group]) {
    self.session = session
    self.revision = revision
    self.groups = groups
  }

  var snapshot: [String: Any] {
    ["session": session, "revision": revision, "policySequence": sequence,
     "groups": groups.enumerated().map { slot, group -> [String: Any] in
       var row: [String: Any] = ["slot": slot, "generation": group.generation, "strategy": group.strategy]
       row["state"] = group.active == nil ? "blocked" : "ready"
       row["active"] = group.active
       if group.active == nil { row["reason"] = "no_available_member" }
       row["members"] = (0..<group.members).map { member -> [String: Any] in
         group.active == nil
           ? ["slot": member, "state": "unavailable", "reason": "unprepared"]
           : ["slot": member, "state": member == group.active ? "active" : "available", "latencyMs": 12 + member, "sampleAgeMs": 1200]
       }
       return row
     }]
  }

  /// nil: the answer is lost.
  func reply(_ request: [String: Any]) -> [String: Any]? {
    count["message", default: 0] += 1
    var fields = request
    let operation = fields.removeValue(forKey: "operation") as? String ?? ""
    fields["schemaVersion"] = nil
    switch operation {
    case "policyCapabilities":
      return ["schemaVersion": 1, "code": "ok", "capabilities": [
        "manifest": 1, "selection": 1, "reload": 1, "dns": 1, "clashGroupImport": 0,
      ]]
    case "connections":
      return ["epoch": 1, "seq": connections.count, "connections": connections]
    default:
      if let refusal = run(operation, fields) { return ["schemaVersion": 1, "code": "error", "error": refusal] }
      if operation == "selectPolicyMember", lostSelections > 0 { lostSelections -= 1; return nil }
      return ["schemaVersion": 1, "code": "ok", "snapshot": snapshot]
    }
  }

  private func run(_ operation: String, _ fields: [String: Any]) -> String? {
    let guards: Set<String> = ["session", "revision", "expectedGroupGeneration", "group"]
    switch operation {
    case "readPolicyGroups" where fields.isEmpty:
      count["read", default: 0] += 1
      return nil
    case "selectPolicyMember" where Set(fields.keys) == guards.union(["requestId", "member"]): break
    case "checkPolicyGroup" where Set(fields.keys) == guards: break
    default: return "policy_invalid"
    }
    let number = fields.compactMapValues { ($0 as? NSNumber)?.uint64Value }
    guard fields["session"] as? String == session else { return "policy_session_changed" }
    guard number["revision"] == revision else { return "policy_revision_conflict" }
    guard let slot = fields["group"] as? Int, groups.indices.contains(slot) else { return "policy_invalid" }
    let selects = operation == "selectPolicyMember"
    guard selects == (groups[slot].strategy == "select") else { return "policy_strategy_unsupported" }
    let fresh = number["expectedGroupGeneration"] == groups[slot].generation
    guard selects else {
      guard fresh else { return "policy_revision_conflict" }
      count["check", default: 0] += 1
      return nil
    }
    guard let member = fields["member"] as? Int, member < groups[slot].members,
          let id = fields["requestId"] as? String else { return "policy_invalid" }
    if let made = choices[id] {
      guard made.request.isEqual(to: fields) else { return "policy_invalid" }
      return made.generation == groups[slot].generation ? nil : "policy_revision_conflict"
    }
    guard fresh else { return "policy_revision_conflict" }
    count["select", default: 0] += 1
    if member != groups[slot].active {
      groups[slot].active = member
      groups[slot].generation += 1
      sequence += 1
    }
    choices[id] = (fields as NSDictionary, groups[slot].generation)
    return nil
  }
}
