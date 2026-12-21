import Foundation

struct AutomationConfiguration: Codable, Equatable {
  enum Policy: String, Codable { case fixed, lowestLatency, orderedFallback }
  struct Target: Codable, Equatable {
    let id: String
    let url: String
    let expectedStatus: Int
    let expectedBody: String

    func validate() throws {
      guard !id.isEmpty, id.count <= 64, url.utf8.count <= 4096,
            id.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "._-".contains($0)) }),
            !url.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
            let parsed = URL(string: url), ["http", "https"].contains(parsed.scheme),
            let host = parsed.host, !host.isEmpty,
            parsed.port.map({ (1...65_535).contains($0) }) ?? true,
            parsed.user == nil, parsed.password == nil, parsed.fragment == nil,
            (200...299).contains(expectedStatus), expectedBody.utf8.count <= 4096 else {
        throw AutomationFailure.invalidConfiguration
      }
    }
  }

  var schemaVersion = 1
  var enabled = false
  var policy = Policy.fixed
  /// The selected server's subscription; backups may come from any.
  var subscriptionID = ""
  var nodeIDs: [String] = []
  var targets: [Target] = []
  /// Allowed servers labelled as entering through Russia; absent from older saves.
  var russianEntryNodeIDs: [String]?

  /// The app's own pages a provider's reserve group is checked by (docs/PROVIDERS.md): HTTPS, answering 204, as the
  /// failover defaults are on every platform. A group never uses edited or provider-supplied pages.
  static let builtInTargets = [
    Target(id: "gstatic", url: "https://www.gstatic.com/generate_204", expectedStatus: 204, expectedBody: ""),
    Target(id: "cloudflare", url: "https://cp.cloudflare.com/generate_204", expectedStatus: 204, expectedBody: "")]

  /// What the core's failover is built from: `saved` while the user's recovery is on; else the provider's reserve
  /// `group` whose automatic entry the tunnel runs on (SubscriptionStore.providerGroup), checked by the app's own pages;
  /// else `saved`, which asks for none. The saved configuration is never changed. `reserve` names the metered servers.
  static func core(_ saved: AutomationConfiguration, group: (subscriptionID: String, primary: [String], reserve: [String])?)
    -> (configuration: AutomationConfiguration, reserve: [String]) {
    guard !saved.enabled, let group else { return (saved, []) }
    var configuration = AutomationConfiguration()
    configuration.enabled = true
    configuration.policy = .orderedFallback
    configuration.subscriptionID = group.subscriptionID
    configuration.nodeIDs = group.primary + group.reserve
    configuration.targets = builtInTargets
    return (configuration, group.reserve)
  }

  /// Public bodies of at least 128 KB that the transfer check fetches from the server a failover or
  /// "lowest latency" round is about to switch to, as the provider's `ProviderTransferCheck` does for
  /// the running one; tests point them at a fixture.
  static var transferTargets = ["https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.js",
                                "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.js"]
  /// The core's 4 s limit without a byte unless a test shortens it.
  static var transferIdleMs: Int?

  /// One transfer check over its targets' verdicts: one "ok" wins, and it is "stalled" only when
  /// each target that answered stalled.
  static func transferVerdict(_ verdicts: [String]) -> String {
    verdicts.contains("ok") ? "ok" : verdicts.contains("stalled") ? "stalled" : "inconclusive"
  }

  func validate() throws {
    guard schemaVersion == 1, subscriptionID.count <= 128, nodeIDs.count <= 1000,
          Set(nodeIDs).count == nodeIDs.count, (russianEntryNodeIDs ?? []).allSatisfy(nodeIDs.contains),
          nodeIDs.allSatisfy({ !$0.isEmpty && $0.count <= 128 }),
          targets.count <= 2,
          Set(targets.map(\.id)).count == targets.count,
          !enabled || (!subscriptionID.isEmpty && !nodeIDs.isEmpty && !targets.isEmpty) else {
      throw AutomationFailure.invalidConfiguration
    }
    for target in targets { try target.validate() }
    if targets.count == 2 {
      let identities = targets.map {
        URL(string: $0.url)?.host?.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
      }
      guard identities[0] != identities[1] else {
        throw AutomationFailure.invalidConfiguration
      }
    }
  }

  /// Recovery's configuration once the user picked `nodeID` by hand: it becomes the primary, and the
  /// allowed backups stay. Shared across macOS and iOS.
  func afterManualChoice(nodeID: String, subscriptionID: String) -> AutomationConfiguration {
    guard enabled else { return self }
    var next = self
    next.nodeIDs = [nodeID] + (next.policy == .fixed ? [] : next.nodeIDs.filter { $0 != nodeID }.prefix(999))
    next.russianEntryNodeIDs = next.russianEntryNodeIDs?.filter(next.nodeIDs.contains)
    next.subscriptionID = subscriptionID
    return next
  }

  /// Probe timeouts that make a health check an endpoint failure. Switching servers
  /// needs both targets to time out when there are two, as on desktop and Android.
  var endpointFailureTimeouts: Int { policy == .fixed || targets.count == 1 ? 1 : 2 }

  /// Whether a failed health probe counts against the server. A timeout always does. A request
  /// that was refused, reset or closed counts for a server whose check passed before on this
  /// connection: its service or its route has gone since. One that never passed may be rejecting
  /// the credentials, or its exit the check targets, which a restart does not change: that
  /// counts only while failover can move to another server (`canLeave`), which must pass the
  /// same check to be kept.
  static func countsAgainstServer(code: String?, stage: String?, passedBefore: Bool, canLeave: Bool = false) -> Bool {
    code == "timeout" || (passedBefore || canLeave) && stage == "target_request"
      && ["failed", "eof", "unexpected_eof", "closed_pipe"].contains(code ?? "")
  }
}

enum AutomationFailure: String, Error {
  case invalidConfiguration, missingCredentials, unsupportedPolicy, unavailableProbePath
  case invalidTarget, indeterminate, endpointFailure, providerFailure, quarantine
  case exhaustedCandidates, staleContext, deadline, replacementRestored, restorationFailed
}

struct AutomationContext: Equatable {
  let epoch: UInt64
  let intentRevision: UInt64
  let nodeID: String
  let reference: String
  let plan: Data
}

enum ConnectionSupportSnapshot {
  /// The policy groups of the tunnel by their counts and known words only: no name, ID or tag of one.
  static func policy(_ live: PolicyLiveSnapshot?, unknown: Bool, errorCode: String?,
                     repair: PolicyRepairStatus) -> [String: Any] {
    let groups: [[String: Any]] = (live?.groups ?? []).map { group in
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
      "liveUnknown": unknown,
      "repairCounts": ["pendingIdentityChanges": repair.pendingIdentityChanges, "unavailableRules": repair.unavailableRules,
        "blockedGroups": repair.blockedGroups, "emptyGroups": repair.emptyGroups],
      "activeGroupCount": groups.count, "activeGroups": groups,
    ]
    if let errorCode {
      summary["liveErrorCode"] = errorCode.hasPrefix("policy_") && DiagnosticsAllowlists.commonIssueCodes.contains(errorCode)
        ? errorCode : "policy_invalid"
    }
    return summary
  }

  static func make(state: String, provider: [String: Any], automation: [String: Any], issueCodes: [String] = []) -> [String: Any] {
    var counters: [String: Any] = [:]
    for key in DiagnosticsAllowlists.providerNumericFields {
      if let value = provider[key] as? NSNumber,
         CFGetTypeID(value) != CFBooleanGetTypeID(),
         value.doubleValue.isFinite {
        counters[key] = value
      }
    }
    for key in DiagnosticsAllowlists.appleProviderBoolFields {
      if let value = provider[key] as? NSNumber, CFGetTypeID(value) == CFBooleanGetTypeID() {
        counters[key] = value
      }
    }
    if let source = provider["counters"] as? [String: Any] {
      var safe: [String: Any] = [:]
      for key in DiagnosticsAllowlists.appleProviderCounterFields {
        if let value = source[key] as? NSNumber,
           CFGetTypeID(value) != CFBooleanGetTypeID(),
           value.doubleValue.isFinite {
          safe[key] = value
        }
      }
      counters["counters"] = safe
    }
    let policy = automation["policy"] as? String ?? ""
    let status = automation["status"] as? String ?? ""
    return ["schemaVersion": DiagnosticsAllowlists.schemaVersion,
      "platform": "macos",
      "state": DiagnosticsAllowlists.states.contains(state) ? state : "unavailable",
      "recentIssues": issueCodes.prefix(DiagnosticsAllowlists.maxRecentIssues).map {
        DiagnosticsAllowlists.commonIssueCodes.contains($0) ? $0 : "operation_failed"
      },
      "endpoint": "[REDACTED]", "provider": counters,
      "recovery": ["enabled": automation["enabled"] as? Bool ?? false,
        "policy": DiagnosticsAllowlists.recoveryPolicies.contains(policy) ? policy : "unknown",
        "pendingRetry": automation["pendingRetry"] as? Bool ?? false,
        "exhausted": automation["exhausted"] as? Bool ?? false,
        "pathAvailable": automation["pathAvailable"] as? Bool ?? false,
        "attempts": automation["attempts"] as? Int ?? 0,
        "lastResult": DiagnosticsAllowlists.appleRecoveryStatuses.contains(status) || AutomationFailure(rawValue: status) != nil ? status : "unknown"]]
  }
}

struct ProbeDiagnostic {
  enum Stage: String, CaseIterable { case localPath, requiredDNS, endpointTCP, authentication, providerBridge, activeTraffic }
  enum Outcome: String { case passed, failed, cancelled, timedOut, unreachable, notTested, unknown }
  let targetOrdinal: Int
  let revision: UInt64
  let deadline: Double
  let started: Double
  var generation: UInt64?
  var duration = 0.0
  var outcomes: [Stage: Outcome] = [:]

  mutating func recordNative(_ details: [String: Any], outcome: Outcome) {
    outcomes[.activeTraffic] = outcome
    // A successful HTTP request does not identify the DNS, endpoint or
    // authentication work performed by the provider's shared connections.
    for stage in [Stage.requiredDNS, .endpointTCP, .authentication] { outcomes[stage] = .unknown }
    for event in (details["events"] as? [[String: Any]] ?? []).prefix(256) {
      if event["stage"] as? String == "target_dns_done", event["role"] as? String == "target" {
        outcomes[.requiredDNS] = Self.outcome(code: event["code"] as? String)
      }
    }
  }

  static func outcome(code: String?) -> Outcome {
    switch code {
    case "ok": .passed
    case "timeout": .timedOut
    case "canceled": .cancelled
    case "failed", "target_dns_failed", "eof", "unexpected_eof", "closed_pipe": .failed
    default: .unknown
    }
  }

  var channelMap: [String: Any] {
    ["targetOrdinal": targetOrdinal, "revision": revision, "deadline": deadline,
     "duration": duration, "generation": generation as Any? ?? NSNull(),
     "stages": Stage.allCases.map { stage in
       ["stage": stage.rawValue, "outcome": (outcomes[stage] ?? .notTested).rawValue]
     }]
  }
}

enum RecoveryDecisionBridge {
  enum Failure: Error, Equatable, Sendable {
    case requestFailed(UInt32)
    case invalidSchemaVersion
    case malformedResponse
  }

  nonisolated static func isStrictSchemaV1(_ value: Any?) -> Bool {
    guard let number = value as? NSNumber,
          CFGetTypeID(number) != CFBooleanGetTypeID() else { return false }
    return number.doubleValue == 1.0 && number.intValue == 1
  }

  nonisolated static func call(
    _ payload: [String: Any],
    hooks: DomainBridge.Hooks = .live
  ) throws -> [String: Any] {
    let reply = try DomainBridge.request("recoveryDecision", payload: payload, hooks: hooks)
    guard reply.status == DomainBridge.okStatus else { throw Failure.requestFailed(reply.status) }
    guard let object = reply.jsonObject() else { throw Failure.malformedResponse }
    guard isStrictSchemaV1(object["schemaVersion"]) else { throw Failure.invalidSchemaVersion }
    return object
  }
}

enum RecoveryLifecycleBridge {
  enum Failure: Error, Equatable, Sendable {
    case requestFailed(UInt32)
    case invalidSchemaVersion
    case malformedResponse
  }

  nonisolated static func call(
    _ payload: [String: Any],
    hooks: DomainBridge.Hooks = .live
  ) throws -> [String: Any] {
    let reply = try DomainBridge.request("recoveryLifecycle", payload: payload, hooks: hooks)
    guard reply.status == DomainBridge.okStatus else { throw Failure.requestFailed(reply.status) }
    guard let object = reply.jsonObject() else { throw Failure.malformedResponse }
    guard RecoveryDecisionBridge.isStrictSchemaV1(object["schemaVersion"]) else {
      throw Failure.invalidSchemaVersion
    }
    return object
  }
}

// Pure policy. All scheduling uses monotonic seconds supplied by the owning app.
struct AutomationPolicy {
  var domainHooks: DomainBridge.Hooks = .live
  /// A lowest-latency round times this many samples over one probe's connection, after a warm-up request.
  static let roundSamples = 3
  /// How long a probe of `samples` requests may take: its warm-up and each sample keep `timeout` seconds
  /// each, as separate probes did.
  static func probeSeconds(timeout: Int, samples: Int) -> Double { Double(timeout * (max(samples, 0) + 1)) }
  /// How long the provider takes at most to start or switch to the plan whose bytes are `plan` (TunnelPlan.startSeconds):
  /// a provider's reserve group waits for its core's verdict.
  static func startSeconds(plan: Data?) -> Double {
    guard let plan, let object = (try? JSONSerialization.jsonObject(with: plan)) as? [String: Any],
          let reserve = (object["failover"] as? [String: Any])?["reserve"] as? [Any], !reserve.isEmpty else { return 15 }
    return 90
  }
  /// How long the provider takes at most to switch to `plan` from `retained`, the plan that runs, which a failed
  /// switch starts again (TunnelPlan.switchSeconds): both starts when either is a reserve group's.
  static func switchSeconds(plan: Data?, retained: Data?) -> Double {
    let next = startSeconds(plan: plan), back = startSeconds(plan: retained)
    return next == 15 && back == 15 ? 15 : next + (retained == nil ? 0 : back)
  }
  /// Whether a probe of `timeout` and `samples` still fits before `deadline` at `now`.
  static func probeFits(now: Double, deadline: Double?, timeout: Int, samples: Int) -> Bool {
    deadline.map { now + probeSeconds(timeout: timeout, samples: samples) < $0 } ?? true
  }

  struct Episode: Codable {
    var schemaVersion = 1
    var attempts = 0
    var exhausted = false
    var interrupted = false
  }
  struct Measurement {
    let samples: [Double]
    let measuredAt: Double
    let epoch: UInt64
    let reference: String
    var median: Double? {
      guard (1...3).contains(samples.count), samples.allSatisfy({ $0.isFinite && $0 >= 0 }) else { return nil }
      return samples.sorted()[(samples.count - 1) / 2]
    }
  }

  private(set) var epoch: UInt64 = 0
  private(set) var path: String?
  private(set) var online = false
  private(set) var sleeping = false
  private(set) var episode = Episode()
  private(set) var episodeStarted: Double?
  private(set) var retryAt: Double?
  private(set) var healthAt: Double?
  private(set) var failures = 0
  private(set) var measurements: [String: Measurement] = [:]
  private(set) var cooldown: [String: Double] = [:]
  private(set) var invalid: Set<String> = []
  private(set) var lastSwitch: Double?
  private(set) var lastOptimization: Double?
  // A spent episode starts over by itself after 150, 300, then 600 s, as on the other platforms.
  // Like there, the step and its deadline live in memory: a relaunch starts at the first wait.
  private(set) var exhaustions = 0
  private(set) var unattendedRearmAt: Double?
  private var rotation = 0
  // The first server a deadline left unmeasured: the next round starts with it.
  private var resumeAt: String?
  // Mobile whitelists pass Russian addresses only: set when a Russian-entry
  // server passes after two foreign-entry ones failed, cleared by a foreign pass.
  private(set) var whitelist = false
  private var foreignFailures: Set<String> = []
  // One restart per stall episode, as on desktop and Android: the server (node and revision) recovery
  // restarted for its confirmed stall. A frozen network still carries small exchanges, which restarting
  // in a loop would cut too, so it is not restarted for one again until a transfer check passes, another
  // server runs or the network path changes. Moving to another server is not held back.
  private(set) var stallRestart: String?
  // The provider session whose confirmed stall made the health check due: once per confirmation.
  private var stallSession: String?

  init(savedEpisode: Episode? = nil) {
    if var savedEpisode {
      if savedEpisode.attempts < 0 { savedEpisode.attempts = 0 }
      // An interrupted process cannot obtain a fresh budget by relaunching.
      if savedEpisode.interrupted || savedEpisode.attempts > 0 { savedEpisode.exhausted = true }
      episode = savedEpisode
    }
  }

  mutating func invalidate(configuration: Bool = false) {
    epoch &+= 1
    measurements.removeAll()
    // Context cancellation must not renew or postpone an unfinished retry episode.
    healthAt = nil
    failures = 0
    if configuration {
      cooldown.removeAll()
      invalid.removeAll()
      rotation = 0
      resumeAt = nil
      lastSwitch = nil
      lastOptimization = nil
    }
  }

  private func lifecycleState(intent: Bool = true) -> [String: Any] {
    [
      "epoch": NSNumber(value: epoch),
      "intent": intent,
      "online": online,
      "sleeping": sleeping,
      "attempts": episode.attempts,
      "failures": failures,
      "exhausted": episode.exhausted,
      "exhaustions": exhaustions,
      "interrupted": episode.interrupted,
      "episodeStarted": episodeStarted as Any? ?? NSNull(),
      "retryAt": retryAt as Any? ?? NSNull(),
      "healthAt": healthAt as Any? ?? NSNull(),
      "status": episode.exhausted ? "exhausted" : (retryAt != nil ? "retrying" : "healthy"),
    ]
  }

  private static func strictBool(_ raw: Any?) -> Bool? {
    guard let n = raw as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { return nil }
    return n.boolValue
  }

  private static func strictInt(_ raw: Any?) -> Int? {
    guard let n = raw as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
    return n.intValue
  }

  private static func strictUInt64(_ raw: Any?) -> UInt64? {
    guard let n = raw as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
    return n.uint64Value
  }

  private static func strictOptionalDouble(_ raw: Any?) -> Double?? {
    if raw == nil || raw is NSNull { return .some(nil) }
    guard let n = raw as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), n.doubleValue.isFinite else { return nil }
    return .some(n.doubleValue)
  }

  @discardableResult
  private mutating func applyLifecycleState(_ state: [String: Any]) -> Bool {
    guard let nextEpoch = Self.strictUInt64(state["epoch"]),
          let nextOnline = Self.strictBool(state["online"]),
          let nextSleeping = Self.strictBool(state["sleeping"]),
          let nextAttempts = Self.strictInt(state["attempts"]),
          let nextFailures = Self.strictInt(state["failures"]),
          let nextExhausted = Self.strictBool(state["exhausted"]),
          let nextExhaustions = Self.strictInt(state["exhaustions"]),
          let nextInterrupted = Self.strictBool(state["interrupted"]),
          let nextStarted = Self.strictOptionalDouble(state["episodeStarted"]),
          let nextRetry = Self.strictOptionalDouble(state["retryAt"]),
          let nextHealth = Self.strictOptionalDouble(state["healthAt"]),
          state["status"] is String else { return false }
    epoch = nextEpoch
    online = nextOnline
    sleeping = nextSleeping
    episode.attempts = nextAttempts
    failures = nextFailures
    episode.exhausted = nextExhausted
    exhaustions = nextExhaustions
    episode.interrupted = nextInterrupted
    episodeStarted = nextStarted
    retryAt = nextRetry
    healthAt = nextHealth
    return true
  }

  @discardableResult
  private mutating func callTransition(
    _ event: String,
    now: Double,
    intent: Bool = true,
    completionEpoch: UInt64? = nil,
    switchCountInEvent: Int = 0,
    initial: Bool = false,
    clearRetry: Bool = false,
    preservePendingRetry: Bool = false
  ) -> [String: Any]? {
    var payload: [String: Any] = [
      "op": "transition",
      "state": lifecycleState(intent: intent),
      "event": event,
      "completionEpoch": completionEpoch.map { NSNumber(value: $0) } as Any? ?? NSNull(),
      "now": now,
      "switchCountInEvent": switchCountInEvent,
    ]
    if initial { payload["initial"] = true }
    if clearRetry { payload["clearRetry"] = true }
    if preservePendingRetry { payload["preservePendingRetry"] = true }
    guard let reply = try? RecoveryLifecycleBridge.call(payload, hooks: domainHooks),
          let state = reply["state"] as? [String: Any],
          applyLifecycleState(state) else { return nil }
    return reply
  }

  mutating func rearm(now: Double) {
    measurements.removeAll()
    unattendedRearmAt = nil
    _ = callTransition("manualConnect", now: now)
  }

  /// Starts a spent episode over once the wait for this step passed. The waits outlast the
  /// roughly 120 s an SNI stays blocked after a burst of handshakes; a connection that passes
  /// a check starts them over.
  mutating func rearmUnattended(now: Double, intent: Bool) -> Bool {
    guard intent, episode.exhausted, online, !sleeping else {
      unattendedRearmAt = nil
      return false
    }
    if unattendedRearmAt == nil { unattendedRearmAt = now + [150, 300, 600][min(exhaustions, 2)] }
    guard now >= unattendedRearmAt! else { return false }
    let count = exhaustions + 1
    rearm(now: now)
    exhaustions = count
    return true
  }

  @discardableResult
  mutating func pathChanged(_ signature: String, available: Bool, now: Double) -> Bool {
    guard path != signature || online != available else { return false }
    let initial = path == nil, returned = available && !online
    if path != signature { stallRestart = nil }
    path = signature
    measurements.removeAll()
    // The first monitor callback after relaunch is reconciliation, not a re-arm. A network
    // that comes back starts a new episode; another address on a working one keeps the budget.
    if !available {
      _ = callTransition("offline", now: now)
    } else if initial || returned {
      if !initial { unattendedRearmAt = nil }
      _ = callTransition("online", now: now, initial: initial)
    } else {
      if !episode.interrupted && !episode.exhausted { unattendedRearmAt = nil }
      _ = callTransition("networkChange", now: now)
    }
    return true
  }

  @discardableResult
  mutating func sleepChanged(_ value: Bool, now: Double) -> Bool {
    guard sleeping != value else { return false }
    measurements.removeAll()
    if value {
      _ = callTransition("sleep", now: now, preservePendingRetry: true)
    } else {
      if !episode.interrupted && !episode.exhausted { unattendedRearmAt = nil }
      _ = callTransition("wake", now: now, preservePendingRetry: true)
    }
    return true
  }

  mutating func stop() {
    measurements.removeAll()
    unattendedRearmAt = nil
    if callTransition("manualStop", now: 0) == nil {
      // Stop is mandatory even if the lifecycle bridge rejects or returns a malformed reply.
      epoch &+= 1
      episode = Episode()
      episodeStarted = nil
      retryAt = nil
      healthAt = nil
      failures = 0
      exhaustions = 0
    }
  }

  mutating func scheduleHealth(now: Double, jitter: Double) {
    guard online, !sleeping, !episode.exhausted else { healthAt = nil; return }
    healthAt = now + 30 * (1 + max(-1, min(1, jitter)) * 0.1)
  }

  mutating func healthy(now: Double, jitter: Double) {
    unattendedRearmAt = nil
    _ = classifyHealth("none", now: now, healthInterval: 30, jitter: jitter, failureThreshold: 3)
  }

  mutating func failedHealth(_ failure: AutomationFailure, stalled: Bool = false) -> Bool {
    classifyHealth(
      stalled ? "stall" : (failure == .endpointFailure ? "endpointFailure" : "otherFailure"),
      now: 0,
      healthInterval: 0,
      jitter: 0,
      failureThreshold: 3
    )
  }

  mutating func classifyHealth(
    _ failureKind: String,
    now: Double,
    healthInterval: Double = 30,
    jitter: Double = 0,
    failureThreshold: Int = 3
  ) -> Bool {
    let payload: [String: Any] = [
      "op": "classifyHealth",
      "state": lifecycleState(),
      "failureKind": failureKind,
      "now": now,
      "healthInterval": healthInterval,
      "jitter": jitter,
      "failureThreshold": failureThreshold,
    ]
    guard let reply = try? RecoveryLifecycleBridge.call(payload, hooks: domainHooks),
          let state = reply["state"] as? [String: Any],
          applyLifecycleState(state),
          let trigger = Self.strictBool(reply["triggerRecovery"]) else { return false }
    return trigger
  }

  mutating func scheduleRetry(now: Double, jitter: Double, allowOffline: Bool = false) -> Double? {
    let payload: [String: Any] = [
      "op": "scheduleRetry",
      "state": lifecycleState(),
      "now": now,
      "jitter": jitter,
      "exhaustionMode": "stopAtExhaustion",
      "applyJitter": true,
      "allowOffline": allowOffline,
    ]
    guard let reply = try? RecoveryLifecycleBridge.call(payload, hooks: domainHooks),
          let state = reply["state"] as? [String: Any],
          applyLifecycleState(state),
          let due = Self.strictOptionalDouble(reply["retryAt"]) else { return nil }
    return due
  }

  mutating func beginRetry(now: Double, allowOffline: Bool = false) -> Bool {
    let payload: [String: Any] = [
      "op": "beginRetry",
      "state": lifecycleState(),
      "now": now,
      "exhaustionMode": "stopAtExhaustion",
      "allowOffline": allowOffline,
    ]
    guard let reply = try? RecoveryLifecycleBridge.call(payload, hooks: domainHooks),
          let state = reply["state"] as? [String: Any],
          applyLifecycleState(state),
          let proceed = Self.strictBool(reply["proceed"]) else { return false }
    return proceed
  }

  var remainingEpisodeTime: Double? {
    episodeStarted.map { $0 + 120 }
  }

  mutating func expireEpisode() {
    _ = callTransition("expireEpisode", now: 0)
  }

  mutating func acceptCompletion(
    epoch completionEpoch: UInt64,
    now: Double,
    intent: Bool = true,
    switchCountInEvent: Int = 0
  ) -> (accepted: Bool, allowSwitch: Bool) {
    guard let reply = callTransition(
      "staleCompletion",
      now: now,
      intent: intent,
      completionEpoch: completionEpoch,
      switchCountInEvent: switchCountInEvent
    ),
    let accepted = Self.strictBool(reply["accepted"]),
    let allowSwitch = Self.strictBool(reply["allowSwitch"]) else {
      return (false, false)
    }
    return (accepted, allowSwitch)
  }

  mutating func coreSwitch(now: Double, intent: Bool = true, switchCountInEvent: Int = 0) -> Bool {
    lastSwitch = now
    stallRestart = nil
    measurements.removeAll()
    unattendedRearmAt = nil
    guard let reply = callTransition(
      "coreSwitch",
      now: now,
      intent: intent,
      switchCountInEvent: switchCountInEvent
    ),
    let allowSwitch = Self.strictBool(reply["allowSwitch"]) else { return false }
    return allowSwitch
  }

  mutating func record(node: String, reference: String, samples: [Double], now: Double) {
    let result = Measurement(samples: samples, measuredAt: now, epoch: epoch, reference: reference)
    if result.median != nil { measurements[node] = result }
    else { measurements.removeValue(forKey: node) }
  }

  mutating func reject(node: String, transient: Bool, now: Double) {
    measurements.removeValue(forKey: node)
    if transient { cooldown[node] = now + 60 }
    else { invalid.insert(node) }
  }

  func score(node: String, reference: String, now: Double) -> Double? {
    guard let result = measurements[node], result.epoch == epoch,
          result.reference == reference, now >= result.measuredAt,
          now - result.measuredAt < 300 else { return nil }
    return result.median
  }

  mutating func round(nodes: [String], current: String?, now: Double) -> [String] {
    var payload: [String: Any] = [
      "op": "round",
      "nodes": nodes,
      "current": current as Any? ?? NSNull(),
      "now": now,
      "cooldown": cooldown.filter { $0.value.isFinite },
      "invalid": Array(invalid).sorted(),
      "rotation": rotation,
    ]
    if let resumeAt { payload["resumeAt"] = resumeAt }
    guard let reply = try? RecoveryDecisionBridge.call(payload, hooks: domainHooks),
          let selected = reply["selected"] as? [String],
          let nextRotation = reply["nextRotation"] as? Int else {
      resumeAt = nil
      return []
    }
    rotation = nextRotation
    resumeAt = reply["nextResumeAt"] as? String
    return selected
  }

  /// The last round ended before measuring `id`: the next starts with it, so servers after a
  /// deadline's cut are not left out round after round.
  mutating func roundStopped(_ id: String) { resumeAt = id }

  /// DPI cuts UDP transports and unusual ports first; TCP 443 looks like HTTPS.
  static func tcp443(_ outbound: [String: Any]) -> Bool {
    tcp443(outbound, hooks: .live)
  }

  static func tcp443(_ outbound: [String: Any], hooks: DomainBridge.Hooks) -> Bool {
    guard let reply = try? RecoveryDecisionBridge.call(["op": "tcp443", "config": outbound], hooks: hooks),
          let value = reply["tcp443"] as? Bool else { return false }
    return value
  }

  mutating func observe(node: String, passed: Bool, russianEntry: Bool) {
    let payload: [String: Any] = [
      "op": "observe",
      "nodeId": node,
      "passed": passed,
      "russianEntry": russianEntry,
      "whitelist": whitelist,
      "foreignFailures": Array(foreignFailures).sorted(),
    ]
    guard let reply = try? RecoveryDecisionBridge.call(payload, hooks: domainHooks),
          let nextWhitelist = reply["whitelist"] as? Bool,
          let nextFailures = reply["foreignFailures"] as? [String] else { return }
    whitelist = nextWhitelist
    foreignFailures = Set(nextFailures)
  }

  /// Russian entries first in whitelist mode, then TCP 443 servers when the
  /// failing one is not; otherwise the user's order.
  func recoveryOrder(_ order: [String], current: String, tcp443: Set<String>, russianEntry: Set<String>) -> [String] {
    let payload: [String: Any] = [
      "op": "recoveryOrder",
      "order": order,
      "current": current,
      "whitelist": whitelist,
      "tcp443": Array(tcp443).sorted(),
      "russianEntry": Array(russianEntry).sorted(),
    ]
    guard let reply = try? RecoveryDecisionBridge.call(payload, hooks: domainHooks),
          let ordered = reply["ordered"] as? [String] else { return order }
    return ordered
  }

  // Outage recovery tries only explicitly allowed alternatives. Measurements
  // optimize a healthy connection; they are not permission to use a backup.
  func recoveryCandidates(policy: AutomationConfiguration.Policy, order: [String],
                          current: String, now: Double) -> [String] {
    let payload: [String: Any] = [
      "op": "recoveryCandidates",
      "policy": policy.rawValue,
      "order": order,
      "current": current,
      "now": now,
      "cooldown": cooldown.filter { $0.value.isFinite },
      "invalid": Array(invalid).sorted(),
    ]
    guard let reply = try? RecoveryDecisionBridge.call(payload, hooks: domainHooks),
          let candidates = reply["candidates"] as? [String] else { return [] }
    return candidates
  }

  func choose(policy: AutomationConfiguration.Policy, order: [String], current: String?,
              scores: [String: Double], healthy: Bool, now: Double) -> String? {
    var payload: [String: Any] = [
      "op": "choose",
      "policy": policy.rawValue,
      "order": order,
      "current": current as Any? ?? NSNull(),
      "scores": scores.filter { $0.value.isFinite },
      "healthy": healthy,
      "now": now,
      "requireHealthyCurrentScore": true,
      "excludeUnhealthyCurrent": false,
    ]
    if let lastSwitch, lastSwitch.isFinite { payload["lastSwitch"] = lastSwitch }
    guard let reply = try? RecoveryDecisionBridge.call(payload, hooks: domainHooks) else { return nil }
    return reply["chosen"] as? String
  }

  /// Whether the running core changes servers by itself and has one left to try, by the provider's
  /// "failover" (nil for a core that has one server). It then leaves a failed server at once and without
  /// a restart, and a failed health check only reports. Once every server it has failed, recovery is the
  /// controller's again: a restart looks the servers' names up anew and reaches the servers the core was
  /// not given.
  static func coreSelects(_ failover: [String: Any]?) -> Bool {
    failover != nil && failover?["exhausted"] as? Bool != true
  }

  /// Whether a failed check is left to a core that changes servers by itself (`failover`: the provider's
  /// read of it), and only reports. `confirmed`: what `failedHealth` said of this failure, the third in a
  /// row with no move of the core between (a move the selection follows starts the count over). That one
  /// is recovery's: its check goes through the packet path, the core's own through each server, so
  /// packets that do not reach a core whose servers all answer would otherwise never be repaired.
  static func leftToCore(_ failure: AutomationFailure, confirmed: Bool, failover: [String: Any]?) -> Bool {
    failure == .endpointFailure && !confirmed && coreSelects(failover)
  }

  /// Whether what goes through the tunnel now goes through `server`: a core that moved to another one by
  /// itself (`failover`, its selector's state) carries a check through that one, whatever the selection is.
  static func coreOn(_ failover: [String: Any]?, server: String) -> Bool {
    (failover?["active"] as? String).map { $0 == server } ?? true
  }

  /// How many servers a plan may name for its core to move to (TunnelFailover.maxServers in the extension).
  static let coreServerLimit = 16

  /// The servers a core takes to move to, of `eligible` in the user's order: all of them, or with more
  /// than `limit` the ones the saved plan of this tunnel names (`kept`) before the others. The plan of the
  /// server the core moved to then names the servers of the plan that runs, which is what lets the
  /// provider take it without a restart (TunnelPlan.adopts).
  static func standIns(_ eligible: [String], kept: Set<String>, limit: Int) -> [String] {
    guard eligible.count > limit else { return eligible }
    var chosen = Set(eligible.filter(kept.contains).prefix(limit))
    for server in eligible where chosen.count < limit { chosen.insert(server) }
    return eligible.filter(chosen.contains)
  }

  /// What the provider says of the running server's transfer checks, at each read of it: true when it newly
  /// confirmed a stall, which makes the health check due now, as desktop and Android do. A passing check,
  /// or another server running, ends the hold of `restartForStall`.
  mutating func transferRead(server: String, session: String, stalled: Bool, passed: Bool, now: Double) -> Bool {
    if passed || server != stallRestart { stallRestart = nil }
    guard stalled else {
      stallSession = nil
      return false
    }
    guard stallSession != session else { return false }
    stallSession = session
    if let healthAt, healthAt > now { self.healthAt = now }
    return true
  }

  /// The core moved its traffic to another server by itself: the round that follows it there is due now.
  /// The time is kept here, as a newly confirmed stall's is, so that whatever asks for the next round after
  /// this read finds the same one. A retry that waits keeps its own time.
  mutating func coreMoved(now: Double) {
    if let healthAt, healthAt > now { self.healthAt = now }
  }

  /// Whether recovery may restart `server` for its confirmed stall: once per stall episode.
  mutating func restartForStall(server: String) -> Bool {
    guard stallRestart != server else { return false }
    stallRestart = server
    return true
  }

  mutating func beginOptimization(now: Double) -> Bool {
    guard now - (lastOptimization ?? -.infinity) >= 300,
          now - (lastSwitch ?? -.infinity) >= 60 else { return false }
    lastOptimization = now
    return true
  }

  @discardableResult
  mutating func switched(now: Double, intent: Bool = true, switchCountInEvent: Int = 0) -> Bool {
    coreSwitch(now: now, intent: intent, switchCountInEvent: switchCountInEvent)
  }

  /// The core moved to another server by itself and the selection followed it. The retries that waited were
  /// the server's it left: none of them reconnects the one it runs on now, which is checked as a new
  /// connection is.
  @discardableResult
  mutating func followed(now: Double, intent: Bool = true, switchCountInEvent: Int = 0) -> Bool {
    coreSwitch(now: now, intent: intent, switchCountInEvent: switchCountInEvent)
  }
}

/// Restarts of a core or packet bridge that stopped by itself:
/// at most two in ten minutes, then the connection stays failed until the user acts.
struct CoreRestartBudget: Equatable {
  static let limit = 2
  static let window = 600.0
  static let bridgeRestartsKey = "ElarniBridgeRestartsV1"
  private(set) var restarts: [Double] = []

  init(restarts: [Double] = []) {
    self.restarts = restarts
  }

  init(defaults: UserDefaults, key: String = bridgeRestartsKey, now: Double = Date().timeIntervalSince1970) {
    let saved = defaults.array(forKey: key) as? [Double] ?? []
    self.restarts = Array(saved.filter { $0.isFinite && $0 <= now && now - $0 < Self.window }.suffix(Self.limit))
  }

  func save(to defaults: UserDefaults, key: String = bridgeRestartsKey, now: Double) {
    let active = restarts.filter { $0.isFinite && $0 <= now && now - $0 < Self.window }
    defaults.set(active, forKey: key)
  }

  func allows(now: Double) -> Bool {
    restarts.filter { $0.isFinite && $0 <= now && now - $0 < Self.window }.count < Self.limit
  }

  mutating func take(now: Double) -> Bool {
    restarts.removeAll { !$0.isFinite || $0 > now || now - $0 >= Self.window }
    guard restarts.count < Self.limit else { return false }
    restarts.append(now)
    return true
  }

  /// The provider's answer to "state" says its core is gone: it keeps the routes, so nothing
  /// leaks, but carries no traffic until a restart. The iPhone app reads it the same way.
  static func coreFailed(_ provider: [String: Any]) -> Bool {
    ["protectedFailure", "quarantinedFailClosed"].contains(provider["state"] as? String ?? "")
      || provider["bridgeLost"] as? Bool == true
      || provider["resourceRecoveryRequired"] as? Bool == true
  }

  /// The provider's packet bridge stopped on its own and cleanup was not quarantined: a live core
  /// switch cannot replace the bridge, so only stopping and starting the provider recovers it.
  static func bridgeLost(_ provider: [String: Any]) -> Bool {
    provider["state"] as? String != "quarantinedFailClosed"
      && provider["bridgeLost"] as? Bool == true
  }
}

// MARK: - Shared Live Policy Control, Replay, Revision History & Repair State (macOS & iOS)

enum PolicyLiveControlError: Error, Equatable, Sendable {
  case code(String)

  var errorCode: String {
    switch self {
    case .code(let value): value
    }
  }
}

struct PolicyLiveMemberStatus: Equatable, Sendable {
  let slot: Int
  let state: String
  let reason: String?
  let latencyMs: Int64?
  let sampleAgeMs: Int64?
}

struct PolicyLiveGroupStatus: Equatable, Sendable {
  let slot: Int
  let generation: UInt64
  let strategy: String
  let state: String
  let active: Int?
  let reason: String?
  let members: [PolicyLiveMemberStatus]
}

enum PolicyLiveSnapshotDecodeResult: Equatable, Sendable {
  case valid(PolicyLiveSnapshot)
  case unknown(errorCode: String)
}

/// Strictly validated live runtime snapshot of installed policy groups (Plan §3.5).
/// Any malformed, out-of-bounds, unknown-version, or state-inconsistent payload decodes as `.unknown`.
struct PolicyLiveSnapshot: Equatable, Sendable {
  static let maxGroups = 128
  static let maxMembersPerGroup = 64
  static let maxTokenBytes = 128

  let session: String
  let revision: UInt64
  let policySequence: UInt64
  let groups: [PolicyLiveGroupStatus]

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

  static func strictInt64(_ value: Any?) -> Int64? {
    guard let number = value as? NSNumber,
          CFGetTypeID(number) != CFBooleanGetTypeID(),
          !CFNumberIsFloatType(number),
          number.doubleValue.isFinite else { return nil }
    return number.int64Value
  }

  static func validToken(_ value: Any?, maxBytes: Int = maxTokenBytes) -> String? {
    guard let text = value as? String, !text.isEmpty, text.utf8.count <= maxBytes,
          !text.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) || CharacterSet.whitespacesAndNewlines.contains($0) }) else {
      return nil
    }
    return text
  }

  static func decodeEnvelope(_ object: [String: Any]) -> PolicyLiveSnapshotDecodeResult {
    if let rawVersion = object["schemaVersion"], !(rawVersion is NSNull) {
      guard strictInt(rawVersion) == 1 else { return .unknown(errorCode: "policy_runtime_unsupported") }
    }
    if let code = object["code"] as? String {
      if code == "ok", let snapObj = object["snapshot"] as? [String: Any] {
        return decode(snapObj)
      }
      if code == "error", let err = validToken(object["error"]) {
        return .unknown(errorCode: err)
      }
      return .unknown(errorCode: "policy_invalid")
    }
    return decode(object)
  }

  static func decode(_ object: [String: Any]) -> PolicyLiveSnapshotDecodeResult {
    for versionKey in ["version", "schemaVersion"] {
      if let raw = object[versionKey], !(raw is NSNull) {
        guard strictInt(raw) == 1 else {
          return .unknown(errorCode: "policy_runtime_unsupported")
        }
      }
    }
    let allowedTop: Set<String> = ["session", "revision", "policySequence", "groups", "version", "schemaVersion"]
    guard object.keys.allSatisfy({ allowedTop.contains($0) }),
          let session = validToken(object["session"]),
          let revision = strictUInt64(object["revision"]),
          let policySequence = strictUInt64(object["policySequence"]),
          let rawGroups = object["groups"] as? [[String: Any]],
          rawGroups.count <= maxGroups else {
      return .unknown(errorCode: "policy_invalid")
    }

    let allowedGroupKeys: Set<String> = ["slot", "generation", "strategy", "state", "active", "reason", "members"]
    let allowedMemberKeys: Set<String> = ["slot", "state", "reason", "latencyMs", "sampleAgeMs"]
    let validStrategies: Set<String> = ["select", "fallback", "url-test"]
    let validGroupStates: Set<String> = ["inactive", "checking", "ready", "degraded", "blocked"]
    let validMemberStates: Set<String> = ["available", "active", "unavailable"]

    var seenGroupSlots = Set<Int>()
    var groups: [PolicyLiveGroupStatus] = []
    groups.reserveCapacity(rawGroups.count)

    for rawGroup in rawGroups {
      guard rawGroup.keys.allSatisfy({ allowedGroupKeys.contains($0) }),
            let slot = strictInt(rawGroup["slot"]), slot >= 0, slot < rawGroups.count,
            seenGroupSlots.insert(slot).inserted,
            let generation = strictUInt64(rawGroup["generation"]),
            let strategy = rawGroup["strategy"] as? String, validStrategies.contains(strategy),
            let state = rawGroup["state"] as? String, validGroupStates.contains(state),
            let rawMembers = rawGroup["members"] as? [[String: Any]],
            rawMembers.count <= maxMembersPerGroup else {
        return .unknown(errorCode: "policy_invalid")
      }
      var activeSlot: Int?
      if let rawActive = rawGroup["active"], !(rawActive is NSNull) {
        guard let parsed = strictInt(rawActive), parsed >= 0, parsed < rawMembers.count else {
          return .unknown(errorCode: "policy_invalid")
        }
        activeSlot = parsed
      }
      var groupReason: String?
      if let rawReason = rawGroup["reason"], !(rawReason is NSNull) {
        guard let text = rawReason as? String, text.utf8.count <= maxTokenBytes,
              !text.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
          return .unknown(errorCode: "policy_invalid")
        }
        groupReason = text.isEmpty ? nil : text
      }

      var seenMemberSlots = Set<Int>()
      var members: [PolicyLiveMemberStatus] = []
      members.reserveCapacity(rawMembers.count)
      var activeMembers: [Int] = []

      for rawMember in rawMembers {
        guard rawMember.keys.allSatisfy({ allowedMemberKeys.contains($0) }),
              let memberSlot = strictInt(rawMember["slot"]), memberSlot >= 0, memberSlot < rawMembers.count,
              seenMemberSlots.insert(memberSlot).inserted,
              let memberState = rawMember["state"] as? String, validMemberStates.contains(memberState) else {
          return .unknown(errorCode: "policy_invalid")
        }
        var memberReason: String?
        if let rawReason = rawMember["reason"], !(rawReason is NSNull) {
          guard let text = rawReason as? String, text.utf8.count <= maxTokenBytes,
                !text.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            return .unknown(errorCode: "policy_invalid")
          }
          memberReason = text.isEmpty ? nil : text
        }
        var latencyMs: Int64?
        if let rawLat = rawMember["latencyMs"], !(rawLat is NSNull) {
          guard let parsed = strictInt64(rawLat), parsed >= 0 else {
            return .unknown(errorCode: "policy_invalid")
          }
          latencyMs = parsed
        }
        var sampleAgeMs: Int64?
        if let rawAge = rawMember["sampleAgeMs"], !(rawAge is NSNull) {
          guard let parsed = strictInt64(rawAge), parsed >= 0 else {
            return .unknown(errorCode: "policy_invalid")
          }
          sampleAgeMs = parsed
        }
        if memberState == "active" { activeMembers.append(memberSlot) }
        members.append(PolicyLiveMemberStatus(
          slot: memberSlot,
          state: memberState,
          reason: memberReason,
          latencyMs: latencyMs,
          sampleAgeMs: sampleAgeMs
        ))
      }

      if state == "ready" || state == "degraded" {
        guard let activeSlot,
              activeMembers == [activeSlot],
              members.first(where: { $0.slot == activeSlot })?.state == "active" else {
          return .unknown(errorCode: "policy_invalid")
        }
      } else {
        guard activeSlot == nil, activeMembers.isEmpty else {
          return .unknown(errorCode: "policy_invalid")
        }
      }

      groups.append(PolicyLiveGroupStatus(
        slot: slot,
        generation: generation,
        strategy: strategy,
        state: state,
        active: activeSlot,
        reason: groupReason,
        members: members
      ))
    }

    return .valid(PolicyLiveSnapshot(
      session: session,
      revision: revision,
      policySequence: policySequence,
      groups: groups
    ))
  }

  /// Translates slot-indexed runtime status into host-facing catalog IDs and labels using ONLY the
  /// exact immutable mapping recorded for `revision` (never guessing from a newer catalog revision).
  func translatedMap(using mapping: PolicyRevisionMapping?) -> [String: Any] {
    let groupRows: [[String: Any]] = groups.map { group in
      let mappedGroup = mapping?.groupsBySlot[group.slot]
      let memberRows: [[String: Any]] = group.members.map { member in
        let mappedMember = mappedGroup?.membersBySlot[member.slot]
        var entry: [String: Any] = [
          "slot": member.slot,
          "state": member.state,
        ]
        if let mappedMember {
          entry["memberId"] = mappedMember.memberID
          entry["label"] = mappedMember.serverLabel
          entry["server"] = ["subscriptionId": mappedMember.subscriptionID, "nodeId": mappedMember.nodeID]
        }
        if let reason = member.reason { entry["reason"] = reason }
        if let latencyMs = member.latencyMs { entry["latencyMs"] = latencyMs }
        if let sampleAgeMs = member.sampleAgeMs { entry["sampleAgeMs"] = sampleAgeMs }
        return entry
      }
      var row: [String: Any] = [
        "slot": group.slot,
        "generation": group.generation,
        "strategy": group.strategy,
        "state": group.state,
        "members": memberRows,
      ]
      if let mappedGroup {
        row["groupId"] = mappedGroup.groupID
        row["name"] = mappedGroup.name
      }
      if let active = group.active {
        row["active"] = active
        if let activeMapped = mappedGroup?.membersBySlot[active] {
          row["activeMemberId"] = activeMapped.memberID
          row["activeMemberLabel"] = activeMapped.serverLabel
        }
      }
      if let reason = group.reason { row["reason"] = reason }
      return row
    }
    return [
      "active": true,
      "unknown": false,
      "session": session,
      "revision": revision,
      "installedRevision": revision,
      "policySequence": policySequence,
      "groups": groupRows,
    ]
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

  enum SelectResultVerdict: Equatable, Sendable {
    case verified
    case needsFreshRead
    case stale
  }

  /// Validates a `selectPolicyMember` response snapshot against the expected request and last
  /// observed snapshot on this session so a stale replayed response from Go's native replay cache
  /// (for example after compensation) can never be persisted over a newer live state.
  static func verifySelectResult(
    _ committed: PolicyLiveSnapshot,
    expectedSession: String,
    expectedRevision: UInt64,
    expectedGroupGeneration: UInt64,
    groupSlot: Int,
    memberSlot: Int,
    previousSnapshot: PolicyLiveSnapshot?
  ) -> SelectResultVerdict {
    guard committed.session == expectedSession,
          committed.revision == expectedRevision,
          let committedGroup = committed.groups.first(where: { $0.slot == groupSlot }),
          committedGroup.active == memberSlot else {
      return .stale
    }
    if let prev = previousSnapshot, prev.session == committed.session {
      if committed.policySequence < prev.policySequence {
        return .stale
      }
      if let prevGroup = prev.groups.first(where: { $0.slot == groupSlot }),
         committedGroup.generation < prevGroup.generation {
        return .stale
      }
      if committed.policySequence == prev.policySequence || committedGroup.generation <= expectedGroupGeneration {
        return .needsFreshRead
      }
      return .verified
    }
    // No prior sequence baseline on this session: confirm against a fresh `readPolicyGroups()`.
    return .needsFreshRead
  }

  /// Confirms that a fresh `readPolicyGroups()` snapshot matches a `selectPolicyMember` result
  /// that required verification (for example after a missing baseline, no-op, or suspicious replay).
  static func confirmFreshSelect(
    fresh: PolicyLiveSnapshot,
    committed: PolicyLiveSnapshot,
    groupSlot: Int,
    memberSlot: Int
  ) -> Bool {
    guard fresh.session == committed.session,
          fresh.revision == committed.revision,
          fresh.policySequence >= committed.policySequence,
          let committedGroup = committed.groups.first(where: { $0.slot == groupSlot }),
          let freshGroup = fresh.groups.first(where: { $0.slot == groupSlot }),
          freshGroup.active == memberSlot,
          freshGroup.generation == committedGroup.generation else {
      return false
    }
    return true
  }
}

/// Bounded FIFO replay cache for live `selectPolicyMember` calls keyed on logical caller inputs
/// BEFORE slot resolution so lost replies replay idempotently and rolled-back writes leave a
/// compensated tombstone that fails closed BEFORE calling Go's native replay cache.
struct PolicySelectionReplayCache: Sendable {
  static let maxEntries = 256
  static let maxCompensatedTombstones = 256

  struct LogicalKey: Equatable, Hashable, Sendable {
    let session: String
    let expectedRevision: UInt64
    let expectedGroupGeneration: UInt64
    let groupID: String
    let memberID: String
  }

  enum LookupResult: Equatable, Sendable {
    case hit(Data)
    case conflict
    case compensated
    case miss
  }

  private struct Entry: Sendable {
    let key: LogicalKey
    let responseJSON: Data
  }

  private(set) var session: String?
  private var entries: [String: Entry] = [:]
  private var order: [String] = []
  private var compensatedKeys: [String: LogicalKey] = [:]
  private var compensatedOrder: [String] = []

  mutating func syncSession(_ current: String?) {
    if session != current {
      session = current
      entries.removeAll()
      order.removeAll()
      compensatedKeys.removeAll()
      compensatedOrder.removeAll()
    }
  }

  mutating func clear() {
    session = nil
    entries.removeAll()
    order.removeAll()
    compensatedKeys.removeAll()
    compensatedOrder.removeAll()
  }

  func lookup(requestID: String, key: LogicalKey) -> LookupResult {
    guard session == key.session else { return .miss }
    if let tombKey = compensatedKeys[requestID] {
      return tombKey == key ? .compensated : .conflict
    }
    guard let existing = entries[requestID] else { return .miss }
    return existing.key == key ? .hit(existing.responseJSON) : .conflict
  }

  mutating func record(requestID: String, key: LogicalKey, responseJSON: Data) {
    if session != key.session {
      syncSession(key.session)
    }
    guard compensatedKeys[requestID] == nil else { return }
    if entries[requestID] == nil {
      if order.count >= Self.maxEntries {
        let evicted = order.removeFirst()
        entries.removeValue(forKey: evicted)
      }
      order.append(requestID)
    }
    entries[requestID] = Entry(key: key, responseJSON: responseJSON)
  }

  /// Records a compensated/invalidated tombstone for `requestID` so retrying it fails closed
  /// before hitting Go's native replay cache. Never deletes an existing tombstone on rollback.
  mutating func invalidate(requestID: String, key: LogicalKey) {
    if session != key.session {
      syncSession(key.session)
    }
    entries.removeValue(forKey: requestID)
    order.removeAll { $0 == requestID }
    if compensatedKeys[requestID] == nil {
      if compensatedOrder.count >= Self.maxCompensatedTombstones {
        let evicted = compensatedOrder.removeFirst()
        compensatedKeys.removeValue(forKey: evicted)
      }
      compensatedOrder.append(requestID)
    }
    compensatedKeys[requestID] = key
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

  struct ServerMapping: Equatable, Sendable {
    let slot: Int
    let subscriptionID: String
    let nodeID: String
    let label: String
  }

  struct RuleMapping: Equatable, Sendable {
    let slot: Int
    let ruleID: String
    let label: String
  }

  let policyRevision: UInt64
  let groupsBySlot: [Int: GroupMapping]
  let serversBySlot: [Int: ServerMapping]
  let rulesBySlot: [Int: RuleMapping]

  func groupSlot(for groupID: String) -> Int? {
    groupsBySlot.values.first(where: { $0.groupID == groupID })?.slot
  }

  func memberSlot(groupSlot: Int, memberID: String) -> Int? {
    groupsBySlot[groupSlot]?.membersBySlot.values.first(where: { $0.memberID == memberID })?.slot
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

/// Shared v2 plan topology comparison used by macOS host (`TunnelMethodChannel`) and iOS (`IOSAppModel`)
/// so Recovery health checks and `followCore` remain valid across live `selectPolicyMember` switches.
enum PolicyPlanTopology {
  static func sameTopologyForLiveSelect(_ a: Data?, _ b: Data) -> Bool {
    guard let a else { return false }
    if a == b { return true }
    func normalized(_ data: Data) -> Data? {
      guard var object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
      if var settings = object["settings"] as? [String: Any] {
        settings["monitoringEnabled"] = nil
        object["settings"] = settings
      }
      if (object["schemaVersion"] as? NSNumber)?.intValue == 2,
         var policy = object["policy"] as? [String: Any],
         var groups = policy["groups"] as? [[String: Any]] {
        policy["revision"] = nil
        policy["catalogDigest"] = nil
        for index in groups.indices where groups[index]["strategy"] as? String == "select" {
          groups[index]["selected"] = nil
        }
        policy["groups"] = groups
        object["policy"] = policy
      }
      return try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }
    guard let left = normalized(a), let right = normalized(b) else { return false }
    return left == right
  }
}
