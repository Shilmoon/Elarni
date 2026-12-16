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
  static func make(state: String, provider: [String: Any], automation: [String: Any], issueCodes: [String] = []) -> [String: Any] {
    let states: Set<String> = ["disconnected", "prepared", "preparing", "connecting", "connected",
      "disconnecting", "reasserting", "reconnecting", "invalid", "failed", "unavailable"]
    var counters: [String: Any] = [:]
    for key in ["generation", "uptimeSeconds", "uplinkBytes", "downlinkBytes", "txBytes", "rxBytes",
                "tcpConnections", "udpConnections", "memoryBytes", "metricsAvailable", "bridgeLost", "resourceRecoveryRequired"] {
      if let value = provider[key] as? NSNumber, value.doubleValue.isFinite { counters[key] = value }
    }
    if let source = provider["counters"] as? [String: Any] {
      var safe: [String: Any] = [:]
      for key in ["uplinkBytes", "downlinkBytes", "packetsIn", "packetsOut", "activeTcpSessions",
                  "activeUdpSessions", "droppedTcpSessions", "droppedUdpSessions", "heapAllocBytes", "memoryLimitBytes"] {
        if let value = source[key] as? NSNumber, value.doubleValue.isFinite { safe[key] = value }
      }
      counters["counters"] = safe
    }
    let policy = automation["policy"] as? String ?? ""
    let status = automation["status"] as? String ?? ""
    let statuses: Set<String> = ["healthy", "recovered", "selected", "disabled", "stopped", "waitingForPath",
      "offline", "sleeping", "replacing", "exhausted", "healthFailure", "intentRequired", "connectedUnchecked"]
    let issueAllowlist: Set<String> = ["permission_denied", "vpn_configuration_failed", "listener_unavailable", "check_target_failed",
      "connection_failed", "unsupported_policy", "recovery_exhausted", "missing_credentials", "invalid_recovery",
      "invalid_configuration", "recovery_required", "previous_restored", "status_unavailable", "check_failed",
      "provider_unavailable", "disconnect_unconfirmed", "cancelled", "operation_failed", "export_failed",
      "per_app_target_missing", "per_app_target_chained", "settings_busy_connecting"]
    return ["schemaVersion": 2, "platform": "macos", "state": states.contains(state) ? state : "unavailable",
      "recentIssues": issueCodes.prefix(8).map { issueAllowlist.contains($0) ? $0 : "operation_failed" },
      "endpoint": "[REDACTED]", "provider": counters,
      "recovery": ["enabled": automation["enabled"] as? Bool ?? false,
        "policy": ["fixed", "orderedFallback", "lowestLatency"].contains(policy) ? policy : "unknown",
        "pendingRetry": automation["pendingRetry"] as? Bool ?? false,
        "exhausted": automation["exhausted"] as? Bool ?? false,
        "pathAvailable": automation["pathAvailable"] as? Bool ?? false,
        "attempts": automation["attempts"] as? Int ?? 0,
        "lastResult": statuses.contains(status) || AutomationFailure(rawValue: status) != nil ? status : "unknown"]]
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
