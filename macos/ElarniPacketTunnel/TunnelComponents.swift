import CryptoKit
import Foundation
import NetworkExtension

protocol XrayCore: AnyObject, Sendable {
  func prepare(
    plan: TunnelPlan,
    endpoint: inout SecretValue,
    servers: [String: SecretValue],
    inboundCredentials: InboundCredentials?,
    attempt: ProviderBoundaryAttempt
  ) async throws -> PreparedXray
  func start(_ prepared: PreparedXray, attempt: ProviderBoundaryAttempt) async throws
  func stop() async throws
  func clearPreparedCache()
  func runningState() async -> CoreRunningState
  func metrics() async -> [String: UInt64]
  // A request through the running core's routing, the way app traffic goes.
  func passesTraffic(url: String, timeout: Int) async -> Bool
  /// A transfer check through the running core: "ok", "stalled" or "inconclusive" (see `ProviderTransferCheck`).
  func transfer(url: String, timeout: Int, idleMs: Int?) async -> String
  /// Where the running core's selector stands, by server; nil for a core that has one server or
  /// could not take the others.
  func failover() async -> ProviderFailoverStatus?
  /// Gives the running core the outbounds of missing members that have an address now (PreparedFailover.restoring);
  /// it checks each before it moves traffic there.
  func restoreFailover(_ outbounds: [Data], token: String) async throws
  /// Tells the running core its network moved, so it checks pooled connections and dials new ones on the
  /// current path. False when the core cannot take the signal.
  func socketPathChanged() async -> Bool
  /// Lists the listed apps' connections that were open before the tunnel started and still run
  /// outside it, for the connections view; macOS lets no program reset another's connections.
  func moveOpenedConnections(shouldRun: @escaping @Sendable () -> Bool) async
  /// Closed policy capability vector supported by the running core.
  func policyCapabilities() async throws -> ProviderPolicyCapabilities
  /// Live, secret-free runtime status of all installed policy groups for the active core session.
  func readPolicyGroups() async throws -> ProviderPolicySnapshot
  /// Switches a `select` policy group's active member in place without restarting Xray, bridge, or settings.
  func selectPolicyMember(
    session: String,
    revision: UInt64,
    expectedGroupGeneration: UInt64,
    requestID: String,
    groupSlot: Int,
    memberSlot: Int
  ) async throws -> ProviderPolicySnapshot
  /// Requests an on-demand health/latency check for a `fallback` or `url-test` policy group after
  /// verifying `session`, `revision`, and `expectedGroupGeneration` against a fresh `readPolicyGroups()` read.
  func checkPolicyGroup(
    session: String,
    revision: UInt64,
    expectedGroupGeneration: UInt64,
    groupSlot: Int
  ) async throws -> ProviderPolicySnapshot
  /// Atomically replaces routing rules and PolicyManifest on the running core without restarting Xray.
  func reloadRoutingWithPolicy(
    configJSON: String,
    policyManifest: Data,
    session: String,
    expectedRevision: UInt64
  ) async throws -> ProviderPolicySnapshot
  /// Recent routing decisions with dispatch-time pinned policy revision and slot indices (JSON UTF-8).
  func readConnections(epoch: Int64, after: UInt64) async throws -> Data
  #if DEBUG
  func injectExit()
  #endif
}

enum CoreRunningState: Equatable, Sendable {
  case running
  case stopped
  case unknown
}

enum ProviderPolicyError: Error, Equatable, Sendable {
  case code(String)

  var errorCode: String {
    switch self {
    case .code(let value): value
    }
  }
}

struct ProviderPolicyCapabilities: Equatable, Sendable {
  let manifest: Int
  let selection: Int
  let reload: Int
  let dns: Int
  let clashGroupImport: Int

  var map: [String: Any] {
    [
      "manifest": manifest,
      "selection": selection,
      "reload": reload,
      "dns": dns,
      "clashGroupImport": clashGroupImport,
    ]
  }

  static func parseStrict(_ object: [String: Any]) throws -> ProviderPolicyCapabilities {
    let allowed: Set<String> = ["manifest", "selection", "reload", "dns", "clashGroupImport"]
    for key in object.keys where !allowed.contains(key) {
      throw ProviderPolicyError.code("policy_invalid")
    }
    guard let manifest = ProviderPolicySnapshot.strictInt(object["manifest"]), manifest >= 0,
          let selection = ProviderPolicySnapshot.strictInt(object["selection"]), selection >= 0,
          let reload = ProviderPolicySnapshot.strictInt(object["reload"]), reload >= 0,
          let dns = ProviderPolicySnapshot.strictInt(object["dns"]), dns >= 0,
          let clashGroupImport = ProviderPolicySnapshot.strictInt(object["clashGroupImport"]), clashGroupImport >= 0 else {
      throw ProviderPolicyError.code("policy_invalid")
    }
    return ProviderPolicyCapabilities(
      manifest: manifest,
      selection: selection,
      reload: reload,
      dns: dns,
      clashGroupImport: clashGroupImport
    )
  }
}

struct ProviderPolicyMemberSnapshot: Equatable, Sendable {
  let slot: Int
  let state: String
  let reason: String?
  let latencyMs: Int64?
  let sampleAgeMs: Int64?

  var map: [String: Any] {
    var out: [String: Any] = ["slot": slot, "state": state]
    if let reason { out["reason"] = reason }
    if let latencyMs { out["latencyMs"] = latencyMs }
    if let sampleAgeMs { out["sampleAgeMs"] = sampleAgeMs }
    return out
  }
}

struct ProviderPolicyGroupSnapshot: Equatable, Sendable {
  let slot: Int
  let generation: UInt64
  let strategy: String
  let state: String
  let active: Int?
  let reason: String?
  let members: [ProviderPolicyMemberSnapshot]

  var map: [String: Any] {
    var out: [String: Any] = [
      "slot": slot,
      "generation": generation,
      "strategy": strategy,
      "state": state,
      "members": members.map(\.map),
    ]
    if let active { out["active"] = active }
    if let reason { out["reason"] = reason }
    return out
  }
}

struct ProviderPolicySnapshot: Equatable, Sendable {
  static let maxGroups = 128
  static let maxMembersPerGroup = 64
  static let maxIdentifierBytes = 128

  let session: String
  let revision: UInt64
  let policySequence: UInt64
  let groups: [ProviderPolicyGroupSnapshot]

  var map: [String: Any] {
    [
      "session": session,
      "revision": revision,
      "policySequence": policySequence,
      "groups": groups.map(\.map),
    ]
  }

  static func validToken(_ value: Any?, maxBytes: Int = maxIdentifierBytes) -> String? {
    guard let text = value as? String, !text.isEmpty, text.utf8.count <= maxBytes,
          !text.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) || CharacterSet.whitespacesAndNewlines.contains($0) }) else {
      return nil
    }
    return text
  }

  static func validReason(_ value: Any?) -> String? {
    guard let text = value as? String, text.utf8.count <= maxIdentifierBytes,
          !text.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
      return nil
    }
    return text.isEmpty ? nil : text
  }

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

  /// Strictly decodes and validates a runtime `PolicyGroupsSnapshot` object.
  /// Rejects unknown schema/contract versions as `policy_runtime_unsupported` and any malformed,
  /// out-of-bounds, or state-inconsistent snapshot as `policy_invalid`.
  static func parseStrict(_ object: [String: Any]) throws -> ProviderPolicySnapshot {
    for versionKey in ["version", "schemaVersion"] {
      if let raw = object[versionKey], !(raw is NSNull) {
        guard strictInt(raw) == 1 else {
          throw ProviderPolicyError.code("policy_runtime_unsupported")
        }
      }
    }
    let allowedTop: Set<String> = ["session", "revision", "policySequence", "groups", "version", "schemaVersion"]
    for key in object.keys where !allowedTop.contains(key) {
      throw ProviderPolicyError.code("policy_invalid")
    }
    guard let session = validToken(object["session"]),
          let revision = strictUInt64(object["revision"]),
          let policySequence = strictUInt64(object["policySequence"]),
          let rawGroups = object["groups"] as? [[String: Any]],
          rawGroups.count <= maxGroups else {
      throw ProviderPolicyError.code("policy_invalid")
    }
    let allowedGroupKeys: Set<String> = ["slot", "generation", "strategy", "state", "active", "reason", "members"]
    let allowedMemberKeys: Set<String> = ["slot", "state", "reason", "latencyMs", "sampleAgeMs"]
    let validStrategies: Set<String> = ["select", "fallback", "url-test"]
    let validGroupStates: Set<String> = ["inactive", "checking", "ready", "degraded", "blocked"]
    let validMemberStates: Set<String> = ["available", "active", "unavailable"]

    var seenGroupSlots = Set<Int>()
    var groups: [ProviderPolicyGroupSnapshot] = []
    groups.reserveCapacity(rawGroups.count)

    for rawGroup in rawGroups {
      for key in rawGroup.keys where !allowedGroupKeys.contains(key) {
        throw ProviderPolicyError.code("policy_invalid")
      }
      guard let slot = strictInt(rawGroup["slot"]), slot >= 0, slot < rawGroups.count,
            seenGroupSlots.insert(slot).inserted,
            let generation = strictUInt64(rawGroup["generation"]),
            let strategy = rawGroup["strategy"] as? String, validStrategies.contains(strategy),
            let state = rawGroup["state"] as? String, validGroupStates.contains(state),
            let rawMembers = rawGroup["members"] as? [[String: Any]],
            rawMembers.count <= maxMembersPerGroup else {
        throw ProviderPolicyError.code("policy_invalid")
      }
      var activeSlot: Int?
      if let rawActive = rawGroup["active"], !(rawActive is NSNull) {
        guard let parsed = strictInt(rawActive), parsed >= 0, parsed < rawMembers.count else {
          throw ProviderPolicyError.code("policy_invalid")
        }
        activeSlot = parsed
      }
      var groupReason: String?
      if let rawReason = rawGroup["reason"], !(rawReason is NSNull) {
        guard rawReason is String else { throw ProviderPolicyError.code("policy_invalid") }
        let text = rawReason as! String
        guard text.utf8.count <= maxIdentifierBytes,
              !text.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
          throw ProviderPolicyError.code("policy_invalid")
        }
        groupReason = text.isEmpty ? nil : text
      }

      var seenMemberSlots = Set<Int>()
      var members: [ProviderPolicyMemberSnapshot] = []
      members.reserveCapacity(rawMembers.count)
      var activeMemberSlots: [Int] = []

      for rawMember in rawMembers {
        for key in rawMember.keys where !allowedMemberKeys.contains(key) {
          throw ProviderPolicyError.code("policy_invalid")
        }
        guard let memberSlot = strictInt(rawMember["slot"]), memberSlot >= 0, memberSlot < rawMembers.count,
              seenMemberSlots.insert(memberSlot).inserted,
              let memberState = rawMember["state"] as? String, validMemberStates.contains(memberState) else {
          throw ProviderPolicyError.code("policy_invalid")
        }
        var memberReason: String?
        if let rawReason = rawMember["reason"], !(rawReason is NSNull) {
          guard rawReason is String else { throw ProviderPolicyError.code("policy_invalid") }
          let text = rawReason as! String
          guard text.utf8.count <= maxIdentifierBytes,
                !text.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw ProviderPolicyError.code("policy_invalid")
          }
          memberReason = text.isEmpty ? nil : text
        }
        var latencyMs: Int64?
        if let rawLat = rawMember["latencyMs"], !(rawLat is NSNull) {
          guard let parsed = strictInt64(rawLat), parsed >= 0 else {
            throw ProviderPolicyError.code("policy_invalid")
          }
          latencyMs = parsed
        }
        var sampleAgeMs: Int64?
        if let rawAge = rawMember["sampleAgeMs"], !(rawAge is NSNull) {
          guard let parsed = strictInt64(rawAge), parsed >= 0 else {
            throw ProviderPolicyError.code("policy_invalid")
          }
          sampleAgeMs = parsed
        }
        if memberState == "active" { activeMemberSlots.append(memberSlot) }
        members.append(ProviderPolicyMemberSnapshot(
          slot: memberSlot,
          state: memberState,
          reason: memberReason,
          latencyMs: latencyMs,
          sampleAgeMs: sampleAgeMs
        ))
      }

      if state == "ready" || state == "degraded" {
        guard let activeSlot,
              activeMemberSlots == [activeSlot],
              members.first(where: { $0.slot == activeSlot })?.state == "active" else {
          throw ProviderPolicyError.code("policy_invalid")
        }
      } else {
        guard activeSlot == nil, activeMemberSlots.isEmpty else {
          throw ProviderPolicyError.code("policy_invalid")
        }
      }

      groups.append(ProviderPolicyGroupSnapshot(
        slot: slot,
        generation: generation,
        strategy: strategy,
        state: state,
        active: activeSlot,
        reason: groupReason,
        members: members
      ))
    }

    return ProviderPolicySnapshot(
      session: session,
      revision: revision,
      policySequence: policySequence,
      groups: groups
    )
  }
}

extension XrayCore {
  func isRunning() async -> Bool { await runningState() == .running }
  func clearPreparedCache() {}
  func restoreFailover(_ outbounds: [Data], token: String) async throws {}
  func moveOpenedConnections() async { await moveOpenedConnections(shouldRun: { true }) }
  func policyCapabilities() async throws -> ProviderPolicyCapabilities {
    throw ProviderPolicyError.code("policy_runtime_unsupported")
  }
  func readPolicyGroups() async throws -> ProviderPolicySnapshot {
    throw ProviderPolicyError.code("policy_runtime_unsupported")
  }
  func selectPolicyMember(
    session: String,
    revision: UInt64,
    expectedGroupGeneration: UInt64,
    requestID: String,
    groupSlot: Int,
    memberSlot: Int
  ) async throws -> ProviderPolicySnapshot {
    throw ProviderPolicyError.code("policy_runtime_unsupported")
  }
  func checkPolicyGroup(
    session: String,
    revision: UInt64,
    expectedGroupGeneration: UInt64,
    groupSlot: Int
  ) async throws -> ProviderPolicySnapshot {
    throw ProviderPolicyError.code("policy_runtime_unsupported")
  }
  func reloadRoutingWithPolicy(
    configJSON: String,
    policyManifest: Data,
    session: String,
    expectedRevision: UInt64
  ) async throws -> ProviderPolicySnapshot {
    throw ProviderPolicyError.code("restart_needed")
  }
  func readConnections(epoch: Int64, after: UInt64) async throws -> Data {
    Data("{}".utf8)
  }
}

/// Serializes `moveOpenedConnections` passes and binds each queued pass to a monotonic core
/// generation so rapid stop/start teardown quiesces in-flight work and stale passes can never
/// operate on a subsequent tunnel session.
final class MoveOpenedCoordinator: @unchecked Sendable {
  private let lock = NSLock()
  private let queue = DispatchQueue(label: "elarni.xray.move-opened", qos: .userInitiated)
  private var active = false
  private var generation: UInt64 = 0
  private let invoke: @Sendable () -> Void

  init(invoke: @escaping @Sendable () -> Void) {
    self.invoke = invoke
  }

  /// Marks a tunnel core active under a fresh monotonic generation token.
  @discardableResult
  func activate() -> UInt64 {
    lock.withLock {
      generation &+= 1
      active = true
      return generation
    }
  }

  /// Invalidates the active generation immediately so queued passes skip on wakeup, then awaits
  /// completion of any pass already executing on the serial queue up to `timeout`.
  /// Returns `true` if the serial queue drained before the deadline, or `false` if timed out.
  @discardableResult
  func invalidateAndQuiesce(timeout: Duration = .seconds(2)) async -> Bool {
    lock.withLock {
      active = false
      generation &+= 1
    }
    let (seconds, attoseconds) = timeout.components
    let nanosDouble = Double(seconds) * 1_000_000_000 + Double(attoseconds) / 1_000_000_000
    let delayNanos = Int(max(0, min(nanosDouble, Double(Int.max / 2))))
    return await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
      final class Gate: @unchecked Sendable {
        let lock = NSLock()
        var continuation: CheckedContinuation<Bool, Never>?
        var timer: DispatchWorkItem?
        init(_ continuation: CheckedContinuation<Bool, Never>) {
          self.continuation = continuation
        }
        func finish(_ drained: Bool) {
          let pending: (CheckedContinuation<Bool, Never>?, DispatchWorkItem?) = lock.withLock {
            let cont = continuation
            continuation = nil
            let item = timer
            timer = nil
            return (cont, item)
          }
          pending.1?.cancel()
          pending.0?.resume(returning: drained)
        }
      }
      let gate = Gate(continuation)
      let timer = DispatchWorkItem { gate.finish(false) }
      gate.lock.withLock { gate.timer = timer }
      DispatchQueue.global(qos: .userInitiated).asyncAfter(
        deadline: .now() + .nanoseconds(delayNanos),
        execute: timer
      )
      queue.async {
        gate.finish(true)
      }
    }
  }

  /// Quiesces in-flight move passes up to `timeout`, runs `stopCore`, and restores activation when
  /// `wasRunning` was true and `stopCore` throws so failed stops leave running state intact.
  func stopQuiescing(
    wasRunning: Bool,
    timeout: Duration = .seconds(2),
    stopCore: () async throws -> Void
  ) async throws {
    _ = await invalidateAndQuiesce(timeout: timeout)
    do {
      try await stopCore()
    } catch {
      if wasRunning { activate() }
      throw error
    }
  }

  /// Enqueues a move pass pinned to the current monotonic generation and caller-supplied predicate.
  func run(shouldRun: @escaping @Sendable () -> Bool = { true }) async {
    let captured: UInt64? = lock.withLock {
      guard active else { return nil }
      return generation
    }
    guard let token = captured else { return }
    await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
      queue.async {
        defer { continuation.resume() }
        let stillCurrent = self.lock.withLock {
          self.active && self.generation == token
        }
        guard stillCurrent, shouldRun() else { return }
        self.invoke()
      }
    }
  }
}

/// What the provider's monitor does with a core that no longer reports itself running. The running generation
/// enters the failure state first, in one step, which keeps the routes and the packets until recovery or Stop; a
/// generation that a switch or Stop has taken over is left alone, as its core is theirs. Then the core is stopped
/// when it actually reported itself stopped (not when the state query itself failed): one whose TUN stopped
/// reading says it no longer runs while it still serves its proxy listeners and the connections it has. Stopping
/// one that ended changes nothing, and a stop that fails leaves the failure shown.
/// A switch admitted during the stop begins in the failure, so one that fails before it commits restores the
/// failure, not "connected" over the stopped core; one that commits waits for the monitor before it stops or starts
/// a core, so this stop never meets the next core. When a switch won first, `.keepMonitoring` tells the monitor
/// to keep polling: a committed switch cancels and joins it, while one that fails before commit restores
/// `.running` so the next poll claims and stops the unhealthy core.
enum ProviderCoreLoss {
  enum Outcome: Equatable, Sendable {
    case protected
    case keepMonitoring
    case done
  }

  static func protect(core: XrayCore, lifecycle: ProviderLifecycleCoordinator,
                      generation: ProviderLifecycleGeneration,
                      stopCore: Bool = true) async -> Outcome {
    if lifecycle.protectFailure(generation) {
      if stopCore { try? await core.stop() }
      return .protected
    }
    return !Task.isCancelled && lifecycle.isActive(generation) ? .keepMonitoring : .done
  }

  /// One non-sleeping monitor pass for core health. Returns `true` when the monitor loop should keep
  /// polling, and `false` when it should exit. `onProtected` runs only when this pass claims
  /// `.protectedFailure` for `generation`. Only an explicit `.stopped` answer stops the core; a
  /// failed state query (`.unknown`) still enters `.protectedFailure` without tearing down a core
  /// that may still be serving.
  static func checkPass(
    core: XrayCore,
    lifecycle: ProviderLifecycleCoordinator,
    generation: ProviderLifecycleGeneration,
    onProtected: () -> Void
  ) async -> Bool {
    let state = await core.runningState()
    guard state != .running else { return true }
    guard !Task.isCancelled, lifecycle.isActive(generation) else { return false }
    switch await protect(core: core, lifecycle: lifecycle, generation: generation, stopCore: state == .stopped) {
    case .protected:
      onProtected()
      return false
    case .keepMonitoring:
      return true
    case .done:
      return false
    }
  }
}

/// Waits up to `calm` seconds between monitor passes while nothing is in progress, so an idle tunnel
/// does not wake the processor every 2 s. Core notifications, wake from sleep and task cancellation
/// end the wait early; each pass still reads all state itself, so no decision rests on a signal.
final class ProviderMonitorWake: @unchecked Sendable {
  static let shared = ProviderMonitorWake()
  static let pace: TimeInterval = 2
  static let calm: TimeInterval = 30

  private let lock = NSLock()
  private var nextID: UInt64 = 0
  private var waiter: (id: UInt64, continuation: CheckedContinuation<Void, Never>, timer: Task<Void, Never>)?
  private var signalled = false

  static func delay(busy: Bool, due: [TimeInterval?], now: TimeInterval, since: TimeInterval? = nil) -> TimeInterval {
    guard !busy else { return pace }
    let elapsed = max(0, now - (since ?? now))
    let earliest = due.compactMap { $0 }.min() ?? .infinity
    return max(pace, min(calm - elapsed, earliest - now))
  }

  static func timer(_ seconds: TimeInterval) -> (sleep: TimeInterval, tolerance: TimeInterval) {
    let clamped = max(0, seconds)
    return (clamped * 0.9, clamped * 0.1)
  }

  func signal() {
    let pending: (CheckedContinuation<Void, Never>, Task<Void, Never>)? = lock.withLock {
      if let current = waiter {
        waiter = nil
        return (current.continuation, current.timer)
      }
      signalled = true
      return nil
    }
    pending?.1.cancel()
    pending?.0.resume()
  }

  func reset() {
    lock.withLock { signalled = false }
  }

  private func resume(id: UInt64) {
    let pending: (CheckedContinuation<Void, Never>, Task<Void, Never>)? = lock.withLock {
      guard waiter?.id == id else { return nil }
      let current = waiter
      waiter = nil
      return current.map { ($0.continuation, $0.timer) }
    }
    pending?.1.cancel()
    pending?.0.resume()
  }

  func wait(seconds: TimeInterval) async {
    let id: UInt64 = lock.withLock {
      nextID &+= 1
      return nextID
    }
    let schedule = Self.timer(seconds)
    await withTaskCancellationHandler {
      await withCheckedContinuation { continuation in
        let toResume: (continuation: CheckedContinuation<Void, Never>, timer: Task<Void, Never>?)? = lock.withLock {
          if signalled || Task.isCancelled {
            signalled = false
            return (continuation, nil)
          }
          let previous = waiter.map { ($0.continuation, $0.timer as Task<Void, Never>?) }
          let timer = Task { [weak self] in
            do {
              try await Task.sleep(for: .seconds(schedule.sleep), tolerance: .seconds(schedule.tolerance))
            } catch {
              return
            }
            self?.resume(id: id)
          }
          waiter = (id, continuation, timer)
          return previous
        }
        toResume?.timer?.cancel()
        toResume?.continuation.resume()
      }
    } onCancel: {
      self.resume(id: id)
    }
  }
}

/// Per-path preparation outcome emitted by `prepareConfig` (Plan §2.2 F2/F3).
struct EndpointPreparationOutcome: Codable, Equatable, Sendable {
  struct MemberSlot: Codable, Equatable, Sendable {
    let group: UInt32
    let member: UInt32
  }

  let addressPath: String
  let outboundTag: String
  let host: String
  let port: UInt16
  let physical: Bool
  let ownerKind: String
  let groupSlots: [UInt32]
  let memberSlots: [MemberSlot]
  let status: String
  let reason: String?
  let resolvedAddress: String?
  let pinned: Bool
  let domainStrategy: String
  let staticAddresses: [String]?

  init(
    addressPath: String, outboundTag: String, host: String, port: UInt16, physical: Bool,
    ownerKind: String, groupSlots: [UInt32], memberSlots: [MemberSlot], status: String,
    reason: String?, resolvedAddress: String?, pinned: Bool, domainStrategy: String,
    staticAddresses: [String]?
  ) {
    self.addressPath = addressPath
    self.outboundTag = outboundTag
    self.host = host
    self.port = port
    self.physical = physical
    self.ownerKind = ownerKind
    self.groupSlots = groupSlots
    self.memberSlots = memberSlots
    self.status = status
    self.reason = reason
    self.resolvedAddress = resolvedAddress
    self.pinned = pinned
    self.domainStrategy = domainStrategy
    self.staticAddresses = staticAddresses
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    addressPath = try c.decode(String.self, forKey: .addressPath)
    outboundTag = try c.decodeIfPresent(String.self, forKey: .outboundTag) ?? ""
    host = try c.decode(String.self, forKey: .host)
    port = try c.decode(UInt16.self, forKey: .port)
    physical = try c.decode(Bool.self, forKey: .physical)
    ownerKind = try c.decode(String.self, forKey: .ownerKind)
    groupSlots = try c.decodeIfPresent([UInt32].self, forKey: .groupSlots) ?? []
    memberSlots = try c.decodeIfPresent([MemberSlot].self, forKey: .memberSlots) ?? []
    status = try c.decode(String.self, forKey: .status)
    reason = try c.decodeIfPresent(String.self, forKey: .reason)
    resolvedAddress = try c.decodeIfPresent(String.self, forKey: .resolvedAddress)
    pinned = try c.decode(Bool.self, forKey: .pinned)
    domainStrategy = try c.decode(String.self, forKey: .domainStrategy)
    staticAddresses = try c.decodeIfPresent([String].self, forKey: .staticAddresses)
  }

  var isOptionalPolicyOrBackup: Bool {
    ["policyFixed", "policyGroup", "recovery", "perApp"].contains(ownerKind)
  }
}

/// F2 responsibility-based readiness summary emitted by `prepareConfig`.
struct PreparationReadiness: Codable, Equatable, Sendable {
  let requiresDefaultProxy: Bool
  let defaultReady: Bool
  let primaryUsable: Bool
  let recoveryRequired: Bool
  let usableRecoveryTags: [String]
  let selectedRecoveryTag: String?
  let explicitDirectFallback: Bool
  let preparedPolicyGroups: Int
  let totalPolicyGroups: Int

  init(
    requiresDefaultProxy: Bool, defaultReady: Bool, primaryUsable: Bool, recoveryRequired: Bool,
    usableRecoveryTags: [String], selectedRecoveryTag: String?, explicitDirectFallback: Bool,
    preparedPolicyGroups: Int, totalPolicyGroups: Int
  ) {
    self.requiresDefaultProxy = requiresDefaultProxy
    self.defaultReady = defaultReady
    self.primaryUsable = primaryUsable
    self.recoveryRequired = recoveryRequired
    self.usableRecoveryTags = usableRecoveryTags
    self.selectedRecoveryTag = selectedRecoveryTag
    self.explicitDirectFallback = explicitDirectFallback
    self.preparedPolicyGroups = preparedPolicyGroups
    self.totalPolicyGroups = totalPolicyGroups
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    requiresDefaultProxy = try c.decode(Bool.self, forKey: .requiresDefaultProxy)
    defaultReady = try c.decode(Bool.self, forKey: .defaultReady)
    primaryUsable = try c.decode(Bool.self, forKey: .primaryUsable)
    recoveryRequired = try c.decode(Bool.self, forKey: .recoveryRequired)
    usableRecoveryTags = try c.decodeIfPresent([String].self, forKey: .usableRecoveryTags) ?? []
    selectedRecoveryTag = try c.decodeIfPresent(String.self, forKey: .selectedRecoveryTag)
    explicitDirectFallback = try c.decode(Bool.self, forKey: .explicitDirectFallback)
    preparedPolicyGroups = try c.decode(Int.self, forKey: .preparedPolicyGroups)
    totalPolicyGroups = try c.decode(Int.self, forKey: .totalPolicyGroups)
  }
}

struct PreparedXray: Sendable {
  var config: String
  var addresses: [String]
  var memoryLimitBytes: Int
  /// Digest of everything that produced `config`; equal digests mean an equal configuration.
  var source: Data? = nil
  /// What the core that runs `config` changes servers by; nil when it has one server.
  var failover: PreparedFailover? = nil
  /// Whether a per-app target server's hostname failed resolution and was closed to a blackhole outbound.
  var perAppTargetUnresolved: Bool = false
  var addressesByTag: [String: Set<String>] = [:]
  /// Standby outbounds in a provider group. Ordinary recovery can adopt a new entry without recompiling.
  var standbyTags: Set<String> = []
  /// Closed v1 `PolicyManifest` JSON paired with `config` for v2 policy sessions.
  var policyManifest: Data? = nil
  /// Secret-free per-member preparation digest from `prepareConfig` (F2/F3).
  var preparationDigest: String? = nil
  /// F2 responsibility-based readiness report from `prepareConfig`.
  var readiness: PreparationReadiness? = nil
  /// Per-endpoint preparation outcomes (resolved address, prepared/failed state, owner role).
  var pathOutcomes: [EndpointPreparationOutcome] = []
  /// Failed optional endpoint `addressPath`s eligible for F3 stable-network retry.
  var retryableOptionalPaths: [String] = []

  var hasRetryableOptionalEndpoints: Bool { !retryableOptionalPaths.isEmpty }

  /// A DNS refresh can move an address between the entry and a standby without changing their union.
  func sameEndpointAddresses(as other: PreparedXray) -> Bool {
    guard addresses.sorted() == other.addresses.sorted() else { return false }
    if standbyTags.isEmpty && other.standbyTags.isEmpty { return true }
    return standbyTags == other.standbyTags && addressesByTag == other.addressesByTag
  }

  /// The server addresses that leave the tunnel's routes. Under Strict (Include all networks) all of them, as recovery
  /// always had it. Without it only a provider's reserve group has standby servers, and theirs stay in the routes: a
  /// feed must not open a way around the tunnel to the addresses it names, and the extension reaches a server it is
  /// not excluded for by its own sockets, as it does a Direct destination. An address the plan's own server or a
  /// per-app target is reached by too stays out.
  func routeExclusions(includeAllNetworks: Bool) -> [String] {
    guard !includeAllNetworks, !standbyTags.isEmpty else { return addresses }
    var standby: Set<String> = [], needed: Set<String> = []
    for (tag, its) in addressesByTag {
      if standbyTags.contains(tag) { standby.formUnion(its) } else { needed.formUnion(its) }
    }
    return addresses.filter { needed.contains($0) || !standby.contains($0) }
  }

  /// Compares two v1 `PolicyManifest` JSON blobs while ignoring `"configDigest"`, so `refreshPath`
  /// can take the in-place `restoreMissing` fast path when only missing reserve-group outbounds changed.
  static func samePolicyManifestIgnoringConfigDigest(_ lhs: Data?, _ rhs: Data?) -> Bool {
    if lhs == rhs { return true }
    guard let lhs, let rhs,
          var left = (try? JSONSerialization.jsonObject(with: lhs)) as? [String: Any],
          var right = (try? JSONSerialization.jsonObject(with: rhs)) as? [String: Any] else {
      return false
    }
    left.removeValue(forKey: "configDigest")
    right.removeValue(forKey: "configDigest")
    guard let leftData = try? JSONSerialization.data(withJSONObject: left, options: [.sortedKeys]),
          let rightData = try? JSONSerialization.data(withJSONObject: right, options: [.sortedKeys]) else {
      return false
    }
    return leftData == rightData
  }

  /// This core once it took `tags` back (PreparedFailover.restoring) with the addresses `next` found for them, running
  /// `config`. Whose address each is stays known, for the routes of the next change.
  func restoring(_ tags: [String], config: String, from next: PreparedXray) -> PreparedXray {
    var byTag = addressesByTag
    var updated = Set(addresses)
    for tag in tags {
      // A closed multi-peer outbound may have resolved only some of its addresses.
      if let old = byTag[tag] { updated.subtract(old) }
      byTag[tag] = next.addressesByTag[tag]
    }
    for owned in byTag.values { updated.formUnion(owned) }
    let restoredTags = Set(tags)
    let updatedManifest: Data? = policyManifest.map { manifestData in
      guard var object = (try? JSONSerialization.jsonObject(with: manifestData)) as? [String: Any] else {
        return manifestData
      }
      object["configDigest"] = SHA256.hash(data: Data(config.utf8)).map { String(format: "%02x", $0) }.joined()
      return (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? manifestData
    }
    var restoredPaths = Set<String>()
    for outcome in pathOutcomes where restoredTags.contains(outcome.outboundTag) {
      restoredPaths.insert(outcome.addressPath)
    }
    for outcome in next.pathOutcomes where restoredTags.contains(outcome.outboundTag) {
      restoredPaths.insert(outcome.addressPath)
    }
    if !retryableOptionalPaths.isEmpty,
       let data = config.data(using: .utf8),
       let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
       let outbounds = object["outbounds"] as? [Any] {
      for path in retryableOptionalPaths {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        if parts.count > 2, parts[0].isEmpty, parts[1] == "outbounds",
           let index = Int(parts[2]), outbounds.indices.contains(index),
           let tag = (outbounds[index] as? [String: Any])?["tag"] as? String,
           restoredTags.contains(tag) {
          restoredPaths.insert(path)
        }
      }
    }
    let updatedRetryable = retryableOptionalPaths.filter { !restoredPaths.contains($0) }
    var updatedOutcomes = pathOutcomes
    if !restoredTags.isEmpty, !next.pathOutcomes.isEmpty {
      let nextByPath = Dictionary(
        next.pathOutcomes.filter { restoredTags.contains($0.outboundTag) }.map { ($0.addressPath, $0) },
        uniquingKeysWith: { _, latest in latest }
      )
      updatedOutcomes = pathOutcomes.map { outcome in
        if restoredTags.contains(outcome.outboundTag), let replacement = nextByPath[outcome.addressPath] {
          return replacement
        }
        return outcome
      }
    }
    let nextFailover = failover?.restored(tags)
    let updatedPreparationDigest: String?
    let updatedReadiness: PreparationReadiness?
    if restoredTags.isEmpty {
      updatedPreparationDigest = preparationDigest
      updatedReadiness = readiness
    } else if nextFailover?.missing == next.failover?.missing,
              byTag == next.addressesByTag,
              updatedOutcomes == next.pathOutcomes,
              updatedRetryable.sorted() == next.retryableOptionalPaths.sorted() {
      updatedPreparationDigest = next.preparationDigest
      updatedReadiness = next.readiness ?? readiness
    } else {
      updatedPreparationDigest = nil
      updatedReadiness = readiness
    }
    return PreparedXray(config: config, addresses: updated.sorted(),
                        memoryLimitBytes: memoryLimitBytes, failover: nextFailover,
                        perAppTargetUnresolved: perAppTargetUnresolved, addressesByTag: byTag, standbyTags: standbyTags,
                        policyManifest: updatedManifest, preparationDigest: updatedPreparationDigest,
                        readiness: updatedReadiness, pathOutcomes: updatedOutcomes, retryableOptionalPaths: updatedRetryable)
  }

  /// Compares full per-member preparation state rather than only the deduplicated exclusion address union.
  /// When two endpoints share an IP or when member availability changes under an identical exclusion union,
  /// this returns `false` so the provider refreshes the core instead of returning `"unchanged"`.
  func preparationMatches(_ other: PreparedXray) -> Bool {
    guard sameEndpointAddresses(as: other),
          perAppTargetUnresolved == other.perAppTargetUnresolved,
          policyManifest == other.policyManifest,
          readiness == other.readiness,
          retryableOptionalPaths.sorted() == other.retryableOptionalPaths.sorted() else {
      return false
    }
    if let lhsDigest = preparationDigest, let rhsDigest = other.preparationDigest {
      guard lhsDigest == rhsDigest else { return false }
    } else if preparationDigest != other.preparationDigest {
      return false
    }
    if !pathOutcomes.isEmpty || !other.pathOutcomes.isEmpty {
      guard pathOutcomes == other.pathOutcomes else { return false }
    }
    if let lhsSource = source, let rhsSource = other.source {
      return lhsSource == rhsSource
    }
    return source == other.source && config == other.config
  }

  private static let perAppOutboundTag = try! NSRegularExpression(pattern: "\\Aelarni[0-9]*-app-[0-9a-f]+(-[0-9]+)?\\z")

  /// Outbound tags of servers or proxies that only per-app routing uses (`lib/desktop_catalog.dart`).
  static func perAppOnlyOutboundTags(config: [String: Any]) -> Set<String> {
    guard let rules = (config["routing"] as? [String: Any])?["rules"] as? [Any] else { return [] }
    var tags: Set<String> = []
    for entry in rules {
      guard let rule = entry as? [String: Any],
            let ruleTag = rule["ruleTag"] as? String,
            ruleTag.hasPrefix("elarni-per-app-listed-"),
            let tag = rule["outboundTag"] as? String,
            perAppOutboundTag.firstMatch(in: tag, range: NSRange(tag.startIndex..., in: tag)) != nil
      else { continue }
      tags.insert(tag)
    }
    return tags
  }

  /// Whether one of `unavailablePaths` ("/outbounds/<index>/…") of a compiled `config` belongs to
  /// a server or proxy that only per-app routing uses (`lib/desktop_catalog.dart`).
  static func perAppOnlyEndpoint(config: [String: Any], unavailablePaths: [String]) -> Bool {
    guard !unavailablePaths.isEmpty, let outbounds = config["outbounds"] as? [Any] else { return false }
    let tags = perAppOnlyOutboundTags(config: config)
    guard !tags.isEmpty else { return false }
    return unavailablePaths.contains { path in
      let parts = path.split(separator: "/", omittingEmptySubsequences: false)
      guard parts.count > 2, parts[0].isEmpty, parts[1] == "outbounds",
            let index = Int(parts[2]), outbounds.indices.contains(index),
            let tag = (outbounds[index] as? [String: Any])?["tag"] as? String
      else { return false }
      return tags.contains(tag)
    }
  }

  static func perAppOnlyEndpoint(configJSON: String, unavailablePaths: [String]) -> Bool {
    guard !unavailablePaths.isEmpty,
          let data = configJSON.data(using: .utf8),
          let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    else { return false }
    return perAppOnlyEndpoint(config: object, unavailablePaths: unavailablePaths)
  }
}

/// What a core is asked to change servers by itself with (libXray's FailoverSpec), and the server
/// each outbound it names is: an outbound's name is the tunnel's own, a server is a keychain entry.
struct PreparedFailover: Sendable, Equatable {
  let balancer: String
  /// The servers' outbounds in the order they are tried; the first is the plan's own.
  private(set) var members: [String]
  let targets: [String]
  let transfers: [String]
  let servers: [String: String]
  /// A provider's reserve group's metered servers' outbounds (docs/PROVIDERS.md); empty without a group, or for one the
  /// core cannot hold whole, whose reserve is then left out.
  private(set) var reserve: [String] = []
  /// The members of a reserve group whose names had no address: closed outbounds the core starts without, asks the
  /// names of again (FailoverStatus.resolve), and takes back once they have one (`restoring`).
  private(set) var missing: [String] = []

  /// `compiled` is compileProfile's "failover" for the servers it was given (`candidates`, each under its own rules,
  /// and `backups` under the tunnel's own: a member names its place in its list), `order` the order the plan tries
  /// them in, and `config` that
  /// configuration once its addresses are resolved, where a server that has none is a closed
  /// outbound. Nil when there is nothing to move to, or no page to tell a server that answers by.
  init?(compiled: Any?, config: [String: Any], selected: String, backups: [String], candidates: [String] = [], order: [String] = [],
        targets: [String], transfers: [String], reserve metered: [String] = [], excluded: Set<String> = [],
        selectedRecoveryTag: String? = nil) {
    guard let compiled = compiled as? [String: Any], let balancer = compiled["balancer"] as? String,
          let named = compiled["members"] as? [[String: Any]],
          let outbounds = config["outbounds"] as? [[String: Any]],
          let balancers = (config["routing"] as? [String: Any])?["balancers"] as? [[String: Any]],
          balancers.contains(where: { $0["tag"] as? String == balancer }) else { return nil }
    let open = Set(outbounds.filter { $0["protocol"] as? String != "blackhole" }.compactMap { $0["tag"] as? String })
    var members: [String] = [], servers: [String: String] = [:]
    // Every server the compiler took, resolved or not; the plan's own is the first.
    var taken: Set<String> = [selected]
    var primaryOpen = false
    for (index, member) in named.enumerated() {
      guard let tag = member["tag"] as? String else { return nil }
      if index == 0 {
        primaryOpen = open.contains(tag)
        servers[tag] = selected
      } else if let server = Self.server(member, backups: backups, candidates: candidates), servers[tag] == nil {
        taken.insert(server)
        servers[tag] = server
      } else { continue }
      members.append(tag)
    }
    // A provider's reserve group holds only whole: with a member the compiler left out, no metered server takes traffic.
    // A whole group keeps a member whose name has no address for now, the plan's own too: the core starts on another.
    let reserveTags = members.filter { servers[$0].map(metered.contains) == true }
    let strict = !reserveTags.isEmpty && excluded.isDisjoint(with: members) && (order + metered).allSatisfy(taken.contains) && members.contains(where: open.contains)
    if !strict {
      // The plan's own server; unless F2 promoted a surviving Recovery backup, do not start without it.
      let promotedSurvives = selectedRecoveryTag.map(open.contains) == true
      guard primaryOpen || promotedSurvives else { return nil }
      members.removeAll { !open.contains($0) || (!metered.isEmpty && servers[$0].map(metered.contains) == true) }
      servers = servers.filter { members.contains($0.key) }
    }
    // The compiler names the backups under the tunnel's rules before the others; the core tries them in the plan's order.
    if !order.isEmpty {
      let place = Dictionary(order.enumerated().map { ($1, $0) }, uniquingKeysWith: { first, _ in first })
      let headCount = (strict || primaryOpen) ? 1 : 0
      let rest = members.dropFirst(headCount).enumerated().sorted { one, other in
        let a = servers[one.element].flatMap { place[$0] } ?? Int.max, b = servers[other.element].flatMap { place[$0] } ?? Int.max
        return a == b ? one.offset < other.offset : a < b
      }
      members = Array(members.prefix(headCount)) + rest.map(\.element)
    }
    if !strict, !primaryOpen, let selectedRecoveryTag, let promoted = members.firstIndex(of: selectedRecoveryTag), promoted != 0 {
      members.remove(at: promoted)
      members.insert(selectedRecoveryTag, at: 0)
    }
    guard members.count >= 2, !targets.isEmpty else { return nil }
    self.balancer = balancer
    self.members = members
    if strict {
      self.reserve = reserveTags
      self.missing = members.filter { !open.contains($0) }
    }
    // A group is checked by the app's own pages, never edited ones.
    let targets = strict ? ProviderLiveness.targets : targets
    self.targets = Array(targets.prefix(8))
    self.transfers = Array(transfers.prefix(8))
    self.servers = servers
  }

  /// The server a member of the compile's "failover" is: its place among the `candidates` (tunnels of their own), or
  /// among the `backups` under the tunnel's own rules.
  private static func server(_ member: [String: Any], backups: [String], candidates: [String]) -> String? {
    if let place = member["candidate"] as? Int { return candidates.indices.contains(place) ? candidates[place] : nil }
    if let place = member["server"] as? Int { return backups.indices.contains(place) ? backups[place] : nil }
    return nil
  }

  /// This request for a core that `server` has become the plan's own of, by an adoption: it starts on
  /// that server, and tries the others in the order they had.
  func starting(on server: String) -> PreparedFailover {
    guard let first = members.first(where: { servers[$0] == server }), first != members[0] else { return self }
    var next = self
    next.members = [first] + members.filter { $0 != first }
    return next
  }

  /// The "failover" of the core's start request.
  var spec: [String: Any] {
    var spec: [String: Any] = ["balancer": balancer, "members": members,
      "targets": targets.map { reserve.isEmpty ? ["url": $0] : ["url": $0, "expectedStatus": 204] as [String: Any] }]
    if !transfers.isEmpty { spec["transfers"] = transfers.map { ["url": $0] } }
    if !reserve.isEmpty { spec["reserve"] = reserve }
    if !missing.isEmpty { spec["missing"] = missing }
    return spec
  }

  /// What comes back to a running core of this request's missing members: their outbounds in `next`, the same plan
  /// prepared again (with `nextFailover`, its request), that have an address there and name the same server. `config`
  /// is `running` with them, what the core then runs, and `same` whether `next` differs from it in nothing else
  /// beyond the balancers the missing members closed. Nil when none comes back.
  func restoring(running: [String: Any], next: [String: Any], nextFailover: PreparedFailover?)
      -> (tags: [String], outbounds: [[String: Any]], config: [String: Any], failover: PreparedFailover, same: Bool)? {
    guard !missing.isEmpty, let nextFailover, nextFailover.balancer == balancer,
          let ran = running["outbounds"] as? [[String: Any]], let coming = next["outbounds"] as? [[String: Any]] else { return nil }
    let byTag = Dictionary(coming.compactMap { outbound in (outbound["tag"] as? String).map { ($0, outbound) } },
                           uniquingKeysWith: { first, _ in first })
    let tags = missing.filter { tag in
      guard let outbound = byTag[tag], outbound["protocol"] as? String != "blackhole",
            let server = servers[tag], nextFailover.servers[tag] == server else { return false }
      return true
    }
    guard !tags.isEmpty else { return nil }
    var config = running
    config["outbounds"] = ran.map { outbound in (outbound["tag"] as? String).flatMap { tags.contains($0) ? byTag[$0] : nil } ?? outbound }
    // What does not depend on the missing members' addresses.
    func rest(_ config: [String: Any]) -> NSDictionary {
      var config = config
      config["outbounds"] = (config["outbounds"] as? [[String: Any]])?.filter { ($0["tag"] as? String).map(missing.contains) != true }
      if var routing = config["routing"] as? [String: Any] {
        routing["balancers"] = nil
        config["routing"] = routing
      }
      return config as NSDictionary
    }
    return (tags, tags.compactMap { byTag[$0] }, config, restored(tags), rest(running) == rest(next))
  }

  /// This request once the core took `tags` back.
  func restored(_ tags: [String]) -> PreparedFailover {
    var next = self
    next.missing.removeAll(where: tags.contains)
    return next
  }

  /// The selector's status (libXray's FailoverStatus) by server; nil for one that names none of
  /// this tunnel's servers as the one in use.
  func status(_ core: [String: Any]) -> ProviderFailoverStatus? {
    guard let active = (core["active"] as? String).flatMap({ servers[$0] }) else { return nil }
    let members = (core["members"] as? [[String: Any]] ?? []).compactMap { member -> ProviderFailoverStatus.Member? in
      guard let server = (member["tag"] as? String).flatMap({ servers[$0] }) else { return nil }
      return .init(server: server, state: member["state"] as? String ?? "", reason: member["reason"] as? String)
    }
    return ProviderFailoverStatus(active: active, switches: (core["switches"] as? NSNumber)?.intValue ?? 0,
      exhausted: core["exhausted"] as? Bool == true, members: members, resolve: (core["resolve"] as? NSNumber)?.uint64Value ?? 0,
      restoreToken: core["restoreToken"] as? String)
  }
}

/// Where the core's selector stands, as the provider tells the app.
struct ProviderFailoverStatus: Sendable, Equatable {
  struct Member: Sendable, Equatable {
    let server: String
    /// active, standby or failed, and why it failed last (silent, dial, probe, stalled).
    let state: String
    let reason: String?
  }
  /// The keychain entry of the server in use.
  let active: String
  let switches: Int
  /// No server answers: the traffic stays where it is, and the app's own recovery takes over.
  let exhausted: Bool
  let members: [Member]
  /// How many times the core asked for its missing members' names again (PreparedFailover.missing).
  var resolve: UInt64 = 0
  var restoreToken: String? = nil

  /// A member of a reserve group runs without an address for now.
  var missing: Bool { members.contains { $0.state == "missing" } }

  /// No server answers and the one in use hangs its transfers: what the provider's own transfer
  /// check, which does not run beside the selector's, reports as a confirmed stall.
  var stalled: Bool { exhausted && members.contains { $0.server == active && $0.reason == "stalled" } }

  var map: [String: Any] {
    ["active": active, "switches": switches, "exhausted": exhausted, "members": members.map { member -> [String: Any] in
      var map = ["server": member.server, "state": member.state]
      if let reason = member.reason { map["reason"] = reason }
      return map
    }]
  }
}

protocol PacketBridge: AnyObject, Sendable {
  func start(
    socksPort: UInt16,
    mtu: UInt16,
    tcpMaxConnections: Int,
    udpMaxConnections: Int,
    inboundCredentials: InboundCredentials?,
    attempt: ProviderBoundaryAttempt
  ) async throws
  func submit(_ packet: Data) throws
  func receive() -> Data?
  /// Blocks until receive() has a packet (true), the timeout passes (false) or the bridge stopped (nil).
  func awaitOutput(timeout: Duration) -> Bool?
  func stop(deadline: Duration) async throws
  var counters: [String: UInt64] { get }
}

protocol PacketFlow: AnyObject {
  func readPacketObjects(completionHandler: @escaping @Sendable ([NEPacket]) -> Void)
  func writePacketObjects(_ packets: [NEPacket]) -> Bool
}

extension NEPacketTunnelFlow: PacketFlow {}

final class PacketFlowPump: @unchecked Sendable {
  private let flow: PacketFlow
  private let bridge: PacketBridge
  private let onFailure: (Error) -> Void
  // NetworkExtension may refuse writes while settings are re-applied (well under a second); refusals
  // that last this long, across at least two batches, mean the tunnel is gone.
  private let rejectionGrace: TimeInterval
  private let lock = NSLock()
  private var running = false
  private var generation: UInt64 = 0

  init(flow: PacketFlow, bridge: PacketBridge, rejectionGrace: TimeInterval = 5, onFailure: @escaping (Error) -> Void) {
    self.flow = flow
    self.bridge = bridge
    self.rejectionGrace = rejectionGrace
    self.onFailure = onFailure
  }

  func start() {
    let started = lock.withLock { () -> UInt64? in
      guard !self.running else { return nil }
      self.generation &+= 1
      self.running = true
      return self.generation
    }
    guard let started else { return }
    // The output thread sleeps in the bridge until a packet is ready: an idle tunnel wakes once a
    // minute instead of polling. A stopped pump's thread ends at its next wake, a stopped bridge's at once.
    // A bridge that stops under a running pump (its worker ended) fails the pump, so the owner learns
    // of it even on an idle tunnel; a normal disconnect stops the pump first, and fail() ignores it.
    let output = Thread { [weak self] in
      var rejectedSince: TimeInterval?
      while let self, self.isCurrent(started) {
        guard let ready = self.bridge.awaitOutput(timeout: .seconds(60)) else {
          self.fail(PacketFlowError.bridgeStopped, generation: started)
          return
        }
        // A thread's own pool drains only when the thread ends; without one per wake every written NEPacket stays alive.
        if ready { autoreleasepool { self.drainOutput(generation: started, rejectedSince: &rejectedSince) } }
      }
    }
    output.name = "com.elarni.packet-output"
    output.qualityOfService = .userInitiated
    output.start()
    readNextBatch(generation: started)
  }

  func stop() {
    lock.withLock { self.running = false }
  }

  private func isCurrent(_ generation: UInt64) -> Bool {
    lock.withLock { self.running && self.generation == generation }
  }

  // The pump's lock covers only the generation check: the bridge locks itself, and holding this one
  // across submit or a write would make each direction wait for the other. A submit that races a stop
  // throws notRunning, which fail() ignores for a stopped pump.
  private func readNextBatch(generation: UInt64) {
    guard isCurrent(generation) else { return }
    flow.readPacketObjects { [weak self] packets in
      guard let self, self.isCurrent(generation) else { return }
      do {
        for packet in packets { try self.bridge.submit(packet.data) }
      } catch {
        self.fail(error, generation: generation)
        return
      }
      self.readNextBatch(generation: generation)
    }
  }

  // Writes up to 256 packets; the bridge reports more at once on the next wait. A refused batch is
  // dropped like a congested link drops it; only refusals for rejectionGrace fail the pump.
  private func drainOutput(generation: UInt64, rejectedSince: inout TimeInterval?) {
    guard isCurrent(generation) else { return }
    var output = [NEPacket]()
    while output.count < 256, let data = bridge.receive() {
      let family = data.first.map { $0 >> 4 } == 6 ? AF_INET6 : AF_INET
      output.append(NEPacket(data: data, protocolFamily: sa_family_t(family)))
    }
    guard !output.isEmpty else { return }
    if flow.writePacketObjects(output) {
      rejectedSince = nil
      return
    }
    let now = ProcessInfo.processInfo.systemUptime
    DiagnosticLog.record("packet_write_rejected", ["packets": Int64(output.count)])
    guard let since = rejectedSince else {
      rejectedSince = now
      return
    }
    if now - since >= rejectionGrace { fail(PacketFlowError.writeRejected, generation: generation) }
  }

  private func fail(_ error: Error, generation: UInt64) {
    let failed = lock.withLock { () -> Bool in
      guard self.running && self.generation == generation else { return false }
      self.running = false
      return true
    }
    if failed { onFailure(error) }
  }
}

enum PacketFlowError: Error { case writeRejected, bridgeStopped }

enum ProviderPathAction: Equatable {
  case none
  /// The core resets the connections the change left on a dead path and keeps those that still work (a QUIC
  /// connection follows the new path); the refresh after it restarts the core only when its server addresses
  /// or DNS moved.
  case tell
  /// The core failed its liveness checks: start it again on the same path.
  case restart
}

/// What the extension does with its core once the network held after a change, or once the core stalled.
struct ProviderPathCheck {
  /// A handoff flaps for a moment; telling the core is cheap, so it hears of a change that held this long,
  /// as on Linux and Windows.
  static let settle = Duration.seconds(1)
  /// After sleep, Wi-Fi may still be reconnecting while NWPath holds the pre-sleep signature.
  static let wakeSettle = Duration.seconds(6)
  var sleeping = false
  /// The path left the one the core last opened its connections on, or a Mac woke from sleep.
  var moved = false
  var stalled = false
  var satisfied = false
  var running = false
  var action: ProviderPathAction {
    guard !sleeping, moved || stalled, satisfied, running else { return .none }
    return stalled ? .restart : .tell
  }

  /// Pooled connections may be dead after a sleep on an unchanged path: a Mac's network sleeps with it, and an
  /// iPhone locked this long on the same Wi-Fi kept dead ones until two liveness checks failed.
  static let longSleep = Duration.seconds(600)

  /// Whether a wake counts as a moved path, so the core checks its connections.
  static func movedOnWake(mac: Bool, asleep: Duration?) -> Bool {
    mac || asleep.map { $0 >= longSleep } == true
  }
}

/// How long the provider has spent asleep since the core was last told or the last non-brief wake.
/// ContinuousClock keeps counting while the device sleeps. Brief background wakes shorter than `briefWake`
/// do not reset the accumulated sleep time, so a long sleep split into short pieces still reaches `longSleep`.
struct ProviderSleepClock {
  /// An awake gap shorter than this counts as a brief background wake inside one sleep.
  static let briefWake = Duration.seconds(60)
  private var started: ContinuousClock.Instant?
  private var lastWake: ContinuousClock.Instant?
  private var accumulated: Duration = .zero

  mutating func sleep(at now: ContinuousClock.Instant) {
    guard started == nil else { return }
    if let lastWake, lastWake.duration(to: now) >= Self.briefWake {
      accumulated = .zero
    }
    started = now
  }

  /// Cumulative sleep duration ending at this wake, or nil for a wake without a sleep before it.
  mutating func wake(at now: ContinuousClock.Instant) -> Duration? {
    guard let begin = started else { return nil }
    started = nil
    lastWake = now
    accumulated += begin.duration(to: now)
    return accumulated
  }

  /// Clears accumulated sleep once the core has been told about the path or restarted.
  mutating func reset() {
    accumulated = .zero
    lastWake = nil
  }
}

/// Tracks the network path the core last started or was told on against later path changes and wakes.
struct ProviderPathTracker {
  struct Token: Equatable {
    let signature: String?
    let version: UInt64
  }

  private(set) var latest: (signature: String, satisfied: Bool)?
  private(set) var corePath: String?
  private(set) var moved = false
  private(set) var retries = 0
  private var version: UInt64 = 0

  var satisfied: Bool { latest?.satisfied == true }

  mutating func pathChanged(signature: String, satisfied: Bool, running: Bool) {
    let changed = latest?.signature != signature
    latest = (signature, satisfied)
    if corePath == nil, running { corePath = signature }
    if changed { version &+= 1 }
    if let corePath, signature != corePath { moved = true }
  }

  mutating func markMoved() {
    moved = true
    version &+= 1
  }

  /// Captures the current path right before starting a core or telling it `socketPathChanged()`.
  func token() -> Token { Token(signature: latest?.signature, version: version) }

  /// Whether the path is still `token`'s and the core was told of it: what was looked up on it may reach the core.
  func holds(_ token: Token) -> Bool { !moved && self.token() == token }

  /// Records that the core now knows `token`; leaves `moved` set if another change arrived since.
  mutating func noteCore(_ token: Token) {
    corePath = token.signature
    moved = version != token.version || latest?.signature != token.signature
    retries = 0
  }

  /// Next backoff delay after a failed path refresh: 12, 24, 48, then 60 s.
  mutating func nextRetryDelay() -> Duration {
    retries = min(retries + 1, 4)
    return .seconds(min(6 << retries, 60))
  }

  /// Wait when `beginSwitch()` returned nil: wait for a running switch instead of counting a retry.
  func delayWhenBusy(state: ProviderLifecycleState) -> Duration? {
    switch state {
    case .running, .protectedFailure, .starting: ProviderPathCheck.settle
    case .switching, .idle, .stopping, .quarantinedFailClosed: nil
    }
  }

  /// Delay for a follow-up check after a path refresh finishes.
  mutating func delayAfterRefresh(code: String, stalled: Bool, yielded: Bool) -> Duration? {
    guard moved || stalled, code != "cancelled" || !yielded else { return nil }
    if code == "unchanged" || code == "switched" { return ProviderPathCheck.settle }
    return nextRetryDelay()
  }

  mutating func reset() {
    corePath = nil
    moved = false
    retries = 0
  }
}

/// Tracks the in-flight path restart by its own monotonic identity (separate from the reused
/// lifecycle generation) so a yielded restart never poisons later overlapping switches or retries.
struct ProviderPathRestartState {
  struct Active: Equatable {
    let id: UInt64
    let generation: ProviderLifecycleGeneration
  }

  private var nextID: UInt64 = 0
  private(set) var active: Active?
  private var yieldedIDs: Set<UInt64> = []

  mutating func begin(_ generation: ProviderLifecycleGeneration) -> UInt64 {
    nextID &+= 1
    let id = nextID
    active = Active(id: id, generation: generation)
    return id
  }

  /// Marks the currently active path restart as yielded to a user switch; returns its generation
  /// once per restart so concurrent switches do not double-yield the same restart.
  mutating func yield() -> ProviderLifecycleGeneration? {
    guard let current = active, yieldedIDs.insert(current.id).inserted else { return nil }
    return current.generation
  }

  /// Completes path restart `id` and returns whether a user switch made it yield.
  mutating func finish(_ id: UInt64) -> Bool {
    if active?.id == id { active = nil }
    return yieldedIDs.remove(id) != nil
  }

  mutating func reset() {
    active = nil
    yieldedIDs.removeAll()
  }
}

// Whether the connected server passes traffic: checked once after Connect, then
// each interval while traffic leaves. An idle tunnel is not checked, even after a
// failed check: nothing needs the server, and each check keeps the radio awake.
// The counters only gate the check; their downlink proves nothing, since SOCKS
// replies and direct routes move it while the server is gone.
struct ProviderLiveness {
  // The failover defaults, as on desktop and Android.
  static let targets = ["https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204"]
  let interval: TimeInterval
  private(set) var state: String?
  /// Failed checks since the last one that passed.
  private(set) var failures = 0
  private var checked: (at: TimeInterval, uplink: UInt64)?

  init(interval: TimeInterval = 60) { self.interval = interval }

  func due(at now: TimeInterval) -> Bool { checked.map { now - $0.at >= interval } ?? true }

  func nextDue(at now: TimeInterval) -> TimeInterval { checked.map { $0.at + interval } ?? now }

  // An idle interval starts the next interval instead.
  mutating func needsProbe(uplink: UInt64, at now: TimeInterval) -> Bool {
    if let checked, uplink <= checked.uplink {
      self.checked = (now, uplink)
      return false
    }
    return true
  }

  mutating func record(passed: Bool, uplink: UInt64, at now: TimeInterval) {
    state = passed ? "ok" : "noTraffic"
    failures = passed ? 0 : failures + 1
    checked = (now, uplink)
  }
}

// Whether the connected server's network lets a transfer through: small probes pass on a server whose
// network cuts each connection off after about 16 KB, so this check fetches one body and passes at
// 96 KB. It runs 5 s after the core came up and 10 s later again when that one stalled, then every
// 15 min while traffic left or a stall was seen (pages that hang send nothing, and only a passing check
// clears the stall), and at once when the liveness check found no traffic. Two stalls in a
// row confirm; an inconclusive check (connect, TLS or status failure) neither counts nor ends a run.
// A check takes up to about 20 s, so it runs beside the monitor loop, one at a time: the loop passes
// every 2 s while a check runs and reads the verdict on a later pass.
struct ProviderTransferCheck {
  static let ok = "ok", stalled = "stalled", inconclusive = "inconclusive"
  /// Public bodies of at least 128 KB, from the operators of the liveness targets, as on desktop and
  /// Android; tests point them at a fixture.
  static let defaultTargets = ["https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.js",
                               "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.js"]
  static var targets = defaultTargets
  /// The core's 4 s limit without a byte unless a test shortens it.
  static var idleMs: Int?
  /// Seconds from the core's start to its first check, from a first stall to the next, and between later checks.
  let delay: TimeInterval, recheck: TimeInterval, interval: TimeInterval
  private(set) var stalls = 0
  var confirmed: Bool { stalls >= 2 }
  /// The last check that answered passed; recovery restarts a stalled server again only after one.
  private(set) var passed = false
  private var dueAt: TimeInterval?
  private var uplink: UInt64?
  private var now = false
  private var inFlight: Pending?

  /// The verdict of the check running beside the loop; the check sets it from its own task.
  final class Pending: @unchecked Sendable {
    private let lock = NSLock()
    private var verdict: String?

    func finish(_ value: String) { lock.withLock { verdict = value } }

    fileprivate func take() -> String? {
      lock.withLock {
        defer { verdict = nil }
        return verdict
      }
    }
  }

  init(delay: TimeInterval = 5, recheck: TimeInterval = 10, interval: TimeInterval = 900) {
    self.delay = delay
    self.recheck = recheck
    self.interval = interval
  }

  /// A core came up: its first check is `delay` away.
  mutating func started(at time: TimeInterval) {
    dueAt = time + delay
    uplink = nil
    stalls = 0
    passed = false
    now = false
    inFlight = nil
  }

  /// The liveness check found no traffic: the next round checks.
  mutating func noTraffic() { if dueAt != nil { now = true } }

  var running: Bool { inFlight != nil }

  /// No second check starts while one runs.
  func due(at time: TimeInterval) -> Bool { inFlight == nil && (dueAt.map { now || time >= $0 } ?? false) }

  func nextDue(at time: TimeInterval) -> TimeInterval? { dueAt.map { now ? time : $0 } }

  /// A check starts; its task finishes the returned verdict.
  mutating func begin() -> Pending {
    let pending = Pending()
    inFlight = pending
    return pending
  }

  /// The verdict of the check that ended since the last pass, once; nil while it runs.
  mutating func takeVerdict() -> String? {
    guard let verdict = inFlight?.take() else { return nil }
    inFlight = nil
    return verdict
  }

  // A 15 min check with no stall seen, finding no new traffic, waits another interval instead; the
  // first check and those after a stall do not wait for traffic.
  mutating func needsCheck(uplink: UInt64, at time: TimeInterval) -> Bool {
    if !now, stalls == 0, let last = self.uplink, uplink <= last {
      dueAt = time + interval
      self.uplink = uplink
      return false
    }
    return true
  }

  /// Records a check that ended at `time`, with the uplink counter after it; true when it confirmed a stall.
  mutating func record(verdict: String, uplink: UInt64, at time: TimeInterval) -> Bool {
    now = false
    if verdict == Self.ok { stalls = 0; passed = true }
    if verdict == Self.stalled { stalls += 1; passed = false }
    dueAt = time + (verdict == Self.stalled && stalls == 1 ? recheck : interval)
    self.uplink = uplink
    return verdict == Self.stalled && stalls == 2
  }

  /// One check over its targets' verdicts: one ok wins, and it stalled only when each target that answered stalled.
  static func combine(_ verdicts: [String]) -> String {
    verdicts.contains(ok) ? ok : verdicts.contains(stalled) ? stalled : inconclusive
  }
}

/// F3 stable-network bounded exponential backoff coordinator for failed optional policy/backup endpoints.
/// Runs independently of network path changes so failed optional lookups recover without moving networks,
/// discards stale completions across generation/session/plan/path changes, and always releases in-flight
/// state in `defer` even on error so retries never wedge.
final class EndpointRetryCoordinator: @unchecked Sendable {
  static let defaultBackoffSeconds: [Double] = [30, 60, 120, 240, 300]

  struct Context: Equatable, Sendable {
    let generation: UInt64
    let session: UInt64
    let planDigest: String
    let pathToken: UInt64
  }

  enum Outcome: Equatable, Sendable {
    case resolved
    case stillUnresolved(Context, [String])
    case stale
  }

  private let lock = NSLock()
  private let backoffSeconds: [Double]
  private let sleep: @Sendable (Double) async throws -> Void
  private var epoch: UInt64 = 0
  private var armedContext: Context?
  private var unresolvedPaths: [String] = []
  private var attempt: Int = 0
  private var inFlightEpoch: UInt64?
  private var immediateWake: Bool = false
  private var sleepTask: Task<Void, Never>?
  private var loopTask: Task<Void, Never>?
  /// Tracks every live retry loop task until its body (including any in-flight native startup/stop) finishes,
  /// so provider cleanup can await and drain all in-flight retry work before the final native stop.
  private var activeLoopTasks: [UInt64: Task<Void, Never>] = [:]

  init(
    backoffSeconds: [Double] = EndpointRetryCoordinator.defaultBackoffSeconds,
    sleep: @escaping @Sendable (Double) async throws -> Void = { try await Task.sleep(for: .seconds($0)) }
  ) {
    self.backoffSeconds = backoffSeconds.isEmpty ? Self.defaultBackoffSeconds : backoffSeconds
    self.sleep = sleep
  }

  var isArmed: Bool { lock.withLock { armedContext != nil } }
  var isInFlight: Bool { lock.withLock { inFlightEpoch != nil } }
  var attemptCount: Int { lock.withLock { attempt } }
  var pendingPaths: [String] { lock.withLock { unresolvedPaths } }
  var currentContext: Context? { lock.withLock { armedContext } }

  func nextDelay(forAttempt index: Int) -> Double {
    backoffSeconds[min(max(0, index), backoffSeconds.count - 1)]
  }

  /// Arms or updates the retry loop for `context` and `unresolvedPaths`.
  /// Passing empty `unresolvedPaths` cancels any active retry loop cleanly.
  func arm(
    context: Context,
    unresolvedPaths paths: [String],
    onRetry: @escaping @Sendable (Context) async throws -> Outcome
  ) {
    let normalized = Array(Set(paths)).sorted()
    guard !normalized.isEmpty else {
      cancel()
      return
    }
    let toCancel: (Task<Void, Never>?, Task<Void, Never>?)? = lock.withLock {
      if armedContext == context, unresolvedPaths == normalized, loopTask != nil {
        return nil
      }
      let prev = (sleepTask, loopTask)
      sleepTask = nil
      loopTask = nil
      epoch &+= 1
      let myEpoch = epoch
      armedContext = context
      unresolvedPaths = normalized
      attempt = 0
      immediateWake = false
      let task = Task<Void, Never> { [weak self] in
        guard let self else { return }
        await self.runLoop(epoch: myEpoch, onRetry: onRetry)
      }
      loopTask = task
      activeLoopTasks[myEpoch] = task
      return prev
    }
    toCancel?.0?.cancel()
    toCancel?.1?.cancel()
  }

  /// Wakes an armed retry immediately (for example on a usable path change or device wake),
  /// resetting backoff to attempt 0 and optionally updating the bound `pathToken`.
  func triggerNow(newPathToken: UInt64? = nil) {
    let sleeper: Task<Void, Never>? = lock.withLock {
      guard let current = armedContext else { return nil }
      if let newPathToken {
        armedContext = Context(
          generation: current.generation,
          session: current.session,
          planDigest: current.planDigest,
          pathToken: newPathToken
        )
      }
      attempt = 0
      immediateWake = true
      let task = sleepTask
      sleepTask = nil
      return task
    }
    sleeper?.cancel()
  }

  /// Cancels any active retry loop and returns all live loop tasks (including any in-flight attempt)
  /// so shutdown can join them before stopping native resources.
  @discardableResult
  func cancelAndCaptureTasks() -> [Task<Void, Never>] {
    let captured: (sleeper: Task<Void, Never>?, loops: [Task<Void, Never>]) = lock.withLock {
      epoch &+= 1
      armedContext = nil
      unresolvedPaths = []
      attempt = 0
      immediateWake = false
      let sleeper = sleepTask
      sleepTask = nil
      loopTask = nil
      let loops = Array(activeLoopTasks.values)
      return (sleeper, loops)
    }
    captured.sleeper?.cancel()
    for task in captured.loops { task.cancel() }
    return captured.loops
  }

  /// Cancels any active retry loop and invalidates in-flight attempts without waiting.
  func cancel() {
    _ = cancelAndCaptureTasks()
  }

  /// Cancels any active retry loop and awaits completion of all in-flight attempts.
  func cancelAndWait() async {
    let tasks = cancelAndCaptureTasks()
    for task in tasks { await task.value }
  }

  private func runLoop(
    epoch myEpoch: UInt64,
    onRetry: @escaping @Sendable (Context) async throws -> Outcome
  ) async {
    defer {
      lock.withLock {
        _ = activeLoopTasks.removeValue(forKey: myEpoch)
      }
    }
    while !Task.isCancelled {
      let step: (delay: Double, skipSleep: Bool)? = lock.withLock {
        guard self.epoch == myEpoch, armedContext != nil, !unresolvedPaths.isEmpty else { return nil }
        let skip = immediateWake
        immediateWake = false
        return (nextDelay(forAttempt: attempt), skip)
      }
      guard let step else { return }
      if !step.skipSleep {
        let sleeper = Task<Void, Never> { [sleep] in
          _ = try? await sleep(step.delay)
        }
        let installed: Bool = lock.withLock {
          guard self.epoch == myEpoch, !immediateWake else { return false }
          sleepTask = sleeper
          return true
        }
        if !installed {
          sleeper.cancel()
        } else {
          await sleeper.value
          lock.withLock {
            if self.epoch == myEpoch { sleepTask = nil }
          }
        }
      }
      if Task.isCancelled { return }
      let context: Context? = lock.withLock {
        guard self.epoch == myEpoch, let current = armedContext, !unresolvedPaths.isEmpty, inFlightEpoch != myEpoch else {
          return nil
        }
        inFlightEpoch = myEpoch
        return current
      }
      guard let context else {
        let stillActive = lock.withLock { self.epoch == myEpoch && armedContext != nil }
        if !stillActive { return }
        continue
      }
      let result: Result<Outcome, Error>
      do {
        defer {
          lock.withLock {
            if self.inFlightEpoch == myEpoch { self.inFlightEpoch = nil }
          }
        }
        result = .success(try await onRetry(context))
      } catch is CancellationError {
        return
      } catch {
        result = .failure(error)
      }
      let shouldContinue: Bool = lock.withLock {
        guard self.epoch == myEpoch else { return false }
        switch result {
        case .success(.resolved):
          armedContext = nil
          unresolvedPaths = []
          attempt = 0
          loopTask = nil
          return false
        case .success(.stale):
          // Keep armed only if a newer path token woke us while in flight; otherwise disarm stale loop.
          if armedContext != context, armedContext != nil {
            attempt = 0
            return true
          }
          armedContext = nil
          unresolvedPaths = []
          attempt = 0
          loopTask = nil
          return false
        case .success(.stillUnresolved(let nextContext, let remaining)):
          let normalized = Array(Set(remaining)).sorted()
          if normalized.isEmpty {
            armedContext = nil
            unresolvedPaths = []
            attempt = 0
            loopTask = nil
            return false
          }
          // Preserve a newer path token if a path move woke us while this attempt was in flight.
          if let current = armedContext, current.generation == nextContext.generation {
            armedContext = Context(
              generation: nextContext.generation,
              session: nextContext.session,
              planDigest: nextContext.planDigest,
              pathToken: max(current.pathToken, nextContext.pathToken)
            )
            unresolvedPaths = normalized
          }
          attempt += 1
          return true
        case .failure:
          attempt += 1
          return armedContext != nil
        }
      }
      if !shouldContinue { return }
    }
  }
}

/// Incrementally loads primary, per-app, policy, and optional failover Keychain secrets while
/// enforcing the active-policy combined input byte budget (768 KiB on iOS) BEFORE allocating
/// remaining secrets or route files (Plan §2.2). Truly shared `secretRef`s and shared route models
/// are charged once; exceeding the budget immediately clears loaded secrets and stops reading.
enum TunnelPlanInputLoader {
  struct LoadedInputs {
    var endpoint: SecretValue
    var servers: [String: SecretValue]
    var chargedInputBytes: Int

    mutating func clear() {
      endpoint.clear()
      for ref in Array(servers.keys) { servers[ref]?.clear() }
      servers.removeAll()
    }
  }

  static func load(
    plan: TunnelPlan,
    secretStore: KeychainSecretStore,
    attempt: ProviderBoundaryAttempt,
    budget: TunnelPolicyBudget = .current,
    routingContainer: () -> URL? = { TunnelPlan.routingContainer },
    onPrimaryResolved: (() -> Void)? = nil
  ) async throws -> LoadedInputs {
    let isPolicyV2 = plan.isPolicyV2
    let container = routingContainer()
    var runningBytes = 0
    var chargedSecrets = Set<String>()

    func statRouteModelBytes(_ revision: String) -> Int? {
      guard let container else { return nil }
      let url = TunnelPlan.routeModelURL(revision: revision, container: container)
      return (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize
    }

    // Check primary route model file size via stat BEFORE allocating any Keychain secrets.
    if isPolicyV2, let rev = plan.routingRevision, let modelSize = statRouteModelBytes(rev) {
      guard modelSize <= budget.maxEffectiveRouteModelBytes else {
        throw TunnelPlanError.budgetExceeded("effectiveRouteModelBytes")
      }
      guard modelSize <= budget.maxInputBytes else {
        throw TunnelPlanError.budgetExceeded("inputBytes")
      }
      runningBytes += modelSize
    }

    var endpoint = try await ProviderLifecycleRuntime.runBlocking {
      try secretStore.resolve(secretRef: plan.secretRef, attempt: attempt)
    }
    onPrimaryResolved?()
    var servers: [String: SecretValue] = [:]

    func clearAll() {
      endpoint.clear()
      for ref in Array(servers.keys) { servers[ref]?.clear() }
      servers.removeAll()
    }

    do {
      chargedSecrets.insert(plan.secretRef)
      if isPolicyV2 {
        runningBytes += endpoint.bytes.count
        guard runningBytes <= budget.maxInputBytes else {
          throw TunnelPlanError.budgetExceeded("inputBytes")
        }
      }

      for ref in plan.runtimeSettings.perAppServerRefs where servers[ref] == nil {
        servers[ref] = try await ProviderLifecycleRuntime.runBlocking {
          try secretStore.resolve(secretRef: ref, attempt: attempt)
        }
      }

      for server in plan.policy?.servers ?? [] {
        if chargedSecrets.contains(server.secretRef) { continue }
        var secret = try await ProviderLifecycleRuntime.runBlocking {
          try secretStore.resolve(secretRef: server.secretRef, attempt: attempt)
        }
        if isPolicyV2 {
          guard runningBytes + secret.bytes.count <= budget.maxInputBytes else {
            secret.clear()
            throw TunnelPlanError.budgetExceeded("inputBytes")
          }
          runningBytes += secret.bytes.count
        }
        chargedSecrets.insert(server.secretRef)
        servers[server.secretRef] = secret
      }

      if let failover = plan.failover {
        let mine = [plan.routingDigest, plan.assetRevision, plan.runtimeSettings.profilePreferredIP ?? "automatic"]
        let members = failover.members
        for (index, ref) in failover.servers.enumerated() {
          if !isPolicyV2 {
            if servers[ref] == nil {
              servers[ref] = try await ProviderLifecycleRuntime.runBlocking { secretStore.find(secretRef: ref) }
            }
            continue
          }
          let member = members.flatMap { $0.indices.contains(index) ? $0[index] : nil }
          let sharesPrimary = member == nil
            || ([member!.routingDigest, member!.assetRevision, member!.preferredIP ?? "automatic"] == mine
                && (member!.routingVersion == nil || member!.routingVersion == 2))
          var modelCharge = 0
          if !sharesPrimary, let rev = member?.routingRevision {
            guard let bytes = statRouteModelBytes(rev),
                  bytes <= budget.maxEffectiveRouteModelBytes,
                  runningBytes + bytes <= budget.maxInputBytes else {
              continue
            }
            modelCharge = bytes
          }
          if chargedSecrets.contains(ref) {
            if runningBytes + modelCharge <= budget.maxInputBytes {
              runningBytes += modelCharge
            }
            continue
          }
          // Stop reading further uncharged optional backup secrets once remaining budget is
          // exhausted or an optional backup secret overflows the combined input ceiling.
          guard runningBytes + modelCharge < budget.maxInputBytes else { break }
          if var optionalSecret = try await ProviderLifecycleRuntime.runBlocking({ secretStore.find(secretRef: ref) }) {
            let secretBytes = optionalSecret.bytes.count
            if runningBytes + secretBytes + modelCharge <= budget.maxInputBytes {
              runningBytes += secretBytes + modelCharge
              chargedSecrets.insert(ref)
              servers[ref] = optionalSecret
            } else {
              optionalSecret.clear()
              break
            }
          }
        }
      }
      return LoadedInputs(endpoint: endpoint, servers: servers, chargedInputBytes: runningBytes)
    } catch {
      clearAll()
      throw error
    }
  }
}

/// Handles bounded, session-scoped live policy control messages (`policyCapabilities`,
/// `readPolicyGroups`/`policyGroups`, `selectPolicyMember`, `checkPolicyGroup`, `connections`)
/// strictly without restarting Xray, recreating the packet bridge, or replacing tunnel network settings.
final class ProviderLivePolicyController: @unchecked Sendable {
  private static let maxControlMessageBytes = 16 * 1024
  private static let handledOperations: Set<String> = [
    "policyCapabilities", "readPolicyGroups", "policyGroups",
    "selectPolicyMember", "checkPolicyGroup", "connections",
  ]

  private let xray: XrayCore
  private let isRunning: @Sendable () -> Bool
  private let onSelected: @Sendable (Int, Int, ProviderPolicySnapshot) -> Void

  init(
    xray: XrayCore,
    isRunning: @escaping @Sendable () -> Bool,
    onSelected: @escaping @Sendable (Int, Int, ProviderPolicySnapshot) -> Void = { _, _, _ in }
  ) {
    self.xray = xray
    self.isRunning = isRunning
    self.onSelected = onSelected
  }

  /// Returns `nil` when `messageData` is not a live policy / connections control message so
  /// `handleAppMessage` continues with normal switch/adopt/state dispatch.
  func tryHandle(_ messageData: Data) async -> Data? {
    guard messageData.count <= Self.maxControlMessageBytes,
          let request = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any],
          let operation = request["operation"] as? String,
          Self.handledOperations.contains(operation) else {
      return nil
    }
    if let rawVersion = request["schemaVersion"], !(rawVersion is NSNull) {
      guard ProviderPolicySnapshot.strictInt(rawVersion) == 1 else {
        return Self.errorResponse("policy_runtime_unsupported")
      }
    }
    do {
      switch operation {
      case "policyCapabilities":
        try Self.requireClosedKeys(request, allowed: ["operation", "schemaVersion"])
        let caps = try await xray.policyCapabilities()
        return Self.jsonData(["schemaVersion": 1, "code": "ok", "capabilities": caps.map])

      case "readPolicyGroups", "policyGroups":
        try Self.requireClosedKeys(request, allowed: ["operation", "schemaVersion"])
        guard isRunning() else { throw ProviderPolicyError.code("policy_session_changed") }
        let snapshot = try await xray.readPolicyGroups()
        return Self.jsonData(["schemaVersion": 1, "code": "ok", "snapshot": snapshot.map])

      case "selectPolicyMember":
        let allowed: Set<String> = [
          "operation", "schemaVersion", "session", "revision", "expectedRevision",
          "expectedGroupGeneration", "requestId", "group", "member",
        ]
        try Self.requireClosedKeys(request, allowed: allowed)
        guard isRunning() else { throw ProviderPolicyError.code("policy_session_changed") }
        guard let session = ProviderPolicySnapshot.validToken(request["session"]),
              let requestID = ProviderPolicySnapshot.validToken(request["requestId"]),
              let expectedGen = ProviderPolicySnapshot.strictUInt64(request["expectedGroupGeneration"]),
              let groupSlot = ProviderPolicySnapshot.strictInt(request["group"]), groupSlot >= 0,
              let memberSlot = ProviderPolicySnapshot.strictInt(request["member"]), memberSlot >= 0 else {
          throw ProviderPolicyError.code("policy_invalid")
        }
        let revision = try Self.parseRevision(request)
        let snapshot = try await xray.selectPolicyMember(
          session: session,
          revision: revision,
          expectedGroupGeneration: expectedGen,
          requestID: requestID,
          groupSlot: groupSlot,
          memberSlot: memberSlot
        )
        // Verify against fresh native state BEFORE mutating the provider's running plan:
        // Go's requestId replay cache runs before expectedGroupGeneration checks, so a
        // previously compensated requestId replayed after host cache clearing can return
        // a stale cached snapshot even though Go is currently routing another member at
        // a higher generation.
        let currentNative = try await xray.readPolicyGroups()
        guard currentNative.session == session,
              currentNative.revision == revision,
              let returnedGroup = snapshot.groups.first(where: { $0.slot == groupSlot }),
              let liveGroup = currentNative.groups.first(where: { $0.slot == groupSlot }),
              liveGroup.active == memberSlot,
              liveGroup.generation == returnedGroup.generation,
              currentNative.policySequence >= snapshot.policySequence,
              liveGroup.generation >= expectedGen else {
          throw ProviderPolicyError.code("policy_revision_conflict")
        }
        onSelected(groupSlot, memberSlot, currentNative)
        return Self.jsonData(["schemaVersion": 1, "code": "ok", "snapshot": currentNative.map])

      case "checkPolicyGroup":
        // Reject caller-supplied `url`, `target`, or any extra key strictly.
        let allowed: Set<String> = [
          "operation", "schemaVersion", "session", "revision", "expectedRevision",
          "expectedGroupGeneration", "group",
        ]
        try Self.requireClosedKeys(request, allowed: allowed)
        guard isRunning() else { throw ProviderPolicyError.code("policy_session_changed") }
        guard let session = ProviderPolicySnapshot.validToken(request["session"]),
              let expectedGen = ProviderPolicySnapshot.strictUInt64(request["expectedGroupGeneration"]),
              let groupSlot = ProviderPolicySnapshot.strictInt(request["group"]), groupSlot >= 0 else {
          throw ProviderPolicyError.code("policy_invalid")
        }
        let revision = try Self.parseRevision(request)
        let snapshot = try await xray.checkPolicyGroup(
          session: session,
          revision: revision,
          expectedGroupGeneration: expectedGen,
          groupSlot: groupSlot
        )
        return Self.jsonData(["schemaVersion": 1, "code": "ok", "snapshot": snapshot.map])

      case "connections":
        guard messageData.count <= 256 else { return Self.jsonData([:]) }
        let epoch = (request["epoch"] as? NSNumber)?.int64Value ?? 0
        let after = (request["after"] as? NSNumber)?.uint64Value ?? 0
        return (try? await xray.readConnections(epoch: epoch, after: after)) ?? Self.jsonData([:])

      default:
        return nil
      }
    } catch let error as ProviderPolicyError {
      return Self.errorResponse(error.errorCode)
    } catch {
      return Self.errorResponse("policy_invalid")
    }
  }

  private static func requireClosedKeys(_ object: [String: Any], allowed: Set<String>) throws {
    for key in object.keys where !allowed.contains(key) {
      throw ProviderPolicyError.code("policy_invalid")
    }
  }

  private static func parseRevision(_ object: [String: Any]) throws -> UInt64 {
    let revA = object["revision"].flatMap { $0 is NSNull ? nil : ProviderPolicySnapshot.strictUInt64($0) }
    let revB = object["expectedRevision"].flatMap { $0 is NSNull ? nil : ProviderPolicySnapshot.strictUInt64($0) }
    if object["revision"] != nil && !(object["revision"] is NSNull) && revA == nil {
      throw ProviderPolicyError.code("policy_invalid")
    }
    if object["expectedRevision"] != nil && !(object["expectedRevision"] is NSNull) && revB == nil {
      throw ProviderPolicyError.code("policy_invalid")
    }
    if let revA, let revB {
      guard revA == revB else { throw ProviderPolicyError.code("policy_invalid") }
      return revA
    }
    if let rev = revA ?? revB { return rev }
    throw ProviderPolicyError.code("policy_invalid")
  }

  private static func errorResponse(_ code: String) -> Data {
    jsonData(["schemaVersion": 1, "code": "error", "error": code])
  }

  private static func jsonData(_ object: [String: Any]) -> Data {
    (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? Data("{}".utf8)
  }
}

/// Coordinates independent Recovery adoption (`operation == "adopt"`) with strict path-move,
/// path-retry, core-stop, and configuration-epoch fencing so stale adoptions never commit after
/// a network path move, retry reload, or concurrent switch.
final class ProviderAdoptionCoordinator: @unchecked Sendable {
  struct Snapshot: Sendable {
    let generation: ProviderLifecycleGeneration
    let plan: TunnelPlan
    let core: PreparedXray
    let digest: Data?
    let coreStops: UInt64
    let configEpoch: UInt64
    let pathToken: ProviderPathTracker.Token
    let pathMoved: Bool
  }

  struct Hooks: Sendable {
    let capture: @Sendable () -> Snapshot?
    let commit: @Sendable (Snapshot, TunnelPlan, PreparedXray, Data) -> Bool
  }

  enum Outcome: Sendable {
    case adopted(generation: ProviderLifecycleGeneration, plan: TunnelPlan, core: PreparedXray)
    case rejected
  }

  private let xray: XrayCore
  private let hooks: Hooks

  init(xray: XrayCore, hooks: Hooks) {
    self.xray = xray
    self.hooks = hooks
  }

  func adopt(plan: TunnelPlan, digest: Data) async -> Outcome {
    guard let read = hooks.capture(),
          !read.pathMoved,
          plan.adopts(read.plan) else {
      return .rejected
    }
    guard await xray.failover()?.active == plan.secretRef else {
      return .rejected
    }
    var updatedCore = read.core
    updatedCore.failover = updatedCore.failover?.starting(on: plan.secretRef)
    guard hooks.commit(read, plan, updatedCore, digest) else {
      return .rejected
    }
    return .adopted(generation: read.generation, plan: plan, core: updatedCore)
  }
}

/// Fences atomic policy routing reloads (`reloadRoutingWithPolicy`) against cancellation,
/// bridge loss, and network path movement, tracking native mutation before the blocking invoke
/// and rolling back cleanly if cancellation or a path move arrives in flight.
enum ProviderAtomicReloadOutcome: Equatable, Sendable {
  case committed
  case fallbackToRestart
  case cancelled(restored: Bool)
  case pathMoved(needsRestartRollback: Bool)
}

enum ProviderAtomicReloadCoordinator {
  struct Hooks: Sendable {
    let isActive: @Sendable (ProviderLifecycleGeneration) -> Bool
    let isPathCurrent: @Sendable (ProviderLifecycleGeneration, ProviderPathTracker.Token) -> Bool
    let markMutated: @Sendable (ProviderLifecycleGeneration) -> Void
    let clearMutated: @Sendable (ProviderLifecycleGeneration) -> Void
    let commitCandidate: @Sendable (ProviderLifecycleGeneration, ProviderPathTracker.Token) -> Bool
  }

  static func attemptReload(
    xray: XrayCore,
    generation: ProviderLifecycleGeneration,
    oldCore: PreparedXray,
    candidate: PreparedXray,
    expectedPath: ProviderPathTracker.Token,
    hooks: Hooks
  ) async -> ProviderAtomicReloadOutcome {
    guard let oldManifest = oldCore.policyManifest,
          let nextManifest = candidate.policyManifest else {
      return .fallbackToRestart
    }
    guard hooks.isActive(generation), !Task.isCancelled else {
      return .cancelled(restored: true)
    }
    guard hooks.isPathCurrent(generation, expectedPath) else {
      return .pathMoved(needsRestartRollback: false)
    }
    guard let currentPolicy = try? await xray.readPolicyGroups() else {
      guard hooks.isActive(generation), !Task.isCancelled else {
        return .cancelled(restored: true)
      }
      guard hooks.isPathCurrent(generation, expectedPath) else {
        return .pathMoved(needsRestartRollback: false)
      }
      return .fallbackToRestart
    }
    // Re-check cancellation and path currency after awaiting `readPolicyGroups()` and BEFORE mutating Go.
    guard hooks.isActive(generation), !Task.isCancelled else {
      return .cancelled(restored: true)
    }
    guard hooks.isPathCurrent(generation, expectedPath) else {
      return .pathMoved(needsRestartRollback: false)
    }

    // Track native mutation BEFORE the blocking Go invoke so cancellation during the invoke
    // can never falsely claim the old configuration stayed untouched if Go already switched.
    hooks.markMutated(generation)
    let reloadedSnap: ProviderPolicySnapshot
    do {
      reloadedSnap = try await xray.reloadRoutingWithPolicy(
        configJSON: candidate.config,
        policyManifest: nextManifest,
        session: currentPolicy.session,
        expectedRevision: currentPolicy.revision
      )
    } catch is ProviderPolicyError {
      // Go's ReloadRoutingWithPolicy validates and swaps atomically: a policy error means
      // native routing was rejected before replacing the old configuration.
      hooks.clearMutated(generation)
      if !hooks.isActive(generation) || Task.isCancelled {
        return .cancelled(restored: true)
      }
      if !hooks.isPathCurrent(generation, expectedPath) {
        return .pathMoved(needsRestartRollback: false)
      }
      return .fallbackToRestart
    } catch {
      // Unexpected/ambiguous failure after invoking Go: keep mutation armed (fail closed).
      if !hooks.isActive(generation) || Task.isCancelled {
        return .cancelled(restored: false)
      }
      return .pathMoved(needsRestartRollback: true)
    }

    // Atomically verify active generation, non-cancellation, non-bridge-loss, and exact path token
    // under one lock acquisition when publishing the candidate.
    if hooks.commitCandidate(generation, expectedPath) {
      return .committed
    }

    let wasCancelled = !hooks.isActive(generation) || Task.isCancelled
    // Go already installed `candidate`, but cancellation or a path move prevented committing it.
    // Attempt atomic rollback back to `oldCore` when the generation is still active; only clear
    // mutation if rollback succeeds.
    if hooks.isActive(generation) {
      let rolledBack = (try? await xray.reloadRoutingWithPolicy(
        configJSON: oldCore.config,
        policyManifest: oldManifest,
        session: reloadedSnap.session,
        expectedRevision: reloadedSnap.revision
      )) != nil
      if rolledBack {
        hooks.clearMutated(generation)
        return wasCancelled ? .cancelled(restored: true) : .pathMoved(needsRestartRollback: false)
      }
    }
    // Native routing still holds `candidate` (or generation already tore down): keep mutation armed.
    return wasCancelled ? .cancelled(restored: false) : .pathMoved(needsRestartRollback: true)
  }
}

private extension NSLock {
  func withLock<T>(_ body: () throws -> T) rethrows -> T {
    lock()
    defer { unlock() }
    return try body()
  }
}
