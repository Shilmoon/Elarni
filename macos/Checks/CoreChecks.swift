import CryptoKit
import Foundation
import NetworkExtension

private final class Locked<Value>: @unchecked Sendable {
  private let lock = NSLock()
  private var value: Value
  init(_ value: Value) { self.value = value }
  func withValue<T>(_ body: (inout Value) -> T) -> T { lock.withLock { body(&value) } }
  var snapshot: Value { lock.withLock { value } }
}

private actor Signal {
  private var fired = false
  private var waiters: [CheckedContinuation<Void, Never>] = []
  func wait() async {
    if !fired { await withCheckedContinuation { waiters.append($0) } }
  }
  func fire() {
    fired = true
    let pending = waiters
    waiters.removeAll()
    pending.forEach { $0.resume() }
  }
}

private final class PumpFlow: PacketFlow {
  struct State {
    var reads: [@Sendable ([NEPacket]) -> Void] = []
    var written: [NEPacket] = []
    var acceptsWrites = true
    var refused = 0
  }
  let state = Locked(State())
  let delivered = Signal()
  func readPacketObjects(completionHandler: @escaping @Sendable ([NEPacket]) -> Void) {
    state.withValue { $0.reads.append(completionHandler) }
  }
  func writePacketObjects(_ packets: [NEPacket]) -> Bool {
    let accepted = state.withValue {
      guard $0.acceptsWrites else { $0.refused += 1; return false }
      $0.written.append(contentsOf: packets)
      return true
    }
    if state.snapshot.written.count == 600 { Task { await delivered.fire() } }
    return accepted
  }
  func deliver(_ data: Data) {
    let callback = state.withValue { $0.reads.isEmpty ? nil : $0.reads.removeFirst() }
    callback?([NEPacket(data: data, protocolFamily: sa_family_t(AF_INET))])
  }
}

private final class PumpBridge: PacketBridge, @unchecked Sendable {
  struct State {
    var packets: [Data] = []
    var offset = 0
    var polls = 0
    var submitted: [Data] = []
  }
  let state = Locked(State())
  // True while a reader is inside output.wait(...) under the condition lock; `waiter` is its thread.
  let waiting = Locked(false)
  let waiter = Locked<Thread?>(nil)
  private let output = NSCondition()
  private var ended = false
  // Models a bridge whose worker ended: a waiting reader wakes and every wait reports it stopped.
  func endOutput() {
    output.withLock { ended = true; output.broadcast() }
  }
  func start(socksPort: UInt16, mtu: UInt16, tcpMaxConnections: Int, udpMaxConnections: Int,
             inboundCredentials: InboundCredentials?, attempt: ProviderBoundaryAttempt) async throws {}
  func submit(_ packet: Data) throws { state.withValue { $0.submitted.append(packet) } }
  func receive() -> Data? {
    state.withValue { value in
      value.polls += 1
      guard value.offset < value.packets.count else { return nil }
      defer { value.offset += 1 }
      return value.packets[value.offset]
    }
  }
  func push(_ packets: [Data]) {
    output.withLock { state.withValue { $0.packets += packets }; output.broadcast() }
  }
  func awaitOutput(timeout: Duration) -> Bool? {
    return output.withLock {
      waiter.withValue { $0 = Thread.current }
      let ready = { self.state.withValue { $0.offset < $0.packets.count } }
      let (seconds, attoseconds) = timeout.components
      if !ended && !ready() {
        waiting.withValue { $0 = true }
        _ = output.wait(until: Date(timeIntervalSinceNow: Double(seconds) + Double(attoseconds) / 1e18))
        waiting.withValue { $0 = false }
      }
      return ended ? nil : ready()
    }
  }
  func stop(deadline: Duration) async throws {}
  var counters: [String: UInt64] { [:] }
}

/// A core that reports itself stopped and notes the lifecycle state each stop() saw.
private final class LostCore: XrayCore, @unchecked Sendable {
  let lifecycle: ProviderLifecycleCoordinator
  let stops = Locked<[ProviderLifecycleState]>([])
  let failsToStop: Bool
  let reportedState: CoreRunningState
  /// When set, stop() fires `stopping` and waits for `release` before it returns.
  let stopping: Signal?, release: Signal?
  init(_ lifecycle: ProviderLifecycleCoordinator, failsToStop: Bool = false,
       reportedState: CoreRunningState = .stopped,
       stopping: Signal? = nil, release: Signal? = nil) {
    self.lifecycle = lifecycle
    self.failsToStop = failsToStop
    self.reportedState = reportedState
    self.stopping = stopping
    self.release = release
  }
  struct StopFailed: Error {}
  func prepare(plan: TunnelPlan, endpoint: inout SecretValue, servers: [String: SecretValue],
               inboundCredentials: InboundCredentials?, attempt: ProviderBoundaryAttempt) async throws -> PreparedXray {
    PreparedXray(config: "", addresses: [], memoryLimitBytes: 0)
  }
  func start(_ prepared: PreparedXray, attempt: ProviderBoundaryAttempt) async throws {}
  func stop() async throws {
    stops.withValue { $0.append(lifecycle.state) }
    await stopping?.fire()
    await release?.wait()
    if failsToStop { throw StopFailed() }
  }
  func runningState() async -> CoreRunningState { reportedState }
  func metrics() async -> [String: UInt64] { [:] }
  func passesTraffic(url: String, timeout: Int) async -> Bool { false }
  func transfer(url: String, timeout: Int, idleMs: Int?) async -> String { "inconclusive" }
  func failover() async -> ProviderFailoverStatus? { nil }
  func restoreFailover(_ outbounds: [Data], token: String) async throws {}
  func socketPathChanged() async -> Bool { false }
  func moveOpenedConnections(shouldRun: @escaping @Sendable () -> Bool) async {}
  #if DEBUG
  func injectExit() {}
  #endif
}

/// A core whose first check waits for `release`; it notes each target asked of it and can hold `runningState`/`metrics`.
private final class HeldCore: XrayCore, @unchecked Sendable {
  typealias Hold = (entered: Signal, cancelled: Signal, release: Signal)
  let asked = Locked<[String]>([])
  let arrived = Signal(), release = Signal()
  var secondVerdict = ProviderTransferCheck.inconclusive
  var holdRunningState: Hold?, holdMetrics: Hold?
  func restoreFailover(_ outbounds: [Data], token: String) async throws {}
  private func ask(_ url: String) async -> Int {
    let count = asked.withValue { $0.append(url); return $0.count }
    if count == 1 { await arrived.fire(); await release.wait() }
    return count
  }
  private func wait(_ hold: Hold?) async {
    guard let hold else { return }
    await hold.entered.fire()
    await withTaskCancellationHandler { await hold.release.wait() } onCancel: { Task { await hold.cancelled.fire() } }
  }
  func prepare(plan: TunnelPlan, endpoint: inout SecretValue, servers: [String: SecretValue],
               inboundCredentials: InboundCredentials?, attempt: ProviderBoundaryAttempt) async throws -> PreparedXray {
    PreparedXray(config: "", addresses: [], memoryLimitBytes: 0)
  }
  func start(_ prepared: PreparedXray, attempt: ProviderBoundaryAttempt) async throws {}
  func stop() async throws {}
  func runningState() async -> CoreRunningState { await wait(holdRunningState); return .running }
  func metrics() async -> [String: UInt64] { await wait(holdMetrics); return [:] }
  func passesTraffic(url: String, timeout: Int) async -> Bool { _ = await ask(url); return false }
  func transfer(url: String, timeout: Int, idleMs: Int?) async -> String {
    await ask(url) == 2 ? secondVerdict : ProviderTransferCheck.inconclusive
  }
  func failover() async -> ProviderFailoverStatus? { nil }
  func socketPathChanged() async -> Bool { false }
  func moveOpenedConnections(shouldRun: @escaping @Sendable () -> Bool) async {}
  #if DEBUG
  func injectExit() {}
  #endif
}

@main
struct CoreChecks {
  struct Failure: Error { let message: String }
  static func expect(_ value: @autoclosure () throws -> Bool, _ message: String) throws {
    if try !value() { throw Failure(message: message) }
  }
  static func rejects(_ body: () throws -> Void) throws {
    do { try body() } catch { return }
    throw Failure(message: "invalid input was accepted")
  }
  static func until(_ message: String, _ condition: () -> Bool) async throws {
    var waited = 0
    while !condition() {
      waited += 1
      try expect(waited < 500, message)
      try await Task.sleep(for: .milliseconds(10))
    }
  }

  private static let checkNameLock = NSLock()
  private static var _currentCheck = "startup"
  static var currentCheck: String {
    get { checkNameLock.withLock { _currentCheck } }
    set { checkNameLock.withLock { _currentCheck = newValue } }
  }

  static func main() async {
    DispatchQueue.global().asyncAfter(deadline: .now() + 30) {
      fputs("FAIL core checks timed out\n", stderr)
      exit(1)
    }
    do { try await run() }
    catch let failure as Failure { fputs("FAIL [\(currentCheck)] \(failure.message)\n", stderr); exit(1) }
    catch {
      let ns = error as NSError
      fputs("FAIL [\(currentCheck)] unexpected core check error: \(type(of: error)) (\(ns.domain)#\(ns.code))\n", stderr)
      exit(1)
    }
  }

  static func plan(_ changes: [String: Any] = [:], settings: [String: Any] = [:]) throws -> TunnelPlan {
    var runtime = try JSONSerialization.jsonObject(with: JSONEncoder().encode(TunnelRuntimeSettings.defaults)) as! [String: Any]
    runtime.merge(settings) { _, new in new }
    var data: [String: Any] = ["schemaVersion": 1, "secretRef": "fixture.auth", "socksPort": 10890,
      "mtu": 1500, "dnsServers": ["198.18.0.1"], "controlledRoutes": [], "staticHosts": [:], "settings": runtime]
    data.merge(changes) { _, new in new }
    return try JSONDecoder().decode(TunnelPlan.self, from: JSONSerialization.data(withJSONObject: data))
  }

  static func run() async throws {
    var passed = 0
    func check(_ name: String, _ body: () throws -> Void) throws {
      currentCheck = name
      try body(); passed += 1; print("PASS \(name)")
    }
    func checkAsync(_ name: String, _ body: () async throws -> Void) async throws {
      currentCheck = name
      try await body(); passed += 1; print("PASS \(name)")
    }
    try check("Xray failures retain safe configuration, initialization and resource categories") {
      let cases: [(String, ProviderBoundaryReason)] = [
        ("xray_config_invalid: private-secret", .xrayValidationFailed),
        ("xray_initialization_failed: private-secret", .xrayInitializationFailed),
        ("xray_start_failed: private-secret", .xrayStartFailed),
        ("xray_start_failed: bind private-secret: address already in use", .xrayAddressInUse),
        ("xray_initialization_failed: open private-secret: permission denied", .xrayPermissionDenied),
        ("xray_config_invalid: open private-secret: no such file or directory", .xrayFileMissing),
      ]
      for (message, expected) in cases {
        let (reason, path) = ProviderBoundaryReason.xrayDiagnostic(message)
        try expect(reason == expected && path == .root, "incorrect startup category")
        try expect(!reason.rawValue.contains("private-secret"), "diagnostic exposed input")
      }
    }
    try check("asset revision validator accepts 64-hex and legacy lowercase UUID and rejects malformed values") {
      let hex = String(repeating: "0123456789abcdef", count: 4)
      let uuid = "01234567-89ab-cdef-0123-456789abcdef"
      try expect(AssetRevision.isHex(hex) && !AssetRevision.isLegacyUUID(hex) && TunnelPlan.validAssetRevision(hex), "64-hex")
      try expect(!AssetRevision.isHex(uuid) && AssetRevision.isLegacyUUID(uuid) && TunnelPlan.validAssetRevision(uuid), "legacy UUID")
      for bad in ["", hex.uppercased(), uuid.uppercased(), String(hex.dropLast()), hex + "0",
                  String(uuid.dropLast()), uuid + "0", "0123456-789ab-cdef-0123-456789abcdef",
                  String(hex.dropLast()) + "g", "01234567-89ab-cdef-0123-456789abcdeg"] {
        try expect(!AssetRevision.isValid(bad) && !TunnelPlan.validAssetRevision(bad), "accepted invalid revision: \(bad)")
      }
    }

    try await checkAsync("concurrent probes retain command ordering and stop cancellation") { try await checkConcurrentCommands() }
    try await checkAsync("a read does not wait for automatic work, and still waits for a command") {
      try await checkReadsDuringAutomaticWork()
      try await checkWaitingChanges()
    }
    try await checkAsync("reconnect switches, restores failures, and yields to Stop") { try await checkReconnectCommands() }

    try check("concurrent stop joins and invokes every completion once outside its lock") {
      let lifecycle = ProviderLifecycleCoordinator()
      let generation = lifecycle.beginStart()!
      let completions = Locked(0)
      let cleanups = Locked(0)
      DispatchQueue.concurrentPerform(iterations: 16) { _ in
        let action = lifecycle.beginStop {
          _ = lifecycle.state // Reentrancy must not deadlock.
          completions.withValue { $0 += 1 }
        }
        if action == .cleanup(generation) { cleanups.withValue { $0 += 1 } }
      }
      try expect(cleanups.snapshot == 1 && completions.snapshot == 0, "stop cleanup ownership")
      try expect(!lifecycle.markRunning(generation), "late startup revived stopping generation")
      lifecycle.finishStop(generation, ownersRemain: false)
      lifecycle.finishStop(generation, ownersRemain: false)
      try expect(completions.snapshot == 16 && lifecycle.state == .idle, "stop completion count/state")
      let next = lifecycle.beginStart()!
      try expect(!lifecycle.markRunning(generation), "old generation became running")
      lifecycle.finishStop(generation, ownersRemain: false)
      try expect(lifecycle.state == .starting(next), "old cleanup altered new generation")
    }

    try check("switch restoration and quarantine preserve lifecycle protection") {
      for restored in [false, true] {
        let lifecycle = ProviderLifecycleCoordinator()
        let generation = lifecycle.beginStart()!
        try expect(lifecycle.markRunning(generation), "startup transition")
        try expect(lifecycle.beginSwitch() == .admitted(generation), "switch admission")
        try expect(lifecycle.beginSwitch() == .rejected, "concurrent switch admitted")
        try expect(lifecycle.finishSwitch(generation, restored: restored), "switch completion")
        try expect(lifecycle.state == (restored ? .running(generation) : .protectedFailure(generation)), "restore outcome")
        if !restored {
          try expect(lifecycle.beginSwitch(requiringRunning: true) == .rejected, "unhealthy generation admitted")
          // A switch that changes nothing must not report a failed tunnel as running.
          try expect(lifecycle.beginSwitch() == .admitted(generation), "recovery switch admission")
          try expect(lifecycle.finishSwitch(generation, restored: true), "unchanged recovery switch")
          try expect(lifecycle.state == .protectedFailure(generation), "unchanged switch claimed recovery")
          try expect(lifecycle.beginSwitch() == .admitted(generation), "second recovery switch admission")
          try expect(lifecycle.finishSwitch(generation, restored: true, started: true), "recovered switch")
          try expect(lifecycle.state == .running(generation), "started core not running")
          try expect(lifecycle.protectFailure(generation), "failure after recovery")
        }
        _ = lifecycle.beginStop {}
        lifecycle.finishStop(generation, ownersRemain: true)
        try expect(lifecycle.state == .quarantinedFailClosed(generation), "unconfirmed cleanup lost protection")
        try expect(lifecycle.beginStart() == nil && lifecycle.beginSwitch() == .quarantined, "quarantine admitted new work")
      }
    }

    // A core whose TUN stopped reading reports itself stopped while it still serves its proxy listeners and
    // connections: the monitor claims the failure state for its generation, then stops the core; the failure
    // keeps the routes. It leaves a core alone that a switch or Stop owns by then, and keeps polling while a
    // switch owns it so a pre-commit failure still loses the unhealthy core.
    try await checkAsync("a lost core is stopped in its generation's failure state, which a failed switch keeps") {
      for failsToStop in [false, true] {
        let lifecycle = ProviderLifecycleCoordinator()
        let generation = lifecycle.beginStart()!
        try expect(lifecycle.markRunning(generation), "startup transition")
        let core = LostCore(lifecycle, failsToStop: failsToStop)
        let protected = await ProviderCoreLoss.protect(core: core, lifecycle: lifecycle, generation: generation)
        try expect(protected == .protected, "lost core did not enter the failure state")
        try expect(core.stops.snapshot == [.protectedFailure(generation)], "lost core stopped before its generation failed")
        try expect(lifecycle.state == .protectedFailure(generation), "lost core left \(lifecycle.state.label)")
        let again = await ProviderCoreLoss.protect(core: core, lifecycle: lifecycle, generation: generation)
        try expect(again == .done && core.stops.snapshot.count == 1, "a failed generation was stopped again")
        let switching = ProviderLifecycleCoordinator()
        let other = switching.beginStart()!
        try expect(switching.markRunning(other) && switching.beginSwitch() == .admitted(other), "switch admission")
        let owned = LostCore(switching, failsToStop: failsToStop)
        let taken = await ProviderCoreLoss.protect(core: owned, lifecycle: switching, generation: other)
        try expect(taken == .keepMonitoring && owned.stops.snapshot.isEmpty && switching.state == .switching(other),
                   "monitor stopped a switching core or gave up early: \(taken)")
        // Reverse ordering: the switch won before protect, then failed before commit and restored `.running`.
        // Because the monitor kept polling, the next poll claims the failure and stops the unhealthy core.
        try expect(switching.finishSwitch(other, restored: true), "pre-commit switch failure did not finish")
        try expect(switching.state == .running(other), "pre-commit switch did not restore running")
        let recovered = await ProviderCoreLoss.protect(core: owned, lifecycle: switching, generation: other)
        try expect(recovered == .protected && owned.stops.snapshot == [.protectedFailure(other)] &&
                   switching.state == .protectedFailure(other),
                   "monitor did not stop unhealthy core after pre-commit switch failure: \(recovered), \(switching.state.label)")
        // A generation stopped by Stop ends monitoring without stopping the core from the monitor.
        let stopping = ProviderLifecycleCoordinator()
        let ended = stopping.beginStart()!
        try expect(stopping.markRunning(ended), "startup transition")
        _ = stopping.beginStop {}
        let stoppedCore = LostCore(stopping, failsToStop: failsToStop)
        let afterStop = await ProviderCoreLoss.protect(core: stoppedCore, lifecycle: stopping, generation: ended)
        try expect(afterStop == .done && stoppedCore.stops.snapshot.isEmpty && stopping.state == .stopping(ended),
                   "monitor kept polling or stopped core after Stop: \(afterStop)")
      }
      // A switch admitted while the lost core stops, which fails before it commits, restores the state it began
      // in: that must not be "connected" over the stopped core.
      do {
        let lifecycle = ProviderLifecycleCoordinator()
        let generation = lifecycle.beginStart()!
        try expect(lifecycle.markRunning(generation), "startup transition")
        let stopping = Signal(), release = Signal()
        let core = LostCore(lifecycle, stopping: stopping, release: release)
        let loss = Task { await ProviderCoreLoss.protect(core: core, lifecycle: lifecycle, generation: generation) }
        await stopping.wait()
        let admitted = lifecycle.beginSwitch()
        try expect(admitted == .admitted(generation), "switch was not admitted while lost core stopped")
        try expect(lifecycle.state == .switching(generation), "switch did not enter switching state")
        await release.fire()
        let protected = await loss.value
        try expect(lifecycle.finishSwitch(generation, restored: true), "switch did not finish")
        try expect(lifecycle.state != .running(generation),
                   "a switch that failed during the stop left a stopped core connected")
        try expect(protected == .protected && lifecycle.state == .protectedFailure(generation) && core.stops.snapshot.count == 1,
                   "lost core during a switch: \(protected), \(lifecycle.state.label), \(core.stops.snapshot.count) stops")
      }
      // Monitor-loop ordering via ProviderCoreLoss.checkPass (shared with PacketTunnelProvider.runMonitor):
      // a switch wins before the monitor polls, then fails before commit; the same monitor stays alive on
      // checkPass returning true without invoking onProtected, and claims/stops the unhealthy core on the
      // next poll. A committed switch cancels and joins it via `pauseMonitor` without stopping the core.
      do {
        let lifecycle = ProviderLifecycleCoordinator()
        let runtime = ProviderLifecycleRuntime()
        let generation = lifecycle.beginStart(reserving: { runtime.reserve($0) })!
        try expect(lifecycle.markRunning(generation), "startup transition")
        try expect(lifecycle.beginSwitch() == .admitted(generation), "switch admission")
        let core = LostCore(lifecycle)
        let protectedCallbacks = Locked<Int>(0)
        let firstPollDone = Signal(), nextPoll = Signal(), monitorExited = Signal()
        let launched = runtime.launchMonitor(generation: generation) {
          defer { Task { await monitorExited.fire() } }
          var polls = 0
          while !Task.isCancelled {
            guard lifecycle.isActive(generation) else { return }
            let keepMonitoring = await ProviderCoreLoss.checkPass(
              core: core, lifecycle: lifecycle, generation: generation
            ) {
              protectedCallbacks.withValue { $0 += 1 }
            }
            if !keepMonitoring { return }
            polls += 1
            if polls == 1 { await firstPollDone.fire() }
            await nextPoll.wait()
          }
        }
        try expect(launched, "monitor launch")
        await firstPollDone.wait()
        try expect(core.stops.snapshot.isEmpty && protectedCallbacks.snapshot == 0 && lifecycle.state == .switching(generation),
                   "monitor stopped core or fired failure callback while switch was active")
        try expect(lifecycle.finishSwitch(generation, restored: true), "switch pre-commit failure")
        try expect(lifecycle.state == .running(generation), "switch did not restore running")
        await nextPoll.fire()
        await monitorExited.wait()
        try expect(lifecycle.state == .protectedFailure(generation) && core.stops.snapshot == [.protectedFailure(generation)] && protectedCallbacks.snapshot == 1,
                   "monitor did not claim and stop unhealthy core after failed switch: \(lifecycle.state.label)")
      }
      do {
        let lifecycle = ProviderLifecycleCoordinator()
        let runtime = ProviderLifecycleRuntime()
        let generation = lifecycle.beginStart(reserving: { runtime.reserve($0) })!
        try expect(lifecycle.markRunning(generation), "startup transition")
        try expect(lifecycle.beginSwitch() == .admitted(generation), "switch admission")
        let core = LostCore(lifecycle)
        let protectedCallbacks = Locked<Int>(0)
        let firstPollDone = Signal()
        let launched = runtime.launchMonitor(generation: generation) {
          while !Task.isCancelled {
            guard lifecycle.isActive(generation) else { return }
            let keepMonitoring = await ProviderCoreLoss.checkPass(
              core: core, lifecycle: lifecycle, generation: generation
            ) {
              protectedCallbacks.withValue { $0 += 1 }
            }
            if !keepMonitoring { return }
            await firstPollDone.fire()
            try? await Task.sleep(for: .seconds(60))
          }
        }
        try expect(launched, "monitor launch")
        await firstPollDone.wait()
        await runtime.pauseMonitor(generation) {}
        try expect(core.stops.snapshot.isEmpty && protectedCallbacks.snapshot == 0 && lifecycle.state == .switching(generation),
                   "committed switch pause let monitor stop core or fire callback")
      }
      // A failed state query (.unknown) enters protectedFailure without stopping a core that may still serve.
      do {
        let lifecycle = ProviderLifecycleCoordinator()
        let generation = lifecycle.beginStart()!
        try expect(lifecycle.markRunning(generation), "startup transition")
        let core = LostCore(lifecycle, reportedState: .unknown)
        var protectedCount = 0
        let keepMonitoring = await ProviderCoreLoss.checkPass(
          core: core, lifecycle: lifecycle, generation: generation
        ) {
          protectedCount += 1
        }
        try expect(!keepMonitoring && protectedCount == 1 && lifecycle.state == .protectedFailure(generation) && core.stops.snapshot.isEmpty,
                   "state query error stopped core or failed to enter protectedFailure: keep=\(keepMonitoring), stops=\(core.stops.snapshot.count)")
      }
    }

    try check("a packet bridge lost while its generation owns it ends that generation in failure") {
      // Startup: the pump runs before markRunning, so the bridge can be lost while still starting.
      let lifecycle = ProviderLifecycleCoordinator()
      let generation = lifecycle.beginStart()!
      try expect(lifecycle.recordBridgeLoss(generation) == .starting(generation), "loss during startup ignored")
      try expect(!lifecycle.markRunning(generation), "startup marked a generation whose bridge was lost connected")
      try expect(lifecycle.beginFailureCleanup(generation), "startup with a lost bridge could not fail")
      try expect(lifecycle.recordBridgeLoss(generation) == nil, "a stopping generation recorded a loss")
      lifecycle.finishStop(generation, ownersRemain: false)
      let next = lifecycle.beginStart()!
      try expect(lifecycle.recordBridgeLoss(generation) == nil, "a stale generation recorded a loss")
      try expect(!lifecycle.bridgeLost(next) && !lifecycle.currentBridgeLost, "a loss reached the next generation")
      try expect(lifecycle.markRunning(next), "the next generation could not start")
      // Running: a protected failure that a core-only recovery switch cannot clear; only a new start can.
      try expect(lifecycle.recordBridgeLoss(next) == .running(next), "loss while running ignored")
      try expect(lifecycle.state == .protectedFailure(next) && lifecycle.currentBridgeLost, "loss left the tunnel running")
      try expect(lifecycle.beginSwitch() == .bridgeLost, "a core-only switch did not report bridge loss")
      try expect(lifecycle.beginSwitch(requiringRunning: true) == .bridgeLost, "requiringRunning switch hid bridge loss")

      // A switch, before or after its commit, restoring or starting a core, ends in a protected failure.
      for (restored, started, quarantined) in [(true, false, false), (true, true, false), (false, false, false),
                                               (false, false, true)] {
        let lifecycle = ProviderLifecycleCoordinator()
        let generation = lifecycle.beginStart()!
        try expect(lifecycle.markRunning(generation) && lifecycle.beginSwitch() == .admitted(generation), "switch admission")
        try expect(lifecycle.recordBridgeLoss(generation) == .switching(generation), "loss during a switch ignored")
        try expect(lifecycle.beginSwitch() == .bridgeLost, "switch during bridge-lost switch hid bridge loss")
        try expect(lifecycle.finishSwitch(generation, restored: restored, started: started, quarantined: quarantined),
                   "switch completion")
        let expected: ProviderLifecycleState = quarantined ? .quarantinedFailClosed(generation) : .protectedFailure(generation)
        try expect(lifecycle.state == expected,
                   "a switch (restored \(restored), started \(started)) over a lost bridge ended \(lifecycle.state.label)")
        try expect(lifecycle.beginSwitch() == (quarantined ? .quarantined : .bridgeLost),
                   "a switch over a lost bridge returned the wrong refusal")
      }

      // The core failed first: the provider still owns the bridge, so its loss is recorded too.
      let failed = ProviderLifecycleCoordinator()
      let owned = failed.beginStart()!
      try expect(failed.markRunning(owned) && failed.protectFailure(owned), "core failure")
      try expect(failed.recordBridgeLoss(owned) == .protectedFailure(owned), "loss after a core failure ignored")
      try expect(failed.state == .protectedFailure(owned) && failed.currentBridgeLost, "loss after a core failure lost")
      try expect(failed.beginSwitch() == .bridgeLost, "a core-only recovery did not report bridge loss")
      // A stop owns the bridge's end; its loss is not a failure of the tunnel.
      let stopping = ProviderLifecycleCoordinator()
      let stopped = stopping.beginStart()!
      try expect(stopping.markRunning(stopped), "startup transition")
      _ = stopping.beginStop {}
      var acceptedOnStop = false
      try expect(stopping.recordBridgeLoss(stopped, onAccepted: { _ in acceptedOnStop = true }) == nil
        && !acceptedOnStop && !stopping.currentBridgeLost, "a stop recorded a loss")
    }

    try check("bridge loss records packetPumpRuntimeFailed before startup can finalize the attempt") {
      let emitted = Locked<[ProviderBoundaryMarker]>([])
      let gate = ProviderBoundaryGate(emitter: { marker in emitted.withValue { $0.append(marker) } })
      let lifecycle = ProviderLifecycleCoordinator()
      let generation = lifecycle.beginStart()!
      let attempt = gate.reset()
      let found = lifecycle.recordBridgeLoss(generation, onAccepted: { _ in
        gate.emit(
          ProviderBoundaryMarker(stage: .packetPump, event: .failure, code: .packetPumpRuntimeFailed,
                                 statusClass: .none, status: 0),
          attempt: attempt
        )
      })
      try expect(found == .starting(generation), "startup bridge loss rejected")
      try expect(!lifecycle.markRunning(generation), "markRunning succeeded after bridge loss")
      // Startup's catch block finalizes immediately after markRunning returns false.
      gate.finalFailure(attempt: attempt)
      let finalMarker = emitted.snapshot.last
      try expect(finalMarker?.event == .finalFailure && finalMarker?.stage == .packetPump
        && finalMarker?.code == .packetPumpRuntimeFailed,
        "startup finalized with \(String(describing: finalMarker?.code)) instead of packetPumpRuntimeFailed")
    }

    try check("connection alert publisher orders transitions per generation and deduplicates failures") {
      let events = Locked<[String]>([])
      let lifecycle = ProviderLifecycleCoordinator()
      let alerts = ProviderAlertPublisher(lifecycle: lifecycle, refreshSeconds: 60, actions: .init(
        connected: { events.withValue { $0.append("connected") } },
        arm: { events.withValue { $0.append("arm") } },
        disarm: { events.withValue { $0.append("disarm") } },
        failed: { events.withValue { $0.append("failed") } },
        stopped: { cause in events.withValue { $0.append("stopped:\(cause)") } }
      ))
      // Bridge dies after markRunning before startup calls connected(): late connected() cannot overwrite failed().
      let first = lifecycle.beginStart()!
      try expect(lifecycle.markRunning(first), "first start")
      try expect(lifecycle.recordBridgeLoss(first) == .running(first), "first bridge loss")
      alerts.failed(first)
      alerts.connected(first, now: 10)
      alerts.failed(first) // Duplicate notice (e.g. switch completion + bridge-loss handler) schedules once.
      alerts.sleep() // Sleeping after a published failure must not disarm the failure alert.
      alerts.wake()
      try expect(events.snapshot == ["failed"], "late connected or duplicate failed corrupted alerts: \(events.snapshot)")

      // Reverse race: late connected() runs after recordBridgeLoss() but before failed().
      events.withValue { $0.removeAll() }
      _ = lifecycle.beginStop {}
      lifecycle.finishStop(first, ownersRemain: false)
      let second = lifecycle.beginStart()!
      try expect(lifecycle.markRunning(second), "second start")
      try expect(lifecycle.recordBridgeLoss(second) == .running(second), "second bridge loss")
      alerts.connected(second, now: 20)
      alerts.failed(second)
      try expect(events.snapshot == ["failed"], "late connected before failed scheduled watchdog: \(events.snapshot)")

      // Healthy run, watchdog refresh, sleep disarm, core failure, recovery switch, and second core failure.
      events.withValue { $0.removeAll() }
      _ = lifecycle.beginStop {}
      lifecycle.finishStop(second, ownersRemain: false)
      let third = lifecycle.beginStart()!
      try expect(lifecycle.markRunning(third), "third start")
      alerts.connected(third, now: 100)
      alerts.refreshIfDue(third, now: 130) // Not due yet.
      alerts.refreshIfDue(third, now: 160) // Due after 60 s.
      alerts.sleep()
      alerts.refreshIfDue(third, now: 300) // Asleep: no refresh.
      alerts.wake()
      alerts.refreshIfDue(third, now: 300) // Re-arms after wake.
      try expect(lifecycle.protectFailure(third), "first core failure")
      alerts.failed(third)
      alerts.failed(third)
      try expect(lifecycle.beginSwitch() == .admitted(third) && lifecycle.finishSwitch(third, restored: true, started: true),
                 "recovery switch")
      alerts.connected(third, now: 320)
      try expect(lifecycle.protectFailure(third), "second core failure")
      alerts.failed(third)
      // Stale generation stop/connect must not touch the newer generation.
      alerts.stopped(first, cause: "stale")
      alerts.connected(first, now: 400)
      alerts.stopped(third, cause: "unexpected")
      try expect(events.snapshot == ["connected", "arm", "disarm", "arm", "failed", "connected", "failed", "stopped:unexpected"],
                 "unexpected alert sequence: \(events.snapshot)")
    }

    try check("cancelled switch identities reject late messages and saturation") {
      let cancellations = ProviderSwitchCancellation()
      let early = UUID()
      try expect(!cancellations.cancel(early), "pre-admission cancellation became active")
      try expect(!cancellations.admit(early), "late cancelled message admitted")
      let active = UUID()
      try expect(cancellations.admit(active), "fresh switch rejected")
      try expect(!cancellations.admit(UUID()), "parallel switch admitted")
      try expect(cancellations.cancel(active) && cancellations.isCancelled(active), "active cancellation lost")
      // Duplicate admit of the currently active cancelled switch must NOT clear its cancellation flag.
      try expect(!cancellations.admit(active) && cancellations.isCancelled(active),
                 "duplicate admit cleared active cancellation flag")
      cancellations.finish(active)
      try expect(!cancellations.admit(active), "duplicate revived finished cancellation")
      // >64 pre-admission cancels whose arriving switches are rejected must move into the finished FIFO
      // and never saturate `cancelled`.
      for _ in 0..<70 {
        let preCancelled = UUID()
        try expect(!cancellations.cancel(preCancelled), "pre-admission cancel became active")
        try expect(!cancellations.admit(preCancelled), "pre-cancelled switch admitted")
        try expect(!cancellations.admit(preCancelled), "replayed pre-cancelled switch admitted")
        try expect(!cancellations.cancel(preCancelled), "late cancel on rejected pre-cancelled switch became active")
      }
      try expect(!cancellations.saturated, "matched pre-admission cancels saturated cache")
      // >64 cancelled-while-active switches in one session must never saturate `cancelled`.
      for _ in 0..<70 {
        let cancelledWhileActive = UUID()
        try expect(cancellations.admit(cancelledWhileActive), "cancelled-while-active switch rejected before 64th")
        try expect(cancellations.cancel(cancelledWhileActive) && cancellations.isCancelled(cancelledWhileActive),
                   "active switch cancel failed")
        cancellations.finish(cancelledWhileActive)
        try expect(!cancellations.admit(cancelledWhileActive), "finished cancelled switch revived")
      }
      try expect(!cancellations.saturated, "cancelled-while-active switches saturated cache")
      // 64 truly unmatched pre-admission cancels (switches never arrive) reach the 64-slot saturation bound.
      for _ in 0..<64 { _ = cancellations.cancel(UUID()) }
      try expect(cancellations.saturated && !cancellations.admit(UUID()), "saturated cancellation cache forgot identity")
      let epochBefore = cancellations.currentEpoch
      cancellations.reset()
      try expect(cancellations.currentEpoch != epochBefore && !cancellations.saturated, "reset did not clear saturation")
      // Late cancels for already-finished switches must not saturate the cancellation cache.
      for _ in 0..<80 {
        let completed = UUID()
        try expect(cancellations.admit(completed), "completed switch rejected before saturation")
        cancellations.finish(completed)
        try expect(!cancellations.cancel(completed), "late cancel on finished switch claimed active")
      }
      try expect(!cancellations.saturated && cancellations.admit(UUID()), "finished-switch cancels saturated cache")
      // A switch that waits for a path restart is handled twice.
      cancellations.reset()
      let waiting = UUID()
      try expect(cancellations.admit(waiting), "waiting switch rejected")
      cancellations.release(waiting)
      try expect(cancellations.admit(waiting), "released switch rejected when it was handled again")
      cancellations.release(waiting)
      _ = cancellations.cancel(waiting)
      try expect(!cancellations.admit(waiting), "released switch forgot its cancellation")
      let cancelledFirst = UUID()
      try expect(cancellations.admit(cancelledFirst) && cancellations.cancel(cancelledFirst), "active cancellation lost")
      cancellations.release(cancelledFirst)
      try expect(!cancellations.admit(cancelledFirst), "release cleared an active cancellation")
    }

    try check("path restart yield identity resets per restart on the same lifecycle generation") {
      let generation = ProviderLifecycleGeneration(rawValue: 1)
      var restarts = ProviderPathRestartState()
      var tracker = ProviderPathTracker()
      tracker.pathChanged(signature: "wifi:1", satisfied: true, running: true)
      tracker.noteCore(tracker.token())
      tracker.pathChanged(signature: "cell:2", satisfied: true, running: true)

      let firstID = restarts.begin(generation)
      try expect(restarts.yield() == generation, "first path restart did not yield to user switch")
      try expect(restarts.yield() == nil, "same path restart yielded twice")
      try expect(restarts.finish(firstID), "first path restart forgot yield status")
      try expect(tracker.delayAfterRefresh(code: "cancelled", stalled: false, yielded: true) == nil,
                 "yielded restart scheduled duplicate retry")

      // A later path restart on the same session generation must be fresh: both yieldable
      // and able to retry when cancelled without yielding.
      let secondID = restarts.begin(generation)
      try expect(secondID != firstID, "path restart ID did not advance")
      let secondYielded = restarts.finish(secondID)
      try expect(!secondYielded, "later path restart inherited stale yielded flag")
      try expect(tracker.delayAfterRefresh(code: "cancelled", stalled: false, yielded: secondYielded) != nil,
                 "non-yielded cancelled path restart silently halted retries")

      // Overlapping path restart B starting before yielded restart A finishes must not erase A's yield.
      let overlapA = restarts.begin(generation)
      try expect(restarts.yield() == generation, "overlap restart A did not yield")
      let overlapB = restarts.begin(generation)
      try expect(restarts.finish(overlapA), "beginning overlap B erased A's pending yield")
      try expect(restarts.active?.id == overlapB, "finishing A cleared active overlap B")
      try expect(!restarts.finish(overlapB), "non-yielded overlap B inherited A's yield")

      let thirdID = restarts.begin(generation)
      try expect(restarts.yield() == generation, "later path restart on same generation could not yield")
      restarts.reset()
      try expect(!restarts.finish(thirdID) && restarts.active == nil, "reset did not clear path restart state")
    }

    try check("runtime live-switch comparison, adopts, and effective plan ignore UI-only monitoringEnabled") {
      var modified = TunnelRuntimeSettings.defaults
      modified.monitoringEnabled = true
      try expect(TunnelRuntimeSettings.defaults.matchesForLiveSwitch(modified),
                 "monitoringEnabled toggle forced non-live restart")
      let changed = try plan(settings: ["muxEnabled": true]).runtimeSettings
      try expect(!TunnelRuntimeSettings.defaults.matchesForLiveSwitch(changed),
                 "real runtime setting change passed live-switch match")

      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys]
      let running = try plan(["outboundFormat": "xrayProfile", "secretRef": "fixture.a",
        "failover": ["servers": ["fixture.b"], "targets": ["https://probe.invalid/"]]],
        settings: ["monitoringEnabled": false])
      let sameWithMonitoring = try plan(["outboundFormat": "xrayProfile", "secretRef": "fixture.a",
        "failover": ["servers": ["fixture.b"], "targets": ["https://probe.invalid/"]]],
        settings: ["monitoringEnabled": true])
      let backupWithMonitoring = try plan(["outboundFormat": "xrayProfile", "secretRef": "fixture.b",
        "failover": ["servers": ["fixture.a"], "targets": ["https://probe.invalid/"]]],
        settings: ["monitoringEnabled": true])
      try expect(backupWithMonitoring.adopts(running), "adopts refused plan differing only in monitoringEnabled")
      try expect(TunnelPlan.sameEffectivePlan(try encoder.encode(running), try encoder.encode(sameWithMonitoring)),
                 "sameEffectivePlan treated monitoringEnabled toggle as a plan change")
      // What the user chose is for the app to say: it restarts no tunnel, nor does a plan saved before it.
      var chosen = running, backupChosen = backupWithMonitoring
      chosen.choices = TunnelChoices(routing: true, groups: ["PROXY": "DIRECT"])
      backupChosen.choices = TunnelChoices(routing: false, groups: [:])
      try expect(TunnelPlan.sameEffectivePlan(try encoder.encode(running), try encoder.encode(chosen)) &&
        TunnelPlan.sameTopologyForLiveSelect(try encoder.encode(running), try encoder.encode(chosen)) &&
        backupChosen.adopts(chosen) && backupChosen.adopts(running), "the user's choices made another tunnel of a plan")
      let realDiff = try plan(["outboundFormat": "xrayProfile", "secretRef": "fixture.a",
        "failover": ["servers": ["fixture.b"], "targets": ["https://probe.invalid/"]]],
        settings: ["muxEnabled": true])
      try expect(!TunnelPlan.sameEffectivePlan(try encoder.encode(running), try encoder.encode(realDiff)),
                 "sameEffectivePlan ignored real runtime change")
    }

    try check("runtime rejects stale reservations and late callbacks") {
      let runtime = ProviderLifecycleRuntime()
      let first = ProviderLifecycleGeneration(rawValue: 1)
      let second = ProviderLifecycleGeneration(rawValue: 2)
      try expect(runtime.reserve(first), "first reservation")
      runtime.markKeychainResolved(first)
      try expect(runtime.sharedKeychainResolved, "keychain generation not recorded")
      _ = runtime.detach(first)
      try expect(!runtime.reserve(first) && runtime.reserve(second), "stale generation reservation")
      runtime.markKeychainResolved(first)
      runtime.startupFinished(first)
      _ = runtime.detach(first)
      try expect(!runtime.sharedKeychainResolved && !runtime.reserve(ProviderLifecycleGeneration(rawValue: 3)), "stale callback detached current generation")
    }

    for deadlineFirst in [false, true] {
      try await checkAsync("cleanup \(deadlineFirst ? "deadline quarantines late owners" : "joins startup before stopping resources")") {
        try await cleanupCheck(deadlineFirst: deadlineFirst)
      }
    }

    try check("plan envelopes reject tampering, schema and bounds") {
      let valid = try plan()
      let bytes = try JSONEncoder().encode(valid)
      let envelope = TunnelPlanEnvelope(payload: bytes, digest: Data(SHA256.hash(data: bytes)))
      try expect(try envelope.validatedPlan().secretRef == "fixture.auth", "valid envelope")
      try rejects { _ = try TunnelPlanEnvelope(payload: bytes + Data([32]), digest: envelope.digest).validatedPlan() }
      try rejects { _ = try TunnelPlanEnvelope(payload: bytes, digest: Data()).validatedPlan() }
      for changes: [String: Any] in [["schemaVersion": 2], ["secretRef": "../secret"], ["mtu": 1279], ["socksPort": 0], ["dnsServers": []], ["routingRevision": "r1"],
                                     ["assetRevision": "../asset"], ["assetRevision": ".."], ["assetRevision": "."], ["assetRevision": "a1"],
                                     ["assetRevision": "11111111-2222-4333-8444-55555555555E"], ["assetRevision": String(repeating: "A", count: 64)]] {
        try rejects { try plan(changes).validate() }
      }
      for validAsset in [String(repeating: "a", count: 64), "11111111-2222-4333-8444-555555555555"] {
        try plan(["assetRevision": validAsset]).validate()
      }
      for settings: [String: Any] in [["allowLAN": true], ["inboundAuthEnabled": true], ["memoryLimitMB": 39], ["idleTimeoutSeconds": 29], ["includedRoutes": ["0.0.0.0/0", "0.0.0.0/0"]]] {
        try rejects { try plan(settings: settings).validate() }
      }
      let perApp: [String: Any] = ["perAppMode": "bypass", "xrayTunEnabled": true, "perAppProcesses": ["/Applications/A.app/"]]
      for targets: [String: String] in [["/Applications/B.app/": "direct"], ["/Applications/A.app/": "node:server"],
        ["/Applications/A.app/": "server:../secret"], ["/Applications/A.app/": "server:inbound.login"], ["/Applications/A.app/": "other"]] {
        try rejects { try plan(settings: perApp.merging(["perAppTargets": targets]) { $1 }).validate() }
      }
      try plan(settings: perApp.merging(["perAppTargets": ["/Applications/A.app/": "server:subscription.s.node.n"]]) { $1 }).validate()
    }

    try check("TunnelPlan v2 enforces 64 KiB envelope, closed schema, digests, and iOS/desktop resource bounds") {
      let digestHex = String(repeating: "a", count: 64)
      let policyServer = TunnelPolicyRouting.Server(
        slot: 0,
        secretRef: "subscription.s1.node.n1",
        preferredIP: "ipv6",
        configDigest: digestHex
      )
      let policyGroup = TunnelPolicyRouting.Group(slot: 0, strategy: "select", members: [0], selected: 0)
      let canonicalDigest = try TunnelPolicyRouting.canonicalCatalogDigest(
        revision: 7,
        primarySecretRef: "fixture.auth",
        primaryRoutingDigest: digestHex,
        failover: nil,
        servers: [policyServer],
        groups: [policyGroup]
      )
      let policyDict: [String: Any] = [
        "version": 1,
        "revision": 7,
        "catalogDigest": canonicalDigest,
        "servers": [
          ["slot": 0, "secretRef": "subscription.s1.node.n1", "preferredIP": "ipv6", "configDigest": digestHex],
        ],
        "groups": [
          ["slot": 0, "strategy": "select", "members": [0], "selected": 0],
        ],
      ]
      let v2Base: [String: Any] = [
        "schemaVersion": 2,
        "outboundFormat": "xrayProfile",
        "routingRevision": "route-model-\(digestHex).json",
        "routingDigest": digestHex,
        "policy": policyDict,
      ]
      let v2Plan = try plan(v2Base)
      let v2Bytes = try JSONEncoder().encode(v2Plan)
      // 64 KiB ceiling: exact 65_536 passes; 65_537 rejects.
      let pad65536 = Data(repeating: 0x20, count: TunnelPlanEnvelope.maxPayloadBytes - v2Bytes.count)
      let exact64KiB = v2Bytes + pad65536
      try expect(exact64KiB.count == 65_536, "expected 65_536-byte payload")
      let decodedExact = try TunnelPlanEnvelope(payload: exact64KiB, digest: Data(SHA256.hash(data: exact64KiB)))
        .validatedPlan(budget: .ios)
      try expect(decodedExact.schemaVersion == 2 && decodedExact.policy?.servers.count == 1, "65_536 v2 plan failed")
      let over64KiB = exact64KiB + Data([0x20])
      try expect(over64KiB.count == 65_537, "expected 65_537-byte payload")
      try rejects {
        _ = try TunnelPlanEnvelope(payload: over64KiB, digest: Data(SHA256.hash(data: over64KiB))).validatedPlan(budget: .ios)
      }
      // Finding #1: macOS connectionPlanSettings keys pass desktop schema validation while unknown keys reject,
      // and iOS keeps strict TunnelRuntimeSettings-only keys.
      do {
        var macObj = try JSONSerialization.jsonObject(with: v2Bytes) as! [String: Any]
        var macSettings = (macObj["settings"] as? [String: Any]) ?? ["schemaVersion": 1, "preferredIP": "ipv4"]
        macSettings["disconnectOnSleep"] = false
        macSettings["enforceRoutes"] = false
        macSettings["includeAllNetworks"] = true
        macSettings["onDemandEnabled"] = true
        macSettings["socksPort"] = 10890
        macObj["settings"] = macSettings
        let macData = try JSONSerialization.data(withJSONObject: macObj, options: [.sortedKeys])
        let validatedMac = try TunnelPlanEnvelope(payload: macData, digest: Data(SHA256.hash(data: macData)))
          .validatedPlan(budget: .desktop)
        try expect(validatedMac.schemaVersion == 2, "desktop v2 plan with connectionPlanSettings keys failed")
        // iOS rejects desktop-only manager settings keys.
        try rejects {
          _ = try TunnelPlanEnvelope(payload: macData, digest: Data(SHA256.hash(data: macData))).validatedPlan(budget: .ios)
        }
        // Actual unknown settings key rejects on BOTH desktop and iOS.
        macSettings["rogueSetting"] = true
        macObj["settings"] = macSettings
        let badMacData = try JSONSerialization.data(withJSONObject: macObj, options: [.sortedKeys])
        try rejects {
          _ = try TunnelPlanEnvelope(payload: badMacData, digest: Data(SHA256.hash(data: badMacData))).validatedPlan(budget: .desktop)
        }
      }
      // v2 TunnelPlan with failover.reserve + failover.members + wave-2026-12-16 settings fields
      // validates cleanly, while an unknown key inside failover rejects with unknownField.
      do {
        let memberDigest = String(repeating: "c", count: 64)
        let memberAssets = String(repeating: "d", count: 64)
        let reserveFailover = TunnelFailover(
          servers: ["subscription.s1.node.standby", "subscription.s1.node.reserve"],
          targets: ["https://www.gstatic.com/generate_204"],
          members: [
            TunnelFailover.Member(
              routingRevision: "route-model-\(memberDigest).json",
              routingDigest: memberDigest,
              assetRevision: memberAssets,
              preferredIP: "ipv4",
              sameGeofiles: true,
              routingVersion: 2
            ),
            TunnelFailover.Member(
              routingRevision: nil,
              routingDigest: nil,
              assetRevision: nil,
              preferredIP: "automatic",
              sameGeofiles: true,
              routingVersion: 1
            ),
          ],
          reserve: ["subscription.s1.node.reserve"]
        )
        let reserveCatDigest = try TunnelPolicyRouting.canonicalCatalogDigest(
          revision: 8,
          primarySecretRef: "fixture.auth",
          primaryRoutingDigest: digestHex,
          failover: reserveFailover,
          servers: [policyServer],
          groups: [policyGroup]
        )
        var settingsWithWave = TunnelRuntimeSettings.defaults
        settingsWithWave.profileDNSMode = "custom"
        settingsWithWave.customDNS = #"{"servers":["1.1.1.1"]}"#
        settingsWithWave.tlsFingerprint = "chrome"
        settingsWithWave.inboundAuthEnabled = true
        settingsWithWave.inboundCredentialRef = "inbound.main"
        let reserveV2Plan = TunnelPlan(
          schemaVersion: 2,
          secretRef: "fixture.auth",
          socksPort: 10890,
          mtu: 1500,
          dnsServers: ["198.18.0.1"],
          controlledRoutes: [],
          staticHosts: [:],
          outboundFormat: .xrayProfile,
          fallbackAction: .proxy,
          routingRevision: "route-model-\(digestHex).json",
          routingDigest: digestHex,
          assetRevision: nil,
          backend: .nativeTun2Proxy,
          settings: settingsWithWave,
          failover: reserveFailover,
          policy: TunnelPolicyRouting(
            version: 1,
            revision: 8,
            catalogDigest: reserveCatDigest,
            servers: [policyServer],
            groups: [policyGroup]
          )
        )
        let reserveBytes = try JSONEncoder().encode(reserveV2Plan)
        let validatedIOS = try TunnelPlanEnvelope(payload: reserveBytes, digest: Data(SHA256.hash(data: reserveBytes)))
          .validatedPlan(budget: .ios)
        try expect(validatedIOS.failover?.reserve == ["subscription.s1.node.reserve"]
                   && validatedIOS.failover?.members?.count == 2
                   && validatedIOS.runtimeSettings.profileDNSMode == "custom"
                   && validatedIOS.runtimeSettings.customDNS == #"{"servers":["1.1.1.1"]}"#
                   && validatedIOS.runtimeSettings.tlsFingerprint == "chrome"
                   && validatedIOS.runtimeSettings.inboundCredentialRef == "inbound.main",
                   "v2 plan with failover.reserve and wave-2026-12-16 fields failed iOS validation")
        var desktopObj = try JSONSerialization.jsonObject(with: reserveBytes) as! [String: Any]
        var desktopSettings = desktopObj["settings"] as! [String: Any]
        desktopSettings["disconnectOnSleep"] = true
        desktopSettings["enforceRoutes"] = true
        desktopSettings["includeAllNetworks"] = false
        desktopSettings["onDemandEnabled"] = true
        desktopSettings["socksPort"] = 10890
        desktopObj["settings"] = desktopSettings
        let desktopData = try JSONSerialization.data(withJSONObject: desktopObj, options: [.sortedKeys])
        let validatedDesktop = try TunnelPlanEnvelope(payload: desktopData, digest: Data(SHA256.hash(data: desktopData)))
          .validatedPlan(budget: .desktop)
        try expect(validatedDesktop.failover?.reserve == ["subscription.s1.node.reserve"],
                   "v2 plan with failover.reserve and desktop manager settings failed desktop validation")
        var badFailoverObj = try JSONSerialization.jsonObject(with: reserveBytes) as! [String: Any]
        var badFailover = badFailoverObj["failover"] as! [String: Any]
        badFailover["unexpected"] = "nope"
        badFailoverObj["failover"] = badFailover
        let badFailoverData = try JSONSerialization.data(withJSONObject: badFailoverObj, options: [.sortedKeys])
        do {
          _ = try TunnelPlanEnvelope(payload: badFailoverData, digest: Data(SHA256.hash(data: badFailoverData)))
            .validatedPlan(budget: .ios)
          throw Failure(message: "unknown key inside failover was unexpectedly accepted")
        } catch TunnelPlanError.unknownField(let key) {
          try expect(key == "unexpected", "expected unknownField(\"unexpected\"), got \(key)")
        }
      }
      // A v2 plan carries the user's own choices, and nothing else beside them.
      for (choices, taken) in [(["routing": true, "groups": ["PROXY": "DIRECT"]] as [String: Any], true), (["routing": true, "groups": [:] as [String: String], "secret": "x"], false)] {
        var object = try JSONSerialization.jsonObject(with: v2Bytes) as! [String: Any]
        object["choices"] = choices
        let data = try JSONSerialization.data(withJSONObject: object)
        for budget in [TunnelPolicyBudget.ios, .desktop] {
          let envelope = TunnelPlanEnvelope(payload: data, digest: Data(SHA256.hash(data: data)))
          if taken { try expect(try envelope.validatedPlan(budget: budget).choices == TunnelChoices(routing: true, groups: ["PROXY": "DIRECT"]), "a v2 plan lost the user's choices") }
          else { try rejects { _ = try envelope.validatedPlan(budget: budget) } }
        }
      }
      // Tampered digest, unknown schema, unknown top-level / nested fields, and inline secrets all reject.
      try rejects { _ = try TunnelPlanEnvelope(payload: v2Bytes, digest: Data(repeating: 0, count: 32)).validatedPlan(budget: .ios) }
      for badSchema: Any in [0, 3, "2", true] {
        var mutated = try JSONSerialization.jsonObject(with: v2Bytes) as! [String: Any]
        mutated["schemaVersion"] = badSchema
        let data = try JSONSerialization.data(withJSONObject: mutated)
        try rejects { _ = try TunnelPlanEnvelope(payload: data, digest: Data(SHA256.hash(data: data))).validatedPlan(budget: .ios) }
      }
      for unknownKey in ["unexpectedField", "routesV2", "credentials", "config"] {
        var mutated = try JSONSerialization.jsonObject(with: v2Bytes) as! [String: Any]
        mutated[unknownKey] = "forged"
        let data = try JSONSerialization.data(withJSONObject: mutated)
        try rejects { _ = try TunnelPlanEnvelope(payload: data, digest: Data(SHA256.hash(data: data))).validatedPlan(budget: .ios) }
      }
      do {
        var mutated = try JSONSerialization.jsonObject(with: v2Bytes) as! [String: Any]
        var pol = mutated["policy"] as! [String: Any]
        var srvs = pol["servers"] as! [[String: Any]]
        srvs[0]["password"] = "inline-secret"
        pol["servers"] = srvs
        mutated["policy"] = pol
        let data = try JSONSerialization.data(withJSONObject: mutated)
        try rejects { _ = try TunnelPlanEnvelope(payload: data, digest: Data(SHA256.hash(data: data))).validatedPlan(budget: .ios) }
      }
      // Finding #7: syntactically valid all-zero OR mutated stale catalogDigest MUST reject with staleDigest.
      for badCatalogDigest in ["not-a-digest", String(repeating: "0", count: 64), String(repeating: "f", count: 64)] {
        var pol = policyDict
        pol["catalogDigest"] = badCatalogDigest
        let stalePlan = try plan(v2Base.merging(["policy": pol]) { $1 })
        let staleData = try JSONEncoder().encode(stalePlan)
        do {
          _ = try TunnelPlanEnvelope(payload: staleData, digest: Data(SHA256.hash(data: staleData))).validatedPlan(budget: .ios)
          throw Failure(message: "stale catalogDigest \(badCatalogDigest) was unexpectedly accepted")
        } catch TunnelPlanError.staleDigest {}
      }
      try expect(!v2Plan.adopts(v2Plan), "v2 plan must not adopt via v1 Recovery adoption")

      // Finding #2: process-rule detection covers string, array, case-insensitive keys, and backup elarniRuleSets.
      try expect(TunnelPlan.containsProcessRules(in: ["routing": ["rules": [["process": ["curl"]]]]]), "array process")
      try expect(TunnelPlan.containsProcessRules(in: ["routing": ["rules": [["process": "curl"]]]]), "string process")
      try expect(TunnelPlan.containsProcessRules(in: ["routing": ["rules": [["Process": "curl"]]]]), "case-folded process")
      try expect(TunnelPlan.containsProcessRules(in: [
        "elarniRuleSets": ["sets": [["routing": ["rules": [["PROCESS": ["foo"]]]]]]],
      ]), "backup rule-set process")
      try expect(!TunnelPlan.containsProcessRules(in: ["routing": ["rules": [["process": [String]()], ["process": ""]]]]), "empty process")

      // Exact iOS active-policy resource bounds: 768 KiB ± 1 (786_432 pass / 786_433 reject),
      // shared-storage dedup vs unshared copies, 1 MiB final config, 32 outbounds, 2 MiB route model, 8/4/4/24.
      let ios = TunnelPolicyBudget.ios
      try expect(ios.validateCombinedInputBytes(
        primarySecretKey: "p", primarySecretBytes: 100_000,
        primaryRouteModelKey: "m1", primaryRouteModelBytes: 400_000,
        extraPolicyServers: [("s1", 286_432), ("s1", 286_432)], // shared secretRef counted once
        backupModels: [("m1", 400_000, sharesStorageWithPrimary: true)]
      ) == 786_432, "exact 786_432 iOS combined input budget failed")
      try rejects {
        _ = try ios.validateCombinedInputBytes(
          primarySecretKey: "p", primarySecretBytes: 100_000,
          primaryRouteModelKey: "m1", primaryRouteModelBytes: 400_000,
          extraPolicyServers: [("s1", 286_433)]
        )
      }
      // Same model NOT sharing storage is charged separately and exceeds 768 KiB.
      try rejects {
        _ = try ios.validateCombinedInputBytes(
          primarySecretKey: "p", primarySecretBytes: 100_000,
          primaryRouteModelKey: "m1", primaryRouteModelBytes: 400_000,
          extraPolicyServers: [],
          backupModels: [("m1", 400_000, sharesStorageWithPrimary: false)]
        )
      }
      try ios.validateFinalConfig(configBytes: 1_048_576, outboundsCount: 32)
      try rejects { try ios.validateFinalConfig(configBytes: 1_048_577, outboundsCount: 32) }
      try rejects { try ios.validateFinalConfig(configBytes: 1_048_576, outboundsCount: 33) }
      // 8 unique additional servers, 4 groups, 4 members/group pass; 9th server / 5th group / 5th member reject.
      let eightServers = (0..<8).map { TunnelPolicyRouting.Server(slot: UInt32($0), secretRef: "s.\($0)") }
      let fourGroups = (0..<4).map { TunnelPolicyRouting.Group(slot: UInt32($0), strategy: "fallback", members: [0, 1, 2, 3]) }
      try TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: digestHex, servers: eightServers, groups: fourGroups)
        .validate(primarySecretRef: "primary", budget: .ios)
      let nineServers = (0..<9).map { TunnelPolicyRouting.Server(slot: UInt32($0), secretRef: "s.\($0)") }
      try rejects {
        try TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: digestHex, servers: nineServers, groups: [])
          .validate(primarySecretRef: "primary", budget: .ios)
      }
      let fiveGroups = (0..<5).map { TunnelPolicyRouting.Group(slot: UInt32($0), strategy: "fallback", members: [0]) }
      try rejects {
        try TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: digestHex, servers: eightServers, groups: fiveGroups)
          .validate(primarySecretRef: "primary", budget: .ios)
      }
      let fiveMembers = [TunnelPolicyRouting.Group(slot: 0, strategy: "fallback", members: [0, 1, 2, 3, 4])]
      try rejects {
        try TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: digestHex, servers: eightServers, groups: fiveMembers)
          .validate(primarySecretRef: "primary", budget: .ios)
      }

      // Finding #6: Desktop limits align with Rust `policy_budget.rs` & Plan §2.2 (64 servers, 24 groups, 16 members, 256 endpoints).
      let desktop = TunnelPolicyBudget.desktop
      let servers33 = (0..<33).map { TunnelPolicyRouting.Server(slot: UInt32($0), secretRef: "ds.\($0)") }
      let groups17 = (0..<17).map { TunnelPolicyRouting.Group(slot: UInt32($0), strategy: "fallback", members: [0]) }
      try TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: digestHex, servers: servers33, groups: groups17)
        .validate(primarySecretRef: "primary", budget: desktop)
      let servers64 = (0..<64).map { TunnelPolicyRouting.Server(slot: UInt32($0), secretRef: "ds.\($0)") }
      let groups24 = (0..<24).map { TunnelPolicyRouting.Group(slot: UInt32($0), strategy: "fallback", members: Array(0..<16).map(UInt32.init)) }
      try TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: digestHex, servers: servers64, groups: groups24)
        .validate(primarySecretRef: "primary", budget: desktop)
      let servers65 = (0..<65).map { TunnelPolicyRouting.Server(slot: UInt32($0), secretRef: "ds.\($0)") }
      try rejects {
        try TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: digestHex, servers: servers65, groups: [])
          .validate(primarySecretRef: "primary", budget: desktop)
      }
      let groups25 = (0..<25).map { TunnelPolicyRouting.Group(slot: UInt32($0), strategy: "fallback", members: [0]) }
      try rejects {
        try TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: digestHex, servers: servers64, groups: groups25)
          .validate(primarySecretRef: "primary", budget: desktop)
      }
      let members17 = [TunnelPolicyRouting.Group(slot: 0, strategy: "fallback", members: Array(0..<17).map(UInt32.init))]
      try rejects {
        try TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: digestHex, servers: servers64, groups: members17)
          .validate(primarySecretRef: "primary", budget: desktop)
      }
      try desktop.validateFinalConfig(configBytes: 8 * 1024 * 1024, outboundsCount: 1_024)
      try rejects { try desktop.validateFinalConfig(configBytes: 8 * 1024 * 1024 + 1, outboundsCount: 1_024) }
    }

    try check("host exclusions refuse subnet expansion and per-member preparation detects shared-IP changes") {
      let validPlan = try plan()
      // Never expand /32 or /128 endpoint exclusions into subnets; reject CIDRs in excludedEndpointAddresses.
      try rejects { _ = try TunnelSettingsFactory.make(plan: validPlan, excludedEndpointAddresses: ["203.0.113.0/24"]) }
      try rejects { _ = try TunnelSettingsFactory.make(plan: validPlan, excludedEndpointAddresses: ["2001:db8::/64"]) }
      let settings = try TunnelSettingsFactory.make(
        plan: validPlan,
        excludedEndpointAddresses: ["203.0.113.10", "203.0.113.10", "2001:db8:0:0::1", "2001:db8::1"]
      )
      let v4HostExclusions = (settings.ipv4Settings?.excludedRoutes ?? []).filter { $0.destinationAddress == "203.0.113.10" }
      let v6HostExclusions = (settings.ipv6Settings?.excludedRoutes ?? []).filter { $0.destinationAddress == "2001:db8::1" }
      try expect(v4HostExclusions.count == 1 && v4HostExclusions[0].destinationSubnetMask == "255.255.255.255", "IPv4 /32 dedup failed")
      try expect(v6HostExclusions.count == 1 && v6HostExclusions[0].destinationNetworkPrefixLength == 128, "IPv6 /128 dedup failed")

      // Identical exclusion union ["203.0.113.10"], but member B transitions from failed -> prepared on the same IP.
      let sharedA = EndpointPreparationOutcome(
        addressPath: "/outbounds/0/settings/vnext/0/address", outboundTag: "proxy", host: "a.test", port: 443,
        physical: true, ownerKind: "defaultPrimary", groupSlots: [], memberSlots: [],
        status: "prepared", reason: nil, resolvedAddress: "203.0.113.10", pinned: false, domainStrategy: "AsIs", staticAddresses: nil
      )
      let memberBFailed = EndpointPreparationOutcome(
        addressPath: "/outbounds/4/settings/vnext/0/address", outboundTag: "elarni-policy-g0-m1", host: "b.test", port: 443,
        physical: true, ownerKind: "policyGroup", groupSlots: [0], memberSlots: [.init(group: 0, member: 1)],
        status: "failed", reason: "dns", resolvedAddress: nil, pinned: false, domainStrategy: "AsIs", staticAddresses: nil
      )
      let memberBReadySameIP = EndpointPreparationOutcome(
        addressPath: "/outbounds/4/settings/vnext/0/address", outboundTag: "elarni-policy-g0-m1", host: "b.test", port: 443,
        physical: true, ownerKind: "policyGroup", groupSlots: [0], memberSlots: [.init(group: 0, member: 1)],
        status: "prepared", reason: nil, resolvedAddress: "203.0.113.10", pinned: false, domainStrategy: "AsIs", staticAddresses: nil
      )
      let before = PreparedXray(
        config: "{}", addresses: ["203.0.113.10"], memoryLimitBytes: 0, source: Data([1]),
        preparationDigest: "aaa", pathOutcomes: [sharedA, memberBFailed], retryableOptionalPaths: [memberBFailed.addressPath]
      )
      let after = PreparedXray(
        config: "{}", addresses: ["203.0.113.10"], memoryLimitBytes: 0, source: Data([2]),
        preparationDigest: "bbb", pathOutcomes: [sharedA, memberBReadySameIP], retryableOptionalPaths: []
      )
      try expect(before.addresses == after.addresses, "exclusion union must be identical")
      try expect(!before.preparationMatches(after), "shared-IP member availability change must not be treated as unchanged")
      try expect(after.preparationMatches(after), "identical preparation must match")
    }

    try await checkAsync("F3 endpoint retry recovers on stable network, releases defer on error, discards stale completions, and joins shutdown") { try await checkEndpointRetryCoordinator() }
    try await checkAsync("incremental combined input loader enforces 768 KiB cap before reading remaining secrets") { try await checkIncrementalInputBudgetLoading() }
    try await checkAsync("live policy commands reach the core whole and restart nothing") { try await checkLivePolicyControl() }
    try await checkAsync("v2 plan adoption accepts live select and fences stale adoptions after path retry or network move") { try await checkV2AdoptionAndPathRetryFencing() }
    try await checkAsync("atomic routing reload fences cancellation and path moves and never falsely reports old config restored") { try await checkAtomicReloadCancellationAndPathMoveFencing() }

    try check("a plan's failover servers are bounded and belong to a profile tunnel on tun2proxy") {
      let failover: [String: Any] = ["servers": ["fixture.backup"], "targets": ["https://probe.invalid/"]]
      let base: [String: Any] = ["outboundFormat": "xrayProfile", "failover": failover]
      let valid = try plan(base)
      try valid.validate()
      try expect(valid.failover?.servers == ["fixture.backup"] && valid.failover?.targets == ["https://probe.invalid/"],
        "failover servers decoded")
      try expect(try plan().failover == nil, "a plan without failover servers")
      let grouped = try plan(base.merging(["failover": failover.merging(["reserve": ["fixture.backup"]]) { $1 }]) { $1 })
      try grouped.validate()
      try expect(grouped.failover?.reserve == ["fixture.backup"] && valid.failover?.reserve == nil, "a reserve group decoded")
      // A group's start waits for the core's verdict (62 s in libXray's failoverVerdictBudget) after its lookups: the
      // provider's switch and the app's wait for it are longer, and the same in both.
      try expect(grouped.startSeconds == 90 && valid.startSeconds == 15 && (try plan()).startSeconds == 15,
        "a plan's start bound: \(grouped.startSeconds), \(valid.startSeconds)")
      try expect(AutomationPolicy.startSeconds(plan: try JSONEncoder().encode(grouped)) == 90 &&
        AutomationPolicy.startSeconds(plan: try JSONEncoder().encode(valid)) == 15 && AutomationPolicy.startSeconds(plan: nil) == 15 &&
        AutomationPolicy.startSeconds(plan: Data("{".utf8)) == 15, "the app's wait for a start")
      // A failed switch starts the plan that ran again: with a group on either side the bound holds both starts,
      // between ordinary plans it stays as it was. The app waits as long as the provider.
      let bounds = [(valid, grouped, 105), (grouped, valid, 105), (grouped, grouped, 180), (valid, valid, 15)]
      for (next, running, seconds) in bounds {
        try expect(next.switchSeconds(from: running) == seconds &&
          AutomationPolicy.switchSeconds(plan: try JSONEncoder().encode(next), retained: try JSONEncoder().encode(running)) == Double(seconds),
          "a switch's bound: \(next.switchSeconds(from: running)) for \(seconds)")
      }
      try expect(grouped.switchSeconds(from: nil) == 90 && AutomationPolicy.switchSeconds(plan: nil, retained: nil) == 15,
        "a switch with no plan that ran")
      // A refresh that only moves a server between the tiers is another plan for the running tunnel (the iPhone's
      // synchronize, the Mac's applyRefreshPlan).
      func tiers(_ reserve: [String]) throws -> Data {
        try JSONEncoder().encode(try plan(base.merging(["failover": failover.merging(
          ["servers": ["fixture.backup", "fixture.r"], "reserve": reserve]) { $1 }]) { $1 }))
      }
      try expect(!TunnelPlan.sameEffectivePlan(try tiers(["fixture.r"]), try tiers(["fixture.backup"])) &&
        TunnelPlan.sameEffectivePlan(try tiers(["fixture.r"]), try tiers(["fixture.r"])), "a policy-only change was the same plan")
      try rejects { try plan(["failover": failover]).validate() }
      for changes: [String: Any] in [["outboundFormat": "xrayOutbound"], ["backend": "xrayTun"]] {
        try rejects { try plan(base.merging(changes) { $1 }).validate() }
      }
      for bad: [String: Any] in [
        ["servers": [String]()], ["servers": ["fixture.auth"]], ["servers": ["one", "one"]], ["servers": ["../secret"]],
        ["servers": (0..<17).map { "server\($0)" }], ["targets": [String]()], ["targets": ["ftp://probe.invalid/"]],
        ["targets": ["probe"]], ["targets": (0..<9).map { "https://probe.invalid/\($0)" }],
        ["reserve": [String]()], ["reserve": ["fixture.other"]], ["reserve": ["fixture.backup", "fixture.backup"]],
        ["reserve": ["fixture.r1", "fixture.r2", "fixture.r3"], "servers": ["fixture.backup", "fixture.r1", "fixture.r2", "fixture.r3"]],
      ] {
        try rejects { try plan(["outboundFormat": "xrayProfile", "failover": failover.merging(bad) { $1 }]).validate() }
      }
    }

    try check("a failed check is left to a core that changes servers only twice in a row") {
      // The app's check goes through the packet path, the core's own through each server: packets that do
      // not reach a core whose servers all answer are recovery's to repair.
      let selecting: [String: Any] = ["active": "ref.a", "switches": 0, "exhausted": false]
      var policy = AutomationPolicy()
      _ = policy.pathChanged("path", available: true, now: 0)
      var left: [Bool] = []
      for _ in 0..<3 {
        left.append(AutomationPolicy.leftToCore(.endpointFailure, confirmed: policy.failedHealth(.endpointFailure), failover: selecting))
      }
      try expect(left == [true, true, false], "the checks left to the core: \(left)")
      // The core moved and the selection followed it: the count starts over.
      policy.switched(now: 1)
      try expect(AutomationPolicy.leftToCore(.endpointFailure, confirmed: policy.failedHealth(.endpointFailure), failover: selecting),
        "a first failed check after the core moved")
      try expect(!AutomationPolicy.leftToCore(.endpointFailure, confirmed: false, failover: nil) &&
        !AutomationPolicy.leftToCore(.endpointFailure, confirmed: false, failover: ["active": "ref.a", "exhausted": true]) &&
        !AutomationPolicy.leftToCore(.providerFailure, confirmed: false, failover: selecting),
        "a failure that is not the core's to answer")
    }

    try check("the retry that waited for the server the core left is not the next one's") {
      var policy = AutomationPolicy()
      _ = policy.pathChanged("path", available: true, now: 0)
      guard let due = policy.scheduleRetry(now: 5, jitter: 0) else { throw Failure(message: "no retry of the failed server") }
      // The core found a backup before that retry came: the selection followed, and nothing reconnects it.
      policy.followed(now: due)
      try expect(policy.retryAt == nil && !policy.beginRetry(now: due) && policy.episode.attempts == 0,
        "the failed server's retry was kept for the server the core moved to")
      try expect(policy.healthAt == due, "the server the core moved to is checked now: \(String(describing: policy.healthAt))")
    }

    try check("a core that moved by itself is followed now, not at the next health check") {
      var policy = AutomationPolicy()
      _ = policy.pathChanged("path", available: true, now: 0)
      policy.healthy(now: 0, jitter: 0)
      policy.coreMoved(now: 4)
      try expect(policy.healthAt == 4, "the round that follows the core: \(String(describing: policy.healthAt))")
      // A later read of the same move brings nothing forward, and a retry that waits keeps its time.
      policy.coreMoved(now: 6)
      try expect(policy.healthAt == 4, "a second read moved the round: \(String(describing: policy.healthAt))")
      guard let due = policy.scheduleRetry(now: 7, jitter: 0) else { throw Failure(message: "no retry") }
      policy.coreMoved(now: 7.5)
      try expect(policy.retryAt == due && policy.healthAt == nil, "a core's move changed the retry that waits")
    }

    try check("a check through a core that moved to another server is not the selected server's") {
      try expect(AutomationPolicy.coreOn(nil, server: "ref.a") && AutomationPolicy.coreOn(["exhausted": true], server: "ref.a") &&
        AutomationPolicy.coreOn(["active": "ref.a", "exhausted": false], server: "ref.a"), "a core on the selected server, or with one server")
      try expect(!AutomationPolicy.coreOn(["active": "ref.b", "exhausted": false], server: "ref.a"), "a core on its backup")
    }

    try check("more servers than a core takes: the plan of the one it moved to names the servers of the plan that runs") {
      try expect(AutomationPolicy.coreServerLimit == TunnelFailover.maxServers, "the app's limit is the plan's")
      let all = (1...18).map { "s\($0)" }
      func others(_ own: String) -> [String] { all.filter { $0 != own } }
      // The 18th is selected, no plan is saved: the first 16 others.
      let first = AutomationPolicy.standIns(others("s18"), kept: [], limit: 16)
      try expect(first == Array(all.prefix(16)), "the first plan: \(first)")
      // The core moved to the first: its plan keeps the 18th, which a fresh choice would drop for the 17th.
      let moved = AutomationPolicy.standIns(others("s1"), kept: Set(first + ["s18"]), limit: 16)
      try expect(Set(moved + ["s1"]) == Set(first + ["s18"]) && moved == others("s1").filter { $0 != "s17" }, "the plan after the move: \(moved)")
      // A kept server that is gone gives its place to the next in order; fewer than the limit are all taken.
      try expect(AutomationPolicy.standIns(others("s1"), kept: ["s18", "gone"], limit: 16) == Array(others("s1").prefix(15)) + ["s18"] &&
        AutomationPolicy.standIns(["s2", "s3"], kept: ["s9"], limit: 16) == ["s2", "s3"], "places that are free")
    }

    try check("a provider's reserve group runs the core's selector only while the user's recovery is off") {
      var saved = AutomationConfiguration()
      saved.nodeIDs = ["mine"]
      let group = (subscriptionID: "sub", primary: ["a", "b"], reserve: ["r"])
      let derived = AutomationConfiguration.core(saved, group: group)
      try expect(derived.configuration.enabled && derived.configuration.policy == .orderedFallback &&
        derived.configuration.subscriptionID == "sub" && derived.configuration.nodeIDs == ["a", "b", "r"] &&
        derived.configuration.targets.map(\.url) == ProviderLiveness.targets &&
        derived.configuration.targets.allSatisfy { $0.expectedStatus == 204 } && derived.reserve == ["r"], "the group's failover")
      try expect(AutomationConfiguration.core(saved, group: nil).configuration == saved, "no group")
      saved.enabled = true
      saved.policy = .fixed
      let mine = AutomationConfiguration.core(saved, group: group)
      try expect(mine.configuration == saved && mine.reserve.isEmpty, "the user's own recovery, even fixed, gave way to a group")
    }

    try check("recovery leaves a failed server to a core that still has one to move to") {
      try expect(!AutomationPolicy.coreSelects(nil), "a core without servers to move to")
      try expect(AutomationPolicy.coreSelects(["active": "a", "exhausted": false]), "a core with a server left")
      try expect(!AutomationPolicy.coreSelects(["active": "a", "exhausted": true]), "a core whose servers all failed")
    }

    try check("a plan adopts a running one only as the same tunnel with its servers in other roles") {
      func tunnel(_ own: String, _ backups: [String], _ changes: [String: Any] = [:]) throws -> TunnelPlan {
        let base: [String: Any] = ["outboundFormat": "xrayProfile", "secretRef": own,
          "failover": ["servers": backups, "targets": ["https://probe.invalid/"]]]
        return try plan(base.merging(changes) { $1 })
      }
      let running = try tunnel("a", ["b", "c"])
      try expect(try tunnel("b", ["a", "c"]).adopts(running), "the plan of the backup the core moved to")
      try expect(try tunnel("c", ["b", "a"]).adopts(running), "the backups in another order")
      try expect(!(try tunnel("b", ["a"]).adopts(running)), "a plan with fewer servers was adopted")
      try expect(!(try tunnel("d", ["a", "b", "c"]).adopts(running)), "a server the core does not have was adopted")
      try expect(!(try tunnel("b", ["a", "c"], ["mtu": 1400]).adopts(running)), "another tunnel was adopted")
      try expect(!(try tunnel("b", ["a", "c"], ["failover": ["servers": ["a", "c"], "targets": ["https://other.invalid/"]]])
        .adopts(running)), "other probe pages were adopted")
      try expect(!(try plan(["secretRef": "b"]).adopts(running)), "a plan without failover servers was adopted")
      try expect(!(try tunnel("b", ["a", "c"]).adopts(try plan(["secretRef": "a"]))), "a tunnel without failover servers gave its core away")
      let group: [String: Any] = ["failover": ["servers": ["b", "c"], "targets": ["https://probe.invalid/"], "reserve": ["c"]]]
      try expect(!(try tunnel("b", ["a", "c"], ["failover": ["servers": ["a", "c"], "targets": ["https://probe.invalid/"], "reserve": ["c"]]])
        .adopts(try tunnel("a", ["b", "c"], group))), "a provider's reserve group was adopted")
      // Each routing profile downloads its own copy of the geofiles: two profiles that say the same differ in it alone.
      func ruled(_ own: String, _ backups: [String], assets: String?, rules: Character = "a") throws -> TunnelPlan {
        let digest = String(repeating: rules, count: 64)
        var routing: [String: Any] = ["routingRevision": "route-model-\(digest).json", "routingDigest": digest]
        routing["assetRevision"] = assets
        return try tunnel(own, backups, routing)
      }
      let assetOne = String(repeating: "1", count: 64)
      let assetTwo = "11111111-2222-4333-8444-555555555555"
      try expect(try ruled("b", ["a", "c"], assets: assetTwo).adopts(try ruled("a", ["b", "c"], assets: assetOne)),
        "the same rules over another profile's copy of the geofiles")
      try expect(!(try ruled("b", ["a", "c"], assets: assetOne, rules: "b").adopts(try ruled("a", ["b", "c"], assets: assetOne))),
        "other rules were adopted")
      try expect(!(try ruled("b", ["a", "c"], assets: nil).adopts(try ruled("a", ["b", "c"], assets: assetOne))),
        "a plan without the geofiles its rules read was adopted")
    }

    try check("a plan names the rules each backup runs under, and adopts a running one whose servers run under the same") {
      func digest(_ rules: Character) -> String { String(repeating: rules, count: 64) }
      /// A server's rules as a plan names them: its routing profile's model and copy of the geofiles, and its IP preference.
      func rules(_ model: Character?, assets: String? = nil, ip: String? = nil, same: Bool = true) -> [String: Any] {
        var member: [String: Any] = ["sameGeofiles": same]
        if let model { member["routingRevision"] = "route-model-\(digest(model)).json"; member["routingDigest"] = digest(model) }
        member["assetRevision"] = assets
        member["preferredIP"] = ip
        return member
      }
      func tunnel(_ own: String, _ its: [String: Any], _ backups: [(String, [String: Any])], _ changes: [String: Any] = [:]) throws -> TunnelPlan {
        var base: [String: Any] = ["outboundFormat": "xrayProfile", "secretRef": own,
          "failover": ["servers": backups.map(\.0), "targets": ["https://probe.invalid/"], "members": backups.map(\.1)]]
        for key in ["routingRevision", "routingDigest", "assetRevision"] { base[key] = its[key] }
        return try plan(base.merging(changes) { $1 }, settings: (its["preferredIP"] as? String).map { ["profilePreferredIP": $0, "preferredIP": $0] } ?? [:])
      }
      let assetOne = "11111111-2222-4333-8444-555555555555"
      let assetTwo = String(repeating: "2", count: 64)
      let assetThree = String(repeating: "3", count: 64)
      let a = rules("a", assets: assetOne), b = rules("b", assets: assetTwo, ip: "ipv6"), c = rules(nil)
      let running = try tunnel("a", a, [("b", b), ("c", c)])
      try running.validate()
      // Read as the plan is written, so that this check also runs against a plan that does not know the rules.
      func written(_ plan: TunnelPlan) throws -> [[String: Any]]? {
        ((try JSONSerialization.jsonObject(with: JSONEncoder().encode(plan)) as? [String: Any])?["failover"] as? [String: Any])?["members"] as? [[String: Any]]
      }
      try expect(try written(running) as NSArray? == [b, c] as NSArray, "the backups' rules decoded: \(String(describing: running.failover))")
      // A plan of an app that names no rules is one whose backups run under the plan's own.
      try expect(try written(plan(["outboundFormat": "xrayProfile", "failover": ["servers": ["b"], "targets": ["https://probe.invalid/"]]])) == nil,
        "a plan without the backups' rules")
      for bad: [[String: Any]] in [[b], [b, c, c], [b, ["sameGeofiles": true, "routingRevision": "route-model-\(digest("b")).json"]],
        [b, ["sameGeofiles": true, "routingRevision": "../x", "routingDigest": digest("b")]], [b, rules("b", assets: "../x")], [b, rules("b", assets: "..")], [b, rules("b", ip: "fastest")]] {
        try rejects { try tunnel("a", a, [("b", bad[0])], ["failover": ["servers": ["b", "c"], "targets": ["https://probe.invalid/"], "members": bad]]).validate() }
      }
      // The plan of the backup the core moved to: every server under the rules it had, the roles changed. Whether a
      // backup reads the same lists is told relative to the plan's own server, and follows from the rules named.
      try expect(try tunnel("b", b, [("a", rules("a", assets: assetOne, same: false)), ("c", c)]).adopts(running), "the plan of the backup the core moved to")
      try expect(try tunnel("c", c, [("b", b), ("a", a)]).adopts(running), "the backups in another order")
      try expect(!(try tunnel("b", b, [("a", rules("c", assets: assetOne)), ("c", c)]).adopts(running)), "a server under other rules was adopted")
      try expect(!(try tunnel("b", rules("b", assets: assetTwo), [("a", a), ("c", c)]).adopts(running)), "a server under another IP preference was adopted")
      try expect(!(try tunnel("b", rules("b", assets: assetThree, ip: "ipv6"), [("a", a), ("c", c)]).adopts(running)),
        "a server whose geofiles were made again was adopted")
      try expect(!(try tunnel("b", b, [("a", a), ("c", rules("a", assets: assetOne))]).adopts(running)), "a backup given rules was adopted")
      try expect(!(try tunnel("b", b, [("a", a)]).adopts(running)), "a plan with fewer servers was adopted")
      try expect(!(try tunnel("b", b, [("a", a), ("c", c)], ["mtu": 1400]).adopts(running)), "another tunnel was adopted")
      // A plan that names no rules and one that does are two tunnels: the first one's backups share its rules.
      let plain = try plan(["outboundFormat": "xrayProfile", "secretRef": "b", "failover": ["servers": ["a", "c"], "targets": ["https://probe.invalid/"]]])
      try expect(!plain.adopts(running) && !(try tunnel("a", c, [("b", c), ("c", c)]).adopts(try plan(["outboundFormat": "xrayProfile",
        "secretRef": "b", "failover": ["servers": ["a", "c"], "targets": ["https://probe.invalid/"]]]))), "a plan of the other kind was adopted")
    }

    try check("the core's failover request reads the servers a compile kept of the candidates it was given") {
      let compiled: [String: Any] = ["balancer": "elarni-failover", "members": [
        ["tag": "proxy"], ["tag": "elarni-failover-1", "candidate": 1, "set": "elarni-rules-1"], ["tag": "elarni-failover-2", "candidate": 2]]]
      let config: [String: Any] = ["routing": ["balancers": [["tag": "elarni-failover"]]],
        "outbounds": ["proxy", "elarni-failover-1", "elarni-failover-2"].map { ["tag": $0, "protocol": "vless"] }]
      let request = PreparedFailover(compiled: compiled, config: config, selected: "ref.a", backups: [], candidates: ["ref.left", "ref.b", "ref.c"],
        targets: ["https://probe.invalid/"], transfers: [])
      try expect(request?.servers == ["proxy": "ref.a", "elarni-failover-1": "ref.b", "elarni-failover-2": "ref.c"],
        "the servers of a compile with candidates: \(String(describing: request))")
      // A compile given both kinds of backup names each by its place in its own list, the ones under the tunnel's
      // rules first; the core tries them in the plan's order.
      let both: [String: Any] = ["balancer": "elarni-failover", "members": [["tag": "proxy"],
        ["tag": "elarni-failover-1", "server": 0], ["tag": "elarni-failover-2", "server": 1],
        ["tag": "elarni-failover-3", "candidate": 0, "set": "elarni-rules-1"], ["tag": "elarni-failover-4", "candidate": 1]]]
      let outbounds: [String: Any] = ["routing": ["balancers": [["tag": "elarni-failover"]]],
        "outbounds": ["proxy", "elarni-failover-1", "elarni-failover-2", "elarni-failover-3", "elarni-failover-4"].map { ["tag": $0, "protocol": "vless"] }]
      let mixed = PreparedFailover(compiled: both, config: outbounds, selected: "ref.a", backups: ["ref.c", "ref.e"],
        candidates: ["ref.b", "ref.d"], order: ["ref.b", "ref.c", "ref.d", "ref.e"], targets: ["https://probe.invalid/"], transfers: [])
      try expect(mixed?.servers == ["proxy": "ref.a", "elarni-failover-1": "ref.c", "elarni-failover-2": "ref.e",
        "elarni-failover-3": "ref.b", "elarni-failover-4": "ref.d"], "the servers of a compile with both kinds: \(String(describing: mixed?.servers))")
      try expect(mixed?.members == ["proxy", "elarni-failover-3", "elarni-failover-1", "elarni-failover-4", "elarni-failover-2"],
        "the order the core tries them in: \(String(describing: mixed?.members))")
    }

    try check("a backup under the plan's own rules costs the compiler no copy of them, and the others fit a budget with the plan's own") {
      func digest(_ rules: Character) -> String { String(repeating: rules, count: 64) }
      func name(_ rules: Character) -> String { "route-model-\(digest(rules)).json" }
      func rules(_ model: Character?, assets: String? = nil, ip: String? = nil) -> [String: Any] {
        var member: [String: Any] = ["sameGeofiles": true]
        if let model { member["routingRevision"] = name(model); member["routingDigest"] = digest(model) }
        member["assetRevision"] = assets
        member["preferredIP"] = ip
        return member
      }
      let assetOne = String(repeating: "1", count: 64)
      let assetTwo = String(repeating: "2", count: 64)
      let own = rules("a", assets: assetOne, ip: "ipv4")
      let backups: [(String, [String: Any])] = [("same", own), ("b", rules("b", assets: assetTwo)), ("big", rules("c")), ("plain", rules(nil)),
        ("gone", own), ("d", rules("d")), ("other-ip", rules("a", assets: assetOne, ip: "ipv6")), ("other-files", rules("a", assets: assetTwo, ip: "ipv4"))]
      var base: [String: Any] = ["outboundFormat": "xrayProfile", "secretRef": "a",
        "failover": ["servers": backups.map(\.0), "targets": ["https://probe.invalid/"], "members": backups.map(\.1)]]
      for key in ["routingRevision", "routingDigest", "assetRevision"] { base[key] = own[key] }
      let tunnel = try plan(base, settings: ["profilePreferredIP": "ipv4", "preferredIP": "ipv4"])
      try tunnel.validate()
      // Every configuration is 100 bytes; the one of "gone" cannot be read.
      let servers = Dictionary(uniqueKeysWithValues: backups.map(\.0).filter { $0 != "gone" }.map { ($0, 100) })
      let models = [name("a"): 600, name("b"): 200, name("c"): 500, name("d"): 100]
      func asked(_ budget: Int, models: [String: Int] = models) -> String {
        let requests = tunnel.backupRequests(own: 100, servers: servers, model: { models[$0] }, budget: budget)
        return requests.shared.joined(separator: ",") + " | " + requests.ruled.map(\.ref).joined(separator: ",")
      }
      // The plan's own server and model take 700 of 1200. Then "b" is 300, "big" 600, "plain" 100, "d" 200, and the
      // two that share the model but not its tunnel 700 each.
      try expect(asked(1200) == "same | b,plain", "what fits beside the plan's own: \(asked(1200))")
      try expect(asked(1 << 20) == "same | b,big,plain,d,other-ip,other-files", "with room for all: \(asked(1 << 20))")
      // The plan's own model alone is past the budget: the backups under it are held as they ever were.
      try expect(asked(500) == "same | ", "an own model past the budget: \(asked(500))")
      try expect(asked(1 << 20, models: models.filter { $0.key != name("b") }) == "same | big,plain,d,other-ip,other-files",
        "a backup whose model is gone: \(asked(1 << 20, models: models.filter { $0.key != name("b") }))")
      let member = tunnel.backupRequests(own: 100, servers: servers, model: { models[$0] }, budget: 1200).ruled.first?.member
      try expect(member?.routingDigest == digest("b") && member?.assetRevision == assetTwo, "the rules of a backup under its own")
      // A plan that names no rules of its backups: all under its own, whatever their number.
      let plain = try plan(["outboundFormat": "xrayProfile", "secretRef": "a",
        "failover": ["servers": ["same", "gone", "b"], "targets": ["https://probe.invalid/"]]])
      let layer = plain.backupRequests(own: 100, servers: servers, model: { _ in nil }, budget: 0)
      try expect(layer.shared == ["same", "b"] && layer.ruled.isEmpty, "a plan without the backups' rules: \(layer)")
      // A profile compiled without an IP preference is compiled as "automatic": the same tunnel either way.
      var free = base
      free["failover"] = ["servers": ["unset", "automatic", "ipv4"], "targets": ["https://probe.invalid/"],
        "members": [rules("a", assets: assetOne), rules("a", assets: assetOne, ip: "automatic"), own]]
      let either = try plan(free).backupRequests(own: 100, servers: ["unset": 100, "automatic": 100, "ipv4": 100], model: { models[$0] }, budget: 1 << 20)
      try expect(either.shared == ["unset", "automatic"] && either.ruled.map(\.ref) == ["ipv4"],
        "a plan without an IP preference: \(either.shared) | \(either.ruled.map(\.ref))")
#if os(iOS)
      try expect(TunnelFailover.maxBytes == 768 * 1024, "the iPhone's budget")
#else
      try expect(TunnelFailover.maxBytes == 8 * 1024 * 1024, "the Mac's budget")
#endif
    }

    try check("the core's failover request names the servers that have an address, and its status reads by server") {
      let compiled: [String: Any] = ["balancer": "elarni-failover", "members": [
        ["tag": "proxy"], ["tag": "elarni-failover-1", "server": 0], ["tag": "elarni-failover-2", "server": 2]]]
      func config(closed: Set<String> = []) -> [String: Any] {
        ["routing": ["balancers": [["tag": "elarni-failover"]]],
         "outbounds": ["proxy", "elarni-failover-1", "elarni-failover-2"].map {
           ["tag": $0, "protocol": closed.contains($0) ? "blackhole" : "vless"]
         }]
      }
      func make(_ config: [String: Any], targets: [String] = ["https://probe.invalid/"], compiled: Any? = compiled) -> PreparedFailover? {
        PreparedFailover(compiled: compiled, config: config, selected: "ref.a", backups: ["ref.b", "ref.skipped", "ref.c"],
          targets: targets, transfers: ["https://big.invalid/"])
      }
      guard let all = make(config()) else { throw Failure(message: "no failover request for a profile with backups") }
      try expect(all.members == ["proxy", "elarni-failover-1", "elarni-failover-2"] &&
        all.servers == ["proxy": "ref.a", "elarni-failover-1": "ref.b", "elarni-failover-2": "ref.c"], "members and their servers")
      try expect(all.spec as NSDictionary == ["balancer": "elarni-failover",
        "members": ["proxy", "elarni-failover-1", "elarni-failover-2"], "targets": [["url": "https://probe.invalid/"]],
        "transfers": [["url": "https://big.invalid/"]]] as NSDictionary, "the request's failover")
      // A backup that has no address is a closed outbound: the core is not told of it.
      try expect(make(config(closed: ["elarni-failover-1"]))?.members == ["proxy", "elarni-failover-2"], "a closed backup stayed")
      try expect(make(config(closed: ["elarni-failover-1", "elarni-failover-2"])) == nil, "nothing to move to")
      try expect(make(config(closed: ["proxy"])) == nil, "the tunnel's own server is closed")
      try expect(make(config(), targets: []) == nil, "no page to probe by")
      try expect(make(["outbounds": config()["outbounds"]!]) == nil, "a configuration without the balancer")
      try expect(make(config(), compiled: nil) == nil, "a compile that named no failover")

      let moved = all.status(["seq": 4, "active": "elarni-failover-2", "switches": 1, "exhausted": false, "members": [
        ["tag": "proxy", "state": "failed", "reason": "silent"], ["tag": "elarni-failover-1", "state": "standby"],
        ["tag": "elarni-failover-2", "state": "active"]]])
      try expect(moved?.active == "ref.c" && moved?.switches == 1 && moved?.exhausted == false && moved?.stalled == false,
        "the status by server")
      try expect(moved?.map as NSDictionary? == ["active": "ref.c", "switches": 1, "exhausted": false, "members": [
        ["server": "ref.a", "state": "failed", "reason": "silent"], ["server": "ref.b", "state": "standby"],
        ["server": "ref.c", "state": "active"]]] as NSDictionary, "the status as the app reads it")
      try expect(all.status(["active": "other", "members": [[String: Any]]()]) == nil, "a status of another tunnel")
      // The core that runs became another server's (the provider's "adopt"): started again, as a failed
      // switch starts the old core again, it begins on that server and not on the one it left.
      let adopted = all.starting(on: "ref.c")
      try expect(adopted.members == ["elarni-failover-2", "proxy", "elarni-failover-1"] && adopted.servers == all.servers &&
        (adopted.spec["members"] as? [String]) == adopted.members && adopted.targets == all.targets, "the order after an adoption")
      try expect(all.starting(on: "ref.a") == all && all.starting(on: "ref.unknown") == all, "an order that needs no change")
      // No server answers and the one in use hangs its transfers: what the provider's own check reported before.
      let spent = all.status(["active": "proxy", "switches": 0, "exhausted": true, "members": [
        ["tag": "proxy", "state": "active", "reason": "stalled"], ["tag": "elarni-failover-1", "state": "failed", "reason": "probe"]]])
      try expect(spent?.exhausted == true && spent?.stalled == true, "an exhausted selector on a stalled server")
    }

    try check("a provider's reserve group reaches the core only whole, checked strictly by the app's own pages") {
      let compiled: [String: Any] = ["balancer": "elarni-failover", "members": [
        ["tag": "proxy"], ["tag": "elarni-failover-1", "server": 0], ["tag": "elarni-failover-2", "server": 1]]]
      func config(closed: Set<String> = []) -> [String: Any] {
        ["routing": ["balancers": [["tag": "elarni-failover"]]],
         "outbounds": ["proxy", "elarni-failover-1", "elarni-failover-2"].map {
           ["tag": $0, "protocol": closed.contains($0) ? "blackhole" : "vless"]
         }]
      }
      func make(_ config: [String: Any], order: [String] = ["ref.b", "ref.r"], compiled: Any? = compiled, excluded: Set<String> = []) -> PreparedFailover? {
        PreparedFailover(compiled: compiled, config: config, selected: "ref.a", backups: ["ref.b", "ref.r"], order: order,
          targets: ["https://edited.invalid/"], transfers: ["https://big.invalid/"], reserve: ["ref.r"], excluded: excluded)
      }
      guard let whole = make(config()) else { throw Failure(message: "no failover request for a reserve group") }
      try expect(whole.reserve == ["elarni-failover-2"] && whole.spec as NSDictionary == ["balancer": "elarni-failover",
        "members": ["proxy", "elarni-failover-1", "elarni-failover-2"], "reserve": ["elarni-failover-2"],
        "targets": ProviderLiveness.targets.map { ["url": $0, "expectedStatus": 204] },
        "transfers": [["url": "https://big.invalid/"]]] as NSDictionary, "the group's request: \(whole.spec)")
      try expect(whole.missing.isEmpty, "a whole group named a member without an address")
      // A member whose name has no address for now stays in the group, and the core is told it is missing: it starts
      // on another, and asks for the name again.
      let unresolved = make(config(closed: ["elarni-failover-1"]))
      try expect(unresolved?.members == ["proxy", "elarni-failover-1", "elarni-failover-2"] && unresolved?.reserve == ["elarni-failover-2"] &&
        unresolved?.missing == ["elarni-failover-1"] && (unresolved?.spec["missing"] as? [String]) == ["elarni-failover-1"],
        "an unresolved primary: \(String(describing: unresolved?.spec))")
      try expect(make(config(closed: ["elarni-failover-1"]), excluded: ["elarni-failover-1"]) == nil,
        "an intentionally blocked primary must not enable the reserve")
      // The plan's own server too: the group does not fall apart for its entry's lookup.
      let entry = make(config(closed: ["proxy"]))
      try expect(entry?.members == ["proxy", "elarni-failover-1", "elarni-failover-2"] && entry?.missing == ["proxy"] &&
        entry?.reserve == ["elarni-failover-2"], "an unresolved entry: \(String(describing: entry?.spec))")
      // Every primary, while the reserve answers: the core starts on the reserve.
      let primaries = make(config(closed: ["proxy", "elarni-failover-1"]))
      try expect(primaries?.missing == ["proxy", "elarni-failover-1"] && primaries?.members.count == 3,
        "no primary has an address: \(String(describing: primaries?.spec))")
      try expect(make(config(closed: ["proxy", "elarni-failover-1", "elarni-failover-2"])) == nil, "a group with no address at all")
      // A primary the compiler did not take (no budget, unreadable rules) drops the reserve, and the pages stay the plan's.
      let partial: [String: Any] = ["balancer": "elarni-failover", "members": [
        ["tag": "proxy"], ["tag": "elarni-failover-1", "server": 1]]]
      let cut = make(["routing": ["balancers": [["tag": "elarni-failover"]]],
        "outbounds": ["proxy", "elarni-failover-1"].map { ["tag": $0, "protocol": "vless"] }], compiled: partial)
      try expect(cut == nil, "a group cut to its reserve gave the core a metered server: \(String(describing: cut?.spec))")
      let threeCompiled: [String: Any] = ["balancer": "elarni-failover", "members": [
        ["tag": "proxy"], ["tag": "elarni-failover-1", "server": 0], ["tag": "elarni-failover-2", "server": 1]]]
      let short = PreparedFailover(compiled: threeCompiled, config: config(), selected: "ref.a", backups: ["ref.b", "ref.c"],
        order: ["ref.b", "ref.c", "ref.d", "ref.r"], targets: ["https://edited.invalid/"], transfers: [], reserve: ["ref.r"])
      try expect(short?.reserve == [] && short?.members == ["proxy", "elarni-failover-1", "elarni-failover-2"] &&
        (short?.spec["targets"] as? [[String: String]]) == [["url": "https://edited.invalid/"]] && short?.spec["reserve"] == nil,
        "a group with a member left out: \(String(describing: short?.spec))")
      // Without a group, nothing changes.
      let plain = PreparedFailover(compiled: compiled, config: config(), selected: "ref.a", backups: ["ref.b", "ref.r"],
        targets: ["https://edited.invalid/"], transfers: [])
      try expect(plain?.reserve == [] && plain?.spec["reserve"] == nil, "a plain failover named a reserve")
      // Nor for a server without an address there: it is left out, and the plan's own must have one.
      func plainMake(_ closed: Set<String>) -> PreparedFailover? {
        PreparedFailover(compiled: compiled, config: config(closed: closed), selected: "ref.a", backups: ["ref.b", "ref.r"],
          targets: ["https://edited.invalid/"], transfers: [])
      }
      try expect(plainMake(["elarni-failover-1"])?.members == ["proxy", "elarni-failover-2"] &&
        plainMake(["elarni-failover-1"])?.missing == [] && plainMake(["elarni-failover-1"])?.spec["missing"] == nil &&
        plainMake(["proxy"]) == nil, "a plain failover kept a server without an address")
      // A group cut short keeps the old rule too.
      let shortClosed = PreparedFailover(compiled: compiled, config: config(closed: ["proxy"]), selected: "ref.a", backups: ["ref.b", "ref.r"],
        order: ["ref.b", "ref.c", "ref.r"], targets: ["https://edited.invalid/"], transfers: [], reserve: ["ref.r"])
      try expect(shortClosed == nil, "a group cut short started without its entry's address")
    }

    try check("a reserve group's member that has an address again comes back to the running core, by its own server only") {
      let compiled: [String: Any] = ["balancer": "elarni-failover", "members": [
        ["tag": "proxy"], ["tag": "elarni-failover-1", "server": 0], ["tag": "elarni-failover-2", "server": 1]]]
      func config(closed: Set<String> = [], address: String = "192.0.2.1", entry: String = "192.0.2.10") -> [String: Any] {
        ["routing": ["balancers": [["tag": "elarni-failover", "selector": closed.contains("proxy") ? [] : ["elarni-exact:proxy"]]],
                     "rules": [["type": "field", "balancerTag": "elarni-failover"]]],
         "outbounds": ["proxy", "elarni-failover-1", "elarni-failover-2"].map { tag -> [String: Any] in
           closed.contains(tag) ? ["tag": tag, "protocol": "blackhole"] :
             ["tag": tag, "protocol": "vless", "settings": ["address": tag == "proxy" ? entry : address]]
         } + [["tag": "direct", "protocol": "freedom"]]]
      }
      func make(_ config: [String: Any], backups: [String] = ["ref.b", "ref.r"]) -> PreparedFailover? {
        PreparedFailover(compiled: compiled, config: config, selected: "ref.a", backups: backups, order: ["ref.b", "ref.r"],
          targets: ["https://edited.invalid/"], transfers: [], reserve: ["ref.r"])
      }
      let running = config(closed: ["proxy", "elarni-failover-1"])
      guard let failover = make(running) else { throw Failure(message: "no group without addresses") }
      // The entry has an address again: its outbound goes to the core, and the rest is the configuration that runs.
      let next = config(closed: ["elarni-failover-1"])
      guard let back = failover.restoring(running: running, next: next, nextFailover: make(next)) else {
        throw Failure(message: "the entry did not come back")
      }
      try expect(back.tags == ["proxy"] && back.outbounds.count == 1 && (back.outbounds[0] as NSDictionary) ==
        ((next["outbounds"] as! [[String: Any]])[0] as NSDictionary) && back.same, "what comes back: \(back.tags), \(back.same)")
      try expect(back.failover.missing == ["elarni-failover-1"] && back.failover.members == failover.members &&
        back.failover.reserve == failover.reserve && back.failover.spec["missing"] as? [String] == ["elarni-failover-1"],
        "the core's request after: \(back.failover.spec)")
      let outbounds = back.config["outbounds"] as! [[String: Any]]
      try expect((outbounds[0] as NSDictionary) == ((next["outbounds"] as! [[String: Any]])[0] as NSDictionary) &&
        outbounds[1]["protocol"] as? String == "blackhole" && (back.config["routing"] as! NSDictionary) == (running["routing"] as! NSDictionary),
        "the configuration that runs after: \(back.config)")
      // Both at once, and the last of them empties the core's list.
      let both = config()
      let all = failover.restoring(running: running, next: both, nextFailover: make(both))
      try expect(all?.tags == ["proxy", "elarni-failover-1"] && all?.failover.missing == [] && all?.failover.spec["missing"] == nil &&
        all?.same == true, "both came back: \(String(describing: all?.tags))")
      // Another server's address moved as well: the outbound still comes back, but the rest is not what runs.
      let moved = config(closed: ["elarni-failover-1"], address: "192.0.2.2")
      try expect(failover.restoring(running: running, next: moved, nextFailover: make(moved))?.same == false,
        "a change beyond the missing members passed for a restore")
      // Still no address, nothing missing, or the name now another server's: nothing comes back.
      try expect(failover.restoring(running: running, next: running, nextFailover: make(running)) == nil, "nothing came back")
      let whole = config()
      try expect(make(whole)!.restoring(running: whole, next: whole, nextFailover: make(whole)) == nil, "a whole group restored")
      let sibling = config(closed: ["elarni-failover-1"])
      try expect(make(sibling)!.restoring(running: sibling, next: whole, nextFailover: make(whole, backups: ["ref.c", "ref.r"])) == nil &&
        make(sibling)!.restoring(running: sibling, next: whole, nextFailover: make(whole))?.tags == ["elarni-failover-1"],
        "a member's outbound came back from another server")
      try expect(failover.restoring(running: running, next: next, nextFailover: nil) == nil, "a configuration without a group")
      // The core counts its requests for the names; the provider asks again when the count moves.
      let status = failover.status(["active": "elarni-failover-2", "switches": 0, "exhausted": false, "resolve": 3, "restoreToken": "path-3", "members": [
        ["tag": "proxy", "state": "missing"], ["tag": "elarni-failover-1", "state": "missing"], ["tag": "elarni-failover-2", "state": "active"]]])
      try expect(status?.restoreToken == "path-3", "the restore must carry the path that requested it")
      try expect(status?.resolve == 3 && status?.missing == true && status?.active == "ref.r", "the core's lookups: \(String(describing: status))")
      let settled = failover.status(["active": "proxy", "switches": 1, "exhausted": false, "members": [["tag": "proxy", "state": "active"]]])
      try expect(settled?.resolve == 0 && settled?.missing == false, "a core with every address")
    }

    try check("per-app targets reach the compiler with each server's configuration") {
      let processes = ["/Applications/A.app/", "/Applications/B.app/", "/Applications/C.app/"]
      let targets = [processes[0]: "server:subscription.s.node.n", processes[1]: "proxy:socks5://127.0.0.1:1080", processes[2]: "block"]
      let value = try plan(settings: ["perAppMode": "proxyOnly", "xrayTunEnabled": true, "perAppProcesses": processes, "perAppTargets": targets])
      try value.validate()
      try expect(value.runtimeSettings.perAppServerRefs == ["subscription.s.node.n"], "server targets to resolve")
      let server = SecretValue(bytes: Data(#"{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1081}]}}"#.utf8))
      let compiled = try value.runtimeSettings.compilerPerAppTargets(servers: ["subscription.s.node.n": server])
      try expect(compiled.count == 3 && compiled[0]["process"] as? String == processes[0] && compiled[0]["target"] as? String == "server" &&
        (compiled[0]["server"] as? [String: Any])?["protocol"] as? String == "socks", "server target lost its configuration")
      try expect(compiled[1]["target"] as? String == "proxy" && compiled[1]["proxy"] as? String == "socks5://127.0.0.1:1080", "proxy target")
      try expect(compiled[2]["target"] as? String == "block" && compiled[2]["server"] == nil, "plain target")
      try rejects { _ = try value.runtimeSettings.compilerPerAppTargets(servers: [:]) }
      let off = try plan(settings: ["perAppMode": "off", "perAppProcesses": processes, "perAppTargets": targets])
      try expect(off.runtimeSettings.perAppServerRefs.isEmpty && (try off.runtimeSettings.compilerPerAppTargets(servers: [:])).isEmpty,
        "per-app routing off still sent targets")
    }

    try check("a prepared tunnel says whether a per-app target has no address") {
      let defaultPrepared = PreparedXray(config: "", addresses: [], memoryLimitBytes: 0)
      let unresolvedPrepared = PreparedXray(config: "", addresses: [], memoryLimitBytes: 0, perAppTargetUnresolved: true)
      try expect(!defaultPrepared.perAppTargetUnresolved && unresolvedPrepared.perAppTargetUnresolved,
                 "PreparedXray defaults perAppTargetUnresolved to false and carries true when set")
    }

    try check("desktop memory policy migrates old plans without forcing zero-byte GC") {
      try expect(TunnelRuntimeSettings.defaults.memoryLimitMB == 0, "desktop default must be automatic")
      for limit in [0, 40, 45, 50] {
        let value = try plan(settings: ["memoryLimitMB": limit])
        try value.validate()
        try expect(value.runtimeSettings.memoryLimitBytes == Int.max, "legacy/automatic limit still forces GC")
        try expect(value.runtimeSettings.tcpMaxConnections == 256, "unrelated setting changed")
      }
      for limit in [64, 256, 4096] {
        let value = try plan(settings: ["memoryLimitMB": limit])
        try value.validate()
        try expect(value.runtimeSettings.memoryLimitBytes == limit * 1_024 * 1_024, "explicit limit lost")
      }
      for limit in [-1, 1, 39, 4097, Int.max] {
        try rejects { try plan(settings: ["memoryLimitMB": limit]).validate() }
      }
    }

    try check("routing revision and assets resolve only when present and intact") {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-plan-check-\(UUID())")
      defer { try? FileManager.default.removeItem(at: root) }
      let revisions = root.appendingPathComponent("Routing/Revisions")
      let hexAsset = String(repeating: "a", count: 64)
      let assets = root.appendingPathComponent("Routing/Assets/\(hexAsset)")
      try FileManager.default.createDirectory(at: revisions, withIntermediateDirectories: true)
      let data = Data("{\"rules\":[],\"fallbackAction\":\"block\"}".utf8)
      let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
      let value = try plan(["routingRevision": "r1", "routingDigest": digest, "assetRevision": hexAsset])
      try value.validate()
      try rejects { _ = try value.runtimeRouteModel(containerURL: { root }) }
      try data.write(to: revisions.appendingPathComponent("r1"))
      try expect(try value.runtimeRouteModel(containerURL: { root })?["fallbackAction"] as? String == "block", "valid routing model")
      try Data("{}".utf8).write(to: revisions.appendingPathComponent("r1"))
      try rejects { _ = try value.runtimeRouteModel(containerURL: { root }) }
      try rejects { _ = try value.runtimeRouteModel(containerURL: { nil }) }
      try rejects { _ = try value.assetDirectory(containerURL: { root }) }
      try FileManager.default.createDirectory(at: assets, withIntermediateDirectories: true)
      try expect(try value.assetDirectory(containerURL: { root }) == assets.path, "asset directory resolution")
      let traversal = try plan(["routingRevision": "r1", "routingDigest": digest, "assetRevision": ".."])
      try rejects { try traversal.validate() }
      try rejects { _ = try traversal.assetDirectory(containerURL: { root }) }
    }

    try check("provider endpoint address families and direct profiles preserve routing") {
      let candidates = ["192.0.2.4", "2001:db8::6"]
      try expect(TunnelSettingsFactory.endpointAddresses(candidates, strategy: "ForceIPv6", preferredIP: "automatic") == ["2001:db8::6"], "provider IPv6 requirement lost")
      try expect(TunnelSettingsFactory.endpointAddresses(["192.0.2.4"], strategy: "ForceIPv6", preferredIP: "automatic").isEmpty, "forced IPv6 silently downgraded")
      try expect(TunnelSettingsFactory.endpointAddresses(["192.0.2.4"], strategy: "UseIPv6", preferredIP: "automatic") == ["192.0.2.4"], "optional family fallback lost")
      try expect(TunnelSettingsFactory.endpointAddresses(candidates, strategy: "UseIPv6v4", preferredIP: "automatic") == candidates.reversed(), "provider family priority lost")
      try expect(TunnelSettingsFactory.endpointAddresses(candidates, strategy: "ForceIPv6", preferredIP: "ipv4") == ["192.0.2.4"], "explicit app override lost")
      let direct = try plan(["outboundFormat":"xrayProfile"])
      let network = try TunnelSettingsFactory.make(plan: direct, excludedEndpointAddresses: [])
      try expect(network.ipv4Settings?.includedRoutes?.isEmpty == false && network.dnsSettings != nil, "DIRECT profile lost tunnel routing or DNS")
    }

    try check("an XDNS server starts with no route exclusion, and only it may") {
      // A server's own outbound with no address to exclude is refused as before.
      let outbound = try plan(settings: ["preferredIP": "automatic"])
      try rejects { _ = try TunnelSettingsFactory.make(plan: outbound, excludedEndpointAddresses: []) }
      // An XDNS server's endpoints are its resolvers, which never become exclusions: it needs none.
      let xdns = try TunnelSettingsFactory.make(plan: outbound, excludedEndpointAddresses: [], resolversOnly: true)
      try expect(xdns.ipv4Settings?.excludedRoutes?.map(\.destinationAddress) == ["224.0.0.0", "255.255.255.255"],
                 "an XDNS server's routes gained an exclusion: \(xdns.ipv4Settings?.excludedRoutes?.map(\.destinationAddress) ?? [])")
      try expect(xdns.ipv4Settings?.includedRoutes?.first?.destinationSubnetMask == "0.0.0.0", "an XDNS server lost the default route")
    }

    try check("checks of an XDNS core go through its own outbound or are not made") {
      func outbound(_ tag: String, _ kind: String) -> [String: Any] { ["tag": tag, "protocol": kind] }
      let server: [String: Any] = ["outbounds": [outbound("direct", "freedom"), outbound("elarni-app-1", "vless"),
                                                 outbound("elarni-proxy", "vless")]]
      let none = CoreCheckRoute.of(config: server, profile: false, carriesXDNS: false, selects: true)
      try expect(none == .routing, "a core without XDNS stopped following its routing: \(none)")
      // A compiled server's own outbound is "elarni-proxy", whichever outbound carries XDNS (a per-app target's too).
      try expect(CoreCheckRoute.of(config: server, profile: false, carriesXDNS: true, selects: false) == .outbound("elarni-proxy"),
                 "a server's own outbound was not the one checked")
      // A profile's own is its first, which its routing falls back to.
      let profile: [String: Any] = ["outbounds": [outbound("proxy", "VLESS"), outbound("x", "vless"), outbound("direct", "freedom")]]
      try expect(CoreCheckRoute.of(config: profile, profile: true, carriesXDNS: true, selects: false) == .outbound("proxy"),
                 "a profile's first server was not the one checked")
      // Which server a check reaches cannot be told, or the outbound leads to none (libXray refuses it by tag).
      let cases: [(String, [String: Any], Bool, Bool)] = [
        ("a core that moves between servers", profile, true, true),
        ("a profile whose first outbound is direct", ["outbounds": [outbound("direct", "freedom"), outbound("proxy", "vless")]], true, false),
        ("a server compiled behind a loopback", ["outbounds": [outbound("elarni-proxy", "loopback")]], false, false),
        ("a profile whose first outbound has no tag", ["outbounds": [["protocol": "vless"]]], true, false),
        ("a configuration with no outbounds", [:], true, false),
      ]
      for (name, config, isProfile, selects) in cases {
        let route = CoreCheckRoute.of(config: config, profile: isProfile, carriesXDNS: true, selects: selects)
        try expect(route == .unattributable, "\(name) was checked: \(route)")
      }
      let payload: [String: Any] = ["runningCore": true, "url": "https://example.com/", "timeout": 5]
      let plain = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
      try expect(try CoreCheckRoute.routing.request(payload).map { try JSONSerialization.data(withJSONObject: $0, options: [.sortedKeys]) } == plain,
                 "a check of a core without XDNS changed")
      try expect(CoreCheckRoute.outbound("proxy").request(payload)?["outboundTag"] as? String == "proxy", "a check of an XDNS core named no outbound")
      try expect(CoreCheckRoute.unattributable.request(payload) == nil, "a check no outbound carries was made")
      // An unattributable check records neither success nor failure, and waits an interval.
      var liveness = ProviderLiveness(interval: 60)
      liveness.record(passed: false, uplink: 1, at: 0)
      liveness.unverified(uplink: 2, at: 10)
      try expect(liveness.state == nil && liveness.failures == 1 && liveness.nextDue(at: 11) == 70,
                 "an unverified check changed the evidence: \(String(describing: liveness.state)), \(liveness.failures)")
    }

    try check("an XDNS core is checked only when its library says it binds a check to the outbound") {
      func state(_ json: String) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] ?? [:]
      }
      let supported = try state(#"{"running":true,"supportsOutboundTag":true}"#)
      // A library that does not say so answers by the core's routing, where Direct stands in for a member that is down.
      for json in [#"{"running":true}"#, #"{"running":true,"supportsOutboundTag":false}"#,
                   #"{"running":true,"supportsOutboundTag":1}"#, #"{"running":true,"supportsOutboundTag":"true"}"#] {
        let route = CoreCheckRoute.outbound("proxy").running(state: try state(json))
        try expect(route == .unattributable, "\(json) let an XDNS core be checked: \(route)")
      }
      try expect(CoreCheckRoute.outbound("proxy").running(state: supported) == .outbound("proxy"), "a binding library's checks were not made")
      try expect(CoreCheckRoute.routing.running(state: [:]) == .routing && CoreCheckRoute.unattributable.running(state: supported) == .unattributable,
                 "the library's answer changed a route it does not bind")
      // Both checks name the outbound.
      let ping: [String: Any] = ["runningCore": true, "url": "https://example.com/", "timeout": 5, "expectedStatus": 204]
      let transfer: [String: Any] = ["runningCore": true, "url": "https://example.com/", "timeout": 8, "transfer": true]
      try expect([ping, transfer].allSatisfy { CoreCheckRoute.outbound("proxy").request($0)?["outboundTag"] as? String == "proxy" },
                 "a check of a binding library named no outbound")
    }

    try check("what a check found speaks for an XDNS core only on the core, path and route it began on") {
      var path = ProviderPathTracker()
      path.pathChanged(signature: "wifi", satisfied: true, running: true)
      let wifi = path.token()
      let xdns = ProviderCheckIdentity(core: 1, path: wifi, route: .outbound("proxy"))
      try expect(xdns.holds(for: ProviderCheckIdentity(core: 1, path: path.token(), route: .outbound("proxy"))), "a check on one path was dropped")
      // The path is lost with no other: nothing found before speaks for the resolvers now.
      path.pathChanged(signature: "", satisfied: false, running: true)
      let lost = ProviderCheckIdentity(core: 1, path: path.token(), route: .outbound("proxy"))
      try expect(!xdns.holds(for: lost), "an XDNS check across a lost path was kept")
      // A switch keeps the lifecycle generation; only the core count tells the XDNS core from the server before.
      let ordinary = ProviderCheckIdentity(core: 1, path: wifi, route: .routing)
      try expect(!ordinary.holds(for: ProviderCheckIdentity(core: 2, path: wifi, route: .outbound("proxy"))), "an ordinary core's check spoke for an XDNS core")
      try expect(!xdns.holds(for: ProviderCheckIdentity(core: 2, path: wifi, route: .outbound("proxy"))), "an XDNS check spoke for the next core")
      try expect(ordinary.holds(for: ProviderCheckIdentity(core: 2, path: path.token(), route: .routing)), "a core without XDNS dropped its checks")
      // A transfer check pending across the change: its verdict is dropped and the checks start over.
      var transfer = ProviderTransferCheck(delay: 1, recheck: 2, interval: 30)
      transfer.started(at: 0)
      let pending = transfer.begin(on: xdns)
      pending.finish(ProviderTransferCheck.ok)
      try expect(transfer.takeVerdict() == ProviderTransferCheck.ok, "the pending verdict was lost")
      try expect(!transfer.record(verdict: ProviderTransferCheck.ok, uplink: 5, at: 10, on: lost) && !transfer.passed && !transfer.confirmed,
                 "a transfer that began on another path passed")
      try expect(!transfer.due(at: 10.5) && transfer.due(at: 11), "the checks did not start over")
      // Nor does a stall counted on the path before confirm one with a stall on this one.
      _ = transfer.begin(on: xdns)
      _ = transfer.record(verdict: ProviderTransferCheck.stalled, uplink: 5, at: 12, on: xdns)
      _ = transfer.begin(on: lost)
      try expect(!transfer.record(verdict: ProviderTransferCheck.stalled, uplink: 5, at: 14, on: lost) && !transfer.confirmed,
                 "stalls on two paths confirmed")
      // A core without XDNS keeps its verdicts and its count as before.
      var plain = ProviderTransferCheck(delay: 1, recheck: 2, interval: 30)
      plain.started(at: 0)
      _ = plain.begin(on: ordinary)
      _ = plain.record(verdict: ProviderTransferCheck.stalled, uplink: 5, at: 2, on: ordinary)
      _ = plain.begin(on: ordinary)
      let moved = ProviderCheckIdentity(core: 1, path: path.token(), route: .routing)
      try expect(plain.record(verdict: ProviderTransferCheck.stalled, uplink: 5, at: 4, on: moved) && plain.confirmed,
                 "a core without XDNS dropped a stall across a path change")
      // Nor does a liveness failure on the path before count with one on this path toward a restart.
      for (route, counted) in [(CoreCheckRoute.outbound("proxy"), 1), (.routing, 2)] {
        var liveness = ProviderLiveness(interval: 60)
        liveness.record(passed: false, uplink: 1, at: 0, on: ProviderCheckIdentity(core: 1, path: wifi, route: route))
        liveness.record(passed: false, uplink: 2, at: 60, on: ProviderCheckIdentity(core: 1, path: path.token(), route: route))
        try expect(liveness.failures == counted, "\(route): \(liveness.failures) failures across a path change")
      }
      // Satisfaction flipping on an empty signature still advances the path token.
      var empty = ProviderPathTracker()
      empty.pathChanged(signature: "", satisfied: true, running: true)
      let beforeDrop = empty.token()
      empty.pathChanged(signature: "", satisfied: false, running: true)
      try expect(empty.token() != beforeDrop, "losing satisfaction on an empty signature kept the path token")
    }

    try await checkAsync("what the checks found shows for an XDNS core only on its core, path and route") {
      var path = ProviderPathTracker()
      path.pathChanged(signature: "wifi", satisfied: true, running: true)
      func on(_ core: UInt64, _ route: CoreCheckRoute) -> ProviderCheckIdentity {
        ProviderCheckIdentity(core: core, path: path.token(), route: route)
      }
      let xdns = CoreCheckRoute.outbound("proxy")
      var evidence = ProviderCheckEvidence()
      func publish(_ core: UInt64, _ route: CoreCheckRoute, confirmed: Bool = false) {
        evidence.liveness("ok", generation: 7, on: on(core, route))
        evidence.transfer(confirmed: confirmed, passed: !confirmed, generation: 7, on: on(core, route))
      }
      let found = ProviderCheckEvidence.Shown(liveness: "ok", transferStalled: false, transferPassed: true)
      let none = ProviderCheckEvidence.Shown()
      publish(1, xdns)
      try expect(evidence.shown(generation: 7, current: on(1, xdns)) == found, "an XDNS core's own evidence was hidden")
      try expect(evidence.shown(generation: 8, current: on(1, xdns)) == none, "another generation's evidence showed")
      // A wake marks the path moved before it settles (ProviderPathCheck.movedOnWake).
      path.markMoved()
      try expect(evidence.shown(generation: 7, current: on(1, xdns)) == none, "an XDNS core's evidence outlived a wake")
      // A switch keeps the generation, either way between an XDNS core and an ordinary one.
      publish(1, xdns)
      try expect(evidence.shown(generation: 7, current: on(2, .routing)) == none, "an XDNS core's evidence showed for the ordinary core after it")
      publish(2, .routing)
      try expect(evidence.shown(generation: 7, current: on(3, xdns)) == none, "an ordinary core's evidence showed for the XDNS core after it")
      // A core without XDNS keeps its evidence across a wake and a switch to another, as before.
      path.markMoved()
      try expect(evidence.shown(generation: 7, current: on(3, .routing)) == found, "an ordinary core lost its evidence")
      // A state read that waits on the core's selector reports what holds after the wait, with the plan read then.
      func readReport<P>(_ core: @escaping () -> UInt64, _ route: @escaping () -> CoreCheckRoute,
                         _ failover: () async -> ProviderFailoverStatus?, _ plan: @escaping () -> P) async
        -> (shown: ProviderCheckEvidence.Shown, failover: ProviderFailoverStatus?, plan: P) {
        await ProviderCheckEvidence.report(before: { on(core(), route()) }, failover: failover, snapshot: {
          let current = on(core(), route())
          return (evidence.shown(generation: 7, current: current), current, plan())
        })
      }
      publish(4, xdns)
      var plan = "before", readCore: UInt64 = 4, readRoute = xdns
      let read = await readReport({ readCore }, { readRoute }, { path.markMoved(); plan = "after"; return nil }, { plan })
      try expect(read.shown == none && read.plan == "after", "a read across a wake reported \(read.shown) for \(read.plan)")
      // Suspended read across a switch out of XDNS to an ordinary core hides XDNS evidence and pairs the new plan.
      publish(4, xdns)
      plan = "xdns"
      let outRead = await readReport({ readCore }, { readRoute }, { readCore = 5; readRoute = .routing; plan = "ordinary"; return nil }, { plan })
      try expect(outRead.shown == none && outRead.plan == "ordinary", "a read across a switch out of XDNS reported \(outRead.shown) for \(outRead.plan)")
      // Read for a core without XDNS as before: a confirmed stall shows, unless the core's selector can still move.
      publish(5, .routing, confirmed: true)
      let stalled = await readReport({ 5 }, { .routing }, { nil }, { 0 })
      let moving = ProviderFailoverStatus(active: "a", switches: 0, exhausted: false, members: [])
      let selects = await readReport({ 5 }, { .routing }, { moving }, { 0 })
      try expect(stalled.shown == .init(liveness: "stalled", transferStalled: true) && selects.shown == .init(liveness: "ok") && selects.failover == moving,
                 "an ordinary read: \(stalled.shown), with a selector \(selects.shown)")
      // A read suspended in failover() across a switch into XDNS drops the old core's exhausted stall too.
      let exhausted = ProviderFailoverStatus(active: "a", switches: 1, exhausted: true,
                                             members: [.init(server: "a", state: "failed", reason: "stalled")])
      let acrossSwitch = await readReport({ readCore }, { readRoute },
                                          { readCore = 6; readRoute = xdns; plan = "xdns"; return exhausted }, { plan })
      try expect(acrossSwitch.shown == none && acrossSwitch.failover == nil && acrossSwitch.plan == "xdns",
                 "a read across a switch into XDNS kept stale failover: \(acrossSwitch.shown), failover \(String(describing: acrossSwitch.failover))")
      // Rapid switches A -> XDNS B (unpublished) -> C and rollbacks across XDNS clear both verdicts; ordinary A -> B keeps them.
      for xdnsRoute in [xdns, CoreCheckRoute.unattributable] {
        publish(10, .routing)
        evidence.commitSwitch(from: .routing, to: xdnsRoute)
        try expect(evidence.shown(generation: 7, current: on(11, xdnsRoute)) == none, "A survived commit to \(xdnsRoute)")
        evidence.commitSwitch(from: xdnsRoute, to: .routing)
        try expect(evidence.shown(generation: 7, current: on(12, .routing)) == none, "A reappeared on C after \(xdnsRoute)")
      }
      publish(13, .routing); evidence.commitSwitch(from: .routing, to: xdns)
      try expect(evidence.shown(generation: 7, current: on(14, .routing)) == none, "XDNS rollback resurrected ordinary A")
      publish(14, xdns); evidence.commitSwitch(from: xdns, to: .routing)
      try expect(evidence.shown(generation: 7, current: on(15, xdns)) == none, "ordinary rollback kept XDNS A")
      publish(16, .routing); evidence.commitSwitch(from: .routing, to: .routing)
      try expect(evidence.shown(generation: 7, current: on(17, .routing)) == found, "ordinary commit cleared ordinary evidence")
      publish(18, .routing, confirmed: true); readCore = 18; readRoute = .routing; plan = "ordinaryA"
      let rapidRead = await readReport({ readCore }, { readRoute }, {
        evidence.commitSwitch(from: .routing, to: xdns); evidence.commitSwitch(from: xdns, to: .routing)
        readCore = 20; readRoute = .routing; plan = "ordinaryC"; return exhausted
      }, { plan })
      try expect(rapidRead.shown == none && rapidRead.failover == nil && rapidRead.plan == "ordinaryC",
                 "suspended read across A->XDNS B->C leaked: \(rapidRead.shown), \(String(describing: rapidRead.failover))")
    }

    try await checkAsync("pauseMonitor propagates cancellation to transfer child while suspended and blocks post-metrics launch") {
      var tracker = ProviderPathTracker(); tracker.pathChanged(signature: "wifi", satisfied: true, running: true)
      let identity = ProviderCheckIdentity(core: 1, path: tracker.token(), route: .routing)
      func makeRunning() throws -> (ProviderLifecycleCoordinator, ProviderLifecycleRuntime, ProviderLifecycleGeneration) {
        let lifecycle = ProviderLifecycleCoordinator(), runtime = ProviderLifecycleRuntime()
        let gen = lifecycle.beginStart(reserving: { runtime.reserve($0) })!
        try expect(lifecycle.markRunning(gen), "startup transition"); return (lifecycle, runtime, gen)
      }
      // 1. Suspended in runningState() or metrics() with a transfer child in flight: no second target after pauseMonitor.
      for suspendIn in ["runningState", "metrics"] {
        let (lifecycle, runtime, gen) = try makeRunning(), core = HeldCore(), runner = ProviderTransferCheck.Runner()
        let hold: HeldCore.Hold = (Signal(), Signal(), Signal()); core.secondVerdict = ProviderTransferCheck.ok
        if suspendIn == "runningState" { core.holdRunningState = hold }
        try expect(runtime.launchMonitor(generation: gen) {
          await runner.withCancellation {
            var transfer = ProviderTransferCheck(delay: 0, recheck: 10, interval: 60); transfer.started(at: 0)
            guard await runner.startIfNeeded(transfer: &transfer, core: core, at: 1, targets: ["a", "b"],
                                             isActive: { lifecycle.isActive(gen) }, identity: { identity }) else { return }
            if suspendIn == "runningState" { _ = await ProviderCoreLoss.checkPass(core: core, lifecycle: lifecycle, generation: gen) {} }
            else { core.holdMetrics = hold; _ = await core.metrics() }
          }
        }, "monitor launch (\(suspendIn))")
        await core.arrived.wait(); await hold.entered.wait()
        let pause = Task { await runtime.pauseMonitor(gen) {} }
        await hold.cancelled.wait(); await core.release.fire()
        try await until("transfer child did not finish while suspended in \(suspendIn)") { !runner.hasRunningTask }
        try expect(core.asked.snapshot == ["a"], "pauseMonitor in \(suspendIn) started second target: \(core.asked.snapshot)")
        await hold.release.fire(); await pause.value
      }
      // 2. Suspended in metrics() inside startIfNeeded: no new transfer check starts after cancellation.
      let (lifecycle, runtime, gen) = try makeRunning(), held = HeldCore(), runner = ProviderTransferCheck.Runner()
      let hold: HeldCore.Hold = (Signal(), Signal(), Signal()); held.holdMetrics = hold; let launchedCheck = Locked(false)
      try expect(runtime.launchMonitor(generation: gen) {
        await runner.withCancellation {
          var transfer = ProviderTransferCheck(delay: 0, recheck: 10, interval: 60); transfer.started(at: 0)
          let keep = await runner.startIfNeeded(transfer: &transfer, core: held, at: 1, targets: ["a", "b"],
                                                isActive: { lifecycle.isActive(gen) }, identity: { identity })
          launchedCheck.withValue { $0 = keep || transfer.running }
        }
      }, "monitor launch (pre-start metrics)")
      await hold.entered.wait(); let pause = Task { await runtime.pauseMonitor(gen) {} }
      await hold.cancelled.wait(); await hold.release.fire(); await pause.value
      try expect(!launchedCheck.snapshot && held.asked.snapshot.isEmpty,
                 "cancelled monitor started transfer after metrics: \(launchedCheck.snapshot), \(held.asked.snapshot)")
      // 3. Ordinary control: without cancellation, inconclusive first target proceeds to second and passes.
      let ordinary = HeldCore(); ordinary.secondVerdict = ProviderTransferCheck.ok; let ordinaryRunner = ProviderTransferCheck.Runner()
      var transfer = ProviderTransferCheck(delay: 0, recheck: 10, interval: 60); transfer.started(at: 0)
      let ordinaryStarted = await ordinaryRunner.startIfNeeded(transfer: &transfer, core: ordinary, at: 1, targets: ["a", "b"],
                                                               isActive: { true }, identity: { identity })
      try expect(ordinaryStarted, "ordinary transfer start")
      await ordinary.arrived.wait(); await ordinary.release.fire()
      try await until("ordinary transfer did not complete") { !ordinaryRunner.hasRunningTask }
      try expect(ordinary.asked.snapshot == ["a", "b"] && transfer.takeVerdict() == ProviderTransferCheck.ok,
                 "ordinary transfer control failed: \(ordinary.asked.snapshot)")
    }

    try await checkAsync("a check over several targets asks none once its task is cancelled") {
      // A switch pauses the monitor before it stops the core; the transfer check beside it is cancelled with it.
      for transfer in [true, false] {
        for cancelled in [true, false] {
          let core = HeldCore()
          let task = Task { () -> Bool in
            transfer ? await ProviderTransferCheck.check(core: core, targets: ["a", "b"]) == ProviderTransferCheck.ok
              : await ProviderLiveness.passes(core: core, targets: ["a", "b"])
          }
          await core.arrived.wait()
          if cancelled { task.cancel() }
          await core.release.fire()
          let passed = await task.value
          try expect(!passed && core.asked.snapshot == (cancelled ? ["a"] : ["a", "b"]),
                     "transfer \(transfer), cancelled \(cancelled): asked \(core.asked.snapshot)")
        }
      }
    }

    try check("network settings retain IPv4 IPv6 endpoint exclusions and DNS") {
      let value = try plan(settings: ["preferredIP": "automatic", "includedRoutes": ["0.0.0.0/0", "2001:db8::/32"], "excludedRoutes": ["192.0.2.0/24", "2001:db8:1::/48"]])
      let settings = try TunnelSettingsFactory.make(plan: value, excludedEndpointAddresses: ["203.0.113.1", "2001:db8::1"])
      try expect(settings.mtu == 1500 && settings.dnsSettings?.servers == ["198.18.0.1"] && settings.dnsSettings?.matchDomains == [""], "MTU/DNS settings")
      let v4 = settings.ipv4Settings!
      let v6 = settings.ipv6Settings!
      try expect(v4.includedRoutes?.first?.destinationSubnetMask == "0.0.0.0", "IPv4 default mask")
      // LAN discovery stays on the physical network: multicast and the limited broadcast are excluded.
      try expect(v4.excludedRoutes?.map(\.destinationAddress) == ["203.0.113.1", "192.0.2.0", "224.0.0.0", "255.255.255.255"], "IPv4 exclusions")
      try expect(v4.excludedRoutes?.map(\.destinationSubnetMask) == ["255.255.255.255", "255.255.255.0", "240.0.0.0", "255.255.255.255"], "IPv4 exclusion masks")
      try expect(v6.includedRoutes?.first?.destinationNetworkPrefixLength == 32, "IPv6 included prefix")
      try expect(v6.excludedRoutes?.map(\.destinationNetworkPrefixLength) == [128, 48, 8], "IPv6 exclusions")
      try expect(v6.excludedRoutes?.last?.destinationAddress == "ff00::", "IPv6 multicast exclusion")
      // The kill switch (includeAllNetworks) keeps discovery in the tunnel.
      let blocked = try TunnelSettingsFactory.make(plan: value, excludedEndpointAddresses: ["203.0.113.1", "2001:db8::1"], keepDiscovery: true)
      try expect(blocked.ipv4Settings?.excludedRoutes?.map(\.destinationAddress) == ["203.0.113.1", "192.0.2.0"], "blocked IPv4 exclusions")
      try expect(blocked.ipv6Settings?.excludedRoutes?.map(\.destinationNetworkPrefixLength) == [128, 48], "blocked IPv6 exclusions")
      try rejects { _ = try TunnelSettingsFactory.make(plan: value, excludedEndpointAddresses: []) }
      // A custom list always carries the tunnel's DNS address and the FakeDNS ranges: without them
      // no name resolves. The IPv6 ones join a list that routes IPv6; a covered range is not repeated.
      try expect(v6.includedRoutes?.map(\.destinationAddress) == ["2001:db8::", "fc00::", "2001:2::1"], "IPv6 list lost its DNS address or FakeDNS range")
      try expect(v4.includedRoutes?.count == 1, "the default route got a second FakeDNS route")
      let narrow = try TunnelSettingsFactory.make(plan: plan(["dnsServers": ["198.18.0.1", "2001:2::1"]], settings: ["includedRoutes": ["10.0.0.0/8"]]), excludedEndpointAddresses: ["203.0.113.1"])
      try expect(!TunnelSettingsFactory.routesIPv6(includedRoutes: ["10.0.0.0/8"]), "IPv4-only routes must not claim IPv6")
      try expect(TunnelSettingsFactory.dnsServers(includedRoutes: ["10.0.0.0/8"]) == ["198.18.0.1"], "IPv4-only DNS servers")
      try expect(TunnelSettingsFactory.routesIPv6(includedRoutes: ["10.0.0.0/8", "::/0"]), "dual-stack routes must enable IPv6")
      try expect(TunnelSettingsFactory.dnsServers(includedRoutes: ["10.0.0.0/8", "::/0"]) == ["198.18.0.1", "2001:2::1"], "dual-stack DNS servers")
      try expect(narrow.ipv4Settings?.includedRoutes?.map(\.destinationAddress) == ["10.0.0.0", "198.18.0.0"], "IPv4 list lost its DNS address and FakeDNS range")
      try expect(narrow.ipv4Settings?.includedRoutes?.last?.destinationSubnetMask == "255.254.0.0" && narrow.ipv6Settings == nil, "IPv4-only list must omit ipv6Settings")
      try expect(narrow.dnsSettings?.servers == ["198.18.0.1"], "IPv4-only list must not advertise unrouted IPv6 DNS server")
      // All resolvers filtered out (IPv4-only routes with IPv6-only DNS) must be rejected, never reinstated.
      let incompatible = try plan(["dnsServers": ["2001:2::1"]], settings: ["includedRoutes": ["10.0.0.0/8"]])
      try rejects { try incompatible.validate() }
      try rejects { _ = try TunnelSettingsFactory.make(plan: incompatible, excludedEndpointAddresses: ["203.0.113.1"]) }
      // Post-exclusion IPv6 detection: excluding the only IPv6 include disables IPv6 routes, FakeDNS, and DNS.
      let splitIncluded = ["10.0.0.0/8", "2001:db8::/32"]
      let splitExcluded = ["2001:db8::/32"]
      try expect(!TunnelSettingsFactory.routesIPv6(includedRoutes: splitIncluded, excludedRoutes: splitExcluded), "excluded IPv6 route still claimed IPv6")
      try expect(TunnelSettingsFactory.dnsServers(includedRoutes: splitIncluded, excludedRoutes: splitExcluded) == ["198.18.0.1"], "excluded IPv6 route advertised IPv6 DNS")
      try expect(TunnelSettingsFactory.routed(splitIncluded, excluded: splitExcluded) == ["10.0.0.0/8", "2001:db8::/32", "198.18.0.0/15"], "excluded IPv6 route added IPv6 FakeDNS/DNS")
      // Explicit more-specific routes alongside dual-stack defaults stay installed across both address families.
      let explicitBoth = ["0.0.0.0/0", "::/0", "10.0.0.0/8", "2001:db8::/32"]
      try expect(TunnelSettingsFactory.routed(explicitBoth) == explicitBoth, "routed dropped explicit routes alongside dual-stack defaults")
      let explicitInstalled = try TunnelSettingsFactory.make(
        plan: plan(["dnsServers": ["198.18.0.1", "2001:2::1"]], settings: ["includedRoutes": explicitBoth, "excludedRoutes": []]),
        excludedEndpointAddresses: ["203.0.113.1", "2001:db8::1"]
      )
      let explicitV4 = (explicitInstalled.ipv4Settings?.includedRoutes ?? []).map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" }
      let explicitV6 = (explicitInstalled.ipv6Settings?.includedRoutes ?? []).map { "\($0.destinationAddress)/\($0.destinationNetworkPrefixLength.intValue)" }
      try expect(explicitV4 == ["0.0.0.0/0.0.0.0", "10.0.0.0/255.0.0.0"], "IPv4 explicit routes lost: \(explicitV4)")
      try expect(explicitV6 == ["::/0", "2001:db8::/32"], "IPv6 explicit routes lost: \(explicitV6)")
      let split = try TunnelSettingsFactory.make(
        plan: plan(["dnsServers": ["198.18.0.1", "2001:2::1"]], settings: ["includedRoutes": splitIncluded, "excludedRoutes": splitExcluded]),
        excludedEndpointAddresses: ["203.0.113.1"]
      )
      try expect(split.ipv6Settings == nil && split.dnsSettings?.servers == ["198.18.0.1"], "split route installed IPv6 settings or DNS")
      try expect(split.ipv4Settings?.includedRoutes?.map(\.destinationAddress) == ["10.0.0.0", "198.18.0.0"], "split route IPv4 includes")
      let splitV6DNSOnly = try plan(["dnsServers": ["2001:2::1"]], settings: ["includedRoutes": splitIncluded, "excludedRoutes": splitExcluded])
      try rejects { try splitV6DNSOnly.validate() }
      try rejects { _ = try TunnelSettingsFactory.make(plan: splitV6DNSOnly, excludedEndpointAddresses: ["203.0.113.1"]) }
      // User exclusions overlapping tunnel DNS or FakeDNS are subtracted so they cannot carve out required ranges.
      let carving = try TunnelSettingsFactory.make(
        plan: plan(["dnsServers": ["198.18.0.1", "2001:2::1"]], settings: [
          "includedRoutes": ["0.0.0.0/0", "::/0"],
          "excludedRoutes": ["198.18.0.0/15", "198.16.0.0/14", "198.18.0.1/32", "fc00::/7", "2001:2::/48"],
        ]),
        excludedEndpointAddresses: ["203.0.113.1", "2001:db8::1"]
      )
      let carvedV4 = carving.ipv4Settings?.excludedRoutes ?? []
      try expect(!carvedV4.contains { $0.destinationAddress == "198.18.0.0" || $0.destinationAddress == "198.18.0.1" }, "IPv4 exclusion carved out FakeDNS/DNS")
      try expect(carvedV4.contains { $0.destinationAddress == "198.16.0.0" && $0.destinationSubnetMask == "255.254.0.0" }, "non-overlapping IPv4 exclusion remainder lost")
      let carvedV6 = carving.ipv6Settings?.excludedRoutes ?? []
      try expect(!carvedV6.contains { $0.destinationAddress == "fc00::" && $0.destinationNetworkPrefixLength.intValue <= 18 }, "IPv6 exclusion carved out FakeDNS")
      try expect(!carvedV6.contains { $0.destinationAddress == "2001:2::" && $0.destinationNetworkPrefixLength.intValue <= 48 }, "IPv6 exclusion carved out IPv6 DNS")
      try expect(carvedV6.contains { $0.destinationAddress == "fd00::" && $0.destinationNetworkPrefixLength.intValue == 8 }, "non-overlapping ULA remainder lost")
      // Included routes completely covered by excludedRoutes must be rejected; partial cover succeeds.
      for (included, excluded) in [
        (["10.0.0.0/8"], ["10.0.0.0/8"]),
        (["10.0.0.0/8"], ["10.0.0.0/9", "10.128.0.0/9"]),
        (["0.0.0.0/0", "::/0"], ["0.0.0.0/0", "::/0"]),
      ] {
        let covered = try plan(settings: ["includedRoutes": included, "excludedRoutes": excluded])
        try rejects { _ = try TunnelSettingsFactory.make(plan: covered, excludedEndpointAddresses: ["203.0.113.1"]) }
      }
      let partial = try plan(settings: ["includedRoutes": ["10.0.0.0/8"], "excludedRoutes": ["10.0.0.0/9"]])
      try expect((try? TunnelSettingsFactory.make(plan: partial, excludedEndpointAddresses: ["203.0.113.1"])) != nil, "partial cover rejected")
      for family in ["ipv4", "ipv6"] {
        let one = try TunnelSettingsFactory.make(plan: plan(settings: ["preferredIP": family]), excludedEndpointAddresses: ["203.0.113.1", "2001:db8::1"])
        try expect(one.ipv4Settings != nil && one.ipv6Settings != nil, "preferred family still routes both families")
      }
    }

    try await checkAsync("moveOpenedConnections fences generations and quiesces across rapid stop/start") {
      final class State: @unchecked Sendable {
        let lock = NSLock()
        var invocations = 0
        var firstEntered = false
        var firstCompleted = false
        let releaseFirst = DispatchSemaphore(value: 0)
      }
      let state = State()
      let coordinator = MoveOpenedCoordinator {
        let index: Int = state.lock.withLock {
          state.invocations += 1
          return state.invocations
        }
        if index == 1 {
          state.lock.withLock { state.firstEntered = true }
          state.releaseFirst.wait()
          state.lock.withLock { state.firstCompleted = true }
        }
      }
      coordinator.activate()
      let pass1 = Task { await coordinator.run() }
      for _ in 0..<200 where !state.lock.withLock({ state.firstEntered }) {
        try await Task.sleep(for: .milliseconds(10))
      }
      try expect(state.lock.withLock { state.firstEntered }, "first moveOpenedConnections pass did not start")
      // Queue a second gen-1 pass while pass1 is executing on the serial queue.
      let pass2 = Task { await coordinator.run() }
      try await Task.sleep(for: .milliseconds(30))
      // Begin teardown quiesce concurrently; it must wait for pass1 and skip queued pass2.
      let quiesce = Task { await coordinator.invalidateAndQuiesce() }
      try await Task.sleep(for: .milliseconds(30))
      try expect(state.lock.withLock { state.firstEntered && !state.firstCompleted }, "quiesce returned before in-flight pass completed")
      state.releaseFirst.signal()
      let firstDrained = await quiesce.value
      try expect(firstDrained, "in-flight pass should drain before timeout")
      await pass1.value
      await pass2.value
      try expect(state.lock.withLock { state.firstCompleted && state.invocations == 1 }, "queued gen-1 pass ran after stop invalidation")

      // Rapid restart activates gen-2: stale caller predicate must be skipped, fresh gen-2 pass must run.
      coordinator.activate()
      await coordinator.run(shouldRun: { false })
      try expect(state.lock.withLock { state.invocations == 1 }, "stale provider generation executed against gen-2")
      await coordinator.run(shouldRun: { true })
      try expect(state.lock.withLock { state.invocations == 2 }, "gen-2 moveOpenedConnections pass did not execute")

      // Bounded quiesce: a stalled native moveOpenedConnections call must not hang stopTunnel past timeout,
      // queued passes remain fenced, and a failing stopCore restores activation when the core was running.
      final class StallState: @unchecked Sendable {
        let lock = NSLock()
        var invocations = 0
        var entered = false
        let release = DispatchSemaphore(value: 0)
      }
      let stall = StallState()
      let stalledCoordinator = MoveOpenedCoordinator {
        let n: Int = stall.lock.withLock {
          stall.invocations += 1
          return stall.invocations
        }
        if n == 1 {
          stall.lock.withLock { stall.entered = true }
          stall.release.wait()
        }
      }
      stalledCoordinator.activate()
      let hungPass = Task { await stalledCoordinator.run() }
      for _ in 0..<200 where !stall.lock.withLock({ stall.entered }) {
        try await Task.sleep(for: .milliseconds(10))
      }
      try expect(stall.lock.withLock { stall.entered }, "stalled pass did not start")
      let queuedBehindHang = Task { await stalledCoordinator.run() }
      try await Task.sleep(for: .milliseconds(20))
      let started = ProcessInfo.processInfo.systemUptime
      let drained = await stalledCoordinator.invalidateAndQuiesce(timeout: .milliseconds(60))
      let elapsed = ProcessInfo.processInfo.systemUptime - started
      try expect(!drained, "stalled pass unexpectedly reported drained")
      try expect(elapsed < 1.0, "quiesce hung past bounded timeout: \(elapsed)")
      stall.release.signal()
      await hungPass.value
      await queuedBehindHang.value
      try expect(stall.lock.withLock { stall.invocations == 1 }, "queued pass behind stalled call ran after invalidation")

      // When stopCore fails on a running core, stopQuiescing rethrows AND restores coordinator activation.
      enum StopBoom: Error { case failed }
      stalledCoordinator.activate()
      var caught = false
      do {
        try await stalledCoordinator.stopQuiescing(wasRunning: true, timeout: .milliseconds(60)) {
          throw StopBoom.failed
        }
      } catch StopBoom.failed {
        caught = true
      }
      try expect(caught, "stopQuiescing swallowed stopCore failure")
      await stalledCoordinator.run()
      try expect(stall.lock.withLock { stall.invocations == 2 }, "failed stop did not restore MoveOpenedCoordinator activation")

      // When stopCore fails on a core that was not running, activation stays inactive.
      _ = await stalledCoordinator.invalidateAndQuiesce(timeout: .milliseconds(60))
      do {
        try await stalledCoordinator.stopQuiescing(wasRunning: false, timeout: .milliseconds(60)) {
          throw StopBoom.failed
        }
      } catch StopBoom.failed {}
      await stalledCoordinator.run()
      try expect(stall.lock.withLock { stall.invocations == 2 }, "failed stop activated coordinator when core was not running")
    }

    // elarni-cli accepts a single check target; its timeouts alone must count.
    try check("one check target is enough to fail over") {
      var configuration = AutomationConfiguration(policy: .orderedFallback, targets: [
        .init(id: "a", url: "https://a.example/", expectedStatus: 204, expectedBody: "")])
      try expect(configuration.endpointFailureTimeouts == 1, "one target")
      configuration.targets.append(.init(id: "b", url: "https://b.example/", expectedStatus: 204, expectedBody: ""))
      try expect(configuration.endpointFailureTimeouts == 2, "two independent targets")
      configuration.policy = .fixed
      try expect(configuration.endpointFailureTimeouts == 1, "fixed policy")
    }

    // A server that worked and now refuses or resets connections is down, as one that times out
    // is. Failover never left it: only timeouts counted.
    try check("a refused request counts against a server that passed before") {
      let counts = AutomationConfiguration.countsAgainstServer
      for code in ["failed", "eof", "unexpected_eof", "closed_pipe"] {
        try expect(counts(code, "target_request", true, false), code)
        // It may be rejecting the credentials, which a restart of the same server does not fix.
        try expect(!counts(code, "target_request", false, false), code + " on a server that never passed")
        try expect(!counts(code, "instance_start", true, true), code + " before the request")
      }
      try expect(counts("timeout", "target_request", false, false) && counts("timeout", nil, false, false), "timeouts always count")
      try expect(!counts("target_dns_failed", "target_dns", true, true) && !counts(nil, nil, true, true), "other failures")
    }

    // A server that was already down at Connect, or stopped before its first check passed, was
    // never left while a backup was allowed.
    try check("a refused request on a server that never passed counts when another server can take over") {
      let counts = AutomationConfiguration.countsAgainstServer
      for code in ["failed", "eof", "unexpected_eof", "closed_pipe"] {
        try expect(counts(code, "target_request", false, true), code)
      }
      try expect(!counts("target_dns_failed", "target_dns", false, true), "a failed target lookup")
    }

    try check("automation thresholds and retry deadlines are bounded") {
      var policy = AutomationPolicy()
      policy.pathChanged("wifi", available: true, now: 0)
      try expect(!policy.failedHealth(.endpointFailure) && !policy.failedHealth(.endpointFailure), "early failover")
      try expect(!policy.failedHealth(.providerFailure), "provider failure triggered endpoint failover")
      try expect(!policy.failedHealth(.endpointFailure) && !policy.failedHealth(.endpointFailure) && policy.failedHealth(.endpointFailure), "endpoint threshold")
      var now = 0.0
      for delay in [1.0, 2, 4, 8, 16, 30] {
        let due = policy.scheduleRetry(now: now, jitter: 0)!
        try expect(due == now + delay, "retry backoff")
        try expect(!policy.beginRetry(now: due - 0.001), "retry before due")
        try expect(policy.beginRetry(now: due), "retry at due")
        now = due
      }
      try expect(policy.scheduleRetry(now: now, jitter: 0) == nil && policy.episode.exhausted, "attempt budget")
      policy.rearm(now: 0)
      _ = policy.scheduleRetry(now: 0, jitter: 0)
      try expect(!policy.beginRetry(now: 120) && policy.episode.exhausted, "episode deadline")
      for (jitter, delay) in [(-100.0, 0.8), (100.0, 1.2)] {
        policy.rearm(now: 0)
        try expect(policy.scheduleRetry(now: 0, jitter: jitter) == delay, "jitter clamping")
      }
    }

    try check("a sampled probe keeps the timeout for its warm-up and each sample") {
      // Three probes of a candidate gave each request its own timeout; one probe now times
      // the round's samples after a warm-up, and a round starts it only when all of them fit.
      try expect(AutomationPolicy.roundSamples == 3, "round sample count")
      try expect(AutomationPolicy.probeSeconds(timeout: 5, samples: 0) == 5, "a single probe's time")
      try expect(AutomationPolicy.probeSeconds(timeout: 5, samples: 3) == 20, "a sampled probe got one timeout for all its requests")
      try expect(AutomationPolicy.probeFits(now: 39.5, deadline: 60, timeout: 5, samples: 3), "a probe with slack did not fit")
      try expect(!AutomationPolicy.probeFits(now: 40.0, deadline: 60, timeout: 5, samples: 3), "a probe past the deadline still fit")
      try expect(AutomationPolicy.probeFits(now: 100, deadline: nil, timeout: 5, samples: 3), "an unbounded probe did not fit")
    }

    try check("a round cut short starts the next one at its first unmeasured server") {
      var policy = AutomationPolicy()
      let nodes = (0..<12).map { "n\($0)" }
      try expect(policy.round(nodes: nodes, current: "n0", now: 0) == Array(nodes.prefix(10)), "first round")
      // The deadline left n4 and the servers after it unmeasured.
      policy.roundStopped("n4")
      try expect(policy.round(nodes: nodes, current: "n0", now: 0) == ["n0"] + Array(nodes[4...]) + ["n1"],
        "the next round skipped the servers the deadline left unmeasured")
      try expect(policy.round(nodes: nodes, current: "n0", now: 0)[1] == "n2", "a full round did not move past itself")
    }

    try check("automation invalidates stale measurements without renewing interrupted budget") {
      var policy = AutomationPolicy()
      policy.pathChanged("wifi", available: true, now: 0)
      policy.record(node: "a", reference: "r1", samples: [30, 10, 20], now: 1)
      try expect(policy.score(node: "a", reference: "r1", now: 2) == 20, "median score")
      policy.record(node: "closed", reference: "r1", samples: [24], now: 1)
      try expect(policy.score(node: "closed", reference: "r1", now: 2) == 24, "a server that closes after one request lost its score")
      try expect(policy.score(node: "a", reference: "r2", now: 2) == nil && policy.score(node: "a", reference: "r1", now: 301) == nil, "stale measurement accepted")
      let due = policy.scheduleRetry(now: 2, jitter: 0)
      let epoch = policy.epoch
      policy.pathChanged("ethernet", available: true, now: 2)
      try expect(policy.epoch != epoch && policy.measurements.isEmpty && policy.retryAt == due, "path invalidation renewed budget")
      policy.sleepChanged(true, now: 2)
      try expect(!policy.beginRetry(now: 3), "retry while asleep")
      policy.sleepChanged(false, now: 3)
      try expect(policy.retryAt == due && policy.episode.interrupted, "wake renewed episode")
      let saved = try JSONDecoder().decode(AutomationPolicy.Episode.self, from: JSONEncoder().encode(policy.episode))
      var restored = AutomationPolicy(savedEpisode: saved)
      restored.pathChanged("wifi", available: true, now: 0)
      try expect(restored.episode.exhausted && restored.scheduleRetry(now: 0, jitter: 0) == nil, "relaunch renewed budget")
      policy.stop()
      try expect(policy.retryAt == nil && policy.measurements.isEmpty, "stop retained work")
    }

    // As on Windows, Linux and Android (test/windows_automation_test.dart): a spent episode starts over by itself.
    try check("unattended retry waits past the SNI freeze, longer each time, and honors manual stop") {
      var policy = AutomationPolicy(savedEpisode: .init(attempts: 6))
      policy.pathChanged("ethernet", available: true, now: 0)
      // TSPU freezes an SNI for about 120 s after a burst of handshakes.
      var now = 0.0
      for wait in [150.0, 300, 600, 600] {
        try expect(!policy.rearmUnattended(now: now, intent: true), "re-armed before the wait")
        try expect(!policy.rearmUnattended(now: now + wait - 1, intent: true) && policy.episode.exhausted,
                   "re-armed before \(wait) s")
        try expect(policy.rearmUnattended(now: now + wait, intent: true), "no re-arm after \(wait) s")
        try expect(!policy.episode.exhausted && policy.episode.attempts == 0 && policy.healthAt == now + wait,
                   "re-arm left the spent episode")
        now += wait
        // The next episode fails too.
        policy.expireEpisode()
      }
      // A passing check starts the waits over.
      policy.healthy(now: now, jitter: 0)
      policy.expireEpisode()
      try expect(!policy.rearmUnattended(now: now, intent: true) && policy.rearmUnattended(now: now + 150, intent: true),
                 "a passing check kept the longer wait")
      now += 150
      try expect(policy.scheduleRetry(now: now, jitter: 0) == now + 1, "a re-armed episode has no fresh budget")
      policy.expireEpisode()
      try expect(!policy.rearmUnattended(now: now + 40, intent: true), "re-armed at once")
      // Without the intent to be connected the wait starts again.
      try expect(!policy.rearmUnattended(now: now + 340, intent: false), "re-armed without intent")
      try expect(!policy.rearmUnattended(now: now + 340, intent: true) && policy.rearmUnattended(now: now + 640, intent: true),
                 "the wait kept counting while the intent was gone")
      policy.expireEpisode()
      policy.stop()
      try expect(!policy.rearmUnattended(now: 2000, intent: true) && policy.retryAt == nil && !policy.episode.exhausted,
                 "stop left an episode to re-arm")
      // An episode a relaunch found interrupted starts over after the first wait, not never.
      var relaunched = AutomationPolicy(savedEpisode: .init(attempts: 0, interrupted: true))
      relaunched.pathChanged("wifi", available: true, now: 10)
      try expect(relaunched.episode.exhausted && relaunched.scheduleRetry(now: 10, jitter: 0) == nil, "relaunch renewed budget")
      try expect(!relaunched.rearmUnattended(now: 10, intent: true) && relaunched.rearmUnattended(now: 160, intent: true),
                 "an interrupted episode never re-armed")
      // Asleep, an exhausted episode waits.
      var sleeping = AutomationPolicy(savedEpisode: .init(attempts: 6))
      sleeping.pathChanged("wifi", available: true, now: 0)
      sleeping.sleepChanged(true, now: 0)
      try expect(!sleeping.rearmUnattended(now: 1000, intent: true), "re-armed while asleep")
    }

    try check("a network that returns starts a new episode; an address change keeps it") {
      var policy = AutomationPolicy()
      policy.pathChanged("1:10.0.0.2", available: true, now: 0)
      _ = policy.scheduleRetry(now: 0, jitter: 0)
      try expect(policy.beginRetry(now: 1), "first retry")
      policy.pathChanged("1:10.0.0.3", available: true, now: 2)
      try expect(policy.episode.attempts == 1, "a flapping link renewed the budget")
      var now = 3.0
      for _ in 0..<10 where !policy.episode.exhausted {
        guard let due = policy.scheduleRetry(now: now, jitter: 0) else { break }
        now = due
        _ = policy.beginRetry(now: now)
      }
      try expect(policy.episode.exhausted, "the episode never ran out")
      policy.pathChanged("1:10.0.0.4", available: true, now: 100)
      try expect(policy.episode.exhausted, "an address change renewed a spent episode")
      policy.pathChanged("", available: false, now: 200)
      try expect(!policy.online, "the network did not go")
      policy.pathChanged("1:10.0.0.3", available: true, now: 900)
      try expect(!policy.episode.exhausted && policy.episode.attempts == 0 && policy.retryAt == nil && policy.healthAt == 900,
                 "a network that came back left the spent episode")
    }

    try check("a core that stopped by itself restarts at most twice in ten minutes") {
      var budget = CoreRestartBudget()
      try expect(budget.allows(now: 0) && budget.take(now: 0), "first restart refused")
      try expect(budget.take(now: 300), "second restart refused")
      try expect(!budget.allows(now: 599) && !budget.take(now: 599), "a third restart within ten minutes")
      // Ten minutes after a restart it no longer counts.
      try expect(budget.allows(now: 600) && budget.take(now: 600), "the first restart never expired")
      try expect(!budget.take(now: 899) && budget.take(now: 900), "the second restart expired early or never")
      // Persisted budget survives relaunch, prunes expired entries, and ignores future timestamps.
      let suite = "elarni-budget-\(UUID().uuidString)"
      let defaults = UserDefaults(suiteName: suite)!
      defer { defaults.removePersistentDomain(forName: suite) }
      var persisted = CoreRestartBudget()
      try expect(persisted.take(now: 1_000) && persisted.take(now: 1_200), "persisted budget initial slots")
      persisted.save(to: defaults, now: 1_200)
      let reloaded = CoreRestartBudget(defaults: defaults, now: 1_500)
      try expect(!reloaded.allows(now: 1_500), "relaunch cleared the ten-minute restart budget")
      let aged = CoreRestartBudget(defaults: defaults, now: 1_600)
      try expect(aged.allows(now: 1_600), "expired persisted restart did not free a slot")
      defaults.set([9_999.0], forKey: CoreRestartBudget.bridgeRestartsKey)
      let clamped = CoreRestartBudget(defaults: defaults, now: 1_500)
      try expect(clamped.allows(now: 1_500), "future timestamp blocked restart budget")
      // The provider's own failure states, as the iPhone app reads them; a switch in progress is not one.
      for state in ["protectedFailure", "quarantinedFailClosed"] {
        try expect(CoreRestartBudget.coreFailed(["state": state]), state)
      }
      try expect(CoreRestartBudget.coreFailed(["state": "connected", "resourceRecoveryRequired": true]), "a failed packet bridge")
      try expect(CoreRestartBudget.coreFailed(["state": "protectedFailure", "bridgeLost": true])
        && CoreRestartBudget.bridgeLost(["state": "protectedFailure", "bridgeLost": true]), "bridgeLost flag")
      try expect(!CoreRestartBudget.bridgeLost(["state": "quarantinedFailClosed", "bridgeLost": true]),
        "quarantinedFailClosed must not be treated as a recoverable bridge loss")
      try expect(!CoreRestartBudget.bridgeLost(["state": "protectedFailure", "bridgeLost": false]),
        "core-only protectedFailure counted as bridge loss")
      for state in ["reasserting", "connected", "connecting", "disconnecting"] {
        try expect(!CoreRestartBudget.coreFailed(["state": state, "resourceRecoveryRequired": false]), state + " counted as failed")
      }
      try expect(!CoreRestartBudget.coreFailed([:]), "an unanswered provider counted as failed")
    }

    try check("automatic selection requires a measured improvement and respects cooldown") {
      var policy = AutomationPolicy()
      let scores = ["a": 100.0, "b": 81.0]
      try expect(policy.choose(policy: .lowestLatency, order: ["a", "b"], current: "a", scores: scores, healthy: true, now: 0) == "a", "insufficient improvement switched")
      try expect(policy.choose(policy: .lowestLatency, order: ["a", "b"], current: "a", scores: ["a": 100, "b": 80], healthy: true, now: 0) == "b", "threshold improvement rejected")
      policy.switched(now: 0)
      try expect(policy.choose(policy: .lowestLatency, order: ["a", "b"], current: "a", scores: ["a": 100, "b": 20], healthy: true, now: 59) == "a", "switch cooldown")
      try expect(policy.choose(policy: .orderedFallback, order: ["a", "b"], current: "b", scores: scores, healthy: true, now: 100) == "b", "healthy ordered node churn")
      try expect(policy.choose(policy: .orderedFallback, order: ["a", "b"], current: "b", scores: scores, healthy: false, now: 100) == "a", "ordered fallback")
      try expect(policy.choose(policy: .fixed, order: ["a", "b"], current: "a", scores: ["b": 20], healthy: false, now: 100) == nil, "fixed policy selected another node")
    }
    try check("outage candidates require explicit permission but no cached measurement") {
      var policy = AutomationPolicy()
      try expect(policy.recoveryCandidates(policy: .fixed, order: ["a", "b"], current: "a", now: 0).isEmpty, "fixed selection escaped")
      try expect(policy.recoveryCandidates(policy: .orderedFallback, order: ["a", "b", "c"], current: "a", now: 0) == ["b", "c"], "cold fallback unavailable")
      policy.record(node: "b", reference: "old", samples: [10, 10, 10], now: 0)
      try expect(policy.recoveryCandidates(policy: .orderedFallback, order: ["a", "b"], current: "a", now: 301) == ["b"], "expired score blocked a permitted trial")
      policy.reject(node: "b", transient: true, now: 301)
      policy.reject(node: "c", transient: false, now: 301)
      try expect(policy.recoveryCandidates(policy: .orderedFallback, order: ["a", "b", "c"], current: "a", now: 302).isEmpty, "candidate cooldown/invalid rejection lost")
    }
    try check("recovery tries TCP 443 first after a UDP or other-port failure, and Russian entries in whitelist mode") {
      func server(_ protocolName: String, _ port: Any, network: String = "tcp", alpn: [String]? = nil) -> [String: Any] {
        var stream: [String: Any] = ["network": network, "security": "tls"]
        if let alpn { stream["tlsSettings"] = ["alpn": alpn] }
        let endpoint: [String: Any] = ["address": "server.test", "port": port]
        return ["protocol": protocolName, "streamSettings": stream,
                "settings": protocolName == "vless" ? ["vnext": [endpoint]] : ["servers": [endpoint]]]
      }
      try expect(AutomationPolicy.tcp443(server("vless", 443)), "TCP 443 not recognized")
      try expect(AutomationPolicy.tcp443(server("vless", "443", network: "ws")), "WebSocket on 443 not recognized")
      try expect(AutomationPolicy.tcp443(["outbounds": [server("trojan", 443, network: "xhttp")]]), "a profile's first outbound was ignored")
      try expect(!AutomationPolicy.tcp443(server("vless", 8443)), "another port counted as 443")
      try expect(!AutomationPolicy.tcp443(server("hysteria", 443, network: "hysteria")), "Hysteria counted as TCP")
      try expect(!AutomationPolicy.tcp443(["protocol": "shadowquic", "settings": ["address": "server.test", "port": 443] as [String: Any]]),
                 "ShadowQUIC counted as TCP")
      try expect(!AutomationPolicy.tcp443(server("vless", 443, network: "kcp")), "mKCP counted as TCP")
      try expect(!AutomationPolicy.tcp443(server("vless", 443, network: "xhttp", alpn: ["h3"])), "HTTP/3 counted as TCP")
      try expect(!AutomationPolicy.tcp443([:]), "an empty outbound counted as TCP 443")
      var policy = AutomationPolicy()
      let order = ["a", "b", "c", "d", "e"], tcp: Set = ["c", "e"], russia: Set = ["d"]
      try expect(policy.recoveryOrder(order, current: "a", tcp443: tcp, russianEntry: russia) == ["c", "e", "a", "b", "d"], "TCP 443 not first after a UDP failure")
      try expect(policy.recoveryOrder(order, current: "c", tcp443: tcp, russianEntry: russia) == order, "order changed after a TCP 443 failure")
      policy.observe(node: "a", passed: false, russianEntry: false)
      policy.observe(node: "d", passed: true, russianEntry: true)
      try expect(!policy.whitelist, "one foreign server down was taken for a whitelist")
      policy.observe(node: "b", passed: false, russianEntry: false)
      policy.observe(node: "d", passed: true, russianEntry: true)
      try expect(policy.whitelist, "whitelist mode not detected")
      try expect(policy.recoveryOrder(order, current: "c", tcp443: tcp, russianEntry: russia) == ["d", "a", "b", "c", "e"], "Russian entry not first in whitelist mode")
      try expect(policy.recoveryOrder(order, current: "a", tcp443: tcp, russianEntry: russia) == ["d", "c", "e", "a", "b"], "whitelist and TCP 443 order combined wrongly")
      policy.observe(node: "c", passed: true, russianEntry: false)
      try expect(!policy.whitelist, "a foreign pass did not end whitelist mode")
      policy.observe(node: "a", passed: false, russianEntry: false)
      policy.observe(node: "d", passed: true, russianEntry: true)
      try expect(!policy.whitelist, "failures from before a foreign pass still counted")
      // Saved configurations from before the field still decode, and the field names allowed servers only.
      var configuration = try JSONDecoder().decode(AutomationConfiguration.self, from: Data(#"{"schemaVersion":1,"enabled":false,"policy":"fixed","subscriptionID":"","nodeIDs":["a"],"targets":[]}"#.utf8))
      try configuration.validate()
      configuration.russianEntryNodeIDs = ["b"]
      do { try configuration.validate(); throw Failure(message: "a Russian entry outside the allowed servers was accepted") }
      catch AutomationFailure.invalidConfiguration {}
    }
    try check("recovery_decisions.json replays through live Rust FFI and rejects unsupported schemaVersion") {
      let fixturePath = "native/elarni-domain/tests/fixtures/recovery_decisions.json"
      let raw = try Data(contentsOf: URL(fileURLWithPath: fixturePath))
      let doc = try JSONSerialization.jsonObject(with: raw) as? [String: Any]
      try expect(doc?["schemaVersion"] as? Int == 1, "fixture schemaVersion")
      let cases = doc?["cases"] as? [[String: Any]] ?? []
      try expect(cases.count >= 60, "expected >= 60 golden cases, got \(cases.count)")
      var opCounts: [String: Int] = [:]
      for entry in cases {
        let name = entry["name"] as? String ?? "unnamed"
        let payload = entry["payload"] as? [String: Any] ?? [:]
        let expected = entry["response"] as? [String: Any] ?? [:]
        let op = payload["op"] as? String ?? ""
        opCounts[op, default: 0] += 1
        let actual = try RecoveryDecisionBridge.call(payload)
        try expect(NSDictionary(dictionary: actual).isEqual(to: expected), "mismatch on \(name): got \(actual), want \(expected)")
      }
      for op in ["round", "observe", "recoveryOrder", "recoveryCandidates", "choose", "tcp443", "planEditor", "failoverPlan"] {
        try expect((opCounts[op] ?? 0) >= 3, "missing coverage for \(op)")
      }
      for badJSON in [#"{"schemaVersion":2,"tcp443":true}"#, #"{"schemaVersion":0,"tcp443":true}"#, #"{"tcp443":true}"#] {
        let bytes = Array(badJSON.utf8)
        let badHooks = DomainBridge.Hooks(
          abiVersion: { DomainBridge.expectedABIVersion },
          handleNew: { OpaquePointer(bitPattern: 0x1000) },
          handleFree: { _ in },
          request: { _, _, _, out in
            let ptr = UnsafeMutablePointer<UInt8>.allocate(capacity: max(bytes.count, 1))
            bytes.withUnsafeBufferPointer { ptr.initialize(from: $0.baseAddress!, count: bytes.count) }
            out = DomainBridge.OutputBuffer(data: ptr, len: bytes.count, capacity: max(bytes.count, 1))
            return DomainBridge.okStatus
          },
          bufferFree: { $0.data?.deallocate() }
        )
        do {
          _ = try RecoveryDecisionBridge.call(["op": "tcp443", "config": [:]], hooks: badHooks)
          throw Failure(message: "accepted invalid schemaVersion payload: \(badJSON)")
        } catch RecoveryDecisionBridge.Failure.invalidSchemaVersion {}
      }
    }
    try check("recovery_lifecycle.json replays through live Rust FFI, rejects unsupported schemaVersion, and enforces Apple lifecycle invariants") {
      let fixturePath = "native/elarni-domain/tests/fixtures/recovery_lifecycle.json"
      let raw = try Data(contentsOf: URL(fileURLWithPath: fixturePath))
      let doc = try JSONSerialization.jsonObject(with: raw) as? [String: Any]
      try expect(doc?["schemaVersion"] as? Int == 1, "lifecycle fixture schemaVersion")
      let cases = doc?["cases"] as? [[String: Any]] ?? []
      try expect(cases.count >= 35, "expected >= 35 golden lifecycle cases, got \(cases.count)")
      var opCounts: [String: Int] = [:]
      for entry in cases {
        let name = entry["name"] as? String ?? "unnamed"
        let payload = entry["payload"] as? [String: Any] ?? [:]
        let expected = entry["response"] as? [String: Any] ?? [:]
        let op = payload["op"] as? String ?? ""
        opCounts[op, default: 0] += 1
        let actual = try RecoveryLifecycleBridge.call(payload)
        try expect(NSDictionary(dictionary: actual).isEqual(to: expected), "mismatch on \(name): got \(actual), want \(expected)")
      }
      for op in ["scheduleRetry", "beginRetry", "classifyHealth", "transition"] {
        try expect((opCounts[op] ?? 0) >= 5, "missing lifecycle coverage for \(op)")
      }
      for badJSON in [#"{"schemaVersion":2,"state":{}}"#, #"{"schemaVersion":0,"state":{}}"#, #"{"schemaVersion":1.5,"state":{}}"#, #"{"schemaVersion":true,"state":{}}"#, #"{"schemaVersion":"1","state":{}}"#, #"{"state":{}}"#] {
        let bytes = Array(badJSON.utf8)
        let badHooks = DomainBridge.Hooks(
          abiVersion: { DomainBridge.expectedABIVersion },
          handleNew: { OpaquePointer(bitPattern: 0x1000) },
          handleFree: { _ in },
          request: { _, _, _, out in
            let ptr = UnsafeMutablePointer<UInt8>.allocate(capacity: max(bytes.count, 1))
            bytes.withUnsafeBufferPointer { ptr.initialize(from: $0.baseAddress!, count: bytes.count) }
            out = DomainBridge.OutputBuffer(data: ptr, len: bytes.count, capacity: max(bytes.count, 1))
            return DomainBridge.okStatus
          },
          bufferFree: { $0.data?.deallocate() }
        )
        do {
          _ = try RecoveryLifecycleBridge.call(["op": "transition"], hooks: badHooks)
          throw Failure(message: "accepted invalid lifecycle schemaVersion payload: \(badJSON)")
        } catch RecoveryLifecycleBridge.Failure.invalidSchemaVersion {}
      }

      // Replay Stop during reconnect, stale completions, coreSwitch at-most-one-switch, and stalls.
      var policy = AutomationPolicy()
      _ = policy.pathChanged("wifi", available: true, now: 0)
      try expect(policy.scheduleRetry(now: 0, jitter: -1.0) == 0.8, "first retry with the lowest jitter is not 0.8 s")
      let beforeStop = policy.epoch
      policy.stop()
      try expect(policy.epoch > beforeStop && policy.retryAt == nil, "stop did not invalidate epoch")
      let stale = policy.acceptCompletion(epoch: beforeStop, now: 1, intent: false)
      try expect(!stale.accepted && !stale.allowSwitch, "stale completion after stop was accepted")
      policy.rearm(now: 10)
      let liveEpoch = policy.epoch
      let first = policy.acceptCompletion(epoch: liveEpoch, now: 11, switchCountInEvent: 0)
      let second = policy.acceptCompletion(epoch: liveEpoch, now: 11, switchCountInEvent: 1)
      try expect(first.accepted && first.allowSwitch && second.accepted && !second.allowSwitch, "at-most-one-switch violated on completion")
      try expect(policy.coreSwitch(now: 12, switchCountInEvent: 0) && !policy.coreSwitch(now: 12, switchCountInEvent: 1), "at-most-one-switch violated on coreSwitch")
      try expect(policy.switched(now: 13, switchCountInEvent: 0) && !policy.switched(now: 13, switchCountInEvent: 1), "switched did not propagate allowSwitch")
      try expect(policy.followed(now: 14, switchCountInEvent: 0) && !policy.followed(now: 14, switchCountInEvent: 1), "followed did not propagate allowSwitch")
      try expect(!policy.classifyHealth("stall", now: 15, healthInterval: 0) && !policy.classifyHealth("stall", now: 20, healthInterval: 0) && policy.classifyHealth("stall", now: 25, healthInterval: 0), "3 consecutive stalls did not trigger recovery")

      // Negative restored attempts are sanitized and Stop still clears episode & bumps epoch when the bridge rejects.
      var badEp = AutomationPolicy.Episode(schemaVersion: 1, attempts: -1, exhausted: false, interrupted: false)
      var sanitized = AutomationPolicy(savedEpisode: badEp)
      try expect(sanitized.episode.attempts == 0, "negative saved attempts were not sanitized")
      _ = sanitized.pathChanged("wifi", available: true, now: 0)
      _ = sanitized.scheduleRetry(now: 0, jitter: 0)
      let failHooks = DomainBridge.Hooks(
        abiVersion: { DomainBridge.expectedABIVersion },
        handleNew: { OpaquePointer(bitPattern: 0x1000) },
        handleFree: { _ in },
        request: { _, _, _, _ in 1 },
        bufferFree: { _ in }
      )
      sanitized.domainHooks = failHooks
      let epochBeforeFailStop = sanitized.epoch
      sanitized.stop()
      try expect(sanitized.epoch > epochBeforeFailStop && sanitized.retryAt == nil && sanitized.healthAt == nil && sanitized.episode.attempts == 0, "stop failed to invalidate state when lifecycle bridge rejected")
      badEp.attempts = 0
      _ = badEp
    }
    try check("a check page's scheme counts in either case") {
      for url in ["https://example.com/ok", "HTTPS://example.com/ok", "Http://example.com/ok"] {
        try AutomationConfiguration.Target(id: "t1", url: url, expectedStatus: 204, expectedBody: "").validate()
      }
      try rejects { try AutomationConfiguration.Target(id: "t1", url: "FTP://example.com/ok", expectedStatus: 204, expectedBody: "").validate() }
    }
    try check("shared AutomationConfiguration.afterManualChoice handles disabled, fixed, and reordered backups") {
      let target = AutomationConfiguration.Target(id: "t1", url: "https://www.gstatic.com/generate_204", expectedStatus: 204, expectedBody: "")
      let disabled = AutomationConfiguration(enabled: false, policy: .orderedFallback, subscriptionID: "s1", nodeIDs: ["a", "b"], targets: [target], russianEntryNodeIDs: ["b"])
      try expect(disabled.afterManualChoice(nodeID: "c", subscriptionID: "s2") == disabled, "disabled recovery changed on manual choice")

      let fixed = AutomationConfiguration(enabled: true, policy: .fixed, subscriptionID: "s1", nodeIDs: ["a", "b"], targets: [target], russianEntryNodeIDs: ["a", "b"])
      let fixedNext = fixed.afterManualChoice(nodeID: "c", subscriptionID: "s2")
      try expect(fixedNext.nodeIDs == ["c"] && fixedNext.subscriptionID == "s2" && fixedNext.russianEntryNodeIDs == [], "fixed afterManualChoice failed")
      try fixedNext.validate()

      let ordered = AutomationConfiguration(enabled: true, policy: .orderedFallback, subscriptionID: "s1", nodeIDs: ["a", "c", "b"], targets: [target], russianEntryNodeIDs: ["c", "b"])
      let promoted = ordered.afterManualChoice(nodeID: "b", subscriptionID: "s2")
      try expect(promoted.nodeIDs == ["b", "a", "c"] && promoted.subscriptionID == "s2" && promoted.russianEntryNodeIDs == ["c", "b"], "reordered backup list lost order")
      try promoted.validate()

      let added = ordered.afterManualChoice(nodeID: "d", subscriptionID: "s3")
      try expect(added.nodeIDs == ["d", "a", "c", "b"] && added.subscriptionID == "s3", "new manual server dropped backups")
      try added.validate()

      let huge = AutomationConfiguration(enabled: true, policy: .lowestLatency, subscriptionID: "s1", nodeIDs: (0..<1005).map { "n\($0)" }, targets: [target])
      try expect(huge.afterManualChoice(nodeID: "fresh", subscriptionID: "s2").nodeIDs.count == 1000, "afterManualChoice did not cap at 1000 nodes")
    }
    try check("backup isolation, per-backup routing rules, and address preference parity match Rust compiler") {
      func vless(_ host: String) -> [String: Any] {
        ["outbounds": [[
          "protocol": "vless", "tag": "proxy",
          "settings": ["vnext": [["address": host, "port": 443, "users": [["id": "11111111-1111-1111-1111-111111111111", "encryption": "none"]]]]],
          "streamSettings": ["network": "tcp", "security": "tls"],
        ]]]
      }
      let primaryRoutes: [String: Any] = ["rules": [["action": "direct", "domains": ["full:primary.example"], "ips": [] as [String]]], "dnsServers": ["1.1.1.1"]]
      let backupRoutes: [String: Any] = ["rules": [["action": "block", "domains": ["full:backup-only.example"], "ips": [] as [String]]], "dnsServers": ["8.8.8.8"]]
      let compileReply = try DomainBridge.request("compileProfile", payload: [
        "profile": vless("primary.example"),
        "routes": primaryRoutes,
        "socksPort": 10808,
        "runtime": [
          "failoverCandidates": [
            ["server": vless("backup-ruled.example"), "routes": backupRoutes, "sameGeofiles": true],
            ["server": ["outbounds": [["protocol": "unsupported-proto"]]], "sameGeofiles": true],
            ["server": vless("backup-offline.example"), "routes": primaryRoutes, "sameGeofiles": true],
          ],
        ],
      ])
      try expect(compileReply.status == DomainBridge.okStatus, "compileProfile failed")
      guard let compiledObj = compileReply.jsonObject(),
            let configJSON = compiledObj["configUtf8"] as? String,
            let config = (try JSONSerialization.jsonObject(with: Data(configJSON.utf8))) as? [String: Any] else {
        throw Failure(message: "compileProfile response missing configUtf8")
      }
      let epReply = try DomainBridge.request("profileEndpoints", payload: ["config": config])
      let endpoints = (epReply.jsonObject()?["endpoints"] as? [[String: Any]]) ?? []
      var resolved: [String: String] = [:], unavailable: [String] = []
      for ep in endpoints {
        let host = ep["host"] as? String ?? "", path = ep["addressPath"] as? String ?? ""
        if host == "backup-offline.example" { unavailable.append(path) }
        else if host == "primary.example" { resolved[path] = "192.0.2.1" }
        else if host == "backup-ruled.example" { resolved[path] = "192.0.2.2" }
      }
      let prepReply = try DomainBridge.request("prepareConfig", payload: [
        "config": config, "resolved": resolved, "unavailable": unavailable, "pin": true,
      ])
      try expect(prepReply.status == DomainBridge.okStatus, "prepareConfig failed when only a backup was unavailable")
      guard let prepared = prepReply.jsonObject()?["config"] as? [String: Any] else {
        throw Failure(message: "prepareConfig missing config")
      }
      guard let failover = PreparedFailover(
        compiled: compiledObj["failover"],
        config: prepared,
        selected: "primary-ref",
        backups: [],
        candidates: ["ruled-ref", "broken-ref", "offline-ref"],
        order: ["ruled-ref", "broken-ref", "offline-ref"],
        targets: ["https://www.gstatic.com/generate_204"],
        transfers: []
      ) else {
        throw Failure(message: "PreparedFailover dropped valid ruled backup")
      }
      try expect(failover.members.count == 2 && Set(failover.servers.values) == ["primary-ref", "ruled-ref"], "offline/broken backup was not isolated from primary")
      let setsData = try JSONSerialization.data(withJSONObject: prepared["elarniRuleSets"] ?? [:])
      let setsText = String(data: setsData, encoding: .utf8) ?? ""
      try expect(setsText.contains("full:backup-only.example"), "per-backup routing rules lost after prepareConfig")

      // Address preference parity with Android Engine.select.
      let mixed = ["2001:db8::1", "192.0.2.1", "192.0.2.2"]
      try expect(TunnelSettingsFactory.endpointAddresses(mixed, strategy: "AsIs", preferredIP: "ipv4") == ["192.0.2.1", "192.0.2.2"], "ipv4 preference")
      try expect(TunnelSettingsFactory.endpointAddresses(mixed, strategy: "ForceIPv4", preferredIP: "ipv6") == ["2001:db8::1"], "ipv6 overrides strategy")
      try expect(TunnelSettingsFactory.endpointAddresses(["2001:db8::1"], strategy: "ForceIPv4", preferredIP: "automatic").isEmpty, "ForceIPv4 empty")
      try expect(TunnelSettingsFactory.endpointAddresses(["2001:db8::1"], strategy: "UseIPv4", preferredIP: "automatic") == ["2001:db8::1"], "UseIPv4 fallback")
      try expect(TunnelSettingsFactory.endpointAddresses(mixed, strategy: "UseIPv4v6", preferredIP: "automatic") == ["192.0.2.1", "192.0.2.2", "2001:db8::1"], "UseIPv4v6 order")
      try expect(TunnelSettingsFactory.endpointAddresses(mixed, strategy: "UseIPv6v4", preferredIP: "automatic") == ["2001:db8::1", "192.0.2.1", "192.0.2.2"], "UseIPv6v4 order")
    }
    try check("support snapshots retain useful counters and exclude injected secrets") {
      let secret = "synthetic-private-secret"
      let snapshot = ConnectionSupportSnapshot.make(state: secret,
        provider: ["endpoint": secret, "password": secret, "token": secret, "url": secret, "server": secret,
          "generation": 7, "memoryBytes": secret, "uptimeSeconds": Double.nan, "uplinkBytes": Double.infinity,
          "downlinkBytes": -Double.infinity, "txBytes": true, "metricsAvailable": 1, "bridgeLost": true,
          "resourceRecoveryRequired": false,
          "counters": ["uplinkBytes": 12, "downlinkBytes": Double.nan, "packetsIn": Double.infinity,
            "packetsOut": true, "droppedTcpSessions": 3, "droppedUdpSessions": 4, "destination": secret]],
        automation: ["policy": secret, "status": secret, "configuration": ["targets": [secret]], "attempts": 2],
        issueCodes: ["permission_denied", secret, "per_app_target_missing", "per_app_target_chained"])
      let text = String(data: try JSONSerialization.data(withJSONObject: snapshot), encoding: .utf8)!
      try expect(!text.contains(secret), "support export exposed a secret")
      try expect(snapshot["schemaVersion"] as? Int == DiagnosticsAllowlists.schemaVersion, "wrong schemaVersion")
      try expect(snapshot["endpoint"] as? String == "[REDACTED]", "endpoint was not redacted")
      try expect(snapshot["state"] as? String == "unavailable", "unknown state became disconnected")
      let provider = snapshot["provider"] as? [String: Any] ?? [:]
      try expect(provider["generation"] as? Int == 7, "useful diagnostic lost")
      try expect(provider["uptimeSeconds"] == nil && provider["uplinkBytes"] == nil && provider["downlinkBytes"] == nil,
                 "non-finite provider numbers survived")
      try expect(provider["txBytes"] == nil && provider["metricsAvailable"] == nil, "wrong-typed provider fields survived")
      try expect(provider["bridgeLost"] as? Bool == true && provider["resourceRecoveryRequired"] as? Bool == false,
                 "Apple boolean provider fields lost")
      let counters = provider["counters"] as? [String: Any] ?? [:]
      try expect(counters["uplinkBytes"] as? Int == 12 && counters["droppedTcpSessions"] as? Int == 3
                 && counters["droppedUdpSessions"] as? Int == 4, "Apple counter fields lost")
      try expect(counters["downlinkBytes"] == nil && counters["packetsIn"] == nil && counters["packetsOut"] == nil
                 && counters["destination"] == nil, "invalid or secret counters survived")
      try expect(snapshot["recentIssues"] as? [String] == ["permission_denied", "operation_failed", "per_app_target_missing", "per_app_target_chained"], "safe cause codes lost")

      // Recent history stays bounded to maxRecentIssues (8) and preserves every Apple allowlisted code/status.
      let manyIssues = (1...12).map { $0 <= 4 ? "permission_denied" : "unknown_\($0)" }
      let bounded = ConnectionSupportSnapshot.make(state: "connected", provider: [:],
        automation: ["policy": "lowestLatency", "status": "healthFailure", "enabled": true],
        issueCodes: manyIssues)
      let boundedIssues = bounded["recentIssues"] as? [String] ?? []
      try expect(boundedIssues.count == DiagnosticsAllowlists.maxRecentIssues, "recentIssues exceeded cap: \(boundedIssues.count)")
      try expect(boundedIssues == ["permission_denied", "permission_denied", "permission_denied", "permission_denied",
                                   "operation_failed", "operation_failed", "operation_failed", "operation_failed"],
                 "unexpected bounded recentIssues: \(boundedIssues)")
      let recovery = bounded["recovery"] as? [String: Any] ?? [:]
      try expect(recovery["policy"] as? String == "lowestLatency" && recovery["lastResult"] as? String == "healthFailure",
                 "Apple recovery policy or extra status lost")
      let raised = ["route_model_too_large", "invalid_route_enforcement", "missing_geodata", "storage_unavailable", "busy",
        "per_app_proxy_own_port", "policy_reference_missing", "routing_export_not_representable"]
      for code in DiagnosticsAllowlists.commonIssueCodes.union(raised) {
        let single = ConnectionSupportSnapshot.make(state: "disconnected", provider: [:], automation: [:], issueCodes: [code])
        try expect(single["recentIssues"] as? [String] == [code], "allowlisted issue code lost: \(code)")
      }
      for status in DiagnosticsAllowlists.appleRecoveryStatuses {
        let single = ConnectionSupportSnapshot.make(state: "disconnected", provider: [:], automation: ["status": status])
        try expect((single["recovery"] as? [String: Any])?["lastResult"] as? String == status, "allowlisted status lost: \(status)")
      }
    }
    try check("debug switch faults bind to one operation, generation and expiry") {
      let instance = UUID().uuidString
      for action in [ProviderDebugFaults.Action.candidateFailure, .restoreFailure] {
        let saved = Locked<ProviderDebugFaults.Receipt?>(nil)
        let faults = ProviderDebugFaults { receipt in saved.withValue { $0 = receipt } }
        let id = UUID()
        let request = ProviderDebugFaults.Request(id: id, action: action, expiresAt: 30,
          instanceID: instance, generation: 2)
        try rejects { try faults.arm(request, instanceID: instance, generation: 1, now: 1) }
        try faults.arm(request, instanceID: instance, generation: 2, now: 1)
        try expect(!faults.consume(.candidate, generation: 1, operationID: id, now: 2), "wrong generation injected")
        try expect(!faults.consume(.candidate, generation: 2, operationID: UUID(), now: 2), "wrong operation injected")
        try expect(faults.consume(.candidate, generation: 2, operationID: id, now: 2), "candidate injection missing")
        try expect(!faults.consume(.candidate, generation: 2, operationID: id, now: 2), "candidate injected twice")
        try expect(faults.consume(.restoration, generation: 2, operationID: id, now: 2) == (action == .restoreFailure),
                   "candidate-only fault prevented restoration")
        faults.finish("restored", generation: 2, requestID: UUID())
        try expect(saved.snapshot?.outcome == "armed", "wrong operation finished receipt")
        faults.finish("restored", generation: 2, requestID: id)
        try expect(saved.snapshot?.outcome == "restored", "receipt not finalized")
        try rejects { try faults.arm(request, instanceID: instance, generation: 2, now: 3) }
        let expired = ProviderDebugFaults.Request(id: UUID(), action: action, expiresAt: 30,
          instanceID: instance, generation: 2)
        try faults.arm(expired, instanceID: instance, generation: 2, now: 3)
        try expect(!faults.consume(.candidate, generation: 2, operationID: expired.id, now: 30), "expired injection accepted")
        try expect(saved.snapshot?.outcome == "expired", "expiry receipt missing")
      }
    }
    try check("liveness checks only while traffic leaves and counts failures in a row") {
      var tracker = ProviderLiveness(interval: 0)
      try expect(tracker.needsProbe(uplink: 0, at: 0), "Connect was not checked")
      tracker.record(passed: false, uplink: 0, at: 0)
      try expect(tracker.state == "noTraffic" && tracker.failures == 1, "failed check not counted")
      // A dead server on an idle phone was checked every minute, keeping the radio awake.
      try expect(!tracker.needsProbe(uplink: 0, at: 1), "an idle tunnel was checked again after a failure")
      try expect(tracker.needsProbe(uplink: 1, at: 2), "traffic after a failed check was not checked")
      tracker.record(passed: false, uplink: 1, at: 2)
      try expect(tracker.failures == 2, "failures in a row not counted")
      tracker.record(passed: true, uplink: 1, at: 3)
      try expect(tracker.state == "ok" && tracker.failures == 0, "a passing check did not end the failures")
      try expect(!tracker.needsProbe(uplink: 1, at: 4) && tracker.needsProbe(uplink: 2, at: 5), "idle and busy intervals after a pass")
    }
    try check("a network change tells the core within about a second; only a stalled core restarts") {
      func action(sleeping: Bool = false, moved: Bool = true, stalled: Bool = false, satisfied: Bool = true,
                  running: Bool = true) -> ProviderPathAction {
        ProviderPathCheck(sleeping: sleeping, moved: moved, stalled: stalled, satisfied: satisfied, running: running).action
      }
      // The iPhone restarted the core when its primary path moved, which cut every connection, also the QUIC
      // ones that follow the new path; the core now resets only those the change left on a dead path.
      try expect(action() == .tell, "a moved path restarted the core")
      try expect(action(stalled: true) == .restart && action(moved: false, stalled: true) == .restart,
                 "a stalled core was not restarted")
      try expect(action(moved: false) == .none, "the core was told without a change")
      try expect(action(satisfied: false) == .none && action(stalled: true, satisfied: false) == .none,
                 "the core was told or restarted without a network")
      try expect(action(sleeping: true) == .none && action(running: false) == .none,
                 "the core was told while asleep or stopped")
      // UDP calls carried inside a connection on the old path came back only once the core heard of the change.
      try expect(ProviderPathCheck.settle <= .seconds(1), "a new network waits \(ProviderPathCheck.settle) for the core")
      // After sleep, Wi-Fi may still be reconnecting while NWPath holds the pre-sleep signature.
      try expect(ProviderPathCheck.wakeSettle >= .seconds(6), "wake settle shortened to \(ProviderPathCheck.wakeSettle)")
    }
    try check("no server leaves a hole in the tunnel's routes unless Strict is on") {
      let failover = PreparedFailover(compiled: ["balancer": "elarni-failover", "members": [
          ["tag": "proxy"], ["tag": "elarni-failover-1", "server": 0], ["tag": "elarni-failover-2", "server": 1]]],
        config: ["routing": ["balancers": [["tag": "elarni-failover"]]],
                 "outbounds": ["proxy", "elarni-failover-1", "elarni-failover-2"].map { ["tag": $0, "protocol": "vless"] }],
        selected: "ref.a", backups: ["ref.b", "ref.r"], order: ["ref.b", "ref.r"], targets: ["https://edited.invalid/"],
        transfers: [], reserve: ["ref.r"])
      let standby: Set<String> = ["elarni-failover-1", "elarni-failover-2"]
      func prepared(_ byTag: [String: Set<String>], failover: PreparedFailover? = failover, standby: Set<String> = standby) -> PreparedXray {
        PreparedXray(config: "{}", addresses: byTag.values.reduce(into: Set<String>()) { $0.formUnion($1) }.sorted(), memoryLimitBytes: 0,
                     failover: failover, addressesByTag: byTag, standbyTags: standby)
      }
      let entry = "203.0.113.1", primary = "203.0.113.2", reserve = "2001:db8::3", app = "203.0.113.9"
      // A start: neither the plan's own server, a per-app target nor the group's others leave the routes, where any
      // app could reach them outside the tunnel; under Strict and with Enforce tunnel routes the extension reaches only what does.
      let started = prepared(["proxy": [entry], "elarni-failover-1": [primary], "elarni-failover-2": [reserve], "elarni-app-1a": [app]])
      try expect(started.routeExclusions(includeAllNetworks: false) == [], "a start's exclusions: \(started.routeExclusions(includeAllNetworks: false))")
      try expect(started.routeExclusions(includeAllNetworks: true) == started.addresses, "Strict lost an address it had")
      try expect(started.routeExclusions(includeAllNetworks: false, enforceRoutes: true) == started.addresses,
        "Enforce tunnel routes left the extension without a way to a server")
      // The old entry address becomes standby-only even though the set of addresses is unchanged.
      let swapped = prepared(["proxy": [primary], "elarni-failover-1": [entry], "elarni-failover-2": [reserve], "elarni-app-1a": [app]])
      try expect(started.addresses == swapped.addresses && !started.sameEndpointAddresses(as: swapped) &&
        swapped.routeExclusions(includeAllNetworks: false) == [], "a DNS swap was missed or opened a route")
      // No group: the same.
      let plain = prepared(["proxy": [entry], "elarni-app-1a": [app]], failover: nil, standby: [])
      try expect(plain.routeExclusions(includeAllNetworks: false) == [] && plain.routeExclusions(includeAllNetworks: true) == plain.addresses,
        "a tunnel without a group: \(plain.routeExclusions(includeAllNetworks: false)), Strict \(plain.routeExclusions(includeAllNetworks: true))")
      // A switch: a server's new address restarts the core and leaves the routes alone.
      let moved = prepared(["proxy": [entry], "elarni-failover-1": ["203.0.113.22"], "elarni-failover-2": [reserve], "elarni-app-1a": [app]])
      try expect(moved.addresses != started.addresses &&
        moved.routeExclusions(includeAllNetworks: false) == started.routeExclusions(includeAllNetworks: false) &&
        moved.routeExclusions(includeAllNetworks: true) != started.routeExclusions(includeAllNetworks: true), "a standby's new address changed the routes")
      // A restore: a member that has an address again changes no route, and a rollback has none to put back. The core's
      // request and the next comparison keep what came back.
      let missing = PreparedFailover(compiled: ["balancer": "elarni-failover", "members": [
          ["tag": "proxy"], ["tag": "elarni-failover-1", "server": 0], ["tag": "elarni-failover-2", "server": 1]]],
        config: ["routing": ["balancers": [["tag": "elarni-failover"]]],
                 "outbounds": ["proxy", "elarni-failover-1", "elarni-failover-2"].map {
                   ["tag": $0, "protocol": $0 == "elarni-failover-2" ? "vless" : "blackhole"] }],
        selected: "ref.a", backups: ["ref.b", "ref.r"], order: ["ref.b", "ref.r"], targets: ["https://edited.invalid/"],
        transfers: [], reserve: ["ref.r"])
      let running = prepared(["elarni-failover-2": [reserve]], failover: missing)
      try expect(running.routeExclusions(includeAllNetworks: false) == [], "a start on the reserve excluded it")
      let back = running.restoring(["elarni-failover-1"], config: "{\"restored\":1}", from: started)
      try expect(back.config == "{\"restored\":1}" && back.addresses == [reserve, primary].sorted() && back.failover?.missing == ["proxy"] &&
        back.routeExclusions(includeAllNetworks: false) == running.routeExclusions(includeAllNetworks: false) &&
        back.routeExclusions(includeAllNetworks: true) != running.routeExclusions(includeAllNetworks: true),
        "a standby that came back: \(back.addresses), \(back.routeExclusions(includeAllNetworks: false))")
      let whole = back.restoring(["proxy"], config: "{}", from: started)
      // One of a missing standby's peers had an old address. Its second peer now resolves too.
      let oldPeer = "203.0.113.14", newPeer = "203.0.113.15"
      let partial = prepared(["proxy": [entry], "elarni-failover-1": [oldPeer, entry], "elarni-app-1a": [app]])
      let resolved = prepared(["proxy": [entry], "elarni-failover-1": [primary, newPeer], "elarni-app-1a": [app]])
      let updated = partial.restoring(["elarni-failover-1"], config: "{}", from: resolved)
      try expect(updated.sameEndpointAddresses(as: resolved) && updated.routeExclusions(includeAllNetworks: true) == [entry, app, primary, newPeer].sorted(),
        "a restored peer left its old address excluded or removed a shared address")
      let alsoMoved = prepared(["proxy": [entry], "elarni-failover-1": [reserve], "elarni-failover-2": [primary]])
      try expect(whole.addresses == alsoMoved.addresses && !whole.sameEndpointAddresses(as: alsoMoved),
        "a partial restore hid a change to an existing endpoint")
      try expect(whole.failover?.missing == [] && whole.routeExclusions(includeAllNetworks: false) == [] &&
        whole.addresses == [entry, primary, reserve].sorted(), "the plan's own server came back: \(whole.routeExclusions(includeAllNetworks: false))")
      // PreparedXray.restoring rebinds policyManifest.configDigest to SHA256(config), drops restored paths
      // from retryableOptionalPaths, updates pathOutcomes/preparationDigest, and samePolicyManifestIgnoringConfigDigest
      // ignores only configDigest.
      let restoredConfigJSON = "{\"outbounds\":[{\"tag\":\"proxy\"},{\"tag\":\"elarni-failover-1\"},{\"tag\":\"elarni-failover-2\"},{\"tag\":\"elarni-policy-fixed-a\"}]}"
      let expectedRestoredDigest = SHA256.hash(data: Data(restoredConfigJSON.utf8)).map { String(format: "%02x", $0) }.joined()
      let manifestBefore = try JSONSerialization.data(withJSONObject: [
        "version": 1, "revision": 12, "blockTag": "elarni-policy-block",
        "configDigest": String(repeating: "1", count: 64),
        "owners": [["tag": "elarni-policy-g0-m0", "group": 0, "member": 0]],
      ], options: [.sortedKeys])
      let manifestCandidate = try JSONSerialization.data(withJSONObject: [
        "version": 1, "revision": 12, "blockTag": "elarni-policy-block",
        "configDigest": expectedRestoredDigest,
        "owners": [["tag": "elarni-policy-g0-m0", "group": 0, "member": 0]],
      ], options: [.sortedKeys])
      let manifestDifferentRev = try JSONSerialization.data(withJSONObject: [
        "version": 1, "revision": 13, "blockTag": "elarni-policy-block",
        "configDigest": String(repeating: "2", count: 64),
        "owners": [["tag": "elarni-policy-g0-m0", "group": 0, "member": 0]],
      ], options: [.sortedKeys])
      try expect(PreparedXray.samePolicyManifestIgnoringConfigDigest(manifestBefore, manifestCandidate),
        "samePolicyManifestIgnoringConfigDigest must ignore configDigest")
      try expect(!PreparedXray.samePolicyManifestIgnoringConfigDigest(manifestBefore, manifestDifferentRev),
        "samePolicyManifestIgnoringConfigDigest must reject revision change")
      try expect(!PreparedXray.samePolicyManifestIgnoringConfigDigest(manifestBefore, nil),
        "samePolicyManifestIgnoringConfigDigest must reject nil vs non-nil")
      let missingPath = "/outbounds/1/settings/vnext/0/address"
      let optionalPolicyPath = "/outbounds/3/settings/vnext/0/address"
      let outcomeMissingFailed = EndpointPreparationOutcome(
        addressPath: missingPath, outboundTag: "elarni-failover-1", host: "standby.example.invalid", port: 443,
        physical: true, ownerKind: "recovery", groupSlots: [], memberSlots: [], status: "failed",
        reason: "resolutionFailed", resolvedAddress: nil, pinned: false, domainStrategy: "UseIPv4", staticAddresses: nil
      )
      let outcomeMissingReady = EndpointPreparationOutcome(
        addressPath: missingPath, outboundTag: "elarni-failover-1", host: "standby.example.invalid", port: 443,
        physical: true, ownerKind: "recovery", groupSlots: [], memberSlots: [], status: "prepared",
        reason: nil, resolvedAddress: primary, pinned: false, domainStrategy: "UseIPv4", staticAddresses: nil
      )
      let outcomePolicyFailed = EndpointPreparationOutcome(
        addressPath: optionalPolicyPath, outboundTag: "elarni-policy-fixed-a", host: "opt.example.invalid", port: 443,
        physical: true, ownerKind: "policyFixed", groupSlots: [], memberSlots: [], status: "failed",
        reason: "resolutionFailed", resolvedAddress: nil, pinned: false, domainStrategy: "UseIPv4", staticAddresses: nil
      )
      let v2Running = PreparedXray(
        config: "{}", addresses: [reserve], memoryLimitBytes: 0, failover: missing,
        addressesByTag: ["elarni-failover-2": [reserve]], standbyTags: standby,
        policyManifest: manifestBefore, preparationDigest: "dig-before",
        pathOutcomes: [outcomeMissingFailed, outcomePolicyFailed],
        retryableOptionalPaths: [missingPath, optionalPolicyPath]
      )
      let v2Next = PreparedXray(
        config: restoredConfigJSON, addresses: [primary, reserve].sorted(), memoryLimitBytes: 0,
        failover: missing?.restored(["elarni-failover-1"]),
        addressesByTag: ["elarni-failover-1": [primary], "elarni-failover-2": [reserve]], standbyTags: standby,
        policyManifest: manifestCandidate, preparationDigest: "dig-after",
        pathOutcomes: [outcomeMissingReady, outcomePolicyFailed],
        retryableOptionalPaths: [optionalPolicyPath]
      )
      let v2Restored = v2Running.restoring(["elarni-failover-1"], config: restoredConfigJSON, from: v2Next)
      let restoredManifestObj = try JSONSerialization.jsonObject(with: v2Restored.policyManifest!) as! [String: Any]
      try expect(restoredManifestObj["configDigest"] as? String == expectedRestoredDigest,
        "PreparedXray.restoring did not rebind policyManifest.configDigest to SHA256(config)")
      var behind = v2Next
      behind.failover = missing
      let partManifest = v2Running.restoring(["elarni-failover-1"], config: restoredConfigJSON, from: behind).policyManifest!
      try expect((try JSONSerialization.jsonObject(with: partManifest) as! [String: Any])["configDigest"] as? String == expectedRestoredDigest,
        "a core that did not catch up kept the digest of its old config")
      try expect(v2Restored.retryableOptionalPaths == [optionalPolicyPath],
        "PreparedXray.restoring did not drop restored tag path from retryableOptionalPaths: \(v2Restored.retryableOptionalPaths)")
      try expect(v2Restored.pathOutcomes == [outcomeMissingReady, outcomePolicyFailed],
        "PreparedXray.restoring did not update pathOutcomes for restored tag")
      try expect(v2Restored.preparationDigest == "dig-after",
        "PreparedXray.restoring did not update preparationDigest when caught up: \(String(describing: v2Restored.preparationDigest))")
      // On the next network with the same answers the restored core is the prepared one: nothing restarts.
      var ran = v2Running, next = v2Next
      (ran.policyManifest, ran.source, next.policyManifest, next.source) = (nil, Data([1]), nil, Data([2]))
      try expect(ran.restoring(["elarni-failover-1"], config: "{\"restored\":1}", from: next).preparationMatches(next),
        "a restored core does not match the prepared core it caught up with")
      next.failover = missing
      try expect(ran.restoring(["elarni-failover-1"], config: "{\"restored\":1}", from: next).source == nil,
        "a core that did not catch up took the prepared core's source")
    }
    try await checkAsync("a switch takes its routes and rollback core after a monitor restore commits") {
      let lifecycle = ProviderLifecycleCoordinator(), runtime = ProviderLifecycleRuntime()
      let generation = lifecycle.beginStart(reserving: { runtime.reserve($0) })!
      try expect(lifecycle.markRunning(generation), "startup transition")
      let address = "203.0.113.7"
      let original = PreparedXray(config: "missing", addresses: [], memoryLimitBytes: 0)
      let updated = PreparedXray(config: "restored", addresses: [address], memoryLimitBytes: 0)
      let nextAddress = "203.0.113.8"
      let candidate = PreparedXray(config: "next", addresses: [nextAddress], memoryLimitBytes: 0)
      let running = Locked(original), routes = Locked<[String]>([])
      let applied = Signal(), finish = Signal()
      let launched = runtime.launchMonitor(generation: generation) {
        routes.withValue { $0 = updated.routeExclusions(includeAllNetworks: true) }
        await applied.fire()
        // A blocking core operation already under way finishes even when the monitor is cancelled.
        await withTaskCancellationHandler { await finish.wait() } onCancel: { Task { await finish.fire() } }
        running.withValue { $0 = updated }
      }
      try expect(launched, "monitor launch")
      await applied.wait()
      try expect(lifecycle.beginSwitch() == .admitted(generation), "switch admission")
      let rollback = await runtime.pauseMonitor(generation) { running.snapshot }
      // Strict: the level whose routes follow the core.
      let previous = rollback.routeExclusions(includeAllNetworks: true)
      let next = candidate.routeExclusions(includeAllNetworks: true)
      if next != previous { routes.withValue { $0 = next } }
      try expect(routes.snapshot == [nextAddress], "switch left the previous server's address excluded")
      try expect(rollback.config == updated.config && previous == [address], "rollback used the pre-restore core or routes")
    }
    try check("a reserve group's restored members commit only on the path the core was told of") {
      var tracker = ProviderPathTracker()
      tracker.pathChanged(signature: "wifi-a", satisfied: true, running: true)
      tracker.pathChanged(signature: "cell-b", satisfied: true, running: true)
      let told = tracker.token()
      tracker.noteCore(told)
      try expect(tracker.holds(told), "the path the core was told of did not hold")
      // Network C while B's lookups run, and back to B: neither is the network the core was told of.
      tracker.pathChanged(signature: "wifi-c", satisfied: true, running: true)
      try expect(!tracker.holds(told), "B's lookups committed on C")
      tracker.pathChanged(signature: "cell-b", satisfied: true, running: true)
      try expect(!tracker.holds(told), "B's lookups committed after C and back")
      var woke = ProviderPathTracker()
      woke.pathChanged(signature: "wifi-a", satisfied: true, running: true)
      let before = woke.token()
      woke.noteCore(before)
      woke.markMoved()
      try expect(!woke.holds(before), "lookups committed across a wake's move")
    }
    try check("path tracker keeps later moves across a refresh and does not back off while a refresh runs") {
      var tracker = ProviderPathTracker()
      tracker.pathChanged(signature: "wifi-a", satisfied: true, running: true)
      try expect(tracker.corePath == "wifi-a" && !tracker.moved, "initial path marked moved")
      // Wi-Fi A -> cellular B -> Wi-Fi C while the refresh for B is in flight.
      tracker.pathChanged(signature: "cell-b", satisfied: true, running: true)
      try expect(tracker.moved, "move to B not tracked")
      let tokenB = tracker.token()
      tracker.pathChanged(signature: "wifi-c", satisfied: true, running: true)
      tracker.noteCore(tokenB)
      try expect(tracker.corePath == "cell-b" && tracker.moved, "noteCore overwrote C or cleared moved")
      try expect(tracker.delayAfterRefresh(code: "unchanged", stalled: false, yielded: false) == ProviderPathCheck.settle,
                 "pending move C after unchanged refresh did not reschedule at settle")
      // Move back to A while the tell for B is in flight must also remain moved.
      tracker.noteCore(tracker.token())
      try expect(tracker.corePath == "wifi-c" && !tracker.moved, "telling C did not clear moved")
      tracker.pathChanged(signature: "cell-b", satisfied: true, running: true)
      let tokenB2 = tracker.token()
      tracker.pathChanged(signature: "wifi-c", satisfied: true, running: true)
      tracker.noteCore(tokenB2)
      try expect(tracker.corePath == "cell-b" && tracker.moved, "return to C during tell for B was lost")
      // Path updates firing while a refresh is running (.switching) wait without incrementing retry backoff.
      let generation = ProviderLifecycleGeneration(rawValue: 1)
      for _ in 0..<5 {
        try expect(tracker.delayWhenBusy(state: .switching(generation)) == nil, "busy switching scheduled retry")
      }
      try expect(tracker.retries == 0, "busy switching raised retry count to \(tracker.retries)")
      try expect(tracker.delayAfterRefresh(code: "resolution_failed", stalled: false, yielded: false) == .seconds(12),
                 "first real failure did not start at 12 s backoff")
      // After telling the core cleanly, a failed lookup returns unchanged with no retry loop.
      tracker.noteCore(tracker.token())
      try expect(!tracker.moved && tracker.retries == 0, "noteCore did not reset moved/retries")
      try expect(tracker.delayAfterRefresh(code: "unchanged", stalled: false, yielded: false) == nil,
                 "unchanged refresh without new move still scheduled a retry")
    }
    try check("a wake tells the core on a Mac, and on an iPhone after a long lock") {
      // An iPhone locked half an hour on the same Wi-Fi kept its dead pooled connections until two liveness
      // checks failed, up to about 2 minutes with traffic; a Mac is told at every wake.
      try expect(ProviderPathCheck.movedOnWake(mac: true, asleep: nil)
                   && ProviderPathCheck.movedOnWake(mac: true, asleep: .seconds(1)), "a Mac wake was not told")
      try expect(ProviderPathCheck.movedOnWake(mac: false, asleep: .seconds(30 * 60)), "a long iPhone lock was not told")
      try expect(ProviderPathCheck.movedOnWake(mac: false, asleep: .seconds(600)),
                 "an iPhone sleep of ten minutes was not told")
      try expect(!ProviderPathCheck.movedOnWake(mac: false, asleep: .seconds(599)), "a short iPhone sleep was told")
      try expect(!ProviderPathCheck.movedOnWake(mac: false, asleep: nil), "an iPhone wake without a sleep was told")
      // The sleep is timed from the first sleep() since the last wake(); a second wake has no sleep.
      let start = ContinuousClock.now
      var clock = ProviderSleepClock()
      clock.sleep(at: start)
      clock.sleep(at: start + .seconds(590))
      try expect(clock.wake(at: start + .seconds(600)) == .seconds(600), "a repeated sleep restarted the sleep time")
      try expect(clock.wake(at: start + .seconds(700)) == nil, "a second wake counted the earlier sleep again")
      clock.sleep(at: start + .seconds(800))
      try expect(clock.wake(at: start + .seconds(830)) == .seconds(30), "a later sleep was not timed on its own")
      // Brief background wakes during one lock accumulate sleep instead of resetting to zero,
      // and telling the core (reset) starts a fresh count for subsequent sleep.
      var split = ProviderSleepClock()
      split.sleep(at: start)
      try expect(split.wake(at: start + .seconds(240)) == .seconds(240), "first piece")
      split.sleep(at: start + .seconds(245)) // 5 s brief wake
      try expect(split.wake(at: start + .seconds(485)) == .seconds(480), "second piece did not accumulate")
      split.sleep(at: start + .seconds(490)) // 5 s brief wake
      let third = split.wake(at: start + .seconds(670))
      try expect(third == .seconds(660) && ProviderPathCheck.movedOnWake(mac: false, asleep: third),
                 "brief background wakes prevented reaching longSleep")
      // Once the core is told, the next pieces start from zero and still trigger after 10 min of further sleep.
      split.reset()
      split.sleep(at: start + .seconds(680))
      try expect(split.wake(at: start + .seconds(980)) == .seconds(300), "sleep after reset did not start fresh")
      split.sleep(at: start + .seconds(985))
      let afterReset = split.wake(at: start + .seconds(1285))
      try expect(afterReset == .seconds(600) && ProviderPathCheck.movedOnWake(mac: false, asleep: afterReset),
                 "further sleep after a background-wake tell did not trigger at unlock")
    }
    try check("transfer checks run after connect, again soon after a first stall, and confirm two stalls in a row") {
      var transfer = ProviderTransferCheck(delay: 1, recheck: 2, interval: 30)
      try expect(!transfer.due(at: 100), "a check ran before any core started")
      transfer.noTraffic()
      try expect(!transfer.due(at: 100), "no traffic before a start made a check due")
      transfer.started(at: 0)
      try expect(!transfer.due(at: 0.5) && transfer.due(at: 1), "the first check did not wait for its delay")
      try expect(transfer.needsCheck(uplink: 0, at: 1), "the first check waited for traffic")
      try expect(!transfer.record(verdict: "stalled", uplink: 0, at: 1), "one stall confirmed")
      try expect(transfer.stalls == 1 && !transfer.confirmed, "a first stall not counted")
      // The recheck comes after the short delay and does not wait for traffic.
      try expect(!transfer.due(at: 2.5) && transfer.due(at: 3), "a first stall was not checked again soon")
      try expect(transfer.needsCheck(uplink: 0, at: 3), "a stall's recheck waited for traffic")
      try expect(!transfer.record(verdict: "inconclusive", uplink: 0, at: 3), "an inconclusive check confirmed")
      try expect(transfer.stalls == 1, "an inconclusive check counted or ended a run of stalls")
      try expect(transfer.due(at: 33) && transfer.needsCheck(uplink: 0, at: 33), "the stall was not checked again")
      try expect(transfer.record(verdict: "stalled", uplink: 0, at: 33) && transfer.confirmed, "two stalls in a row did not confirm")
      // Pages that hang send nothing, and only a passing check clears the stall.
      try expect(!transfer.due(at: 62) && transfer.due(at: 63) && transfer.needsCheck(uplink: 0, at: 63),
                 "a confirmed stall waited for traffic")
      try expect(!transfer.record(verdict: "stalled", uplink: 0, at: 63) && transfer.confirmed, "a third stall confirmed again")
      _ = transfer.record(verdict: "ok", uplink: 0, at: 64)
      try expect(transfer.stalls == 0 && !transfer.confirmed, "a passing check did not end the stalls")
      transfer.started(at: 100)
      try expect(transfer.stalls == 0 && !transfer.due(at: 100.5) && transfer.due(at: 101), "a new core kept the old schedule")
    }
    try check("later transfer checks wait for traffic, and no traffic checks at once") {
      var transfer = ProviderTransferCheck(delay: 1, recheck: 2, interval: 30)
      transfer.started(at: 0)
      _ = transfer.record(verdict: "ok", uplink: 10, at: 1)
      try expect(!transfer.due(at: 30) && transfer.due(at: 31), "the interval was not kept")
      // An idle interval starts the next one instead.
      try expect(!transfer.needsCheck(uplink: 10, at: 31), "an idle interval was checked")
      try expect(!transfer.due(at: 60) && transfer.due(at: 61), "an idle interval did not start the next one")
      try expect(transfer.needsCheck(uplink: 11, at: 61), "an interval with traffic was not checked")
      _ = transfer.record(verdict: "ok", uplink: 11, at: 61)
      transfer.noTraffic()
      try expect(transfer.due(at: 62) && transfer.needsCheck(uplink: 11, at: 62), "no traffic did not check at once")
      _ = transfer.record(verdict: "inconclusive", uplink: 11, at: 62)
      try expect(!transfer.due(at: 63), "a check after no traffic left the next one due")
    }
    try check("a transfer check runs beside the monitor loop, which keeps its 2 s pace while it runs and reads the verdict later") {
      var transfer = ProviderTransferCheck(delay: 1, recheck: 2, interval: 30)
      transfer.started(at: 0)
      try expect(transfer.due(at: 1) && transfer.needsCheck(uplink: 0, at: 1), "the first check was not due")
      let pending = transfer.begin()
      let release = DispatchSemaphore(value: 0), done = DispatchSemaphore(value: 0)
      DispatchQueue.global().async { release.wait(); pending.finish("stalled"); done.signal() }
      // A check takes up to about 20 s: ten 2 s passes go by meanwhile, none waits and none starts another.
      var passes = 0
      for time in stride(from: 3.0, through: 21.0, by: 2) {
        try expect(transfer.takeVerdict() == nil, "a verdict before the check ended")
        if time == 11 { transfer.noTraffic() }
        try expect(!transfer.due(at: time), "a second check started while one ran")
        passes += 1
      }
      try expect(passes == 10, "the loop did not keep its pace")
      release.signal(); done.wait()
      try expect(transfer.takeVerdict() == "stalled" && transfer.takeVerdict() == nil, "the next pass did not read the verdict once")
      try expect(!transfer.record(verdict: "stalled", uplink: 0, at: 22) && !transfer.passed, "a stall counted wrongly")
      try expect(!transfer.due(at: 23) && transfer.due(at: 24), "the stall's recheck did not follow")
      // A new core does not wait for a check of the old one.
      _ = transfer.begin()
      transfer.started(at: 30)
      try expect(transfer.takeVerdict() == nil && !transfer.due(at: 30.5) && transfer.due(at: 31), "a new core waited for the old core's check")
      _ = transfer.record(verdict: "ok", uplink: 0, at: 32)
      try expect(transfer.passed, "a passing check was not shown")
    }
    try check("monitor wake delay stays at 2 s while busy and clamps due times between 2 s and 30 s") {
      try expect(ProviderMonitorWake.delay(busy: true, due: [], now: 100) == 2, "busy did not keep 2 s pace")
      try expect(ProviderMonitorWake.delay(busy: true, due: [200], now: 100) == 2, "busy did not ignore distant due")
      try expect(ProviderMonitorWake.delay(busy: false, due: [], now: 100) == 30, "nothing due did not wait 30 s")
      try expect(ProviderMonitorWake.delay(busy: false, due: [nil, nil], now: 100) == 30, "only nil entries did not wait 30 s")
      try expect(ProviderMonitorWake.delay(busy: false, due: [nil, 110, 125], now: 100) == 10, "check due in 10 s did not give 10 s")
      try expect(ProviderMonitorWake.delay(busy: false, due: [nil, 200], now: 100) == 30, "distant due did not cap at 30 s")
      try expect(ProviderMonitorWake.delay(busy: false, due: [90], now: 100) == 2, "past due did not clamp to 2 s")
      try expect(ProviderMonitorWake.delay(busy: false, due: [100.5, 115], now: 100) == 2, "near due did not clamp to 2 s")
      try expect(ProviderMonitorWake.delay(busy: false, due: [], now: 110, since: 100) == 20, "10 s pass did not shorten calm wait to 20 s")
      try expect(ProviderMonitorWake.delay(busy: false, due: [120], now: 110, since: 100) == 10, "earlier due did not beat remaining calm bound")
      try expect(ProviderMonitorWake.delay(busy: false, due: [140], now: 110, since: 100) == 20, "distant due did not cap at remaining calm bound")
      try expect(ProviderMonitorWake.delay(busy: false, due: [], now: 129, since: 100) == 2, "29 s pass dropped below 2 s pace")
      try expect(ProviderMonitorWake.delay(busy: false, due: [], now: 135, since: 100) == 2, "35 s pass dropped below 2 s pace")
      try expect(ProviderMonitorWake.delay(busy: false, due: [], now: 100, since: 110) == 30, "future pass start exceeded 30 s calm bound")
      for seconds in [ProviderMonitorWake.pace, ProviderMonitorWake.calm] {
        let schedule = ProviderMonitorWake.timer(seconds)
        try expect(schedule.sleep < seconds && schedule.tolerance > 0 && schedule.sleep + schedule.tolerance == seconds,
                   "timer(\(seconds)) did not keep tolerance inside the bound: \(schedule)")
      }
      let zero = ProviderMonitorWake.timer(-1)
      try expect(zero.sleep == 0 && zero.tolerance == 0, "negative timer wait was not clamped to zero: \(zero)")
    }
    try check("liveness and transfer schedules report their next due time and running state") {
      var liveness = ProviderLiveness(interval: 60)
      try expect(liveness.nextDue(at: 10) == 10, "unchecked liveness was not due now")
      liveness.record(passed: true, uplink: 5, at: 10)
      try expect(liveness.nextDue(at: 12) == 70, "liveness nextDue did not follow interval")
      try expect(!liveness.needsProbe(uplink: 5, at: 70) && liveness.nextDue(at: 71) == 130, "idle liveness did not advance nextDue")
      var transfer = ProviderTransferCheck(delay: 1, recheck: 2, interval: 30)
      try expect(transfer.nextDue(at: 10) == nil && !transfer.running, "unstarted transfer reported due or running")
      transfer.started(at: 0)
      try expect(transfer.nextDue(at: 0.5) == 1 && !transfer.running, "started transfer did not report delay")
      transfer.noTraffic()
      try expect(transfer.nextDue(at: 0.5) == 0.5, "noTraffic did not make nextDue return the asked time")
      let pending = transfer.begin()
      try expect(transfer.running, "running was false while a check was in flight")
      pending.finish("stalled")
      try expect(transfer.takeVerdict() == "stalled" && !transfer.running, "running stayed true after taking verdict")
      _ = transfer.record(verdict: "stalled", uplink: 0, at: 2)
      try expect(transfer.nextDue(at: 2.5) == 4, "first stall nextDue did not use recheck")
      _ = transfer.record(verdict: "ok", uplink: 0, at: 4)
      try expect(transfer.nextDue(at: 5) == 34, "recorded ok nextDue did not use interval")
    }
    try await checkAsync("monitor wake waits for its delay and ends early on signal, cancellation, or a newer waiter") {
      let wake = ProviderMonitorWake()
      let t0 = ContinuousClock.now
      await wake.wait(seconds: 0.2)
      let elapsed = t0.duration(to: .now)
      try expect(elapsed >= .milliseconds(100) && elapsed < .seconds(2), "0.2 s wait returned after \(elapsed)")

      let notifier = Task { try? await Task.sleep(for: .milliseconds(50)); wake.signal() }
      let t1 = ContinuousClock.now
      await wake.wait(seconds: 30)
      await notifier.value
      try expect(t1.duration(to: .now) < .seconds(1), "signal did not end a 30 s wait promptly")

      wake.signal()
      let t2 = ContinuousClock.now
      await wake.wait(seconds: 30)
      try expect(t2.duration(to: .now) < .seconds(1), "pre-wait signal did not return at once")
      let t3 = ContinuousClock.now
      await wake.wait(seconds: 0.2)
      try expect(t3.duration(to: .now) >= .milliseconds(100), "consumed signal made the next wait return early")

      wake.signal()
      wake.reset()
      let t4 = ContinuousClock.now
      await wake.wait(seconds: 0.2)
      try expect(t4.duration(to: .now) >= .milliseconds(100), "reset did not drop a kept signal")

      var waiting: Task<Void, Never>!
      await withCheckedContinuation { (ready: CheckedContinuation<Void, Never>) in
        waiting = Task { ready.resume(); await wake.wait(seconds: 30) }
      }
      try? await Task.sleep(for: .milliseconds(20))
      let t5 = ContinuousClock.now
      waiting.cancel()
      await waiting.value
      try expect(t5.duration(to: .now) < .seconds(1), "cancelling a waiting task did not end a 30 s wait promptly")

      var first: Task<Void, Never>!
      await withCheckedContinuation { (ready: CheckedContinuation<Void, Never>) in
        first = Task { ready.resume(); await wake.wait(seconds: 30) }
      }
      try? await Task.sleep(for: .milliseconds(20))
      let t6 = ContinuousClock.now
      let second = Task { await wake.wait(seconds: 30) }
      await first.value
      try expect(t6.duration(to: .now) < .seconds(1), "a second waiter did not release the first")
      second.cancel()
      await second.value
    }
    try check("recovery restarts a stalled server once per stall episode") {
      var policy = AutomationPolicy()
      policy.pathChanged("wifi", available: true, now: 0)
      try expect(policy.restartForStall(server: "a:1"), "the first restart for a stall was held")
      // The restarted server stalls again: no second restart, however many retries follow.
      _ = policy.transferRead(server: "a:1", session: "i:2", stalled: true, passed: false, now: 10)
      try expect(!policy.restartForStall(server: "a:1") && !policy.restartForStall(server: "a:1"), "a stalled server restarted again")
      _ = policy.transferRead(server: "a:1", session: "i:2", stalled: false, passed: false, now: 11)
      try expect(!policy.restartForStall(server: "a:1"), "a check that did not pass ended the hold")
      _ = policy.transferRead(server: "a:1", session: "i:2", stalled: false, passed: true, now: 12)
      try expect(policy.restartForStall(server: "a:1"), "a passing check did not end the hold")
      _ = policy.transferRead(server: "b:1", session: "i:3", stalled: false, passed: false, now: 13)
      try expect(policy.restartForStall(server: "a:1"), "another server running did not end the hold")
      _ = policy.transferRead(server: "a:2", session: "i:4", stalled: false, passed: false, now: 14)
      try expect(policy.restartForStall(server: "a:1"), "a changed server did not end the hold")
      policy.pathChanged("cellular", available: true, now: 15)
      try expect(policy.restartForStall(server: "a:1"), "a new network path did not end the hold")
      policy.switched(now: 16)
      try expect(policy.restartForStall(server: "a:1"), "a move to another server did not end the hold")
    }
    try check("a confirmed stall makes the health check due once per confirmation") {
      var policy = AutomationPolicy()
      policy.pathChanged("wifi", available: true, now: 0)
      policy.scheduleHealth(now: 0, jitter: 0)
      try expect(!policy.transferRead(server: "a:1", session: "i:1", stalled: false, passed: false, now: 5) && policy.healthAt == 30,
                 "no stall made the check due")
      try expect(policy.transferRead(server: "a:1", session: "i:1", stalled: true, passed: false, now: 6) && policy.healthAt == 6,
                 "a confirmed stall did not make the check due now")
      // The app reads the provider every second; one confirmation is acted on once.
      policy.scheduleHealth(now: 7, jitter: 0)
      try expect(!policy.transferRead(server: "a:1", session: "i:1", stalled: true, passed: false, now: 8) && policy.healthAt == 37,
                 "one confirmation made the check due twice")
      try expect(policy.transferRead(server: "a:1", session: "i:2", stalled: true, passed: false, now: 9) && policy.healthAt == 9,
                 "a new core's stall was not acted on")
      policy.scheduleHealth(now: 10, jitter: 0)
      _ = policy.transferRead(server: "a:1", session: "i:2", stalled: false, passed: true, now: 11)
      try expect(policy.transferRead(server: "a:1", session: "i:2", stalled: true, passed: false, now: 12) && policy.healthAt == 12,
                 "a stall confirmed again on the same core was not acted on")
    }
    try check("one passing transfer target wins and only answering targets count") {
      for (verdicts, expected) in [(["stalled", "ok"], "ok"), (["stalled", "inconclusive"], "stalled"),
                                   (["inconclusive", "stalled"], "stalled"), (["inconclusive", "inconclusive"], "inconclusive"),
                                   (["stalled", "stalled"], "stalled"), ([], "inconclusive")] {
        try expect(ProviderTransferCheck.combine(verdicts) == expected, "provider combined \(verdicts) wrongly")
        try expect(AutomationConfiguration.transferVerdict(verdicts) == expected, "recovery combined \(verdicts) wrongly")
      }
      try expect(ProviderTransferCheck.defaultTargets == AutomationConfiguration.transferTargets,
                 "the provider and recovery check different targets")
    }
    try await checkAsync("packet pump fails once when its bridge ends while idle, not after a stop") { try await packetBridgeEndCheck() }
    try await checkAsync("packet pump sleeps while idle, drains ordered bursts, rejects stale reads after restart and stops when refusals last") {
      try await packetFlowCheck()
    }
    print("\(passed) core checks passed")
  }

  static func packetBridgeEndCheck() async throws {
    // A bridge that ends under an idle running pump fails it once; one that ends after the pump
    // stopped (a normal disconnect stops the pump first) reports nothing. Both cases wait until
    // the output thread has entered NSCondition.wait under its lock so a missing broadcast cannot pass.
    let idleBridge = PumpBridge(), exits = Locked(0)
    let idlePump = PacketFlowPump(flow: PumpFlow(), bridge: idleBridge) { _ in exits.withValue { $0 += 1 } }
    idlePump.start()
    try await until("idle pump output thread never slept in awaitOutput") { idleBridge.waiting.snapshot }
    idleBridge.endOutput()
    try await until("a bridge that ended under an idle pump went unnoticed") { exits.snapshot == 1 }
    try await until("idle pump output thread did not exit promptly after its bridge ended") {
      idleBridge.waiter.snapshot?.isFinished == true
    }
    idlePump.stop()
    let stoppedBridge = PumpBridge()
    let stoppedPump = PacketFlowPump(flow: PumpFlow(), bridge: stoppedBridge) { _ in exits.withValue { $0 += 1 } }
    stoppedPump.start()
    try await until("stopped pump output thread never slept in awaitOutput") { stoppedBridge.waiting.snapshot }
    stoppedPump.stop()
    // The output loop's thread ends promptly after waking from the stopped bridge; only then is the count final.
    stoppedBridge.endOutput()
    try await until("stopped pump output thread did not exit promptly after its bridge ended") {
      stoppedBridge.waiter.snapshot?.isFinished == true
    }
    try expect(exits.snapshot == 1, "a bridge that ended after its pump stopped reported a failure")
  }

  static func packetFlowCheck() async throws {
    let flow = PumpFlow(), bridge = PumpBridge()
    let failed = Signal(), failures = Locked(0)
    let pump = PacketFlowPump(flow: flow, bridge: bridge, rejectionGrace: 0.3) { _ in
      failures.withValue { $0 += 1 }
      Task { await failed.fire() }
    }
    defer { pump.stop() }
    pump.start()
    pump.start() // An already running pump must not register another reader.
    try expect(flow.state.snapshot.reads.count == 1, "pump registered duplicate reads")
    try await Task.sleep(for: .milliseconds(250))
    try expect(bridge.state.snapshot.polls == 0, "idle pump polled the bridge without output")
    let packets = (0..<600).map { Data([($0 % 2 == 0 ? 0x45 : 0x60), UInt8($0 % 256)]) }
    bridge.push(packets)
    let input = Data([0x45, 1])
    flow.deliver(input)
    await flow.delivered.wait()
    try expect(flow.state.snapshot.written.map(\.data) == packets, "burst drain lost or reordered packets")
    try expect(bridge.state.snapshot.submitted == [input] && failures.snapshot == 0, "input wakeup failed")
    pump.stop()
    let stoppedPolls = bridge.state.snapshot.polls
    try await Task.sleep(for: .milliseconds(50))
    try expect(bridge.state.snapshot.polls == stoppedPolls, "stopped pump continued polling")

    pump.start()
    flow.deliver(Data([0x45, 2])) // Pending read from the stopped generation.
    try expect(bridge.state.snapshot.submitted == [input], "old read entered a restarted pump")
    // One refused write drops its batch; the pump keeps reading and writing.
    flow.state.withValue { $0.acceptsWrites = false }
    bridge.push([Data([0x45, 3])])
    try await until("refused write not attempted") { flow.state.snapshot.refused == 1 }
    flow.deliver(Data([0x45, 4]))
    // A written batch ends the refusals, however long they lasted.
    try await Task.sleep(for: .milliseconds(400))
    flow.state.withValue { $0.acceptsWrites = true }
    bridge.push([Data([0x45, 5])])
    try await until("write after a refusal lost") { flow.state.snapshot.written.last?.data == Data([0x45, 5]) }
    flow.state.withValue { $0.acceptsWrites = false }
    bridge.push([Data([0x45, 6])])
    try await until("second refusal not attempted") { flow.state.snapshot.refused == 2 }
    try expect(failures.snapshot == 0 && bridge.state.snapshot.submitted == [input, Data([0x45, 4])],
      "a refused write, or refusals that a written batch ended, stopped the pump")
    // Refusals through the whole grace stop the current pump exactly once.
    try await Task.sleep(for: .milliseconds(400))
    bridge.push([Data([0x45, 7])])
    await failed.wait()
    let failedPolls = bridge.state.snapshot.polls
    flow.deliver(Data([0x45, 8]))
    try await Task.sleep(for: .milliseconds(50))
    try expect(failures.snapshot == 1 && bridge.state.snapshot.polls == failedPolls &&
      bridge.state.snapshot.submitted == [input, Data([0x45, 4])], "refused writes did not stop the current pump exactly once")
  }

  @MainActor
  static func checkReconnectCommands() async throws {
    let previous = Data("previous fixture plan".utf8), candidate = Data("candidate fixture plan".utf8)
    var events: [String] = []
    try await TunnelCommandCoordinator.reconnect(
      from: previous, to: previous,
      stop: { events.append("stop") },
      start: { events.append("candidate") },
      restore: { events.append("previous") })
    try expect(events.isEmpty, "unchanged plan from an import restarted the connection")
    try await TunnelCommandCoordinator.reconnect(
      from: previous, to: candidate,
      stop: { events.append("stop") },
      start: { events.append("candidate") },
      restore: { events.append("previous") })
    try expect(events == ["stop", "candidate"], "reconnect did not start candidate after stopping")

    events = []
    do {
      try await TunnelCommandCoordinator.reconnect(
        from: previous, to: candidate,
        stop: { events.append("stop"); throw Failure(message: "fixture stop") },
        start: { events.append("candidate") },
        restore: { events.append("previous") })
      throw Failure(message: "failed stop accepted")
    } catch let error as Failure {
      try expect(error.message == "fixture stop" && events == ["stop"], "reconnect continued after failed stop")
    }
    for restoreFails in [false, true] {
      events = []
      do {
        try await TunnelCommandCoordinator.reconnect(
          from: previous, to: candidate,
          stop: { events.append("stop") },
          start: { events.append("candidate"); throw Failure(message: "fixture startup") },
          restore: {
            events.append("previous")
            if restoreFails { throw Failure(message: "fixture restoration") }
          })
        throw Failure(message: "failed candidate accepted")
      } catch let failure as TunnelCommandCoordinator.ReconnectFailure {
        try expect(failure == (restoreFails ? .restoreFailed : .restored), "incorrect restoration outcome")
      }
      try expect(events == ["stop", "candidate", "stop", "previous"], "restoration did not stop candidate first")
    }

    for cancelDuring in ["stop", "candidate", "previous"] {
      let suite = "elarni-reconnect-\(UUID().uuidString)"
      let defaults = UserDefaults(suiteName: suite)!
      defer { defaults.removePersistentDomain(forName: suite) }
      let commands = TunnelCommandCoordinator(defaults: defaults)
      let entered = Signal()
      events = []
      let reconnect = Task { @MainActor in
        try await commands.perform(intent: .connected) {
          try await TunnelCommandCoordinator.reconnect(from: previous, to: candidate, stop: {
            events.append("stop")
            if cancelDuring == "stop" {
              await entered.fire()
              try await Task.sleep(for: .seconds(20))
            }
          }, start: {
            events.append("candidate")
            if cancelDuring == "candidate" {
              await entered.fire()
              try await Task.sleep(for: .seconds(20))
            }
            throw Failure(message: "fixture startup")
          }, restore: {
            events.append("previous")
            await entered.fire()
            try await Task.sleep(for: .seconds(20))
          })
        }
      }
      await entered.wait()
      try await commands.perform(intent: .disconnected) { events.append("user stop") }
      do { try await reconnect.value; throw Failure(message: "Stop did not cancel reconnect") }
      catch is CancellationError {}
      let expected = cancelDuring == "stop" ? ["stop"] :
        (cancelDuring == "candidate" ? ["stop", "candidate"] : ["stop", "candidate", "stop", "previous"])
      try expect(events == expected + ["user stop"], "reconnect continued after Stop")
      try expect(commands.intent == .disconnected, "reconnect replaced Stop intent")
    }
  }

  @MainActor
  static func checkConcurrentCommands() async throws {
    let suite = "elarni-probe-commands-\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }
    let commands = TunnelCommandCoordinator(defaults: defaults)
    let entered = Signal(), release = Signal()
    var started = 0, mutated = false
    let probes = (0..<8).map { _ in Task { @MainActor in
      try await commands.perform(concurrent: true) {
        started += 1
        if started == 8 { await entered.fire() }
        await release.wait()
        try Task.checkCancellation()
      }
    } }
    await entered.wait()
    var read = false
    try await commands.perform(readOnly: true) { read = true }
    try expect(read && started == 8, "read waited for probes")
    let mutation = Task { @MainActor in
      try await commands.perform(automatic: true) { mutated = true }
    }
    await Task.yield()
    try expect(!mutated, "mutation overtook unfinished probes")
    await release.fire()
    for task in probes { try await task.value }
    try await mutation.value
    try expect(mutated, "mutation did not resume")
    for intent: TunnelCommandCoordinator.Intent? in [.connected, nil, .disconnected] {
      let cancelledEntry = Signal()
      let pending = Task { @MainActor in
        try await commands.perform(concurrent: true) {
          await cancelledEntry.fire()
          try await Task.sleep(for: .seconds(20))
        }
      }
      await cancelledEntry.wait()
      let started = ProcessInfo.processInfo.systemUptime
      try await commands.perform(intent: intent) {}
      do { try await pending.value; throw Failure(message: "foreground command did not cancel probe") }
      catch is CancellationError {}
      try expect(ProcessInfo.processInfo.systemUptime - started < 2, "foreground command waited for probe deadline")
    }
    try expect(commands.intent == .disconnected, "stop intent changed")
    try await commands.perform(concurrent: true) {}
  }

  /// A recovery round measures servers for up to a minute, and the window reads its state every second.
  @MainActor
  static func checkReadsDuringAutomaticWork() async throws {
    let suite = "elarni-read-commands-\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }
    let commands = TunnelCommandCoordinator(defaults: defaults)
    var order: [String] = []
    func settle() async { for _ in 0..<50 { await Task.yield() } }
    func run(_ name: String, automatic: Bool = false, concurrent: Bool = false, readOnly: Bool = false,
             entered: Signal? = nil, release: Signal? = nil) -> Task<Void, Error> {
      Task { @MainActor in
        try await commands.perform(automatic: automatic, concurrent: concurrent, readOnly: readOnly) {
          await entered?.fire()
          await release?.wait()
          order.append(name)
        }
      }
    }

    // A read answers while automatic work runs; a probe, which starts a core of its own, still waits.
    let measuring = Signal(), measured = Signal()
    let round = run("round", automatic: true, entered: measuring, release: measured)
    await measuring.wait()
    let probe = run("probe", concurrent: true), read = run("read", readOnly: true)
    await settle()
    try expect(order == ["read"], "a read waited for automatic work, or a probe did not: \(order)")
    await measured.fire()
    for task in [round, probe, read] { try await task.value }
    try expect(order == ["read", "round", "probe"], "a probe did not follow automatic work: \(order)")

    // A read behind a command still waits for it, and so for the automatic work the command waits for.
    order = []
    let switching = Signal(), switched = Signal()
    let second = run("round", automatic: true, entered: switching, release: switched)
    await switching.wait()
    let change = run("change")
    await settle()
    let late = run("read", readOnly: true)
    await settle()
    try expect(order.isEmpty, "a read overtook a command: \(order)")
    await switched.fire()
    for task in [second, change, late] { try await task.value }
    try expect(order == ["round", "change", "read"], "a read did not follow the command before it: \(order)")

    // Automatic work still waits for a read that began before it.
    order = []
    let reading = Signal(), finish = Signal()
    let slow = run("read", readOnly: true, entered: reading, release: finish)
    await reading.wait()
    let next = run("round", automatic: true)
    await settle()
    try expect(order.isEmpty, "automatic work overtook a read: \(order)")
    await finish.fire()
    for task in [slow, next] { try await task.value }
    try expect(order == ["read", "round"], "automatic work did not follow the read before it: \(order)")
  }

  /// The window shows "Waiting…" for a change of the user that waits for its turn, and for nothing else.
  @MainActor
  static func checkWaitingChanges() async throws {
    let suite = "elarni-waiting-changes-\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }
    let commands = TunnelCommandCoordinator(defaults: defaults)
    var waits: [Bool] = []
    commands.waitingChanged = { waits.append($0) }
    func settle() async { for _ in 0..<50 { await Task.yield() } }
    func hold(automatic: Bool = false, change: Bool = false) async -> (Task<Void, Error>, Signal) {
      let entered = Signal(), release = Signal()
      let task = Task { @MainActor in
        try await commands.perform(automatic: automatic, change: change) {
          await entered.fire()
          await release.wait()
          try Task.checkCancellation()
        }
      }
      await entered.wait()
      return (task, release)
    }

    // A change that applies at once, and one that runs for long, wait for nothing.
    try await commands.perform(change: true) {}
    let (running, ran) = await hold(change: true)
    await settle()
    try expect(waits.isEmpty, "a running change was reported as waiting: \(waits)")
    await ran.fire()
    try await running.value
    await settle()

    // Two changes behind a recovery round are one wait, until the second got its turn.
    let (round, measured) = await hold(automatic: true)
    let read = Task { @MainActor in try await commands.perform(readOnly: true) {} }
    let work = Task { @MainActor in try await commands.perform {} }
    await settle()
    try expect(waits.isEmpty, "a read or the app's own work was reported as a waiting change: \(waits)")
    let changes = (0..<2).map { _ in Task { @MainActor in try await commands.perform(change: true) {} } }
    await settle()
    try expect(waits == [true], "waiting changes were not reported once: \(waits)")
    await measured.fire()
    for task in [round, read, work] + changes { try await task.value }
    try expect(waits == [true, false], "the wait did not end with the last change's turn: \(waits)")

    // A change that is cancelled, or that a Stop ends, waits no more, although the work before it still runs.
    waits = []
    let (second, ended) = await hold(automatic: true)
    let cancelled = Task { @MainActor in try await commands.perform(change: true) {} }
    await settle()
    try expect(waits == [true], "the change does not wait: \(waits)")
    cancelled.cancel()
    await settle()
    try expect(waits == [true, false], "a cancelled change still waits: \(waits)")
    waits = []
    let dropped = Task { @MainActor in try await commands.perform(change: true) {} }
    await settle()
    let stop = Task { @MainActor in try await commands.perform(intent: .disconnected) {} }
    await settle()
    try expect(waits == [true, false], "a change that a Stop ended still waits: \(waits)")
    // The fixture's round does not hear its cancellation until it is let go.
    await ended.fire()
    _ = await second.result
    do { try await cancelled.value; throw Failure(message: "the cancelled change ran") } catch is CancellationError {}
    do { try await dropped.value; throw Failure(message: "Stop left the waiting change") } catch is CancellationError {}
    try await stop.value
    try expect(waits == [true, false], "the end of a wait was told again: \(waits)")
  }

  static func checkEndpointRetryCoordinator() async throws {
    // 1. Default bounded backoff schedule: 30, 60, 120, 240, 300 (capped).
    let defaultCoordinator = EndpointRetryCoordinator()
    let schedule = (0..<7).map { defaultCoordinator.nextDelay(forAttempt: $0) }
    try expect(schedule == [30, 60, 120, 240, 300, 300, 300], "unexpected F3 backoff schedule: \(schedule)")

    // 2. Stable-network recovery without moving networks + defer release on thrown error (never wedges).
    struct SyntheticRetryError: Error {}
    let sleeps = Locked<[Double]>([])
    let attempts = Locked<Int>(0)
    let recovered = Signal()
    let coordinator = EndpointRetryCoordinator(backoffSeconds: [0.005, 0.01, 0.02]) { delay in
      sleeps.withValue { $0.append(delay) }
      try await Task.sleep(for: .milliseconds(2))
    }
    let ctx = EndpointRetryCoordinator.Context(generation: 1, session: 0, planDigest: "dig1", pathToken: 10)
    coordinator.arm(context: ctx, unresolvedPaths: ["/outbounds/4/settings/vnext/0/address"]) { received in
      let count = attempts.withValue { $0 += 1; return $0 }
      if count == 1 { return .stillUnresolved(received, ["/outbounds/4/settings/vnext/0/address"]) }
      if count == 2 { throw SyntheticRetryError() } // Must release inFlight in defer and keep retrying!
      await recovered.fire()
      return .resolved
    }
    await recovered.wait()
    for _ in 0..<20 where coordinator.isArmed || coordinator.isInFlight {
      try await Task.sleep(for: .milliseconds(2))
    }
    try expect(attempts.snapshot == 3 && !coordinator.isArmed && !coordinator.isInFlight,
               "F3 retry did not recover cleanly after thrown error (attempts=\(attempts.snapshot))")
    try expect(sleeps.snapshot == [0.005, 0.01, 0.02], "F3 backoff steps mismatch: \(sleeps.snapshot)")

    // 3. Stale completion across generation/path change is discarded and never disarms newer context.
    let inFlightEntered = Signal(), releaseOld = Signal(), newResolved = Signal()
    let seenGenerations = Locked<[UInt64]>([])
    let staleCoordinator = EndpointRetryCoordinator(backoffSeconds: [0.002]) { _ in
      try await Task.sleep(for: .milliseconds(1))
    }
    let oldCtx = EndpointRetryCoordinator.Context(generation: 1, session: 0, planDigest: "old", pathToken: 1)
    let newCtx = EndpointRetryCoordinator.Context(generation: 2, session: 1, planDigest: "new", pathToken: 2)
    staleCoordinator.arm(context: oldCtx, unresolvedPaths: ["/outbounds/5/settings/vnext/0/address"]) { received in
      seenGenerations.withValue { $0.append(received.generation) }
      await inFlightEntered.fire()
      await releaseOld.wait()
      return .resolved // Late completion from generation 1
    }
    await inFlightEntered.wait()
    staleCoordinator.arm(context: newCtx, unresolvedPaths: ["/outbounds/6/settings/vnext/0/address"]) { received in
      seenGenerations.withValue { $0.append(received.generation) }
      await newResolved.fire()
      return .resolved
    }
    await releaseOld.fire()
    await newResolved.wait()
    for _ in 0..<20 where staleCoordinator.isArmed || staleCoordinator.isInFlight {
      try await Task.sleep(for: .milliseconds(2))
    }
    try expect(seenGenerations.snapshot.contains(2) && !staleCoordinator.isInFlight,
               "stale generation completion interfered with newer F3 retry")

    // 4. Finding #5: joining the tasks of cancelAndCaptureTasks waits for the in-flight retry callback.
    let entered = Signal(), release = Signal()
    let order = Locked<[String]>([])
    let drainCoord = EndpointRetryCoordinator(backoffSeconds: [0.001]) { _ in
      try await Task.sleep(for: .milliseconds(1))
    }
    let drainCtx = EndpointRetryCoordinator.Context(generation: 9, session: 0, planDigest: "drain", pathToken: 1)
    drainCoord.arm(context: drainCtx, unresolvedPaths: ["/outbounds/4/settings/vnext/0/address"]) { _ in
      await entered.fire()
      await release.wait()
      order.withValue { $0.append("retry-finished") }
      return .resolved
    }
    await entered.wait()
    let stopper = Task {
      for task in drainCoord.cancelAndCaptureTasks() { await task.value }
      order.withValue { $0.append("final-stop") }
    }
    try await Task.sleep(for: .milliseconds(10))
    try expect(order.snapshot.isEmpty, "cancelled retry tasks finished before the in-flight retry")
    await release.fire()
    await stopper.value
    try expect(order.snapshot == ["retry-finished", "final-stop"], "shutdown did not join in-flight retry: \(order.snapshot)")
  }

  /// Finding #8: Incremental input loading stops immediately when cumulative bytes exceed the 768 KiB iOS cap,
  /// without reading remaining Keychain secrets or oversized route files.
  static func checkIncrementalInputBudgetLoading() async throws {
    final class CountingSecretStore: KeychainSecretStore, @unchecked Sendable {
      let lock = NSLock()
      let items: [String: Data]
      var resolvedOrder: [String] = []
      var foundOrder: [String] = []
      init(items: [String: Data]) { self.items = items }
      func resolve(secretRef: String, attempt: ProviderBoundaryAttempt) throws -> SecretValue {
        lock.withLock { resolvedOrder.append(secretRef) }
        guard let data = items[secretRef] else { throw KeychainError.invalidSecret }
        return SecretValue(bytes: data)
      }
      func find(secretRef: String) -> SecretValue? {
        lock.withLock { foundOrder.append(secretRef) }
        return items[secretRef].map { SecretValue(bytes: $0) }
      }
    }

    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("core-inc-budget-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let revDir = tmpDir.appendingPathComponent("Routing/Revisions", isDirectory: true)
    try FileManager.default.createDirectory(at: revDir, withIntermediateDirectories: true)

    let smallRM = Data("{\"version\":2,\"rules\":[]}".utf8)
    let smallDig = SHA256.hash(data: smallRM).map { String(format: "%02x", $0) }.joined()
    let smallName = "route-model-\(smallDig).json"
    try smallRM.write(to: revDir.appendingPathComponent(smallName))

    let servers: [TunnelPolicyRouting.Server] = [
      .init(slot: 0, secretRef: "srv.p0"),
      .init(slot: 1, secretRef: "srv.p1"),
      .init(slot: 2, secretRef: "srv.p2"),
    ]
    let failover = TunnelFailover(servers: ["srv.b0"], targets: ["https://cp.cloudflare.com/generate_204"])
    let catDig = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 1, primarySecretRef: "srv.primary", primaryRoutingDigest: smallDig,
      failover: failover, servers: servers, groups: []
    )
    let v2Plan = TunnelPlan(
      schemaVersion: 2, secretRef: "srv.primary", socksPort: 10890, mtu: 1500,
      dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayProfile, fallbackAction: .proxy,
      routingRevision: smallName, routingDigest: smallDig, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: .defaults, failover: failover,
      policy: TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: catDig, servers: servers, groups: [])
    )

    // Primary (300 KiB) + srv.p0 (300 KiB) + srv.p1 (200 KiB -> 800 KiB > 768 KiB) MUST stop BEFORE reading srv.p2 or srv.b0!
    let store = CountingSecretStore(items: [
      "srv.primary": Data(repeating: 0x41, count: 300 * 1024),
      "srv.p0": Data(repeating: 0x42, count: 300 * 1024),
      "srv.p1": Data(repeating: 0x43, count: 200 * 1024),
      "srv.p2": Data(repeating: 0x44, count: 10 * 1024),
      "srv.b0": Data(repeating: 0x45, count: 10 * 1024),
    ])
    do {
      _ = try await TunnelPlanInputLoader.load(
        plan: v2Plan,
        secretStore: store,
        attempt: ProviderBoundaryEvidence.reset(),
        budget: .ios,
        routingContainer: { tmpDir }
      )
      throw Failure(message: "incremental loader did not reject combined input exceeding 768 KiB")
    } catch TunnelPlanError.budgetExceeded("inputBytes") {}
    let resolvedRefs = store.lock.withLock { store.resolvedOrder }
    let foundRefs = store.lock.withLock { store.foundOrder }
    try expect(resolvedRefs == ["srv.primary", "srv.p0", "srv.p1"],
               "loader read past budget-exceeding secret: \(resolvedRefs)")
    try expect(foundRefs.isEmpty, "loader read optional backups after required input budget overflow: \(foundRefs)")

    // Oversized route model file (> 768 KiB) rejects via stat BEFORE reading even the primary Keychain secret!
    let bigRM = Data(repeating: 0x20, count: 786_433)
    let bigDig = SHA256.hash(data: bigRM).map { String(format: "%02x", $0) }.joined()
    let bigName = "route-model-\(bigDig).json"
    try bigRM.write(to: revDir.appendingPathComponent(bigName))
    let bigCatDig = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 1, primarySecretRef: "srv.primary", primaryRoutingDigest: bigDig,
      failover: nil, servers: [], groups: []
    )
    let bigRMPlan = TunnelPlan(
      schemaVersion: 2, secretRef: "srv.primary", socksPort: 10890, mtu: 1500,
      dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayProfile, fallbackAction: .proxy,
      routingRevision: bigName, routingDigest: bigDig, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: .defaults, failover: nil,
      policy: TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: bigCatDig, servers: [], groups: [])
    )
    let zeroReadStore = CountingSecretStore(items: ["srv.primary": Data(repeating: 0x41, count: 1024)])
    do {
      _ = try await TunnelPlanInputLoader.load(
        plan: bigRMPlan,
        secretStore: zeroReadStore,
        attempt: ProviderBoundaryEvidence.reset(),
        budget: .ios,
        routingContainer: { tmpDir }
      )
      throw Failure(message: "oversized route model did not fail before keychain read")
    } catch TunnelPlanError.budgetExceeded("inputBytes") {}
    try expect(zeroReadStore.lock.withLock { zeroReadStore.resolvedOrder.isEmpty },
               "keychain secret was read despite route model file already exceeding 768 KiB")
  }

  /// The extension's side of the live policy commands: it hands them to the core whole, follows a confirmed choice in
  /// its running plan, and neither restarts the core nor remembers anything itself.
  static func checkLivePolicyControl() async throws {
    final class MockPolicyCore: XrayCore, @unchecked Sendable {
      let state = Locked((starts: 0, stops: 0))
      let groups = RunningGroupsFake(session: "sess-1", revision: 42, groups: [
        .init(active: 1, generation: 3), .init(strategy: "fallback", members: 1, active: nil),
      ])
      func prepare(plan: TunnelPlan, endpoint: inout SecretValue, servers: [String: SecretValue],
                   inboundCredentials: InboundCredentials?, attempt: ProviderBoundaryAttempt) async throws -> PreparedXray {
        PreparedXray(config: "", addresses: [], memoryLimitBytes: 0)
      }
      func start(_ prepared: PreparedXray, attempt: ProviderBoundaryAttempt) async throws { state.withValue { $0.starts += 1 } }
      func stop() async throws { state.withValue { $0.stops += 1 } }
      func runningState() async -> CoreRunningState { .running }
      func metrics() async -> [String: UInt64] { [:] }
      func passesTraffic(url: String, timeout: Int) async -> Bool { true }
      func transfer(url: String, timeout: Int, idleMs: Int?) async -> String { "passed" }
      func failover() async -> ProviderFailoverStatus? { nil }
      func socketPathChanged() async -> Bool { false }
      func moveOpenedConnections(shouldRun: @escaping @Sendable () -> Bool) async {}
      #if DEBUG
      func injectExit() {}
      #endif
      func policyCapabilities() async throws -> ProviderPolicyCapabilities {
        ProviderPolicyCapabilities(manifest: 1, selection: 1, reload: 1, dns: 1, clashGroupImport: 0)
      }
      func runPolicyCommand(_ method: String, payload: Data) async throws -> ProviderPolicySnapshot {
        var request = try JSONSerialization.jsonObject(with: payload) as? [String: Any] ?? [:]
        request["operation"] = method
        let reply = groups.reply(request) ?? [:]
        if let refusal = reply["error"] as? String { throw ProviderPolicyError.code(refusal) }
        return try JSONDecoder().decode(ProviderPolicySnapshot.self, from: JSONSerialization.data(withJSONObject: reply["snapshot"] ?? [:]))
      }
    }
    let core = MockPolicyCore()
    let selected = Locked<(group: Int, member: Int, calls: Int)>((-1, -1, 0))
    let running = Locked(true)
    let controller = ProviderLivePolicyController(
      xray: core,
      isRunning: { running.snapshot },
      onSelected: { group, member in selected.withValue { $0 = (group, member, $0.calls + 1) } }
    )
    func call(_ operation: String, _ fields: [String: Any] = [:]) async throws -> [String: Any] {
      let request = ["schemaVersion": 1, "operation": operation].merging(fields) { $1 }
      guard let reply = await controller.reply(to: try JSONSerialization.data(withJSONObject: request)),
            let object = try JSONSerialization.jsonObject(with: reply) as? [String: Any] else {
        throw Failure(message: "controller did not handle \(request)")
      }
      return object
    }
    func select(_ member: Int, generation: Int, request: String) async throws -> [String: Any] {
      try await call("selectPolicyMember", [
        "session": "sess-1", "revision": 42, "expectedGroupGeneration": generation, "requestId": request,
        "group": 0, "member": member,
      ])
    }

    let capabilities = try await call("policyCapabilities")
    try expect(capabilities["code"] as? String == "ok"
               && (capabilities["capabilities"] as? [String: Any])?["clashGroupImport"] as? Int == 0,
               "unexpected policyCapabilities reply: \(capabilities)")
    let read = try await call("readPolicyGroups")
    let snapshot = read["snapshot"] as? [String: Any]
    let groups = snapshot?["groups"] as? [[String: Any]] ?? []
    let members = groups.first?["members"] as? [[String: Any]] ?? []
    let blocked = (groups.last?["members"] as? [[String: Any]])?.first ?? [:]
    try expect(snapshot?["session"] as? String == "sess-1" && snapshot?["revision"] as? Int == 42
               && snapshot?["policySequence"] as? Int == 1 && groups.count == 2 && members.count == 2
               && groups[0]["active"] as? Int == 1 && members[0]["latencyMs"] as? Int == 12
               && members[0]["sampleAgeMs"] as? Int == 1200 && blocked["latencyMs"] == nil && blocked["reason"] as? String == "unprepared"
               && groups[1]["active"] == nil && groups[1]["reason"] as? String == "no_available_member",
               "a live status did not reach the app whole: \(read)")
    let newer = try await call("readPolicyGroups", ["schemaVersion": 2])
    try expect(newer["error"] as? String == "policy_runtime_unsupported", "schemaVersion 2 was accepted: \(newer)")

    // A choice, its compensation, and the first request again: the core refuses the last, and the plan keeps the server.
    let first = try await select(0, generation: 3, request: "req-1")
    try expect(first["code"] as? String == "ok" && selected.snapshot == (0, 0, 1), "live select failed: \(first)")
    try expect(core.state.snapshot == (0, 0) && core.groups.count["select"] == 1,
               "live select restarted core")
    let applied = try await select(1, generation: 4, request: "req-comp")
    try expect(applied["code"] as? String == "ok" && selected.snapshot == (0, 1, 2), "A -> B before compensation failed")
    let undone = try await select(0, generation: 5, request: "req-undo")
    try expect(undone["code"] as? String == "ok" && selected.snapshot == (0, 0, 3), "compensation B -> A failed")
    let stale = try await select(1, generation: 4, request: "req-comp")
    try expect(stale["code"] as? String == "error" && stale["error"] as? String == "policy_revision_conflict",
               "a compensated request was confirmed: \(stale)")
    try expect(selected.snapshot == (0, 0, 3), "a refused request changed the running plan")
    let repeated = try await select(0, generation: 5, request: "req-undo")
    try expect(repeated["code"] as? String == "ok" && selected.snapshot.member == 0 && core.groups.count["select"] == 3,
               "a repeated request that still holds failed: \(repeated)")

    let check: [String: Any] = ["session": "sess-1", "revision": 42, "expectedGroupGeneration": 1, "group": 1]
    for forbidden in ["url", "target"] {
      let refused = try await call("checkPolicyGroup", check.merging([forbidden: "https://evil.invalid/"]) { $1 })
      try expect(refused["code"] as? String == "error" && refused["error"] as? String == "policy_invalid",
                 "checkPolicyGroup accepted caller-supplied \(forbidden): \(refused)")
    }
    try expect(core.groups.count["check"] == nil, "a refused checkPolicyGroup checked servers")
    let checked = try await call("checkPolicyGroup", check)
    try expect(checked["code"] as? String == "ok" && core.groups.count["check"] == 1, "valid checkPolicyGroup failed")
    running.withValue { $0 = false }
    let stopped = try await call("readPolicyGroups")
    try expect(stopped["error"] as? String == "policy_session_changed", "stopped read did not report policy_session_changed")
  }

  static func checkV2AdoptionAndPathRetryFencing() async throws {
    let failover = TunnelFailover(servers: ["srv.b"], targets: ["https://cp.cloudflare.com/generate_204"])
    let failoverSwapped = TunnelFailover(servers: ["srv.a"], targets: ["https://cp.cloudflare.com/generate_204"])
    let servers: [TunnelPolicyRouting.Server] = [.init(slot: 0, secretRef: "srv.p0"), .init(slot: 1, secretRef: "srv.p1")]
    let gSel0: [TunnelPolicyRouting.Group] = [.init(slot: 0, strategy: "select", members: [0, 1], selected: 0)]
    let gSel1: [TunnelPolicyRouting.Group] = [.init(slot: 0, strategy: "select", members: [0, 1], selected: 1)]
    let gDiffMembers: [TunnelPolicyRouting.Group] = [.init(slot: 0, strategy: "select", members: [0], selected: 0)]
    let rmDig = String(repeating: "a", count: 64)

    func makeV2(primary: String, fo: TunnelFailover, rev: UInt64, groups: [TunnelPolicyRouting.Group]) throws -> TunnelPlan {
      let dig = try TunnelPolicyRouting.canonicalCatalogDigest(
        revision: rev, primarySecretRef: primary, primaryRoutingDigest: rmDig, failover: fo, servers: servers, groups: groups
      )
      return TunnelPlan(
        schemaVersion: 2, secretRef: primary, socksPort: 10890, mtu: 1500, dnsServers: ["198.18.0.1"],
        controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayProfile, fallbackAction: .proxy,
        routingRevision: "route-model-\(rmDig).json", routingDigest: rmDig, assetRevision: nil,
        backend: .nativeTun2Proxy, settings: .defaults, failover: fo,
        policy: TunnelPolicyRouting(version: 1, revision: rev, catalogDigest: dig, servers: servers, groups: groups)
      )
    }

    let running = try makeV2(primary: "srv.a", fo: failover, rev: 10, groups: gSel0)
    let adopted = try makeV2(primary: "srv.b", fo: failoverSwapped, rev: 11, groups: gSel1)
    let olderRev = try makeV2(primary: "srv.b", fo: failoverSwapped, rev: 9, groups: gSel1)
    let changedGroup = try makeV2(primary: "srv.b", fo: failoverSwapped, rev: 11, groups: gDiffMembers)

    try expect(adopted.adopts(running), "v2 plan with same topology after live select failed to adopt")
    try expect(!olderRev.adopts(running), "v2 plan with older policy revision was wrongly adopted")
    try expect(!changedGroup.adopts(running), "v2 plan with changed group membership was wrongly adopted")

    // Finding 1 pinning: live selection & adoption live-select preservation MUST recompute catalogDigest
    // so subsequent plan.validate(budget:) and re-preparation never fail with staleDigest.
    var liveSelected = running
    let digestBeforeSelect = liveSelected.policy?.catalogDigest
    try expect(liveSelected.applyLiveSelection(groupSlot: 0, memberSlot: 1), "applyLiveSelection returned false")
    try expect(liveSelected.policy?.groups[0].selected == 1, "applyLiveSelection did not update selected slot")
    try expect(liveSelected.policy?.catalogDigest != digestBeforeSelect, "applyLiveSelection did not recompute catalogDigest")
    try liveSelected.validate(budget: .desktop)
    var adoptedSameRev = try makeV2(primary: "srv.b", fo: failoverSwapped, rev: 10, groups: gSel0)
    adoptedSameRev.preservingLiveSelections(from: liveSelected.policy)
    try expect(adoptedSameRev.policy?.groups[0].selected == 1, "preservingLiveSelections did not carry live selection")
    try adoptedSameRev.validate(budget: .desktop)
    let runningData = try JSONEncoder().encode(running)
    let sameTopoDifferentSelectData = try JSONEncoder().encode(try makeV2(primary: "srv.a", fo: failover, rev: 12, groups: gSel1))
    let changedTopoData = try JSONEncoder().encode(try makeV2(primary: "srv.a", fo: failover, rev: 12, groups: gDiffMembers))
    try expect(TunnelPlan.sameTopologyForLiveSelect(runningData, sameTopoDifferentSelectData),
               "sameTopologyForLiveSelect rejected select-only revision bump")
    try expect(!TunnelPlan.sameTopologyForLiveSelect(runningData, changedTopoData),
               "sameTopologyForLiveSelect accepted changed group membership")

    // ProviderAdoptionCoordinator fencing: succeeds beside live select, rejects after path move or path-retry configEpoch bump.
    final class FailoverCore: XrayCore, @unchecked Sendable {
      let activeRef: String
      let enteredFailover = Signal()
      let releaseFailover = Signal()
      let pause: Bool
      init(activeRef: String, pause: Bool = false) { self.activeRef = activeRef; self.pause = pause }
      func prepare(plan: TunnelPlan, endpoint: inout SecretValue, servers: [String: SecretValue],
                   inboundCredentials: InboundCredentials?, attempt: ProviderBoundaryAttempt) async throws -> PreparedXray {
        PreparedXray(config: "", addresses: [], memoryLimitBytes: 0)
      }
      func start(_ prepared: PreparedXray, attempt: ProviderBoundaryAttempt) async throws {}
      func stop() async throws {}
      func runningState() async -> CoreRunningState { .running }
      func metrics() async -> [String: UInt64] { [:] }
      func passesTraffic(url: String, timeout: Int) async -> Bool { true }
      func transfer(url: String, timeout: Int, idleMs: Int?) async -> String { "passed" }
      func failover() async -> ProviderFailoverStatus? {
        if pause {
          await enteredFailover.fire()
          await releaseFailover.wait()
        }
        return ProviderFailoverStatus(active: activeRef, switches: 1, exhausted: false, members: [])
      }
      func socketPathChanged() async -> Bool { false }
      func moveOpenedConnections(shouldRun: @escaping @Sendable () -> Bool) async {}
      #if DEBUG
      func injectExit() {}
      #endif
    }

    struct FenceState {
      var plan: TunnelPlan
      var digest = Data([1])
      var coreStops: UInt64 = 0
      var configEpoch: UInt64 = 1
      var pathToken = ProviderPathTracker().token()
      var pathMoved = false
    }
    let gen = ProviderLifecycleGeneration(rawValue: 1)
    let preparedFailover = PreparedFailover(
      compiled: ["balancer": "b", "members": [["tag": "m0"], ["tag": "m1", "server": 0]]],
      config: ["outbounds": [["tag": "m0", "protocol": "vless"], ["tag": "m1", "protocol": "vless"]]],
      selected: "srv.a", backups: ["srv.b"], targets: ["https://cp.cloudflare.com/generate_204"], transfers: []
    )
    let preparedCore = PreparedXray(
      config: "{}", addresses: ["198.51.100.1"], memoryLimitBytes: 0,
      failover: preparedFailover
    )

    // Case A: simultaneous live select (updates plan.policy.selected without changing configEpoch) -> adopts cleanly.
    let stateA = Locked(FenceState(plan: running))
    let coreA = FailoverCore(activeRef: "srv.b", pause: true)
    let coordA = ProviderAdoptionCoordinator(xray: coreA, hooks: .init(
      capture: {
        let s = stateA.snapshot
        return .init(generation: gen, plan: s.plan, core: preparedCore, digest: s.digest,
                     coreStops: s.coreStops, configEpoch: s.configEpoch, pathToken: s.pathToken, pathMoved: s.pathMoved)
      },
      commit: { cap, nextPlan, _, nextDigest in
        stateA.withValue { s in
          guard s.digest == cap.digest, s.coreStops == cap.coreStops, s.configEpoch == cap.configEpoch,
                s.pathToken == cap.pathToken, !s.pathMoved else { return false }
          s.plan = nextPlan; s.digest = nextDigest; s.configEpoch += 1; return true
        }
      }
    ))
    let adoptA = Task { await coordA.adopt(plan: adopted, digest: Data([2])) }
    await coreA.enteredFailover.wait()
    stateA.withValue { $0.plan.policy?.groups[0].selected = 1 }
    await coreA.releaseFailover.fire()
    guard case .adopted = await adoptA.value else {
      throw Failure(message: "independent Recovery adoption failed during concurrent live G1 select")
    }

    // Case B: path retry commits (configEpoch increments) while adopt is in flight -> stale adoption MUST reject.
    let stateB = Locked(FenceState(plan: running))
    let coreB = FailoverCore(activeRef: "srv.b", pause: true)
    let coordB = ProviderAdoptionCoordinator(xray: coreB, hooks: .init(
      capture: {
        let s = stateB.snapshot
        return .init(generation: gen, plan: s.plan, core: preparedCore, digest: s.digest,
                     coreStops: s.coreStops, configEpoch: s.configEpoch, pathToken: s.pathToken, pathMoved: s.pathMoved)
      },
      commit: { cap, nextPlan, _, nextDigest in
        stateB.withValue { s in
          guard s.digest == cap.digest, s.coreStops == cap.coreStops, s.configEpoch == cap.configEpoch,
                s.pathToken == cap.pathToken, !s.pathMoved else { return false }
          s.plan = nextPlan; s.digest = nextDigest; s.configEpoch += 1; return true
        }
      }
    ))
    let adoptB = Task { await coordB.adopt(plan: adopted, digest: Data([2])) }
    await coreB.enteredFailover.wait()
    stateB.withValue { $0.configEpoch += 1 } // Simulated path-retry atomic reload commit
    await coreB.releaseFailover.fire()
    guard case .rejected = await adoptB.value else {
      throw Failure(message: "stale adoption committed after path retry bumped configEpoch")
    }

    // Case C: network path moved while adopt is in flight -> stale adoption MUST reject.
    let stateC = Locked(FenceState(plan: running))
    let coreC = FailoverCore(activeRef: "srv.b", pause: true)
    let coordC = ProviderAdoptionCoordinator(xray: coreC, hooks: .init(
      capture: {
        let s = stateC.snapshot
        return .init(generation: gen, plan: s.plan, core: preparedCore, digest: s.digest,
                     coreStops: s.coreStops, configEpoch: s.configEpoch, pathToken: s.pathToken, pathMoved: s.pathMoved)
      },
      commit: { cap, nextPlan, _, nextDigest in
        stateC.withValue { s in
          guard s.digest == cap.digest, s.coreStops == cap.coreStops, s.configEpoch == cap.configEpoch,
                s.pathToken == cap.pathToken, !s.pathMoved else { return false }
          s.plan = nextPlan; s.digest = nextDigest; s.configEpoch += 1; return true
        }
      }
    ))
    let adoptC = Task { await coordC.adopt(plan: adopted, digest: Data([2])) }
    await coreC.enteredFailover.wait()
    stateC.withValue { $0.pathMoved = true }
    await coreC.releaseFailover.fire()
    guard case .rejected = await adoptC.value else {
      throw Failure(message: "stale adoption committed after network path move")
    }
  }

  /// Finding 3 pinning: atomic routing reload (`ProviderAtomicReloadCoordinator`) MUST fence against
  /// prepared path token and cancellation, track mutation BEFORE invoking Go, roll back cleanly if
  /// cancelled or path-moved mid-invoke, and NEVER falsely report the old config untouched when rollback fails.
  static func checkAtomicReloadCancellationAndPathMoveFencing() async throws {
    final class ReloadCore: XrayCore, @unchecked Sendable {
      struct State {
        var calls = 0
        var activeConfig = "old-config"
        var revision: UInt64 = 10
        var failRollback = false
        var pauseFirstReload = false
      }
      let state = Locked(State())
      let enteredReload = Signal()
      let releaseReload = Signal()
      init(pauseFirstReload: Bool = false, failRollback: Bool = false) {
        state.withValue {
          $0.pauseFirstReload = pauseFirstReload
          $0.failRollback = failRollback
        }
      }
      func prepare(plan: TunnelPlan, endpoint: inout SecretValue, servers: [String: SecretValue],
                   inboundCredentials: InboundCredentials?, attempt: ProviderBoundaryAttempt) async throws -> PreparedXray {
        PreparedXray(config: "", addresses: [], memoryLimitBytes: 0)
      }
      func start(_ prepared: PreparedXray, attempt: ProviderBoundaryAttempt) async throws {}
      func stop() async throws {}
      func runningState() async -> CoreRunningState { .running }
      func metrics() async -> [String: UInt64] { [:] }
      func passesTraffic(url: String, timeout: Int) async -> Bool { true }
      func transfer(url: String, timeout: Int, idleMs: Int?) async -> String { "passed" }
      func failover() async -> ProviderFailoverStatus? { nil }
      func socketPathChanged() async -> Bool { false }
      func moveOpenedConnections(shouldRun: @escaping @Sendable () -> Bool) async {}
      func runPolicyCommand(_ method: String, payload: Data) async throws -> ProviderPolicySnapshot {
        let rev = state.snapshot.revision
        return ProviderPolicySnapshot(session: "sess-atomic", revision: rev, policySequence: rev, groups: [])
      }
      func reloadRoutingWithPolicy(
        configJSON: String, policyManifest: Data, session: String, expectedRevision: UInt64
      ) async throws -> ProviderPolicySnapshot {
        let callNum = state.withValue { s -> Int in s.calls += 1; return s.calls }
        if callNum == 1 && state.snapshot.pauseFirstReload {
          await enteredReload.fire()
          await releaseReload.wait()
        }
        if callNum >= 2 && state.snapshot.failRollback {
          throw ProviderPolicyError.code("restart_needed")
        }
        return state.withValue { s in
          s.activeConfig = configJSON
          s.revision += 1
          return ProviderPolicySnapshot(session: session, revision: s.revision, policySequence: s.revision, groups: [])
        }
      }
      #if DEBUG
      func injectExit() {}
      #endif
    }

    let manifestA = Data("{\"version\":1,\"revision\":10}".utf8)
    let manifestB = Data("{\"version\":1,\"revision\":11}".utf8)
    let oldCore = PreparedXray(config: "old-config", addresses: ["198.51.100.1"], memoryLimitBytes: 0, policyManifest: manifestA)
    let newCore = PreparedXray(config: "new-config", addresses: ["198.51.100.1"], memoryLimitBytes: 0, policyManifest: manifestB)

    struct HarnessState {
      var tracker = ProviderPathTracker()
      var committedConfig = "old-config"
      var switchCommitted: ProviderLifecycleGeneration? = nil
    }

    func makeHooks(
      lifecycle: ProviderLifecycleCoordinator,
      box: Locked<HarnessState>
    ) -> ProviderAtomicReloadCoordinator.Hooks {
      ProviderAtomicReloadCoordinator.Hooks(
        isActive: { gen in lifecycle.isActive(gen) && !lifecycle.bridgeLost(gen) },
        isPathCurrent: { gen, token in
          box.withValue { s in !lifecycle.bridgeLost(gen) && s.tracker.token() == token && s.tracker.satisfied }
        },
        markMutated: { gen in box.withValue { $0.switchCommitted = gen } },
        clearMutated: { gen in box.withValue { if $0.switchCommitted == gen { $0.switchCommitted = nil } } },
        commitCandidate: { gen, token in
          box.withValue { s in
            guard lifecycle.isActive(gen), !Task.isCancelled, !lifecycle.bridgeLost(gen),
                  s.tracker.token() == token, s.tracker.satisfied else { return false }
            s.tracker.noteCore(token)
            s.committedConfig = newCore.config
            if s.switchCommitted == gen { s.switchCommitted = nil }
            return true
          }
        }
      )
    }

    // 1. Path moved BEFORE reloadRoutingWithPolicy -> never invokes Go, preserves pathMoved, old config intact.
    do {
      let lifecycle = ProviderLifecycleCoordinator()
      let gen = lifecycle.beginStart()!
      lifecycle.markRunning(gen)
      guard case .admitted(gen) = lifecycle.beginSwitch() else { throw Failure(message: "switch not admitted") }
      let box = Locked(HarnessState())
      let initialPath = box.withValue { s -> ProviderPathTracker.Token in
        s.tracker.pathChanged(signature: "wifi-1", satisfied: true, running: true)
        s.tracker.noteCore(s.tracker.token())
        return s.tracker.token()
      }
      box.withValue { $0.tracker.pathChanged(signature: "cell-2", satisfied: true, running: true) }
      let core = ReloadCore()
      let outcome = await ProviderAtomicReloadCoordinator.attemptReload(
        xray: core, generation: gen, oldCore: oldCore, candidate: newCore,
        expectedPath: initialPath, hooks: makeHooks(lifecycle: lifecycle, box: box)
      )
      try expect(outcome == .pathMoved(needsRestartRollback: false)
                 && core.state.snapshot.calls == 0
                 && box.snapshot.switchCommitted == nil
                 && box.snapshot.tracker.moved
                 && box.snapshot.committedConfig == "old-config",
                 "pre-invoke path move violated fencing: outcome=\(outcome), calls=\(core.state.snapshot.calls)")
    }

    // 2. Path moved DURING blocking reloadRoutingWithPolicy, atomic rollback SUCCEEDS -> never commits candidate,
    //    preserves pathMoved, restores old-config in Go, clears switchCommitted.
    do {
      let lifecycle = ProviderLifecycleCoordinator()
      let gen = lifecycle.beginStart()!
      lifecycle.markRunning(gen)
      guard case .admitted(gen) = lifecycle.beginSwitch() else { throw Failure(message: "switch not admitted") }
      let box = Locked(HarnessState())
      let initialPath = box.withValue { s -> ProviderPathTracker.Token in
        s.tracker.pathChanged(signature: "wifi-1", satisfied: true, running: true)
        s.tracker.noteCore(s.tracker.token())
        return s.tracker.token()
      }
      let core = ReloadCore(pauseFirstReload: true, failRollback: false)
      let task = Task {
        await ProviderAtomicReloadCoordinator.attemptReload(
          xray: core, generation: gen, oldCore: oldCore, candidate: newCore,
          expectedPath: initialPath, hooks: makeHooks(lifecycle: lifecycle, box: box)
        )
      }
      await core.enteredReload.wait()
      try expect(box.snapshot.switchCommitted == gen, "switchCommitted was not marked BEFORE blocking reload invoke")
      box.withValue { $0.tracker.pathChanged(signature: "cell-2", satisfied: true, running: true) }
      await core.releaseReload.fire()
      let outcome = await task.value
      try expect(outcome == .pathMoved(needsRestartRollback: false)
                 && core.state.snapshot.calls == 2
                 && core.state.snapshot.activeConfig == "old-config"
                 && box.snapshot.switchCommitted == nil
                 && box.snapshot.tracker.moved
                 && box.snapshot.committedConfig == "old-config",
                 "mid-invoke path move rollback failed: outcome=\(outcome), active=\(core.state.snapshot.activeConfig)")
    }

    // 3. Path moved DURING blocking reloadRoutingWithPolicy, atomic rollback FAILS -> requests restart rollback
    //    (or protectedFailure on xrayTun) with switchCommitted STILL armed and pathMoved preserved.
    do {
      let lifecycle = ProviderLifecycleCoordinator()
      let gen = lifecycle.beginStart()!
      lifecycle.markRunning(gen)
      guard case .admitted(gen) = lifecycle.beginSwitch() else { throw Failure(message: "switch not admitted") }
      let box = Locked(HarnessState())
      let initialPath = box.withValue { s -> ProviderPathTracker.Token in
        s.tracker.pathChanged(signature: "wifi-1", satisfied: true, running: true)
        s.tracker.noteCore(s.tracker.token())
        return s.tracker.token()
      }
      let core = ReloadCore(pauseFirstReload: true, failRollback: true)
      let task = Task {
        await ProviderAtomicReloadCoordinator.attemptReload(
          xray: core, generation: gen, oldCore: oldCore, candidate: newCore,
          expectedPath: initialPath, hooks: makeHooks(lifecycle: lifecycle, box: box)
        )
      }
      await core.enteredReload.wait()
      box.withValue { $0.tracker.pathChanged(signature: "cell-2", satisfied: true, running: true) }
      await core.releaseReload.fire()
      let outcome = await task.value
      try expect(outcome == .pathMoved(needsRestartRollback: true)
                 && box.snapshot.switchCommitted == gen
                 && box.snapshot.tracker.moved
                 && box.snapshot.committedConfig == "old-config",
                 "mid-invoke path move with failed rollback did not keep mutation armed: outcome=\(outcome)")
    }

    // 4. Cancellation DURING blocking reloadRoutingWithPolicy, atomic rollback SUCCEEDS -> restores old-config
    //    and clears switchCommitted so boundedSwitch accurately reports restored: true.
    do {
      let lifecycle = ProviderLifecycleCoordinator()
      let gen = lifecycle.beginStart()!
      lifecycle.markRunning(gen)
      guard case .admitted(gen) = lifecycle.beginSwitch() else { throw Failure(message: "switch not admitted") }
      let box = Locked(HarnessState())
      let initialPath = box.withValue { s -> ProviderPathTracker.Token in
        s.tracker.pathChanged(signature: "wifi-1", satisfied: true, running: true)
        s.tracker.noteCore(s.tracker.token())
        return s.tracker.token()
      }
      let core = ReloadCore(pauseFirstReload: true, failRollback: false)
      let task = Task {
        await ProviderAtomicReloadCoordinator.attemptReload(
          xray: core, generation: gen, oldCore: oldCore, candidate: newCore,
          expectedPath: initialPath, hooks: makeHooks(lifecycle: lifecycle, box: box)
        )
      }
      await core.enteredReload.wait()
      task.cancel()
      await core.releaseReload.fire()
      let outcome = await task.value
      try expect(outcome == .cancelled(restored: true)
                 && core.state.snapshot.activeConfig == "old-config"
                 && box.snapshot.switchCommitted == nil
                 && box.snapshot.committedConfig == "old-config",
                 "mid-invoke cancellation rollback did not restore old config: outcome=\(outcome)")
    }

    // 5. Cancellation DURING blocking reloadRoutingWithPolicy, atomic rollback FAILS -> keeps switchCommitted
    //    armed so boundedSwitch transitions lifecycle to protectedFailure instead of claiming old config restored!
    do {
      let lifecycle = ProviderLifecycleCoordinator()
      let gen = lifecycle.beginStart()!
      lifecycle.markRunning(gen)
      guard case .admitted(gen) = lifecycle.beginSwitch() else { throw Failure(message: "switch not admitted") }
      let box = Locked(HarnessState())
      let initialPath = box.withValue { s -> ProviderPathTracker.Token in
        s.tracker.pathChanged(signature: "wifi-1", satisfied: true, running: true)
        s.tracker.noteCore(s.tracker.token())
        return s.tracker.token()
      }
      let core = ReloadCore(pauseFirstReload: true, failRollback: true)
      let task = Task {
        await ProviderAtomicReloadCoordinator.attemptReload(
          xray: core, generation: gen, oldCore: oldCore, candidate: newCore,
          expectedPath: initialPath, hooks: makeHooks(lifecycle: lifecycle, box: box)
        )
      }
      await core.enteredReload.wait()
      task.cancel()
      await core.releaseReload.fire()
      let outcome = await task.value
      let committed = box.snapshot.switchCommitted == gen
      lifecycle.finishSwitch(gen, restored: !committed)
      if committed { lifecycle.protectFailure(gen) }
      try expect(outcome == .cancelled(restored: false)
                 && committed
                 && lifecycle.state == .protectedFailure(gen)
                 && box.snapshot.committedConfig == "old-config",
                 "mid-invoke cancellation with failed rollback falsely reported restored: outcome=\(outcome), state=\(lifecycle.state)")
    }
  }

  static func cleanupCheck(deadlineFirst: Bool) async throws {
    let started = Signal(), release = Signal(), completed = Signal(), drained = Signal()
    let events = Locked<[String]>([])
    let outcomes = Locked<[Bool]>([])
    let deadline = Locked<(@Sendable () -> Void)?>(nil)
    let startup = Task {
      await started.fire()
      await release.wait() // Models blocking native work completing after cancellation.
      events.withValue { $0.append("startup") }
    }
    await started.wait()
    let cleanup = ProviderLifecycleRuntime.cleanup(
      detached: ProviderDetachedResources(attempt: nil, startupTask: startup, monitorTask: nil, pump: nil),
      clearSettings: { events.withValue { $0.append("settings") }; await drained.fire(); return true },
      stopBridge: { events.withValue { $0.append("bridge") }; return true },
      stopXray: { events.withValue { $0.append("xray") }; return true },
      scheduleDeadline: { action in deadline.withValue { $0 = action } },
      completion: { owners in outcomes.withValue { $0.append(owners) }; Task { await completed.fire() } })
    try expect(events.snapshot.isEmpty && outcomes.snapshot.isEmpty, "cleanup ran before startup joined")
    if deadlineFirst { deadline.snapshot!(); await completed.wait() }
    await release.fire()
    await drained.wait()
    await cleanup.value
    if !deadlineFirst { await completed.wait() }
    deadline.snapshot!()
    try expect(events.snapshot == ["startup", "bridge", "xray", "settings"], "cleanup order")
    try expect(outcomes.snapshot == [deadlineFirst], "cleanup completed twice or lost quarantine")
  }
}
