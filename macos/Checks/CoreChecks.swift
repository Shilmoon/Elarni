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
  private let output = NSCondition()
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
    output.withLock {
      let ready = { self.state.withValue { $0.offset < $0.packets.count } }
      let (seconds, attoseconds) = timeout.components
      if !ready() { _ = output.wait(until: Date(timeIntervalSinceNow: Double(seconds) + Double(attoseconds) / 1e18)) }
      return ready()
    }
  }
  func stop(deadline: Duration) async throws {}
  var counters: [String: UInt64] { [:] }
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

  static func main() async {
    DispatchQueue.global().asyncAfter(deadline: .now() + 30) {
      fputs("FAIL core checks timed out\n", stderr)
      exit(1)
    }
    do { try await run() }
    catch let failure as Failure { fputs("FAIL \(failure.message)\n", stderr); exit(1) }
    catch { fputs("FAIL unexpected core check error\n", stderr); exit(1) }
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
      try body(); passed += 1; print("PASS \(name)")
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
    try check("connection links accept only bounded control commands") {
      for scheme in ["elarni", "incy", "happ"] {
        for (name, action) in ["connect": "connect", "open": "connect", "disconnect": "disconnect",
                               "close": "disconnect", "toggle": "toggle", "status": "status"] {
          try expect(TunnelCommandCoordinator.connectionAction(from: "\(scheme)://\(name)") == action, "control link")
          try expect(TunnelCommandCoordinator.connectionAction(from: "\(scheme)://\(name)/") == action, "control link slash")
        }
      }
      try expect(TunnelCommandCoordinator.connectionAction(from: "INCY://CONNECT") == "connect", "case-insensitive scheme")
      for value in ["https://connect", "incy://connect?data=secret", "incy://connect#secret",
                    "incy://user@connect", "incy://connect:443", "incy://connect/profile",
                    "incy://import/https://example.com", "incy://disconnect\n"] {
        try expect(TunnelCommandCoordinator.connectionAction(from: value) == nil, "non-control link accepted")
      }
    }

    try await checkConcurrentCommands()
    passed += 1
    print("PASS concurrent probes retain command ordering and stop cancellation")

    try await checkReconnectCommands()
    passed += 1
    print("PASS reconnect switches, restores failures, and yields to Stop")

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
        try expect(lifecycle.beginSwitch() == generation, "switch admission")
        try expect(lifecycle.finishSwitch(generation, restored: restored), "switch completion")
        try expect(lifecycle.state == (restored ? .running(generation) : .protectedFailure(generation)), "restore outcome")
        if !restored {
          try expect(lifecycle.beginSwitch(requiringRunning: true) == nil, "unhealthy generation admitted")
          // A switch that changes nothing must not report a failed tunnel as running.
          try expect(lifecycle.beginSwitch() == generation, "recovery switch admission")
          try expect(lifecycle.finishSwitch(generation, restored: true), "unchanged recovery switch")
          try expect(lifecycle.state == .protectedFailure(generation), "unchanged switch claimed recovery")
          try expect(lifecycle.beginSwitch() == generation, "second recovery switch admission")
          try expect(lifecycle.finishSwitch(generation, restored: true, started: true), "recovered switch")
          try expect(lifecycle.state == .running(generation), "started core not running")
          try expect(lifecycle.protectFailure(generation), "failure after recovery")
        }
        _ = lifecycle.beginStop {}
        lifecycle.finishStop(generation, ownersRemain: true)
        try expect(lifecycle.state == .quarantinedFailClosed(generation), "unconfirmed cleanup lost protection")
        try expect(lifecycle.beginStart() == nil && lifecycle.beginSwitch() == nil, "quarantine admitted new work")
      }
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
      cancellations.finish(active)
      try expect(!cancellations.admit(active), "duplicate revived finished cancellation")
      for _ in 0..<62 { _ = cancellations.cancel(UUID()) }
      try expect(cancellations.saturated && !cancellations.admit(UUID()), "saturated cancellation cache forgot identity")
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

    try await cleanupChecks()
    passed += 2

    try check("plan envelopes reject tampering, schema and bounds") {
      let valid = try plan()
      let bytes = try JSONEncoder().encode(valid)
      let envelope = TunnelPlanEnvelope(payload: bytes, digest: Data(SHA256.hash(data: bytes)))
      try expect(try envelope.validatedPlan().secretRef == "fixture.auth", "valid envelope")
      try rejects { _ = try TunnelPlanEnvelope(payload: bytes + Data([32]), digest: envelope.digest).validatedPlan() }
      try rejects { _ = try TunnelPlanEnvelope(payload: bytes, digest: Data()).validatedPlan() }
      for changes: [String: Any] in [["schemaVersion": 2], ["secretRef": "../secret"], ["mtu": 1279], ["socksPort": 0], ["dnsServers": []], ["routingRevision": "r1"], ["assetRevision": "../asset"]] {
        try rejects { try plan(changes).validate() }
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

    try check("a plan's failover servers are bounded and belong to a profile tunnel on tun2proxy") {
      let failover: [String: Any] = ["servers": ["fixture.backup"], "targets": ["https://probe.invalid/"]]
      let base: [String: Any] = ["outboundFormat": "xrayProfile", "failover": failover]
      let valid = try plan(base)
      try valid.validate()
      try expect(valid.failover?.servers == ["fixture.backup"] && valid.failover?.targets == ["https://probe.invalid/"],
        "failover servers decoded")
      try expect(try plan().failover == nil, "a plan without failover servers")
      try rejects { try plan(["failover": failover]).validate() }
      for changes: [String: Any] in [["outboundFormat": "xrayOutbound"], ["backend": "xrayTun"]] {
        try rejects { try plan(base.merging(changes) { $1 }).validate() }
      }
      for bad: [String: Any] in [
        ["servers": [String]()], ["servers": ["fixture.auth"]], ["servers": ["one", "one"]], ["servers": ["../secret"]],
        ["servers": (0..<17).map { "server\($0)" }], ["targets": [String]()], ["targets": ["ftp://probe.invalid/"]],
        ["targets": ["probe"]], ["targets": (0..<9).map { "https://probe.invalid/\($0)" }],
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
      // Each routing profile downloads its own copy of the geofiles: two profiles that say the same differ in it alone.
      func ruled(_ own: String, _ backups: [String], assets: String?, rules: Character = "a") throws -> TunnelPlan {
        let digest = String(repeating: rules, count: 64)
        var routing: [String: Any] = ["routingRevision": "route-model-\(digest).json", "routingDigest": digest]
        routing["assetRevision"] = assets
        return try tunnel(own, backups, routing)
      }
      try expect(try ruled("b", ["a", "c"], assets: "two").adopts(try ruled("a", ["b", "c"], assets: "one")),
        "the same rules over another profile's copy of the geofiles")
      try expect(!(try ruled("b", ["a", "c"], assets: "one", rules: "b").adopts(try ruled("a", ["b", "c"], assets: "one"))),
        "other rules were adopted")
      try expect(!(try ruled("b", ["a", "c"], assets: nil).adopts(try ruled("a", ["b", "c"], assets: "one"))),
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
      let a = rules("a", assets: "one"), b = rules("b", assets: "two", ip: "ipv6"), c = rules(nil)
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
        [b, ["sameGeofiles": true, "routingRevision": "../x", "routingDigest": digest("b")]], [b, rules("b", assets: "../x")], [b, rules("b", ip: "fastest")]] {
        try rejects { try tunnel("a", a, [("b", bad[0])], ["failover": ["servers": ["b", "c"], "targets": ["https://probe.invalid/"], "members": bad]]).validate() }
      }
      // The plan of the backup the core moved to: every server under the rules it had, the roles changed. Whether a
      // backup reads the same lists is told relative to the plan's own server, and follows from the rules named.
      try expect(try tunnel("b", b, [("a", rules("a", assets: "one", same: false)), ("c", c)]).adopts(running), "the plan of the backup the core moved to")
      try expect(try tunnel("c", c, [("b", b), ("a", a)]).adopts(running), "the backups in another order")
      try expect(!(try tunnel("b", b, [("a", rules("c", assets: "one")), ("c", c)]).adopts(running)), "a server under other rules was adopted")
      try expect(!(try tunnel("b", rules("b", assets: "two"), [("a", a), ("c", c)]).adopts(running)), "a server under another IP preference was adopted")
      try expect(!(try tunnel("b", rules("b", assets: "three", ip: "ipv6"), [("a", a), ("c", c)]).adopts(running)),
        "a server whose geofiles were made again was adopted")
      try expect(!(try tunnel("b", b, [("a", a), ("c", rules("a", assets: "one"))]).adopts(running)), "a backup given rules was adopted")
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
      let own = rules("a", assets: "one", ip: "ipv4")
      let backups: [(String, [String: Any])] = [("same", own), ("b", rules("b", assets: "two")), ("big", rules("c")), ("plain", rules(nil)),
        ("gone", own), ("d", rules("d")), ("other-ip", rules("a", assets: "one", ip: "ipv6")), ("other-files", rules("a", assets: "two", ip: "ipv4"))]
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
      try expect(member?.routingDigest == digest("b") && member?.assetRevision == "two", "the rules of a backup under its own")
      // A plan that names no rules of its backups: all under its own, whatever their number.
      let plain = try plan(["outboundFormat": "xrayProfile", "secretRef": "a",
        "failover": ["servers": ["same", "gone", "b"], "targets": ["https://probe.invalid/"]]])
      let layer = plain.backupRequests(own: 100, servers: servers, model: { _ in nil }, budget: 0)
      try expect(layer.shared == ["same", "b"] && layer.ruled.isEmpty, "a plan without the backups' rules: \(layer)")
      // A profile compiled without an IP preference is compiled as "automatic": the same tunnel either way.
      var free = base
      free["failover"] = ["servers": ["unset", "automatic", "ipv4"], "targets": ["https://probe.invalid/"],
        "members": [rules("a", assets: "one"), rules("a", assets: "one", ip: "automatic"), own]]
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
      let assets = root.appendingPathComponent("Routing/Assets/a1")
      try FileManager.default.createDirectory(at: revisions, withIntermediateDirectories: true)
      let data = Data("{\"rules\":[],\"fallbackAction\":\"block\"}".utf8)
      let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
      let value = try plan(["routingRevision": "r1", "routingDigest": digest, "assetRevision": "a1"])
      try rejects { _ = try value.runtimeRouteModel(containerURL: { root }) }
      try data.write(to: revisions.appendingPathComponent("r1"))
      try expect(try value.runtimeRouteModel(containerURL: { root })?["fallbackAction"] as? String == "block", "valid routing model")
      try Data("{}".utf8).write(to: revisions.appendingPathComponent("r1"))
      try rejects { _ = try value.runtimeRouteModel(containerURL: { root }) }
      try rejects { _ = try value.runtimeRouteModel(containerURL: { nil }) }
      try rejects { _ = try value.assetDirectory(containerURL: { root }) }
      try FileManager.default.createDirectory(at: assets, withIntermediateDirectories: true)
      try expect(try value.assetDirectory(containerURL: { root }) == assets.path, "asset directory resolution")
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
      let narrow = try TunnelSettingsFactory.make(plan: plan(settings: ["includedRoutes": ["10.0.0.0/8"]]), excludedEndpointAddresses: ["203.0.113.1"])
      try expect(narrow.ipv4Settings?.includedRoutes?.map(\.destinationAddress) == ["10.0.0.0", "198.18.0.0"], "IPv4 list lost its DNS address and FakeDNS range")
      try expect(narrow.ipv4Settings?.includedRoutes?.last?.destinationSubnetMask == "255.254.0.0" && narrow.ipv6Settings?.includedRoutes?.isEmpty == true, "IPv4-only list")
      for family in ["ipv4", "ipv6"] {
        let one = try TunnelSettingsFactory.make(plan: plan(settings: ["preferredIP": family]), excludedEndpointAddresses: ["203.0.113.1", "2001:db8::1"])
        try expect(one.ipv4Settings != nil && one.ipv6Settings != nil, "preferred family still routes both families")
      }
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

    try check("automation invalidates stale measurements without renewing interrupted budget") {
      var policy = AutomationPolicy()
      policy.pathChanged("wifi", available: true, now: 0)
      policy.record(node: "a", reference: "r1", samples: [30, 10, 20], now: 1)
      try expect(policy.score(node: "a", reference: "r1", now: 2) == 20, "median score")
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
      // The provider's own failure states, as the iPhone app reads them; a switch in progress is not one.
      for state in ["protectedFailure", "quarantinedFailClosed"] {
        try expect(CoreRestartBudget.coreFailed(["state": state]), state)
      }
      try expect(CoreRestartBudget.coreFailed(["state": "connected", "resourceRecoveryRequired": true]), "a failed packet bridge")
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
    try check("support snapshots retain useful counters and exclude injected secrets") {
      let secret = "synthetic-private-secret"
      let snapshot = ConnectionSupportSnapshot.make(state: secret,
        provider: ["endpoint": secret, "generation": 7, "memoryBytes": secret,
          "counters": ["uplinkBytes": 12, "destination": secret]],
        automation: ["policy": secret, "status": secret, "configuration": ["targets": [secret]], "attempts": 2],
        issueCodes: ["permission_denied", secret, "per_app_target_missing", "per_app_target_chained"])
      let text = String(data: try JSONSerialization.data(withJSONObject: snapshot), encoding: .utf8)!
      try expect(!text.contains(secret), "support export exposed a secret")
      try expect(snapshot["state"] as? String == "unavailable", "unknown state became disconnected")
      try expect((snapshot["provider"] as? [String: Any])?["generation"] as? Int == 7, "useful diagnostic lost")
      try expect(snapshot["recentIssues"] as? [String] == ["permission_denied", "operation_failed", "per_app_target_missing", "per_app_target_chained"], "safe cause codes lost")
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
    try check("a transfer check runs beside the monitor loop, which keeps its pace and reads the verdict later") {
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
    try await packetFlowChecks()
    passed += 2
    print("\(passed) core checks passed")
  }

  static func packetFlowChecks() async throws {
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
    print("PASS packet pump sleeps while idle, wakes on output and drains ordered bursts")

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
    print("PASS packet pump rejects stale reads after restart, drops refused writes and stops when refusals last")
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

  static func cleanupChecks() async throws {
    for deadlineFirst in [false, true] {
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
      print("PASS cleanup \(deadlineFirst ? "deadline quarantines late owners" : "joins startup before stopping resources")")
    }
  }
}
