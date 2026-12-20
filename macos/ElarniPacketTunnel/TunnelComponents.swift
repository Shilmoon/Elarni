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
  /// How the provider's checks of the running core reach a server (CoreCheckRoute); .routing when none runs.
  var checkRoute: CoreCheckRoute { get }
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
  #if DEBUG
  func injectExit()
  #endif
}

enum CoreRunningState: Equatable, Sendable {
  case running
  case stopped
  case unknown
}

extension XrayCore {
  func isRunning() async -> Bool { await runningState() == .running }
  var checkRoute: CoreCheckRoute { .routing }
  func clearPreparedCache() {}
  func moveOpenedConnections() async { await moveOpenedConnections(shouldRun: { true }) }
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

struct PreparedXray: Sendable {
  let config: String
  let addresses: [String]
  let memoryLimitBytes: Int
  /// Digest of everything that produced `config`; equal digests mean an equal configuration.
  var source: Data? = nil
  /// What the core that runs `config` changes servers by; nil when it has one server.
  var failover: PreparedFailover? = nil
  /// Whether a per-app target server's hostname failed resolution and was closed to a blackhole outbound.
  var perAppTargetUnresolved: Bool = false
  /// How the provider's own checks of the core that runs `config` reach a server.
  var checkRoute: CoreCheckRoute = .routing
  /// Whether every endpoint the core dials is an XDNS resolver: such a core needs no route exclusion.
  var resolversOnly = false
  var addressesByTag: [String: Set<String>] = [:]
  /// Standby outbounds in a provider group. Ordinary recovery can adopt a new entry without recompiling.
  var standbyTags: Set<String> = []

  /// Whether this core runs `plan`'s provider group: the plan asks for a reserve and the selector runs. A group the core
  /// cannot hold whole is one too, though its reserve is left out (`failover.reserve` empty: no metered server).
  func runsProviderGroup(of plan: TunnelPlan) -> Bool { plan.failover?.reserve?.isEmpty == false && failover != nil }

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
    return PreparedXray(config: config, addresses: updated.sorted(),
                        memoryLimitBytes: memoryLimitBytes, failover: failover?.restored(tags),
                        perAppTargetUnresolved: perAppTargetUnresolved, checkRoute: checkRoute,
                        resolversOnly: resolversOnly, addressesByTag: byTag, standbyTags: standbyTags)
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

/// How the provider's checks of a running core reach a server. A core with an XDNS outbound refuses a check by its
/// routing (libXray's `outbound_tag_required`): the rules may send it direct, so its answer says nothing of the server.
enum CoreCheckRoute: Sendable, Equatable {
  /// By the core's routing rules, the way app traffic goes: a core without XDNS.
  case routing
  /// Through this outbound alone (libXray's `outboundTag`): the plan's own server.
  case outbound(String)
  /// Not made: which outbound carries the plan cannot be told, or the core moves between servers by itself.
  case unattributable

  /// The route for the core that runs `config`. `carriesXDNS`: an outbound of it reaches its server through XDNS
  /// resolvers. `selects`: the core moves between servers by itself, so which one a check reaches is unknown. The
  /// plan's own server is the outbound a compiled server is ("elarni-proxy"), or a profile's first, which its
  /// routing falls back to; one that leads to no server (direct, block, DNS, loopback) cannot be checked by tag.
  static func of(config: [String: Any], profile: Bool, carriesXDNS: Bool, selects: Bool) -> CoreCheckRoute {
    guard carriesXDNS else { return .routing }
    let outbounds = config["outbounds"] as? [[String: Any]] ?? []
    guard !selects,
          let own = profile ? outbounds.first : outbounds.first(where: { $0["tag"] as? String == "elarni-proxy" }),
          let tag = own["tag"] as? String, !tag.isEmpty,
          let kind = (own["protocol"] as? String)?.lowercased(),
          !["freedom", "direct", "blackhole", "block", "dns", "loopback"].contains(kind)
    else { return .unattributable }
    return .outbound(tag)
  }

  /// A running-core check `payload` on this route; nil when no check is made.
  func request(_ payload: [String: Any]) -> [String: Any]? {
    switch self {
    case .routing: return payload
    case .outbound(let tag):
      var payload = payload
      payload["outboundTag"] = tag
      return payload
    case .unattributable: return nil
    }
  }

  /// The route of a core that runs, by the library's getXrayState answer at its start. A library that does not say
  /// it binds a check to the outbound named (a JSON true `supportsOutboundTag`) answers by the core's routing, where
  /// Direct can stand in for a member that is down: an XDNS core's checks are then not made.
  func running(state: [String: Any]) -> CoreCheckRoute {
    guard case .outbound = self else { return self }
    let binds = state["supportsOutboundTag"] as? NSNumber
    return binds.map { CFGetTypeID($0) == CFBooleanGetTypeID() && $0.boolValue } == true ? self : .unattributable
  }
}

/// What a provider check speaks for: the core (a switch or a path restart keeps the lifecycle generation; the count
/// of core stops tells the cores apart), the path it ran on and how it reached a server.
struct ProviderCheckIdentity: Equatable {
  let core: UInt64
  let path: ProviderPathTracker.Token
  let route: CoreCheckRoute

  /// Whether what a check found under `self` speaks for `current`: a core without XDNS's as before, whatever changed
  /// since; an XDNS core's only on the same core, path and route, as its resolvers on one path say nothing of another.
  func holds(for current: ProviderCheckIdentity) -> Bool {
    (route == .routing && current.route == .routing) || self == current
  }
}

/// What the provider's checks last found, for the generation its monitor watched and what each spoke for
/// (ProviderCheckIdentity). A switch or a path restart keeps the generation, so it is read against what a check would
/// speak for at the read: a wake, a path change or a switch either way between an ordinary and an XDNS core hides an
/// XDNS core's evidence at once; a core without XDNS shows its own as before.
struct ProviderCheckEvidence {
  struct Shown: Equatable {
    var liveness: String?
    var transferStalled = false
    var transferPassed = false
  }
  private var liveness: (generation: UInt64, state: String?, on: ProviderCheckIdentity)?
  private var transfer: (generation: UInt64, confirmed: Bool, passed: Bool, on: ProviderCheckIdentity)?

  mutating func liveness(_ state: String?, generation: UInt64, on identity: ProviderCheckIdentity) {
    liveness = (generation, state, identity)
  }

  mutating func transfer(confirmed: Bool, passed: Bool, generation: UInt64, on identity: ProviderCheckIdentity) {
    transfer = (generation, confirmed, passed, identity)
  }

  /// Clears both verdicts at a switch commit or rollback when either side uses XDNS, so an ordinary
  /// core's evidence cannot hide on an XDNS core and reappear on a later ordinary core.
  mutating func commitSwitch(from previous: CoreCheckRoute, to next: CoreCheckRoute) {
    guard previous != .routing || next != .routing else { return }
    liveness = nil
    transfer = nil
  }

  /// What shows for `generation` while a check would speak for `current`.
  func shown(generation: UInt64?, current: ProviderCheckIdentity) -> Shown {
    var shown = Shown()
    if let liveness, liveness.generation == generation, liveness.on.holds(for: current) { shown.liveness = liveness.state }
    if let transfer, transfer.generation == generation, transfer.on.holds(for: current) {
      shown.transferStalled = transfer.confirmed
      shown.transferPassed = transfer.passed
    }
    return shown
  }

  /// What the state read reports. The identity is captured before awaiting the core's selector; what the checks found
  /// is then taken with the current identity and plan in one step (`snapshot`, under the provider's lock), so neither
  /// prior evidence nor a selector reading from before a switch or XDNS invalidation leaks onto the snapshot's plan.
  static func report<Plan>(
    before: () -> ProviderCheckIdentity,
    failover: () async -> ProviderFailoverStatus?,
    snapshot: () -> (shown: Shown, current: ProviderCheckIdentity, plan: Plan)
  ) async -> (shown: Shown, failover: ProviderFailoverStatus?, plan: Plan) {
    let started = before()
    let read = await failover()
    var (shown, current, plan) = snapshot()
    let failover = started.core == current.core && started.holds(for: current) ? read : nil
    // The core's own selector, when it has other servers to move to: its transfer checks stand in for the
    // provider's, and report a stall only once no server is left to move to.
    shown.transferStalled = failover.map { $0.exhausted && (shown.transferStalled || $0.stalled) } ?? shown.transferStalled
    // What the apps show: no traffic first, then transfers cut off, as on desktop and Android.
    if shown.liveness != "noTraffic", shown.transferStalled { shown.liveness = "stalled" }
    return (shown, failover, plan)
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
        targets: [String], transfers: [String], reserve metered: [String] = [], excluded: Set<String> = []) {
    guard let compiled = compiled as? [String: Any], let balancer = compiled["balancer"] as? String,
          let named = compiled["members"] as? [[String: Any]],
          let outbounds = config["outbounds"] as? [[String: Any]],
          let balancers = (config["routing"] as? [String: Any])?["balancers"] as? [[String: Any]],
          balancers.contains(where: { $0["tag"] as? String == balancer }) else { return nil }
    let open = Set(outbounds.filter { $0["protocol"] as? String != "blackhole" }.compactMap { $0["tag"] as? String })
    var members: [String] = [], servers: [String: String] = [:]
    // Every server the compiler took, resolved or not; the plan's own is the first.
    var taken: Set<String> = [selected]
    for (index, member) in named.enumerated() {
      guard let tag = member["tag"] as? String else { return nil }
      if index == 0 {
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
      // The plan's own server; the tunnel does not start without it.
      guard let first = members.first, open.contains(first) else { return nil }
      members.removeAll { !open.contains($0) || (!metered.isEmpty && servers[$0].map(metered.contains) == true) }
      servers = servers.filter { members.contains($0.key) }
    }
    // The compiler names the backups under the tunnel's rules before the others; the core tries them in the plan's order.
    if !order.isEmpty {
      let place = Dictionary(order.enumerated().map { ($1, $0) }, uniquingKeysWith: { first, _ in first })
      let rest = members.dropFirst().enumerated().sorted { one, other in
        let a = servers[one.element].flatMap { place[$0] } ?? Int.max, b = servers[other.element].flatMap { place[$0] } ?? Int.max
        return a == b ? one.offset < other.offset : a < b
      }
      members = Array(members.prefix(1)) + rest.map(\.element)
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
    let changed = latest?.signature != signature || latest?.satisfied != satisfied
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
  /// What the failures were counted on (ProviderCheckIdentity).
  private var countedOn: ProviderCheckIdentity?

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

  /// `identity`: what the check spoke for. Failures counted on what does not hold for it start over, as transfer stalls
  /// do: an XDNS core's resolvers failing on one path say nothing of them on another.
  mutating func record(passed: Bool, uplink: UInt64, at now: TimeInterval, on identity: ProviderCheckIdentity? = nil) {
    if let identity {
      if let countedOn, !countedOn.holds(for: identity) { failures = 0 }
      countedOn = identity
    }
    state = passed ? "ok" : "noTraffic"
    failures = passed ? 0 : failures + 1
    checked = (now, uplink)
  }

  /// A check whose answer could not speak for the server (CoreCheckRoute): it shows nothing and counts for nothing,
  /// and the next waits an interval.
  mutating func unverified(uplink: UInt64, at now: TimeInterval) {
    state = nil
    checked = (now, uplink)
  }

  /// A check through `core` over the targets until one passes. None is asked once the task is cancelled: its monitor
  /// ended, as a switch ends it before it replaces the core.
  static func passes(core: XrayCore, targets: [String] = ProviderLiveness.targets) async -> Bool {
    for target in targets where !Task.isCancelled {
      if await core.passesTraffic(url: target, timeout: 5) { return true }
    }
    return false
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
  /// What the running check began on, and what the stall count was counted on (ProviderCheckIdentity).
  private var begunOn: ProviderCheckIdentity?, countedOn: ProviderCheckIdentity?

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
    begunOn = nil
    countedOn = nil
  }

  /// The liveness check found no traffic: the next round checks.
  mutating func noTraffic() { if dueAt != nil { now = true } }

  var running: Bool { inFlight != nil }

  /// No second check starts while one runs.
  func due(at time: TimeInterval) -> Bool { inFlight == nil && (dueAt.map { now || time >= $0 } ?? false) }

  func nextDue(at time: TimeInterval) -> TimeInterval? { dueAt.map { now ? time : $0 } }

  /// A check starts on `identity`; its task finishes the returned verdict.
  mutating func begin(on identity: ProviderCheckIdentity? = nil) -> Pending {
    let pending = Pending()
    inFlight = pending
    begunOn = identity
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
  /// `current`: what a check speaks for now. A verdict of a check that began on what does not hold for it is dropped
  /// and the checks start over; a stall count from before is forgotten.
  mutating func record(verdict: String, uplink: UInt64, at time: TimeInterval, on current: ProviderCheckIdentity? = nil) -> Bool {
    if let current {
      if let begunOn, !begunOn.holds(for: current) {
        started(at: time)
        return false
      }
      if let countedOn, !countedOn.holds(for: current) { stalls = 0; passed = false }
      countedOn = current
    }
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

  /// Runs a monitor's transfer checks so cancelling the monitor (for example `pauseMonitor` while suspended in
  /// `runningState()` or `metrics()`) cancels any running transfer task immediately without waiting for it.
  final class Runner: @unchecked Sendable {
    private let lock = NSLock()
    private var closed = false, sequence: UInt64 = 0, current: Task<Void, Never>?, active = 0
    var hasRunningTask: Bool { lock.withLock { active > 0 } }

    func withCancellation(_ body: () async -> Void) async {
      await withTaskCancellationHandler { defer { cancel() }; await body() } onCancel: { cancel() }
    }

    func cancel() { reset(closing: true) }
    func cancelCurrent() { reset(closing: false) }

    private func reset(closing: Bool) {
      let task: Task<Void, Never>? = lock.withLock {
        if closing { closed = true }
        sequence &+= 1; defer { current = nil }; return current
      }
      task?.cancel()
    }

    private func isCurrent(_ token: UInt64) -> Bool { lock.withLock { !closed && sequence == token } }

    /// Reads uplink metrics, rechecks cancellation and `isActive()` after the suspension, and launches one transfer
    /// check if needed and attributable. Returns `false` when the monitor was cancelled or became inactive.
    func startIfNeeded(
      transfer: inout ProviderTransferCheck, core: XrayCore, at now: TimeInterval,
      targets: [String] = ProviderTransferCheck.targets, timeout: Int = 8, idleMs: Int? = ProviderTransferCheck.idleMs,
      isActive: () -> Bool, identity: () -> ProviderCheckIdentity
    ) async -> Bool {
      let uplink = await core.metrics()["uplinkBytes"] ?? 0
      guard !Task.isCancelled, isActive() else { return false }
      guard transfer.needsCheck(uplink: uplink, at: now) else { return true }
      let begun = identity()
      guard begun.route != .unattributable else { return true }
      guard let token: UInt64 = lock.withLock({
        guard !closed else { return nil }; sequence &+= 1; active += 1; return sequence
      }) else { return false }
      let pending = transfer.begin(on: begun)
      let child = Task { [weak self] in
        defer { if let self { self.lock.withLock { self.active -= 1; if self.sequence == token { self.current = nil } } } }
        guard let self, self.isCurrent(token), !Task.isCancelled else { return }
        pending.finish(await ProviderTransferCheck.check(
          core: core, targets: targets, timeout: timeout, idleMs: idleMs, shouldContinue: { self.isCurrent(token) }))
      }
      let obsolete: Task<Void, Never>? = lock.withLock {
        if closed || sequence != token { return child }
        defer { current = child }; return current
      }
      obsolete?.cancel()
      return lock.withLock { !closed }
    }
  }

  /// One check through `core` over the targets until one passes, as the task beside the monitor runs it. None is asked
  /// once the task is cancelled: its monitor ended, as a switch ends it before it replaces the core.
  static func check(core: XrayCore, targets: [String] = ProviderTransferCheck.targets, timeout: Int = 8,
                    idleMs: Int? = ProviderTransferCheck.idleMs,
                    shouldContinue: @Sendable () -> Bool = { true }) async -> String {
    var verdicts: [String] = []
    for target in targets {
      guard !verdicts.contains(ok), !Task.isCancelled, shouldContinue() else { break }
      verdicts.append(await core.transfer(url: target, timeout: timeout, idleMs: idleMs))
    }
    return combine(verdicts)
  }
}

private extension NSLock {
  func withLock<T>(_ body: () throws -> T) rethrows -> T {
    lock()
    defer { unlock() }
    return try body()
  }
}
