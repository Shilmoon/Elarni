import Foundation

struct ProviderLifecycleGeneration: Equatable, Sendable {
  let rawValue: UInt64
}

enum ProviderLifecycleState: Equatable, Sendable {
  case idle
  case starting(ProviderLifecycleGeneration)
  case running(ProviderLifecycleGeneration)
  case switching(ProviderLifecycleGeneration)
  case protectedFailure(ProviderLifecycleGeneration)
  case stopping(ProviderLifecycleGeneration)
  case quarantinedFailClosed(ProviderLifecycleGeneration)

  var label: String {
    switch self {
    case .idle: "disconnected"
    case .starting: "connecting"
    case .running: "connected"
    case .switching: "reasserting"
    case .protectedFailure: "protectedFailure"
    case .stopping: "disconnecting"
    case .quarantinedFailClosed: "quarantinedFailClosed"
    }
  }

  var generation: UInt64? {
    switch self {
    case .idle: return nil
    case .starting(let value), .running(let value), .switching(let value),
         .protectedFailure(let value), .stopping(let value), .quarantinedFailClosed(let value):
      return value.rawValue
    }
  }
}

enum ProviderLifecycleStopAction: Equatable, Sendable {
  case cleanup(ProviderLifecycleGeneration)
  case joined
  case completed
  case rejected
}

enum ProviderSwitchAdmission: Equatable, Sendable {
  case admitted(ProviderLifecycleGeneration)
  case bridgeLost
  case quarantined
  case rejected
}

final class ProviderLifecycleCoordinator: @unchecked Sendable {
  private let lock = NSLock()
  private var nextGeneration: UInt64 = 0
  private var currentState: ProviderLifecycleState = .idle
  private var switchOrigin: ProviderLifecycleState = .idle
  private var stopCompletions: [() -> Void] = []
  // The generation whose packet bridge stopped on its own. Terminal for that generation: it can no
  // longer start, a switch cannot restore it and no switch is admitted; only a new start recovers.
  private var bridgeLoss: ProviderLifecycleGeneration?

  var state: ProviderLifecycleState {
    withLock { currentState }
  }

  /// Latches the loss of `generation`'s packet bridge while that generation still owns it: starting,
  /// running, switching or in a protected failure (the core may have failed first). A running tunnel
  /// moves to a protected failure. `onAccepted` runs under the lifecycle lock before the loss is
  /// visible to other threads (for example, so boundary evidence is recorded before startup can
  /// finalize the attempt). Returns the state the loss was recorded in, or nil when a stop or a
  /// later generation owns the bridge instead.
  @discardableResult
  func recordBridgeLoss(
    _ generation: ProviderLifecycleGeneration,
    onAccepted: (ProviderLifecycleState) -> Void = { _ in }
  ) -> ProviderLifecycleState? {
    withLock {
      let found = currentState
      switch found {
      case .starting(generation), .switching(generation), .protectedFailure(generation): break
      case .running(generation): currentState = .protectedFailure(generation)
      default: return nil
      }
      onAccepted(found)
      bridgeLoss = generation
      return found
    }
  }

  func bridgeLost(_ generation: ProviderLifecycleGeneration) -> Bool {
    withLock { bridgeLoss == generation }
  }

  var currentBridgeLost: Bool {
    withLock { bridgeLoss != nil && bridgeLoss?.rawValue == currentState.generation }
  }

  func beginStart(
    reserving reserve: (ProviderLifecycleGeneration) -> Bool = { _ in true }
  ) -> ProviderLifecycleGeneration? {
    withLock {
      guard currentState == .idle else { return nil }
      nextGeneration &+= 1
      if nextGeneration == 0 { nextGeneration = 1 }
      let generation = ProviderLifecycleGeneration(rawValue: nextGeneration)
      guard reserve(generation) else { return nil }
      currentState = .starting(generation)
      return generation
    }
  }

  func isActive(_ generation: ProviderLifecycleGeneration) -> Bool {
    withLock {
      currentState == .starting(generation) || currentState == .running(generation)
        || currentState == .switching(generation)
    }
  }

  func beginSwitch(requiringRunning: Bool = false) -> ProviderSwitchAdmission {
    withLock {
      let generation: ProviderLifecycleGeneration
      switch currentState {
      case .running(let value): generation = value
      case .protectedFailure(let value):
        if bridgeLoss == value { return .bridgeLost }
        guard !requiringRunning else { return .rejected }
        generation = value
      case .switching(let value) where bridgeLoss == value:
        return .bridgeLost
      case .quarantinedFailClosed:
        return .quarantined
      default:
        return .rejected
      }
      // A switch restarts the core, not the packet bridge.
      guard bridgeLoss != generation else { return .bridgeLost }
      switchOrigin = currentState
      currentState = .switching(generation)
      return .admitted(generation)
    }
  }

  @discardableResult
  func protectFailure(_ generation: ProviderLifecycleGeneration) -> Bool {
    withLock {
      guard currentState == .running(generation) else { return false }
      currentState = .protectedFailure(generation)
      return true
    }
  }

  /// `restored` returns to the state the switch began in; `started` means a core now carries traffic.
  @discardableResult
  func finishSwitch(_ generation: ProviderLifecycleGeneration, restored: Bool, started: Bool = false,
                    quarantined: Bool = false) -> Bool {
    withLock {
      guard currentState == .switching(generation) else { return false }
      let healthy = bridgeLoss != generation &&
        (started || restored && switchOrigin == .running(generation))
      currentState = quarantined ? .quarantinedFailClosed(generation) :
        (healthy ? .running(generation) : .protectedFailure(generation))
      return true
    }
  }

  @discardableResult
  func markRunning(_ generation: ProviderLifecycleGeneration) -> Bool {
    withLock {
      guard currentState == .starting(generation), bridgeLoss != generation else { return false }
      currentState = .running(generation)
      return true
    }
  }

  @discardableResult
  func beginFailureCleanup(_ generation: ProviderLifecycleGeneration) -> Bool {
    withLock {
      guard currentState == .starting(generation) || currentState == .running(generation) else {
        return false
      }
      currentState = .stopping(generation)
      return true
    }
  }

  func beginStop(expectedGeneration: UInt64? = nil, completion: @escaping () -> Void) -> ProviderLifecycleStopAction {
    let result: ProviderLifecycleStopAction = withLock {
      if let expectedGeneration, expectedGeneration != (currentState.generation ?? 0) { return .rejected }
      switch currentState {
      case let .starting(generation), let .running(generation),
           let .switching(generation), let .protectedFailure(generation):
        currentState = .stopping(generation)
        stopCompletions.append(completion)
        return .cleanup(generation)
      case .stopping:
        stopCompletions.append(completion)
        return .joined
      case .idle, .quarantinedFailClosed:
        return .completed
      }
    }
    if result == .completed { completion() }
    return result
  }

  func finishStop(_ generation: ProviderLifecycleGeneration, ownersRemain: Bool) {
    let completions: [() -> Void] = withLock {
      guard currentState == .stopping(generation) else { return [] }
      currentState = ownersRemain ? .quarantinedFailClosed(generation) : .idle
      let result = stopCompletions
      stopCompletions.removeAll(keepingCapacity: false)
      return result
    }
    completions.forEach { $0() }
  }

  private func withLock<T>(_ body: () throws -> T) rethrows -> T {
    lock.lock()
    defer { lock.unlock() }
    return try body()
  }
}

/// Serialized, generation-aware publisher for connection lifecycle alerts (used on iOS).
/// Reads `lifecycle.state` under its own lock so a late `connected` cannot replace a failure and
/// concurrent notices of the same failure schedule one alert.
final class ProviderAlertPublisher: @unchecked Sendable {
  struct Actions: Sendable {
    let connected: @Sendable () -> Void
    let arm: @Sendable () -> Void
    let disarm: @Sendable () -> Void
    let failed: @Sendable () -> Void
    let stopped: @Sendable (String) -> Void
  }

  private enum Published: Equatable {
    case connected(UInt64)
    case failed(UInt64)
    case stopped(UInt64)
  }

  private let lock = NSLock()
  private let lifecycle: ProviderLifecycleCoordinator
  private let refreshSeconds: TimeInterval
  private let actions: Actions
  private var sleeping = false
  private var armedAt = -Double.infinity
  private var published: Published?
  private var highestGeneration: UInt64 = 0

  init(lifecycle: ProviderLifecycleCoordinator, refreshSeconds: TimeInterval = 60, actions: Actions) {
    self.lifecycle = lifecycle
    self.refreshSeconds = refreshSeconds
    self.actions = actions
  }

  func connected(_ generation: ProviderLifecycleGeneration, now: TimeInterval) {
    lock.lock()
    defer { lock.unlock() }
    guard generation.rawValue >= highestGeneration,
          lifecycle.state == .running(generation) else { return }
    highestGeneration = generation.rawValue
    published = .connected(generation.rawValue)
    armedAt = sleeping ? -.infinity : now
    actions.connected()
    if sleeping { actions.disarm() }
  }

  func failed(_ generation: ProviderLifecycleGeneration) {
    lock.lock()
    defer { lock.unlock() }
    let state = lifecycle.state
    guard generation.rawValue >= highestGeneration,
          state == .protectedFailure(generation) || state == .quarantinedFailClosed(generation),
          published != .failed(generation.rawValue) else { return }
    highestGeneration = generation.rawValue
    published = .failed(generation.rawValue)
    armedAt = -.infinity
    actions.failed()
  }

  func refreshIfDue(_ generation: ProviderLifecycleGeneration, now: TimeInterval) {
    lock.lock()
    defer { lock.unlock() }
    guard !sleeping, generation.rawValue >= highestGeneration,
          now - armedAt >= refreshSeconds,
          lifecycle.state == .running(generation) else { return }
    highestGeneration = generation.rawValue
    published = .connected(generation.rawValue)
    armedAt = now
    actions.arm()
  }

  func sleep() {
    lock.lock()
    defer { lock.unlock() }
    sleeping = true
    armedAt = -.infinity
    if case .failed = published { return }
    actions.disarm()
  }

  func wake() {
    lock.lock()
    defer { lock.unlock() }
    sleeping = false
  }

  func stopped(_ generation: ProviderLifecycleGeneration?, cause: String?) {
    lock.lock()
    defer { lock.unlock() }
    if let generation {
      guard generation.rawValue >= highestGeneration else { return }
      highestGeneration = generation.rawValue
      published = .stopped(generation.rawValue)
    }
    armedAt = -.infinity
    if let cause { actions.stopped(cause) } else { actions.disarm() }
  }
}
