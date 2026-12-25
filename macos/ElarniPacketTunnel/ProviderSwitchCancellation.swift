import Foundation

// Cancellation may arrive before the switch message. Keep its identity within
// the active session epoch until admission; saturation rejects further work
// instead of forgetting cancellation.
final class ProviderSwitchCancellation: @unchecked Sendable {
  private static let maxCancelled = 64
  private static let maxFinished = 128

  private let lock = NSLock()
  private var epoch: UInt64 = 0
  private var active: UUID?
  private var cancelled: Set<UUID> = []
  private var finishedOrder: [UUID] = []
  private var finishedSet: Set<UUID> = []

  var saturated: Bool { lock.withLock { cancelled.count >= Self.maxCancelled } }

  var currentEpoch: UInt64 { lock.withLock { epoch } }

  private func recordFinished(_ id: UUID) {
    if finishedSet.insert(id).inserted {
      finishedOrder.append(id)
      if finishedOrder.count > Self.maxFinished {
        let evicted = finishedOrder.removeFirst()
        finishedSet.remove(evicted)
      }
    }
  }

  func admit(_ id: UUID) -> Bool {
    lock.withLock {
      // A pre-admission cancel matched by its arriving switch moves out of `cancelled` into the
      // bounded finished FIFO so replays stay rejected without consuming a cancellation slot forever.
      // Never remove `id` while it is the currently active switch, or `isCancelled(id)` would flip false.
      if active != id, cancelled.remove(id) != nil {
        recordFinished(id)
        return false
      }
      guard active == nil,
            cancelled.count < Self.maxCancelled,
            !cancelled.contains(id),
            !finishedSet.contains(id) else { return false }
      active = id
      return true
    }
  }

  func cancel(_ id: UUID) -> Bool {
    lock.withLock {
      // A switch that already finished cleanly must not consume a cancellation slot.
      if finishedSet.contains(id) { return false }
      if cancelled.count < Self.maxCancelled || active == id { cancelled.insert(id) }
      return active == id
    }
  }

  func isCancelled(_ id: UUID) -> Bool {
    lock.withLock { active != id || cancelled.contains(id) }
  }

  /// Frees the slot of a switch that will be handled again: a cancel until then still rejects it.
  func release(_ id: UUID) {
    lock.withLock { if active == id { active = nil } }
  }

  func finish(_ id: UUID) {
    lock.withLock {
      if active == id { active = nil }
      // Move finished IDs (including cancelled-while-active ones) out of `cancelled` and into
      // the bounded finished FIFO: `admit` still rejects replays of recently finished IDs,
      // while >64 cancelled or timed-out switches in one long provider session never permanently
      // saturate `cancelled` or quarantine the tunnel.
      cancelled.remove(id)
      recordFinished(id)
    }
  }

  /// Advances the session epoch on provider cleanup so a restarted tunnel session starts fresh.
  func reset() {
    lock.withLock {
      epoch &+= 1
      active = nil
      cancelled.removeAll()
      finishedOrder.removeAll()
      finishedSet.removeAll()
    }
  }
}
