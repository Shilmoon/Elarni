import CryptoKit
import Foundation

/// The lanes a probe of a server uses, hashed (`probeFingerprint`): the hosts the device dials (the physical
/// endpoints profileEndpoints names: a chain's first hop, each WireGuard peer, never an interface address) and
/// the SNI their handshakes send. TSPU counts handshakes per SNI and per server, so tests that share a lane
/// start at least 500 ms apart, two at a time. Empty for a profile the domain rejects.
func probeKeys(outbound root: [String: Any]) -> Set<String> {
  let config: [String: Any] = root["outbounds"] is [Any] ? root : ["outbounds": [root]]
  guard let reply = try? RoutingDomainDecoder.request("profileEndpoints", payload: ["config": config]),
        let lanes = reply["probeLanes"] as? [String] else { return [] }
  return Set(lanes.filter { !$0.isEmpty }.map(probeFingerprint))
}

func probeKeys(outbound data: Data) -> Set<String> {
  guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return [] }
  return probeKeys(outbound: root)
}

/// A lane as snapshots and stored servers carry it: no server name or address leaves the store in the clear.
func probeFingerprint(_ lane: String) -> String {
  SHA256.hash(data: Data(lane.lowercased().utf8)).map { String(format: "%02x", $0) }.joined()
}

/// Shared spacing ledger for probe starts so concurrent bulk tests and automation rounds never
/// erase each other's starts or issue back-to-back handshakes on the same server/SNI lane.
final class ProbeStartSpacing: @unchecked Sendable {
  private let lock = NSLock()
  private var lastStart: [String: Double] = [:]

  init() {}

  func earliestStart(_ keys: Set<String>) -> Double {
    lock.withLock {
      keys.compactMap { lastStart[$0] }.max().map { $0 + 0.5 } ?? -.infinity
    }
  }

  func started(_ keys: Set<String>, at now: Double) {
    lock.withLock {
      lastStart = lastStart.filter { now - $0.value < 0.5 }
      for key in keys { lastStart[key] = max(lastStart[key] ?? -.infinity, now) }
    }
  }
}

/// At most two probes share either key, with at least half a second between starts.
struct ProbeLanes<Item> {
  private var queue: [(keys: Set<String>, item: Item)]
  private var busy: [String: Int] = [:]
  let starts: ProbeStartSpacing

  init(_ items: [Item], starts: ProbeStartSpacing = ProbeStartSpacing(), keys: (Item) -> Set<String>) {
    self.queue = items.map { (keys($0), $0) }
    self.starts = starts
  }

  mutating func next(at now: Double) -> (keys: Set<String>, item: Item)? {
    guard let position = queue.firstIndex(where: { canRun($0.keys) && starts.earliestStart($0.keys) <= now }) else { return nil }
    let entry = queue.remove(at: position)
    for key in entry.keys {
      busy[key, default: 0] += 1
    }
    starts.started(entry.keys, at: now)
    return entry
  }

  func nextStart() -> Double? {
    queue.lazy.filter { canRun($0.keys) }.map { starts.earliestStart($0.keys) }.min()
  }

  mutating func finish(_ keys: Set<String>) {
    for key in keys { busy[key, default: 1] -= 1 }
  }

  private func canRun(_ keys: Set<String>) -> Bool { keys.allSatisfy { busy[$0, default: 0] < 2 } }
}
