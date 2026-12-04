import CryptoKit
import Foundation

/// The lanes a probe of a server uses, hashed (`probeFingerprint`): the hosts the device dials (the physical
/// endpoints profileEndpoints names: a chain's first hop, each WireGuard peer, never an interface address) and
/// the SNI their handshakes send. TSPU counts handshakes per SNI and per server, so tests that share a lane
/// start at least 500 ms apart, two at a time. Empty for a profile the domain rejects.
func probeKeys(outbound root: [String: Any]) -> Set<String> {
  let config: [String: Any] = root["outbounds"] is [Any] ? root : ["outbounds": [root]]
  guard let reply = try? RoutingDomainDecoder.request("profileEndpoints", payload: ["config": config]) else { return [] }
  return Set(probeLanes(outbounds: config["outbounds"] as? [[String: Any]] ?? [],
    endpoints: reply["endpoints"] as? [[String: Any]] ?? []).map(probeFingerprint))
}

func probeKeys(outbound data: Data) -> Set<String> {
  guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return [] }
  return probeKeys(outbound: root)
}

/// The plain lanes of `endpoints` as profileEndpoints returns them for `outbounds`.
func probeLanes(outbounds: [[String: Any]], endpoints: [[String: Any]]) -> Set<String> {
  var lanes = Set<String>()
  let root: [String: Any] = ["outbounds": outbounds]
  for endpoint in endpoints {
    guard endpoint["physical"] as? Bool == true, let host = endpoint["host"] as? String, !host.isEmpty else { continue }
    lanes.insert(host.lowercased())
    for address in endpoint["addresses"] as? [String] ?? [] where !address.isEmpty {
      lanes.insert(address.lowercased())
    }
    let stream = (endpoint["streamPath"] as? String).flatMap { $0.isEmpty ? nil : jsonPointer(root, path: $0) as? [String: Any] }
    let path = (endpoint["addressPath"] as? String ?? "").split(separator: "/")
    let outbound = (path.count > 2 && path[0] == "outbounds")
      ? Int(path[1]).flatMap { outbounds.indices.contains($0) ? outbounds[$0] : nil }
      : nil
    if let name = probeName(outbound: outbound, stream: stream, host: host) {
      lanes.insert(name)
    }
  }
  return lanes
}

private func jsonPointer(_ root: Any, path: String) -> Any? {
  guard path.hasPrefix("/") else { return nil }
  var current: Any = root
  for raw in path.dropFirst().split(separator: "/", omittingEmptySubsequences: false) {
    let token = raw.replacingOccurrences(of: "~1", with: "/").replacingOccurrences(of: "~0", with: "~")
    if let object = current as? [String: Any], let next = object[token] {
      current = next
    } else if let array = current as? [Any], let index = Int(token), array.indices.contains(index) {
      current = array[index]
    } else {
      return nil
    }
  }
  return current
}

/// The SNI a handshake on `stream` to `host` sends: TLS without a name sends the address; ShadowQUIC keeps its
/// name in its own settings.
private func probeName(outbound: [String: Any]?, stream: [String: Any]?, host: String) -> String? {
  let settings = outbound?["settings"] as? [String: Any]
  let named = ["realitySettings", "tlsSettings"].lazy
    .compactMap { (stream?[$0] as? [String: Any])?["serverName"] as? String }.first { !$0.isEmpty }
  let own = outbound?["protocol"] as? String == "shadowquic" ? settings?["serverName"] as? String : nil
  let address = ["tls", "reality"].contains(stream?["security"] as? String ?? "") ? host : nil
  return (named ?? own.flatMap { $0.isEmpty ? nil : $0 } ?? address)?.lowercased()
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
