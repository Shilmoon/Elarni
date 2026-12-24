import CryptoKit
import Foundation

/// The lanes a probe of a server uses, hashed (`probeFingerprint`): the hosts the device dials (the physical
/// endpoints profileEndpoints names: a chain's first hop, each WireGuard peer, never an interface address) and
/// the SNI their handshakes send. TSPU counts handshakes per SNI and per server, so tests that share a lane
/// start at least 500 ms apart, two at a time. Empty for a profile the domain rejects.
func probeKeys(outbound root: [String: Any]) -> Set<String> {
  storedEndpointFacts(reply: endpointManifest(outbound: root)).probeKeys
}

func probeKeys(outbound data: Data) -> Set<String> {
  guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return [] }
  return probeKeys(outbound: root)
}

/// What a stored server keeps of one profileEndpoints reply, asked at import, refresh and edit so a snapshot asks the
/// domain nothing: its probe lanes (`probeKeys`), and `xdns`: the outbound its transport summary describes (the
/// first) reaches its server through XDNS resolvers (role "xdnsResolver"), so its transport line says "DNS tunnel".
/// Another outbound's resolvers (a hop's, a backup's) and an ordinary mKCP stream do not count. Empty lanes and no
/// XDNS for a profile the domain rejects.
func storedEndpointFacts(outbound data: Data) -> (probeKeys: Set<String>, xdns: Bool) {
  guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return ([], false) }
  return storedEndpointFacts(reply: endpointManifest(outbound: root))
}

private func storedEndpointFacts(reply: [String: Any]?) -> (probeKeys: Set<String>, xdns: Bool) {
  let lanes = reply?["probeLanes"] as? [String] ?? []
  let endpoints = reply?["endpoints"] as? [[String: Any]] ?? []
  let xdns = endpoints.contains {
    $0["role"] as? String == "xdnsResolver" && ($0["addressPath"] as? String)?.hasPrefix("/outbounds/0/") == true
  }
  return (Set(lanes.filter { !$0.isEmpty }.map(probeFingerprint)), xdns)
}

/// The outbound of a saved server that is Trojan with Mux on (profileEndpoints `trojanMux`), as its index.
func trojanMuxOutbound(_ root: [String: Any]) -> Int? {
  (endpointManifest(outbound: root)?["trojanMux"] as? NSNumber)?.intValue
}

private func endpointManifest(outbound root: [String: Any]) -> [String: Any]? {
  let config: [String: Any] = root["outbounds"] is [Any] ? root : ["outbounds": [root]]
  return try? RoutingDomainDecoder.request("profileEndpoints", payload: ["config": config])
}

/// What a direct (TCP or ICMP) test of a server dials: the first host the device dials for it, as macOS and iOS
/// share. An XDNS server has none: its first hop is a public resolver, whose answer says nothing of the server.
enum DirectProbeTarget: Equatable {
  case endpoint(host: String, port: UInt16)
  /// The test type cannot measure this server.
  case unsupported
  /// The domain rejects the profile.
  case invalid
}

func directProbeTarget(outbound root: [String: Any], tcp: Bool) -> DirectProbeTarget {
  guard let endpoints = profileEndpoints(outbound: root) else { return .invalid }
  guard let endpoint = endpoints.first(where: { $0["physical"] as? Bool == true }),
        let host = endpoint["host"] as? String,
        let port = (endpoint["port"] as? NSNumber)?.intValue,
        !host.isEmpty, (1...65_535).contains(port) else { return .invalid }
  if endpoint["role"] as? String == "xdnsResolver" || (tcp && endpoint["supportsTcpProbe"] as? Bool != true) {
    return .unsupported
  }
  return .endpoint(host: host, port: UInt16(port))
}

/// Whether a profile reaches its server through XDNS resolvers (profileEndpoints role "xdnsResolver").
func carriesXDNS(outbound root: [String: Any]) -> Bool {
  profileEndpoints(outbound: root)?.contains { $0["role"] as? String == "xdnsResolver" } ?? false
}

private func profileEndpoints(outbound root: [String: Any]) -> [[String: Any]]? {
  let config: [String: Any] = root["outbounds"] == nil ? ["outbounds": [root]] : root
  return (try? RoutingDomainDecoder.request("profileEndpoints", payload: ["config": config]))?["endpoints"] as? [[String: Any]]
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
