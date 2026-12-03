import Foundation

/// The SNI a probe's handshake sends: bulk tests run at most two probes per SNI,
/// as TSPU counts handshakes per SNI. TLS without a name sends the address;
/// ShadowQUIC keeps its name in its own settings.
func probeKey(outbound data: Data) -> String? {
  guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
  for outbound in root["outbounds"] as? [[String: Any]] ?? [root] {
    let stream = outbound["streamSettings"] as? [String: Any]
    let settings = outbound["settings"] as? [String: Any]
    let server = ((settings?["vnext"] ?? settings?["servers"]) as? [[String: Any]])?.first
    let named = ["realitySettings", "tlsSettings"].lazy
      .compactMap { (stream?[$0] as? [String: Any])?["serverName"] as? String }.first { !$0.isEmpty }
    let address = ["tls", "reality"].contains(stream?["security"] as? String ?? "")
      ? settings?["address"] as? String ?? server?["address"] as? String : nil
    let own = outbound["protocol"] as? String == "shadowquic" ? settings?["serverName"] as? String : nil
    if let key = named ?? own.flatMap({ $0.isEmpty ? nil : $0 }) ?? address, !key.isEmpty { return key.lowercased() }
  }
  return nil
}

/// TSPU freezes an SNI after more than 3 near-simultaneous handshakes, so bulk
/// tests run at most two probes per key at a time, in the given order otherwise.
struct ProbeLanes<Item> {
  private var queues: [(key: String, items: [Item])] = []
  private var busy: [String: Int] = [:]

  init(_ items: [Item], key: (Item) -> String) {
    var index: [String: Int] = [:]
    for item in items {
      let name = key(item)
      if let position = index[name] { queues[position].items.append(item) }
      else { index[name] = queues.count; queues.append((name, [item])) }
    }
  }

  mutating func next() -> (key: String, item: Item)? {
    guard let position = queues.firstIndex(where: { busy[$0.key, default: 0] < 2 }) else { return nil }
    let key = queues[position].key
    let item = queues[position].items.removeFirst()
    if queues[position].items.isEmpty { queues.remove(at: position) }
    busy[key, default: 0] += 1
    return (key, item)
  }

  mutating func finish(_ key: String) { busy[key, default: 1] -= 1 }
}
