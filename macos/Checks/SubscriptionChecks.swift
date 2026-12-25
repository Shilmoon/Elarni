import Foundation
import CoreImage
import CryptoKit
import Darwin
import Security

extension RoutingStore {
  /// A provider's profile behind an onadd link: its subscription uses it. Plain JSON only adds the profile.
  func importProviderOn(_ json: String, subscriptionID: String) throws {
    try importProvider("happ://routing/onadd/" + Data(json.utf8).base64EncodedString(), subscriptionID: subscriptionID)
  }
}

@main
@MainActor
struct SubscriptionChecks {
  struct Failure: Error { let message: String }

  static func expect(_ condition: @autoclosure () throws -> Bool, _ message: String) throws {
    if try !condition() { throw Failure(message: message) }
  }

  // The selected server's credentials, as the app reads them for the tunnel plan.
  static func selectedRef(_ store: SubscriptionStore) -> String? {
    store.selectedNodeID().flatMap { try? store.outboundRef(nodeID: $0) }
  }

  // A store in `directory` with its routing store beside it and its secrets in memory.
  static func memoryStore(_ directory: URL, _ secrets: MemorySecrets = MemorySecrets()) throws -> SubscriptionStore {
    try SubscriptionStore(directory: directory,
      routing: RoutingStore(directory: directory.appendingPathComponent("routing")), secretAccess: secrets.access())
  }

  static var currentCheck = "startup"

  static func main() async {
    let args = Array(CommandLine.arguments.dropFirst())
    if let index = args.firstIndex(of: "--core"), index + 1 < args.count {
      let core = URL(fileURLWithPath: args[index + 1])
      ProbeProcess.setExecutableResolver { core }
    }
    do { try await run() }
    catch let failure as Failure {
      fputs("FAIL [\(currentCheck)] \(failure.message)\n", stderr)
      exit(1)
    } catch RoutingStoreError.policy(let err) {
      fputs("FAIL [\(currentCheck)] policy error: \(err.code) reason=\(err.reason ?? "nil")\n", stderr)
      exit(1)
    } catch {
      // Network and converter errors can include credentials. Never print descriptions or userInfo.
      let ns = error as NSError
      fputs("FAIL [\(currentCheck)] subscription check failed: \(type(of: error)) (\(ns.domain)#\(ns.code))\n", stderr)
      exit(1)
    }
  }

  static func run() async throws {
    let directory = FileManager.default.temporaryDirectory
      .appendingPathComponent("elarni-subscription-checks-\(UUID())", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let routing = try RoutingStore(directory: directory.appendingPathComponent("routing"))
    let store = try SubscriptionStore(directory: directory, routing: routing, secretAccess: .catalogKeyOnly)
    let vless = "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?encryption=none&security=tls&sni=example.com&type=tcp#Test"
    let hy2 = "hysteria2://fixture-password@192.0.2.2:443?sni=example.com#Hysteria"
    let feed = "# provider comment\n\(vless)\nincy://settings/ignored-provider-metadata\n\(hy2)\n"
    var passed = 0
    passed += try await catalogSealChecks(directory: directory.appendingPathComponent("catalog-seal"))
    passed += try routingRefreshChecks(directory: directory.appendingPathComponent("routing-refresh"))
    passed += try await backupRulesChecks(directory: directory.appendingPathComponent("routing-backup-rules"))
    passed += try await routingAssetChecks(directory: directory.appendingPathComponent("routing-assets"))
    passed += try await missingGeodataChecks(directory: directory.appendingPathComponent("routing-missing-geodata"))
    passed += try await externalGeodataChecks(directory: directory.appendingPathComponent("routing-external-geodata"))
    passed += try await largeGeofileChecks(directory: directory.appendingPathComponent("routing-large-geodata"))
    passed += try await routingMigrationChecks(directory: directory.appendingPathComponent("routing-migration"))
    passed += try desktopSnapshotContractChecks(directory: directory.appendingPathComponent("desktop-snapshot-contract"))
    passed += try await sharingEligibilityChecks(directory: directory.appendingPathComponent("sharing-eligibility"))
    func check(_ name: String, _ body: () throws -> Void) throws {
      currentCheck = name
      try body()
      passed += 1
      print("PASS \(name)")
    }
    func checkAsync(_ name: String, _ body: () async throws -> Void) async throws {
      currentCheck = name
      try await body()
      passed += 1
      print("PASS \(name)")
    }

    try check("DomainBridge enforces ABI, handle allocation, buffer copy before free, and JSON parsing") {
      final class Trace: @unchecked Sendable {
        private let lock = NSLock(); private var list: [String] = []
        func add(_ item: String) { lock.withLock { list.append(item) } }
        var snapshot: [String] { lock.withLock { list } }
      }
      @Sendable func alloc(_ bytes: [UInt8]) -> DomainBridge.OutputBuffer {
        let cap = max(bytes.count, 1), ptr = UnsafeMutablePointer<UInt8>.allocate(capacity: cap)
        if !bytes.isEmpty { bytes.withUnsafeBufferPointer { ptr.initialize(from: $0.baseAddress!, count: bytes.count) } }
        return DomainBridge.OutputBuffer(data: ptr, len: bytes.count, capacity: cap)
      }
      let failTrace = Trace()
      var hooks = DomainBridge.Hooks(
        abiVersion: { DomainBridge.expectedABIVersion },
        handleNew: { failTrace.add("new"); return nil },
        handleFree: { _ in failTrace.add("hfree") },
        request: { _, _, _, _ in failTrace.add("req"); return DomainBridge.okStatus },
        bufferFree: { _ in failTrace.add("bfree") }
      )
      do { _ = try DomainBridge.request("op", payload: [:], hooks: hooks); throw Failure(message: "nil handle succeeded") }
      catch DomainBridge.BridgeError.handleAllocationFailed { try expect(failTrace.snapshot == ["new"], "nil handle trace") }
      hooks.abiVersion = { DomainBridge.expectedABIVersion + 1 }
      do { _ = try DomainBridge.request("op", payload: [:], hooks: hooks); throw Failure(message: "bad ABI succeeded") }
      catch DomainBridge.BridgeError.abiMismatch {}
      for (bytes, status, expectCode) in [(nil as [UInt8]?, DomainBridge.okStatus, nil as String?),
                                          ([], DomainBridge.okStatus, nil),
                                          (Array("not-json".utf8), DomainBridge.okStatus, nil),
                                          (Array("{\"code\":\"invalidRouting\"}".utf8), DomainBridge.parseErrorStatus, "invalidRouting")] {
        let trace = Trace()
        let reply = try DomainBridge.request("op", payload: [:], hooks: DomainBridge.Hooks(
          abiVersion: { DomainBridge.expectedABIVersion }, handleNew: { trace.add("new"); return OpaquePointer(bitPattern: 0x1000) },
          handleFree: { _ in trace.add("hfree") },
          request: { _, _, _, out in trace.add("req"); out = bytes.map(alloc) ?? DomainBridge.OutputBuffer(); return status },
          bufferFree: { trace.add("bfree"); if let p = $0.data { p.initialize(repeating: 0x58, count: max($0.capacity, 1)); p.deallocate() } }
        ))
        // Two statements: Xcode 26's compiler fails on all of it in one.
        let sent = bytes.map { Data($0) }, code = reply.jsonObject()?["code"] as? String
        try expect(reply.status == status && reply.data == sent && code == expectCode && trace.snapshot == ["new", "req", "bfree", "hfree"], "bridge reply")
      }
      let hex = String(repeating: "0123456789abcdef", count: 4), uuid = "01234567-89ab-cdef-0123-456789abcdef"
      try expect(RoutingStore.isHexAssetRevision(hex) && RoutingStore.isLegacyUUIDAssetRevision(uuid) && !RoutingStore.isValidAssetRevision(hex.uppercased()) && !RoutingStore.isValidAssetRevision(""), "routing asset revision")
    }

    // Force atomic replacement to fail without permissions assumptions. Only
    // these disposable fixture files are moved, and the original bytes survive.
    func blockedPublication(_ url: URL, _ body: () throws -> Void) throws {
      let saved = url.appendingPathExtension("saved")
      try FileManager.default.moveItem(at: url, to: saved)
      defer {
        try? FileManager.default.removeItem(at: url)
        try? FileManager.default.moveItem(at: saved, to: url)
      }
      try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
      do {
        try body()
        throw Failure(message: "blocked catalog publication succeeded")
      } catch let error as NSError where error.domain == NSCocoaErrorDomain { }
    }

    try check("failed subscription rename preserves memory, disk and later publication") {
      let root = directory.appendingPathComponent("rename-failure")
      let secrets = MemorySecrets()
      let candidate = try memoryStore(root, secrets)
      candidate.now = { Date(timeIntervalSince1970: 1_700_000_000) }
      let id = try candidate.register(urlText: "https://example.org/fixture")
      _ = try candidate.rename(id: id, name: "Original")
      let original = candidate.snapshot() as NSDictionary
      let file = root.appendingPathComponent("subscriptions-v1.json")
      let bytes = try Data(contentsOf: file)
      try blockedPublication(file) { _ = try candidate.rename(id: id, name: "Rejected") }
      try expect((candidate.snapshot() as NSDictionary).isEqual(original), "failed rename changed memory")
      try expect(Data(contentsOf: file) == bytes, "failed rename changed disk")
      _ = try candidate.register(urlText: "https://example.org/another-fixture")
      let reopened = try memoryStore(root, secrets)
      let groups = reopened.snapshot()["subscriptions"] as! [[String: Any]]
      try expect(groups.first { $0["id"] as? String == id }?["name"] as? String == "Original",
        "later save committed a rejected rename")
    }

    try check("subscriptionFetchOptions fixture parity and store validation") {
      let fixtureURL = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
        .appendingPathComponent("native/elarni-domain/tests/fixtures/subscription_fetch_options.json")
      let raw = try Data(contentsOf: fixtureURL)
      guard let fixtureJSON = try JSONSerialization.jsonObject(with: raw) as? [String: Any],
            let cases = fixtureJSON["cases"] as? [[String: Any]], !cases.isEmpty,
            let fallbackHostCases = fixtureJSON["fallbackHostCases"] as? [[String: Any]], !fallbackHostCases.isEmpty else {
        throw Failure(message: "subscription_fetch_options.json could not be decoded")
      }
      for item in cases {
        let name = item["name"] as? String ?? "unnamed"
        guard let payload = item["payload"] as? [String: Any],
              let expected = item["response"] as? [String: Any] else {
          throw Failure(message: "malformed fixture case \(name)")
        }
        let actual = try RoutingDomainDecoder.request("subscriptionFetchOptions", payload: payload)
        try expect(NSDictionary(dictionary: actual).isEqual(to: expected),
          "subscriptionFetchOptions mismatch for \(name)")
      }

      let root = directory.appendingPathComponent("fetch-options-parity")
      let secrets = MemorySecrets()
      let candidate = try memoryStore(root, secrets)
      let id = try candidate.register(urlText: "https://provider.example/feed")

      let currentGroup: () -> [String: Any] = {
        (candidate.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == id }!
      }
      let expectRejected: ([String: Any], String) throws -> Void = { options, label in
        do {
          _ = try candidate.updateFetchOptions(id: id, options: options)
          throw Failure(message: "updateFetchOptions accepted \(label)")
        } catch SubscriptionError.invalidURL {}
      }

      // Missing override, boundaries 1 and 168, and valid host forms (IPv4, bracketed IPv6, hostname).
      _ = try candidate.updateFetchOptions(id: id, options: ["fallbackHosts": [String]()])
      try expect((currentGroup()["fetchOptions"] as? [String: String])?["refreshHours"] == nil, "missing override persisted refreshHours")
      for validHours in ["1", "168"] {
        _ = try candidate.updateFetchOptions(id: id, options: ["fallbackHosts": [String](), "refreshHours": validHours])
        try expect((currentGroup()["fetchOptions"] as? [String: String])?["refreshHours"] == validHours, "refreshHours \(validHours) did not persist")
      }
      let eightHosts = (1...8).map { "mirror\($0).example" }
      _ = try candidate.updateFetchOptions(id: id, options: ["fallbackHosts": eightHosts, "refreshHours": "12"])
      try expect(currentGroup()["fallbackHosts"] as? [String] == eightHosts, "8 valid fallback hosts did not persist")
      let mixedHosts = ["mirror.example", "127.0.0.1", "[::1]", "[2001:db8::1]"]
      _ = try candidate.updateFetchOptions(id: id, options: ["fallbackHosts": mixedHosts, "refreshHours": "24"])
      try expect(currentGroup()["fallbackHosts"] as? [String] == mixedHosts, "mixed fallback hosts did not persist")

      // Reject leading zeroes, out-of-range refreshHours, unknown fields, non-string types, missing/excess/invalid fallbackHosts, and non-JSON values.
      for badHours in ["", "0", "00", "01", "09", "012", "169", " 2", "2 ", "-1", "+1", "1.5", "2h"] {
        try expectRejected(["fallbackHosts": [String](), "refreshHours": badHours], "refreshHours \(badHours)")
      }
      try expectRejected(["fallbackHosts": [String](), "refreshHours": 2], "non-string refreshHours")
      try expectRejected(["fallbackHosts": [String](), "refreshHours": NSNull()], "null refreshHours")
      try expectRejected(["fallbackHosts": [String](), "refreshHours": Date()], "non-JSON Date")
      try expectRejected(["fallbackHosts": [String](), "userAgent": 123], "non-string transport option")
      try expectRejected(["fallbackHosts": [String](), "extra": "x"], "unknown field")
      try expectRejected(["refreshHours": "6"], "missing fallbackHosts")
      try expectRejected(["fallbackHosts": NSNull()], "null fallbackHosts")
      try expectRejected(["fallbackHosts": "mirror.example"], "non-array fallbackHosts")
      try expectRejected(["fallbackHosts": ["mirror.example", 42]], "non-string fallbackHost item")
      try expectRejected(["fallbackHosts": eightHosts + ["mirror9.example"]], "9 fallback hosts")
      for entry in fallbackHostCases where (entry["valid"] as? Bool) == false {
        let badHost = entry["host"] as! String
        try expectRejected(["fallbackHosts": [badHost]], "invalid fallbackHost \(badHost)")
      }
      // Go transport validation remains authoritative (bad httpHost rejected).
      try expectRejected(["fallbackHosts": [String](), "httpHost": "bad/host"], "invalid Go httpHost")
      // Every rejected update must leave previously saved options intact.
      try expect(currentGroup()["fallbackHosts"] as? [String] == mixedHosts, "rejected update mutated fallbackHosts")
      try expect((currentGroup()["fetchOptions"] as? [String: String])?["refreshHours"] == "24", "rejected update mutated fetchOptions")
    }

    try check("a subscription whose source is gone does not block adding another") {
      // Secrets stay on their device, so a restored catalog can name sources the Keychain lacks.
      let root = directory.appendingPathComponent("missing-source")
      let secrets = MemorySecrets()
      let candidate = try memoryStore(root, secrets)
      let restored = try candidate.register(urlText: "https://example.org/restored")
      secrets.values.removeValue(forKey: "true:subscription.\(restored).source")
      let added = try candidate.register(urlText: "https://example.org/added")
      try expect(added != restored, "the new URL matched the unreadable subscription")
      try expect(candidate.register(urlText: "https://example.org/added") == added, "a readable duplicate was added again")
      // A port the feed download refuses adds nothing to retry.
      let count = (candidate.snapshot()["subscriptions"] as! [[String: Any]]).count
      for bad in ["https://example.org:0/feed", "https://example.org:65536/feed"] {
        do {
          _ = try candidate.register(urlText: bad)
          throw Failure(message: "\(bad) was registered")
        } catch SubscriptionError.invalidURL {}
      }
      try expect((candidate.snapshot()["subscriptions"] as! [[String: Any]]).count == count, "an unfetchable port was kept")
      // Entered as a subscription's link, a server's link, an HTTP proxy or a routing link adds nothing.
      for text in ["http://127.0.0.1:8080", "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:18080?encryption=none#S",
                   "happ://routing/onadd/e30=", "not a link"] {
        do {
          _ = try candidate.registerSubscription(urlText: text)
          throw Failure(message: "\(text) was registered as a subscription")
        } catch SubscriptionError.notSubscriptionURL {}
      }
      try expect((candidate.snapshot()["subscriptions"] as! [[String: Any]]).count == count, "a refused link was kept")
      try expect(candidate.registerSubscription(urlText: "  https://example.org/added\n") == added,
        "a typed subscription link did not find its stored subscription")
    }

    try check("a snapshot past the 4096-name location cache cap keeps every node's domain location") {
      let root = directory.appendingPathComponent("location-cache-boundary")
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      let nodes: [[String: Any]] = (0..<4097).map { index in
        [
          "id": "n-\(index)",
          "name": index == 0 ? "Türkiye Istanbul" : "Server \(index)",
          "protocolName": "VLESS",
          "transport": "tcp",
          "security": "tls",
          "outboundRef": "synthetic-\(index)",
          "format": "xrayProfile",
          "serverRouting": false,
          "probeKeys": [] as [String],
        ]
      }
      let record: [String: Any] = [
        "id": "large",
        "providerName": "Large",
        "sourceRef": "synthetic",
        "status": "ready",
        "nodes": nodes,
      ]
      try JSONSerialization.data(withJSONObject: ["schemaVersion": 1, "subscriptions": [record]])
        .write(to: root.appendingPathComponent("subscriptions-v1.json"))
      let opened = try memoryStore(root)
      let snapshotNodes = ((opened.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]]) ?? []
      try expect(snapshotNodes.count == 4097, "expected 4097 snapshot nodes")
      let firstLocation = snapshotNodes.first?["location"] as? [String: Any]
      try expect(firstLocation?["code"] as? String == "TR", "first server lost TR location after batch 2 cache eviction")
      try expect(firstLocation?["displayName"] as? String == "Türkiye Istanbul", "first server displayName mismatch")
      try expect(snapshotNodes.last?["location"] is [String: Any], "last server missing location metadata")
    }

    try check("opening SubscriptionStore with a custom directory keeps its default routing store inside that directory") {
      let root = directory.appendingPathComponent("isolated-default-routing", isDirectory: true)
      _ = try SubscriptionStore(directory: root, secretAccess: MemorySecrets().access())
      let routingDir = root.appendingPathComponent("routing", isDirectory: true)
      try expect(
        FileManager.default.fileExists(atPath: routingDir.appendingPathComponent("Revisions").path) &&
        FileManager.default.fileExists(atPath: routingDir.appendingPathComponent("Assets").path),
        "default routing store was not created under the supplied directory"
      )
    }

    try check("a direct test dials a server's first endpoint, never an XDNS server's resolvers") {
      let xdns: [String: Any] = ["tag": "proxy", "protocol": "vless",
        "settings": ["vnext": [["address": "192.0.2.10", "port": 53,
                                "users": [["id": "00000000-0000-4000-8000-000000000001", "encryption": "none"]]]]],
        "streamSettings": ["network": "kcp", "security": "tls", "tlsSettings": ["serverName": "vpn.example.com"],
          "finalmask": ["udp": [["type": "xdns", "settings": [
            "domains": [["names": ["t.example.com"], "types": [16]]],
            "resolvers": [["addrs": ["udp://192.0.2.53:53"]]]]]]]]]
      let plain: [String: Any] = ["protocol": "vless", "settings": ["address": "192.0.2.3", "port": 443]]
      let quic: [String: Any] = ["protocol": "hysteria", "settings": ["version": 2, "address": "192.0.2.4", "port": 443],
        "streamSettings": ["network": "hysteria", "security": "tls"]]
      // The resolver's answer says nothing of the server behind it, and its address is no server's.
      for root in [xdns, ["outbounds": [xdns]]] as [[String: Any]] {
        for tcp in [true, false] {
          try expect(directProbeTarget(outbound: root, tcp: tcp) == .unsupported, "an XDNS server was tested directly (tcp \(tcp))")
        }
        try expect(carriesXDNS(outbound: root), "an XDNS server was not told apart")
      }
      try expect(directProbeTarget(outbound: plain, tcp: true) == .endpoint(host: "192.0.2.3", port: 443) && !carriesXDNS(outbound: plain),
        "an ordinary server's direct test changed")
      try expect(directProbeTarget(outbound: quic, tcp: true) == .unsupported &&
        directProbeTarget(outbound: quic, tcp: false) == .endpoint(host: "192.0.2.4", port: 443),
        "a UDP-only server's direct tests changed")
      try expect(directProbeTarget(outbound: ["url": "tg://proxy?server=1"], tcp: false) == .invalid, "a rejected profile had a target")
    }

    try check("only a server whose own outbound reaches it through XDNS resolvers is stored as a DNS tunnel") {
      let mask: [String: Any] = ["udp": [["type": "xdns", "settings": [
        "domains": [["names": ["t.example.com"], "types": [16]]], "resolvers": [["addrs": ["udp://192.0.2.53:53"]]]]]]]
      func server(_ tag: String, _ address: String, mask: [String: Any]?) -> [String: Any] {
        var stream: [String: Any] = ["network": "kcp", "security": "tls", "tlsSettings": ["serverName": "vpn.example.com"]]
        stream["finalmask"] = mask
        return ["tag": tag, "protocol": "vless", "streamSettings": stream,
          "settings": ["vnext": [["address": address, "port": 443,
                                  "users": [["id": "00000000-0000-4000-8000-000000000001", "encryption": "none"]]]]]]
      }
      let xdns = server("proxy", "192.0.2.10", mask: mask)
      let kcp = server("proxy", "192.0.2.11", mask: nil)
      let cases: [(String, [String: Any], Bool)] = [
        ("a bare XDNS outbound", xdns, true),
        ("a profile whose first outbound is XDNS", ["outbounds": [xdns, ["tag": "direct", "protocol": "freedom"]]], true),
        ("ordinary mKCP", kcp, false),
        ("a profile whose XDNS outbound is a backup", ["outbounds": [kcp, server("backup", "192.0.2.12", mask: mask)]], false),
        ("a profile the domain rejects", ["url": "tg://proxy?server=1"], false),
      ]
      for (name, root, expected) in cases {
        let data = try JSONSerialization.data(withJSONObject: root)
        let facts = storedEndpointFacts(outbound: data)
        try expect(facts.xdns == expected, "\(name) was \(expected ? "not " : "")stored as a DNS tunnel")
        // The same reply gives the probe lanes a stored server always had.
        try expect(facts.probeKeys == probeKeys(outbound: root), "\(name) changed its probe lanes")
      }
      try expect(storedEndpointFacts(outbound: Data("not json".utf8)) == ([], false), "unreadable bytes were a DNS tunnel")
    }

    try check("a snapshot names a stored DNS tunnel server and leaves every other server's map as it was") {
      let root = directory.appendingPathComponent("xdns-snapshot")
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      func stored(_ id: String, xdns: Bool?) -> [String: Any] {
        var node: [String: Any] = ["id": id, "name": "Server \(id) with a long name that the rows have to wrap or cut",
          "protocolName": "VLESS", "transport": "kcp", "security": "tls", "outboundRef": "synthetic-\(id)",
          "format": "xrayOutbound", "probeKeys": [] as [String]]
        node["xdns"] = xdns
        return node
      }
      let record: [String: Any] = ["id": "s", "providerName": "Provider", "sourceRef": "synthetic", "status": "ready",
        "nodes": [stored("dns", xdns: true), stored("plain", xdns: nil)]]
      try JSONSerialization.data(withJSONObject: ["schemaVersion": 1, "subscriptions": [record]])
        .write(to: root.appendingPathComponent("subscriptions-v1.json"))
      let secrets = MemorySecrets()
      let opened = try SubscriptionStore(directory: root,
        routing: RoutingStore(directory: root.appendingPathComponent("routing")), secretAccess: secrets.access())
      let nodes = ((opened.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]]) ?? []
      try expect(nodes.count == 2 && nodes[0]["dnsTunnel"] as? Bool == true, "the snapshot did not name the DNS tunnel server")
      try expect(nodes[1]["dnsTunnel"] == nil, "an ordinary server's map gained a dnsTunnel key")
      try expect(Set(nodes[0].keys).subtracting(nodes[1].keys) == ["dnsTunnel"], "a DNS tunnel server's map differs by more than dnsTunnel")
      try expect(opened.xdns(nodeID: "dns") && !opened.xdns(nodeID: "plain") && !opened.xdns(nodeID: "missing"),
        "the store's xdns differs from the stored records")
      try expect(secrets.reads == 0, "the DNS tunnel fact read \(secrets.reads) Keychain items")
    }

    // Which server takes over from a selected one a refresh removed is the shared merge's rule (D-5), pinned by
    // subscription_merge.json ("the selected server is gone, recovery on: recovery list first, then this feed (D-5)",
    // "... recovery off: this feed only", "... nothing usable is left: clear"); refreshChecks checks the store's use of it.
    try check("bulk tests run at most two probes per SNI or dialed host, keyed by what the handshake sends") {
      func keys(_ outbound: [String: Any]) throws -> Set<String> {
        probeKeys(outbound: try JSONSerialization.data(withJSONObject: outbound))
      }
      func hashed(_ lanes: String...) -> Set<String> { Set(lanes.map(probeFingerprint)) }
      try expect(probeFingerprint("Shared.Example") == probeFingerprint("shared.example") &&
        probeFingerprint("shared.example").count == 64, "a lane is not normalised before its hash")
      try expect(keys(["protocol": "vless", "settings": ["address": "192.0.2.1", "port": 443],
        "streamSettings": ["security": "reality", "realitySettings": ["serverName": "Shared.Example"]]]) ==
        hashed("shared.example", "192.0.2.1"), "the REALITY server name and its address are not the probe keys")
      try expect(keys(["outbounds": [["protocol": "vmess", "settings": ["vnext": [["address": "Address.Example", "port": 443]]],
        "streamSettings": ["security": "tls"]]]]) == hashed("address.example"), "TLS without a name did not key by its address")
      try expect(keys(["protocol": "vless", "settings": ["address": "192.0.2.3", "port": 443]]) == hashed("192.0.2.3"),
        "a plain server got an SNI key")
      try expect(keys(["protocol": "shadowquic", "settings": ["address": "192.0.2.4", "port": 443, "serverName": "Cover.Example"]]) ==
        hashed("cover.example", "192.0.2.4"), "ShadowQUIC's server name is not the probe key")
      // A chain dials its first hop: the proxy's own name and address travel inside that connection.
      try expect(keys(["outbounds": [
        ["tag": "proxy", "protocol": "vless", "settings": ["address": "inner.example", "port": 443],
         "streamSettings": ["security": "reality", "realitySettings": ["serverName": "inner-sni.example"],
                            "sockopt": ["dialerProxy": "hop"]]],
        ["tag": "hop", "protocol": "trojan", "settings": ["servers": [["address": "Hop.Example", "port": 443, "password": "x"]]],
         "streamSettings": ["security": "tls", "tlsSettings": ["serverName": "Hop-SNI.example"]]],
      ]]) == hashed("hop-sni.example", "hop.example"), "a chain's lanes are not its first hop's")
      // WireGuard dials each peer, never its interface address.
      try expect(keys(["protocol": "wireguard", "settings": ["address": ["10.0.0.2/32"], "secretKey": "x",
        "peers": [["endpoint": "[2001:DB8::1]:51820", "publicKey": "y"], ["endpoint": "Peer.Example:443", "publicKey": "z"]]]]) ==
        hashed("2001:db8::1", "peer.example"), "WireGuard's lanes are not its peers")
      // XHTTP download reads SNI from its own streamPath, and static dns.hosts IPs join the lane set.
      try expect(keys([
        "dns": ["hosts": ["up.example": "192.0.2.10", "down.example": ["192.0.2.20", "2001:DB8::20"]]],
        "outbounds": [[
          "protocol": "vless",
          "settings": ["address": "up.example", "port": 443],
          "streamSettings": [
            "network": "xhttp",
            "security": "reality",
            "realitySettings": ["serverName": "Up-SNI.example"],
            "xhttpSettings": ["extra": ["downloadSettings": [
              "address": "down.example", "port": 443,
              "security": "tls", "tlsSettings": ["serverName": "Down-SNI.example"],
            ]]],
          ],
        ]],
      ]) == hashed("up.example", "up-sni.example", "192.0.2.10", "down.example", "down-sni.example", "192.0.2.20", "2001:db8::20"),
        "XHTTP download streamPath SNI or static dns.hosts addresses were missing from probe keys")
      try expect(keys(["url": "tg://proxy?server=1"]) == [],
        "a profile the domain rejects did not return empty probe keys")
      var lanes = ProbeLanes(Array(0..<8)) { [$0 < 6 ? "shared" : "other", "sni\($0)"] }
      let first = lanes.next(at: 0)
      try expect(first?.item == 0 && lanes.next(at: 0)?.item == 6, "unrelated addresses did not start together")
      try expect(lanes.next(at: 0.499) == nil && lanes.nextStart() == 0.5, "shared address started early")
      try expect(lanes.next(at: 0.5)?.item == 1 && lanes.next(at: 0.5)?.item == 7, "second probes did not start")
      try expect(lanes.next(at: 1) == nil, "three probes shared one address")
      lanes.finish(first!.keys)
      try expect(lanes.next(at: 1)?.item == 2 && lanes.next(at: 1) == nil, "a finished probe did not free its address")
      // Retaining ProbeStartSpacing across batches spaces back-to-back single-server tests.
      var batch1 = ProbeLanes(["a"]) { _ in ["shared"] }
      try expect(batch1.next(at: 10.0)?.item == "a", "first batch did not start")
      var batch2 = ProbeLanes(["b"], starts: batch1.starts) { _ in ["shared"] }
      try expect(batch2.next(at: 10.05) == nil && batch2.nextStart() == 10.5, "second batch ignored the prior batch's start time")
      try expect(batch2.next(at: 10.5)?.item == "b", "second batch did not start after 500 ms")
      // ProbeStartSpacing is a shared reference: concurrent external starts are visible immediately
      // to an active ProbeLanes and are never erased when ProbeLanes starts another lane.
      let sharedStarts = ProbeStartSpacing()
      var concurrent = ProbeLanes(["x", "y"], starts: sharedStarts) { [$0 == "x" ? "laneA" : "laneB"] }
      sharedStarts.started(["laneA"], at: 20.2)
      try expect(concurrent.next(at: 20.4)?.item == "y", "unrelated laneB did not start while laneA was spaced")
      try expect(concurrent.next(at: 20.69) == nil && concurrent.nextStart() == 20.7,
                 "active ProbeLanes ignored concurrent start recorded on shared ProbeStartSpacing")
      try expect(sharedStarts.earliestStart(["laneA"]) == 20.7,
                 "ProbeLanes advancing another lane erased concurrent laneA start")
      try expect(concurrent.next(at: 20.7)?.item == "x", "laneA did not start once shared spacing elapsed")
      // A padded SNI emits both the normalized lane and the untrimmed lowercase lane so freshly
      // computed keys still overlap persisted pre-change Apple digests across different server IPs.
      let paddedKeys = try keys([
        "protocol": "trojan",
        "settings": ["servers": [["address": "192.0.2.9", "port": 443, "password": "x"]]],
        "streamSettings": ["security": "tls", "tlsSettings": ["serverName": " Hop-SNI.Example "]],
      ])
      try expect(paddedKeys == hashed("192.0.2.9", "hop-sni.example", " hop-sni.example "),
        "padded SNI did not retain both normalized and legacy untrimmed probe fingerprints")
      let legacyPersisted: Set<String> = [probeFingerprint("192.0.2.8"), probeFingerprint(" hop-sni.example ")]
      var migrationLanes = ProbeLanes(["persisted", "fresh"]) { $0 == "persisted" ? legacyPersisted : paddedKeys }
      try expect(migrationLanes.next(at: 30.0)?.item == "persisted", "persisted pre-change server did not start")
      try expect(migrationLanes.next(at: 30.499) == nil && migrationLanes.nextStart() == 30.5,
        "freshly computed padded-SNI probe did not wait 500 ms behind persisted pre-change digest")
      try expect(migrationLanes.next(at: 30.5)?.item == "fresh",
        "freshly computed padded-SNI probe did not start after 500 ms")
      let cleanKeys = try keys([
        "protocol": "trojan",
        "settings": ["servers": [["address": "192.0.2.10", "port": 443, "password": "x"]]],
        "streamSettings": ["security": "tls", "tlsSettings": ["serverName": "hop-sni.example"]],
      ])
      var normalizedLanes = ProbeLanes(["padded", "clean"]) { $0 == "padded" ? paddedKeys : cleanKeys }
      try expect(normalizedLanes.next(at: 40.0)?.item == "padded", "padded-SNI server did not start")
      try expect(normalizedLanes.next(at: 40.499) == nil && normalizedLanes.nextStart() == 40.5,
        "clean-SNI probe did not wait 500 ms behind padded-SNI probe")
      try expect(normalizedLanes.next(at: 40.5)?.item == "clean",
        "clean-SNI probe did not start after 500 ms")
      // A whitespace-only realitySettings.serverName preceding a valid tlsSettings.serverName keeps
      // both the legacy untrimmed digest ("   ") and the normalized TLS SNI ("cover.example").
      let blankRealityKeys = try keys([
        "protocol": "trojan",
        "settings": ["servers": [["address": "192.0.2.12", "port": 443, "password": "x"]]],
        "streamSettings": [
          "security": "tls",
          "realitySettings": ["serverName": "   "],
          "tlsSettings": ["serverName": "cover.example"],
        ],
      ])
      try expect(blankRealityKeys == hashed("192.0.2.12", "   ", "cover.example"),
        "blank reality serverName with valid TLS serverName did not keep both legacy and normalized digests")
      let legacyBlankPersisted: Set<String> = [probeFingerprint("192.0.2.11"), probeFingerprint("   ")]
      var blankMigrationLanes = ProbeLanes(["persisted", "fresh"]) { $0 == "persisted" ? legacyBlankPersisted : blankRealityKeys }
      try expect(blankMigrationLanes.next(at: 50.0)?.item == "persisted",
        "persisted blank-reality server did not start")
      try expect(blankMigrationLanes.next(at: 50.499) == nil && blankMigrationLanes.nextStart() == 50.5,
        "fresh blank-reality+TLS probe did not wait 500 ms behind persisted pre-change digest")
      try expect(blankMigrationLanes.next(at: 50.5)?.item == "fresh",
        "fresh blank-reality+TLS probe did not start after 500 ms")
      let cleanCoverKeys = try keys([
        "protocol": "trojan",
        "settings": ["servers": [["address": "192.0.2.13", "port": 443, "password": "x"]]],
        "streamSettings": ["security": "tls", "tlsSettings": ["serverName": "cover.example"]],
      ])
      var coverLanes = ProbeLanes(["blankReality", "cleanCover"]) { $0 == "blankReality" ? blankRealityKeys : cleanCoverKeys }
      try expect(coverLanes.next(at: 60.0)?.item == "blankReality", "blank-reality+TLS server did not start")
      try expect(coverLanes.next(at: 60.499) == nil && coverLanes.nextStart() == 60.5,
        "clean-TLS probe did not wait 500 ms behind blank-reality+TLS probe")
      try expect(coverLanes.next(at: 60.5)?.item == "cleanCover",
        "clean-TLS probe did not start after 500 ms")
    }
    // The core reads the provider's title and texts (D-1, D-7): provider_reply_cases.json "title: padded base64",
    // "announcement: undecodable base64 is absent", "announcement: base64 with CRLF and TAB keeps lines (D-1)".

    try check("failed routing duplicate preserves memory, disk and retry") {
      let root = directory.appendingPathComponent("duplicate-failure")
      let routes = try RoutingStore(directory: root)
      try routes.importProviderOn(#"{"Name":"Original","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#,
        subscriptionID: "fixture")
      let id = (routes.snapshot()["assignments"] as! [String: String])["fixture"]!
      let original = routes.snapshot() as NSDictionary
      let file = root.appendingPathComponent("routing-v1.json")
      let bytes = try Data(contentsOf: file)
      try blockedPublication(file) { _ = try routes.duplicate(id: id) }
      try expect((routes.snapshot() as NSDictionary).isEqual(original), "failed duplicate left a ghost profile")
      try expect(Data(contentsOf: file) == bytes, "failed duplicate changed disk")
      _ = try routes.duplicate(id: id)
      let reopened = try RoutingStore(directory: root)
      try expect((reopened.snapshot()["profiles"] as! [[String: Any]]).count == 2,
        "retry persisted the rejected duplicate")
    }

    try check("routing duplicate updates Name inside workingProfile and survives edit+save") {
      let root = directory.appendingPathComponent("duplicate-name")
      let routes = try RoutingStore(directory: root)
      try routes.importProviderOn(#"{"Name":"Original","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["domain:ru"]}"#,
        subscriptionID: "fixture")
      let id = (routes.snapshot()["assignments"] as! [String: String])["fixture"]!
      let duplicated = try routes.duplicate(id: id)
      let copyID = duplicated["duplicatedId"] as! String
      let copy = (duplicated["profiles"] as! [[String: Any]]).first { $0["id"] as? String == copyID }!
      try expect(copy["name"] as? String == "Original Copy", "duplicate record name mismatch")
      var copyJSON = try JSONSerialization.jsonObject(with: Data((copy["json"] as! String).utf8)) as! [String: Any]
      try expect(copyJSON["Name"] as? String == "Original Copy", "duplicate JSON Name was not updated")
      // Editing another field and saving preserves "Original Copy" instead of reverting to "Original".
      copyJSON["BlockSites"] = ["example.invalid"]
      let editedText = String(decoding: try JSONSerialization.data(withJSONObject: copyJSON, options: [.sortedKeys]), as: UTF8.self)
      let updated = try routes.update(id: copyID, content: editedText)
      let savedCopy = (updated["profiles"] as! [[String: Any]]).first { $0["id"] as? String == copyID }!
      try expect(savedCopy["name"] as? String == "Original Copy", "saving edited duplicate reverted name")
      let savedJSON = try JSONSerialization.jsonObject(with: Data((savedCopy["json"] as! String).utf8)) as! [String: Any]
      try expect(savedJSON["Name"] as? String == "Original Copy", "saving edited duplicate reverted JSON Name")
      try expect(savedJSON["BlockSites"] as? [String] == ["example.invalid"], "edited duplicate lost rule changes")
    }

    let cancelledScan = Task { @MainActor in try await CameraQRScanner().scan() }
    cancelledScan.cancel()
    do {
      _ = try await cancelledScan.value
      throw Failure(message: "cancelled camera scan succeeded")
    } catch is CancellationError { }
    passed += 1
    print("PASS cancelled camera scan does not request access or start capture")

    try check("camera video frames decode QR without camera metadata and ignore blank frames") {
      let size = 512
      var buffer: CVPixelBuffer?
      try expect(CVPixelBufferCreate(kCFAllocatorDefault, size, size,
        kCVPixelFormatType_32BGRA, nil, &buffer) == kCVReturnSuccess, "camera fixture allocation")
      guard let buffer else { throw Failure(message: "camera fixture buffer missing") }
      let context = CIContext()
      let background = CIImage(color: .white).cropped(to: CGRect(x: 0, y: 0, width: size, height: size))
      context.render(background, to: buffer)
      try expect(CameraQRScanner.decodeFrame(buffer) == nil, "blank camera frame ended scanning")
      let generator = CIFilter(name: "CIQRCodeGenerator")!
      generator.setValue(Data(vless.utf8), forKey: "inputMessage")
      let qr = generator.outputImage!.transformed(by: CGAffineTransform(scaleX: 6, y: 6))
      let centered = qr.transformed(by: CGAffineTransform(
        translationX: (CGFloat(size) - qr.extent.width) / 2,
        y: (CGFloat(size) - qr.extent.height) / 2))
      context.render(centered.composited(over: background), to: buffer)
      try expect(CameraQRScanner.decodeFrame(buffer) == vless, "camera QR payload changed")
    }

    try check("a routing choice the user made outlasts the provider's directives") {
      let routeDirectory = directory.appendingPathComponent("routing-manual")
      let routes = try RoutingStore(directory: routeDirectory)
      let provider = #"{"Name":"Provider fixture","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#
      let user = #"{"Name":"User fixture","RemoteDNSType":"DoU","RemoteDNSIP":"9.9.9.9","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#
      try routes.importProviderOn(provider, subscriptionID: "chosen")
      try routes.importProviderOn(provider, subscriptionID: "followed")
      let mine = (try routes.importContent(user, selectedSubscriptionID: nil)["profiles"] as! [[String: Any]])
        .first { $0["name"] as? String == "User fixture" }!["id"] as! String
      _ = try routes.assign(subscriptionID: "chosen", profileID: mine)
      _ = try routes.assign(subscriptionID: "cleared", profileID: nil)
      for subscription in ["chosen", "followed", "cleared"] { try routes.importProvider("happ://routing/off", subscriptionID: subscription) }
      try routes.importProviderOn(provider, subscriptionID: "cleared")
      let reloaded = try RoutingStore(directory: routeDirectory)
      try expect(reloaded.snapshot()["assignments"] as? [String: String] == ["chosen": mine],
        "the provider's routing directives replaced the user's choice, or a followed subscription kept its routing")
      try expect(reloaded.isManual(subscriptionID: "chosen") && !reloaded.isManual(subscriptionID: "followed"), "the user's choice was not recorded")
      try reloaded.removeSubscription(id: "chosen")
      try expect(!reloaded.isManual(subscriptionID: "chosen"), "a deleted subscription kept the user's choice")
    }

    try check("a new routing profile keeps the one that has its name") {
      let routes = try RoutingStore(directory: directory.appendingPathComponent("routing-new"))
      // The editor's "New profile" opens every draft as "My routing".
      func draft(_ blocked: String) -> String {
        #"{"Name":"My routing","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","BlockSites":[""# + blocked + #""]}"#
      }
      let blocked = { () throws -> [String: [String]] in
        var result: [String: [String]] = [:]
        for route in try routes.backupCatalog()["routes"] as! [[String: Any]] {
          let profile = route["profile"] as! [String: Any]
          result[profile["Name"] as! String] = profile["BlockSites"] as? [String]
        }
        return result
      }
      _ = try routes.importContent(draft("first.example"), selectedSubscriptionID: nil, asNew: true)
      _ = try routes.importContent(draft("second.example"), selectedSubscriptionID: nil, asNew: true)
      try expect(blocked() == ["My routing": ["first.example"], "My routing 2": ["second.example"]],
        "a second new profile replaced the first one's rules")
      let names = (routes.snapshot()["profiles"] as! [[String: Any]]).map { $0["name"] as! String }
      try expect(names.sorted() == ["My routing", "My routing 2"], "the new profile's listed name differs from its own")
      // Importing the same profile again still replaces it.
      _ = try routes.importContent(draft("third.example"), selectedSubscriptionID: nil)
      try expect(blocked() == ["My routing": ["third.example"], "My routing 2": ["second.example"]],
        "a repeated import no longer replaced its profile")
      // New profile's save (createRoutingProfile) adds one more profile and names it; it assigns nothing and
      // refuses a link that would turn routing off or assign its profile.
      let made = try routes.create(draft("fourth.example"))
      let listed = (routes.snapshot()["profiles"] as! [[String: Any]]).first { $0["id"] as? String == made }
      try expect(listed?["name"] as? String == "My routing 3" && blocked()["My routing 3"] == ["fourth.example"],
        "create did not add and return its own profile")
      try expect((routes.snapshot()["assignments"] as? [String: String] ?? [:]).isEmpty, "a new profile was assigned")
      let encoded = Data(draft("fifth.example").utf8).base64EncodedString()
      for refused in ["happ://routing/off", "happ://routing/onadd/" + encoded] {
        do {
          _ = try routes.create(refused)
          throw Failure(message: "create accepted \(refused)")
        } catch RoutingStoreError.invalidImport {}
      }
      try expect((routes.snapshot()["profiles"] as! [[String: Any]]).count == 3, "a refused create stored a profile")
    }

    try check("assigned routing deletion persists detachment and supports rollback") {
      let routeDirectory = directory.appendingPathComponent("routing-delete")
      let routes = try RoutingStore(directory: routeDirectory)
      let content = #"{"Name":"Delete fixture","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["full:example.com"]}"#
      try routes.importProviderOn(content, subscriptionID: "first")
      let id = (routes.snapshot()["assignments"] as! [String: String])["first"]!
      _ = try routes.assign(subscriptionID: "second", profileID: id)
      let duplicated = try routes.duplicate(id: id)
      let copies = duplicated["profiles"] as! [[String: Any]]
      let keptID = copies.first { $0["id"] as? String != id }!["id"] as! String
      try expect(duplicated["duplicatedId"] as? String == keptID, "duplicate did not report the created copy's id")
      _ = try routes.assign(subscriptionID: "unrelated", profileID: keptID)
      let original = routes.snapshot() as NSDictionary
      let revision = try routes.runtimeRevision(subscriptionID: "first")!.digest
      let checkpoint = try routes.checkpoint()

      let deleted = try routes.delete(id: id)
      try expect((deleted["profiles"] as! [[String: Any]]).map { $0["id"] as! String } == [keptID], "deletion removed an unrelated profile")
      try expect(deleted["assignments"] as? [String: String] == ["unrelated": keptID], "deletion retained assignments or detached an unrelated profile")
      try expect(routes.runtimeRevision(subscriptionID: "first") == nil && routes.runtimeRevision(subscriptionID: "second") == nil, "deleted routing is still active")
      try expect(routes.runtimeRevision(subscriptionID: "unrelated")?.digest == revision, "deletion changed unrelated runtime routing")
      let reloaded = try RoutingStore(directory: routeDirectory)
      try expect((reloaded.snapshot() as NSDictionary).isEqual(deleted), "deleted routing reappeared after relaunch")

      try reloaded.restore(checkpoint)
      try expect((reloaded.snapshot() as NSDictionary).isEqual(original), "rollback lost the deleted profile or its assignments")
      try expect(reloaded.runtimeRevision(subscriptionID: "first")?.digest == revision, "rollback did not restore runtime routing")
      do {
        _ = try reloaded.delete(id: "missing")
        throw Failure(message: "unknown routing profile deletion succeeded")
      } catch RoutingStoreError.notFound { }
      try expect((reloaded.snapshot() as NSDictionary).isEqual(original), "unknown deletion changed routing")
    }

    try check("enabling and assigning a routing profile runs in one atomic save") {
      let routeDirectory = directory.appendingPathComponent("routing-enable-assign")
      let routes = try RoutingStore(directory: routeDirectory)
      let content = #"{"Name":"Disabled fixture","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#
      let imported = try routes.importContent(content, selectedSubscriptionID: nil)
      let id = (imported["profiles"] as! [[String: Any]]).first!["id"] as! String
      _ = try routes.setEnabled(id: id, enabled: false)
      do {
        _ = try routes.assign(subscriptionID: "sub", profileID: "missing", enable: true)
        throw Failure(message: "assigning an unknown profile succeeded")
      } catch RoutingStoreError.notFound { }
      let stillOff = (routes.snapshot()["profiles"] as! [[String: Any]]).first { $0["id"] as? String == id }!
      try expect(stillOff["enabled"] as? Bool == false, "failed atomic assign changed enabled state")
      let assigned = try routes.assign(subscriptionID: "sub", profileID: id, enable: true)
      let turnedOn = (assigned["profiles"] as! [[String: Any]]).first { $0["id"] as? String == id }!
      try expect(turnedOn["enabled"] as? Bool == true, "atomic assign did not enable the profile")
      try expect((assigned["assignments"] as? [String: String])?["sub"] == id, "atomic assign did not assign the profile")
    }

    try check("System DNS names stay only in the user's own routing saves") {
      let routes = try RoutingStore(directory: directory.appendingPathComponent("routing-system-dns"))
      func profile(_ name: String) -> String {
        #"{"Name":""# + name + #"","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DnsLookups":{"Version":1,"Resolvers":[{"Type":"DoU","IP":"1.1.1.1"},{"Type":"DoU","IP":"8.8.8.8"}],"SystemDomains":["*.internal.lan"]}}"#
      }
      func entry(_ snapshot: [String: Any], _ name: String) throws -> (id: String, system: [String]?) {
        guard let record = (snapshot["profiles"] as? [[String: Any]])?.first(where: { $0["name"] as? String == name }),
              let id = record["id"] as? String, let json = record["json"] as? String,
              let saved = try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] else {
          throw Failure(message: "routing profile \(name) is missing")
        }
        return (id, (saved["DnsLookups"] as? [String: Any])?["SystemDomains"] as? [String])
      }
      // An imported or a provider's profile cannot send names to the network's own DNS.
      let imported = try routes.importContent(profile("Imported"), selectedSubscriptionID: nil)
      try expect(try entry(imported, "Imported").system == nil, "an imported profile kept its System DNS names")
      try routes.importProvider(profile("Provided"), subscriptionID: "fixture")
      try expect(try entry(routes.snapshot(), "Provided").system == nil, "a provider's profile kept its System DNS names")
      // The editor's New profile and Save keep the user's own.
      let created = try routes.importContent(profile("Mine"), selectedSubscriptionID: nil, asNew: true)
      try expect(try entry(created, "Mine").system == ["*.internal.lan"], "a new profile lost its System DNS names")
      let saved = try routes.update(id: try entry(created, "Imported").id, content: profile("Imported"))
      try expect(try entry(saved, "Imported").system == ["*.internal.lan"], "saving in the editor lost the System DNS names")
      // A repeated import over the user's profile brings none again.
      let reimported = try routes.importContent(profile("Imported"), selectedSubscriptionID: nil)
      try expect(try entry(reimported, "Imported").system == nil, "a repeated import kept System DNS names")
    }

    try check("plaintext subscription accepts companion metadata") {
      let nodes = try store.parseImport(Data(feed.utf8)).nodes
      try expect(nodes.map(\.protocolName) == ["VLESS", "Hysteria2"], "mixed feed node count/protocols")
    }
    try check("base64 subscription accepts companion metadata") {
      let nodes = try store.parseImport(Data(feed.utf8).base64EncodedData()).nodes
      try expect(nodes.map(\.protocolName) == ["VLESS", "Hysteria2"], "base64 mixed feed node count/protocols")
    }
    try check("INCY wrappers and crypt1 use the shared importer without exposing source URLs") {
      let wrapped = "incy://import/" + Data(vless.utf8).base64EncodedString()
      try expect(store.parseImport(Data(wrapped.utf8)).nodes.first?.name == "Test", "INCY wrapper profile")
      let wire = "incy://crypt1/AAECAwQFBgcICQoLNyIQL3rDwRZqnyoD8pGKSLXP6o8NdSXQVSSALNbbUyIr__tWGFUexdIfKvvmDnuDGbmBvuppfNef6aKNZUwOm4c-Sg"
      let normalized = try store.normalizeClientInput(wire)
      try expect(normalized.text == "https://sub.example.com/test-vector" && normalized.shareLink == wire, "crypt1 source preservation")
    }
    try check("VLESS TLS conversion preserves endpoint and credentials") {
      let node = try store.parseImport(Data(vless.utf8)).nodes[0]
      let profile = try JSONSerialization.jsonObject(with: node.outbound) as! [String: Any]
      try expect(node.format == "xrayProfile", "complete profile format")
      try expect(node.serverRouting == false, "plain VLESS link must not report serverRouting")
      let providerRouted = #"{"outbounds":[{"tag":"proxy","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}},{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[{"type":"field","domain":["geosite:private"],"outboundTag":"direct"}]}}"#
      let routedNode = try store.parseImport(Data(providerRouted.utf8)).nodes[0]
      try expect(routedNode.serverRouting == true, "full Xray config with routing rules must report serverRouting")
      let outbound = (profile["outbounds"] as! [[String: Any]])[0]
      let settings = outbound["settings"] as! [String: Any]
      let stream = outbound["streamSettings"] as! [String: Any]
      let tls = stream["tlsSettings"] as! [String: Any]
      try expect(settings["address"] as? String == "192.0.2.1", "VLESS server")
      try expect(settings["port"] as? Int == 443, "VLESS port")
      try expect(settings["id"] as? String == "00000000-0000-4000-8000-000000000001", "VLESS UUID")
      try expect(settings["encryption"] as? String == "none", "VLESS encryption")
      try expect(stream["security"] as? String == "tls", "VLESS security")
      try expect(tls["serverName"] as? String == "example.com", "VLESS SNI")
    }
    try check("a malformed proxy link is left out and counted beside the servers that parse") {
      let whole = try store.parseImport(Data(feed.utf8).base64EncodedData()).nodes.count
      for broken in ["vless://", "hysteria2://"] {
        let imported = try store.parseImport(Data("\(feed)\(broken)\n".utf8).base64EncodedData())
        try expect(imported.nodes.count == whole && imported.skippedCount == 1, "a malformed member was not left out and counted")
      }
      // Alone it has nothing to add, and fails with the fixed diagnostic.
      do {
        _ = try store.parseImport(Data("vless://\n".utf8)).nodes
        throw Failure(message: "malformed supported node was accepted")
      } catch SubscriptionError.incompatibleProfile(let message) {
        try expect(!message.contains("malformed") && message.contains("entire import"), "unsafe or unclear profile diagnostic")
      }
    }
    try check("a server without encryption on a public address is refused with its own reason") {
      do {
        _ = try store.parseImport(Data("vless://00000000-0000-4000-8000-000000000001@8.8.8.8:443?encryption=none&type=tcp&security=none#Plain\n".utf8))
        throw Failure(message: "an unencrypted public server was accepted")
      } catch SubscriptionError.unencryptedServer {}
    }
    try check("an unrecognized line is left out and counted beside the servers that parse") {
      let imported = try store.parseImport(Data("\(vless)\nunrecognized broken node\n".utf8))
      try expect(imported.nodes.count == 1 && imported.skippedCount == 1, "an unrecognized line was not left out and counted")
    }
    try check("refresh parses updated nodes without retaining stale outbounds") {
      let original = try store.parseImport(Data(feed.utf8).base64EncodedData()).nodes
      let updatedFeed = feed.replacingOccurrences(of: "192.0.2.1:443", with: "192.0.2.3:8443")
      let updated = try store.parseImport(Data(updatedFeed.utf8).base64EncodedData()).nodes
      try expect(updated.count == original.count, "updated node count")
      try expect(updated[0].name == original[0].name, "refresh display identity")
      try expect(updated[0].outbound != original[0].outbound, "updated outbound did not change")
      try expect(updated[1].outbound == original[1].outbound, "unchanged outbound changed")
    }
    try check("refresh scheduling recovers after a previous failure") {
      let now = Date(timeIntervalSince1970: 1000)
      var schedule = RefreshSchedule.initial(last: nil, now: now, interval: 3600)
      schedule.failed(now: now, interval: 3600, category: "refresh", failure: .other)
      try expect(schedule.retryAt == now.addingTimeInterval(60), "first retry delay")
      schedule.succeeded(now: now, interval: 3600, jitter: 0)
      try expect(schedule.due == now.addingTimeInterval(3600), "next successful refresh")
      try expect(schedule.retryIndex == 0 && schedule.retryAt == nil && schedule.errorCategory == nil && !schedule.paused, "refresh error state was retained")
    }
    try check("subscription intervals update persisted deadlines without clearing retries; an older version's pause is due at its retry") {
      let scheduleDirectory = directory.appendingPathComponent("intervals")
      try FileManager.default.createDirectory(at: scheduleDirectory, withIntermediateDirectories: true)
      let last = Date(timeIntervalSince1970: 1_700_000_000)
      let cases: [(String, Bool, Bool)] = [
        ("ready", false, false), ("retry", true, false), ("paused", true, true), ("local", false, false)
      ]
      let records: [[String: Any]] = cases.map { id, failed, paused in
        var schedule: [String: Any] = [
          "nextRefreshAt": last.addingTimeInterval(86400).timeIntervalSinceReferenceDate,
          "retryIndex": failed ? 1 : 0, "paused": paused]
        if failed {
          schedule["retryAt"] = last.addingTimeInterval(60).timeIntervalSinceReferenceDate
          schedule["errorCategory"] = "refresh"
        }
        return ["id": id, "providerName": id, "sourceRef": "synthetic", "nodes": [],
         "status": paused ? "approval_required" : (failed ? "refresh_failed" : "ready"),
         "isLocal": id == "local", "lastSuccessfulFetch": last.timeIntervalSinceReferenceDate,
         "refreshInterval": 86400, "refreshSchedule": schedule]
      }
      try JSONSerialization.data(withJSONObject: ["schemaVersion": 1, "subscriptions": records])
        .write(to: scheduleDirectory.appendingPathComponent("subscriptions-v1.json"))
      let secrets = MemorySecrets()
      @MainActor func open() throws -> SubscriptionStore {
        try SubscriptionStore(directory: scheduleDirectory, routing: routing, secretAccess: secrets.access())
      }
      let saved = try open()
      saved.now = { last.addingTimeInterval(5 * 3600) }
      try expect(Set(saved.dueSubscriptions()) == ["ready", "retry", "paused"], "four-hour default not applied to old catalog, or a pause kept")
      saved.autoUpdateInterval = { 12 * 3600 }
      try expect(saved.dueSubscriptions() == ["retry", "paused"], "interval change cleared retry state")
      let snapshots = saved.snapshot()["subscriptions"] as! [[String: Any]]
      try expect(snapshots.first { $0["id"] as? String == "ready" }?["nextRefreshAt"] as? Double == last.timeIntervalSince1970 + 12 * 3600,
        "displayed deadline disagrees with scheduler")
      let reopened = try open()
      reopened.autoUpdateInterval = { 12 * 3600 }
      reopened.now = { last.addingTimeInterval(13 * 3600) }
      try expect(Set(reopened.dueSubscriptions()) == ["ready", "retry", "paused"], "new interval lost after reopening")
      try expect(reopened.nextRefreshDate() == last.addingTimeInterval(60), "retry deadline changed with interval")
    }
    // Schedules written while the device clock ran a month ahead, then corrected, and ones written now.
    let clockNow = Date(timeIntervalSince1970: 1_700_000_000)
    let clockAhead = clockNow.addingTimeInterval(30 * 86400)
    func persisted(_ time: Date, _ write: (inout RefreshSchedule) -> Void) throws -> [String: Any] {
      var written = RefreshSchedule(nextRefreshAt: time)
      write(&written)
      return try JSONSerialization.jsonObject(with: JSONEncoder().encode(written)) as! [String: Any]
    }
    func scheduledSubscriptions(_ name: String, _ schedules: [String: [String: Any]]) throws -> SubscriptionStore {
      let root = directory.appendingPathComponent(name)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      // Written with the four-hour default interval, which therefore leaves them as they are.
      let records: [[String: Any]] = schedules.map { id, written in
        ["id": id, "providerName": id, "sourceRef": "synthetic", "nodes": [],
         "status": written["paused"] as? Bool == true ? "approval_required" : (written["errorCategory"] == nil ? "ready" : "refresh_failed"),
         "lastSuccessfulFetch": clockNow.timeIntervalSinceReferenceDate, "refreshInterval": 4 * 3600, "refreshSchedule": written]
      }
      try JSONSerialization.data(withJSONObject: ["schemaVersion": 1, "subscriptions": records])
        .write(to: root.appendingPathComponent("subscriptions-v1.json"))
      let opened = try SubscriptionStore(directory: root, routing: routing, secretAccess: MemorySecrets().access())
      opened.now = { clockNow }
      return opened
    }
    try check("a subscription deadline written while the clock ran ahead is due now") {
      let succeeded = try scheduledSubscriptions("clock-ahead-success", ["ahead": persisted(clockAhead) {
        $0.succeeded(now: clockAhead, interval: 4 * 3600, jitter: 0)
      }])
      try expect(succeeded.dueSubscriptions() == ["ahead"], "a refresh scheduled under a clock that ran ahead was not due")
      try expect(succeeded.nextRefreshDate().map { $0 <= clockNow } == true, "the next refresh waits for the clock that ran ahead")
      let retrying = try scheduledSubscriptions("clock-ahead-retry", ["retry": persisted(clockAhead) {
        $0.failed(now: clockAhead, interval: 4 * 3600, category: "refresh", failure: .other)
      }])
      try expect(retrying.dueSubscriptions() == ["retry"], "a retry scheduled under a clock that ran ahead was not due")
      try expect(retrying.nextRefreshDate().map { $0 <= clockNow } == true, "the retry waits for the clock that ran ahead")
      // A refresh that then fails starts over from now, as one whose time had passed does.
      var failing = RefreshSchedule(nextRefreshAt: clockAhead.addingTimeInterval(4 * 3600))
      failing.failed(now: clockNow, interval: 4 * 3600, category: "refresh", failure: .other)
      try expect(failing.nextRefreshAt == clockNow.addingTimeInterval(4 * 3600), "a failure kept the deadline of the clock that ran ahead")
      var waiting = RefreshSchedule(nextRefreshAt: clockNow.addingTimeInterval(4.4 * 3600))
      waiting.failed(now: clockNow, interval: 4 * 3600, category: "refresh", failure: .other)
      try expect(waiting.nextRefreshAt == clockNow.addingTimeInterval(4.4 * 3600), "a failure moved a deadline within its interval")
    }
    try check("a subscription deadline within its jittered interval or last retry delay is not due early") {
      let jittered = try persisted(clockNow) { $0.succeeded(now: clockNow, interval: 4 * 3600, jitter: 1) }
      let lastRetry = try persisted(clockNow) {
        $0.retryIndex = 2
        $0.failed(now: clockNow, interval: 4 * 3600, category: "refresh", failure: .other)
      }
      let both = try scheduledSubscriptions("clock-in-schedule", ["jittered": jittered, "retry": lastRetry])
      try expect(both.dueSubscriptions().isEmpty, "a deadline the schedule wrote was due early")
      try expect(both.nextRefreshDate() == clockNow.addingTimeInterval(1800), "the last retry delay moved")
      // A clock corrected by half an hour leaves them where they were.
      both.now = { clockNow.addingTimeInterval(-1800) }
      try expect(both.dueSubscriptions().isEmpty, "a clock corrected by minutes made a deadline due")
      let alone = try scheduledSubscriptions("clock-jittered", ["jittered": jittered])
      try expect(alone.dueSubscriptions().isEmpty && alone.nextRefreshDate() == clockNow.addingTimeInterval(4 * 3600 * 1.1),
        "the longest jittered interval was not kept")
    }
    // A device reply's wait is the shared schedule's (D-3): subscription_schedule.json "device limit waits the interval",
    // "after a device reply a network error starts at 60 s".
    try check("an approval requirement retries in two hours and does not pause") {
      let now = Date(timeIntervalSince1970: 1000)
      var approval = RefreshSchedule(nextRefreshAt: now.addingTimeInterval(600), retryIndex: 2)
      approval.failed(now: now, interval: 4 * 3600, category: "authorization", failure: .approval)
      try expect(approval.due == now.addingTimeInterval(7200) && approval.retryIndex == 0 && !approval.paused,
        "an approval requirement did not retry in two hours")
      var short = RefreshSchedule.initial(last: nil, now: now, interval: 3600)
      short.failed(now: now, interval: 3600, category: "authorization", failure: .approval)
      try expect(short.due == now.addingTimeInterval(3600), "an approval retry waited longer than the interval")
    }
    try check("an approval retry or an older version's pause written while the clock ran ahead is due now") {
      let approval = try scheduledSubscriptions("clock-ahead-approval", ["approval": persisted(clockAhead) {
        $0.failed(now: clockAhead, interval: 4 * 3600, category: "authorization", failure: .approval)
      }])
      try expect(approval.dueSubscriptions() == ["approval"] && approval.nextRefreshDate().map { $0 <= clockNow } == true,
        "an approval retry written under a clock that ran ahead was not due")
      let paused = try scheduledSubscriptions("clock-ahead-paused", ["paused": persisted(clockAhead) {
        $0.errorCategory = "authorization"; $0.paused = true
      }])
      try expect(paused.dueSubscriptions() == ["paused"] && paused.nextRefreshDate().map { $0 <= clockNow } == true,
        "a schedule an older version paused was not due")
      let waiting = try scheduledSubscriptions("paused-in-schedule", ["paused": persisted(clockNow.addingTimeInterval(3600)) {
        $0.errorCategory = "authorization"; $0.paused = true
      }])
      try expect(waiting.dueSubscriptions().isEmpty && waiting.nextRefreshDate() == clockNow.addingTimeInterval(3600),
        "a schedule an older version paused was not due at its deadline")
    }
    try check("a managed list deadline written while the clock ran ahead is due now, one within its jitter is not") {
      let routes = try RoutingStore(directory: directory.appendingPathComponent("managed-clock"))
      try routes.importProviderOn(#"{"Name":"Managed fixture","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["full:example.com"]}"#,
        subscriptionID: "managed")
      routes.now = { clockNow }
      @MainActor func restore(_ schedules: [String: [String: Any]]) throws {
        var checkpoint = try JSONSerialization.jsonObject(with: routes.checkpoint()) as! [String: Any]
        var profiles = checkpoint["profiles"] as! [[String: Any]]
        profiles[0]["managedSources"] = schedules.map { id, written -> [String: Any] in
          ["source": ["id": id, "url": "https://fixture.invalid/\(id).txt", "destination": "block", "matchMode": "subdomains"],
           "domains": [String](), "schedule": written]
        }
        checkpoint["profiles"] = profiles
        try routes.restore(JSONSerialization.data(withJSONObject: checkpoint))
      }
      let jittered = try persisted(clockNow) { $0.succeeded(now: clockNow, interval: 86400, jitter: 1) }
      let approval = try persisted(clockNow) { $0.failed(now: clockNow, interval: 86400, category: "authorization", failure: .approval) }
      try restore(["ahead": persisted(clockAhead) { $0.succeeded(now: clockAhead, interval: 86400, jitter: 0) },
        "jittered": jittered, "approval": approval])
      try expect(routes.dueManagedSources().map { $0.sourceID } == ["ahead"], "a list scheduled under a clock that ran ahead was not due, or another was")
      try expect(routes.nextManagedDate().map { $0 <= clockNow } == true, "the next list refresh waits for the clock that ran ahead")
      try restore(["jittered": jittered])
      try expect(routes.dueManagedSources().isEmpty && routes.nextManagedDate() == clockNow.addingTimeInterval(86400 * 1.1),
        "the longest jittered list interval was not kept")
      // A list that met an answer needing approval is tried again in two hours, not paused.
      try restore(["jittered": jittered, "approval": approval])
      try expect(routes.dueManagedSources().isEmpty && routes.nextManagedDate() == clockNow.addingTimeInterval(7200),
        "a list that needed approval was not retried in two hours")
    }
    try check("managedRefreshSchedule golden fixture replays through RefreshSchedule including 4th failure reset vs cap") {
      let fixtureURL = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("native/elarni-domain/tests/fixtures/managed_refresh_schedule.json")
      let fixture = try JSONSerialization.jsonObject(with: Data(contentsOf: fixtureURL)) as! [String: Any]
      let cases = fixture["cases"] as! [[String: Any]]
      try expect(cases.count >= 40, "managed_refresh_schedule fixture too small")
      func approx(_ lhs: Double?, _ rhs: Double?) -> Bool {
        switch (lhs, rhs) {
        case (nil, nil): return true
        case let (a?, b?): return abs(a - b) < 0.001
        default: return false
        }
      }
      var sawCapFourth = false
      var sawResetFourth = false
      var sawAppleFourth = false
      for entry in cases {
        let name = entry["name"] as! String
        let payload = entry["payload"] as! [String: Any]
        let expected = entry["response"] as! [String: Any]
        let live = try RoutingDomainDecoder.request("managedRefreshSchedule", payload: payload)
        try expect(live["schemaVersion"] as? Int == 1, "\(name): schemaVersion")
        switch payload["op"] as! String {
        case "retryDelay":
          let failures = payload["failures"] as! Int
          let mode = payload["mode"] as? String ?? "cap"
          try expect(approx(live["delay"] as? Double, expected["delay"] as? Double), "\(name): delay")
          if mode == "cap" && failures == 4 {
            try expect(approx(live["delay"] as? Double, 1800), "\(name): cap 4th")
            sawCapFourth = true
          }
          if mode == "reset" && failures == 4 {
            try expect(live["delay"] is NSNull && (live["nextRetryIndex"] as? Int) == 0, "\(name): reset 4th")
            sawResetFourth = true
          }
        case "interval":
          let got = RefreshSchedule.interval(payload["seconds"] as? Double, default: payload["defaultSeconds"] as! Double)
          try expect(approx(got, expected["seconds"] as? Double), "\(name): interval")
        case "clockCheck":
          let now = Date(timeIntervalSince1970: payload["now"] as! Double)
          let at = (payload["at"] as? Double).map { Date(timeIntervalSince1970: $0) }
          let got = RefreshSchedule.deadline(at, now: now, longest: payload["longest"] as! Double)
          try expect(approx(got?.timeIntervalSince1970, expected["effectiveAt"] as? Double), "\(name): deadline")
        case "appleStep":
          let now = Date(timeIntervalSince1970: payload["now"] as! Double)
          let interval = payload["interval"] as! Double
          let raw = payload["state"] as! [String: Any]
          var schedule = RefreshSchedule(
            nextRefreshAt: Date(timeIntervalSince1970: raw["nextRefreshAt"] as! Double),
            retryIndex: raw["retryIndex"] as? Int ?? 0,
            retryAt: (raw["retryAt"] as? Double).map { Date(timeIntervalSince1970: $0) },
            errorCategory: raw["errorCategory"] as? String,
            paused: raw["paused"] as? Bool ?? false)
          switch payload["action"] as! String {
          case "due":
            let got = schedule.due(now: now, interval: interval)
            try expect(approx(got?.timeIntervalSince1970, expected["dueAt"] as? Double), "\(name): dueAt")
          case "succeeded":
            schedule.succeeded(now: now, interval: interval, jitter: (payload["jitter"] as? Double) ?? .nan)
            let want = expected["state"] as! [String: Any]
            try expect(approx(schedule.nextRefreshAt.timeIntervalSince1970, want["nextRefreshAt"] as? Double)
              && schedule.retryIndex == (want["retryIndex"] as! Int)
              && approx(schedule.retryAt?.timeIntervalSince1970, want["retryAt"] as? Double)
              && schedule.errorCategory == (want["errorCategory"] as? String)
              && schedule.paused == (want["paused"] as! Bool), "\(name): succeeded")
          case "failed":
            let kind: RefreshSchedule.Failure = (payload["failureKind"] as! String) == "approval" ? .approval : .other
            schedule.failed(now: now, interval: interval, category: payload["category"] as! String, failure: kind)
            let want = expected["state"] as! [String: Any]
            try expect(approx(schedule.nextRefreshAt.timeIntervalSince1970, want["nextRefreshAt"] as? Double)
              && schedule.retryIndex == (want["retryIndex"] as! Int)
              && approx(schedule.retryAt?.timeIntervalSince1970, want["retryAt"] as? Double)
              && schedule.errorCategory == (want["errorCategory"] as? String)
              && schedule.paused == (want["paused"] as! Bool), "\(name): failed")
            if (raw["retryIndex"] as? Int) == 3 && kind == .other {
              try expect(schedule.retryIndex == 0 && schedule.retryAt == nil, "\(name): apple 4th failure reset")
              sawAppleFourth = true
            }
          default: break
          }
        default: break
        }
      }
      try expect(sawCapFourth && sawResetFourth && sawAppleFourth, "missing 4th consecutive failure parity cases")
      try expect(RefreshSchedule.interval(.nan, default: 3600) == 3600 && RefreshSchedule.interval(.infinity, default: 3600) == 3600,
        "non-finite interval did not fall back")
    }
    // Flutter (routing_import_contract_test.dart) and Android (RoutingImportContractTest.kt) replay the same cases.
    try check("a repeated routing import keeps the switch and the downloaded lists") {
      let fixtureURL = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("native/elarni-domain/tests/fixtures/routing_import.json")
      let fixture = try JSONSerialization.jsonObject(with: Data(contentsOf: fixtureURL)) as! [String: Any]
      let cases = fixture["cases"] as! [[String: Any]]
      let downloads = fixture["downloads"] as! [String: [String]]
      try expect(cases.count == 6, "routing_import fixture: \(cases.count) cases")
      for (index, entry) in cases.enumerated() {
        let name = entry["name"] as! String
        let routes = try RoutingStore(directory: directory.appendingPathComponent("routing-import-\(index)"))
        @MainActor func importLists(_ key: String) throws {
          var profile = fixture["profile"] as! [String: Any]
          profile["ManagedSources"] = entry[key]
          let content = String(decoding: try JSONSerialization.data(withJSONObject: profile), as: UTF8.self)
          if entry["provider"] as! Bool { try routes.importProvider(content, subscriptionID: "sub-1") }
          else { _ = try routes.importContent(content, selectedSubscriptionID: nil) }
        }
        @MainActor func stored() throws -> (checkpoint: [String: Any], profile: [String: Any]) {
          let checkpoint = try JSONSerialization.jsonObject(with: routes.checkpoint()) as! [String: Any]
          let profiles = checkpoint["profiles"] as! [[String: Any]]
          try expect(profiles.count == 1, "\(name): \(profiles.count) profiles")
          return (checkpoint, profiles[0])
        }
        try importLists("before")
        var (checkpoint, profile) = try stored()
        profile["enabled"] = entry["enabled"]
        profile["managedSources"] = (profile["managedSources"] as? [[String: Any]] ?? []).map { state -> [String: Any] in
          var state = state
          state["domains"] = downloads[(state["source"] as! [String: Any])["id"] as! String]!
          return state
        }
        checkpoint["profiles"] = [profile]
        try routes.restore(JSONSerialization.data(withJSONObject: checkpoint))
        try importLists("after")
        let after = try stored().profile
        try expect(after["enabled"] as? Bool == entry["enabled"] as? Bool, "\(name): the import switched the profile")
        var kept = [String: [String]]()
        for state in after["managedSources"] as? [[String: Any]] ?? [] {
          let domains = state["domains"] as! [String]
          if !domains.isEmpty { kept[(state["source"] as! [String: Any])["id"] as! String] = domains }
        }
        let want = Dictionary(uniqueKeysWithValues: (entry["kept"] as! [String]).map { ($0, downloads[$0]!) })
        try expect(kept == want, "\(name): kept \(kept)")
      }
      let assignments = fixture["assignments"] as! [[String: Any]]
      try expect(assignments.count == 9, "routing_import fixture: \(assignments.count) assignments")
      let json = String(decoding: try JSONSerialization.data(withJSONObject: fixture["profile"]!), as: UTF8.self)
      for (index, entry) in assignments.enumerated() {
        let name = entry["name"] as! String
        let routes = try RoutingStore(directory: directory.appendingPathComponent("routing-assignment-\(index)"))
        for step in entry["steps"] as! [String] {
          switch step {
          case "clear": _ = try routes.assign(subscriptionID: "sub-1", profileID: nil)
          case "json": try routes.importProvider(json, subscriptionID: "sub-1")
          case "off": try routes.importProvider("happ://routing/off", subscriptionID: "sub-1")
          default:
            try routes.importProvider("happ://routing/\(step)/" + Data(json.utf8).base64EncodedString(), subscriptionID: "sub-1")
          }
        }
        let own = (routes.snapshot()["profiles"] as! [[String: Any]]).map { $0["id"] as! String }
        try expect(own.count == 1, "\(name): \(own.count) profiles")
        let used = (routes.snapshot()["assignments"] as! [String: String])["sub-1"]
        try expect(used == (entry["assigned"] as! Bool ? own[0] : nil), "\(name): the subscription uses \(used ?? "no profile")")
      }
    }
    try check("Connect downloads the lists the selected profile never downloaded, unless they wait for approval") {
      let routes = try RoutingStore(directory: directory.appendingPathComponent("managed-missing"))
      try routes.importProviderOn(#"{"Name":"Managed fixture","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["full:example.com"]}"#,
        subscriptionID: "managed")
      routes.now = { clockNow }
      var checkpoint = try JSONSerialization.jsonObject(with: routes.checkpoint()) as! [String: Any]
      var profiles = checkpoint["profiles"] as! [[String: Any]]
      let profileID = profiles[0]["id"] as! String
      let failed = try persisted(clockNow) { $0.failed(now: clockNow, interval: 86400, category: "refresh", failure: .other) }
      let waiting = try persisted(clockNow) { $0.failed(now: clockNow, interval: 86400, category: "authorization", failure: .approval) }
      let due = try persisted(clockNow) { _ in }
      let lists: [(String, [String: Any], Bool)] = [("fetched", due, true), ("never", due, false),
        ("waiting", waiting, false), ("failed", failed, false)]
      profiles[0]["managedSources"] = lists.map { id, schedule, fetched -> [String: Any] in
        var state: [String: Any] = ["source": ["id": id, "url": "https://fixture.invalid/\(id).txt", "destination": "direct", "matchMode": "exact"],
          "domains": fetched ? ["\(id).example"] : [String](), "schedule": schedule]
        if fetched { state["lastSuccessfulFetch"] = clockNow.timeIntervalSinceReferenceDate }
        return state
      }
      checkpoint["profiles"] = profiles
      try routes.restore(JSONSerialization.data(withJSONObject: checkpoint))
      try expect(routes.missingManagedSources(subscriptionID: "managed").map { "\($0.profileID) \($0.sourceID)" } ==
        ["\(profileID) never", "\(profileID) failed"], "the lists without a download were not the ones Connect tries")
      try expect(routes.missingManagedSources(subscriptionID: "other").isEmpty && routes.missingManagedSources(subscriptionID: nil).isEmpty,
        "a subscription without the profile has missing lists")
      _ = try routes.setEnabled(id: profileID, enabled: false)
      try expect(routes.missingManagedSources(subscriptionID: "managed").isEmpty, "a profile that is off has missing lists")
    }
    try await checkAsync("a refresh of a list runs after another list of the profile, once, unless a Stop came meanwhile") {
      for stops in [false, true] {
        let routes = try RoutingStore(directory: directory.appendingPathComponent("managed-together-\(stops)"))
        try routes.importProviderOn(#"{"Name":"Managed fixture","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["full:example.com"]}"#,
          subscriptionID: "managed")
        var checkpoint = try JSONSerialization.jsonObject(with: routes.checkpoint()) as! [String: Any]
        var profiles = checkpoint["profiles"] as! [[String: Any]]
        let profileID = profiles[0]["id"] as! String
        // An address on this computer needs the user's approval, so each download ends without a request.
        profiles[0]["managedSources"] = try ["a", "b"].map { id -> [String: Any] in
          ["source": ["id": id, "url": "https://127.0.0.1:1/\(id).txt", "destination": "direct", "matchMode": "exact"],
           "domains": [String](), "schedule": try persisted(clockNow) { _ in }]
        }
        checkpoint["profiles"] = profiles
        try routes.restore(JSONSerialization.data(withJSONObject: checkpoint))
        let refreshes = ["a", "a", "b", "b"].map { id in
          Task { @MainActor in try await routes.refreshManaged(id: profileID, sourceID: id) }
        }
        // Lets each refresh start: the first downloads, the others wait for it.
        for _ in refreshes { await Task.yield() }
        if stops { routes.cancelManagedRefreshes() }
        for refresh in refreshes { _ = await refresh.result }
        let tried = ((routes.snapshot()["profiles"] as! [[String: Any]])[0]["managedStatus"] as! [[String: Any]])
          .filter { $0["error"] is String }.compactMap { $0["id"] as? String }
        try expect(tried == (stops ? [] : ["a", "b"]), "\(stops ? "after a Stop" : "together") these lists were tried: \(tried)")
      }
    }
    // Pairing a refresh's servers with the stored ones is the shared merge's (subscription_merge.json): "exact duplicates:
    // the selected one first, then stored order (N-8)", "two incoming servers share the logical key: neither takes the
    // old ID", "stable ties pair a name that occurs once on each side first, not feed order", "stable ties in feed order
    // when the names do not tell them apart", "a stable key with unequal counts on the two sides does not pair",
    // "a Telegram proxy and an Xray server of one name never match (D-9g)".
    // The core reads the headers (provider_reply_cases.json "userinfo, all four counters (D-9a)", "userinfo: signs, a
    // repeated key and an empty value are absent", "userinfo: a value past int64 is absent", "banner button text alone
    // is read (Apple dropped it)"); this app maps its answer.
    try check("provider metadata maps the core's answer: whole counters, notices, the hidden URL") {
      let metadata = ProviderMetadata(provider: ["usage": ["upload": 1, "download": 2, "total": true, "expire": 2000000000],
        "announcement": "News\nSecond line", "hideSettings": true, "hideURL": true, "updateIntervalHours": 6,
        "notices": ["unsupported_directives", "system_resolver_dns"], "bannerButtonText": "Open account"])
      try expect(metadata.upload == 1 && metadata.download == 2 && metadata.total == nil && metadata.expire == 2000000000,
        "counters changed, or a boolean was read as one")
      try expect(metadata.announcement == "News\nSecond line" && metadata.hideSettings == true && metadata.hideURL == true &&
        metadata.updateIntervalHours == 6 && metadata.bannerButtonText == "Open account", "provider texts or flags lost")
      try expect(metadata.directiveNotice == ProviderMetadata.unsupportedDirectives && metadata.dnsNotice == ProviderMetadata.systemResolverDNS,
        "a notice the core named was not shown")
      // D-4: the account status is asked live, and an older catalog's stored one is not shown.
      let old = try JSONDecoder().decode(ProviderMetadata.self, from: Data(#"{"enabled":true,"online":false,"upload":5}"#.utf8))
      try expect(old.upload == 5 && old.channelMap["enabled"] == nil && old.channelMap["online"] == nil,
        "an older catalog's metadata did not decode, or showed a stored account status")
    }
    // Body metadata lines (#profile-title, #subscription-userinfo, etc.) are read by fetchSubscription into
    // `headers` (pinned in Vendor/libXray/share/subscription_fetch_test.go) and parsed with the headers by
    // importClientProfiles; the refresh never starts a `?format=info` request (D-4).
    try check("the device a feed request names is this platform") {
      let agent = SubscriptionDeviceIdentity.userAgent
      try expect(SubscriptionDeviceIdentity.operatingSystem == "macOS" && SubscriptionDeviceIdentity.model == "Mac" &&
        agent.hasPrefix("Elarni/") && agent.hasSuffix(" (Xray; macOS)"), "device request contract")
    }

    passed += try safetyChecks()
    passed += try await batchChecks(directory: directory.appendingPathComponent("batch"))
    passed += try await deletionChecks(directory: directory.appendingPathComponent("deletion"), profile: vless)
    passed += try await revisionChecks(directory: directory.appendingPathComponent("revision"), profile: vless)
    passed += try reclamationChecks(directory: directory.appendingPathComponent("reclamation"))
    let localSecrets = MemorySecrets()
    let localDirectory = directory.appendingPathComponent("local")
    let localStore = try memoryStore(localDirectory, localSecrets)
    localStore.publishRefresh = { candidate in
      _ = try localStore.beginPublication(candidate)
      try localStore.finishPublication(candidate)
    }
    let tuicRoot = directory.appendingPathComponent("tuic")
    let tuicSecrets = MemorySecrets()
    let tuicStore = try memoryStore(tuicRoot, tuicSecrets)
    tuicStore.publishRefresh = { candidate in
      _ = try tuicStore.beginPublication(candidate)
      try tuicStore.finishPublication(candidate)
    }
    let tuicID = try await tuicStore.registerProfiles("tuic://00000000-0000-4000-8000-000000000001:p%40ss%3A%E2%9C%93@[::1]:443?sni=fixture.example#TUIC%20%E2%9C%93")
    _ = try await tuicStore.refresh(id: tuicID)
    let tuicNode = ((tuicStore.snapshot()["subscriptions"] as! [[String: Any]])[0]["nodes"] as! [[String: Any]])[0]
    let tuicNodeID = tuicNode["id"] as! String
    try tuicStore.commitSelection(nodeID: tuicNodeID)
    let tuicRef = try tuicStore.outboundRef(nodeID: tuicNodeID)
    _ = try await tuicStore.refresh(id: tuicID)
    try check("TUIC encrypted catalog, unchanged refresh and share retain TLS identity") {
      try expect(tuicNode["protocol"] as? String == "TUIC" && tuicNode["transport"] as? String == "QUIC" && tuicNode["security"] as? String == "TLS", "TUIC labels changed")
      try expect(try tuicStore.outboundRef(nodeID: tuicNodeID) == tuicRef, "unchanged TUIC refresh replaced credentials")
      let reopened = try memoryStore(tuicRoot, tuicSecrets)
      try expect(reopened.selectedNodeID() == tuicNodeID && selectedRef(reopened) == tuicRef, "TUIC selection did not survive relaunch")
      let shared = try reopened.sharingText(id: tuicNodeID, subscription: false)
      let parsed = try reopened.parseImport(Data(shared.utf8)).nodes
      try expect(parsed.count == 1 && parsed[0].name == "TUIC ✓", "TUIC share cannot be reimported")
      let sharedProfile = try JSONSerialization.jsonObject(with: Data(shared.utf8)) as! [String: Any]
      let sharedOutbound = (sharedProfile["outbounds"] as! [[String: Any]])[0]
      let sharedTLS = (sharedOutbound["streamSettings"] as! [String: Any])["tlsSettings"] as! [String: Any]
      try expect(sharedTLS["serverName"] as? String == "fixture.example" && sharedTLS["alpn"] as? [String] == ["h3"], "TUIC sharing lost its TLS identity")
    }
    tuicSecrets.values.removeValue(forKey: "true:\(tuicRef)")
    _ = try await tuicStore.refresh(id: tuicID)
    try check("a server whose Keychain secret is lost keeps its ID and gets a new secret at the next refresh") {
      let node = ((tuicStore.snapshot()["subscriptions"] as! [[String: Any]])[0]["nodes"] as! [[String: Any]])[0]
      let ref = try tuicStore.outboundRef(nodeID: tuicNodeID)
      try expect(node["id"] as? String == tuicNodeID && tuicStore.selectedNodeID() == tuicNodeID, "a lost secret cost the server its ID")
      try expect(ref != tuicRef && tuicSecrets.data(ref) != nil, "the refresh did not store a new secret")
    }
    let telegram = "tg://proxy?server=proxy.example&port=443&secret=000102030405060708090a0b0c0d0e0f"
    try check("unified imports classify complete routing inputs with the shared parser") {
      let json = #"{"Name":"Import fixture","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["full:example.com"]}"#
      let encoded = Data(json.utf8).base64EncodedString()
      let link = "happ://routing/add/" + encoded
      for input in [json, encoded, link, "happ://routing/off", "elarni://routing/add/" + encoded, "elarni://routing/onadd/" + encoded, "elarni://routing/off"] {
        try expect(RoutingDomainDecoder.isRoutingInput(input), "routing input was sent to the client parser")
      }
      try expect(RoutingDomainDecoder.isRoutingLink("elarni://routing/onadd/" + encoded), "primary routing directive was filtered out")
      for input in [vless, vless + "\n" + link, link + "\n" + vless, #"{"outbounds":[]}"#, "invalid"] {
        try expect(!RoutingDomainDecoder.isRoutingInput(input), "non-routing input was misclassified")
      }
    }
    let localID = try await localStore.registerProfiles(vless + "\n" + telegram + "\nincy://settings/fixture")
    _ = try await localStore.refresh(id: localID)
    try check("local profiles use durable publication and Telegram remains a handoff") {
      let group = (localStore.snapshot()["subscriptions"] as! [[String: Any]])[0]
      let nodes = group["nodes"] as! [[String: Any]]
      try expect(group["isLocal"] as? Bool == true && nodes.count == 2, "local import did not publish all members")
      try expect((group["metadata"] as? [String: Any])?["directiveNotice"] is String, "unsupported provider directives were hidden")
      localStore.now = { Date.distantFuture }
      try expect(localStore.dueSubscriptions().isEmpty && localStore.nextRefreshDate() == nil, "local profiles scheduled a network refresh")
      let vpnID = nodes[0]["id"] as! String, telegramID = nodes[1]["id"] as! String
      try localStore.commitSelection(nodeID: vpnID)
      try rejects { try localStore.commitSelection(nodeID: telegramID) }
      try expect(try localStore.telegramURL(nodeID: telegramID).scheme == "tg", "Telegram action lost its validated URL")
      let sharedTelegram = try localStore.sharingText(id: telegramID, subscription: false)
      let telegramFields = Dictionary(uniqueKeysWithValues: URLComponents(string: sharedTelegram)!.queryItems!.map { ($0.name, $0.value ?? "") })
      try expect(telegramFields == ["server": "proxy.example", "port": "443", "secret": "000102030405060708090a0b0c0d0e0f"], "Telegram sharing altered connection details")
      let shared = try localStore.sharingText(id: vpnID, subscription: false)
      try expect(try localStore.parseImport(Data(shared.utf8)).nodes.first?.name == "Test", "shared server cannot be imported")
      try expect(localStore.selectedNodeID() == vpnID, "Telegram action changed VPN selection")
      let names = localStore.names(nodeID: vpnID)
      try expect(names?.server == "Test" && names?.subscription == group["name"] as? String && localStore.names(nodeID: "gone") == nil,
        "a server's name or its subscription's was not the one the window shows")
      let reopened = try memoryStore(localDirectory, localSecrets)
      try expect(reopened.selectedNodeID() == vpnID && reopened.dueSubscriptions().isEmpty, "local profiles did not survive relaunch")
    }
    let hiddenID = try await localStore.registerProfiles("#hide-url: yes\n" + vless)
    _ = try await localStore.refresh(id: hiddenID)
    try check("provider hidden URL also prevents server export") {
      let group = (localStore.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == hiddenID }!
      let nodeID = (group["nodes"] as! [[String: Any]])[0]["id"] as! String
      try rejects { _ = try localStore.sharingText(id: nodeID, subscription: false) }
      try rejects { _ = try localStore.sharingText(id: hiddenID, subscription: true) }
    }
    let clash = "proxies:\n  - {name: one, type: socks5, server: 127.0.0.1, port: 1080}\n  - {name: two, type: socks5, server: 127.0.0.1, port: 1081}\nproxy-groups:\n  - {name: PROXY, type: select, proxies: [one, two, DIRECT]}\nrules:\n  - MATCH,PROXY\n"
    let clashID = try await localStore.registerProfiles(clash)
    _ = try await localStore.refresh(id: clashID)
    let repeatedID = try await localStore.registerProfiles(vless)
    _ = try await localStore.refresh(id: repeatedID)
    try check("local imports join one group and skip servers it already has") {
      try expect(clashID == localID && repeatedID == localID, "a local import made another group")
      let groups = localStore.snapshot()["subscriptions"] as! [[String: Any]]
      let group = groups.first { $0["id"] as? String == localID }!
      try expect(groups.filter { $0["isLocal"] as? Bool == true }.count == 2, "the hidden import joined a shared group")
      try expect((group["nodes"] as! [[String: Any]]).map { $0["name"] as! String }.count == 3, "the joined group lost or repeated servers")
      try expect(localStore.selectedNodeID() == (group["nodes"] as! [[String: Any]])[0]["id"] as? String, "joining moved the selected server")
    }
    let repeatRoot = directory.appendingPathComponent("repeat")
    let repeatSecrets = MemorySecrets()
    let repeatStore = try memoryStore(repeatRoot, repeatSecrets)
    repeatStore.publishRefresh = { candidate in
      _ = try repeatStore.beginPublication(candidate)
      try repeatStore.finishPublication(candidate)
    }
    let repeatID = try await repeatStore.registerProfiles("socks://127.0.0.1:1080#One\nsocks://127.0.0.1:1080#Copy\nsocks://127.0.0.1:1081#Two")
    _ = try await repeatStore.refresh(id: repeatID)
    try check("a first local import skips the servers it repeats") {
      let group = (repeatStore.snapshot()["subscriptions"] as! [[String: Any]])[0]
      try expect((group["nodes"] as! [[String: Any]]).map { $0["name"] as! String } == ["One", "Two"], "a repeated server was kept")
    }
    _ = try await repeatStore.registerProfiles("socks://127.0.0.1:1082#Three\nunrecognized broken node\n")
    _ = try await repeatStore.refresh(id: repeatID)
    try check("a local import that joins its group counts the lines it left out") {
      let group = (repeatStore.snapshot()["subscriptions"] as! [[String: Any]])[0]
      try expect((group["nodes"] as! [[String: Any]]).map { $0["name"] as! String } == ["One", "Two", "Three"], "the joined import lost a server")
      try expect((group["metadata"] as? [String: Any])?["skippedServers"] as? Int == 1, "the joined import lost its count of skipped lines")
    }
    // A name the core keeps, here an emoji family joined by U+200D, reads back from the joined group's container and
    // from a backup. The user's local import selects its first server (D-6).
    let joinerRoot = directory.appendingPathComponent("joiner")
    let joinerStore = try memoryStore(joinerRoot)
    joinerStore.publishRefresh = { candidate in
      _ = try joinerStore.beginPublication(candidate)
      try joinerStore.finishPublication(candidate)
    }
    let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467} Family"
    let familyLink = "socks://127.0.0.1:1090#" + family.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
    func joinerNodes() -> [[String: Any]] { (joinerStore.snapshot()["subscriptions"] as! [[String: Any]])[0]["nodes"] as! [[String: Any]] }
    let joinerID = try await joinerStore.registerProfiles(familyLink)
    _ = try await joinerStore.refresh(id: joinerID, explicitImport: true)
    let firstSelected = joinerStore.selectedNodeID() == joinerNodes().first?["id"] as? String
    let joinedID = try await joinerStore.registerProfiles(familyLink + "\nsocks://127.0.0.1:1091#Second")
    _ = try await joinerStore.refresh(id: joinedID, explicitImport: true)
    let joinedNames = joinerNodes().map { $0["name"] as! String }
    _ = try await joinerStore.beginBackupRestore(joinerStore.backupCatalog().document)
    try joinerStore.finishBackupRestore()
    try check("a server name with a joiner survives a second local import and a backup's restore") {
      try expect(firstSelected, "a first local import did not select its server")
      try expect(joinedID == joinerID && joinedNames == [family, "Second"], "the joined group lost or renamed a server: \(joinedNames)")
      try expect(joinerNodes().map { $0["name"] as! String } == [family, "Second"], "the restore lost or renamed a server")
    }
    // Older builds counted Characters (<= 256), so a backed-up name with > 256 unicode scalars
    // (100 flag emoji + 100 ASCII chars = 200 Characters, 300 scalars, 900 UTF-8 bytes) must still restore cleanly.
    let flags = String(repeating: "\u{1F1FA}\u{1F1F8}", count: 100) + String(repeating: "a", count: 100)
    var legacyBackup = try joinerStore.backupCatalog().document
    var legacySources = legacyBackup["subscriptions"] as! [[String: Any]]
    var legacyNodes = legacySources[0]["nodes"] as! [[String: Any]]
    legacyNodes[0]["name"] = flags
    legacySources[0]["nodes"] = legacyNodes
    legacyBackup["subscriptions"] = legacySources
    _ = try await joinerStore.beginBackupRestore(legacyBackup)
    try joinerStore.finishBackupRestore()
    try check("a backup with a multi-scalar emoji name up to 256 Characters restores cleanly") {
      try expect(joinerNodes().first?["name"] as? String == flags, "multi-scalar backup name was rejected or altered")
    }
    // The links every platform is asked about (import_question_tests.rs, import_question_cases_test.go), read by the real core.
    try await checkAsync("a link is asked about by what it adds and from where") {
      let table = try Data(contentsOf: URL(fileURLWithPath: "Vendor/libXray/share/testdata/import_question_cases.json"))
      let before = localStore.snapshot() as NSDictionary
      for entry in try JSONSerialization.jsonObject(with: table) as! [[String: Any]] {
        let name = entry["name"] as! String
        let question = try? await localStore.importQuestion(entry["input"] as! String)
        guard let want = entry["want"] as? [String: Any] else {
          try expect(question == nil, "\(name): a text that adds nothing was asked about: \(String(describing: question))")
          continue
        }
        guard let question else { throw Failure(message: "\(name): not asked about") }
        let addresses = want["addresses"] as? [[String: Any]] ?? []
        var lines = addresses.flatMap { [$0["text"] as? String, $0["network"] as? String].compactMap { $0 } }
        lines += [want["detail"] as? String ?? want["name"] as? String].compactMap { $0 }
        if let more = want["more"] as? Int, more > 0 { lines.append("and \(more) more") }
        if let routing = want["routing"] as? [String: Any] {
          lines.append((routing["name"] as? String).map { "Routing profile · \($0)" } ?? "Routing profile")
        }
        if let lookalike = addresses.compactMap({ $0["looksLike"] as? String }).first {
          lines += ["", "Looks like “\(lookalike)” but is a different address."]
        }
        try expect(question.message == lines.joined(separator: "\n"), "\(name): \(question)")
        let (title, action) = switch want["kind"] as? String {
        case "subscription": ("Add this subscription?", "Add")
        case "routing": ("Import this routing profile?", "Import")
        case "routingOff": ("Turn off the routing profile?", "Turn Off")
        default: (want["count"] as? Int == 1 ? "Add this server?" : "Add \(want["count"]!) servers?", "Add")
        }
        try expect(question.title == title && question.action == action, "\(name): \(question)")
      }
      try expect(before.isEqual(localStore.snapshot()), "a question changed the catalog")
    }
    try await checkAsync("a local group shares its servers as links in group order") {
      let group = (localStore.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == localID }!
      let ids = (group["nodes"] as! [[String: Any]]).map { $0["id"] as! String }
      try expect(localStore.linkableNodeIDs(subscriptionID: localID) == Set(ids.prefix(2)), "a profile with several outbounds was offered as a link")
      let links = try await localStore.shareLinks(subscriptionID: localID, nodeIDs: [ids[1], ids[0]]).components(separatedBy: "\n")
      try expect(links.map { URL(string: $0)?.scheme } == ["vless", "tg"], "shared links lost their group order")
      try expect(try localStore.parseImport(Data(links[0].utf8)).nodes.first?.name == "Test", "a shared link lost its server name")
      try await rejectsAsync { _ = try await localStore.shareLinks(subscriptionID: localID, nodeIDs: [ids[2]]) }
      try await rejectsAsync { _ = try await localStore.shareLinks(subscriptionID: hiddenID, nodeIDs: [ids[0]]) }
    }
    let wireRoot = directory.appendingPathComponent("wireguard")
    let wireSecrets = MemorySecrets()
    let wireStore = try memoryStore(wireRoot, wireSecrets)
    wireStore.publishRefresh = { candidate in
      _ = try wireStore.beginPublication(candidate)
      try wireStore.finishPublication(candidate)
    }
    let wireKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
    let wireID = try await wireStore.registerProfiles("socks://127.0.0.1:1080#One\nwireguard://\(wireKey)@127.0.0.1:51820?publickey=\(wireKey.replacingOccurrences(of: "=", with: "%3D"))&address=10.0.0.2%2F32#WG")
    _ = try await wireStore.refresh(id: wireID)
    try check("the share sheet offers no server the share code has no link for") {
      let nodes = (wireStore.snapshot()["subscriptions"] as! [[String: Any]])[0]["nodes"] as! [[String: Any]]
      try expect(nodes.count == 2, "the WireGuard fixture was not imported")
      // Offering one made the whole batch fail.
      try expect(wireStore.linkableNodeIDs(subscriptionID: wireID) == [nodes[0]["id"] as! String], "a WireGuard server was offered as a link")
    }
    func clashNode() -> [String: Any] {
      let group = (localStore.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == clashID }!
      return (group["nodes"] as! [[String: Any]]).first { ($0["groups"] as! [[String: Any]]).isEmpty == false }!
    }
    let clashNodeID = clashNode()["id"] as! String
    try localStore.commitSelection(nodeID: clashNodeID)
    let beforeGroupRef = try localStore.outboundRef(nodeID: clashNodeID)
    try expect(try localStore.ipPreference(nodeID: clashNodeID) == nil, "legacy node gained an IP override")
    _ = try await localStore.setNodeIPPreference(nodeID: clashNodeID, preference: "ipv4")
    try expect(try localStore.outboundRef(nodeID: clashNodeID) == beforeGroupRef, "IP preference copied credentials")
    _ = try await localStore.selectProfileGroup(nodeID: clashNodeID, group: "PROXY", choice: "two")
    let selectedGroupRef = try localStore.outboundRef(nodeID: clashNodeID)
    try expect(selectedGroupRef != beforeGroupRef, "changed group reused the previous runtime configuration")
    _ = try await localStore.refresh(id: clashID)
    try check("Clash group choice survives publication and refresh with the same selected node") {
      try expect(try localStore.outboundRef(nodeID: clashNodeID) == selectedGroupRef,
        "unchanged refresh replaced the selected runtime reference")
      let choices = clashNode()["groups"] as! [[String: Any]]
      try expect(choices[0]["selected"] as? String == "two" && localStore.selectedNodeID() == clashNodeID, "refresh reset the group choice")
      try expect(clashNode()["ipPreference"] as? String == "ipv4", "refresh reset server IP preference")
      let reopened = try memoryStore(localDirectory, localSecrets)
      try expect(try reopened.ipPreference(nodeID: clashNodeID) == "ipv4", "IP preference did not survive relaunch")
      let profile = try localStore.outbound(nodeID: clashNodeID)
      let compiled = try RoutingDomainDecoder.request("compileProfile", payload: ["profile": profile, "socksPort": 1080])
      let config = try JSONSerialization.jsonObject(with: Data((compiled["configUtf8"] as! String).utf8)) as! [String: Any]
      let group = (config["outbounds"] as! [[String: Any]]).first { $0["tag"] as? String == "PROXY" }!
      try expect((group["settings"] as! [String: Any])["port"] as? Int == 1081, "chosen proxy was not compiled into the group")
    }
    localStore.publishRefresh = { candidate in
      _ = try localStore.beginPublication(candidate)
      try localStore.rollbackPublication()
      throw SubscriptionError.fetchFailed
    }
    do { _ = try await localStore.setNodeIPPreference(nodeID: clashNodeID, preference: "ipv6"); throw Failure(message: "failed IP publication succeeded") }
    catch SubscriptionError.fetchFailed { }
    try expect(try localStore.ipPreference(nodeID: clashNodeID) == "ipv4", "failed IP publication did not roll back")
    do { _ = try await localStore.setNodeIPPreference(nodeID: clashNodeID, preference: "invalid"); throw Failure(message: "invalid IP preference accepted") }
    catch SubscriptionError.invalidState { }
    do { _ = try await localStore.selectProfileGroup(nodeID: clashNodeID, group: "PROXY", choice: "one"); throw Failure(message: "failed group publication succeeded") }
    catch SubscriptionError.fetchFailed { }
    try check("failed Clash group publication restores its previous choice") {
      let choices = clashNode()["groups"] as! [[String: Any]]
      try expect(choices[0]["selected"] as? String == "two", "group choice did not roll back")
      _ = try localStore.outbound(nodeID: clashNodeID)
    }
    guard let fixture = ProcessInfo.processInfo.environment["ELARNI_TEST_FIXTURE"], let url = URL(string: fixture) else {
      throw Failure(message: "run scripts/check-subscriptions to start the isolated HTTP fixture")
    }
    let resourceURL = url.appendingPathComponent("binary-resource")
    var resourceApproval: [String] = []
    let resourceFile = directory.appendingPathComponent("binary-resource.dat")
    do {
      _ = try await RoutingResourceFetcher.fetchGeofile(resourceURL, stored: nil, to: resourceFile)
      throw Failure(message: "routing resource bypassed private-address approval")
    } catch let requirement as SubscriptionApprovalRequirement {
      resourceApproval = requirement.candidateChain
    }
    let resource = try await RoutingResourceFetcher.fetchGeofile(resourceURL, stored: nil, to: resourceFile,
      approvedChain: resourceApproval)
    try expect(resource.downloaded && Data(contentsOf: resourceFile) == Data(Array(repeating: [UInt8(0), 255, 128, 7], count: 1024).flatMap { $0 }),
      "native routing resource bridge changed binary bytes")
    print("PASS routing resources use the native address policy and preserve binary bytes")
    passed += 1
    let infoDirectory = directory.appendingPathComponent("info-input")
    let infoSecrets = MemorySecrets()
    let infoStore = try memoryStore(infoDirectory, infoSecrets)
    infoStore.publishRefresh = { candidate in
      _ = try infoStore.beginPublication(candidate)
      try infoStore.finishPublication(candidate)
    }
    let infoURL = url.appendingPathComponent("feed").appending(queryItems: [URLQueryItem(name: "format", value: "info")]).absoluteString
    let infoID = try await infoStore.registerProfiles(infoURL + "#QR%20subscription")
    try expect((infoStore.snapshot()["subscriptions"] as! [[String: Any]])[0]["name"] as? String == "QR subscription",
      "link label was not used before fetching the provider title")
    let infoFirst = try await infoStore.refresh(id: infoID)
    try expect(infoFirst.warning != nil, "info input bypassed unsafe source approval")
    let infoSecond = try await infoStore.refresh(id: infoID, challenge: infoFirst.warning!.challenge)
    try expect(infoSecond.warning != nil, "advertised format bypassed target approval")
    _ = try await infoStore.refresh(id: infoID, challenge: infoSecond.warning!.challenge)
    try check("subscription URLs from profile input follow advertised info formats") {
      let group = (infoStore.snapshot()["subscriptions"] as! [[String: Any]])[0]
      try expect(group["isLocal"] as? Bool == false && (group["nodes"] as! [[String: Any]]).count == 1, "info URL was stored as a local proxy")
      // D-4: the page's account status is asked live, not stored; the formats it names are.
      try expect((group["metadata"] as! [String: Any])["enabled"] == nil, "a refresh stored the account status")
      try expect(Set(group["actions"] as! [String]).isSuperset(of: ["raw", "json", "clash"]), "the page's formats were not kept")
      try expect(group["name"] as? String == "Fixture", "QR label overrode the provider title")
      try expect(infoSecrets.data("subscription.\(infoID).source") == Data(infoURL.utf8), "QR fragment reached stored download URL")
    }
    // D-4: the details ask the account page live, once, and nothing of it is stored; a provider without one answers nil.
    func infoRequests() async throws -> Int {
      Int(String(decoding: try await URLSession.shared.data(from: url.appendingPathComponent("info-requests")).0, as: UTF8.self)) ?? -1
    }
    func fixtureMode(_ value: String) async throws {
      _ = try await URLSession.shared.data(from: url.appendingPathComponent("mode").appending(queryItems: [URLQueryItem(name: "value", value: value)]))
    }
    let catalogBefore = try Data(contentsOf: infoDirectory.appendingPathComponent("subscriptions-v1.json"))
    var asked = try await infoRequests()
    let page = try await infoStore.accountPage(subscriptionID: infoID)
    let accountRequests = try await infoRequests() - asked
    let account = page?.info
    let learnedNothing = try page.map { try infoStore.learn(from: $0) }
    try await fixtureMode("no_account_page")
    asked = try await infoRequests()
    let noPage = try await infoStore.accountPage(subscriptionID: infoID)
    let noPageRequests = try await infoRequests() - asked
    try await fixtureMode("baseline")
    try check("the account page is asked live and never stored (D-4)") {
      try expect(accountRequests == 1 && account?["enabled"] as? Bool == true && account?["online"] as? Bool == false &&
        (account?["usage"] as? [String: Any])?["total"] as? Int == 8192, "the account page was not asked once, or was misread")
      try expect(learnedNothing == false, "an account page that named nothing new changed the catalog")
      try expect(noPageRequests == 1 && noPage == nil, "an answer that is not an account page was shown")
      try expect(try Data(contentsOf: infoDirectory.appendingPathComponent("subscriptions-v1.json")) == catalogBefore,
        "asking the account page changed the catalog")
    }
    // What the page teaches stays (D-4, D-9b): a format link the last refresh did not see, and a hidden URL, which a
    // refresh in another format whose answer says nothing of it does not clear.
    try await fixtureMode("page_update")
    let update = try await infoStore.accountPage(subscriptionID: infoID)
    try await fixtureMode("baseline")
    let learned = try update.map { try infoStore.learn(from: $0) } == true
    let learnedLink = infoSecrets.values.contains { $0.key.contains("subscription.\(infoID).final.") &&
      String(decoding: $0.value, as: UTF8.self).contains("page=2") }
    var rawAnswer = try await infoStore.refresh(id: infoID, format: "raw")
    for _ in 0..<8 {
      guard let challenge = rawAnswer.warning?.challenge else { break }
      rawAnswer = try await infoStore.refresh(id: infoID, challenge: challenge, format: "raw")
    }
    try check("an account page's new format link and hidden URL are kept, and no later refresh clears the hidden URL") {
      let group = (infoStore.snapshot()["subscriptions"] as! [[String: Any]])[0]
      try expect(learned && learnedLink, "the account page's new format link was not kept")
      try expect(rawAnswer.warning == nil && group["format"] as? String == "raw" && (group["metadata"] as! [String: Any])["hideURL"] as? Bool == true,
        "a refresh in another format cleared the hidden URL")
      let nodeID = (group["nodes"] as! [[String: Any]])[0]["id"] as! String
      try rejects { _ = try infoStore.sharingText(id: infoID, subscription: true) }
      try rejects { _ = try infoStore.sharingText(id: nodeID, subscription: false) }
      try rejects { _ = try infoStore.backupCatalog() }
    }
    // Switching to json, then opening Details when the account page stops advertising json, must keep the
    // active json link so subsequent refreshes do not fail with invalidURL.
    var jsonAnswer = try await infoStore.refresh(id: infoID, format: "json")
    for _ in 0..<8 {
      guard let challenge = jsonAnswer.warning?.challenge else { break }
      jsonAnswer = try await infoStore.refresh(id: infoID, challenge: challenge, format: "json")
    }
    try await fixtureMode("page_raw_only")
    let rawOnlyPage = try await infoStore.accountPage(subscriptionID: infoID)
    try await fixtureMode("baseline")
    _ = try rawOnlyPage.map { try infoStore.learn(from: $0) }
    let afterRawOnly = try await infoStore.refresh(id: infoID)
    try check("learning new format links from the account page preserves the active format") {
      let group = (infoStore.snapshot()["subscriptions"] as! [[String: Any]])[0]
      try expect(jsonAnswer.warning == nil && afterRawOnly.warning == nil && group["format"] as? String == "json",
        "learning raw-only links broke refreshes in the active json format")
    }
    let legacyURL = url.appendingPathComponent("feed").absoluteString + "#Legacy%20QR"
    let legacyID = try await infoStore.registerProfiles(legacyURL)
    // Older builds stored the whole scanned URL before rejecting it at fetch time.
    infoSecrets.values["true:subscription.\(legacyID).source"] = Data(legacyURL.utf8)
    var legacyResult = try await infoStore.refresh(id: legacyID)
    for _ in 0..<8 {
      guard let challenge = legacyResult.warning?.challenge else { break }
      legacyResult = try await infoStore.refresh(id: legacyID, challenge: challenge)
    }
    try check("previously stored labelled QR subscriptions can be refreshed") {
      let group = (infoStore.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == legacyID }!
      try expect(legacyResult.warning == nil && group["status"] as? String == "ready" &&
        !(group["nodes"] as! [[String: Any]]).isEmpty, "legacy QR source still fails to refresh")
    }
    // A plain subscription link approved on a cleartext/loopback origin inherits that approval for ?format=info.
    let plainID = try infoStore.register(urlText: url.appendingPathComponent("feed").absoluteString)
    var plainRefresh = try await infoStore.refresh(id: plainID)
    for _ in 0..<8 {
      guard let challenge = plainRefresh.warning?.challenge else { break }
      plainRefresh = try await infoStore.refresh(id: plainID, challenge: challenge)
    }
    let plainAsked = try await infoRequests()
    let plainPage = try await infoStore.accountPage(subscriptionID: plainID)
    let plainPageRequests = try await infoRequests() - plainAsked
    try check("a plain approved subscription inherits its same-origin approval for ?format=info") {
      try expect(plainRefresh.warning == nil && plainPageRequests == 1 && plainPage?.info["enabled"] as? Bool == true,
        "plain approved subscription did not inherit same-origin approval for ?format=info")
    }
    passed += try await subscriptionNameChecks(fixture: url)
    passed += try await providerReserveChecks(fixture: url)
    passed += try await refreshChecks(fixture: url)
    passed += try await transactionChecks(fixture: url)
    passed += try await selectionPublicationChecks()
    passed += try await nodeEditChecks()
    passed += try await hiddenServerChecks(fixture: url)
    passed += try await panelRefreshChecks(fixture: url)
    passed += try await providerMessageChecks(fixture: url)
    passed += try await refreshConcurrencyChecks(fixture: url)
    passed += try await scheduledRetryChecks(fixture: url)
    passed += try await backupChecks(vless: vless, telegram: telegram, clash: clash, fixture: url)
    passed += try await policyCatalogV2Checks(directory: directory.appendingPathComponent("policy-v2"))

    if CommandLine.arguments.dropFirst().contains("--live-subscription") {
      // Supply private subscription URLs through stdin; never store test credentials.
      guard let input = readLine(), let url = URL(string: input), url.scheme == "https" else {
        throw Failure(message: "live check requires an HTTPS subscription URL on stdin")
      }
      let configuration = URLSessionConfiguration.ephemeral
      configuration.timeoutIntervalForResource = 30
      let session = URLSession(configuration: configuration)
      defer { session.invalidateAndCancel() }
      for attempt in 1...2 {
        let (data, response) = try await session.data(from: url)
        try expect((response as? HTTPURLResponse)?.statusCode == 200 && data.count <= 4 * 1024 * 1024, "live feed response")
        let nodes = try store.parseImport(data).nodes
        try expect(!nodes.isEmpty, "live feed has no supported nodes")
        if let header = (response as? HTTPURLResponse)?.value(forHTTPHeaderField: "routing") {
          _ = try routing.stageProvider(header, subscriptionID: "live-check")
        }
        passed += 1
        print("PASS live subscription fetch/decode \(attempt): \(nodes.count) nodes")
      }
    }
    print("\(passed) subscription checks passed")
  }

  static func desktopSnapshotContractChecks(directory: URL) throws -> Int {
    currentCheck = "desktop snapshot contract fixture matches SubscriptionStore and RoutingStore"
    let fixtureURL = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
      .appendingPathComponent("test/fixtures/desktop_snapshot_contract.json")
    let contract = try JSONSerialization.jsonObject(with: Data(contentsOf: fixtureURL)) as! [String: Any]
    let subContract = contract["subscriptions"] as! [String: Any]
    let routeContract = contract["routingProfiles"] as! [String: Any]
    let canonicalStatuses = Set(subContract["canonicalStatuses"] as! [String])
    let requiredGroupFields = subContract["requiredGroupFields"] as! [String]
    let requiredNodeFields = subContract["requiredNodeFields"] as! [String]
    let statusCases = subContract["statusCases"] as! [[String: Any]]
    let canonicalSources = Set(routeContract["canonicalSources"] as! [String])
    let requiredProfileFields = routeContract["requiredProfileFields"] as! [String]
    let managedCases = routeContract["managedCases"] as! [[String: Any]]
    let clockNow = Date(timeIntervalSince1970: 1_700_000_000)
    func encodeSchedule(_ write: (inout RefreshSchedule) -> Void) throws -> [String: Any] {
      var schedule = RefreshSchedule(nextRefreshAt: clockNow)
      write(&schedule)
      return try JSONSerialization.jsonObject(with: JSONEncoder().encode(schedule)) as! [String: Any]
    }

    let subDir = directory.appendingPathComponent("subscriptions", isDirectory: true)
    try FileManager.default.createDirectory(at: subDir, withIntermediateDirectories: true)
    let records: [[String: Any]] = try statusCases.map { item in
      let name = item["name"] as! String, stored = item["macosStored"] as! [String: Any]
      var record: [String: Any] = [
        "id": "sub-\(name)", "providerName": "Sub \(name)", "sourceRef": "synthetic-\(name)",
        "status": stored["status"] as! String,
        "nodes": name == "ready" ? [
          ["id": "node-xray", "name": "Germany", "protocolName": "VLESS", "transport": "tcp", "security": "tls",
           "outboundRef": "synthetic-xray", "format": "xrayProfile", "serverRouting": false, "probeKeys": ["example.com"]],
          ["id": "node-tg", "name": "Telegram Proxy", "protocolName": "MTProto", "transport": "Telegram", "security": "MTProto",
           "outboundRef": "synthetic-tg", "format": "telegram", "serverRouting": false, "probeKeys": [String]()],
        ] : [[String: Any]](),
      ]
      if let category = stored["errorCategory"] as? String {
        record["refreshSchedule"] = try encodeSchedule {
          $0.failed(now: clockNow, interval: 4 * 3600, category: category, failure: category == "authorization" ? .approval : .other)
        }
      }
      return record
    }
    try JSONSerialization.data(withJSONObject: ["schemaVersion": 1, "selectedNodeID": "node-xray", "subscriptions": records])
      .write(to: subDir.appendingPathComponent("subscriptions-v1.json"))
    let subStore = try SubscriptionStore(directory: subDir,
      routing: RoutingStore(directory: subDir.appendingPathComponent("routing", isDirectory: true)),
      secretAccess: MemorySecrets().access())
    let groups = subStore.snapshot()["subscriptions"] as! [[String: Any]]
    try expect(groups.count == statusCases.count, "unexpected subscription group count")
    for (item, group) in zip(statusCases, groups) {
      let name = item["name"] as! String, expectedStatus = item["expectedStatus"] as! String
      try expect(requiredGroupFields.allSatisfy(group.keys.contains), "macOS subscription \(name) missing required field")
      let actualStatus = group["status"] as? String
      try expect(actualStatus == expectedStatus && canonicalStatuses.contains(actualStatus ?? ""),
        "macOS subscription \(name) emitted status \(actualStatus ?? "nil"), expected \(expectedStatus)")
      for node in group["nodes"] as! [[String: Any]] {
        try expect(requiredNodeFields.allSatisfy(node.keys.contains), "macOS node missing required field")
      }
    }

    for item in managedCases {
      let name = item["name"] as! String, owner = item["providerSubscriptionId"] as? String
      let lists = item["lists"] as! [[String: Any]], expectedSource = item["expectedSource"] as! String
      let expectedCode = item["expectedManagedErrorCode"] as? String, expectedMessage = item["expectedManagedError"] as? String
      let expectedStatus = item["expectedManagedStatus"] as! [[String: Any]]
      let routeStore = try RoutingStore(directory: directory.appendingPathComponent("routing-\(name)", isDirectory: true))
      routeStore.now = { clockNow }
      let profileJSON = String(decoding: try JSONSerialization.data(withJSONObject: [
        "Name": "Route \(name)", "RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1",
        "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8", "DirectSites": ["full:example.com"],
        "ManagedSources": lists.map { ["id": $0["id"] as! String, "url": $0["url"] as! String, "destination": "direct", "matchMode": "exact"] },
      ]), as: UTF8.self)
      if let owner { try routeStore.importProvider(profileJSON, subscriptionID: owner) }
      else { _ = try routeStore.importContent(profileJSON, selectedSubscriptionID: nil) }
      var checkpoint = try JSONSerialization.jsonObject(with: routeStore.checkpoint()) as! [String: Any]
      var storedProfiles = checkpoint["profiles"] as! [[String: Any]]
      storedProfiles[0]["managedSources"] = try lists.map { list -> [String: Any] in
        let category = list["error"] as? String
        let schedule = try encodeSchedule {
          if let category { $0.failed(now: clockNow, interval: 86400, category: category, failure: category == "authorization" ? .approval : .other) }
          else { $0.succeeded(now: clockNow, interval: 86400, jitter: 0) }
        }
        var state: [String: Any] = ["source": ["id": list["id"] as! String, "url": list["url"] as! String, "destination": "direct", "matchMode": "exact"],
          "domains": [String](), "schedule": schedule]
        if let unix = list["lastSuccessfulFetch"] as? Double { state["lastSuccessfulFetch"] = Date(timeIntervalSince1970: unix).timeIntervalSinceReferenceDate }
        return state
      }
      checkpoint["profiles"] = storedProfiles
      try routeStore.restore(JSONSerialization.data(withJSONObject: checkpoint))

      let profile = (routeStore.snapshot()["profiles"] as! [[String: Any]])[0]
      try expect(requiredProfileFields.allSatisfy(profile.keys.contains), "macOS routing \(name) missing required field")
      let actualSource = profile["source"] as? String
      try expect(actualSource == expectedSource && canonicalSources.contains(actualSource ?? ""), "macOS routing \(name) source mismatch")
      try expect(profile["managedErrorCode"] as? String == expectedCode, "macOS routing \(name) managedErrorCode mismatch")
      try expect(profile["managedError"] as? String == expectedMessage, "macOS routing \(name) managedError mismatch")
      let actualStatus = profile["managedStatus"] as! [[String: Any]]
      try expect(actualStatus.count == expectedStatus.count, "macOS routing \(name) managedStatus count mismatch")
      for ((actual, expected), input) in zip(zip(actualStatus, expectedStatus), lists) {
        try expect(actual["id"] as? String == expected["id"] as? String && actual["error"] as? String == expected["error"] as? String,
          "macOS routing \(name) managedStatus mismatch")
        if let unix = input["lastSuccessfulFetch"] as? Double {
          try expect(abs((actual["lastSuccessfulFetch"] as? Double ?? -1) - unix) < 0.001, "macOS routing \(name) lastSuccessfulFetch mismatch")
        } else {
          try expect(actual["lastSuccessfulFetch"] is NSNull, "macOS routing \(name) expected null lastSuccessfulFetch")
        }
      }
    }
    print("PASS desktop snapshot contract fixture matches SubscriptionStore and RoutingStore")
    return 1
  }

  static func routingRefreshChecks(directory: URL) throws -> Int {
    let routes = try RoutingStore(directory: directory)
    let content = #"{"Name":"Stable routing","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["full:example.com"],"Geoipurl":"https://fixture.invalid/geoip.dat","Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#
    try routes.importProviderOn(content, subscriptionID: "source")
    var checkpoint = try JSONSerialization.jsonObject(with: routes.checkpoint()) as! [String: Any]
    var profiles = checkpoint["profiles"] as! [[String: Any]]
    profiles[0]["assetRevision"] = UUID().uuidString.lowercased()
    profiles[0]["originalAssetRevision"] = UUID().uuidString.lowercased()
    profiles[0]["lastGeoRefresh"] = Date().timeIntervalSinceReferenceDate
    profiles[0]["geofileStatus"] = "ready"
    profiles[0]["reductionStatus"] = "reduced"
    checkpoint["profiles"] = profiles
    let seeded = try JSONSerialization.data(withJSONObject: checkpoint)
    try routes.restore(seeded)
    let original = try routes.runtimeRevision(subscriptionID: "source")!
    for text in [content, content.replacingOccurrences(of: "Stable routing", with: "Renamed routing")] {
      let staged = try routes.stageProvider(text, subscriptionID: "source")
      try expect(routes.runtimeRevision(subscriptionID: "source") == original, "staging changed live routing")
      try routes.restore(staged)
      try expect(routes.runtimeRevision(subscriptionID: "source") == original,
        "unchanged provider routing replaced its reduced assets")
      try expect(routes.dueGeofiles().isEmpty, "unchanged provider routing discarded database freshness")
    }
    print("PASS identical and renamed provider routing preserve reduced assets and freshness")

    try routes.restore(seeded)
    try routes.restore(routes.stageProvider(content.replacingOccurrences(of: "full:example.com", with: "full:changed.example"),
      subscriptionID: "source"))
    try expect(routes.runtimeRevision(subscriptionID: "source")?.assetRevision == original.assetRevision,
      "changed routing discarded usable assets before replacement was prepared")
    try expect(routes.dueGeofiles().count == 1, "changed routing did not request database preparation")
    print("PASS changed provider routing retains usable assets while replacement is pending")

    profiles[0]["edited"] = true
    checkpoint["profiles"] = profiles
    try routes.restore(JSONSerialization.data(withJSONObject: checkpoint))
    try routes.restore(routes.stageProvider(content.replacingOccurrences(of: "full:example.com", with: "full:changed.example"),
      subscriptionID: "source"))
    try expect(routes.runtimeRevision(subscriptionID: "source") == original && routes.dueGeofiles().isEmpty,
      "provider refresh invalidated user-edited routing")
    print("PASS provider refresh preserves user-edited routing assets")
    return 3
  }

  // A core's backup under other rules is compiled into the selected server's tunnel as a tunnel of its own.
  static func backupRulesChecks(directory: URL) async throws -> Int {
    let routes = try RoutingStore(directory: directory.appendingPathComponent("routing"))
    func content(_ name: String, site: String = "full:example.com", geosite: String = "https://fixture.invalid/geosite.dat") -> String {
      #"{"Name":"\#(name)","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["\#(site)"],"Geositeurl":"\#(geosite)"}"#
    }
    try routes.importProviderOn(content("First"), subscriptionID: "one")
    try routes.importProviderOn(content("Second"), subscriptionID: "two")
    try routes.importProviderOn(content("Other rules", site: "full:example.org"), subscriptionID: "three")
    try routes.importProviderOn(content("Other files", geosite: "https://fixture.invalid/other.dat"), subscriptionID: "four")
    try routes.importProviderOn(content("Not downloaded"), subscriptionID: "five")
    // Each profile's geofiles are its own download.
    var checkpoint = try JSONSerialization.jsonObject(with: routes.checkpoint()) as! [String: Any]
    var profiles = checkpoint["profiles"] as! [[String: Any]]
    for index in profiles.indices where profiles[index]["providerSubscriptionID"] as? String != "five" {
      profiles[index]["assetRevision"] = UUID().uuidString.lowercased()
      profiles[index]["originalGeofileDigests"] = ["geosite": "digest-v1"]
      profiles[index]["geofileStatus"] = "ready"
      profiles[index]["lastGeoRefresh"] = Date().timeIntervalSinceReferenceDate
    }
    checkpoint["profiles"] = profiles
    try routes.restore(JSONSerialization.data(withJSONObject: checkpoint))
    // A backup under other rules is held as its own tunnel, and the core reads the selected server's geofiles for it:
    // its rules must find there what they find in its own profile's.
    try routes.importProviderOn(content("Names a list", site: "geosite:missing"), subscriptionID: "six")
    try routes.importProviderOn(content("Names it too", site: "geosite:missing\",\"full:example.net"), subscriptionID: "seven")
    checkpoint = try JSONSerialization.jsonObject(with: routes.checkpoint()) as! [String: Any]
    profiles = checkpoint["profiles"] as! [[String: Any]]
    for index in profiles.indices where ["six", "seven"].contains(profiles[index]["providerSubscriptionID"] as? String) {
      profiles[index]["assetRevision"] = UUID().uuidString.lowercased()
      profiles[index]["originalGeofileDigests"] = ["geosite": "digest-v1"]
      profiles[index]["geofileStatus"] = "ready"
      profiles[index]["skippedGeodata"] = ["geosite:missing"]
    }
    checkpoint["profiles"] = profiles
    try routes.restore(JSONSerialization.data(withJSONObject: checkpoint))
    func reads(_ subscription: String, as own: String = "one") -> Bool { routes.sameLists(subscriptionID: subscription, as: own) }
    try expect(reads("one") && reads("two") && reads("three"), "a profile over the same links does not read the same lists")
    try expect(!reads("four"), "a profile over other links reads the same lists")
    try expect(!reads("five"), "a profile whose geofiles are not there yet reads the same lists")
    try expect(!reads("none") && reads("none", as: "nothing") && !reads("one", as: "none"), "no profile reads a profile's lists, or not none's")
    try expect(!reads("six"), "a list only one profile's files have is read the same")
    try expect(reads("one", as: "six"), "a profile that does not name the other's empty list does not read the same lists")
    try expect(reads("seven", as: "six"), "a list both profiles' files lack is not read the same")
    // Two profiles over the same link with different source-file digests (independently refreshed) must not share files.
    checkpoint = try JSONSerialization.jsonObject(with: routes.checkpoint()) as! [String: Any]
    profiles = checkpoint["profiles"] as! [[String: Any]]
    for index in profiles.indices where profiles[index]["providerSubscriptionID"] as? String == "seven" {
      profiles[index]["originalGeofileDigests"] = ["geosite": "digest-v2"]
    }
    checkpoint["profiles"] = profiles
    try routes.restore(JSONSerialization.data(withJSONObject: checkpoint))
    try expect(!reads("seven", as: "six"), "a profile whose source geofile digest differs shared the primary's files")
    print("PASS a backup's rules read the selected server's geofiles only where they hold its lists")

    let secrets = MemorySecrets()
    let store = try SubscriptionStore(directory: directory, routing: routes, secretAccess: secrets.access())
    store.publishRefresh = { [weak store] candidate in
      guard let store else { throw SubscriptionError.invalidState }
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    let id = try await store.registerProfiles("socks://127.0.0.1:1080#First\nsocks://127.0.0.1:1081#Second")
    _ = try await store.refresh(id: id)
    let nodes = ((store.snapshot()["subscriptions"] as! [[String: Any]])[0]["nodes"] as! [[String: Any]]).map { $0["id"] as! String }
    _ = try await store.setNodeIPPreference(nodeID: nodes[0], preference: "ipv4")
    // A core holds a backup under its own IP preference: each of them is one, with the preference it has.
    _ = try await store.setNodeIPPreference(nodeID: nodes[1], preference: "ipv6")
    let backups = store.backups(for: nodes[0], among: nodes + nodes)
    try expect(backups.count == 1 && backups.first?.ipPreference == "ipv6" && backups.first?.subscriptionID == id &&
      store.backups(for: nodes[1], among: nodes).first?.ipPreference == "ipv4", "the backups of a server: \(backups)")
    print("PASS a server under another IP preference is a backup with its own")
    return 2
  }

  static func missingGeodataChecks(directory: URL) async throws -> Int {
    func field(_ number: UInt8, _ bytes: Data) -> Data {
      precondition(bytes.count < 128)
      return Data([number << 3 | 2, UInt8(bytes.count)]) + bytes
    }
    let complete = field(1, field(1, Data("TEST".utf8)) + field(2, Data([8, 3]) + field(2, Data("example.com".utf8))))
    let server = try AssetFixtureServer { _, _ in .ok(complete) }
    defer { server.stop() }
    let routes = try RoutingStore(directory: directory)
    routes.prepareRoutingAssets = { try await server.prepare($0) }
    routes.publishManaged = { try routes.publish($0) }
    func profile(_ rules: String, chunked: Bool) -> String {
      #"{"Name":"Missing codes","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8",\#(rules),"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"\#(chunked)"}"#
    }
    func record() -> [String: Any] { (routes.snapshot()["profiles"] as! [[String: Any]])[0] }
    for chunked in [true, false] {
      try routes.importProviderOn(profile(#""DirectSites":["geosite:missing"],"BlockSites":["geosite:missing@ads"],"DomesticDNSDomains":["geosite:missing"],"ProxySites":["geosite:test"]"#,
        chunked: chunked), subscriptionID: "source")
      try await routes.prepareAssets(subscriptionID: "source")
      try expect(record()["geofileStatus"] as? String == "ready" && record()["skippedGeodata"] as? [String] == ["geosite:missing"],
        "missing Direct, Block and domestic DNS code was not skipped (chunked: \(chunked))")
      let revision = try routes.runtimeRevision(subscriptionID: "source")!.assetRevision!
      let runtime = try Data(contentsOf: directory.appendingPathComponent("Assets/\(revision)/geosite.dat"))
      // Xray loads the empty MISSING record as a category that matches nothing.
      try expect(runtime == complete + field(1, field(1, Data("MISSING".utf8))),
        "runtime geodata lacks the empty skipped record (chunked: \(chunked))")
      // The interface reads the complete lists from the downloaded original.
      let files = record()["geofiles"] as! [[String: Any]]
      let original = (files.first { $0["name"] as? String == "geosite" }?["original"] as? String)
        .flatMap { try? Data(contentsOf: URL(fileURLWithPath: $0)) }
      try expect(original?.starts(with: complete) == true, "the geosite original is not reported (chunked: \(chunked))")
    }
    print("PASS Direct, Block and domestic DNS rules skip codes missing from the geofiles")
    try routes.importProvider(profile(#""DirectSites":["geosite:missing"],"ProxySites":["geosite:missing"]"#, chunked: true),
      subscriptionID: "source")
    do {
      try await routes.prepareAssets(subscriptionID: "source")
      throw Failure(message: "a Proxy rule's missing code was skipped")
    } catch RoutingStoreError.missingGeodata(let missing) {
      try expect(missing == ["geosite:missing"], "wrong missing codes \(missing)")
    }
    try expect(record()["geofileStatus"] as? String == "failed" && record()["geofileError"] as? String ==
      "Proxy rules and servers need codes the geofiles lack: geosite:missing. Fix the profile or its geofile links.",
      "a Proxy rule's missing code did not name the code")
    print("PASS a Proxy rule's missing geodata code fails and names the code")

    // A core under one profile may hold servers of another behind it, each under its own rules, and reads the first
    // one's files for them: those keep the lists the other profiles over the same links name.
    let both = complete + field(1, field(1, Data("OTHER".utf8)) + field(2, Data([8, 3]) + field(2, Data("example.org".utf8))))
    let sharedServer = try AssetFixtureServer { _, _ in .ok(both) }
    defer { sharedServer.stop() }
    let shared = try RoutingStore(directory: directory.appendingPathComponent("shared"))
    shared.prepareRoutingAssets = { try await sharedServer.prepare($0) }
    shared.publishManaged = { try shared.publish($0) }
    func named(_ name: String, _ rules: String) -> String { profile(rules, chunked: true).replacingOccurrences(of: "Missing codes", with: name) }
    try shared.importProviderOn(named("One", #""ProxySites":["geosite:test"]"#), subscriptionID: "one")
    try shared.importProviderOn(named("Two", #""ProxySites":["geosite:other"],"DirectSites":["geosite:gone"]"#), subscriptionID: "two")
    func files(_ subscription: String) throws -> Data {
      try Data(contentsOf: directory.appendingPathComponent("shared/Assets/\(try shared.runtimeRevision(subscriptionID: subscription)!.assetRevision!)/geosite.dat"))
    }
    func skipped(_ name: String) -> [String]? {
      (shared.snapshot()["profiles"] as! [[String: Any]]).first { $0["name"] as? String == name }?["skippedGeodata"] as? [String]
    }
    try await shared.prepareAssets(subscriptionID: "one")
    try expect(try files("one") == both + field(1, field(1, Data("GONE".utf8))) && skipped("One") == ["geosite:gone"],
      "a profile's files lack the lists of the other profile over the same links: \(String(describing: skipped("One")))")
    // The other profile's rules changed: the files are made again for the lists it names now.
    try shared.importProvider(named("Two", #""ProxySites":["geosite:test"]"#), subscriptionID: "two")
    try await shared.prepareAssets(subscriptionID: "one")
    try expect(try files("one") == complete && skipped("One") == [], "files made for the other profile's former lists were kept")
    // A core reads these files for a server of the other profile only when they were made with the lists that
    // server's rules name now: its profile's, and its servers' own.
    try await shared.prepareAssets(subscriptionID: "two")
    try expect(shared.sameLists(subscriptionID: "two", as: "one"), "files made with the other profile's lists are not read for its servers")
    try shared.importProvider(named("Two", #""ProxySites":["geosite:other"]"#), subscriptionID: "two")
    try await shared.prepareAssets(subscriptionID: "two")
    try expect(!shared.sameLists(subscriptionID: "two", as: "one"), "files made before the other profile named a list are read for its servers")
    try await shared.prepareAssets(subscriptionID: "one")
    try expect(try files("one") == both && shared.sameLists(subscriptionID: "two", as: "one"), "files made again with the other profile's list are not read for its servers")
    var own: [Any] = []
    var ownRef = "server"
    shared.serverRefs = { ids in ids == ["two"] && !own.isEmpty ? [ownRef] : [] }
    shared.serverConfigs = { ids in ids == ["two"] ? own : [] }
    own = [["routing": ["rules": [["domain": ["geosite:gone"], "outboundTag": "direct"]]]]]
    try expect(!shared.sameLists(subscriptionID: "two", as: "one"), "files made before a server of the other profile named a list are read for it")
    // A list named as a DNS hosts key (and with mixed case) is collected like a rule value.
    own = [["dns": ["hosts": ["GeoSite:other": "127.0.0.1"]]]]
    ownRef = "server-hosts-other"
    try await shared.prepareAssets(subscriptionID: "two")
    try expect(shared.sameLists(subscriptionID: "two", as: "one"), "a DNS hosts key in a server config was not matched against the shared files")
    own = [["dns": ["hosts": ["GeoSite:gone": "127.0.0.1"]]]]
    ownRef = "server-hosts-gone"
    try expect(!shared.sameLists(subscriptionID: "two", as: "one"), "a DNS hosts key missing from the held reduced files was treated as present")
    // A profile whose rules name an external geodata selector keeps complete files and must not share reduced files.
    own = []
    try shared.importProvider(named("Two", #""ProxySites":["ext:geosite.dat:other"]"#), subscriptionID: "two")
    try await shared.prepareAssets(subscriptionID: "two")
    try expect(!shared.sameLists(subscriptionID: "two", as: "one"), "a backup with an external selector shared reduced geofiles")
    try shared.importProvider(profile(#""ProxySites":["geosite:test"]"#, chunked: false).replacingOccurrences(of: "Missing codes", with: "One"), subscriptionID: "one")
    try await shared.prepareAssets(subscriptionID: "one")
    try expect(shared.sameLists(subscriptionID: "two", as: "one"), "a backup with an external selector did not share complete geofiles")
    try shared.importProvider(named("One", #""ProxySites":["geosite:test"]"#), subscriptionID: "one")
    // When two profiles fetch the same URL at different times and receive different contents, sameLists must reject sharing.
    let updatedBoth = complete + field(1, field(1, Data("OTHER".utf8)) + field(2, Data([8, 3]) + field(2, Data("updated.example.org".utf8))))
    try shared.importProvider(named("Two", #""ProxySites":["geosite:other"]"#), subscriptionID: "two")
    sharedServer.setHandler { _, _ in .ok(both) }
    try await shared.prepareAssets(subscriptionID: "one")
    sharedServer.setHandler { _, _ in .ok(updatedBoth) }
    let twoProfileID = (shared.snapshot()["profiles"] as! [[String: Any]]).first { $0["name"] as? String == "Two" }!["id"] as! String
    _ = try await shared.refreshGeofiles(id: twoProfileID, force: true)
    try expect(!shared.sameLists(subscriptionID: "two", as: "one"), "independently refreshed geofiles with different contents were shared")
    sharedServer.setHandler { _, _ in .ok(both) }
    // A profile over other links, and one that is off, name nothing these files keep.
    try shared.importProvider(named("Two", #""ProxySites":["geosite:other"]"#).replacingOccurrences(of: "geosite.dat", with: "other.dat"), subscriptionID: "two")
    try await shared.prepareAssets(subscriptionID: "one")
    try expect(try files("one") == complete, "the lists of a profile over other links were kept")
    print("PASS a profile's geofiles keep the lists of the other profiles over the same links")
    return 3
  }

  // The core loads a geofile whole: one over 64 MB is trimmed from disk, and refused when it would serve complete.
  static func largeGeofileChecks(directory: URL) async throws -> Int {
    func field(_ number: UInt8, _ bytes: Data) -> Data {
      precondition(bytes.count < 128)
      return Data([number << 3 | 2, UInt8(bytes.count)]) + bytes
    }
    func varint(_ value: Int) -> Data {
      var value = value, bytes = Data()
      while value >= 128 { bytes.append(UInt8(value & 127 | 128)); value >>= 7 }
      return bytes + [UInt8(value)]
    }
    let test = field(1, field(1, Data("TEST".utf8)) + field(2, Data([8, 3]) + field(2, Data("example.com".utf8))))
    // An unused record whose unknown field 15 holds 66 MiB of zeros, sparse on disk.
    let filler = 66 * 1024 * 1024
    let inner = field(1, Data("BIG".utf8)) + Data([15 << 3 | 2]) + varint(filler)
    let big = Data([10]) + varint(inner.count + filler) + inner
    let largeServer = try AssetFixtureServer { _, _ in .sparse(head: big, zeroGap: filler, tail: test) }
    defer { largeServer.stop() }
    for (name, chunked, sites) in [("reduced", true, #""geosite:test""#), ("unused", true, ""),
                                   ("complete", false, #""geosite:test""#),
                                   ("fallback", true, #""geosite:test","ext:geosite.dat:big""#)] {
      let routes = try RoutingStore(directory: directory.appendingPathComponent(name))
      routes.prepareRoutingAssets = { try await largeServer.prepare($0) }
      routes.publishManaged = { try routes.publish($0) }
      try routes.importProviderOn(#"{"Name":"Large geofile","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","ProxySites":[\#(sites)],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"\#(chunked)"}"#,
        subscriptionID: "source")
      if name == "reduced" || name == "unused" {
        try await routes.prepareAssets(subscriptionID: "source")
        let revision = try routes.runtimeRevision(subscriptionID: "source")!.assetRevision!
        let runtime = try Data(contentsOf: directory.appendingPathComponent("\(name)/Assets/\(revision)/geosite.dat"))
        let origSize = (try FileManager.default.attributesOfItem(atPath: directory.appendingPathComponent("\(name)/Assets/\(revision)/geosite.original.dat").path)[.size] as? NSNumber)?.intValue ?? 0
        try expect(runtime == (name == "reduced" ? test : Data()) && origSize > 64 * 1024 * 1024,
          "a geofile over 64 MB was not reduced properly (\(name))")
        continue
      }
      do {
        try await routes.prepareAssets(subscriptionID: "source")
        throw Failure(message: "a complete geofile over 64 MB was published (\(name))")
      } catch RoutingStoreError.geofileTooLarge { }
      let record = (routes.snapshot()["profiles"] as! [[String: Any]])[0]
      try expect(record["geofileStatus"] as? String == "failed" && record["geofileError"] as? String == RoutingStore.geofileTooLargeMessage,
        "a refused large geofile did not say why (\(name))")
    }
    print("PASS a geofile over 64 MB is reduced from disk, and refused when it would load whole")
    return 1
  }

  static func externalGeodataChecks(directory: URL) async throws -> Int {
    func field(_ number: UInt8, _ bytes: Data) -> Data {
      precondition(bytes.count < 128)
      return Data([number << 3 | 2, UInt8(bytes.count)]) + bytes
    }
    func site(_ code: String) -> Data {
      field(1, field(1, Data(code.utf8)) + field(2, Data([8, 3]) + field(2, Data("\(code.lowercased()).example".utf8))))
    }
    // Xray reads ext-site: and ext-domain: from the named file, as it does ext:, so reduction keeps the complete files.
    let extSiteData = site("TEST") + site("OTHER")
    let extSiteServer = try AssetFixtureServer { _, _ in .ok(extSiteData) }
    defer { extSiteServer.stop() }
    for selector in ["ext-site:geosite.dat:other", "ext-domain:geosite.dat:other"] {
      for inServer in [false, true] {
        let routes = try RoutingStore(directory: directory.appendingPathComponent("\(selector.prefix(8))-\(inServer)"))
        routes.prepareRoutingAssets = { try await extSiteServer.prepare($0) }
        routes.publishManaged = { try routes.publish($0) }
        let servers: [Any] = inServer ? [["routing": ["rules": [["domain": [selector], "outboundTag": "proxy"]]]]] : []
        routes.serverConfigs = { ids in ids == ["source"] ? servers : [] }
        routes.serverRefs = { ids in ids == ["source"] ? ["server"] : [] }
        let sites = inServer ? #""geosite:test""# : #""geosite:test","\#(selector)""#
        try routes.importProviderOn(#"{"Name":"External codes","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","ProxySites":[\#(sites)],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#,
          subscriptionID: "source")
        try await routes.prepareAssets(subscriptionID: "source")
        let status = (routes.snapshot()["profiles"] as! [[String: Any]])[0]["reductionStatus"] as? String ?? ""
        try expect(status == "fullFileFallback", "\(selector) was reduced away (server rule: \(inServer)): \(status)")
      }
    }
    // Xray reads a leading ! on an IP rule like one before the code; provider JSON keeps it there.
    func ip(_ code: String, _ first: UInt8) -> Data {
      field(1, field(1, Data(code.utf8)) + field(2, field(1, Data([first, 0, 2, 0])) + Data([0x10, 24])))
    }
    for (selector, file) in [("!geoip:ru", ip("US", 198) + ip("OTHER", 203)), ("!ext:geoip.dat:ru", ip("RU", 192) + ip("US", 198))] {
      let ipServer = try AssetFixtureServer { _, _ in .ok(file) }
      defer { ipServer.stop() }
      let routes = try RoutingStore(directory: directory.appendingPathComponent(selector.hasPrefix("!ext") ? "negated-ext" : "negated-geoip"))
      routes.prepareRoutingAssets = { try await ipServer.prepare($0) }
      routes.publishManaged = { try routes.publish($0) }
      let servers: [Any] = [["routing": ["rules": [["ip": [selector], "outboundTag": "direct"]]]]]
      routes.serverConfigs = { ids in ids == ["source"] ? servers : [] }
      routes.serverRefs = { ids in ids == ["source"] ? ["server"] : [] }
      try routes.importProviderOn(#"{"Name":"Negated codes","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","ProxyIp":["geoip:us"],"Geoipurl":"https://fixture.invalid/geoip.dat","UseChunkFiles":"true"}"#,
        subscriptionID: "source")
      do {
        try await routes.prepareAssets(subscriptionID: "source")
        let status = (routes.snapshot()["profiles"] as! [[String: Any]])[0]["reductionStatus"] as? String ?? ""
        try expect(selector.hasPrefix("!ext:") && status == "fullFileFallback", "server rule \(selector) was reduced away: \(status)")
      } catch RoutingStoreError.missingGeodata(let missing) {
        // The file lacks RU, which Xray would then fail to load.
        try expect(selector == "!geoip:ru" && missing == ["geoip:ru"], "server rule \(selector): missing \(missing)")
      }
    }
    print("PASS ext-site and ext-domain geodata selectors keep the complete files like ext:; negated server selectors keep their codes")
    return 1
  }

  static func routingAssetChecks(directory: URL) async throws -> Int {
    // Small synthetic protobuf databases; no network or installed catalog is used.
    func field(_ number: UInt8, _ bytes: Data) -> Data {
      precondition(bytes.count < 128)
      return Data([number << 3 | 2, UInt8(bytes.count)]) + bytes
    }
    func site(_ code: String, _ domain: String) -> Data {
      field(1, field(1, Data(code.utf8)) + field(2, Data([8, 3]) + field(2, Data(domain.utf8))))
    }
    let routes = try RoutingStore(directory: directory)
    let content = #"{"Name":"Asset fixture","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["geosite:TEST"],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#
    let stateLock = NSLock()
    var data = site("TEST", "example.com") + site("UNUSED", "unused.example")
    var fetches = 0, publications = 0
    let assetServer = try AssetFixtureServer { _, _ in
      stateLock.withLock {
        fetches += 1
        return .ok(data)
      }
    }
    defer { assetServer.stop() }
    routes.prepareRoutingAssets = { try await assetServer.prepare($0) }
    routes.publishManaged = { candidate in
      publications += 1
      try routes.publish(candidate)
    }
    try routes.importProviderOn(content, subscriptionID: "source")
    try await routes.prepareAssets(subscriptionID: "source")
    let original = try routes.runtimeRevision(subscriptionID: "source")!
    let originalRuntime = try Data(contentsOf: directory.appendingPathComponent("Assets/\(original.assetRevision!)/geosite.dat"))
    let id = (routes.snapshot()["profiles"] as! [[String: Any]])[0]["id"] as! String
    try expect(original.assetRevision.map(RoutingStore.isHexAssetRevision) == true && stateLock.withLock({ fetches }) == 1 && publications == 0 && routes.dueGeofiles().isEmpty,
      "transaction preparation did not finish assets before runtime publication")
    _ = try await routes.refreshGeofiles(id: id, force: true)
    let afterIdentical = try routes.runtimeRevision(subscriptionID: "source")!
    let identicalRuntime = try Data(contentsOf: directory.appendingPathComponent("Assets/\(afterIdentical.assetRevision!)/geosite.dat"))
    try expect(afterIdentical == original && identicalRuntime == originalRuntime && stateLock.withLock({ fetches }) == 2 && publications == 1,
      "identical downloaded data changed the effective runtime assets")
    stateLock.withLock { data = site("TEST", "example.com") + site("UNUSED", "updated.example") }
    _ = try await routes.refreshGeofiles(id: id, force: true)
    let afterUnused = try routes.runtimeRevision(subscriptionID: "source")!
    let unusedRuntime = try Data(contentsOf: directory.appendingPathComponent("Assets/\(afterUnused.assetRevision!)/geosite.dat"))
    let updatedOriginal = try Data(contentsOf: directory.appendingPathComponent("Assets/\(afterUnused.assetRevision!)/geosite.original.dat"))
    try expect(unusedRuntime == originalRuntime && updatedOriginal == stateLock.withLock({ data }),
      "unused database records changed the effective runtime assets or failed to retain the new original")
    print("PASS prepared and refreshed geodata retain byte-identical effective runtime assets")

    // A refresh sends the stored file's validators, and 304 Not Modified keeps that file without re-downloading.
    let conditional = try RoutingStore(directory: directory.appendingPathComponent("conditional"))
    var conditionalClock = Date(timeIntervalSince1970: 1_700_000_000)
    conditional.now = { conditionalClock }
    let condLock = NSLock()
    var sent: [String?] = []
    var reply: AssetFixtureServer.Reply = .ok(stateLock.withLock({ data }), etag: "\"v1\"")
    let condServer = try AssetFixtureServer { _, ifNoneMatch in
      condLock.withLock {
        sent.append(ifNoneMatch)
        return reply
      }
    }
    defer { condServer.stop() }
    conditional.prepareRoutingAssets = { try await condServer.prepare($0) }
    conditional.publishManaged = { try conditional.publish($0) }
    try conditional.importProviderOn(content, subscriptionID: "source")
    try await conditional.prepareAssets(subscriptionID: "source")
    let conditionalID = (conditional.snapshot()["profiles"] as! [[String: Any]])[0]["id"] as! String
    let stored = try conditional.runtimeRevision(subscriptionID: "source")!
    let storedBytes = try Data(contentsOf: directory.appendingPathComponent("conditional/Assets/\(stored.assetRevision!)/geosite.dat"))
    let firstUpdatedAt = ((conditional.snapshot()["profiles"] as! [[String: Any]])[0]["geofiles"] as! [[String: Any]])
      .first { $0["name"] as? String == "geosite" }?["updatedAt"] as? String
    conditionalClock.addTimeInterval(3600)
    condLock.withLock { reply = .notModified }
    _ = try await conditional.refreshGeofiles(id: conditionalID, force: true)
    let after304 = try conditional.runtimeRevision(subscriptionID: "source")!
    let bytes304 = try Data(contentsOf: directory.appendingPathComponent("conditional/Assets/\(after304.assetRevision!)/geosite.dat"))
    let updatedAt304 = ((conditional.snapshot()["profiles"] as! [[String: Any]])[0]["geofiles"] as! [[String: Any]])
      .first { $0["name"] as? String == "geosite" }?["updatedAt"] as? String
    try expect(condLock.withLock({ sent }) == [nil, "\"v1\""] && after304 == stored && bytes304 == storedBytes && updatedAt304 == firstUpdatedAt,
      "a refresh did not send the stored validators or replaced the unchanged file")
    conditionalClock.addTimeInterval(3600)
    condLock.withLock { reply = .ok(stateLock.withLock({ data }), etag: "\"v1b\"") }
    _ = try await conditional.refreshGeofiles(id: conditionalID, force: true)
    let afterIdentical200 = try conditional.runtimeRevision(subscriptionID: "source")!
    try expect(afterIdentical200 == stored, "byte-identical 200 refresh changed the asset revision")
    conditionalClock.addTimeInterval(3600)
    condLock.withLock { reply = .ok(site("TEST", "changed.example"), etag: "\"v2\"") }
    _ = try await conditional.refreshGeofiles(id: conditionalID, force: true)
    let afterChanged = try conditional.runtimeRevision(subscriptionID: "source")!
    let changedBytes = try Data(contentsOf: directory.appendingPathComponent("conditional/Assets/\(afterChanged.assetRevision!)/geosite.dat"))
    let updatedAtChanged = ((conditional.snapshot()["profiles"] as! [[String: Any]])[0]["geofiles"] as! [[String: Any]])
      .first { $0["name"] as? String == "geosite" }?["updatedAt"] as? String
    try expect(afterChanged != after304 && changedBytes != storedBytes && updatedAtChanged != firstUpdatedAt,
      "a changed geofile kept the old data or timestamp")
    condLock.withLock { reply = .notModified }
    _ = try await conditional.refreshGeofiles(id: conditionalID, force: true)
    let sentAll = condLock.withLock { sent }
    try expect(sentAll.count == 5 && sentAll[3] == "\"v1b\"" && sentAll[4] == "\"v2\"", "the new validators were not stored: \(sentAll)")
    print("PASS geofile refresh downloads only a changed file")

    // Single-file refresh must also fetch the other geofile when its URL changed while disconnected.
    let ipA = field(1, field(1, Data("US".utf8)) + field(2, field(1, Data([198, 0, 2, 0])) + Data([0x10, 24]))),
        ipB = field(1, field(1, Data("US".utf8)) + field(2, field(1, Data([203, 0, 113, 0])) + Data([0x10, 24])))
    let splitServer = try AssetFixtureServer { path, _ in path.hasSuffix("/ip-a.dat") ? .ok(ipA) : path.hasSuffix("/ip-b.dat") ? .ok(ipB) : .ok(site("TEST", "example.com")) }
    defer { splitServer.stop() }
    let split = try RoutingStore(directory: directory.appendingPathComponent("single-file-url"))
    split.prepareRoutingAssets = { try await splitServer.prepare($0) }; split.publishManaged = { try split.publish($0) }
    let splitCfg: (String) -> String = { #"{"Name":"Split","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["geosite:TEST"],"ProxyIp":["geoip:US"],"Geoipurl":"\#($0)","Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"# }
    try split.importProviderOn(splitCfg("https://fixture.invalid/ip-a.dat"), subscriptionID: "source")
    try await split.prepareAssets(subscriptionID: "source")
    let splitID = (split.snapshot()["profiles"] as! [[String: Any]])[0]["id"] as! String
    _ = try split.update(id: splitID, content: splitCfg("https://fixture.invalid/ip-b.dat"))
    _ = try await split.refreshGeofiles(id: splitID, force: true, file: "geosite")
    let splitRev = try split.runtimeRevision(subscriptionID: "source")!.assetRevision!
    try expect(try Data(contentsOf: directory.appendingPathComponent("single-file-url/Assets/\(splitRev)/geoip.original.dat")) == ipB, "single-file refresh published superseded GeoIP URL data")
    print("PASS single-file geofile refresh also fetches a superseded other geofile URL")

    // One failed refresh must not end automatic refreshes for the profile.
    let retried = try RoutingStore(directory: directory.appendingPathComponent("retried"))
    var clock = Date()
    var failing = true
    retried.now = { clock }
    retried.prepareRoutingAssets = { request in
      if failing { throw Failure(message: "synthetic download failure") }
      return try await assetServer.prepare(request)
    }
    retried.publishManaged = { try retried.publish($0) }
    try retried.importProviderOn(content, subscriptionID: "source")
    let retriedID = (retried.snapshot()["profiles"] as! [[String: Any]])[0]["id"] as! String
    func retriedStatus() -> String? { (retried.snapshot()["profiles"] as! [[String: Any]])[0]["geofileStatus"] as? String }
    func failedRefresh(force: Bool) async throws {
      do {
        _ = try await retried.refreshGeofiles(id: retriedID, force: force)
        throw Failure(message: "a failing download refreshed the geofiles")
      } catch let failure as Failure {
        try expect(failure.message == "synthetic download failure", failure.message)
      }
    }
    try await failedRefresh(force: false)
    try expect(retriedStatus() == "failed" && retried.dueGeofiles().isEmpty &&
      retried.nextGeofileDate() == clock.addingTimeInterval(15 * 60), "a failed refresh was retried at once, or had no retry date")
    clock.addTimeInterval(15 * 60)
    try expect(retried.dueGeofiles() == [retriedID], "a failed first download was never retried")
    failing = false
    _ = try await retried.refreshGeofiles(id: retriedID)
    try expect(retriedStatus() == "ready" && retried.dueGeofiles().isEmpty &&
      retried.runtimeRevision(subscriptionID: "source")?.assetRevision != nil, "the retry did not prepare the geofiles")
    // The same within the week of a success, where an automatic refresh otherwise has nothing to do.
    failing = true
    try await failedRefresh(force: true)
    clock.addTimeInterval(15 * 60)
    try expect(retriedStatus() == "failed" && retried.dueGeofiles() == [retriedID], "a failed refresh of fresh geofiles was never retried")
    failing = false
    _ = try await retried.refreshGeofiles(id: retriedID)
    try expect(retriedStatus() == "ready" && retried.dueGeofiles().isEmpty, "the retry left fresh geofiles failed")
    print("PASS a failed geofile refresh is retried after its delay")

    // A clock set back after a refresh leaves that refresh in its future.
    let refreshed = clock
    clock = refreshed.addingTimeInterval(-1800)
    try expect(retried.dueGeofiles().isEmpty && retried.nextGeofileDate() == refreshed.addingTimeInterval(7 * 86400),
      "a clock corrected by minutes moved the weekly geofile refresh")
    clock = refreshed.addingTimeInterval(-30 * 86400)
    try expect(retried.dueGeofiles() == [retriedID] && retried.nextGeofileDate().map { $0 <= clock } == true,
      "geofiles refreshed while the clock ran ahead were not due")
    _ = try await retried.refreshGeofiles(id: retriedID)
    try expect(retriedStatus() == "ready" && retried.dueGeofiles().isEmpty &&
      retried.nextGeofileDate() == clock.addingTimeInterval(7 * 86400), "the due refresh left the geofiles of the clock that ran ahead")
    print("PASS geofiles refreshed while the clock ran ahead are due now and refresh")

    let fetchesBeforeRuleEdit = stateLock.withLock { fetches }
    let retainedRevision = try routes.runtimeRevision(subscriptionID: "source")!
    let retained = try routes.checkpoint()
    try routes.importProvider(content.replacingOccurrences(of: "geosite:TEST", with: "geosite:UNUSED"), subscriptionID: "source")
    try expect(routes.runtimeRevision(subscriptionID: "source")?.assetRevision == retainedRevision.assetRevision,
      "changed selector released the last usable assets")
    try await routes.prepareAssets(subscriptionID: "source")
    let changed = try routes.runtimeRevision(subscriptionID: "source")!
    try expect(changed.assetRevision != retainedRevision.assetRevision && stateLock.withLock({ fetches }) == fetchesBeforeRuleEdit && routes.dueGeofiles().isEmpty,
      "changed selectors did not prepare from fresh original data without fetching")
    try routes.restore(retained)
    try expect(routes.runtimeRevision(subscriptionID: "source") == retainedRevision,
      "rollback could not restore assets after preparation")
    print("PASS changed selectors prepare once from retained originals and support rollback")

    routes.prepareRoutingAssets = { _ in throw Failure(message: "synthetic download failure") }
    try routes.importProvider(content.replacingOccurrences(of: "fixture.invalid", with: "changed.invalid"), subscriptionID: "source")
    do {
      try await routes.prepareAssets(subscriptionID: "source")
      throw Failure(message: "failed database preparation succeeded")
    } catch let failure as Failure {
      try expect(failure.message == "synthetic download failure", failure.message)
    }
    try expect(routes.runtimeRevision(subscriptionID: "source")?.assetRevision == retainedRevision.assetRevision,
      "failed preparation discarded usable assets")
    try routes.restore(retained)
    let beforeCancel = try routes.checkpoint()
    routes.prepareRoutingAssets = { _ in throw CancellationError() }
    do {
      _ = try await routes.refreshGeofiles(id: id, force: true)
      throw Failure(message: "cancelled database refresh succeeded")
    } catch is CancellationError { }
    try expect(routes.runtimeRevision(subscriptionID: "source") == retainedRevision && publications == 2 &&
      (try routes.checkpoint() == beforeCancel),
      "failed or cancelled preparation published assets or mutated the record")
    print("PASS failed and cancelled geodata refresh preserve the usable runtime revision")

    try routes.restore(retained)
    var download: CheckedContinuation<Void, Error>?
    routes.prepareRoutingAssets = { request in
      try await withCheckedThrowingContinuation { download = $0 }
      return try await assetServer.prepare(request)
    }
    let pending = Task { @MainActor in try await routes.refreshGeofiles(id: id, force: true) }
    let deadline = Date().addingTimeInterval(2)
    while download == nil && Date() < deadline { await Task.yield() }
    guard let download else { pending.cancel(); throw Failure(message: "database download did not start") }
    try routes.importProvider(content.replacingOccurrences(of: "geosite:TEST", with: "geosite:UNUSED"), subscriptionID: "source")
    let pendingRevision = try routes.runtimeRevision(subscriptionID: "source")
    do {
      try await routes.prepareAssets(subscriptionID: "source")
      throw Failure(message: "concurrent preparation accepted an obsolete download")
    } catch RoutingStoreError.invalidImport { }
    download.resume(returning: ())
    do {
      _ = try await pending.value
      throw Failure(message: "obsolete database download published")
    } catch is CancellationError { }
    try expect(routes.runtimeRevision(subscriptionID: "source") == pendingRevision && publications == 2,
      "obsolete download overwrote a newer routing generation")
    print("PASS overlapping preparation rejects stale downloads without changing the runtime assets")

    // A provider's JSON server can have its own rule on a code the routing profile never names.
    try routes.restore(retained)
    routes.prepareRoutingAssets = { try await assetServer.prepare($0) }
    var servers: [Any] = []
    var refs = ["server-1"]
    var reads = 0
    routes.serverConfigs = { ids in reads += 1; return ids == ["source"] ? servers : [] }
    routes.serverRefs = { ids in ids == ["source"] ? refs : [] }
    servers = [["routing": ["rules": [["domain": ["geosite:UNUSED"], "outboundTag": "block"]]]]]
    let downloads = stateLock.withLock { fetches }
    try await routes.prepareAssets(subscriptionID: "source")
    let serverAssets = try routes.runtimeRevision(subscriptionID: "source")!
    let reduced = try Data(contentsOf: directory.appendingPathComponent("Assets/\(serverAssets.assetRevision!)/geosite.dat"))
    try expect(reduced.range(of: Data("UNUSED".utf8)) != nil && stateLock.withLock({ fetches }) == downloads,
      "reduced geodata dropped a code a server's own rule needs")
    // Unchanged servers cost no secret reads at connect.
    var counted = reads
    try await routes.prepareAssets(subscriptionID: "source")
    try expect(routes.runtimeRevision(subscriptionID: "source") == serverAssets && reads == counted,
      "unchanged servers were read or reduced the geofiles again")
    // A changed server with the same codes is read once and reduces nothing.
    refs = ["server-2"]
    try await routes.prepareAssets(subscriptionID: "source")
    try expect(routes.runtimeRevision(subscriptionID: "source") == serverAssets && reads == counted + 1,
      "a server change with the same codes reduced the geofiles again")
    counted = reads
    try await routes.prepareAssets(subscriptionID: "source")
    try expect(reads == counted, "the checked server change was read again")
    servers = [["routing": ["rules": [["domain": ["geosite:absent"], "outboundTag": "proxy"]]]]]
    refs = ["server-3"]
    do {
      try await routes.prepareAssets(subscriptionID: "source")
      throw Failure(message: "a server's missing code was dropped")
    } catch RoutingStoreError.missingGeodata(let missing) {
      try expect(missing == ["geosite:absent"], "wrong missing server codes \(missing)")
    }
    print("PASS reduced geodata keeps the codes the assigned servers' own rules name")

    // Restore recovery (B4): after an iOS backup restore, routing-v1.json survives while backup-excluded
    // Assets/ and Revisions/ directories are absent. Re-opening RoutingStore must reconcile the profile
    // back to pending (never leaving a dangling ready assetRevision), and prepareAssets() must rebuild
    // fresh geofiles and route revisions before publishing a TunnelPlan.
    let restoredDir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-restore-assets-\(UUID())")
    defer { try? FileManager.default.removeItem(at: restoredDir) }
    let restoreLock = NSLock()
    var restoreFetches = 0
    let restoreData = site("ALPHA", "alpha.example") + site("UNUSED", "unused.example")
    let restoreServer = try AssetFixtureServer { _, _ in
      restoreLock.withLock {
        restoreFetches += 1
        return .ok(restoreData)
      }
    }
    defer { restoreServer.stop() }
    let initialRoutes = try RoutingStore(directory: restoredDir)
    initialRoutes.prepareRoutingAssets = { try await restoreServer.prepare($0) }
    try initialRoutes.importProviderOn(
      #"{"Name":"Restored routing","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["geosite:ALPHA"],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#,
      subscriptionID: "source"
    )
    try await initialRoutes.prepareAssets(subscriptionID: "source")
    let beforeRestore = try initialRoutes.runtimeRevision(subscriptionID: "source")!
    try expect(beforeRestore.assetRevision != nil && restoreLock.withLock({ restoreFetches }) == 1 && initialRoutes.dueGeofiles().isEmpty,
      "initial restore fixture did not prepare ready geofiles")
    // Simulate iOS backup restore: retain routing-v1.json, remove excluded Assets/ and Revisions/ directories.
    try FileManager.default.removeItem(at: restoredDir.appendingPathComponent("Assets", isDirectory: true))
    try FileManager.default.removeItem(at: restoredDir.appendingPathComponent("Revisions", isDirectory: true))
    let reopened = try RoutingStore(directory: restoredDir)
    reopened.prepareRoutingAssets = { try await restoreServer.prepare($0) }
    let reconciledProfile = (reopened.snapshot()["profiles"] as! [[String: Any]]).first!
    try expect(reconciledProfile["geofileStatus"] as? String == "pending" && reopened.dueGeofiles().count == 1,
      "reopened store kept ready status with missing Assets/")
    try expect(try reopened.runtimeRevision(subscriptionID: "source")?.assetRevision == nil,
      "reopened store kept dangling assetRevision after Assets/ removal")
    try await reopened.prepareAssets(subscriptionID: "source")
    let rebuilt = try reopened.runtimeRevision(subscriptionID: "source")!
    try expect(rebuilt.assetRevision != nil && restoreLock.withLock({ restoreFetches }) == 2 && reopened.dueGeofiles().isEmpty,
      "prepareAssets did not rebuild missing geofiles after restore")
    try expect(FileManager.default.fileExists(atPath: restoredDir.appendingPathComponent("Revisions/\(rebuilt.name)").path),
      "runtimeRevision did not recreate missing Revisions/ file")
    try expect(FileManager.default.fileExists(atPath: restoredDir.appendingPathComponent("Assets/\(rebuilt.assetRevision!)/geosite.dat").path),
      "rebuilt asset directory is missing geosite.dat")
    // Also cover runtime disappearance of Assets/ while the store is already loaded in memory.
    try FileManager.default.removeItem(at: restoredDir.appendingPathComponent("Assets/\(rebuilt.assetRevision!)", isDirectory: true))
    try await reopened.prepareAssets(subscriptionID: "source")
    let rebuiltRuntime = try reopened.runtimeRevision(subscriptionID: "source")!
    try expect(rebuiltRuntime.assetRevision != nil &&
      FileManager.default.fileExists(atPath: restoredDir.appendingPathComponent("Assets/\(rebuiltRuntime.assetRevision!)/geosite.dat").path),
      "prepareAssets did not detect and rebuild runtime-missing asset directory")
    print("PASS restored catalog with missing excluded Assets/ and Revisions/ reconciles to pending and rebuilds")

    // A failed initial download (assetRevision == nil, geofileStatus == "failed") must still be retried
    // immediately by prepareAssets() on Connect instead of skipping until the 15-minute backoff expires.
    let retryDir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-failed-missing-assets-\(UUID())")
    defer { try? FileManager.default.removeItem(at: retryDir) }
    let retryRoutes = try RoutingStore(directory: retryDir)
    retryRoutes.publishManaged = { try retryRoutes.publish($0) }
    var shouldFail = true
    var retryCalls = 0
    retryRoutes.prepareRoutingAssets = { req in
      retryCalls += 1
      if shouldFail { throw SubscriptionError.fetchFailed }
      return try await restoreServer.prepare(req)
    }
    try retryRoutes.importProviderOn(
      #"{"Name":"Failed initial","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["geosite:ALPHA"],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#,
      subscriptionID: "source"
    )
    let retryProfileID = ((retryRoutes.snapshot()["profiles"] as! [[String: Any]]).first!["id"] as! String)
    do {
      _ = try await retryRoutes.refreshGeofiles(id: retryProfileID)
      throw Failure(message: "initial offline geofile refresh unexpectedly succeeded")
    } catch SubscriptionError.fetchFailed { }
    let failedSnapshot = (retryRoutes.snapshot()["profiles"] as! [[String: Any]]).first!
    try expect(failedSnapshot["geofileStatus"] as? String == "failed" &&
      (try retryRoutes.runtimeRevision(subscriptionID: "source")?.assetRevision == nil),
      "failed initial refresh did not leave failed status without assetRevision")
    shouldFail = false
    try await retryRoutes.prepareAssets(subscriptionID: "source")
    let recovered = try retryRoutes.runtimeRevision(subscriptionID: "source")!
    try expect(recovered.assetRevision != nil && retryCalls == 2,
      "prepareAssets did not retry a failed profile with missing assetRevision")
    print("PASS prepareAssets retries a failed profile that has no assetRevision yet")

    // Concurrent same-generation refreshGeofiles and prepareAssets share one in-flight job without
    // throwing invalidImport or double-fetching, and cancelling one waiter leaves the other intact.
    let joinDir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-join-assets-\(UUID())")
    defer { try? FileManager.default.removeItem(at: joinDir) }
    let joinRoutes = try RoutingStore(directory: joinDir)
    var joinPublications = 0
    joinRoutes.publishManaged = { candidate in joinPublications += 1; try joinRoutes.publish(candidate) }
    var joinGate: CheckedContinuation<Void, Error>?
    var joinCalls = 0
    joinRoutes.prepareRoutingAssets = { req in
      joinCalls += 1
      try await withCheckedThrowingContinuation { joinGate = $0 }
      return try await restoreServer.prepare(req)
    }
    try joinRoutes.importProviderOn(
      #"{"Name":"Joined refresh","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["geosite:ALPHA"],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#,
      subscriptionID: "source"
    )
    let joinProfileID = ((joinRoutes.snapshot()["profiles"] as! [[String: Any]]).first!["id"] as! String)
    let bgRefresh = Task { @MainActor in try await joinRoutes.refreshGeofiles(id: joinProfileID) }
    let joinDeadline = Date().addingTimeInterval(2)
    while joinGate == nil && Date() < joinDeadline { await Task.yield() }
    guard let gate = joinGate else { bgRefresh.cancel(); throw Failure(message: "joined refresh did not start") }
    let connectPrepare = Task { @MainActor in try await joinRoutes.prepareAssets(subscriptionID: "source") }
    let cancelledWaiter = Task { @MainActor in try await joinRoutes.prepareAssets(subscriptionID: "source") }
    await Task.yield()
    cancelledWaiter.cancel()
    do { try await cancelledWaiter.value; throw Failure(message: "cancelled waiter succeeded") } catch is CancellationError { }
    gate.resume(returning: ())
    try await connectPrepare.value
    _ = try await bgRefresh.value
    try expect(joinCalls == 1 && (try joinRoutes.runtimeRevision(subscriptionID: "source")?.assetRevision != nil) &&
      joinPublications <= 1,
      "same-generation refreshGeofiles and prepareAssets did not share one job cleanly: calls=\(joinCalls) pubs=\(joinPublications)")
    print("PASS same-generation refreshGeofiles and prepareAssets share one in-flight job")
    return 11
  }

  static func routingMigrationChecks(directory: URL) async throws -> Int {
    func field(_ n: UInt8, _ b: Data) -> Data { Data([n << 3 | 2, UInt8(b.count)]) + b }
    func site(_ c: String, _ d: String) -> Data { field(1, field(1, Data(c.utf8)) + field(2, Data([8, 3]) + field(2, Data(d.utf8)))) }
    let testOnly = site("TEST", "example.com"), fullData = testOnly + site("OTHER", "other.example")
    let lock = NSLock(); var fetches = 0; var seenETags: [String?] = []
    let server = try AssetFixtureServer { _, etag in
      lock.withLock { fetches += 1; seenETags.append(etag); return etag == "\"legacy-v1\"" ? .notModified : .ok(fullData, etag: "\"legacy-v1\"") }
    }
    defer { server.stop() }
    let geoURL = "http://127.0.0.1:\(server.port)/geosite.dat"
    let assets = directory.appendingPathComponent("Assets", isDirectory: true)
    let routes = try RoutingStore(directory: directory)
    routes.publishManaged = { try routes.publish($0) }
    routes.prepareRoutingAssets = { try await server.prepare($0) }
    let baseProfile = #"{"Name":"Legacy migration","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["geosite:test"],"Geositeurl":"\#(geoURL)","UseChunkFiles":"true"}"#
    try routes.importProviderOn(baseProfile, subscriptionID: "source")

    // 1. Legacy UUID two-directory fixture: profileMap resolves legacy original and reclaimUnusedFiles keeps both.
    let uuidDerived = UUID().uuidString.lowercased(), uuidFull = UUID().uuidString.lowercased(), uuidStale = UUID().uuidString.lowercased()
    for name in [uuidDerived, uuidFull, uuidStale] { try FileManager.default.createDirectory(at: assets.appendingPathComponent(name), withIntermediateDirectories: true) }
    try testOnly.write(to: assets.appendingPathComponent("\(uuidDerived)/geosite.dat"))
    try fullData.write(to: assets.appendingPathComponent("\(uuidFull)/geosite.dat"))
    var cp = try JSONSerialization.jsonObject(with: routes.checkpoint()) as! [String: Any]
    var profiles = cp["profiles"] as! [[String: Any]]
    profiles[0]["assetRevision"] = uuidDerived; profiles[0]["originalAssetRevision"] = uuidFull
    profiles[0]["geofileStatus"] = "ready"; profiles[0]["reductionStatus"] = "reduced"
    profiles[0]["geositeDownloadedSource"] = geoURL; profiles[0]["geositeValidators"] = ["etag": "\"legacy-v1\""]
    profiles[0]["lastGeoRefresh"] = Date().timeIntervalSinceReferenceDate
    cp["profiles"] = profiles
    try routes.restore(JSONSerialization.data(withJSONObject: cp))
    let legacyProfile = (routes.snapshot()["profiles"] as! [[String: Any]])[0]
    let legacyGeo = (legacyProfile["geofiles"] as! [[String: Any]]).first { $0["name"] as? String == "geosite" }!
    try expect(legacyProfile["reductionStatus"] as? String == "ready", "legacy reduced status did not normalize to ready")
    try expect(legacyGeo["original"] as? String == assets.appendingPathComponent("\(uuidFull)/geosite.dat").path &&
      legacyGeo["originalBytes"] as? Int == fullData.count && legacyGeo["bytes"] as? Int == testOnly.count, "legacy UUID profileMap")
    try routes.reclaimUnusedFiles(routeNames: [], assetRevisions: [])
    try expect(FileManager.default.fileExists(atPath: assets.appendingPathComponent(uuidDerived).path) &&
      FileManager.default.fileExists(atPath: assets.appendingPathComponent(uuidFull).path) &&
      !FileManager.default.fileExists(atPath: assets.appendingPathComponent(uuidStale).path), "reclaim legacy UUID dirs")
    print("PASS legacy UUID two-directory fixture preserves both directories and resolves original")

    // 2. First prepare seeds without a fetch and yields a 64-hex revision with .original.dat and .source.json.
    try routes.importProvider(baseProfile.replacingOccurrences(of: "geosite:test", with: "geosite:other"), subscriptionID: "source")
    let afterEdit = (routes.snapshot()["profiles"] as! [[String: Any]])[0]
    try expect(afterEdit["reductionStatus"] as? String == "ready" && afterEdit["geofileStatus"] as? String == "pending", "invalidateReduction overwrote status")
    try await routes.prepareAssets(subscriptionID: "source")
    let migratedRev = try routes.runtimeRevision(subscriptionID: "source")!.assetRevision!
    let migratedOrig = assets.appendingPathComponent("\(migratedRev)/geosite.original.dat")
    try expect(RoutingStore.isHexAssetRevision(migratedRev) && lock.withLock({ fetches }) == 0, "first prepare fetched or non-hex")
    try expect(try Data(contentsOf: migratedOrig) == fullData &&
      (try Data(contentsOf: assets.appendingPathComponent("\(migratedRev)/geosite.dat"))) == site("OTHER", "other.example"), "seeded hex files")
    let migratedRec = ((try JSONSerialization.jsonObject(with: routes.checkpoint()) as! [String: Any])["profiles"] as! [[String: Any]])[0]
    let expectedDigest = SHA256.hash(data: fullData).map { String(format: "%02x", $0) }.joined()
    try expect(migratedRec["assetRevision"] as? String == migratedRev && migratedRec["originalAssetRevision"] as? String == migratedRev &&
      (migratedRec["originalGeofileDigests"] as? [String: String])?["geosite"] == expectedDigest &&
      migratedRec["geositeValidators"] == nil && migratedRec["geoipValidators"] == nil, "migrated catalog record")
    let migratedGeo = ((routes.snapshot()["profiles"] as! [[String: Any]])[0]["geofiles"] as! [[String: Any]]).first { $0["name"] as? String == "geosite" }!
    try expect(migratedGeo["original"] as? String == migratedOrig.path && migratedGeo["originalBytes"] as? Int == fullData.count, "profileMap hex original")
    let seedDirs = Set(try FileManager.default.contentsOfDirectory(atPath: assets.path)).filter { RoutingStore.isHexAssetRevision($0) && $0 != migratedRev }
    try expect(seedDirs.count == 1, "expected 1 seed hex dir before reclaim, got \(seedDirs)")
    print("PASS first prepare from legacy UUID seeds without fetch and yields hex revision with .original.dat")

    // 3. Later reclaim removes legacy UUID dirs and seed while keeping a saved plan's UUID revision.
    try routes.reclaimUnusedFiles(routeNames: [], assetRevisions: [uuidDerived])
    try expect(Set(try FileManager.default.contentsOfDirectory(atPath: assets.path)) == Set([migratedRev, uuidDerived]), "reclaim kept saved plan UUID")
    let profileID = (routes.snapshot()["profiles"] as! [[String: Any]])[0]["id"] as! String
    _ = try await routes.refreshGeofiles(id: profileID, force: true)
    try expect(lock.withLock({ seenETags }) == ["\"legacy-v1\""], "migrated .source.json ETag: \(lock.withLock({ seenETags }))")
    let refreshedRev = try routes.runtimeRevision(subscriptionID: "source")!.assetRevision!
    try routes.reclaimUnusedFiles(routeNames: [], assetRevisions: [])
    try expect(Set(try FileManager.default.contentsOfDirectory(atPath: assets.path)) == Set([refreshedRev]), "reclaim swept retired UUID and old hex")
    print("PASS later reclaim removes legacy UUIDs and seed while keeping a saved plan's UUID revision")

    // 4. Legacy reductionStatus strings normalize to canonical enum values on decode.
    let statusRoutes = try RoutingStore(directory: directory.appendingPathComponent("legacy-status"))
    for idx in 0..<4 { try statusRoutes.importProviderOn(baseProfile.replacingOccurrences(of: "Legacy migration", with: "Status \(idx)"), subscriptionID: "sub-\(idx)") }
    var statusCP = try JSONSerialization.jsonObject(with: statusRoutes.checkpoint()) as! [String: Any], statusProfiles = statusCP["profiles"] as! [[String: Any]]
    statusProfiles[0]["reductionStatus"] = "reduced"; statusProfiles[1]["reductionStatus"] = "Using complete files: reduction could not preserve every reference."
    statusProfiles[2]["reductionStatus"] = "Awaiting routing data update."; statusProfiles[3].removeValue(forKey: "reductionStatus")
    statusCP["profiles"] = statusProfiles; try statusRoutes.restore(JSONSerialization.data(withJSONObject: statusCP))
    let decRecs = (try JSONSerialization.jsonObject(with: statusRoutes.checkpoint()) as! [String: Any])["profiles"] as! [[String: Any]], decSnaps = statusRoutes.snapshot()["profiles"] as! [[String: Any]]
    try expect(decRecs[0]["reductionStatus"] as? String == "ready" && decSnaps[0]["reductionStatus"] as? String == "ready" &&
      decRecs[1]["reductionStatus"] as? String == "fullFileFallback" && decSnaps[1]["reductionStatus"] as? String == "fullFileFallback" &&
      decRecs[2]["reductionStatus"] == nil && decSnaps[2]["reductionStatus"] as? String == "disabled" &&
      decRecs[3]["reductionStatus"] as? String == "disabled" && decSnaps[3]["reductionStatus"] as? String == "disabled", "legacy reductionStatus normalization failed")
    print("PASS legacy reductionStatus strings normalize to canonical enum on decode")

    // 5. ".." is rejected as an asset revision by RoutingStore and retireRoutingAssets.
    var badCP = try JSONSerialization.jsonObject(with: routes.checkpoint()) as! [String: Any], badProfiles = badCP["profiles"] as! [[String: Any]]
    badProfiles[0]["assetRevision"] = ".."; badCP["profiles"] = badProfiles; try routes.restore(JSONSerialization.data(withJSONObject: badCP))
    do { _ = try routes.runtimeProbeConfiguration(subscriptionID: "source"); throw Failure(message: "'..' accepted by probe") } catch RoutingStoreError.invalidCatalog { }
    do { try routes.reclaimUnusedFiles(routeNames: [], assetRevisions: [".."]); throw Failure(message: "'..' accepted by reclaim") } catch RoutingStoreError.invalidCatalog { }
    try expect(FileManager.default.fileExists(atPath: assets.appendingPathComponent(refreshedRev).path), "failed reclaim removed assets")
    print("PASS '..' is rejected as an asset revision")

    // 6. A reclaim racing an in-flight prepare keeps the reserved pending revision while sweeping stale dirs.
    let raceDir = directory.appendingPathComponent("race-reclaim"), raceAssets = raceDir.appendingPathComponent("Assets", isDirectory: true)
    let raceRoutes = try RoutingStore(directory: raceDir)
    raceRoutes.publishManaged = { try raceRoutes.publish($0) }
    let requestStarted = DispatchSemaphore(value: 0), releaseResponse = DispatchSemaphore(value: 0)
    let raceServer = try AssetFixtureServer { _, _ in .gate(onRequest: { requestStarted.signal() }, wait: releaseResponse, reply: .ok(fullData)) }
    defer { raceServer.stop() }
    try raceRoutes.importProviderOn(baseProfile.replacingOccurrences(of: geoURL, with: "http://127.0.0.1:\(raceServer.port)/geosite.dat"), subscriptionID: "source")
    var reservedRev = ""
    raceRoutes.prepareRoutingAssets = { req in reservedRev = req["revision"] as? String ?? ""; return try await raceServer.prepare(req) }
    let staleHex = String(repeating: "f", count: 64)
    try FileManager.default.createDirectory(at: raceAssets.appendingPathComponent(staleHex), withIntermediateDirectories: true)
    let prepareTask = Task { @MainActor in try await raceRoutes.prepareAssets(subscriptionID: "source") }
    guard await Task.detached(operation: { waitFixtureSemaphore(requestStarted, seconds: 5) }).value else {
      releaseResponse.signal(); prepareTask.cancel(); throw Failure(message: "racing prepare did not start")
    }
    try expect(RoutingStore.isHexAssetRevision(reservedRev) && FileManager.default.fileExists(atPath: raceAssets.appendingPathComponent(reservedRev).path), "stage missing before race")
    try raceRoutes.reclaimUnusedFiles(routeNames: [], assetRevisions: [])
    try expect(FileManager.default.fileExists(atPath: raceAssets.appendingPathComponent(reservedRev).path) &&
      !FileManager.default.fileExists(atPath: raceAssets.appendingPathComponent(staleHex).path), "racing reclaim dropped pending or kept stale")
    releaseResponse.signal()
    try await prepareTask.value
    try expect(try raceRoutes.runtimeRevision(subscriptionID: "source")?.assetRevision == reservedRev &&
      (try Data(contentsOf: raceAssets.appendingPathComponent("\(reservedRev)/geosite.dat"))) == testOnly, "racing prepare did not publish reserved revision")
    print("PASS reclaim racing an in-flight prepare preserves the pending revision")
    return 6
  }

  static func providerReserveChecks(fixture: URL) async throws -> Int {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-reserve-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let secrets = MemorySecrets()
    let store = try memoryStore(directory, secrets)
    // The local HTTP fixture supplies the body. Simulate the metadata from a final HTTPS response
    // at the fetch/import boundary. The Go fetch tests exercise the transport restriction.
    let invoke = store.invokeCore
    store.invokeCore = { requests in
      try await invoke(requests.map { request in
        let prefix = "#elarni-reserve: "
        guard request.method == "importClientProfiles", let body = request.payload["text"] as? String,
              let line = body.split(separator: "\n").first(where: { $0.hasPrefix(prefix) }) else { return request }
        var payload = request.payload
        var headers = payload["headers"] as? [String: String] ?? [:]
        headers["elarni-reserve"] = String(line.dropFirst(prefix.count))
        payload["headers"] = headers
        payload["sourceURL"] = "https://127.0.0.1/feed"
        return SubscriptionFeedFetcher.CoreRequest(method: request.method, payload: payload)
      })
    }
    // Every server each publication would hand over to, in order, and what the user does before it.
    var handovers: [[String]] = []
    var beforePublication: (() throws -> Void)?
    store.publishRefresh = { [weak store] candidate in
      guard let store else { throw Failure(message: "reserve fixture store released") }
      try beforePublication?()
      beforePublication = nil
      _ = try store.beginPublication(candidate)
      handovers.append(store.refreshCandidates(candidate))
      try store.finishPublication(candidate)
    }
    func mode(_ value: String) async throws {
      let session = URLSession(configuration: .ephemeral)
      defer { session.invalidateAndCancel() }
      _ = try await session.data(from: fixture.appendingPathComponent("mode")
        .appending(queryItems: [URLQueryItem(name: "value", value: value)]))
    }
    func refresh(_ id: String, explicitImport: Bool = false) async throws {
      var result = try await store.refresh(id: id, explicitImport: explicitImport)
      for _ in 0..<8 {
        guard let challenge = result.warning?.challenge else { break }
        result = try await store.refresh(id: id, challenge: challenge, explicitImport: explicitImport)
      }
      try expect(result.warning == nil, "the reserve feed's refresh was not approved")
    }
    func server(_ name: String) -> String {
      let nodes = (store.snapshot()["subscriptions"] as! [[String: Any]]).flatMap { $0["nodes"] as! [[String: Any]] }
      return nodes.first { $0["name"] as? String == name }?["id"] as? String ?? "missing \(name)"
    }
    try await mode("reserve_first")
    let id = try store.register(urlText: fixture.appendingPathComponent("feed").absoluteString + "?reserve=1")
    try await refresh(id, explicitImport: true)
    let auto = server("Auto"), nl = server("NL"), mobile = server("Mobile")
    let first = store.providerGroup(nodeID: auto)
    try expect(store.selectedNodeID() == auto && first?.subscriptionID == id && first?.primary == [auto, nl] &&
      first?.reserve == [mobile], "the feed's reserve policy: \(String(describing: first))")
    try expect(store.providerGroup(nodeID: nl) == nil && store.providerGroup(nodeID: mobile) == nil, "a group on another server")
    // The provider names another entry: the selected old one follows it, and the servers keep their IDs.
    try await mode("reserve_moved")
    try await refresh(id)
    let moved = store.providerGroup(nodeID: nl)
    try expect(server("Auto") == auto && store.selectedNodeID() == nl && moved?.primary == [nl, auto] && moved?.reserve == [mobile] &&
      store.providerGroup(nodeID: auto) == nil, "the selection did not follow the new entry: \(String(describing: moved))")
    // A server the user picked stays picked.
    try store.commitSelection(nodeID: auto)
    try await mode("reserve_first")
    try await refresh(id)
    try expect(store.selectedNodeID() == auto && store.providerGroup(nodeID: auto)?.primary == [auto, nl], "the user's pick moved")
    // A hidden member ends the group until it is shown again.
    _ = try store.deleteNode(id: mobile)
    try expect(store.providerGroup(nodeID: auto) == nil, "a group ran without its hidden reserve")
    _ = try store.showNode(id: mobile)
    try expect(store.providerGroup(nodeID: auto)?.reserve == [mobile], "a shown member did not restore the group")
    _ = try store.deleteNode(id: mobile)
    try await mode("reserve_visible")
    try await refresh(id)
    try expect(store.providerGroup(nodeID: nl)?.reserve == [auto] && store.selectedNodeID() == auto,
      "a disabled group moved the selection when a new group used only visible servers")
    // A feed without a policy ends it.
    try await mode("three_servers")
    try await refresh(id)
    try expect(store.providerGroup(nodeID: auto) == nil && store.providerGroup(nodeID: server("First")) == nil,
      "a feed without a policy kept a group")
    // Without recovery, a removed automatic entry hands over to the provider's new one first, even when the feed lists
    // the metered reserve before it. An XDNS server never takes over unlisted, so it does not lead either: example A of
    // the XDNS corpus (Vendor/libXray/share/testdata/xdns_cases.json) as NL's stored item once the merge has run.
    let xdnsProfile = Data(#"""
      {"remarks":"Example DNS","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"192.0.2.10",
      "port":53,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]},"streamSettings":{
      "network":"kcp","security":"tls","tlsSettings":{"serverName":"vpn.example.com"},"kcpSettings":{"mtu":1350,"tti":200},
      "finalmask":{"udp":[{"type":"xdns","settings":{"domains":[{"names":["t.example.com"],"types":[16],"edns0":1232}],
      "resolvers":[{"addrs":["udp://192.0.2.53:53","udp://[2001:db8::53]:53"]}],"extraPoll":0}}]}}}]}
      """#.utf8)
    // Recovery on at the merge puts its list first; turned off before publication, the new automatic entry leads again.
    for (xdns, recoveryAtMerge) in [(false, false), (true, false), (false, true)] {
      try await mode("reserve_first")
      try await refresh(id)
      let entry = server("Auto"), newEntry = server("NL"), metered = server("Mobile")
      try store.commitSelection(nodeID: entry)
      try expect(store.providerGroup(nodeID: entry)?.reserve == [metered], "the reserve group did not come back")
      let nlKey = "true:\(try store.outboundRef(nodeID: newEntry))"
      let plain = secrets.values[nlKey]
      if xdns { beforePublication = { secrets.values[nlKey] = xdnsProfile } }
      if recoveryAtMerge {
        store.recovery = { (true, [entry, metered]) }
        beforePublication = { [weak store] in store?.recovery = { (false, []) } }
      }
      try await mode("reserve_removed")
      try await refresh(id)
      try expect(server("NL") == newEntry && server("Mobile") == metered && "true:\(try store.outboundRef(nodeID: newEntry))" == nlKey,
        "the reserve_removed refresh did not keep NL, Mobile and NL's stored item")
      let expected = xdns ? [metered] : [newEntry, metered]
      try expect(store.selectedNodeID() == nil && handovers.last == expected,
        "a removed automatic entry (NL XDNS: \(xdns), recovery at merge: \(recoveryAtMerge)) handed over to "
          + "\(handovers.last ?? []), not \(expected)")
      secrets.values[nlKey] = plain
    }
    try await mode("baseline")
    print("PASS a provider's reserve policy is kept by server, its selected entry follows a new one, and hiding ends it")
    print("PASS without recovery at publication a removed automatic entry hands over to the provider's new one first, never to XDNS unlisted")
    return 2
  }

  static func subscriptionNameChecks(fixture: URL) async throws -> Int {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-names-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let secrets = MemorySecrets()
    func openStore() throws -> SubscriptionStore {
      let store = try memoryStore(directory, secrets)
      store.publishRefresh = { [weak store] candidate in
        guard let store else { throw Failure(message: "name fixture store released") }
        _ = try store.beginPublication(candidate)
        try store.finishPublication(candidate)
      }
      return store
    }
    func mode(_ value: String) async throws {
      let session = URLSession(configuration: .ephemeral)
      defer { session.invalidateAndCancel() }
      _ = try await session.data(from: fixture.appendingPathComponent("mode")
        .appending(queryItems: [URLQueryItem(name: "value", value: value)]))
    }
    func name(_ store: SubscriptionStore) -> String? {
      (store.snapshot()["subscriptions"] as! [[String: Any]]).first?["name"] as? String
    }
    var store = try openStore()
    let id = try store.register(urlText: fixture.appendingPathComponent("feed").absoluteString + "#Hysteria2")
    try await mode("untitled")
    var result = try await store.refresh(id: id)
    for _ in 0..<8 {
      guard let challenge = result.warning?.challenge else { break }
      result = try await store.refresh(id: id, challenge: challenge)
    }
    try expect(result.warning == nil && name(store) == "Hysteria2", "missing provider title lost the link label")
    store = try openStore()
    _ = try await store.refresh(id: id)
    try expect(name(store) == "Hysteria2", "link fallback did not survive relaunch and refresh")
    try await mode("baseline")
    _ = try await store.refresh(id: id)
    try expect(name(store) == "Fixture", "link label became a persistent manual name")
    _ = try store.rename(id: id, name: "My VPN")
    store = try openStore()
    try await mode("renamed")
    _ = try await store.refresh(id: id)
    try expect(name(store) == "My VPN", "provider title replaced an explicit rename")
    _ = try store.rename(id: id, name: nil)
    try expect(name(store) == "Updated provider", "clearing a rename did not restore the latest provider title")
    try await mode("untitled")
    _ = try await store.refresh(id: id)
    try expect(name(store) == "Hysteria2", "link fallback was lost after a provider title change")
    try await mode("baseline")
    print("PASS subscription link labels stay below provider titles and explicit renames across relaunch")
    // Without a label, an answer without a title keeps the provider's last one, not the host (D-7).
    let unlabelled = try store.register(urlText: fixture.appendingPathComponent("feed").absoluteString + "?unlabelled=1")
    var titled = try await store.refresh(id: unlabelled)
    for _ in 0..<8 {
      guard let challenge = titled.warning?.challenge else { break }
      titled = try await store.refresh(id: unlabelled, challenge: challenge)
    }
    func unlabelledName() -> String? {
      (store.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == unlabelled }?["name"] as? String
    }
    let titledName = unlabelledName()
    try await mode("untitled")
    _ = try await store.refresh(id: unlabelled)
    try await mode("baseline")
    try expect(titled.warning == nil && titledName == "Fixture" && unlabelledName() == "Fixture",
      "an answer without a title replaced the provider's last title")
    print("PASS an answer without a title keeps the provider's last title")
    // A panel's https root named in its fragment is a subscription (probe N10-09); the core decides, as on every
    // platform. It is only registered here, not fetched.
    let root = try await store.registerProfiles("https://127.0.0.1:\(fixture.port ?? 443)/#Root%20feed")
    let rootGroup = (store.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == root }
    try expect(root != id && rootGroup?["isLocal"] as? Bool == false && rootGroup?["name"] as? String == "Root feed",
      "a named root URL was not added as a subscription with its name")
    print("PASS a root subscription URL named in its fragment is added under that name")
    // http://host:port/#Name is the HTTP proxy link a browser's URL writes (146.1): it stays a proxy.
    let proxy = try await store.registerProfiles(fixture.absoluteString + "/#Office")
    _ = try await store.refresh(id: proxy)
    let proxyGroup = (store.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == proxy }
    try expect(proxy != root && proxyGroup?["isLocal"] as? Bool == true &&
      (proxyGroup?["nodes"] as? [[String: Any]] ?? []).map { $0["name"] as? String } == ["Office"],
      "an http root URL named in its fragment did not import as an HTTP proxy")
    try expect((proxyGroup?["nodes"] as? [[String: Any]])?.first?["serverRouting"] as? Bool == false,
      "snapshot reported serverRouting for a plain proxy link")
    let providerRouted = #"{"outbounds":[{"tag":"proxy","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}},{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[{"type":"field","domain":["geosite:private"],"outboundTag":"direct"}]}}"#
    let routed = try await store.registerProfiles(providerRouted)
    _ = try await store.refresh(id: routed)
    let routedGroup = (store.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == routed }
    try expect((routedGroup?["nodes"] as? [[String: Any]])?.last?["serverRouting"] as? Bool == true,
      "snapshot omitted serverRouting for a full Xray profile with routing rules")
    // Upgraded legacy catalog: a single-freedom profile saved without serverRouting is
    // backfilled once on SubscriptionStore.init, with zero Keychain reads during snapshot().
    let freedomOnly = #"{"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#
    let freedomSub = try await store.registerProfiles(freedomOnly)
    _ = try await store.refresh(id: freedomSub)
    let catalogFile = directory.appendingPathComponent("subscriptions-v1.json")
    var legacyJson = try JSONSerialization.jsonObject(with: savedCatalog(catalogFile)) as! [String: Any]
    var legacySubs = legacyJson["subscriptions"] as! [[String: Any]]
    for sIdx in legacySubs.indices {
      var nodes = legacySubs[sIdx]["nodes"] as! [[String: Any]]
      for nIdx in nodes.indices { nodes[nIdx].removeValue(forKey: "serverRouting") }
      legacySubs[sIdx]["nodes"] = nodes
    }
    legacyJson["subscriptions"] = legacySubs
    try JSONSerialization.data(withJSONObject: legacyJson).write(to: catalogFile)
    var nodeKeychainReads = 0
    var countingAccess = secrets.access()
    let baseCopy = countingAccess.copy
    countingAccess.copy = { query, result in
      if let dict = query as? [String: Any],
         let account = dict[kSecAttrAccount as String] as? String,
         account.contains(".node.") {
        nodeKeychainReads += 1
      }
      return baseCopy(query, result)
    }
    let routingURL = directory.appendingPathComponent("routing")
    let upgraded = try SubscriptionStore(directory: directory, routing: RoutingStore(directory: routingURL), secretAccess: countingAccess)
    try expect(nodeKeychainReads > 0, "expected init backfill to read legacy node configs once")
    // Reopening a second time must NOT re-read node configs (backfill persisted to disk).
    nodeKeychainReads = 0
    let reopened = try SubscriptionStore(directory: directory, routing: RoutingStore(directory: routingURL), secretAccess: countingAccess)
    try expect(nodeKeychainReads == 0, "second init re-read node configs (\(nodeKeychainReads))")
    let upgradedGroup = (upgraded.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == freedomSub }
    let reopenedGroup = (reopened.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == freedomSub }
    // Neither snapshot() may read node configs for serverRouting.
    let upgradedNodes = upgradedGroup?["nodes"] as? [[String: Any]] ?? []
    let reopenedNodes = reopenedGroup?["nodes"] as? [[String: Any]] ?? []
    try expect(upgradedNodes.last?["serverRouting"] as? Bool == true,
      "upgraded single-freedom profile did not backfill serverRouting == true")
    try expect(reopenedNodes.last?["serverRouting"] as? Bool == true,
      "reopened catalog did not persist backfilled serverRouting == true")
    // Verify a warm snapshot performs zero node Keychain reads.
    nodeKeychainReads = 0
    _ = reopened.snapshot()
    try expect(nodeKeychainReads == 0, "snapshot() performed node Keychain reads (\(nodeKeychainReads))")
    // Transient Keychain failure at launch on a legacy single-outbound full profile with routing.rules:
    // backfill retries when Keychain becomes readable instead of staying stuck on the heuristic (false).
    store = try openStore()
    let singleRouted = #"{"outbounds":[{"tag":"proxy","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1081}]}}],"routing":{"rules":[{"type":"field","domain":["geosite:private"],"outboundTag":"proxy"}]}}"#
    let singleRoutedSub = try await store.registerProfiles(singleRouted)
    _ = try await store.refresh(id: singleRoutedSub)
    var transientJson = try JSONSerialization.jsonObject(with: savedCatalog(catalogFile)) as! [String: Any]
    var transientSubs = transientJson["subscriptions"] as! [[String: Any]]
    for sIdx in transientSubs.indices {
      var nodes = transientSubs[sIdx]["nodes"] as! [[String: Any]]
      for nIdx in nodes.indices { nodes[nIdx].removeValue(forKey: "serverRouting") }
      transientSubs[sIdx]["nodes"] = nodes
    }
    transientJson["subscriptions"] = transientSubs
    try JSONSerialization.data(withJSONObject: transientJson).write(to: catalogFile)
    var failNodeReads = true
    var transientAccess = secrets.access()
    let transientBaseCopy = transientAccess.copy
    nodeKeychainReads = 0
    transientAccess.copy = { query, result in
      if let dict = query as? [String: Any],
         let account = dict[kSecAttrAccount as String] as? String,
         account.contains(".node.") {
        nodeKeychainReads += 1
        if failNodeReads {
          return errSecInteractionNotAllowed
        }
      }
      return transientBaseCopy(query, result)
    }
    let lockedStore = try SubscriptionStore(directory: directory, routing: RoutingStore(directory: routingURL), secretAccess: transientAccess)
    // Keychain becomes readable after launch; snapshot() retries backfill and persists it.
    failNodeReads = false
    nodeKeychainReads = 0
    let retriedGroup = (lockedStore.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == singleRoutedSub }
    let retriedNodes = retriedGroup?["nodes"] as? [[String: Any]] ?? []
    try expect(nodeKeychainReads > 0, "snapshot() did not retry serverRouting backfill after transient Keychain failure")
    try expect(retriedNodes.last?["serverRouting"] as? Bool == true,
      "retried backfill did not detect serverRouting == true on single-outbound profile with routing.rules")
    nodeKeychainReads = 0
    _ = lockedStore.snapshot()
    try expect(nodeKeychainReads == 0, "snapshot() re-read Keychain after retried backfill completed (\(nodeKeychainReads))")
    let afterRetryReopen = try SubscriptionStore(directory: directory, routing: RoutingStore(directory: routingURL), secretAccess: transientAccess)
    try expect(nodeKeychainReads == 0, "reopening after retried backfill re-read Keychain (\(nodeKeychainReads))")
    let persistedGroup = (afterRetryReopen.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == singleRoutedSub }
    try expect((persistedGroup?["nodes"] as? [[String: Any]])?.last?["serverRouting"] as? Bool == true,
      "reopened catalog lost retried serverRouting == true")
    print("PASS an http root URL named in its fragment stays an HTTP proxy")
    return 4
  }

  static func refreshChecks(fixture: URL) async throws -> Int {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-refresh-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let secrets = MemorySecrets()
    var publications = 0
    func openStore() throws -> SubscriptionStore {
      let store = try memoryStore(directory, secrets)
      store.publishRefresh = { [weak store] candidate in
        guard let store else { throw Failure(message: "refresh store released") }
        _ = try store.beginPublication(candidate)
        try store.finishPublication(candidate)
        publications += 1
      }
      return store
    }
    func mode(_ value: String) async throws {
      _ = try await URLSession.shared.data(from: fixture.appendingPathComponent("mode")
        .appending(queryItems: [URLQueryItem(name: "value", value: value)]))
    }
    func node(_ store: SubscriptionStore) -> [String: Any] {
      ((store.snapshot()["subscriptions"] as! [[String: Any]])[0]["nodes"] as! [[String: Any]])[0]
    }
    try await mode("baseline")
    var store = try openStore()
    let url = fixture.appendingPathComponent("feed").absoluteString
    let id = try store.register(urlText: url + "#First")
    try expect(store.register(urlText: url + "#Second") == id, "labelled duplicate created another subscription")
    let wrapped = try await store.registerProfiles("incy://import/" + Data(url.utf8).base64EncodedString())
    try expect(wrapped == id,
      "wrapped duplicate created another subscription")
    var result = try await store.refresh(id: id)
    for _ in 0..<8 {
      guard let challenge = result.warning?.challenge else { break }
      result = try await store.refresh(id: id, challenge: challenge)
    }
    try expect(result.warning == nil && publications == 1, "initial refresh fixture did not publish")
    let nodeID = node(store)["id"] as! String
    // The snapshot and store.pacingKeys read no Keychain item and name the lanes native scheduling uses, hashed alike.
    secrets.reads = 0
    let snapshotKeys = Set(node(store)["probeKeys"] as? [String] ?? [])
    let storedKeys = store.pacingKeys(nodeID: nodeID)
    try expect(secrets.reads == 0, "the snapshot or store.pacingKeys read \(secrets.reads) Keychain items for probe keys")
    try expect(snapshotKeys == [probeFingerprint("example.com"), probeFingerprint("192.0.2.1")],
      "the snapshot does not name the server's SNI and address")
    try expect(storedKeys == snapshotKeys && store.persistedPacingKeys(nodeID: nodeID) == snapshotKeys,
      "store.pacingKeys differs from snapshot probeKeys")
    let loadedOutbound = try store.outbound(nodeID: nodeID)
    try expect(snapshotKeys == probeKeys(outbound: loadedOutbound),
      "the snapshot's probe keys differ from the native ones")
    // A persisted record uses its stored lanes without recomputing from the outbound.
    try expect(store.pacingKeys(nodeID: nodeID, outbound: [:]) == snapshotKeys,
      "persisted record did not reuse its stored probeKeys")
    // A legacy record saved before `probeKeys` existed keeps zero Keychain reads during snapshots,
    // yet derives full address+SNI lanes from the already-loaded outbound without an extra read.
    let catalogFile = directory.appendingPathComponent("subscriptions-v1.json")
    let originalCatalogData = try savedCatalog(catalogFile)
    var legacyJSON = try JSONSerialization.jsonObject(with: originalCatalogData) as! [String: Any]
    var legacySubs = legacyJSON["subscriptions"] as! [[String: Any]]
    var legacyNodes = legacySubs[0]["nodes"] as! [[String: Any]]
    legacyNodes[0].removeValue(forKey: "probeKeys")
    legacyNodes[0]["probeKey"] = "example.com"
    legacySubs[0]["nodes"] = legacyNodes
    legacyJSON["subscriptions"] = legacySubs
    try JSONSerialization.data(withJSONObject: legacyJSON).write(to: catalogFile)
    let legacyStore = try openStore()
    // Warm subscription-level links cache once, then assert zero per-node Keychain reads.
    _ = node(legacyStore)
    secrets.reads = 0
    try expect(Set(node(legacyStore)["probeKeys"] as? [String] ?? []) == [probeFingerprint("example.com")],
      "legacy snapshot did not fall back to hashed probeKey")
    try expect(legacyStore.persistedPacingKeys(nodeID: nodeID) == nil,
      "legacy record unexpectedly reported persisted probeKeys")
    try expect(legacyStore.pacingKeys(nodeID: nodeID) == [probeFingerprint("example.com")],
      "legacy pacingKeys(nodeID:) did not fall back to hashed probeKey")
    try expect(legacyStore.pacingKeys(nodeID: nodeID, outbound: loadedOutbound) == snapshotKeys,
      "legacy record did not preserve address+SNI pacing from already-loaded outbound")
    try expect(secrets.reads == 0, "legacy snapshot or pacingKeys read \(secrets.reads) Keychain items")
    try originalCatalogData.write(to: catalogFile)
    try store.commitSelection(nodeID: nodeID)
    _ = try store.setFavorite(nodeID: nodeID, favorite: true)
    let revision = try store.configurationRevision(nodeID: nodeID)
    try store.recordSuccess(nodeID: nodeID, revision: revision, session: "fixture-session")
    let success = node(store)["lastSuccessAt"] as! Double
    _ = try await store.refresh(id: id)
    store = try openStore()
    try expect(node(store)["favorite"] as? Bool == true && node(store)["lastSuccessAt"] as? Double == success &&
      node(store)["lastSuccessCurrent"] as? Bool == true && node(store)["configurationRevision"] as? String == revision,
      "preferences or compatible success lost across refresh and relaunch")
    print("PASS duplicate wrappers and labels retain one subscription; favorites and success survive refresh/relaunch")

    let published = publications
    try await mode("updated")
    _ = try await store.refresh(id: id)
    try expect(publications == published + 1 && node(store)["id"] as? String == nodeID && node(store)["favorite"] as? Bool == true &&
      node(store)["lastSuccessAt"] as? Double == success && node(store)["lastSuccessCurrent"] as? Bool == false &&
      node(store)["configurationRevision"] as? String != revision, "changed refresh did not publish, reused prior health or lost preferences")
    try expect(String(data: JSONSerialization.data(withJSONObject: store.outbound(nodeID: nodeID)), encoding: .utf8)!.contains("8443"),
      "refresh did not apply the fetched bytes")
    try await mode("full_profile")
    _ = try await store.refresh(id: id)
    try expect(store.selectedNodeID() == nodeID && node(store)["favorite"] as? Bool == true &&
      node(store)["lastSuccessCurrent"] as? Bool == false,
      "unique-name profile representation change lost selection/preferences or retained health")
    print("PASS a changed refresh publishes at once, keeps selection and preferences, and invalidates old success")
    // The shared merge finds a server unchanged when only a key the compiler drops moved (a provider's "meta").
    let profileRef = try store.outboundRef(nodeID: nodeID)
    try store.recordSuccess(nodeID: nodeID, revision: store.configurationRevision(nodeID: nodeID))
    try await mode("full_profile_meta")
    _ = try await store.refresh(id: id)
    try expect(store.outboundRef(nodeID: nodeID) == profileRef && node(store)["lastSuccessCurrent"] as? Bool == true,
      "a refresh that changed only the profile's meta replaced the stored secret and its health")
    print("PASS a refresh the shared merge finds unchanged keeps the stored secret and its health")
    // The tunnel plan names the outbound's secret, so a kept reference keeps the running tunnel.
    try await mode("reality_0a1b")
    _ = try await store.refresh(id: id)
    let realityRef = try store.outboundRef(nodeID: nodeID)
    try await mode("reality_c2d3")
    _ = try await store.refresh(id: id)
    try expect(store.selectedNodeID() == nodeID && store.outboundRef(nodeID: nodeID) == realityRef,
      "a refresh that changed only the REALITY shortId and SNI replaced the stored outbound")
    try await mode("reality_fp")
    _ = try await store.refresh(id: id)
    try expect(store.outboundRef(nodeID: nodeID) != realityRef, "a refresh that changed the fingerprint kept the stored outbound")
    print("PASS a refresh that changes only the REALITY shortId and SNI keeps the stored outbound; a fingerprint change replaces it")
    func dnsNotice() -> String? {
      ((store.snapshot()["subscriptions"] as! [[String: Any]])[0]["metadata"] as? [String: Any])?["dnsNotice"] as? String
    }
    try await mode("system_dns")
    _ = try await store.refresh(id: id)
    try expect(dnsNotice() == "The provider's DNS asks this device's resolver, outside the tunnel. Elarni uses its own DNS for these servers.", "the dropped provider DNS was not mentioned")
    try await mode("baseline")
    _ = try await store.refresh(id: id)
    try expect(dnsNotice() == nil, "the DNS notice outlived the provider DNS")
    print("PASS a provider DNS that asks the system resolver is noted until the provider changes it")
    // A reset stays: the refresh after the one that sent the new ID sends it again.
    let firstID = try store.deviceID(subscriptionID: id)
    _ = try store.resetDeviceID(subscriptionID: id)
    let resetID = try store.deviceID(subscriptionID: id)
    try expect(resetID != firstID, "a reset left the device ID as it was")
    _ = try await store.refresh(id: id)
    try expect(store.deviceID(subscriptionID: id) == resetID, "a refresh undid the device ID reset")
    try await mode("updated")
    _ = try await store.refresh(id: id)
    try await mode("baseline")
    store = try openStore()
    try expect(store.deviceID(subscriptionID: id) == resetID, "a changed refresh and a relaunch undid the device ID reset")
    print("PASS a device ID reset survives refreshes and a relaunch")
    // D-4: a refresh makes one request; the account page is the details view's.
    let infoBefore = try await URLSession.shared.data(from: fixture.appendingPathComponent("info-requests")).0
    _ = try await store.refresh(id: id)
    let infoAfter = try await URLSession.shared.data(from: fixture.appendingPathComponent("info-requests")).0
    try expect(infoAfter == infoBefore, "a refresh asked for the account page")
    print("PASS a refresh asks no account page")
    // The shared merge decides the selection (D-5, D-6; subscription_merge.json pins its order): the user's import
    // selects its first server, and one a refresh removed hands over to the merge's first candidate still there.
    let handover = try SubscriptionStore(directory: directory.appendingPathComponent("handover"),
      routing: RoutingStore(directory: directory.appendingPathComponent("handover-routing")), secretAccess: secrets.access())
    var fallbacks: [String?] = []
    // Every server each publication would hand over to, in order.
    var handovers: [[String]] = []
    // What the user does while a prepared refresh waits for the command owner.
    var beforePublication: (() throws -> Void)?
    handover.publishRefresh = { [weak handover] candidate in
      guard let handover else { throw Failure(message: "handover store released") }
      try beforePublication?()
      beforePublication = nil
      _ = try handover.beginPublication(candidate)
      handovers.append(handover.refreshCandidates(candidate))
      fallbacks.append(handovers.last?.first)
      try handover.finishPublication(candidate)
    }
    func servers(_ id: String) -> [String] {
      ((handover.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == id }!["nodes"] as! [[String: Any]])
        .map { $0["id"] as! String }
    }
    func approving(_ id: String, _ first: SubscriptionOperationResult) async throws -> SubscriptionOperationResult {
      var answer = first
      for _ in 0..<8 {
        guard let challenge = answer.warning?.challenge else { break }
        answer = try await handover.refresh(id: id, challenge: challenge)
      }
      return answer
    }
    // The approval carries the action that asked for the fetch: an ordinary refresh of a source that never refreshed
    // (a restored one) selects nothing once approved.
    try await mode("baseline")
    let otherID = try handover.register(urlText: url + "?handover=2")
    let other = try await approving(otherID, handover.refresh(id: otherID))
    try expect(other.warning == nil && servers(otherID).count == 1 && handover.selectedNodeID() == nil,
      "approving an ordinary refresh selected a server")
    print("PASS an approval carries the action that asked for the fetch: an ordinary refresh's selects nothing")
    try await mode("three_servers")
    let feedID = try handover.register(urlText: url + "?handover=1")
    let answer = try await approving(feedID, handover.refresh(id: feedID, explicitImport: true))
    let imported = servers(feedID)
    try expect(answer.warning == nil && imported.count == 3 && handover.selectedNodeID() == imported[0] && fallbacks == [nil, nil],
      "the user's import did not select its first server once approved")
    try handover.commitSelection(nodeID: imported[1])
    try await mode("baseline")
    let removing = try await handover.refresh(id: feedID)
    try expect(removing.removedSelection && servers(feedID).count == 1 && fallbacks.last == servers(feedID)[0] &&
      handover.selectedNodeID() == nil, "a refresh that removed the selected server did not hand over to the feed's first server")
    print("PASS an import selects its first server, and a removed selection hands over in the merge's order")
    // The merge ran while another subscription's server was selected and kept it; before publication the user selected
    // a server this refresh removes. The merge decides again for it, so this feed's first server takes over.
    try await mode("three_servers")
    _ = try await handover.refresh(id: feedID)
    let restored = servers(feedID)
    try handover.commitSelection(nodeID: servers(otherID)[0])
    try await mode("baseline")
    beforePublication = { try handover.commitSelection(nodeID: restored[1]) }
    _ = try await handover.refresh(id: feedID)
    try expect(restored.count == 3 && servers(feedID) == [restored[0]] && fallbacks.last == restored[0] && handover.selectedNodeID() == nil,
      "a selection made after the merge was handed over by the merge's old decision")
    print("PASS a selection made between a refresh's merge and its publication hands over by a new decision")
    // Two stored servers have identical configs and the feed drops down to one copy: the merge keeps selected A.
    // Selecting B before publication removes B, and the handover must recompute against the candidate's actual
    // published node IDs ([A]) instead of re-running matching to say "keep" for B.
    try await mode("duplicate_servers")
    _ = try await handover.refresh(id: feedID)
    let duplicates = servers(feedID)
    try expect(duplicates.count == 2, "duplicate_servers fixture did not produce two servers")
    try handover.commitSelection(nodeID: duplicates[0])
    try await mode("baseline")
    beforePublication = { try handover.commitSelection(nodeID: duplicates[1]) }
    let duplicateRemoved = try await handover.refresh(id: feedID)
    try expect(duplicateRemoved.removedSelection && servers(feedID) == [duplicates[0]] &&
      fallbacks.last == duplicates[0] && handover.selectedNodeID() == nil,
      "selecting an identical duplicate before publication lost the published replacement server")
    print("PASS selecting an identical duplicate before publication hands over to the published node ID")
    // The merge's consent rule for XDNS holds for a selection made between the merge and publication. While the app
    // refuses XDNS at import, a stored server sends through XDNS by its Keychain item: example A of the XDNS corpus
    // (Vendor/libXray/share/testdata/xdns_cases.json), VLESS with TLS over mKCP whose FinalMask asks two resolvers.
    let xdnsProfile = Data(#"""
      {"remarks":"Example DNS","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"192.0.2.10",
      "port":53,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]},"streamSettings":{
      "network":"kcp","security":"tls","tlsSettings":{"serverName":"vpn.example.com"},"kcpSettings":{"mtu":1350,"tti":200},
      "finalmask":{"udp":[{"type":"xdns","settings":{"domains":[{"names":["t.example.com"],"types":[16],"edns0":1232}],
      "resolvers":[{"addrs":["udp://192.0.2.53:53","udp://[2001:db8::53]:53"]}],"extraPoll":0}}]}}}]}
      """#.utf8)
    let elsewhere = servers(otherID)[0]
    /// This feed's First, Second and Third, with another subscription's server selected while the next refresh merges.
    func threeServers() async throws -> [String] {
      try await mode("three_servers")
      _ = try await handover.refresh(id: feedID)
      try handover.commitSelection(nodeID: elsewhere)
      return servers(feedID)
    }
    func secretKey(_ nodeID: String) throws -> String { "true:\(try handover.outboundRef(nodeID: nodeID))" }
    // The user selects a stored XDNS server the refresh removes: no server of this feed takes over unlisted, only one
    // recovery's list names, and with none listed the selection ends.
    for listed in [[], [elsewhere]] {
      handover.recovery = { (!listed.isEmpty, listed) }
      let stored = try await threeServers()
      let secondKey = try secretKey(stored[1])
      secrets.values[secondKey] = xdnsProfile
      try await mode("baseline")
      beforePublication = { try handover.commitSelection(nodeID: stored[1]) }
      let result = try await handover.refresh(id: feedID)
      try expect(result.removedSelection && servers(feedID) == [stored[0]] && handovers.last == listed &&
        handover.selectedNodeID() == nil,
        "an XDNS server selected after the merge went to \(handovers.last ?? []) instead of the listed \(listed)")
    }
    print("PASS an XDNS server selected after the merge and then removed goes only to a server recovery lists")
    // The other way: a plain server selected after the merge and then removed goes to this feed's plain servers, but
    // to an XDNS one only where recovery lists it. First stays as it was, so its stored item stays the published one.
    for (xdns, listed) in [(false, false), (true, false), (true, true)] {
      let stored = try await threeServers()
      handover.recovery = { (listed, listed ? [stored[0]] : []) }
      let firstKey = try secretKey(stored[0])
      let plain = secrets.values[firstKey]
      try await mode("duplicate_servers")
      beforePublication = {
        try handover.commitSelection(nodeID: stored[1])
        if xdns { secrets.values[firstKey] = xdnsProfile }
      }
      let result = try await handover.refresh(id: feedID)
      let published = servers(feedID)
      try expect(published.count == 2 && published[0] == stored[0] && secretKey(stored[0]) == firstKey,
        "the duplicate_servers refresh did not keep First and its stored item")
      let expected = xdns && !listed ? [published[1]] : published
      try expect(result.removedSelection && handovers.last == expected && handover.selectedNodeID() == nil,
        "a plain server selected after the merge (First XDNS: \(xdns), listed: \(listed)) went to \(handovers.last ?? []), not \(expected)")
      secrets.values[firstKey] = plain
    }
    print("PASS a plain server selected after the merge and then removed reaches an XDNS server only through recovery's list")
    // Recovery turned off or its list edited while the refresh waits, the selection the merge saw unchanged: the handover
    // follows recovery as it is at publication. A removed XDNS server goes only to what it lists then, and a removed plain
    // one, without recovery, to this feed's servers.
    for (xdns, edited) in [(true, false), (true, true), (false, false)] {
      handover.recovery = { (true, [elsewhere]) }
      let stored = try await threeServers()
      if xdns { secrets.values[try secretKey(stored[1])] = xdnsProfile }
      try handover.commitSelection(nodeID: stored[1])
      try await mode("baseline")
      beforePublication = { handover.recovery = { (edited, [stored[0]]) } }
      let result = try await handover.refresh(id: feedID)
      let expected = xdns && !edited ? [] : [stored[0]]
      try expect(result.removedSelection && servers(feedID) == [stored[0]] && handovers.last == expected &&
        handover.selectedNodeID() == nil,
        "recovery changed before publication (XDNS: \(xdns), edited: \(edited)) handed over to \(handovers.last ?? []), not \(expected)")
    }
    // A hidden server listed at publication never takes over; an eligible cross-subscription one behind it still does.
    let withHidden = try await threeServers()
    secrets.values[try secretKey(withHidden[1])] = xdnsProfile
    try handover.commitSelection(nodeID: withHidden[1])
    _ = try handover.deleteNode(id: withHidden[0])
    handover.recovery = { (true, [withHidden[0]]) }
    try await mode("baseline")
    beforePublication = { handover.recovery = { (true, [withHidden[0], elsewhere]) } }
    let hiddenResult = try await handover.refresh(id: feedID)
    try expect(hiddenResult.removedSelection && servers(feedID).isEmpty && handovers.last == [elsewhere] &&
      handover.selectedNodeID() == nil, "a hidden server took over or blocked a listed backup: \(handovers.last ?? [])")
    _ = try handover.showNode(id: withHidden[0])
    print("PASS a removed selection hands over by recovery as it is at publication")
    // A server whose Keychain item is missing (a catalog restored on another device) does not stop the refresh, but
    // nothing tells whether it sent through XDNS, so it goes only to a server recovery lists.
    handover.recovery = { (false, []) }
    let restoredServers = try await threeServers()
    let lostKey = try secretKey(restoredServers[1])
    secrets.values.removeValue(forKey: lostKey)
    try await mode("baseline")
    beforePublication = { try handover.commitSelection(nodeID: restoredServers[1]) }
    let missing = try await handover.refresh(id: feedID)
    try expect(missing.removedSelection && servers(feedID) == [restoredServers[0]] && handovers.last == [] &&
      handover.selectedNodeID() == nil, "a removed server without its Keychain item went to \(handovers.last ?? [])")
    print("PASS a server selected after the merge without its Keychain item goes only to a server recovery lists")
    // A selected XDNS server and its listed conventional Trojan backup share a name: neither an unrelated VLESS WS
    // nor a different Trojan server inherits the backup or its handover permission, with or without another listed
    // backup behind it and across recovery edits at publication; rotating the backup's credential still does, and an
    // ordinary-only feed still matches both weak stages.
    func mixedBackupFeed() async throws -> (x: String, b: String, c: String) {
      handover.recovery = { (false, []) }
      try await mode("shared_xdns_backup")
      _ = try await handover.refresh(id: feedID)
      let ids = servers(feedID)
      try expect(ids.count == 3, "shared_xdns_backup did not produce three servers")
      secrets.values[try secretKey(ids[0])] = xdnsProfile
      return (ids[0], ids[1], ids[2])
    }
    for replacement in ["backup_vless_ws", "backup_other_trojan"] {
      for (edited, behind) in [(false, false), (false, true), (true, false), (true, true)] {
        let ids = try await mixedBackupFeed()
        let listed = behind ? [ids.b, ids.c, elsewhere] : [ids.b]
        let arm = { try handover.commitSelection(nodeID: ids.x); handover.recovery = { (true, listed) } }
        if edited { try handover.commitSelection(nodeID: elsewhere); beforePublication = arm } else { try arm() }
        try await mode(replacement)
        let result = try await handover.refresh(id: feedID)
        let published = servers(feedID)
        let expected = behind ? [ids.c, elsewhere] : []
        try expect(result.removedSelection && published.count == 2 && published[0] != ids.b && published[1] == ids.c &&
          handovers.last == expected && handover.selectedNodeID() == nil,
          "\(replacement) (edited: \(edited), behind: \(behind)) took over as \(handovers.last ?? []), not \(expected)")
      }
    }
    let rotated = try await mixedBackupFeed()
    try handover.commitSelection(nodeID: elsewhere)
    beforePublication = { try handover.commitSelection(nodeID: rotated.x); handover.recovery = { (true, [rotated.b, elsewhere]) } }
    try await mode("backup_rotated_trojan")
    let rotatedResult = try await handover.refresh(id: feedID)
    try expect(rotatedResult.removedSelection && servers(feedID) == [rotated.b, rotated.c] &&
      handovers.last == [rotated.b, elsewhere] && handover.selectedNodeID() == nil,
      "rotated conventional backup did not keep its ID or take over: \(handovers.last ?? [])")
    try handover.commitSelection(nodeID: rotated.c)
    for replacement in ["backup_other_trojan", "backup_vless_ws"] {
      try await mode(replacement)
      _ = try await handover.refresh(id: feedID)
      try expect(servers(feedID) == [rotated.b, rotated.c],
        "ordinary-only \(replacement) did not keep backup ID \(rotated.b): \(servers(feedID))")
    }
    try await mode("baseline")
    print("PASS a conventional backup for XDNS keeps its identity across weak stages and publication recovery edits")

    // A restore brought the catalog back but not the Keychain item of the selected Second, which its stored fact says
    // sent through XDNS. With the selection unchanged, the plain Second of the feed does not continue it: it hands
    // over only to a server recovery lists.
    func ids(_ store: SubscriptionStore) -> [String] {
      ((store.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == feedID }!["nodes"] as! [[String: Any]])
        .map { $0["id"] as! String }
    }
    var current = handover
    for listed in [false, true] {
      try await mode("three_servers")
      _ = try await current.refresh(id: feedID)
      let stored = ids(current)
      try current.commitSelection(nodeID: stored[1])
      secrets.values.removeValue(forKey: "true:\(try current.outboundRef(nodeID: stored[1]))")
      let file = directory.appendingPathComponent("handover").appendingPathComponent("subscriptions-v1.json")
      var catalog = try JSONSerialization.jsonObject(with: savedCatalog(file)) as! [String: Any]
      var records = catalog["subscriptions"] as! [[String: Any]]
      let at = records.firstIndex { $0["id"] as? String == feedID }!
      var nodes = records[at]["nodes"] as! [[String: Any]]
      nodes[1]["xdns"] = true
      records[at]["nodes"] = nodes
      catalog["subscriptions"] = records
      try JSONSerialization.data(withJSONObject: catalog).write(to: file)
      let restored = try SubscriptionStore(directory: directory.appendingPathComponent("handover"),
        routing: RoutingStore(directory: directory.appendingPathComponent("handover-routing")), secretAccess: secrets.access())
      restored.recovery = { (listed, listed ? [stored[0]] : []) }
      var offered: [String]?
      restored.publishRefresh = { [weak restored] candidate in
        guard let restored else { throw Failure(message: "restored store released") }
        _ = try restored.beginPublication(candidate)
        offered = restored.refreshCandidates(candidate)
        try restored.finishPublication(candidate)
      }
      let result = try await restored.refresh(id: feedID)
      let published = ids(restored)
      try expect(published.count == 3 && published[0] == stored[0] && published[2] == stored[2] && published[1] != stored[1] &&
        result.removedSelection && offered == (listed ? [stored[0]] : []) && restored.selectedNodeID() == nil,
        "a restored XDNS selection without its Keychain item (listed: \(listed)) went to \(published) / \(offered ?? [])")
      current = restored
    }
    try await mode("baseline")
    print("PASS a restored XDNS selection without its Keychain item goes to no namesake of another transport, only to a listed server")
    return 17
  }

  /// Holds the first core batch of at least `minimum` requests until released, so a check can act while an
  /// operation waits for the core.
  final class CoreGate: @unchecked Sendable {
    private let lock = NSLock()
    private let minimum: Int
    private var held = false
    private var continuation: CheckedContinuation<Void, Never>?
    init(minimum: Int) { self.minimum = minimum }
    func pass(_ count: Int) async {
      let hold: Bool = lock.withLock {
        guard !held, count >= minimum else { return false }
        held = true
        return true
      }
      guard hold else { return }
      await withCheckedContinuation { continuation in lock.withLock { self.continuation = continuation } }
    }
    var waiting: Bool { lock.withLock { continuation != nil } }
    func release() {
      let continuation: CheckedContinuation<Void, Never>? = lock.withLock {
        defer { self.continuation = nil }
        return self.continuation
      }
      continuation?.resume()
    }
  }

  /// Joining, refreshing, restoring and sharing 120 servers each start one elarni-core launch per step, not one per
  /// server; the main actor serves other work while the core works; a failure publishes nothing.
  static func batchChecks(directory: URL) async throws -> Int {
    let secrets = MemorySecrets()
    let store = try memoryStore(directory, secrets)
    store.publishRefresh = { candidate in
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    let core = store.invokeCore
    func links(_ ports: Range<Int>) -> String {
      ports.map { "socks://127.0.0.1:\($0)#Batch%20\($0)" }.joined(separator: "\n")
    }
    func expected(_ ports: Range<Int>) -> [String] { ports.map { "Batch \($0)" } }
    func nodes(_ id: String) -> [[String: Any]] {
      (store.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == id }?["nodes"] as? [[String: Any]] ?? []
    }
    func names(_ id: String) -> [String] { nodes(id).map { $0["name"] as! String } }
    func state() -> (NSDictionary, [String: Data]) { (store.snapshot() as NSDictionary, secrets.values) }
    // The launches an operation starts and its time; the main actor counts its turns meanwhile.
    var report: [String] = []
    @MainActor final class Turns { var finished = false, count = 0 }
    func measured<T>(_ name: String, _ body: () async throws -> T) async throws -> (value: T, launches: Int, turns: Int) {
      let turns = Turns()
      let ticker = Task { @MainActor in
        while !turns.finished { turns.count += 1; try? await Task.sleep(for: .milliseconds(1)) }
      }
      let launches = ProbeProcess.launchCount, started = Date()
      defer { turns.finished = true }
      let value = try await body()
      let count = ProbeProcess.launchCount - launches
      turns.finished = true
      await ticker.value
      report.append("\(name): \(count) launches, \(Int(Date().timeIntervalSince(started) * 1000)) ms, \(turns.count) main-actor turns")
      return (value, count, turns.count)
    }

    let first = try await measured("import 60") { try await store.registerProfiles(links(20000..<20060)) }
    _ = try await store.refresh(id: first.value)
    let id = first.value
    let join = try await measured("join 60 into 60") { try await store.registerProfiles(links(20060..<20120)) }
    let refresh = try await measured("refresh 120") { try await store.refresh(id: id) }
    try expect(join.value == id && names(id) == expected(20000..<20120), "120 servers did not join one group in order")
    // One launch reads the import, one checks the whole joined group; a refresh reads the group in one.
    try expect(first.launches == 1 && join.launches == 2 && refresh.launches == 1,
      "a 120-server join or refresh started a helper per server: \(join.launches), \(refresh.launches)")
    try expect(join.turns > 0 && refresh.turns > 0, "the main actor waited for the core during a join or refresh")
    print("PASS joining and refreshing 120 servers start one helper per step, and the main actor runs meanwhile")

    let ids = nodes(id).map { $0["id"] as! String }
    let share = try await measured("share 120") { try await store.shareLinks(subscriptionID: id, nodeIDs: ids) }
    let shared = share.value.components(separatedBy: "\n")
    try expect(shared.count == 120 && shared.allSatisfy { $0.hasPrefix("socks://") } &&
      shared.map { $0.components(separatedBy: "#").last ?? "" } == (20000..<20120).map { "Batch%20\($0)" },
      "sharing 120 servers lost their links or their order: \(shared.count) \(shared.prefix(2))")
    try expect(share.launches == 1 && share.turns > 0, "sharing 120 servers started \(share.launches) helpers")
    print("PASS sharing 120 servers starts one helper and keeps group order")

    let backup = try store.backupCatalog().document
    let restore = try await measured("restore 120") { try await store.beginBackupRestore(backup) }
    try store.finishBackupRestore()
    let restored = (store.snapshot()["subscriptions"] as! [[String: Any]])[0]["id"] as! String
    try expect(names(restored) == expected(20000..<20120), "the restore lost or reordered servers")
    // One launch validates the backup, one reads all its servers.
    try expect(restore.launches == 2 && restore.turns > 0, "restoring 120 servers started \(restore.launches) helpers")
    print("PASS restoring 120 servers starts one helper for all of them")

    // The last server of a backup is refused after the core read it: the refusal stands and nothing is restored.
    var refused = try store.backupCatalog().document
    var sources = refused["subscriptions"] as! [[String: Any]]
    var backupNodes = sources[0]["nodes"] as! [[String: Any]]
    backupNodes[backupNodes.count - 1]["name"] = "Bad\u{7}name"
    sources[0]["nodes"] = backupNodes
    refused["subscriptions"] = sources
    var before = state()
    let launchesBefore = ProbeProcess.launchCount
    do {
      _ = try await store.beginBackupRestore(refused)
      throw Failure(message: "a backup whose last server has a control character in its name was restored")
    } catch SubscriptionError.invalidDisplayName {}
    try expect(ProbeProcess.launchCount - launchesBefore == 2, "the refused restore did not read its servers in one batch")
    try expect(state() == before && !store.publicationInProgress, "a refused restore partially published")

    // A v2 backup the shared code cannot read is a bad file, as a v1 one is.
    do {
      _ = try RoutingDomainDecoder.validateCatalogBackupV2(catalog: ["version": 2, "unknown": true], policyGroupImportVersion: 0, remapIds: true)
      throw Failure(message: "a malformed v2 backup was accepted")
    } catch SubscriptionError.fetchClass("invalid_backup") {}

    // A compile says what is wrong with the policy: this server's HTTP carries no UDP, the profile's only DNS.
    var compile: [String: Any] = [
      "policyVersion": 1, "socksPort": 1080,
      "outbound": ["tag": "proxy", "protocol": "http", "settings": ["address": "192.0.2.1", "port": 8080]],
      "routesV2": ["version": 2, "rules": [[String: Any]](), "dnsServers": ["1.1.1.1"], "staticHosts": [String: String](),
                   "fallbackAction": "proxy"] as [String: Any],
    ]
    do {
      _ = try RoutingDomainDecoder.request("compileOutbound", payload: compile)
      throw Failure(message: "a policy whose DNS its server cannot carry was compiled")
    } catch RoutingStoreError.policy(let refusal) {
      try expect(refusal.code == "policy_dns_conflict", "a DNS conflict was reported as \(refusal.code)")
    }
    // A server at fault is no policy's refusal.
    compile["outbound"] = [Any]()
    do {
      _ = try RoutingDomainDecoder.request("compileOutbound", payload: compile)
      throw Failure(message: "a list was compiled as a server")
    } catch RoutingStoreError.invalidImport {}

    // A helper that cannot answer fails a join, a restore and a refresh before anything changes.
    store.invokeCore = { requests in
      if requests.count > 1 { throw SubscriptionError.fetchFailed }
      return try await core(requests)
    }
    try await rejectsAsync { _ = try await store.registerProfiles(links(20200..<20202)) }
    try expect(state() == before, "a join whose check failed partially published")
    try await rejectsAsync { _ = try await store.beginBackupRestore(backup) }
    try expect(state() == before && !store.publicationInProgress, "a restore whose check failed partially published")
    let refreshNodes = nodes(restored).map { $0["id"] as! String }
    store.invokeCore = { _ in throw SubscriptionError.fetchFailed }
    try await rejectsAsync { _ = try await store.refresh(id: restored) }
    try expect(nodes(restored).map { $0["id"] as! String } == refreshNodes && secrets.values == before.1,
      "a refresh whose core failed changed the servers")
    store.invokeCore = core
    print("PASS a refused server or a failed helper restores, joins or refreshes nothing")

    // A join that waits for the core does not overwrite a join that finished meanwhile: it is refused.
    let gate = CoreGate(minimum: 100)
    store.invokeCore = { requests in
      await gate.pass(requests.count)
      return try await core(requests)
    }
    defer { gate.release(); store.invokeCore = core }
    let waiting = Task { try await store.registerProfiles(links(20120..<20125)) }
    for _ in 0..<1000 where !gate.waiting { try await Task.sleep(for: .milliseconds(5)) }
    try expect(gate.waiting, "the join did not reach its core check")
    let meanwhile = try await store.registerProfiles(links(20125..<20130))
    let joinedSource = state()
    gate.release()
    do {
      _ = try await waiting.value
      throw Failure(message: "a join that waited for the core overwrote the join that finished meanwhile")
    } catch SubscriptionError.invalidState {}
    try expect(state() == joinedSource, "a refused join changed the catalog")
    _ = try await store.refresh(id: restored)
    try expect(meanwhile == restored && names(restored) == expected(20000..<20120) + expected(20125..<20130),
      "the join that finished first lost its servers: \(names(restored).suffix(10))")
    store.invokeCore = core
    print("PASS a join that waited for the core does not overwrite the join that finished meanwhile")

    let publication = CoreGate(minimum: 1)
    let publish = store.publishRefresh!
    store.publishRefresh = { candidate in
      await publication.pass(1)
      try await publish(candidate)
    }
    defer { publication.release() }
    let pendingRefresh = Task { try await store.refresh(id: restored) }
    for _ in 0..<1000 where !publication.waiting { try await Task.sleep(for: .milliseconds(5)) }
    try expect(publication.waiting, "the refresh did not reach publication")
    var refusedJoin = false
    do { _ = try await store.registerProfiles(links(20130..<20132)) }
    catch SubscriptionError.invalidState { refusedJoin = true }
    publication.release()
    _ = try await pendingRefresh.value
    store.publishRefresh = publish
    let reopened = try memoryStore(directory, secrets)
    reopened.publishRefresh = { [unowned reopened] candidate in
      _ = try reopened.beginPublication(candidate)
      try reopened.finishPublication(candidate)
    }
    _ = try await reopened.refresh(id: restored)
    try expect(refusedJoin, "a join replaced the source of a refresh awaiting publication")
    print("PASS a pending refresh keeps its readable source through a concurrent join and reopen")

    let restoreGate = CoreGate(minimum: 100)
    store.invokeCore = { requests in
      await restoreGate.pass(requests.count)
      return try await core(requests)
    }
    defer { restoreGate.release(); store.invokeCore = core }
    let pendingRestore = Task { try await store.beginBackupRestore(backup) }
    for _ in 0..<1000 where !restoreGate.waiting { try await Task.sleep(for: .milliseconds(5)) }
    try expect(restoreGate.waiting, "the restore did not reach its core check")
    _ = try store.renameNode(id: nodes(restored)[0]["id"] as! String, name: "Newer")
    let edited = state()
    restoreGate.release()
    do {
      _ = try await pendingRestore.value
      throw Failure(message: "a waiting restore overwrote a newer edit")
    } catch SubscriptionError.invalidState {}
    try expect(state() == edited && !store.publicationInProgress, "a refused restore lost the edit")
    store.invokeCore = core
    print("PASS an edit made during backup validation survives the restore")

    // The helper keeps a Clash or WireGuard refusal's kind, which the window words apart.
    let refusals = [
      ("proxies:\n  - {name: a, type: ss, server: 127.0.0.1, port: 1, cipher: aes-128-gcm, password: x}\nmode: weird\n",
       "This Clash profile contains invalid or unsupported options."),
      ("[Interface]\nPrivateKey = invalid\n[Peer]\n", "The WireGuard or AmneziaWG configuration has invalid keys"),
      ("not a configuration", "The client profile is invalid or uses settings unsupported by the bundled core."),
    ]
    before = state()
    for (input, message) in refusals {
      do {
        _ = try await store.registerProfiles(input)
        throw Failure(message: "an invalid profile was imported")
      } catch SubscriptionError.incompatibleProfile(let text) where text.hasPrefix(message) {}
    }
    try expect(state() == before, "a refused import changed the catalog")
    print("PASS Clash and WireGuard refusals keep their own words through the helper")
    report.forEach { print("  \($0)") }
    return 8
  }

  static func rejects(_ body: () throws -> Void) throws {
    do { try body() } catch { return }
    throw Failure(message: "invalid operation was accepted")
  }

  static func rejectsAsync(_ body: () async throws -> Void) async throws {
    do { try await body() } catch { return }
    throw Failure(message: "invalid operation was accepted")
  }

  static func deletionChecks(directory: URL, profile: String) async throws -> Int {
    let secrets = MemorySecrets()
    let store = try memoryStore(directory, secrets)
    store.publishRefresh = { candidate in
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    // A hidden import keeps its own group, which gives this check two local sources.
    let first = try await store.registerProfiles(profile), second = try await store.registerProfiles("#hide-url: yes\n" + profile)
    _ = try await store.refresh(id: first)
    _ = try await store.refresh(id: second)
    let route = #"{"Name":"Provider route","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["full:example.com"]}"#
    try store.routing.importProviderOn(route, subscriptionID: first)
    let routeID = (store.routing.snapshot()["assignments"] as! [String: String])[first]!
    let copies = try store.routing.duplicate(id: routeID)["profiles"] as! [[String: Any]]
    let independent = copies.first { $0["id"] as? String != routeID }!["id"] as! String
    _ = try store.routing.assign(subscriptionID: second, profileID: independent)
    let before = store.snapshot() as NSDictionary, routingBefore = store.routing.snapshot() as NSDictionary
    let secretsBefore = secrets.values
    do {
      _ = try await store.delete(id: first) { throw SubscriptionError.fetchFailed }
      throw Failure(message: "deletion ignored runtime synchronization failure")
    } catch SubscriptionError.fetchFailed { }
    try expect((store.snapshot() as NSDictionary).isEqual(before) &&
      (store.routing.snapshot() as NSDictionary).isEqual(routingBefore) && secrets.values == secretsBefore,
      "failed deletion lost source, routing or credentials")
    _ = try await store.delete(id: first)
    let reopened = try memoryStore(directory, secrets)
    try expect((reopened.snapshot()["subscriptions"] as! [[String: Any]]).map { $0["id"] as! String } == [second],
      "deleted source survived relaunch")
    try expect((reopened.routing.snapshot()["profiles"] as! [[String: Any]]).map { $0["id"] as! String } == [independent] &&
      reopened.routing.snapshot()["assignments"] as? [String: String] == [second: independent],
      "source deletion retained provider routing or removed an independent copy")
    print("PASS source deletion rolls back both catalogs and removes only provider-owned routing")
    return 1
  }

  static func revisionChecks(directory: URL, profile: String) async throws -> Int {
    let secrets = MemorySecrets()
    let store = try memoryStore(directory, secrets)
    store.publishRefresh = { candidate in
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    let compiles = CompileLog()
    var beforeCompile: (() throws -> Void)?, port = 1080
    store.previewContext = { "settings/1" }
    store.compileContext = { "port \(port)" }
    store.compilePreview = {
      let settings = port
      return { config, _, _ in
        try beforeCompile?()
        let request = CompileRequest(operation: "", payload: config)
        return { compiles.add(settings); return request.payload }
      }
    }
    let first = try await store.registerProfiles(profile), second = try await store.registerProfiles("#hide-url: yes\n" + profile)
    _ = try await store.refresh(id: first)
    _ = try await store.refresh(id: second)
    func nodes() -> [(source: String, id: String, revision: String)] {
      (store.snapshot()["subscriptions"] as! [[String: Any]]).flatMap { source in
        (source["nodes"] as! [[String: Any]]).map {
          (source: source["id"] as! String, id: $0["id"] as! String, revision: $0["configurationRevision"] as! String)
        }
      }
    }
    func revision(_ source: String) -> String { nodes().first { $0.source == source }!.revision }
    // What every earlier build hashed: the whole object, routes included, written with sorted keys.
    func plain(_ source: String, _ node: String) throws -> String {
      let value: [String: Any] = ["reference": try store.outboundRef(nodeID: node),
        "routes": try store.routing.previewRoutes(subscriptionID: source) ?? [:],
        "assets": store.routing.previewAssetRevision(subscriptionID: source) ?? NSNull(),
        "ip": "inherit", "context": store.previewContext()]
      return Data(SHA256.hash(data: try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]))).base64EncodedString()
    }
    func current() throws -> Bool { try nodes().allSatisfy { try $0.revision == plain($0.source, $0.id) } }
    try expect(nodes().count >= 2 && current(), "a server without routes has another revision than earlier builds gave it")
    let route = #"{"Name":"Provider route","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["full:example.com"]}"#
    let firstBefore = revision(first), secondBefore = revision(second)
    try store.routing.importProviderOn(route, subscriptionID: first)
    try expect(try store.routing.previewRoutes(subscriptionID: first) != nil && current(),
      "a server with routes has another revision than earlier builds gave it")
    try expect(revision(first) != firstBefore && revision(second) == secondBefore,
      "a route did not change the revisions of its subscription's servers alone")
    let routeID = (store.routing.snapshot()["assignments"] as! [String: String])[first]!
    let routed = nodes().map(\.revision)
    store.previewContext = { "settings/2" }
    try expect(current() && Set(nodes().map(\.revision)).isDisjoint(with: routed), "a settings change kept a server's revision")
    print("PASS a server's revision is the digest earlier builds computed and follows its routes and the settings")

    let servers = nodes().count, routedServers = nodes().filter { $0.source == first }.count
    func expectCompiles(_ expected: Int, _ message: String) async throws {
      let before = compiles.count
      try await store.validate(store.uncheckedServers())
      try expect(compiles.count - before == expected, "\(message): \(compiles.count - before) compiles, not \(expected)")
    }
    try await expectCompiles(servers, "validation did not compile every server after a settings change")
    try await expectCompiles(0, "an unchanged catalog compiled its servers again")
    try store.routing.importProvider(route.replacingOccurrences(of: "example.com", with: "example.org"), subscriptionID: first)
    try await expectCompiles(routedServers, "a changed route did not compile its subscription's servers, or compiled the others")
    port = 1081
    try await expectCompiles(servers, "a setting that only the compile reads did not compile every server again")
    port = 1082
    beforeCompile = { beforeCompile = { beforeCompile = nil; port = 1082 }; port = 1083 }
    try await expectCompiles(servers, "a changed setting did not compile every server again")
    try expect(compiles.settings.suffix(servers).allSatisfy { $0 == 1082 },
      "a setting saved during the compiles reached some of them: \(compiles.settings.suffix(servers))")
    try await expectCompiles(0, "a server compiled under the settings it was checked for does not count")
    port = 1083
    try await expectCompiles(servers, "a setting saved during the compiles was never checked")
    try expect(!compiles.usedMainThread, "a server compiled on the main thread")
    print("PASS validation compiles a server off the main thread, again only after its secret, its routes or the settings change")

    // An edit saved while the servers compile stays, and the servers compile with it.
    let saved = try store.routing.checkpoint()
    var runs = 0
    beforeCompile = { beforeCompile = nil; _ = try store.routing.duplicate(id: routeID) }
    let proposed = try await store.validatedRouting {
      runs += 1
      _ = try store.routing.setEnabled(id: routeID, enabled: false)
    }
    func profiles() -> [[String: Any]] { store.routing.snapshot()["profiles"] as! [[String: Any]] }
    func enabled() -> Bool { profiles().first { $0["id"] as? String == routeID }?["enabled"] as? Bool == true }
    try expect(runs == 2 && profiles().count == 2 && enabled(), "a validated edit reached the routing before it was restored")
    try store.routing.restore(proposed)
    try expect(profiles().count == 2 && !enabled(), "an edit saved during the validation was lost")
    try store.routing.restore(saved)
    let kept = try store.routing.checkpoint()
    do {
      _ = try await store.validatedRouting {
        _ = try store.routing.setEnabled(id: routeID, enabled: false)
        port = 1084
        beforeCompile = { throw SubscriptionError.invalidFeed }
      }
      throw Failure(message: "a server that does not compile passed the validation")
    } catch SubscriptionError.invalidFeed { beforeCompile = nil }
    try expect(try store.routing.checkpoint() == kept, "a refused edit changed the routing")
    print("PASS a routing edit is validated beside the saved routing and keeps edits saved meanwhile")

    // The JSON editor names the revision it opened: a save during the compiles refuses its own.
    let opened = store.coordinatedRevision
    port = 1085
    beforeCompile = {
      beforeCompile = nil
      _ = try store.routing.setEnabled(id: routeID, enabled: false)
      try store.commitRoutingRevision()
    }
    do {
      _ = try await store.stageProfileSave(profileID: routeID, content: route.replacingOccurrences(of: "example.com", with: "example.net"),
        policy: nil, applyPolicyUpdate: false, jsonChanged: true, expectedRevision: opened)
      throw Failure(message: "a stale JSON save passed over the save made during its compiles")
    } catch RoutingStoreError.policy(let error) {
      try expect(error.code == "policy_revision_conflict", "a stale JSON save failed with \(error.code)")
    }
    try expect(!enabled() && !store.routing.profileWorkingJSON(id: routeID).contains("example.net"),
      "a stale JSON save changed the routing")
    print("PASS a JSON save made for an older revision is refused after its compiles")

    // The first refresh after a launch pairs the old servers by their secrets and compiles every server, each with the
    // inbound credentials: one Keychain query for each secret.
    let reopened = try memoryStore(directory, secrets)
    reopened.publishRefresh = { candidate in
      _ = try reopened.beginPublication(candidate)
      try reopened.finishPublication(candidate)
    }
    let inbound = try reopened.storeInboundCredentials(username: "user", password: "password")
    let before = compiles.count
    reopened.compilePreview = { [unowned reopened] in
      let credentials = reopened.rememberedInboundCredentials()
      return { config, _, _ in
        _ = try credentials(inbound)
        let request = CompileRequest(operation: "", payload: config)
        return { compiles.add(0); return request.payload }
      }
    }
    let old = try nodes().map { try store.outboundRef(nodeID: $0.id) }
    secrets.queries = [:]
    _ = try await reopened.refresh(id: first)
    try expect(compiles.count - before == servers, "the first refresh compiled \(compiles.count - before) servers, not \(servers)")
    try expect((old + [inbound]).allSatisfy { secrets.queries[$0] == 1 },
      "a refresh queried a secret more than once: \((old + [inbound]).map { secrets.queries[$0] ?? 0 })")
    print("PASS a refresh reads each server's secret and the inbound credentials with one Keychain query")
    return 4
  }

  static func reclamationChecks(directory: URL) throws -> Int {
    let routes = try RoutingStore(directory: directory)
    let content = #"{"Name":"Retained route","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["full:example.com"]}"#
    try routes.importProviderOn(content, subscriptionID: "source")
    let current = try routes.runtimeRevision(subscriptionID: "source")!
    let assets = directory.appendingPathComponent("Assets"), revisions = directory.appendingPathComponent("Revisions")
    let assetNames = (0..<4).map { _ in UUID().uuidString.lowercased() }
    for name in assetNames + ["unrelated", ".staging-test"] {
      try FileManager.default.createDirectory(at: assets.appendingPathComponent(name), withIntermediateDirectories: true)
    }
    var checkpoint = try JSONSerialization.jsonObject(with: routes.checkpoint()) as! [String: Any]
    var profiles = checkpoint["profiles"] as! [[String: Any]]
    profiles[0]["assetRevision"] = assetNames[0]
    profiles[0]["originalAssetRevision"] = assetNames[1]
    checkpoint["profiles"] = profiles
    try routes.restore(JSONSerialization.data(withJSONObject: checkpoint))
    let savedPlan = "route-model-" + String(repeating: "1", count: 64) + ".json"
    let obsolete = "route-model-" + String(repeating: "2", count: 64) + ".json"
    for name in [savedPlan, obsolete, "unrelated.json"] {
      try Data("{}".utf8).write(to: revisions.appendingPathComponent(name))
    }
    let link = assets.appendingPathComponent(UUID().uuidString.lowercased())
    try FileManager.default.createSymbolicLink(at: link, withDestinationURL: assets.appendingPathComponent("unrelated"))
    try routes.reclaimUnusedFiles(routeNames: [savedPlan], assetRevisions: [assetNames[2]])
    try expect(!FileManager.default.fileExists(atPath: assets.appendingPathComponent(assetNames[3]).path) &&
      !FileManager.default.fileExists(atPath: revisions.appendingPathComponent(obsolete).path), "obsolete revisions were retained")
    for url in assetNames.prefix(3).map({ assets.appendingPathComponent($0) }) +
      [assets.appendingPathComponent("unrelated"), assets.appendingPathComponent(".staging-test"), link,
       revisions.appendingPathComponent(savedPlan), revisions.appendingPathComponent(current.name), revisions.appendingPathComponent("unrelated.json")] {
      try expect(FileManager.default.fileExists(atPath: url.path), "reclamation removed a live, pending or unrelated file")
    }
    print("PASS routing file reclamation preserves catalog originals, saved plans and unrelated files")
    return 1
  }

  static func safetyChecks() throws -> Int {
    var now = Date(timeIntervalSince1970: 1000)
    var nonce: UInt8 = 0
    let vault = SubscriptionApprovalChallengeVault(lifetime: 300, now: { now }, randomBytes: { count in
      nonce += 1; return Data(repeating: nonce, count: count)
    })
    let requirement = SubscriptionApprovalRequirement(riskCodes: [.cleartextHTTP, .loopbackTarget], candidateChain: ["target"])
    let token = try vault.issue(subscriptionID: "a", requirement: requirement).challenge
    try rejects { _ = try vault.consume(token, subscriptionID: "b") }
    let consumed = try vault.consume(token, subscriptionID: "a")
    try expect(consumed.chain == ["target"] && !consumed.explicitImport, "wrong-subscription attempt consumed valid token")
    try rejects { _ = try vault.consume(token, subscriptionID: "a") }
    // The approval of an import's fetch finishes that import (D-6).
    let importing = try vault.issue(subscriptionID: "a", requirement: requirement, explicitImport: true).challenge
    try expect(try vault.consume(importing, subscriptionID: "a").explicitImport, "an approval lost the import that asked for it")
    let expired = try vault.issue(subscriptionID: "a", requirement: requirement).challenge
    now = now.addingTimeInterval(300)
    try rejects { _ = try vault.consume(expired, subscriptionID: "a") }
    // Expired challenge must have been removed: rewinding time cannot resurrect it.
    now = now.addingTimeInterval(-1)
    try rejects { _ = try vault.consume(expired, subscriptionID: "a") }
    now = now.addingTimeInterval(1)
    let old = try vault.issue(subscriptionID: "a", requirement: requirement).challenge
    let replacement = try vault.issue(subscriptionID: "a", requirement: requirement).challenge
    try rejects { _ = try vault.consume(old, subscriptionID: "a") }
    vault.invalidate(subscriptionID: "a")
    try rejects { _ = try vault.consume(replacement, subscriptionID: "a") }
    // Replay the shared Rust approval_eligibility.json fixture through live Rust FFI and the Apple vault.
    let fixtureURL = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
      .appendingPathComponent("native/elarni-domain/tests/fixtures/approval_eligibility.json")
    let fixtureObject = try JSONSerialization.jsonObject(with: Data(contentsOf: fixtureURL)) as! [String: Any]
    try expect(fixtureObject["operation"] as? String == "approvalEligibility", "approval fixture operation mismatch")
    let fixtureCases = fixtureObject["cases"] as! [[String: Any]]
    try expect(fixtureCases.count >= 20, "approval fixture has too few cases")
    let allowedKeys: Set<String> = ["hasEntry", "tokenMatches", "subjectMatches", "formatMatches", "revisionMatches", "now", "expiresAt", "strictExpiry", "clearOnMismatch"]
    var appleCasesReplayed = 0
    for item in fixtureCases {
      let name = item["name"] as! String
      let payload = item["payload"] as! [String: Any]
      let expected = item["response"] as! [String: Any]
      let live = try RoutingDomainDecoder.request("approvalEligibility", payload: payload)
      try expect(live["allowed"] as? Bool == expected["allowed"] as? Bool && live["consume"] as? Bool == expected["consume"] as? Bool && (live["reason"] as? String) == (expected["reason"] as? String),
        "live approvalEligibility diverged on '\(name)': \(live) vs \(expected)")
      guard payload["strictExpiry"] as? Bool == true, payload["clearOnMismatch"] as? Bool == false,
            payload["tokenMatches"] as? Bool ?? true, payload["formatMatches"] as? Bool ?? true, payload["revisionMatches"] as? Bool ?? true else { continue }
      appleCasesReplayed += 1
      let hasEntry = payload["hasEntry"] as! Bool
      let expiresAt = payload["expiresAt"] as? Double ?? 1300.0
      var clock = Date(timeIntervalSince1970: expiresAt - 300.0)
      var lastPayload: [String: Any]?
      let secretChain = ["secret-apple-chain"]
      var issuedToken = ""
      let parityVault = SubscriptionApprovalChallengeVault(lifetime: 300, now: { clock }, randomBytes: { Data(repeating: 7, count: $0) }, eligibility: { request in
        try expect(Set(request.keys).isSubset(of: allowedKeys), "secret or unknown key in '\(name)'")
        let text = String(decoding: try JSONSerialization.data(withJSONObject: request), as: UTF8.self)
        try expect(!text.contains("secret-apple-chain") && (issuedToken.isEmpty || !text.contains(issuedToken)), "secret leaked in '\(name)'")
        lastPayload = request
        return try RoutingDomainDecoder.request("approvalEligibility", payload: request)
      })
      if hasEntry {
        issuedToken = try parityVault.issue(subscriptionID: "sub-a", requirement: SubscriptionApprovalRequirement(riskCodes: [.cleartextHTTP], candidateChain: secretChain)).challenge
      }
      let targetSub = (payload["subjectMatches"] as! Bool) ? "sub-a" : "sub-b"
      clock = Date(timeIntervalSince1970: payload["now"] as! Double)
      if expected["allowed"] as? Bool == true {
        try expect(try parityVault.consume(issuedToken, subscriptionID: targetSub).chain == secretChain && lastPayload?["hasEntry"] as? Bool == true, "valid consume failed in '\(name)'")
        try rejects { _ = try parityVault.consume(issuedToken, subscriptionID: targetSub) }
        try expect(lastPayload?["hasEntry"] as? Bool == false, "replay did not observe missing entry in '\(name)'")
      } else {
        try rejects { _ = try parityVault.consume(hasEntry ? issuedToken : "missing-token", subscriptionID: targetSub) }
        if hasEntry {
          clock = Date(timeIntervalSince1970: expiresAt - 1.0)
          if expected["consume"] as? Bool == true {
            try rejects { _ = try parityVault.consume(issuedToken, subscriptionID: "sub-a") }
            try expect(lastPayload?["hasEntry"] as? Bool == false, "consumed entry survived in '\(name)'")
          } else {
            try expect(try parityVault.consume(issuedToken, subscriptionID: "sub-a").chain == secretChain, "non-consumed entry was lost in '\(name)'")
          }
        }
      }
    }
    try expect(appleCasesReplayed >= 7, "expected at least 7 Apple parity cases, got \(appleCasesReplayed)")
    // The chain is fingerprints: the review showed each as "Invalid destination". It shows the
    // origins the core names beside them, and never a path or credentials.
    let shown = try vault.issue(subscriptionID: "c", requirement: SubscriptionApprovalRequirement(riskCodes: [.privateTarget],
      candidateChain: ["677336c4661eda0143352dd16adce73d", "764b010402df57e78454a8ed31facc3d", "0f3a"],
      destinations: ["https://[2001:db8::1]:8443/secret-token", "http://user:pass@feed.example/path?key=1", "not a url"])).destinations
    try expect(shown == ["https://[2001:db8::1]:8443", "http://feed.example", "Invalid destination"], "approval destinations were \(shown)")
    // The core names a connect address after an arrow: the review showed such an origin as "Invalid destination".
    let connected = try vault.issue(subscriptionID: "e", requirement: SubscriptionApprovalRequirement(riskCodes: [.privateTarget],
      candidateChain: ["a", "b", "c"],
      destinations: ["https://feed.example:8443 → 10.0.0.5", "http://[2001:db8::1]:8080", "not a url"])).destinations
    try expect(connected == ["https://feed.example:8443 → 10.0.0.5", "http://[2001:db8::1]:8080", "Invalid destination"],
      "approval destinations with a connect address were \(connected)")
    try expect(try vault.issue(subscriptionID: "d", requirement: requirement).destinations.isEmpty, "a fingerprint was shown as a destination")
    print("PASS subscription challenges are scoped single-use expiring and invalidated")
    return 1
  }

  /// Counts compiles, which run on any thread.
  final class CompileLog: @unchecked Sendable {
    private let lock = NSLock()
    private var ports: [Int] = [], main = false
    var count: Int { settings.count }
    var settings: [Int] { lock.withLock { ports } }
    var usedMainThread: Bool { lock.withLock { main } }
    func add(_ port: Int) { lock.withLock { ports.append(port); main = main || Thread.isMainThread } }
  }

  /// The files below `directory` that a device backup holds and that show one of `names`, as text or inside base64.
  /// Routing/Revisions and Routing/Assets are left out of backups.
  static func readable(_ names: [String], in directory: URL) throws -> [String] {
    let traces = names.flatMap { name -> [Data] in
      [Data(name.utf8)] + (0..<3).map { shift in
        // Whole groups of three bytes only: the ones at the edges depend on the text around the name.
        let inner = Data(name.utf8).dropFirst(shift)
        return Data(Data(inner.prefix(inner.count / 3 * 3)).base64EncodedString().utf8)
      }
    }
    let files = FileManager.default.enumerator(at: directory, includingPropertiesForKeys: [.isRegularFileKey])!
    return try files.compactMap { $0 as? URL }.filter { file in
      guard !file.pathComponents.contains("Revisions"), !file.pathComponents.contains("Assets"),
            try file.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else { return false }
      let data = try Data(contentsOf: file)
      return traces.contains { data.range(of: $0) != nil }
    }.map(\.lastPathComponent).sorted()
  }

  /// What can go wrong with the sealed catalog, its journal and the routing file:
  /// - an older version's plain files: some or all of them still plain after a crash, a full disk, copies set aside,
  ///   the rest of a cut write, an update that waited for its journal's removal;
  /// - the key: a locked Keychain, no key (another device's backup), a key that another process added first;
  /// - the file: damaged, cut, or saved by a newer version.
  static func catalogSealChecks(directory: URL) async throws -> Int {
    var passed = 0
    func check(_ name: String, _ body: () async throws -> Void) async throws {
      currentCheck = "catalog seal: \(name)"
      try await body()
      passed += 1
      print("PASS catalog seal: \(name)")
    }
    let files = FileManager.default
    let names = ["HiddenServerName", "HiddenRouteName"]
    let saved = ["routing/routing-v1.json", "subscriptions-v1.json", "refresh-transaction-v1.json"]
    let keyItem = "true:\(CatalogSeal.keyRef)"
    func open(_ root: URL, _ access: SubscriptionSecretAccess) throws -> SubscriptionStore {
      let store = try SubscriptionStore(directory: root,
        routing: RoutingStore(directory: root.appendingPathComponent("routing"), secretAccess: access), secretAccess: access)
      store.publishRefresh = { [weak store] candidate in
        guard let store else { throw Failure(message: "store released") }
        _ = try store.beginPublication(candidate)
        try store.finishPublication(candidate)
      }
      return store
    }
    func servers(_ store: SubscriptionStore) -> [String] {
      (store.snapshot()["subscriptions"] as? [[String: Any]] ?? []).flatMap { $0["nodes"] as? [[String: Any]] ?? [] }
        .compactMap { $0["name"] as? String }
    }
    func routes(_ store: SubscriptionStore) -> [String] {
      (store.routing.snapshot()["profiles"] as? [[String: Any]] ?? []).compactMap { $0["name"] as? String }
    }
    func bytes(_ root: URL) throws -> [String: Data] {
      try saved.reduce(into: [:]) { $0[$1] = files.fileExists(atPath: root.appendingPathComponent($1).path)
        ? try Data(contentsOf: root.appendingPathComponent($1)) : nil }
    }
    func aside(_ root: URL, _ file: String) throws -> [URL] {
      let url = root.appendingPathComponent(file), stem = url.deletingPathExtension().lastPathComponent
      return try files.contentsOfDirectory(at: url.deletingLastPathComponent(), includingPropertiesForKeys: nil)
        .filter { $0.lastPathComponent.hasPrefix(stem + ".unreadable-") }
    }
    func failure(_ root: URL, _ access: SubscriptionSecretAccess) -> StorageFailure? {
      do { _ = try open(root, access); return nil } catch { return StorageFailure(error) }
    }
    /// A copy of `source` whose files, except the `sealed` ones, are as a version without the encryption left them.
    func copy(_ source: URL, _ name: String, _ secrets: MemorySecrets, sealed: Set<String> = []) throws -> URL {
      let root = directory.appendingPathComponent(name)
      try files.copyItem(at: source, to: root)
      for file in saved where !sealed.contains(file) {
        let url = root.appendingPathComponent(file)
        if let plain = try CatalogSeal(secrets.plainAccess()).read(url) { try plain.data.write(to: url) }
      }
      return root
    }
    func beforeUpdate(_ secrets: MemorySecrets) -> MemorySecrets {
      let old = MemorySecrets(); old.values = secrets.values; old.values[keyItem] = nil; return old
    }

    // A catalog with a server, a routing profile and the journal of an edit that was cut off.
    let live = directory.appendingPathComponent("live"), device = MemorySecrets()
    var added: [NSDictionary] = []
    var recording = device.plainAccess()
    let add = recording.add
    recording.add = { query, output in added.append(query as NSDictionary); return add(query, output) }
    let store = try open(live, recording)
    let id = try await store.registerProfiles("socks://127.0.0.1:1080#HiddenServerName")
    _ = try await store.refresh(id: id)
    _ = try store.routing.importContent(#"{"Name":"HiddenRouteName"}"#, selectedSubscriptionID: nil)
    let quiet = directory.appendingPathComponent("quiet")
    try files.copyItem(at: live, to: quiet)
    try store.beginRoutingPublication()

    try await check("no file shows the servers, and the key stays on this device") {
      let present = try bytes(live)
      try expect(present.count == 3, "expected the catalog, its journal and the routing file: \(present.keys)")
      let shown = try readable(names, in: live)
      try expect(shown.isEmpty, "a backup shows the catalog in \(shown)")
      let keys = added.filter { $0[kSecAttrAccount] as? String == CatalogSeal.keyRef }
      try expect(keys.count == 1 && (keys[0][kSecValueData] as? Data)?.count == 32
        && keys[0][kSecAttrAccessible] as? String == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String
        && keys[0][kSecAttrSynchronizable] as? Bool == false && keys[0][kSecUseDataProtectionKeychain] as? Bool == true,
        "the catalog key is not a single item that stays on this device")
      // 0.8.0 opens the routing file first, takes the version for a newer one's, and so offers no reset.
      for (file, data) in present {
        let top = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        try expect(top?["schemaVersion"] as? Int == 3 && (top?["subscriptions"] as? [Any])?.isEmpty == true
          && (top?["profiles"] as? [Any])?.isEmpty == true && (top?["assignments"] as? [String: Any])?.isEmpty == true,
          "\(file) does not tell 0.8.0 that a newer version saved it")
      }
    }

    try await check("plain files are sealed at the next start, whichever a crash left") {
      for mask in 0..<8 {
        let sealed = Set(saved.enumerated().filter { mask & (1 << $0.offset) != 0 }.map(\.element))
        let keychain = sealed.isEmpty ? beforeUpdate(device) : device
        let root = try copy(live, "crash-\(mask)", device, sealed: sealed)
        try expect(try readable(names, in: root).count == 3 - sealed.count, "the fixture is not plain: \(mask)")
        for round in 1...2 {
          let opened = try open(root, keychain.plainAccess())
          try expect(servers(opened) == ["HiddenServerName"] && routes(opened) == ["HiddenRouteName"] && !opened.startedEmpty,
            "start \(round) after a crash (\(mask)) lost data")
          try expect(try readable(names, in: root).isEmpty, "start \(round) after a crash (\(mask)) left a plain file")
          try expect(!files.fileExists(atPath: root.appendingPathComponent(saved[2]).path), "the journal stayed (\(mask))")
        }
      }
    }

    try await check("plain copies set aside are sealed and the rest of a cut write goes") {
      let root = try copy(quiet, "leftovers", device), keychain = beforeUpdate(device)
      let text = Data("{ cut HiddenServerName".utf8)
      let old = [root.appendingPathComponent("subscriptions-v1.unreadable-20261101T000000Z.json"),
                 root.appendingPathComponent("refresh-transaction-v1.unreadable-20261101T000000Z.json"),
                 root.appendingPathComponent("routing/routing-v1.unreadable-20261101T000000Z-2.json")]
      let cut = [root.appendingPathComponent("subscriptions-v1.json.sb-0a1b2c3d-AbCdEf"),
                 root.appendingPathComponent("routing/.dat.nosync0a1b.AbCdEf")]
      for file in old + cut { try text.write(to: file) }
      for file in cut { try files.setAttributes([.modificationDate: Date(timeIntervalSinceNow: -120)], ofItemAtPath: file.path) }
      let running = root.appendingPathComponent("subscriptions-v1.json.sb-0a1b2c3d-GhIjKl")
      try Data("being written".utf8).write(to: running)
      for _ in 1...2 { _ = try open(root, keychain.plainAccess()) }
      try expect(try readable(names, in: root).isEmpty, "a leftover still shows the servers")
      try expect(!cut.contains { files.fileExists(atPath: $0.path) } && files.fileExists(atPath: running.path),
        "the rest of a cut write stayed, or one that may still run was removed")
      for file in old {
        try expect(try CatalogSeal(keychain.plainAccess()).read(file)?.data == text, "a copy set aside changed: \(file.lastPathComponent)")
      }
    }

    try await check("a full disk loses nothing and the next start seals") {
      let root = try copy(quiet, "full", device), keychain = beforeUpdate(device), before = try bytes(root)
      let folders = [root, root.appendingPathComponent("routing")]
      // No file can be made in a folder without write permission, as on a full disk.
      for folder in folders { try files.setAttributes([.posixPermissions: 0o500], ofItemAtPath: folder.path) }
      defer { for folder in folders { try? files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path) } }
      let opened = try open(root, keychain.plainAccess())
      try expect(servers(opened) == ["HiddenServerName"] && routes(opened) == ["HiddenRouteName"], "a full disk hid the servers")
      try expect(try bytes(root) == before, "a full disk changed a file")
      for folder in folders { try files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path) }
      let later = try open(root, keychain.plainAccess())
      try expect(servers(later) == ["HiddenServerName"] && routes(later) == ["HiddenRouteName"], "the servers did not outlast a full disk")
      try expect(try readable(names, in: root).isEmpty, "the start after a full disk sealed nothing")
    }

    try await check("a locked Keychain is no empty catalog and changes no file") {
      for (source, plain) in [(live, false), (quiet, false), (live, true), (quiet, true)] {
        let keychain = plain ? beforeUpdate(device) : device
        let root = try copy(source, "locked-\(source.lastPathComponent)-\(plain)", device, sealed: plain ? [] : Set(saved))
        let before = try bytes(root)
        keychain.locked = true
        defer { keychain.locked = false }
        do {
          let opened = try open(root, keychain.plainAccess())
          try expect(plain && servers(opened) == ["HiddenServerName"], "a locked Keychain opened a catalog without its servers")
          try rejects { _ = try opened.rename(id: id, name: "Renamed") }
        } catch let error where !(error is Failure) {
          try expect(StorageFailure(error).code == StorageFailure.unavailable, "a locked Keychain is reported as \(StorageFailure(error).code)")
        }
        try expect(try bytes(root) == before, "a locked Keychain changed a file (\(root.lastPathComponent))")
        try expect(try saved.allSatisfy { try aside(root, $0).isEmpty }, "a locked Keychain set a file aside")
        keychain.locked = false
        let opened = try open(root, keychain.plainAccess())
        try expect(servers(opened) == ["HiddenServerName"] && routes(opened) == ["HiddenRouteName"], "the servers did not outlast the lock")
        try expect(try readable(names, in: root).isEmpty, "the start after the lock sealed nothing")
      }
    }

    try await check("a backup on another device starts empty, works, and deletes nothing") {
      let root = try copy(live, "other-device", device, sealed: Set(saved)), before = try bytes(root)
      let other = MemorySecrets()
      let opened = try open(root, other.plainAccess())
      try expect(servers(opened).isEmpty && routes(opened).isEmpty && opened.startedEmpty, "another device's catalog did not start empty")
      try expect(!opened.runtimeReconciliationRequired && opened.selectedNodeID() == nil, "the empty catalog waits for something")
      for file in saved {
        let kept = try aside(root, file)
        try expect(try kept.count == 1 && Data(contentsOf: kept[0]) == before[file], "another device's \(file) was not kept")
      }
      let next = try await opened.registerProfiles("socks://127.0.0.1:1081#NewServer")
      _ = try await opened.refresh(id: next)
      _ = try opened.routing.importContent(#"{"Name":"NewRoute"}"#, selectedSubscriptionID: nil)
      let again = try open(root, other.plainAccess())
      try expect(servers(again) == ["NewServer"] && routes(again) == ["NewRoute"] && !again.startedEmpty,
        "the new device's catalog did not open again")
      // Only some files had moved when the first start there was cut off, and a new key exists by then.
      let halfway = try copy(live, "other-device-halfway", device, sealed: Set(saved)), third = MemorySecrets()
      _ = try RoutingStore(directory: halfway.appendingPathComponent("routing"), secretAccess: third.plainAccess())
      let resumed = try open(halfway, third.plainAccess())
      try expect(servers(resumed).isEmpty && resumed.startedEmpty, "a cut first start on another device did not go on")
    }

    try await check("a plain journal beside another device's catalog is kept, not replayed") {
      // The backup was made after a first start with the encryption that was cut off before it came to the journal.
      let root = try copy(live, "other-device-plain-journal", device, sealed: [saved[0], saved[1]]), before = try bytes(root)
      let other = MemorySecrets()
      for round in 1...2 {
        let opened = try open(root, other.plainAccess())
        try expect(servers(opened).isEmpty && routes(opened).isEmpty && !opened.runtimeReconciliationRequired,
          "start \(round) brought another device's servers back from the journal")
        try expect(try readable(names, in: root).isEmpty, "start \(round) left the journal plain")
      }
      let catalogs = try aside(root, saved[1]), journals = try aside(root, saved[2])
      try expect(try catalogs.count == 1 && Data(contentsOf: catalogs[0]) == before[saved[1]], "another device's catalog was not kept")
      try expect(try journals.count == 1 && CatalogSeal(other.plainAccess()).read(journals[0])?.data == before[saved[2]],
        "the journal beside another device's catalog was not kept")
    }

    try await check("plain copies set aside are sealed by one start also where no file is left beside them") {
      let root = directory.appendingPathComponent("only-copies"), text = Data("{ cut HiddenServerName".utf8)
      try files.createDirectory(at: root.appendingPathComponent("routing"), withIntermediateDirectories: true)
      let copies = saved.map { root.appendingPathComponent($0.replacingOccurrences(of: ".json", with: ".unreadable-20261101T000000Z.json")) }
      for file in copies { try text.write(to: file) }
      let keychain = MemorySecrets()
      _ = try open(root, keychain.plainAccess())
      try expect(try readable(names, in: root).isEmpty, "plain copies stayed: \(try readable(names, in: root))")
      try expect(try copies.allSatisfy { try CatalogSeal(keychain.plainAccess()).read($0)?.data == text }, "a copy set aside changed")
    }

    try await check("a damaged file is reported, kept, and costs only itself") {
      for file in saved {
        for cut in [false, true] {
          let root = try copy(live, "damaged-\(saved.firstIndex(of: file)!)-\(cut)", device, sealed: Set(saved)), url = root.appendingPathComponent(file)
          var bad = try Data(contentsOf: url)
          if cut { bad = bad.prefix(bad.count / 2) } else {
            var top = try JSONSerialization.jsonObject(with: bad) as! [String: Any]
            var box = Data(base64Encoded: top["sealed"] as! String)!
            box[box.count / 2] ^= 1
            top["sealed"] = box.base64EncodedString()
            bad = try JSONSerialization.data(withJSONObject: top)
          }
          try bad.write(to: url)
          try expect(failure(root, device.plainAccess())?.code == StorageFailure.corrupt, "a damaged \(file) is not storage_corrupt")
          try expect(try Data(contentsOf: url) == bad, "opening changed a damaged \(file)")
          let storage = CatalogStorage(directory: root, routingDirectory: root.appendingPathComponent("routing"), secretAccess: device.plainAccess())
          _ = try storage.reset { _ = try open(root, device.plainAccess()) }
          try expect(try saved.map { try aside(root, $0).count } == saved.map { $0 == file ? 1 : 0 }
            || file == saved[1], "a reset set aside more than \(file)")
          let opened = try open(root, device.plainAccess())
          try expect(!opened.startedEmpty && (file == saved[1] || servers(opened) == ["HiddenServerName"]),
            "a damaged \(file) cost the servers")
          try expect(try readable(names, in: root).isEmpty, "a reset left a plain file")
        }
      }
    }

    try await check("a file of a newer version stays as it is") {
      for file in saved {
        let root = try copy(live, "newer-\(saved.firstIndex(of: file)!)", device, sealed: Set(saved)), url = root.appendingPathComponent(file)
        var top = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        top["schemaVersion"] = 4
        try JSONSerialization.data(withJSONObject: top).write(to: url)
        let before = try bytes(root), found = failure(root, device.plainAccess())
        try expect(found?.code == StorageFailure.unsupportedVersion && found?.resettable == false, "a newer \(file) is \(found?.code ?? "opened")")
        try expect(try bytes(root) == before, "a newer \(file) was changed")
      }
    }

    try await check("an update finished before its journal went is not undone by the first sealed start") {
      let root = try copy(quiet, "acknowledged-source", device, sealed: Set(saved))
      let updated = try open(root, device.plainAccess())
      updated.onTransactionPhase = { if $0 == "afterAcknowledge" { throw SimulatedCrashError(phase: $0) } }
      let second = try await updated.registerProfiles("socks://127.0.0.1:1082#Second")
      do { _ = try await updated.refresh(id: second); throw Failure(message: "the simulated crash did not fire") } catch is SimulatedCrashError {}
      let plain = try copy(root, "acknowledged", device)
      let journal = try JSONSerialization.jsonObject(with: Data(contentsOf: plain.appendingPathComponent(saved[2]))) as! [String: Any]
      let digest = SHA256.hash(data: try Data(contentsOf: plain.appendingPathComponent(saved[1]))).map { String(format: "%02x", $0) }.joined()
      try expect(journal["committedSubscriptionsDigest"] as? String == digest, "the journal's digest is not the one older versions write")
      let opened = try open(plain, beforeUpdate(device).plainAccess())
      try expect(servers(opened) == ["HiddenServerName", "Second"] && !opened.runtimeReconciliationRequired, "a finished update was undone")
    }

    try await check("a key that another process added first is used, not replaced") {
      let root = directory.appendingPathComponent("race"), secrets = MemorySecrets(), first = Data(repeating: 9, count: 32)
      var access = secrets.plainAccess()
      let add = access.add
      access.add = { query, output in
        if (query as NSDictionary)[kSecAttrAccount] as? String == CatalogSeal.keyRef { secrets.values[keyItem] = first }
        return add(query, output)
      }
      _ = try open(root, access).register(urlText: "https://example.org/race")
      try expect(secrets.values[keyItem] == first, "the other process's key was replaced")
      let again = try open(root, secrets.plainAccess())
      try expect((again.snapshot()["subscriptions"] as? [Any])?.count == 1, "the catalog was sealed with another key")
    }
    return passed
  }

  final class MemorySecrets {
    var values: [String: Data] = [:]
    var queries: [String: Int] = [:]
    var failApprovalWrites = false
    var locked = false
    var reads = 0
    func key(_ query: CFDictionary) -> String {
      let query = query as NSDictionary
      return "\(query[kSecUseDataProtectionKeychain] as? Bool ?? false):\(query[kSecAttrAccount] as! String)"
    }
    func data(_ ref: String) -> Data? { values["true:\(ref)"] }
    func access() -> SubscriptionSecretAccess { plainAccess().withCatalogKey() }
    /// Without the catalog key every check has.
    func plainAccess() -> SubscriptionSecretAccess {
      SubscriptionSecretAccess(add: { query, _ in
        if self.locked { return errSecInteractionNotAllowed }
        let key = self.key(query)
        if self.failApprovalWrites && key.hasSuffix("safety-approvals") { return errSecAuthFailed }
        guard self.values[key] == nil else { return errSecDuplicateItem }
        self.values[key] = (query as NSDictionary)[kSecValueData] as? Data
        return errSecSuccess
      }, copy: { query, output in
        self.reads += 1
        self.queries[(query as NSDictionary)[kSecAttrAccount] as! String, default: 0] += 1
        if self.locked { return errSecInteractionNotAllowed }
        guard let value = self.values[self.key(query)] else { return errSecItemNotFound }
        output?.pointee = value as CFData
        return errSecSuccess
      }, update: { query, attributes in
        if self.locked { return errSecInteractionNotAllowed }
        let key = self.key(query)
        if self.failApprovalWrites && key.hasSuffix("safety-approvals") { return errSecAuthFailed }
        guard self.values[key] != nil else { return errSecItemNotFound }
        self.values[key] = (attributes as NSDictionary)[kSecValueData] as? Data
        return errSecSuccess
      }, delete: { query in
        if self.locked { return errSecInteractionNotAllowed }
        return self.values.removeValue(forKey: self.key(query)) == nil ? errSecItemNotFound : errSecSuccess
      }, accessGroup: { "TEST.com.elarni.mac.shared" })
    }
  }

  static func backupChecks(vless: String, telegram: String, clash: String, fixture: URL) async throws -> Int {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-backup-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let secrets = MemorySecrets()
    func open() throws -> SubscriptionStore {
      let store = try memoryStore(directory, secrets)
      store.publishRefresh = { [weak store] candidate in
        guard let store else { throw SubscriptionError.invalidState }
        _ = try store.beginPublication(candidate)
        try store.finishPublication(candidate)
      }
      return store
    }
    let store = try open()
    let localID = try await store.registerProfiles(vless + "\n" + telegram)
    _ = try await store.refresh(id: localID)
    let clashID = try await store.registerProfiles(clash)
    _ = try await store.refresh(id: clashID)
    let groups = store.snapshot()["subscriptions"] as! [[String: Any]]
    // The Clash import joins the local group.
    let clashNode = (groups[0]["nodes"] as! [[String: Any]]).first { ($0["groups"] as! [[String: Any]]).isEmpty == false }!["id"] as! String
    try store.commitSelection(nodeID: clashNode)
    _ = try await store.selectProfileGroup(nodeID: clashNode, group: "PROXY", choice: "two")
    _ = try await store.setNodeIPPreference(nodeID: clashNode, preference: "ipv6")
    let remoteID = try store.register(urlText: fixture.appendingPathComponent("feed").absoluteString)
    // A subscription never refreshed is left out and named, and the rest is saved.
    let partial = try store.backupCatalog()
    let remoteName = (store.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == remoteID }!["name"] as! String
    try expect(partial.excluded == [["name": remoteName, "reason": "sharing_refresh_required"]] &&
      (partial.document["subscriptions"] as! [[String: Any]]).map { $0["id"] as! String } == [groups[0]["id"] as! String] &&
      partial.document["selectedNodeId"] as? String == clashNode &&
      !String(decoding: try JSONSerialization.data(withJSONObject: partial.document), as: UTF8.self).contains(remoteID),
      "an unrefreshed subscription was not left out of the backup on its own")
    var operation = try await store.refresh(id: remoteID)
    for _ in 0..<8 {
      guard let challenge = operation.warning?.challenge else { break }
      operation = try await store.refresh(id: remoteID, challenge: challenge)
    }
    try expect(operation.warning == nil, "backup fixture approvals did not converge")
    let saved = try store.backupCatalog()
    try expect(saved.excluded.isEmpty, "a refreshed catalog left a subscription out of its backup")
    let backup = saved.document
    let previous = store.snapshot() as NSDictionary
    let routes = store.routing.snapshot() as NSDictionary
    let oldSecrets = secrets.values
    _ = try await store.beginBackupRestore(backup)
    try expect(store.publicationInProgress && store.selectedNodeID() != clashNode, "restore did not stage fresh identities")
    try store.rollbackPublication()
    try expect((store.snapshot() as NSDictionary).isEqual(previous) &&
      (store.routing.snapshot() as NSDictionary).isEqual(routes) && secrets.values == oldSecrets,
      "backup rollback changed existing catalog, routes or secrets")
    _ = try await store.beginBackupRestore(backup)
    let recovered = try open()
    try expect(!recovered.publicationInProgress && (recovered.snapshot() as NSDictionary).isEqual(previous) &&
      (recovered.routing.snapshot() as NSDictionary).isEqual(routes) && secrets.values == oldSecrets,
      "interrupted backup restore was not recovered")
    print("PASS backup rollback and relaunch preserve catalog routing selection and secrets")

    try expect(recovered.runtimeReconciliationRequired, "interrupted restore forgot saved-plan reconciliation")
    try await rejectsAsync { _ = try await recovered.beginBackupRestore(backup) }
    try recovered.finishRuntimeReconciliation()
    _ = try await recovered.beginBackupRestore(backup)
    try recovered.finishBackupRestore()
    let restored = recovered.snapshot()["subscriptions"] as! [[String: Any]]
    try expect(restored.count == 2 && !secrets.values.keys.contains(where: { oldSecrets[$0] != nil }), "restore kept obsolete secrets")
    let restoredClash = (restored[0]["nodes"] as! [[String: Any]]).filter { ($0["groups"] as! [[String: Any]]).isEmpty == false }
    try expect(restoredClash[0]["ipPreference"] as? String == "ipv6", "backup lost IP preference")
    let restoredNodeID = restoredClash[0]["id"] as! String
    _ = try await recovered.refresh(id: restored[0]["id"] as! String)
    try expect(try recovered.ipPreference(nodeID: restoredNodeID) == "ipv6", "restored refresh lost IP preference")
    _ = try await recovered.setNodeIPPreference(nodeID: restoredNodeID, preference: nil)
    _ = try await recovered.refresh(id: restored[0]["id"] as! String)
    try expect(try recovered.ipPreference(nodeID: restoredNodeID) == nil, "refresh resurrected cleared IP preference")
    try expect((restoredClash[0]["groups"] as! [[String: Any]])[0]["selected"] as? String == "two" &&
      recovered.selectedNodeID() == restoredClash[0]["id"] as? String, "backup lost group choice or selection")
    try expect((recovered.routing.snapshot()["profiles"] as! [[String: Any]]).count ==
      (routes["profiles"] as! [[String: Any]]).count, "backup lost routing profiles")
    let restoredRemote = restored[1]["id"] as! String
    try expect((recovered.routing.snapshot()["assignments"] as! [String: String])[restoredRemote] != nil, "routing assignment was not remapped")
    let refresh = try await recovered.refresh(id: restoredRemote)
    try expect(refresh.warning != nil, "restore reused a source trust approval")
    let mixedID = restored[0]["id"] as! String
    _ = try await recovered.refresh(id: mixedID)
    let mixed = (recovered.snapshot()["subscriptions"] as! [[String: Any]])[0]["nodes"] as! [[String: Any]]
    try expect(mixed.count == 3 && recovered.telegramURL(nodeID: mixed[1]["id"] as! String).scheme == "tg", "restored mixed local source failed refresh")
    _ = try open().outbound(nodeID: restoredClash[0]["id"] as! String)
    print("PASS backup restores mixed profiles groups routing and selection with fresh trust")

    var malformed = backup
    malformed["selectedNodeId"] = "missing"
    let before = recovered.snapshot() as NSDictionary
    try await rejectsAsync { _ = try await recovered.beginBackupRestore(malformed) }
    try expect((recovered.snapshot() as NSDictionary).isEqual(before), "invalid backup partially published")
    let hidden = try await recovered.registerProfiles("#hide-url: yes\n" + vless)
    _ = try await recovered.refresh(id: hidden)
    // The restored remote still waits for its approval, so it was never refreshed here.
    let names = Dictionary(uniqueKeysWithValues: (recovered.snapshot()["subscriptions"] as! [[String: Any]]).map { ($0["id"] as! String, $0["name"] as! String) })
    let limited = try recovered.backupCatalog()
    try expect(limited.excluded == [["name": names[restoredRemote]!, "reason": "sharing_refresh_required"], ["name": names[hidden]!, "reason": "sharing_disabled"]],
      "the backup did not name the subscriptions it left out")
    let limitedText = String(decoding: try JSONSerialization.data(withJSONObject: limited.document), as: UTF8.self)
    try expect((limited.document["subscriptions"] as! [[String: Any]]).map { $0["id"] as! String } == [mixedID] &&
      !limitedText.contains(restoredRemote) && !limitedText.contains(hidden), "a left-out subscription reached the backup")
    try expect((limited.document["assignments"] as! [String: String])[restoredRemote] == nil &&
      (limited.document["routes"] as! [[String: Any]]).allSatisfy { $0["providerSubscriptionId"] as? String != restoredRemote },
      "a left-out subscription's routing reached the backup")
    let unchanged = recovered.snapshot() as NSDictionary
    _ = try await recovered.beginBackupRestore(limited.document)
    try recovered.rollbackPublication()
    try expect((recovered.snapshot() as NSDictionary).isEqual(unchanged), "a backup that left subscriptions out did not restore")
    // With nothing else to save, the refusal stands.
    let lone = try SubscriptionStore(directory: directory.appendingPathComponent("lone"),
      routing: RoutingStore(directory: directory.appendingPathComponent("lone-routing")), secretAccess: MemorySecrets().access())
    lone.publishRefresh = { [weak lone] candidate in
      guard let lone else { throw SubscriptionError.invalidState }
      _ = try lone.beginPublication(candidate)
      try lone.finishPublication(candidate)
    }
    _ = try await lone.refresh(id: try await lone.registerProfiles("#hide-url: yes\n" + vless))
    try rejects { _ = try lone.backupCatalog() }
    print("PASS unknown and hidden provider subscriptions are left out of backups and invalid restore is refused")
    return 3
  }

  /// PR 29 acceptance suite: coordinated v2 stores, Keychain lifetimes, cross-source digests,
  /// identity confirmation, v1/v2 encrypted backup + Hide-Url, safe portable export,
  /// crash/stale journal recovery, inaccessible Keychain, and F7 capability-off enforcement.
  static func policyCatalogV2Checks(directory: URL) async throws -> Int {
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    var count = 0
    func record(_ name: String, _ body: () async throws -> Void) async throws {
      currentCheck = name
      try await body()
      count += 1
      print("PASS \(name)")
    }
    let vlessA = "vless://11111111-1111-4000-8000-000000000001@198.51.100.11:443?encryption=none&security=tls&sni=alpha.example.invalid&type=tcp#Alpha"
    let vlessB = "vless://22222222-2222-4000-8000-000000000002@198.51.100.12:443?encryption=none&security=tls&sni=beta.example.invalid&type=tcp#Beta"
    let vlessC = "vless://33333333-3333-4000-8000-000000000003@198.51.100.13:443?encryption=none&security=tls&sni=gamma.example.invalid&type=tcp#Gamma"
    let vlessHidden = "vless://99999999-9999-4000-8000-000000000009@198.51.100.99:443?encryption=none&security=tls&sni=secret-hidden-sentinel.invalid&type=tcp#HiddenNode"
    let profileV1JSON = #"{"Name":"ProviderRoute","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":["geosite:category-ads-all"],"DirectSites":[],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    let profileV2ProviderJSON = #"{"Name":"ProviderRouteUpdated","GlobalProxy":"true","RouteOrder":"block-direct-proxy","BlockSites":["domain:provider-new.example.invalid"],"DirectSites":[],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#

    func openStore(at dir: URL, secrets: MemorySecrets, policyGroupsEnabled: Bool = false) throws -> SubscriptionStore {
      let store = try SubscriptionStore(
        directory: dir,
        routing: RoutingStore(directory: dir.appendingPathComponent("routing")),
        secretAccess: secrets.access(),
        policyGroupsEnabled: policyGroupsEnabled
      )
      store.publishRefresh = { [weak store] candidate in
        guard let store else { throw SubscriptionError.invalidState }
        _ = try store.beginPublication(candidate)
        try store.finishPublication(candidate)
      }
      return store
    }
    func nodeIDs(in store: SubscriptionStore, subID: String) -> [String] {
      let subs = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
      let sub = subs.first { $0["id"] as? String == subID }
      return (sub?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    }
    func routingLink(_ json: String, action: String = "onadd") -> String {
      "elarni://routing/\(action)/" + Data(json.utf8).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
    }
    func approveRefresh(_ store: SubscriptionStore, id: String) async throws -> SubscriptionOperationResult {
      var res = try await store.refresh(id: id)
      for _ in 0..<6 {
        guard let challenge = res.warning?.challenge else { break }
        res = try await store.refresh(id: id, challenge: challenge)
      }
      return res
    }

    // 1. Lazy v1->v2 migration & unsupported future schema version refusal
    try await record("lazy v1->v2 migration keeps v1 intact and refuses future schema versions") {
      let dir = directory.appendingPathComponent("lazy-v2")
      let secrets = MemorySecrets()
      let store = try openStore(at: dir, secrets: secrets)
      try expect(store.routing.catalogSchemaVersion == 1, "fresh routing store should be v1")
      let subA = try await store.registerProfiles(vlessA + "\n" + vlessB)
      _ = try await store.refresh(id: subA)
      let pID = try store.routing.create(profileV1JSON)
      _ = try store.routing.assign(subscriptionID: subA, profileID: pID)
      try expect(store.routing.catalogSchemaVersion == 1 && !store.routing.hasV2PolicyState, "ordinary v1 writes must stay v1")
      // A backup stays v1 while no v2 state exists
      try expect(try store.backupDocument().document["version"] as? Int == 1, "v1 catalog should back up as v1")
      // Future schema versions fail closed with unsupportedSchemaVersion
      let futureDir = directory.appendingPathComponent("future-schema")
      try FileManager.default.createDirectory(at: futureDir.appendingPathComponent("routing"), withIntermediateDirectories: true)
      try Data(#"{"schemaVersion":3,"profiles":[],"assignments":{}}"#.utf8)
        .write(to: futureDir.appendingPathComponent("routing/routing-v1.json"))
      do {
        _ = try RoutingStore(directory: futureDir.appendingPathComponent("routing"))
        throw Failure(message: "routing schemaVersion 3 was accepted")
      } catch RoutingStoreError.unsupportedSchemaVersion(3) {}
      try Data(#"{"schemaVersion":2,"subscriptions":[]}"#.utf8)
        .write(to: futureDir.appendingPathComponent("subscriptions-v1.json"))
      try FileManager.default.removeItem(at: futureDir.appendingPathComponent("routing/routing-v1.json"))
      do {
        _ = try openStore(at: futureDir, secrets: secrets)
        throw Failure(message: "subscription schemaVersion 2 was accepted")
      } catch SubscriptionError.unsupportedSchemaVersion(2) {}
    }

    // 2. Edited provider refresh, manual assignment, same-name protection, duplicate lineage & reset
    try await record("edited provider refresh preserves working copy, manual assignment and local policy") {
      let dir = directory.appendingPathComponent("edited-provider")
      let secrets = MemorySecrets()
      let store = try openStore(at: dir, secrets: secrets, policyGroupsEnabled: true)
      var feedBody = "\(routingLink(profileV1JSON))\n\(vlessA)\n\(vlessB)\n"
      let server = try AssetFixtureServer { _, _ in .ok(Data(feedBody.utf8)) }
      defer { server.stop() }
      let subA = try store.register(urlText: "http://127.0.0.1:\(server.port)/feed")
      _ = try await approveRefresh(store, id: subA)
      let nodesA = nodeIDs(in: store, subID: subA)
      try expect(nodesA.count == 2, "expected 2 nodes from provider feed")
      let profilesBefore = store.routing.snapshot()["profiles"] as? [[String: Any]] ?? []
      let provProfileID = try expectNonNil(profilesBefore.first?["id"] as? String, "provider routing missing")
      // Save policy group & local policy -> lazily migrates to v2
      let group = PolicyGroup(
        id: "g-main", name: "Main", strategy: .select,
        members: [PolicyGroupMember(id: "m1", server: PolicyServerRef(subscriptionId: subA, nodeId: nodesA[0])),
                  PolicyGroupMember(id: "m2", server: PolicyServerRef(subscriptionId: subA, nodeId: nodesA[1]))],
        selectedMemberId: "m1", blockedReason: nil
      )
      _ = try store.savePolicyGroup(group, expectedRevision: store.coordinatedRevision)
      try expect(store.routing.catalogSchemaVersion == 2 && store.routing.hasV2PolicyState, "policy write should migrate to v2")
      let policy = RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-app", domains: ["domain:office.example.invalid"], ips: [], target: .group("g-main")),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ])
      _ = try store.updateRoutingPolicy(profileID: provProfileID, policy: policy, expectedRevision: store.coordinatedRevision)
      // Provider refreshes with updated routing profile -> working copy & policy preserved, original updated
      feedBody = "\(routingLink(profileV2ProviderJSON))\n\(vlessA)\n\(vlessB)\n"
      _ = try await approveRefresh(store, id: subA)
      try expect(store.routing.profilePolicy(id: provProfileID) == policy, "provider refresh overwrote local policy")
      let afterProfiles = store.routing.snapshot()["profiles"] as? [[String: Any]] ?? []
      let editedEntry = afterProfiles.first { $0["id"] as? String == provProfileID }
      try expect(editedEntry?["name"] as? String == "ProviderRoute" && editedEntry?["edited"] as? Bool == true,
        "provider refresh overwrote edited working copy")
      // Duplicate creates fresh rule IDs and records source lineage
      let dupSnap = try store.routing.duplicate(id: provProfileID)
      let dupID = try expectNonNil(dupSnap["duplicatedId"] as? String, "missing duplicatedId")
      let dupPolicy = try expectNonNil(store.routing.profilePolicy(id: dupID), "duplicate lost policy")
      if case .custom(let dupRuleID, _, _, _) = dupPolicy.rules[1] {
        try expect(dupRuleID != "r-app", "duplicate reused custom rule ID")
      } else { throw Failure(message: "duplicate custom rule missing") }
      try expect(store.routing.profileDerivedSubscriptionIDs(id: dupID).contains(subA), "duplicate lost source lineage")
      // Same-name manual import must not overwrite a manual profile that has local policy
      let manualID = try store.routing.create(profileV1JSON)
      _ = try store.updateRoutingPolicy(profileID: manualID, policy: policy, expectedRevision: store.coordinatedRevision)
      let manualName = (store.routing.snapshot()["profiles"] as? [[String: Any]] ?? []).first { $0["id"] as? String == manualID }?["name"] as? String ?? ""
      let sameNameJSON = profileV1JSON.replacingOccurrences(of: "ProviderRoute", with: manualName)
      _ = try store.routing.importContent(sameNameJSON, selectedSubscriptionID: nil)
      try expect(store.routing.profilePolicy(id: manualID) == policy, "same-name import overwrote profile with policy")
      // Reset preview & reset restores updated provider original and clears policy
      let preview = try store.routing.resetPreview(id: provProfileID)
      try expect(preview["removedCustomRules"] as? Int == 1, "resetPreview count mismatch")
      _ = try store.routing.reset(id: provProfileID)
      try expect(store.routing.profilePolicy(id: provProfileID) == nil, "reset did not clear local policy")
      let resetEntry = (store.routing.snapshot()["profiles"] as? [[String: Any]] ?? []).first { $0["id"] as? String == provProfileID }
      try expect(resetEntry?["name"] as? String == "ProviderRouteUpdated", "reset did not restore updated provider original")
    }

    try await record("the snapshot names an unusable server, and one whose secret is gone takes no rule") {
      let secrets = MemorySecrets()
      let store = try openStore(at: directory.appendingPathComponent("unusable-servers"), secrets: secrets, policyGroupsEnabled: true)
      let chained = #"{"remarks":"Chained","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"198.51.100.21","port":443,"users":[{"id":"11111111-1111-4000-8000-000000000021","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"chained.example.invalid"},"sockopt":{"dialerProxy":"hop"}}},{"tag":"hop","protocol":"trojan","settings":{"servers":[{"address":"198.51.100.22","port":443,"password":"hop"}]},"streamSettings":{"network":"tcp","security":"tls"}}]}"#
      var refs: [PolicyServerRef] = []
      for link in [vlessA, chained] {
        let id = try await store.registerProfiles(link)
        _ = try await store.refresh(id: id)
        refs.append(PolicyServerRef(subscriptionId: id, nodeId: try expectNonNil(nodeIDs(in: store, subID: id).first, "no server in \(link.prefix(20))")))
      }
      @MainActor func shown(_ store: SubscriptionStore) -> [String?] {
        (store.snapshot()["subscriptions"] as? [[String: Any]] ?? []).flatMap { $0["nodes"] as? [[String: Any]] ?? [] }.map { $0["eligibility"] as? String }
      }
      try expect(shown(store) == ["eligible", "chained"], "the snapshot does not say which server is unusable: \(shown(store))")
      let profile = try store.routing.create(profileV1JSON)
      @MainActor func save(_ ref: PolicyServerRef) throws {
        _ = try store.updateRoutingPolicy(profileID: profile, policy: RoutingPolicyDocument(rules: [
          .builtin(action: "block"),
          .custom(id: "r-app", domains: ["domain:office.example.invalid"], ips: [], target: .server(ref)),
          .builtin(action: "proxy"), .builtin(action: "direct"),
        ]), expectedRevision: store.coordinatedRevision)
      }
      try save(refs[0])
      // As after the device's backup was restored on another one: the catalog is there, the Keychain items are not.
      secrets.values.removeAll()
      let restored = try openStore(at: directory.appendingPathComponent("unusable-servers"), secrets: secrets, policyGroupsEnabled: true)
      try expect(shown(restored) == ["ineligible", "chained"], "the first snapshot offers a rule's server without its secret: \(shown(restored))")
      try expect(store.policyEligibility()[refs[0]] == "ineligible", "a server without its secret is offered")
      try expect(try store.explainServers().map { $0["eligibility"] as? String } == ["ineligible", "ineligible"],
        "the overview shows a server without its secret as usable")
      try expect(shown(store) == ["ineligible", "ineligible"], "the snapshot forgot which secrets are gone: \(shown(store))")
      do { try save(refs[0]); throw Failure(message: "a rule was saved with a server that has no secret") }
      catch RoutingStoreError.policy { }
      secrets.locked = true
      do { _ = try store.explainServers(); throw Failure(message: "a locked Keychain counted as a lost secret") }
      catch SubscriptionError.keychainFailure { }
    }

    // 3. Changed secretRef under same ID, cross-source digest, identity confirmation, impact & Keychain lock
    try await record("changed secretRef invalidates cross-source digest, requires revision-bound approval, and fails closed on locked Keychain") {
      let dir = directory.appendingPathComponent("cross-source")
      let secrets = MemorySecrets()
      let store = try openStore(at: dir, secrets: secrets, policyGroupsEnabled: true)
      let subA = try await store.registerProfiles(vlessA)
      _ = try await store.refresh(id: subA)
      let subBServer = try AssetFixtureServer { _, _ in .ok(Data((vlessB + "\n" + vlessC).utf8)) }
      defer { subBServer.stop() }
      let subB = try store.register(urlText: "http://127.0.0.1:\(subBServer.port)/feed-b")
      _ = try await approveRefresh(store, id: subB)
      let nodeA = nodeIDs(in: store, subID: subA)[0]
      let nodesB = nodeIDs(in: store, subID: subB)
      let nodeB1 = nodesB[0], nodeB2 = nodesB[1]
      let profileID = try store.routing.create(profileV1JSON)
      _ = try store.routing.assign(subscriptionID: subA, profileID: profileID)
      let group = PolicyGroup(
        id: "g-cross", name: "Cross", strategy: .select,
        members: [PolicyGroupMember(id: "mb1", server: PolicyServerRef(subscriptionId: subB, nodeId: nodeB1)),
                  PolicyGroupMember(id: "mb2", server: PolicyServerRef(subscriptionId: subB, nodeId: nodeB2))],
        selectedMemberId: "mb1", blockedReason: nil
      )
      _ = try store.savePolicyGroup(group, expectedRevision: store.coordinatedRevision)
      let policy = RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-fixed", domains: ["domain:fixed.example.invalid"], ips: [], target: .server(PolicyServerRef(subscriptionId: subB, nodeId: nodeB1))),
        .custom(id: "r-grp", domains: ["domain:group.example.invalid"], ips: [], target: .group("g-cross")),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ])
      _ = try store.updateRoutingPolicy(profileID: profileID, policy: policy, expectedRevision: store.coordinatedRevision)

      // Cross-source configurationRevision before editing nodeB1
      let revBefore = try store.configurationRevision(nodeID: nodeA)
      let oldSecretRefB1 = try store.outboundRef(nodeID: nodeB1)
      var activeRefs: Set<String> = [oldSecretRefB1]
      store.activeSnapshotSecretRefs = { activeRefs }

      // Inaccessible Keychain fails closed cleanly without mutating or deleting live secrets
      secrets.locked = true
      let lockedSecretsBefore = secrets.values
      let lockedRevBefore = store.coordinatedRevision
      do {
        _ = try await store.replaceNodeConfig(nodeID: nodeB1, content: #"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"203.0.113.55","port":443,"users":[{"id":"55555555-5555-4000-8000-000000000005","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"rotated.example.invalid"}}}]}"#)
        throw Failure(message: "locked Keychain allowed replaceNodeConfig")
      } catch SubscriptionError.keychainFailure {}
      do {
        _ = try store.backupCatalogV2()
        throw Failure(message: "locked Keychain allowed backupCatalogV2")
      } catch SubscriptionError.keychainFailure {}
      try expect(secrets.values == lockedSecretsBefore && store.coordinatedRevision == lockedRevBefore,
        "locked Keychain mutated secrets or revision")
      secrets.locked = false

      // Change secretRef under the same node ID (endpoint & UUID changed)
      let editedB1 = #"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"203.0.113.55","port":443,"users":[{"id":"55555555-5555-4000-8000-000000000005","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"rotated.example.invalid"}}}]}"#
      _ = try await store.replaceNodeConfig(nodeID: nodeB1, content: editedB1)
      let newSecretRefB1 = try store.outboundRef(nodeID: nodeB1)
      try expect(newSecretRefB1 != oldSecretRefB1, "replaceNodeConfig did not allocate new secretRef")
      let revAfter = try store.configurationRevision(nodeID: nodeA)
      try expect(revAfter != revBefore, "changing cross-source secretRef did not invalidate configurationRevision")
      // Active snapshot keeps oldSecretRefB1 alive across reclaimRetiredSecrets until released
      try store.reclaimRetiredSecrets()
      try expect(secrets.data(oldSecretRefB1) != nil, "reclaimRetiredSecrets deleted active snapshot secret")
      activeRefs = []
      // Locked Keychain on reclaimRetiredSecrets fails closed and keeps ref
      secrets.locked = true
      do {
        try store.reclaimRetiredSecrets()
        throw Failure(message: "reclaimRetiredSecrets succeeded while Keychain locked")
      } catch SubscriptionError.keychainFailure {}
      secrets.locked = false
      try expect(secrets.data(oldSecretRefB1) != nil, "locked reclaim dropped secret")
      try store.reclaimRetiredSecrets()
      try expect(secrets.data(oldSecretRefB1) == nil && secrets.data(newSecretRefB1) != nil,
        "released retired secret was not reclaimed cleanly")

      // Reconciliation marked r-fixed as unavailable(identityChanged) with pending confirmation
      let updatedPolicy = try expectNonNil(store.routing.profilePolicy(id: profileID), "policy disappeared")
      if case .custom("r-fixed", _, _, .unavailable(.identityChanged)) = updatedPolicy.rules[1] {} else {
        throw Failure(message: "endpoint change under same ID was not marked unavailable(identityChanged)")
      }
      let pendingBinding = try expectNonNil(store.routing.policyBindingsSnapshot().first {
        if case .customRule(profileID, "r-fixed") = $0.locator { return $0.pending != nil }
        return false
      }, "missing pending identity change binding")
      let pending = try expectNonNil(pendingBinding.pending, "missing pending payload")

      // Stale revision confirmation rejected with policy_revision_conflict
      do {
        _ = try store.confirmRoutingTarget(PolicyIdentityConfirmation(
          locator: pendingBinding.locator,
          expectedRevision: store.coordinatedRevision - 1,
          candidateServer: pending.candidateServer,
          candidateIdentityDigest: pending.candidateIdentityDigest,
          decision: .acceptCandidate
        ))
        throw Failure(message: "stale revision confirmation succeeded")
      } catch RoutingStoreError.policy(let err) where err.code == "policy_revision_conflict" {}

      // Valid revision-bound confirmation restores binding to .server
      _ = try store.confirmRoutingTarget(PolicyIdentityConfirmation(
        locator: pendingBinding.locator,
        expectedRevision: store.coordinatedRevision,
        candidateServer: pending.candidateServer,
        candidateIdentityDigest: pending.candidateIdentityDigest,
        decision: .acceptCandidate
      ))
      let confirmedPolicy = try expectNonNil(store.routing.profilePolicy(id: profileID), "confirmed policy missing")
      if case .custom("r-fixed", _, _, .server(let ref)) = confirmedPolicy.rules[1] {
        try expect(ref == PolicyServerRef(subscriptionId: subB, nodeId: nodeB1), "confirmed target mismatch")
      } else { throw Failure(message: "confirmed rule did not restore to .server") }

      // In-use group deletion refused with policy_group_in_use
      let impact = try store.policyImpact(mutations: [.deleteGroup("g-cross")])
      try expect(!(impact["affectedProfiles"] as? [Any] ?? []).isEmpty, "impact did not report referencing profile")
      do {
        _ = try store.deletePolicyGroup(id: "g-cross", expectedRevision: store.coordinatedRevision)
        throw Failure(message: "in-use group deletion succeeded")
      } catch RoutingStoreError.policy(let err) where err.code == "policy_group_in_use" {}

      // Impacted node delete without approval refused; with revision-bound approval succeeds and marks missing
      do {
        _ = try store.deleteNode(id: nodeB1)
        throw Failure(message: "unapproved impacted node hide succeeded")
      } catch RoutingStoreError.policy(let err) where err.code == "policy_revision_conflict" {}
      _ = try store.deleteNode(id: nodeB1, expectedRevision: store.coordinatedRevision, approvedImpact: true)
      if case .custom("r-fixed", _, _, .unavailable(.missing)) = store.routing.profilePolicy(id: profileID)?.rules[1] {} else {
        throw Failure(message: "hidden referenced node was not marked unavailable(missing)")
      }
    }

    // 4. Encrypted backup v2, Hide-Url exclusion, sentinel check & safe portable export
    try await record("v2 encrypted backup excludes Hide-Url without sentinel leakage and portable export projects to Block") {
      let dir = directory.appendingPathComponent("backup-v2")
      let secrets = MemorySecrets()
      let store = try openStore(at: dir, secrets: secrets, policyGroupsEnabled: true)
      let subPublic = try await store.registerProfiles(vlessA + "\n" + vlessB)
      _ = try await store.refresh(id: subPublic)
      let hiddenFeed = "#hide-url: yes\n\(routingLink(profileV1JSON))\n\(vlessHidden)\n"
      let subHidden = try await store.registerProfiles(hiddenFeed)
      _ = try await store.refresh(id: subHidden)
      let pubNodes = nodeIDs(in: store, subID: subPublic)
      let hidNodes = nodeIDs(in: store, subID: subHidden)
      let pubProfileID = try store.routing.create(profileV1JSON)
      _ = try store.routing.assign(subscriptionID: subPublic, profileID: pubProfileID)
      // Duplicate the hidden provider's routing profile so derivative exclusion is exercised too
      let hiddenProvProfileID = try expectNonNil((store.routing.snapshot()["profiles"] as? [[String: Any]] ?? [])
        .first { $0["providerSubscriptionId"] as? String == subHidden }?["id"] as? String, "hidden provider profile missing")
      let derivedSnap = try store.routing.duplicate(id: hiddenProvProfileID)
      let derivedProfileID = try expectNonNil(derivedSnap["duplicatedId"] as? String, "missing derived duplicate")
      // Group mixes public + hidden server; selected member is the hidden server!
      let mixedGroup = PolicyGroup(
        id: "g-mixed", name: "Mixed", strategy: .select,
        members: [PolicyGroupMember(id: "mp", server: PolicyServerRef(subscriptionId: subPublic, nodeId: pubNodes[0])),
                  PolicyGroupMember(id: "mh", server: PolicyServerRef(subscriptionId: subHidden, nodeId: hidNodes[0]))],
        selectedMemberId: "mh", blockedReason: nil
      )
      _ = try store.savePolicyGroup(mixedGroup, expectedRevision: store.coordinatedRevision)
      let pubPolicy = RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-hid", domains: ["domain:secret-rule.example.invalid"], ips: [],
                target: .server(PolicyServerRef(subscriptionId: subHidden, nodeId: hidNodes[0]))),
        .custom(id: "r-mix", domains: ["domain:mixed.example.invalid"], ips: [], target: .group("g-mixed")),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ])
      _ = try store.updateRoutingPolicy(profileID: pubProfileID, policy: pubPolicy, expectedRevision: store.coordinatedRevision)

      // Portable export preview -> requires consent; with acceptLoss: true -> Block projection without secrets
      let preview = try store.exportRoutingProfile(profileID: pubProfileID, mode: "preview", acceptLoss: false)
      try expect((preview["loss"] as? [String: Any])?["requiresLossConsent"] as? Bool == true && preview["exported"] == nil,
        "portable export did not gate on loss consent")
      let exported = try store.exportRoutingProfile(profileID: pubProfileID, mode: "export", format: "json", acceptLoss: true)
      let exportedContent = try expectNonNil((exported["exported"] as? [String: Any])?["content"] as? String, "missing exported content")
      try expect(exportedContent.contains("secret-rule.example.invalid") && !exportedContent.contains("secret-hidden-sentinel") &&
        !exportedContent.contains(subHidden) && !exportedContent.contains("g-mixed"),
        "portable export leaked local ID or hidden sentinel")
      try expect(store.routing.profilePolicy(id: pubProfileID) == pubPolicy, "portable export mutated source catalog")
      // Portable export refuses Hide-Url derived profile
      do {
        _ = try store.exportRoutingProfile(profileID: derivedProfileID, mode: "export", acceptLoss: true)
        throw Failure(message: "portable export allowed Hide-Url derivative")
      } catch RoutingStoreError.policy(let err) where err.code == "routing_export_not_representable" {}

      // Encrypted v2 backup sanitization + sentinel scan
      let backup = try store.backupDocument()
      try expect(backup.document["version"] as? Int == 2 && backup.excluded.count == 1, "expected v2 backup with 1 excluded Hide-Url source")
      let plainBytes = String(decoding: try JSONSerialization.data(withJSONObject: backup.document, options: [.sortedKeys]), as: UTF8.self)
      for sentinel in [subHidden, hidNodes[0], hiddenProvProfileID, derivedProfileID, "secret-hidden-sentinel.invalid", "99999999-9999-4000-8000-000000000009"] {
        try expect(!plainBytes.contains(sentinel), "v2 backup leaked sentinel: \(sentinel)")
      }
      // Active snapshot blocks backup restore (disconnected only)
      let liveRef = try store.outboundRef(nodeID: pubNodes[0])
      store.activeSnapshotSecretRefs = { [liveRef] }
      try await rejectsAsync { _ = try await store.beginBackupRestore(backup.document) }
      store.activeSnapshotSecretRefs = { [] }

      // Disconnected v2 restore allocates fresh IDs and preserves repair state
      let restoreDir = directory.appendingPathComponent("restore-v2")
      let restoreSecrets = MemorySecrets()
      let restored = try openStore(at: restoreDir, secrets: restoreSecrets, policyGroupsEnabled: true)
      _ = try await restored.beginBackupRestore(backup.document)
      try restored.finishBackupRestore()
      try expect(restored.routing.catalogSchemaVersion == 2, "restored v2 routing catalog not v2")
      let restoredSubs = restored.snapshot()["subscriptions"] as? [[String: Any]] ?? []
      try expect(restoredSubs.count == 1 && restoredSubs[0]["id"] as? String != subPublic, "v2 restore did not allocate fresh subscription ID")
      let restoredGroups = restored.routing.policyGroupsSnapshot()
      try expect(restoredGroups.count == 1 && restoredGroups[0].id != "g-mixed" &&
        restoredGroups[0].members.count == 1 && restoredGroups[0].selectedMemberId == nil &&
        restoredGroups[0].blockedReason == .excluded, "v2 restore lost group repair state")
      try expect((restored.lastRestoreRepairSummary?["unavailableTargets"] as? Int ?? 0) >= 1 &&
        (restored.lastRestoreRepairSummary?["blockedManualGroups"] as? Int ?? 0) == 1, "missing repair summary")
    }

    // 5. Crash between writes, crash after ack, and stale journal recovery
    try await record("crash between writes rolls back atomically; crash after ack completes; stale journal is discarded") {
      let dir = directory.appendingPathComponent("journal-recovery")
      let secrets = MemorySecrets()
      let store = try openStore(at: dir, secrets: secrets, policyGroupsEnabled: true)
      let sub = try await store.registerProfiles(vlessA + "\n" + vlessB)
      _ = try await store.refresh(id: sub)
      let nodes = nodeIDs(in: store, subID: sub)
      let g1 = PolicyGroup(id: "g1", name: "G1", strategy: .fallback,
                           members: [PolicyGroupMember(id: "m1", server: PolicyServerRef(subscriptionId: sub, nodeId: nodes[0]))],
                           selectedMemberId: nil, blockedReason: nil)
      _ = try store.savePolicyGroup(g1, expectedRevision: store.coordinatedRevision)
      let committedRev = store.coordinatedRevision

      // (a) Crash after routing write before subscription write -> rollback both stores
      let g2 = PolicyGroup(id: "g2", name: "G2", strategy: .fallback,
                           members: [PolicyGroupMember(id: "m2", server: PolicyServerRef(subscriptionId: sub, nodeId: nodes[1]))],
                           selectedMemberId: nil, blockedReason: nil)
      store.onTransactionPhase = { phase in if phase == "afterRoutingWrite" { throw SimulatedCrashError(phase: phase) } }
      do {
        _ = try store.savePolicyGroup(g2, expectedRevision: committedRev)
        throw Failure(message: "simulated crash did not fire")
      } catch is SimulatedCrashError {}
      let afterMidCrash = try openStore(at: dir, secrets: secrets, policyGroupsEnabled: true)
      try expect(afterMidCrash.coordinatedRevision == committedRev &&
        afterMidCrash.routing.policyGroupsSnapshot().map(\.id) == ["g1"] &&
        afterMidCrash.runtimeReconciliationRequired,
        "crash between writes did not roll back both stores")
      try afterMidCrash.finishRuntimeReconciliation()

      // (b) Crash after acknowledgement before journal unlink -> completes forward cleanly
      afterMidCrash.onTransactionPhase = { phase in if phase == "afterAcknowledge" { throw SimulatedCrashError(phase: phase) } }
      do {
        _ = try afterMidCrash.savePolicyGroup(g2, expectedRevision: committedRev)
        throw Failure(message: "simulated post-ack crash did not fire")
      } catch is SimulatedCrashError {}
      let afterAckCrash = try openStore(at: dir, secrets: secrets, policyGroupsEnabled: true)
      try expect(afterAckCrash.coordinatedRevision == committedRev + 1 &&
        afterAckCrash.routing.policyGroupsSnapshot().map(\.id) == ["g1", "g2"] &&
        !afterAckCrash.runtimeReconciliationRequired,
        "crash after ack did not complete journal cleanly")

      // (c) Stale journal (older targetRevision than committed disk) -> discarded without rollback
      let orphanRef = "subscription.orphan.node.stale"
      secrets.values["true:\(orphanRef)"] = Data("{\"stale\":true}".utf8)
      let staleSubData = try savedCatalog(dir.appendingPathComponent("subscriptions-v1.json"))
      let staleRoutingData = try afterAckCrash.routing.checkpoint()
      let staleJournal: [String: Any] = [
        "schemaVersion": 2,
        "subscriptions": staleSubData.base64EncodedString(),
        "routing": staleRoutingData.base64EncodedString(),
        "subscriptionID": "",
        "approvedChain": [String](),
        "candidateSecretRefs": [orphanRef],
        "baseRevision": 0,
        "targetRevision": committedRev, // strictly older than committedRev + 1!
        "phase": "prepared",
        "touchesApprovalChain": false,
      ]
      try JSONSerialization.data(withJSONObject: staleJournal)
        .write(to: dir.appendingPathComponent("refresh-transaction-v1.json"), options: [.atomic])
      let afterStale = try openStore(at: dir, secrets: secrets)
      try expect(afterStale.coordinatedRevision == committedRev + 1 &&
        afterStale.routing.policyGroupsSnapshot().map(\.id) == ["g1", "g2"] &&
        !FileManager.default.fileExists(atPath: dir.appendingPathComponent("refresh-transaction-v1.json").path),
        "stale journal was not discarded cleanly")
      try afterStale.reclaimRetiredSecrets()
      try expect(secrets.data(orphanRef) == nil, "stale journal orphan secret was not reclaimed")
    }

    // 6. F7 capability-off rejection on text/paste, edit, and subscription feed imports (macOS)
    try await record("capability-off rejects automatic Clash groups on paste, edit, and feed while keeping select working") {
      let dir = directory.appendingPathComponent("f7-disabled")
      let secrets = MemorySecrets()
      let store = try openStore(at: dir, secrets: secrets)
      // Even if a provider claims capability 1, release gate keeps effective capability at 0.
      store.policyCapabilitiesProvider = { ApplePolicyCapabilities(policyGroupImportVersion: 1) }
      try expect(store.trustedPolicyGroupImportVersion == 0, "release gate did not clamp capability to 0")

      // Ordinary Clash select import still succeeds
      let selectYAML = """
      proxies:
        - {name: one, type: vless, server: 198.51.100.21, port: 443, uuid: 11111111-1111-4000-8000-000000000011, tls: true, servername: s1.example.invalid}
        - {name: two, type: vless, server: 198.51.100.22, port: 443, uuid: 22222222-2222-4000-8000-000000000022, tls: true, servername: s2.example.invalid}
      proxy-groups:
        - {name: PROXY, type: select, proxies: [one, two]}
      rules:
        - MATCH,PROXY
      """
      let workingSub = try await store.registerProfiles(selectYAML)
      _ = try await store.refresh(id: workingSub)
      let workingNode = nodeIDs(in: store, subID: workingSub)[0]
      let workingBefore = store.snapshot() as NSDictionary

      // Automatic url-test / fallback YAML (even with forged policyGroupImportVersion key in YAML) rejected on paste
      let autoYAML = """
      policyGroupImportVersion: 1
      proxies:
        - {name: one, type: vless, server: 198.51.100.21, port: 443, uuid: 11111111-1111-4000-8000-000000000011, tls: true, servername: s1.example.invalid}
        - {name: two, type: vless, server: 198.51.100.22, port: 443, uuid: 22222222-2222-4000-8000-000000000022, tls: true, servername: s2.example.invalid}
      proxy-groups:
        - {name: AUTO, type: url-test, proxies: [one, two], interval: 300}
      rules:
        - MATCH,AUTO
      """
      try await rejectsAsync { _ = try await store.registerProfiles(autoYAML) }
      try expect((store.snapshot() as NSDictionary).isEqual(workingBefore), "rejected auto YAML modified catalog")

      // Raw JSON with automatic elarniGroups rejected on paste AND node edit
      let autoJSON = #"{"policyGroupImportVersion":1,"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"198.51.100.21","port":443,"users":[{"id":"11111111-1111-4000-8000-000000000011","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"s1.example.invalid"}}},{"tag":"b","protocol":"vless","settings":{"vnext":[{"address":"198.51.100.22","port":443,"users":[{"id":"22222222-2222-4000-8000-000000000022","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"s2.example.invalid"}}}],"elarniGroups":[{"name":"AUTO","type":"url-test","options":["a","b"],"intervalSeconds":300,"toleranceMs":50}]}"#
      try await rejectsAsync { _ = try await store.registerProfiles(autoJSON) }
      try await rejectsAsync { _ = try await store.replaceNodeConfig(nodeID: workingNode, content: autoJSON) }
      try expect((store.snapshot() as NSDictionary).isEqual(workingBefore), "rejected auto JSON edit modified catalog")

      // Remote subscription feed refresh rejects automatic Clash YAML without replacing working subscription
      var remoteBody = vlessA + "\n"
      let feedServer = try AssetFixtureServer { _, _ in .ok(Data(remoteBody.utf8)) }
      defer { feedServer.stop() }
      let remoteSub = try store.register(urlText: "http://127.0.0.1:\(feedServer.port)/auto-feed")
      _ = try await approveRefresh(store, id: remoteSub)
      let remoteNodesBefore = nodeIDs(in: store, subID: remoteSub)
      try expect(remoteNodesBefore.count == 1, "expected 1 remote baseline node")
      remoteBody = autoYAML
      let subFileBefore = try Data(contentsOf: dir.appendingPathComponent("subscriptions-v1.json"))
      let routingFileBefore = try Data(contentsOf: dir.appendingPathComponent("routing/routing-v1.json"))
      let coordRevBefore = store.coordinatedRevision
      try await rejectsAsync { _ = try await approveRefresh(store, id: remoteSub) }
      try expect(nodeIDs(in: store, subID: remoteSub) == remoteNodesBefore, "rejected remote auto-group feed altered working subscription")
      // Finding 13: F7 refusal must perform ZERO store writes (byte-identical files, status still ready, revision unchanged).
      try expect(try Data(contentsOf: dir.appendingPathComponent("subscriptions-v1.json")) == subFileBefore,
        "F7 automatic Clash feed refusal mutated subscriptions-v1.json")
      try expect(try Data(contentsOf: dir.appendingPathComponent("routing/routing-v1.json")) == routingFileBefore,
        "F7 automatic Clash feed refusal mutated routing-v1.json")
      try expect(store.coordinatedRevision == coordRevBefore, "F7 automatic Clash feed refusal bumped coordinatedRevision")
      let remoteStatus = ((store.snapshot()["subscriptions"] as? [[String: Any]]) ?? [])
        .first { $0["id"] as? String == remoteSub }?["status"] as? String
      try expect(remoteStatus == "ready", "F7 automatic Clash feed refusal wrote \(remoteStatus ?? "nil") instead of keeping ready")
      // Forged capability JSON feed refusal also performs ZERO store writes
      remoteBody = autoJSON
      try await rejectsAsync { _ = try await approveRefresh(store, id: remoteSub) }
      let afterForgedSub = try Data(contentsOf: dir.appendingPathComponent("subscriptions-v1.json"))
      let afterForgedRouting = try Data(contentsOf: dir.appendingPathComponent("routing/routing-v1.json"))
      try expect(afterForgedSub == subFileBefore && afterForgedRouting == routingFileBefore &&
        store.coordinatedRevision == coordRevBefore,
        "forged capability JSON feed refusal mutated store files or revision")
    }

    // 7. Findings 1, 2, 3: V1/V2 restricted duplicate lineage (direct & chained), deleted-owner retention & locked Keychain export fail-closed
    try await record("restricted duplicate lineage survives chained duplication & owner deletion; locked Keychain fails portable export closed") {
      let dir = directory.appendingPathComponent("r1-restricted-lineage")
      let secrets = MemorySecrets()
      let store = try openStore(at: dir, secrets: secrets, policyGroupsEnabled: true)
      let subPublic = try await store.registerProfiles(vlessA + "\n" + vlessB)
      _ = try await store.refresh(id: subPublic)
      let pubNodes = nodeIDs(in: store, subID: subPublic)
      let pubProfileID = try store.routing.create(profileV1JSON)
      _ = try store.routing.assign(subscriptionID: subPublic, profileID: pubProfileID)

      // Remote Hide-Url subscription with provider routing profile
      let restrictedToken = "restricted-provider-token-sentinel-9876"
      let restrictedFeed = "#hide-url: yes\n\(routingLink(profileV1JSON.replacingOccurrences(of: "ProviderRoute", with: "SecretProvRoute")))\n\(vlessHidden)\n"
      let restrictedServer = try AssetFixtureServer { _, _ in .ok(Data(restrictedFeed.utf8)) }
      defer { restrictedServer.stop() }
      let restrictedURL = "http://127.0.0.1:\(restrictedServer.port)/sub?\(restrictedToken)"
      let subHidden = try store.register(urlText: restrictedURL)
      _ = try await approveRefresh(store, id: subHidden)
      let hiddenProvID = try expectNonNil((store.routing.snapshot()["profiles"] as? [[String: Any]] ?? [])
        .first { $0["providerSubscriptionId"] as? String == subHidden }?["id"] as? String, "missing restricted provider profile")

      // Direct duplicate (D1) and chained duplicate (D2)
      let d1 = try expectNonNil(try store.routing.duplicate(id: hiddenProvID)["duplicatedId"] as? String, "missing D1")
      let d2 = try expectNonNil(try store.routing.duplicate(id: d1)["duplicatedId"] as? String, "missing D2")

      // Finding 1: V1 backup MUST exclude P1, D1, AND D2 (not just providerSubscriptionId)
      let v1Doc = try store.backupCatalog()
      let v1RouteIDs = Set((v1Doc.document["routes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String })
      try expect(v1RouteIDs.contains(pubProfileID) && !v1RouteIDs.contains(hiddenProvID) &&
        !v1RouteIDs.contains(d1) && !v1RouteIDs.contains(d2),
        "v1 backup leaked direct or chained duplicate of restricted provider: \(v1RouteIDs)")

      // Finding 3: Locked Keychain MUST make portable export fail closed (even for an unrelated manual profile!)
      let leakedURLProfile = #"{"Name":"LeakedURL","GlobalProxy":"true","RouteOrder":"block-proxy-direct","Geoipurl":"\#(restrictedURL)","BlockSites":[],"DirectSites":[],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
      let leakedID = try store.routing.create(leakedURLProfile)
      secrets.locked = true
      do {
        _ = try store.exportRoutingProfile(profileID: leakedID, mode: "export", acceptLoss: true)
        throw Failure(message: "portable export succeeded while Keychain was locked")
      } catch SubscriptionError.keychainFailure {}
      do {
        _ = try store.exportRoutingProfile(profileID: pubProfileID, mode: "preview", acceptLoss: false)
        throw Failure(message: "portable export preview succeeded while Keychain was locked")
      } catch SubscriptionError.keychainFailure {}
      secrets.locked = false
      // Unlocked Keychain detects embedded restricted URL and refuses export
      do {
        _ = try store.exportRoutingProfile(profileID: leakedID, mode: "export", acceptLoss: true)
        throw Failure(message: "portable export leaked restricted provider URL when unlocked")
      } catch RoutingStoreError.policy(let err) where err.code == "routing_export_not_representable" {}
      _ = try store.routing.delete(id: leakedID)

      // Add a v2 policy on public profile so v2 backup is exercised after deleting restricted owner
      _ = try store.updateRoutingPolicy(
        profileID: pubProfileID,
        policy: RoutingPolicyDocument(rules: [
          .builtin(action: "block"),
          .custom(id: "r-pub", domains: ["domain:pub.example.invalid"], ips: [],
                  target: .server(PolicyServerRef(subscriptionId: subPublic, nodeId: pubNodes[0]))),
          .builtin(action: "proxy"),
          .builtin(action: "direct"),
        ]),
        expectedRevision: store.coordinatedRevision
      )

      // Finding 2: Delete restricted provider -> D1 & D2 keep immutable restrictedLineage, prune deleted subID,
      // stay excluded in BOTH v1 & v2 backups (NO policy_reference_missing!), and stay refused by portable export!
      _ = try await store.delete(id: subHidden, expectedRevision: store.coordinatedRevision, approvedImpact: true)
      try expect(store.routing.isProfileRestrictedLineage(id: d1) && store.routing.isProfileRestrictedLineage(id: d2),
        "deleting restricted provider cleared restrictedLineage")
      try expect(!store.routing.profileDerivedSubscriptionIDs(id: d1).contains(subHidden) &&
        !store.routing.profileDerivedSubscriptionIDs(id: d2).contains(subHidden),
        "deleting restricted provider left dangling subscription ID in derivedFromSubscriptionIds")
      // Duplicating D2 after owner deletion still propagates restrictedLineage to D3
      let d3 = try expectNonNil(try store.routing.duplicate(id: d2)["duplicatedId"] as? String, "missing D3")
      try expect(store.routing.isProfileRestrictedLineage(id: d3), "post-deletion duplicate lost restrictedLineage")

      for restrictedCopy in [d1, d2, d3] {
        do {
          _ = try store.exportRoutingProfile(profileID: restrictedCopy, mode: "export", acceptLoss: true)
          throw Failure(message: "portable export allowed restricted derivative after owner deletion")
        } catch RoutingStoreError.policy(let err) where err.code == "routing_export_not_representable" {}
      }
      let v1AfterDel = try store.backupCatalog()
      let v1AfterIDs = Set((v1AfterDel.document["routes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String })
      try expect(v1AfterIDs == [pubProfileID], "v1 backup after owner deletion leaked restricted derivative: \(v1AfterIDs)")

      let v2AfterDel = try store.backupCatalogV2()
      let v2AfterIDs = Set((v2AfterDel.document["routes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String })
      try expect(v2AfterIDs == [pubProfileID], "v2 backup after owner deletion leaked restricted derivative: \(v2AfterIDs)")
      try expect((v2AfterDel.counts["excludedRoutes"] as? Int ?? 0) == 3,
        "v2 backup excludedRoutes count expected 3, got \(v2AfterDel.counts)")
    }

    // 8. Findings 4, 5, 6: finishBackupRestore pins/deferred deletes, stale journal across asymmetric store revs, routing revision bumps
    try await record("restore completion preserves pinned & locked secrets before clearing journal; stale journal respects asymmetric revisions; routing edits bump revision") {
      let dir = directory.appendingPathComponent("r1-revisions-restore")
      let secrets = MemorySecrets()
      let store = try openStore(at: dir, secrets: secrets, policyGroupsEnabled: true)
      let subA = try await store.registerProfiles(vlessA + "\n" + vlessB)
      _ = try await store.refresh(id: subA)
      let nodesA = nodeIDs(in: store, subID: subA)
      let pID = try store.routing.create(profileV1JSON)
      _ = try store.routing.assign(subscriptionID: subA, profileID: pID)
      _ = try store.updateRoutingPolicy(
        profileID: pID,
        policy: RoutingPolicyDocument(rules: [
          .builtin(action: "block"),
          .custom(id: "r1", domains: ["domain:rev.example.invalid"], ips: [],
                  target: .server(PolicyServerRef(subscriptionId: subA, nodeId: nodesA[0]))),
          .builtin(action: "proxy"),
          .builtin(action: "direct"),
        ]),
        expectedRevision: store.coordinatedRevision
      )

      // Finding 6: Routing assignment & raw edit mutations advance coordinatedRevision monotonically across both stores
      let revBeforeAssign = store.coordinatedRevision
      _ = try store.routing.assign(subscriptionID: subA, profileID: nil)
      let revAfterUnassign = store.coordinatedRevision
      try expect(revAfterUnassign > revBeforeAssign && store.routing.currentRevision == revAfterUnassign,
        "routing.assign did not advance coordinatedRevision")
      // Prior approval obtained before routing mutation fails expectedRevision check
      do {
        _ = try store.deleteNode(id: nodesA[0], expectedRevision: revBeforeAssign, approvedImpact: true)
        throw Failure(message: "stale expectedRevision passed after routing assignment change")
      } catch RoutingStoreError.policy(let err) where err.code == "policy_revision_conflict" {}
      _ = try store.routing.assign(subscriptionID: subA, profileID: pID)
      let revBeforeRawEdit = store.coordinatedRevision
      _ = try store.routing.update(id: pID, content: profileV1JSON.replacingOccurrences(of: "ProviderRoute", with: "EditedRawName"))
      try expect(store.coordinatedRevision > revBeforeRawEdit && store.routing.currentRevision == store.coordinatedRevision,
        "raw routing.update did not advance coordinatedRevision")
      // Persists across reopen
      let reloadedForRev = try openStore(at: dir, secrets: secrets, policyGroupsEnabled: true)
      try expect(reloadedForRev.coordinatedRevision == store.coordinatedRevision, "bumped routing revision did not persist")

      // Finding 5: Subscription-only writes advance subscription rev ahead of routing rev -> stale journal must NOT roll back!
      let oldTargetRev = reloadedForRev.coordinatedRevision
      let oldSubSnapshot = try savedCatalog(dir.appendingPathComponent("subscriptions-v1.json"))
      let oldRoutingSnapshot = try reloadedForRev.routing.checkpoint()
      _ = try reloadedForRev.rename(id: subA, name: "NewerCommittedSubName")
      _ = try reloadedForRev.setFavorite(nodeID: nodesA[0], favorite: true)
      let newerSubRev = reloadedForRev.coordinatedRevision
      try expect(newerSubRev == oldTargetRev + 2, "expected 2 subscription-only revision bumps")
      let staleJournal: [String: Any] = [
        "schemaVersion": 2,
        "subscriptions": oldSubSnapshot.base64EncodedString(),
        "routing": oldRoutingSnapshot.base64EncodedString(),
        "subscriptionID": "",
        "approvedChain": [String](),
        "candidateSecretRefs": ["subscription.stale.asym.1"],
        "baseRevision": oldTargetRev - 1,
        "targetRevision": oldTargetRev,
        "phase": "prepared",
        "touchesApprovalChain": false,
      ]
      secrets.values["true:subscription.stale.asym.1"] = Data("{}".utf8)
      try JSONSerialization.data(withJSONObject: staleJournal)
        .write(to: dir.appendingPathComponent("refresh-transaction-v1.json"), options: [.atomic])
      let afterAsymStale = try openStore(at: dir, secrets: secrets, policyGroupsEnabled: true)
      try expect(afterAsymStale.coordinatedRevision == newerSubRev,
        "stale journal rolled back newer subscription-only committed revision (\(afterAsymStale.coordinatedRevision) != \(newerSubRev))")
      let keptSubName = ((afterAsymStale.snapshot()["subscriptions"] as? [[String: Any]])?.first?["name"] as? String)
      try expect(keptSubName == "NewerCommittedSubName", "stale journal rolled back newer subscription rename")
      try afterAsymStale.reclaimRetiredSecrets()
      try expect(secrets.data("subscription.stale.asym.1") == nil, "stale journal orphan was not reclaimed")

      // Finding 4: finishBackupRestore preserves pinned credentials AND records failed Keychain deletes before clearing journal
      let documentV2 = try afterAsymStale.backupCatalogV2().document
      let oldPinnedRef = try afterAsymStale.outboundRef(nodeID: nodesA[0])
      let oldUnpinnedRef = try afterAsymStale.outboundRef(nodeID: nodesA[1])
      _ = try await afterAsymStale.beginBackupRestore(documentV2)
      // Simulate pin added & Keychain locked before finishBackupRestore
      afterAsymStale.activeSnapshotSecretRefs = { [oldPinnedRef] }
      secrets.locked = true
      try afterAsymStale.finishBackupRestore()
      try expect(!FileManager.default.fileExists(atPath: dir.appendingPathComponent("refresh-transaction-v1.json").path),
        "finishBackupRestore did not clear journal")
      secrets.locked = false
      try expect(secrets.data(oldPinnedRef) != nil && secrets.data(oldUnpinnedRef) != nil,
        "finishBackupRestore deleted pinned or locked secrets")
      // Reopen to prove retryable refs were durably persisted BEFORE clearing the journal!
      let afterRestoreReopen = try openStore(at: dir, secrets: secrets, policyGroupsEnabled: true)
      afterRestoreReopen.activeSnapshotSecretRefs = { [oldPinnedRef] }
      try afterRestoreReopen.reclaimRetiredSecrets()
      try expect(secrets.data(oldUnpinnedRef) == nil && secrets.data(oldPinnedRef) != nil,
        "reclaim after unlock did not delete unpinned ref or deleted pinned ref")
      afterRestoreReopen.activeSnapshotSecretRefs = { [] }
      try afterRestoreReopen.reclaimRetiredSecrets()
      try expect(secrets.data(oldPinnedRef) == nil, "released pinned ref was not reclaimed")
    }

    // 9. Findings 7, 8, 9, 10, 11, 12, 14: routing/off protection, raw managed block/URL invalidation, mixed F7 bypass,
    //    disabled local policy groups gate, restore budget enforcement, AAD/version mismatch & snapshot pending details
    try await record("routing/off protects local policy; raw managed edits enforce block & URL invalidation; mixed F7, disabled groups, over-budget restore, AAD mismatch, and end-to-end pending confirmation") {
      let dir = directory.appendingPathComponent("r1-guards")
      let secrets = MemorySecrets()

      // Finding 10: Default store has policyGroupsEnabled == false -> create/update/delete groups fail closed with policy_runtime_unsupported
      let defaultStore = try openStore(at: dir.appendingPathComponent("default-disabled"), secrets: secrets)
      let defSub = try await defaultStore.registerProfiles(vlessA + "\n" + vlessB)
      _ = try await defaultStore.refresh(id: defSub)
      let defNodes = nodeIDs(in: defaultStore, subID: defSub)
      try expect(!defaultStore.trustedPolicyGroupsEnabled, "default store must disable local policy groups")
      // Even overriding provider cannot bypass build/init release gate
      defaultStore.policyCapabilitiesProvider = { ApplePolicyCapabilities(policyGroupImportVersion: 1, policyGroupsEnabled: true) }
      try expect(!defaultStore.trustedPolicyGroupsEnabled && defaultStore.trustedPolicyGroupImportVersion == 0,
        "provider override bypassed release capability gates")
      for strategy in [PolicyGroupStrategy.select, .fallback, .urlTest] {
        let g = PolicyGroup(
          id: "g-\(strategy.rawValue)", name: "G", strategy: strategy,
          members: [PolicyGroupMember(id: "m1", server: PolicyServerRef(subscriptionId: defSub, nodeId: defNodes[0]))],
          selectedMemberId: strategy == .select ? "m1" : nil, blockedReason: nil
        )
        do {
          _ = try defaultStore.savePolicyGroup(g, expectedRevision: defaultStore.coordinatedRevision)
          throw Failure(message: "default store allowed saving \(strategy.rawValue) policy group")
        } catch RoutingStoreError.policy(let err) where err.code == "policy_runtime_unsupported" {}
      }
      do {
        _ = try defaultStore.deletePolicyGroup(id: "g-select", expectedRevision: defaultStore.coordinatedRevision)
        throw Failure(message: "default store allowed deletePolicyGroup")
      } catch RoutingStoreError.policy(let err) where err.code == "policy_runtime_unsupported" {}

      // Finding 9: Mixed Happ + automatic elarniGroups JSON and forged policyGroupImportVersion rejected on every routing & import path with ZERO writes
      let mixedAutoJSON = #"{"Name":"MixedBypass","GlobalProxy":"true","RouteOrder":"block-proxy-direct","outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"198.51.100.21","port":443,"users":[{"id":"11111111-1111-4000-8000-000000000011","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"s1.example.invalid"}}},{"tag":"AUTO","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"AUTO","type":"url-test","options":["a"],"intervalSeconds":300,"toleranceMs":50}]}"#
      let mixedForgedJSON = #"{"Name":"MixedForged","GlobalProxy":"true","RouteOrder":"block-proxy-direct","policyGroupImportVersion":1}"#
      let mixedLink = routingLink(mixedAutoJSON)
      let routingFileDef = dir.appendingPathComponent("default-disabled/routing/routing-v1.json")
      let subFileDef = dir.appendingPathComponent("default-disabled/subscriptions-v1.json")
      let defProfileID = try defaultStore.routing.create(profileV1JSON)
      let defRoutingBytes = try Data(contentsOf: routingFileDef)
      let defSubBytes = try Data(contentsOf: subFileDef)
      for bad in [mixedAutoJSON, mixedForgedJSON, mixedLink] {
        try expect(!RoutingDomainDecoder.isRoutingInput(bad), "isRoutingInput accepted mixed/forged F7 payload")
        try rejects { _ = try RoutingDomainDecoder.decode(bad) }
        try rejects { _ = try defaultStore.routing.create(bad) }
        try rejects { _ = try defaultStore.routing.importContent(bad, selectedSubscriptionID: defSub) }
        try rejects { _ = try defaultStore.routing.update(id: defProfileID, content: bad) }
        try await rejectsAsync { _ = try await defaultStore.registerProfiles(bad) }
      }
      let afterMixedRouting = try Data(contentsOf: routingFileDef)
      let afterMixedSub = try Data(contentsOf: subFileDef)
      try expect(afterMixedRouting == defRoutingBytes && afterMixedSub == defSubBytes,
        "mixed F7 / forged payload mutated store files")

      // Finding 7: Background refresh elarni://routing/off does NOT disable an assigned profile that has a local policy
      let bgDir = dir.appendingPathComponent("bg-routing-off")
      let bgStore = try openStore(at: bgDir, secrets: secrets, policyGroupsEnabled: true)
      var bgFeed = "\(routingLink(profileV1JSON))\n\(vlessA)\n\(vlessB)\n"
      let bgServer = try AssetFixtureServer { _, _ in .ok(Data(bgFeed.utf8)) }
      defer { bgServer.stop() }
      let bgSub = try bgStore.register(urlText: "http://127.0.0.1:\(bgServer.port)/bg")
      _ = try await approveRefresh(bgStore, id: bgSub)
      let bgNodes = nodeIDs(in: bgStore, subID: bgSub)
      let bgProvProfileID = try expectNonNil((bgStore.routing.snapshot()["profiles"] as? [[String: Any]] ?? []).first?["id"] as? String, "missing bg provider profile")
      try expect(!bgStore.routing.isManual(subscriptionID: bgSub), "provider assignment should start automatic")
      let bgPolicy = RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-bg", domains: ["domain:keep.example.invalid"], ips: [],
                target: .server(PolicyServerRef(subscriptionId: bgSub, nodeId: bgNodes[0]))),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ])
      _ = try bgStore.updateRoutingPolicy(profileID: bgProvProfileID, policy: bgPolicy, expectedRevision: bgStore.coordinatedRevision)
      bgFeed = "elarni://routing/off\n\(vlessA)\n\(vlessB)\n"
      _ = try await bgStore.refresh(id: bgSub, interactive: false)
      try expect((bgStore.routing.snapshot()["assignments"] as? [String: String])?[bgSub] == bgProvProfileID &&
        bgStore.routing.profilePolicy(id: bgProvProfileID) == bgPolicy,
        "background elarni://routing/off disabled edited local policy")

      // Finding 8: Raw editing enforces block projection on bound managed lists AND URL/matchMode change invalidates cached domains
      let managedListServer = try AssetFixtureServer { _, _ in .ok(Data("cached-domain.example.invalid\n".utf8)) }
      defer { managedListServer.stop() }
      let listURL1 = "http://127.0.0.1:\(managedListServer.port)/list-a.txt"
      let listURL2 = "http://127.0.0.1:\(managedListServer.port)/list-b.txt"
      let managedJSON = #"{"Name":"ManagedPol","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":[],"DirectSites":[],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[],"ManagedSources":[{"id":"list-1","url":"\#(listURL1)","destination":"direct","matchMode":"subdomains"}]}"#
      let mProfileID = try bgStore.routing.create(managedJSON)
      // Simulate fetched managed domains on disk before binding
      let mCatalogURL = bgDir.appendingPathComponent("routing/routing-v1.json")
      var mSaved = try JSONSerialization.jsonObject(with: savedCatalog(mCatalogURL)) as! [String: Any]
      var mProfiles = mSaved["profiles"] as! [[String: Any]]
      let mIdx = try expectNonNil(mProfiles.firstIndex { $0["id"] as? String == mProfileID }, "managed profile not found on disk")
      var mStates = mProfiles[mIdx]["managedSources"] as! [[String: Any]]
      mStates[0]["domains"] = ["domain:cached-domain.example.invalid"]
      mStates[0]["revision"] = "rev-list-a"
      mStates[0]["lastSuccessfulFetch"] = Date().timeIntervalSinceReferenceDate
      mProfiles[mIdx]["managedSources"] = mStates
      mSaved["profiles"] = mProfiles
      try JSONSerialization.data(withJSONObject: mSaved, options: [.sortedKeys]).write(to: mCatalogURL, options: [.atomic])
      let mStore = try openStore(at: bgDir, secrets: secrets, policyGroupsEnabled: true)
      // Bind list-1 to a server -> destination projects to block while retaining verified domains
      let binding = RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .managed(sourceId: "list-1", target: .server(PolicyServerRef(subscriptionId: bgSub, nodeId: bgNodes[0]))),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ])
      // The rules editor saves the first binding with the projected profile.
      let unbound = try mStore.routing.checkpoint()
      let bound = try await mStore.stageProfileSave(profileID: mProfileID,
        content: managedJSON.replacingOccurrences(of: #""destination":"direct""#, with: #""destination":"block""#),
        policy: binding, applyPolicyUpdate: true, jsonChanged: true, expectedRevision: mStore.coordinatedRevision)
      try mStore.routing.restore(bound.stagedRouting)
      try expect(mStore.routing.profilePolicy(id: mProfileID) == binding
        && (try mStore.routing.managedListStates(profileID: mProfileID))["list-1"]?["state"] as? String == "ready",
        "the first binding dropped the downloaded managed domains")
      try mStore.routing.restore(unbound)
      _ = try mStore.updateRoutingPolicy(profileID: mProfileID, policy: binding, expectedRevision: mStore.coordinatedRevision)
      try expect((try mStore.routing.managedListStates(profileID: mProfileID))["list-1"]?["state"] as? String == "ready",
        "destination-only policy projection dropped cached managed domains")
      @MainActor func saveJSON(_ content: String) async throws {
        let staged = try await mStore.stageProfileSave(profileID: mProfileID, content: content, policy: nil, applyPolicyUpdate: false,
          jsonChanged: true, expectedRevision: mStore.coordinatedRevision).stagedRouting
        try mStore.beginRoutingPublication(checkpoint: mStore.routing.checkpoint())
        try mStore.applyPreparedRoutingPublication(staged)
        try mStore.finishRoutingPublication()
      }
      // Raw-edit trying to restore destination=direct with same URL -> must stay projected to block!
      try await saveJSON(managedJSON)
      let afterRawManaged = try JSONSerialization.jsonObject(with: Data(mStore.routing.profileWorkingJSON(id: mProfileID).utf8)) as! [String: Any]
      let rawManagedDest = ((afterRawManaged["ManagedSources"] as? [[String: Any]])?.first)?["destination"] as? String
      try expect(rawManagedDest == "block", "raw edit restored destination=\(rawManagedDest ?? "nil") on locally bound managed list")
      try expect((try mStore.routing.managedListStates(profileID: mProfileID))["list-1"]?["state"] as? String == "ready",
        "unchanged URL raw edit needlessly dropped cached managed domains")
      // Changing URL must invalidate cached domains, revision, and fetch timestamp
      let changedURLJSON = managedJSON.replacingOccurrences(of: listURL1, with: listURL2)
      try await saveJSON(changedURLJSON)
      try expect((try mStore.routing.managedListStates(profileID: mProfileID))["list-1"]?["state"] as? String == "missing",
        "URL change retained stale validated managed list content")

      // Finding 14a: End-to-end pending identity confirmation using ONLY exposed routing.snapshot()["pendingIdentityChangeDetails"]
      let editedNodeJSON = #"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"203.0.113.88","port":443,"users":[{"id":"88888888-8888-4000-8000-000000000008","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"snap-confirm.example.invalid"}}}]}"#
      _ = try await mStore.replaceNodeConfig(nodeID: bgNodes[0], content: editedNodeJSON)
      let snapDetails = (mStore.routing.snapshot()["pendingIdentityChangeDetails"] as? [[String: Any]]) ?? []
      let targetDetail = try expectNonNil(snapDetails.first { detail in
        let loc = detail["locator"] as? [String: Any]
        return loc?["kind"] as? String == "customRule" && loc?["profileId"] as? String == bgProvProfileID
      }, "routing.snapshot() did not expose pendingIdentityChangeDetails")
      let parsedLocator = try RoutingDomainDecoder.decodeJSONObject(PolicyBindingLocator.self, from: targetDetail["locator"]!)
      let parsedCandidate = try RoutingDomainDecoder.decodeJSONObject(PolicyServerRef.self, from: targetDetail["candidateServer"]!)
      let parsedRev = (targetDetail["expectedRevision"] as? NSNumber)?.uint64Value ?? 0
      let parsedDigest = targetDetail["candidateIdentityDigest"] as? String ?? ""
      try expect(parsedRev == mStore.coordinatedRevision && !parsedDigest.isEmpty, "snapshot pending detail missing revision/digest")
      _ = try mStore.confirmRoutingTarget(PolicyIdentityConfirmation(
        locator: parsedLocator,
        expectedRevision: parsedRev,
        candidateServer: parsedCandidate,
        candidateIdentityDigest: parsedDigest,
        decision: .acceptCandidate
      ))
      if case .custom("r-bg", _, _, .server(let confirmedRef)) = mStore.routing.profilePolicy(id: bgProvProfileID)?.rules[1] {
        try expect(confirmedRef == PolicyServerRef(subscriptionId: bgSub, nodeId: bgNodes[0]), "confirmed ref mismatch")
      } else { throw Failure(message: "snapshot-driven confirmation did not restore server target") }

      // Finding 11: Restore refuses over-budget active policy via Rust routingPolicyBudget (desktop: 16 members; iOS: 4 members)
      let budgetSrcDir = dir.appendingPathComponent("budget-src")
      let budgetSecrets = MemorySecrets()
      let budgetSrc = try openStore(at: budgetSrcDir, secrets: budgetSecrets, policyGroupsEnabled: true)
      var fiveLinks: [String] = []
      for i in 1...5 {
        fiveLinks.append("vless://11111111-1111-4000-8000-00000000000\(i)@198.51.100.\(20 + i):443?encryption=none&security=tls&sni=b\(i).example.invalid&type=tcp#B\(i)")
      }
      let bSub = try await budgetSrc.registerProfiles(fiveLinks.joined(separator: "\n"))
      _ = try await budgetSrc.refresh(id: bSub)
      let bNodes = nodeIDs(in: budgetSrc, subID: bSub)
      let bProfile = try budgetSrc.routing.create(profileV1JSON)
      _ = try budgetSrc.routing.assign(subscriptionID: bSub, profileID: bProfile)
      let fiveGroup = PolicyGroup(
        id: "g-five", name: "FiveMembers", strategy: .select,
        members: bNodes.enumerated().map { PolicyGroupMember(id: "m\($0.offset + 1)", server: PolicyServerRef(subscriptionId: bSub, nodeId: $0.element)) },
        selectedMemberId: "m1", blockedReason: nil
      )
      _ = try budgetSrc.savePolicyGroup(fiveGroup, expectedRevision: budgetSrc.coordinatedRevision)
      _ = try budgetSrc.updateRoutingPolicy(
        profileID: bProfile,
        policy: RoutingPolicyDocument(rules: [
          .builtin(action: "block"),
          .custom(id: "r-five", domains: ["domain:five.example.invalid"], ips: [], target: .group("g-five")),
          .builtin(action: "proxy"),
          .builtin(action: "direct"),
        ]),
        expectedRevision: budgetSrc.coordinatedRevision
      )
      // A Telegram proxy beside an active policy is a server no rule may use, not a broken backup.
      _ = try await budgetSrc.registerProfiles("tg://proxy?server=192.0.2.2&port=443&secret=000102030405060708090a0b0c0d0e0f")
      let fiveBackup = try budgetSrc.backupCatalogV2()
      // Restoring a 5-member active group onto an iOS-class device (cap 4) fails closed with policy_budget_exceeded!
      let iosTargetDir = dir.appendingPathComponent("budget-ios-target")
      let iosTargetSecrets = MemorySecrets()
      let iosTarget = try openStore(at: iosTargetDir, secrets: iosTargetSecrets, policyGroupsEnabled: true)
      iosTarget.budgetDeviceClass = "ios"
      do {
        _ = try await iosTarget.beginBackupRestore(fiveBackup.document)
        throw Failure(message: "over-budget 5-member policy restored on iOS device class")
      } catch RoutingStoreError.policy(let err) {
        try expect(err.code == "policy_budget_exceeded" && err.dimension == "membersPerReachableGroup" && err.allowed == 4,
          "unexpected budget error: \(err)")
      }
      try expect(iosTargetSecrets.values.isEmpty && !iosTarget.publicationInProgress,
        "rejected over-budget restore leaked secrets or left journal behind")
      // Desktop class (cap 16) admits the 5-member backup cleanly!
      let desktopTarget = try openStore(at: dir.appendingPathComponent("budget-desktop-target"), secrets: MemorySecrets(), policyGroupsEnabled: true)
      _ = try await desktopTarget.beginBackupRestore(fiveBackup.document)
      try desktopTarget.finishBackupRestore()
      try expect(desktopTarget.routing.policyGroupsSnapshot().first?.members.count == 5, "desktop restore did not keep 5-member group")
    }

    try await record("PR 29 Round 2 fixes: missing-owner v1 backup, post-journal credential cleanup, v1/stale-journal revision persistence, query/schemeless F7 links, empty-list budget, and in-memory F7 backoff") {
      let dir = directory.appendingPathComponent("r2-verify-fixes")
      // #1: Existing derivative whose owner subscription was previously deleted is excluded from v1 backup (matching v2).
      let r2Dir = dir.appendingPathComponent("r2-fixes-\(UUID().uuidString)")
      let r2Secrets = MemorySecrets()
      let r2Store = try openStore(at: r2Dir, secrets: r2Secrets, policyGroupsEnabled: true)
      let keepSub = try await r2Store.registerProfiles(vlessA)
      _ = try await r2Store.refresh(id: keepSub)
      // Create a derivative referencing an owner subscription ID that no longer exists in SubscriptionStore.
      let orphanDir = r2Dir.appendingPathComponent("routing")
      let orphanProfile = try r2Store.routing.create(profileV1JSON)
      let routingFile = orphanDir.appendingPathComponent("routing-v1.json")
      var rawRouting = try JSONSerialization.jsonObject(with: savedCatalog(routingFile)) as! [String: Any]
      var rawProfiles = rawRouting["profiles"] as! [[String: Any]]
      for i in rawProfiles.indices where rawProfiles[i]["id"] as? String == orphanProfile {
        rawProfiles[i]["derivedFromSubscriptionIDs"] = ["deleted-owner-sub-id"]
      }
      rawRouting["profiles"] = rawProfiles
      try JSONSerialization.data(withJSONObject: rawRouting, options: [.sortedKeys]).write(to: routingFile, options: [.atomic])
      let r2Reloaded = try openStore(at: r2Dir, secrets: r2Secrets, policyGroupsEnabled: true)
      let v1Doc = try r2Reloaded.backupCatalog().document
      let v1RouteIDs = (v1Doc["routes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
      try expect(!v1RouteIDs.contains(orphanProfile), "v1 backup leaked derivative whose owner subscription was missing")

      // #6: V1 routing mutation persists coordinatedRevision to disk across restart (not wiped back to 0).
      let v1RevDir = dir.appendingPathComponent("r2-v1-rev-\(UUID().uuidString)")
      let v1RevSecrets = MemorySecrets()
      let v1RevStore = try openStore(at: v1RevDir, secrets: v1RevSecrets)
      try expect(v1RevStore.coordinatedRevision == 0, "fresh store starts at rev 0")
      _ = try v1RevStore.routing.create(profileV1JSON)
      let revAfterCreate = v1RevStore.coordinatedRevision
      try expect(revAfterCreate >= 1, "v1 routing create must advance coordinatedRevision")
      let v1RevRestarted = try openStore(at: v1RevDir, secrets: v1RevSecrets)
      try expect(v1RevRestarted.coordinatedRevision == revAfterCreate,
        "v1 coordinatedRevision lost across restart: expected \(revAfterCreate), got \(v1RevRestarted.coordinatedRevision)")

      // #5: Stale journal when subscriptions-v1.json is missing and routing has a strictly higher revision
      // discards the journal without rolling back routing and persists synchronized revision to disk.
      let staleDir = dir.appendingPathComponent("r2-stale-no-sub-\(UUID().uuidString)")
      let staleSecrets = MemorySecrets()
      let staleInit = try openStore(at: staleDir, secrets: staleSecrets)
      let keptID = try staleInit.routing.create(profileV1JSON)
      let staleSnap = try staleInit.routing.checkpoint()
      // Bump routing to a higher revision (> 1), then delete subscriptions-v1.json and plant a stale targetRevision=1 journal.
      _ = try staleInit.routing.create(profileV1JSON)
      _ = try staleInit.routing.create(profileV1JSON)
      let highRev = staleInit.routing.currentRevision
      try expect(highRev > 1, "expected routing revision > 1")
      let subFile = staleDir.appendingPathComponent("subscriptions-v1.json")
      try? FileManager.default.removeItem(at: subFile)
      let emptySubData = Data(#"{"schemaVersion":1,"subscriptions":[]}"#.utf8)
      let staleJournal: [String: Any] = [
        "schemaVersion": 2,
        "subscriptions": emptySubData.base64EncodedString(),
        "routing": staleSnap.base64EncodedString(),
        "subscriptionID": "stale-sub",
        "approvedChain": [String](),
        "candidateSecretRefs": ["orphaned.secret.ref"],
        "baseRevision": 0,
        "targetRevision": 1,
        "phase": "prepared",
      ]
      try JSONSerialization.data(withJSONObject: staleJournal, options: [.sortedKeys])
        .write(to: staleDir.appendingPathComponent("refresh-transaction-v1.json"), options: [.atomic])
      let staleRecovered = try openStore(at: staleDir, secrets: staleSecrets)
      try expect(staleRecovered.coordinatedRevision == highRev, "stale journal rolled back higher routing revision")
      try expect(!FileManager.default.fileExists(atPath: staleDir.appendingPathComponent("refresh-transaction-v1.json").path),
        "stale journal was not removed")
      try expect(FileManager.default.fileExists(atPath: subFile.path),
        "stale journal recovery did not persist synchronized revision to subscriptions-v1.json")
      let staleProfiles = (staleRecovered.routing.snapshot()["profiles"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
      try expect(staleProfiles.contains(keptID) && staleProfiles.count == 3, "newer routing profiles were rolled back by stale journal")
      let staleReload2 = try openStore(at: staleDir, secrets: staleSecrets)
      try expect(staleReload2.coordinatedRevision == highRev, "synchronized revision was not persisted across second restart")

      // #4: finishBackupRestore and delete(id:) never delete Keychain secrets while the journal file still exists on disk!
      let credDir = dir.appendingPathComponent("r2-cred-order-\(UUID().uuidString)")
      let credSecrets = MemorySecrets()
      let journalPath = credDir.appendingPathComponent("refresh-transaction-v1.json").path
      var deletedWhileJournalExisted = false
      let baseAccess = credSecrets.access()
      let guardedAccess = SubscriptionSecretAccess(
        add: baseAccess.add,
        copy: baseAccess.copy,
        update: baseAccess.update,
        delete: { query in
          if FileManager.default.fileExists(atPath: journalPath) {
            deletedWhileJournalExisted = true
          }
          return baseAccess.delete(query)
        },
        accessGroup: baseAccess.accessGroup
      )
      let credStore = try SubscriptionStore(
        directory: credDir,
        routing: RoutingStore(directory: credDir.appendingPathComponent("routing")),
        secretAccess: guardedAccess
      )
      credStore.publishRefresh = { [weak credStore] candidate in
        guard let credStore else { return }
        _ = try credStore.beginPublication(candidate)
        try credStore.finishPublication(candidate)
      }
      let credSub = try await credStore.registerProfiles(vlessA)
      _ = try await credStore.refresh(id: credSub)
      let credBackup = try credStore.backupCatalog().document
      deletedWhileJournalExisted = false
      _ = try await credStore.beginBackupRestore(credBackup)
      try credStore.finishBackupRestore()
      try expect(!deletedWhileJournalExisted, "finishBackupRestore deleted a Keychain secret while journal still permitted rollback")
      let restoredSubID = ((credStore.snapshot()["subscriptions"] as? [[String: Any]])?.first?["id"] as? String)!
      deletedWhileJournalExisted = false
      _ = try await credStore.delete(id: restoredSubID, synchronize: {})
      try expect(!deletedWhileJournalExisted, "delete(id:) deleted a Keychain secret while journal still permitted rollback")

      // #9: Query-form (add?data=, onadd?data=) and schemeless (://routing/add/, ://routing/onadd/) links carrying
      // forbidden elarniGroups / policyGroupImportVersion keys are rejected before decodeRouting!
      let mixedAuto = #"{"Name":"Bypass","GlobalProxy":"true","RouteOrder":"block-proxy-direct","elarniGroups":[{"name":"Auto","type":"url-test","options":["a"]}]}"#
      let mixedForged = #"{"Name":"Forged","GlobalProxy":"true","RouteOrder":"block-proxy-direct","policyGroupImportVersion":1}"#
      for rawJSON in [mixedAuto, mixedForged] {
        let b64 = Data(rawJSON.utf8).base64EncodedString()
        let pct = b64.replacingOccurrences(of: "+", with: "%2B")
          .replacingOccurrences(of: "/", with: "%2F")
          .replacingOccurrences(of: "=", with: "%3D")
        for link in [
          "happ://routing/add?data=\(pct)",
          "elarni://routing/onadd?data=\(pct)",
          "://routing/add/\(b64)",
          "://routing/onadd/\(b64)",
          "://routing/add?data=\(pct)",
          "://routing/onadd?data=\(pct)",
        ] {
          try rejects { _ = try RoutingDomainDecoder.decode(link) }
        }
      }

      // #11: Verified empty managed list is excluded from enforcePolicyBudget on updateRoutingPolicy,
      // and expanding a referenced group via savePolicyGroup cannot bypass budget!
      let emptyListDir = dir.appendingPathComponent("r2-empty-budget-\(UUID().uuidString)")
      let emptyListSecrets = MemorySecrets()
      let emptyListStore = try openStore(at: emptyListDir, secrets: emptyListSecrets, policyGroupsEnabled: true)
      emptyListStore.budgetDeviceClass = "ios" // iOS limit: 4 members/group
      var fiveLinks2: [String] = []
      for i in 1...5 {
        fiveLinks2.append("vless://22222222-2222-4000-8000-00000000000\(i)@198.51.100.\(30 + i):443?encryption=none&security=tls&sni=e\(i).example.invalid&type=tcp#E\(i)")
      }
      let eSub = try await emptyListStore.registerProfiles(fiveLinks2.joined(separator: "\n"))
      _ = try await emptyListStore.refresh(id: eSub)
      let eNodes = nodeIDs(in: emptyListStore, subID: eSub)
      let managedProfileJSON = #"{"Name":"EmptyManaged","GlobalProxy":"true","RouteOrder":"block-proxy-direct","ManagedSources":[{"id":"m-empty","url":"https://lists.example.invalid/empty.txt","destination":"block","matchMode":"exact"}]}"#
      let eProfile = try emptyListStore.routing.create(managedProfileJSON)
      let fiveGroup2 = PolicyGroup(
        id: "g-five-empty", name: "FiveBehindEmpty", strategy: .select,
        members: eNodes.enumerated().map { PolicyGroupMember(id: "m\($0.offset + 1)", server: PolicyServerRef(subscriptionId: eSub, nodeId: $0.element)) },
        selectedMemberId: "m1", blockedReason: nil
      )
      _ = try emptyListStore.savePolicyGroup(fiveGroup2, expectedRevision: emptyListStore.coordinatedRevision)
      let managedPolicy = RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .managed(sourceId: "m-empty", target: .group("g-five-empty")),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ])
      // While m-empty is missing/unfetched -> conservatively counted -> iOS 4-member cap rejects!
      do {
        _ = try emptyListStore.updateRoutingPolicy(profileID: eProfile, policy: managedPolicy, expectedRevision: emptyListStore.coordinatedRevision)
        throw Failure(message: "missing managed list targeting 5-member group was admitted on iOS")
      } catch RoutingStoreError.policy(let err) {
        try expect(err.code == "policy_budget_exceeded", "expected policy_budget_exceeded, got \(err)")
      }
      // Once m-empty is verified empty (lastSuccessfulFetch != nil, domains: []) -> NOT counted as reachable -> admitted on iOS!
      let eRoutingFile = emptyListDir.appendingPathComponent("routing/routing-v1.json")
      var eRaw = try JSONSerialization.jsonObject(with: savedCatalog(eRoutingFile)) as! [String: Any]
      var eProfs = eRaw["profiles"] as! [[String: Any]]
      for i in eProfs.indices where eProfs[i]["id"] as? String == eProfile {
        var sources = eProfs[i]["managedSources"] as! [[String: Any]]
        sources[0]["domains"] = [String]()
        sources[0]["lastSuccessfulFetch"] = 1.0
        eProfs[i]["managedSources"] = sources
      }
      eRaw["profiles"] = eProfs
      try JSONSerialization.data(withJSONObject: eRaw, options: [.sortedKeys]).write(to: eRoutingFile, options: [.atomic])
      let emptyListReloaded = try openStore(at: emptyListDir, secrets: emptyListSecrets, policyGroupsEnabled: true)
      emptyListReloaded.budgetDeviceClass = "ios"
      _ = try emptyListReloaded.updateRoutingPolicy(profileID: eProfile, policy: managedPolicy, expectedRevision: emptyListReloaded.coordinatedRevision)
      // Expanding an actively referenced 4-member group to 5 members on iOS via savePolicyGroup is also rejected!
      let fourGroup = PolicyGroup(
        id: "g-four-active", name: "FourActive", strategy: .select,
        members: eNodes.prefix(4).enumerated().map { PolicyGroupMember(id: "m\($0.offset + 1)", server: PolicyServerRef(subscriptionId: eSub, nodeId: $0.element)) },
        selectedMemberId: "m1", blockedReason: nil
      )
      _ = try emptyListReloaded.savePolicyGroup(fourGroup, expectedRevision: emptyListReloaded.coordinatedRevision)
      let activeProfile = try emptyListReloaded.routing.create(profileV1JSON)
      _ = try emptyListReloaded.updateRoutingPolicy(
        profileID: activeProfile,
        policy: RoutingPolicyDocument(rules: [
          .builtin(action: "block"),
          .custom(id: "r-act", domains: ["domain:act.example.invalid"], ips: [], target: .group("g-four-active")),
          .builtin(action: "proxy"),
          .builtin(action: "direct"),
        ]),
        expectedRevision: emptyListReloaded.coordinatedRevision
      )
      var grownGroup = fourGroup
      grownGroup.members.append(PolicyGroupMember(id: "m5", server: PolicyServerRef(subscriptionId: eSub, nodeId: eNodes[4])))
      do {
        _ = try emptyListReloaded.savePolicyGroup(grownGroup, expectedRevision: emptyListReloaded.coordinatedRevision)
        throw Failure(message: "expanding actively referenced group to 5 members passed on iOS")
      } catch RoutingStoreError.policy(let err) {
        try expect(err.code == "policy_budget_exceeded", "expected policy_budget_exceeded on group grow, got \(err)")
      }

      // P1 Regression: Overdue subscription hitting F7 refusal performs ZERO writes AND sets in-memory backoff (no zero-delay spin loop),
      // while an unrelated malformed Clash feed still records refresh_failed normally.
      let f7Dir = dir.appendingPathComponent("r2-f7-backoff-\(UUID().uuidString)")
      let f7Secrets = MemorySecrets()
      let f7Store = try openStore(at: f7Dir, secrets: f7Secrets)
      var f7Clock = Date(timeIntervalSince1970: 1_800_000_000)
      f7Store.now = { f7Clock }
      var nextFeedBody = vlessA
      let f7Server = try AssetFixtureServer { _, _ in .ok(Data(nextFeedBody.utf8)) }
      defer { f7Server.stop() }
      let f7Sub = try f7Store.register(urlText: "http://127.0.0.1:\(f7Server.port)/f7-backoff")
      _ = try await approveRefresh(f7Store, id: f7Sub)
      // Advance clock past regular interval so the subscription is overdue.
      f7Clock = f7Clock.addingTimeInterval(24 * 3600)
      try expect(f7Store.dueSubscriptions() == [f7Sub], "subscription must be overdue before F7 test")
      let subBytesBefore = try Data(contentsOf: f7Dir.appendingPathComponent("subscriptions-v1.json"))
      let revBeforeF7 = f7Store.coordinatedRevision
      nextFeedBody = """
      proxies:
        - name: p1
          type: ss
          server: 198.51.100.40
          port: 443
          cipher: aes-128-gcm
          password: test
      proxy-groups:
        - name: Auto
          type: url-test
          proxies: [p1]
      """
      do {
        _ = try await f7Store.refresh(id: f7Sub, interactive: false)
        throw Failure(message: "disabled automatic Clash feed succeeded")
      } catch SubscriptionError.incompatibleProfile {}
      let subBytesAfter = try Data(contentsOf: f7Dir.appendingPathComponent("subscriptions-v1.json"))
      try expect(subBytesAfter == subBytesBefore && f7Store.coordinatedRevision == revBeforeF7,
        "F7 refusal mutated subscriptions-v1.json or coordinatedRevision")
      try expect(f7Store.dueSubscriptions().isEmpty, "overdue F7-refused subscription stayed immediately due (spin loop)")
      let nextDue = try expectNonNil(f7Store.nextRefreshDate(), "missing nextRefreshDate after F7 refusal")
      try expect(nextDue >= f7Clock.addingTimeInterval(300), "in-memory F7 backoff delay too short: \(nextDue.timeIntervalSince(f7Clock))")

      // Verify-2 #8a: Quoted YAML key `"type": "url-test"` is also classified as F7 (zero writes + backoff).
      f7Clock = nextDue.addingTimeInterval(1)
      let subBytesBeforeQuoted = try Data(contentsOf: f7Dir.appendingPathComponent("subscriptions-v1.json"))
      let revBeforeQuoted = f7Store.coordinatedRevision
      nextFeedBody = """
      proxies:
        - name: p1
          type: ss
          server: 198.51.100.40
          port: 443
          cipher: aes-128-gcm
          password: test
      "proxy-groups":
        - name: AutoQuoted
          "type": "url-test"
          proxies: [p1]
      """
      do {
        _ = try await f7Store.refresh(id: f7Sub, interactive: false)
        throw Failure(message: "quoted automatic Clash feed succeeded")
      } catch SubscriptionError.incompatibleProfile {}
      try expect(try Data(contentsOf: f7Dir.appendingPathComponent("subscriptions-v1.json")) == subBytesBeforeQuoted &&
                 f7Store.coordinatedRevision == revBeforeQuoted,
        "quoted automatic Clash F7 refusal mutated store or revision")
      let nextDueQuoted = try expectNonNil(f7Store.nextRefreshDate(), "missing nextRefreshDate after quoted F7 refusal")
      try expect(nextDueQuoted >= f7Clock.addingTimeInterval(1800), "second F7 refusal did not escalate backoff")

      // Verify-2 #8c: JSON-form Clash automatic group (`unsupported_profile` without clash category) is ALSO F7 (zero writes + backoff).
      f7Clock = nextDueQuoted.addingTimeInterval(1)
      let subBytesBeforeJSON = try Data(contentsOf: f7Dir.appendingPathComponent("subscriptions-v1.json"))
      let revBeforeJSON = f7Store.coordinatedRevision
      nextFeedBody = #"{"proxies":[{"name":"p1","type":"ss","server":"198.51.100.40","port":443,"cipher":"aes-128-gcm","password":"test"}],"proxy-groups":[{"name":"AutoJson","type":"url-test","proxies":["p1"]}]}"#
      do {
        _ = try await f7Store.refresh(id: f7Sub, interactive: false)
        throw Failure(message: "JSON-form automatic Clash feed succeeded")
      } catch SubscriptionError.incompatibleProfile {}
      try expect(try Data(contentsOf: f7Dir.appendingPathComponent("subscriptions-v1.json")) == subBytesBeforeJSON &&
                 f7Store.coordinatedRevision == revBeforeJSON,
        "JSON-form automatic Clash F7 refusal mutated store or revision")
      let nextDueJSON = try expectNonNil(f7Store.nextRefreshDate(), "missing nextRefreshDate after JSON F7 refusal")
      try expect(nextDueJSON >= f7Clock.addingTimeInterval(14400), "third F7 refusal did not reach 4h backoff")

      // Verify-2 #8b: Malformed manual `select` group with an unknown field is NOT F7 and records refresh_failed.
      f7Clock = nextDueJSON.addingTimeInterval(1)
      nextFeedBody = """
      proxies:
        - name: p1
          type: ss
          server: 198.51.100.40
          port: 443
          cipher: aes-128-gcm
          password: test
      proxy-groups:
        - name: ManualBad
          type: select
          proxies: [p1]
          unknownExtraField: 123
      """
      do {
        _ = try await f7Store.refresh(id: f7Sub, interactive: false)
        throw Failure(message: "malformed manual select Clash feed succeeded")
      } catch SubscriptionError.incompatibleProfile {}
      let afterBadSelect = (f7Store.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == f7Sub }!
      try expect(afterBadSelect["status"] as? String == "refresh_failed",
        "malformed manual select with unknown field did not record refresh_failed (got \(afterBadSelect["status"] ?? "nil"))")

      // Reset to healthy status, then verify unrelated malformed Clash proxy feed independently records refresh_failed.
      nextFeedBody = vlessA
      _ = try await f7Store.refresh(id: f7Sub, interactive: true)
      let afterHealthy = (f7Store.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == f7Sub }!
      try expect(afterHealthy["status"] as? String == "ready", "expected ready status before malformed proxy check")
      nextFeedBody = """
      proxies:
        - name: broken
          type: vless
          server: 198.51.100.40
          port: not-a-port
      """
      do {
        _ = try await f7Store.refresh(id: f7Sub, interactive: false)
        throw Failure(message: "malformed Clash proxy feed succeeded")
      } catch SubscriptionError.incompatibleProfile {}
      let afterMalformed = (f7Store.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == f7Sub }!
      try expect(afterMalformed["status"] as? String == "refresh_failed",
        "unrelated malformed Clash proxy feed did not record refresh_failed (got \(afterMalformed["status"] ?? "nil"))")

      // Verify-2 #4a: Failed catalog write during routing revision sync restores BOTH in-memory revisions and disk.
      let failRevDir = dir.appendingPathComponent("r2-fail-rev-\(UUID().uuidString)")
      let failRevSecrets = MemorySecrets()
      let failRevStore = try openStore(at: failRevDir, secrets: failRevSecrets)
      _ = try failRevStore.routing.create(profileV1JSON)
      let savedRev = failRevStore.coordinatedRevision
      let failSubURL = failRevDir.appendingPathComponent("subscriptions-v1.json")
      let savedSubData = try Data(contentsOf: failSubURL)
      try FileManager.default.removeItem(at: failSubURL)
      try FileManager.default.createDirectory(at: failSubURL, withIntermediateDirectories: true)
      do {
        _ = try failRevStore.routing.create(profileV1JSON)
        throw Failure(message: "routing.create succeeded when subscriptions-v1.json was unwritable")
      } catch {}
      try expect(failRevStore.coordinatedRevision == savedRev && failRevStore.routing.currentRevision == savedRev,
        "failed catalog write leaked in-memory revision: coord=\(failRevStore.coordinatedRevision), routing=\(failRevStore.routing.currentRevision), expected=\(savedRev)")
      try FileManager.default.removeItem(at: failSubURL)
      try savedSubData.write(to: failSubURL, options: [.atomic])
      let failRevReloaded = try openStore(at: failRevDir, secrets: failRevSecrets)
      try expect(failRevReloaded.coordinatedRevision == savedRev && failRevReloaded.routing.currentRevision == savedRev,
        "failed catalog write leaked on-disk revision")

      // Verify-2 #4b: Active routing publication never double-bumps past marker.targetRevision.
      let txRevDir = dir.appendingPathComponent("r2-tx-rev-\(UUID().uuidString)")
      let txRevSecrets = MemorySecrets()
      let txRevStore = try openStore(at: txRevDir, secrets: txRevSecrets)
      let txBaseRev = txRevStore.coordinatedRevision
      try txRevStore.beginRoutingPublication()
      _ = try txRevStore.routing.create(profileV1JSON)
      try expect(txRevStore.coordinatedRevision == txBaseRev,
        "routing mutation inside active transaction prematurely advanced coordinatedRevision")
      try expect(txRevStore.routing.currentRevision == txBaseRev + 1,
        "routing mutation inside active transaction exceeded targetRevision")
      try txRevStore.finishRoutingPublication()
      try expect(txRevStore.coordinatedRevision == txBaseRev + 1 && txRevStore.routing.currentRevision == txBaseRev + 1,
        "finishRoutingPublication double-bumped revision: coord=\(txRevStore.coordinatedRevision), routing=\(txRevStore.routing.currentRevision), expected=\(txBaseRev + 1)")

      // Verify-2 #6: updateRoutingPolicy & beginBackupRestore measure Rust-normalized RouteModelV2 bytes
      // (including IDN->Punycode expansion that grows a <2 MiB raw model past iOS's 2 MiB limit).
      let bigModelDir = dir.appendingPathComponent("r2-big-model-\(UUID().uuidString)")
      let bigModelSecrets = MemorySecrets()
      let bigModelStore = try openStore(at: bigModelDir, secrets: bigModelSecrets, policyGroupsEnabled: true)
      bigModelStore.budgetDeviceClass = "ios"
      let bigSub = try await bigModelStore.registerProfiles(vlessA)
      _ = try await bigModelStore.refresh(id: bigSub)
      let bigNodes = nodeIDs(in: bigModelStore, subID: bigSub)
      let bigProfile = try bigModelStore.routing.create(profileV1JSON)
      // 12,000 IDN domains with 20 `ö` labels: ~1.10 MiB raw UTF-8, expanding to ~2.30 MiB after Punycode normalization (> iOS 2 MiB cap).
      let idnLabels = Array(repeating: "ö", count: 20).joined(separator: ".")
      let idnDomains = (0..<12_000).map { String(format: "domain:d%05d.%@.example.invalid", $0, idnLabels) }
      let rawApproxBytes = idnDomains.reduce(0) { $0 + $1.utf8.count + 3 }
      try expect(rawApproxBytes < 2_097_152, "IDN fixture raw size should be below 2 MiB before Punycode expansion (got \(rawApproxBytes))")
      let idnPolicy = RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-idn", domains: idnDomains, ips: [], target: .server(PolicyServerRef(subscriptionId: bigSub, nodeId: bigNodes[0]))),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ])
      do {
        _ = try bigModelStore.updateRoutingPolicy(profileID: bigProfile, policy: idnPolicy, expectedRevision: bigModelStore.coordinatedRevision)
        throw Failure(message: "IDN-expanded >2MiB effectiveRouteModel policy was admitted on iOS")
      } catch RoutingStoreError.policy(let err) {
        try expect(err.code == "policy_budget_exceeded" && err.dimension == "effectiveRouteModelBytes" && err.allowed == 2_097_152,
          "expected effectiveRouteModelBytes budget error on IDN expansion, got \(err)")
      }
      // Desktop class admits it, exports v2 backup, and iOS restore rejects it via effectiveRouteModelBytes!
      bigModelStore.budgetDeviceClass = "desktop"
      _ = try bigModelStore.routing.assign(subscriptionID: bigSub, profileID: bigProfile)
      _ = try bigModelStore.updateRoutingPolicy(profileID: bigProfile, policy: idnPolicy, expectedRevision: bigModelStore.coordinatedRevision)
      let idnBackup = try bigModelStore.backupCatalogV2().document
      let iosRestoreIDN = try openStore(at: dir.appendingPathComponent("r2-idn-ios-restore-\(UUID().uuidString)"), secrets: MemorySecrets(), policyGroupsEnabled: true)
      iosRestoreIDN.budgetDeviceClass = "ios"
      do {
        _ = try await iosRestoreIDN.beginBackupRestore(idnBackup)
        throw Failure(message: "iOS backup restore admitted IDN-expanded >2MiB effectiveRouteModel")
      } catch RoutingStoreError.policy(let err) {
        try expect(err.code == "policy_budget_exceeded" && err.dimension == "effectiveRouteModelBytes" && err.allowed == 2_097_152,
          "expected effectiveRouteModelBytes budget error on iOS restore, got \(err)")
      }
    }

    return count
  }

  private static func expectNonNil<T>(_ value: T?, _ message: String) throws -> T {
    guard let value else { throw Failure(message: message) }
    return value
  }

  /// A refresh nobody started that meets an answer needing approval, or a device reply, is tried again later
  /// instead of never; Reset device ID makes it due at once.
  static func scheduledRetryChecks(fixture: URL) async throws -> Int {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-retries-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let store = try memoryStore(directory)
    store.publishRefresh = { [weak store] candidate in
      guard let store else { throw Failure(message: "retry fixture store released") }
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    var clock = Date()
    store.now = { clock }
    func mode(_ value: String) async throws {
      _ = try await URLSession.shared.data(from: fixture.appendingPathComponent("mode")
        .appending(queryItems: [URLQueryItem(name: "value", value: value)]))
    }
    func status() -> String? { (store.snapshot()["subscriptions"] as! [[String: Any]])[0]["status"] as? String }
    try await mode("baseline")
    // The loopback fixture over plain HTTP needs the user's approval.
    let id = try store.register(urlText: fixture.appendingPathComponent("feed").absoluteString)
    for _ in 0..<2 {
      let automatic = try await store.refresh(id: id, interactive: false)
      try expect(automatic.warning == nil && status() == "approval_required", "a refresh nobody started asked for approval")
      try expect(store.dueSubscriptions().isEmpty && store.nextRefreshDate() == clock.addingTimeInterval(7200),
        "an approval requirement was not retried in two hours")
      clock = clock.addingTimeInterval(7200)
      try expect(store.dueSubscriptions() == [id], "the approval retry was not due")
    }
    var result = try await store.refresh(id: id)
    try expect(result.warning?.challenge != nil, "the user's refresh did not offer the approval")
    for _ in 0..<8 {
      guard let challenge = result.warning?.challenge else { break }
      result = try await store.refresh(id: id, challenge: challenge)
    }
    try expect(result.warning == nil && status() == "ready", "the approved refresh did not publish")
    print("PASS a refresh nobody started that needs approval asks for nothing and is retried in two hours")

    // The fixture's provider names a six-hour interval.
    try await mode("device_limit")
    for interactive in [true, false] {
      do { _ = try await store.refresh(id: id, interactive: interactive); throw Failure(message: "a device limit published") }
      catch let failure as Failure { throw failure }
      catch { }
      try expect(status() == "device_limit" && store.dueSubscriptions().isEmpty &&
        store.nextRefreshDate() == clock.addingTimeInterval(6 * 3600), "a device reply was not asked again an interval later")
      clock = clock.addingTimeInterval(6 * 3600)
      try expect(store.dueSubscriptions() == [id], "the device reply's next refresh was not due")
    }
    // Hours before that next refresh, Reset device ID makes it due.
    clock = clock.addingTimeInterval(-5 * 3600)
    try expect(store.dueSubscriptions().isEmpty, "the device reply's next refresh was due early")
    _ = try store.resetDeviceID(subscriptionID: id)
    try expect(store.dueSubscriptions() == [id] && store.nextRefreshDate() == clock, "a device ID reset did not make the refresh due")
    try await mode("baseline")
    _ = try await store.refresh(id: id, interactive: false)
    try expect(status() == "ready", "the refresh after a device ID reset failed")
    print("PASS a device reply is asked again an interval later, and at once after Reset device ID")
    return 2
  }

  static func refreshConcurrencyChecks(fixture: URL) async throws -> Int {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-refresh-queue-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let secrets = MemorySecrets()
    let store = try memoryStore(directory, secrets)
    var blockNext = false
    var release: CheckedContinuation<Void, Never>?
    let (entered, enteredEvents) = AsyncStream<Void>.makeStream()
    var enteredIterator = entered.makeAsyncIterator()
    let (enqueued, enqueuedEvents) = AsyncStream<Void>.makeStream()
    var enqueuedIterator = enqueued.makeAsyncIterator()
    defer { enteredEvents.finish(); enqueuedEvents.finish() }
    var formats: [String] = []
    store.publishRefresh = { candidate in
      if blockNext {
        blockNext = false
        await withCheckedContinuation { continuation in
          release = continuation
          enteredEvents.yield(())
        }
      }
      try Task.checkCancellation()
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
      let groups = store.snapshot()["subscriptions"] as! [[String: Any]]
      formats.append(groups[0]["format"] as! String)
    }
    // The feed formats come from a 3x-ui account page the refresh follows, not from an account-info request of
    // its own (D-4), so this subscription is the page.
    let id = try store.register(urlText: fixture.appendingPathComponent("feed").absoluteString + "?format=info")
    var result = try await store.refresh(id: id)
    for _ in 0..<8 {
      guard let challenge = result.warning?.challenge else { break }
      result = try await store.refresh(id: id, challenge: challenge)
    }
    try expect(result.warning == nil && formats == ["source"], "refresh queue fixture did not publish")
    func enqueue(format: String? = nil, challenge: String? = nil) -> Task<SubscriptionOperationResult, Error> {
      Task { @MainActor in
        enqueuedEvents.yield(())
        return try await store.refresh(id: id, challenge: challenge, format: format)
      }
    }

    blockNext = true
    let owner = Task { try await store.refresh(id: id, interactive: false) }
    _ = await enteredIterator.next()
    let cancelledWaiter = enqueue(format: "json")
    _ = await enqueuedIterator.next()
    cancelledWaiter.cancel()
    release!.resume()
    _ = try await owner.value
    do { _ = try await cancelledWaiter.value; throw Failure(message: "cancelled refresh waiter succeeded") }
    catch is CancellationError { }
    try expect(formats == ["source", "source"], "waiter cancellation cancelled the owner or published another format")
    print("PASS cancelling a queued refresh leaves its current owner running")

    blockNext = true
    let automatic = Task { try await store.refresh(id: id, interactive: false) }
    _ = await enteredIterator.next()
    let foreground = enqueue(format: "json")
    _ = await enqueuedIterator.next()
    release!.resume()
    let backgroundResult = try await automatic.value
    let foregroundResult = try await foreground.value
    try expect(backgroundResult.warning == nil && foregroundResult.warning != nil,
      "foreground format or interactive approval was replaced by the background result")
    print("PASS queued foreground refresh retains its format and interactive approval")

    blockNext = true
    let beforeApproval = Task { try await store.refresh(id: id, interactive: false) }
    _ = await enteredIterator.next()
    let approved = enqueue(format: "json", challenge: foregroundResult.warning!.challenge)
    _ = await enqueuedIterator.next()
    release!.resume()
    _ = try await beforeApproval.value
    var approvedResult = try await approved.value
    for _ in 0..<8 {
      guard let challenge = approvedResult.warning?.challenge else { break }
      approvedResult = try await store.refresh(id: id, challenge: challenge, format: "json")
    }
    try expect(approvedResult.warning == nil && formats.last == "json", "queued refresh discarded its approval challenge")
    print("PASS queued refresh consumes its own approval challenge")

    blockNext = true
    let optionsOwner = Task { try await store.refresh(id: id) }
    _ = await enteredIterator.next()
    _ = try store.updateFetchOptions(id: id, options: ["fallbackHosts": [String]()])
    release!.resume()
    do { _ = try await optionsOwner.value; throw Failure(message: "obsolete fetch options published") }
    catch is CancellationError { }
    let afterOptions = try await store.refresh(id: id)
    try expect(afterOptions.warning == nil, "changed fetch options left a cancelled refresh cached")
    print("PASS changing fetch options cancels obsolete work and permits the next refresh")

    blockNext = true
    let lastOwner = Task { try await store.refresh(id: id) }
    _ = await enteredIterator.next()
    let lastWaiter = enqueue()
    _ = await enqueuedIterator.next()
    store.cancelRefreshes()
    release!.resume()
    for task in [lastOwner, lastWaiter] {
      do { _ = try await task.value; throw Failure(message: "cancel-all allowed queued refresh to restart") }
      catch is CancellationError { }
    }
    _ = try await store.refresh(id: id)
    print("PASS cancel-all stops current and queued refreshes without blocking future requests")
    return 5
  }

  static func nodeEditChecks() async throws -> Int {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-node-edit-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let secrets = MemorySecrets()
    func open() throws -> SubscriptionStore {
      let store = try memoryStore(directory, secrets)
      store.publishRefresh = { [weak store] candidate in
        guard let store else { throw SubscriptionError.invalidState }
        _ = try store.beginPublication(candidate)
        try store.finishPublication(candidate)
      }
      return store
    }
    func nodes(_ store: SubscriptionStore) -> [[String: Any]] {
      (store.snapshot()["subscriptions"] as! [[String: Any]])[0]["nodes"] as! [[String: Any]]
    }
    var store = try open()
    let id = try await store.registerProfiles("socks://127.0.0.1:1080#First\nsocks://127.0.0.1:1081#Second\nsocks://127.0.0.1:1082#Third")
    _ = try await store.refresh(id: id)
    let ids = nodes(store).map { $0["id"] as! String }
    try store.commitSelection(nodeID: ids[0])
    _ = try store.renameNode(id: ids[1], name: " Mine ")
    try rejects { _ = try store.renameNode(id: ids[1], name: "bad\u{0}name") }
    _ = try await store.refresh(id: id)
    store = try open()
    try expect(nodes(store).map { $0["name"] as! String } == ["First", "Mine", "Third"], "a server name was lost across refresh and relaunch")
    try expect(try store.sharingText(id: ids[1], subscription: false).contains(#""remarks":"Mine""#), "sharing used the provider name")
    _ = try store.renameNode(id: ids[1], name: "")
    try expect(nodes(store)[1]["name"] as? String == "Second", "an empty name did not restore the provider's")
    print("PASS a renamed server keeps its name across refresh and relaunch, and an empty name restores the provider's")

    let ref = try store.outboundRef(nodeID: ids[2])
    try rejects { _ = try store.deleteNode(id: ids[0]) }
    // A selection with the selected server, or one that would empty the group, deletes nothing.
    try rejects { _ = try store.deleteNodes(ids: [ids[2], ids[0]]) }
    try rejects { _ = try store.deleteNodes(ids: [ids[2], ids[1], ids[0]]) }
    try expect(nodes(store).count == 3, "a refused selection deleted servers")
    _ = try store.deleteNode(id: ids[2])
    store = try open()
    try expect(nodes(store).map { $0["id"] as! String } == Array(ids[0...1]) && store.selectedNodeID() == ids[0],
      "deleting a server changed the others or the selection")
    try store.reclaimRetiredSecrets()
    try expect(secrets.values.keys.allSatisfy { !$0.hasSuffix(ref) }, "a deleted server's secret was kept")
    _ = try store.deleteNode(id: ids[1])
    try rejects { _ = try store.deleteNode(id: ids[0]) }
    print("PASS deleting a server keeps the selected and last ones and reclaims its secret")
    return 2
  }

  static func hiddenServerChecks(fixture: URL) async throws -> Int {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-hidden-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let secrets = MemorySecrets()
    func open() throws -> SubscriptionStore {
      let store = try memoryStore(directory, secrets)
      store.publishRefresh = { [weak store] candidate in
        guard let store else { throw SubscriptionError.invalidState }
        _ = try store.beginPublication(candidate)
        try store.finishPublication(candidate)
      }
      return store
    }
    func mode(_ value: String) async throws {
      _ = try await URLSession.shared.data(from: fixture.appendingPathComponent("mode")
        .appending(queryItems: [URLQueryItem(name: "value", value: value)]))
    }
    func group(_ store: SubscriptionStore) -> [String: Any] { (store.snapshot()["subscriptions"] as! [[String: Any]])[0] }
    func names(_ store: SubscriptionStore) -> [String] { (group(store)["nodes"] as! [[String: Any]]).map { $0["name"] as! String } }
    try await mode("three_servers")
    var store = try open()
    let id = try store.register(urlText: fixture.appendingPathComponent("feed").absoluteString)
    var operation = try await store.refresh(id: id)
    for _ in 0..<8 {
      guard let challenge = operation.warning?.challenge else { break }
      operation = try await store.refresh(id: id, challenge: challenge)
    }
    try expect(operation.warning == nil && names(store) == ["First", "Second", "Third"], "the three-server feed did not import")
    let ids = (group(store)["nodes"] as! [[String: Any]]).map { $0["id"] as! String }
    try store.commitSelection(nodeID: ids[0])
    _ = try store.renameNode(id: ids[1], name: "Mine")
    _ = try store.setFavorite(nodeID: ids[1], favorite: true)
    let ref = try store.outboundRef(nodeID: ids[2])
    _ = try store.deleteNode(id: ids[2])
    _ = try await store.refresh(id: id)
    store = try open()
    try store.reclaimRetiredSecrets()
    try expect(names(store) == ["First", "Mine"], "a refresh added a hidden server back")
    try expect((group(store)["hiddenNodes"] as! [[String: Any]]).map { $0["id"] as! String } == [ids[2]], "the hidden server was not listed")
    try expect(secrets.values.keys.contains { $0.hasSuffix(ref) }, "a hidden server's secret was reclaimed")
    _ = try await store.beginBackupRestore(try store.backupCatalog().document)
    try store.finishBackupRestore()
    guard let mine = (group(store)["nodes"] as! [[String: Any]]).first(where: { $0["name"] as? String == "Mine" }) else {
      throw Failure(message: "a restore lost a renamed server")
    }
    try expect(mine["favorite"] as? Bool == true, "a restore lost a favorite")
    let hidden = group(store)["hiddenNodes"] as! [[String: Any]]
    try expect(hidden.map { $0["name"] as! String } == ["Third"], "a restore lost the hidden server")
    _ = try store.renameNode(id: mine["id"] as! String, name: "")
    try expect(names(store) == ["First", "Second"], "a restore lost the provider's name of a renamed server")
    _ = try store.showNode(id: hidden[0]["id"] as! String)
    try expect(names(store) == ["First", "Second", "Third"] && (group(store)["hiddenNodes"] as! [[String: Any]]).isEmpty,
      "a hidden server was not shown again")
    print("PASS a hidden provider server stays hidden across refresh, relaunch and restore, which keeps renames and favorites")
    // The restore gave the subscription and its servers new IDs.
    let current = (group(store)["nodes"] as! [[String: Any]]).map { $0["id"] as! String }
    try expect(store.selectedNodeID() == current[0], "a restore lost the selection")
    try rejects { _ = try store.deleteNodes(ids: [current[1], current[0]]) }
    try expect(names(store) == ["First", "Second", "Third"], "a refused selection hid servers")
    _ = try store.deleteNodes(ids: [current[1], current[2]])
    _ = try await store.refresh(id: group(store)["id"] as! String)
    try expect(names(store) == ["First"] && (group(store)["hiddenNodes"] as! [[String: Any]]).count == 2,
      "servers hidden together came back with a refresh")
    try await mode("baseline")
    print("PASS servers hidden together stay hidden, and a selection with the selected server hides none")
    return 2
  }

  /// A 3x-ui panel picks each REALITY server's sid and sni per fetch and writes the traffic left into the remark.
  static func panelRefreshChecks(fixture: URL) async throws -> Int {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-panel-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let secrets = MemorySecrets()
    let store = try memoryStore(directory, secrets)
    store.publishRefresh = { [weak store] candidate in
      guard let store else { throw SubscriptionError.invalidState }
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    func mode(_ value: String) async throws {
      _ = try await URLSession.shared.data(from: fixture.appendingPathComponent("mode")
        .appending(queryItems: [URLQueryItem(name: "value", value: value)]))
    }
    func group() -> [String: Any] { (store.snapshot()["subscriptions"] as! [[String: Any]])[0] }
    func nodes() -> [[String: Any]] { group()["nodes"] as! [[String: Any]] }
    func hidden() -> [String] { (group()["hiddenNodes"] as! [[String: Any]]).map { $0["id"] as! String } }
    try await mode("panel_first")
    let id = try store.register(urlText: fixture.appendingPathComponent("feed").absoluteString)
    var operation = try await store.refresh(id: id)
    for _ in 0..<8 {
      guard let challenge = operation.warning?.challenge else { break }
      operation = try await store.refresh(id: id, challenge: challenge)
    }
    try expect(operation.warning == nil && nodes().map { $0["name"] as! String } == ["DE-1 9.52GB", "DE-1 9.52GB", "NL-1 9.52GB"],
      "the panel feed did not import")
    let ids = nodes().map { $0["id"] as! String }
    try store.commitSelection(nodeID: ids[2])
    _ = try store.setFavorite(nodeID: ids[0], favorite: true)
    _ = try store.renameNode(id: ids[0], name: "My Frankfurt")
    _ = try store.deleteNode(id: ids[1])
    // DE-1 is listed twice, so only the stable identity, which pairs them in feed order, keeps its IDs.
    for (value, left) in [("panel_sid", "9.47GB"), ("panel_sni", "9.41GB"), ("panel_all", "9.30GB")] {
      try await mode(value)
      _ = try await store.refresh(id: id)
      try expect(nodes().map { $0["id"] as! String } == [ids[0], ids[2]] && hidden() == [ids[1]],
        "\(value): a refresh that changed the remark with REALITY values gave servers new IDs or showed a hidden one")
      try expect(nodes()[0]["favorite"] as? Bool == true && nodes()[0]["name"] as? String == "My Frankfurt" &&
        nodes()[1]["name"] as? String == "NL-1 \(left)" && store.selectedNodeID() == ids[2],
        "\(value): the favorite, the user's name, the provider's new remark or the selection was lost")
    }
    print("PASS a refresh that changed the remark with the REALITY sid, sni or both keeps servers, favorites, names, hidden ones and the selection")
    // DE-1 listed once instead of twice is left to the name stages, which find no server with its new remark.
    try await mode("panel_fewer")
    _ = try await store.refresh(id: id)
    let fewer = nodes().map { $0["id"] as! String }
    try expect(fewer.count == 2 && !ids.contains(fewer[0]) && fewer[1] == ids[2] && store.selectedNodeID() == ids[2],
      "unequal counts were paired by the stable identity, or the unique server lost its ID")
    try await mode("baseline")
    print("PASS unequal counts of one stable identity are left to the name stages")
    return 2
  }

  // Providers write a message into the remark of a line no server answers (N10-07): a feed with a public host
  // gets them as the subscription's notices, a feed served from this machine or a lab range as servers. The core
  // decides (Go's TestFeedNotices*); these checks go through it.
  static func providerMessageChecks(fixture: URL) async throws -> Int {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-provider-messages-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let secrets = MemorySecrets()
    func opened() throws -> SubscriptionStore {
      let store = try memoryStore(directory, secrets)
      store.publishRefresh = { [weak store] candidate in
        guard let store else { throw SubscriptionError.invalidState }
        _ = try store.beginPublication(candidate)
        try store.finishPublication(candidate)
      }
      return store
    }
    var store = try opened()
    let messages = ["socks://127.0.0.1:1080#📊 10GB left", "socks://192.0.2.1:1#Device limit reached", "trojan://1@1.1.1.1#✖ Package Ended"]
    let servers = ["vless://00000000-0000-4000-8000-000000000001@de.example:443?encryption=none&security=reality&type=tcp&fp=chrome"
      + "&pbk=FCNsCTRerqst97Y-_Pc32LnnBu0g_hw-LhJYlaeiEVs&sni=www.example.com&sid=0a1b#DE-1",
      "trojan://fixture@nl.example:443?security=tls&sni=nl.example#NL-1"]
    let mixed = Data([messages[0], servers[0], messages[1], servers[1], messages[2]].joined(separator: "\n").utf8)
    let fromPublic = try store.parseImport(mixed, sourceURL: "https://sub.example/feed")
    try expect(fromPublic.nodes.map(\.name) == ["DE-1", "NL-1"] &&
      fromPublic.notices == ["📊 10GB left", "Device limit reached", "✖ Package Ended"],
      "a public feed's message lines became servers, or its servers were lost")
    // A host name with "_", which Java's URI does not parse as a host, is a public name too (156.3).
    let underscore = try store.parseImport(mixed, sourceURL: "https://sub_1.provider.example/feed")
    try expect(underscore.nodes.map(\.name) == ["DE-1", "NL-1"] && underscore.notices.count == 3,
      "a feed host with an underscore kept its message lines as servers")
    let fromHere = try store.parseImport(mixed, sourceURL: "http://127.0.0.1:2096/feed")
    try expect(fromHere.nodes.map(\.name) == ["📊 10GB left", "DE-1", "Device limit reached", "NL-1", "✖ Package Ended"] &&
      fromHere.notices.isEmpty, "a feed served from this machine lost servers to notices")
    let byHand = try store.parseImport(mixed)
    try expect(byHand.nodes.count == 5 && byHand.notices.isEmpty, "links pasted by hand became notices")
    let alone = try store.parseImport(Data(messages.joined(separator: "\n").utf8), sourceURL: "https://sub.example/feed")
    try expect(alone.nodes.isEmpty && alone.notices.count == 3, "a public feed of messages alone failed or made servers")
    let repeated = ["One", "Two", "One", "Three", "Four", "Five", "Six"].enumerated()
      .map { "socks://127.0.0.1:\(1080 + $0.offset)#\($0.element)" }.joined(separator: "\n")
    try expect(try store.parseImport(Data(repeated.utf8), sourceURL: "https://sub.example/feed").notices == ["One", "Two", "Three", "Four", "Five"],
      "notices are not the first five in feed order, each once")
    print("PASS a public feed's message lines are notices, never servers; elsewhere they stay servers")

    // The same lines from the fixture, which this machine serves: five servers and no notices.
    func mode(_ value: String) async throws {
      _ = try await URLSession.shared.data(from: fixture.appendingPathComponent("mode")
        .appending(queryItems: [URLQueryItem(name: "value", value: value)]))
    }
    func refreshed(_ id: String) async throws -> SubscriptionOperationResult {
      var operation = try await store.refresh(id: id)
      for _ in 0..<8 {
        guard let challenge = operation.warning?.challenge else { break }
        operation = try await store.refresh(id: id, challenge: challenge)
      }
      return operation
    }
    try await mode("provider_messages")
    let id = try store.register(urlText: fixture.appendingPathComponent("feed").absoluteString)
    let operation = try await refreshed(id)
    func group() -> [String: Any] { (store.snapshot()["subscriptions"] as! [[String: Any]])[0] }
    func names() -> [String] { (group()["nodes"] as! [[String: Any]]).map { $0["name"] as! String } }
    try expect(operation.warning == nil && names() == ["📊 10GB left", "DE-1", "Device limit reached", "NL-1", "✖ Package Ended"] &&
      group()["notices"] as? [String] == [], "a feed served here did not keep all five lines as servers")
    // Saved notices load with the subscription, an older catalog without them loads too, and a refresh replaces them.
    let catalogURL = directory.appendingPathComponent("subscriptions-v1.json")
    var saved = try JSONSerialization.jsonObject(with: savedCatalog(catalogURL)) as! [String: Any]
    var records = saved["subscriptions"] as! [[String: Any]]
    try expect(records[0]["notices"] == nil, "a subscription without notices saved the field")
    records[0]["notices"] = ["📊 10GB left"]
    saved["subscriptions"] = records
    try JSONSerialization.data(withJSONObject: saved).write(to: catalogURL, options: [.atomic])
    store = try opened()
    try expect(group()["notices"] as? [String] == ["📊 10GB left"] && names().count == 5, "saved notices did not load")
    let again = try await refreshed(id)
    try expect(again.warning == nil && group()["notices"] as? [String] == [] && names().count == 5,
      "a refresh kept the notices of the last one")
    try await mode("baseline")
    print("PASS notices are saved with the subscription and replaced by each refresh")
    return 3
  }

  static func selectionPublicationChecks() async throws -> Int {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-selection-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let secrets = MemorySecrets()
    func open() throws -> SubscriptionStore {
      try memoryStore(directory, secrets)
    }
    var store = try open()
    store.publishRefresh = { [weak store] candidate in
      guard let store else { throw SubscriptionError.invalidState }
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    let id = try await store.registerProfiles("socks://127.0.0.1:1080#First\nsocks://127.0.0.1:1081#Second")
    _ = try await store.refresh(id: id)
    let group = (store.snapshot()["subscriptions"] as! [[String: Any]])[0]
    let nodes = group["nodes"] as! [[String: Any]]
    let first = nodes[0]["id"] as! String, second = nodes[1]["id"] as! String
    try store.commitSelection(nodeID: first)
    _ = try store.routing.importContent(#"{"Name":"Selection rules","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["full:example.com"]}"#,
      selectedSubscriptionID: id)
    let originalRouting = try store.routing.checkpoint()
    // Reopening models host termination at either side of the catalog write.
    // No installed provider is needed to expose loss of the durable marker.
    for catalogWritten in [false, true] {
      try store.beginSelectionPublication()
      try rejects { try store.beginSelectionPublication() }
      if catalogWritten { try store.commitSelection(nodeID: second) }
      store = try open()
      try expect(store.selectedNodeID() == first && store.runtimeReconciliationRequired,
        "interrupted selection lost prior node or runtime recovery obligation")
      try expect(try store.routing.checkpoint() == originalRouting, "selection recovery changed routing")
      try rejects { try store.beginSelectionPublication() }
      try store.finishRuntimeReconciliation()
    }
    print("PASS interrupted selection before/after catalog write restores prior node and requires runtime reconciliation")
    try store.beginSelectionPublication()
    try store.finishSelectionPublication(nodeID: second)
    store = try open()
    try expect(store.selectedNodeID() == second && !store.runtimeReconciliationRequired && !store.publicationInProgress,
      "completed selection did not survive reopening")
    print("PASS completed selection removes journal only after durable catalog commit")
    try store.beginSelectionPublication()
    try rejects { try store.finishSelectionPublication(nodeID: "missing-node") }
    try expect(store.publicationInProgress, "failed selection commit discarded journal")
    try store.rollbackPublication(recoveringAfterInterruption: true)
    store = try open()
    try expect(store.selectedNodeID() == second && store.runtimeReconciliationRequired,
      "cancelled selection did not retain recovery state")
    print("PASS failed or cancelled selection retains runtime recovery until explicitly reconciled")
    return 3
  }

  static func transactionChecks(fixture: URL) async throws -> Int {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-transactions-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    let secrets = MemorySecrets()
    func open() throws -> SubscriptionStore {
      try memoryStore(directory, secrets)
    }
    let store = try open()
    // The middle of the shared schedule's draw, which lands on the interval itself (D-9e).
    store.jitter = { 0.5 }
    store.now = { Date(timeIntervalSince1970: 1_700_000_000) }
    var publications = 0
    store.publishRefresh = { candidate in
      publications += 1
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    func nodes(_ store: SubscriptionStore) -> [[String: Any]] {
      let groups = store.snapshot()["subscriptions"] as! [[String: Any]]
      return groups.flatMap { $0["nodes"] as! [[String: Any]] }
    }
    func mode(_ value: String) async throws {
      let (_, response) = try await URLSession.shared.data(from: fixture.appendingPathComponent("mode").appending(queryItems: [URLQueryItem(name: "value", value: value)]))
      try expect((response as? HTTPURLResponse)?.statusCode == 200, "fixture mode update")
    }
    let id = try store.register(urlText: fixture.appendingPathComponent("redirect").absoluteString)
    let first = try await store.refresh(id: id)
    try expect(first.warning != nil && publications == 0 && nodes(store).isEmpty, "unsafe source fetched before approval")
    let second = try await store.refresh(id: id, challenge: first.warning!.challenge)
    try expect(second.warning != nil && publications == 0, "unsafe redirect bypassed approval")
    // A refresh makes one request, so no account-info approval follows the redirect's (D-4).
    _ = try await store.refresh(id: id, challenge: second.warning!.challenge)
    try expect(publications == 1 && nodes(store).count == 1, "approved redirect did not publish")
    let selected = nodes(store)[0]["id"] as! String
    try store.commitSelection(nodeID: selected)
    let originalRef = try store.outboundRef(nodeID: selected)
    let originalData = secrets.data(originalRef)
    let approvalsRef = "subscription.\(id).safety-approvals"
    let originalApprovals = secrets.data(approvalsRef)
    try expect(originalData != nil && originalApprovals != nil, "published secret/approval missing")
    let group = (store.snapshot()["subscriptions"] as! [[String: Any]])[0]
    try expect((group["nextRefreshAt"] as! Double) - (group["lastSuccessfulFetch"] as! Double) == 6 * 3600,
      "successful subscription refresh did not follow the provider's six-hour interval")
    try expect((group["metadata"] as? [String: Any])?["updateIntervalHours"] as? Int == 6, "the provider's interval is not shown")
    func scheduledHours() -> Double {
      let current = (store.snapshot()["subscriptions"] as! [[String: Any]])[0]
      return ((current["nextRefreshAt"] as! Double) - (current["lastSuccessfulFetch"] as! Double)) / 3600
    }
    _ = try store.updateFetchOptions(id: id, options: ["fallbackHosts": [String](), "refreshHours": "2"])
    try expect(scheduledHours() == 2, "the user's refresh interval did not override the provider's")
    let overridden = try await store.refresh(id: id)
    try expect(overridden.warning == nil && scheduledHours() == 2, "a refresh with the override did not keep it")
    for bad in ["0", "169", "1.5", "soon", "02"] {
      do {
        _ = try store.updateFetchOptions(id: id, options: ["fallbackHosts": [String](), "refreshHours": bad])
        throw Failure(message: "refresh interval \(bad) accepted")
      } catch SubscriptionError.invalidURL {}
    }
    _ = try store.updateFetchOptions(id: id, options: ["fallbackHosts": [String]()])
    try expect(scheduledHours() == 6, "clearing the override did not restore the provider's interval")
    print("PASS a refresh follows the provider interval unless the user sets one")
    let metadata = group["metadata"] as! [String: Any]
    // D-4: no account page is asked for, so neither its status nor its formats are there.
    try expect(metadata["upload"] as? Int64 == 1024 && metadata["expire"] as? Int64 == 2000000000 && metadata["enabled"] == nil, "provider metadata not published")
    try expect(Set(group["actions"] as! [String]) == Set(["account", "support", "banner"]), "provider links missing")
    try expect(metadata["bannerText"] as? String == "Free provider notice" &&
      store.providerURL(subscriptionID: id, action: "banner").absoluteString == "https://provider.example/notice?fixture=token", "banner action missing")
    let serializedCatalog = String(decoding: try savedCatalog(directory.appendingPathComponent("subscriptions-v1.json")), as: UTF8.self)
    try expect(!serializedCatalog.contains("fixture=token") && !serializedCatalog.contains("provider.example"), "provider action token leaked to catalog")
    try expect(try store.providerURL(subscriptionID: id, action: "support").host == "provider.example", "provider link not available through secret reference")
    print("PASS an approved source redirect publishes metadata with secure provider links")

    _ = try await store.refresh(id: id)
    try expect(try store.outboundRef(nodeID: selected) == originalRef,
      "unchanged remote refresh replaced the active configuration")
    try store.reclaimRetiredSecrets()
    try expect(secrets.data(originalRef) == originalData, "refresh reclaimed a reused active secret")
    _ = try open().outbound(nodeID: selected)
    store.publishRefresh = { candidate in
      _ = try store.beginPublication(candidate)
      try store.rollbackPublication()
      throw SubscriptionError.fetchFailed
    }
    do { _ = try await store.refresh(id: id); throw Failure(message: "rollback fixture succeeded") }
    catch SubscriptionError.fetchFailed { }
    try store.reclaimRetiredSecrets()
    try expect(secrets.data(originalRef) == originalData, "rollback reclaimed a reused active secret")
    _ = try open().outbound(nodeID: selected)
    print("PASS unchanged refresh and rollback preserve the selected runtime and credentials")
    let originalRouting = store.routing.snapshot() as NSDictionary

    do {
      try await mode("updated")
      store.publishRefresh = { candidate in
        _ = try store.beginPublication(candidate)
        try store.rollbackPublication()
        throw SubscriptionError.fetchFailed
      }
      do { _ = try await store.refresh(id: id); throw Failure(message: "publication failure succeeded") }
      catch SubscriptionError.fetchFailed { }
      try expect(store.selectedNodeID() == selected && selectedRef(store) == originalRef, "rollback changed selected node")
      try expect((store.routing.snapshot() as NSDictionary).isEqual(originalRouting), "rollback changed routing")
      try expect(secrets.data(approvalsRef) == originalApprovals && secrets.data(originalRef) == originalData, "rollback changed approval/active secret")
      try store.reclaimRetiredSecrets()
      try expect(secrets.data(originalRef) == originalData, "rollback reclaimed active secret")
    }
    print("PASS failed publication restores selection routing approvals and active credentials")

    // Leave the real transaction marker on disk, as if the process stopped mid-publication.
    store.publishRefresh = { candidate in
      _ = try store.beginPublication(candidate)
      throw SubscriptionError.fetchFailed
    }
    do { _ = try await store.refresh(id: id); throw Failure(message: "interrupted publication succeeded") }
    catch SubscriptionError.fetchFailed { }
    try expect(store.publicationInProgress, "pending transaction marker missing")
    let recovered = try open()
    try expect(!recovered.publicationInProgress && selectedRef(recovered) == originalRef, "relaunch did not recover transaction")
    try expect((recovered.routing.snapshot() as NSDictionary).isEqual(originalRouting), "relaunch routing rollback")
    try expect(recovered.runtimeReconciliationRequired && (try open()).runtimeReconciliationRequired,
      "relaunch forgot that a candidate provider or saved plan may still be active")
    let retainedSecrets = secrets.values
    try rejects { try recovered.reclaimRetiredSecrets() }
    do { _ = try await recovered.refresh(id: id); throw Failure(message: "unreconciled runtime accepted publication") }
    catch SubscriptionError.invalidState { }
    try expect(secrets.values == retainedSecrets, "recovery reclaimed credentials before runtime reconciliation")
    // The native controller must first stop/disarm and replace the saved plan.
    try recovered.finishRuntimeReconciliation()
    try expect(!(try open()).runtimeReconciliationRequired, "confirmed runtime recovery was not durable")
    try recovered.reclaimRetiredSecrets()
    try expect(secrets.data(originalRef) == originalData && secrets.data(approvalsRef) == originalApprovals, "recovery deleted active credentials")
    print("PASS reopening the store recovers interrupted durable publication")

    recovered.publishRefresh = { candidate in
      _ = try recovered.beginPublication(candidate)
      try recovered.finishPublication(candidate)
    }
    _ = try await recovered.refresh(id: id)
    let updatedRef = try recovered.outboundRef(nodeID: selected)
    try expect(updatedRef != originalRef && secrets.data(updatedRef) != nil && secrets.data(originalRef) != nil, "old credentials retired before owner release")
    try recovered.reclaimRetiredSecrets()
    try expect(secrets.data(originalRef) == nil && secrets.data(updatedRef) != nil, "successful publication reclamation")
    print("PASS successful publication delays reclamation until active owners release")

    for value in ["malformed", "oversized", "device_limit"] {
      try await mode(value)
      var caught: Error?
      do { _ = try await recovered.refresh(id: id); throw Failure(message: "invalid feed published") }
      catch is Failure { throw Failure(message: "invalid feed published") }
      catch { caught = error }
      try expect(selectedRef(recovered) == updatedRef && secrets.data(updatedRef) != nil, "invalid feed discarded last working node")
      if value == "malformed" {
        let group = (recovered.snapshot()["subscriptions"] as! [[String: Any]])[0]
        let nextAt = group["nextRefreshAt"] as? Double ?? 0
        try expect(nextAt - Date().timeIntervalSince1970 > 3600,
          "unsupported feed did not wait the full interval on the shared schedule")
      }
      if value == "oversized" {
        try expect(caught as? SubscriptionError == .feedTooLarge, "oversized feed did not map to feedTooLarge")
      }
      if value == "device_limit" {
        let group = (recovered.snapshot()["subscriptions"] as! [[String: Any]])[0]
        try expect(group["status"] as? String == "device_limit", "HWID rejection reported as generic 404")
      }
    }
    let noNodesCode = SubscriptionStore.failureCode(SubscriptionError.noSupportedNodes)
    let noNodesSchedule = try RoutingDomainDecoder.request("subscriptionSchedule", payload: [
      "op": "failure", "state": [:], "hours": ["provider": 6], "now": 0, "manual": true, "code": noNodesCode,
    ])
    try expect(noNodesCode == "unsupported_profile" &&
      (noNodesSchedule["state"] as? [String: Any])?["nextRefreshAt"] as? Double == 6 * 3600 &&
      SubscriptionStore.failureCode(SubscriptionError.invalidURL) == "invalid_url" &&
      SubscriptionStore.failureCode(SubscriptionError.feedTooLarge) == "input_too_large" &&
      SubscriptionStore.failureCode(SubscriptionError.unencryptedServer) == "unencrypted_server",
      "SubscriptionStore.failureCode drifted from desktop/shared schedule codes")
    print("PASS malformed and oversized HTTP responses preserve working nodes")

    for (value, code) in [("status_404", "subscription_unavailable"), ("status_403", "subscription_denied"),
                          ("status_429", "rate_limited"), ("status_503", "provider_error")] {
      try await mode(value)
      do { _ = try await recovered.refresh(id: id); throw Failure(message: "failed feed published") }
      catch SubscriptionError.fetchClass(let cause) where cause == code { }
      catch let failure as Failure { throw failure }
      catch { throw Failure(message: "\(value) refresh failed as \(error), not \(code)") }
    }
    print("PASS a failed refresh keeps its cause: removed, refused, rate-limited or provider error")

    try await mode("baseline")
    secrets.failApprovalWrites = true
    do { _ = try await recovered.refresh(id: id); throw Failure(message: "failed approval write published") }
    catch SubscriptionError.keychainFailure { }
    try expect(recovered.publicationRecoveryRequired && recovered.publicationInProgress, "incomplete rollback did not block publication")
    try expect(recovered.dueSubscriptions().isEmpty && secrets.data(updatedRef) != nil, "recovery-required store scheduled work or lost active secret")
    do { _ = try await recovered.refresh(id: id); throw Failure(message: "refresh bypassed recovery guard") }
    catch SubscriptionError.invalidState { }
    secrets.failApprovalWrites = false
    let repaired = try open()
    try expect(!repaired.publicationRecoveryRequired && selectedRef(repaired) == updatedRef, "recovery could not retry after secret store recovered")
    try repaired.finishRuntimeReconciliation()
    print("PASS unconfirmed rollback blocks refresh until durable recovery succeeds")

    let (entered, enteredContinuation) = AsyncStream<Void>.makeStream()
    var resumePublication: CheckedContinuation<Void, Never>?
    repaired.publishRefresh = { candidate in
      _ = try repaired.beginPublication(candidate)
      await withCheckedContinuation { continuation in
        resumePublication = continuation
        enteredContinuation.yield(())
      }
      do {
        try Task.checkCancellation()
        try repaired.finishPublication(candidate)
      } catch {
        try repaired.rollbackPublication()
        throw error
      }
    }
    let refresh = Task { try await repaired.refresh(id: id) }
    var iterator = entered.makeAsyncIterator()
    _ = await iterator.next()
    refresh.cancel()
    resumePublication!.resume()
    do { _ = try await refresh.value; throw Failure(message: "cancelled publication succeeded") }
    catch is CancellationError { }
    enteredContinuation.finish()
    try expect(!repaired.publicationInProgress && selectedRef(repaired) == updatedRef, "cancelled publication retained candidate")
    try repaired.reclaimRetiredSecrets()
    try expect(secrets.data(updatedRef) != nil, "cancellation reclaimed active secret")
    print("PASS cancellation during publication rolls back before reclaiming candidates")

    repaired.publishRefresh = { candidate in
      _ = try repaired.beginPublication(candidate)
      try repaired.finishPublication(candidate)
    }
    for value in ["dual_routing", "base64_dual_routing", "body_routing"] {
      try await mode(value)
      _ = try await repaired.refresh(id: id)
      let snapshot = repaired.routing.snapshot()
      let profiles = snapshot["profiles"] as! [[String: Any]]
      try expect(profiles.count == 1, "provider routing was duplicated")
      let profile = try JSONSerialization.jsonObject(with: Data((profiles[0]["json"] as! String).utf8)) as! [String: Any]
      try expect(profile["RemoteDNSIP"] as? String == "9.9.9.9" &&
        profile["DirectSites"] as? [String] == ["full:body.example"], "body routing did not take precedence")
      try expect((snapshot["assignments"] as! [String: String])[id] == profiles[0]["id"] as? String &&
        repaired.selectedNodeID() == selected, "routing publication lost assignment or server selection")
    }
    print("PASS header and body routing publish in order for plaintext and base64 feeds")
    // 3x-ui sends its Happ routing header to every client (3x-ui #5999).
    try await mode("addressed_routing")
    _ = try await repaired.refresh(id: id)
    let addressed = (repaired.routing.snapshot()["profiles"] as! [[String: Any]])[0]
    let addressedProfile = try JSONSerialization.jsonObject(with: Data((addressed["json"] as! String).utf8)) as! [String: Any]
    try expect(addressedProfile["RemoteDNSIP"] as? String == "1.1.1.1", "another client's routing won over routing addressed to Elarni")
    print("PASS routing addressed to Elarni wins over other clients' routing")

    for value in ["bad_header_routing", "bad_body_routing"] {
      try await mode(value)
      _ = try await repaired.refresh(id: id)
      let group = (repaired.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == id }!
      try expect((group["metadata"] as? [String: Any])?["directiveNotice"] is String, "refused routing was not noted")
      try expect(!(group["nodes"] as! [[String: Any]]).isEmpty, "refused routing cost the subscription its servers")
    }
    print("PASS malformed header or body routing is left out and noted, and the servers still refresh")

    try await mode("body_routing_off")
    _ = try await repaired.refresh(id: id)
    try expect((repaired.routing.snapshot()["assignments"] as! [String: String])[id] == nil &&
      repaired.selectedNodeID() == selected, "final routing-off directive was not applied")
    print("PASS final body routing-off overrides the header without removing servers")
    let beforeMigration = try repaired.sharingText(id: id, subscription: true)
    try await mode("migration")
    repaired.publishRefresh = { candidate in
      _ = try repaired.beginPublication(candidate)
      try repaired.rollbackPublication()
      throw Failure(message: "migration publication fixture")
    }
    do { _ = try await repaired.refresh(id: id); throw Failure(message: "migration rollback not exercised") }
    catch let error as Failure { try expect(error.message == "migration publication fixture", "unexpected migration failure") }
    try expect(repaired.sharingText(id: id, subscription: true) == beforeMigration && repaired.selectedNodeID() == selected,
      "failed migration replaced source or selection")
    repaired.publishRefresh = { candidate in
      _ = try repaired.beginPublication(candidate)
      try repaired.finishPublication(candidate)
    }
    _ = try await repaired.refresh(id: id)
    try expect(repaired.sharingText(id: id, subscription: true).contains("migrated=token"), "new source URL not published")
    try expect(!(repaired.snapshot()["subscriptions"] as! [[String: Any]])[0].description.contains("migrated=token"), "migration URL exposed in snapshot")
    let migrated = try await repaired.refresh(id: id)
    try expect(migrated.warning != nil, "new source reused old approval")
    var challenge = migrated.warning?.challenge
    for _ in 0..<8 {
      guard let current = challenge else { break }
      challenge = try await repaired.refresh(id: id, challenge: current).warning?.challenge
    }
    try expect(challenge == nil, "migration approval did not converge")
    let idempotent = try await repaired.refresh(id: id)
    try expect(idempotent.warning == nil && repaired.selectedNodeID() == selected, "migration was not idempotent")
    print("PASS URL migration publishes atomically and needs distinct source approval")
    try await mode("baseline")
    let unavailable = fixture.appendingPathComponent("feed").absoluteString.replacingOccurrences(of: "127.0.0.1", with: "127.0.0.2")
    let fallbackID = try repaired.register(urlText: unavailable)
    _ = try repaired.updateFetchOptions(id: fallbackID, options: ["fallbackHosts": ["127.0.0.1"]])
    var fallbackResult = try await repaired.refresh(id: fallbackID)
    for _ in 0..<8 {
      guard let warning = fallbackResult.warning else { break }
      fallbackResult = try await repaired.refresh(id: fallbackID, challenge: warning.challenge)
    }
    let fallbackGroup = (repaired.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == fallbackID }!
    try expect(fallbackResult.warning == nil && (fallbackGroup["nodes"] as! [[String: Any]]).count == 1 &&
      fallbackGroup["fallbackHosts"] as? [String] == ["127.0.0.1"], "fallback did not retain ordered approvals or settings")
    let reusedFallback = try await repaired.refresh(id: fallbackID)
    try expect(reusedFallback.warning == nil, "fallback approvals were not reusable")
    do {
      _ = try repaired.updateFetchOptions(id: fallbackID, options: ["fallbackHosts": [], "httpHost": "provider.example"])
      throw Failure(message: "HTTP fronting accepted")
    } catch SubscriptionError.invalidURL {}
    let secureID = try repaired.register(urlText: "https://127.0.0.1:443/secure")
    let secureOptions: [String: Any] = ["fallbackHosts": [String](), "connectAddress": "127.0.0.1",
      "httpHost": "provider.example", "fragmentLength": "80-250", "fragmentInterval": "10-100"]
    _ = try repaired.updateFetchOptions(id: secureID, options: secureOptions)
    let secureGroup = (repaired.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == secureID }!
    try expect((secureGroup["fetchOptions"] as? [String: String])?["fragmentLength"] == "80-250", "download options did not persist")
    print("PASS subscription fallback preserves settings and approves each attempted target")
    try await mode("user_agent")
    let agentID = try repaired.register(urlText: fixture.appendingPathComponent("feed").absoluteString + "?agent=1")
    _ = try repaired.updateFetchOptions(id: agentID, options: ["fallbackHosts": [String](), "userAgent": "FixtureClient/1.0"])
    do {
      var agentResult = try await repaired.refresh(id: agentID)
      for _ in 0..<8 {
        guard let warning = agentResult.warning else { break }
        agentResult = try await repaired.refresh(id: agentID, challenge: warning.challenge)
      }
    } catch { throw Failure(message: "the subscription's user agent was not sent") }
    try await mode("baseline")
    print("PASS a subscription's user agent replaces Elarni's")
    // Seven targets: five redirects, the account page they end at and the feed it names. A refresh makes no
    // account-info request of its own any more (D-4), so the page stands in for it.
    let longID = try repaired.register(urlText: fixture.appendingPathComponent("longpage/0").absoluteString)
    var longResult = try await repaired.refresh(id: longID)
    for _ in 0..<8 {
      guard let warning = longResult.warning else { break }
      longResult = try await repaired.refresh(id: longID, challenge: warning.challenge)
    }
    try expect(longResult.warning == nil, "redirect approvals did not converge")
    let reusedLong = try await repaired.refresh(id: longID)
    try expect(reusedLong.warning == nil, "more than six approvals could not be reloaded")
    print("PASS redirect approval chains persist beyond six targets")
    // Happ's fallback-url: the provider's backup URL serves the subscription while its main URL fails.
    let backupID = try repaired.register(urlText: fixture.appendingPathComponent("feed").absoluteString + "?provider=backup")
    for value in ["fallback", "status_503"] {
      try await mode(value)
      var backupResult = try await repaired.refresh(id: backupID)
      for _ in 0..<8 {
        guard let warning = backupResult.warning else { break }
        backupResult = try await repaired.refresh(id: backupID, challenge: warning.challenge)
      }
      try expect(backupResult.warning == nil, "\(value) approvals did not converge")
    }
    try await mode("baseline")
    let backupGroup = (repaired.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == backupID }!
    try expect((backupGroup["nodes"] as! [[String: Any]]).map { $0["name"] as? String } == ["Backup"],
      "the provider's fallback URL did not serve the subscription")
    try expect(!backupGroup.description.contains("fallback=token"), "fallback URL exposed in snapshot")
    print("PASS the provider's fallback URL serves the subscription while its main URL fails")
    // The provider moves a subscription to another host: the record holds the two hosts and nothing of the address,
    // stays until the next move, and hides with the user's word, over refreshes and a restart.
    var moving = repaired
    var movingID = try moving.register(urlText: fixture.appendingPathComponent("feed").absoluteString + "?moving=token")
    func moved(_ value: String) async throws -> [String: Any]? {
      try await mode(value)
      var result = try await moving.refresh(id: movingID)
      for _ in 0..<8 {
        guard let warning = result.warning else { break }
        result = try await moving.refresh(id: movingID, challenge: warning.challenge)
      }
      try expect(result.warning == nil, "\(value) approvals did not converge")
      return shownMove()
    }
    func shownMove() -> [String: Any]? {
      (moving.snapshot()["subscriptions"] as! [[String: Any]]).first { $0["id"] as? String == movingID }?["moved"] as? [String: Any]
    }
    func hosts(_ move: [String: Any]?) -> [String?] { [move?["from"] as? String, move?["to"] as? String] }
    let stayed = try await moved("baseline")
    try expect(stayed == nil, "a subscription that stayed says it moved")
    let sameHost = try await moved("migration")
    try expect(sameHost == nil, "another address on the same host is a move")
    let firstMove = try await moved("moved_localhost")
    try expect(hosts(firstMove) == ["127.0.0.1", "localhost"] && firstMove?["hidden"] as? Bool == false && firstMove?["at"] is Double,
      "the move was not recorded: \(String(describing: firstMove))")
    try expect(firstMove?.count == 4, "the record holds more than the hosts, the time and whether it is hidden")
    let afterMove = try await moved("baseline")
    try expect(NSDictionary(dictionary: afterMove ?? [:]) == NSDictionary(dictionary: firstMove ?? [:]),
      "a later refresh changed the record")
    _ = try moving.hideMove(id: movingID)
    try expect(shownMove()?["hidden"] as? Bool == true, "the notice is not hidden")
    moving = try open()
    moving.publishRefresh = { [moving] candidate in
      _ = try moving.beginPublication(candidate)
      try moving.finishPublication(candidate)
    }
    try expect(hosts(shownMove()) == hosts(firstMove) && shownMove()?["hidden"] as? Bool == true, "a restart lost the hidden record")
    let hiddenMove = try await moved("baseline")
    try expect(hiddenMove?["hidden"] as? Bool == true, "a refresh showed a hidden notice again")
    let secondMove = try await moved("moved_127.0.0.1")
    try expect(hosts(secondMove) == ["localhost", "127.0.0.1"] && secondMove?["hidden"] as? Bool == false,
      "a second move is not shown: \(String(describing: secondMove))")
    // A saved link can be a wrapper: the host it moved from is the one of the address inside.
    for (value, from) in [("migration", nil), ("moved_localhost", "127.0.0.1")] {
      let address = fixture.appendingPathComponent("feed").absoluteString + "?wrapped=\(value)"
      movingID = try moving.register(urlText: address)
      secrets.values["true:subscription.\(movingID).source"] = Data("incy://import/\(Data(address.utf8).base64EncodedString())".utf8)
      let move = try await moved(value)
      try expect(hosts(move) == [from, from.map { _ in "localhost" }], "a wrapped link moved from \(String(describing: move))")
    }
    try await mode("baseline")
    print("PASS a provider's move to another host is recorded once, by its hosts, and stays hidden once hidden")
    return 19
  }

  static func sharingEligibilityChecks(directory: URL) async throws -> Int {
    currentCheck = "sharingEligibility golden fixture replay"
    let fixtureURL = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .appendingPathComponent("native/elarni-domain/tests/fixtures/sharing_eligibility.json")
    let raw = try Data(contentsOf: fixtureURL)
    let document = try JSONSerialization.jsonObject(with: raw) as? [String: Any]
    guard let cases = document?["cases"] as? [[String: Any]], cases.count == 44 else {
      throw Failure(message: "sharing_eligibility.json missing expected 44 cases")
    }
    for entry in cases {
      guard let name = entry["name"] as? String,
            let operation = entry["operation"] as? String,
            let payload = entry["payload"] as? [String: Any],
            let expected = entry["response"] as? [String: Any] else {
        throw Failure(message: "malformed sharing_eligibility.json entry")
      }
      let actual = try RoutingDomainDecoder.request(operation, payload: payload)
      try expect(NSDictionary(dictionary: actual).isEqual(to: expected),
        "sharingEligibility mismatch for '\(name)': got \(actual), want \(expected)")
    }
    for bad in [
      ["action": ["shareSubscription": NSNull()], "source": ["id": "s1", "isLocal": false]] as [String: Any],
      ["action": "shareSubscription", "source": ["s1", "S1", false, NSNull(), false]],
      ["action": "linkableNodes", "nodes": [["n1", "N1", "xrayProfile", false, 1, "vless"]]],
    ] {
      let reply = try RoutingDomainDecoder.requestStatus("sharingEligibility", payload: bad)
      try expect(reply.status == ELARNI_STATUS_INVALID_ARGUMENT,
        "sharingEligibility accepted malformed payload \(bad): status \(reply.status)")
    }
    print("PASS sharingEligibility replays all 44 golden fixture cases and rejects malformed payloads")

    currentCheck = "sharingEligibility SubscriptionStore parity"
    let secrets = MemorySecrets()
    let store = try memoryStore(directory, secrets)
    store.publishRefresh = { candidate in
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    let vless = "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?encryption=none&security=tls&sni=example.com&type=tcp#VLESS"
    let telegram = "tg://proxy?server=192.0.2.2&port=443&secret=000102030405060708090a0b0c0d0e0f"
    let wireKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
    let wireLink = "wireguard://\(wireKey)@127.0.0.1:51820?publickey=\(wireKey.replacingOccurrences(of: "=", with: "%3D"))&address=10.0.0.2%2F32#WG"
    let multiConfig: [String: Any] = [
      "remarks": "Chain",
      "outbounds": [
        ["protocol": "socks", "tag": "proxy", "settings": ["servers": [["address": "127.0.0.1", "port": 1080]]]],
        ["protocol": "freedom", "tag": "direct"],
      ],
    ]
    let multiJSON = String(decoding: try JSONSerialization.data(withJSONObject: multiConfig), as: UTF8.self)
    let localID = try await store.registerProfiles("\(vless)\n\(telegram)\n\(wireLink)")
    _ = try await store.refresh(id: localID)
    _ = try await store.registerProfiles(multiJSON)
    _ = try await store.refresh(id: localID)
    let hiddenID = try await store.registerProfiles("#hide-url: yes\n\(vless)\n\(telegram)")
    _ = try await store.refresh(id: hiddenID)

    let groups = store.snapshot()["subscriptions"] as! [[String: Any]]
    let localNodes = (groups.first { $0["id"] as? String == localID }!["nodes"] as! [[String: Any]])
    let byName = Dictionary(uniqueKeysWithValues: localNodes.map { ($0["name"] as! String, $0["id"] as! String) })
    let vlessID = byName["VLESS"]!
    let wgID = byName["WG"]!
    let multiID = byName["Chain"]!
    let tgID = localNodes.first { $0["format"] as? String == "telegram" }!["id"] as! String
    let hiddenNodes = (groups.first { $0["id"] as? String == hiddenID }!["nodes"] as! [[String: Any]])
    let hiddenVlessID = hiddenNodes.first { $0["format"] as? String == "xrayProfile" }!["id"] as! String
    let hiddenTgID = hiddenNodes.first { $0["format"] as? String == "telegram" }!["id"] as! String

    // Batched linkableNodeIDs excludes WireGuard and multi-outbound while keeping VLESS and Telegram.
    try expect(store.linkableNodeIDs(subscriptionID: localID) == Set([vlessID, tgID]),
      "linkableNodeIDs returned unexpected set")
    // Local group shareSubscription throws invalidURL; nodeConfig on Telegram throws unsupportedProfile;
    // hidden subscription telegram nodeConfig throws sharingDisabled (formatFirst == false precedence).
    do { _ = try store.sharingText(id: localID, subscription: true); throw Failure(message: "local shareSubscription allowed") }
    catch SubscriptionError.invalidURL {}
    do { _ = try store.nodeConfig(nodeID: tgID); throw Failure(message: "local telegram nodeConfig allowed") }
    catch NodeConfigRefusal.unsupportedProfile {}
    do { _ = try store.nodeConfig(nodeID: hiddenTgID); throw Failure(message: "hidden telegram nodeConfig allowed") }
    catch NodeConfigRefusal.sharingDisabled {}
    do { _ = try store.nodeConfig(nodeID: hiddenVlessID); throw Failure(message: "hidden vless nodeConfig allowed") }
    catch NodeConfigRefusal.sharingDisabled {}
    // Mixed shareLinks selection refuses WireGuard and multi-outbound by name and hidden group with sharingDisabledMessage.
    do { _ = try await store.shareLinks(subscriptionID: localID, nodeIDs: [vlessID, wgID]); throw Failure(message: "WG shareLinks allowed") }
    catch SubscriptionError.incompatibleProfile(let msg) {
      try expect(msg == "WG" + SubscriptionStore.noShareLinkSuffix, "unexpected WG message: \(msg)")
    }
    do { _ = try await store.shareLinks(subscriptionID: localID, nodeIDs: [vlessID, multiID]); throw Failure(message: "multi shareLinks allowed") }
    catch SubscriptionError.incompatibleProfile(let msg) {
      try expect(msg == "Chain" + SubscriptionStore.noShareLinkSuffix, "unexpected multi message: \(msg)")
    }
    do { _ = try await store.shareLinks(subscriptionID: hiddenID, nodeIDs: [hiddenVlessID]); throw Failure(message: "hidden shareLinks allowed") }
    catch SubscriptionError.incompatibleProfile(let msg) {
      try expect(msg == SubscriptionStore.sharingDisabledMessage, "unexpected hidden shareLinks message: \(msg)")
    }
    let validLinks = try await store.shareLinks(subscriptionID: localID, nodeIDs: [tgID, vlessID]).components(separatedBy: "\n")
    try expect(validLinks.count == 2 && validLinks[0].hasPrefix("vless://") && validLinks[1].hasPrefix("tg://"),
      "valid shareLinks lost group order: \(validLinks)")

    // Missing provider metadata (restored remote never refreshed) refuses sharingText, nodeConfig, replaceNodeConfig, and empty backup.
    let remoteDir = directory.appendingPathComponent("unrefreshed")
    let remoteStore = try memoryStore(remoteDir)
    remoteStore.publishRefresh = { candidate in
      _ = try remoteStore.beginPublication(candidate)
      try remoteStore.finishPublication(candidate)
    }
    let socksConfig: [String: Any] = ["outbounds": [["protocol": "socks", "settings": ["servers": [["address": "127.0.0.1", "port": 1080]]], "tag": "proxy"]]]
    _ = try await remoteStore.beginBackupRestore(["version": 1, "routes": [], "assignments": [:], "subscriptions": [[
      "id": "fresh", "name": "Never updated", "url": "https://fresh.example/sub", "fallbackHosts": [], "fetchOptions": [:],
      "nodes": [["id": "fresh-1", "name": "Fresh", "format": "xrayProfile", "config": socksConfig, "groupOverrides": [:], "ipPreference": NSNull()]],
    ]]])
    try remoteStore.finishBackupRestore()
    let freshSub = (remoteStore.snapshot()["subscriptions"] as! [[String: Any]])[0]
    let freshSubID = freshSub["id"] as! String
    let freshNodeID = (freshSub["nodes"] as! [[String: Any]])[0]["id"] as! String
    do { _ = try remoteStore.sharingText(id: freshSubID, subscription: true); throw Failure(message: "unrefreshed remote shareSubscription allowed") }
    catch SubscriptionError.incompatibleProfile(let msg) {
      try expect(msg == "Refresh this subscription before sharing.", "unexpected unrefreshed shareSubscription message: \(msg)")
    }
    do { _ = try remoteStore.sharingText(id: freshNodeID, subscription: false); throw Failure(message: "unrefreshed remote shareNode allowed") }
    catch SubscriptionError.incompatibleProfile(let msg) {
      try expect(msg == "Refresh this subscription before sharing.", "unexpected unrefreshed shareNode message: \(msg)")
    }
    do { _ = try remoteStore.nodeConfig(nodeID: freshNodeID); throw Failure(message: "unrefreshed nodeConfig allowed") }
    catch NodeConfigRefusal.refreshRequired {}
    do { _ = try await remoteStore.replaceNodeConfig(nodeID: freshNodeID, content: "{}"); throw Failure(message: "unrefreshed replaceNodeConfig allowed") }
    catch NodeConfigRefusal.refreshRequired {}
    do { _ = try remoteStore.backupCatalog(); throw Failure(message: "unrefreshed-only backup allowed") }
    catch SubscriptionError.incompatibleProfile(let msg) {
      try expect(msg == "Refresh every subscription before creating a backup.", "unexpected unrefreshed backup message: \(msg)")
    }
    print("PASS SubscriptionStore sharing, nodeConfig, shareLinks, linkableNodeIDs and backup parity")
    return 2
  }
}

private func waitFixtureSemaphore(_ semaphore: DispatchSemaphore, seconds: Double) -> Bool {
  semaphore.wait(timeout: .now() + seconds) == .success
}

private final class AssetFixtureServer: @unchecked Sendable {
  indirect enum Reply {
    case ok(Data, etag: String? = nil), sparse(head: Data, zeroGap: Int, tail: Data), notModified, status(Int)
    case gate(onRequest: () -> Void, wait: DispatchSemaphore, reply: Reply)
  }
  private let listenFD: Int32, probeRoot: URL, lock = NSLock()
  let port: UInt16
  private var handler: (String, String?) -> Reply, approved: [String: [String]] = [:]

  init(_ handler: @escaping (String, String?) -> Reply) throws {
    self.handler = handler
    probeRoot = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-asset-probe-\(UUID())", isDirectory: true)
    try FileManager.default.createDirectory(at: probeRoot, withIntermediateDirectories: true)
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw SubscriptionChecks.Failure(message: "fixture socket failed") }
    var one: Int32 = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
    var addr = sockaddr_in(sin_len: UInt8(MemoryLayout<sockaddr_in>.size), sin_family: sa_family_t(AF_INET),
      sin_port: 0, sin_addr: in_addr(s_addr: inet_addr("127.0.0.1")), sin_zero: (0,0,0,0,0,0,0,0))
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    let ok = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, len) } } == 0
      && listen(fd, 16) == 0 && withUnsafeMutablePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } } == 0
    guard ok else { close(fd); throw SubscriptionChecks.Failure(message: "fixture bind/listen failed") }
    listenFD = fd; port = UInt16(bigEndian: addr.sin_port)
    Thread.detachNewThread { [weak self] in
      while let self, case let c = accept(self.listenFD, nil, nil), c >= 0 { Thread.detachNewThread { self.handle(c) } }
    }
  }
  func setHandler(_ next: @escaping (String, String?) -> Reply) { lock.withLock { handler = next } }
  func stop() { shutdown(listenFD, SHUT_RDWR); close(listenFD); try? FileManager.default.removeItem(at: probeRoot) }

  func prepare(_ request: [String: Any]) async throws -> [String: Any] {
    var req = request, mapped: [String: String] = [:], chains: [String: [String]] = [:]
    for (name, raw) in request["files"] as? [String: String] ?? [:] {
      if let url = URL(string: raw), let host = url.host, host != "127.0.0.1" { mapped[name] = "http://127.0.0.1:\(port)/\(host)\(url.path)" }
      else { mapped[name] = raw }
    }
    for (name, target) in mapped.sorted(by: { $0.key < $1.key }) {
      if let cached = lock.withLock({ approved[target] }) { chains[name] = cached; continue }
      var probe = req; probe["root"] = probeRoot.standardizedFileURL.path; probe["files"] = [name: target]
      probe["previous"] = ""; probe["revision"] = ""; probe["refresh"] = true; probe["approvedChains"] = [String: [String]]()
      do { _ = try await RoutingResourceFetcher.prepareRoutingAssets(probe) }
      catch let need as SubscriptionApprovalRequirement { lock.withLock { approved[target] = need.candidateChain }; chains[name] = need.candidateChain }
    }
    req["files"] = mapped; req["approvedChains"] = chains
    return try await RoutingResourceFetcher.prepareRoutingAssets(req)
  }

  private func handle(_ c: Int32) {
    defer { close(c) }
    var one: Int32 = 1; setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    var raw = Data(), buf = [UInt8](repeating: 0, count: 4096)
    while raw.range(of: Data("\r\n\r\n".utf8)) == nil && raw.count < 65_536 {
      let n = recv(c, &buf, buf.count, 0); if n <= 0 { break }; raw.append(contentsOf: buf[0..<n])
    }
    let lines = String(decoding: raw, as: UTF8.self).components(separatedBy: "\r\n")
    let path = lines.first?.split(separator: " ").dropFirst().first.map(String.init) ?? "/"
    let etag = lines.dropFirst().first { $0.lowercased().hasPrefix("if-none-match:") }
      .map { $0.dropFirst("if-none-match:".count).trimmingCharacters(in: .whitespaces) }
    writeReply(lock.withLock { handler }(path, etag), to: c)
  }

  private func writeReply(_ reply: Reply, to c: Int32) {
    switch reply {
    case .gate(let onReq, let wait, let next): onReq(); _ = wait.wait(timeout: .now() + 10); writeReply(next, to: c)
    case .notModified: write(Data("HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8), to: c)
    case .status(let code): write(Data("HTTP/1.1 \(code) Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8), to: c)
    case .ok(let body, let etag):
      write(Data(("HTTP/1.1 200 OK\r\nContent-Length: \(body.count)\r\nConnection: close\r\n" + (etag.map { "ETag: \($0)\r\n" } ?? "") + "\r\n").utf8), to: c)
      write(body, to: c)
    case .sparse(let head, let gap, let tail):
      write(Data("HTTP/1.1 200 OK\r\nContent-Length: \(head.count + gap + tail.count)\r\nConnection: close\r\n\r\n".utf8), to: c)
      write(head, to: c)
      let zeros = [UInt8](repeating: 0, count: 65_536); var left = gap
      while left > 0 { let n = min(left, zeros.count); if !zeros.withUnsafeBytes({ sendAll($0.baseAddress!, n, to: c) }) { return }; left -= n }
      write(tail, to: c)
    }
  }
  private func write(_ data: Data, to c: Int32) { if !data.isEmpty { data.withUnsafeBytes { _ = sendAll($0.baseAddress!, data.count, to: c) } } }
  private func sendAll(_ p: UnsafeRawPointer, _ count: Int, to c: Int32) -> Bool {
    var off = 0
    while off < count { let n = send(c, p.advanced(by: off), count - off, 0); if n < 0 && errno == EINTR { continue }; if n <= 0 { return false }; off += n }
    return true
  }
}
