import CryptoKit
import Darwin
import Foundation

@main
struct LiveTunnelChecks {
  struct Failure: Error { let message: String }

  static func main() async {
    setbuf(stdout, nil)
    // The fragment-expiry run includes one real 60-second observation.
    DispatchQueue.global().asyncAfter(deadline: .now() + 120) {
      fputs("FAIL live tunnel check timed out\n", stderr)
      exit(1)
    }
    // scripts/check-live-tunnel runs the expiry check in a second process beside the main run, which its wait would hold up.
    let expiry = CommandLine.arguments.contains("--fragment-expiry")
    do { if expiry { try await fragmentExpiry() } else { try await run() } }
    catch let error as Failure { fputs("FAIL \(error.message)\n", stderr); exit(1) }
    catch { fputs("FAIL live tunnel check: \(error)\n", stderr); exit(1) }
  }

  static func run() async throws {
    try await resolverCancellation()
    try await preparedReuse()
    try await standbyAddressRefresh()
    try await incompleteGroupIdentity()
    try await coreFailover()
    try await coreFailoverUnderOwnRules()
    try await backupOwnHosts()
    try await backupWithDifferingProviderDNSCompilesAsRuleSet()
    try await backupLimitPreservesUserOrderAcrossRuledAndShared()
    try await backupDnsMatcherUsesSelectedAssetsAndIsolatesFailures()
    try await livePolicySwitchKeepsDirectAndG2Alive()
    try await policyFixedCheckpointAndBlockedPathQualification()
    try await xdnsResolvers()
    try await serverUse()
    try await xdnsCheckBinding()
    try require(elarni_packet_abi_version() == ELARNI_PACKET_ABI_VERSION, "packet bridge ABI")
    let hosts = try invoke("profileHostMappings", ["configJSON": "{\"dns\":{\"hosts\":{\"domain:provider.test\":\"192.0.2.8\"}}}", "hosts": ["edge.provider.test"]]) as! [String: Any]
    let host = hosts["edge.provider.test"] as? [String: Any]
    try require(host?["addresses"] as? [String] == ["192.0.2.8"], "core DNS bootstrap matcher FFI")
    print("PASS provider DNS bootstrap matcher through native FFI")
    try coreLogFiles()
    let echo = try boundSocket(SOCK_DGRAM)
    let echo6 = try boundSocket(SOCK_DGRAM, ipv6: true)
    defer { Darwin.close(echo.fd) }
    defer { Darwin.close(echo6.fd) }
    let (configJSON, socksPort, outbound) = try loopbackTunnel()
    defer { _ = try? invoke("stopXray") }

    let adapter = NativePacketBridge()
    for cycle in 1...2 {
      _ = try invoke("runXrayFromJson", ["configJSON": configJSON])
      let state = try invoke("getXrayState") as! [String: Any]
      try require(state["running"] as? Bool == true, "Xray did not start")
      try tcpRoundTrip(socksPort: socksPort)
      print("PASS live VLESS TCP round trip \(cycle)")
      try packetRoundTrip(socksPort: socksPort, echo: echo, cycle: cycle)
      try await adapterRoundTrip(adapter, socksPort: socksPort, echo: echo, cycle: cycle)
      if cycle == 1 { try await coreSwitchDatagram(adapter, socksPort: socksPort, echo: echo, configJSON: configJSON) }
      try await oneSocketTwoHosts(adapter, socksPort: socksPort, echo: echo, cycle: cycle)
      try await largeDatagramReplies(adapter, socksPort: socksPort, echo: echo)
      try await largeDatagramReplies(adapter, socksPort: socksPort, echo: echo6, ipv6: true)
      try await fragmentedDatagramRequests(adapter, socksPort: socksPort, echo: echo)
      try await fragmentedDatagramRequests(adapter, socksPort: socksPort, echo: echo6, ipv6: true)
      if cycle == 1 {
        try await fragmentBounds(adapter, socksPort: socksPort, echo: echo)
        try await fragmentBounds(adapter, socksPort: socksPort, echo: echo6, ipv6: true)
      }
      if cycle == 1 { try liveness(socksPort: socksPort, outbound: outbound) }
      _ = try invoke("stopXray")
      let stopped = try invoke("getXrayState") as! [String: Any]
      try require(stopped["running"] as? Bool == false, "Xray did not stop")
    }
    print("PASS tunnel stop/restart with real TCP and UDP traffic")
  }

  static func fragmentExpiry() async throws {
    let echo = try boundSocket(SOCK_DGRAM)
    defer { Darwin.close(echo.fd) }
    let (configJSON, socksPort, _) = try loopbackTunnel()
    defer { _ = try? invoke("stopXray") }
    _ = try invoke("runXrayFromJson", ["configJSON": configJSON])
    try await fragmentBounds(NativePacketBridge(), socksPort: socksPort, echo: echo, checkExpiry: true)
  }

  /// A core configuration with a VLESS outbound and the server it reaches, both on this machine.
  static func loopbackTunnel() throws -> (configJSON: String, socksPort: UInt16, outbound: [String: Any]) {
    let socks = try boundSocket(SOCK_STREAM)
    let server = try boundSocket(SOCK_STREAM)
    let uri = "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:\(server.port)?encryption=none&security=none&type=tcp#Live-test"
    let converted = try invoke("convertShareLinksToXrayJson", ["text": uri]) as! [String: Any]
    let outbound = (converted["outbounds"] as! [[String: Any]])[0]
    var config = try compiledConfig(outbound: outbound, socksPort: socks.port)
    // The test server may reach only the loopback echo target. Xray otherwise
    // blocks private destinations received from a VLESS inbound by default.
    var outbounds = config["outbounds"] as! [[String: Any]]
    let direct = outbounds.firstIndex { $0["tag"] as? String == "elarni-direct" }!
    var settings = outbounds[direct]["settings"] as! [String: Any]
    settings["finalRules"] = [["action": "allow", "ip": ["127.0.0.1/32", "::1/128"]]]
    outbounds[direct]["settings"] = settings
    config["outbounds"] = outbounds
    var inbounds = config["inbounds"] as! [[String: Any]]
    inbounds.append([
      "tag": "test-vless-server", "listen": "127.0.0.1", "port": Int(server.port),
      "protocol": "vless", "settings": [
        "clients": [["id": "00000000-0000-4000-8000-000000000001"]], "decryption": "none",
      ], "streamSettings": ["network": "tcp", "security": "none"],
    ])
    config["inbounds"] = inbounds
    var routing = config["routing"] as! [String: Any]
    var rules = routing["rules"] as! [[String: Any]]
    rules.insert(["type": "field", "inboundTag": ["test-vless-server"], "outboundTag": "elarni-direct"], at: 0)
    routing["rules"] = rules
    config["routing"] = routing
    let configJSON = String(decoding: try JSONSerialization.data(withJSONObject: config), as: UTF8.self)
    Darwin.close(socks.fd); Darwin.close(server.fd)
    return (configJSON, socks.port, outbound)
  }

  // The provider checks a server with a request through the running core,
  // gated by traffic leaving; the counters alone cannot tell a dead server.
  static func liveness(socksPort: UInt16, outbound: [String: Any]) throws {
    let target = try boundSocket(SOCK_STREAM)
    defer { Darwin.close(target.fd) }
    try require(listen(target.fd, 8) == 0, "HTTP target listen")
    Thread.detachNewThread {
      let reply = Array("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
      while true {
        let peer = accept(target.fd, nil, nil)
        guard peer >= 0 else { return }
        setSocketTimeouts(peer)
        var request = [UInt8](repeating: 0, count: 4096)
        _ = read(peer, &request, request.count)
        _ = reply.withUnsafeBytes { write(peer, $0.baseAddress, $0.count) }
        Darwin.close(peer)
      }
    }
    func passes() -> Bool {
      (try? invoke("ping", ["runningCore": true, "url": "http://127.0.0.1:\(target.port)/", "method": "GET",
                            "timeout": 3, "expectedStatus": 204, "expectedBody": ""])) != nil
    }
    func uplink() throws -> UInt64 {
      ((try invoke("getRuntimeMetrics") as! [String: Any])["uplinkBytes"] as? NSNumber)?.uint64Value ?? 0
    }
    var tracker = ProviderLiveness(interval: 0)
    try require(tracker.state == nil && tracker.needsProbe(uplink: try uplink(), at: 0), "Connect was not checked")
    tracker.record(passed: passes(), uplink: try uplink(), at: 0)
    try require(tracker.state == "ok", "a working server was not reported as passing traffic")
    try require(!tracker.needsProbe(uplink: try uplink(), at: 1), "an idle interval was checked again")
    try tcpRoundTrip(socksPort: socksPort)
    try require(tracker.needsProbe(uplink: try uplink(), at: 2), "an interval with traffic was not checked")
    // The same core with its server gone: nothing listens on the outbound's port.
    let closed = try boundSocket(SOCK_STREAM)
    Darwin.close(closed.fd)
    var dead = outbound
    var settings = dead["settings"] as! [String: Any]
    var servers = (settings["vnext"] as? [[String: Any]]) ?? []
    if !servers.isEmpty {
      servers[0]["port"] = Int(closed.port)
      settings["vnext"] = servers
    } else {
      settings["port"] = Int(closed.port)
    }
    dead["settings"] = settings
    let deadConfig = try compiledConfig(outbound: dead, socksPort: socksPort)
    _ = try invoke("stopXray")
    _ = try invoke("runXrayFromJson", ["configJSON": String(decoding: try JSONSerialization.data(withJSONObject: deadConfig), as: UTF8.self)])
    tracker.record(passed: passes(), uplink: try uplink(), at: 3)
    try require(tracker.state == "noTraffic", "a dead server was not reported: \(tracker.state ?? "nil")")
    // The failed check itself sends nothing through the inbound, so an idle tunnel is not checked again.
    try require(!tracker.needsProbe(uplink: try uplink(), at: 4), "an idle tunnel was checked again after a failure")
    try require(tracker.needsProbe(uplink: try uplink() + 1, at: 5), "traffic after a failed check was not checked")
    print("PASS liveness tells a working server from one that passes no traffic")
  }

  static func adapterRoundTrip(_ bridge: NativePacketBridge, socksPort: UInt16,
                               echo: (fd: Int32, port: UInt16), cycle: Int) async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    try await bridge.start(socksPort: socksPort, mtu: 1500, tcpMaxConnections: 8,
      udpMaxConnections: 8, inboundCredentials: nil, attempt: attempt)
    do {
      // A bad packet from the OS is dropped like line noise; it must not stop the pump and its tunnel.
      try bridge.submit(Data())
      try bridge.submit(Data([0x45, 0, 0]))
      var retained: [Data] = []
      let payloads = [Array("adapter-\(cycle)".utf8), Array(repeating: UInt8(65 + cycle), count: 1024)]
      for payload in payloads {
        try bridge.submit(Data(udpPacket(port: echo.port, payload: payload)))
        try echoDatagram(echo.fd, expected: payload)
        try require(bridge.awaitOutput(timeout: .seconds(5)) == true, "native adapter did not wake for its response")
        guard let response = bridge.receive() else { throw Failure(message: "native adapter response missing") }
        try require(response.count >= payload.count + 28 && Array(response.suffix(payload.count)) == payload,
          "native adapter truncated or changed the datagram")
        retained.append(response)
      }
      for _ in 0..<10 { try require(bridge.receive() == nil, "empty receive returned an old packet") }
      for (response, payload) in zip(retained, payloads) {
        try require(Array(response.suffix(payload.count)) == payload, "receive buffer reuse changed a retained packet")
      }
      try require(bridge.awaitOutput(timeout: .milliseconds(50)) == false, "idle native adapter reported output")
      // The packet pump waits on its own thread; Stop must wake it before the bridge is freed.
      let waiting = Task.detached { () -> (Bool?, Date) in (bridge.awaitOutput(timeout: .seconds(10)), Date()) }
      try await Task.sleep(for: .milliseconds(50))
      let stopping = Date()
      try await bridge.stop(deadline: .seconds(5))
      let (woke, at) = await waiting.value
      try require(woke == nil && at.timeIntervalSince(stopping) < 5, "Stop did not wake a waiting packet pump")
      try require(bridge.receive() == nil && bridge.awaitOutput(timeout: .seconds(1)) == nil,
        "stopped native adapter returned or waited for a packet")
      print("PASS native packet adapter drops bad input, wakes for output and on Stop, and retains independent datagrams across scratch-buffer reuse and restart \(cycle)")
    } catch {
      try await bridge.stop(deadline: .seconds(5))
      throw error
    }
  }

  // A short request isolates downlink framing from the OS's outbound fragmentation.
  // An oversized reply must remain one UDP datagram, including across IP fragments.
  static func largeDatagramReplies(_ bridge: NativePacketBridge, socksPort: UInt16,
                                   echo: (fd: Int32, port: UInt16), ipv6: Bool = false) async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    try await bridge.start(socksPort: socksPort, mtu: 1500, tcpMaxConnections: 8,
      udpMaxConnections: 8, inboundCredentials: nil, attempt: attempt)
    do {
      for size in [ipv6 ? 1452 : 1472, 1800, 8192, 32768] {
        let request = Array("large-reply-\(size)".utf8)
        let expected = (0..<size).map { UInt8($0 % 251) }
        try bridge.submit(Data(udpPacket(port: echo.port, payload: request, ipv6: ipv6)))
        try echoDatagram(echo.fd, expected: request, reply: expected)
        var received = [UInt8](repeating: 0, count: size + 8)
        var covered = Set<Int>()
        var identifier: UInt32?
        let deadline = Date().addingTimeInterval(5)
        while covered.count < received.count && Date() < deadline {
          guard let data = bridge.receive() else {
            try await Task.sleep(for: .milliseconds(5))
            continue
          }
          let packet = Array(data)
          try require(packet.count >= (ipv6 ? 48 : 28) && packet.count <= 1500,
            "large UDP reply has invalid IP framing")
          let word: (Int) -> UInt16 = { UInt16(packet[$0]) << 8 | UInt16(packet[$0 + 1]) }
          let headerLength: Int
          let offset: Int
          let more: Bool
          if ipv6 {
            try require(packet[0] >> 4 == 6 && Int(word(4)) + 40 == packet.count,
              "large UDP reply IPv6 framing")
            try require(Array(packet[8..<40]) == ipv6Destination + ipv6Source, "IPv6 reply addresses")
            if packet[6] == 44 {
              try require(packet[40] == 17 && packet[41] == 0, "IPv6 fragment next header")
              let id = UInt32(word(44)) << 16 | UInt32(word(46))
              if identifier == nil { identifier = id }
              try require(id == identifier, "IPv6 reply split into independent packets")
              headerLength = 48
              offset = Int(word(42) & 0xfff8)
              more = word(42) & 1 != 0
            } else {
              try require(packet[6] == 17, "IPv6 UDP next header")
              headerLength = 40; offset = 0; more = false
            }
          } else {
            try require(packet[0] == 0x45 && packet[9] == 17 && Int(word(2)) == packet.count
              && checksum(Array(packet.prefix(20))) == 0, "large UDP reply IP length/checksum")
            try require(Array(packet[12..<20]) == [127, 0, 0, 1, 10, 0, 0, 2], "large UDP reply addresses")
            if identifier == nil { identifier = UInt32(word(4)) }
            try require(UInt32(word(4)) == identifier, "large UDP reply split into independent IP packets")
            headerLength = 20; offset = Int(word(6) & 0x1fff) * 8; more = word(6) & 0x2000 != 0
          }
          let fragment = Array(packet.dropFirst(headerLength))
          try require(!more || fragment.count % 8 == 0, "unaligned IP fragment")
          try require(offset + fragment.count <= received.count, "large UDP reply exceeds expected datagram")
          try require(more || offset + fragment.count == received.count, "premature final IP fragment")
          if offset == 0 {
            try require(word(headerLength) == echo.port && word(headerLength + 2) == 53000, "large UDP reply ports")
            try require(Int(word(headerLength + 4)) == received.count, "large UDP reply was truncated or split into separate datagrams")
          }
          for (index, byte) in fragment.enumerated() {
            try require(covered.insert(offset + index).inserted, "overlapping UDP reply fragments")
            received[offset + index] = byte
          }
        }
        try require(covered.count == received.count && Array(received.dropFirst(8)) == expected,
          "large UDP reply incomplete or corrupted (payload=\(size), received=\(covered.count)/\(received.count), counters=\(bridge.counters))")
        var pseudo: [UInt8] = ipv6 ? ipv6Destination + ipv6Source + [0, 0] : [127, 0, 0, 1, 10, 0, 0, 2, 0, 17]
        appendWord(UInt16(received.count), to: &pseudo)
        if ipv6 { pseudo += [0, 0, 0, 17] }
        try require(checksum(pseudo + received) == 0, "large UDP reply checksum")
        try require(bridge.receive() == nil, "large UDP reply emitted an extra datagram")
      }
      try await bridge.stop(deadline: .seconds(5))
      print("PASS IPv\(ipv6 ? 6 : 4) MTU-boundary, 1800/8192/32768-byte UDP replies retain exact datagram framing")
    } catch {
      try await bridge.stop(deadline: .seconds(5))
      throw error
    }
  }

  // The installed native backend retains its packet bridge while replacing Xray.
  // Reuse the same UDP tuple; a fresh client socket would hide a stale relay.
  static func coreSwitchDatagram(_ bridge: NativePacketBridge, socksPort: UInt16,
                                echo: (fd: Int32, port: UInt16), configJSON: String) async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    try await bridge.start(socksPort: socksPort, mtu: 1500, tcpMaxConnections: 8,
      udpMaxConnections: 8, inboundCredentials: nil, attempt: attempt)
    do {
      for generation in 1...2 {
        let payload = Array("same-udp-tuple-core-\(generation)".utf8)
        try bridge.submit(Data(udpPacket(port: echo.port, payload: payload)))
        try echoDatagram(echo.fd, expected: payload)
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        var response = bridge.receive()
        while response == nil && ContinuousClock.now < deadline {
          try await Task.sleep(for: .milliseconds(5)); response = bridge.receive()
        }
        try require(response.map { Array($0.suffix(payload.count)) } == payload,
          "same UDP tuple failed across core-only replacement")
        if generation == 1 {
          _ = try invoke("stopXray")
          _ = try invoke("runXrayFromJson", ["configJSON": configJSON])
          let deadline = ContinuousClock.now.advanced(by: .seconds(1))
          while bridge.counters["activeUdpSessions", default: 0] != 0 && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(5))
          }
          try require(bridge.counters["activeUdpSessions", default: 0] == 0,
            "native UDP session retained a closed core's SOCKS relay")
        }
      }
      try await bridge.stop(deadline: .seconds(5))
      print("PASS same UDP tuple re-associates after core-only replacement")
    } catch {
      try await bridge.stop(deadline: .seconds(5))
      throw error
    }
  }

  // One app socket that sends to two hosts must reach both from one public port, as STUN and WebRTC
  // need, and each reply must come back from the host that sent it to that socket.
  static func oneSocketTwoHosts(_ bridge: NativePacketBridge, socksPort: UInt16,
                                echo: (fd: Int32, port: UInt16), cycle: Int) async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    let other = try boundSocket(SOCK_DGRAM)
    defer { Darwin.close(other.fd) }
    try await bridge.start(socksPort: socksPort, mtu: 1500, tcpMaxConnections: 8,
      udpMaxConnections: 8, inboundCredentials: nil, attempt: attempt)
    do {
      let appPort: UInt16 = 53100
      var senders: [UInt16] = []
      for (index, host) in [echo, other].enumerated() {
        let payload = Array("one-socket-\(cycle)-host-\(index)".utf8)
        try bridge.submit(Data(udpPacket(port: host.port, payload: payload, sourcePort: appPort)))
        senders.append(try echoDatagram(host.fd, expected: payload))
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        var response = bridge.receive()
        while response == nil && ContinuousClock.now < deadline {
          try await Task.sleep(for: .milliseconds(5)); response = bridge.receive()
        }
        guard let packet = response.map(Array.init), packet.count >= 28 else {
          throw Failure(message: "the reply from host \(index) did not reach the app socket")
        }
        let headerLength = Int(packet[0] & 15) * 4
        try require(packet[0] >> 4 == 4 && packet[9] == 17 && packet.count >= headerLength + 8,
          "reply from host \(index): IP/UDP header")
        let word: (Int) -> UInt16 = { UInt16(packet[$0]) << 8 | UInt16(packet[$0 + 1]) }
        try require(Array(packet[12..<20]) == [127, 0, 0, 1, 10, 0, 0, 2]
          && word(headerLength) == host.port && word(headerLength + 2) == appPort,
          "reply from host \(index) came from port \(word(headerLength)) to \(word(headerLength + 2)), expected \(host.port) to \(appPort)")
        try require(Array(packet.dropFirst(headerLength + 8)) == payload, "reply from host \(index): payload")
      }
      try require(senders[0] == senders[1],
        "one app socket reached two hosts from different ports: \(senders[0]) and \(senders[1])")
      try await bridge.stop(deadline: .seconds(5))
      print("PASS one app socket reaches two hosts from one port and gets each reply from its host \(cycle)")
    } catch {
      try await bridge.stop(deadline: .seconds(5))
      throw error
    }
  }

  actor ResolverCompletion {
    var done = false
    var cancelled = false
    func finish(cancelled: Bool = false) { done = true; self.cancelled = cancelled }
  }

  // A fresh mDNS name creates real pending OS resolver work without changing DNS.
  static func resolverCancellation() async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    let completion = ResolverCompletion()
    let host = "elarni-check-\(UUID().uuidString.lowercased()).local"
    let pending = Task.detached { () -> Result<[String], Error> in
      let result: Result<[String], Error>
      do { result = .success(try await SystemEndpointResolver.resolve(host, preferredIP: "auto")) }
      catch { result = .failure(error) }
      await completion.finish()
      return result
    }
    try await Task.sleep(for: .milliseconds(200))
    let wasPending = await !completion.done
    let started = ContinuousClock.now
    pending.cancel()
    let result = await pending.value
    try require(wasPending, "DNS cancellation fixture did not establish pending resolver work")
    try require(started.duration(to: .now) < .seconds(1), "cancelled endpoint DNS retained startup work")
    guard case .failure(let error) = result, error is CancellationError else {
      throw Failure(message: "cancelled endpoint DNS did not report cancellation")
    }
    let addresses = try await SystemEndpointResolver.resolve("localhost", preferredIP: "ipv4")
    try require(addresses.contains("127.0.0.1") && addresses.allSatisfy { !$0.contains(":") },
      "resolver failed after cancellation or ignored IPv4 preference")
    let ipv6 = try await SystemEndpointResolver.resolve("::1", preferredIP: "ipv6")
    try require(ipv6 == ["::1"], "resolver lost literal IPv6 or its family preference")
    let preCancelled = Task {
      withUnsafeCurrentTask { $0?.cancel() }
      return try await SystemEndpointResolver.resolve("localhost", preferredIP: "ipv4")
    }
    do { _ = try await preCancelled.value; throw Failure(message: "pre-cancelled DNS started work") }
    catch is CancellationError {}
    print("PASS real pending endpoint DNS cancels promptly and subsequent lookup succeeds")

    let plan = TunnelPlan(schemaVersion: 1, secretRef: "resolver-check", socksPort: 18080, mtu: 1500,
      dnsServers: ["192.0.2.53"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayOutbound,
      fallbackAction: .proxy, routingRevision: nil, routingDigest: nil, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: nil)
    let core = NativeXrayCore()
    func endpoint(_ host: String) throws -> SecretValue {
      SecretValue(bytes: try JSONSerialization.data(withJSONObject: ["protocol": "socks",
        "settings": ["servers": [["address": host, "port": 9]]]]))
    }
    var local = try endpoint("localhost")
    let prepared = try await core.prepare(plan: plan, endpoint: &local, servers: [:], inboundCredentials: nil, attempt: attempt)
    try require(prepared.addresses.contains("127.0.0.1"), "native preparation did not resolve its endpoint")
    let preparation = ResolverCompletion()
    let startup = Task {
      do {
        var secret = try endpoint("elarni-prepare-\(UUID().uuidString.lowercased()).local")
        _ = try await core.prepare(plan: plan, endpoint: &secret, servers: [:], inboundCredentials: nil, attempt: attempt)
        await preparation.finish()
      } catch { await preparation.finish(cancelled: error is CancellationError) }
    }
    try await Task.sleep(for: .milliseconds(200))
    let preparing = await !preparation.done
    let stopStarted = ContinuousClock.now
    let ownersRemain = await withCheckedContinuation { continuation in
      _ = ProviderLifecycleRuntime.cleanup(
        detached: ProviderDetachedResources(attempt: attempt, startupTask: startup, monitorTask: nil, pump: nil),
        clearSettings: { true }, stopBridge: { true }, stopXray: {
          do { try await core.stop(); return await !core.isRunning() }
          catch { return false }
        },
        completion: { continuation.resume(returning: $0) })
    }
    let cancelled = await preparation.cancelled
    try require(preparing && cancelled && !ownersRemain && stopStarted.duration(to: .now) < .seconds(1),
      "provider cleanup failed to join real pending endpoint preparation promptly")
    print("PASS provider Stop joins real pending DNS preparation without quarantine")
  }

  // A restart with the same inputs and resolved addresses gets the running configuration back
  // instead of compiling next to the running core; any other input compiles its own.
  static func preparedReuse() async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    let socks = try boundSocket(SOCK_STREAM)
    Darwin.close(socks.fd)
    let plan = TunnelPlan(schemaVersion: 1, secretRef: "reuse-check", socksPort: socks.port, mtu: 1500,
      dnsServers: ["192.0.2.53"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayOutbound,
      fallbackAction: .proxy, routingRevision: nil, routingDigest: nil, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: nil)
    let core = NativeXrayCore()
    func prepare(port: Int) async throws -> PreparedXray {
      // Sorted keys: two equal dictionaries can serialize in different orders, and the stored endpoint
      // a real restart reuses has fixed bytes.
      var endpoint = SecretValue(bytes: try JSONSerialization.data(withJSONObject: ["protocol": "socks",
        "settings": ["servers": [["address": "localhost", "port": port]]]], options: [.sortedKeys]))
      defer { endpoint.clear() }
      return try await core.prepare(plan: plan, endpoint: &endpoint, servers: [:], inboundCredentials: nil, attempt: attempt)
    }
    // An equal compile has its own buffer; the running configuration handed back shares the first one's.
    func storage(_ text: String) -> UnsafeRawPointer? {
      text.utf8.withContiguousStorageIfAvailable { UnsafeRawPointer($0.baseAddress) } ?? nil
    }
    let first = try await prepare(port: 9)
    // The packet bridge relays each app socket's UDP over one association, which the core keeps on one
    // public port only when the provider's own compile asks for it.
    let inbounds = (try JSONSerialization.jsonObject(with: Data(first.config.utf8)) as? [String: Any])?["inbounds"]
    let socksSettings = (inbounds as? [[String: Any]])?.first { $0["tag"] as? String == "elarni-socks" }?["settings"]
    try require((socksSettings as? [String: Any])?["udpSocketFlows"] as? Bool == true,
      "the provider compiled the packet bridge's SOCKS inbound without udpSocketFlows")
    print("PASS the provider compiles the packet bridge's SOCKS inbound with one UDP flow table per app socket")
    try await core.start(first, attempt: attempt)
    do {
      let again = try await prepare(port: 9)
      try require(first.source != nil && again.source == first.source && again.config == first.config &&
        storage(again.config) != nil && storage(again.config) == storage(first.config) &&
        again.addresses == first.addresses, "the same inputs compiled again instead of reusing the running configuration")
      let other = try await prepare(port: 10)
      try require(other.source != first.source && other.config != first.config,
        "another server reused the running configuration")
      try await core.stop()
    } catch {
      try? await core.stop()
      throw error
    }
    let stopped = try await prepare(port: 9)
    try require(stopped.config == first.config && storage(stopped.config) != storage(first.config),
      "a stopped core's configuration was kept, or a compile after Stop differed from the first")
    print("PASS a restart with unchanged inputs reuses the running configuration and other inputs compile")
  }

  static func standbyAddressRefresh() async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    let socks = try boundSocket(SOCK_STREAM)
    Darwin.close(socks.fd)
    let plan = TunnelPlan(schemaVersion: 1, secretRef: "entry", socksPort: socks.port, mtu: 1500,
      dnsServers: ["192.0.2.53"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayProfile,
      fallbackAction: nil, routingRevision: nil, routingDigest: nil, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: nil,
      failover: TunnelFailover(servers: ["reserve"], targets: ["https://127.0.0.1/"], reserve: ["reserve"]))
    func profile(_ host: String) throws -> SecretValue {
      let outbound: [String: Any] = ["protocol": "socks", "settings": ["servers": [["address": host, "port": 1080]]]]
      return SecretValue(bytes: try JSONSerialization.data(withJSONObject: ["outbounds": [outbound]], options: [.sortedKeys]))
    }
    let core = NativeXrayCore()
    func prepare(_ reserve: [String]) async throws -> PreparedXray {
      core.lookup = { name, _ in name == "entry.invalid" ? ["127.0.0.1"] : reserve }
      var endpoint = try profile("entry.invalid")
      defer { endpoint.clear() }
      return try await core.prepare(plan: plan, endpoint: &endpoint, servers: ["reserve": try profile("reserve.invalid")],
                                    inboundCredentials: nil, attempt: attempt)
    }
    var start = try await prepare(["127.0.0.2"])
    try require(start.failover?.reserve.count == 1 && start.routeExclusions(includeAllNetworks: false) == [] &&
                  start.routeExclusions(includeAllNetworks: true) == ["127.0.0.1", "127.0.0.2"],
                "the group's exclusions at a start: \(start.routeExclusions(includeAllNetworks: false)), "
                  + "Strict \(start.routeExclusions(includeAllNetworks: true))")
    // Exercise the running configuration cache without starting public connectivity probes.
    start.failover = nil
    try await core.start(start, attempt: attempt)
    do {
      let changed = try await prepare(["127.0.0.2", "127.0.0.3"])
      let routes = changed.routeExclusions(includeAllNetworks: false)
      try require(changed.addresses.count == 3 && routes == [], "a server's address escaped the tunnel: \(routes)")
      try await core.stop()
    } catch {
      try? await core.stop()
      throw error
    }
    print("PASS a group's servers and a standby's extra DNS answer stay inside the tunnel")
  }

  // A provider group whose reserve the core cannot hold (its Keychain item is gone) runs without it, and is still the
  // group to the apps: the status names it, so they follow the core's active member. A plan without a reserve is not.
  static func incompleteGroupIdentity() async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    func profile(_ host: String) throws -> SecretValue {
      let outbound: [String: Any] = ["protocol": "socks", "settings": ["servers": [["address": host, "port": 1080]]]]
      return SecretValue(bytes: try JSONSerialization.data(withJSONObject: ["outbounds": [outbound]], options: [.sortedKeys]))
    }
    func prepare(reserve: [String]?, servers names: [String]) async throws -> (TunnelPlan, PreparedXray) {
      let plan = TunnelPlan(schemaVersion: 1, secretRef: "entry", socksPort: 18085, mtu: 1500,
        dnsServers: ["192.0.2.53"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayProfile,
        fallbackAction: nil, routingRevision: nil, routingDigest: nil, assetRevision: nil,
        backend: .nativeTun2Proxy, settings: nil,
        failover: TunnelFailover(servers: ["second", "metered"], targets: ["https://127.0.0.1/"], reserve: reserve))
      let core = NativeXrayCore()
      core.lookup = { name, _ in [name] }
      var endpoint = try profile("127.0.0.1")
      defer { endpoint.clear() }
      var servers: [String: SecretValue] = [:]
      for (index, name) in names.enumerated() { servers[name] = try profile("127.0.0.\(index + 2)") }
      return (plan, try await core.prepare(plan: plan, endpoint: &endpoint, servers: servers, inboundCredentials: nil, attempt: attempt))
    }
    let (whole, wholeCore) = try await prepare(reserve: ["metered"], servers: ["second", "metered"])
    try require(wholeCore.failover?.reserve.count == 1 && wholeCore.runsProviderGroup(of: whole), "a whole group was not a group")
    let (cut, cutCore) = try await prepare(reserve: ["metered"], servers: ["second"])
    try require(cutCore.failover?.reserve.isEmpty == true && cutCore.failover?.members.count == 2 && cutCore.runsProviderGroup(of: cut),
      "a group without its reserve lost its identity: \(String(describing: cutCore.failover?.spec))")
    let (plain, plainCore) = try await prepare(reserve: nil, servers: ["second", "metered"])
    try require(plainCore.failover != nil && !plainCore.runsProviderGroup(of: plain), "recovery's backups became a provider group")
    print("PASS a provider group without its reserve is still the group the apps follow; recovery's backups are not")
  }

  /// Runs a fixture process; the semaphore is signalled when it exits. Async checks must not call
  /// `waitUntilExit()`: Foundation decides whether to wait for the launching thread's run loop by looking for the
  /// task's address in the waiting thread's list of tasks it launched. That list keeps the addresses of freed tasks,
  /// and a new task can get one of them. An async check resumes on any pool thread, none of which runs its run loop,
  /// so the wait for the plan's own server hung until the watchdog failed the run.
  static func launch(_ process: Process) throws -> DispatchSemaphore {
    let exited = DispatchSemaphore(value: 0)
    process.terminationHandler = { _ in exited.signal() }
    try process.run()
    return exited
  }

  /// Stops a process `launch` ran and waits for its exit, on whatever thread this runs.
  static func stop(_ process: Process, _ exited: DispatchSemaphore) {
    process.terminate()
    exited.wait()
  }

  /// A VLESS server on this machine that hands every connection to `target`: a process of its own, so
  /// that it can die under a running core.
  static func serverProcess(target: UInt16) throws -> (process: Process, port: UInt16, exited: DispatchSemaphore) {
    guard CommandLine.arguments.count > 1 else { throw Failure(message: "the path of elarni-core is the first argument") }
    let listener = try boundSocket(SOCK_STREAM)
    Darwin.close(listener.fd)
    let process = Process()
    let input = Pipe(), output = Pipe()
    process.executableURL = URL(fileURLWithPath: CommandLine.arguments[1])
    process.standardInput = input
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    let exited = try launch(process)
    let config: [String: Any] = [
      "log": ["loglevel": "none"],
      "inbounds": [["listen": "127.0.0.1", "port": Int(listener.port), "protocol": "vless",
                    "settings": ["clients": [["id": "00000000-0000-4000-8000-000000000001"]], "decryption": "none"]]],
      "outbounds": [["protocol": "freedom", "settings": ["redirect": "127.0.0.1:\(target)",
                     "finalRules": [["action": "allow", "ip": ["127.0.0.1/32"]]]]]],
    ]
    let request = try JSONSerialization.data(withJSONObject: ["apiVersion": 1, "method": "runXrayFromJson",
      "payload": ["configJSON": String(decoding: try JSONSerialization.data(withJSONObject: config), as: UTF8.self)]])
    input.fileHandleForWriting.write(request + Data([10]))
    var line = Data()
    while !line.contains(10) {
      let chunk = output.fileHandleForReading.availableData
      if chunk.isEmpty { break }
      line.append(chunk)
    }
    guard (try? JSONSerialization.jsonObject(with: line) as? [String: Any])?["success"] as? Bool == true else {
      process.terminate()
      throw Failure(message: "a fixture server did not start")
    }
    return (process, listener.port, exited)
  }

  // The core keeps the plan's backup servers as outbounds and moves to one by itself when the plan's own
  // dies: the same core runs on, and its status names each server by its keychain entry.
  static func coreFailover() async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    let target = try boundSocket(SOCK_STREAM)
    defer { Darwin.close(target.fd) }
    try require(listen(target.fd, 16) == 0, "HTTP target listen")
    Thread.detachNewThread {
      let reply = Array("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
      while true {
        let peer = accept(target.fd, nil, nil)
        guard peer >= 0 else { return }
        setSocketTimeouts(peer)
        var request = [UInt8](repeating: 0, count: 4096)
        _ = read(peer, &request, request.count)
        _ = reply.withUnsafeBytes { write(peer, $0.baseAddress, $0.count) }
        Darwin.close(peer)
      }
    }
    let first = try serverProcess(target: target.port)
    defer { if first.process.isRunning { first.process.terminate() } }
    let second = try serverProcess(target: target.port)
    defer { if second.process.isRunning { second.process.terminate() } }
    func profile(_ port: UInt16, host: String = "127.0.0.1") throws -> SecretValue {
      let outbound: [String: Any] = ["protocol": "vless", "streamSettings": ["network": "tcp", "security": "none"],
        "settings": ["vnext": [["address": host, "port": Int(port),
                                "users": [["id": "00000000-0000-4000-8000-000000000001", "encryption": "none"]]]]]]
      return SecretValue(bytes: try JSONSerialization.data(withJSONObject: ["outbounds": [outbound]], options: [.sortedKeys]))
    }
    let socks = try boundSocket(SOCK_STREAM)
    Darwin.close(socks.fd)
    let page = "http://127.0.0.1:\(target.port)/"
    // The entry of a backup that is gone from the keychain is passed over, and so is a backup whose name
    // has no address.
    let plan = TunnelPlan(schemaVersion: 1, secretRef: "failover-a", socksPort: socks.port, mtu: 1500,
      dnsServers: ["192.0.2.53"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayProfile,
      fallbackAction: nil, routingRevision: nil, routingDigest: nil, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: nil,
      failover: TunnelFailover(servers: ["failover-gone", "failover-nameless", "failover-b"], targets: [page]))
    try plan.validate()
    // The selector's transfer checks fetch public pages.
    let transfers = ProviderTransferCheck.targets
    ProviderTransferCheck.targets = []
    defer { ProviderTransferCheck.targets = transfers }
    // The two names without an address get that answer here, and not from the Mac's resolver, which may
    // make one up or take its whole limit to say so.
    let nameless: @Sendable (String, String) async throws -> [String] = { name, preferredIP in
      if name.hasSuffix(".invalid") { throw NativeAdapterError.resolutionFailed }
      return try await SystemEndpointResolver.resolve(name, preferredIP: preferredIP)
    }
    let core = NativeXrayCore()
    core.lookup = nameless
    func prepare() async throws -> PreparedXray {
      var endpoint = try profile(first.port)
      defer { endpoint.clear() }
      return try await core.prepare(plan: plan, endpoint: &endpoint,
        servers: ["failover-b": try profile(second.port), "failover-nameless": try profile(second.port, host: "backup.invalid")],
        inboundCredentials: nil, attempt: attempt)
    }
    let prepared = try await prepare()
    // The tunnel starts without that backup: its lookup is no failure of the start, whose first failure
    // is the one reported.
    try require(!ProviderBoundaryEvidence.failed(attempt), "a backup without an address left a failure in the start's evidence")
    do {
      // The name of the plan's own server without an address is that failure, as it was: no tunnel
      // starts on a backup alone.
      let own = ProviderBoundaryEvidence.reset()
      defer { ProviderBoundaryEvidence.finish(own) }
      var unnamed = try profile(first.port, host: "own.invalid")
      defer { unnamed.clear() }
      let other = NativeXrayCore()
      other.lookup = nameless
      let started = try? await other.prepare(plan: plan, endpoint: &unnamed,
        servers: ["failover-b": try profile(second.port)], inboundCredentials: nil, attempt: own)
      try require(started == nil && ProviderBoundaryEvidence.failed(own),
        "the own server's name without an address: prepared \(started != nil), failure \(ProviderBoundaryEvidence.failed(own))")
    }
    guard let failover = prepared.failover else { throw Failure(message: "a plan with a backup server compiled without one") }
    var adopted = prepared
    adopted.addressesByTag = ["after-adoption": Set(prepared.addresses)]
    try require(prepared.sameEndpointAddresses(as: adopted), "ordinary recovery restarted on a tag-only change")
    try require(failover.members.count == 2 && failover.servers[failover.members[0]] == "failover-a" &&
      failover.servers[failover.members[1]] == "failover-b" && failover.targets == [page] && failover.transfers.isEmpty,
      "the core's failover request: \(failover)")
    let single = TunnelPlan(schemaVersion: 1, secretRef: "failover-a", socksPort: socks.port, mtu: 1500,
      dnsServers: ["192.0.2.53"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayProfile,
      fallbackAction: nil, routingRevision: nil, routingDigest: nil, assetRevision: nil, backend: .nativeTun2Proxy, settings: nil)
    var alone = try profile(first.port)
    defer { alone.clear() }
    let lone = try await core.prepare(plan: single, endpoint: &alone, servers: [:], inboundCredentials: nil, attempt: attempt)
    try require(lone.failover == nil, "a plan without backup servers got a failover request")
    let idle = await core.failover()
    try require(idle == nil, "a core that does not run has a selector")
    try await core.start(prepared, attempt: attempt)
    do {
      var status = await core.failover()
      try require(status?.active == "failover-a" && status?.switches == 0 && status?.exhausted == false &&
        status?.members.map(\.server) == ["failover-a", "failover-b"], "the selector at the start: \(String(describing: status))")
      let carries = await core.passesTraffic(url: page, timeout: 3)
      try require(carries, "the plan's own server passes no traffic")
      let again = try await prepare()
      try require(again.source == prepared.source && again.failover == prepared.failover,
        "the running configuration handed back lost its failover request")
      stop(first.process, first.exited)
      let deadline = Date().addingTimeInterval(30)
      var passed = false
      while !passed, Date() < deadline {
        passed = await core.passesTraffic(url: page, timeout: 3)
        if !passed { try await Task.sleep(for: .milliseconds(200)) }
      }
      try require(passed, "no traffic passed after the plan's own server died")
      status = await core.failover()
      let running = await core.isRunning()
      try require(running && status?.active == "failover-b" && status?.switches == 1 && status?.exhausted == false &&
        status?.members.first?.state == "failed", "the selector after the server died: \(String(describing: status))")
      try await core.stop()
      status = await core.failover()
      try require(status == nil, "a stopped core kept its selector")
    } catch {
      try? await core.stop()
      throw error
    }
    print("PASS the core moves to the plan's backup server when its own dies, without starting again")
  }

  // A backup under another routing profile is held as its own tunnel: when the core moves to it, the rules change
  // with the server, and nothing starts again.
  static func coreFailoverUnderOwnRules() async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    let target = try boundSocket(SOCK_STREAM)
    defer { Darwin.close(target.fd) }
    try require(listen(target.fd, 16) == 0, "HTTP target listen")
    Thread.detachNewThread {
      let reply = Array("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
      while true {
        let peer = accept(target.fd, nil, nil)
        guard peer >= 0 else { return }
        setSocketTimeouts(peer)
        var request = [UInt8](repeating: 0, count: 4096)
        _ = read(peer, &request, request.count)
        _ = reply.withUnsafeBytes { write(peer, $0.baseAddress, $0.count) }
        Darwin.close(peer)
      }
    }
    let first = try serverProcess(target: target.port)
    defer { if first.process.isRunning { first.process.terminate() } }
    let second = try serverProcess(target: target.port)
    defer { if second.process.isRunning { second.process.terminate() } }
    let third = try serverProcess(target: target.port)
    defer { if third.process.isRunning { third.process.terminate() } }
    func profile(_ port: UInt16) throws -> SecretValue {
      let outbound: [String: Any] = ["protocol": "vless", "streamSettings": ["network": "tcp", "security": "none"],
        "settings": ["vnext": [["address": "127.0.0.1", "port": Int(port),
                                "users": [["id": "00000000-0000-4000-8000-000000000001", "encryption": "none"]]]]]]
      return SecretValue(bytes: try JSONSerialization.data(withJSONObject: ["outbounds": [outbound]], options: [.sortedKeys]))
    }
    // Each server's profile blocks an address the other's sends to its server; the fixture servers hand every
    // connection to the page, whatever address it was for.
    let container = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-core-rules-\(UUID())")
    defer { try? FileManager.default.removeItem(at: container) }
    let revisions = container.appendingPathComponent("Routing/Revisions")
    try FileManager.default.createDirectory(at: revisions, withIntermediateDirectories: true)
    func model(blocking address: String) throws -> (name: String, digest: String) {
      let data = try JSONSerialization.data(withJSONObject: ["rules": [["action": "block", "domains": [], "ips": [address + "/32"]]],
        "dnsServers": ["192.0.2.53"], "staticHosts": [:], "fallbackAction": "proxy"], options: [.sortedKeys])
      let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
      try data.write(to: revisions.appendingPathComponent("route-model-\(digest).json"))
      return ("route-model-\(digest).json", digest)
    }
    let own = try model(blocking: "198.51.100.8"), other = try model(blocking: "198.51.100.7")
    let socks = try boundSocket(SOCK_STREAM)
    Darwin.close(socks.fd)
    let page = "http://127.0.0.1:\(target.port)/"
    // An app's connection to the address, through the core's inbound and so by the rules in use; the core's own
    // probes (passesTraffic) go through the server they check, past the rules.
    func reached(_ address: String) -> Bool { fetched(socksPort: socks.port, address: address, port: target.port) }
    // Written as the app writes it, so that this check also runs against an extension that does not know the rules.
    let plan = try JSONDecoder().decode(TunnelPlan.self, from: JSONSerialization.data(withJSONObject: [
      "schemaVersion": 1, "secretRef": "rules-a", "socksPort": Int(socks.port), "mtu": 1500, "dnsServers": ["192.0.2.53"],
      "controlledRoutes": [], "staticHosts": [:], "outboundFormat": "xrayProfile", "backend": "nativeTun2Proxy",
      "routingRevision": own.name, "routingDigest": own.digest,
      // The last backup runs under the plan's own rules: the compiler is given it without a copy of them, and names
      // it before the one that has its own. The core still tries them in the plan's order.
      "failover": ["servers": ["rules-b", "rules-c"], "targets": [page],
                   "members": [["routingRevision": other.name, "routingDigest": other.digest, "sameGeofiles": true],
                               ["routingRevision": own.name, "routingDigest": own.digest, "sameGeofiles": true]]]]))
    try plan.validate()
    let transfers = ProviderTransferCheck.targets
    ProviderTransferCheck.targets = []
    defer { ProviderTransferCheck.targets = transfers }
    let core = NativeXrayCore()
    core.routingContainer = { container }
    var endpoint = try profile(first.port)
    defer { endpoint.clear() }
    let prepared = try await core.prepare(plan: plan, endpoint: &endpoint,
      servers: ["rules-b": try profile(second.port), "rules-c": try profile(third.port)], inboundCredentials: nil, attempt: attempt)
    guard let failover = prepared.failover else { throw Failure(message: "a backup under other rules was left out of the core") }
    try require(failover.members.count == 3 && failover.servers[failover.members[1]] == "rules-b" &&
      failover.servers[failover.members[2]] == "rules-c", "the core's failover request: \(failover)")
    // Only the backup under other rules is a rule set of its own in the core.
    let sets = ((try JSONSerialization.jsonObject(with: Data(prepared.config.utf8)) as? [String: Any])?["elarniRuleSets"] as? [String: Any])?["sets"] as? [[String: Any]]
    try require(sets?.count == 1 && (sets?[0]["members"] as? [String]) == [failover.members[1]], "the rule sets of the core: \(String(describing: sets?.map { $0["members"] ?? "" }))")
    try await core.start(prepared, attempt: attempt)
    do {
      var status = await core.failover()
      try require(status?.active == "rules-a" && status?.switches == 0, "the selector at the start: \(String(describing: status))")
      var passes = reached("198.51.100.7"), blocked = reached("198.51.100.8")
      try require(passes && !blocked, "the plan's own rules: the address the backup blocks \(passes), its own blocked one \(blocked)")
      stop(first.process, first.exited)
      let deadline = Date().addingTimeInterval(30)
      var moved = false
      while !moved, Date() < deadline {
        moved = await core.passesTraffic(url: page, timeout: 3)
        if !moved { try await Task.sleep(for: .milliseconds(200)) }
      }
      try require(moved, "no traffic passed after the first server died")
      status = await core.failover()
      let running = await core.isRunning()
      try require(running && status?.active == "rules-b" && status?.switches == 1, "the selector after the server died: \(String(describing: status))")
      passes = reached("198.51.100.8")
      blocked = reached("198.51.100.7")
      try require(passes && !blocked, "the backup's rules: the address the first server blocks \(passes), its own blocked one \(blocked)")
      // The next server runs under the plan's own rules again.
      stop(second.process, second.exited)
      let later = Date().addingTimeInterval(30)
      moved = false
      while !moved, Date() < later {
        moved = await core.passesTraffic(url: page, timeout: 3)
        if !moved { try await Task.sleep(for: .milliseconds(200)) }
      }
      try require(moved, "no traffic passed after the second server died")
      status = await core.failover()
      try require(status?.active == "rules-c" && status?.switches == 2, "the selector after the second server died: \(String(describing: status))")
      passes = reached("198.51.100.7")
      blocked = reached("198.51.100.8")
      try require(passes && !blocked, "the plan's own rules on its last server: the address the backup blocks \(passes), its own blocked one \(blocked)")
      try await core.stop()
    } catch {
      try? await core.stop()
      throw error
    }
    print("PASS the core moves to a backup under another routing profile with that profile's rules, and on to one under the plan's own")
  }

  // A backup's own hosts give its server's name an address for that backup alone: the plan's own server of the
  // same name is looked up as before, and the apps' DNS never has the backup's answer for it.
  static func backupOwnHosts() async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    func profile(_ port: Int, hosts: [String: Any]? = nil) throws -> SecretValue {
      let outbound: [String: Any] = ["protocol": "vless", "streamSettings": ["network": "tcp", "security": "none"],
        "settings": ["vnext": [["address": "bank.example", "port": port,
                                "users": [["id": "00000000-0000-4000-8000-000000000001", "encryption": "none"]]]]]]
      var profile: [String: Any] = ["outbounds": [outbound]]
      if let hosts { profile["dns"] = ["hosts": hosts] }
      return SecretValue(bytes: try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys]))
    }
    let plan = TunnelPlan(schemaVersion: 1, secretRef: "hosts-a", socksPort: 18081, mtu: 1500,
      dnsServers: ["192.0.2.53"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayProfile,
      fallbackAction: nil, routingRevision: nil, routingDigest: nil, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: nil,
      failover: TunnelFailover(servers: ["hosts-b"], targets: ["http://127.0.0.1:9/"]))
    try plan.validate()
    final class Asked: @unchecked Sendable {
      private let lock = NSLock()
      private var names: [String] = []
      func add(_ name: String) { lock.withLock { names.append(name) } }
      var all: [String] { lock.withLock { names } }
    }
    let asked = Asked()
    let core = NativeXrayCore()
    core.lookup = { name, _ in
      asked.add(name)
      return name == "bank.example" ? ["127.0.0.1"] : []
    }
    var endpoint = try profile(1)
    defer { endpoint.clear() }
    let prepared = try await core.prepare(plan: plan, endpoint: &endpoint,
      servers: ["hosts-b": try profile(2, hosts: ["bank.example": "127.0.0.9"])], inboundCredentials: nil, attempt: attempt)
    guard let failover = prepared.failover, failover.members.count == 2, failover.servers[failover.members[1]] == "hosts-b"
    else { throw Failure(message: "the backup with its own hosts did not stand in: \(String(describing: prepared.failover))") }
    let config = try JSONSerialization.jsonObject(with: Data(prepared.config.utf8)) as? [String: Any] ?? [:]
    let outbounds = config["outbounds"] as? [[String: Any]] ?? []
    func address(_ tag: String) -> String? {
      let server = outbounds.first { $0["tag"] as? String == tag }
      return (((server?["settings"] as? [String: Any])?["vnext"] as? [[String: Any]])?.first)?["address"] as? String
    }
    let hosts = (config["dns"] as? [String: Any])?["hosts"] as? [String: Any] ?? [:]
    // The backup is reached by the address its own hosts give. The plan's own server of that name is looked up, and
    // keeps its name as it would without the backup: only the endpoint with the answer is pinned.
    try require(address(failover.members[1]) == "127.0.0.9", "the backup's address: \(String(describing: address(failover.members[1])))")
    try require(address(failover.members[0]) == "bank.example" && asked.all == ["bank.example"],
      "the plan's own server: \(String(describing: address(failover.members[0]))), names looked up \(asked.all)")
    try require(!hosts.keys.contains { $0.lowercased().hasSuffix("bank.example") } && config["elarniFailoverHosts"] == nil,
      "the backup's own hosts reached the core: \(hosts.keys.sorted())")
    print("PASS a backup's own hosts give only its own address and never join the DNS the apps ask")
  }

  // With no routing profile and the same IP preference, a primary using app DNS and a backup supplying its own
  // untagged provider DNS must compile the backup as a rule set instead of dropping it on the shared-only path.
  static func backupWithDifferingProviderDNSCompilesAsRuleSet() async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    func profile(_ port: Int, dns: [String: Any]? = nil) throws -> SecretValue {
      let outbound: [String: Any] = ["protocol": "vless", "streamSettings": ["network": "tcp", "security": "none"],
        "settings": ["vnext": [["address": "127.0.0.1", "port": port,
                                "users": [["id": "00000000-0000-4000-8000-000000000001", "encryption": "none"]]]]]]
      var object: [String: Any] = ["outbounds": [outbound]]
      if let dns { object["dns"] = dns }
      return SecretValue(bytes: try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]))
    }
    var settings = TunnelRuntimeSettings.defaults
    settings.useDNSFromJSON = true
    settings.profileDNSMode = "inherit"
    let plan = TunnelPlan(schemaVersion: 1, secretRef: "dns-a", socksPort: 18082, mtu: 1500,
      dnsServers: ["192.0.2.53"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayProfile,
      fallbackAction: nil, routingRevision: nil, routingDigest: nil, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: settings,
      failover: TunnelFailover(servers: ["dns-b"], targets: ["http://127.0.0.1:9/"],
        members: [TunnelFailover.Member(routingRevision: nil, routingDigest: nil, assetRevision: nil, preferredIP: nil, sameGeofiles: true)]))
    try plan.validate()
    let core = NativeXrayCore()
    var endpoint = try profile(443)
    defer { endpoint.clear() }
    let prepared = try await core.prepare(plan: plan, endpoint: &endpoint,
      servers: ["dns-b": try profile(444, dns: ["servers": ["9.9.9.9"]])],
      inboundCredentials: nil, attempt: attempt)
    guard let failover = prepared.failover, failover.members.count == 2, failover.servers[failover.members[1]] == "dns-b"
    else { throw Failure(message: "backup with differing untagged provider DNS did not stand in: \(String(describing: prepared.failover))") }
    let config = try JSONSerialization.jsonObject(with: Data(prepared.config.utf8)) as? [String: Any] ?? [:]
    let sets = (config["elarniRuleSets"] as? [String: Any])?["sets"] as? [[String: Any]] ?? []
    try require(sets.count == 1, "expected 1 rule set for differing provider DNS backup, got \(sets.count)")
    print("PASS Apple backup with differing untagged provider DNS compiles as a rule set")
  }

  // When the first backup uses another routing profile and eight lower-priority backups share the primary's rules,
  // the 8-backup limit must be applied in the user's configured order so the first backup keeps slot 1.
  static func backupLimitPreservesUserOrderAcrossRuledAndShared() async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    let container = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-order-\(UUID().uuidString)", isDirectory: true)
    let revisions = container.appendingPathComponent("Routing/Revisions", isDirectory: true)
    try FileManager.default.createDirectory(at: revisions, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: container) }
    let routeModel: [String: Any] = ["rules": [["action": "direct", "domains": ["full:other.example"], "ips": []]], "dnsServers": ["1.1.1.1"]]
    let routeData = try JSONSerialization.data(withJSONObject: routeModel, options: [.sortedKeys])
    let routeDigest = SHA256.hash(data: routeData).map { String(format: "%02x", $0) }.joined()
    let routeName = "route-model-\(routeDigest).json"
    try routeData.write(to: revisions.appendingPathComponent(routeName))
    func profile(_ port: Int) throws -> SecretValue {
      let outbound: [String: Any] = ["protocol": "vless", "streamSettings": ["network": "tcp", "security": "none"],
        "settings": ["vnext": [["address": "127.0.0.1", "port": port,
                                "users": [["id": "00000000-0000-4000-8000-000000000001", "encryption": "none"]]]]]]
      return SecretValue(bytes: try JSONSerialization.data(withJSONObject: ["outbounds": [outbound]], options: [.sortedKeys]))
    }
    var refs = ["ruled-first"]
    var members = [TunnelFailover.Member(routingRevision: routeName, routingDigest: routeDigest, assetRevision: nil, preferredIP: nil, sameGeofiles: true)]
    var servers: [String: SecretValue] = ["ruled-first": try profile(1001)]
    for i in 1...8 {
      let ref = "shared-\(i)"
      refs.append(ref)
      members.append(TunnelFailover.Member(routingRevision: nil, routingDigest: nil, assetRevision: nil, preferredIP: nil, sameGeofiles: true))
      servers[ref] = try profile(1001 + i)
    }
    let plan = TunnelPlan(schemaVersion: 1, secretRef: "primary", socksPort: 18083, mtu: 1500,
      dnsServers: ["192.0.2.53"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayProfile,
      fallbackAction: nil, routingRevision: nil, routingDigest: nil, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: nil,
      failover: TunnelFailover(servers: refs, targets: ["http://127.0.0.1:9/"], members: members))
    try plan.validate()
    let core = NativeXrayCore()
    core.routingContainer = { container }
    var endpoint = try profile(1000)
    defer { endpoint.clear() }
    let prepared = try await core.prepare(plan: plan, endpoint: &endpoint, servers: servers, inboundCredentials: nil, attempt: attempt)
    guard let failover = prepared.failover else { throw Failure(message: "missing failover plan") }
    let kept = failover.members.dropFirst().compactMap { failover.servers[$0] }
    let expected = ["ruled-first", "shared-1", "shared-2", "shared-3", "shared-4", "shared-5", "shared-6", "shared-7"]
    try require(kept == expected, "backup limit did not preserve configured order: got \(kept), expected \(expected)")
    print("PASS Apple 8-backup limit preserves configured order across ruled and shared backups")
  }

  // The extension compiles its plan with what the user chose, and keeps the answer whether a server is used.
  static func serverUse() async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    let direct: [String: Any] = ["tag": "direct", "protocol": "freedom"]
    let server: [String: Any] = ["tag": "proxy", "protocol": "socks", "settings": ["servers": [["address": "127.0.0.1", "port": 9]]]]
    func use(_ outbounds: [[String: Any]], fallback: ControlledRoute.Action?, choices: TunnelChoices?) async throws -> String? {
      let plan = TunnelPlan(schemaVersion: 1, secretRef: "server-use", socksPort: 18084, mtu: 1500,
        dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayProfile,
        fallbackAction: fallback, routingRevision: nil, routingDigest: nil, assetRevision: nil,
        backend: .nativeTun2Proxy, settings: .defaults, choices: choices)
      var endpoint = SecretValue(bytes: try JSONSerialization.data(withJSONObject: ["outbounds": outbounds]))
      defer { endpoint.clear() }
      return try await NativeXrayCore().prepare(plan: plan, endpoint: &endpoint, servers: [:], inboundCredentials: nil,
                                                attempt: attempt).serverUse
    }
    let provider = TunnelChoices(routing: false, groups: [:]), user = TunnelChoices(routing: true, groups: [:])
    for (outbounds, fallback, choices, expected) in [
      ([server, direct], nil, provider, nil), ([direct, server], nil, provider, "unused"),
      ([server, direct], .direct, provider, "unused"), ([server, direct], .direct, user, "chosen"),
      // A plan saved before the choices were in it says nothing.
      ([direct, server], nil, nil, nil),
    ] as [([[String: Any]], ControlledRoute.Action?, TunnelChoices?, String?)] {
      let answer = try await use(outbounds, fallback: fallback, choices: choices)
      try require(answer == expected, "\(outbounds.map { $0["tag"] ?? "" }), fallback \(String(describing: fallback)), \(String(describing: choices)): \(answer ?? "none"), expected \(expected ?? "none")")
    }
    print("PASS the extension's own compile says when no traffic reaches a server, and whose choice that is")
  }

  // An XDNS server is reached through its resolvers, which the provider dials itself: they are literals that are
  // never looked up or mapped, never become route exclusions, and are alternatives the IP preference may leave out.
  // The domain library still refuses to compile XDNS (the import gate), so the compile's reply is injected; the
  // endpoints and the runtime copy come from the library.
  static func xdnsResolvers() async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    func xdns(_ addrs: [String], tag: String = "proxy") -> [String: Any] {
      ["tag": tag, "protocol": "vless",
       "settings": ["vnext": [["address": "192.0.2.10", "port": 53,
                               "users": [["id": "00000000-0000-4000-8000-000000000001", "encryption": "none"]]]]],
       "streamSettings": ["network": "kcp", "security": "tls", "tlsSettings": ["serverName": "vpn.example.com"],
         "kcpSettings": ["mtu": 1350, "tti": 200],
         "finalmask": ["udp": [["type": "xdns", "settings": [
           "domains": [["names": ["t.example.com"], "types": [16], "edns0": 1232]],
           "resolvers": [["addrs": addrs]], "extraPoll": 0]]]]]]
    }
    func server(_ address: String) -> [String: Any] {
      ["tag": "plain", "protocol": "vless",
       "settings": ["vnext": [["address": address, "port": 443,
                               "users": [["id": "00000000-0000-4000-8000-000000000001", "encryption": "none"]]]]],
       "streamSettings": ["network": "tcp", "security": "none"]]
    }
    let plain = server("192.0.2.53")
    let both = ["udp://192.0.2.53:53", "udp://[2001:db8::53]:53"]
    final class Asked: @unchecked Sendable {
      private let lock = NSLock()
      private var names: [String] = []
      func add(_ name: String) { lock.withLock { names.append(name) } }
      var all: [String] { lock.withLock { names } }
    }
    let asked = Asked()
    func prepare(_ outbounds: [[String: Any]], hosts: [String: Any] = [:], preferredIP: String? = nil,
                 strict: Bool = false, answers: [String: [String]] = [:]) async throws -> (prepared: PreparedXray, outbounds: [[String: Any]]) {
      var compiled: [String: Any] = ["outbounds": outbounds + [["tag": "direct", "protocol": "freedom"]]]
      if !hosts.isEmpty { compiled["dns"] = ["hosts": hosts] }
      let reply = String(decoding: try JSONSerialization.data(withJSONObject: compiled, options: [.sortedKeys]), as: UTF8.self)
      var settings = TunnelRuntimeSettings.defaults
      settings.profilePreferredIP = preferredIP
      let plan = TunnelPlan(schemaVersion: 1, secretRef: "xdns-check", socksPort: 18083, mtu: 1500,
        dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayProfile,
        fallbackAction: nil, routingRevision: nil, routingDigest: nil, assetRevision: nil,
        backend: .nativeTun2Proxy, settings: settings)
      let core = NativeXrayCore()
      core.compileReply = { _ in ["configUtf8": reply] }
      core.systemDNSUnavailable = { strict }
      core.lookup = { name, _ in asked.add(name); return answers[name] ?? [name] }
      var endpoint = SecretValue(bytes: try JSONSerialization.data(withJSONObject: ["outbounds": outbounds]))
      defer { endpoint.clear() }
      let prepared = try await core.prepare(plan: plan, endpoint: &endpoint, servers: [:], inboundCredentials: nil, attempt: attempt)
      let config = try JSONSerialization.jsonObject(with: Data(prepared.config.utf8)) as? [String: Any] ?? [:]
      return (prepared, config["outbounds"] as? [[String: Any]] ?? [])
    }
    func addrs(_ outbound: [String: Any]?) -> [String]? {
      let masks = ((outbound?["streamSettings"] as? [String: Any])?["finalmask"] as? [String: Any])?["udp"] as? [[String: Any]]
      return ((masks?.first?["settings"] as? [String: Any])?["resolvers"] as? [[String: Any]])?.first?["addrs"] as? [String]
    }

    // A profile's hosts that name a resolver's address change nothing: the resolver is dialled as written.
    let standard = try await prepare([xdns(both)], hosts: ["192.0.2.53": "198.51.100.7", "2001:db8::53": "198.51.100.8"])
    try require(standard.prepared.addresses.isEmpty, "XDNS resolvers became route exclusions: \(standard.prepared.addresses)")
    try require(asked.all.isEmpty, "XDNS resolvers or the logical server were looked up: \(asked.all)")
    try require(addrs(standard.outbounds.first) == both, "the resolvers changed: \(String(describing: addrs(standard.outbounds.first)))")
    try require(standard.prepared.resolversOnly && standard.prepared.checkRoute == .outbound("proxy"),
      "an XDNS profile: resolvers only \(standard.prepared.resolversOnly), checked by \(standard.prepared.checkRoute)")
    print("PASS XDNS resolvers are dialled as written: no lookup, mapping or route exclusion")

    // The IP preference leaves out a resolver of the other family; the server keeps the rest, in order.
    for (preference, kept) in [("ipv4", [both[0]]), ("ipv6", [both[1]])] {
      let one = try await prepare([xdns(both)], preferredIP: preference)
      try require(addrs(one.outbounds.first) == kept && one.outbounds.first?["protocol"] as? String == "vless",
        "\(preference) kept \(String(describing: addrs(one.outbounds.first))) of \(one.outbounds.first?["protocol"] ?? "")")
    }
    // With none left the server is closed, as one with no address is, never sent direct: as the plan's only way out
    // the tunnel does not start; beside the plan's own server it is a blackhole.
    let refused: Bool
    do { _ = try await prepare([xdns([both[1]])], preferredIP: "ipv4"); refused = false } catch NativeAdapterError.resolutionFailed {
      refused = true
    }
    try require(refused, "an XDNS profile with no resolver left started")
    let beside = try await prepare([plain, xdns([both[1]], tag: "x")], preferredIP: "ipv4")
    try require(beside.outbounds.first?["protocol"] as? String == "vless" && beside.outbounds.dropFirst().first?["tag"] as? String == "x"
      && beside.outbounds.dropFirst().first?["protocol"] as? String == "blackhole",
      "an XDNS server with no resolver left was not closed: \(beside.outbounds.prefix(2))")
    // Checks go through the profile's first server, which its routing falls back to.
    try require(beside.prepared.checkRoute == .outbound("plain") && beside.prepared.addresses == ["192.0.2.53"],
      "beside the plan's own server: checked by \(beside.prepared.checkRoute), exclusions \(beside.prepared.addresses)")
    print("PASS XDNS resolvers are alternatives the IP preference may leave out; none left closes the server")

    // In a provider's reserve group, an XDNS primary the IP preference leaves no resolver is blocked by the configuration,
    // as an ordinary server whose address it rules out: the group does not start on its metered reserve. One that keeps a
    // resolver stays a member, and the group keeps its reserve.
    func group(_ addrs: [String]) async throws -> PreparedXray {
      let members = ["proxy", "elarni-failover-1", "elarni-failover-2"]
      var outbounds = [server("192.0.2.60"), xdns(addrs, tag: members[1]), server("192.0.2.61")]
      outbounds[0]["tag"] = members[0]
      outbounds[2]["tag"] = members[2]
      let compiled: [String: Any] = [
        "outbounds": outbounds + [["tag": "direct", "protocol": "freedom"]],
        "routing": ["balancers": [["tag": "elarni-failover", "selector": members]]]]
      let reply = String(decoding: try JSONSerialization.data(withJSONObject: compiled, options: [.sortedKeys]), as: UTF8.self)
      var settings = TunnelRuntimeSettings.defaults
      settings.profilePreferredIP = "ipv4"
      let plan = TunnelPlan(schemaVersion: 1, secretRef: "xdns-group", socksPort: 18084, mtu: 1500,
        dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayProfile,
        fallbackAction: nil, routingRevision: nil, routingDigest: nil, assetRevision: nil,
        backend: .nativeTun2Proxy, settings: settings,
        failover: TunnelFailover(servers: ["xdns-primary", "metered"], targets: ["https://127.0.0.1/"], reserve: ["metered"]))
      let core = NativeXrayCore()
      core.compileReply = { _ in ["configUtf8": reply, "failover": ["balancer": "elarni-failover", "members": [
        ["tag": members[0]], ["tag": members[1], "candidate": 0], ["tag": members[2], "candidate": 1]]]] }
      core.lookup = { name, _ in [name] }
      func secret(_ outbound: [String: Any]) throws -> SecretValue {
        SecretValue(bytes: try JSONSerialization.data(withJSONObject: ["outbounds": [outbound]]))
      }
      var endpoint = try secret(outbounds[0])
      defer { endpoint.clear() }
      return try await core.prepare(plan: plan, endpoint: &endpoint,
        servers: ["xdns-primary": try secret(outbounds[1]), "metered": try secret(outbounds[2])], inboundCredentials: nil, attempt: attempt)
    }
    let blocked = try await group([both[1]])
    try require(blocked.failover?.reserve.isEmpty != false && blocked.failover?.missing.contains("elarni-failover-1") != true,
      "an XDNS primary with no resolver left let the group start on its reserve: \(String(describing: blocked.failover?.spec))")
    let kept = try await group(both)
    try require(kept.failover?.reserve == ["elarni-failover-2"] && kept.failover?.members.contains("elarni-failover-1") == true &&
      kept.failover?.missing.isEmpty == true,
      "an XDNS primary with a resolver left was taken out of the group: \(String(describing: kept.failover?.spec))")
    print("PASS an XDNS primary with no resolver left is blocked from a reserve group; one with a resolver stays a member")

    // An ordinary server's exclusion would let every app reach a resolver at its address past the tunnel: such a
    // profile does not start, however the address is written or the server named, and though the resolver has others.
    let alias = ["edge.example.test": "relay.example.test"]
    for (name, outbounds, hosts, answers) in [
      ("an IPv4 server at a resolver's address", [xdns(both), plain], [:], [:]),
      ("an IPv6 server at a resolver's address written otherwise", [xdns(both), server("2001:0db8:0:0::53")], [:], [:]),
      ("an IPv4-mapped server at a resolver's address", [xdns(both), server("::ffff:192.0.2.53")], [:], [:]),
      ("a server named by an alias whose other address is a resolver's", [server("edge.example.test"), xdns(both, tag: "x")], alias,
       ["relay.example.test": ["198.51.100.9", "192.0.2.53"]]),
    ] as [(String, [[String: Any]], [String: Any], [String: [String]])] {
      let refused: Bool
      do { _ = try await prepare(outbounds, hosts: hosts, answers: answers); refused = false } catch NativeAdapterError.exposedResolver {
        refused = true
      }
      try require(refused, "\(name) started")
    }
    // An ordinary server elsewhere, or with no XDNS server beside it, keeps its exclusion.
    let beside2 = try await prepare([xdns(both), server("2001:db8::54")])
    try require(beside2.prepared.addresses == ["2001:db8::54"] && addrs(beside2.outbounds.first) == both,
      "an ordinary server beside XDNS: exclusions \(beside2.prepared.addresses), resolvers \(String(describing: addrs(beside2.outbounds.first)))")
    let only = try await prepare([plain])
    try require(only.prepared.addresses == ["192.0.2.53"] && only.prepared.checkRoute == .routing,
      "ordinary servers alone: \(only.prepared.addresses), \(only.prepared.checkRoute)")
    let alone = try await prepare([xdns([both[0]])])
    try require(alone.prepared.addresses.isEmpty, "a resolver alone became an exclusion: \(alone.prepared.addresses)")
    print("PASS an ordinary server whose exclusion would expose a resolver is refused; others keep theirs")

    // Strict (includeAllNetworks) drops the provider's own sockets but to its servers; an XDNS server is not started there.
    let held: Bool
    do { _ = try await prepare([xdns(both)], strict: true); held = false } catch NativeAdapterError.unsupportedProtection {
      held = true
    }
    try require(held, "an XDNS server was prepared under Strict")
    let ordinary = try await prepare([plain], strict: true)
    try require(ordinary.prepared.addresses == ["192.0.2.53"] && ordinary.prepared.checkRoute == .routing,
      "an ordinary server under Strict: \(ordinary.prepared.addresses), \(ordinary.prepared.checkRoute)")
    print("PASS Strict holds an XDNS server closed and keeps ordinary servers")
  }

  // A running-core check by the core's routing can be answered by Direct while the server it names is down. An XDNS
  // core's checks name its outbound, and are sent only when the library says at start that it binds them to it
  // (getXrayState's supportsOutboundTag); a core without XDNS is checked as before.
  static func xdnsCheckBinding() async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    final class Served: @unchecked Sendable {
      private let lock = NSLock()
      private var value = 0
      func add() { lock.withLock { value += 1 } }
      var count: Int { lock.withLock { value } }
    }
    let served = Served()
    let target = try boundSocket(SOCK_STREAM)
    defer { Darwin.close(target.fd) }
    try require(listen(target.fd, 16) == 0, "HTTP target listen")
    Thread.detachNewThread {
      let reply = Array("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
      while true {
        let peer = accept(target.fd, nil, nil)
        guard peer >= 0 else { return }
        served.add()
        setSocketTimeouts(peer)
        var request = [UInt8](repeating: 0, count: 4096)
        _ = read(peer, &request, request.count)
        _ = reply.withUnsafeBytes { write(peer, $0.baseAddress, $0.count) }
        Darwin.close(peer)
      }
    }
    // The member "proxy" reaches the target through the core's own VLESS listener, or is down (a port nobody accepts
    // on); Direct reaches the target either way.
    let listener = try boundSocket(SOCK_STREAM), down = try boundSocket(SOCK_STREAM)
    Darwin.close(listener.fd)
    defer { Darwin.close(down.fd) }
    let id = "00000000-0000-4000-8000-000000000001"
    func config(member: UInt16) throws -> String {
      let object: [String: Any] = [
        "inbounds": [["tag": "member-server", "listen": "127.0.0.1", "port": Int(listener.port), "protocol": "vless",
                      "settings": ["clients": [["id": id]], "decryption": "none"],
                      "streamSettings": ["network": "tcp", "security": "none"]]],
        "outbounds": [
          ["tag": "proxy", "protocol": "vless", "streamSettings": ["network": "tcp", "security": "none"],
           "settings": ["vnext": [["address": "127.0.0.1", "port": Int(member), "users": [["id": id, "encryption": "none"]]]]]],
          ["tag": "direct", "protocol": "freedom", "settings": ["finalRules": [["action": "allow", "ip": ["127.0.0.1/32"]]]]],
        ],
        "routing": ["rules": [["type": "field", "inboundTag": ["member-server"], "outboundTag": "direct"],
                              ["type": "field", "ip": ["127.0.0.1/32"], "outboundTag": "direct"]]],
      ]
      return String(decoding: try JSONSerialization.data(withJSONObject: object), as: UTF8.self)
    }
    let page = "http://127.0.0.1:\(target.port)/"
    // Exercise the linked library's actual capability. Only the legacy cases override its reply.
    enum Library { case linked, missing, unsupported }
    func run(member: UInt16, route: CoreCheckRoute, library: Library = .linked) async throws
      -> (route: CoreCheckRoute, passed: Bool, verdict: String, sent: Int) {
      let core = NativeXrayCore()
      if library != .linked {
        core.stateReply = { state in
          var state = state
          state["supportsOutboundTag"] = library == .unsupported ? false : nil
          return state
        }
      }
      try await core.start(PreparedXray(config: try config(member: member), addresses: [],
                                        memoryLimitBytes: TunnelRuntimeSettings.defaults.memoryLimitBytes, checkRoute: route),
                           attempt: attempt)
      let before = served.count
      let passed = await core.passesTraffic(url: page, timeout: 3)
      let verdict = await core.transfer(url: page, timeout: 3, idleMs: 1_000)
      let checked = core.checkRoute
      try await core.stop()
      return (checked, passed, verdict, served.count - before)
    }
    // Control: by the routing, Direct answers though the member is down.
    let control = try await run(member: down.port, route: .routing)
    try require(control.route == .routing && control.passed && control.sent >= 2,
      "a check of a core without XDNS: \(control)")
    // A library that does not say it binds: neither check is sent, and none counts as a failure.
    for library in [Library.missing, .unsupported] {
      let unbound = try await run(member: down.port, route: .outbound("proxy"), library: library)
      try require(unbound.route == .unattributable && !unbound.passed && unbound.verdict == ProviderTransferCheck.inconclusive
        && unbound.sent == 0, "an XDNS core's checks under a library that binds none (\(String(describing: library))): \(unbound)")
    }
    // A linked core must not reach the page via Direct when the requested member is down.
    let unavailable = try await run(member: down.port, route: .outbound("proxy"))
    try require(unavailable.route == .outbound("proxy") && !unavailable.passed &&
      unavailable.verdict != ProviderTransferCheck.ok && unavailable.sent == 0,
      "Direct answered for an unavailable member or the core lost binding support: \(unavailable)")
    let bound = try await run(member: listener.port, route: .outbound("proxy"))
    try require(bound.route == .outbound("proxy") && bound.passed && bound.sent >= 2, "an XDNS core's checks under a binding library: \(bound)")
    print("PASS an XDNS core's checks are sent only when its library binds them to the outbound")

    // A switch replaces the core under the same adapter. A transfer check of the core before, whose first target
    // answers only once the replacement starts, sends nothing more; nor does any check go out through the replacement
    // before its start confirms how the library binds them, as Direct would answer for its member.
    let held = try boundSocket(SOCK_STREAM)
    defer { Darwin.close(held.fd) }
    try require(listen(held.fd, 4) == 0, "held target listen")
    let arrived = DispatchSemaphore(value: 0), answer = DispatchSemaphore(value: 0)
    Thread.detachNewThread {
      let peer = accept(held.fd, nil, nil)
      guard peer >= 0 else { return }
      arrived.signal()
      answer.wait()
      Darwin.close(peer)
    }
    func prepared(_ route: CoreCheckRoute) throws -> PreparedXray {
      PreparedXray(config: try config(member: down.port), addresses: [],
                   memoryLimitBytes: TunnelRuntimeSettings.defaults.memoryLimitBytes, checkRoute: route)
    }
    let core = NativeXrayCore()
    try await core.start(try prepared(.routing), attempt: attempt)
    let before = served.count
    let check = Task { await ProviderTransferCheck.check(core: core, targets: ["http://127.0.0.1:\(held.port)/", page], timeout: 3, idleMs: 1_000) }
    try require(arrived.wait(timeout: .now() + 10) == .success, "the first target was not asked")
    check.cancel()
    try await core.stop()
    let confirming = DispatchSemaphore(value: 0), confirm = DispatchSemaphore(value: 0)
    core.stateReply = { state in
      confirming.signal()
      confirm.wait()
      return state.filter { $0.key != "supportsOutboundTag" }
    }
    let replacement = Task { try await core.start(try prepared(.outbound("proxy")), attempt: attempt) }
    try require(confirming.wait(timeout: .now() + 10) == .success, "the replacement did not start")
    answer.signal()
    let verdict = await check.value
    let starting = (route: core.checkRoute, passed: await core.passesTraffic(url: page, timeout: 3), verdict: await core.transfer(url: page, timeout: 3, idleMs: 1_000))
    confirm.signal()
    try await replacement.value
    try require(core.checkRoute == .unattributable, "a replacement without tag support accepted checks")
    let unbound = await core.passesTraffic(url: page, timeout: 3)
    try await core.stop()
    try require(served.count == before && verdict != ProviderTransferCheck.ok && starting.route == .unattributable
      && !starting.passed && starting.verdict == ProviderTransferCheck.inconclusive && !unbound && core.checkRoute == .unattributable,
      "checks across a replacement: sent \(served.count - before), \(verdict), while starting \(starting), unbound \(unbound), stopped route \(core.checkRoute)")
    // Queued native work cancelled before dispatching `ping`, or held across stop/replacement, sends nothing.
    core.stateReply = nil
    try await core.start(try prepared(.routing), attempt: attempt)
    for mode in ["cancel-ping", "cancel-transfer", "replace-ping"] {
      let queued = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0)
      core.beforeCheckDispatch = { queued.signal(); release.wait() }
      let pending = Task { () -> Bool in
        mode == "cancel-transfer" ? await core.transfer(url: page, timeout: 3, idleMs: 1_000) == ProviderTransferCheck.ok
          : await core.passesTraffic(url: page, timeout: 3)
      }
      try require(queued.wait(timeout: .now() + 10) == .success, "queued check (\(mode)) did not reach dispatch")
      core.beforeCheckDispatch = nil
      if mode == "replace-ping" {
        try await core.stop()
        try await core.start(try prepared(.routing), attempt: attempt)
      } else {
        pending.cancel()
      }
      release.signal()
      let passed = await pending.value
      try require(!passed && served.count == before, "queued check (\(mode)) dispatched: passed \(passed), sent \(served.count - before)")
    }
    // Post-admission gap: a check paused after epoch validation cannot dispatch against a replacement core B;
    // a stalled worker fails stop and replacement closed within the drain bound.
    for transfer in [false, true] {
      let kind = transfer ? "transfer" : "ping"
      func launchAdmitted(_ gate: DispatchSemaphore, _ release: DispatchSemaphore) -> Task<Bool, Never> {
        core.afterCheckAdmission = { gate.signal(); release.wait() }
        return Task {
          transfer ? await core.transfer(url: page, timeout: 3, idleMs: 1_000) == ProviderTransferCheck.ok
            : await core.passesTraffic(url: page, timeout: 3)
        }
      }
      // 1. Paused after admission, released once core A stopped: fence holds unconfirmed B off until A drains.
      let admitted = DispatchSemaphore(value: 0), resume = DispatchSemaphore(value: 0), pending = launchAdmitted(admitted, resume)
      try require(admitted.wait(timeout: .now() + 10) == .success, "post-admission \(kind) did not reach admission")
      core.afterCheckAdmission = nil
      let stopTask = Task { try await core.stop() }
      for _ in 0..<200 where await core.runningState() != .stopped { try await Task.sleep(for: .milliseconds(5)) }
      // B uses the older library contract even when the linked core supports tagged checks.
      core.stateReply = { state in state.filter { $0.key != "supportsOutboundTag" } }
      let startB = Task { try await core.start(try prepared(.outbound("proxy")), attempt: attempt) }
      try await Task.sleep(for: .milliseconds(30))
      let heldOff = await core.runningState() == .stopped
      try require(heldOff, "replacement B started while admitted \(kind) check was still paused")
      resume.signal(); try await stopTask.value; try await startB.value
      core.stateReply = nil
      let passed = await pending.value
      try require(!passed && served.count == before && core.checkRoute == .unattributable,
        "post-admission \(kind) dispatched against B: passed \(passed), sent \(served.count - before), route \(core.checkRoute)")
      try await core.stop()
      // 2. Stalled worker after admission: stop and replacement both fail closed within the drain bound.
      core.checkDrainTimeout = .milliseconds(150); defer { core.checkDrainTimeout = .seconds(2) }
      try await core.start(try prepared(.routing), attempt: attempt)
      let stalledAdmit = DispatchSemaphore(value: 0), stalledResume = DispatchSemaphore(value: 0)
      let stalled = launchAdmitted(stalledAdmit, stalledResume)
      try require(stalledAdmit.wait(timeout: .now() + 10) == .success, "stalled \(kind) did not reach admission")
      core.afterCheckAdmission = nil
      var stopTimedOut = false, startBlocked = false
      do { try await core.stop() } catch NativeAdapterError.stopTimeout { stopTimedOut = true }
      do { try await core.start(try prepared(.outbound("proxy")), attempt: attempt) } catch NativeAdapterError.stopTimeout { startBlocked = true }
      let stoppedWhileStalled = await core.runningState() == .stopped
      stalledResume.signal(); let stalledPassed = await stalled.value
      try require(stopTimedOut && startBlocked && stoppedWhileStalled && !stalledPassed && served.count == before,
        "stalled \(kind) did not fail closed: stop=\(stopTimedOut), start=\(startBlocked), stopped=\(stoppedWhileStalled), sent=\(served.count - before)")
      core.checkDrainTimeout = .seconds(2); try await core.start(try prepared(.routing), attempt: attempt)
    }
    // Control: an ordinary replacement's checks go out once its start is confirmed.
    let ordinaryRoute = core.checkRoute
    let ordinary = await core.passesTraffic(url: page, timeout: 3)
    try await core.stop()
    try require(ordinaryRoute == .routing && ordinary && served.count == before + 1 && core.checkRoute == .unattributable,
      "an ordinary replacement's check: route \(ordinaryRoute), \(ordinary), sent \(served.count - before), stopped \(core.checkRoute)")
    print("PASS no check goes out across a core replacement before the replacement's route is confirmed")
  }

  // Backup dns.hosts matchers must resolve against the selected routing assets, and a failing backup matcher
  // must mark only that backup unavailable instead of aborting primary startup.
  static func backupDnsMatcherUsesSelectedAssetsAndIsolatesFailures() async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    func pbField(_ number: UInt8, _ bytes: Data) -> Data {
      Data([number << 3 | 2, UInt8(bytes.count)]) + bytes
    }
    let geosite = pbField(1, pbField(1, Data("CUSTOM".utf8)) + pbField(2, Data([8, 3]) + pbField(2, Data("edge.custom.test".utf8))))
    let container = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-assets-\(UUID().uuidString)", isDirectory: true)
    let assetRev = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    let assetDir = container.appendingPathComponent("Routing/Assets/\(assetRev)", isDirectory: true)
    let revDir = container.appendingPathComponent("Routing/Revisions", isDirectory: true)
    try FileManager.default.createDirectory(at: assetDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: revDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: container) }
    try geosite.write(to: assetDir.appendingPathComponent("geosite.dat"))
    let routeModel: [String: Any] = ["rules": [["action": "direct", "domains": ["full:example.com"], "ips": []]], "dnsServers": ["1.1.1.1"]]
    let routeData = try JSONSerialization.data(withJSONObject: routeModel, options: [.sortedKeys])
    let routeDigest = SHA256.hash(data: routeData).map { String(format: "%02x", $0) }.joined()
    let routeName = "route-model-\(routeDigest).json"
    try routeData.write(to: revDir.appendingPathComponent(routeName))
    func profile(_ address: String, port: Int, hosts: [String: Any]? = nil, servers: [String]? = nil) throws -> SecretValue {
      let outbound: [String: Any] = ["protocol": "vless", "streamSettings": ["network": "tcp", "security": "none"],
        "settings": ["vnext": [["address": address, "port": port,
                                "users": [["id": "00000000-0000-4000-8000-000000000001", "encryption": "none"]]]]]]
      var object: [String: Any] = ["outbounds": [outbound]]
      if hosts != nil || servers != nil {
        var dns: [String: Any] = [:]
        if let hosts { dns["hosts"] = hosts }
        if let servers { dns["servers"] = servers }
        object["dns"] = dns
      }
      return SecretValue(bytes: try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]))
    }
    var settings = TunnelRuntimeSettings.defaults
    settings.useDNSFromJSON = true
    settings.profileDNSMode = "inherit"
    let plan = TunnelPlan(schemaVersion: 1, secretRef: "asset-primary", socksPort: 18084, mtu: 1500,
      dnsServers: ["192.0.2.53"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayProfile,
      fallbackAction: nil, routingRevision: routeName, routingDigest: routeDigest, assetRevision: assetRev,
      backend: .nativeTun2Proxy, settings: settings,
      failover: TunnelFailover(servers: ["asset-good", "asset-bad"], targets: ["http://127.0.0.1:9/"],
        members: [
          TunnelFailover.Member(routingRevision: nil, routingDigest: nil, assetRevision: assetRev, preferredIP: nil, sameGeofiles: true),
          TunnelFailover.Member(routingRevision: nil, routingDigest: nil, assetRevision: assetRev, preferredIP: nil, sameGeofiles: true),
        ]))
    try plan.validate()
    let core = NativeXrayCore()
    core.routingContainer = { container }
    core.lookup = { name, _ in
      if name == "127.0.0.1" { return ["127.0.0.1"] }
      throw NativeAdapterError.resolutionFailed
    }
    var endpoint = try profile("127.0.0.1", port: 443)
    defer { endpoint.clear() }
    let prepared = try await core.prepare(plan: plan, endpoint: &endpoint,
      servers: [
        "asset-good": try profile("edge.custom.test", port: 444, hosts: ["geosite:custom": "127.0.0.8"], servers: ["9.9.9.9"]),
        "asset-bad": try profile("edge.missing.test", port: 445, hosts: ["geosite:missing": "127.0.0.9"], servers: ["8.8.8.8"]),
      ],
      inboundCredentials: nil, attempt: attempt)
    guard let failover = prepared.failover else { throw Failure(message: "primary startup lost failover after backup matcher failure") }
    let kept = failover.members.dropFirst().compactMap { failover.servers[$0] }
    try require(kept == ["asset-good"], "expected only asset-good to survive, got \(kept)")
    let config = try JSONSerialization.jsonObject(with: Data(prepared.config.utf8)) as? [String: Any] ?? [:]
    let outbounds = config["outbounds"] as? [[String: Any]] ?? []
    let goodOutbound = outbounds.first { $0["tag"] as? String == failover.members[1] }
    let goodVnext = (goodOutbound?["settings"] as? [String: Any])?["vnext"] as? [[String: Any]]
    let goodAddr = goodVnext?.first?["address"] as? String
    try require(goodAddr == "127.0.0.8", "geosite:custom backup resolved to \(String(describing: goodAddr)) instead of 127.0.0.8")
    print("PASS backup DNS matcher uses selected routing assets and isolates failing backups from primary startup")
  }

  /// Live policy control end-to-end: switching G1 (A -> B) through `ProviderLivePolicyController` + `NativeXrayCore`
  /// updates only G1's balancer without restarting Xray, replacing `NativePacketBridge`, or interrupting already-open
  /// Direct and G2 TCP streams; verifies replay/conflict guards, `checkPolicyGroup`, dispatch-time `readConnections`,
  /// and atomic `reloadRoutingWithPolicy` preserving live manual selections.
  static func livePolicySwitchKeepsDirectAndG2Alive() async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }

    func taggedEchoServer(tag: String) throws -> (fd: Int32, port: UInt16) {
      let listener = try boundSocket(SOCK_STREAM)
      try require(listen(listener.fd, 16) == 0, "tagged echo listen \(tag)")
      let prefix = Array("\(tag):".utf8)
      Thread.detachNewThread {
        while true {
          let peer = accept(listener.fd, nil, nil)
          guard peer >= 0 else { return }
          Thread.detachNewThread {
            setSocketTimeouts(peer, seconds: 10)
            defer { Darwin.close(peer) }
            var pending: [UInt8] = []
            var buf = [UInt8](repeating: 0, count: 1024)
            while true {
              let n = Darwin.recv(peer, &buf, buf.count, 0)
              if n <= 0 { break }
              pending.append(contentsOf: buf[0..<n])
              while let nl = pending.firstIndex(of: 10) {
                let line = Array(pending[0...nl])
                pending.removeFirst(nl + 1)
                let reply = prefix + line
                if (try? writeAll(peer, reply)) == nil { return }
              }
            }
          }
        }
      }
      return listener
    }

    func openSocksStream(socksPort: UInt16, address: String, port: UInt16) throws -> Int32 {
      let client = try boundSocket(SOCK_STREAM)
      setSocketTimeouts(client.fd, seconds: 10)
      var inbound = sockaddr_in()
      inbound.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
      inbound.sin_family = sa_family_t(AF_INET)
      inbound.sin_port = socksPort.bigEndian
      inbound.sin_addr.s_addr = inet_addr("127.0.0.1")
      let connected = withUnsafePointer(to: &inbound) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
          Darwin.connect(client.fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
      }
      guard connected == 0 else { Darwin.close(client.fd); throw Failure(message: "SOCKS connect to \(address)") }
      let octets = address.split(separator: ".").compactMap { UInt8($0) }
      guard octets.count == 4 else { Darwin.close(client.fd); throw Failure(message: "invalid IPv4 \(address)") }
      do {
        try writeAll(client.fd, [5, 1, 0])
        try require(try readExactly(client.fd, 2) == [5, 0], "SOCKS auth")
        var req: [UInt8] = [5, 1, 0, 1] + octets
        appendWord(port, to: &req)
        try writeAll(client.fd, req)
        try require(try readExactly(client.fd, 10)[1] == 0, "SOCKS connect reply for \(address)")
        return client.fd
      } catch {
        Darwin.close(client.fd)
        throw error
      }
    }

    func exchangeLine(_ fd: Int32, _ text: String) throws -> String {
      try writeAll(fd, Array((text + "\n").utf8))
      var line: [UInt8] = []
      while line.count < 256 {
        let byte = try readExactly(fd, 1)[0]
        if byte == 10 { return String(decoding: line, as: UTF8.self) }
        line.append(byte)
      }
      throw Failure(message: "line reply exceeded 256 bytes")
    }

    let respA = try taggedEchoServer(tag: "A")
    let respB = try taggedEchoServer(tag: "B")
    let respC = try taggedEchoServer(tag: "C")
    let respD = try taggedEchoServer(tag: "D")
    defer {
      Darwin.close(respA.fd); Darwin.close(respB.fd); Darwin.close(respC.fd); Darwin.close(respD.fd)
    }

    let exitA = try serverProcess(target: respA.port)
    defer { if exitA.process.isRunning { stop(exitA.process, exitA.exited) } }
    let exitB = try serverProcess(target: respB.port)
    defer { if exitB.process.isRunning { stop(exitB.process, exitB.exited) } }
    let exitC = try serverProcess(target: respC.port)
    defer { if exitC.process.isRunning { stop(exitC.process, exitC.exited) } }

    func vlessProfile(_ port: UInt16) throws -> SecretValue {
      let outbound: [String: Any] = [
        "protocol": "vless",
        "streamSettings": ["network": "tcp", "security": "none"],
        "settings": ["vnext": [["address": "127.0.0.1", "port": Int(port),
                                "users": [["id": "00000000-0000-4000-8000-000000000001", "encryption": "none"]]]]],
      ]
      return SecretValue(bytes: try JSONSerialization.data(withJSONObject: ["outbounds": [outbound]], options: [.sortedKeys]))
    }

    let container = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-live-policy-\(UUID().uuidString)")
    let revisionsDir = container.appendingPathComponent("Routing/Revisions", isDirectory: true)
    try FileManager.default.createDirectory(at: revisionsDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: container) }

    func writeV2Model(extraDirectDomain: String?) throws -> (name: String, digest: String) {
      var rules: [[String: Any]] = [
        ["id": "r-direct", "target": ["kind": "direct"], "domains": [String](), "ips": ["127.0.0.1/32"],
         "origin": ["kind": "custom", "index": 0]],
        ["id": "r-g1", "target": ["kind": "group", "slot": 0], "domains": [String](), "ips": ["198.51.100.1/32"],
         "origin": ["kind": "custom", "index": 1]],
        ["id": "r-g2", "target": ["kind": "group", "slot": 1], "domains": [String](), "ips": ["198.51.100.2/32"],
         "origin": ["kind": "custom", "index": 2]],
        ["id": "r-g3", "target": ["kind": "group", "slot": 2], "domains": [String](), "ips": ["198.51.100.3/32"],
         "origin": ["kind": "custom", "index": 3]],
      ]
      if let extraDirectDomain {
        rules.append(["id": "r-reload", "target": ["kind": "direct"], "domains": [extraDirectDomain], "ips": [String](),
                      "origin": ["kind": "custom", "index": 4]])
      }
      let model: [String: Any] = [
        "version": 2,
        "rules": rules,
        "dnsServers": ["192.0.2.53"],
        "fallbackAction": "proxy",
        "domainStrategy": "IPIfNonMatch",
      ]
      let data = try JSONSerialization.data(withJSONObject: model, options: [.sortedKeys])
      let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
      let name = "route-model-\(digest).json"
      try data.write(to: revisionsDir.appendingPathComponent(name))
      return (name, digest)
    }

    let rm42 = try writeV2Model(extraDirectDomain: nil)
    let rm43 = try writeV2Model(extraDirectDomain: "full:reload-check.example.invalid")
    let socks = try boundSocket(SOCK_STREAM)
    Darwin.close(socks.fd)

    let servers: [TunnelPolicyRouting.Server] = [
      .init(slot: 0, secretRef: "policy.a"),
      .init(slot: 1, secretRef: "policy.b"),
      .init(slot: 2, secretRef: "policy.c"),
    ]
    let groups: [TunnelPolicyRouting.Group] = [
      .init(slot: 0, strategy: "select", members: [0, 1], selected: 0),
      .init(slot: 1, strategy: "select", members: [2], selected: 0),
      .init(slot: 2, strategy: "fallback", members: [2], selected: nil),
    ]
    func makePlan(revision: UInt64, rm: (name: String, digest: String)) throws -> TunnelPlan {
      let dig = try TunnelPolicyRouting.canonicalCatalogDigest(
        revision: revision, primarySecretRef: "policy.a", primaryRoutingDigest: rm.digest,
        failover: nil, servers: servers, groups: groups
      )
      return TunnelPlan(
        schemaVersion: 2, secretRef: "policy.a", socksPort: socks.port, mtu: 1500,
        dnsServers: ["192.0.2.53"], controlledRoutes: [], staticHosts: [:],
        outboundFormat: .xrayProfile, fallbackAction: .proxy,
        routingRevision: rm.name, routingDigest: rm.digest, assetRevision: nil,
        backend: .nativeTun2Proxy, settings: .defaults, failover: nil,
        policy: TunnelPolicyRouting(version: 1, revision: revision, catalogDigest: dig, servers: servers, groups: groups)
      )
    }

    let plan42 = try makePlan(revision: 42, rm: rm42)
    try plan42.validate(budget: .desktop)
    let plan43 = try makePlan(revision: 43, rm: rm43)
    try plan43.validate(budget: .desktop)

    let core = NativeXrayCore()
    core.routingContainer = { container }
    var endpoint = try vlessProfile(exitA.port)
    defer { endpoint.clear() }
    let secretMap: [String: SecretValue] = [
      "policy.a": try vlessProfile(exitA.port),
      "policy.b": try vlessProfile(exitB.port),
      "policy.c": try vlessProfile(exitC.port),
    ]
    let prepared42 = try await core.prepare(
      plan: plan42, endpoint: &endpoint, servers: secretMap, inboundCredentials: nil, attempt: attempt
    )
    try require(prepared42.policyManifest != nil, "v2 policy plan compiled without PolicyManifest")

    let bridge = NativePacketBridge()
    try await core.start(prepared42, attempt: attempt)
    try await bridge.start(socksPort: socks.port, mtu: 1500, tcpMaxConnections: 8, udpMaxConnections: 8,
                           inboundCredentials: nil, attempt: attempt)
    var directFD: Int32 = -1
    var g2FD: Int32 = -1
    do {
      // 1. Establish persistent TCP streams on Direct (D) and G2 (C), and probe G1 (initially A).
      directFD = try openSocksStream(socksPort: socks.port, address: "127.0.0.1", port: respD.port)
      try require(try exchangeLine(directFD, "d-before") == "D:d-before", "Direct stream failed before G1 switch")
      g2FD = try openSocksStream(socksPort: socks.port, address: "198.51.100.2", port: 80)
      try require(try exchangeLine(g2FD, "g2-before") == "C:g2-before", "G2 stream failed before G1 switch")
      let g1Before = try openSocksStream(socksPort: socks.port, address: "198.51.100.1", port: 80)
      defer { Darwin.close(g1Before) }
      try require(try exchangeLine(g1Before, "g1-before") == "A:g1-before", "G1 did not initially exit via A")

      // 2. Verify live policyCapabilities & readPolicyGroups through ProviderLivePolicyController.
      final class PlanHolder: @unchecked Sendable {
        let lock = NSLock()
        var plan: TunnelPlan
        init(_ plan: TunnelPlan) { self.plan = plan }
      }
      let runningPlan = PlanHolder(plan42)
      let controller = ProviderLivePolicyController(
        xray: core,
        isRunning: { true },
        onSelected: { groupSlot, memberSlot in
          runningPlan.lock.lock()
          defer { runningPlan.lock.unlock() }
          _ = runningPlan.plan.applyLiveSelection(groupSlot: groupSlot, memberSlot: memberSlot)
        }
      )
      func control(_ payload: [String: Any]) async throws -> [String: Any] {
        let data = try JSONSerialization.data(withJSONObject: payload)
        guard let raw = await controller.reply(to: data),
              let obj = try JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
          throw Failure(message: "live policy controller returned nil for \(payload)")
        }
        return obj
      }
      let caps = try await core.policyCapabilities()
      try require(caps.manifest == 1 && caps.selection == 1 && caps.reload == 1 && caps.dns == 1 && (caps.clashGroupImport == 0 || caps.clashGroupImport == 1),
                  "unexpected native policyCapabilities: \(caps)")
      let initialSnap = try await core.readPolicyGroups()
      try require(initialSnap.revision == 42 && initialSnap.groups.count == 3
                  && initialSnap.groups[0].active == 0 && initialSnap.groups[1].active == 0,
                  "unexpected initial live policy snapshot: \(initialSnap)")

      // 3. Live switch G1 from A (slot 0) -> B (slot 1) without restarting Xray or touching NativePacketBridge.
      let g1Gen = initialSnap.groups[0].generation
      let switchReply = try await control([
        "schemaVersion": 1, "operation": "selectPolicyMember",
        "session": initialSnap.session, "revision": 42, "expectedGroupGeneration": g1Gen,
        "requestId": "live-g1-to-b", "group": 0, "member": 1,
      ])
      try require(switchReply["code"] as? String == "ok", "live selectPolicyMember failed: \(switchReply)")
      let afterSnap = try JSONDecoder().decode(
        ProviderPolicySnapshot.self, from: JSONSerialization.data(withJSONObject: switchReply["snapshot"] ?? [:]))
      try require(afterSnap.session == initialSnap.session && afterSnap.groups[0].active == 1
                  && afterSnap.groups[0].generation > g1Gen,
                  "G1 live select did not advance cleanly: \(afterSnap)")

      // Finding 1 pinning: after live G1 switch A -> B, the running plan's catalogDigest MUST stay
      // valid so subsequent TunnelPlan.validate and NativeXrayCore.prepare (path/endpoint re-prep) succeed.
      let updatedPlan = runningPlan.lock.withLock { runningPlan.plan }
      try require(updatedPlan.policy?.groups[0].selected == 1
                  && updatedPlan.policy?.catalogDigest != plan42.policy?.catalogDigest,
                  "live select did not update running plan selection and recompute catalogDigest")
      try updatedPlan.validate(budget: .desktop)
      var reprepEndpoint = try vlessProfile(exitA.port)
      defer { reprepEndpoint.clear() }
      let reprepared = try await core.prepare(
        plan: updatedPlan, endpoint: &reprepEndpoint, servers: secretMap, inboundCredentials: nil, attempt: attempt
      )
      if let manifestData = reprepared.policyManifest,
         let manifestObj = try? JSONSerialization.jsonObject(with: manifestData) as? [String: Any],
         let manifestGroups = manifestObj["groups"] as? [[String: Any]] {
        try require((manifestGroups.first?["selected"] as? NSNumber)?.intValue == 1,
                    "re-prepared manifest after live select did not retain selected=1: \(manifestGroups)")
      } else {
        throw Failure(message: "re-preparation after live select produced no PolicyManifest")
      }

      // 4. Prove Direct and G2 TCP streams stayed alive AND new G1 traffic exits via B!
      try require(try exchangeLine(directFD, "d-after") == "D:d-after", "Direct TCP stream broke on G1 live switch")
      try require(try exchangeLine(g2FD, "g2-after") == "C:g2-after", "G2 TCP stream broke on G1 live switch")
      let g1After = try openSocksStream(socksPort: socks.port, address: "198.51.100.1", port: 80)
      defer { Darwin.close(g1After) }
      try require(try exchangeLine(g1After, "g1-after") == "B:g1-after", "G1 did not switch live to exit B")
      let stillRunning = await core.isRunning()
      try require(stillRunning, "Xray stopped during live selectPolicyMember")

      // 5. Idempotent requestId replay succeeds; reused requestId with different payload rejects; stale generation rejects.
      let replayReply = try await control([
        "schemaVersion": 1, "operation": "selectPolicyMember",
        "session": initialSnap.session, "revision": 42, "expectedGroupGeneration": g1Gen,
        "requestId": "live-g1-to-b", "group": 0, "member": 1,
      ])
      try require(replayReply["code"] as? String == "ok", "idempotent requestId replay failed: \(replayReply)")
      let conflictReply = try await control([
        "schemaVersion": 1, "operation": "selectPolicyMember",
        "session": initialSnap.session, "revision": 42, "expectedGroupGeneration": g1Gen,
        "requestId": "live-g1-to-b", "group": 0, "member": 0,
      ])
      try require(conflictReply["error"] as? String == "policy_invalid",
                  "reused requestId with different payload was not rejected: \(conflictReply)")
      let staleGenReply = try await control([
        "schemaVersion": 1, "operation": "selectPolicyMember",
        "session": initialSnap.session, "revision": 42, "expectedGroupGeneration": g1Gen,
        "requestId": "live-stale-gen", "group": 0, "member": 0,
      ])
      try require(staleGenReply["error"] as? String == "policy_revision_conflict",
                  "stale expectedGroupGeneration was not rejected: \(staleGenReply)")

      // 6. checkPolicyGroup rejects url/target, rejects select strategy, enforces fresh generation, runs for a fallback group.
      let g3Snap = try await core.readPolicyGroups()
      let g3Gen = g3Snap.groups[2].generation
      let urlCheck = try await control([
        "schemaVersion": 1, "operation": "checkPolicyGroup",
        "session": g3Snap.session, "revision": 42, "expectedGroupGeneration": g3Gen,
        "group": 2, "url": "http://127.0.0.1/",
      ])
      try require(urlCheck["error"] as? String == "policy_invalid", "checkPolicyGroup accepted url: \(urlCheck)")
      let selectCheck = try await control([
        "schemaVersion": 1, "operation": "checkPolicyGroup",
        "session": g3Snap.session, "revision": 42, "expectedGroupGeneration": afterSnap.groups[0].generation,
        "group": 0,
      ])
      try require(selectCheck["error"] as? String == "policy_strategy_unsupported",
                  "checkPolicyGroup on select group did not return policy_strategy_unsupported: \(selectCheck)")
      let staleCheck = try await control([
        "schemaVersion": 1, "operation": "checkPolicyGroup",
        "session": g3Snap.session, "revision": 42, "expectedGroupGeneration": g3Gen + 99,
        "group": 2,
      ])
      try require(staleCheck["error"] as? String == "policy_revision_conflict",
                  "checkPolicyGroup with stale generation did not reject: \(staleCheck)")
      let groupCheck = try await control([
        "schemaVersion": 1, "operation": "checkPolicyGroup",
        "session": g3Snap.session, "revision": 42, "expectedGroupGeneration": g3Gen,
        "group": 2,
      ])
      try require(groupCheck["code"] as? String == "ok"
                  && (groupCheck["snapshot"] as? [String: Any])?["session"] as? String == g3Snap.session,
                  "checkPolicyGroup of a fallback group failed: \(groupCheck)")

      // 7. readConnections preserves dispatch-time policyRevision and group/member slots.
      let connRaw = try await core.readConnections(epoch: 0, after: 0)
      let connObj = try JSONSerialization.jsonObject(with: connRaw) as? [String: Any] ?? [:]
      let connEntries = connObj["connections"] as? [[String: Any]] ?? []
      let g1Slots = Set(connEntries.filter {
        ($0["policyRevision"] as? NSNumber)?.uint64Value == 42
          && ($0["policyGroupSlot"] as? NSNumber)?.intValue == 0
      }.compactMap { ($0["policyMemberSlot"] as? NSNumber)?.intValue })
      try require(g1Slots.contains(0) && g1Slots.contains(1),
                  "readConnections did not record dispatch-time G1 slots 0 and 1 at revision 42: \(connEntries)")

      // 8. Atomic reloadRoutingWithPolicy bumps revision 42 -> 43 without restarting Xray, preserving G1's live selection (B)
      //    and keeping Direct & G2 TCP streams alive!
      var endpoint43 = try vlessProfile(exitA.port)
      defer { endpoint43.clear() }
      let prepared43 = try await core.prepare(
        plan: plan43, endpoint: &endpoint43, servers: secretMap, inboundCredentials: nil, attempt: attempt
      )
      guard let manifest43 = prepared43.policyManifest else {
        throw Failure(message: "plan43 compiled without PolicyManifest")
      }
      let reloadedSnap = try await core.reloadRoutingWithPolicy(
        configJSON: prepared43.config,
        policyManifest: manifest43,
        session: afterSnap.session,
        expectedRevision: 42
      )
      try require(reloadedSnap.session == afterSnap.session && reloadedSnap.revision == 43
                  && reloadedSnap.groups[0].active == 1,
                  "atomic reloadRoutingWithPolicy did not preserve G1 live selection or session: \(reloadedSnap)")
      try require(try exchangeLine(directFD, "d-reload") == "D:d-reload", "Direct TCP stream broke on atomic reload")
      try require(try exchangeLine(g2FD, "g2-reload") == "C:g2-reload", "G2 TCP stream broke on atomic reload")
      let g1PostReload = try openSocksStream(socksPort: socks.port, address: "198.51.100.1", port: 80)
      defer { Darwin.close(g1PostReload) }
      try require(try exchangeLine(g1PostReload, "g1-reload") == "B:g1-reload", "G1 lost live exit B after atomic reload")

      Darwin.close(directFD); directFD = -1
      Darwin.close(g2FD); g2FD = -1
      try await bridge.stop(deadline: .seconds(5))
      try await core.stop()
    } catch {
      if directFD >= 0 { Darwin.close(directFD) }
      if g2FD >= 0 { Darwin.close(g2FD) }
      try? await bridge.stop(deadline: .seconds(5))
      try? await core.stop()
      throw error
    }
    print("PASS live G1 selectPolicyMember and atomic reloadRoutingWithPolicy keep Direct and G2 TCP streams alive without bridge or core replacement")
  }

  /// PR 36 qualification: real loopback controlled responders (Exit A, Exit B, Direct D) verifying
  /// fixed-only v2 policy routing (zero groups), fail-closed unavailable/blocked path, old-library/forged
  /// manifest refusal, and clean rollback to a legacy v1 plan.
  static func policyFixedCheckpointAndBlockedPathQualification() async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }

    func taggedServer(tag: String) throws -> (fd: Int32, port: UInt16) {
      let listener = try boundSocket(SOCK_STREAM)
      try require(listen(listener.fd, 16) == 0, "qual echo listen \(tag)")
      let prefix = Array("\(tag):".utf8)
      Thread.detachNewThread {
        while true {
          let peer = accept(listener.fd, nil, nil)
          guard peer >= 0 else { return }
          Thread.detachNewThread {
            setSocketTimeouts(peer, seconds: 5)
            defer { Darwin.close(peer) }
            var buf = [UInt8](repeating: 0, count: 256)
            let n = Darwin.recv(peer, &buf, buf.count, 0)
            if n > 0 { _ = try? writeAll(peer, prefix + Array(buf[0..<n])) }
          }
        }
      }
      return listener
    }

    func socksRoundTrip(socksPort: UInt16, ip: String, port: UInt16, msg: String) throws -> String {
      let client = try boundSocket(SOCK_STREAM)
      defer { Darwin.close(client.fd) }
      setSocketTimeouts(client.fd, seconds: 5)
      var inbound = sockaddr_in()
      inbound.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
      inbound.sin_family = sa_family_t(AF_INET)
      inbound.sin_port = socksPort.bigEndian
      inbound.sin_addr.s_addr = inet_addr("127.0.0.1")
      let connected = withUnsafePointer(to: &inbound) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
          Darwin.connect(client.fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
      }
      guard connected == 0 else { throw Failure(message: "SOCKS connect failed for \(ip)") }
      let octets = ip.split(separator: ".").compactMap { UInt8($0) }
      try writeAll(client.fd, [5, 1, 0])
      try require(try readExactly(client.fd, 2) == [5, 0], "SOCKS greeting")
      var req: [UInt8] = [5, 1, 0, 1] + octets
      appendWord(port, to: &req)
      try writeAll(client.fd, req)
      let reply = try readExactly(client.fd, 10)
      guard reply[1] == 0 else { throw Failure(message: "SOCKS refused \(ip) with code \(reply[1])") }
      try writeAll(client.fd, Array(msg.utf8))
      var out = [UInt8](repeating: 0, count: 256)
      let n = Darwin.recv(client.fd, &out, out.count, 0)
      guard n > 0 else { throw Failure(message: "empty reply for \(ip)") }
      return String(decoding: out[0..<n], as: UTF8.self)
    }

    let respA = try taggedServer(tag: "A")
    let respB = try taggedServer(tag: "B")
    let respD = try taggedServer(tag: "D")
    defer { Darwin.close(respA.fd); Darwin.close(respB.fd); Darwin.close(respD.fd) }

    let exitA = try serverProcess(target: respA.port)
    defer { if exitA.process.isRunning { stop(exitA.process, exitA.exited) } }
    let exitB = try serverProcess(target: respB.port)
    defer { if exitB.process.isRunning { stop(exitB.process, exitB.exited) } }

    func vlessSecret(_ port: UInt16) throws -> SecretValue {
      let outbound: [String: Any] = [
        "protocol": "vless",
        "streamSettings": ["network": "tcp", "security": "none"],
        "settings": ["vnext": [["address": "127.0.0.1", "port": Int(port),
                                "users": [["id": "00000000-0000-4000-8000-000000000001", "encryption": "none"]]]]],
      ]
      return SecretValue(bytes: try JSONSerialization.data(withJSONObject: ["outbounds": [outbound]], options: [.sortedKeys]))
    }

    let container = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-pr36-qual-\(UUID().uuidString)")
    let revisionsDir = container.appendingPathComponent("Routing/Revisions", isDirectory: true)
    try FileManager.default.createDirectory(at: revisionsDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: container) }

    // Fixed-only v2 route model: Direct -> D, fixed server slot 0 -> B, unavailable -> Block, fallback -> A.
    let model: [String: Any] = [
      "version": 2,
      "rules": [
        ["id": "r-direct", "target": ["kind": "direct"], "domains": [String](), "ips": ["127.0.0.1/32"],
         "origin": ["kind": "custom", "index": 0]],
        ["id": "r-fixed-b", "target": ["kind": "server", "slot": 0], "domains": [String](), "ips": ["198.51.100.10/32"],
         "origin": ["kind": "custom", "index": 1]],
        ["id": "r-unavail", "target": ["kind": "unavailable", "reason": "missing"], "domains": [String](), "ips": ["198.51.100.11/32"],
         "origin": ["kind": "custom", "index": 2]],
      ],
      "dnsServers": ["192.0.2.53"],
      "fallbackAction": "proxy",
      "domainStrategy": "IPIfNonMatch",
    ]
    let modelData = try JSONSerialization.data(withJSONObject: model, options: [.sortedKeys])
    let modelDigest = SHA256.hash(data: modelData).map { String(format: "%02x", $0) }.joined()
    let modelName = "route-model-\(modelDigest).json"
    try modelData.write(to: revisionsDir.appendingPathComponent(modelName))

    let socks = try boundSocket(SOCK_STREAM)
    Darwin.close(socks.fd)

    let servers: [TunnelPolicyRouting.Server] = [.init(slot: 0, secretRef: "policy.fixed.b")]
    let dig = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 1, primarySecretRef: "policy.primary.a", primaryRoutingDigest: modelDigest,
      failover: nil, servers: servers, groups: []
    )
    let fixedPlan = TunnelPlan(
      schemaVersion: 2, secretRef: "policy.primary.a", socksPort: socks.port, mtu: 1500,
      dnsServers: ["192.0.2.53"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayProfile, fallbackAction: .proxy,
      routingRevision: modelName, routingDigest: modelDigest, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: .defaults, failover: nil,
      policy: TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: dig, servers: servers, groups: [])
    )
    try fixedPlan.validate(budget: .desktop)

    let core = NativeXrayCore()
    core.routingContainer = { container }
    var primary = try vlessSecret(exitA.port)
    defer { primary.clear() }
    let preparedFixed = try await core.prepare(
      plan: fixedPlan, endpoint: &primary, servers: ["policy.fixed.b": try vlessSecret(exitB.port)],
      inboundCredentials: nil, attempt: attempt
    )
    try require(preparedFixed.policyManifest != nil, "fixed-only plan did not produce PolicyManifest")

    try await core.start(preparedFixed, attempt: attempt)
    do {
      let defaultReply = try socksRoundTrip(socksPort: socks.port, ip: "198.51.100.12", port: 80, msg: "def")
      try require(defaultReply == "A:def", "default route expected A:def, got \(defaultReply)")
      let fixedReply = try socksRoundTrip(socksPort: socks.port, ip: "198.51.100.10", port: 80, msg: "fix")
      try require(fixedReply == "B:fix", "fixed rule expected B:fix, got \(fixedReply)")
      let directReply = try socksRoundTrip(socksPort: socks.port, ip: "127.0.0.1", port: respD.port, msg: "dir")
      try require(directReply == "D:dir", "direct rule expected D:dir, got \(directReply)")
      // Unavailable target MUST block fail-closed without leaking to Exit A, Exit B, or Direct D.
      if let leaked = try? socksRoundTrip(socksPort: socks.port, ip: "198.51.100.11", port: 80, msg: "blk") {
        throw Failure(message: "unavailable rule leaked reply: \(leaked)")
      }
      let snap = try await core.readPolicyGroups()
      try require(snap.groups.isEmpty, "fixed-only manifest unexpectedly exposed groups: \(snap.groups)")
      try await core.stop()
    } catch {
      try? await core.stop()
      throw error
    }

    // Old-library / unsupported manifest version refusal & forged elarniPolicy refusal.
    if (try? invoke("runXrayFromJson", [
      "configJSON": #"{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom"}]}"#,
      "policyManifest": ["version": 2, "revision": 1, "blockTag": "elarni-policy-block",
                         "requiresDefaultProxy": true, "groups": [], "rules": [], "owners": []],
    ])) != nil {
      throw Failure(message: "unsupported policyManifest version 2 was accepted")
    }
    if (try? invoke("importClientProfiles", [
      "text": #"{"elarniPolicy":{"version":1},"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}}]}"#,
      "policyGroupImportVersion": 0,
    ])) != nil {
      throw Failure(message: "forged elarniPolicy input was accepted")
    }

    // Rollback to legacy v1 TunnelPlan works cleanly after stopping v2 fixed plan.
    let v1Plan = TunnelPlan(
      schemaVersion: 1, secretRef: "policy.primary.a", socksPort: socks.port, mtu: 1500,
      dnsServers: ["192.0.2.53"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayProfile, fallbackAction: .proxy,
      routingRevision: nil, routingDigest: nil, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: .defaults, failover: nil, policy: nil
    )
    try v1Plan.validate()
    var v1Primary = try vlessSecret(exitA.port)
    defer { v1Primary.clear() }
    let preparedV1 = try await core.prepare(plan: v1Plan, endpoint: &v1Primary, servers: [:], inboundCredentials: nil, attempt: attempt)
    try require(preparedV1.policyManifest == nil, "legacy v1 rollback plan unexpectedly emitted PolicyManifest")
    try await core.start(preparedV1, attempt: attempt)
    do {
      let v1Reply = try socksRoundTrip(socksPort: socks.port, ip: "198.51.100.12", port: 80, msg: "v1")
      try require(v1Reply == "A:v1", "v1 rollback plan expected A:v1, got \(v1Reply)")
      try await core.stop()
    } catch {
      try? await core.stop()
      throw error
    }
    print("PASS PR 36 fixed-target exits (A/B/Direct), blocked-path, unsupported-version refusal, and v1 plan rollback")
  }

  // Packet-flow readers must accept complete offloaded packets and IP fragments.
  // Deliver fragments backwards so a first-fragment-only parser cannot pass.
  // VLESS sends UDP as XUDP frames that standard servers cap at 8 KiB, so a
  // larger request is dropped whole instead of being split into wrong datagrams.
  static func fragmentedDatagramRequests(_ bridge: NativePacketBridge, socksPort: UInt16,
                                        echo: (fd: Int32, port: UInt16), ipv6: Bool = false) async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    try await bridge.start(socksPort: socksPort, mtu: 1500, tcpMaxConnections: 8,
      udpMaxConnections: 8, inboundCredentials: nil, attempt: attempt)
    do {
      for size in [1800, 7000] {
        let payload = (0..<size).map { UInt8($0 % 251) }
        let packet = udpPacket(port: echo.port, payload: payload, ipv6: ipv6)
        let ipLength = ipv6 ? 40 : 20
        let datagram = Array(packet.dropFirst(ipLength))
        let capacity = ipv6 ? 1448 : 1480
        var fragments: [[UInt8]] = []
        for offset in stride(from: 0, to: datagram.count, by: capacity) {
          let end = min(offset + capacity, datagram.count)
          fragments.append(ipFragment(packet, range: offset..<end, id: UInt16(size), ipv6: ipv6))
        }
        for packets in [[packet], Array(fragments.reversed())] {
          print("CHECK IPv\(ipv6 ? 6 : 4) \(size)-byte UDP request, packets=\(packets.count)")
          for fragment in packets { try bridge.submit(Data(fragment)) }
          let acknowledgement: [UInt8] = [0x31, 0x72]
          try echoDatagram(echo.fd, expected: payload, reply: acknowledgement)
          let deadline = Date().addingTimeInterval(5)
          var response = bridge.receive()
          while response == nil && Date() < deadline {
            try await Task.sleep(for: .milliseconds(5)); response = bridge.receive()
          }
          try require(response?.count == ipLength + 8 + acknowledgement.count
            && response.map { Array($0.suffix(acknowledgement.count)) } == acknowledgement,
            "IPv\(ipv6 ? 6 : 4) \(size)-byte request lost its datagram boundary (fragments=\(packets.count))")
        }
      }
      // A split oversized request would reach the echo server before the probe.
      try bridge.submit(Data(udpPacket(port: echo.port, payload: (0..<32768).map { UInt8($0 % 251) }, ipv6: ipv6)))
      let probe: [UInt8] = [0x32, 0x73]
      try bridge.submit(Data(udpPacket(port: echo.port, payload: probe, ipv6: ipv6)))
      try echoDatagram(echo.fd, expected: probe)
      try await bridge.stop(deadline: .seconds(5))
      print("PASS IPv\(ipv6 ? 6 : 4) complete and reversed-fragment UDP requests retain exact payloads; oversized requests are dropped whole")
    } catch {
      try await bridge.stop(deadline: .seconds(5))
      throw error
    }
  }

  static func ipFragment(_ packet: [UInt8], range: Range<Int>, id: UInt16, ipv6: Bool) -> [UInt8] {
    let ipLength = ipv6 ? 40 : 20
    let datagram = Array(packet.dropFirst(ipLength))
    let more = range.upperBound < datagram.count
    var ip = Array(packet.prefix(ipLength))
    let length = UInt16((ipv6 ? 8 : 20) + range.count)
    ip[ipv6 ? 4 : 2] = UInt8(length >> 8); ip[ipv6 ? 5 : 3] = UInt8(length & 255)
    if ipv6 {
      ip[6] = 44; ip += [17, 0]
      appendWord(UInt16(range.lowerBound) | (more ? 1 : 0), to: &ip)
      ip += [0, 0, UInt8(id >> 8), UInt8(id & 255)]
    } else {
      ip[4] = UInt8(id >> 8); ip[5] = UInt8(id & 255)
      let flags = UInt16(range.lowerBound / 8) | (more ? 0x2000 : 0)
      ip[6] = UInt8(flags >> 8); ip[7] = UInt8(flags & 255)
      ip[10] = 0; ip[11] = 0
      let sum = checksum(ip)
      ip[10] = UInt8(sum >> 8); ip[11] = UInt8(sum & 255)
    }
    return ip + datagram[range]
  }

  static func fragmentBounds(_ bridge: NativePacketBridge, socksPort: UInt16,
                             echo: (fd: Int32, port: UInt16), ipv6: Bool = false,
                             checkExpiry: Bool = false) async throws {
    let attempt = ProviderBoundaryEvidence.reset()
    defer { ProviderBoundaryEvidence.finish(attempt) }
    let payload = Array(repeating: UInt8(0x37), count: 32)
    let packet = udpPacket(port: echo.port, payload: payload, ipv6: ipv6)
    func submit(_ id: UInt16, _ range: Range<Int>) throws {
      try bridge.submit(Data(ipFragment(packet, range: range, id: id, ipv6: ipv6)))
    }
    func noForward(_ message: String) throws {
      var descriptor = pollfd(fd: echo.fd, events: Int16(POLLIN), revents: 0)
      try require(Darwin.poll(&descriptor, 1, 150) == 0, message)
    }
    func receive() async throws {
      try echoDatagram(echo.fd, expected: payload, reply: [0x72])
      let deadline = Date().addingTimeInterval(5)
      var response = bridge.receive()
      while response == nil && Date() < deadline {
        try await Task.sleep(for: .milliseconds(5)); response = bridge.receive()
      }
      try require(response?.count == (ipv6 ? 49 : 29) && response?.last == 0x72,
        "fragment boundary reply missing")
    }
    func start() async throws {
      try await bridge.start(socksPort: socksPort, mtu: 1500, tcpMaxConnections: 8,
        udpMaxConnections: 8, inboundCredentials: nil, attempt: attempt)
    }
    try await start()
    do {
      for id: UInt16 in 1...64 {
        try submit(id, 0..<16)
        try await Task.sleep(for: .milliseconds(2))
      }
      try submit(65, 0..<16); try submit(65, 16..<40)
      try noForward("fragment admission exceeded the 64-datagram bound")
      try submit(1, 16..<40); try await receive()
      try submit(65, 0..<16); try submit(65, 16..<40); try await receive()
      try submit(66, 0..<16); try submit(66, 8..<24); try submit(66, 16..<40)
      try noForward("overlapping fragment datagram was forwarded")
      try submit(66, 0..<16)
      try noForward("later fragments revived an overlapping datagram")
      if checkExpiry {
        print("CHECK incomplete fragment lifetime: waiting beyond 60 seconds")
        try await Task.sleep(for: .seconds(61))
        try submit(2, 16..<40)
        try noForward("expired first fragment survived its lifetime")
        try submit(67, 0..<16); try submit(67, 16..<40); try await receive()
        print("PASS incomplete fragments expire and admission capacity is reclaimed")
      }
      try await bridge.stop(deadline: .seconds(5))
      try await start()
      try submit(3, 16..<40)
      try noForward("incomplete fragment survived Stop/restart")
      try submit(3, 0..<16); try await receive()
      try await bridge.stop(deadline: .seconds(5))
      print("PASS IPv\(ipv6 ? 6 : 4) fragment cap, slot reuse, overlap rejection and Stop cleanup")
    } catch {
      try await bridge.stop(deadline: .seconds(5))
      throw error
    }
  }

  static func compiledConfig(outbound: [String: Any], socksPort: UInt16) throws -> [String: Any] {
    let reply = try DomainBridge.request("compileOutbound", payload: [
      "outbound": outbound, "socksPort": Int(socksPort),
      "routes": ["rules": [], "dnsServers": ["192.0.2.53"], "fallbackAction": "proxy"],
      // The packet bridge is this core's SOCKS client, as in the provider.
      "runtime": ["udpSocketFlows": true],
    ], checkABI: false)
    try require(reply.status == ELARNI_STATUS_OK, "VLESS config compilation")
    guard let response = reply.jsonObject(),
          let configText = response["configUtf8"] as? String else {
      throw Failure(message: "VLESS config compilation response")
    }
    return try JSONSerialization.jsonObject(with: Data(configText.utf8)) as! [String: Any]
  }

  static func packetRoundTrip(socksPort: UInt16, echo: (fd: Int32, port: UInt16), cycle: Int) throws {
    // 10 s UDP idle timeout, not the production 60 s, so the idle check below ends within its 12 s.
    guard let bridge = elarni_packet_bridge_new_with_udp_timeout(socksPort, 1500, 1, 1, 64, 65535, 10) else {
      throw Failure(message: "packet bridge creation")
    }
    defer { elarni_packet_bridge_free(bridge) }
    let startDeadline = Date().addingTimeInterval(5)
    while elarni_packet_bridge_state(bridge) == ELARNI_PACKET_STATE_STARTING && Date() < startDeadline { usleep(5000) }
    try require(elarni_packet_bridge_state(bridge) == ELARNI_PACKET_STATE_RUNNING, "packet bridge did not start")

    let malformed: [UInt8] = [0x45, 0, 0]
    let invalidStatus = malformed.withUnsafeBufferPointer {
      elarni_packet_bridge_submit(bridge, $0.baseAddress, $0.count)
    }
    try require(invalidStatus == ELARNI_PACKET_STATUS_MALFORMED_PACKET, "malformed packet accepted")
    let payload = Array("elarni-live-udp-\(cycle)".utf8)
    let packet = udpPacket(port: echo.port, payload: payload)
    let submitted = packet.withUnsafeBufferPointer {
      elarni_packet_bridge_submit(bridge, $0.baseAddress, $0.count)
    }
    try require(submitted == ELARNI_PACKET_STATUS_OK, "UDP packet submission")
    try echoDatagram(echo.fd, expected: payload)

    var written = 0
    var status = ELARNI_PACKET_STATUS_EMPTY
    let deadline = Date().addingTimeInterval(5)
    repeat {
      status = elarni_packet_bridge_receive(bridge, nil, 0, &written)
      if status == ELARNI_PACKET_STATUS_EMPTY { usleep(5000) }
    } while status == ELARNI_PACKET_STATUS_EMPTY && Date() < deadline
    try require(status == ELARNI_PACKET_STATUS_BUFFER_TOO_SMALL && written >= 28 + payload.count, "UDP response missing")
    var response = [UInt8](repeating: 0, count: written)
    status = response.withUnsafeMutableBufferPointer {
      elarni_packet_bridge_receive(bridge, $0.baseAddress, $0.count, &written)
    }
    try require(status == ELARNI_PACKET_STATUS_OK, "receive did not preserve the queued packet")
    let headerLength = Int(response[0] & 15) * 4
    try require(response[0] >> 4 == 4 && response[9] == 17 && headerLength >= 20 && headerLength + 8 <= written, "response IP/UDP header")
    try require(Array(response[12..<16]) == [127, 0, 0, 1] && Array(response[16..<20]) == [10, 0, 0, 2], "response endpoints")
    try require(Array(response[(headerLength + 8)..<written]) == payload, "UDP response payload")
    var counters = ElarniPacketCounters()
    try require(elarni_packet_bridge_counters(bridge, &counters) == ELARNI_PACKET_STATUS_OK, "packet counters unavailable")
    try require(counters.packets_in == 1 && counters.packets_out == 1 && counters.malformed == 1 && counters.overflows == 0, "packet counters")
    try require(counters.bytes_in == packet.count && counters.bytes_out == written, "packet byte counters")
    try require(counters.active_udp_sessions == 1,
      "initial UDP session count is \(counters.active_udp_sessions), expected 1")
    print("PASS live packet bridge/VLESS UDP round trip \(cycle)")

    let excess = udpPacket(port: echo.port, payload: Array("excess-session".utf8), sourcePort: 53001)
    let excessStatus = excess.withUnsafeBufferPointer {
      elarni_packet_bridge_submit(bridge, $0.baseAddress, $0.count)
    }
    try require(excessStatus == ELARNI_PACKET_STATUS_OK, "excess session packet submission")
    usleep(100_000)
    try require(elarni_packet_bridge_state(bridge) == ELARNI_PACKET_STATE_RUNNING,
      "reaching the UDP session limit stopped the whole bridge")
    let retry = packet.withUnsafeBufferPointer {
      elarni_packet_bridge_submit(bridge, $0.baseAddress, $0.count)
    }
    try require(retry == ELARNI_PACKET_STATUS_OK, "existing UDP session rejected at capacity")
    try echoDatagram(echo.fd, expected: payload)
    let retryDeadline = Date().addingTimeInterval(5)
    repeat {
      status = response.withUnsafeMutableBufferPointer {
        elarni_packet_bridge_receive(bridge, $0.baseAddress, $0.count, &written)
      }
      if status == ELARNI_PACKET_STATUS_EMPTY { usleep(5000) }
    } while status == ELARNI_PACKET_STATUS_EMPTY && Date() < retryDeadline
    try require(status == ELARNI_PACKET_STATUS_OK && written == packet.count
      && Array(response[(headerLength + 8)..<written]) == payload,
      "established UDP session failed after capacity rejection")
    try require(elarni_packet_bridge_counters(bridge, &counters) == ELARNI_PACKET_STATUS_OK, "admission counters")
    try require(counters.active_udp_sessions == 1,
      "UDP session limit was not preserved: \(counters.active_udp_sessions) active")
    try require(counters.dropped_udp_sessions == 1 && counters.dropped_tcp_sessions == 0,
      "the refused UDP session was not counted: \(counters.dropped_udp_sessions) dropped")
    print("PASS UDP admission rejection preserves bridge and established traffic \(cycle)")

    if cycle == 1 {
      let idleDeadline = Date().addingTimeInterval(12)
      repeat {
        usleep(20_000)
        try require(elarni_packet_bridge_counters(bridge, &counters) == ELARNI_PACKET_STATUS_OK, "idle counters")
      } while counters.active_udp_sessions > 0 && Date() < idleDeadline
      try require(counters.active_udp_sessions == 0, "idle UDP session did not release capacity")
      let fresh = udpPacket(port: echo.port, payload: payload, sourcePort: 53001)
      let freshStatus = fresh.withUnsafeBufferPointer {
        elarni_packet_bridge_submit(bridge, $0.baseAddress, $0.count)
      }
      try require(freshStatus == ELARNI_PACKET_STATUS_OK, "fresh session rejected after idle cleanup")
      try echoDatagram(echo.fd, expected: payload)
      let freshDeadline = Date().addingTimeInterval(5)
      repeat {
        status = response.withUnsafeMutableBufferPointer {
          elarni_packet_bridge_receive(bridge, $0.baseAddress, $0.count, &written)
        }
        if status == ELARNI_PACKET_STATUS_EMPTY { usleep(5000) }
      } while status == ELARNI_PACKET_STATUS_EMPTY && Date() < freshDeadline
      try require(status == ELARNI_PACKET_STATUS_OK && written == fresh.count
        && response[headerLength + 2] == UInt8(53001 >> 8)
        && response[headerLength + 3] == UInt8(53001 & 255)
        && Array(response[(headerLength + 8)..<written]) == payload,
        "new UDP session failed after idle capacity reuse")
      print("PASS idle UDP capacity is reused by a previously rejected source")
    }

    try require(elarni_packet_bridge_stop(bridge) == ELARNI_PACKET_STATUS_OK, "packet bridge stop")
    try require(elarni_packet_bridge_state(bridge) == ELARNI_PACKET_STATE_STOPPED, "packet bridge remains active after stop")
    let afterStop = packet.withUnsafeBufferPointer {
      elarni_packet_bridge_submit(bridge, $0.baseAddress, $0.count)
    }
    try require(afterStop == ELARNI_PACKET_STATUS_STOPPED, "stopped bridge accepted traffic")
    try require(elarni_packet_bridge_stop(bridge) == ELARNI_PACKET_STATUS_OK, "repeated stop is not idempotent")
    var stoppedCounters = ElarniPacketCounters()
    try require(elarni_packet_bridge_counters(bridge, &stoppedCounters) == ELARNI_PACKET_STATUS_OK, "stopped counters")
    try require(stoppedCounters.active_tcp_sessions == 0 && stoppedCounters.active_udp_sessions == 0, "sessions survived stop")
  }

  static func setSocketTimeouts(_ fd: Int32, seconds: Int = 5) {
    var on: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
    var tv = timeval(tv_sec: seconds, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
  }

  /// One GET of an address's page through the SOCKS inbound, as an app's connection goes: whether the page answered.
  static func fetched(socksPort: UInt16, address: String, port: UInt16) -> Bool {
    guard let client = try? boundSocket(SOCK_STREAM) else { return false }
    defer { Darwin.close(client.fd) }
    // A refused connection is closed under the request: an answer here, not a signal.
    // Bounded socket timeouts ensure a stalled loopback read cannot hang the suite watchdog.
    setSocketTimeouts(client.fd)
    var inbound = sockaddr_in()
    inbound.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    inbound.sin_family = sa_family_t(AF_INET)
    inbound.sin_port = socksPort.bigEndian
    inbound.sin_addr.s_addr = inet_addr("127.0.0.1")
    let connected = withUnsafePointer(to: &inbound) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        Darwin.connect(client.fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
      }
    }
    let octets = address.split(separator: ".").compactMap { UInt8($0) }
    guard connected == 0, octets.count == 4 else { return false }
    do {
      try writeAll(client.fd, [5, 1, 0])
      guard try readExactly(client.fd, 2) == [5, 0] else { return false }
      var request: [UInt8] = [5, 1, 0, 1] + octets
      appendWord(port, to: &request)
      try writeAll(client.fd, request)
      guard try readExactly(client.fd, 10)[1] == 0 else { return false }
      try writeAll(client.fd, Array("GET / HTTP/1.1\r\nHost: \(address)\r\nConnection: close\r\n\r\n".utf8))
      return try readExactly(client.fd, 12) == Array("HTTP/1.1 204".utf8)
    } catch { return false }
  }

  static func tcpRoundTrip(socksPort: UInt16) throws {
    let server = try boundSocket(SOCK_STREAM)
    defer { Darwin.close(server.fd) }
    try require(listen(server.fd, 1) == 0, "TCP echo listen")
    let client = try boundSocket(SOCK_STREAM)
    defer { Darwin.close(client.fd) }
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = socksPort.bigEndian
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    let connected = withUnsafePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        Darwin.connect(client.fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
      }
    }
    try require(connected == 0, "SOCKS connection")
    try writeAll(client.fd, [5, 1, 0])
    try require(try readExactly(client.fd, 2) == [5, 0], "SOCKS authentication")
    var request: [UInt8] = [5, 1, 0, 1, 127, 0, 0, 1]
    appendWord(server.port, to: &request)
    try writeAll(client.fd, request)
    let reply = try readExactly(client.fd, 4)
    try require(reply == [5, 0, 0, 1], "SOCKS connect reply")
    _ = try readExactly(client.fd, 6)
    // Xray can defer upstream dialing until the client sends its first bytes.
    let payload = Array("elarni-live-tcp".utf8)
    try writeAll(client.fd, payload)
    let peer = accept(server.fd, nil, nil)
    try require(peer >= 0, "VLESS did not connect to the echo server")
    defer { Darwin.close(peer) }
    var timeout = timeval(tv_sec: 5, tv_usec: 0)
    try require(setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0, "echo timeout")
    try require(try readExactly(peer, payload.count) == payload, "VLESS TCP uplink")
    try writeAll(peer, payload)
    try require(try readExactly(client.fd, payload.count) == payload, "VLESS TCP downlink")
  }

  static func writeAll(_ fd: Int32, _ bytes: [UInt8]) throws {
    var offset = 0
    while offset < bytes.count {
      let count = bytes.withUnsafeBytes { Darwin.send(fd, $0.baseAddress!.advanced(by: offset), bytes.count - offset, 0) }
      try require(count > 0, "socket write")
      offset += count
    }
  }

  static func readExactly(_ fd: Int32, _ length: Int) throws -> [UInt8] {
    var bytes = [UInt8](repeating: 0, count: length)
    var offset = 0
    while offset < length {
      let count = bytes.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress!.advanced(by: offset), length - offset, 0) }
      try require(count > 0, "socket read")
      offset += count
    }
    return bytes
  }

  static func require(_ condition: @autoclosure () throws -> Bool, _ message: String) throws {
    if try !condition() { throw Failure(message: message) }
  }

  // The extension takes the app's level from the shared container and leaves its lines there when it stops.
  static func coreLogFiles() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-core-log-\(UUID())")
    defer { try? FileManager.default.removeItem(at: directory) }
    defer { _ = try? invoke("setLogLevel", ["level": "warning"]) }
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    try Data("error\n".utf8).write(to: directory.appendingPathComponent("level"))
    CoreLog.applyLevel(from: directory)
    try require((try invoke("readLogs") as! [String: Any])["level"] as? String == "error", "the shared log level was not applied")
    _ = try invoke("setLogLevel", ["level": "warning"])
    defer { _ = try? invoke("stopXray") }
    _ = try invoke("runXrayFromJson", ["configJSON": #"{"outbounds":[{"protocol":"freedom"}]}"#])
    let live = try CoreLog.read(after: 0)
    let last = (live["last"] as? NSNumber)?.int64Value ?? 0
    try require(last > 0 && (live["entries"] as? [[String: Any]])?.contains(where: { ($0["text"] as? String)?.hasSuffix(" started") == true }) == true,
      "the core did not log its start")
    CoreLog.persist(to: directory)
    let kept = try JSONSerialization.jsonObject(with: Data(contentsOf: directory.appendingPathComponent("last.json"))) as! [String: Any]
    try require((kept["last"] as? NSNumber)?.int64Value == last, "the stopped extension did not keep its lines")
    print("PASS the core log level comes from the shared container and its lines outlive the extension")
  }

  static func invoke(_ method: String, _ payload: [String: Any] = [:]) throws -> Any {
    let request = try JSONSerialization.data(withJSONObject: [
      "apiVersion": 1, "method": method, "payload": payload,
    ])
    let text = String(decoding: request, as: UTF8.self)
    guard let pointer = strdup(text) else { throw Failure(message: "request allocation") }
    defer { free(pointer) }
    guard let result = CGoInvoke(pointer) else { throw Failure(message: "libXray response missing") }
    defer { CGoFree(result) }
    let response = try JSONSerialization.jsonObject(with: Data(String(cString: result).utf8)) as! [String: Any]
    try require(response["success"] as? Bool == true, "libXray \(method) failed: \(response["error"] ?? "unknown")")
    return response["data"] ?? NSNull()
  }

  static func boundSocket(_ type: Int32, ipv6: Bool = false) throws -> (fd: Int32, port: UInt16) {
    let fd = Darwin.socket(ipv6 ? AF_INET6 : AF_INET, type, 0)
    try require(fd >= 0, "socket creation")
    do {
      if type == SOCK_DGRAM {
        var capacity: Int32 = 65535
        try require(setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &capacity, socklen_t(MemoryLayout<Int32>.size)) == 0,
          "UDP fixture send capacity")
      }
      if ipv6 {
        var address = sockaddr_in6()
        address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        address.sin6_family = sa_family_t(AF_INET6)
        _ = inet_pton(AF_INET6, "::1", &address.sin6_addr)
        let bound = withUnsafePointer(to: &address) {
          $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
          }
        }
        try require(bound == 0, "IPv6 loopback bind")
        var length = socklen_t(MemoryLayout<sockaddr_in6>.size)
        let named = withUnsafeMutablePointer(to: &address) {
          $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
        }
        try require(named == 0, "IPv6 bound socket address")
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        try require(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0, "IPv6 socket timeout")
        return (fd, UInt16(bigEndian: address.sin6_port))
      }
      var address = sockaddr_in()
      address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
      address.sin_family = sa_family_t(AF_INET)
      address.sin_addr.s_addr = inet_addr("127.0.0.1")
      let bound = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
          Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
      }
      try require(bound == 0, "loopback bind")
      var length = socklen_t(MemoryLayout<sockaddr_in>.size)
      let named = withUnsafeMutablePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
      }
      try require(named == 0, "bound socket address")
      var timeout = timeval(tv_sec: 5, tv_usec: 0)
      try require(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0, "socket timeout")
      return (fd, UInt16(bigEndian: address.sin_port))
    } catch {
      Darwin.close(fd)
      throw error
    }
  }

  static func appendWord(_ value: UInt16, to bytes: inout [UInt8]) {
    bytes.append(UInt8(value >> 8))
    bytes.append(UInt8(value & 255))
  }

  static func checksum(_ bytes: [UInt8]) -> UInt16 {
    var sum: UInt32 = 0
    for offset in stride(from: 0, to: bytes.count, by: 2) {
      sum += UInt32(bytes[offset]) << 8
      if offset + 1 < bytes.count { sum += UInt32(bytes[offset + 1]) }
    }
    while sum >> 16 != 0 { sum = (sum & 65535) + (sum >> 16) }
    return ~UInt16(sum)
  }

  static let ipv6Source: [UInt8] = [0xfd] + [UInt8](repeating: 0, count: 14) + [2]
  static let ipv6Destination: [UInt8] = [UInt8](repeating: 0, count: 15) + [1]

  static func udpPacket(port: UInt16, payload: [UInt8], sourcePort: UInt16 = 53000, ipv6: Bool = false) -> [UInt8] {
    let source: [UInt8] = ipv6 ? ipv6Source : [10, 0, 0, 2]
    let destination: [UInt8] = ipv6 ? ipv6Destination : [127, 0, 0, 1]
    let udpLength = UInt16(8 + payload.count)
    var udp: [UInt8] = []
    appendWord(sourcePort, to: &udp)
    appendWord(port, to: &udp)
    appendWord(udpLength, to: &udp)
    appendWord(0, to: &udp)
    udp += payload
    var pseudo = source + destination + (ipv6 ? [0, 0] : [0, 17])
    appendWord(udpLength, to: &pseudo)
    if ipv6 { pseudo += [0, 0, 0, 17] }
    let udpChecksum = checksum(pseudo + udp)
    udp[6] = UInt8(udpChecksum >> 8); udp[7] = UInt8(udpChecksum & 255)
    if ipv6 {
      var ip: [UInt8] = [0x60, 0, 0, 0]
      appendWord(udpLength, to: &ip)
      return ip + [17, 64] + source + destination + udp
    }
    var ip: [UInt8] = [0x45, 0]
    appendWord(UInt16(20 + udp.count), to: &ip)
    ip += [0, 1, 0, 0, 64, 17, 0, 0] + source + destination
    let ipChecksum = checksum(ip)
    ip[10] = UInt8(ipChecksum >> 8); ip[11] = UInt8(ipChecksum & 255)
    return ip + udp
  }

  // Returns the port the datagram came from: the core's public port for the app socket.
  @discardableResult
  static func echoDatagram(_ fd: Int32, expected: [UInt8], reply: [UInt8]? = nil) throws -> UInt16 {
    var payload = [UInt8](repeating: 0, count: 65535)
    var peer = sockaddr_storage()
    var peerLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
    let count = withUnsafeMutablePointer(to: &peer) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        recvfrom(fd, &payload, payload.count, 0, $0, &peerLength)
      }
    }
    try require(count == expected.count && Array(payload.prefix(max(0, count))) == expected,
      "UDP payload did not reach the echo server through VLESS (expected=\(expected.count), received=\(count), errno=\(errno))")
    let response = reply ?? Array(payload.prefix(count))
    let sent = withUnsafePointer(to: &peer) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        sendto(fd, response, response.count, 0, $0, peerLength)
      }
    }
    try require(sent == response.count, "UDP echo response (bytes=\(response.count), sent=\(sent), errno=\(errno))")
    return withUnsafePointer(to: &peer) {
      if Int32($0.pointee.ss_family) == AF_INET6 {
        return $0.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { UInt16(bigEndian: $0.pointee.sin6_port) }
      }
      return $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt16(bigEndian: $0.pointee.sin_port) }
    }
  }
}
