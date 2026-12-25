import Foundation
import Network
import NetworkExtension
import XCTest
@testable import Elarni

// Each method starts from, and restores, the same disconnected two-node fixture.
// Run serially. Missing IPv6, responders or fixture data are failures, never skips.
@MainActor
final class MacOSAcceptanceTests: InstalledVPNTestCase {
  private func network(_ fixture: Fixture) throws -> AcceptanceNetwork {
    let value = try XCTUnwrap(fixture.network, "full suite requires the network fixture (scripts/check-extension --fixture)")
    try value.validate(nodes: fixture.nodeIDs)
    return value
  }

  private func start(xray: Bool) async throws -> [String: Any] {
    _ = try await call("updateTunnelSettings", ["xrayTunEnabled": xray,
      "preferredIP": "automatic", "profilePreferredIP": "automatic"])
    _ = try await call("connect")
    let metrics = try await waitFor("runtimeMetrics", key: "state", value: "connected")
    try require(metrics["backend"] as? String == (xray ? "xrayTun" : "nativeTun2Proxy"), "wrong installed backend")
    try require(metrics["sharedKeychainResolved"] as? Bool == true, "installed provider did not resolve fixture credentials")
    return metrics
  }

  private func sameProvider(_ before: [String: Any], _ after: [String: Any], plan: Bool = true) throws {
    for key in ["instanceID", "generation"] + (plan ? ["configurationDigest"] : []) {
      let lhs = try XCTUnwrap(before[key] as? NSObject, "missing provider identity")
      let rhs = try XCTUnwrap(after[key] as? NSObject, "missing provider identity")
      try require(lhs.isEqual(rhs), "operation replaced provider identity/plan: \(key)")
    }
  }

  private func differentProvider(_ before: [String: Any], _ after: [String: Any]) throws {
    try require(before["instanceID"] as? String != after["instanceID"] as? String ||
      before["generation"] as? NSNumber != after["generation"] as? NSNumber, "restart retained a stale provider identity")
  }

  private func socket(_ network: AcceptanceNetwork, host: String, udp: Bool = false,
                      family: NWProtocolIP.Options.Version? = nil) async throws -> AcceptanceSocket {
    let socket = try AcceptanceSocket(host: host, port: udp ? network.udpPort : network.tcpPort,
      datagram: udp, family: family)
    do { try await socket.open(); return socket } catch { socket.close(); throw error }
  }

  /// Returns the datagrams that were answered, which each host's responder now lists.
  @discardableResult
  private func flows(_ network: AcceptanceNetwork, hosts: [String]? = nil,
                     egress: [String]) async throws -> [(host: String, nonce: String)] {
    var answered: [(host: String, nonce: String)] = []
    for host in hosts ?? [network.ipv4, network.ipv6] {
      for udp in [false, true] {
        let stream = try await socket(network, host: host, udp: udp)
        defer { stream.close() }
        let seen = try await stream.exchange(egress: egress)
        if udp { answered.append((host, seen.nonce)) }
      }
    }
    return answered
  }

  private func dns(_ network: AcceptanceNetwork, egress: [String]) async throws {
    for (suffix, version) in [(network.dnsIPv4Suffix, NWProtocolIP.Options.Version.v4),
                              (network.dnsIPv6Suffix, .v6)] {
      let host = UUID().uuidString.lowercased() + "." + suffix
      let stream = try await socket(network, host: host, family: version)
      defer { stream.close() }
      _ = try await stream.exchange(egress: egress)
    }
  }

  private func remainsStopped(seconds: Double = 3) async throws {
    let deadline = Date().addingTimeInterval(seconds)
    repeat {
      let profiles = try await NETunnelProviderManager.loadAllFromPreferences()
      try require(profiles.allSatisfy { $0.connection.status == .disconnected && !$0.isOnDemandEnabled &&
        ($0.onDemandRules ?? []).isEmpty }, "Stop left an active/rearming profile")
      try await Task.sleep(for: .milliseconds(150))
    } while Date() < deadline
  }

  private static let statusNames = ["invalid", "disconnected", "connecting", "connected", "reasserting",
                                    "disconnecting"]
  private static let exclusions = ["192.0.2.123/32", "2001:db8::123/128"]

  private func osStatus(_ expected: NEVPNStatus) async throws {
    let deadline = Date().addingTimeInterval(25)
    while try await NETunnelProviderManager.loadAllFromPreferences().first?.connection.status != expected {
      try require(Date() < deadline, "OS status did not become " + Self.statusNames[expected.rawValue])
      try await Task.sleep(for: .milliseconds(100))
    }
  }

  /// Stops the running core as one that fails by itself. The receipt only says the provider failed (heldFailure).
  private func stopCore(_ node: String, owner: [String: Any]) async throws {
    let id = try await fault("coreExit", node: node, owner: owner, code: nil)
    try await receipt(id, outcome: "coreExited", points: ["coreExit"], owner: owner)
  }

  /// For `seconds`, the core's local proxy on `port` refuses (a receipt also comes for a core in an unknown
  /// state), and the OS, the provider and the channel each say the stopped core is held failed.
  private func heldFailure(_ owner: [String: Any], port: UInt16, seconds: Double) async throws {
    let deadline = Date().addingTimeInterval(seconds)
    repeat {
      let listens = try AcceptanceSocket.listening(port)
      try require(!listens, "the core still listens: its stop is not confirmed")
      let profiles = try await NETunnelProviderManager.loadAllFromPreferences()
      try require(profiles.count == 1 && profiles[0].connection.status == .reasserting,
        "OS: a held failure must keep the tunnel up, reasserting")
      try require((profiles[0].protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks == false &&
        profiles[0].isOnDemandEnabled && (profiles[0].onDemandRules ?? []).contains { $0 is NEOnDemandRuleConnect },
        "OS: Standard must keep its Connect rule without Include all networks")
      let provider = try await call("runtimeMetrics")
      try require(provider["state"] as? String == "protectedFailure", "provider: the stopped core did not stay failed")
      try sameProvider(owner, provider)
      let app = try await call("state")
      try require(app["state"] as? String == "failed" && app["connectionIntent"] as? String == "connected",
        "channel: a held failure must read failed with the connected intent")
      try await Task.sleep(for: .milliseconds(250))
    } while Date() < deadline
  }

  /// No TCP exchange with `hosts` completes, and each gets datagrams whose arrival only the responder can tell.
  private func blocked(_ network: AcceptanceNetwork, hosts: [String]) async throws -> [(host: String, nonce: String)] {
    var sent: [(host: String, nonce: String)] = []
    for host in hosts {
      do {
        let stream = try await socket(network, host: host)
        defer { stream.close() }
        _ = try await stream.exchange(egress: network.directEgress + network.nodeEgress.values.joined())
        throw Failure(message: "TCP to a blocked destination was answered")
      } catch ProbeFailure.transport { /* Only a transport failure proves this negative check. */ }
      let datagram = try await socket(network, host: host, udp: true)
      defer { datagram.close() }
      let nonce = UUID().uuidString
      for _ in 0..<3 { try await datagram.send(nonce) }
      sent.append((host, nonce))
    }
    return sent
  }

  /// Host routes outside the tunnel's interface, each as "destination interface".
  private func hostRoutes() async throws -> Set<String> {
    let rows = ((try await call("routeTable"))["table"] as? String ?? "").split(separator: "\n")
      .map { $0.split(separator: " ") }.filter { $0.count >= 4 && $0[2].contains("H") && !$0[3].hasPrefix("utun") }
    return Set(rows.map { String($0[0]) + " " + String($0[3]) })
  }

  /// Which OS states a server switch passed through, and whether it kept the provider. Printed only.
  private func switchStates(to node: String, owner: [String: Any]) async throws -> String {
    let watcher = Task { @MainActor () -> Set<String> in
      var seen = Set<String>()
      while !Task.isCancelled {
        if let status = try? await NETunnelProviderManager.loadAllFromPreferences().first?.connection.status {
          seen.insert(Self.statusNames[status.rawValue])
        }
        try? await Task.sleep(for: .milliseconds(50))
      }
      return seen
    }
    defer { watcher.cancel() }
    _ = try await call("selectNode", ["id": node])
    let after = try await waitFor("runtimeMetrics", key: "state", value: "connected")
    watcher.cancel()
    let kept = after["instanceID"] as? String == owner["instanceID"] as? String
    let states = await watcher.value.sorted()
    return "kept the provider: \(kept), OS states: \(states)"
  }

  func testBothBackendsDualStackTrafficDNSAndSwitch() async throws {
    try await withFixture { fixture, original, candidate in
      let net = try network(fixture)
      // Establish direct connectivity/egress before installing any test routes.
      try await flows(net, egress: net.directEgress)
      for xray in [false, true] {
        let first = try await start(xray: xray)
        try await flows(net, egress: net.nodeEgress[original]!)
        try await dns(net, egress: net.nodeEgress[original]!)
        try await traffic(fixture)
        _ = try await call("selectNode", ["id": candidate])
        let switched = try await waitFor("runtimeMetrics", key: "state", value: "connected")
        if xray { try differentProvider(first, switched) }
        else { try sameProvider(first, switched, plan: false) }
        try require(first["configurationDigest"] as? String != switched["configurationDigest"] as? String,
          "fixture needs distinct effective node configurations to prove a switch")
        let selection = try await call("subscriptions")
        try require(selection["selectedNodeId"] as? String == candidate, "switch did not commit selection")
        try await flows(net, egress: net.nodeEgress[candidate]!)
        try await dns(net, egress: net.nodeEgress[candidate]!)
        try await disconnect()
        _ = try await call("selectNode", ["id": original])
        _ = try await start(xray: xray)
        try await flows(net, egress: net.nodeEgress[original]!)
        try await dns(net, egress: net.nodeEgress[original]!)
        try await disconnect()
        try await remainsStopped()
        try await flows(net, egress: net.directEgress)
      }
    }
  }

  func testUnchangedRefreshRetainsTCPStreamOnBothBackends() async throws {
    try await withFixture { fixture, original, _ in
      let net = try network(fixture)
      for xray in [false, true] {
        let owner = try await start(xray: xray)
        let stream = try await socket(net, host: net.ipv4)
        defer { stream.close() }
        let first = try await stream.exchange(egress: net.nodeEgress[original]!)
        for _ in 0..<3 {
          let result = try await call("refreshSubscription", ["id": fixture.subscriptionID])
          try require(result["warning"] is NSNull, "refresh requires operator intervention")
          let after = try await call("runtimeMetrics")
          try sameProvider(owner, after)
          let catalog = try await call("subscriptions")
          try require(catalog["selectedNodeId"] as? String == original, "refresh changed selection")
          _ = try await stream.exchange(egress: net.nodeEgress[original]!, connectionID: first.connection)
          try await flows(net, egress: net.nodeEgress[original]!)
        }
        stream.close()
        try await disconnect()
      }
    }
  }

  func testControllerRecreationRetainsConnectionAndStopIntent() async throws {
    try await withFixture { fixture, original, _ in
      let net = try network(fixture)
      for xray in [false, true] {
        let owner = try await start(xray: xray)
        let stream = try await socket(net, host: net.ipv4)
        defer { stream.close() }
        let first = try await stream.exchange(egress: net.nodeEgress[original]!)
        channel = nil
        channel = TunnelMethodChannel(messenger: messenger, defaults: try XCTUnwrap(controllerDefaults))
        let state = try await call("state")
        try require(state["state"] as? String == "connected", "controller recreation stopped the installed VPN")
        try sameProvider(owner, try await call("runtimeMetrics"))
        _ = try await stream.exchange(egress: net.nodeEgress[original]!, connectionID: first.connection)
        try await disconnect()
        channel = nil
        channel = TunnelMethodChannel(messenger: messenger, defaults: try XCTUnwrap(controllerDefaults))
        let stopped = try await call("state")
        try require(stopped["connectionIntent"] as? String == "disconnected", "Stop intent did not survive controller recreation")
        try await remainsStopped()
      }
    }
  }

  func testStopDuringStartupAndRepeatedReconnect() async throws {
    try await withFixture { fixture, original, _ in
      let net = try network(fixture)
      for xray in [false, true] {
        _ = try await call("updateTunnelSettings", ["xrayTunEnabled": xray])
        for _ in 0..<3 {
          // Submit Start before Stop without waiting for Start's native reply.
          let submitted = expectation(description: "Start submitted before Stop")
          let starting = Task { @MainActor in
            try await self.call("connect", submitted: { submitted.fulfill() })
          }
          await fulfillment(of: [submitted], timeout: 5)
          let stopping = Task { @MainActor in try await self.call("disconnect") }
          let started = await starting.result
          _ = try await stopping.value
          if case .failure(let error) = started {
            try require((error as? Failure)?.message == "operation_cancelled", "unexpected startup-race failure")
          }
          _ = try await waitFor("state", key: "state", value: "disconnected")
          try await remainsStopped()
          _ = try await start(xray: xray)
          try await flows(net, egress: net.nodeEgress[original]!)
          try await disconnect()
          try await disconnect() // Idempotence after a completed stop.
        }
      }
    }
  }

  func testOnDemandStopAndRepairOnBothBackends() async throws {
    try await withFixture { fixture, original, _ in
      let net = try network(fixture)
      for xray in [false, true] {
        let owner = try await start(xray: xray)
        _ = try await call("updateTunnelSettings", ["onDemandEnabled": true])
        try sameProvider(owner, try await call("runtimeMetrics"))
        let profiles = try await NETunnelProviderManager.loadAllFromPreferences()
        try require(profiles.count == 1 && profiles[0].isOnDemandEnabled &&
          !(profiles[0].onDemandRules ?? []).isEmpty, "On Demand was not installed")
        try await disconnect()
        try await remainsStopped()
        _ = try await start(xray: xray)
        let repairedOwner = try await call("runtimeMetrics")
        _ = try await call("repairTunnel")
        let removed = try await NETunnelProviderManager.loadAllFromPreferences()
        try require(removed.isEmpty, "repair retained the saved VPN profile")
        try await remainsStopped()
        let recreated = try await start(xray: xray)
        try differentProvider(repairedOwner, recreated)
        try await flows(net, egress: net.nodeEgress[original]!)
        try await disconnect()
        _ = try await call("updateTunnelSettings", ["onDemandEnabled": false])
      }
    }
  }

  func testPerAppRoutingTCPAndUDPBothFamilies() async throws {
    try await withFixture { fixture, original, _ in
      let net = try network(fixture)
      let executable = try XCTUnwrap(Bundle.main.executableURL)
      let patterns = [executable.lastPathComponent, executable.path, Bundle.main.bundleURL.path + "/"]
      for pattern in patterns {
        for mode in ["bypass", "proxyOnly"] {
          for selected in [true, false] {
            _ = try await call("updateTunnelSettings", ["xrayTunEnabled": true, "includeAllNetworks": false,
              "perAppMode": mode, "perAppProcesses": [selected ? pattern : "/elarni-no-such-app-\(UUID().uuidString)/"]])
            _ = try await start(xray: true)
            let proxy = mode == "bypass" ? !selected : selected
            try await flows(net, egress: proxy ? net.nodeEgress[original]! : net.directEgress)
            try await disconnect()
          }
        }
      }
    }
  }

  func testIncludedExcludedRoutesBothBackends() async throws {
    try await withFixture { fixture, original, _ in
      let net = try network(fixture)
      for xray in [false, true] {
        let routes = [net.ipv4 + "/32", net.ipv6 + "/128"]
        _ = try await call("updateTunnelSettings", ["includeAllNetworks": false, "enforceRoutes": true,
          "includedRoutes": routes, "excludedRoutes": []])
        _ = try await start(xray: xray)
        try await flows(net, egress: net.nodeEgress[original]!)
        try await disconnect()
        _ = try await call("updateTunnelSettings", ["enforceRoutes": false,
          "includedRoutes": ["0.0.0.0/0", "::/0"], "excludedRoutes": routes])
        _ = try await start(xray: xray)
        try await flows(net, egress: net.directEgress)
        try await disconnect()
        _ = try await call("updateTunnelSettings", ["excludedRoutes": [], "includeAllNetworks": true])
      }
    }
  }

  func testXrayStartupAndProtectedCoreFailure() async throws {
    try await withFixture { fixture, original, candidate in
      let net = try network(fixture)
      try await flows(net, egress: net.directEgress)
      _ = try await call("updateTunnelSettings", ["xrayTunEnabled": true])
      let startup = UUID()
      _ = try await call("connect", ["debugFaultID": startup.uuidString])
      try await receipt(startup, outcome: "startupFailed", points: ["startup"])
      _ = try await waitFor("state", key: "state", value: "disconnected")
      let owner = try await start(xray: true)
      try await flows(net, egress: net.nodeEgress[original]!)
      let id = try await fault("coreExit", node: candidate, owner: owner, code: nil)
      try await receipt(id, outcome: "coreExited", points: ["coreExit"], owner: owner)
      _ = try await waitFor("runtimeMetrics", key: "state", value: "protectedFailure")
      let state = try await call("state")
      try require(["connected", "reasserting"].contains(state["state"] as? String ?? ""), "failure removed protection")
      for host in [net.ipv4, net.ipv6] {
        for udp in [false, true] {
          do {
            let stream = try await socket(net, host: host, udp: udp)
            defer { stream.close() }
            _ = try await stream.exchange(egress: net.directEgress + net.nodeEgress[original]!)
            throw Failure(message: "TCP/UDP traffic escaped the protected failure")
          } catch ProbeFailure.transport { /* Only a transport failure proves this negative check. */ }
        }
      }
      try await disconnect()
      _ = try await start(xray: true)
      try await flows(net, egress: net.nodeEgress[original]!)
    }
  }

  func testSelectedSourceDeletionDisarmsOnDemand() async throws {
    try await withFixture { fixture, original, _ in
      let net = try network(fixture)
      // Clone only the disposable node through public channel operations. Never
      // print or persist the share text, and never delete the provisioned source.
      let shared = try await call("shareClient", ["id": original])
      let content = try XCTUnwrap(shared["text"] as? String)
      let imported = try await call("importClientProfiles", ["source": "text", "content": content])
      let catalog = try XCTUnwrap(imported["subscriptions"] as? [String: Any])
      let groups = try XCTUnwrap(catalog["subscriptions"] as? [[String: Any]])
      let clone = try XCTUnwrap(groups.first { $0["id"] as? String != fixture.subscriptionID })
      let cloneID = try XCTUnwrap(clone["id"] as? String)
      temporarySources.append(cloneID)
      let nodes = try XCTUnwrap(clone["nodes"] as? [[String: Any]])
      let cloneNode = try XCTUnwrap(nodes.first?["id"] as? String)
      _ = try await call("selectNode", ["id": cloneNode])
      _ = try await start(xray: true)
      _ = try await call("updateTunnelSettings", ["onDemandEnabled": true])
      try await flows(net, egress: net.nodeEgress[original]!)
      _ = try await call("deleteSubscription", ["id": cloneID])
      let profiles = try await NETunnelProviderManager.loadAllFromPreferences()
      try require(profiles.isEmpty, "selected source deletion retained its saved plan")
      let deleted = try await call("subscriptions")
      try require(deleted["selectedNodeId"] is NSNull, "deletion retained selected node")
      try await remainsStopped()
      channel = nil
      channel = TunnelMethodChannel(messenger: messenger, defaults: try XCTUnwrap(controllerDefaults))
      try await remainsStopped()
      _ = try await call("selectNode", ["id": original])
      _ = try await start(xray: true)
      try await flows(net, egress: net.nodeEgress[original]!)
    }
  }

  func testOccupiedListenerAndInvalidSettingsRecover() async throws {
    try await withFixture { fixture, original, _ in
      let net = try network(fixture)
      for xray in [false, true] {
        _ = try await start(xray: xray)
        let before = try await call("tunnelSettings")
        let listener = try NWListener(using: .tcp, on: .any)
        defer { listener.cancel() }
        let ready = expectation(description: "reserved test listener")
        listener.newConnectionHandler = { $0.cancel() }
        listener.stateUpdateHandler = { if case .ready = $0 { ready.fulfill() } }
        listener.start(queue: DispatchQueue(label: "elarni.acceptance.occupied-port"))
        await fulfillment(of: [ready], timeout: 5)
        let port = try XCTUnwrap(listener.port).rawValue
        do {
          _ = try await call("updateTunnelSettings", ["socksPort": Int(port)])
          throw Failure(message: "occupied listener was accepted")
        } catch let error as Failure {
          try require(error.message == "listener_unavailable", "wrong occupied-port error")
        }
        let restored = try await call("tunnelSettings")
        try require(restored["socksPort"] as? Int == before["socksPort"] as? Int,
          "failed listener update persisted the unusable port")
        _ = try await waitFor("runtimeMetrics", key: "state", value: "connected")
        try await flows(net, egress: net.nodeEgress[original]!)
        let owner = try await call("runtimeMetrics")
        do {
          _ = try await call("updateTunnelSettings", ["socksPort": 0])
          throw Failure(message: "invalid settings accepted")
        } catch let error as Failure {
          try require(error.message == "invalid_settings", "wrong invalid-settings error")
        }
        try sameProvider(owner, try await call("runtimeMetrics"))
        try await disconnect()
      }
    }
  }

  /// Standard (protectOnFailure without Include all networks) on both backends, against plan D3:
  /// Direct and proxied egress work; a stopped core held failed lets nothing reach non-endpoint
  /// destinations; recovery follows the matrix; Strict drops the same Direct-routed addresses.
  /// What Standard does not cover is printed, never asserted.
  func testStandardProtectionHeldFailureAndStrictContrast() async throws {
    try await withFixture { fixture, original, candidate in
      let net = try network(fixture)
      let direct = try XCTUnwrap(net.directRouted, "this case needs network.directRoutedIPv4/IPv6 routed Direct")
      let proxied = net.nodeEgress[original]!
      var datagrams: [(host: String, nonce: String)] = []
      var answered: [(host: String, nonce: String)] = []
      // With no tunnel up these zones resolve: an answer that leaks around a failed tunnel would be seen.
      let zones = [(net.dnsIPv4Suffix, AF_INET), (net.dnsIPv6Suffix, AF_INET6)]
      for (suffix, family) in zones {
        let resolved = await AcceptanceSocket.resolves(UUID().uuidString.lowercased() + "." + suffix, family: family)
        try require(resolved, "the fixture's DNS zones must resolve without the tunnel")
      }
      // Xray first: its hold must not rest on a restart budget that the native backend has spent.
      for xray in [true, false] {
        let label = xray ? "xrayTun" : "nativeTun2Proxy"
        func record(_ text: String) { print("RECORD standard \(label): " + text) }
        _ = try await call("updateTunnelSettings", ["includeAllNetworks": false, "protectOnFailure": true,
          "enforceRoutes": false, "includedRoutes": ["0.0.0.0/0", "::/0"], "excludedRoutes": Self.exclusions])
        let standard = try await call("tunnelSettings")
        try require(standard["includeAllNetworks"] as? Bool == false && standard["protectOnFailure"] as? Bool == true,
          "the channel did not select Standard")
        let port = try XCTUnwrap(UInt16(exactly: standard["socksPort"] as? Int ?? 0))
        let outside = try await hostRoutes()
        var owner = try await start(xray: xray)
        answered += try await flows(net, egress: proxied)
        answered += try await flows(net, hosts: direct, egress: net.directEgress)
        try await dns(net, egress: proxied)
        let added = try await hostRoutes().subtracting(outside)
        // Recovery off: the app restarts a stopped core live behind the kept routes, twice in ten minutes.
        for _ in 0..<(xray ? 0 : CoreRestartBudget.limit) {
          try await stopCore(candidate, owner: owner)
          var restarted: [String: Any] = [:]
          let deadline = Date().addingTimeInterval(25)
          while restarted["state"] as? String != "connected" {
            try require(Date() < deadline, "the app did not restart the stopped core")
            _ = try await call("state") // Polled as the UI does; the app may restart the core from here.
            restarted = try await call("runtimeMetrics")
            try await Task.sleep(for: .milliseconds(100))
          }
          try sameProvider(owner, restarted)
          try await osStatus(.connected)
          try await flows(net, egress: proxied)
          owner = restarted
        }
        let established = try await socket(net, host: net.ipv4)
        defer { established.close() }
        let flow = try await established.exchange(egress: proxied)
        // Held: Xray's TUN has no live restart; the native backend has spent its restart budget.
        let listens = try AcceptanceSocket.listening(port)
        try require(listens, "the running core's local proxy must accept")
        try await stopCore(candidate, owner: owner)
        try await osStatus(.reasserting)
        try await heldFailure(owner, port: port, seconds: 5)
        datagrams += try await blocked(net, hosts: [net.ipv4, net.ipv6] + direct)
        for (suffix, family) in zones {
          let name = UUID().uuidString.lowercased() + "." + suffix
          let resolved = await AcceptanceSocket.resolves(name, family: family, seconds: 10)
          try require(!resolved, "DNS answered while the core was stopped")
        }
        try await heldFailure(owner, port: port, seconds: 1)
        let answered = (try? await established.exchange(egress: proxied, connectionID: flow.connection)) != nil
        record("established TCP flow answered during the held failure: \(answered)")
        // The host routes the tunnel added outside itself are the user's exclusions and the server's addresses.
        let routes = try await hostRoutes()
        let user = added.filter { route in Self.exclusions.contains { $0.hasPrefix(route.prefix { $0 != " " } + "/") } }
        let endpoint = added.subtracting(user).sorted()
          .map { ($0.contains(":") ? "IPv6" : "IPv4") + (routes.contains($0) ? " kept" : " gone") }
        record("user exclusions outside utun: \(user.sorted()), kept: \(user.isSubset(of: routes)); " +
          "each server address route outside utun: \(endpoint)")
        // Recovery: an explicit reconnect, live on the native backend; only this ends Xray's failure.
        _ = try await call("connect")
        let recovered = try await waitFor("runtimeMetrics", key: "state", value: "connected")
        if xray { try differentProvider(owner, recovered) } else { try sameProvider(owner, recovered) }
        try await flows(net, egress: proxied)
        try await flows(net, hosts: direct, egress: net.directEgress)
        let switched = try await switchStates(to: candidate, owner: recovered)
        record("server switch " + switched)
        try await disconnect()
        _ = try await call("selectNode", ["id": original])
        // Strict: the OS drops the extension's Direct sockets while proxied traffic works.
        _ = try await call("updateTunnelSettings", ["includeAllNetworks": true, "protectOnFailure": false,
          "excludedRoutes": []])
        _ = try await start(xray: xray)
        try await flows(net, egress: proxied)
        datagrams += try await blocked(net, hosts: direct)
        try await disconnect()
      }
      // With no tunnel up, the responder tells whether any datagram sent while blocked arrived. Its history
      // is bounded, oldest out first: one that after those reads still lists the datagrams it answered before
      // lost no later one.
      for (kept, sent) in [(false, datagrams), (true, answered)] {
        for (host, nonce) in sent {
          let query = try await socket(net, host: host)
          defer { query.close() }
          let peers = try await query.arrivals(of: nonce)
          try require(peers.isEmpty != kept, kept ? "the responder at \(host) lost its history of datagrams"
            : "a datagram sent while blocked reached \(host) from \(peers)")
        }
      }
    }
  }

  /// PR 36 installed macOS qualification covering build-time release checkpoints (`legacy` / `fixed` / `groups`),
  /// capability intersection (old helper / closed Clash group import), and actual per-rule egress isolation.
  func testPolicyRoutingFixedAndGroupReleaseCheckpoints() async throws {
    try await withFixture { fixture, original, secondary in
      let net = try network(fixture)
      let caps = try await call("policyCapabilities")
      let releaseCheckpoint = caps["releaseCheckpoint"] as? String ?? ApplePolicyCapabilities.releaseCheckpoint.rawValue
      let fixedEnabled = caps["fixedTargetsEnabled"] as? Bool ?? ApplePolicyCapabilities.releaseFixedTargetsEnabled
      let groupsEnabled = caps["policyGroupsEnabled"] as? Bool ?? ApplePolicyCapabilities.releasePolicyGroupsEnabled
      let clashCap = caps["clashGroupImport"] as? Int ?? ApplePolicyCapabilities.releasePolicyGroupImportVersion
      if !groupsEnabled {
        try require(clashCap == 0, "non-group build must keep clashGroupImport == 0: \(caps)")
        do {
          _ = try await call("createPolicyGroup", [
            "name": "BlockedByCheckpoint",
            "strategy": "select",
            "members": [["id": "m1", "server": ["subscriptionId": fixture.subscriptionID, "nodeId": original]]],
          ])
          XCTFail("createPolicyGroup succeeded while policyGroupsEnabled == false (\(releaseCheckpoint))")
        } catch let failure as Failure {
          try require(failure.message == "policy_runtime_unsupported",
                      "unexpected group refusal error: \(failure.message)")
        }
      }

      // Install a temporary routing profile to verify per-rule fixed-server isolation (or legacy refusal).
      let profileName = "PR36-Qual-\(UUID().uuidString.prefix(8))"
      let profileContent = #"{"Name":"\#(profileName)","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#
      let createdProfile = try await call("createRoutingProfile", ["content": profileContent])
      let profileID = try XCTUnwrap(createdProfile["createdId"] as? String, "createRoutingProfile missing createdId")
      let revision = (createdProfile["revision"] as? NSNumber)?.uint64Value ?? 0
      var createdGroupID: String?
      @MainActor func cleanUp() async {
        try? await disconnect()
        _ = try? await call("assignRoutingProfile", ["subscriptionId": fixture.subscriptionID, "profileId": NSNull()])
        _ = try? await call("deleteRoutingProfile", ["id": profileID])
        if let gid = createdGroupID {
          let groupState = try? await call("policyGroups")
          let delRev = (groupState?["revision"] as? NSNumber)?.uint64Value ?? 0
          _ = try? await call("deletePolicyGroup", ["id": gid, "expectedRevision": delRev])
        }
        _ = try? await call("selectNode", ["id": original])
      }
      // A case that ends early still runs in here: the fixture's own cleanup must not start beside this one.
      @MainActor func qualify() async throws {
        let fixedRulePolicy: [String: Any] = [
          "version": 1,
          "rules": [
            ["kind": "builtin", "action": "block"],
            [
              "kind": "custom",
              "id": "r-qual-secondary",
              "domains": [] as [String],
              "ips": ["\(net.ipv6)/128"],
              "target": ["kind": "server", "server": ["subscriptionId": fixture.subscriptionID, "nodeId": secondary]],
            ],
            ["kind": "builtin", "action": "proxy"],
            ["kind": "builtin", "action": "direct"],
          ],
        ]
        if !fixedEnabled {
          do {
            _ = try await call("updateRoutingPolicy", [
              "id": profileID, "policy": fixedRulePolicy, "expectedRevision": revision,
            ])
            XCTFail("legacy build allowed fixed routing policy update (\(releaseCheckpoint))")
          } catch let failure as Failure {
            try require(failure.message == "policy_runtime_unsupported",
                        "unexpected legacy fixed-policy refusal: \(failure.message)")
          }
          return
        }

        var activePolicy = fixedRulePolicy
        var nextRev = revision
        if groupsEnabled {
          let createdGrp = try await call("createPolicyGroup", [
            "name": "PR36QualGroup",
            "strategy": "select",
            "members": [
              ["id": "mA", "server": ["subscriptionId": fixture.subscriptionID, "nodeId": original]],
              ["id": "mB", "server": ["subscriptionId": fixture.subscriptionID, "nodeId": secondary]],
            ],
            "selectedMemberId": "mA",
            "expectedRevision": nextRev,
          ])
          createdGroupID = try XCTUnwrap((createdGrp["group"] as? [String: Any])?["id"] as? String)
          nextRev = (createdGrp["revision"] as? NSNumber)?.uint64Value ?? nextRev
          activePolicy = [
            "version": 1,
            "rules": [
              ["kind": "builtin", "action": "block"],
              [
                "kind": "custom",
                "id": "r-qual-group",
                "domains": [] as [String],
                "ips": ["\(net.ipv6)/128"],
                "target": ["kind": "group", "groupId": createdGroupID!],
              ],
              ["kind": "builtin", "action": "proxy"],
              ["kind": "builtin", "action": "direct"],
            ],
          ]
        }
        _ = try await call("updateRoutingPolicy", [
          "id": profileID, "policy": activePolicy, "expectedRevision": nextRev,
        ])
        _ = try await call("assignRoutingProfile", [
          "subscriptionId": fixture.subscriptionID, "profileId": profileID, "enable": true,
        ])
        _ = try await call("selectNode", ["id": original])

        @MainActor func pick(_ member: String, in group: String, xray: Bool) async throws {
          let liveSnap = try await call("readPolicyGroups")
          let liveSession = try XCTUnwrap(liveSnap["session"] as? String)
          let liveRev = (liveSnap["revision"] as? NSNumber)?.uint64Value ?? 0
          let grpGen = ((liveSnap["groups"] as? [[String: Any]])?.first?["generation"] as? NSNumber)?.uint64Value ?? 0
          _ = try await call("selectPolicyMember", [
            "id": group, "memberId": member, "session": liveSession,
            "expectedLiveRevision": liveRev, "expectedGroupGeneration": grpGen,
            "requestId": "pr36-acc-\(xray ? "xray" : "tun2proxy")-\(member)",
          ])
        }
        // Verify per-rule egress isolation on both backends without switching the global selected node.
        for xray in [false, true] {
          let owner = try await start(xray: xray)
          if let gid = createdGroupID {
            try await flows(net, hosts: [net.ipv4], egress: try XCTUnwrap(net.nodeEgress[original]))
            try await flows(net, hosts: [net.ipv6], egress: try XCTUnwrap(net.nodeEgress[original]))
            try await pick("mB", in: gid, xray: xray)
            try sameProvider(owner, try await call("runtimeMetrics"), plan: false)
          }
          // Global default traffic exits via original while the custom rule routes net.ipv6 via secondary!
          try await flows(net, hosts: [net.ipv4], egress: try XCTUnwrap(net.nodeEgress[original]))
          try await flows(net, hosts: [net.ipv6], egress: try XCTUnwrap(net.nodeEgress[secondary]))
          // The choice is saved: the next pass starts from the first member again.
          if let gid = createdGroupID { try await pick("mA", in: gid, xray: xray) }
          try await disconnect()
        }
      }
      do { try await qualify() } catch { await cleanUp(); throw error }
      await cleanUp()
    }
  }
}
