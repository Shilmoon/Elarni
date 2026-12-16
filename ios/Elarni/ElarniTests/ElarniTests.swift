import AVFoundation
import XCTest
import CryptoKit
import Security
import Darwin
import Network
import NetworkExtension
import SwiftUI
import UserNotifications
@testable import Elarni

/// Real Swift catalog → Go importer → Rust compiler. No VPN activation.
@MainActor
final class ElarniTests: XCTestCase {
  func testImportPersistSelectAndShare() async throws {
    let fixture = try CatalogFixture()
    defer { fixture.remove() }
    let store = try fixture.store()
    let source = try await store.registerProfiles("socks://127.0.0.1:1080#Fixture")
    let result = try await store.refresh(id: source)
    XCTAssertNil(result.warning)
    let groups = try XCTUnwrap(store.snapshot()["subscriptions"] as? [[String: Any]])
    let nodes = try XCTUnwrap(groups.first?["nodes"] as? [[String: Any]])
    let id = try XCTUnwrap(nodes.first?["id"] as? String)
    try store.commitSelection(nodeID: id)
    _ = try store.setFavorite(nodeID: id, favorite: true)
    XCTAssertFalse(try store.sharingText(id: id, subscription: false).isEmpty)
    let reopened = try fixture.store()
    XCTAssertEqual(reopened.selectedNodeID(), id)
    let saved = try XCTUnwrap(reopened.snapshot()["subscriptions"] as? [[String: Any]])
    XCTAssertEqual((saved.first?["nodes"] as? [[String: Any]])?.first?["favorite"] as? Bool, true)
  }

  func testMalformedImportDoesNotCreateGroup() async throws {
    let fixture = try CatalogFixture()
    defer { fixture.remove() }
    let store = try fixture.store()
    do {
      _ = try await store.registerProfiles("not a configuration")
      XCTFail("A malformed import must be refused")
    } catch {}
    XCTAssertEqual((store.snapshot()["subscriptions"] as? [[String: Any]])?.count, 0)
  }

  func testTUICPersistsSharesCompilesAndRetainsTLSIdentity() async throws {
    let fixture = try CatalogFixture()
    defer { fixture.remove() }
    let store = try fixture.store()
    let source = try await store.registerProfiles("tuic://00000000-0000-4000-8000-000000000001:p%40ss%3A%E2%9C%93@[::1]:443?sni=tuic.example&udp_relay_mode=quic#TUIC%20fixture")
    let refreshed = try await store.refresh(id: source)
    XCTAssertNil(refreshed.warning)
    let groups = try XCTUnwrap(store.snapshot()["subscriptions"] as? [[String: Any]])
    let node = try XCTUnwrap((groups.first?["nodes"] as? [[String: Any]])?.first)
    XCTAssertEqual(node["protocol"] as? String, "TUIC")
    XCTAssertEqual(node["transport"] as? String, "QUIC")
    XCTAssertEqual(node["security"] as? String, "TLS")
    let id = try XCTUnwrap(node["id"] as? String)
    try store.commitSelection(nodeID: id)
    let reopened = try fixture.store()
    XCTAssertEqual(reopened.selectedNodeID(), id)
    let profile = try reopened.outbound(nodeID: id)
    let compiled = try RoutingDomainDecoder.request("compileProfile", payload: ["profile": profile, "socksPort": 10890])
    let config = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(try XCTUnwrap(compiled["configUtf8"] as? String).utf8)) as? [String: Any])
    let proxy = try XCTUnwrap((config["outbounds"] as? [[String: Any]])?.first { $0["protocol"] as? String == "tuic" })
    XCTAssertEqual((proxy["settings"] as? [String: Any])?["password"] as? String, "p@ss:✓")
    XCTAssertEqual(((proxy["streamSettings"] as? [String: Any])?["tlsSettings"] as? [String: Any])?["serverName"] as? String, "tuic.example")
    let endpoints = try RoutingDomainDecoder.request("profileEndpoints", payload: ["config": config])["endpoints"] as? [[String: Any]]
    XCTAssertEqual(endpoints?.first?["supportsTcpProbe"] as? Bool, false)
    let shared = try reopened.sharingText(id: id, subscription: false)
    XCTAssertTrue(shared.contains("tuic"))
  }

  // UI cannot prove provider-only validation or first-start/restart heap policy.
  func testIOSPlanRejectsDesktopOnlyRuntimeAndBoundsMemory() throws {
    var runtime = TunnelRuntimeSettings.defaults
    runtime.perAppMode = "bypass"
    runtime.perAppProcesses = ["Safari"]
    XCTAssertThrowsError(try runtime.validate())
    XCTAssertEqual(TunnelRuntimeSettings.defaults.memoryLimitBytes, 30 * 1024 * 1024)
    // What a plan's own rules and its backups under other rules may weigh together (testCoreRuleSetsMemoryMeasurement).
    XCTAssertEqual(TunnelFailover.maxBytes, 768 * 1024)
    XCTAssertEqual(try JSONDecoder().decode(TunnelRuntimeSettings.self,
      from: JSONEncoder().encode(TunnelRuntimeSettings.defaults)).memoryLimitBytes, 30 * 1024 * 1024)
    let descriptorPlan = TunnelPlan(schemaVersion: 1, secretRef: "fixture", socksPort: 1080, mtu: 1500,
      dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayOutbound,
      fallbackAction: .proxy, routingRevision: nil, routingDigest: nil, assetRevision: nil,
      backend: .xrayTun, settings: .defaults)
    XCTAssertThrowsError(try descriptorPlan.validate())
  }

  func testIOSIdentityDoesNotClaimMacOS() {
    XCTAssertEqual(SubscriptionDeviceIdentity.operatingSystem, "iOS")
    XCTAssertEqual(SubscriptionDeviceIdentity.model, "iPhone")
    XCTAssertTrue(SubscriptionDeviceIdentity.userAgent.hasSuffix(" (Xray; iOS)"))
  }

  // Link-import UI fixtures have no quota metadata. They cannot catch missing
  // counters being rendered as zero usage, unlimited quotas, or Int64 overflow.
  func testProviderQuotaDoesNotInventMissingUsage() {
    XCTAssertEqual(IOSQuotaPresentation(metadata: [:]).label, "Not provided")
    XCTAssertNil(IOSQuotaPresentation(metadata: ["total": Int64(100), "download": Int64(10)]).remainingFraction)
    XCTAssertEqual(IOSQuotaPresentation(metadata: ["total": Int64(0)]).label, "Unlimited")
    XCTAssertEqual(IOSQuotaPresentation(metadata: ["total": Int64(0)]).remainingFraction, 1)
    let finite = IOSQuotaPresentation(metadata: ["total": Int64(100), "upload": Int64(8), "download": Int64(20)])
    XCTAssertEqual(finite.remainingFraction, 0.72)
    XCTAssertEqual(IOSQuotaPresentation(metadata: ["total": Int64(100), "upload": Int64(50), "download": Int64(80)]).label, "Data exhausted")
    XCTAssertEqual(IOSQuotaPresentation(metadata: ["total": Int64.max, "upload": Int64.max, "download": Int64.max]).label, "Data exhausted")
    XCTAssertNil(IOSQuotaPresentation(metadata: ["total": Int64(100), "upload": Int64(-1), "download": Int64(20)]).remainingFraction)
  }

  func testLiveAccountUsageFallbackFillsMissingCounters() {
    let fallback: [String: Any] = [
      "upload": 1024,
      "download": 2048,
      "total": 8192,
      "expire": 0,
    ]
    let merged = IOSQuotaPresentation.mergedMetadata([:], fallbackUsage: fallback)
    let presentation = IOSQuotaPresentation(metadata: merged)
    XCTAssertEqual(presentation.remainingFraction ?? -1, 5120.0 / 8192.0, accuracy: 0.0001)
    XCTAssertEqual(IOSQuotaPresentation.expireSeconds(merged), 0)
    // ProviderMetadata.channelMap encodes omitted counters as NSNull; live fallback must fill them while keeping stored 0.
    let fromChannelMap = IOSQuotaPresentation.mergedMetadata(
      ["upload": Int64(0), "download": NSNull(), "total": NSNull(), "expire": NSNull()],
      fallbackUsage: fallback
    )
    XCTAssertEqual(fromChannelMap["upload"] as? Int64, 0)
    XCTAssertEqual(IOSQuotaPresentation(metadata: fromChannelMap).remainingFraction ?? -1, 6144.0 / 8192.0, accuracy: 0.0001)
    XCTAssertEqual(IOSQuotaPresentation.expireSeconds(fromChannelMap), 0)
    // Stored feed counters win over live account-page fallback.
    let stored = IOSQuotaPresentation.mergedMetadata(
      ["upload": Int64(10), "download": Int64(20), "total": Int64(100)],
      fallbackUsage: fallback
    )
    XCTAssertEqual(IOSQuotaPresentation(metadata: stored).remainingFraction ?? -1, 0.70, accuracy: 0.0001)
    XCTAssertEqual(IOSQuotaPresentation.expireSeconds(stored), 0)
  }

  private final class StallingProbeFramer: NWProtocolFramerImplementation {
    static let definition = NWProtocolFramer.Definition(implementation: StallingProbeFramer.self)
    static var label: String { "ElarniIOSStallingProbeFramer" }
    required init(framer: NWProtocolFramer.Instance) {}
    func start(framer: NWProtocolFramer.Instance) -> NWProtocolFramer.StartResult { .willMarkReady }
    func handleInput(framer: NWProtocolFramer.Instance) -> Int { 0 }
    func handleOutput(framer: NWProtocolFramer.Instance, message: NWProtocolFramer.Message, messageLength: Int, isComplete: Bool) {}
    func wakeup(framer: NWProtocolFramer.Instance) {}
    func stop(framer: NWProtocolFramer.Instance) -> Bool { true }
    func cleanup(framer: NWProtocolFramer.Instance) {}
  }

  func testICMPReplyCorrelationAndOddChecksum() {
    func ipv4Reply(ihl: UInt8 = 5, version: UInt8 = 4, proto: UInt8 = UInt8(IPPROTO_ICMP), type: UInt8 = 0, code: UInt8 = 0,
                   id: UInt16 = 0x1234, seq: UInt16 = 7, payload: [UInt8] = [1, 2, 3], badSum: Bool = false, trailing: [UInt8] = []) -> [UInt8] {
      var ip = [UInt8](repeating: 0, count: Int(ihl) * 4); ip[0] = (version << 4) | (ihl & 0x0f); ip[9] = proto
      var icmp: [UInt8] = [type, code, 0, 0, UInt8(id >> 8), UInt8(id & 0xff), UInt8(seq >> 8), UInt8(seq & 0xff)] + payload + trailing
      let sum = DarwinNetworkProbe.checksum(icmp); icmp[2] = UInt8(sum >> 8); icmp[3] = UInt8(sum & 0xff)
      if badSum { icmp[2] ^= 0xff }
      return ip + icmp
    }
    let reply: [UInt8] = [129, 0, 0, 0, 0x12, 0x34, 0, 7, 1, 2, 3]
    XCTAssertTrue(DarwinNetworkProbe.matches(reply, family: AF_INET6, identifier: 0x1234, sequence: 7, payload: [1, 2, 3]))
    for bad in [[128, 0, 0, 0, 0x12, 0x34, 0, 7, 1, 2, 3], [129, 1, 0, 0, 0x12, 0x34, 0, 7, 1, 2, 3],
                [129, 0, 0, 0, 0x12, 0x35, 0, 7, 1, 2, 3], [129, 0, 0, 0, 0x12, 0x34, 0, 8, 1, 2, 3],
                [129, 0, 0, 0, 0x12, 0x34, 0, 7, 1, 2, 4], reply + [0], Array(reply.dropLast())] as [[UInt8]] {
      XCTAssertFalse(DarwinNetworkProbe.matches(bad, family: AF_INET6, identifier: 0x1234, sequence: 7, payload: [1, 2, 3]))
    }
    XCTAssertTrue(DarwinNetworkProbe.matches(ipv4Reply(), family: AF_INET, identifier: 0x1234, sequence: 7, payload: [1, 2, 3]))
    XCTAssertTrue(DarwinNetworkProbe.matches(ipv4Reply(ihl: 6), family: AF_INET, identifier: 0x1234, sequence: 7, payload: [1, 2, 3]))
    for bad in [ipv4Reply(type: 8), ipv4Reply(code: 1), ipv4Reply(id: 0x1235), ipv4Reply(seq: 8), ipv4Reply(payload: [1, 2, 4]),
                ipv4Reply(badSum: true), ipv4Reply(trailing: [0]), Array(ipv4Reply().dropLast()), [0x45, 0]] {
      XCTAssertFalse(DarwinNetworkProbe.matches(bad, family: AF_INET, identifier: 0x1234, sequence: 7, payload: [1, 2, 3]))
    }
    XCTAssertFalse(DarwinNetworkProbe.matches(ipv4Reply(), family: AF_UNSPEC, identifier: 0x1234, sequence: 7, payload: [1, 2, 3]))
    XCTAssertEqual(DarwinNetworkProbe.checksum([0x00, 0x01, 0xf2, 0x03, 0xf4]), 0x19fa)
    for payload in [[UInt8]([1, 2, 3, 4]), [UInt8]([1, 2, 3, 4, 5])] {
      var pkt: [UInt8] = [8, 0, 0, 0, 0x12, 0x34, 0, 7] + payload
      let sum = DarwinNetworkProbe.checksum(pkt); pkt[2] = UInt8(sum >> 8); pkt[3] = UInt8(sum & 0xff)
      XCTAssertEqual(DarwinNetworkProbe.checksum(pkt), 0)
    }
  }

  func testNativeICMPLoopbackBothFamilies() async throws {
    let v4 = try await DarwinNetworkProbe.icmp(host: "127.0.0.1", timeout: 3, preference: "ipv4", minimumMilliseconds: 0)
    let v6 = try await DarwinNetworkProbe.icmp(host: "::1", timeout: 3, preference: "ipv6", minimumMilliseconds: 0)
    XCTAssertGreaterThanOrEqual(v4, 0); XCTAssertGreaterThanOrEqual(v6, 0)

    var pair: [Int32] = [-1, -1]
    XCTAssertEqual(socketpair(AF_UNIX, SOCK_DGRAM, 0, &pair), 0)
    defer { Darwin.close(pair[0]); Darwin.close(pair[1]) }
    let bogus: [UInt8] = [129, 0, 0, 0, 0x99, 0x99, 0, 7, 1, 2, 3]
    _ = bogus.withUnsafeBytes { Darwin.send(pair[1], $0.baseAddress, $0.count, 0) }
    let timeoutStart = ProcessInfo.processInfo.systemUptime
    do {
      _ = try await DarwinNetworkProbe.waitICMP(socket: pair[0], family: AF_INET6, identifier: 0x1234, sequence: 7, payload: [1, 2, 3], timeout: 0.12)
      XCTFail("pending ICMP did not time out")
    } catch DarwinNetworkProbe.Failure.timedOut {
      XCTAssertLessThan(ProcessInfo.processInfo.systemUptime - timeoutStart, 1.5)
    }

    let (waitingStream, waitingContinuation) = AsyncStream<Void>.makeStream()
    let cancelStart = ProcessInfo.processInfo.systemUptime
    let cancelTask = Task {
      try await DarwinNetworkProbe.waitICMP(socket: pair[0], family: AF_INET6, identifier: 0x1234, sequence: 7, payload: [1, 2, 3], timeout: 10.0) {
        waitingContinuation.yield()
        waitingContinuation.finish()
      }
    }
    for await _ in waitingStream { break }
    cancelTask.cancel()
    do {
      _ = try await cancelTask.value
      XCTFail("cancelled ICMP did not throw CancellationError")
    } catch is CancellationError {
      XCTAssertLessThan(ProcessInfo.processInfo.systemUptime - cancelStart, 1.5)
    }
  }

  func testDarwinNetworkProbeTCPFreePortTimeoutAndCancellation() async throws {
    let port = try DarwinNetworkProbe.freePort()
    XCTAssertTrue((1...65_535).contains(port))
    let listener = socket(AF_INET, SOCK_STREAM, 0); XCTAssertGreaterThanOrEqual(listener, 0); defer { Darwin.close(listener) }
    var one: Int32 = 1; _ = setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); addr.sin_family = sa_family_t(AF_INET)
    addr.sin_addr.s_addr = inet_addr("127.0.0.1"); addr.sin_port = UInt16(port).bigEndian
    XCTAssertTrue(withUnsafePointer(to: &addr) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(listener, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 }
    })
    XCTAssertEqual(listen(listener, 8), 0)
    let ms = try await DarwinNetworkProbe.tcp(host: "127.0.0.1", port: UInt16(port), timeout: 2, preference: "ipv4", prohibitedInterfaceTypes: [])
    XCTAssertGreaterThanOrEqual(ms, 0)
    do { _ = try await DarwinNetworkProbe.tcp(host: "127.0.0.1", port: 0, timeout: 1, preference: "ipv4"); XCTFail("port 0") }
    catch DarwinNetworkProbe.Failure.invalidPort {}
    let closedPort = try DarwinNetworkProbe.freePort()
    do { _ = try await DarwinNetworkProbe.tcp(host: "127.0.0.1", port: UInt16(closedPort), timeout: 2, preference: "ipv4"); XCTFail("closed port") }
    catch DarwinNetworkProbe.Failure.unavailable {}
    func stalledConn() -> NWConnection {
      let params = NWParameters.tcp
      params.defaultProtocolStack.applicationProtocols.insert(NWProtocolFramer.Options(definition: StallingProbeFramer.definition), at: 0)
      return NWConnection(host: .init("127.0.0.1"), port: NWEndpoint.Port(rawValue: UInt16(port))!, using: params)
    }
    do { _ = try await DarwinNetworkProbe.runTCP(connection: stalledConn(), timeout: .milliseconds(120)); XCTFail("timeout") }
    catch DarwinNetworkProbe.Failure.timedOut {}
    let cancelTask = Task { try await DarwinNetworkProbe.runTCP(connection: stalledConn(), timeout: .seconds(10)) }
    try await Task.sleep(for: .milliseconds(50)); cancelTask.cancel()
    do { _ = try await cancelTask.value; XCTFail("cancel") } catch is CancellationError {}
  }

  func testProbeScheduleContractFixture() throws {
    var cursor = URL(fileURLWithPath: #filePath).deletingLastPathComponent(); var fixtureURL: URL?
    for _ in 0..<8 {
      let candidate = cursor.appendingPathComponent("native/elarni-domain/tests/fixtures/probe_schedule.json")
      if FileManager.default.fileExists(atPath: candidate.path) { fixtureURL = candidate; break }
      cursor.deleteLastPathComponent()
    }
    let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: try XCTUnwrap(fixtureURL))) as? [String: Any])
    XCTAssertEqual(root["schemaVersion"] as? Int, 1)
    var spacingChecked = 0, lanesChecked = 0, budgetChecked = 0, deadlineChecked = 0
    for testCase in try XCTUnwrap(root["scheduleCases"] as? [[String: Any]]) {
      let name = testCase["name"] as? String ?? "unnamed"
      switch testCase["kind"] as? String {
      case "spacing":
        spacingChecked += 1; let starts = ProbeStartSpacing()
        for (idx, step) in (testCase["steps"] as? [[String: Any]] ?? []).enumerated() {
          let now = Double((step["nowMs"] as? NSNumber)?.intValue ?? 0) / 1000.0, keys = Set(step["keys"] as? [String] ?? [])
          if step["op"] as? String == "check" {
            let earliest = starts.earliestStart(keys)
            let actual = earliest.isFinite ? max(0, Int(((earliest - now) * 1000.0).rounded())) : 0
            XCTAssertEqual(actual, (step["expectDelayMs"] as? NSNumber)?.intValue, "\(name) step \(idx)")
          } else { starts.started(keys, at: now) }
        }
      case "lanes":
        lanesChecked += 1; let starts = ProbeStartSpacing()
        let items = (testCase["items"] as? [[String: Any]] ?? []).map { (id: $0["id"] as? String ?? "", keys: Set($0["keys"] as? [String] ?? [])) }
        var lanes = ProbeLanes(items, starts: starts) { $0.keys }
        for (idx, step) in (testCase["steps"] as? [[String: Any]] ?? []).enumerated() {
          let now = Double((step["nowMs"] as? NSNumber)?.intValue ?? 0) / 1000.0
          switch step["op"] as? String {
          case "externalStart": starts.started(Set(step["keys"] as? [String] ?? []), at: now)
          case "next": XCTAssertEqual(lanes.next(at: now)?.item.id, step["expectId"] as? String, "\(name) step \(idx)")
          case "nextDelay":
            let actual = lanes.nextStart().map { $0.isFinite ? max(0, Int((($0 - now) * 1000.0).rounded())) : 0 }
            XCTAssertEqual(actual, (step["expectDelayMs"] as? NSNumber)?.intValue, "\(name) step \(idx)")
          case "finish": lanes.finish(Set(step["keys"] as? [String] ?? []))
          default: XCTFail("unexpected op in \(name)")
          }
        }
      case "budget":
        for e in testCase["cases"] as? [[String: Any]] ?? [] {
          budgetChecked += 1
          XCTAssertEqual(AutomationPolicy.probeSeconds(timeout: (e["timeout"] as? NSNumber)?.intValue ?? 0, samples: (e["samples"] as? NSNumber)?.intValue ?? 0), Double((e["expectSeconds"] as? NSNumber)?.intValue ?? 0))
        }
      case "deadline":
        for e in testCase["cases"] as? [[String: Any]] ?? [] {
          deadlineChecked += 1
          XCTAssertEqual(AutomationPolicy.probeFits(now: (e["nowSec"] as? NSNumber)?.doubleValue ?? 0, deadline: (e["deadlineSec"] as? NSNumber)?.doubleValue, timeout: (e["timeout"] as? NSNumber)?.intValue ?? 0, samples: (e["samples"] as? NSNumber)?.intValue ?? 0), e["fitsStrict"] as? Bool ?? false)
        }
      default: break
      }
    }
    XCTAssertTrue(spacingChecked > 0 && lanesChecked > 0 && budgetChecked > 0 && deadlineChecked > 0)
  }

  // Provider labels are not geolocation. Conflicting labels must stay unknown.
  func testProviderCountryLabelsDoNotInventAnExit() {
    XCTAssertEqual(ServerLocation.fromName("DE Berlin")?.code, "DE")
    XCTAssertEqual(ServerLocation.fromName("[DEU] Berlin")?.code, "DE")
    XCTAssertEqual(ServerLocation.fromName("USA New York")?.code, "US")
    XCTAssertEqual(ServerLocation.fromName("CZE Prague")?.code, "CZ")
    XCTAssertNil(ServerLocation.fromName("DEU Netherlands chain"))
    XCTAssertNil(ServerLocation.fromName("ZZZ unknown"))
    XCTAssertEqual(ServerLocation.fromName("🇯🇵 Tokyo")?.code, "JP")
    XCTAssertEqual(ServerLocation.fromName("🇪🇺 Europe")?.code, "EU")
    XCTAssertEqual(ServerLocation.fromName("EU-01")?.code, "EU")
    XCTAssertEqual(ServerLocation.fromName("Евросоюз 03")?.code, "EU")
    XCTAssertEqual(ServerLocation.fromName("🇪🇺 🇩🇪 Frankfurt")?.code, "DE")
    XCTAssertNil(ServerLocation.fromName("🇩🇪 Germany → 🇺🇸 United States"))
    XCTAssertNil(ServerLocation.fromName("Server in the cloud"))
    // The desktop's cases in test/server_browser_test.dart, as on Android.
    for (name, code) in [("United Kingdom 01", "GB"), ("UK London", "GB"), ("[UK] 02", "GB"), ("UAE Dubai", "AE"), ("UAE-01", "AE"),
      ("ОАЭ 03", "AE"), ("CF | 🇩🇪 Frankfurt", "DE"), ("🇺🇸 New Jersey", "US"), ("Netherlands 01", "NL"), ("[NL] 04", "NL")] {
      XCTAssertEqual(ServerLocation.fromName(name)?.code, code, name)
    }
    for name in ["CF | Fast", "New Jersey 01", "Jersey City", "New Mexico", "Amsterdam", "Netherlands / Germany"] {
      XCTAssertNil(ServerLocation.fromName(name), name)
    }
    ServerLocation.preload(["🇳🇱 Amsterdam 01", "🇪🇺", "🇷🇺 → 🇩🇪"])
    XCTAssertEqual(ServerLocation.displayName("🇳🇱 Amsterdam 01"), "Amsterdam 01")
    XCTAssertEqual(ServerLocation.displayName("🇪🇺"), ServerLocation.fromCode("EU")?.name)
    XCTAssertEqual(ServerLocation.displayName("🇷🇺 → 🇩🇪"), "🇷🇺 → 🇩🇪")
    XCTAssertTrue(ServerLocation.russianEntry("🇷🇺 → 🇩🇪"))
    XCTAssertFalse(ServerLocation.russianEntry("🇳🇱 Amsterdam 01"))
  }

  @MainActor
  func testServerListCacheUsesSnapshotLocationsPastCacheCapWithoutDomainCalls() throws {
    let original = ServerLocation.requestDomain
    defer {
      ServerLocation.requestDomain = original
      ServerLocation.clearCache()
    }
    var calls: [[String: Any]] = []
    ServerLocation.requestDomain = { op, payload in
      calls.append(payload)
      return try original(op, payload)
    }
    ServerLocation.clearCache()

    // 1) Snapshot nodes carrying raw["location"] need zero domain calls even past the 4096-entry cache cap.
    let locatedNodes: [[String: Any]] = (0..<4097).map { index in
      let name: String
      let location: [String: Any]
      switch index {
      case 0:
        name = "Türkiye Istanbul"
        location = ["code": "TR", "russianEntry": false, "displayName": "Türkiye Istanbul"]
      case 1:
        name = "🇷🇺 → 🇩🇪"
        location = ["code": NSNull(), "russianEntry": true, "displayName": "🇷🇺 → 🇩🇪"]
      default:
        name = "Server \(index)"
        location = ["code": NSNull(), "russianEntry": false, "displayName": "Server \(index)"]
      }
      return ["id": "n-\(index)", "name": name, "protocol": "VLESS", "transport": "tcp", "security": "tls", "location": location]
    }
    let locatedSub = ServerSubscription(raw: ["id": "s1", "name": "Large", "status": "ready", "nodes": locatedNodes])
    let cache = ServerListCache()
    cache.update(.init(catalog: 1, filter: "all", order: "provider", favoritesFirst: false, pinned: [], latencies: [:]),
      subscriptions: [locatedSub], probes: [:])
    cache.update(.init(catalog: 1, filter: "country", order: "provider", favoritesFirst: false, pinned: [], latencies: [:]),
      subscriptions: [locatedSub], probes: [:])
    let turkey = try XCTUnwrap(cache.countries.first { $0.code == "TR" })
    XCTAssertEqual(turkey.nodes.map(\.name), ["Türkiye Istanbul"])
    XCTAssertEqual(cache.countries.first { $0.code == "other" }?.nodes.count, 4096)
    let firstNode = try XCTUnwrap(locatedSub.nodes.first)
    let chainNode = locatedSub.nodes[1]
    XCTAssertEqual(ServerLocation.of(firstNode)?.code, "TR")
    XCTAssertEqual(ServerLocation.displayName(for: firstNode), "Türkiye Istanbul")
    XCTAssertTrue(ServerLocation.russianEntry(for: chainNode))
    XCTAssertNil(ServerLocation.of(chainNode))
    XCTAssertTrue(firstNode.matches(try XCTUnwrap(ServerLocation.of(firstNode)?.name), provider: "Large"))
    XCTAssertEqual(calls.count, 0, "snapshot nodes with raw[\"location\"] must not call domain")

    // 2) Fallback nodes omitting raw["location"] batch cleanly without single-name NSCache thrash past 4096.
    ServerLocation.clearCache()
    let unlocatedNodes: [[String: Any]] = (0..<4097).map { index in
      ["id": "u-\(index)", "name": index == 0 ? "Türkiye Istanbul" : "Server \(index)",
       "protocol": "VLESS", "transport": "tcp", "security": "tls"]
    }
    let unlocatedSub = ServerSubscription(raw: ["id": "s2", "name": "Unlocated", "status": "ready", "nodes": unlocatedNodes])
    cache.update(.init(catalog: 2, filter: "country", order: "provider", favoritesFirst: false, pinned: [], latencies: [:]),
      subscriptions: [unlocatedSub], probes: [:])
    let fallbackTurkey = try XCTUnwrap(cache.countries.first { $0.code == "TR" })
    XCTAssertEqual(fallbackTurkey.nodes.map(\.name), ["Türkiye Istanbul"])
    let batchCounts = calls.compactMap { ($0["names"] as? [String])?.count }
    XCTAssertEqual(batchCounts, [4096, 1], "expected exactly two batched domain calls with no single-name thrash")
    XCTAssertEqual(calls.count, 2)
  }

  func testApplicationKeychainRoundTrip() throws {
    let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: "elarni.ios.acceptance", kSecAttrAccount as String: UUID().uuidString]
    defer { SecItemDelete(query as CFDictionary) }
    var add = query; add[kSecValueData as String] = Data("synthetic secret".utf8)
    XCTAssertEqual(SecItemAdd(add as CFDictionary, nil), errSecSuccess)
    var read = query; read[kSecReturnData as String] = true
    var result: CFTypeRef?
    XCTAssertEqual(SecItemCopyMatching(read as CFDictionary, &result), errSecSuccess)
    XCTAssertEqual(result as? Data, Data("synthetic secret".utf8))
  }

  func testQRImageUsesTheNativeImportPath() async throws {
    let text = "socks://127.0.0.1:1080#QR%20Fixture"
    let image = try XCTUnwrap(IOSImport.qr(text)?.pngData())
    let decoded = try await IOSImport.decodeQR(image)
    XCTAssertEqual(decoded, text)
    let fixture = try CatalogFixture(); defer { fixture.remove() }
    let store = try fixture.store()
    let id = try await store.registerProfiles(decoded)
    _ = try await store.refresh(id: id)
    let groups = try XCTUnwrap(store.snapshot()["subscriptions"] as? [[String: Any]])
    XCTAssertEqual((groups.first?["nodes"] as? [[String: Any]])?.first?["name"] as? String, "QR Fixture")
  }

  func testQRCoreImageSoftwareFallbackDecodesGeneratedCode() throws {
    let text = "socks://127.0.0.1:1080#QR%20Software%20Fallback"
    let png = try XCTUnwrap(IOSImport.qr(text)?.pngData())
    XCTAssertEqual(try IOSImport.decodeQRWithCoreImage(png), text)

    // Non-QR blank image must still fail cleanly with invalidFile.
    let blank = UIGraphicsImageRenderer(size: CGSize(width: 64, height: 64)).pngData { ctx in
      UIColor.white.setFill()
      ctx.fill(CGRect(x: 0, y: 0, width: 64, height: 64))
    }
    XCTAssertThrowsError(try IOSImport.decodeQRWithCoreImage(blank)) { error in
      XCTAssertEqual(error as? IOSAppError, .invalidFile)
    }
  }

  // A backup leaves out what it may not hold instead of failing; the notice names those subscriptions and why.
  func testASavedBackupNamesTheSubscriptionsItLeftOut() {
    XCTAssertNil(IOSAppModel.backupLeftOut([]))
    XCTAssertEqual(IOSAppModel.backupLeftOut([["name": "Provider A", "reason": "sharing_disabled"], ["name": "Provider B", "reason": "sharing_disabled"]]),
      "Backup saved without 2 subscriptions: Provider A, Provider B. Their providers do not allow backups.")
    XCTAssertEqual(IOSAppModel.backupLeftOut([["name": "Fresh", "reason": "sharing_refresh_required"]]),
      "Backup saved without 1 subscription: Fresh. Update it once first.")
    XCTAssertEqual(IOSAppModel.backupLeftOut([["name": "Fresh", "reason": "sharing_refresh_required"], ["name": "Provider A", "reason": "sharing_disabled"]]),
      "Backup saved without 1 subscription: Provider A. Its provider does not allow backups. "
        + "Also left out 1 subscription that was never updated: Fresh. Update it once first.")
  }

  func testEncryptedBackupRestoresSelectionRoutingAndCredentials() async throws {
    let fixture = try CatalogFixture(); defer { fixture.remove() }
    let store = try fixture.store()
    let source = try await store.registerProfiles("socks://test-user:test-password@127.0.0.1:1080#Backup")
    _ = try await store.refresh(id: source)
    let groups = try XCTUnwrap(store.snapshot()["subscriptions"] as? [[String: Any]])
    let node = try XCTUnwrap((groups.first?["nodes"] as? [[String: Any]])?.first?["id"] as? String)
    try store.commitSelection(nodeID: node)
    _ = try store.routing.importContent("{\"Name\":\"Backup rules\",\"GlobalProxy\":true,\"BlockSites\":[\"example.invalid\"],\"RemoteDNSType\":\"DoU\",\"DomesticDNSType\":\"DoU\",\"RemoteDNSIP\":\"1.1.1.1\",\"DomesticDNSIP\":\"1.1.1.1\"}", selectedSubscriptionID: source)
    let routes = try XCTUnwrap(store.routing.snapshot()["profiles"] as? [[String: Any]])
    _ = try store.routing.assign(subscriptionID: source, profileID: XCTUnwrap(routes.first?["id"] as? String))
    let backup = try store.backupCatalog()
    XCTAssertTrue(backup.excluded.isEmpty)
    let payload = backup.document
    let password = "synthetic-backup-password"
    let encrypted = try await NativeAPI.perform("sealCatalogBackup", ["catalog": payload, "password": password])
    let text = try XCTUnwrap(encrypted["text"] as? String)
    XCTAssertFalse(text.contains("test-password"))
    do {
      _ = try await NativeAPI.perform("openCatalogBackup", ["text": text, "password": "wrong-password"])
      XCTFail("A wrong password must not open the catalog")
    } catch { XCTAssertEqual(store.selectedNodeID(), node) }
    let opened = try await NativeAPI.perform("openCatalogBackup", ["text": text, "password": password])
    _ = try await store.beginBackupRestore(XCTUnwrap(opened["catalog"] as? [String: Any]))
    try store.finishBackupRestore()
    let restored = try fixture.store()
    let restoredNode = try XCTUnwrap(restored.selectedNodeID())
    XCTAssertNotEqual(restoredNode, node)
    XCTAssertFalse(try restored.sharingText(id: restoredNode, subscription: false).isEmpty)
    let restoredRoutes = try XCTUnwrap(restored.routing.snapshot()["profiles"] as? [[String: Any]])
    XCTAssertEqual(restoredRoutes.first?["name"] as? String, "Backup rules")
    XCTAssertEqual((restored.routing.snapshot()["assignments"] as? [String: String])?.count, 1)
  }

  func testCatalogBackupContractSchemaValidationHiddenFallbackAndCrossWriterRoundTrip() async throws {
    let validExport: [String: Any] = [
      "schemaVersion": 1, "ok": true, "error": NSNull(),
      "includedSourceIds": ["s1"], "excluded": [[String: Any]](), "keptRouteIds": ["r1"],
      "keptAssignments": ["s1": "r1"], "selectedNodeId": "n1",
    ]
    let validRestore: [String: Any] = [
      "schemaVersion": 1, "ok": true, "error": NSNull(),
      "sourceIdMap": ["s1": "ns1"], "shownNodeIdMap": ["n1": "nn1"], "allNodeIdMap": ["n1": "nn1"],
      "routeIdMap": ["r1": "nr1"], "routeProviderMap": [String: String](), "assignments": ["ns1": "nr1"],
      "manualRoutingSourceIds": [String](), "selectedNodeId": "nn1",
      "restoredTargetNodeIds": [String: String](), "remappedPerAppTargets": [String: String](), "movedApps": [String](),
    ]
    _ = try RoutingDomainDecoder.decodeCatalogBackupExportPlan(validExport)
    _ = try RoutingDomainDecoder.decodeCatalogBackupRestorePlan(validRestore)
    for bad: Any? in [nil, NSNull(), 0, 2, "1", true, 1.5] {
      var badExport = validExport, badRestore = validRestore
      if let value = bad { badExport["schemaVersion"] = value; badRestore["schemaVersion"] = value }
      else { badExport.removeValue(forKey: "schemaVersion"); badRestore.removeValue(forKey: "schemaVersion") }
      XCTAssertThrowsError(try RoutingDomainDecoder.decodeCatalogBackupExportPlan(badExport))
      XCTAssertThrowsError(try RoutingDomainDecoder.decodeCatalogBackupRestorePlan(badRestore))
    }
    let plan = try RoutingDomainDecoder.catalogBackupRestorePlan([
      "op": "restorePlan", "routes": [], "assignments": [:], "selectedNodeId": "dev-h",
      "subscriptions": [
        ["id": "s1", "isLocal": true, "manualRouting": false, "nodes": [["id": "other", "format": "xrayProfile", "identity": "id-other"]],
         "hiddenNodes": [["id": "dev-h", "format": "xrayProfile", "identity": "id-hid"]]],
        ["id": "s2", "isLocal": false, "manualRouting": true, "nodes": [["id": "shown-copy", "format": "xrayProfile", "identity": "id-shared"]], "hiddenNodes": []],
      ],
      "hostIds": ["sourceIds": ["ns1", "ns2"], "nodeIds": ["nn-other", "nn-hid", "nn-shown"], "routeIds": []],
      "previousNodes": [["id": "dev-h", "format": "xrayProfile", "identity": "id-shared"]], "perAppServerIds": ["dev-h"],
    ])
    XCTAssertTrue(plan.ok); XCTAssertNil(plan.selectedNodeID)
    XCTAssertEqual(plan.manualRoutingSourceIDs, ["ns2"]); XCTAssertEqual(plan.restoredTargetNodeIDs, ["dev-h": "nn-shown"])

    let fixture = try CatalogFixture(); defer { fixture.remove() }
    let store = try fixture.store()
    let source = try await store.registerProfiles("socks://test-user:test-password@127.0.0.1:1080#Shared")
    _ = try await store.refresh(id: source)
    let groups = try XCTUnwrap(store.snapshot()["subscriptions"] as? [[String: Any]])
    let oldNodeID = try XCTUnwrap((groups.first?["nodes"] as? [[String: Any]])?.first?["id"] as? String)
    let sharedConfig = try store.outbound(nodeID: oldNodeID)
    let diffCfg: [String: Any] = ["outbounds": [["protocol": "socks", "tag": "proxy", "settings": ["servers": [["address": "127.0.0.1", "port": 1087]]]]]]
    let groupCfg: [String: Any] = [
      "outbounds": [
        ["tag": "one", "protocol": "socks", "settings": ["servers": [["address": "127.0.0.1", "port": 1081]]]],
        ["tag": "two", "protocol": "socks", "settings": ["servers": [["address": "127.0.0.1", "port": 1082]]]],
        ["tag": "PROXY", "protocol": "blackhole"],
      ],
      "elarniGroups": [["name": "PROXY", "type": "select", "options": ["one", "two"], "selected": "one"]],
      "routing": ["rules": [["type": "field", "network": "tcp,udp", "outboundTag": "PROXY"]]],
    ]
    let tgCfg: [String: Any] = ["url": "tg://proxy?server=proxy.example&port=443&secret=000102030405060708090a0b0c0d0e0f"]
    let routeProfile: [String: Any] = ["Name": "Shared Rules", "GlobalProxy": true, "BlockSites": ["example.invalid"],
      "RemoteDNSType": "DoU", "DomesticDNSType": "DoU", "RemoteDNSIP": "1.1.1.1", "DomesticDNSIP": "1.1.1.1"]
    let payload: [String: Any] = [
      "version": 1, "selectedNodeId": "shown-copy",
      "subscriptions": [
        ["id": "s1", "name": "Local One", "nodes": [["id": "other", "name": "Other", "format": "xrayProfile", "config": diffCfg]],
         "hiddenNodes": [["id": oldNodeID, "name": "Hidden Same ID", "format": "xrayProfile", "config": diffCfg]]],
        ["id": "s2", "name": "Remote Two", "url": "https://provider.invalid/feed", "manualRouting": true,
         "nodes": [
           ["id": "shown-copy", "name": "Renamed Server", "providerName": "Provider Server",
            "format": "xrayProfile", "config": sharedConfig, "favorite": true, "ipPreference": "ipv6"],
           ["id": "tg-1", "name": "TG", "format": "telegram", "config": tgCfg],
         ],
         "hiddenNodes": [["id": "hid-2", "name": "Hidden Two", "format": "xrayProfile", "config": diffCfg]]],
      ],
      "routes": [["id": "r-prov", "profile": routeProfile, "providerProfile": routeProfile,
                  "providerSubscriptionId": "s2", "enabled": true, "edited": true]],
      "assignments": ["s2": "r-prov"],
    ]
    let password = "cross-writer-ios-password"
    let sealedReply = try await NativeAPI.perform("sealCatalogBackup", ["catalog": payload, "password": password])
    let text = try XCTUnwrap(sealedReply["text"] as? String)
    let openedReply = try await NativeAPI.perform("openCatalogBackup", ["text": text, "password": password])
    let opened = try XCTUnwrap(openedReply["catalog"] as? [String: Any])

    let prior = store.snapshot() as NSDictionary
    _ = try await store.beginBackupRestore(opened, perAppServerIDs: [oldNodeID])
    let recovered = try fixture.store()
    XCTAssertFalse(recovered.publicationInProgress); XCTAssertTrue((recovered.snapshot() as NSDictionary).isEqual(prior))
    try recovered.finishRuntimeReconciliation()

    _ = try await recovered.beginBackupRestore(opened, perAppServerIDs: [oldNodeID])
    try recovered.finishBackupRestore()
    let subs = try XCTUnwrap(recovered.snapshot()["subscriptions"] as? [[String: Any]])
    let sub2ID = try XCTUnwrap(subs[1]["id"] as? String), sub2Nodes = try XCTUnwrap(subs[1]["nodes"] as? [[String: Any]])
    let shownCopyID = try XCTUnwrap(sub2Nodes[0]["id"] as? String)
    XCTAssertEqual(subs.count, 2); XCTAssertEqual(sub2Nodes.count, 2)
    XCTAssertEqual(recovered.restoredNodeIDs[oldNodeID], shownCopyID); XCTAssertEqual(recovered.selectedNodeID(), shownCopyID)
    XCTAssertEqual(sub2Nodes[0]["name"] as? String, "Renamed Server"); XCTAssertEqual(sub2Nodes[0]["favorite"] as? Bool, true)
    XCTAssertEqual(sub2Nodes[0]["ipPreference"] as? String, "ipv6"); XCTAssertEqual((subs[1]["hiddenNodes"] as? [Any])?.count, 1)
    XCTAssertTrue(recovered.routing.isManual(subscriptionID: sub2ID))

    // Cross-writer round-trip: seal, open, restore, and compile Desktop, Android, and Apple writer documents on iOS.
    let writerCases: [(name: String, doc: [String: Any], wantName: String, wantSelected: Bool, wantIP: String?, wantNodes: Int, wantRoutes: Int)] = [
      ("desktop", [
        "version": 1, "selectedNodeId": "desk-n1",
        "subscriptions": [[
          "id": "desk-local", "name": "My servers", "manualRouting": true,
          "nodes": [
            ["id": "desk-n1", "name": "Custom NL", "providerName": "NL-1", "format": "xrayProfile", "config": groupCfg, "groupOverrides": ["PROXY": "two"], "ipPreference": "ipv6", "favorite": true],
            ["id": "desk-tg", "name": "TG", "format": "telegram", "config": tgCfg],
          ],
          "hiddenNodes": [["id": "desk-h1", "name": "Hidden NL", "format": "xrayProfile", "config": groupCfg]],
        ]],
        "routes": [["id": "desk-r1", "profile": routeProfile, "providerProfile": routeProfile, "providerSubscriptionId": "desk-local", "enabled": true, "edited": true]],
        "assignments": ["desk-local": "desk-r1"],
      ], "Custom NL", true, "ipv6", 2, 1),
      ("android", [
        "version": 1, "selectedNodeId": NSNull(),
        "subscriptions": [[
          "id": "and-remote", "name": "Provider", "url": "https://provider.invalid/sub", "shareLink": "https://provider.invalid/sub",
          "fallbackHosts": ["fallback.invalid"], "fetchOptions": ["userAgent": "Elarni/1.0", "refreshHours": "12"], "manualRouting": true,
          "nodes": [
            ["id": "and-n1", "name": "Renamed", "providerName": "Orig", "format": "xrayProfile", "config": groupCfg, "groupOverrides": ["PROXY": "two"], "ipPreference": "ipv4", "favorite": true],
          ],
          "hiddenNodes": [["id": "and-h1", "name": "Hidden", "format": "xrayProfile", "config": groupCfg]],
        ]],
        "routes": [
          ["id": "and-r1", "profile": routeProfile, "providerProfile": routeProfile, "providerSubscriptionId": "and-remote", "enabled": true, "edited": false],
          ["id": "and-r2", "profile": routeProfile, "enabled": false, "edited": true],
        ],
        "assignments": ["and-remote": "and-r1"],
      ], "Renamed", false, "ipv4", 1, 2),
      ("apple", [
        "version": 1, "selectedNodeId": "app-n1",
        "subscriptions": [[
          "id": "app-sub", "name": "Apple Sub", "url": "https://provider.invalid/feed", "fallbackHosts": [String](), "fetchOptions": [String: String](), "manualRouting": true,
          "nodes": [
            ["id": "app-n1", "name": "My Apple Node", "providerName": "NL-Apple", "format": "xrayProfile", "config": groupCfg, "groupOverrides": ["PROXY": "two"], "ipPreference": NSNull(), "favorite": true],
            ["id": "app-tg", "name": "TG", "format": "telegram", "config": tgCfg, "groupOverrides": [String: String](), "ipPreference": NSNull()],
          ],
          "hiddenNodes": [["id": "app-h1", "name": "Hidden Apple", "format": "xrayProfile", "config": groupCfg, "groupOverrides": [String: String](), "ipPreference": NSNull()]],
        ]],
        "routes": [["id": "app-r1", "profile": routeProfile, "providerProfile": routeProfile, "providerSubscriptionId": "app-sub", "enabled": true, "edited": true]],
        "assignments": ["app-sub": "app-r1"],
      ], "My Apple Node", true, nil, 2, 1),
    ]
    for w in writerCases {
      let sReply = try await NativeAPI.perform("sealCatalogBackup", ["catalog": w.doc, "password": password])
      let oReply = try await NativeAPI.perform("openCatalogBackup", ["text": try XCTUnwrap(sReply["text"] as? String), "password": password])
      _ = try await recovered.beginBackupRestore(try XCTUnwrap(oReply["catalog"] as? [String: Any]))
      try recovered.finishBackupRestore()
      let wSubs = try XCTUnwrap(recovered.snapshot()["subscriptions"] as? [[String: Any]])
      XCTAssertEqual(wSubs.count, 1, w.name)
      let subID = try XCTUnwrap(wSubs[0]["id"] as? String)
      let wNodes = try XCTUnwrap(wSubs[0]["nodes"] as? [[String: Any]])
      XCTAssertEqual(wNodes.count, w.wantNodes, w.name)
      let nodeID = try XCTUnwrap(wNodes[0]["id"] as? String)
      XCTAssertEqual(wNodes[0]["name"] as? String, w.wantName, w.name)
      XCTAssertEqual(wNodes[0]["favorite"] as? Bool, true, w.name)
      XCTAssertEqual(wNodes[0]["ipPreference"] as? String, w.wantIP, w.name)
      let nodeGroups = try XCTUnwrap(wNodes[0]["groups"] as? [[String: Any]])
      XCTAssertEqual(nodeGroups.first?["selected"] as? String, "two", w.name)
      XCTAssertEqual((wSubs[0]["hiddenNodes"] as? [Any])?.count, 1, w.name)
      XCTAssertTrue(recovered.routing.isManual(subscriptionID: subID), w.name)
      XCTAssertEqual(recovered.selectedNodeID(), w.wantSelected ? nodeID : nil, w.name)
      let rSnap = try XCTUnwrap(recovered.routing.snapshot()["profiles"] as? [[String: Any]])
      XCTAssertEqual(rSnap.count, w.wantRoutes, w.name)
      let rBackup = try XCTUnwrap(recovered.routing.backupCatalog()["routes"] as? [[String: Any]])
      XCTAssertEqual(rBackup.count, w.wantRoutes, w.name)
      XCTAssertNotNil(rBackup[0]["providerProfile"], w.name)
      XCTAssertEqual(rBackup[0]["providerSubscriptionId"] as? String, subID, w.name)
      let assigns = try XCTUnwrap(recovered.routing.snapshot()["assignments"] as? [String: String])
      XCTAssertEqual(assigns[subID], rBackup[0]["id"] as? String, w.name)
      if w.name == "desktop" {
        let reExport = try recovered.backupCatalog()
        let reNode = ((reExport.document["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]])?.first
        XCTAssertEqual(reNode?["name"] as? String, "Custom NL")
        XCTAssertEqual(reNode?["providerName"] as? String, "NL-1")
      }
      let outbound = try recovered.outbound(nodeID: nodeID)
      let compiled = try RoutingDomainDecoder.request("compileProfile", payload: ["profile": outbound, "socksPort": 10808])
      XCTAssertNotNil(compiled["configUtf8"] as? String, w.name)
    }
  }

  // Notification delivery cannot be time-travelled in the UI. Reconciliation
  // must remove deleted/changed sources and must not repeat a delivered reminder.
  func testExpiryRemindersReconcileWithoutRepeating() {
    let now = Date(timeIntervalSince1970: 1_000_000)
    let expiry = now.addingTimeInterval(5 * 86400).timeIntervalSince1970
    // SubscriptionStore publishes expire as Int64, as this fixture does.
    let source = ServerSubscription(raw: ["id": "a", "isLocal": false, "metadata": ["expire": Int64(expiry)]])
    let first = IOSExpiryReminders.plan(sources: [source], enabled: true, recorded: [:], now: now)
    XCTAssertEqual(first.additions.count, 1)
    XCTAssertEqual(first.additions.first?.delay, 2 * 86400)
    XCTAssertTrue(IOSExpiryReminders.plan(sources: [source], enabled: true, recorded: ["a": expiry], now: now.addingTimeInterval(3 * 86400)).additions.isEmpty)
    let removed = IOSExpiryReminders.plan(sources: [], enabled: true, recorded: ["a": expiry], now: now)
    XCTAssertEqual(removed.removals, ["a"])
    XCTAssertTrue(removed.retained.isEmpty)
    let disabled = IOSExpiryReminders.plan(sources: [source], enabled: false, recorded: ["a": expiry], now: now)
    XCTAssertEqual(disabled.removals, ["a"])
    let updated = IOSExpiryReminders.plan(sources: [source], enabled: true, recorded: ["a": expiry - 86400], now: now)
    XCTAssertEqual(updated.removals, ["a"])
    XCTAssertEqual(updated.additions.first?.expiration, expiry)
    XCTAssertTrue(IOSExpiryReminders.plan(sources: [source], enabled: true, recorded: [:], now: now.addingTimeInterval(6 * 86400)).additions.isEmpty)
  }

  // Custom DNS is checked by the domain before it is saved, reaches the tunnel only while chosen, and there replaces
  // the routing profile's resolvers.
  func testCustomDNSReachesTheTunnelOnlyWhileChosen() throws {
    let outbound: [String: Any] = ["protocol": "socks", "settings": ["servers": [["address": "127.0.0.1", "port": 1080]]]]
    XCTAssertNil(RoutingDomainDecoder.customDNSText(["RemoteDNSType": "DoU", "RemoteDNSIP": "dns.example"]))
    XCTAssertNil(RoutingDomainDecoder.customDNSText(["DirectSites": ["domain:example.com"]]))
    var settings = IOSTunnelSettings()
    settings.customDNS = try XCTUnwrap(RoutingDomainDecoder.customDNSText(
      ["RemoteDNSType": "DoU", "RemoteDNSIP": "9.9.9.9", "DomesticDNSType": "DoU", "DomesticDNSIP": "9.9.9.9"]))
    func servers() throws -> [String] {
      let result = try RoutingDomainDecoder.request("compileProfile", payload: [
        "profile": ["outbounds": [outbound]],
        "routes": ["rules": [], "dnsServers": ["192.0.2.53"], "fallbackAction": "proxy"],
        "socksPort": 10890, "packetBackend": "nativeTun2Proxy", "runtime": settings.compilerRuntime])
      let config = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(XCTUnwrap(result["configUtf8"] as? String).utf8)) as? [String: Any])
      return ((config["dns"] as? [String: Any])?["servers"] as? [Any] ?? []).map { "\($0)" }
    }
    settings.profileDNSMode = "routing"
    XCTAssertNoThrow(try settings.validate())
    XCTAssertNil(try settings.runtime().customDNS, "a draft reached the tunnel")
    XCTAssertEqual(try servers(), ["192.0.2.53"])
    settings.profileDNSMode = "custom"
    XCTAssertNoThrow(try settings.validate())
    XCTAssertEqual(try settings.runtime().customDNS, settings.customDNS)
    XCTAssertTrue(try servers().contains { $0.contains("9.9.9.9") } && !servers().contains { $0.contains("192.0.2.53") })
    XCTAssertEqual(settings.customDNSSummary, "9.9.9.9 · UDP")
    settings.customDNS = #"{"RemoteDNSType":"DoU","RemoteDNSIP":"dns.example"}"#
    XCTAssertThrowsError(try settings.validate())
  }

  // Exercise the iOS adapter against the actual Rust ABI. Provider traffic
  // cannot establish that preflight uses the same IP and DNS settings.
  func testCompilerPreservesNodeIPAndRoutingDNS() throws {
    let model = IOSAppModel()
    let outbound: [String: Any] = ["protocol": "socks", "settings": ["servers": [["address": "example.invalid", "port": 1080]]]]
    let compiled = try model.compile(outbound, routes: nil, preference: "ipv6", port: 10890)
    let proxy = try XCTUnwrap((compiled["outbounds"] as? [[String: Any]])?.first { $0["protocol"] as? String == "socks" })
    // The preference pins the server address; it must not resolve proxied destinations.
    XCTAssertNil(proxy["targetStrategy"])
    var settings = IOSTunnelSettings(); settings.profileDNSMode = "routing"
    XCTAssertEqual(try settings.runtime().useDNSFromJSON, true)
    let result = try RoutingDomainDecoder.request("compileProfile", payload: [
      "profile": ["outbounds": [outbound], "dns": ["servers": ["192.0.2.1"]]],
      "routes": ["rules": [], "dnsServers": ["192.0.2.53"], "fallbackAction": "proxy"],
      "socksPort": 10890, "packetBackend": "nativeTun2Proxy", "runtime": settings.compilerRuntime])
    let json = try XCTUnwrap(result["configUtf8"] as? String)
    let config = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
    XCTAssertEqual((config["dns"] as? [String: Any])?["servers"] as? [String], ["192.0.2.53"])
  }

  // compile's payload moved into compilePayload, which directSources shares: compile still sends the payload it built inline.
  func testCompileKeepsItsPayloadInCompilePayload() throws {
    let model = IOSAppModel()
    let outbound: [String: Any] = ["protocol": "socks", "settings": ["servers": [["address": "127.0.0.1", "port": 1080]]]]
    var runtime = model.settings.compilerRuntime; runtime["preferredIp"] = "ipv6"
    let old: [String: Any] = ["outbound": outbound, "socksPort": 10890, "runtime": runtime, "packetBackend": "nativeTun2Proxy",
      "routes": ["rules": [], "dnsServers": ["1.1.1.1"], "staticHosts": [:], "fallbackAction": "proxy"]]
    let text = try XCTUnwrap(RoutingDomainDecoder.request("compileOutbound", payload: old)["configUtf8"] as? String)
    func sorted(_ value: Any) throws -> Data { try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) }
    XCTAssertEqual(try sorted(model.compile(outbound, routes: nil, preference: "ipv6", port: 10890)),
                   try sorted(JSONSerialization.jsonObject(with: Data(text.utf8))))
    let request = try model.compilePayload(outbound, routes: nil, preference: "ipv6", port: 10890)
    XCTAssertEqual(request.operation, "compileOutbound")
    XCTAssertEqual(try sorted(request.payload), try sorted(old))
  }

  // Another schema or an unknown certainty is "not known"; an unknown source is left out and the order kept.
  func testDirectSourcesDecodeStrictly() {
    func decode(_ text: String) -> [DirectSource]? { try? RoutingExplain.decode(Data(text.utf8), as: DirectSourcesData.self).sources }
    XCTAssertEqual(decode(#"{"schemaVersion":1,"sources":[{"id":"dns","certainty":"possible"},{"id":"later","certainty":"certain"},"# +
                          #"{"id":"perApp","certainty":"certain"}]}"#),
                   [DirectSource(id: .dns, certainty: .possible), DirectSource(id: .perApp, certainty: .certain)])
    XCTAssertEqual(decode(#"{"schemaVersion":1,"sources":[]}"#), [])
    XCTAssertNil(decode(#"{"schemaVersion":2,"sources":[]}"#))
    XCTAssertNil(decode(#"{"schemaVersion":1,"sources":[{"id":"rules","certainty":"likely"}]}"#))
    XCTAssertNil(decode(#"{"schemaVersion":1,"sources":[{"id":"later","certainty":"likely"}]}"#))
  }

  // directSources answers for the selected server's routing, never one only viewed; one answer is kept, "not known" is nil.
  func testDirectSourcesFollowTheSelectedServersRouting() async throws {
    let unopened = await IOSAppModel().directSources()
    XCTAssertNil(unopened, "a model without a catalog or a selected server answered")
    let model = IOSAppModel()
    await model.start(); restoreSavedState(of: model)
    for source in model.subscriptions where source.local { try await model.delete(source) }
    try await model.importInput("socks://127.0.0.1:1080#Direct%20A")
    try await model.importInput("#hide-url: yes\nsocks://127.0.0.1:1081#Direct%20B")
    func node(_ name: String) throws -> ServerNode { try XCTUnwrap(model.subscriptions.flatMap(\.nodes).first { $0.name == name }) }
    let first = try node("Direct A"), second = try node("Direct B")
    XCTAssertNotEqual(first.subscriptionID, second.subscriptionID)
    func routing(_ name: String) async throws -> String {
      try await model.editRouting { _ = try $0.importContent(#"{"Name":"\#(name)","DirectSites":["domain:example.com"],"# +
        #""RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#, selectedSubscriptionID: nil) }
      model.reload()
      return try XCTUnwrap(model.routingProfiles.first { $0.name == name }?.id)
    }
    addTeardownBlock { @MainActor in
      model.routingViewedID = nil
      for profile in model.routingProfiles where profile.name.hasPrefix("Direct Sources") {
        try? await model.editRouting { _ = try $0.delete(id: profile.id) }
      }
      for source in model.subscriptions where source.nodes.contains(where: { $0.name.hasPrefix("Direct ") }) { try? await model.delete(source) }
    }
    let assigned = try await routing("Direct Sources Assigned")
    try await model.editRouting { _ = try $0.assign(subscriptionID: first.subscriptionID, profileID: assigned) }
    try await model.select(first)
    let before = model.directSourcesRequests
    let ruled = await model.directSources()
    XCTAssertEqual(ruled?.contains { $0.id == .rules }, true, "\(String(describing: ruled))")
    let again = await model.directSources()
    XCTAssertEqual(again, ruled)
    XCTAssertEqual(model.directSourcesRequests, before + 1, "the same request reached the domain twice")
    try await model.select(second)
    let plain = await model.directSources()
    XCTAssertNotNil(plain)
    XCTAssertEqual(plain?.contains { $0.id == .rules }, false, "the other server reused the answer")
    XCTAssertEqual(model.directSourcesRequests, before + 2)
    // A profile only viewed, or not assigned to the selected server's subscription, changes nothing.
    model.routingViewedID = try await routing("Direct Sources Viewed")
    let viewed = await model.directSources()
    XCTAssertEqual(viewed, plain)
    XCTAssertEqual(model.directSourcesRequests, before + 2)
    // A compile the domain refuses, and an inbound login that cannot be read: not known, and not kept.
    var refused = model.settings; refused.fragmentPackets = "refused"
    let refusedAnswer = await model.directSources(settings: refused)
    let refusedAgain = await model.directSources(settings: refused)
    XCTAssertNil(refusedAnswer); XCTAssertNil(refusedAgain)
    XCTAssertEqual(model.directSourcesRequests, before + 4)
    var unreadable = model.settings; unreadable.inboundAuthEnabled = true; unreadable.inboundCredentialRef = "missing.keychain.ref.\(UUID())"
    let unreadableAnswer = await model.directSources(settings: unreadable)
    XCTAssertNil(unreadableAnswer)
  }

  // The fingerprint chosen in Settings reaches the extension's plan and the compiled server.
  func testTLSFingerprintSettingReachesThePlanAndTheCompiler() throws {
    var settings = IOSTunnelSettings()
    XCTAssertNil(try settings.runtime().tlsFingerprint)
    XCTAssertEqual(settings.compilerRuntime["tlsFingerprint"] as? String, "server")
    settings.tlsFingerprint = "firefox"
    try settings.runtime().validate()
    XCTAssertEqual(try settings.runtime().tlsFingerprint, "firefox")
    let outbound: [String: Any] = ["protocol": "vless",
      "settings": ["address": "example.invalid", "port": 443, "id": "00000000-0000-4000-8000-000000000001", "encryption": "none"],
      "streamSettings": ["network": "raw", "security": "tls", "tlsSettings": ["serverName": "peer.example.com", "fingerprint": "chrome"]]]
    let result = try RoutingDomainDecoder.request("compileProfile", payload: [
      "profile": ["outbounds": [outbound]],
      "routes": ["rules": [], "dnsServers": ["192.0.2.53"], "fallbackAction": "proxy"],
      "socksPort": 10890, "packetBackend": "nativeTun2Proxy", "runtime": settings.compilerRuntime])
    let json = try XCTUnwrap(result["configUtf8"] as? String)
    let config = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
    let server = try XCTUnwrap((config["outbounds"] as? [[String: Any]])?.first { $0["protocol"] as? String == "vless" })
    let tls = (server["streamSettings"] as? [String: Any])?["tlsSettings"] as? [String: Any]
    XCTAssertEqual(tls?["fingerprint"] as? String, "firefox")
    // A hello the app does not offer is refused.
    settings.tlsFingerprint = "edge"
    XCTAssertThrowsError(try settings.validate())
    XCTAssertThrowsError(try settings.runtime().validate())
  }

  // Hide VPN icon reaches the plan the extension validates and its route exclusions; settings saved before it existed load with it off.
  func testHideVPNIconReachesThePlanAndOlderSettingsLoadWithItOff() throws {
    func network(_ settings: IOSTunnelSettings) throws -> NEPacketTunnelNetworkSettings {
      let payload = try JSONEncoder().encode(TunnelPlan(schemaVersion: 1, secretRef: "fixture", socksPort: 10890, mtu: 1500,
        dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayOutbound,
        fallbackAction: .proxy, routingRevision: nil, routingDigest: nil, assetRevision: nil,
        backend: .nativeTun2Proxy, settings: try settings.runtime()))
      let plan = try TunnelPlanEnvelope(payload: payload, digest: Data(SHA256.hash(data: payload))).validatedPlan()
      return try TunnelSettingsFactory.make(plan: plan, excludedEndpointAddresses: ["192.0.2.10"])
    }
    func hidesIcon(_ network: NEPacketTunnelNetworkSettings) -> [Bool] {
      [network.ipv4Settings?.excludedRoutes?.contains { $0.destinationAddress == "0.0.0.0" && $0.destinationSubnetMask == "255.0.0.0" } == true,
       network.ipv6Settings?.excludedRoutes?.contains { $0.destinationAddress == "::" && $0.destinationNetworkPrefixLength == 128 } == true]
    }
    var settings = IOSTunnelSettings()
    XCTAssertFalse(try settings.runtime().hideVPNIcon)
    XCTAssertEqual(hidesIcon(try network(settings)), [false, false])
    settings.hideVPNIcon = true
    try settings.validate()
    XCTAssertTrue(try settings.runtime().hideVPNIcon)
    XCTAssertEqual(hidesIcon(try network(settings)), [true, true], "the extension did not apply Hide VPN icon")
    // Settings saved before the switch existed lack its key.
    var json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(IOSTunnelSettings())) as? [String: Any])
    json.removeValue(forKey: "hideVPNIcon")
    let old = try JSONDecoder().decode(IOSTunnelSettings.self, from: JSONSerialization.data(withJSONObject: json))
    XCTAssertNil(old.hideVPNIcon)
    XCTAssertFalse(try old.runtime().hideVPNIcon)
  }

  func testValidateRejectsCompletelyExcludedIncludedRoutes() throws {
    for (included, excluded) in [
      (["10.0.0.0/8"], ["10.0.0.0/8"]),
      (["10.0.0.0/8"], ["10.0.0.0/9", "10.128.0.0/9"]),
      (["0.0.0.0/0", "::/0"], ["0.0.0.0/0", "::/0"]),
    ] {
      var covered = IOSTunnelSettings()
      covered.includedRoutes = included
      covered.excludedRoutes = excluded
      XCTAssertThrowsError(try covered.validate()) { error in
        XCTAssertEqual(error as? IOSAppError, .invalidSettings)
      }
    }
    var partial = IOSTunnelSettings()
    partial.includedRoutes = ["10.0.0.0/8"]
    partial.excludedRoutes = ["10.0.0.0/9"]
    XCTAssertNoThrow(try partial.validate())
  }

  func testTunnelSettingsFactoryMakeUsesRustRoutePlan() throws {
    func makePlan(
      included: [String] = ["0.0.0.0/0", "::/0"],
      excluded: [String] = [],
      dns: [String] = ["198.18.0.1", "2001:2::1"],
      hideVPNIcon: Bool = false
    ) throws -> TunnelPlan {
      var settings = IOSTunnelSettings()
      settings.includedRoutes = included
      settings.excludedRoutes = excluded
      settings.hideVPNIcon = hideVPNIcon
      return TunnelPlan(
        schemaVersion: 1, secretRef: "fixture", socksPort: 10890, mtu: 1500,
        dnsServers: dns, controlledRoutes: [], staticHosts: [:],
        outboundFormat: .xrayOutbound, fallbackAction: .proxy,
        routingRevision: nil, routingDigest: nil, assetRevision: nil,
        backend: .nativeTun2Proxy, settings: try settings.runtime()
      )
    }

    // 1. Custom IPv4 & IPv6 DNS servers are protected from overlapping user exclusions in dual-stack.
    let dualCustomDNS = try TunnelSettingsFactory.make(
      plan: makePlan(excluded: ["1.0.0.0/8", "2606:4700::/32"], dns: ["1.1.1.1", "2606:4700:4700::1111"]),
      excludedEndpointAddresses: ["192.0.2.10", "2001:db8::10"]
    )
    XCTAssertEqual(dualCustomDNS.dnsSettings?.servers, ["1.1.1.1", "2606:4700:4700::1111"])
    let dualV4Excl = dualCustomDNS.ipv4Settings?.excludedRoutes ?? []
    XCTAssertFalse(dualV4Excl.contains { $0.destinationAddress == "1.0.0.0" && $0.destinationSubnetMask == "255.0.0.0" })
    XCTAssertTrue(dualV4Excl.contains { $0.destinationAddress == "1.128.0.0" })
    let dualV6Excl = dualCustomDNS.ipv6Settings?.excludedRoutes ?? []
    XCTAssertFalse(dualV6Excl.contains { $0.destinationAddress == "2606:4700::" && $0.destinationNetworkPrefixLength == 32 })
    XCTAssertTrue(dualV6Excl.contains { $0.destinationAddress == "2606:4700:8000::" })

    // 2. IPv4-only custom routes omit ipv6Settings, drop IPv6 DNS, and keep IPv6 exclusions uncarved.
    let ipv4Only = try TunnelSettingsFactory.make(
      plan: makePlan(included: ["10.0.0.0/8"], excluded: ["1.0.0.0/8", "2606:4700::/32"], dns: ["1.1.1.1", "2606:4700:4700::1111"]),
      excludedEndpointAddresses: ["192.0.2.10"]
    )
    XCTAssertNil(ipv4Only.ipv6Settings)
    XCTAssertEqual(ipv4Only.dnsSettings?.servers, ["1.1.1.1"])
    XCTAssertEqual(ipv4Only.ipv4Settings?.includedRoutes?.map(\.destinationAddress), ["10.0.0.0", "198.18.0.0"])
    XCTAssertTrue(
      TunnelSettingsFactory.protectedExclusions(["2606:4700::/32"], routesIPv6: false, dnsServers: ["2606:4700:4700::1111"])
        .contains("2606:4700::/32")
    )

    // 3. keepDiscovery omits discovery routes while keeping custom included routes (without duplicating 198.18.0.0/15 under 0.0.0.0/0).
    let keepDiscovery = try TunnelSettingsFactory.make(
      plan: makePlan(included: ["0.0.0.0/0", "2001:db8::/32"], excluded: ["192.0.2.0/24", "2001:db8:1::/48"]),
      excludedEndpointAddresses: ["203.0.113.1", "2001:db8::1"],
      keepDiscovery: true
    )
    XCTAssertEqual(keepDiscovery.ipv4Settings?.includedRoutes?.count, 1)
    XCTAssertEqual(keepDiscovery.ipv6Settings?.includedRoutes?.map(\.destinationAddress), ["2001:db8::", "fc00::", "2001:2::1"])
    XCTAssertEqual(keepDiscovery.ipv4Settings?.excludedRoutes?.map(\.destinationAddress), ["203.0.113.1", "192.0.2.0"])
    XCTAssertEqual(keepDiscovery.ipv6Settings?.excludedRoutes?.map(\.destinationNetworkPrefixLength), [128, 48])

    // 4. Error semantics preserved: noEffectiveRoutes, noReachableDNS, missingEndpointExclusion.
    XCTAssertThrowsError(try TunnelSettingsFactory.make(
      plan: makePlan(included: ["10.0.0.0/8"], excluded: ["10.0.0.0/9", "10.128.0.0/9"]),
      excludedEndpointAddresses: ["192.0.2.10"]
    )) { error in
      XCTAssertEqual(error as? SettingsError, .noEffectiveRoutes)
    }
    XCTAssertThrowsError(try TunnelSettingsFactory.make(
      plan: makePlan(included: ["10.0.0.0/8"], dns: ["2001:2::1"]),
      excludedEndpointAddresses: ["192.0.2.10"]
    )) { error in
      XCTAssertEqual(error as? SettingsError, .noReachableDNS)
    }
    XCTAssertThrowsError(try TunnelSettingsFactory.make(
      plan: makePlan(),
      excludedEndpointAddresses: []
    )) { error in
      XCTAssertEqual(error as? SettingsError, .missingEndpointExclusion)
    }

    // 5. Max 64 user exclusions combined with discovery + hideVPNIcon remain valid via splitBuiltins.
    var maxExclusions = IOSTunnelSettings()
    maxExclusions.excludedRoutes = (0..<64).map { "10.0.\($0).0/24" }
    maxExclusions.hideVPNIcon = true
    XCTAssertNoThrow(try maxExclusions.validate())
    XCTAssertTrue(TunnelSettingsFactory.hasEffectiveUserRoutes(
      included: maxExclusions.includedRoutes,
      excluded: maxExclusions.effectiveExcludedRoutes
    ))
    XCTAssertEqual(
      TunnelSettingsFactory.dnsServers(includedRoutes: maxExclusions.includedRoutes, excludedRoutes: maxExclusions.effectiveExcludedRoutes),
      ["198.18.0.1", "2001:2::1"]
    )
  }

  func testLegacyCoveredRoutesLoadIntactAllowEditingAndRefuseStart() async throws {
    let file = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
      .appendingPathComponent("Elarni/ios-settings.json")
    try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
    let saved = try? Data(contentsOf: file)
    defer { if let saved { try? saved.write(to: file) } else { try? FileManager.default.removeItem(at: file) } }
    var legacy = IOSTunnelSettings()
    legacy.includeAllNetworks = true; legacy.muxEnabled = true
    legacy.includedRoutes = ["10.0.0.0/8"]; legacy.excludedRoutes = ["10.0.0.0/8"]
    try JSONEncoder().encode(legacy).write(to: file)
    let model = IOSAppModel(); await model.start()
    XCTAssertTrue(model.loaded); XCTAssertNil(model.errorMessage)
    XCTAssertTrue(model.settings.includeAllNetworks && model.settings.muxEnabled)
    XCTAssertEqual(model.settings.includedRoutes, ["10.0.0.0/8"])
    XCTAssertEqual(model.settings.excludedRoutes, ["10.0.0.0/8"])
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Legacy")
    let node = try XCTUnwrap(group.nodes.first)
    do { _ = try await model.makePlan(nodeID: node.id); XCTFail("makePlan accepted legacy covered routes") }
    catch IOSAppError.invalidSettings {}
    var stillInvalid = model.settings; stillInvalid.muxEnabled = false
    do { try await model.saveSettings(stillInvalid); XCTFail("saveSettings accepted legacy covered routes") }
    catch IOSAppError.invalidSettings {}
    var fixed = model.settings; fixed.excludedRoutes = ["10.0.0.0/9"]
    try await model.saveSettings(fixed)
    XCTAssertTrue(model.settings.includeAllNetworks && model.settings.muxEnabled)
    XCTAssertEqual(model.settings.excludedRoutes, ["10.0.0.0/9"])
    _ = try await model.makePlan(nodeID: node.id)
  }

  func testLegacyLeadingZeroAndMappedIPv6RoutesLoadWithoutCorruptingIOSSettings() async throws {
    let file = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
      .appendingPathComponent("Elarni/ios-settings.json")
    try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
    let saved = try? Data(contentsOf: file)
    defer { if let saved { try? saved.write(to: file) } else { try? FileManager.default.removeItem(at: file) } }

    // 1. Legacy leading-zero prefix normalizes safely on load while strict save still rejects /08.
    var zero = IOSTunnelSettings()
    zero.includeAllNetworks = true
    zero.protectOnFailure = true
    zero.muxEnabled = true
    zero.includedRoutes = ["10.0.0.0/08"]
    try JSONEncoder().encode(zero).write(to: file)
    let zeroModel = IOSAppModel(); await zeroModel.start()
    XCTAssertTrue(zeroModel.loaded)
    XCTAssertNil(zeroModel.storageFailure)
    XCTAssertTrue(zeroModel.settings.includeAllNetworks && zeroModel.settings.protectOnFailure == true && zeroModel.settings.muxEnabled)
    XCTAssertEqual(zeroModel.settings.includedRoutes, ["10.0.0.0/8"])
    var strictZero = zeroModel.settings
    strictZero.includedRoutes = ["10.0.0.0/08"]
    XCTAssertThrowsError(try strictZero.validate())

    // 2. Legacy IPv4-mapped IPv6 routes (dotted and hexadecimal) load intact for correction, preserve protection, and refuse start/save until fixed.
    XCTAssertTrue(TunnelSettingsFactory.isLegacyMappedIPv6CIDR("::ffff:192.0.2.1/128"))
    XCTAssertTrue(TunnelSettingsFactory.isLegacyMappedIPv6CIDR("::ffff:c000:201/128"))
    XCTAssertFalse(TunnelSettingsFactory.isLegacyMappedIPv6CIDR(":::::192.0.2.1/128"))
    XCTAssertFalse(TunnelSettingsFactory.isLegacyMappedIPv6CIDR("2001:db8::1/128"))
    var mapped = IOSTunnelSettings()
    mapped.includeAllNetworks = true
    mapped.protectOnFailure = true
    mapped.muxEnabled = true
    mapped.includedRoutes = ["::ffff:192.0.2.1/128", "::ffff:c000:201/128", "10.0.0.0/08"]
    try JSONEncoder().encode(mapped).write(to: file)
    let mappedModel = IOSAppModel(); await mappedModel.start()
    XCTAssertTrue(mappedModel.loaded)
    XCTAssertNil(mappedModel.storageFailure)
    XCTAssertTrue(mappedModel.settings.includeAllNetworks && mappedModel.settings.protectOnFailure == true && mappedModel.settings.muxEnabled)
    XCTAssertEqual(mappedModel.settings.includedRoutes, ["::ffff:192.0.2.1/128", "::ffff:c000:201/128", "10.0.0.0/8"])
    let group = try await importLocal(mappedModel, "socks://127.0.0.1:1080#LegacyMapped")
    let node = try XCTUnwrap(group.nodes.first)
    do { _ = try await mappedModel.makePlan(nodeID: node.id); XCTFail("makePlan accepted legacy mapped IPv6 route") }
    catch IOSAppError.invalidSettings {}
    var stillMapped = mappedModel.settings; stillMapped.muxEnabled = false
    do { try await mappedModel.saveSettings(stillMapped); XCTFail("saveSettings accepted legacy mapped IPv6 route") }
    catch IOSAppError.invalidSettings {}
    var fixed = mappedModel.settings; fixed.includedRoutes = ["10.0.0.0/8"]
    try await mappedModel.saveSettings(fixed)
    XCTAssertTrue(mappedModel.settings.includeAllNetworks && mappedModel.settings.protectOnFailure == true && mappedModel.settings.muxEnabled)
    _ = try await mappedModel.makePlan(nodeID: node.id)
  }

  func testChangedIPPreferenceRequiresProviderRestart() throws {
    func plan(_ settings: TunnelRuntimeSettings, secret: String) throws -> Data {
      try JSONEncoder().encode(TunnelPlan(schemaVersion: 1, secretRef: secret, socksPort: 10890, mtu: 1500,
        dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayOutbound,
        fallbackAction: .proxy, routingRevision: nil, routingDigest: nil, assetRevision: nil,
        backend: .nativeTun2Proxy, settings: settings))
    }
    let original = try plan(.defaults, secret: "first")
    XCTAssertTrue(IOSVPNController.canSwitchLive(from: original, to: try plan(.defaults, secret: "second")))
    var json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(TunnelRuntimeSettings.defaults)) as? [String: Any])
    json["preferredIP"] = "ipv6"
    let ipv6 = try JSONDecoder().decode(TunnelRuntimeSettings.self, from: JSONSerialization.data(withJSONObject: json))
    XCTAssertFalse(IOSVPNController.canSwitchLive(from: original, to: try plan(ipv6, secret: "second")))
  }

  // The extension checks that the server passes traffic; Home says when it does not.
  func testConnectedServerWithoutTrafficSaysSo() async throws {
    let vpn = IOSVPNController()
    let tunnel = FixtureTunnel(plan: Data())
    tunnel.session.liveness = "noTraffic"
    vpn.manager = tunnel
    try await vpn.refreshProvider()
    XCTAssertEqual(vpn.stateLabel, "Connected · no traffic")
    tunnel.session.liveness = "ok"
    try await vpn.refreshProvider()
    XCTAssertEqual(vpn.stateLabel, "Connected")
  }

  // Small probes pass on a server whose network cuts transfers off; the extension's transfer checks say so.
  func testConnectedServerWhoseNetworkCutsTransfersOffSaysSo() async throws {
    let vpn = IOSVPNController()
    let tunnel = FixtureTunnel(plan: Data())
    tunnel.session.liveness = "stalled"
    vpn.manager = tunnel
    try await vpn.refreshProvider()
    XCTAssertTrue(vpn.stalled)
    XCTAssertFalse(vpn.noTraffic)
    XCTAssertEqual(vpn.stateLabel, "Connected · transfers cut off")
    tunnel.session.liveness = "ok"
    try await vpn.refreshProvider()
    XCTAssertFalse(vpn.stalled)
    XCTAssertEqual(vpn.stateLabel, "Connected")
  }

  // Home's speed line: the bytes between two samples over the time between them, none across a restarted core.
  func testTrafficRateComesFromTwoSamplesAndStartsAgainAfterACounterReset() {
    var rate = TrafficRate()
    rate.record(down: 1_000, up: 500, at: 10)
    XCTAssertNil(rate.speed, "one sample has no speed")
    rate.record(down: 5_000_000, up: 620_500, at: 12)
    XCTAssertEqual(rate.speed, TrafficRate.Speed(down: 2_499_500, up: 310_000))
    // The core restarted, so its counters start again from zero.
    rate.record(down: 100, up: 50, at: 14)
    XCTAssertNil(rate.speed, "a counter that went back gave a speed")
    rate.record(down: 4_100, up: 2_050, at: 16)
    XCTAssertEqual(rate.speed, TrafficRate.Speed(down: 2_000, up: 1_000))
    rate.record(down: nil, up: 3_000, at: 18)
    XCTAssertNil(rate.speed, "a missing counter gave a speed")
    rate.record(down: 5_000, up: 3_000, at: 20)
    XCTAssertNil(rate.speed, "the sample before a missing counter still counted")
    rate.record(down: 6_000, up: 4_000, at: 20)
    XCTAssertNil(rate.speed, "no time passed, yet there was a speed")
    rate.reset()
    XCTAssertEqual(rate, TrafficRate())
    rate.record(down: 7_000, up: 5_000, at: 22)
    XCTAssertNil(rate.speed, "a disconnect kept the previous connection's sample")
  }

  // The widget reads the VPN as the Control Center toggle does and names the server the app selected.
  func testConnectionWidgetShowsTheStateTheServerAndTheMatchingButton() async throws {
    let statuses: [[NEVPNStatus]] = [[], [.disconnected, .connected], [.connecting], [.reasserting], [.disconnecting], [.invalid]]
    XCTAssertEqual(statuses.map(ConnectionWidgetStatus.state), [.disconnected, .connected, .connecting, .connecting, .disconnected, .disconnected])
    XCTAssertEqual(ConnectionWidgetStatus.presentation(state: .connected, server: "DE Berlin"),
                   .init(status: "Connected", server: "DE Berlin", action: "Disconnect", connects: false))
    XCTAssertEqual(ConnectionWidgetStatus.presentation(state: .connecting, server: "DE Berlin"),
                   .init(status: "Connecting…", server: "DE Berlin", action: "Disconnect", connects: false))
    XCTAssertEqual(ConnectionWidgetStatus.presentation(state: .disconnected, server: nil),
                   .init(status: "Disconnected", server: "No server selected", action: "Connect", connects: true))
    XCTAssertEqual(ConnectionWidgetStatus.presentation(state: .disconnected, server: "").server, "No server selected")
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Widget%20Server")
    try await model.select(try XCTUnwrap(group.nodes.first))
    XCTAssertEqual(ConnectionWidgetStatus.serverName, "Widget Server", "the widget names another server")
    try await model.delete(group)
    XCTAssertEqual(ConnectionWidgetStatus.serverName, model.selected?.name, "the widget names a deleted server")
  }

  // A full-profile override must not alter ordinary outbound preferences.
  func testFullProfileIPOverrideStaysScopedToFullProfiles() throws {
    var settings = IOSTunnelSettings()
    settings.preferredIP = "ipv4"; settings.profilePreferredIP = "ipv6"
    let runtime = try settings.runtime()
    XCTAssertEqual(runtime.preferredIP, "ipv4")
    XCTAssertEqual(runtime.profilePreferredIP, "ipv6")
    let node = try settings.runtime(nodePreference: "automatic")
    XCTAssertEqual(node.preferredIP, "automatic")
    XCTAssertEqual(node.profilePreferredIP, "automatic")
  }

  func testSettingsPlanGoldenFixtureReplayAndIOSSettingsParity() throws {
    let fixtureURL = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent().deletingLastPathComponent()
      .deletingLastPathComponent().deletingLastPathComponent()
      .appendingPathComponent("native/elarni-domain/tests/fixtures/settings_plan.json")
    let fixtureData = try Data(contentsOf: fixtureURL)
    let fixture = try XCTUnwrap(JSONSerialization.jsonObject(with: fixtureData) as? [String: Any])
    XCTAssertEqual(fixture["schemaVersion"] as? Int, 1)
    let cases = try XCTUnwrap(fixture["cases"] as? [[String: Any]])
    XCTAssertGreaterThanOrEqual(cases.count, 50)
    for entry in cases {
      let name = try XCTUnwrap(entry["name"] as? String)
      let payload = try XCTUnwrap(entry["payload"] as? [String: Any])
      let expected = try XCTUnwrap(entry["response"] as? [String: Any])
      let actual = try IOSTunnelSettings.settingsPlan(payload)
      let actualBytes = try JSONSerialization.data(withJSONObject: actual, options: [.sortedKeys])
      let expectedBytes = try JSONSerialization.data(withJSONObject: expected, options: [.sortedKeys])
      XCTAssertEqual(actualBytes, expectedBytes, "settingsPlan mismatch for \(name)")
    }
    // iOS fresh-install On Demand default stays true; equal-port rule depends on httpInboundEnabled.
    XCTAssertTrue(IOSTunnelSettings().onDemandEnabled)
    var equalPorts = IOSTunnelSettings()
    equalPorts.socksPort = 10_890; equalPorts.httpPort = 10_890; equalPorts.httpInboundEnabled = false
    XCTAssertNoThrow(try equalPorts.validate())
    equalPorts.httpInboundEnabled = true
    XCTAssertThrowsError(try equalPorts.validate())
    // Fragment field validation delegates to Rust (strict ASCII digits).
    XCTAssertTrue(IOSTunnelSettings.validFragmentField("fragmentPackets", "tlshello"))
    XCTAssertTrue(IOSTunnelSettings.validFragmentField("fragmentPackets", "1-3"))
    XCTAssertFalse(IOSTunnelSettings.validFragmentField("fragmentPackets", "bad"))
    XCTAssertFalse(IOSTunnelSettings.validFragmentField("fragmentLength", "١٠-٢٠"))
    XCTAssertFalse(IOSTunnelSettings.validFragmentField("fragmentInterval", "0-1001"))
    // Default DNS derives useDNSFromJSON false; inboundCredentialRef stays local.
    var localCreds = IOSTunnelSettings()
    localCreds.profileDNSMode = "default"
    localCreds.inboundAuthEnabled = true; localCreds.allowLAN = true; localCreds.inboundCredentialRef = "inbound.1"
    XCTAssertNoThrow(try localCreds.validate())
    XCTAssertEqual(try localCreds.runtime().useDNSFromJSON, false)
    XCTAssertEqual(try localCreds.runtime().inboundCredentialRef, "inbound.1")
    XCTAssertEqual(localCreds.compilerRuntime["useDnsFromJson"] as? Bool, false)
    // Rust rejects credential and OS-only keys if any caller attempts to send them.
    let credStatus = try RoutingDomainDecoder.requestStatus("settingsPlan", payload: [
      "op": "validate", "platform": "ios", "settings": ["inboundCredentialRef": "inbound.1"], "hasCredentials": true,
    ])
    XCTAssertEqual(credStatus.status, ElarniStatus(ELARNI_STATUS_INVALID_ARGUMENT))
    let osStatus = try RoutingDomainDecoder.requestStatus("settingsPlan", payload: [
      "op": "runtime", "platform": "ios", "settings": ["onDemandEnabled": true],
    ])
    XCTAssertEqual(osStatus.status, ElarniStatus(ELARNI_STATUS_INVALID_ARGUMENT))
    // Outgoing portable payload excludes OS-only fields while runtime() merges iOS runtime fields back.
    var fullIOS = IOSTunnelSettings.resolvedDefaults()
    fullIOS.resolveServer = true; fullIOS.hideVPNIcon = true; fullIOS.recordDiagnostics = true
    let outgoing = try fullIOS.portableSettingsPayload()
    for osKey in ["onDemandEnabled", "connectOnUntrustedWiFi", "includeAllNetworks", "protectOnFailure", "hideVPNIcon", "resolveServer", "recordDiagnostics", "inboundCredentialRef"] {
      XCTAssertNil(outgoing[osKey], "iOS portableSettingsPayload leaked OS-only key \(osKey)")
    }
    let projectedRuntime = try fullIOS.runtime()
    XCTAssertEqual(projectedRuntime.resolveServer, true)
    XCTAssertTrue(projectedRuntime.hideVPNIcon)
    XCTAssertEqual(projectedRuntime.recordDiagnostics, true)
  }

  func testIOSPersistedZeroPaddedFragmentRangesUpgradeAndInjectedDefaultsAndProbeMigration() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    _ = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)

    // 1. Previously accepted >11-byte zero-padded fragment ranges canonicalize on initial load,
    // while new saves with >11 bytes stay strictly rejected.
    var legacy = IOSTunnelSettings()
    legacy.fragmentationEnabled = true
    legacy.fragmentPackets = "00001-000010"
    legacy.fragmentLength = "000100-000200"
    legacy.fragmentInterval = "000000-000001"
    XCTAssertThrowsError(try legacy.validate(), "new saves must still enforce 11-byte limit")
    try JSONEncoder().encode(legacy).write(to: fixture.dir.appendingPathComponent("ios-settings.json"))
    var legacyPrefs = IOSPreferences(); legacyPrefs.probeMode = "activeProxy"
    try JSONEncoder().encode(legacyPrefs).write(to: fixture.dir.appendingPathComponent("ios-preferences.json"))

    let upgraded = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await upgraded.start()
    XCTAssertTrue(upgraded.loaded)
    XCTAssertNil(upgraded.storageFailure)
    XCTAssertEqual(upgraded.settings.fragmentPackets, "1-10")
    XCTAssertEqual(upgraded.settings.fragmentLength, "100-200")
    XCTAssertEqual(upgraded.settings.fragmentInterval, "0-1")
    XCTAssertEqual(upgraded.preferences.probeMode, "proxy")

    // Genuinely invalid >11-byte fragment ranges still fail startup as storage_corrupt.
    var badLegacy = IOSTunnelSettings()
    badLegacy.fragmentLength = "00001-999999"
    try JSONEncoder().encode(badLegacy).write(to: fixture.dir.appendingPathComponent("ios-settings.json"))
    let corruptModel = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await corruptModel.start()
    XCTAssertEqual(corruptModel.storageFailure?.code, "storage_corrupt")

    // 2. Fresh iOS install consumes injected Rust settingsPlan defaults while preserving local onDemandEnabled: true.
    let freshFixture = try makeStorageFixture(); defer { freshFixture.cleanup() }
    defer { IOSTunnelSettings.domainPlan = nil }
    IOSTunnelSettings.domainPlan = { payload in
      var reply = try RoutingDomainDecoder.request("settingsPlan", payload: payload)
      if payload["op"] as? String == "defaults" {
        reply["socksPort"] = 10_999
        reply["idleTimeoutSeconds"] = 900
      }
      return reply
    }
    let freshModel = IOSAppModel(storageDirectory: freshFixture.dir, userDefaults: freshFixture.defaults)
    await freshModel.start()
    XCTAssertTrue(freshModel.loaded)
    XCTAssertEqual(freshModel.settings.socksPort, 10_999)
    XCTAssertEqual(freshModel.settings.idleTimeoutSeconds, 900)
    XCTAssertTrue(freshModel.settings.onDemandEnabled)
  }

  // Real HTTP through the in-process Xray SOCKS listener proves response
  // validation, cancellation latency, and listener reuse after joined cleanup.
  func testNativeProxyTrafficValidationCancellationAndCleanup() async throws {
    let queue = DispatchQueue(label: "ios-probe-fixture")
    let parameters = NWParameters.tcp
    parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
    let server = try NWListener(using: parameters)
    let connections = ProbeConnections()
    let arrived = expectation(description: "Stalled HTTP request reached the responder")
    server.newConnectionHandler = { peer in
      connections.all.append(peer)
      peer.start(queue: queue)
      peer.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, _, _ in
        guard let data else { return }
        if String(decoding: data, as: UTF8.self).contains("/stall") { arrived.fulfill(); return }
        let body = String(decoding: data, as: UTF8.self).contains("/cdn-cgi/trace") ? "fl=29f\nip=203.0.113.7\nloc=DE\n" : "elarniOK"
        let reply = {
          peer.send(content: Data("HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)".utf8),
            completion: .contentProcessed { _ in peer.cancel() })
        }
        // A manual desktop-compatible timeout must survive the old five-second
        // operation deadline. This crosses the real Swift/Go/HTTP boundary.
        if String(decoding: data, as: UTF8.self).contains("/slow") { queue.asyncAfter(deadline: .now() + 6, execute: reply) }
        else { reply() }
      }
    }
    let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
      server.stateUpdateHandler = { state in
        switch state {
        case .ready: server.stateUpdateHandler = nil; continuation.resume(returning: server.port!.rawValue)
        case .failed(let error): server.stateUpdateHandler = nil; continuation.resume(throwing: error)
        default: break
        }
      }
      server.start(queue: queue)
    }
    defer { queue.sync { connections.all.forEach { $0.cancel() }; server.cancel() } }
    let socks = try DarwinNetworkProbe.freePort()
    let config: [String: Any] = ["log": ["loglevel": "none"],
      "dns": ["hosts": ["probe.test": "127.0.0.1"]],
      "inbounds": [["listen": "127.0.0.1", "port": socks, "protocol": "socks", "settings": ["auth": "noauth"]]],
      "outbounds": [["protocol": "freedom", "settings": ["domainStrategy": "UseIPv4"]]]]
    var request: [String: Any] = ["configJSON": try prettyJSON(config), "proxy": "socks5://127.0.0.1:\(socks)",
      "url": "http://probe.test:\(port)/ok", "method": "GET", "mode": "default", "timeout": 5,
      "expectedStatus": 200, "expectedBody": "elarniOK"]
    let model = IOSAppModel()
    let delay = try await model.nativeProbe(request)
    XCTAssertGreaterThanOrEqual(delay, 0)
    request["expectedBody"] = "incorrect"
    do { _ = try await model.nativeProbe(request); XCTFail("Wrong body must fail") }
    catch let failure as IOSProbeFailure { XCTAssertTrue(failure.receivedHTTP); XCTAssertFalse(failure.cleanupPending) }
    request["expectedBody"] = "elarniOK"
    request["url"] = "http://probe.test:\(port)/stall"
    let stalledRequest = request
    let stalled = Task { try await model.nativeProbe(stalledRequest) }
    await fulfillment(of: [arrived], timeout: 5)
    let started = ProcessInfo.processInfo.systemUptime
    stalled.cancel()
    do { _ = try await stalled.value; XCTFail("Cancelled probe must not succeed") }
    catch is CancellationError {}
    XCTAssertLessThan(ProcessInfo.processInfo.systemUptime - started, 2)
    XCTAssertFalse(model.probeQuarantined)
    request["url"] = "http://probe.test:\(port)/ok"
    let recovered = try await model.nativeProbe(request)
    XCTAssertGreaterThanOrEqual(recovered, 0)
    request["url"] = "http://probe.test:\(port)/slow"
    request["timeout"] = 7
    let slow = try await model.nativeProbe(request)
    XCTAssertGreaterThanOrEqual(slow, 5_000)
    // Check exit reads Cloudflare's trace through the server instead of comparing it.
    var trace = request
    trace["url"] = "http://probe.test:\(port)/cdn-cgi/trace"
    trace["expectedBody"] = ""
    trace["timeout"] = 5
    trace["trace"] = true
    let exit = try await model.nativeProbeReply(trace)["exit"] as? [String: Any]
    XCTAssertEqual(exit?["ip"] as? String, "203.0.113.7")
    XCTAssertEqual(exit?["country"] as? String, "DE")
  }

  // A name's country is a label and the trace is evidence, so a disagreement is said.
  func testExitCheckFlagsANameThatDisagrees() {
    let exit = ExitResult(ip: "203.0.113.7", country: "DE", revision: "r")
    XCTAssertEqual(exit.mismatch(name: "🇳🇱 Amsterdam")?.named.code, "NL")
    XCTAssertEqual(exit.mismatch(name: "🇳🇱 Amsterdam")?.exit.code, "DE")
    XCTAssertNil(exit.mismatch(name: "🇩🇪 Frankfurt"))
    XCTAssertNil(exit.mismatch(name: "Private server"))
    XCTAssertNil(exit.mismatch(name: "🇪🇺 Europe"))
    XCTAssertNil(ExitResult(ip: "203.0.113.7", country: "XX", revision: "r").mismatch(name: "🇳🇱 Amsterdam"))
    XCTAssertEqual(ExitResult(ip: "203.0.113.7", country: "T1", revision: "r").countryName, "Tor")
  }

  // Home builds its lists once per change: by subscription and country, by country alone, and
  // the favorites without groups.
  func testServerListBuildsItsThreeListsOncePerChange() {
    func node(_ id: String, _ name: String, favorite: Bool = false) -> [String: Any] { ["id": id, "name": name, "protocol": "vless", "favorite": favorite] }
    let sources = [
      ServerSubscription(raw: ["id": "s", "name": "Provider",
        "nodes": [node("a", "🇳🇱 Amsterdam"), node("b", "🇳🇱 Rotterdam", favorite: true), node("c", "🇩🇪 Berlin")]]),
      ServerSubscription(raw: ["id": "t", "name": "Travel", "nodes": [node("d", "🇳🇱 Utrecht", favorite: true), node("e", "Private server")]]),
    ]
    let cache = ServerListCache()
    var key = ServerListCache.Key(catalog: 1, filter: "all", order: "provider", favoritesFirst: true, pinned: [], latencies: [:])
    cache.update(key, subscriptions: sources, probes: [:])
    cache.update(key, subscriptions: sources, probes: [:])
    XCTAssertEqual(cache.builds, 1)
    XCTAssertEqual(cache.sources.map(\.name), ["Provider", "Travel"])
    XCTAssertEqual(cache.sources.map { $0.countries.map(\.id) }, [["s:DE", "s:NL"], ["t:NL", "t:other"]])
    XCTAssertEqual(cache.sources[0].countries[1].nodes.map(\.id), ["b", "a"])
    XCTAssertEqual(cache.visible.map(\.id), ["c", "b", "a", "d", "e"])
    XCTAssertTrue(cache.countries.isEmpty)
    key.favoritesFirst = false
    cache.update(key, subscriptions: sources, probes: [:])
    XCTAssertEqual(cache.builds, 2)
    XCTAssertEqual(cache.sources[0].countries[1].nodes.map(\.id), ["a", "b"])
    // By country: one group per country, with the servers of every subscription.
    key.filter = "country"
    cache.update(key, subscriptions: sources, probes: [:])
    XCTAssertTrue(cache.sources.isEmpty)
    XCTAssertEqual(cache.countries.map(\.id), [":DE", ":NL", ":other"])
    XCTAssertEqual(cache.countries[1].nodes.map(\.id), ["a", "b", "d"])
    key.pinned = ["t"]
    cache.update(key, subscriptions: sources, probes: [:])
    XCTAssertEqual(cache.countries[1].nodes.map(\.id), ["d", "a", "b"])
    key.filter = "all"
    cache.update(key, subscriptions: sources, probes: [:])
    XCTAssertEqual(cache.sources.map(\.name), ["Travel", "Provider"])
    // Favorites: one list, no groups.
    key.filter = "favorites"; key.pinned = []
    cache.update(key, subscriptions: sources, probes: [:])
    XCTAssertEqual(cache.visible.map(\.id), ["b", "d"])
    XCTAssertTrue(cache.sources.isEmpty && cache.countries.isEmpty)
    XCTAssertEqual(cache.builds, 6)
  }

  // A provider's message lines are shown under its subscription and are never servers: a feed of
  // messages alone keeps its header in the list by subscription and adds nothing anywhere else.
  func testServerListShowsProviderMessagesUnderTheirSubscriptionOnly() {
    let sources = [
      ServerSubscription(raw: ["id": "s", "name": "Provider", "notices": ["📊 10GB left", "Device limit reached"],
        "nodes": [["id": "a", "name": "🇩🇪 DE-1", "protocol": "vless"]]]),
      ServerSubscription(raw: ["id": "t", "name": "Ended", "notices": ["✖ Package Ended"], "nodes": [[String: Any]]()]),
      ServerSubscription(raw: ["id": "u", "name": "Empty", "nodes": [[String: Any]]()]),
    ]
    XCTAssertEqual(ServerSubscription(raw: ["id": "old"]).notices, [])
    let cache = ServerListCache()
    var key = ServerListCache.Key(catalog: 1, filter: "all", order: "provider", favoritesFirst: true, pinned: [], latencies: [:])
    cache.update(key, subscriptions: sources, probes: [:])
    XCTAssertEqual(cache.sources.map(\.name), ["Provider", "Ended"])
    XCTAssertEqual(cache.sources.map(\.notices), [["📊 10GB left", "Device limit reached"], ["✖ Package Ended"]])
    XCTAssertTrue(cache.sources[1].countries.isEmpty)
    XCTAssertEqual(cache.visible.map(\.id), ["a"])
    key.filter = "country"
    cache.update(key, subscriptions: sources, probes: [:])
    XCTAssertEqual(cache.visible.map(\.id), ["a"])
  }

  // A closed subscription or country is remembered; what a removed subscription left is not.
  func testClosedGroupsToggleAndForgetRemovedSubscriptions() throws {
    XCTAssertEqual(ServerListCache.toggled("s:NL", closed: [], subscriptions: ["s"]), ["s:NL"])
    XCTAssertEqual(ServerListCache.toggled("s", closed: ["s:NL"], subscriptions: ["s"]), ["s", "s:NL"])
    XCTAssertEqual(ServerListCache.toggled("s:NL", closed: ["s:NL", ":DE", "gone", "gone:NL"], subscriptions: ["s"]), [":DE"])
    // Preferences saved before the list remembered anything still load.
    let saved = try JSONEncoder().encode(IOSPreferences())
    XCTAssertFalse(String(decoding: saved, as: UTF8.self).contains("closedGroups"))
    XCTAssertNil(try JSONDecoder().decode(IOSPreferences.self, from: saved).closedGroups)
  }

  // Xray-core #6663: Go's HTTP/2 client gave each XHTTP upload a buffer as large as the
  // server's frames, 512 KiB against Xray, and 35 uploads got iOS extensions killed at
  // their 50 MB limit. The extension's core, with category-ads-all loaded and 40 uploads
  // open, must stay inside the 30 MiB heap it runs under.
  func testXHTTPUploadsWithAdBlockingFitTheExtensionHeap() async throws {
    let queue = DispatchQueue(label: "ios-memory-fixture")
    let parameters = NWParameters.tcp
    parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
    let sink = try NWListener(using: parameters)
    let connections = ProbeConnections()
    sink.newConnectionHandler = { peer in
      connections.all.append(peer); peer.start(queue: queue); connections.drain(peer)
    }
    let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
      sink.stateUpdateHandler = { state in
        switch state {
        case .ready: sink.stateUpdateHandler = nil; continuation.resume(returning: sink.port!.rawValue)
        case .failed(let error): sink.stateUpdateHandler = nil; continuation.resume(throwing: error)
        default: break
        }
      }
      sink.start(queue: queue)
    }
    defer { queue.sync { connections.all.forEach { $0.cancel() }; sink.cancel() } }
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("ios-memory-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    // As large as the real list: v2rayN's geosite.dat holds 68,960 domain rules in it.
    try fixtureGeosite(category: "CATEGORY-ADS-ALL", count: 68_960).write(to: directory.appendingPathComponent("geosite.dat"))
    let tls = try fixtureCertificate()
    let id = "00000000-0000-4000-8000-000000000001"
    let server = try DarwinNetworkProbe.freePort(), client = try DarwinNetworkProbe.freePort()
    // Stream-up keeps every upload's request body, and so its buffer, open.
    let xhttp: [String: Any] = ["path": "/memory", "mode": "stream-up"]
    let config: [String: Any] = ["log": ["loglevel": "none"], "env": ["xray.location.asset": directory.path],
      "inbounds": [
        ["tag": "fixture-server", "listen": "127.0.0.1", "port": server, "protocol": "vless",
         "settings": ["clients": [["id": id]], "decryption": "none"],
         "streamSettings": ["network": "xhttp", "xhttpSettings": xhttp, "security": "tls", "tlsSettings": ["certificates": [[
           "certificate": tls.certificate.components(separatedBy: "\n"), "key": tls.key.components(separatedBy: "\n")]]]]],
        ["listen": "127.0.0.1", "port": client, "protocol": "dokodemo-door",
         "settings": ["address": "127.0.0.1", "port": Int(port), "network": "tcp"]]],
      "outbounds": [
        ["protocol": "vless", "settings": ["address": "127.0.0.1", "port": server, "id": id, "encryption": "none"],
         "streamSettings": ["network": "xhttp", "xhttpSettings": xhttp, "security": "tls",
           "tlsSettings": ["pinnedPeerCertSha256": tls.pin]]],
        ["tag": "direct", "protocol": "freedom", "settings": ["finalRules": [["action": "allow", "ip": ["127.0.0.1/32"]]]]],
        ["tag": "block", "protocol": "blackhole"]],
      "routing": ["rules": [
        ["inboundTag": ["fixture-server"], "outboundTag": "direct"],
        ["domain": ["geosite:category-ads-all"], "outboundTag": "block"]]]]
    _ = try NativeAPI.invoke("setMemoryLimit", ["bytes": TunnelRuntimeSettings.defaults.memoryLimitBytes])
    _ = try NativeAPI.invoke("runXrayFromJson", ["configJSON": try prettyJSON(config)])
    defer { _ = try? NativeAPI.invoke("stopXray") }
    // The iOS core collects every second, so two seconds of samples see its settled heap.
    func peakHeap() async throws -> Int {
      var peak = 0
      let end = ProcessInfo.processInfo.systemUptime + 2
      while ProcessInfo.processInfo.systemUptime < end {
        peak = max(peak, try NativeAPI.invoke("getRuntimeMetrics")["heapAllocBytes"] as? Int ?? 0)
        try await Task.sleep(for: .milliseconds(20))
      }
      return peak
    }
    let idle = try await peakHeap()
    let chunk = Data(count: 64 * 1024)
    let uploads = (0..<40).map { _ in NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: UInt16(client))!, using: .tcp) }
    defer { uploads.forEach { $0.cancel() } }
    for upload in uploads { upload.start(queue: queue); upload.send(content: chunk, completion: .idempotent) }
    let started = ProcessInfo.processInfo.systemUptime
    while queue.sync(execute: { connections.received }) < uploads.count * chunk.count && ProcessInfo.processInfo.systemUptime - started < 10 {
      try await Task.sleep(for: .milliseconds(20))
    }
    XCTAssertEqual(queue.sync { connections.received }, uploads.count * chunk.count)
    let open = try await peakHeap()
    print("iOS XHTTP heap: idle \(idle) B, with \(uploads.count) uploads \(open) B")
    XCTAssertLessThan(open, TunnelRuntimeSettings.defaults.memoryLimitBytes)
    // This core runs both ends of each upload: about 140 KB together, and 650 KB when
    // the client sizes its buffer by the server's frames.
    XCTAssertLessThan(open - idle, uploads.count * 256 * 1024, "an open upload holds more than 256 KiB")
  }

  // The extension holds a backup under other rules as a tunnel of its own: its route model goes into the compile
  // request and its rules and DNS into the core. This is that path as the extension walks it (route models read
  // from their files, Swift -> Rust -> Go), with what it costs in this process's footprint and the core's heap.
  // The numbers decided how many bytes a plan's own rules and its backups under other rules may weigh together on
  // the iPhone (TunnelFailover.maxBytes): by itself the test holds a plan of that weight to what they promise.
  func testCoreRuleSetsMemoryMeasurement() async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("ios-rule-sets-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    // As large as the real list: v2rayN's geosite.dat holds 68,960 domain rules in it.
    try fixtureGeosite(category: "CATEGORY-ADS-ALL", count: 68_960).write(to: directory.appendingPathComponent("geosite.dat"))
    let id = "00000000-0000-4000-8000-000000000001"
    func server(_ index: Int) -> [String: Any] {
      ["outbounds": [["protocol": "vless", "settings": ["vnext": [["address": "127.0.0.1", "port": 20000 + index,
        "users": [["id": id, "encryption": "none"]]]]], "streamSettings": ["network": "tcp", "security": "none"]]]]
    }
    // A route model of about `bytes` of names no other model has (rule sets with the same rules are one), or one
    // that reads the geofile's list.
    func model(_ index: Int, bytes: Int, geofile: Bool) throws -> URL {
      let url = directory.appendingPathComponent("route-model-\(index)-\(bytes)-\(geofile).json")
      if FileManager.default.fileExists(atPath: url.path) { return url }
      try autoreleasepool {
        // A name with its quotes and comma, until a third of the bytes is written.
        func names(_ kind: String) -> [String] {
          var names: [String] = [], written = 0
          while written < bytes / 3 {
            names.append("full:h\(names.count).\(kind)\(index).example")
            written += names[names.count - 1].utf8.count + 3
          }
          return names
        }
        var rules: [[String: Any]] = [["action": "direct", "domains": [String](), "ips": ["10.\(index).0.0/16"]]]
        if geofile {
          rules.append(["action": "block", "domains": ["geosite:category-ads-all"], "ips": [String]()])
        } else if bytes > 0 {
          rules.append(["action": "direct", "domains": names("d"), "ips": [String]()])
          rules.append(["action": "block", "domains": names("b"), "ips": [String]()])
          rules.append(["action": "proxy", "domains": names("p"), "ips": [String]()])
        }
        try JSONSerialization.data(withJSONObject: ["rules": rules, "dnsServers": ["192.0.2.\(53 + index)"],
          "staticHosts": [String: String](), "fallbackAction": "proxy"]).write(to: url)
      }
      return url
    }
    let settings = IOSTunnelSettings()
    let runtimeBase = settings.compilerRuntime
    let socks = try DarwinNetworkProbe.freePort()
    func heap() throws -> (alloc: Int, sys: Int) {
      let metrics = try NativeAPI.invoke("getRuntimeMetrics")
      return (metrics["heapAllocBytes"] as? Int ?? 0, metrics["heapSysBytes"] as? Int ?? 0)
    }
    // As the extension prepares a start: the models from their files, one compile, the addresses written in.
    func prepare(backups: Int, bytes: Int, geofile: Bool) throws -> (config: String, failover: [String: Any]?, request: Int, sets: Int, leftOut: [String]) {
      let routed = bytes > 0 || geofile
      var runtime = runtimeBase
      var candidates: [[String: Any]] = []
      for index in 0..<backups {
        var candidate: [String: Any] = ["server": server(index + 1), "sameGeofiles": true]
        if routed {
          candidate["routes"] = try JSONSerialization.jsonObject(with: Data(contentsOf: model(index + 1, bytes: bytes, geofile: geofile)))
        }
        candidates.append(candidate)
      }
      if !candidates.isEmpty { runtime["failoverCandidates"] = candidates }
      var payload: [String: Any] = ["profile": server(0), "socksPort": socks, "packetBackend": "nativeTun2Proxy", "tunMtu": 1500,
        "runtime": runtime]
      if routed { payload["routes"] = try JSONSerialization.jsonObject(with: Data(contentsOf: model(0, bytes: bytes, geofile: geofile))) }
      let request = try JSONSerialization.data(withJSONObject: payload).count
      let compiled = try RoutingDomainDecoder.request("compileProfile", payload: payload)
      let text = try XCTUnwrap(compiled["configUtf8"] as? String)
      let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
      let written = try RoutingDomainDecoder.request("prepareConfig", payload: ["config": object, "resolved": [String: String](),
        "unavailable": [String](), "pin": false, "pinHosts": [String]()])
      var config = try XCTUnwrap(written["config"] as? [String: Any])
      var environment = config["env"] as? [String: Any] ?? [:]
      environment["xray.location.asset"] = directory.path
      config["env"] = environment
      let sets = ((config["elarniRuleSets"] as? [String: Any])?["sets"] as? [[String: Any]])?.count ?? 0
      let left = (compiled["failoverLeftOut"] as? [[String: Any]] ?? []).map { "\($0["reason"] ?? "?")" }
      var spec: [String: Any]?
      if let failover = compiled["failover"] as? [String: Any], let balancer = failover["balancer"] as? String,
         let members = (failover["members"] as? [[String: Any]])?.compactMap({ $0["tag"] as? String }), members.count > 1 {
        spec = ["balancer": balancer, "members": members, "targets": [["url": "http://127.0.0.1:9/"]]]
      }
      return (String(decoding: try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys]), as: UTF8.self), spec, request, sets, left)
    }
    // The iOS core collects every second, so two seconds of samples see its settled heap.
    func settle() async throws -> (footprint: Int, live: Int, heap: Int, sys: Int) {
      var live = Int.max, peak = 0, sys = 0
      let end = ProcessInfo.processInfo.systemUptime + 3
      while ProcessInfo.processInfo.systemUptime < end {
        let now = try heap()
        live = min(live, now.alloc); peak = max(peak, now.alloc); sys = now.sys
        try await Task.sleep(for: .milliseconds(20))
      }
      return (processFootprint(), live, peak, sys)
    }
    func megabytes(_ bytes: Int) -> String { String(format: "%.1f", Double(bytes) / 1_048_576) }
    // ELARNI_RULE_SETS_LIMIT_MB measures under another limit of the core's memory than the extension's, as the
    // other platforms' cores run: 0 is none.
    let megabyteLimit = ProcessInfo.processInfo.environment["ELARNI_RULE_SETS_LIMIT_MB"].flatMap(Int.init)
    let coreLimit = megabyteLimit.map { $0 == 0 ? Int(Int64.max) : $0 * 1_048_576 } ?? TunnelRuntimeSettings.defaults.memoryLimitBytes
    _ = try NativeAPI.invoke("setMemoryLimit", ["bytes": coreLimit])
    defer { _ = try? NativeAPI.invoke("stopXray") }
    let clock = ContinuousClock()
    func milliseconds(_ since: ContinuousClock.Instant) -> String {
      let elapsed = clock.now - since
      return "\(elapsed.components.seconds * 1000 + elapsed.components.attoseconds / 1_000_000_000_000_000)"
    }
    // A case is "backups,KiB of each server's route model,whether the rules read the geofile's list instead". Each
    // is measured in a process of its own (ELARNI_RULE_SETS_CASES names it): what one leaves mapped the next would
    // count as its own.
    // By itself: a plan of the budget's weight, as three route models of the same size.
    let measured = ProcessInfo.processInfo.environment["ELARNI_RULE_SETS_CASES"]
    let named = measured ?? "2,\(TunnelFailover.maxBytes / 3 / 1024),false"
    let cases: [(Int, Int, Bool)] = named.split(separator: ";").compactMap { text in
      let parts = text.split(separator: ",").map(String.init)
      guard parts.count == 3, let backups = Int(parts[0]), let kilobytes = Int(parts[1]) else { return nil }
      return (backups, kilobytes, parts[2] == "true")
    }
    let base = processFootprint()
    let report = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-rule-sets-memory.txt")
    var lines: [String] = []
    for (backups, kilobytes, geofile) in cases {
      let bytes = kilobytes * 1024
      for index in 0...backups where bytes > 0 || geofile { _ = try model(index, bytes: bytes, geofile: geofile) }
      var sampler = FootprintPeak()
      var began = clock.now
      let prepared = try autoreleasepool { try prepare(backups: backups, bytes: bytes, geofile: geofile) }
      let prepareTime = milliseconds(began)
      let preparePeak = sampler.stop() - base
      sampler = FootprintPeak()
      var request: [String: Any] = ["configJSON": prepared.config]
      if let failover = prepared.failover { request["failover"] = failover }
      began = clock.now
      try coreCall("runXrayFromJson", request)
      let startTime = milliseconds(began)
      let startPeak = sampler.stop() - base
      let settled = try await settle()
      // A live switch prepares the next configuration while this core still runs, then starts it in its place.
      sampler = FootprintPeak()
      let next = try autoreleasepool { try prepare(backups: backups, bytes: bytes, geofile: geofile) }
      let againPeak = sampler.stop() - base
      sampler = FootprintPeak()
      began = clock.now
      try coreCall("stopXray", [:])
      var again: [String: Any] = ["configJSON": next.config]
      if let failover = next.failover { again["failover"] = failover }
      try coreCall("runXrayFromJson", again)
      let switchTime = milliseconds(began)
      let switchPeak = sampler.stop() - base
      let switched = try await settle()
      try coreCall("stopXray", [:])
      XCTAssertTrue(backups == 0 || prepared.failover != nil || !prepared.leftOut.isEmpty, "\(backups) backups left no trace in the compile")
      if measured == nil {
        let limit = TunnelRuntimeSettings.defaults.memoryLimitBytes
        XCTAssertEqual(prepared.sets, backups, "the backups are not rule sets of the core: \(prepared.leftOut)")
        XCTAssertGreaterThan(prepared.request, TunnelFailover.maxBytes * 9 / 10, "the request is lighter than the budget")
        // The core's heap stays in the half of its limit, and the worst moment within the limit, which is itself
        // 30 of the extension's 50 MB.
        XCTAssertLessThan(max(settled.live, switched.live), limit / 2, "the core's settled heap")
        XCTAssertLessThan(max(preparePeak, startPeak, againPeak, switchPeak), limit, "the footprint at its worst moment")
      }
      let inputs: [String] = ["\(backups)", "\(kilobytes)", "\(geofile)", megabytes(prepared.request), megabytes(prepared.config.utf8.count),
        "\(prepared.sets)", "\(prepared.leftOut)"]
      let costs: [String] = [megabytes(preparePeak), megabytes(startPeak), megabytes(settled.footprint - base), megabytes(againPeak),
        megabytes(switchPeak), megabytes(switched.footprint - base), megabytes(settled.live), megabytes(settled.heap),
        megabytes(settled.sys), megabytes(switched.live), megabytes(switched.sys)]
      lines.append(inputs.joined(separator: " ") + " | " + costs.joined(separator: " ") + " | " + [prepareTime, startTime, switchTime].joined(separator: " "))
    }
    // backups modelKiB geofile requestMiB configMiB sets leftOut | footprint peaks over the one before any core, MiB:
    // prepare start settled prepareAgain switch switched | Go heap, MiB: live peak sys, after the switch live sys |
    // milliseconds: prepare (compile and the core's check), the core's start, stop and start
    let text = lines.map { $0 + "\n" }.joined()
    if let file = try? FileHandle(forWritingTo: report) {
      defer { try? file.close() }
      _ = try file.seekToEnd()
      try file.write(contentsOf: Data(text.utf8))
    } else {
      try text.write(to: report, atomically: true, encoding: .utf8)
    }
    print("iOS rule sets memory:\n" + lines.joined(separator: "\n"))
  }

  // Production catalog/model -> native cores -> delayed HTTP responder. A
  // single native probe cannot expose serial model scheduling or blocked updates.
  func testManualProbesRunTogetherAndPublishBeforeSlowPeer() async throws {
    let queue = DispatchQueue(label: "ios-parallel-model-fixture")
    let parameters = NWParameters.tcp
    parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
    let server = try NWListener(using: parameters)
    let connections = ProbeConnections()
    server.newConnectionHandler = { peer in
      connections.all.append(peer); peer.start(queue: queue)
      peer.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, _, _ in
        guard data != nil else { return }
        connections.waiting.append(peer)
        guard connections.waiting.count == 26 else { return }
        for (index, connection) in connections.waiting.enumerated() {
          queue.asyncAfter(deadline: .now() + (index == 25 ? 1.0 : 0.2)) {
            connection.send(content: Data("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nelarniOK".utf8),
              completion: .contentProcessed { _ in connection.cancel() })
          }
        }
      }
    }
    let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
      server.stateUpdateHandler = { state in
        switch state {
        case .ready: server.stateUpdateHandler = nil; continuation.resume(returning: server.port!.rawValue)
        case .failed(let error): server.stateUpdateHandler = nil; continuation.resume(throwing: error)
        default: break
        }
      }
      server.start(queue: queue)
    }
    defer { queue.sync { connections.all.forEach { $0.cancel() }; server.cancel() } }
    // A local group keeps each server once, so each test server has its own port.
    var upstreams = Set<Int>()
    while upstreams.count < 26 { upstreams.insert(try DarwinNetworkProbe.freePort()) }
    _ = try NativeAPI.invoke("runXrayFromJson", ["configJSON": try prettyJSON([
      "log": ["loglevel": "none"],
      "inbounds": upstreams.map { ["listen": "127.0.0.1", "port": $0, "protocol": "socks", "settings": ["auth": "noauth"]] as [String: Any] },
      "outbounds": [["protocol": "freedom"]]])])
    defer { _ = try? NativeAPI.invoke("stopXray") }
    let model = IOSAppModel()
    await model.start()
    // All 26 mock servers bind 127.0.0.1 on the simulator (the only unprivileged IPv4 loopback address);
    // give each fixture node its own host pacing key so ProbeLanes treats them as 26 distinct upstream hosts.
    let imported = try await importLocal(model, upstreams.enumerated().map { "socks://127.0.0.1:\($1)#Germany%20Parallel%20\($0)" }.joined(separator: "\n")).nodes
    let values = imported.enumerated().map { index, node in
      var raw = node.raw
      raw["probeKeys"] = ["parallel-fixture-host-\(index)"]
      return ServerNode(raw: raw, subscriptionID: node.subscriptionID)
    }
    XCTAssertEqual(values.count, 26)
    let previous = model.preferences
    defer { model.cancelTests(); try? model.savePreferences(previous) }
    var preferences = previous
    preferences.probeMode = "proxy"; preferences.probeURL = "http://127.0.0.1:\(port)/parallel"
    preferences.probeExpectedStatus = 200; preferences.probeExpectedBody = "elarniOK"
    try model.savePreferences(preferences)
    let started = ProcessInfo.processInfo.systemUptime
    model.testServers(values)
    while model.probes.count < 25 && ProcessInfo.processInfo.systemUptime - started < 3 {
      try await Task.sleep(for: .milliseconds(10))
    }
    XCTAssertEqual(model.probes.count, 25)
    XCTAssertEqual(model.testingIDs.count, 1)
    while model.busy && ProcessInfo.processInfo.systemUptime - started < 4 {
      try await Task.sleep(for: .milliseconds(10))
    }
    let elapsed = ProcessInfo.processInfo.systemUptime - started
    print("iOS 26 manual proxy probes: \(elapsed)s")
    XCTAssertLessThan(elapsed, 2.5)
    XCTAssertTrue(model.testingIDs.isEmpty)
    XCTAssertEqual(model.probes.count, 26)
    XCTAssertTrue(values.allSatisfy { model.probes[$0.id]?.milliseconds != nil })
    if let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene {
      let previousWindow = scene.windows.first(where: \.isKeyWindow)
      let window = UIWindow(windowScene: scene)
      for (name, scheme) in [("Light", ColorScheme.light), ("Dark", ColorScheme.dark)] {
        window.rootViewController = UIHostingController(rootView: NavigationStack { HomeView() }
          .environment(model).preferredColorScheme(scheme))
        window.makeKeyAndVisible()
        try await Task.sleep(for: .milliseconds(200))
        window.layoutIfNeeded()
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
        let attachment = XCTAttachment(image: image)
        attachment.name = "Parallel ping \(name)"; attachment.lifetime = .keepAlways; add(attachment)
      }
      window.isHidden = true; previousWindow?.makeKeyAndVisible()
    } else { XCTFail("No real application window for badge captures") }
    let completedDates = model.probes.mapValues(\.date)
    model.testServers(values)
    let arrivalsStarted = ProcessInfo.processInfo.systemUptime
    while queue.sync(execute: { connections.waiting.count }) < 52 && ProcessInfo.processInfo.systemUptime - arrivalsStarted < 3 {
      try await Task.sleep(for: .milliseconds(10))
    }
    XCTAssertEqual(queue.sync { connections.waiting.count }, 52)
    let cancelledAt = ProcessInfo.processInfo.systemUptime
    model.cancelTests()
    while model.busy && ProcessInfo.processInfo.systemUptime - cancelledAt < 2 {
      try await Task.sleep(for: .milliseconds(10))
    }
    XCTAssertFalse(model.busy)
    XCTAssertTrue(model.testingIDs.isEmpty)
    XCTAssertEqual(model.probes.mapValues(\.date), completedDates)
    XCTAssertFalse(model.probeQuarantined)
    for source in model.subscriptions where source.nodes.contains(where: { values.map(\.id).contains($0.id) }) {
      try await model.delete(source)
    }
  }

  // The simulator has no VPN, so a fixture tunnel replies as the provider does.
  // A refused switch leaves the previous plan running and saved: restoring it
  // again is a second switch, and a pending recovery blocks the next change.
  // The level reaches the extension through the shared folder. A running extension serves its own lines;
  // while it does not run, the app shows the ones it kept when it stopped.
  func testCoreLogLevelAndLinesComeFromTheExtension() async throws {
    let model = IOSAppModel()
    await model.start()
    let logs = try XCTUnwrap(model.logsDirectory)
    try? FileManager.default.removeItem(at: logs)
    defer { try? FileManager.default.removeItem(at: logs) }
    XCTAssertEqual(model.logLevel, "warning")
    XCTAssertThrowsError(try model.setLogLevel("loud"))
    try model.setLogLevel("debug")
    XCTAssertEqual(model.logLevel, "debug")
    XCTAssertEqual(try String(contentsOf: logs.appendingPathComponent("level"), encoding: .utf8), "debug")

    let tunnel = FixtureTunnel(plan: Data("{}".utf8))
    model.vpn.manager = tunnel
    defer { model.vpn.manager = nil }
    try await model.vpn.refreshProvider()
    let liveReply = await model.readLogs(after: 4)
    let live = try XCTUnwrap(liveReply)
    XCTAssertEqual(tunnel.session.logReads, [4])
    XCTAssertEqual((live["entries"] as? [[String: Any]])?.compactMap { $0["seq"] as? Int }, [5])

    tunnel.session.fixtureStatus = .disconnected
    try await model.vpn.refreshProvider()
    let emptyReply = await model.readLogs(after: 0)
    let empty = try XCTUnwrap(emptyReply)
    XCTAssertEqual((empty["entries"] as? [Any])?.count, 0)
    let kept: [String: Any] = ["level": "warning", "last": 3, "entries": [1, 2, 3].map {
      ["seq": $0, "time": 1_700_000_000_000, "level": "warning", "text": "line \($0)"] as [String: Any] }]
    try JSONSerialization.data(withJSONObject: kept).write(to: logs.appendingPathComponent("last.json"))
    let stoppedReply = await model.readLogs(after: 1)
    let stopped = try XCTUnwrap(stoppedReply)
    XCTAssertEqual(tunnel.session.logReads, [4])
    XCTAssertEqual(stopped["last"] as? Int, 3)
    XCTAssertEqual((stopped["entries"] as? [[String: Any]])?.compactMap { $0["seq"] as? Int }, [2, 3])
  }

  func testRefusedSwitchKeepsPreviousPlanWithoutRestoreOrRecovery() async throws {
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Switch%20First\nsocks://127.0.0.1:1081#Switch%20Second")
    XCTAssertEqual(group.nodes.count, 2)
    let first = try XCTUnwrap(group.nodes.first), second = try XCTUnwrap(group.nodes.last)
    try await model.select(first)
    let tunnel = FixtureTunnel(plan: try await model.makePlan(nodeID: first.id))
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    XCTAssertTrue(model.vpn.connected)
    let previous = try XCTUnwrap(model.vpn.savedPlan)
    let candidate = try await model.makePlan(nodeID: second.id)
    let unrestored: [(String, Error)] = [("quarantined", AutomationFailure.quarantine), ("restore_failed", IOSAppError.switchRestoreFailed)]
    for (code, expected) in unrestored {
      tunnel.session.reply = code
      do { try await model.vpn.switchPlan(candidate); XCTFail("\(code) switched") }
      catch { XCTAssertEqual(String(reflecting: error), String(reflecting: expected), code) }
    }
    let refused: [(String, Error)] = [("restored", IOSAppError.switchFailed), ("rejected", IOSAppError.switchFailed),
      ("missing_credentials", AutomationFailure.missingCredentials),
      ("invalid_configuration", AutomationFailure.invalidConfiguration),
      ("resolution_failed", IOSAppError.serverUnresolvable)]
    for (code, expected) in refused {
      tunnel.session.reply = code
      tunnel.session.switches = 0
      do { try await model.select(second); XCTFail("\(code) selected the new server") }
      catch { XCTAssertEqual(String(reflecting: error), String(reflecting: expected), code) }
      model.reload()
      XCTAssertEqual(tunnel.session.switches, 1, code)
      XCTAssertEqual(model.selectedID, first.id, code)
      XCTAssertEqual(model.vpn.savedPlan, previous, code)
    }
    // A catalog change whose plan differs from the saved one switches live the same way.
    var stale = try XCTUnwrap(JSONSerialization.jsonObject(with: previous) as? [String: Any])
    stale["dnsServers"] = ["198.18.0.1"]
    let stalePlan = try JSONSerialization.data(withJSONObject: stale, options: [.sortedKeys])
    tunnel.setPlan(stalePlan)
    tunnel.session.reply = "restored"
    tunnel.session.switches = 0
    do { try await model.setIP(second, value: "ipv4"); XCTFail("A refused switch published the change") }
    catch { XCTAssertEqual(error as? IOSAppError, .switchFailed) }
    XCTAssertEqual(tunnel.session.switches, 1)
    XCTAssertEqual(model.vpn.savedPlan, stalePlan)
    tunnel.session.reply = "switched"
    tunnel.session.switches = 0
    do { try await model.select(second) } catch { XCTFail("A refused switch blocked the next change: \(error)") }
    XCTAssertEqual(model.selectedID, second.id)
    XCTAssertEqual(tunnel.session.switches, 1)
    model.vpn.manager = nil
    try await model.delete(group)
  }

#if targetEnvironment(simulator)
  func testLostBridgeRestartsProviderAtMostTwiceInTenMinutes() async throws {
    let model = IOSAppModel()
    await model.start()
    let previousPrefs = model.preferences
    let previousSettings = model.settings
    model.resetBridgeRestarts()
    defer {
      model.resetBridgeRestarts()
      try? model.savePreferences(previousPrefs)
      model.vpn.allowSimulatorConnect = false
      model.vpn.manager = nil
    }
    var noKillSwitch = previousSettings
    noKillSwitch.includeAllNetworks = false
    if noKillSwitch != model.settings { try await model.saveSettings(noKillSwitch) }
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Bridge%20A")
    let first = try XCTUnwrap(group.nodes.first)
    try await model.select(first)
    let tunnel = FixtureTunnel(plan: try await model.makePlan(nodeID: first.id))
    model.vpn.manager = tunnel
    model.vpn.allowSimulatorConnect = true
    // Establish connected intent without triggering iOS's interactive notification-permission prompt.
    let established = await model.perform(intent: .connected) { try await model.vpn.refreshProvider() }
    XCTAssertTrue(established)
    XCTAssertTrue(model.vpn.providerReady)

    func loseBridge() async throws {
      tunnel.session.fixtureStatus = .reasserting
      tunnel.session.providerState = "protectedFailure"
      tunnel.session.bridgeLost = true
      try await model.vpn.refreshProvider()
      XCTAssertTrue(model.vpn.bridgeLost)
      XCTAssertTrue(model.vpn.failed)
    }

    // Kill switch (`includeAllNetworks`) enabled: must NOT stop the failed provider or drop routes.
    var killSwitch = model.settings
    killSwitch.includeAllNetworks = true
    try await model.saveSettings(killSwitch)
    let ksStarts = tunnel.session.starts
    let ksStops = tunnel.session.stops
    try await loseBridge()
    await model.restartLostBridgeIfNeeded(requireForeground: false)
    XCTAssertEqual(tunnel.session.starts, ksStarts, "automatic bridge restart tore down kill switch")
    XCTAssertEqual(tunnel.session.stops, ksStops)
    XCTAssertTrue(model.vpn.bridgeLost)
    tunnel.session.bridgeLost = false
    tunnel.session.providerState = "connected"
    tunnel.session.fixtureStatus = .connected
    try await model.vpn.refreshProvider()
    try await model.saveSettings(noKillSwitch)
    let baseStarts = tunnel.session.starts
    let baseStops = tunnel.session.stops

    // Recovery off: restarts provider in full twice, then stops at the ten-minute bound.
    try await loseBridge()
    await model.restartLostBridgeIfNeeded(requireForeground: false)
    XCTAssertEqual(tunnel.session.starts, baseStarts + 1)
    XCTAssertEqual(tunnel.session.stops, baseStops + 1)
    XCTAssertTrue(model.vpn.providerReady)

    try await loseBridge()
    await model.restartLostBridgeIfNeeded(requireForeground: false)
    XCTAssertEqual(tunnel.session.starts, baseStarts + 2)
    XCTAssertEqual(tunnel.session.stops, baseStops + 2)
    XCTAssertTrue(model.vpn.providerReady)

    try await loseBridge()
    await model.restartLostBridgeIfNeeded(requireForeground: false)
    XCTAssertEqual(tunnel.session.starts, baseStarts + 2, "third bridge loss within ten minutes must not restart")
    XCTAssertTrue(model.vpn.bridgeLost)

    // Relaunching the app preserves the persisted ten-minute budget and still refuses a third restart.
    let relaunched = IOSAppModel()
    await relaunched.start()
    relaunched.vpn.manager = tunnel
    relaunched.vpn.allowSimulatorConnect = true
    try await relaunched.vpn.refreshProvider()
    await relaunched.restartLostBridgeIfNeeded(requireForeground: false)
    XCTAssertEqual(tunnel.session.starts, baseStarts + 2, "relaunched app bypassed persisted bridge-restart budget")
    relaunched.vpn.allowSimulatorConnect = false
    relaunched.vpn.manager = nil

    // Recovery on (fixed policy, kill switch off): still performs bounded full restarts, and ignores quarantine.
    model.resetBridgeRestarts()
    var enabled = model.preferences
    enabled.automation = AutomationConfiguration(enabled: true, policy: .fixed, subscriptionID: group.id,
      nodeIDs: [first.id], targets: [.init(id: "a", url: "https://a.invalid/204", expectedStatus: 204, expectedBody: "")])
    try model.savePreferences(enabled)
    await model.restartLostBridgeIfNeeded(requireForeground: false)
    XCTAssertEqual(tunnel.session.starts, baseStarts + 3)
    XCTAssertTrue(model.vpn.providerReady)

    // True quarantine (unconfirmed cleanup) is never restarted as a bridge loss.
    tunnel.session.fixtureStatus = .reasserting
    tunnel.session.providerState = "quarantinedFailClosed"
    tunnel.session.bridgeLost = true
    try await model.vpn.refreshProvider()
    XCTAssertFalse(model.vpn.bridgeLost)
    XCTAssertTrue(model.vpn.failed)
    await model.restartLostBridgeIfNeeded(requireForeground: false)
    XCTAssertEqual(tunnel.session.starts, baseStarts + 3)

    await model.disconnect()
    model.vpn.manager = nil
    if previousSettings != model.settings { try await model.saveSettings(previousSettings) }
    try await model.delete(group)
  }

  func testSwitchInterruptedByBridgeLossRecoversWithFullRestartAndReconciles() async throws {
    let model = IOSAppModel()
    await model.start()
    let previousPrefs = model.preferences
    let previousSettings = model.settings
    model.resetBridgeRestarts()
    defer {
      model.resetBridgeRestarts()
      try? model.savePreferences(previousPrefs)
      model.vpn.allowSimulatorConnect = false
      model.vpn.manager = nil
    }
    var noKillSwitch = previousSettings
    noKillSwitch.includeAllNetworks = false
    if noKillSwitch != model.settings { try await model.saveSettings(noKillSwitch) }
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Bridge%20First\nsocks://127.0.0.1:1081#Bridge%20Second")
    let first = try XCTUnwrap(group.nodes.first), second = try XCTUnwrap(group.nodes.last)
    try await model.select(first)
    let firstPlan = try await model.makePlan(nodeID: first.id)
    let tunnel = FixtureTunnel(plan: firstPlan)
    model.vpn.manager = tunnel
    model.vpn.allowSimulatorConnect = true
    let established = await model.perform(intent: .connected) { try await model.vpn.refreshProvider() }
    XCTAssertTrue(established)

    // 1. Manual select interrupted by bridge loss recovers via full provider restart to the intended plan.
    tunnel.session.switchBridgeLost = true
    try await model.select(second)
    XCTAssertEqual(model.selectedID, second.id)
    XCTAssertEqual(tunnel.session.switches, 1)
    XCTAssertEqual(tunnel.session.stops, 1)
    XCTAssertEqual(tunnel.session.starts, 1)
    XCTAssertTrue(model.vpn.providerReady)
    // Switch back to `first` cleanly.
    try await model.select(first)
    XCTAssertEqual(model.selectedID, first.id)

    // 2. replaceAutomatically with `includeAllNetworks: true` (kill switch) must NOT tear down the
    // failed provider on mid-switch bridge loss; it keeps routes blocking and leaves reconciliation pending.
    var recovery = model.preferences
    recovery.automation = AutomationConfiguration(enabled: true, policy: .orderedFallback, subscriptionID: group.id,
      nodeIDs: [first.id, second.id],
      targets: [.init(id: "a", url: "https://a.invalid/204", expectedStatus: 204, expectedBody: ""),
                .init(id: "b", url: "https://b.invalid/204", expectedStatus: 204, expectedBody: "")])
    try model.savePreferences(recovery)
    var strict = previousSettings
    strict.includeAllNetworks = true
    strict.excludedRoutes = []
    strict.includedRoutes = ["0.0.0.0/0", "::/0"]
    if strict != model.settings { try await model.saveSettings(strict) }
    model.resetBridgeRestarts()
    let startsBefore = tunnel.session.starts
    let stopsBefore = tunnel.session.stops
    tunnel.session.switchBridgeLost = true
    do {
      try await model.replaceAutomatically(second)
      XCTFail("bridge-lost candidate under kill switch succeeded")
    } catch {
      XCTAssertEqual(error as? AutomationFailure, .providerFailure)
    }
    XCTAssertEqual(model.selectedID, first.id)
    XCTAssertEqual(tunnel.session.starts, startsBefore, "replaceAutomatically restarted under kill switch")
    XCTAssertEqual(tunnel.session.stops, stopsBefore)
    XCTAssertEqual(tunnel.session.fixtureStatus, .reasserting)
    XCTAssertEqual(model.store?.runtimeReconciliationRequired, true, "mid-switch bridgeLost cleared reconciliation")
    try model.store?.finishRuntimeReconciliation()

    // 2b. Non-live automatic replacePlan under `includeAllNetworks: true` must refuse BEFORE
    // calling disconnect(), both when bridgeLost == true and when healthy (unsupportedPolicy).
    let secondPlan = try await model.makePlan(nodeID: second.id)
    var nonLiveObject = try XCTUnwrap(JSONSerialization.jsonObject(with: secondPlan) as? [String: Any])
    nonLiveObject["mtu"] = 1400
    let nonLivePlan = try JSONSerialization.data(withJSONObject: nonLiveObject)
    XCTAssertFalse(IOSVPNController.canSwitchLive(from: model.vpn.savedPlan, to: nonLivePlan))
    do {
      try await model.vpn.replacePlan(nonLivePlan, settings: strict, automatic: true, allowBridgeRestart: { false })
      XCTFail("non-live automatic replacePlan bypassed kill switch on bridgeLost")
    } catch {
      XCTAssertEqual(error as? IOSAppError, .bridgeLost)
    }
    XCTAssertEqual(tunnel.session.starts, startsBefore)
    XCTAssertEqual(tunnel.session.stops, stopsBefore)
    tunnel.session.bridgeLost = false
    tunnel.session.providerState = "connected"
    tunnel.session.fixtureStatus = .connected
    try await model.vpn.refreshProvider()
    do {
      try await model.vpn.replacePlan(nonLivePlan, settings: strict, automatic: true, allowBridgeRestart: { false })
      XCTFail("non-live automatic replacePlan bypassed kill switch when healthy")
    } catch {
      XCTAssertEqual(error as? AutomationFailure, .unsupportedPolicy)
    }
    XCTAssertEqual(tunnel.session.starts, startsBefore)
    XCTAssertEqual(tunnel.session.stops, stopsBefore)
    XCTAssertTrue(IOSVPNController.keptPreviousPlan(AutomationFailure.unsupportedPolicy))

    // 2c. Failed state query during non-live automatic replacePlan (with kill switch OFF)
    // aborts BEFORE consulting allowBridgeRestart() (even when budget remains) or disconnecting,
    // and preserves CancellationError.
    try await model.saveSettings(noKillSwitch)
    let startsBefore2c = tunnel.session.starts
    let stopsBefore2c = tunnel.session.stops
    tunnel.session.bridgeLost = true
    tunnel.session.providerState = "protectedFailure"
    tunnel.session.fixtureStatus = .connected
    try await model.vpn.refreshProvider()
    XCTAssertTrue(model.vpn.bridgeLost)
    tunnel.session.failStateQuery = true
    var consultedBudget = false
    do {
      try await model.vpn.replacePlan(nonLivePlan, settings: noKillSwitch, automatic: true, allowBridgeRestart: {
        consultedBudget = true; return true
      })
      XCTFail("replacePlan consumed budget or disconnected when refreshProvider failed")
    } catch {
      XCTAssertEqual(error as? IOSAppError, .bridgeLost)
    }
    XCTAssertFalse(consultedBudget, "replacePlan consumed restart budget after failed state query")
    XCTAssertEqual(tunnel.session.starts, startsBefore2c)
    XCTAssertEqual(tunnel.session.stops, stopsBefore2c)
    tunnel.session.failStateQuery = false
    tunnel.session.bridgeLost = false
    tunnel.session.providerState = "connected"
    try await model.vpn.refreshProvider()
    XCTAssertFalse(model.vpn.bridgeLost)
    tunnel.session.failStateQuery = true
    do {
      try await model.vpn.replacePlan(nonLivePlan, settings: noKillSwitch, automatic: true, allowBridgeRestart: { true })
      XCTFail("replacePlan proceeded automatically when refreshProvider failed")
    } catch {
      XCTAssertEqual(error as? AutomationFailure, .indeterminate)
    }
    tunnel.session.failStateQuery = false
    XCTAssertEqual(tunnel.session.starts, startsBefore2c)
    XCTAssertEqual(tunnel.session.stops, stopsBefore2c)

    // 2d. Live switch followed by a keptPreviousPlan error (unsupportedPolicy) from activeHealth
    // MUST roll back the provider (keptPreviousPlan shortcut applies only to refusals from replacePlan).
    let switchesBefore2d = tunnel.session.switches
    do {
      try await model.replaceAutomatically(second)
      XCTFail("replaceAutomatically with failing activeHealth succeeded")
    } catch {
      XCTAssertEqual(error as? AutomationFailure, .unsupportedPolicy)
    }
    XCTAssertEqual(tunnel.session.switches, switchesBefore2d + 2, "live switch was not rolled back after activeHealth refusal")
    XCTAssertEqual(model.selectedID, first.id)

    // 3. Rollback preserves a path even when candidate spent the last automatic restart slot:
    // with kill switch off, pre-spend 1/2 slot, let candidate spend slot 2/2 and fail verification,
    // and verify rollback still full-restarts back to `first` and finishes reconciliation.
    tunnel.session.bridgeLost = false
    tunnel.session.providerState = "connected"
    tunnel.session.fixtureStatus = .connected
    try await model.vpn.refreshProvider()
    model.resetBridgeRestarts()
    XCTAssertTrue(model.takeAutoBridgeRestart())
    let startsBeforeRollback = tunnel.session.starts
    tunnel.session.alwaysSwitchBridgeLost = true
    do {
      try await model.replaceAutomatically(second)
      XCTFail("unhealthy candidate succeeded")
    } catch {
      XCTAssertNotEqual(error as? IOSAppError, .switchRestoreFailed, "rollback denied when budget was full: \(error)")
    }
    XCTAssertEqual(model.selectedID, first.id)
    XCTAssertEqual(tunnel.session.starts, startsBeforeRollback + 2, "candidate + rollback full restarts")
    XCTAssertFalse(model.canAutoRestartBridge(), "candidate restart was not charged to automatic budget")
    XCTAssertTrue(model.vpn.providerReady)
    // Confirm reconciliation is finished: another switch succeeds cleanly without being blocked.
    tunnel.session.alwaysSwitchBridgeLost = false
    try await model.select(second)
    XCTAssertEqual(model.selectedID, second.id)

    await model.disconnect()
    model.vpn.manager = nil
    if previousSettings != model.settings { try await model.saveSettings(previousSettings) }
    try await model.delete(group)
  }

  // P0-5.2: Automatic recovery must never call disconnect() on an active kill-switch-protected
  // tunnel — it must build the plan first and recover via live switch, keeping protection intact
  // on failed switch, bridge loss, non-live plan mismatch, or plan-build failure.
  func testIOSRecoveryPreservesKillSwitchUnderActiveTunnel() async throws {
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let originalSettings = model.settings
    let originalPrefs = model.preferences
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Recovery%20Node")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)

    var strict = model.settings
    strict.includeAllNetworks = true
    strict.onDemandEnabled = true
    strict.excludedRoutes = []
    strict.includedRoutes = ["0.0.0.0/0", "::/0"]
    try await model.saveSettings(strict)

    // Use routing rules so requireRecoveryPolicy falls back to providerReady check instead of live HTTP probes.
    let profile = try JSONSerialization.data(withJSONObject: ["Name": "Recovery KS", "RemoteDNSType": "DoU",
      "RemoteDNSIP": "1.1.1.1", "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8", "DirectSites": ["full:direct.example"]])
    try await model.importInput("happ://routing/onadd/" + profile.base64EncodedString())
    addTeardownBlock { @MainActor in
      model.foreground = false
      await model.disconnect()
      model.vpn.manager = nil
      model.vpn.loadPreferences = nil
      try? model.savePreferences(originalPrefs)
      if model.settings != originalSettings { try? await model.saveSettings(originalSettings) }
      model.reload()
      for routing in model.routingProfiles where routing.name == "Recovery KS" {
        try? await model.editRouting { _ = try $0.delete(id: routing.id) }
      }
      for source in model.subscriptions where source.id == group.id { try? await model.delete(source) }
    }

    let tunnel = try await fixtureTunnel(model, on: node)
    tunnel.isOnDemandEnabled = true
    tunnel.onDemandRules = [NEOnDemandRuleConnect()]
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true
    var prefs = model.preferences
    prefs.automation = AutomationConfiguration(enabled: true, policy: .fixed, subscriptionID: group.id,
      nodeIDs: [node.id], targets: [AutomationConfiguration.Target(id: "t1", url: "https://probe.invalid/204", expectedStatus: 204, expectedBody: "")])
    try model.savePreferences(prefs)
    model.foreground = true
    _ = model.recovery.pathChanged("fixture", available: true, now: ProcessInfo.processInfo.systemUptime)

    // 1. Live recovery on a failed core (reasserting + protectedFailure) uses switchPlan and never disconnects.
    tunnel.session.fixtureStatus = .reasserting
    tunnel.session.providerState = "protectedFailure"
    try await model.vpn.refreshProvider()
    let switchesBefore = tunnel.session.switches
    let stopsBefore = tunnel.session.stops
    // Backdate retryAt so recoverIfNeeded executes a retry immediately.
    _ = model.recovery.scheduleRetry(now: ProcessInfo.processInfo.systemUptime - 60, jitter: 0)
    tunnel.session.reply = "switched"
    await model.recoverIfNeeded()
    XCTAssertEqual(tunnel.session.switches, switchesBefore + 1, "recoverIfNeeded did not use live in-provider switch")
    XCTAssertEqual(tunnel.session.stops, stopsBefore, "recoverIfNeeded disconnected kill-switch-protected tunnel")
    XCTAssertTrue(tunnel.isOnDemandEnabled, "recoverIfNeeded disabled On Demand under kill switch")

    // 2. Failed live switch (e.g. bridgeLost) keeps the tunnel blocking and On Demand armed.
    tunnel.session.fixtureStatus = .reasserting
    tunnel.session.providerState = "protectedFailure"
    tunnel.session.switchBridgeLost = true
    try await model.vpn.refreshProvider()
    _ = model.recovery.scheduleRetry(now: ProcessInfo.processInfo.systemUptime - 60, jitter: 0)
    await model.recoverIfNeeded()
    XCTAssertEqual(tunnel.session.stops, stopsBefore, "failed live switch disconnected kill-switch-protected tunnel")
    XCTAssertTrue(tunnel.isOnDemandEnabled, "failed live switch disabled On Demand")
    XCTAssertTrue(model.vpn.active, "failed live switch dropped active blocking tunnel")

    // 3. Non-live saved plan mismatch refuses teardown without disconnecting or showing misleading policy text.
    tunnel.session.bridgeLost = false
    tunnel.session.switchBridgeLost = false
    tunnel.session.fixtureStatus = .reasserting
    tunnel.session.providerState = "protectedFailure"
    let basePlan = try await model.makePlan(nodeID: node.id)
    var nonLive = try XCTUnwrap(JSONSerialization.jsonObject(with: basePlan) as? [String: Any])
    nonLive["mtu"] = 1400
    tunnel.setPlan(try JSONSerialization.data(withJSONObject: nonLive))
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true
    try await model.vpn.refreshProvider()
    _ = model.recovery.scheduleRetry(now: ProcessInfo.processInfo.systemUptime - 60, jitter: 0)
    await model.recoverIfNeeded()
    XCTAssertEqual(tunnel.session.stops, stopsBefore, "non-live recovery retry disconnected kill-switch tunnel")
    XCTAssertTrue(tunnel.isOnDemandEnabled, "non-live recovery retry disabled On Demand")
    XCTAssertNotEqual(model.recoveryStatus, String(localized: "Recovery requires the Strict kill switch and no bypass routes."))

    // 4. Failed plan build (makePlan throws) leaves active kill-switch tunnel and On Demand completely untouched.
    tunnel.setPlan(basePlan)
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true
    tunnel.session.fixtureStatus = .reasserting
    tunnel.session.providerState = "protectedFailure"
    try await model.vpn.refreshProvider()
    let switchesBeforePlanFail = tunnel.session.switches
    let secretRef = try JSONDecoder().decode(TunnelPlan.self, from: basePlan).secretRef
    SecItemDelete([kSecClass: kSecClassGenericPassword, kSecAttrAccount: secretRef] as CFDictionary)
    do {
      _ = try await model.makePlan(nodeID: node.id)
      XCTFail("makePlan unexpectedly succeeded after deleting node secret")
    } catch {}
    _ = model.recovery.scheduleRetry(now: ProcessInfo.processInfo.systemUptime - 60, jitter: 0)
    await model.recoverIfNeeded()
    XCTAssertEqual(tunnel.session.switches, switchesBeforePlanFail, "failed plan build still attempted switch")
    XCTAssertEqual(tunnel.session.stops, stopsBefore, "failed plan build disconnected kill-switch tunnel")
    XCTAssertTrue(tunnel.isOnDemandEnabled, "failed plan build disabled On Demand")
    XCTAssertTrue(model.vpn.active, "failed plan build dropped active tunnel")

    // 5. Failed automatic connect while inactive under includeAllNetworks keeps On Demand armed
    // instead of calling disconnect() to drop kill-switch protection.
    let group2 = try await importLocal(model, "socks://127.0.0.1:1081#Recovery%20Node%202")
    let node2 = try XCTUnwrap(group2.nodes.first)
    addTeardownBlock { @MainActor in
      model.vpn.allowSimulatorConnect = false
      try? await model.delete(group2)
    }
    try await model.select(node2)
    let plan2 = try await model.makePlan(nodeID: node2.id)
    tunnel.setPlan(plan2)
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true
    tunnel.session.fixtureStatus = .disconnected
    tunnel.session.failStart = true
    tunnel.isOnDemandEnabled = true
    tunnel.onDemandRules = [NEOnDemandRuleConnect()]
    model.vpn.allowSimulatorConnect = true
    // importLocal deleted group (the selected server while connected), which persisted .disconnected intent;
    // re-establish connected intent so recovery actually runs steps 5 and 6 instead of exiting at the intent guard.
    let established = await model.perform(intent: .connected) { try await model.vpn.refreshProvider() }
    XCTAssertTrue(established)
    var prefs2 = model.preferences
    prefs2.automation = AutomationConfiguration(enabled: true, policy: .fixed, subscriptionID: group2.id,
      nodeIDs: [node2.id], targets: [AutomationConfiguration.Target(id: "t1", url: "https://probe.invalid/204", expectedStatus: 204, expectedBody: "")])
    try model.savePreferences(prefs2)
    let stopsBeforeAutoConnect = tunnel.session.stops
    _ = model.recovery.scheduleRetry(now: ProcessInfo.processInfo.systemUptime - 60, jitter: 0)
    await model.recoverIfNeeded()
    XCTAssertEqual(tunnel.session.stops, stopsBeforeAutoConnect, "failed automatic connect called disconnect() under kill switch")
    XCTAssertTrue(tunnel.isOnDemandEnabled, "failed automatic connect disarmed On Demand under kill switch")
    // Contrast: manual connect failure still disarms On Demand cleanly.
    do {
      try await model.vpn.connect(plan2, settings: strict)
      XCTFail("manual connect with failStart succeeded")
    } catch {}
    XCTAssertFalse(tunnel.isOnDemandEnabled, "manual connect failure did not clean up On Demand")
    // 6. Without the kill switch, automatic recovery falls back to full disconnect + connect
    // so a wedged or quarantined provider recovers on the first retry instead of failing live switches.
    var openSettings = originalSettings
    openSettings.includeAllNetworks = false
    try await model.saveSettings(openSettings)
    tunnel.setPlan(plan2)
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = false
    tunnel.session.fixtureStatus = .connected
    tunnel.session.providerState = "connected"
    tunnel.session.reply = "quarantined"
    tunnel.session.failStart = false
    model.vpn.allowSimulatorConnect = true
    try await model.vpn.refreshProvider()
    let stopsBeforeOpenRetry = tunnel.session.stops
    let startsBeforeOpenRetry = tunnel.session.starts
    let switchesBeforeOpenRetry = tunnel.session.switches
    model.recovery.rearm(now: ProcessInfo.processInfo.systemUptime)
    _ = model.recovery.scheduleRetry(now: ProcessInfo.processInfo.systemUptime - 60, jitter: 0)
    await model.recoverIfNeeded()
    XCTAssertEqual(tunnel.session.stops, stopsBeforeOpenRetry + 1, "non-kill-switch recovery did not disconnect wedged/quarantined provider")
    XCTAssertEqual(tunnel.session.starts, startsBeforeOpenRetry + 1, "non-kill-switch recovery did not reconnect provider")
    XCTAssertEqual(tunnel.session.switches, switchesBeforeOpenRetry, "non-kill-switch recovery needlessly attempted live switch instead of full restart")
    model.vpn.allowSimulatorConnect = false
  }

  // Automatic subscription refresh that removes the selected server with no eligible tunnel
  // replacement (for example, a Telegram-only feed) must never tear down an active kill-switch
  // tunnel or disarm its armed On Demand rules on iOS.
  func testIOSAutomaticRefreshRemovalPreservesKillSwitch() async throws {
    let feed = try await serveFeed()
    defer { feed.stop() }
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let originalSettings = model.settings
    let existing = Set(model.subscriptions.map(\.id))
    addTeardownBlock { @MainActor in
      model.approval = nil
      await model.disconnect()
      model.vpn.manager = nil
      model.vpn.loadPreferences = nil
      if model.settings != originalSettings { try? await model.saveSettings(originalSettings) }
      model.reload()
      for source in model.subscriptions where !existing.contains(source.id) { try? await model.delete(source) }
    }

    try await model.importInput("http://127.0.0.1:\(feed.port)/telegram-only")
    for _ in 0..<2 {
      guard let warning = model.approval else { break }
      try await model.refresh(warning.subscriptionID, challenge: warning.challenge)
    }
    model.reload()
    let source = try XCTUnwrap(model.subscriptions.first { !existing.contains($0.id) })
    let node = try XCTUnwrap(source.nodes.first)
    try await model.select(node)

    var strict = model.settings
    strict.includeAllNetworks = true
    strict.onDemandEnabled = true
    try await model.saveSettings(strict)

    let tunnel = try await fixtureTunnel(model, on: node)
    tunnel.isOnDemandEnabled = true
    tunnel.onDemandRules = [NEOnDemandRuleConnect()]
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true
    let planBefore = try XCTUnwrap(model.vpn.savedPlan)

    // Switch the feed to a Telegram-only entry so the selected VPN node is removed with no fallback.
    feed.fail()

    // 1. Active kill-switch tunnel: automatic refresh refuses teardown and rolls back the catalog.
    let stopsBefore = tunnel.session.stops
    do {
      try await model.refresh(source.id, interactive: false)
      XCTFail("automatic refresh removing selected server unexpectedly disconnected kill-switch tunnel")
    } catch AutomationFailure.unsupportedPolicy {}
    model.reload()
    XCTAssertEqual(tunnel.session.stops, stopsBefore, "automatic refresh disconnected active kill-switch tunnel")
    XCTAssertTrue(tunnel.isOnDemandEnabled, "automatic refresh disabled On Demand on active kill-switch tunnel")
    XCTAssertTrue(model.vpn.active, "automatic refresh stopped active kill-switch tunnel")
    XCTAssertEqual(model.vpn.savedPlan, planBefore)
    XCTAssertEqual(model.selectedID, node.id, "catalog did not roll back removed selected server")

    // 2. Inactive tunnel with On Demand armed under kill switch: automatic refresh must not disarm On Demand.
    tunnel.session.fixtureStatus = .disconnected
    try await model.vpn.refreshProvider()
    tunnel.isOnDemandEnabled = true
    tunnel.onDemandRules = [NEOnDemandRuleConnect()]
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true
    let stopsBeforeWaiting = tunnel.session.stops
    do {
      try await model.refresh(source.id, interactive: false)
      XCTFail("automatic refresh removing selected server unexpectedly disarmed On Demand under kill switch")
    } catch AutomationFailure.unsupportedPolicy {}
    model.reload()
    XCTAssertEqual(tunnel.session.stops, stopsBeforeWaiting)
    XCTAssertTrue(tunnel.isOnDemandEnabled, "automatic refresh disarmed On Demand kill switch while waiting")
    XCTAssertEqual(model.vpn.savedPlan, planBefore)
    XCTAssertEqual(model.selectedID, node.id, "catalog did not roll back while On Demand waited")

    // 2b. Disconnected intent with armed untrusted-Wi-Fi On Demand rules under kill switch:
    // both automatic refresh removal and startup reconciliation must preserve the armed profile and rules.
    await model.disconnect()
    var wifiStrict = strict
    wifiStrict.onDemandEnabled = false
    wifiStrict.connectOnUntrustedWiFi = true
    wifiStrict.trustedWiFiNetworks = ["Home"]
    try await model.saveSettings(wifiStrict)
    let wifiPlan = try XCTUnwrap(model.vpn.savedPlan)
    let wifiRules = tunnel.onDemandRules ?? []
    XCTAssertEqual(TunnelCommandCoordinator().intent, .disconnected)
    XCTAssertTrue(tunnel.isOnDemandEnabled)
    XCTAssertEqual(wifiRules.map(\.action), [.ignore, .connect, .ignore])
    let stopsBeforeWifi = tunnel.session.stops
    do {
      try await model.refresh(source.id, interactive: false)
      XCTFail("automatic refresh disarmed untrusted-Wi-Fi kill-switch profile with disconnected intent")
    } catch AutomationFailure.unsupportedPolicy {}
    model.reload()
    XCTAssertEqual(tunnel.session.stops, stopsBeforeWifi)
    XCTAssertTrue(tunnel.isOnDemandEnabled, "automatic refresh disarmed untrusted-Wi-Fi On Demand rules")
    XCTAssertEqual((tunnel.onDemandRules ?? []).map(\.action), [.ignore, .connect, .ignore])
    XCTAssertEqual(model.vpn.savedPlan, wifiPlan)
    XCTAssertEqual(model.selectedID, node.id)

    let catalogURL = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
      appropriateFor: nil, create: true).appendingPathComponent("Elarni/subscriptions-v1.json")
    var catalogJSON = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: catalogURL)) as? [String: Any])
    catalogJSON["runtimeReconciliationRequired"] = true
    try JSONSerialization.data(withJSONObject: catalogJSON).write(to: catalogURL, options: [.atomic])
    let relaunched = IOSAppModel()
    relaunched.vpn.loadPreferences = { [tunnel] }
    await relaunched.start()
    XCTAssertEqual(tunnel.session.stops, stopsBeforeWifi)
    XCTAssertTrue(tunnel.isOnDemandEnabled, "startup reconciliation disarmed untrusted-Wi-Fi kill-switch rules")
    XCTAssertEqual((tunnel.onDemandRules ?? []).map(\.action), [.ignore, .connect, .ignore])
    XCTAssertEqual(relaunched.vpn.savedPlan, wifiPlan)
    XCTAssertEqual(relaunched.selectedID, node.id)
    XCTAssertNotNil(relaunched.notice)
    await relaunched.disconnect()
    model.reload()

    // 3. Contrast: with kill switch off, automatic refresh removing the selected server still disconnects cleanly.
    var open = originalSettings
    open.includeAllNetworks = false
    open.onDemandEnabled = false
    try await model.saveSettings(open)
    tunnel.session.fixtureStatus = .connected
    tunnel.session.providerState = "connected"
    tunnel.setPlan(planBefore)
    tunnel.isOnDemandEnabled = false
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = false
    try await model.vpn.refreshProvider()
    let stopsBeforeOpen = tunnel.session.stops
    try await model.refresh(source.id, interactive: false)
    model.reload()
    XCTAssertEqual(tunnel.session.stops, stopsBeforeOpen + 1, "non-kill-switch automatic refresh did not disconnect removed server")
    XCTAssertNil(model.selectedID)
  }

  // #5: saveSettings pre-builds TunnelPlan with `next` before disconnecting or arming untrusted Wi-Fi.
  func testSaveSettingsPreBuildsPlanBeforeDisconnectingKillSwitch() async throws {
    let model = IOSAppModel()
    await model.start(); restoreSavedState(of: model)
    let original = model.settings
    let group = try await importLocal(model, "socks://127.0.0.1:1080#SaveSettings%20Node")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    var strict = original; strict.includeAllNetworks = true; strict.onDemandEnabled = true; strict.connectOnUntrustedWiFi = false
    if strict != model.settings { try await model.saveSettings(strict) }
    let tunnel = try await fixtureTunnel(model, on: node)
    tunnel.isOnDemandEnabled = true; tunnel.onDemandRules = [NEOnDemandRuleConnect()]
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true
    model.vpn.allowSimulatorConnect = true
    addTeardownBlock { @MainActor in
      model.vpn.allowSimulatorConnect = false; await model.disconnect(); model.vpn.manager = nil
      if model.settings != original { try? await model.saveSettings(original) }
      try? await model.delete(group)
    }
    let stopsBefore = tunnel.session.stops, savedPlanBefore = model.vpn.savedPlan
    // Missing Keychain credential passes validate() but fails inside makePlan()/compile().
    var broken = strict
    broken.inboundAuthEnabled = true; broken.inboundCredentialRef = "missing.keychain.ref.\(UUID().uuidString)"
    broken.connectOnUntrustedWiFi = true
    do { try await model.saveSettings(broken); XCTFail("saveSettings succeeded with missing inbound credentials") } catch {}
    XCTAssertEqual(tunnel.session.stops, stopsBefore, "failing saveSettings disconnected active kill-switch tunnel")
    XCTAssertTrue(model.vpn.connected)
    XCTAssertTrue(tunnel.isOnDemandEnabled, "failing saveSettings disabled On Demand")
    XCTAssertEqual(model.settings, strict)
    XCTAssertEqual(model.vpn.savedPlan, savedPlanBefore)
  }

  // R1-1: saveSettings rechecks connection state after makePlan suspends so an On Demand transition
  // from waiting to connected reconnects with the new plan (keeping On Demand and savedPlan) and a
  // transition to connecting aborts with .busy without stopping or disarming anything.
  func testSaveSettingsRechecksStateWhenOnDemandConnectsDuringMakePlan() async throws {
    let model = IOSAppModel()
    await model.start(); restoreSavedState(of: model)
    let original = model.settings
    let group = try await importLocal(model, "socks://127.0.0.1:1080#SaveSuspend%20Node")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    var base = original; base.onDemandEnabled = true; base.includeAllNetworks = false; base.connectOnUntrustedWiFi = false
    if base != model.settings { try await model.saveSettings(base) }
    let tunnel = FixtureTunnel(plan: try await model.makePlan(nodeID: node.id))
    tunnel.session.fixtureStatus = .disconnected
    tunnel.isOnDemandEnabled = true; tunnel.onDemandRules = [NEOnDemandRuleConnect()]
    model.vpn.manager = tunnel; model.vpn.allowSimulatorConnect = true
    let established = await model.perform(intent: .connected) { try await model.vpn.refreshProvider() }
    XCTAssertTrue(established)

    let server = try IOSAssetFixtureServer { _ in .data(fixtureGeosite(category: "TEST", count: 1)) }
    let profile = #"{"Name":"SaveSuspendProfile","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","ProxySites":["geosite:test"],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#
    addTeardownBlock { @MainActor in
      server.stop()
      model.vpn.allowSimulatorConnect = false; await model.disconnect(); model.vpn.manager = nil
      if model.settings != original { try? await model.saveSettings(original) }
      try? await model.delete(group)
      model.reload()
      for routing in model.routingProfiles where routing.name == "SaveSuspendProfile" {
        try? await model.editRouting { _ = try $0.delete(id: routing.id) }
      }
    }

    // 1. On Demand transitions from waiting (.disconnected) to .connected while makePlan suspends.
    try model.store?.routing.importProvider(profile, subscriptionID: group.id)
    var suspendedCount = 0
    model.store?.routing.prepareRoutingAssets = { req in
      let prepared = try await server.prepare(req)
      await MainActor.run {
        suspendedCount += 1
        tunnel.session.fixtureStatus = .connected
      }
      try await model.vpn.refreshProvider()
      return prepared
    }
    let stopsBefore = tunnel.session.stops, startsBefore = tunnel.session.starts
    var changed = base; changed.disconnectOnSleep.toggle()
    try await model.saveSettings(changed)
    XCTAssertEqual(suspendedCount, 1, "makePlan did not suspend in prepareRoutingAssets")
    XCTAssertEqual(model.settings, changed)
    XCTAssertTrue(model.vpn.connected, "saveSettings left tunnel disconnected after On Demand connected mid-save")
    XCTAssertTrue(tunnel.isOnDemandEnabled, "saveSettings erased On Demand after waiting-to-connected transition")
    XCTAssertEqual(tunnel.session.stops, stopsBefore + 1)
    XCTAssertEqual(tunnel.session.starts, startsBefore + 1)
    let expectedPlan = try await model.makePlan(nodeID: node.id)
    XCTAssertEqual(model.vpn.savedPlan, expectedPlan, "saveSettings erased or failed to persist new plan")

    // 2. On Demand transitions from waiting (.disconnected) to .connecting while makePlan suspends -> .busy, untouched.
    tunnel.session.fixtureStatus = .disconnected
    tunnel.isOnDemandEnabled = true; tunnel.onDemandRules = [NEOnDemandRuleConnect()]
    try await model.vpn.refreshProvider()
    try model.store?.routing.importProvider(
      profile.replacingOccurrences(of: "geosite.dat", with: "geosite2.dat"),
      subscriptionID: group.id)
    model.store?.routing.prepareRoutingAssets = { req in
      let prepared = try await server.prepare(req)
      await MainActor.run {
        suspendedCount += 1
        tunnel.session.fixtureStatus = .connecting
      }
      try await model.vpn.refreshProvider()
      return prepared
    }
    let stopsBeforeBusy = tunnel.session.stops, savedBeforeBusy = model.vpn.savedPlan
    var changed2 = changed; changed2.disconnectOnSleep.toggle()
    do {
      try await model.saveSettings(changed2)
      XCTFail("saveSettings succeeded while tunnel transitioned to connecting")
    } catch {
      XCTAssertEqual(error as? IOSAppError, .busy)
    }
    XCTAssertEqual(suspendedCount, 2)
    XCTAssertEqual(tunnel.session.stops, stopsBeforeBusy, "busy saveSettings stopped connecting tunnel")
    XCTAssertTrue(tunnel.isOnDemandEnabled, "busy saveSettings disarmed On Demand")
    XCTAssertEqual(model.vpn.savedPlan, savedBeforeBusy, "busy saveSettings erased savedPlan")
    XCTAssertEqual(model.settings, changed)
  }

  // #6: Crashed core (reasserting + protectedFailure, !bridgeLost) live-restarts up to 2x/10m when Recovery is off
  // (including under Kill Switch), skips quarantined/bridgeLost/reconciliation/Recovery-on, and connect() recovers it.
  func testStoppedCoreLiveRestartsWithinBudgetAndConnectRecoversFailedProvider() async throws {
    let model = IOSAppModel()
    await model.start(); restoreSavedState(of: model)
    let originalSettings = model.settings, originalPrefs = model.preferences
    var clock = 1_000.0
    model.coreRestartNow = { clock }; model.coreRestarts = CoreRestartBudget()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#CoreRestart%20Node")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    var strict = originalSettings; strict.includeAllNetworks = true; strict.onDemandEnabled = true
    if strict != model.settings { try await model.saveSettings(strict) }
    var recoveryOff = originalPrefs; recoveryOff.automation.enabled = false
    try model.savePreferences(recoveryOff)
    let tunnel = try await fixtureTunnel(model, on: node)
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true
    model.vpn.allowSimulatorConnect = true
    addTeardownBlock { @MainActor in
      model.vpn.allowSimulatorConnect = false; await model.disconnect(); model.vpn.manager = nil
      try? model.savePreferences(originalPrefs)
      if model.settings != originalSettings { try? await model.saveSettings(originalSettings) }
      try? await model.delete(group)
    }

    func crashCore() async throws {
      tunnel.session.fixtureStatus = .reasserting; tunnel.session.providerState = "protectedFailure"; tunnel.session.bridgeLost = false
      try await model.vpn.refreshProvider(); XCTAssertTrue(model.vpn.failed)
    }
    let stopsBefore = tunnel.session.stops, switchesBefore = tunnel.session.switches

    // 1st and 2nd crashes within 10m live-restart via switchPlan under Kill Switch with 0 stops.
    try await crashCore(); await model.restartStoppedCoreIfNeeded(requireForeground: false)
    XCTAssertEqual(tunnel.session.switches, switchesBefore + 1); XCTAssertEqual(tunnel.session.stops, stopsBefore)
    XCTAssertTrue(model.vpn.providerReady)

    clock += 60; try await crashCore(); await model.restartStoppedCoreIfNeeded(requireForeground: false)
    XCTAssertEqual(tunnel.session.switches, switchesBefore + 2); XCTAssertEqual(tunnel.session.stops, stopsBefore)
    XCTAssertTrue(model.vpn.providerReady)

    // 3rd crash within 10m stops at budget.
    clock += 60; try await crashCore(); await model.restartStoppedCoreIfNeeded(requireForeground: false)
    XCTAssertEqual(tunnel.session.switches, switchesBefore + 2, "third crash bypassed 2-per-10m budget")
    XCTAssertTrue(model.vpn.failed)

    // Explicit connect() live-restarts failed core when bridge is intact; falls back to disconnect+connect on bridgeLost.
    await model.connect()
    XCTAssertEqual(tunnel.session.switches, switchesBefore + 3); XCTAssertEqual(tunnel.session.stops, stopsBefore)
    XCTAssertTrue(model.vpn.providerReady)

    tunnel.session.fixtureStatus = .reasserting; tunnel.session.providerState = "protectedFailure"; tunnel.session.bridgeLost = true
    try await model.vpn.refreshProvider()
    let startsBeforeConnect = tunnel.session.starts
    await model.connect()
    XCTAssertEqual(tunnel.session.stops, stopsBefore + 1); XCTAssertEqual(tunnel.session.starts, startsBeforeConnect + 1)
    XCTAssertTrue(model.vpn.providerReady)

    // Past 10m window: skip quarantinedFailClosed, bridgeLost, runtimeReconciliationRequired, and Recovery on.
    clock += 700
    let switchesBeforeSkips = tunnel.session.switches
    tunnel.session.fixtureStatus = .reasserting; tunnel.session.providerState = "quarantinedFailClosed"; tunnel.session.bridgeLost = false
    try await model.vpn.refreshProvider(); await model.restartStoppedCoreIfNeeded(requireForeground: false)
    XCTAssertEqual(tunnel.session.switches, switchesBeforeSkips)

    tunnel.session.providerState = "protectedFailure"; tunnel.session.bridgeLost = true
    try await model.vpn.refreshProvider(); await model.restartStoppedCoreIfNeeded(requireForeground: false)
    XCTAssertEqual(tunnel.session.switches, switchesBeforeSkips)

    tunnel.session.bridgeLost = false; try await model.vpn.refreshProvider()
    try model.store?.beginSelectionPublication(); try model.store?.rollbackPublication(recoveringAfterInterruption: true)
    await model.restartStoppedCoreIfNeeded(requireForeground: false)
    XCTAssertEqual(tunnel.session.switches, switchesBeforeSkips)
    try model.store?.finishRuntimeReconciliation()

    var recoveryOn = model.preferences
    recoveryOn.automation = AutomationConfiguration(enabled: true, policy: .fixed, subscriptionID: group.id,
      nodeIDs: [node.id], targets: [.init(id: "a", url: "https://a.invalid/204", expectedStatus: 204, expectedBody: "")])
    try model.savePreferences(recoveryOn)
    await model.restartStoppedCoreIfNeeded(requireForeground: false)
    XCTAssertEqual(tunnel.session.switches, switchesBeforeSkips)
  }

  // R1-3: On live-switch error during failed-core connect(), a "restored" reply with the previous plan B's
  // digest must not persist candidate plan A; connect() must fall through to disconnect+connect.
  func testExplicitConnectDoesNotPersistCandidatePlanOnRestoredOtherDigest() async throws {
    let model = IOSAppModel()
    await model.start(); restoreSavedState(of: model)
    let originalSettings = model.settings, originalPrefs = model.preferences
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Candidate%20A\nsocks://127.0.0.1:1081#Saved%20B")
    let nodeA = try XCTUnwrap(group.nodes.first), nodeB = try XCTUnwrap(group.nodes.last)
    try await model.select(nodeA)
    var recoveryOff = originalPrefs; recoveryOff.automation.enabled = false
    try model.savePreferences(recoveryOff)
    var strict = originalSettings; strict.includeAllNetworks = true; strict.onDemandEnabled = true
    if strict != model.settings { try await model.saveSettings(strict) }
    let planA = try await model.makePlan(nodeID: nodeA.id)
    let planB = try await model.makePlan(nodeID: nodeB.id)
    let digestA = IOSAppModel.planDigest(planA), digestB = IOSAppModel.planDigest(planB)
    XCTAssertNotEqual(digestA, digestB)
    XCTAssertTrue(IOSVPNController.canSwitchLive(from: planB, to: planA))

    let tunnel = FixtureTunnel(plan: planB)
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true
    model.vpn.manager = tunnel
    addTeardownBlock { @MainActor in
      model.vpn.allowSimulatorConnect = false
      await model.disconnect(); model.vpn.manager = nil
      try? model.savePreferences(originalPrefs)
      if model.settings != originalSettings { try? await model.saveSettings(originalSettings) }
      try? await model.delete(group)
    }

    func prepareRestoredFailure(runningDigest: String) async throws {
      tunnel.setPlan(planB)
      (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true
      tunnel.session.running = runningDigest
      tunnel.session.reply = "restored"
      tunnel.session.bridgeLost = false
      tunnel.session.fixtureStatus = .reasserting
      tunnel.session.providerState = "protectedFailure"
      tunnel.session.onSwitchCount = { _ in
        tunnel.session.providerState = "connected"
        tunnel.session.fixtureStatus = .connected
      }
      try await model.vpn.refreshProvider()
      XCTAssertTrue(model.vpn.status == .reasserting && model.vpn.failed)
    }

    // 1. Provider replies "restored" and becomes healthy with B's digest: A must never be persisted on that evidence.
    model.vpn.allowSimulatorConnect = false
    try await prepareRestoredFailure(runningDigest: digestB)
    let switches1 = tunnel.session.switches, stops1 = tunnel.session.stops
    await model.connect()
    XCTAssertEqual(tunnel.session.switches, switches1 + 1)
    XCTAssertEqual(tunnel.session.stops, stops1 + 1, "connect() accepted rolled-back B digest instead of falling through")
    XCTAssertEqual(model.vpn.savedPlan, planB, "connect() persisted candidate plan A on restored B digest evidence")

    // 2. With simulator connect allowed, connect() falls through to disconnect+connect and starts A fresh.
    model.vpn.allowSimulatorConnect = true
    try await prepareRestoredFailure(runningDigest: digestB)
    let switches2 = tunnel.session.switches, stops2 = tunnel.session.stops, starts2 = tunnel.session.starts
    await model.connect()
    XCTAssertEqual(tunnel.session.switches, switches2 + 1)
    XCTAssertEqual(tunnel.session.stops, stops2 + 1)
    XCTAssertEqual(tunnel.session.starts, starts2 + 1)
    XCTAssertEqual(model.vpn.savedPlan, planA)
    XCTAssertTrue(model.vpn.providerReady)

    // 3. Contrast: when provider is healthy with A's own digest on error path, live recovery succeeds with 0 stops.
    try await prepareRestoredFailure(runningDigest: digestA)
    let stops3 = tunnel.session.stops, starts3 = tunnel.session.starts
    await model.connect()
    XCTAssertEqual(tunnel.session.stops, stops3, "matching candidate digest unexpectedly fell through to disconnect")
    XCTAssertEqual(tunnel.session.starts, starts3)
    XCTAssertEqual(model.vpn.savedPlan, planA)
    XCTAssertTrue(model.vpn.providerReady)
  }

  // #7: Failed bridge restart after disconnect restores On Demand, retries once, re-arms On Demand,
  // sets bridgeRestartFailed without misreporting unexpected disconnect, and retries on next tick.
  func testFailedBridgeRestartRestoresOnDemandAndRetriesOnNextTick() async throws {
    let model = IOSAppModel()
    await model.start(); restoreSavedState(of: model)
    let originalSettings = model.settings, originalPrefs = model.preferences
    model.resetBridgeRestarts()
    var openOnDemand = originalSettings; openOnDemand.includeAllNetworks = false; openOnDemand.onDemandEnabled = true
    if openOnDemand != model.settings { try await model.saveSettings(openOnDemand) }
    var recoveryOff = originalPrefs; recoveryOff.automation.enabled = false
    try model.savePreferences(recoveryOff)
    let group = try await importLocal(model, "socks://127.0.0.1:1080#BridgeFail%20Node")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    let tunnel = FixtureTunnel(plan: try await model.makePlan(nodeID: node.id))
    tunnel.isOnDemandEnabled = true; tunnel.onDemandRules = [NEOnDemandRuleConnect()]
    model.vpn.manager = tunnel; model.vpn.allowSimulatorConnect = true
    let established = await model.perform(intent: .connected) { try await model.vpn.refreshProvider() }
    XCTAssertTrue(established)
    addTeardownBlock { @MainActor in
      model.resetBridgeRestarts(); model.vpn.allowSimulatorConnect = false
      await model.disconnect(); model.vpn.manager = nil
      try? model.savePreferences(originalPrefs)
      if model.settings != originalSettings { try? await model.saveSettings(originalSettings) }
      try? await model.delete(group)
    }

    model.noteUnexpectedDisconnect()
    tunnel.session.fixtureStatus = .reasserting; tunnel.session.providerState = "protectedFailure"
    tunnel.session.bridgeLost = true; tunnel.session.failStart = true
    try await model.vpn.refreshProvider()

    await model.restartLostBridgeIfNeeded(requireForeground: false)
    XCTAssertEqual(tunnel.session.startAttempts, 2, "expected initial connect + 1 retry after disconnect")
    XCTAssertTrue(model.bridgeRestartFailed); XCTAssertTrue(model.vpn.failed)
    XCTAssertEqual(model.vpn.stateLabel, String(localized: "Connection needs attention"))
    XCTAssertEqual(model.vpn.status, .disconnected)
    XCTAssertTrue(tunnel.isOnDemandEnabled, "On Demand must remain armed after failed bridge restart")
    XCTAssertTrue(model.canAutoRestartBridge())

    model.notice = nil; model.noteUnexpectedDisconnect()
    XCTAssertNil(model.notice, "noteUnexpectedDisconnect must not misreport while bridgeRestartFailed is set")

    tunnel.session.failStart = false
    await model.restartLostBridgeIfNeeded(requireForeground: false)
    XCTAssertFalse(model.bridgeRestartFailed); XCTAssertFalse(model.vpn.failed)
    XCTAssertTrue(model.vpn.providerReady)
    XCTAssertEqual(model.vpn.stateLabel, String(localized: "Connected"))

    // With Recovery enabled, a failed bridge restart wakes recovery immediately (schedules retry).
    model.resetBridgeRestarts()
    var rec = model.preferences
    rec.automation = AutomationConfiguration(enabled: true, policy: .fixed, subscriptionID: group.id,
      nodeIDs: [node.id], targets: [.init(id: "a", url: "https://a.invalid/204", expectedStatus: 204, expectedBody: "")])
    try model.savePreferences(rec)
    _ = model.recovery.pathChanged("bridge-wake", available: true, now: ProcessInfo.processInfo.systemUptime)
    tunnel.session.fixtureStatus = .reasserting; tunnel.session.providerState = "protectedFailure"
    tunnel.session.bridgeLost = true; tunnel.session.failStart = true
    try await model.vpn.refreshProvider()
    await model.restartLostBridgeIfNeeded(requireForeground: false)
    XCTAssertTrue(model.bridgeRestartFailed)
    XCTAssertNotNil(model.recovery.retryAt, "failed bridge restart did not wake recovery")
    // R1-2: A due recoverIfNeeded() retry that fails with Kill Switch off must keep On Demand enabled.
    model.foreground = true
    defer { model.foreground = false }
    let attemptsBeforeRecovery = tunnel.session.startAttempts
    model.recovery.rearm(now: ProcessInfo.processInfo.systemUptime - 60)
    _ = model.recovery.scheduleRetry(now: ProcessInfo.processInfo.systemUptime - 60, jitter: 0)
    await model.recoverIfNeeded()
    XCTAssertEqual(tunnel.session.startAttempts, attemptsBeforeRecovery + 1, "due recoverIfNeeded() did not attempt connect")
    XCTAssertTrue(tunnel.isOnDemandEnabled, "failed recovery retry after bridgeRestartFailed disarmed On Demand")
    XCTAssertTrue(model.bridgeRestartFailed, "failed recovery retry cleared bridgeRestartFailed")
    XCTAssertNotNil(model.vpn.savedPlan)
    // Explicit Stop cancellation during a recovery retry must not re-arm On Demand.
    tunnel.pauseSave = true
    model.recovery.rearm(now: ProcessInfo.processInfo.systemUptime - 60)
    _ = model.recovery.scheduleRetry(now: ProcessInfo.processInfo.systemUptime - 60, jitter: 0)
    let recoveryTask = Task { await model.recoverIfNeeded() }
    while tunnel.pendingSave == nil { await Task.yield() }
    let stopTask = Task { await model.disconnect() }
    await Task.yield()
    tunnel.resumeSave(error: IOSAppError.providerUnavailable)
    await recoveryTask.value
    await stopTask.value
    XCTAssertFalse(tunnel.isOnDemandEnabled, "explicit Stop cancellation re-armed On Demand")
    XCTAssertFalse(model.bridgeRestartFailed, "disconnect() must clear bridgeRestartFailed")
  }

  // #8: Interrupted routing edit restores pre-edit checkpoint on relaunch; mid-switch bridgeLost
  // and kill-switch rollback in commitRouting, publish, and replaceAutomatically keep reconciliation pending.
  func testRoutingJournalingAndBridgeLostReconciliationSemantics() async throws {
    let model = IOSAppModel()
    await model.start(); restoreSavedState(of: model)
    let originalSettings = model.settings, originalPrefs = model.preferences
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Reconcile%20A\nsocks://127.0.0.1:1081#Reconcile%20B")
    let first = try XCTUnwrap(group.nodes.first), second = try XCTUnwrap(group.nodes.last)
    try await model.select(first)
    var strict = originalSettings
    strict.includeAllNetworks = true; strict.onDemandEnabled = true
    strict.excludedRoutes = []; strict.includedRoutes = ["0.0.0.0/0", "::/0"]
    if strict != model.settings { try await model.saveSettings(strict) }

    let profileJSON = try JSONSerialization.data(withJSONObject: [
      "Name": "JournalTestProfile", "RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1",
      "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8", "DirectSites": ["full:journal.example"],
    ])
    try await model.editRouting { _ = try $0.importContent(String(decoding: profileJSON, as: UTF8.self), selectedSubscriptionID: nil) }
    model.reload()
    let profileID = try XCTUnwrap(model.routingProfiles.first(where: { $0.name == "JournalTestProfile" })?.id)
    let tunnel = try await fixtureTunnel(model, on: first)
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true
    addTeardownBlock { @MainActor in
      await model.disconnect(); model.vpn.manager = nil
      try? model.savePreferences(originalPrefs)
      if model.settings != originalSettings { try? await model.saveSettings(originalSettings) }
      model.reload()
      for routing in model.routingProfiles where routing.name == "JournalTestProfile" {
        try? await model.editRouting { _ = try $0.delete(id: routing.id) }
      }
      try? await model.delete(group)
    }

    func resetHealthy() async throws {
      try model.store?.finishRuntimeReconciliation()
      tunnel.session.bridgeLost = false; tunnel.session.providerState = "connected"; tunnel.session.fixtureStatus = .connected
      try await model.vpn.refreshProvider()
    }

    // 1. Interrupted routing edit journals routing checkpoint (selection: false) and restores on relaunch.
    tunnel.pauseSave = true
    let editTask = Task { try await model.editRouting { _ = try $0.assign(subscriptionID: group.id, profileID: profileID) } }
    while tunnel.pendingSave == nil { await Task.yield() }
    let copyDir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-routing-journal-\(UUID())")
    defer { try? FileManager.default.removeItem(at: copyDir) }
    try FileManager.default.copyItem(at: try XCTUnwrap(model.directory), to: copyDir)
    let reopened = try SubscriptionStore(directory: copyDir, routing: RoutingStore(directory: copyDir.appendingPathComponent("Routing", isDirectory: true)))
    XCTAssertNil((reopened.routing.snapshot()["assignments"] as? [String: String])?[group.id])
    XCTAssertTrue(reopened.runtimeReconciliationRequired)
    tunnel.resumeSave(); try await editTask.value

    // 2. commitRouting (automatic): mid-switch bridgeLost under kill switch keeps reconciliation pending.
    tunnel.session.switchBridgeLost = true
    do {
      try await AutomaticPublication.$active.withValue(true) {
        try await model.editRouting { _ = try $0.assign(subscriptionID: group.id, profileID: nil) }
      }
      XCTFail("commitRouting with mid-switch bridgeLost succeeded")
    } catch IOSAppError.bridgeLost {}
    XCTAssertEqual(model.store?.runtimeReconciliationRequired, true)
    try await resetHealthy()

    // 3. commitRouting (automatic): rollback hitting bridgeLost under kill switch keeps reconciliation pending.
    tunnel.failNextSave = true; tunnel.session.reply = "switched"; tunnel.session.switches = 0
    tunnel.session.onSwitchCount = { if $0 == 2 { tunnel.session.switchBridgeLost = true } }
    do {
      try await AutomaticPublication.$active.withValue(true) {
        try await model.editRouting { _ = try $0.assign(subscriptionID: group.id, profileID: nil) }
      }
      XCTFail("commitRouting with save error succeeded")
    } catch {}
    tunnel.session.onSwitchCount = nil
    XCTAssertEqual(model.store?.runtimeReconciliationRequired, true)
    try await resetHealthy()

    // 4. publish (automatic): mid-switch bridgeLost under kill switch keeps reconciliation pending.
    tunnel.session.switchBridgeLost = true
    let editedConfig = "{\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"127.0.0.1\",\"port\":1082}]}}]}"
    do {
      try await AutomaticPublication.$active.withValue(true) {
        try await model.replaceNodeConfig(first, text: editedConfig)
      }
      XCTFail("publish with mid-switch bridgeLost succeeded")
    } catch IOSAppError.bridgeLost {}
    XCTAssertEqual(model.store?.runtimeReconciliationRequired, true)
    try await resetHealthy()

    // 5. replaceAutomatically: rollback hitting bridgeLost under kill switch keeps reconciliation pending.
    var rec = model.preferences
    rec.automation = AutomationConfiguration(enabled: true, policy: .orderedFallback, subscriptionID: group.id,
      nodeIDs: [first.id, second.id],
      targets: [.init(id: "a", url: "https://a.invalid/204", expectedStatus: 204, expectedBody: ""),
                .init(id: "b", url: "https://b.invalid/204", expectedStatus: 204, expectedBody: "")])
    try model.savePreferences(rec)
    tunnel.session.switches = 0
    tunnel.session.onSwitchCount = { if $0 == 2 { tunnel.session.switchBridgeLost = true } }
    do {
      try await model.replaceAutomatically(second)
      XCTFail("replaceAutomatically with rollback bridgeLost succeeded")
    } catch { XCTAssertEqual(error as? AutomationFailure, .providerFailure) }
    tunnel.session.onSwitchCount = nil
    XCTAssertEqual(model.store?.runtimeReconciliationRequired, true)
    try model.store?.finishRuntimeReconciliation()
  }

  // #9: Physical path signature ignores .other (utun) and .loopback, treats .vpnInactive as available,
  // and does not trigger recovery.pathChanged or commands.invalidateAutomatic() when own VPN appears.
  func testPhysicalPathFilteringIgnoresOwnVPNAndTreatsVPNInactiveAsAvailable() async throws {
    // The simulator's own path updates would race the snapshots fed here.
    let model = IOSAppModel(watchesNetworkPath: false)
    await model.start()

    let wifi = IOSAppModel.PhysicalInterface(index: 12, type: .wifi, name: "en0")
    let utun = IOSAppModel.PhysicalInterface(index: 25, type: .other, name: "utun3")
    let lo = IOSAppModel.PhysicalInterface(index: 1, type: .loopback, name: "lo0")
    let cellular = IOSAppModel.PhysicalInterface(index: 14, type: .cellular, name: "pdp_ip0")

    XCTAssertTrue(IOSAppModel.PhysicalPathSnapshot.isAvailable(status: .satisfied, vpnInactive: false))
    XCTAssertTrue(IOSAppModel.PhysicalPathSnapshot.isAvailable(status: .unsatisfied, vpnInactive: true))
    XCTAssertFalse(IOSAppModel.PhysicalPathSnapshot.isAvailable(status: .unsatisfied, vpnInactive: false))

    let wifiOnly = IOSAppModel.PhysicalPathSnapshot(available: true, supportsIPv4: true, supportsIPv6: true,
                                                    interfaces: [wifi], gateways: ["192.0.2.1"])
    let wifiPlusVPN = IOSAppModel.PhysicalPathSnapshot(available: true, supportsIPv4: true, supportsIPv6: true,
                                                       interfaces: [wifi, utun, lo], gateways: ["192.0.2.1"])
    let down = IOSAppModel.PhysicalPathSnapshot(available: false, supportsIPv4: false, supportsIPv6: false, interfaces: [])
    XCTAssertEqual(wifiOnly.signature, wifiPlusVPN.signature, ".other and .loopback must not alter physical signature")

    // Seed all 3 dedicated monitors (wifi, cellular, wired).
    XCTAssertFalse(model.applyPhysicalPath(wifiOnly, monitorIndex: 0, now: 100))
    XCTAssertFalse(model.applyPhysicalPath(down, monitorIndex: 1, now: 100))
    XCTAssertTrue(model.applyPhysicalPath(down, monitorIndex: 2, now: 100))
    XCTAssertTrue(model.recovery.online)
    XCTAssertEqual(model.networkInfo["Status"], String(localized: "Available"))
    XCTAssertEqual(model.networkInfo["Interfaces"], "Wi-Fi (en0)")

    let epochAfterInitial = model.recovery.epoch
    // Own VPN appearing (utun + loopback) must NOT trigger recovery.pathChanged or cancel automatic work.
    var entered = false
    var autoCancelled = false
    let autoTask = Task {
      _ = await model.perform(automatic: true, reportError: false) {
        entered = true
        do { try await Task.sleep(for: .seconds(5)) }
        catch is CancellationError { autoCancelled = true; throw CancellationError() }
      }
    }
    while !entered { await Task.yield() }
    XCTAssertFalse(model.applyPhysicalPath(wifiPlusVPN, monitorIndex: 0, now: 105))
    XCTAssertEqual(model.recovery.epoch, epochAfterInitial, "own VPN interface triggered network change")
    XCTAssertFalse(autoCancelled, "own VPN interface invalidated automatic work")
    XCTAssertEqual(model.networkInfo["Interfaces"], "Wi-Fi (en0)")

    // Real physical handoff (cellular comes up) DOES trigger pathChanged and invalidate automatic work.
    let cellUp = IOSAppModel.PhysicalPathSnapshot(available: true, supportsIPv4: true, supportsIPv6: false,
                                                  interfaces: [cellular], gateways: ["198.51.100.1"])
    XCTAssertTrue(model.applyPhysicalPath(cellUp, monitorIndex: 1, now: 110))
    await autoTask.value
    XCTAssertTrue(autoCancelled, "real physical handoff did not invalidate automatic work")
    XCTAssertNotEqual(model.recovery.epoch, epochAfterInitial, "real physical handoff did not trigger pathChanged")
  }

  // #10: noteTransferCheck skips verdicts during store.publicationInProgress, drops stale replies
  // whose non-empty configurationDigest is in rolledBackPlanDigests and != savedPlan, still applies
  // matching/omitted/legitimately diverged digests, and clears tracking on disconnect and re-persist.
  func testNoteTransferCheckDropsStaleRolledBackDigestAndGuardsPublication() async throws {
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Digest%20A\nsocks://127.0.0.1:1081#Digest%20B")
    let first = try XCTUnwrap(group.nodes.first), second = try XCTUnwrap(group.nodes.last)
    try await model.select(first)
    let planA = try await model.makePlan(nodeID: first.id)
    let planB = try await model.makePlan(nodeID: second.id)
    let digestA = IOSAppModel.planDigest(planA)
    let digestB = IOSAppModel.planDigest(planB)
    XCTAssertNotEqual(digestA, digestB)

    let tunnel = try await fixtureTunnel(model, on: first)
    addTeardownBlock { @MainActor in
      await model.disconnect()
      model.vpn.manager = nil
      try? await model.delete(group)
    }

    // Roll back a failed select(second) so digestB is recorded in rolledBackPlanDigests.
    tunnel.session.reply = "restored"
    do {
      try await model.select(second)
      XCTFail("refused select succeeded")
    } catch IOSAppError.switchFailed {}
    XCTAssertTrue(model.rolledBackPlanDigests.contains(digestB), "rolled-back candidate digest was not recorded")
    XCTAssertFalse(model.rolledBackPlanDigests.contains(digestA), "restored plan digest stayed in rolledBackPlanDigests")

    // 1. Stale reply carrying rolled-back digestB is dropped and does not pull healthAt forward.
    _ = model.recovery.pathChanged("digest-test", available: true, now: 100)
    model.recovery.scheduleHealth(now: 100, jitter: 0)
    let scheduledHealth = try XCTUnwrap(model.recovery.healthAt)
    XCTAssertGreaterThan(scheduledHealth, 110)
    tunnel.session.running = digestB
    tunnel.session.transferStalled = true
    try await model.vpn.refreshProvider()
    model.noteTransferCheck(now: 105)
    XCTAssertEqual(model.recovery.healthAt, scheduledHealth, "stale rolled-back digest pulled healthAt forward")

    // 2. While store.publicationInProgress is true, even a matching digest verdict is skipped.
    tunnel.session.running = digestA
    try await model.vpn.refreshProvider()
    try model.store?.beginSelectionPublication()
    model.noteTransferCheck(now: 106)
    XCTAssertEqual(model.recovery.healthAt, scheduledHealth, "verdict applied during store.publicationInProgress")
    try model.store?.rollbackPublication()

    // 3. Matching digestA applies the stall verdict and pulls healthAt to now.
    model.noteTransferCheck(now: 107)
    XCTAssertEqual(model.recovery.healthAt, 107, "matching digest did not apply transfer stall")

    // 4. Omitted digest ("") and legitimately diverged digest (not in rolledBackPlanDigests) still apply.
    model.recovery.scheduleHealth(now: 110, jitter: 0)
    tunnel.session.generation += 1
    tunnel.session.running = ""
    try await model.vpn.refreshProvider()
    model.noteTransferCheck(now: 112)
    XCTAssertEqual(model.recovery.healthAt, 112, "omitted digest did not apply transfer stall")

    model.recovery.scheduleHealth(now: 120, jitter: 0)
    tunnel.session.generation += 1
    tunnel.session.running = IOSAppModel.planDigest(Data("legit-diverged".utf8))
    try await model.vpn.refreshProvider()
    model.noteTransferCheck(now: 122)
    XCTAssertEqual(model.recovery.healthAt, 122, "legitimately diverged digest did not apply transfer stall")

    // 5. Re-persisting planB removes digestB from rolledBackPlanDigests; disconnect clears all digests.
    try await model.vpn.persist(planB, settings: model.settings, allowOnDemand: true)
    XCTAssertFalse(model.rolledBackPlanDigests.contains(digestB), "persist did not remove re-persisted digest")
    model.noteRolledBackPlan(planB, restored: planA)
    XCTAssertTrue(model.rolledBackPlanDigests.contains(digestB))
    await model.disconnect()
    XCTAssertTrue(model.rolledBackPlanDigests.isEmpty, "disconnect did not clear rolledBackPlanDigests")
  }

  // 5.5: iOS saveSettings policyOnly fast-path updates On Demand / monitoring without tearing down
  // an active VPN, and toggling monitoringEnabled preserves subsequent live switches.
  func testIOSSaveSettingsPolicyOnlyPreservesActiveVPN() async throws {
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let original = model.settings
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Policy%20First\nsocks://127.0.0.1:1081#Policy%20Second")
    let first = try XCTUnwrap(group.nodes.first), second = try XCTUnwrap(group.nodes.last)
    try await model.select(first)
    addTeardownBlock { @MainActor in
      await model.disconnect()
      model.vpn.manager = nil
      if model.settings != original { try? await model.saveSettings(original) }
      try? await model.delete(group)
    }

    let tunnel = try await fixtureTunnel(model, on: first)
    let stopsBefore = tunnel.session.stops
    let startsBefore = tunnel.session.starts

    var next = model.settings
    next.onDemandEnabled.toggle()
    next.connectOnUntrustedWiFi = true
    next.trustedWiFiNetworks = ["OfficeWiFi"]
    next.monitoringEnabled.toggle()
    try await model.saveSettings(next)

    XCTAssertEqual(tunnel.session.stops, stopsBefore, "policyOnly saveSettings stopped active VPN")
    XCTAssertEqual(tunnel.session.starts, startsBefore, "policyOnly saveSettings restarted active VPN")
    XCTAssertEqual(model.settings, next)
    // Toggling monitoringEnabled must not break subsequent live switches, core adoption, or synchronize().
    let secondPlan = try await model.makePlan(nodeID: second.id)
    XCTAssertTrue(IOSVPNController.canSwitchLive(from: model.vpn.savedPlan, to: secondPlan),
                  "monitoringEnabled toggle broke live switch compatibility")
    let currentPlan = try await model.makePlan(nodeID: first.id)
    XCTAssertTrue(TunnelPlan.sameEffectivePlan(model.vpn.savedPlan, currentPlan),
                  "monitoringEnabled toggle caused effective plan mismatch")
    let savedDecoded = try JSONDecoder().decode(TunnelPlan.self, from: try XCTUnwrap(model.vpn.savedPlan))
    let firstPlanWithFailover = TunnelPlan(schemaVersion: savedDecoded.schemaVersion, secretRef: savedDecoded.secretRef,
      socksPort: savedDecoded.socksPort, mtu: savedDecoded.mtu, dnsServers: savedDecoded.dnsServers,
      controlledRoutes: savedDecoded.controlledRoutes, staticHosts: savedDecoded.staticHosts,
      outboundFormat: .xrayProfile, fallbackAction: savedDecoded.fallbackAction,
      routingRevision: savedDecoded.routingRevision, routingDigest: savedDecoded.routingDigest,
      assetRevision: savedDecoded.assetRevision, backend: savedDecoded.backend, settings: savedDecoded.runtimeSettings,
      failover: TunnelFailover(servers: ["fixture.backup"], targets: ["https://probe.invalid/204"]))
    let candidateDecoded = try JSONDecoder().decode(TunnelPlan.self, from: currentPlan)
    let backupPlanWithFailover = TunnelPlan(schemaVersion: candidateDecoded.schemaVersion, secretRef: "fixture.backup",
      socksPort: candidateDecoded.socksPort, mtu: candidateDecoded.mtu, dnsServers: candidateDecoded.dnsServers,
      controlledRoutes: candidateDecoded.controlledRoutes, staticHosts: candidateDecoded.staticHosts,
      outboundFormat: .xrayProfile, fallbackAction: candidateDecoded.fallbackAction,
      routingRevision: candidateDecoded.routingRevision, routingDigest: candidateDecoded.routingDigest,
      assetRevision: candidateDecoded.assetRevision, backend: candidateDecoded.backend, settings: candidateDecoded.runtimeSettings,
      failover: TunnelFailover(servers: [savedDecoded.secretRef], targets: ["https://probe.invalid/204"]))
    XCTAssertTrue(backupPlanWithFailover.adopts(firstPlanWithFailover),
                  "monitoringEnabled toggle broke TunnelPlan.adopts for followCore")
    // Trigger synchronize() via a no-op routing edit after toggling monitoringEnabled: must not restart or switch.
    let switchesBeforeSync = tunnel.session.switches
    try await model.editRouting { _ in }
    XCTAssertEqual(tunnel.session.switches, switchesBeforeSync, "synchronize() switched/restarted core after monitoringEnabled toggle")
    XCTAssertEqual(tunnel.session.stops, stopsBefore, "synchronize() stopped tunnel after monitoringEnabled toggle")
  }

  // 5.11: Duplicate iOS NETunnelProviderManagers must not brick repair(); repair enumerates and
  // removes all app-owned profiles and verifies count == 0 afterwards.
  func testIOSRepairRemovesDuplicateManagersAndVerifiesEmpty() async throws {
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Repair%20Node")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    let plan = try await model.makePlan(nodeID: node.id)
    addTeardownBlock { @MainActor in
      model.vpn.loadPreferences = nil
      model.vpn.manager = nil
      try? await model.delete(group)
    }

    func makeOwnedTunnel() -> FixtureTunnel {
      let t = FixtureTunnel(plan: plan)
      (t.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier = model.vpn.extensionID
      t.session.fixtureStatus = .disconnected
      t.isOnDemandEnabled = true
      t.onDemandRules = [NEOnDemandRuleConnect()]
      return t
    }

    let first = makeOwnedTunnel()
    let second = makeOwnedTunnel()
    var profiles: [NETunnelProviderManager] = [first, second]
    first.removed = { profiles.removeAll { $0 === first } }
    second.removed = { profiles.removeAll { $0 === second } }
    model.vpn.loadPreferences = { profiles }

    // Duplicate profiles fail normal load() and leave vpn.manager == nil when none is active,
    // and persist() refuses to save a third profile until repair clears duplicates.
    do {
      try await model.vpn.load()
      XCTFail("load() succeeded with duplicate managers")
    } catch {
      XCTAssertEqual(error as? IOSAppError, .providerUnavailable)
    }
    XCTAssertNil(model.vpn.manager)
    do {
      try await model.vpn.persist(plan, settings: model.settings, allowOnDemand: true)
      XCTFail("persist() saved a third profile while duplicate managers existed")
    } catch {
      XCTAssertEqual(error as? IOSAppError, .providerUnavailable)
    }

    // When a manager is already active/connected, Refresh status (load()) must NOT wipe manager
    // to nil or report Disconnected, and persist() still blocks creating a third profile.
    first.session.fixtureStatus = .connected
    model.vpn.manager = first
    do {
      try await model.vpn.load()
      XCTFail("load() succeeded with active duplicate manager")
    } catch {
      XCTAssertEqual(error as? IOSAppError, .providerUnavailable)
    }
    XCTAssertTrue(model.vpn.manager === first, "load() discarded active manager on duplicate profiles")
    XCTAssertTrue(model.vpn.active, "status misreported active duplicate tunnel as Disconnected")
    do {
      try await model.vpn.persist(plan, settings: model.settings, allowOnDemand: true)
      XCTFail("persist() proceeded while duplicate managers existed")
    } catch {
      XCTAssertEqual(error as? IOSAppError, .providerUnavailable)
    }
    first.session.fixtureStatus = .disconnected
    _ = try? await model.vpn.load()
    XCTAssertFalse(model.vpn.active)

    // repair() still enumerates and removes all duplicate profiles.
    try await model.repair()
    XCTAssertTrue(profiles.isEmpty, "repair() left duplicate VPN profiles behind")
    XCTAssertFalse(first.isOnDemandEnabled)
    XCTAssertFalse(second.isOnDemandEnabled)

    // Device loadAllFromPreferences() returns fresh manager instances (!== cached vpn.manager):
    // repair() must NOT attempt to remove the cached copy a second time and fail.
    let cached = makeOwnedTunnel()
    var cachedRemoveCalls = 0
    cached.removeError = IOSAppError.providerUnavailable
    cached.removed = { cachedRemoveCalls += 1 }
    let fresh = makeOwnedTunnel()
    var freshProfiles: [NETunnelProviderManager] = [fresh]
    fresh.removed = { freshProfiles.removeAll { $0 === fresh } }
    model.vpn.manager = cached
    model.vpn.loadPreferences = { freshProfiles }
    try await model.repair()
    XCTAssertTrue(freshProfiles.isEmpty, "repair() did not remove fresh loaded profile")
    XCTAssertEqual(cachedRemoveCalls, 0, "repair() redundantly removed stale cached manager instance")
    XCTAssertNil(model.vpn.manager)

    // If a profile remains after removeFromPreferences, repair() must throw instead of reporting success.
    let sticky = makeOwnedTunnel()
    model.vpn.loadPreferences = { [sticky] }
    do {
      try await model.repair()
      XCTFail("repair() reported success when a profile still remained")
    } catch {
      XCTAssertEqual(error as? IOSAppError, .providerUnavailable)
    }
  }
#endif

  // Deleting a listed server keeps automatic recovery over the ones that remain.
  func testDeletingARecoveryServerKeepsRecovery() async throws {
    let model = IOSAppModel()
    await model.start()
    let previous = model.preferences
    defer { try? model.savePreferences(previous) }
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Keep%20A\nsocks://127.0.0.1:1081#Keep%20B\nsocks://127.0.0.1:1082#Keep%20C")
    let nodes = group.nodes
    XCTAssertEqual(nodes.count, 3)
    try await model.select(nodes[0])
    var next = model.preferences
    next.automation = AutomationConfiguration(enabled: true, policy: .lowestLatency, subscriptionID: group.id, nodeIDs: nodes.map(\.id),
      targets: [.init(id: "a", url: "https://check-a.example/204", expectedStatus: 204, expectedBody: ""),
                .init(id: "b", url: "https://check-b.example/204", expectedStatus: 204, expectedBody: "")])
    try model.savePreferences(next)
    let deleted2 = await model.perform { try await model.deleteNode(nodes[2]) }
    XCTAssertTrue(deleted2)
    XCTAssertTrue(model.preferences.automation.enabled)
    XCTAssertEqual(model.preferences.automation.policy, .lowestLatency)
    XCTAssertEqual(model.preferences.automation.nodeIDs, [nodes[0].id, nodes[1].id])
    // One server left is fixed recovery, which needs no alternatives.
    let deleted1 = await model.perform { try await model.deleteNode(nodes[1]) }
    XCTAssertTrue(deleted1)
    XCTAssertTrue(model.preferences.automation.enabled)
    XCTAssertEqual(model.preferences.automation.policy, .fixed)
    XCTAssertEqual(model.preferences.automation.nodeIDs, [nodes[0].id])
    try await model.delete(group)
  }

  // Servers removed together keep recovery over the ones that remain, and a selection
  // that includes the selected server removes none.
  func testDeletingServersTogetherKeepsRecoveryAndTheSelectedServer() async throws {
    let model = IOSAppModel()
    await model.start()
    let previous = model.preferences
    defer { try? model.savePreferences(previous) }
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Batch%20A\nsocks://127.0.0.1:1081#Batch%20B\nsocks://127.0.0.1:1082#Batch%20C")
    let nodes = group.nodes
    XCTAssertEqual(nodes.count, 3)
    try await model.select(nodes[0])
    var next = model.preferences
    next.automation = AutomationConfiguration(enabled: true, policy: .lowestLatency, subscriptionID: group.id, nodeIDs: nodes.map(\.id),
      targets: [.init(id: "a", url: "https://check-a.example/204", expectedStatus: 204, expectedBody: ""),
                .init(id: "b", url: "https://check-b.example/204", expectedStatus: 204, expectedBody: "")])
    try model.savePreferences(next)
    let refused = await model.perform(reportError: false) { try await model.deleteNodes([nodes[1], nodes[0]]) }
    XCTAssertFalse(refused)
    XCTAssertEqual(model.subscriptions.first { $0.id == group.id }?.nodes.count, 3, "a refused selection deleted servers")
    let deleted = await model.perform { try await model.deleteNodes([nodes[1], nodes[2]]) }
    XCTAssertTrue(deleted)
    XCTAssertEqual(model.subscriptions.first { $0.id == group.id }?.nodes.map(\.id), [nodes[0].id])
    XCTAssertEqual(model.preferences.automation.nodeIDs, [nodes[0].id])
    XCTAssertEqual(model.preferences.automation.policy, .fixed)
    try await model.delete(try XCTUnwrap(model.subscriptions.first { $0.id == group.id }))
  }

  // Backups may come from another subscription, and choosing a server by hand makes
  // it the primary without dropping them.
  func testRecoveryBackupsSpanSubscriptionsAndSurviveAManualChoice() async throws {
    let model = IOSAppModel()
    await model.start()
    let previous = model.preferences
    defer { try? model.savePreferences(previous) }
    let first = try await importLocal(model, "socks://127.0.0.1:1080#Span%20A")
    let existing = Set(model.subscriptions.map(\.id))
    try await model.importInput("#hide-url: yes\nsocks://127.0.0.1:1081#%F0%9F%87%B7%F0%9F%87%BA%20Span%20B")
    let second = try XCTUnwrap(model.subscriptions.first { !existing.contains($0.id) })
    let a = try XCTUnwrap(first.nodes.first), b = try XCTUnwrap(second.nodes.first)
    XCTAssertTrue(ServerLocation.russianEntry(b.name))
    XCTAssertFalse(ServerLocation.russianEntry(a.name))
    try await model.select(a)
    var next = model.preferences
    next.automation = AutomationConfiguration(enabled: true, policy: .orderedFallback, subscriptionID: first.id, nodeIDs: [a.id, b.id],
      targets: [.init(id: "a", url: "https://check-a.example/204", expectedStatus: 204, expectedBody: ""),
                .init(id: "b", url: "https://check-b.example/204", expectedStatus: 204, expectedBody: "")])
    next.automation.russianEntryNodeIDs = [b.id]
    try model.savePreferences(next)
    try await model.select(b)
    XCTAssertEqual(model.preferences.automation.policy, .orderedFallback)
    XCTAssertEqual(model.preferences.automation.subscriptionID, second.id)
    XCTAssertEqual(model.preferences.automation.nodeIDs, [b.id, a.id])
    XCTAssertEqual(model.preferences.automation.russianEntryNodeIDs, [b.id])
    try await model.delete(second)
    try await model.delete(first)
  }

  // A recovery tunnel names the other allowed servers in its plan, for the extension's core to move to by itself
  // (TunnelPlan.failover). The selection then follows the core with nothing restarted; a refusal changes nothing.
  func testRecoveryPlanNamesItsBackupsAndTheSelectionFollowsTheCore() async throws {
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let preferences = model.preferences, settings = model.settings
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Core%20First\nsocks://127.0.0.1:1081#Core%20Second")
    let first = try XCTUnwrap(group.nodes.first), second = try XCTUnwrap(group.nodes.last)
    try await model.select(first)
    // Recovery checks servers only through a tunnel that carries all traffic.
    var all = settings; all.includeAllNetworks = true
    try await model.saveSettings(all)
    func plan(_ node: ServerNode) async throws -> TunnelPlan {
      try JSONDecoder().decode(TunnelPlan.self, from: try await model.makePlan(nodeID: node.id))
    }
    func digest(_ plan: Data) -> String { Data(SHA256.hash(data: plan)).base64EncodedString() }
    let alone = try await model.makePlan(nodeID: first.id)
    let pinned = try await plan(first)
    XCTAssertNil(pinned.failover, "a tunnel without recovery names servers to move to")
    let tunnel = FixtureTunnel(plan: alone)
    tunnel.session.running = digest(alone)
    tunnel.session.fixtureStatus = .disconnected
    model.vpn.manager = tunnel
    // The simulator cannot start a tunnel, but Connect still records the intent.
    await model.connect()
    tunnel.session.fixtureStatus = .connected
    try await model.vpn.refreshProvider()
    var next = model.preferences
    next.automation = AutomationConfiguration(enabled: true, policy: .orderedFallback, subscriptionID: group.id, nodeIDs: [first.id, second.id],
      targets: [.init(id: "a", url: "https://check-a.example/204", expectedStatus: 204, expectedBody: ""),
                .init(id: "b", url: "https://check-b.example/204", expectedStatus: 204, expectedBody: "")])
    try model.savePreferences(next)
    let own = try await plan(first), other = try await plan(second)
    // Each backup with the rules it runs under: here the plan's own, which is none.
    XCTAssertEqual(own.failover, TunnelFailover(servers: [other.secretRef], targets: ["https://check-a.example/204", "https://check-b.example/204"],
      members: [.init(sameGeofiles: true)]))
    XCTAssertEqual(other.failover?.servers, [own.secretRef])
    // The connected tunnel takes its new plan once, by a live switch.
    await model.applyRecoveryPlan()
    XCTAssertEqual(tunnel.session.switches, 1)
    let running = try await model.makePlan(nodeID: first.id)
    XCTAssertEqual(model.vpn.savedPlan, running)
    await model.applyRecoveryPlan()
    XCTAssertEqual(tunnel.session.switches, 1, "an unchanged recovery list switched the tunnel again")

    // The core moved to the backup. An extension that refuses the backup's plan keeps everything as it was.
    tunnel.session.failover = ["active": other.secretRef, "switches": 1, "exhausted": false]
    tunnel.session.adoptReply = "rejected"
    try await model.vpn.refreshProvider()
    await model.followCore()
    XCTAssertEqual(tunnel.session.adopts, 1)
    XCTAssertEqual(model.selectedID, first.id)
    XCTAssertEqual(model.vpn.savedPlan, running)
    // The same move is not asked for again at once.
    await model.followCore()
    XCTAssertEqual(tunnel.session.adopts, 1)
    // No answer from an extension that took nothing is a refusal too: it says which plan it runs.
    tunnel.session.generation = 2
    tunnel.session.adoptReply = "dropped"
    try await model.vpn.refreshProvider()
    await model.followCore()
    XCTAssertEqual(tunnel.session.adopts, 2)
    XCTAssertEqual(model.selectedID, first.id)
    XCTAssertEqual(model.vpn.savedPlan, running)
    // And no answer from one that took the plan is the move.
    let moved = try await model.makePlan(nodeID: second.id)
    tunnel.session.generation = 3
    tunnel.session.adoptReply = "lost"
    try await model.vpn.refreshProvider()
    await model.followCore()
    XCTAssertEqual(tunnel.session.adopts, 3)
    XCTAssertEqual(model.selectedID, second.id, "the selection did not follow the core to its backup")
    XCTAssertEqual(model.vpn.savedPlan, moved)
    XCTAssertEqual(tunnel.session.adopted, moved)
    XCTAssertEqual(tunnel.session.switches, 1, "following the core restarted it")
    // On the server the selection names there is nothing to follow.
    await model.followCore()
    XCTAssertEqual(tunnel.session.adopts, 3)
    tunnel.session.failover = nil
    try await model.vpn.refreshProvider()

    // With recovery off the core must not move by itself. An extension that refuses the plan without servers
    // keeps the ones it had, and is asked again later instead of being left with them.
    func savedFailover() throws -> TunnelFailover? {
      try JSONDecoder().decode(TunnelPlan.self, from: try XCTUnwrap(model.vpn.savedPlan)).failover
    }
    var off = model.preferences
    off.automation.enabled = false
    tunnel.session.reply = "rejected"
    try model.savePreferences(off)
    await model.applyRecoveryPlan()
    XCTAssertEqual(tunnel.session.switches, 2)
    XCTAssertEqual(try savedFailover()?.servers, [own.secretRef])
    await model.applyRecoveryPlan()
    XCTAssertEqual(tunnel.session.switches, 2, "a refused plan was offered again at once")
    tunnel.session.reply = "switched"
    model.recoveryPlanRetryAt = 0
    await model.applyRecoveryPlan()
    XCTAssertEqual(tunnel.session.switches, 3, "a refused plan was not offered again")
    XCTAssertNil(try savedFailover(), "turning recovery off left the core its servers to move to")
    // A deleted backup leaves the running core: its keychain entry going does not take the server from it.
    var on = model.preferences
    on.automation = AutomationConfiguration(enabled: true, policy: .orderedFallback, subscriptionID: group.id, nodeIDs: [second.id, first.id],
                                            targets: next.automation.targets)
    try model.savePreferences(on)
    await model.applyRecoveryPlan()
    XCTAssertEqual(tunnel.session.switches, 4)
    XCTAssertEqual(try savedFailover()?.servers, [own.secretRef])
    try await model.deleteNode(first)
    await model.applyRecoveryPlan()
    XCTAssertEqual(tunnel.session.switches, 5)
    XCTAssertNil(try savedFailover(), "a deleted backup stayed in the tunnel's plan")
    await model.disconnect()
    model.vpn.manager = nil
    try model.savePreferences(preferences)
    try await model.saveSettings(settings)
    try await model.delete(group)
  }

  func testProviderMoveInvalidatesExitWithoutMovingSelection() async throws {
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Move%20Entry\nsocks://127.0.0.1:1081#Move%20Reserve")
    let entry = try XCTUnwrap(group.nodes.first), reserve = try XCTUnwrap(group.nodes.last)
    try await model.select(entry)
    addTeardownBlock { @MainActor in
      await model.disconnect()
      model.vpn.manager = nil
      for source in model.subscriptions where source.id == group.id { try await model.delete(source) }
    }
    let tunnel = try await fixtureTunnel(model, on: entry)
    let own = try JSONDecoder().decode(TunnelPlan.self, from: try XCTUnwrap(model.vpn.savedPlan)).secretRef
    let other = try JSONDecoder().decode(TunnelPlan.self, from: try await model.makePlan(nodeID: reserve.id)).secretRef
    func move(_ ref: String, _ count: Int) async throws {
      tunnel.session.failover = ["active": ref, "switches": count, "exhausted": false, "reserveGroup": true]
      try await model.vpn.refreshProvider()
    }
    try await move(own, 0)
    var calls = 0
    model.probeReplyOverride = { _ in
      calls += 1
      if calls == 3 { try await move(own, 4) }
      return ["delay": 10, "exit": ["ip": "127.0.0.1", "country": "DE"]]
    }
    func check(_ node: ServerNode) async throws {
      model.checkExit(node)
      for _ in 0..<100 {
        try await Task.sleep(for: .milliseconds(5))
        if model.testingIDs.isEmpty && model.busyCount == 0 { return }
      }
      XCTFail("exit check did not finish")
    }
    try await check(entry)
    XCTAssertNotNil(model.exits[entry.id])
    try await move(other, 1)
    XCTAssertEqual(model.selectedID, entry.id)
    XCTAssertNil(model.exits[entry.id])
    try await check(reserve)
    XCTAssertNotNil(model.exits[reserve.id])
    try await move(own, 2)
    XCTAssertNil(model.exits[reserve.id])
    try await check(entry)
    XCTAssertEqual(calls, 3)
    XCTAssertFalse(model.exitFailures.contains(entry.id))
    XCTAssertNil(model.exits[entry.id], "a probe spanning two moves was accepted")
    try await check(entry)
    XCTAssertNotNil(model.exits[entry.id])
    tunnel.session.failover?["instance"] = "restart"
    try await model.vpn.refreshProvider()
    XCTAssertNil(model.exits[entry.id])
    try await check(entry)
    XCTAssertNotNil(model.exits[entry.id])
    tunnel.session.failStateQuery = true
    do { try await model.vpn.refreshProvider(); XCTFail("the state read should fail") } catch {}
    tunnel.session.failStateQuery = false
    model.probeReplyOverride = { _ in
      tunnel.session.failStateQuery = true
      return ["delay": 10, "exit": ["ip": "127.0.0.1", "country": "DE"]]
    }
    try await move(own, 5)
    try await check(entry)
    XCTAssertFalse(model.exitFailures.contains(entry.id))
    tunnel.session.failStateQuery = false
    tunnel.session.failover = nil
    try await model.vpn.refreshProvider()
    XCTAssertNil(model.exits[entry.id])
  }

  // A provider's reserve group that iOS Settings can still start from its saved profile loses a hidden server with
  // the hide, while the tunnel is down and On Demand does not wait: the saved plan is made again without it.
  func testHiddenServerLeavesAnIdleProviderGroupProfile() async throws {
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Idle%20Entry\nsocks://127.0.0.1:1081#Idle%20Reserve")
    let entry = try XCTUnwrap(group.nodes.first), reserve = try XCTUnwrap(group.nodes.last)
    try await model.select(entry)
    addTeardownBlock { @MainActor in
      model.vpn.manager = nil
      for source in model.subscriptions where source.id == group.id { try await model.delete(source) }
    }
    let reserveRef = try JSONDecoder().decode(TunnelPlan.self, from: try await model.makePlan(nodeID: reserve.id)).secretRef
    var grouped = try JSONDecoder().decode(TunnelPlan.self, from: try await model.makePlan(nodeID: entry.id))
    grouped.failover = TunnelFailover(servers: [reserveRef], targets: ["https://www.gstatic.com/generate_204"])
    grouped.failover?.reserve = [reserveRef]
    let tunnel = FixtureTunnel(plan: try JSONEncoder().encode(grouped))
    model.vpn.manager = tunnel
    model.vpn.updateStatus()
    tunnel.session.reply = "rejected"
    let hidden = await model.perform(reportError: false) { try await model.deleteNode(reserve) }
    XCTAssertFalse(hidden, "a rejected live replacement must undo the hide")
    XCTAssertTrue(model.nodes.contains { $0.id == reserve.id })
    XCTAssertEqual(tunnel.session.switches, 1)
    tunnel.session.reply = "switched"
    tunnel.session.running = IOSAppModel.planDigest(try XCTUnwrap(model.vpn.savedPlan))
    let original = tunnel.session.running
    tunnel.failNextSave = true
    let hidLive = await model.perform(reportError: false) { try await model.deleteNode(reserve) }
    XCTAssertFalse(hidLive)
    XCTAssertEqual(tunnel.session.running, original)
    XCTAssertEqual(tunnel.session.switches, 3)
    XCTAssertTrue(model.nodes.contains { $0.id == reserve.id })
    tunnel.session.fixtureStatus = .disconnected
    model.vpn.updateStatus()
    try await model.select(reserve)
    tunnel.failNextSave = true
    let hidAnchor = await model.perform(reportError: false) { try await model.deleteNode(entry) }
    XCTAssertFalse(hidAnchor, "a failed save must undo hiding the saved entry")
    XCTAssertTrue(model.nodes.contains { $0.id == entry.id })
    try await model.select(entry)
    tunnel.failNextSave = false
    try await model.deleteNode(reserve)
    await model.applyRecoveryPlan()
    let saved = try JSONDecoder().decode(TunnelPlan.self, from: try XCTUnwrap(model.vpn.savedPlan))
    XCTAssertEqual(saved.secretRef, grouped.secretRef)
    XCTAssertNil(saved.failover, "the saved profile kept a hidden reserve")
    XCTAssertFalse(tunnel.isOnDemandEnabled)
    XCTAssertEqual(tunnel.session.starts, 0)
  }

  // A provider's reserve group whose core found no server that answers is a failed connection in the app and the
  // widget, while its core runs on and keeps looking: the app restarts nothing, and the failure clears once the
  // core has a server again. An ordinary core's spent selector stays the app's own recovery's, as before.
  func testExhaustedProviderGroupShowsAFailedConnection() async throws {
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Spent%20Entry")
    let entry = try XCTUnwrap(group.nodes.first)
    try await model.select(entry)
    addTeardownBlock { @MainActor in
      await model.disconnect()
      model.vpn.manager = nil
      for source in model.subscriptions where source.id == group.id { try await model.delete(source) }
    }
    let tunnel = try await fixtureTunnel(model, on: entry)
    let own = try JSONDecoder().decode(TunnelPlan.self, from: try XCTUnwrap(model.vpn.savedPlan)).secretRef
    tunnel.session.liveness = "noTraffic"
    tunnel.session.failover = ["active": own, "switches": 2, "exhausted": true, "reserveGroup": true]
    try await model.vpn.refreshProvider()
    XCTAssertTrue(model.vpn.failed)
    XCTAssertEqual(model.vpn.stateLabel, String(localized: "Connection needs attention"))
    XCTAssertEqual(model.vpn.widgetState, .connecting)
    tunnel.session.failStateQuery = true
    do { try await model.vpn.refreshProvider(); XCTFail("the state read should fail") } catch {}
    XCTAssertTrue(model.vpn.failed)
    XCTAssertEqual(model.vpn.widgetState, .connecting)
    tunnel.session.failStateQuery = false
    let before = (tunnel.session.starts, tunnel.session.stops, tunnel.session.switches)
    await model.recoverIfNeeded()
    XCTAssertTrue(before == (tunnel.session.starts, tunnel.session.stops, tunnel.session.switches), "the app restarted a group's core")
    tunnel.session.failover = ["active": own, "switches": 2, "exhausted": true]
    try await model.vpn.refreshProvider()
    XCTAssertFalse(model.vpn.failed, "an ordinary core's spent selector showed as failed")
    tunnel.session.liveness = nil
    tunnel.session.failover = ["active": own, "switches": 3, "exhausted": false, "reserveGroup": true]
    try await model.vpn.refreshProvider()
    XCTAssertFalse(model.vpn.failed)
    XCTAssertEqual(model.vpn.stateLabel, String(localized: "Connected"))
    XCTAssertEqual(model.vpn.widgetState, .connected)
  }

  // A provider's reserve group on a fresh install: with its automatic entry selected and the user's recovery off, the
  // plan names both tiers at every kill switch level and under the user's own routes, which it keeps. The core's
  // checks go through the member they check. The user's own recovery and a server picked by hand keep their rules.
  // A move of the core, a spent group and one that has a server again restart nothing and change no setting.
  func testProviderGroupReachesTheCoreAtEveryKillSwitchLevel() async throws {
    // A fresh install's storage. The policy is written as a refresh saves it (SubscriptionStore's `reserve`, by server
    // ID): iOS reads feeds in process with no place to stand in for an HTTPS answer, and the feed's own path to the
    // policy is the Mac checks' (the store is the same code).
    let fixture = try makeStorageFixture()
    addTeardownBlock { fixture.cleanup() }
    let first = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await first.start()
    try await first.importInput("socks://127.0.0.1:1080#Auto\nsocks://127.0.0.1:1081#NL\nsocks://127.0.0.1:1082#Mobile")
    let imported = try XCTUnwrap(first.subscriptions.first)
    func id(_ name: String) throws -> String { try XCTUnwrap(imported.nodes.first { $0.name == name }).id }
    let files = FileManager.default.enumerator(at: fixture.dir, includingPropertiesForKeys: nil)?.compactMap { $0 as? URL } ?? []
    let catalog = try XCTUnwrap(files.first { $0.lastPathComponent == "subscriptions-v1.json" })
    var saved = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: catalog)) as? [String: Any])
    var sources = try XCTUnwrap(saved["subscriptions"] as? [[String: Any]])
    let place = try XCTUnwrap(sources.firstIndex { $0["id"] as? String == imported.id })
    sources[place]["reserve"] = ["primary": [try id("Auto"), try id("NL")], "reserve": [try id("Mobile")]]
    saved["subscriptions"] = sources
    try JSONSerialization.data(withJSONObject: saved).write(to: catalog, options: [.atomic])
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await model.start()
    addTeardownBlock { @MainActor in
      await model.disconnect()
      model.vpn.manager = nil
    }
    let store = try XCTUnwrap(model.store)
    let group = try XCTUnwrap(model.subscriptions.first { $0.id == imported.id })
    func node(_ name: String) throws -> ServerNode { try XCTUnwrap(group.nodes.first { $0.name == name }) }
    let auto = try node("Auto"), nl = try node("NL"), mobile = try node("Mobile")
    try await model.select(auto)
    XCTAssertEqual(store.providerGroup(nodeID: auto.id)?.reserve, [mobile.id])
    XCTAssertFalse(model.preferences.automation.enabled, "a fresh install's recovery is off")
    XCTAssertEqual(model.settings.killSwitch, .off)
    func plan(_ node: ServerNode, _ settings: IOSTunnelSettings? = nil, automation: AutomationConfiguration? = nil) async throws -> TunnelPlan {
      try JSONDecoder().decode(TunnelPlan.self, from: try await model.makePlan(nodeID: node.id, automation: automation, settings: settings))
    }
    let nlRef = try store.outboundRef(nodeID: nl.id), mobileRef = try store.outboundRef(nodeID: mobile.id)
    var standard = IOSTunnelSettings(), strict = IOSTunnelSettings(), routed = IOSTunnelSettings()
    standard.killSwitch = .standard
    strict.killSwitch = .strict
    routed.includedRoutes = ["0.0.0.0/0"]
    routed.excludedRoutes = ["192.168.0.0/16"]
    for (name, settings) in [("defaults", IOSTunnelSettings()), ("Standard", standard), ("Strict", strict), ("own routes", routed)] {
      let made = try await plan(auto, settings)
      XCTAssertEqual(made.failover?.servers, [nlRef, mobileRef], name)
      XCTAssertEqual(made.failover?.reserve, [mobileRef], name)
      XCTAssertEqual(made.failover?.targets, AutomationConfiguration.builtInTargets.map(\.url), name)
      XCTAssertEqual(made.runtimeSettings.includedRoutes, settings.includedRoutes, name)
      XCTAssertEqual(made.runtimeSettings.excludedRoutes, settings.excludedRoutes, name)
    }
    var own = AutomationConfiguration()
    own.enabled = true
    own.policy = .orderedFallback
    own.subscriptionID = group.id
    own.nodeIDs = [auto.id, nl.id]
    own.targets = AutomationConfiguration.builtInTargets
    for settings in [IOSTunnelSettings(), standard, routed] {
      let made = try await plan(auto, settings, automation: own)
      XCTAssertNil(made.failover, "the user's recovery moved servers without Strict")
    }
    let recovery = try await plan(auto, strict, automation: own)
    XCTAssertEqual(recovery.failover?.servers, [nlRef])
    XCTAssertNil(recovery.failover?.reserve)
    let picked = try await plan(nl, IOSTunnelSettings())
    XCTAssertNil(picked.failover, "a server picked by hand took the group's plan")
    // The saved settings of a fresh install, through Connect: the profile iOS starts from holds the group.
    let fresh = model.settings
    let started = try await model.makePlan(nodeID: auto.id)
    let tunnel = FixtureTunnel(plan: started)
    tunnel.session.running = Data(SHA256.hash(data: started)).base64EncodedString()
    tunnel.session.fixtureStatus = .disconnected
    model.vpn.manager = tunnel
    await model.connect()
    tunnel.session.fixtureStatus = .connected
    try await model.vpn.refreshProvider()
    let profile = try JSONDecoder().decode(TunnelPlan.self, from: try XCTUnwrap(model.vpn.savedPlan))
    XCTAssertEqual(profile.failover?.reserve, [mobileRef])
    XCTAssertFalse((tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks ?? true)
    let before = (tunnel.session.starts, tunnel.session.stops, tunnel.session.switches)
    func core(_ ref: String, exhausted: Bool = false) async throws {
      tunnel.session.failover = ["active": ref, "switches": 1, "exhausted": exhausted, "reserveGroup": true]
      try await model.vpn.refreshProvider()
      await model.recoverIfNeeded()
      await model.applyRecoveryPlan()
    }
    try await core(mobileRef)
    XCTAssertEqual(model.runningNode?.id, mobile.id)
    XCTAssertEqual(model.selectedID, auto.id)
    XCTAssertFalse(model.vpn.failed)
    try await core(mobileRef, exhausted: true)
    XCTAssertTrue(model.vpn.failed)
    try await core(nlRef)
    XCTAssertFalse(model.vpn.failed)
    XCTAssertEqual(model.runningNode?.id, nl.id)
    XCTAssertTrue(before == (tunnel.session.starts, tunnel.session.stops, tunnel.session.switches), "a move of the core restarted the tunnel")
    XCTAssertEqual(model.settings, fresh)
    XCTAssertFalse(model.preferences.automation.enabled)
    XCTAssertEqual(model.vpn.savedPlan, started)
  }

  // Under a routing profile with rules the app cannot check a server itself: its check would follow the rules.
  // The extension's core can, since its probes go through the server they check. So the plan still names the
  // backups and the selection follows the core, while a round of recovery keeps the connection unchecked
  // instead of refusing to work.
  func testUnderRoutingRulesTheCoreStillMovesToItsBackups() async throws {
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Rules%20First\nsocks://127.0.0.1:1081#Rules%20Second")
    let first = try XCTUnwrap(group.nodes.first), second = try XCTUnwrap(group.nodes.last)
    try await model.select(first)
    // The second server has an IP preference of its own, the one the settings give the first: the same tunnel.
    try await model.setIP(second, value: "ipv4")
    var same = model.settings; same.profilePreferredIP = "ipv4"; same.preferredIP = "ipv4"
    try await model.saveSettings(same)
    let profile = try JSONSerialization.data(withJSONObject: ["Name": "Core rules", "RemoteDNSType": "DoU",
      "RemoteDNSIP": "1.1.1.1", "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8", "DirectSites": ["full:direct.example"]])
    try await model.importInput("happ://routing/onadd/" + profile.base64EncodedString())
    addTeardownBlock { @MainActor in
      await model.disconnect()
      model.vpn.manager = nil
      model.reload()
      for routing in model.routingProfiles where routing.name == "Core rules" {
        try await model.editRouting { _ = try $0.delete(id: routing.id) }
      }
      for source in model.subscriptions where source.id == group.id { try await model.delete(source) }
    }
    let tunnel = try await fixtureTunnel(model, on: first)
    var next = model.preferences
    next.automation = recoveryOver([first, second])
    try model.savePreferences(next)
    func plan(_ node: ServerNode) async throws -> TunnelPlan {
      try JSONDecoder().decode(TunnelPlan.self, from: try await model.makePlan(nodeID: node.id))
    }
    let own = try await plan(first), other = try await plan(second)
    XCTAssertNotNil(own.routingRevision, "the fixture's routing rules are not in the plan")
    XCTAssertEqual(own.failover?.servers, [other.secretRef], "under routing rules the plan names no server for the core to move to")
    await model.applyRecoveryPlan()
    let switches = tunnel.session.switches
    // The core moved to the backup: the selection follows, and nothing restarts.
    tunnel.session.failover = ["active": other.secretRef, "switches": 1, "exhausted": false]
    try await model.vpn.refreshProvider()
    await model.followCore()
    XCTAssertEqual(tunnel.session.adopts, 1)
    XCTAssertEqual(model.selectedID, second.id, "under routing rules the selection did not follow the core")
    XCTAssertEqual(tunnel.session.switches, switches, "following the core restarted it")
    // A round of recovery: the app checks nothing there, and says so instead of refusing.
    model.foreground = true
    _ = model.recovery.pathChanged("fixture", available: true, now: ProcessInfo.processInfo.systemUptime)
    await model.recoverIfNeeded()
    XCTAssertEqual(model.recoveryStatus, String(localized: "Connected; traffic check unavailable with these routes"))
    XCTAssertEqual(tunnel.session.switches, switches, "a round under routing rules restarted the tunnel")
    XCTAssertEqual(model.selectedID, second.id)
    model.foreground = false
  }

  // A recovery server of another subscription, under another routing profile and IP preference, is a tunnel of its
  // own that the extension's core holds behind the selected server's: the plan names the rules it runs under
  // (TunnelFailover.members), the plan of that server names the selected one's, and a change of the backup's rules
  // reaches the running tunnel.
  func testABackupUnderOtherRulesIsNamedWithItsRules() async throws {
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Rules%20Own")
    let known = Set(model.subscriptions.map(\.id))
    // A group of its own, which a plain local import does not get.
    try await model.importInput("#hide-url: yes\nsocks://127.0.0.1:1081#Rules%20Other")
    let apart = try XCTUnwrap(model.subscriptions.first { !known.contains($0.id) })
    let first = try XCTUnwrap(group.nodes.first), second = try XCTUnwrap(apart.nodes.first)
    try await model.select(first)
    func rules(_ name: String, site: String) -> String {
      #"{"Name":"\#(name)","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["\#(site)"]}"#
    }
    addTeardownBlock { @MainActor in
      await model.disconnect()
      model.vpn.manager = nil
      model.reload()
      for routing in model.routingProfiles where ["Backup own rules", "Backup other rules"].contains(routing.name) {
        try await model.editRouting { _ = try $0.delete(id: routing.id) }
      }
      for source in model.subscriptions where [group.id, apart.id].contains(source.id) { try await model.delete(source) }
    }
    try await model.editRouting {
      try $0.importProvider(rules("Backup own rules", site: "full:own.example"), subscriptionID: group.id)
      try $0.importProvider(rules("Backup other rules", site: "full:other.example"), subscriptionID: apart.id)
    }
    try await model.setIP(second, value: "ipv6")
    let tunnel = try await fixtureTunnel(model, on: first)
    var next = model.preferences
    next.automation = recoveryOver([first, second])
    try model.savePreferences(next)
    func plan(_ node: ServerNode) async throws -> TunnelPlan {
      try JSONDecoder().decode(TunnelPlan.self, from: try await model.makePlan(nodeID: node.id))
    }
    let own = try await plan(first), other = try await plan(second)
    XCTAssertNotNil(own.routingDigest)
    XCTAssertNotNil(other.routingDigest)
    XCTAssertNotEqual(own.routingDigest, other.routingDigest, "the fixture's subscriptions share their rules")
    XCTAssertEqual(own.failover?.servers, [other.secretRef], "a server under other rules is not held behind the selected one")
    let member = own.failover?.members?.first
    XCTAssertEqual(member?.routingRevision, other.routingRevision)
    XCTAssertEqual(member?.routingDigest, other.routingDigest)
    XCTAssertEqual(member?.assetRevision, other.assetRevision)
    XCTAssertEqual(member?.preferredIP, "ipv6")
    XCTAssertEqual(other.failover?.servers, [own.secretRef])
    XCTAssertEqual(other.failover?.members?.first?.routingDigest, own.routingDigest)
    XCTAssertEqual(other.failover?.members?.first?.preferredIP, own.runtimeSettings.profilePreferredIP)
    XCTAssertTrue(other.adopts(own), "the plan of the backup is not the running tunnel with the roles changed")
    await model.applyRecoveryPlan()
    let switches = tunnel.session.switches
    // The core moved to the backup: the selection follows, and nothing restarts.
    tunnel.session.failover = ["active": other.secretRef, "switches": 1, "exhausted": false]
    try await model.vpn.refreshProvider()
    await model.followCore()
    XCTAssertEqual(tunnel.session.adopts, 1)
    XCTAssertEqual(model.selectedID, second.id, "the selection did not follow the core to a backup under other rules")
    XCTAssertEqual(tunnel.session.switches, switches, "following the core restarted it")
    // The rules of the server that is now a backup change: the running tunnel takes the plan that names them.
    try await model.editRouting {
      try $0.importProvider(rules("Backup own rules", site: "full:changed.example"), subscriptionID: group.id)
    }
    let saved = try JSONDecoder().decode(TunnelPlan.self, from: try XCTUnwrap(model.vpn.savedPlan))
    XCTAssertEqual(saved.secretRef, other.secretRef)
    XCTAssertEqual(saved.failover?.servers, [own.secretRef])
    XCTAssertNotNil(saved.failover?.members?.first?.routingDigest)
    XCTAssertNotEqual(saved.failover?.members?.first?.routingDigest, own.routingDigest, "the tunnel kept the backup's former rules")
    XCTAssertEqual(tunnel.session.switches, switches + 1, "a change of a backup's rules did not reach the running tunnel")
  }

  /// Puts back the settings and recovery a test changes, also when it stops at a failure: the simulator keeps
  /// the app's files from one test, and one run, to the next, and other tests start from them.
  private func restoreSavedState(of model: IOSAppModel) {
    let preferences = model.preferences, settings = model.settings
    addTeardownBlock { @MainActor in
      await model.disconnect()
      model.vpn.manager = nil
      try model.savePreferences(preferences)
      try await model.saveSettings(settings)
    }
  }

  /// A connected fixture tunnel on `node`'s plan that carries all traffic, which recovery's checks need.
  private func fixtureTunnel(_ model: IOSAppModel, on node: ServerNode) async throws -> FixtureTunnel {
    var all = model.settings; all.includeAllNetworks = true
    try await model.saveSettings(all)
    let plan = try await model.makePlan(nodeID: node.id)
    let tunnel = FixtureTunnel(plan: plan)
    tunnel.session.running = Data(SHA256.hash(data: plan)).base64EncodedString()
    tunnel.session.fixtureStatus = .disconnected
    model.vpn.manager = tunnel
    // The simulator cannot start a tunnel, but Connect still records the intent.
    await model.connect()
    tunnel.session.fixtureStatus = .connected
    try await model.vpn.refreshProvider()
    return tunnel
  }

  private func recoveryOver(_ nodes: [ServerNode]) -> AutomationConfiguration {
    AutomationConfiguration(enabled: true, policy: .orderedFallback, subscriptionID: nodes[0].subscriptionID, nodeIDs: nodes.map(\.id),
      targets: [.init(id: "a", url: "https://check-a.example/204", expectedStatus: 204, expectedBody: ""),
                .init(id: "b", url: "https://check-b.example/204", expectedStatus: 204, expectedBody: "")])
  }

  /// A command as the pages run it, which must not be refused.
  private func command(_ model: IOSAppModel, _ action: @escaping @MainActor () async throws -> Void) async {
    let done = await model.perform(action)
    XCTAssertTrue(done, model.errorMessage ?? "the command was refused")
  }

  private func savedServers(_ model: IOSAppModel) throws -> [String]? {
    try JSONDecoder().decode(TunnelPlan.self, from: try XCTUnwrap(model.vpn.savedPlan)).failover?.servers
  }

  // A change of what recovery may use reaches the tunnel with the command that made it. The app has no later
  // tick to do it in once it left the screen, and the extension would go on moving to servers it may not use.
  func testARecoveryChangeReachesTheTunnelWithItsCommand() async throws {
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let preferences = model.preferences, settings = model.settings
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Plan%20First\nsocks://127.0.0.1:1081#Plan%20Second")
    let known = Set(model.subscriptions.map(\.id))
    // A group of its own, which a plain local import does not get.
    try await model.importInput("#hide-url: yes\nsocks://127.0.0.1:1082#Plan%20Third")
    let apart = try XCTUnwrap(model.subscriptions.first { !known.contains($0.id) })
    let first = try XCTUnwrap(group.nodes.first), second = try XCTUnwrap(group.nodes.last), third = try XCTUnwrap(apart.nodes.first)
    try await model.select(first)
    let tunnel = try await fixtureTunnel(model, on: first)
    func ref(_ node: ServerNode) async throws -> String {
      try JSONDecoder().decode(TunnelPlan.self, from: try await model.makePlan(nodeID: node.id)).secretRef
    }
    let backups = [try await ref(second), try await ref(third)]
    var on = model.preferences
    on.automation = recoveryOver([first, second, third])
    await command(model) { try model.savePreferences(on) }
    XCTAssertEqual(tunnel.session.switches, 1, "the tunnel did not take the allowed servers with the save")
    XCTAssertEqual(try savedServers(model), backups)
    // A deleted subscription takes an allowed server with it, which turns recovery off: the tunnel keeps
    // none of the servers its core moved to.
    await command(model) { try await model.delete(apart) }
    XCTAssertFalse(model.preferences.automation.enabled)
    XCTAssertNil(try savedServers(model), "recovery that a deleted server turned off left the tunnel its servers")
    await model.disconnect()
    model.vpn.manager = nil
    try model.savePreferences(preferences)
    try await model.saveSettings(settings)
    try await model.delete(group)
  }

  // A plan the extension took and the system did not save is not read as the saved one, and a follow the
  // extension took and the app could not finish is taken up again: neither is left half done.
  func testAPlanOrAFollowThatWasNotSavedIsTakenUpAgain() async throws {
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let preferences = model.preferences, settings = model.settings
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Half%20First\nsocks://127.0.0.1:1081#Half%20Second")
    let first = try XCTUnwrap(group.nodes.first), second = try XCTUnwrap(group.nodes.last)
    try await model.select(first)
    let tunnel = try await fixtureTunnel(model, on: first)
    var on = model.preferences
    on.automation = recoveryOver([first, second])
    await command(model) { try model.savePreferences(on) }
    XCTAssertEqual(tunnel.session.switches, 1)
    let running = try XCTUnwrap(model.vpn.savedPlan)
    XCTAssertEqual(try savedServers(model)?.count, 1)

    // Recovery is turned off; the extension takes the plan without servers, the system refuses to save it.
    var off = model.preferences
    off.automation.enabled = false
    tunnel.saveError = IOSAppError.providerUnavailable
    await command(model) { try model.savePreferences(off) }
    XCTAssertEqual(tunnel.session.switches, 2)
    XCTAssertEqual(model.vpn.savedPlan, running, "a plan the system did not save is read as the saved one")
    tunnel.saveError = nil
    model.recoveryPlanRetryAt = 0
    await model.applyRecoveryPlan()
    XCTAssertNil(try savedServers(model), "a plan the system did not save was not saved again")

    // The core moved to the backup. The extension takes the backup's plan; the system refuses to save it.
    await command(model) { try model.savePreferences(on) }
    let own = try XCTUnwrap(model.vpn.savedPlan)
    let moved = try await model.makePlan(nodeID: second.id)
    tunnel.session.failover = ["active": try JSONDecoder().decode(TunnelPlan.self, from: moved).secretRef, "switches": 1, "exhausted": false]
    try await model.vpn.refreshProvider()
    let switches = tunnel.session.switches
    tunnel.saveError = IOSAppError.providerUnavailable
    await model.followCore()
    XCTAssertEqual(tunnel.session.adopts, 1)
    XCTAssertEqual(tunnel.session.adopted, moved)
    XCTAssertEqual(model.selectedID, first.id)
    XCTAssertEqual(model.vpn.savedPlan, own)
    // It was no refusal, and is not waited out as one: the next try finds the plan taken and finishes.
    let refusalWait = ProcessInfo.processInfo.systemUptime + 30
    XCTAssertLessThan(try XCTUnwrap(model.coreHold).until, refusalWait, "a follow that failed after the extension took it waits as a refusal does")
    tunnel.saveError = nil
    model.coreHold = nil
    await model.followCore()
    XCTAssertEqual(tunnel.session.adopts, 2)
    XCTAssertEqual(model.selectedID, second.id, "a follow the extension took was not finished")
    XCTAssertEqual(model.vpn.savedPlan, moved)
    XCTAssertEqual(tunnel.session.switches, switches, "finishing a follow restarted the core")
    await model.disconnect()
    model.vpn.manager = nil
    try model.savePreferences(preferences)
    try await model.saveSettings(settings)
    try await model.delete(group)
  }

  // With more servers than a core takes the saved plan's servers stay, so that a follow restarts nothing. An
  // order the user changed is taken as given: the server put first is one the core moves to.
  func testAChangedOrderDecidesTheServersOfAFullPlan() async throws {
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let preferences = model.preferences, settings = model.settings
    let group = try await importLocal(model, (0..<18).map { "socks://127.0.0.1:\(1080 + $0)#Full%20\($0)" }.joined(separator: "\n"))
    let nodes = group.nodes
    XCTAssertEqual(nodes.count, 18)
    try await model.select(nodes[0])
    let tunnel = try await fixtureTunnel(model, on: nodes[0])
    var on = model.preferences
    on.automation = recoveryOver(nodes)
    await command(model) { try model.savePreferences(on) }
    let last = try JSONDecoder().decode(TunnelPlan.self, from: try await model.makePlan(nodeID: nodes[17].id)).secretRef
    let before = try XCTUnwrap(try savedServers(model))
    XCTAssertEqual(before.count, TunnelFailover.maxServers)
    XCTAssertFalse(before.contains(last))
    // Nothing changed: the same plan again, and nothing for the tunnel to take.
    let switches = tunnel.session.switches
    model.recoveryPlanRetryAt = 0
    await model.applyRecoveryPlan()
    XCTAssertEqual(tunnel.session.switches, switches)
    // The last server is put right behind the selected one.
    var reordered = model.preferences
    reordered.automation = recoveryOver([nodes[0], nodes[17]] + nodes[1..<17])
    await command(model) { try model.savePreferences(reordered) }
    let after = try XCTUnwrap(try savedServers(model))
    XCTAssertEqual(after.first, last, "the server the user put first is not in the plan")
    XCTAssertEqual(after.count, TunnelFailover.maxServers)
    XCTAssertEqual(Array(after.dropFirst()), Array(before.prefix(15)))
    // The plan of a server the core moves to names the servers of the plan that runs.
    let own = try JSONDecoder().decode(TunnelPlan.self, from: try XCTUnwrap(model.vpn.savedPlan))
    let next = try JSONDecoder().decode(TunnelPlan.self, from: try await model.makePlan(nodeID: nodes[1].id))
    XCTAssertEqual(Set((next.failover?.servers ?? []) + [next.secretRef]), Set(after + [own.secretRef]))
    await model.disconnect()
    model.vpn.manager = nil
    try model.savePreferences(preferences)
    try await model.saveSettings(settings)
    try await model.delete(group)
  }

  // The old 256 TCP / 128 UDP limits dropped DNS queries under load. They are raised
  // once on upgrade; limits picked afterwards stay.
  func testOldSessionLimitsAreRaisedOnce() async throws {
    let model = IOSAppModel()
    await model.start()
    let original = model.settings
    var old = original; old.tcpMaxConnections = 256; old.udpMaxConnections = 128
    try await model.saveSettings(old)
    UserDefaults.standard.removeObject(forKey: "ElarniSessionLimitsMigrated")
    let upgraded = IOSAppModel()
    await upgraded.start()
    XCTAssertEqual([upgraded.settings.tcpMaxConnections, upgraded.settings.udpMaxConnections], [2_048, 1_024])
    try await upgraded.saveSettings(old)
    let kept = IOSAppModel()
    await kept.start()
    XCTAssertEqual([kept.settings.tcpMaxConnections, kept.settings.udpMaxConnections], [256, 128],
      "limits picked after the upgrade were raised again")
    try await kept.saveSettings(original)
  }

  // iOS starts a killed extension again only through On Demand, so a new install has it on;
  // settings saved with it off keep that choice.
  func testOnDemandIsOnForNewInstallsAndKeepsASavedChoice() throws {
    XCTAssertTrue(IOSTunnelSettings().onDemandEnabled, "a new install leaves a killed VPN down")
    var off = IOSTunnelSettings(); off.onDemandEnabled = false
    XCTAssertFalse(try JSONDecoder().decode(IOSTunnelSettings.self, from: JSONEncoder().encode(off)).onDemandEnabled,
      "a saved choice to keep On Demand off was overridden")
  }

  // iOS starts a VPN with On Demand again when its own VPN switch stops it, and the extension
  // cannot turn On Demand off. It reports that restart, and no other start.
  func testOnDemandRestartAfterASystemStopIsReported() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    let stop = Date(timeIntervalSince1970: 1_800_000_000)
    IOSOnDemandRestart.setArmed(true, in: directory)
    IOSOnDemandRestart.userStopped(now: stop, in: directory)
    XCTAssertTrue(IOSOnDemandRestart.restarted(now: stop + 2, in: directory), "On Demand undid a stop from the iOS VPN switch unreported")
    XCTAssertFalse(IOSOnDemandRestart.restarted(now: stop + 3, in: directory), "one stop was reported twice")
    IOSOnDemandRestart.userStopped(now: stop, in: directory)
    XCTAssertFalse(IOSOnDemandRestart.restarted(now: stop + IOSOnDemandRestart.window + 1, in: directory),
      "a start long after the stop was reported as On Demand's")
    XCTAssertFalse(IOSOnDemandRestart.restarted(now: stop + 2, in: directory), "a start without a stop was reported")
    // Connect in the app after a stop that On Demand could not undo (no network).
    IOSOnDemandRestart.userStopped(now: stop, in: directory)
    IOSOnDemandRestart.forget(in: directory)
    XCTAssertFalse(IOSOnDemandRestart.restarted(now: stop + 2, in: directory), "the user's own Connect was reported")
    // The app turns On Demand off before its own stop, and iOS leaves a VPN without On Demand stopped.
    IOSOnDemandRestart.setArmed(false, in: directory)
    IOSOnDemandRestart.userStopped(now: stop, in: directory)
    XCTAssertFalse(IOSOnDemandRestart.restarted(now: stop + 2, in: directory), "a stop without On Demand was reported")
    // No shared container (unsigned build): nothing to note, nothing to report.
    IOSOnDemandRestart.setArmed(true, in: nil)
    IOSOnDemandRestart.userStopped(now: stop, in: nil)
    XCTAssertFalse(IOSOnDemandRestart.restarted(now: stop + 2, in: nil))
  }

  // A stop with iOS's own VPN switch is the user's: the extension notes it until the app's own
  // stop or the next tunnel, so an earlier stop cannot hide a later lost connection.
  func testAStopFromTheSystemSwitchIsNotedUntilTheNextTunnel() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let shared = IOSConnectionAlerts.directory
    IOSConnectionAlerts.directory = directory
    defer { IOSConnectionAlerts.directory = shared; try? FileManager.default.removeItem(at: directory) }
    XCTAssertFalse(IOSConnectionAlerts.stoppedByUser(), "a stop was noted before any")
    IOSConnectionAlerts.userStopped()
    XCTAssertTrue(IOSConnectionAlerts.stoppedByUser(), "the stop was not noted")
    XCTAssertTrue(IOSConnectionAlerts.stoppedByUser(), "reading the stop forgot it")
    IOSConnectionAlerts.connected()
    IOSConnectionAlerts.disarm()
    XCTAssertFalse(IOSConnectionAlerts.stoppedByUser(), "a new tunnel kept the stop of the one before")
    IOSConnectionAlerts.userStopped()
    IOSConnectionAlerts.clear()
    XCTAssertFalse(IOSConnectionAlerts.stoppedByUser(), "the app's Connect kept an earlier stop")
    // A build without the App Group has no folder to note it in.
    IOSConnectionAlerts.directory = nil
    IOSConnectionAlerts.userStopped()
    XCTAssertFalse(IOSConnectionAlerts.stoppedByUser())
  }

  // The app reports a VPN that went down without a Stop, but not one the user stopped with iOS's switch.
  func testAStopFromTheSystemSwitchIsNotReportedAsALostConnection() async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let shared = IOSConnectionAlerts.directory
    IOSConnectionAlerts.directory = directory
    defer { IOSConnectionAlerts.directory = shared; try? FileManager.default.removeItem(at: directory) }
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Switch%20Server")
    try await model.select(try XCTUnwrap(group.nodes.first))
    let tunnel = FixtureTunnel(plan: Data())
    tunnel.session.fixtureStatus = .disconnected
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    // The simulator cannot start a tunnel, but Connect still records the intent.
    await model.connect()
    func runThenStop(bySwitch: Bool) async throws {
      model.notice = nil
      tunnel.session.fixtureStatus = .connected
      try await model.vpn.refreshProvider()
      model.noteUnexpectedDisconnect()
      if bySwitch { IOSConnectionAlerts.userStopped() }
      tunnel.session.fixtureStatus = .disconnected
      try await model.vpn.refreshProvider()
      model.noteUnexpectedDisconnect()
    }
    try await runThenStop(bySwitch: true)
    XCTAssertNil(model.notice, "a stop with iOS's VPN switch was reported as a lost connection")
    // The app's own stop is not the switch's: a tunnel lost after it is reported.
    tunnel.session.fixtureStatus = .connected
    try await model.vpn.refreshProvider()
    try await model.vpn.disconnect()
    XCTAssertFalse(IOSConnectionAlerts.stoppedByUser(), "the app's own stop was kept as a stop with iOS's switch")
    try await runThenStop(bySwitch: false)
    XCTAssertTrue(model.notice?.contains("without a Stop") == true, "a lost connection was not reported: \(model.notice ?? "nil")")
    await model.disconnect()
    model.vpn.manager = nil
    try await model.delete(group)
  }

  // The extension cannot read the VPN configuration, so the app notes for it whether On Demand is armed.
  func testAppNotesWhetherOnDemandIsArmed() async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let shared = IOSOnDemandRestart.directory
    IOSOnDemandRestart.directory = directory
    defer { IOSOnDemandRestart.directory = shared; try? FileManager.default.removeItem(at: directory) }
    let vpn = IOSVPNController()
    let tunnel = FixtureTunnel(plan: Data())
    tunnel.session.fixtureStatus = .disconnected
    vpn.manager = tunnel
    var settings = IOSTunnelSettings(); settings.onDemandEnabled = true
    try await vpn.persist(Data("plan".utf8), settings: settings, allowOnDemand: true)
    XCTAssertTrue(IOSOnDemandRestart.armed(), "armed On Demand was not noted: its restart would go unreported")
    try await vpn.disconnect()
    XCTAssertFalse(IOSOnDemandRestart.armed(), "the app's Stop left On Demand noted as armed")
    try await vpn.persist(Data("plan".utf8), settings: settings, allowOnDemand: true)
    try await vpn.persist(Data("plan".utf8), settings: settings, allowOnDemand: false)
    XCTAssertFalse(IOSOnDemandRestart.armed(), "a plan saved without On Demand left it noted as armed")
    try await vpn.persist(Data("plan".utf8), settings: settings, allowOnDemand: true)
    try await vpn.clearSavedPlan()
    XCTAssertFalse(IOSOnDemandRestart.armed(), "a cleared plan left On Demand noted as armed")
  }

  // As on macOS: other local apps must not reach a fresh install's listeners without a login (v2rayNG #5457).
  // Settings saved before keep their listeners as they were.
  func testFreshInstallListenersRequireAGeneratedLogin() async throws {
    let file = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
      .appendingPathComponent("Elarni/ios-settings.json")
    let saved = try? Data(contentsOf: file)
    var generated: String?
    defer {
      if let saved { try? saved.write(to: file) } else { try? FileManager.default.removeItem(at: file) }
      // The simulator's app-only Keychain, as the model uses it there.
      if let generated {
        SecItemDelete([kSecClass: kSecClassGenericPassword, kSecAttrService: "com.elarni.ios.endpoint", kSecAttrAccount: generated] as CFDictionary)
      }
    }
    try? FileManager.default.removeItem(at: file)
    let fresh = IOSAppModel()
    await fresh.start()
    XCTAssertNil(fresh.errorMessage)
    XCTAssertTrue(fresh.settings.inboundAuthEnabled, "a fresh install's listeners take no login")
    let ref = try XCTUnwrap(fresh.settings.inboundCredentialRef)
    generated = ref
    let runtime = try fresh.settings.runtime()
    XCTAssertEqual(runtime.inboundAuthEnabled, true)
    XCTAssertEqual(runtime.inboundCredentialRef, ref)
    let outbound: [String: Any] = ["protocol": "socks", "settings": ["servers": [["address": "example.invalid", "port": 1080]]]]
    let compiled = try fresh.compile(outbound, routes: nil, preference: nil, port: 10890)
    let socks = try XCTUnwrap((compiled["inbounds"] as? [[String: Any]])?.first { $0["tag"] as? String == "elarni-socks" }?["settings"] as? [String: Any])
    XCTAssertEqual(socks["auth"] as? String, "password")
    let account = try XCTUnwrap((socks["accounts"] as? [[String: Any]])?.first)
    XCTAssertTrue([account["user"], account["pass"]].allSatisfy { ($0 as? String)?.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil },
                  "a fresh install's generated login")
    // The next start reads the saved login instead of making another.
    let reopened = IOSAppModel()
    await reopened.start()
    XCTAssertEqual(reopened.settings, fresh.settings)
    // Settings saved by an earlier version, here with open listeners.
    let earlier = IOSTunnelSettings()
    try JSONEncoder().encode(earlier).write(to: file)
    let upgraded = IOSAppModel()
    await upgraded.start()
    XCTAssertEqual(upgraded.settings, earlier, "an upgraded install's listeners changed")
  }

  // The extension has about 50 MB and copies the route model several times, so a
  // model over the iOS cap stops before the extension with its own message.
  func testOversizedRoutingProfileFailsWithClearError() async throws {
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Large%20Routing")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    // About 2.8 MB: over the 2 MB iOS cap, under the 8 MB import limit.
    let sites = (0..<90_000).map { String(format: "full:site-%06ld.example.com", $0) }
    let profile = try JSONSerialization.data(withJSONObject: ["Name": "Large routing", "RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1",
      "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8", "DirectSites": sites])
    // The import or the next plan refuses it, whichever builds the route model first.
    do {
      try await model.importInput("happ://routing/onadd/" + profile.base64EncodedString())
      model.reload()
      _ = try await model.makePlan(nodeID: node.id)
      XCTFail("an oversized route model reached the extension")
    } catch {
      XCTAssertEqual(String(reflecting: error), String(reflecting: RoutingStoreError.routeModelTooLarge))
      model.show(error)
    }
    XCTAssertEqual(model.errorMessage, "This routing profile is too large for iPhone: its rules and lists exceed 2 MB. Remove some rules or managed lists.")
    try await model.delete(group)
    model.reload()
    for large in model.routingProfiles where large.name == "Large routing" {
      try await model.editRouting { _ = try $0.delete(id: large.id) }
      model.reload()
    }
  }

  // Every preset entry is a target the native compiler takes, so a profile using the preset connects.
  func testRussianSitesPresetCompiles() async throws {
    XCTAssertEqual(Array(RoutingDraft.russianSitesPreset.prefix(3)), ["domain:ru", "domain:xn--p1ai", "domain:su"])
    XCTAssertEqual(lines((["example.com", "domain:ru"] + RoutingDraft.russianSitesPreset).joined(separator: "\n")),
      ["example.com"] + RoutingDraft.russianSitesPreset, "the preset added a repeat or moved the user's entries")
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Russian%20Sites")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    let profile = try JSONSerialization.data(withJSONObject: ["Name": "Russian sites", "RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1",
      "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8", "DirectSites": RoutingDraft.russianSitesPreset])
    try await model.importInput("happ://routing/onadd/" + profile.base64EncodedString())
    model.reload()
    _ = try await model.makePlan(nodeID: node.id)
    try await model.delete(group)
    model.reload()
    for preset in model.routingProfiles where preset.name == "Russian sites" {
      try await model.editRouting { _ = try $0.delete(id: preset.id) }
      model.reload()
    }
  }

  // Routing presets and Custom DNS defaults match both the Rust golden fixture and the live FFI operation.
  func testRoutingPresetsMatchDomainFixtureAndLiveFFI() throws {
    let repoRoot = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .deletingLastPathComponent()
    let fixtureURL = repoRoot.appendingPathComponent("native/elarni-domain/tests/fixtures/routing_presets.json")
    let fixture = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: fixtureURL)) as? [String: Any])
    let live = try RoutingDomainDecoder.request("routingPresets", payload: [:])
    XCTAssertEqual(
      try JSONSerialization.data(withJSONObject: live, options: [.sortedKeys]),
      try JSONSerialization.data(withJSONObject: fixture, options: [.sortedKeys]),
      "live routingPresets response drifted from golden fixture"
    )
    XCTAssertEqual(
      try RoutingDomainDecoder.requestStatus("routingPresets", payload: ["unexpected": 1]).status,
      ElarniStatus(ELARNI_STATUS_INVALID_ARGUMENT)
    )

    let loaded = try RoutingPresets.load()
    let defaultDraft = RoutingDraft.draft(nil)
    XCTAssertTrue(RoutingDraft(nil).proxyFallback)
    XCTAssertEqual(defaultDraft["GlobalProxy"] as? String, "true")
    for (source, response) in [("fixture", fixture), ("live", live)] {
      let decoded = try RoutingPresets.decode(response)
      XCTAssertEqual(response["schemaVersion"] as? Int, 1, source)
      let presets = try XCTUnwrap(response["presets"] as? [String: Any], source)
      let expectedSites = try XCTUnwrap(presets["russianSites"] as? [String], source)
      XCTAssertEqual(expectedSites.count, 38, source)
      XCTAssertEqual(decoded.russianSites, expectedSites, source)
      XCTAssertEqual(loaded.russianSites, expectedSites, source)
      XCTAssertEqual(RoutingDraft.russianSitesPreset, expectedSites, source)

      let defaults = try XCTUnwrap(response["defaults"] as? [String: Any], source)
      let expectedFields = try XCTUnwrap(defaults["customDnsFields"] as? [String], source)
      XCTAssertEqual(Set(expectedFields).count, expectedFields.count, source)
      XCTAssertEqual(decoded.customDNSFieldOrder, expectedFields, source)
      XCTAssertEqual(RoutingDraft.customDNSFields, Set(expectedFields), source)
      let expectedCustomDNS = try XCTUnwrap(defaults["customDns"] as? [String: String], source)
      XCTAssertEqual(decoded.customDNSDefaults as? [String: String], expectedCustomDNS, source)
      XCTAssertEqual(RoutingDraft.newCustomDNS as? [String: String], expectedCustomDNS, source)

      let expectedProfile = try XCTUnwrap(defaults["profile"] as? [String: String], source)
      for (key, value) in expectedProfile {
        XCTAssertEqual(decoded.profileDefaults[key] as? String, value, "\(source): \(key)")
        XCTAssertEqual(defaultDraft[key] as? String, value, "\(source): \(key)")
      }
    }

    let validPresets = try XCTUnwrap(fixture["presets"] as? [String: Any])
    let validDefaults = try XCTUnwrap(fixture["defaults"] as? [String: Any])
    let malformed: [[String: Any]] = [
      ["schemaVersion": 2, "presets": validPresets, "defaults": validDefaults],
      ["schemaVersion": "1", "presets": validPresets, "defaults": validDefaults],
      ["schemaVersion": true, "presets": validPresets, "defaults": validDefaults],
      ["presets": validPresets, "defaults": validDefaults],
      ["schemaVersion": 1, "defaults": validDefaults],
      ["schemaVersion": 1, "presets": ["russianSites": [String]()], "defaults": validDefaults],
      ["schemaVersion": 1, "presets": ["russianSites": ["domain:ru", ""]], "defaults": validDefaults],
      ["schemaVersion": 1, "presets": ["russianSites": [123]], "defaults": validDefaults],
      ["schemaVersion": 1, "presets": validPresets],
      ["schemaVersion": 1, "presets": validPresets, "defaults": ["customDns": validDefaults["customDns"]!, "customDnsFields": validDefaults["customDnsFields"]!]],
      ["schemaVersion": 1, "presets": validPresets, "defaults": ["profile": validDefaults["profile"]!, "customDnsFields": validDefaults["customDnsFields"]!]],
      ["schemaVersion": 1, "presets": validPresets, "defaults": ["profile": validDefaults["profile"]!, "customDns": validDefaults["customDns"]!, "customDnsFields": [String]()]],
      ["schemaVersion": 1, "presets": validPresets, "defaults": ["profile": validDefaults["profile"]!, "customDns": validDefaults["customDns"]!, "customDnsFields": ["FakeDNS", ""]]],
      ["schemaVersion": 1, "presets": validPresets, "defaults": ["profile": "bad", "customDns": validDefaults["customDns"]!, "customDnsFields": validDefaults["customDnsFields"]!]],
    ]
    for bad in malformed {
      XCTAssertThrowsError(try RoutingPresets.decode(bad), "Expected RoutingPresets.decode to reject \(bad)") { error in
        XCTAssertEqual(error as? RoutingPresets.Failure, .invalidResponse)
      }
    }

    var emptyDraft = RoutingDraft(nil)
    try emptyDraft.addRussianSites()
    XCTAssertEqual(emptyDraft.lines("DirectSites"), RoutingDraft.russianSitesPreset)

    var draft = RoutingDraft(nil)
    draft.setText(.direct, network: false, " domain:example.test \n\n domain:vk.com\r\nfull:a.example")
    try draft.addRussianSites()
    let expectedApplied = ["domain:example.test", "domain:vk.com", "full:a.example"]
      + RoutingDraft.russianSitesPreset.filter { $0 != "domain:vk.com" }
    XCTAssertEqual(draft.lines("DirectSites"), expectedApplied, "user entries must stay first without duplicates")
    try draft.addRussianSites()
    XCTAssertEqual(draft.lines("DirectSites"), expectedApplied, "re-applying the preset must be idempotent")

    RoutingPresets.setLoaderForTest { throw RoutingPresets.Failure.invalidResponse }
    defer { RoutingPresets.setLoaderForTest(nil) }
    var failingDraft = RoutingDraft(object: ["DirectSites": ["domain:example.test"]])
    XCTAssertThrowsError(try failingDraft.addRussianSites()) { error in
      XCTAssertEqual(error as? RoutingPresets.Failure, .invalidResponse)
    }
    XCTAssertEqual(failingDraft.lines("DirectSites"), ["domain:example.test"])
  }

  // A routing link that turns a profile on needs a selected server, and says so.
  func testRoutingLinkWithoutSelectedServerAsksForOne() async throws {
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Routing%20Link%20Selection")
    try await model.select(try XCTUnwrap(group.nodes.first))
    // Deleting the selected server's group clears the selection.
    try await model.delete(group)
    model.reload()
    XCTAssertNil(model.selectedID)
    await model.perform { try await model.importInput("happ://routing/off") }
    XCTAssertEqual(model.errorMessage, "Select a server first. This routing link turns its profile on for the selected server’s subscription.")
  }

  // On Demand waiting offline reads as disconnected. A catalog change then saves a
  // fresh plan and leaves On Demand on instead of clearing both.
  func testCatalogChangeWhileOnDemandWaitsKeepsOnDemand() async throws {
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#On%20Demand%20Waiting")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    let original = model.settings
    var next = original; next.onDemandEnabled = true
    try await model.saveSettings(next)
    let tunnel = FixtureTunnel(plan: try await model.makePlan(nodeID: node.id))
    tunnel.session.fixtureStatus = .disconnected
    tunnel.isOnDemandEnabled = true
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    // The simulator cannot start a tunnel, but Connect still records the intent.
    await model.connect()
    let before = try XCTUnwrap(model.vpn.savedPlan)
    try await model.setIP(node, value: "ipv4")
    XCTAssertTrue(tunnel.isOnDemandEnabled)
    let saved = try XCTUnwrap(model.vpn.savedPlan, "The waiting On Demand rule lost its plan")
    XCTAssertNotEqual(saved, before)
    let current = try await model.makePlan(nodeID: node.id)
    XCTAssertEqual(saved, current)
    var off = model.settings; off.onDemandEnabled = false
    try await model.saveSettings(off)
    XCTAssertFalse(tunnel.isOnDemandEnabled, "Turning On Demand off in Settings left it on")
    await model.disconnect()
    try await model.saveSettings(original)
    model.vpn.manager = nil
    try await model.delete(group)
  }

  // Connect on untrusted Wi-Fi arms On Demand before any Connect and keeps the plan iOS starts.
  // A connection it makes becomes the app's; Disconnect pauses the rule until the next Connect.
  func testUntrustedWiFiArmsOnDemandUntilAStop() async throws {
    let model = IOSAppModel()
    await model.start()
    let original = model.settings
    // Settings saved before the rule existed lack both keys and still load.
    var old = original; old.connectOnUntrustedWiFi = nil; old.trustedWiFiNetworks = nil
    let json = try JSONEncoder().encode(old)
    XCTAssertFalse(String(decoding: json, as: UTF8.self).contains("WiFi"))
    XCTAssertEqual(try JSONDecoder().decode(IOSTunnelSettings.self, from: json), old)
    var long = original; long.trustedWiFiNetworks = [String(repeating: "a", count: 33)]
    XCTAssertThrowsError(try long.validate(), "A Wi-Fi name over 32 bytes was accepted")
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Untrusted%20WiFi")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    let tunnel = FixtureTunnel(plan: try await model.makePlan(nodeID: node.id))
    tunnel.session.fixtureStatus = .disconnected
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    await model.disconnect()
    // The rule applies while On Demand itself is off, which a new install no longer is.
    var next = original; next.onDemandEnabled = false; next.connectOnUntrustedWiFi = true; next.trustedWiFiNetworks = ["Home"]
    try await model.saveSettings(next)
    let rules = tunnel.onDemandRules ?? []
    XCTAssertTrue(tunnel.isOnDemandEnabled, "Turning the rule on did not arm it before Connect")
    XCTAssertEqual(rules.map(\.action), [.ignore, .connect, .ignore])
    XCTAssertEqual(rules.map(\.interfaceTypeMatch), [.wiFi, .wiFi, .any])
    XCTAssertEqual(rules.first?.ssidMatch, ["Home"])
    XCTAssertNotNil(model.vpn.savedPlan, "The armed rule lost the plan iOS starts it with")
    try await model.setIP(node, value: "ipv4")
    XCTAssertTrue(tunnel.isOnDemandEnabled, "A catalog change dropped the armed rule")
    // On Demand connected an untrusted network while the app was stopped.
    tunnel.session.fixtureStatus = .connected
    try await model.vpn.refreshProvider()
    await model.adoptUntrustedWiFiConnection()
    XCTAssertEqual(TunnelCommandCoordinator().intent, .connected, "The app did not take over the On Demand connection")
    await model.disconnect()
    XCTAssertFalse(tunnel.isOnDemandEnabled, "Disconnect left the Wi-Fi rule armed")
    try await model.setIP(node, value: "inherit")
    XCTAssertFalse(tunnel.isOnDemandEnabled, "A catalog change re-armed a paused rule")
    // The simulator cannot start a tunnel, but Connect still records the intent.
    await model.connect()
    try await model.setIP(node, value: "ipv6")
    XCTAssertEqual(tunnel.onDemandRules?.count, 3, "Connect did not re-arm the Wi-Fi rule")
    await model.disconnect()
    var off = model.settings; off.connectOnUntrustedWiFi = false
    try await model.saveSettings(off)
    XCTAssertFalse(tunnel.isOnDemandEnabled, "Turning the rule off left On Demand on")
    try await model.saveSettings(original)
    model.vpn.manager = nil
    try await model.delete(group)
  }

  // Standard is protectOnFailure alone, Strict is Include all networks whatever protectOnFailure says, and neither the
  // plan's settings nor the installed profile depends on it. A file without the key loads as Off, also one an older
  // build saved over Standard.
  func testProtectionLevelsDecodeAndLegacyStrictStaysStrict() async throws {
    XCTAssertNil(IOSTunnelSettings().protectOnFailure)
    XCTAssertFalse(IOSTunnelSettings().retainsProtection)
    XCTAssertFalse(String(decoding: try JSONEncoder().encode(IOSTunnelSettings()), as: UTF8.self).contains("protectOnFailure"))
    var standard = IOSTunnelSettings(); standard.protectOnFailure = true
    XCTAssertTrue(standard.retainsProtection)
    XCTAssertFalse(standard.includeAllNetworks)
    // The runtime settings encode their keys in no fixed order.
    let encoder = JSONEncoder(); encoder.outputFormatting = .sortedKeys
    let runtime = try encoder.encode(IOSTunnelSettings().runtime())
    XCTAssertEqual(try encoder.encode(standard.runtime()), runtime, "The plan's settings depend on protectOnFailure")
    var saved = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(standard)) as? [String: Any])
    XCTAssertEqual(saved["protectOnFailure"] as? Bool, true)
    saved.removeValue(forKey: "protectOnFailure")
    let downgraded = try JSONDecoder().decode(IOSTunnelSettings.self, from: JSONSerialization.data(withJSONObject: saved))
    XCTAssertFalse(downgraded.retainsProtection, "An older build's save over Standard did not load as Off")
    // Legacy Strict with the key absent, false and true: one installed profile and one plan.
    let vpn = IOSVPNController()
    var installed: [[String]] = []
    for value in [nil, false, true] as [Bool?] {
      var strict = IOSTunnelSettings(); strict.includeAllNetworks = true; strict.onDemandEnabled = false
      strict.protectOnFailure = value
      XCTAssertTrue(strict.retainsProtection)
      let tunnel = FixtureTunnel(plan: Data("{}".utf8))
      vpn.manager = tunnel
      try await vpn.persist(Data("{}".utf8), settings: strict, allowOnDemand: true)
      let rules = tunnel.onDemandRules ?? []
      installed.append(["\((tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks == true)",
        "\(tunnel.isOnDemandEnabled)", "\(rules.map(\.action.rawValue))", "\(rules.map(\.interfaceTypeMatch.rawValue))",
        try encoder.encode(strict.runtime()).base64EncodedString()])
    }
    XCTAssertEqual(Set(installed).count, 1, "Legacy Strict installs differ by protectOnFailure: \(installed)")
    XCTAssertEqual(installed.first.map { Array($0.prefix(3)) }, ["true", "true", "[\(NEOnDemandRuleAction.connect.rawValue)]"])
  }

  // Off <-> Standard is policy-only: while connected, reconnecting or still connecting, with the user's On Demand off,
  // the provider neither stops nor starts and its plan stays; only the unconditional Connect rule comes and goes. So
  // it is over a tunnel that went down by itself while the app wants to be connected: Standard arms the rule over the
  // same plan. A preference save that fails keeps the previous level and rule.
  func testProtectionLevelOffStandardChangesOnlyOnDemand() async throws {
    let model = IOSAppModel()
    await model.start(); restoreSavedState(of: model)
    let original = model.settings
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Protection%20Level")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    addTeardownBlock { @MainActor in
      await model.disconnect(); model.vpn.manager = nil
      if model.settings != original { try? await model.saveSettings(original) }
      try? await model.delete(group)
    }
    var off = original
    off.onDemandEnabled = false; off.includeAllNetworks = false; off.protectOnFailure = nil; off.connectOnUntrustedWiFi = false
    if off != model.settings { try await model.saveSettings(off) }
    var standard = off; standard.protectOnFailure = true
    let plan = try await model.makePlan(nodeID: node.id)
    let standardPlan = try await model.makePlan(nodeID: node.id, settings: standard)
    XCTAssertEqual(standardPlan, plan, "The plan depends on protectOnFailure")
    let tunnel = FixtureTunnel(plan: plan)
    tunnel.session.fixtureStatus = .disconnected
    model.vpn.manager = tunnel
    let established = await model.perform(intent: .connected) { try await model.vpn.refreshProvider() }
    XCTAssertTrue(established)
    func connectRuleOnly() -> Bool {
      let rules = tunnel.onDemandRules ?? []
      return tunnel.isOnDemandEnabled && rules.count == 1 && rules.first?.action == .connect
        && rules.first?.interfaceTypeMatch == .any && rules.first?.ssidMatch == nil
    }
    for status in [NEVPNStatus.connected, .reasserting, .connecting, .disconnected] {
      tunnel.session.fixtureStatus = status
      try await model.vpn.refreshProvider()
      tunnel.isOnDemandEnabled = false; tunnel.onDemandRules = nil
      let counts = [tunnel.session.startAttempts, tunnel.session.stops, tunnel.session.switches]
      func untouched(_ step: String) {
        XCTAssertEqual([tunnel.session.startAttempts, tunnel.session.stops, tunnel.session.switches], counts, step)
        XCTAssertEqual(tunnel.session.fixtureStatus, status, step)
        XCTAssertEqual(model.vpn.savedPlan, plan, step)
      }
      let name = "while \(status.rawValue)"
      try await model.saveSettings(standard)
      XCTAssertTrue(connectRuleOnly(), "Off -> Standard \(name) did not install one Connect rule")
      XCTAssertEqual((tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planDigest"] as? Data,
                     Data(SHA256.hash(data: plan)), "Off -> Standard \(name) changed the plan's digest")
      untouched("Off -> Standard \(name)")
      try await model.saveSettings(off)
      XCTAssertFalse(tunnel.isOnDemandEnabled, "Standard -> Off \(name) left On Demand on")
      XCTAssertTrue((tunnel.onDemandRules ?? []).isEmpty, "Standard -> Off \(name) left a rule")
      untouched("Standard -> Off \(name)")
      tunnel.failNextSave = true
      do { try await model.saveSettings(standard); XCTFail("Off -> Standard \(name) succeeded although the save failed") } catch {}
      XCTAssertEqual(model.settings, off)
      XCTAssertFalse(tunnel.isOnDemandEnabled, "A failed Off -> Standard \(name) left the Connect rule")
      untouched("a failed Off -> Standard \(name)")
      try await model.saveSettings(standard)
      tunnel.failNextSave = true
      do { try await model.saveSettings(off); XCTFail("Standard -> Off \(name) succeeded although the save failed") } catch {}
      XCTAssertEqual(model.settings, standard)
      XCTAssertTrue(connectRuleOnly(), "A failed Standard -> Off \(name) did not restore the Connect rule")
      untouched("a failed Standard -> Off \(name)")
      try await model.saveSettings(off)
    }
  }

  // A connection On Demand started on an untrusted Wi-Fi network becomes the app's. Under Standard and Strict, or with
  // the user's On Demand on, its profile then carries one unconditional Connect rule instead of the Wi-Fi rule, as on
  // macOS; an explicit Stop removes it.
  func testAdoptedUntrustedWiFiConnectionKeepsOneConnectRule() async throws {
    let model = IOSAppModel()
    await model.start(); restoreSavedState(of: model)
    let original = model.settings
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Adopted%20WiFi")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    addTeardownBlock { @MainActor in
      await model.disconnect(); model.vpn.manager = nil
      if model.settings != original { try? await model.saveSettings(original) }
      try? await model.delete(group)
    }
    let tunnel = FixtureTunnel(plan: try await model.makePlan(nodeID: node.id))
    model.vpn.manager = tunnel
    for (level, onDemand) in [("Standard", false), ("Strict", false), ("Off with On Demand", true)] {
      tunnel.session.fixtureStatus = .disconnected
      try await model.vpn.refreshProvider()
      await model.disconnect()
      var base = original
      base.onDemandEnabled = onDemand; base.includeAllNetworks = level == "Strict"
      base.protectOnFailure = level == "Standard" ? true : nil
      base.connectOnUntrustedWiFi = false; base.trustedWiFiNetworks = ["Home"]
      if base != model.settings { try await model.saveSettings(base) }
      var armed = base; armed.connectOnUntrustedWiFi = true
      try await model.saveSettings(armed)
      XCTAssertEqual(tunnel.onDemandRules?.map(\.action), [.ignore, .connect, .ignore], "\(level): the Wi-Fi rule was not armed")
      let counts = [tunnel.session.startAttempts, tunnel.session.stops], plan = model.vpn.savedPlan
      tunnel.session.fixtureStatus = .connected
      try await model.vpn.refreshProvider()
      // A save the system refuses leaves the connection to be taken over again: the next attempt installs the rule.
      tunnel.failNextSave = true
      await model.adoptUntrustedWiFiConnection()
      XCTAssertEqual(tunnel.onDemandRules?.map(\.action), [.ignore, .connect, .ignore], "\(level): a refused save changed the rule")
      await model.adoptUntrustedWiFiConnection()
      XCTAssertEqual(TunnelCommandCoordinator().intent, .connected, "\(level): the app did not take the connection over")
      let rules = tunnel.onDemandRules ?? []
      XCTAssertTrue(tunnel.isOnDemandEnabled, "\(level): adoption disarmed On Demand")
      XCTAssertEqual(rules.map(\.action), [.connect], "\(level): adoption kept the conditional Wi-Fi rule")
      XCTAssertEqual(rules.first?.interfaceTypeMatch, .any)
      XCTAssertNil(rules.first?.ssidMatch)
      XCTAssertEqual([tunnel.session.startAttempts, tunnel.session.stops], counts, "\(level): adoption restarted the tunnel")
      XCTAssertEqual(model.vpn.savedPlan, plan)
      await model.disconnect()
      XCTAssertFalse(tunnel.isOnDemandEnabled, "\(level): Stop left On Demand armed")
      XCTAssertTrue((tunnel.onDemandRules ?? []).isEmpty, "\(level): Stop left a rule")
    }
  }

  // A failed automatic start keeps On Demand under Standard and Strict, so iOS starts the tunnel again; a failed
  // start the user asked for does not. Standard's provider is never stopped and started automatically.
  func testFailedAutomaticConnectKeepsOnDemandUnderProtection() async throws {
    let vpn = IOSVPNController()
    vpn.allowSimulatorConnect = true
    let plan = Data("{}".utf8)
    for level in ["Standard", "Strict"] {
      var settings = IOSTunnelSettings(); settings.onDemandEnabled = false
      settings.includeAllNetworks = level == "Strict"; settings.protectOnFailure = level == "Standard" ? true : nil
      let tunnel = FixtureTunnel(plan: plan)
      tunnel.session.fixtureStatus = .disconnected
      tunnel.session.failStart = true
      vpn.manager = tunnel
      XCTAssertFalse(vpn.allowsAutomaticProviderRestart(settings: settings), "\(level) allows an automatic restart")
      do { try await vpn.replacePlan(plan, settings: settings, automatic: true); XCTFail("\(level): the start succeeded") } catch {}
      XCTAssertEqual(tunnel.session.stops, 0, "\(level): a failed automatic start stopped the tunnel")
      XCTAssertTrue(tunnel.isOnDemandEnabled, "\(level): a failed automatic start disarmed On Demand")
      XCTAssertEqual(tunnel.onDemandRules?.map(\.action), [.connect])
      do { try await vpn.connect(plan, settings: settings); XCTFail("\(level): the start succeeded") } catch {}
      XCTAssertFalse(tunnel.isOnDemandEnabled, "\(level): a failed start the user asked for kept On Demand")
    }
  }

  // The kill switch's level is derived from both fields, a legacy Strict record whatever protectOnFailure says; picking
  // a level writes both as one choice.
  func testKillSwitchLevelDerivesFromBothFieldsAndWritesBoth() {
    for (all, protect, level) in [(false, nil, "off"), (false, false, "off"), (false, true, "standard"),
                                  (true, nil, "strict"), (true, false, "strict"), (true, true, "strict")] as [(Bool, Bool?, String)] {
      var settings = IOSTunnelSettings(); settings.includeAllNetworks = all; settings.protectOnFailure = protect
      XCTAssertEqual(settings.killSwitch.rawValue, level, "(\(all), \(String(describing: protect)))")
    }
    var settings = IOSTunnelSettings(); settings.includeAllNetworks = true; settings.protectOnFailure = false
    settings.killSwitch = .strict
    XCTAssertTrue(settings.includeAllNetworks); XCTAssertEqual(settings.protectOnFailure, true)
    settings.killSwitch = .standard
    XCTAssertFalse(settings.includeAllNetworks); XCTAssertEqual(settings.protectOnFailure, true)
    settings.killSwitch = .off
    XCTAssertFalse(settings.includeAllNetworks); XCTAssertNil(settings.protectOnFailure)
  }

  func testProtectionAndWifiContractFixture() async throws {
    var cursor = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    var fixtureURL: URL?
    for _ in 0..<8 {
      let candidate = cursor.appendingPathComponent("native/elarni-domain/tests/fixtures/protection_and_wifi.json")
      if FileManager.default.fileExists(atPath: candidate.path) { fixtureURL = candidate; break }
      cursor.deleteLastPathComponent()
    }
    let root = try XCTUnwrap(
      JSONSerialization.jsonObject(with: Data(contentsOf: try XCTUnwrap(fixtureURL))) as? [String: Any]
    )
    XCTAssertEqual(root["schemaVersion"] as? Int, 1)

    func parseLevel(_ value: Any?) throws -> AppleKillSwitchLevel {
      try XCTUnwrap(AppleKillSwitchLevel(rawValue: try XCTUnwrap(value as? String)))
    }
    func optionalBool(_ value: Any?) -> Bool? {
      if value == nil || value is NSNull { return nil }
      return value as? Bool
    }
    func expectedRule(_ raw: [String: Any]) throws -> NEOnDemandRule {
      let action = try XCTUnwrap(raw["action"] as? String)
      let rule: NEOnDemandRule = action == "connect" ? NEOnDemandRuleConnect() : NEOnDemandRuleIgnore()
      rule.interfaceTypeMatch = (raw["interfaceType"] as? String) == "wifi" ? .wiFi : .any
      if let ssids = raw["ssidMatch"] as? [String] { rule.ssidMatch = ssids }
      return rule
    }
    func evaluate(_ rules: [NEOnDemandRule], onWiFi: Bool, ssid: String?) -> NEOnDemandRuleAction {
      for rule in rules {
        let interfaceOK: Bool
        switch rule.interfaceTypeMatch {
        case .any: interfaceOK = true
        case .wiFi: interfaceOK = onWiFi
        default: interfaceOK = false
        }
        guard interfaceOK else { continue }
        if let allowed = rule.ssidMatch {
          guard onWiFi, let ssid, allowed.contains(ssid) else { continue }
        }
        return rule.action
      }
      return .ignore
    }

    var killSwitchChecked = 0
    for testCase in try XCTUnwrap(root["killSwitchCases"] as? [[String: Any]]) {
      killSwitchChecked += 1
      let name = testCase["name"] as? String ?? "unnamed"
      let kind = testCase["kind"] as? String ?? ""
      let expect = try XCTUnwrap(testCase["expect"] as? [String: Any])
      let expectedLevel = try parseLevel(expect["level"])
      let expectedRetains = expect["retainsProtection"] as? Bool == true
      switch kind {
      case "derive":
        let includeAll = testCase["includeAllNetworks"] as? Bool == true
        let protect = optionalBool(testCase["protectOnFailure"])
        XCTAssertEqual(AppleKillSwitchLevel.level(includeAllNetworks: includeAll, protectOnFailure: protect), expectedLevel, name)
        XCTAssertEqual(AppleKillSwitchLevel.retainsProtection(includeAllNetworks: includeAll, protectOnFailure: protect), expectedRetains, name)
        var settings = IOSTunnelSettings()
        settings.includeAllNetworks = includeAll
        settings.protectOnFailure = protect
        XCTAssertEqual(settings.killSwitch, expectedLevel, name)
        XCTAssertEqual(settings.retainsProtection, expectedRetains, name)
      case "transition":
        let initial = try XCTUnwrap(testCase["initial"] as? [String: Any])
        var settings = IOSTunnelSettings()
        settings.includeAllNetworks = initial["includeAllNetworks"] as? Bool == true
        settings.protectOnFailure = optionalBool(initial["protectOnFailure"])
        for rawStep in testCase["steps"] as? [String] ?? [] {
          settings.killSwitch = try parseLevel(rawStep)
        }
        XCTAssertEqual(settings.killSwitch, expectedLevel, name)
        XCTAssertEqual(settings.includeAllNetworks, expect["includeAllNetworks"] as? Bool == true, name)
        XCTAssertEqual(settings.protectOnFailure, optionalBool(expect["protectOnFailure"]), name)
        XCTAssertEqual(settings.retainsProtection, expectedRetains, name)
      case "versionDowngrade":
        var settings = IOSTunnelSettings()
        settings.killSwitch = try parseLevel(testCase["chosenLevel"])
        var encoded = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(settings)) as? [String: Any])
        encoded.removeValue(forKey: "protectOnFailure")
        let downgraded = try JSONDecoder().decode(IOSTunnelSettings.self, from: JSONSerialization.data(withJSONObject: encoded))
        XCTAssertEqual(downgraded.killSwitch, expectedLevel, name)
        XCTAssertEqual(downgraded.includeAllNetworks, expect["includeAllNetworks"] as? Bool == true, name)
        XCTAssertNil(downgraded.protectOnFailure, name)
        XCTAssertEqual(downgraded.retainsProtection, expectedRetains, name)
      default:
        XCTFail("unexpected killSwitchCases kind: \(kind)")
      }
    }

    var onDemandChecked = 0
    for testCase in try XCTUnwrap(root["onDemandCases"] as? [[String: Any]]) {
      onDemandChecked += 1
      let name = testCase["name"] as? String ?? "unnamed"
      let input = try XCTUnwrap(testCase["input"] as? [String: Any])
      let expect = try XCTUnwrap(testCase["expect"] as? [String: Any])
      var settings = IOSTunnelSettings()
      settings.includeAllNetworks = input["includeAllNetworks"] as? Bool == true
      settings.protectOnFailure = optionalBool(input["protectOnFailure"])
      settings.enforceRoutes = input["enforceRoutes"] as? Bool == true
      settings.disconnectOnSleep = input["disconnectOnSleep"] as? Bool == true
      settings.onDemandEnabled = input["onDemandEnabled"] as? Bool == true
      settings.connectOnUntrustedWiFi = input["connectOnUntrustedWiFi"] as? Bool == true
      settings.trustedWiFiNetworks = input["trustedWiFiNetworks"] as? [String] ?? []

      let armed = AppleProtectionPolicy.isUntrustedWiFiArmed(
        connectOnUntrustedWiFi: settings.connectOnUntrustedWiFi == true,
        coordinatorArmed: input["coordinatorArmed"] as? Bool == true,
        intentConnected: input["intentConnected"] as? Bool == true,
        recoveryEnabled: input["recoveryEnabled"] as? Bool == true
      )
      XCTAssertEqual(armed, expect["untrustedWiFiArmed"] as? Bool == true, name)
      XCTAssertEqual(settings.killSwitch, try parseLevel(expect["level"]), name)
      XCTAssertEqual(settings.retainsProtection, expect["retainsProtection"] as? Bool == true, name)

      let vpn = IOSVPNController()
      let tunnel = FixtureTunnel(plan: Data("{}".utf8))
      (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks =
        input["installedIncludeAllNetworks"] as? Bool == true
      vpn.manager = tunnel
      XCTAssertEqual(
        vpn.allowsAutomaticProviderRestart(settings: settings),
        expect["allowsAutomaticProviderRestart"] as? Bool == true,
        name
      )
      vpn.untrustedWiFiArmed = { armed }
      try await vpn.persist(Data("{}".utf8), settings: settings, allowOnDemand: input["allowOnDemand"] as? Bool == true)
      let expectedRules = try (expect["rules"] as? [[String: Any]] ?? []).map(expectedRule)
      XCTAssertEqual(tunnel.isOnDemandEnabled, expect["onDemandEnabled"] as? Bool == true, name)
      XCTAssertTrue(TunnelCommandCoordinator.sameRules(tunnel.onDemandRules ?? [], expectedRules), name)
      let installed = try XCTUnwrap(tunnel.protocolConfiguration as? NETunnelProviderProtocol)
      let expectedProto = try XCTUnwrap(expect["protocol"] as? [String: Any])
      XCTAssertEqual(installed.includeAllNetworks, expectedProto["includeAllNetworks"] as? Bool == true, name)
      XCTAssertEqual(installed.enforceRoutes, expectedProto["enforceRoutes"] as? Bool == true, name)
      XCTAssertEqual(installed.disconnectOnSleep, expectedProto["disconnectOnSleep"] as? Bool == true, name)
    }

    var wifiTrustChecked = 0
    for testCase in try XCTUnwrap(root["wifiTrustCases"] as? [[String: Any]]) {
      wifiTrustChecked += 1
      let name = testCase["name"] as? String ?? "unnamed"
      let trusted = testCase["trusted"] as? [String] ?? []
      let onWiFi = testCase["onWiFi"] as? Bool == true
      let ssid = (testCase["ssid"] is NSNull) ? nil : testCase["ssid"] as? String
      let expectConnect = testCase["expectConnect"] as? Bool == true
      if onWiFi {
        XCTAssertEqual(AppleProtectionPolicy.shouldConnectOnWiFi(ssid: ssid, trusted: trusted), expectConnect, name)
      }
      let rules = TunnelCommandCoordinator.untrustedWiFiRules(trusted: trusted)
      XCTAssertEqual(evaluate(rules, onWiFi: onWiFi, ssid: ssid) == .connect, expectConnect, name)
    }

    // Exercise manual Stop + relaunch persistence through TunnelCommandCoordinator + AppleProtectionPolicy.
    let suite = "com.elarni.ios.protection-wifi.\(UUID())"
    let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    TunnelCommandCoordinator(defaults: defaults).armUntrustedWiFi()
    let relaunchedArmed = TunnelCommandCoordinator(defaults: defaults)
    XCTAssertTrue(AppleProtectionPolicy.isUntrustedWiFiArmed(
      connectOnUntrustedWiFi: true, coordinatorArmed: relaunchedArmed.untrustedWiFiArmed,
      intentConnected: relaunchedArmed.intent == .connected, recoveryEnabled: false
    ))
    try relaunchedArmed.persist(.disconnected)
    let relaunchedStopped = TunnelCommandCoordinator(defaults: defaults)
    XCTAssertFalse(AppleProtectionPolicy.isUntrustedWiFiArmed(
      connectOnUntrustedWiFi: true, coordinatorArmed: relaunchedStopped.untrustedWiFiArmed,
      intentConnected: relaunchedStopped.intent == .connected, recoveryEnabled: false
    ))
    XCTAssertGreaterThanOrEqual(killSwitchChecked, 15)
    XCTAssertGreaterThanOrEqual(onDemandChecked, 15)
    XCTAssertGreaterThanOrEqual(wifiTrustChecked, 10)
  }

  // The editor treats both fields as one choice: a draft back on its saved level is not dirty (nil and false alike),
  // a merge and a revert carry both fields, and a level saved elsewhere since stays when this page did not change it.
  func testKillSwitchLevelIsOneChoiceInTheRoutesEditor() {
    func merged(_ saved: IOSTunnelSettings, _ draft: IOSTunnelSettings, base: IOSTunnelSettings) -> IOSTunnelSettings {
      ConnectionEditor.merge(kind: .routes, saved: saved, draft: draft, base: base, typed: true)
    }
    var legacy = IOSTunnelSettings(); legacy.includeAllNetworks = true
    var draft = legacy; draft.killSwitch = .standard; draft.killSwitch = .strict
    XCTAssertEqual(merged(legacy, draft, base: legacy), legacy, "Strict picked again left the draft dirty")
    XCTAssertNil(ConnectionEditor.switchSavePlan(kind: .routes, saved: legacy, draft: draft, base: legacy))
    var offFalse = IOSTunnelSettings(); offFalse.protectOnFailure = false
    draft = offFalse; draft.killSwitch = .standard; draft.killSwitch = .off
    XCTAssertEqual(merged(offFalse, draft, base: offFalse), offFalse, "Off picked again left the draft dirty")
    // Each pick carries both fields.
    let off = IOSTunnelSettings()
    for level in [IOSTunnelSettings.KillSwitch.standard, .strict] {
      draft = off; draft.killSwitch = level
      let next = merged(off, draft, base: off)
      XCTAssertEqual([next.includeAllNetworks, next.protectOnFailure == true], [level == .strict, true], "\(level)")
    }
    var strict = off; strict.killSwitch = .strict
    draft = strict; draft.killSwitch = .off
    let toOff = merged(strict, draft, base: strict)
    XCTAssertFalse(toOff.includeAllNetworks); XCTAssertNil(toOff.protectOnFailure)
    XCTAssertEqual(ConnectionEditor.switchSavePlan(kind: .routes, saved: strict, draft: draft, base: strict), .switchesOnly(toOff))
    // A concurrent save: another page saved Standard since; this page picked Strict, or picked nothing.
    var standard = off; standard.killSwitch = .standard
    draft = off; draft.killSwitch = .strict
    XCTAssertEqual(merged(standard, draft, base: off).killSwitch, .strict)
    XCTAssertEqual(merged(standard, off, base: off), standard)
    // A refused save puts both fields back as they were, unless the level was picked again since.
    var sent = legacy; sent.killSwitch = .off
    let reverted = ConnectionEditor.revertSwitches(sent, sent: sent, base: legacy, kind: .routes)
    XCTAssertEqual(reverted.includeAllNetworks, true); XCTAssertNil(reverted.protectOnFailure)
    var repicked = sent; repicked.killSwitch = .standard
    XCTAssertEqual(ConnectionEditor.revertSwitches(repicked, sent: sent, base: legacy, kind: .routes), repicked)
  }

  // A model whose settings saves go through a system save the test can hold or refuse.
  private func makeSaveFixture(_ level: IOSTunnelSettings.KillSwitch) async throws -> (model: IOSAppModel, tunnel: FixtureTunnel, cleanup: () -> Void) {
    let fixture = try makeStorageFixture()
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await model.start()
    let tunnel = FixtureTunnel(plan: Data())
    tunnel.session.fixtureStatus = .disconnected
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    var saved = model.settings; saved.killSwitch = level
    try await model.saveSettings(saved)
    return (model, tunnel, fixture.cleanup)
  }
  // Until the saves a page started, the ones its title shows, are through.
  private func settled(_ model: IOSAppModel) async {
    repeat { await Task.yield() } while model.busy || model.saveStatus == .saving
  }

  // Settings saves wait in one queue, and each is built over the settings saved when its turn comes: a save that
  // waited keeps what the save ahead of it saved, and leaves out what that one was refused.
  func testAQueuedSettingsSaveIsBuiltOverWhatIsSavedByThen() async throws {
    let (model, tunnel, cleanup) = try await makeSaveFixture(.strict); defer { cleanup() }
    let strict = model.settings
    let saves: [(String, (Page<IOSTunnelSettings>) -> Void)] = [
      ("the auto-save", { ConnectionEditor.saveSwitches(model, kind: .routes, value: $0.valueBinding, base: $0.baseBinding, queued: $0.queuedBinding) }),
      ("Save", { ConnectionEditor.save(model, kind: .routes, value: $0.valueBinding, base: $0.baseBinding, queued: $0.queuedBinding, leaving: false) }),
      ("the save on leaving", { ConnectionEditor.save(model, kind: .routes, value: $0.valueBinding, base: $0.baseBinding, queued: $0.queuedBinding, leaving: true) }),
      ("a General switch", { _ in model.launchShown { try await model.saveSettings { $0.hideVPNIcon = true } } }),
    ]
    for (name, save) in saves {
      // Home's Switch to Standard is on its way; a page that opened on Strict saves Hide VPN icon behind it.
      var page = Page(strict); page.value.hideVPNIcon = true
      tunnel.pauseSave = true
      let home = Task { await model.perform { try await model.saveSettings { $0.killSwitch = .standard } } }
      save(page)
      while tunnel.pendingSave == nil { await Task.yield() }
      tunnel.resumeSave()
      _ = await home.value; await settled(model)
      XCTAssertEqual(model.settings.killSwitch, .standard, "\(name) put Strict back")
      XCTAssertEqual(model.settings.hideVPNIcon, true, name)
      try await model.saveSettings(strict)
      // Standard is refused while the page's save waits behind it: that save does not carry Standard.
      page = Page(strict); page.value.hideVPNIcon = true
      tunnel.pauseSave = true
      let refused = Task { await model.perform(reportError: false) { try await model.saveSettings { $0.killSwitch = .standard } } }
      while tunnel.pendingSave == nil { await Task.yield() }
      save(page)
      tunnel.resumeSave(error: IOSAppError.providerUnavailable)
      _ = await refused.value; await settled(model)
      XCTAssertEqual(model.settings.killSwitch, .strict, "\(name) saved the level the save ahead of it was refused")
      XCTAssertEqual(model.settings.hideVPNIcon, true, name)
      try await model.saveSettings(strict)
    }
  }

  // A level picked again during its own save: the draft is back on what the page started from, but not on what the
  // save in flight leaves, so the pick's auto-save carries it, behind the auto-save and behind Save. A page left
  // meanwhile with one more change saves that change behind them.
  func testALevelPickedAgainDuringItsSaveIsSaved() async throws {
    let (model, tunnel, cleanup) = try await makeSaveFixture(.strict); defer { cleanup() }
    let strict = model.settings
    let saves: [(String, (Page<IOSTunnelSettings>) -> Void)] = [
      ("the auto-save", { ConnectionEditor.saveSwitches(model, kind: .routes, value: $0.valueBinding, base: $0.baseBinding, queued: $0.queuedBinding) }),
      ("Save", { ConnectionEditor.save(model, kind: .routes, value: $0.valueBinding, base: $0.baseBinding, queued: $0.queuedBinding, leaving: false) }),
    ]
    for (name, save, left) in saves.flatMap({ save in [false, true].map { (save.0, save.1, $0) } }) {
      let page = Page(strict)
      page.value.killSwitch = .off
      tunnel.pauseSave = true
      save(page)
      while tunnel.pendingSave == nil { await Task.yield() }
      page.value.killSwitch = .strict
      // A page left right now has the pick to save.
      XCTAssertTrue(ConnectionEditor.dirty(model, kind: .routes, value: page.value, base: page.base, queued: page.queued), name)
      ConnectionEditor.saveSwitches(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding)
      if left {
        page.value.hideVPNIcon = true
        ConnectionEditor.save(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding, leaving: true)
      }
      XCTAssertEqual(model.settings.killSwitch, .off, "\(name): Off is not on its way")
      tunnel.resumeSave(); await settled(model)
      XCTAssertEqual([model.settings.includeAllNetworks, model.settings.protectOnFailure == true], [true, true], "\(name) left Off saved")
      XCTAssertEqual(model.settings.hideVPNIcon == true, left, name)
      XCTAssertEqual(page.value.killSwitch, .strict, name)
      XCTAssertEqual(page.base.killSwitch, .strict, name)
      XCTAssertNil(ConnectionEditor.switchSavePlan(kind: .routes, saved: model.settings, draft: page.value, base: page.base), name)
      try await model.saveSettings(strict)
    }
  }

  // A page left with a level picked saves it. Refused, the level goes back: it is not shown as set, and does not save
  // itself on return. Save on an open page keeps the draft for another try.
  func testARefusedSaveOnLeavingPutsTheLevelBack() async throws {
    let (model, tunnel, cleanup) = try await makeSaveFixture(.off); defer { cleanup() }
    let off = model.settings
    for leaving in [true, false] {
      let page = Page(off); page.value.killSwitch = .strict
      tunnel.pauseSave = true
      ConnectionEditor.save(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding, leaving: leaving)
      while tunnel.pendingSave == nil { await Task.yield() }
      // Back on the page before the save is through: the settings hold Strict by then, the base stays on what is saved.
      ConnectionEditor.refresh(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queued)
      tunnel.resumeSave(error: IOSAppError.providerUnavailable)
      await settled(model)
      XCTAssertEqual(model.settings, off, "leaving: \(leaving)")
      XCTAssertEqual(page.value.killSwitch, leaving ? .off : .strict)
      if leaving {
        XCTAssertEqual(page.value, off)
        XCTAssertNil(ConnectionEditor.switchSavePlan(kind: .routes, saved: model.settings, draft: page.value, base: page.base))
      }
      model.errorMessage = nil
    }
  }

  // A page opened while a save that was refused later was on its way shows that save's level. A save of the page with
  // one more change made during it saves neither that level nor shows it: it was not picked here.
  func testAPageSaveDoesNotCarryWhatWasNotChangedOnThePage() async throws {
    let (model, tunnel, cleanup) = try await makeSaveFixture(.strict); defer { cleanup() }
    var opened = model.settings; opened.killSwitch = .standard
    let page = Page(opened); page.value.muxEnabled.toggle()
    tunnel.pauseSave = true
    ConnectionEditor.save(model, kind: .advanced, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding, leaving: false)
    while tunnel.pendingSave == nil { await Task.yield() }
    page.value.sniffingEnabled.toggle()
    ConnectionEditor.saveSwitches(model, kind: .advanced, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding)
    tunnel.resumeSave(); await settled(model)
    XCTAssertFalse(ConnectionEditor.dirty(model, kind: .advanced, value: page.value, base: page.base, queued: page.queued))
    XCTAssertEqual(model.settings.killSwitch, .strict)
    XCTAssertEqual([model.settings.muxEnabled, model.settings.sniffingEnabled], [page.value.muxEnabled, page.value.sniffingEnabled])
    XCTAssertEqual(page.value, model.settings)
    XCTAssertEqual(page.base, model.settings)
  }

  // Favorites first flipped back while its save waits: the flip saves itself after its pause, and a page left before
  // that has it to save, with what else was changed there.
  func testAFavoritesFirstFlipDuringItsSaveIsSaved() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await model.start()
    for left in [false, true] {
      let page = Page(model.preferences), last = page.value.favoritesFirst ?? true
      page.value.favoritesFirst = !last
      PreferencesEditor.saveSwitch(model, kind: .general, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding)
      page.value.favoritesFirst = last
      XCTAssertTrue(PreferencesEditor.dirty(model, kind: .general, value: page.value, base: page.base, queued: page.queued))
      if left {
        page.value.serverOrder = page.value.serverOrder == "name" ? "provider" : "name"
        PreferencesEditor.save(model, kind: .general, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding, leaving: true)
      } else {
        PreferencesEditor.saveSwitch(model, kind: .general, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding)
      }
      await settled(model)
      XCTAssertEqual(model.preferences.favoritesFirst, last, "left: \(left)")
      XCTAssertEqual(model.preferences.serverOrder, page.value.serverOrder)
      XCTAssertEqual(page.base, model.preferences)
      XCTAssertNil(page.queued)
    }
  }

  // Saves asked for on two pages run in that order, also when the first page's was asked for during its own save:
  // Standard is on its way from Settings, Off is picked there and the page left; Routing's page then picks Strict.
  // Standard is refused: Off is saved, then Strict, the last one picked.
  func testSavesOfTwoPagesRunInTheOrderTheyWereAskedFor() async throws {
    let (model, tunnel, cleanup) = try await makeSaveFixture(.strict); defer { cleanup() }
    let first = Page(model.settings); first.value.killSwitch = .standard
    tunnel.pauseSave = true
    ConnectionEditor.saveSwitches(model, kind: .routes, value: first.valueBinding, base: first.baseBinding, queued: first.queuedBinding)
    while tunnel.pendingSave == nil { await Task.yield() }
    first.value.killSwitch = .off
    XCTAssertTrue(ConnectionEditor.dirty(model, kind: .routes, value: first.value, base: first.base, queued: first.queued))
    ConnectionEditor.save(model, kind: .routes, value: first.valueBinding, base: first.baseBinding, queued: first.queuedBinding, leaving: true)
    let second = Page(model.settings); second.value.killSwitch = .strict
    ConnectionEditor.saveSwitches(model, kind: .routes, value: second.valueBinding, base: second.baseBinding, queued: second.queuedBinding)
    tunnel.resumeSave(error: IOSAppError.providerUnavailable)
    await settled(model)
    XCTAssertEqual(model.settings.killSwitch, .strict)
    XCTAssertEqual([first.queued == nil, second.queued == nil], [true, true])
    model.errorMessage = nil
  }

  // A page left during its save is saved as it was left: what is typed after returning stays in the draft.
  func testALeavingSaveCarriesThePageAsItWasLeft() async throws {
    let (model, tunnel, cleanup) = try await makeSaveFixture(.off); defer { cleanup() }
    let page = Page(model.settings); page.value.killSwitch = .standard
    tunnel.pauseSave = true
    ConnectionEditor.saveSwitches(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding)
    while tunnel.pendingSave == nil { await Task.yield() }
    page.value.excludedRoutes = ["10.0.0.0/9"]
    ConnectionEditor.save(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding, leaving: true)
    page.value.excludedRoutes = ["10.0.0.0/3"]
    tunnel.resumeSave(); await settled(model)
    XCTAssertEqual(model.settings.killSwitch, .standard)
    XCTAssertEqual(model.settings.excludedRoutes, ["10.0.0.0/9"])
    XCTAssertEqual(page.value.excludedRoutes, ["10.0.0.0/3"])
    XCTAssertTrue(ConnectionEditor.dirty(model, kind: .routes, value: page.value, base: page.base, queued: page.queued))
  }

  // A level picked, picked back and picked again while its first save waits is saved by the later saves: the first
  // one being refused does not put it back.
  func testALevelPickedAgainBehindARefusedSaveIsKept() async throws {
    let (model, tunnel, cleanup) = try await makeSaveFixture(.strict); defer { cleanup() }
    let page = Page(model.settings)
    let pick: (IOSTunnelSettings.KillSwitch) -> Void = { level in
      page.value.killSwitch = level
      ConnectionEditor.saveSwitches(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding)
    }
    tunnel.pauseSave = true
    pick(.standard)
    while tunnel.pendingSave == nil { await Task.yield() }
    pick(.strict); pick(.standard)
    tunnel.resumeSave(error: IOSAppError.providerUnavailable); await settled(model)
    XCTAssertEqual(model.settings.killSwitch, .standard)
    XCTAssertEqual(page.value.killSwitch, .standard)
    XCTAssertEqual(page.base.killSwitch, .standard)
    XCTAssertNil(page.queued)
    model.errorMessage = nil
  }

  // A switch that saves itself with the typed fields it needs has them on their way too: one of them typed back
  // meanwhile is a change, and the page left then saves it.
  func testAFieldTypedBackBehindAFullDraftAutoSaveIsSaved() async throws {
    let (model, tunnel, cleanup) = try await makeSaveFixture(.off); defer { cleanup() }
    var ports = model.settings; ports.socksPort = 10891; ports.httpPort = 10891; ports.httpInboundEnabled = false
    try await model.saveSettings(ports)
    let page = Page(model.settings)
    page.value.socksPort = 10890; page.value.httpInboundEnabled = true
    tunnel.pauseSave = true
    ConnectionEditor.saveSwitches(model, kind: .connection, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding)
    while tunnel.pendingSave == nil { await Task.yield() }
    page.value.httpPort = 10892; page.value.socksPort = 10891
    ConnectionEditor.save(model, kind: .connection, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding, leaving: true)
    tunnel.resumeSave(); await settled(model)
    XCTAssertEqual([model.settings.socksPort, model.settings.httpPort], [10891, 10892])
    XCTAssertTrue(model.settings.httpInboundEnabled)
    XCTAssertEqual(page.base, model.settings)
  }

  // A switch that joined the queue to be saved alone is not saved with typed fields when its turn finds it cannot
  // be saved alone any more: the saves behind it were compared with the switch alone. It stays in the draft.
  func testASwitchSaveTakesNoTypedFieldsItDidNotJoinTheQueueWith() async throws {
    let (model, tunnel, cleanup) = try await makeSaveFixture(.off); defer { cleanup() }
    var ports = model.settings; ports.socksPort = 10890; ports.httpPort = 10891; ports.httpInboundEnabled = false
    try await model.saveSettings(ports)
    let page = Page(model.settings)
    tunnel.pauseSave = true
    model.launchShown { try await model.saveSettings { $0.killSwitch = .strict } }
    while tunnel.pendingSave == nil { await Task.yield() }
    model.launchShown { try await model.saveSettings { $0.socksPort = 10891 } }
    page.value.httpPort = 10892; page.value.httpInboundEnabled = true
    ConnectionEditor.saveSwitches(model, kind: .connection, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding)
    tunnel.resumeSave(); await settled(model)
    XCTAssertEqual([model.settings.socksPort, model.settings.httpPort], [10891, 10891])
    XCTAssertFalse(model.settings.httpInboundEnabled)
    XCTAssertEqual(page.value.httpPort, 10892)
    XCTAssertTrue(page.value.httpInboundEnabled)
    XCTAssertTrue(ConnectionEditor.dirty(model, kind: .connection, value: page.value, base: page.base, queued: page.queued))
  }

  // A switch that joined the queue with the typed fields it needs saves them at its turn, also when a save ahead of
  // it was refused and the switch could be saved alone by then: the page was left clean, nothing else saves them.
  func testAFullDraftAutoSaveSavesItsTypedFieldsBehindARefusedSave() async throws {
    let (model, tunnel, cleanup) = try await makeSaveFixture(.off); defer { cleanup() }
    _ = try await model.saveSettings { $0.includedRoutes = ["10.0.0.0/8"] }
    tunnel.pauseSave = true
    model.launchShown { try await model.saveSettings { $0.includedRoutes = ["0.0.0.0/0"] } }
    while tunnel.pendingSave == nil { await Task.yield() }
    let page = Page(model.settings)
    page.value.includedRoutes = ["172.16.0.0/12"]; page.value.enforceRoutes = true
    ConnectionEditor.saveSwitches(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding)
    XCTAssertFalse(ConnectionEditor.dirty(model, kind: .routes, value: page.value, base: page.base, queued: page.queued))
    tunnel.resumeSave(error: IOSAppError.providerUnavailable); await settled(model)
    XCTAssertEqual(model.settings.includedRoutes, ["172.16.0.0/12"])
    XCTAssertTrue(model.settings.enforceRoutes)
    model.errorMessage = nil
  }

  // A switch that joined the queue to be saved alone and cannot be when its turn comes (a save ahead of it was
  // refused) is left to the next save of the page: the save on leaving carries it with the typed fields it needs.
  func testASwitchSaveSkippedAtItsTurnIsCarriedByTheSaveOnLeaving() async throws {
    let (model, tunnel, cleanup) = try await makeSaveFixture(.off); defer { cleanup() }
    tunnel.pauseSave = true
    model.launchShown { try await model.saveSettings { $0.includedRoutes = ["10.0.0.0/8"] } }
    while tunnel.pendingSave == nil { await Task.yield() }
    let page = Page(model.settings)
    page.value.includedRoutes = ["172.16.0.0/12"]; page.value.enforceRoutes = true
    ConnectionEditor.saveSwitches(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding)
    ConnectionEditor.save(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding, leaving: true)
    tunnel.resumeSave(error: IOSAppError.providerUnavailable); await settled(model)
    XCTAssertEqual(model.settings.includedRoutes, ["172.16.0.0/12"])
    XCTAssertTrue(model.settings.enforceRoutes)
    XCTAssertEqual(page.base, model.settings)
    XCTAssertNil(page.queued)
    model.errorMessage = nil
  }

  // A skipped switch save does not hold back the one behind it: a level picked after it is saved alone, and the
  // skipped switch is left to a save that can carry it, here the save on leaving with the route it needs.
  func testASkippedSwitchSaveDoesNotHoldBackTheOneBehindIt() async throws {
    let (model, tunnel, cleanup) = try await makeSaveFixture(.off); defer { cleanup() }
    let saved = model.settings
    for typed in [false, true] {
      tunnel.pauseSave = true
      model.launchShown { try await model.saveSettings { $0.includedRoutes = ["10.0.0.0/8"] } }
      while tunnel.pendingSave == nil { await Task.yield() }
      let page = Page(model.settings)
      let save = { ConnectionEditor.saveSwitches(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding) }
      page.value.enforceRoutes = true; save(); page.value.killSwitch = .standard; save()
      XCTAssertFalse(ConnectionEditor.dirty(model, kind: .routes, value: page.value, base: page.base, queued: page.queued))
      if typed {
        page.value.includedRoutes = ["172.16.0.0/12"]
        ConnectionEditor.save(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding, leaving: true)
      }
      tunnel.resumeSave(error: IOSAppError.providerUnavailable); await settled(model)
      XCTAssertEqual(model.settings.killSwitch, .standard, "typed: \(typed)")
      XCTAssertEqual(model.settings.enforceRoutes, typed)
      XCTAssertEqual(model.settings.includedRoutes, typed ? ["172.16.0.0/12"] : saved.includedRoutes)
      model.errorMessage = nil; try await model.saveSettings(saved)
    }
  }

  // A save that went without a skipped one moves on what the skipped one is compared with: Off saved that way and
  // Standard picked back before leaving saves Standard, not Off.
  func testALevelPickedBackAfterASaveThatWentWithoutASkippedOneIsSaved() async throws {
    let (model, tunnel, cleanup) = try await makeSaveFixture(.standard); defer { cleanup() }
    tunnel.pauseSave = true
    model.launchShown { try await model.saveSettings { $0.includedRoutes = ["10.0.0.0/8"] } }
    while tunnel.pendingSave == nil { await Task.yield() }
    let page = Page(model.settings)
    let save = { ConnectionEditor.saveSwitches(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding) }
    page.value.enforceRoutes = true; save(); page.value.killSwitch = .off; save()
    page.value.includedRoutes = ["172.16.0.0/12"]; page.value.killSwitch = .standard
    ConnectionEditor.save(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding, leaving: true)
    tunnel.resumeSave(error: IOSAppError.providerUnavailable); await settled(model)
    XCTAssertEqual(model.settings.killSwitch, .standard)
    XCTAssertTrue(model.settings.enforceRoutes)
    XCTAssertEqual(model.settings.includedRoutes, ["172.16.0.0/12"])
  }

  // A page opened while a level was on its way shows it. The level refused, the page's own switch save shows what
  // is saved in the fields it did not change.
  func testASwitchSaveShowsWhatIsSavedInWhatThePageDidNotChange() async throws {
    let (model, tunnel, cleanup) = try await makeSaveFixture(.off); defer { cleanup() }
    let first = Page(model.settings); first.value.killSwitch = .strict
    tunnel.pauseSave = true
    ConnectionEditor.saveSwitches(model, kind: .routes, value: first.valueBinding, base: first.baseBinding, queued: first.queuedBinding)
    while tunnel.pendingSave == nil { await Task.yield() }
    let second = Page(model.settings)
    XCTAssertEqual(second.value.killSwitch, .strict)
    second.value.hideVPNIcon = true
    ConnectionEditor.saveSwitches(model, kind: .routes, value: second.valueBinding, base: second.baseBinding, queued: second.queuedBinding)
    tunnel.resumeSave(error: IOSAppError.providerUnavailable); await settled(model)
    XCTAssertEqual(model.settings.killSwitch, .off)
    XCTAssertEqual(model.settings.hideVPNIcon, true)
    XCTAssertEqual(second.value, model.settings)
    XCTAssertEqual(second.base, model.settings)
    model.errorMessage = nil
  }

  // A refused Save keeps its draft for another try, also when a later save of the page, which does not carry what
  // was refused, goes through.
  func testARefusedSaveStaysInTheDraftBehindALaterSave() async throws {
    let (model, tunnel, cleanup) = try await makeSaveFixture(.off); defer { cleanup() }
    let page = Page(model.settings), routes = model.settings.excludedRoutes
    page.value.excludedRoutes = ["10.0.0.0/9"]
    tunnel.pauseSave = true
    ConnectionEditor.save(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding, leaving: false)
    while tunnel.pendingSave == nil { await Task.yield() }
    page.value.hideVPNIcon = true
    ConnectionEditor.save(model, kind: .routes, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding, leaving: true)
    tunnel.resumeSave(error: IOSAppError.providerUnavailable); await settled(model)
    XCTAssertEqual(model.settings.excludedRoutes, routes)
    XCTAssertEqual(model.settings.hideVPNIcon, true)
    XCTAssertEqual(page.value.excludedRoutes, ["10.0.0.0/9"])
    XCTAssertNil(page.queued)
    XCTAssertTrue(ConnectionEditor.dirty(model, kind: .routes, value: page.value, base: page.base, queued: page.queued))
    model.errorMessage = nil
  }

  // A refused recovery save puts the switch back on what the page opened with, so a refused edit of the plan alone
  // leaves it; a switch flipped again since stays.
  func testARefusedRecoverySaveKeepsASwitchThatWasNotFlipped() {
    XCTAssertTrue(RecoveryEditor.refusedSwitch(true, sent: true, opened: true))
    XCTAssertFalse(RecoveryEditor.refusedSwitch(true, sent: true, opened: false))
    XCTAssertFalse(RecoveryEditor.refusedSwitch(false, sent: true, opened: true))
  }

  // Recovery turned on and off again before its save ran: the save going through leaves the switch as flipped last,
  // and the page has that to save.
  func testARecoverySwitchFlippedBackDuringItsSaveIsKept() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Recovery")
    try await model.select(group.nodes[0])
    let on = AutomationConfiguration(enabled: true, policy: .fixed, subscriptionID: group.id, nodeIDs: [group.nodes[0].id],
      targets: [.init(id: "a", url: "https://a.invalid/204", expectedStatus: 204, expectedBody: "")])
    var off = on; off.enabled = false
    let plan = RecoveryEditor.PlanEdits(backups: [], fastest: false, ownAddress: false, url1: "", status1: 204, body1: "")
    let page = Page(off), opened = Page<RecoveryEditor.Edits?>(.init(enabled: false, plan: plan)), queue = Page(RecoveryEditor.Edits(enabled: false, plan: plan))
    let save: (AutomationConfiguration) -> Void = {
      RecoveryEditor.save(model, automation: $0, sent: .init(enabled: $0.enabled, plan: plan), value: page.valueBinding,
                          opened: opened.valueBinding, queued: queue.queuedBinding, putBack: true)
    }
    page.value.enabled = true; save(on)
    page.value.enabled = false
    XCTAssertEqual(RecoveryEditor.ahead(opened.value, queue.queued)?.enabled, true)
    await settled(model)
    XCTAssertTrue(model.preferences.automation.enabled)
    XCTAssertEqual([page.value.enabled, opened.value?.enabled == true, queue.queued == nil], [false, true, true])
    save(off); await settled(model)
    XCTAssertFalse(model.preferences.automation.enabled)
    XCTAssertEqual([page.value.enabled, opened.value?.enabled == false, queue.queued == nil], [false, true, true])
  }

  // Preferences the same: a pin saved while a page's save waited stays.
  func testAQueuedPreferencesSaveKeepsWhatWasSavedMeanwhile() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await model.start()
    let page = Page(model.preferences)
    page.value.serverOrder = page.value.serverOrder == "name" ? "provider" : "name"
    PreferencesEditor.save(model, kind: .general, value: page.valueBinding, base: page.baseBinding, queued: page.queuedBinding, leaving: false)
    var pinned = model.preferences; pinned.pinned.append("pinned-meanwhile")
    try model.savePreferences(pinned)
    await settled(model)
    XCTAssertEqual(model.preferences.pinned, pinned.pinned)
    XCTAssertEqual(model.preferences.serverOrder, page.value.serverOrder)
    XCTAssertEqual(page.base, model.preferences)
  }

  // The warning names what goes Direct in the order given, a possible source marked; it shows for Strict alone and only
  // with something known to go Direct.
  func testStrictDirectWarningNamesTheSourcesOnlyForStrict() {
    let sources = [DirectSource(id: .profileOwn, certainty: .certain), DirectSource(id: .rules, certainty: .possible),
                   DirectSource(id: .defaultRoute, certainty: .certain), DirectSource(id: .dns, certainty: .certain),
                   DirectSource(id: .perApp, certainty: .certain)]
    var settings = IOSTunnelSettings(); settings.killSwitch = .strict
    XCTAssertEqual(settings.strictDirectWarning(sources),
      "In Strict mode iOS blocks Direct connections. Going Direct now: the provider profile’s own rules, " +
      "routing rules (possibly), the default route, DNS, per-app rules. " +
      "Standard removes the system-level block and keeps Direct working.")
    XCTAssertNil(settings.strictDirectWarning(nil))
    XCTAssertNil(settings.strictDirectWarning([]))
    for level in [IOSTunnelSettings.KillSwitch.standard, .off] {
      settings.killSwitch = level
      XCTAssertNil(settings.strictDirectWarning(sources), "\(level)")
    }
  }

  // After the update: Strict with something going Direct says so on Home once the answer is known, beside any other
  // notice, until it is answered; only the answer marks it seen. Not known shows and marks nothing; another level takes
  // it away unmarked.
  func testStrictDirectNoticeStaysUntilItIsAnswered() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await model.start()
    XCTAssertTrue(model.loaded)
    var strict = model.settings; strict.killSwitch = .strict
    try await model.saveSettings(strict)
    await model.noteStrictDirect()
    XCTAssertNil(model.strictDirectNotice, "a notice without a selected server")
    XCTAssertFalse(fixture.defaults.bool(forKey: IOSAppModel.strictDirectNoticeKey), "marked while not known")
    try await model.importInput("socks://127.0.0.1:1080#Strict%20Direct")
    let node = try XCTUnwrap(model.selected)
    try await model.editRouting { _ = try $0.importContent(#"{"Name":"Strict Direct","DirectSites":["domain:example.com"],"# +
      #""RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#, selectedSubscriptionID: nil) }
    model.reload()
    let profile = try XCTUnwrap(model.routingProfiles.first { $0.name == "Strict Direct" }?.id)
    try await model.editRouting { _ = try $0.assign(subscriptionID: node.subscriptionID, profileID: profile) }
    let sources = await model.directSources()
    let expected = try XCTUnwrap(model.settings.strictDirectWarning(sources), "\(String(describing: sources))")
    model.notice = "Another notice"
    await model.noteStrictDirect()
    XCTAssertEqual(model.strictDirectNotice, expected)
    XCTAssertEqual(model.notice, "Another notice")
    XCTAssertFalse(fixture.defaults.bool(forKey: IOSAppModel.strictDirectNoticeKey), "marked before it was answered")
    // Another level takes it away; back on Strict it is said again.
    var standard = model.settings; standard.killSwitch = .standard
    try await model.saveSettings(standard)
    await model.noteStrictDirect()
    XCTAssertNil(model.strictDirectNotice)
    var again = model.settings; again.killSwitch = .strict
    try await model.saveSettings(again)
    await model.noteStrictDirect()
    XCTAssertEqual(model.strictDirectNotice, expected)
    XCTAssertFalse(fixture.defaults.bool(forKey: IOSAppModel.strictDirectNoticeKey))
    model.answerStrictDirect()
    XCTAssertNil(model.strictDirectNotice)
    XCTAssertTrue(fixture.defaults.bool(forKey: IOSAppModel.strictDirectNoticeKey))
    await model.noteStrictDirect()
    XCTAssertNil(model.strictDirectNotice, "the notice showed after it was answered")
  }

  // Stop frees route models and asset revisions that nothing names. The files
  // of the saved plan stay: iOS can start the provider with it at any time.
  func testStopReclaimsRoutingFilesTheSavedPlanDoesNotName() async throws {
    let model = IOSAppModel()
    await model.start()
    let routing = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: false)
      .appendingPathComponent("Elarni/Routing", isDirectory: true)
    let route = "route-model-" + String(repeating: "a", count: 64) + ".json"
    let asset = UUID().uuidString.lowercased()
    // The route model of a backup the plan holds under its own rules is read at every start, as the plan's own is.
    let backup = "route-model-" + String(repeating: "c", count: 64) + ".json"
    let files = [routing.appendingPathComponent("Revisions/" + route),
                 routing.appendingPathComponent("Revisions/route-model-" + String(repeating: "b", count: 64) + ".json"),
                 routing.appendingPathComponent("Assets/" + asset),
                 routing.appendingPathComponent("Assets/" + UUID().uuidString.lowercased()),
                 routing.appendingPathComponent("Revisions/" + backup)]
    defer { files.forEach { try? FileManager.default.removeItem(at: $0) } }
    for file in [files[0], files[1], files[4]] { try Data("{}".utf8).write(to: file) }
    for directory in files[2...3] { try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false) }
    let plan = TunnelPlan(schemaVersion: 1, secretRef: "fixture", socksPort: 10890, mtu: 1500,
      dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:], outboundFormat: .xrayProfile,
      fallbackAction: .proxy, routingRevision: route, routingDigest: String(repeating: "a", count: 64),
      assetRevision: asset, backend: .nativeTun2Proxy, settings: .defaults,
      failover: TunnelFailover(servers: ["fixture-backup"], targets: ["https://check.example/204"],
        members: [.init(routingRevision: backup, routingDigest: String(repeating: "c", count: 64), sameGeofiles: true)]))
    model.vpn.manager = FixtureTunnel(plan: try JSONEncoder().encode(plan))
    defer { model.vpn.manager = nil }
    try await model.vpn.refreshProvider()
    await model.perform {}
    XCTAssertEqual(files.map { FileManager.default.fileExists(atPath: $0.path) }, [true, true, true, true, true],
      "A running provider may still read any of these files")
    await model.disconnect()
    XCTAssertNil(model.errorMessage)
    XCTAssertEqual(files.map { FileManager.default.fileExists(atPath: $0.path) }, [true, false, true, false, true])
  }

  // On Demand waiting reads as disconnected, but iOS starts the provider from the
  // saved plan, so a server picked meanwhile must reach that plan.
  func testSelectWhileOnDemandWaitsSavesNewServerPlan() async throws {
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Waiting%20First\nsocks://127.0.0.1:1081#Waiting%20Second")
    let first = try XCTUnwrap(group.nodes.first), second = try XCTUnwrap(group.nodes.last)
    try await model.select(first)
    let original = model.settings
    var next = original; next.onDemandEnabled = true
    try await model.saveSettings(next)
    let firstPlan = try await model.makePlan(nodeID: first.id)
    let tunnel = FixtureTunnel(plan: firstPlan)
    tunnel.session.fixtureStatus = .disconnected
    tunnel.isOnDemandEnabled = true
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    // The simulator cannot start a tunnel, but Connect still records the intent.
    await model.connect()
    XCTAssertEqual(model.vpn.savedPlan, firstPlan)
    try await model.select(second)
    XCTAssertEqual(model.selectedID, second.id)
    let secondPlan = try await model.makePlan(nodeID: second.id)
    XCTAssertNotEqual(firstPlan, secondPlan)
    XCTAssertEqual(model.vpn.savedPlan, secondPlan, "On Demand would start the previously selected server")
    await model.disconnect()
    try await model.saveSettings(original)
    model.vpn.manager = nil
    try await model.delete(group)
  }

  // Shortcuts, Siri and the Control Center toggle run the app's own Connect and Stop.
  func testConnectionIntentsConnectAndStopThroughTheApp() async throws {
    let app = IOSAppModel.shared, model = IOSAppModel()
    IOSAppModel.shared = model
    defer { IOSAppModel.shared = app }
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Shortcut%20Server")
    try await model.select(try XCTUnwrap(group.nodes.first))
    let tunnel = FixtureTunnel(plan: Data())
    tunnel.session.fixtureStatus = .disconnected
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    // The simulator cannot start a tunnel; Shortcuts shows the app's reason instead of a success.
    do { _ = try await ConnectIntent().perform(); XCTFail("Connect succeeded without a tunnel") }
    catch let error as ConnectionIntentError { XCTAssertTrue(error.message.contains("signed app"), error.message) }
    tunnel.session.fixtureStatus = .connected
    try await model.vpn.refreshProvider()
    _ = try await ConnectIntent().perform()
    XCTAssertEqual(tunnel.session.fixtureStatus, .connected, "Connect stopped the running VPN")
    let control = ConnectionControlIntent(); control.value = false
    _ = try await control.perform()
    XCTAssertEqual(tunnel.session.fixtureStatus, .disconnected)
    XCTAssertFalse(model.vpn.active)
    tunnel.session.fixtureStatus = .connected
    try await model.vpn.refreshProvider()
    _ = try await ToggleConnectionIntent().perform()
    XCTAssertEqual(tunnel.session.fixtureStatus, .disconnected)
    // The notice that On Demand restarted the VPN offers Turn Off; opening the notice stops nothing.
    tunnel.session.fixtureStatus = .connected
    try await model.vpn.refreshProvider()
    await NotificationActions.perform(UNNotificationDefaultActionIdentifier)
    XCTAssertEqual(tunnel.session.fixtureStatus, .connected, "Opening the notice stopped the VPN")
    await NotificationActions.perform(IOSOnDemandRestart.turnOff)
    XCTAssertEqual(tunnel.session.fixtureStatus, .disconnected, "Turn Off left the VPN running")
    _ = try await DisconnectIntent().perform()
    XCTAssertNil(model.errorMessage)
    XCTAssertEqual(ElarniShortcuts.appShortcuts.count, 3)
    model.vpn.manager = nil
    try await model.delete(group)
  }

  // R1-4: Shortcuts ConnectIntent / ConnectionIntents.set(true) refreshes a reasserting provider and
  // routes failed-core recovery through model.connect() after the automatic core restart budget is spent.
  func testConnectIntentRecoversFailedCoreAfterBudgetExhausted() async throws {
    let app = IOSAppModel.shared, model = IOSAppModel()
    IOSAppModel.shared = model
    defer { IOSAppModel.shared = app }
    await model.start(); restoreSavedState(of: model)
    let originalSettings = model.settings, originalPrefs = model.preferences
    var clock = 2_000.0
    model.coreRestartNow = { clock }; model.coreRestarts = CoreRestartBudget()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#IntentRecover%20Node")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    var strict = originalSettings; strict.includeAllNetworks = true; strict.onDemandEnabled = true
    if strict != model.settings { try await model.saveSettings(strict) }
    var recoveryOff = originalPrefs; recoveryOff.automation.enabled = false
    try model.savePreferences(recoveryOff)
    let tunnel = try await fixtureTunnel(model, on: node)
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true
    model.vpn.allowSimulatorConnect = true
    addTeardownBlock { @MainActor in
      model.vpn.allowSimulatorConnect = false; await model.disconnect(); model.vpn.manager = nil
      try? model.savePreferences(originalPrefs)
      if model.settings != originalSettings { try? await model.saveSettings(originalSettings) }
      try? await model.delete(group)
    }

    func crashCore() async throws {
      tunnel.session.fixtureStatus = .reasserting
      tunnel.session.providerState = "protectedFailure"
      tunnel.session.bridgeLost = false
      try await model.vpn.refreshProvider()
      XCTAssertTrue(model.vpn.failed)
    }

    // Exhaust the 2-per-10m automatic core restart budget, leaving the 3rd crash in reasserting protectedFailure.
    try await crashCore(); await model.restartStoppedCoreIfNeeded(requireForeground: false)
    clock += 60; try await crashCore(); await model.restartStoppedCoreIfNeeded(requireForeground: false)
    clock += 60; try await crashCore(); await model.restartStoppedCoreIfNeeded(requireForeground: false)
    XCTAssertEqual(model.vpn.status, .reasserting)
    XCTAssertTrue(model.vpn.failed)

    let switchesBefore = tunnel.session.switches, stopsBefore = tunnel.session.stops
    _ = try await ConnectIntent().perform()
    XCTAssertEqual(tunnel.session.switches, switchesBefore + 1, "ConnectIntent skipped failed-core live recovery")
    XCTAssertEqual(tunnel.session.stops, stopsBefore, "ConnectIntent stopped kill-switch tunnel instead of live switch")
    XCTAssertTrue(model.vpn.providerReady)
    XCTAssertFalse(model.vpn.failed)

    // Healthy connected and non-failed reasserting states stay idempotent.
    _ = try await ConnectIntent().perform()
    XCTAssertEqual(tunnel.session.switches, switchesBefore + 1)
    XCTAssertEqual(tunnel.session.stops, stopsBefore)
    tunnel.session.fixtureStatus = .reasserting
    tunnel.session.providerState = "connecting"
    try await model.vpn.refreshProvider()
    _ = try await ConnectIntent().perform()
    XCTAssertEqual(tunnel.session.switches, switchesBefore + 1)
    XCTAssertEqual(tunnel.session.stops, stopsBefore)
  }

  // A publish while iOS is still connecting is refused as busy. Its rollback must
  // not leave runtime reconciliation pending, or every later switch is refused.
  func testPublishWhileConnectingDoesNotBlockLaterSwitch() async throws {
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Connecting%20First\nsocks://127.0.0.1:1081#Connecting%20Second")
    let first = try XCTUnwrap(group.nodes.first), second = try XCTUnwrap(group.nodes.last)
    try await model.select(first)
    let tunnel = FixtureTunnel(plan: try await model.makePlan(nodeID: first.id))
    tunnel.session.fixtureStatus = .connecting
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    XCTAssertTrue(model.vpn.active && !model.vpn.connected)
    // setIP publishes through the same path as a subscription refresh.
    do { try await model.setIP(first, value: "ipv4") } catch { XCTAssertEqual(error as? IOSAppError, .busy) }
    tunnel.session.fixtureStatus = .connected
    try await model.vpn.refreshProvider()
    do { try await model.select(second) } catch { XCTFail("A publish refused while connecting left later switches blocked: \(error)") }
    XCTAssertEqual(model.selectedID, second.id)
    await model.disconnect()
    model.vpn.manager = nil
    try await model.delete(group)
  }

  // On Demand starting the tunnel reads as connecting. Saving a setting then must not
  // stop the VPN and drop its plan and On Demand without reconnecting or saying so.
  func testSaveSettingsWhileConnectingKeepsTunnelOrTellsUser() async throws {
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Settings%20While%20Connecting")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    let original = model.settings
    var onDemand = original; onDemand.onDemandEnabled = true
    try await model.saveSettings(onDemand)
    let tunnel = FixtureTunnel(plan: try await model.makePlan(nodeID: node.id))
    tunnel.session.fixtureStatus = .disconnected
    tunnel.isOnDemandEnabled = true
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    await model.connect()
    tunnel.session.fixtureStatus = .connecting
    try await model.vpn.refreshProvider()
    model.notice = nil
    var changed = model.settings; changed.disconnectOnSleep.toggle()
    var failure: Error?
    do { try await model.saveSettings(changed) } catch { failure = error }
    let kept = model.vpn.savedPlan != nil && tunnel.isOnDemandEnabled
    XCTAssertTrue(kept || failure != nil || model.notice != nil,
      "Saving a setting while On Demand connected stopped the VPN, cleared its plan and On Demand, and said nothing")
    await model.disconnect()
    try await model.saveSettings(original)
    model.vpn.manager = nil
    try await model.delete(group)
  }

  // A routing change while iOS is still connecting is refused through the same kind of
  // rollback as a publish, and must not leave later switches refused either.
  func testRoutingChangeWhileConnectingDoesNotBlockLaterSwitch() async throws {
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Routing%20First\nsocks://127.0.0.1:1081#Routing%20Second")
    let first = try XCTUnwrap(group.nodes.first), second = try XCTUnwrap(group.nodes.last)
    try await model.select(first)
    let tunnel = FixtureTunnel(plan: try await model.makePlan(nodeID: first.id))
    tunnel.session.fixtureStatus = .connecting
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    let profile = try JSONSerialization.data(withJSONObject: ["Name": "Routing while connecting", "RemoteDNSType": "DoU",
      "RemoteDNSIP": "1.1.1.1", "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8", "DirectSites": ["full:direct.example"]])
    do {
      try await model.importInput("happ://routing/onadd/" + profile.base64EncodedString())
      model.reload()
    } catch { XCTAssertEqual(error as? IOSAppError, .busy) }
    tunnel.session.fixtureStatus = .connected
    try await model.vpn.refreshProvider()
    do { try await model.select(second) } catch { XCTFail("A routing change refused while connecting left later switches blocked: \(error)") }
    XCTAssertEqual(model.selectedID, second.id)
    await model.disconnect()
    model.vpn.manager = nil
    try await model.delete(group)
    model.reload()
    for routing in model.routingProfiles where routing.name == "Routing while connecting" {
      try await model.editRouting { _ = try $0.delete(id: routing.id) }
      model.reload()
    }
  }

  // A selection marks the publication, whose rollback restores no routing: a refused
  // routing change must still restore the previous rules.
  func testRefusedRoutingChangeWithASelectionKeepsThePreviousRules() async throws {
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Refused%20Routing")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    let tunnel = FixtureTunnel(plan: try await model.makePlan(nodeID: node.id))
    tunnel.session.fixtureStatus = .connecting
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    let before = model.routingProfiles.map(\.id)
    let profile = try JSONSerialization.data(withJSONObject: ["Name": "Refused routing", "RemoteDNSType": "DoU",
      "RemoteDNSIP": "1.1.1.1", "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8", "DirectSites": ["full:direct.example"]])
    do {
      try await model.importInput("happ://routing/onadd/" + profile.base64EncodedString())
      XCTFail("a routing change was accepted while iOS was connecting")
    } catch { XCTAssertEqual(error as? IOSAppError, .busy) }
    model.reload()
    XCTAssertEqual(model.routingProfiles.map(\.id), before, "the refused routing change kept its rules")
    tunnel.session.fixtureStatus = .disconnected
    try await model.vpn.refreshProvider()
    model.vpn.manager = nil
    try await model.delete(group)
    model.reload()
    for routing in model.routingProfiles where routing.name == "Refused routing" {
      try await model.editRouting { _ = try $0.delete(id: routing.id) }
      model.reload()
    }
  }

  // Routing data shows each geofile's size, which RoutingStore publishes as Int.
  func testRoutingDataShowsGeofileSizes() async throws {
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Geofile%20Sizes")
    try await model.select(try XCTUnwrap(group.nodes.first))
    let profile = try JSONSerialization.data(withJSONObject: ["Name": "Geofile sizes", "RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1",
      "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8", "DirectSites": ["full:direct.example"]])
    try await model.importInput("happ://routing/onadd/" + profile.base64EncodedString())
    model.reload()
    let routing = try XCTUnwrap(model.routingProfiles.first { $0.name == "Geofile sizes" })
    XCTAssertEqual(routing.geofiles.count, 2)
    for file in routing.geofiles { XCTAssertNotNil(RoutingProfile.bytes(file), "\(file["name"] ?? "geofile") shows no size") }
    try await model.delete(group)
    model.reload()
    for routing in model.routingProfiles where routing.name == "Geofile sizes" {
      try await model.editRouting { _ = try $0.delete(id: routing.id) }
      model.reload()
    }
  }

  // A chained full profile dials its entry server. Direct TCP must measure that
  // server, not the exit the entry relays to.
  func testDirectTCPProbesTheEntryOfAChainedProfile() async throws {
    let queue = DispatchQueue(label: "ios-chained-probe-fixture")
    let parameters = NWParameters.tcp
    parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
    let server = try NWListener(using: parameters)
    let connections = ProbeConnections()
    server.newConnectionHandler = { peer in connections.all.append(peer); peer.start(queue: queue) }
    let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
      server.stateUpdateHandler = { state in
        switch state {
        case .ready: server.stateUpdateHandler = nil; continuation.resume(returning: server.port!.rawValue)
        case .failed(let error): server.stateUpdateHandler = nil; continuation.resume(throwing: error)
        default: break
        }
      }
      server.start(queue: queue)
    }
    defer { queue.sync { connections.all.forEach { $0.cancel() }; server.cancel() } }
    func outbound(_ tag: String, _ address: String, _ port: Int) -> [String: Any] {
      ["tag": tag, "protocol": "vless", "settings": ["address": address, "port": port,
        "id": "00000000-0000-4000-8000-000000000001", "encryption": "none"],
       "streamSettings": ["network": "raw", "security": "tls", "tlsSettings": ["serverName": "peer.example.com"]]]
    }
    var exit = outbound("proxy", "192.0.2.1", 443)
    exit["proxySettings"] = ["tag": "entry"]
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, prettyJSON(["remarks": "Chained probe", "outbounds": [exit, outbound("entry", "127.0.0.1", Int(port))]]))
    let node = try XCTUnwrap(group.nodes.first)
    let previous = model.preferences
    defer { model.cancelTests(); try? model.savePreferences(previous) }
    var preferences = previous
    preferences.probeMode = "tcp"; preferences.probeTimeout = 5
    try model.savePreferences(preferences)
    let started = ProcessInfo.processInfo.systemUptime
    model.testServers([node])
    while model.probes[node.id] == nil && ProcessInfo.processInfo.systemUptime - started < 12 {
      try await Task.sleep(for: .milliseconds(20))
    }
    XCTAssertEqual(model.probes[node.id]?.status, "Passed", "Direct TCP measured the exit behind the entry server")
    try await model.delete(group)
  }

  // Select unreachable ticks a server whose latest test is current and failed to reach it,
  // not one whose test could not run against it, an old one or one of an earlier configuration.
  func testSelectUnreachableTicksOnlyACurrentFailureToReachTheServer() {
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let node = ServerNode(raw: ["id": "a", "configurationRevision": "r1"], subscriptionID: "s")
    func failed(_ error: Error, age: TimeInterval = 10, revision: String = "r1") -> ProbeResult {
      ProbeResult(milliseconds: nil, status: "Failed", revision: revision, date: now - age, mode: "proxy",
        failure: "", serverFailure: IOSAppModel.probeFailedToReachServer(error))
    }
    func native(_ code: String) -> IOSProbeFailure { IOSProbeFailure(code: code, stage: nil, cleanupPending: false, receivedHTTP: false) }
    let reached: [Error] = [native("timeout"), native("failed"), native("eof"), IOSAppError.operationTimedOut, IOSAppError.providerUnavailable]
    for error in reached { XCTAssertTrue(failed(error).unreachable(for: node, now: now), "\(error)") }
    let notRun: [Error] = [native("probe_busy"), native("canceled"), native("invalid_target"), native("invalid_configuration"),
      IOSAppError.busy, IOSAppError.invalidSettings, IOSAppError.nativeFailure, IOSAppError.unsupportedProcessRouting,
      AutomationFailure.staleContext, AutomationFailure.providerFailure, IOSPlatformError.signingRequired]
    for error in notRun { XCTAssertFalse(failed(error).unreachable(for: node, now: now), "\(error)") }
    XCTAssertTrue(failed(native("timeout"), age: 299).unreachable(for: node, now: now))
    XCTAssertFalse(failed(native("timeout"), age: 300).unreachable(for: node, now: now), "As old as the list marks stale")
    XCTAssertFalse(failed(native("timeout"), age: 3 * 3600).unreachable(for: node, now: now))
    XCTAssertFalse(failed(native("timeout"), revision: "r0").unreachable(for: node, now: now), "A test of an earlier configuration")
    XCTAssertFalse(ProbeResult(milliseconds: 40, status: "Passed", revision: "r1", date: now, mode: "proxy").unreachable(for: node, now: now))
  }

  // Pull to refresh refreshes each subscription in turn. One that needs approval
  // keeps its prompt when a later one succeeds.
  func testLaterRefreshKeepsAPendingApproval() async throws {
    let feed = try await serveFeed()
    defer { feed.stop() }
    let model = IOSAppModel()
    await model.start()
    let existing = Set(model.subscriptions.map(\.id))
    defer { model.approval = nil }
    try await model.importInput("http://127.0.0.1:\(feed.port)/pending")
    let pending = try XCTUnwrap(model.approval?.subscriptionID)
    model.approval = nil
    try await model.importInput("http://127.0.0.1:\(feed.port)/approved")
    let first = try XCTUnwrap(model.approval)
    try await model.refresh(first.subscriptionID, challenge: first.challenge)
    XCTAssertNil(model.approval)
    try await model.refresh(pending)
    XCTAssertEqual(model.approval?.subscriptionID, pending)
    try await model.refresh(first.subscriptionID)
    XCTAssertEqual(model.approval?.subscriptionID, pending, "a later success hid the pending approval")
    model.reload()
    for source in model.subscriptions where !existing.contains(source.id) { try await model.delete(source) }
  }

  // Home's button and a pull share one pass over the subscriptions: a second one while it runs starts nothing.
  func testRefreshAllRunsOnePassAtATime() async throws {
    let feed = try await serveFeed()
    defer { feed.stop() }
    let model = IOSAppModel()
    await model.start()
    let existing = Set(model.subscriptions.map(\.id))
    defer { model.approval = nil }
    try await model.importInput("http://127.0.0.1:\(feed.port)/flaky")
    for _ in 0..<2 {
      guard let warning = model.approval else { break }
      try await model.refresh(warning.subscriptionID, challenge: warning.challenge)
    }
    model.reload()
    XCTAssertTrue(model.subscriptions.contains { !existing.contains($0.id) && !$0.local })
    let first = Task { await model.refreshAll() }
    while !model.refreshingAll { await Task.yield() }
    await model.refreshAll()
    XCTAssertTrue(model.refreshingAll, "a second pass ran to its end while the first was running")
    await first.value
    XCTAssertFalse(model.refreshingAll)
    model.reload()
    for source in model.subscriptions where !existing.contains(source.id) { try await model.delete(source) }
  }

  // A failed refresh names its provider and the cause, so provider outages are not reported as app bugs.
  func testFailedRefreshNamesTheProvider() async throws {
    let feed = try await serveFeed()
    defer { feed.stop() }
    let model = IOSAppModel()
    await model.start()
    let existing = Set(model.subscriptions.map(\.id))
    defer { model.approval = nil }
    try await model.importInput("http://127.0.0.1:\(feed.port)/flaky")
    for _ in 0..<2 {
      guard let warning = model.approval else { break }
      try await model.refresh(warning.subscriptionID, challenge: warning.challenge)
    }
    model.reload()
    let source = try XCTUnwrap(model.subscriptions.first { !existing.contains($0.id) })
    XCTAssertEqual(source.name, "Northwind")
    feed.fail()
    do { try await model.refresh(source.id); XCTFail("the failing refresh succeeded") }
    catch {
      XCTAssertEqual(error.localizedDescription, "Northwind’s server reported an error. Nothing is wrong with Elarni or this device; retry later. The last working servers were kept.")
    }
    model.reload()
    XCTAssertEqual(model.subscriptions.first { $0.id == source.id }?.nodes.count, 1, "the last working servers were not kept")
    for source in model.subscriptions where !existing.contains(source.id) { try await model.delete(source) }
  }

  // A provider that drops the connected server hands over to its next one instead of disconnecting.
  func testProviderDroppingTheConnectedServerFallsBackToTheNextOne() async throws {
    let feed = try await serveFeed()
    defer { feed.stop() }
    let model = IOSAppModel()
    await model.start()
    let existing = Set(model.subscriptions.map(\.id))
    defer { model.approval = nil }
    try await model.importInput("http://127.0.0.1:\(feed.port)/shrink")
    for _ in 0..<2 {
      guard let warning = model.approval else { break }
      try await model.refresh(warning.subscriptionID, challenge: warning.challenge)
    }
    model.reload()
    let source = try XCTUnwrap(model.subscriptions.first { !existing.contains($0.id) })
    let first = try XCTUnwrap(source.nodes.first { $0.name == "Shrink First" })
    let second = try XCTUnwrap(source.nodes.first { $0.name == "Shrink Second" })
    try await model.select(first)
    model.vpn.manager = FixtureTunnel(plan: try await model.makePlan(nodeID: first.id))
    try await model.vpn.refreshProvider()
    feed.fail()
    try await model.refresh(source.id)
    model.reload()
    XCTAssertEqual(model.selectedID, second.id, "the tunnel did not fall back to the provider's next server")
    let plan = try await model.makePlan(nodeID: second.id)
    XCTAssertEqual(model.vpn.savedPlan, plan)
    XCTAssertEqual(model.notice, "Shrink First is gone from \(source.name). Connected to Shrink Second.")
    model.notice = nil
    await model.disconnect()
    model.vpn.manager = nil
    for source in model.subscriptions where !existing.contains(source.id) { try await model.delete(source) }
  }

  // A provider's server the user hides stays out after a refresh and can be shown again.
  func testHiddenProviderServerStaysHiddenAndCanBeShownAgain() async throws {
    let feed = try await serveFeed()
    defer { feed.stop() }
    let model = IOSAppModel()
    await model.start()
    let existing = Set(model.subscriptions.map(\.id))
    defer { model.approval = nil }
    try await model.importInput("http://127.0.0.1:\(feed.port)/shrink")
    for _ in 0..<2 {
      guard let warning = model.approval else { break }
      try await model.refresh(warning.subscriptionID, challenge: warning.challenge)
    }
    model.reload()
    let source = try XCTUnwrap(model.subscriptions.first { !existing.contains($0.id) })
    let first = try XCTUnwrap(source.nodes.first { $0.name == "Shrink First" })
    let second = try XCTUnwrap(source.nodes.first { $0.name == "Shrink Second" })
    try await model.select(first)
    try await model.deleteNode(second)
    try await model.refresh(source.id)
    model.reload()
    let refreshed = try XCTUnwrap(model.subscriptions.first { $0.id == source.id })
    XCTAssertEqual(refreshed.nodes.map(\.name), ["Shrink First"], "a refresh added a hidden server back")
    XCTAssertEqual(refreshed.hiddenNodes.map(\.name), ["Shrink Second"])
    try model.showNode(id: second.id)
    model.reload()
    XCTAssertEqual(model.subscriptions.first { $0.id == source.id }?.nodes.map(\.name), ["Shrink First", "Shrink Second"])
    for source in model.subscriptions where !existing.contains(source.id) { try await model.delete(source) }
  }

  // The device ID a subscription shows is the X-HWID its refresh sends. A reset
  // changes only that subscription's ID, and its next refresh sends the new one.
  func testDeviceIDIsTheOneSentAndResetsOnlyItsSubscription() async throws {
    let feed = try await serveFeed()
    defer { feed.stop() }
    let model = IOSAppModel()
    await model.start()
    let existing = Set(model.subscriptions.map(\.id))
    defer { model.approval = nil }
    var added: [String] = []
    for path in ["/hwid-a", "/hwid-b"] {
      try await model.importInput("http://127.0.0.1:\(feed.port)\(path)")
      for _ in 0..<2 {
        guard let warning = model.approval else { break }
        try await model.refresh(warning.subscriptionID, challenge: warning.challenge)
      }
      model.reload()
      added.append(try XCTUnwrap(model.subscriptions.first { !existing.contains($0.id) && !added.contains($0.id) }).id)
    }
    let before = try model.deviceID(subscriptionID: added[0])
    XCTAssertEqual(before.count, 64)
    XCTAssertEqual(feed.hwid("/hwid-a"), before, "the shown ID is not the one the provider got")
    XCTAssertEqual(try model.deviceID(subscriptionID: added[1]), before, "one origin got two IDs")
    try model.resetDeviceID(subscriptionID: added[0])
    let after = try model.deviceID(subscriptionID: added[0])
    XCTAssertNotEqual(after, before)
    XCTAssertEqual(try model.deviceID(subscriptionID: added[1]), before, "a reset changed another subscription's ID")
    try await model.refresh(added[0])
    try await model.refresh(added[1])
    XCTAssertEqual(feed.hwid("/hwid-a"), after)
    XCTAssertEqual(feed.hwid("/hwid-b"), before)
    // The refresh that sent the new ID must not have put the old one back.
    try await model.refresh(added[0])
    XCTAssertEqual(feed.hwid("/hwid-a"), after, "the reset lasted one refresh")
    XCTAssertEqual(try model.deviceID(subscriptionID: added[0]), after)
    for source in model.subscriptions where !existing.contains(source.id) { try await model.delete(source) }
  }

  // The approval prompt's Continue sends only the challenge. The refresh it answers
  // must still use the download format that asked for approval.
  func testApprovalKeepsTheRequestedFormat() async throws {
    let feed = try await serveFeed()
    defer { feed.stop() }
    let model = IOSAppModel()
    await model.start()
    let existing = Set(model.subscriptions.map(\.id))
    defer { model.approval = nil }
    try await model.importInput("http://127.0.0.1:\(feed.port)/meta")
    // "/meta" is a 3x-ui account page: it and the feed it names each need approval once. A refresh makes no
    // "?format=info" request of its own (D-4).
    for _ in 0..<2 {
      let warning = try XCTUnwrap(model.approval)
      try await model.refresh(warning.subscriptionID, challenge: warning.challenge)
    }
    XCTAssertNil(model.approval)
    model.reload()
    let id = try XCTUnwrap(model.subscriptions.first { !existing.contains($0.id) }?.id)
    try await model.refresh(id, format: "raw")
    let warning = try XCTUnwrap(model.approval, "the raw link needs its own approval")
    try await model.refresh(warning.subscriptionID, challenge: warning.challenge)
    model.reload()
    XCTAssertEqual(model.subscriptions.first { $0.id == id }?.format, "raw", "the approved refresh fell back to the previous format")
    for source in model.subscriptions where !existing.contains(source.id) { try await model.delete(source) }
  }

  // A stored profile keeps an empty current DNS key beside the legacy one it was
  // imported with. The editor must show the legacy address, not an empty field.
  func testRoutingEditorShowsALegacyRemoteDNSAddress() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("ios-legacy-dns-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: directory) }
    let routing = try RoutingStore(directory: directory)
    try routing.importProvider(#"{"Name":"Legacy DNS","RemoteDNSType":"DoU","RemoteDns":"8.8.8.8","DomesticDNSType":"DoU","DomesticDNSIP":"1.1.1.1"}"#,
      subscriptionID: "fixture")
    let profile = RoutingProfile(raw: try XCTUnwrap((routing.snapshot()["profiles"] as? [[String: Any]])?.first))
    XCTAssertEqual(RoutingDraft.draft(profile)["RemoteDNSIP"] as? String, "8.8.8.8")
    XCTAssertEqual(RoutingDraft.draft(profile)["DomesticDNSIP"] as? String, "1.1.1.1")
  }

  // Deleting a provider removes its routing profile, also where another subscription
  // uses it. The running tunnel and its saved plan must not keep the deleted rules.
  func testDeletingAProviderUpdatesTheTunnelThatUsedItsRouting() async throws {
    let model = IOSAppModel()
    await model.start()
    let provider = try await importLocal(model, "socks://127.0.0.1:1080#Routing%20Provider")
    // A hidden import keeps its own group, so the user is another subscription.
    let existing = Set(model.subscriptions.map(\.id))
    try await model.importInput("#hide-url: yes\nsocks://127.0.0.1:1081#Routing%20User")
    let user = try XCTUnwrap(model.subscriptions.first { !existing.contains($0.id) })
    let node = try XCTUnwrap(user.nodes.first)
    try await model.select(node)
    let rules = #"{"Name":"Provider routing","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["full:direct.example"]}"#
    try await model.editRouting { routing in
      try routing.importProvider(rules, subscriptionID: provider.id)
      let id = try XCTUnwrap((routing.snapshot()["assignments"] as? [String: String])?[provider.id])
      _ = try routing.assign(subscriptionID: user.id, profileID: id)
    }
    let routed = try await model.makePlan(nodeID: node.id)
    let tunnel = FixtureTunnel(plan: routed)
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    try await model.delete(provider)
    let current = try await model.makePlan(nodeID: node.id)
    XCTAssertNotEqual(routed, current)
    XCTAssertEqual(model.vpn.savedPlan, current, "the tunnel kept the deleted provider's routing")
    await model.disconnect()
    model.vpn.manager = nil
    try await model.delete(user)
  }

  // Deleting the selected server's subscription stops the tunnel, but only once the deletion is
  // written: one that fails leaves the subscription, so the connection, its saved plan and the
  // wish to stay connected must be left too.
  func testADeletionThatFailsKeepsTheTunnel() async throws {
    let model = IOSAppModel()
    await model.start()
    let source = try await importLocal(model, "socks://127.0.0.1:1080#Deletion%20fixture")
    let node = try XCTUnwrap(source.nodes.first)
    try await model.select(node)
    let plan = try await model.makePlan(nodeID: node.id)
    let tunnel = FixtureTunnel(plan: plan)
    tunnel.session.fixtureStatus = .disconnected
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    // The simulator cannot start a tunnel, but Connect still records the intent.
    await model.connect()
    tunnel.setPlan(plan)
    tunnel.session.fixtureStatus = .connected
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    XCTAssertEqual(TunnelCommandCoordinator().intent, .connected)
    // The deletion's journal cannot be written while a folder that is not empty has its name.
    let journal = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: false)
      .appendingPathComponent("Elarni/refresh-transaction-v1.json")
    try FileManager.default.createDirectory(at: journal, withIntermediateDirectories: false)
    try Data().write(to: journal.appendingPathComponent("held"))
    do {
      try await model.delete(source)
      XCTFail("a deletion without its journal was accepted")
    } catch {}
    try FileManager.default.removeItem(at: journal)
    model.reload()
    XCTAssertEqual(model.selectedID, node.id, "the failed deletion lost the selection")
    XCTAssertTrue(model.vpn.connected, "a deletion that failed stopped the tunnel")
    XCTAssertEqual(model.vpn.savedPlan, plan, "a deletion that failed cleared the saved plan")
    XCTAssertEqual(TunnelCommandCoordinator().intent, .connected, "a deletion that failed forgot the wish to stay connected")
    try await model.delete(source)
    XCTAssertFalse(model.vpn.connected, "deleting the selected server's subscription left its tunnel up")
    XCTAssertEqual(TunnelCommandCoordinator().intent, .disconnected)
    model.vpn.manager = nil
  }

  // A hand edit of a server's Xray JSON replaces its stored config under the same id and name,
  // and the connected tunnel takes it, as after a group choice.
  func testServerConfigEditIsStoredAndReachesTheTunnel() async throws {
    let model = IOSAppModel()
    await model.start()
    let source = try await importLocal(model, "socks://127.0.0.1:1080#Config%20fixture")
    let node = try XCTUnwrap(source.nodes.first)
    XCTAssertEqual(node.format, "xrayProfile")
    try await model.select(node)
    let original = try model.nodeConfig(node)
    let edited = original.replacingOccurrences(of: "1080", with: "1081")
    XCTAssertNotEqual(edited, original, "the fixture's port is not in its config")
    let before = try await model.makePlan(nodeID: node.id)
    model.vpn.manager = FixtureTunnel(plan: before)
    try await model.vpn.refreshProvider()
    try await model.replaceNodeConfig(node, text: edited)
    model.reload()
    let saved = try XCTUnwrap(model.nodes.first { $0.id == node.id }, "the edit changed the server's id")
    XCTAssertEqual(saved.name, "Config fixture")
    func object(_ text: String) throws -> NSDictionary { try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? NSDictionary) }
    XCTAssertEqual(try object(model.nodeConfig(saved)), try object(edited))
    XCTAssertEqual(model.selectedID, node.id)
    let after = try await model.makePlan(nodeID: node.id)
    XCTAssertNotEqual(after, before)
    XCTAssertEqual(model.vpn.savedPlan, after, "the connected tunnel kept the old config")
    await model.disconnect()
    model.vpn.manager = nil
    try await model.delete(source)
  }

  // An edit must stay one Xray server: two servers, or JSON that is no server, are refused and change nothing.
  func testServerConfigEditThatIsNotOneServerIsRefused() async throws {
    let model = IOSAppModel()
    await model.start()
    let source = try await importLocal(model, "socks://127.0.0.1:1080#Config%20fixture")
    let node = try XCTUnwrap(source.nodes.first)
    let original = try model.nodeConfig(node)
    let revision = node.revision
    for edit in ["[\(original),\(original.replacingOccurrences(of: "1080", with: "1081"))]", #"{"log":{"loglevel":"warning"}}"#] {
      do { try await model.replaceNodeConfig(node, text: edit); XCTFail("an edit that is not one server was saved: \(edit)") }
      catch {
        XCTAssertEqual(error as? NodeConfigRefusal, .unsupportedProfile, "\(error)")
        model.show(error)
        XCTAssertEqual(model.errorMessage, "The configuration must be one Xray server.")
        model.errorMessage = nil
      }
      model.reload()
      let kept = try XCTUnwrap(model.nodes.first { $0.id == node.id })
      XCTAssertEqual(try model.nodeConfig(kept), original)
      XCTAssertEqual(kept.revision, revision)
    }
    try await model.delete(source)
  }

  // A provider that hides its servers hides their configs too, for viewing and for editing.
  func testServerConfigOfAHidingProviderIsRefused() async throws {
    let model = IOSAppModel()
    await model.start()
    let existing = Set(model.subscriptions.map(\.id))
    try await model.importInput("#hide-url: yes\nsocks://127.0.0.1:1081#Hidden%20config")
    let source = try XCTUnwrap(model.subscriptions.first { !existing.contains($0.id) })
    let node = try XCTUnwrap(source.nodes.first)
    do { _ = try model.nodeConfig(node); XCTFail("a hiding provider's server config was shown") }
    catch {
      XCTAssertEqual(error as? NodeConfigRefusal, .sharingDisabled, "\(error)")
      model.show(error)
      XCTAssertEqual(model.errorMessage, "The provider does not allow viewing this server’s configuration.")
      model.errorMessage = nil
    }
    let edit = #"{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1082}]},"tag":"proxy"}]}"#
    do { try await model.replaceNodeConfig(node, text: edit); XCTFail("a hiding provider's server was edited") }
    catch { XCTAssertEqual(error as? NodeConfigRefusal, .sharingDisabled, "\(error)") }
    try await model.delete(source)
  }

  func testServerConfigEditOfUnrefreshedRemoteSubscriptionIsRefused() async throws {
    let fixture = try CatalogFixture(); defer { fixture.remove() }
    let store = try fixture.store()
    let config: [String: Any] = ["outbounds": [["protocol": "socks", "settings": ["servers": [["address": "127.0.0.1", "port": 1080]]], "tag": "proxy"]]]
    let payload: [String: Any] = [
      "version": 1,
      "subscriptions": [[
        "id": "fresh", "name": "Never updated", "url": "https://fresh.example/sub",
        "fallbackHosts": [], "fetchOptions": [:],
        "nodes": [["id": "fresh-1", "name": "Fresh", "format": "xrayProfile", "config": config, "groupOverrides": [:], "ipPreference": NSNull()]],
      ]],
      "routes": [], "assignments": [:],
    ]
    _ = try await store.beginBackupRestore(payload)
    try store.finishBackupRestore()
    let groups = try XCTUnwrap(store.snapshot()["subscriptions"] as? [[String: Any]])
    let nodeID = try XCTUnwrap((groups.first?["nodes"] as? [[String: Any]])?.first?["id"] as? String)
    let edit = #"{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1082}]},"tag":"proxy"}]}"#
    do { _ = try await store.replaceNodeConfig(nodeID: nodeID, content: edit); XCTFail("an unrefreshed remote server was edited") }
    catch { XCTAssertEqual(error as? NodeConfigRefusal, .refreshRequired, "\(error)") }
  }

  func testLegacyUUIDRoutingPlanAndReductionText() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-ios-migration-\(UUID())", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let routingRoot = dir.appendingPathComponent("Routing", isDirectory: true), assets = routingRoot.appendingPathComponent("Assets", isDirectory: true)
    let routes = try RoutingStore(directory: routingRoot)
    try routes.importProvider(#"{"Name":"Legacy iOS","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["geosite:test"],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#, subscriptionID: "source")
    let uuidDerived = UUID().uuidString.lowercased(), uuidFull = UUID().uuidString.lowercased()
    for rev in [uuidDerived, uuidFull] {
      try FileManager.default.createDirectory(at: assets.appendingPathComponent(rev), withIntermediateDirectories: true)
      try fixtureGeosite(category: "TEST", count: 1).write(to: assets.appendingPathComponent("\(rev)/geosite.dat"))
    }
    var cp = try JSONSerialization.jsonObject(with: routes.checkpoint()) as! [String: Any]
    var profiles = cp["profiles"] as! [[String: Any]]
    profiles[0]["assetRevision"] = uuidDerived; profiles[0]["originalAssetRevision"] = uuidFull
    profiles[0]["geofileStatus"] = "ready"; profiles[0]["reductionStatus"] = "reduced"; cp["profiles"] = profiles
    try routes.restore(JSONSerialization.data(withJSONObject: cp))
    let rev = try XCTUnwrap(try routes.runtimeRevision(subscriptionID: "source"))
    func makePlan(_ own: String, backup: String) -> TunnelPlan {
      TunnelPlan(schemaVersion: 1, secretRef: own, socksPort: 10890, mtu: 1500, dnsServers: ["198.18.0.1"], controlledRoutes: [],
        staticHosts: [:], outboundFormat: .xrayProfile, fallbackAction: .proxy, routingRevision: rev.name, routingDigest: rev.digest,
        assetRevision: uuidDerived, backend: .nativeTun2Proxy, settings: .defaults,
        failover: TunnelFailover(servers: [backup], targets: ["https://check.example/204"],
          members: [.init(routingRevision: rev.name, routingDigest: rev.digest, assetRevision: uuidDerived, sameGeofiles: true)]))
    }
    let running = makePlan("fixture.a", backup: "fixture.b")
    try running.validate()
    XCTAssertEqual(try running.assetDirectory(containerURL: { dir }), assets.appendingPathComponent(uuidDerived).path)
    XCTAssertTrue(makePlan("fixture.b", backup: "fixture.a").adopts(running))
    try routes.reclaimUnusedFiles(routeNames: [], assetRevisions: [])
    XCTAssertTrue(FileManager.default.fileExists(atPath: assets.appendingPathComponent(uuidDerived).path))
    XCTAssertTrue(FileManager.default.fileExists(atPath: assets.appendingPathComponent(uuidFull).path))
    XCTAssertThrowsError(try TunnelPlan.validateRouting(revision: nil, digest: nil, assets: ".."))
    XCTAssertEqual(RoutingProfile(raw: ["reductionStatus": "ready"]).reductionText, String(localized: "Reduced to the codes in use"))
    XCTAssertEqual(RoutingProfile(raw: ["reductionStatus": "reduced"]).reductionText, String(localized: "Reduced to the codes in use"))
    XCTAssertEqual(RoutingProfile(raw: ["reductionStatus": "fullFileFallback"]).reductionText,
      String(localized: "Using complete files: reduction could not preserve every reference."))
    XCTAssertEqual(RoutingProfile(raw: ["reductionStatus": "disabled"]).reductionText, String(localized: "Off"))
    XCTAssertEqual(RoutingProfile(raw: [:]).reductionText, String(localized: "Off"))
    XCTAssertEqual(RoutingProfile(raw: ["reductionStatus": "Using complete files: legacy"]).reductionText, "Using complete files: legacy")
  }

  func testPrepareLargeGeositeStaysWithinMemoryBudget() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-ios-large-geosite-\(UUID())", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let sourceFile = dir.appendingPathComponent("synthetic-85mb-geosite.dat")
    FileManager.default.createFile(atPath: sourceFile.path, contents: nil)
    let expectedKeptBytes: Int = try autoreleasepool {
      var domains: [UInt8] = []; domains.reserveCapacity(1_100_000)
      for i in 0..<48_000 { domains += pbField(0x12, [0x08, 0x02] + pbField(0x12, Array(String(format: "row%05d.example", i).utf8))) }
      let h = try FileHandle(forWritingTo: sourceFile); defer { try? h.close() }
      let kept = Data(pbField(0x0a, pbField(0x0a, Array("KEPT".utf8)) + domains)); try h.write(contentsOf: kept)
      for idx in 1...84 { try h.write(contentsOf: Data(pbField(0x0a, pbField(0x0a, Array(String(format: "UNUSED%02d", idx).utf8)) + domains))) }
      return kept.count
    }
    let totalBytes = try XCTUnwrap(sourceFile.resourceValues(forKeys: [.fileSizeKey]).fileSize)
    XCTAssertGreaterThanOrEqual(totalBytes, 85 * 1024 * 1024)
    XCTAssertGreaterThanOrEqual(expectedKeptBytes, 1024 * 1024)

    // Warm up Go runtime once before sampling baseline footprint.
    let warmDir = dir.appendingPathComponent("warm", isDirectory: true), warmSeed = String(repeating: "0", count: 64)
    try FileManager.default.createDirectory(at: warmDir.appendingPathComponent("Assets/\(warmSeed)"), withIntermediateDirectories: true)
    try fixtureGeosite(category: "WARM", count: 1).write(to: warmDir.appendingPathComponent("Assets/\(warmSeed)/geosite.original.dat"))
    let warmRoutes = try RoutingStore(directory: warmDir); warmRoutes.publishManaged = { try warmRoutes.publish($0) }
    warmRoutes.prepareRoutingAssets = { var r = $0; r["previous"] = warmSeed; r["refresh"] = false; return try await RoutingResourceFetcher.prepareRoutingAssets(r) }
    try warmRoutes.importProvider(#"{"Name":"Warm","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","ProxySites":["geosite:warm"],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#, subscriptionID: "warm")
    try await warmRoutes.prepareAssets(subscriptionID: "warm")

    let server = try IOSAssetFixtureServer { _ in .file(sourceFile) }; defer { server.stop() }
    let routingDir = dir.appendingPathComponent("routing", isDirectory: true)
    let routes = try RoutingStore(directory: routingDir); routes.publishManaged = { try routes.publish($0) }
    routes.prepareRoutingAssets = { try await server.prepare($0) }
    try routes.importProvider(#"{"Name":"Large","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","ProxySites":["geosite:kept"],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#, subscriptionID: "source")
    try await server.approve(url: "https://fixture.invalid/geosite.dat", name: "geosite")

    let base = processFootprint(), sampler = FootprintPeak()
    try await routes.prepareAssets(subscriptionID: "source")
    let peakDelta = sampler.stop() - base
    print(String(format: "iOS 85 MiB geosite prepare peak footprint delta: %.2f MiB (base=%.2f MiB)", Double(peakDelta) / 1_048_576, Double(base) / 1_048_576))
    XCTAssertLessThan(peakDelta, 16 * 1024 * 1024, "85 MiB geosite prepare peak delta exceeded 16 MiB: \(peakDelta)")
    let rev = try XCTUnwrap(try routes.runtimeRevision(subscriptionID: "source")?.assetRevision)
    XCTAssertTrue(RoutingStore.isHexAssetRevision(rev))
    XCTAssertEqual(try routingDir.appendingPathComponent("Assets/\(rev)/geosite.dat").resourceValues(forKeys: [.fileSizeKey]).fileSize, expectedKeptBytes)
    XCTAssertEqual(try routingDir.appendingPathComponent("Assets/\(rev)/geosite.original.dat").resourceValues(forKeys: [.fileSizeKey]).fileSize, totalBytes)
    XCTAssertEqual(((routes.snapshot()["profiles"] as? [[String: Any]])?.first)?["reductionStatus"] as? String, "ready")
  }

  func testPrepareRoutingAssetsCancellationCleansStageAndKeepsRecord() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-ios-cancel-\(UUID())", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let routingDir = dir.appendingPathComponent("routing", isDirectory: true), assetsDir = routingDir.appendingPathComponent("Assets", isDirectory: true)
    let routes = try RoutingStore(directory: routingDir); routes.publishManaged = { try routes.publish($0) }
    let smallSite = fixtureGeosite(category: "TEST", count: 1), downloadStarted = DispatchSemaphore(value: 0)
    let server = try IOSAssetFixtureServer { $0.hasSuffix("/hang.dat") ? .hang(onStarted: { downloadStarted.signal() }) : .data(smallSite) }
    defer { server.stop() }
    routes.prepareRoutingAssets = { try await server.prepare($0) }
    let baseProfile = #"{"Name":"Cancel test","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","ProxySites":["geosite:test"],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#
    try routes.importProvider(baseProfile, subscriptionID: "source")
    try await routes.prepareAssets(subscriptionID: "source")
    let profileID = try XCTUnwrap(((routes.snapshot()["profiles"] as? [[String: Any]])?.first)?["id"] as? String)

    // 1. Mid-download cancellation: stage is removed and record is unchanged.
    try routes.importProvider(baseProfile.replacingOccurrences(of: "geosite.dat", with: "hang.dat"), subscriptionID: "source")
    try await server.approve(url: "https://fixture.invalid/hang.dat", name: "geosite")
    let beforeDl = try routes.checkpoint(), dirsBeforeDl = Set(try FileManager.default.contentsOfDirectory(atPath: assetsDir.path))
    let dlTask = Task { @MainActor in _ = try await routes.refreshGeofiles(id: profileID, force: true) }
    let started = await Task.detached { waitSemaphore(downloadStarted, seconds: 5) }.value
    XCTAssertTrue(started)
    dlTask.cancel()
    do { _ = try await dlTask.value; XCTFail("mid-download cancel succeeded") } catch is CancellationError { }
    XCTAssertEqual(Set(try FileManager.default.contentsOfDirectory(atPath: assetsDir.path)), dirsBeforeDl)
    XCTAssertEqual(try routes.checkpoint(), beforeDl)

    // 2. Mid-reduce cancellation: cancel once reduceFile creates geosite.dat while scanning 250k records.
    let reduceDir = dir.appendingPathComponent("reduce-cancel", isDirectory: true), reduceAssets = reduceDir.appendingPathComponent("Assets", isDirectory: true)
    let reduceRoutes = try RoutingStore(directory: reduceDir); reduceRoutes.publishManaged = { try reduceRoutes.publish($0) }
    let prevHex = String(repeating: "7", count: 64), prevOrig = reduceAssets.appendingPathComponent("\(prevHex)/geosite.original.dat")
    try FileManager.default.createDirectory(at: prevOrig.deletingLastPathComponent(), withIntermediateDirectories: true)
    FileManager.default.createFile(atPath: prevOrig.path, contents: nil)
    try smallSite.write(to: reduceAssets.appendingPathComponent("\(prevHex)/geosite.dat"))
    try autoreleasepool {
      let h = try FileHandle(forWritingTo: prevOrig); defer { try? h.close() }
      let dom = pbField(0x12, [0x08, 0x02] + pbField(0x12, Array("x.example".utf8)))
      var chunk = Data(); chunk.reserveCapacity(128 * 1024)
      for idx in 0..<250_000 {
        chunk.append(contentsOf: pbField(0x0a, pbField(0x0a, Array(String(format: "C%06d", idx).utf8)) + dom))
        if chunk.count >= 65_536 { try h.write(contentsOf: chunk); chunk.removeAll(keepingCapacity: true) }
      }
      if !chunk.isEmpty { try h.write(contentsOf: chunk) }
    }
    try reduceRoutes.importProvider(baseProfile.replacingOccurrences(of: "geosite:test", with: "geosite:c249999"), subscriptionID: "source")
    var cp = try JSONSerialization.jsonObject(with: reduceRoutes.checkpoint()) as! [String: Any]
    var profiles = cp["profiles"] as! [[String: Any]]
    profiles[0]["assetRevision"] = prevHex; profiles[0]["originalAssetRevision"] = prevHex
    profiles[0]["geositeDownloadedSource"] = "https://fixture.invalid/geosite.dat"
    profiles[0]["lastGeoRefresh"] = Date().timeIntervalSinceReferenceDate; profiles[0]["geofileStatus"] = "pending"; cp["profiles"] = profiles
    try reduceRoutes.restore(JSONSerialization.data(withJSONObject: cp))

    let lock = NSLock(); var reservedRev = ""; let reduceStarted = DispatchSemaphore(value: 0)
    reduceRoutes.prepareRoutingAssets = { req in
      lock.withLock { reservedRev = req["revision"] as? String ?? "" }; reduceStarted.signal()
      return try await RoutingResourceFetcher.prepareRoutingAssets(req)
    }
    let beforeRed = try reduceRoutes.checkpoint(), dirsBeforeRed = Set(try FileManager.default.contentsOfDirectory(atPath: reduceAssets.path))
    let redTask = Task { @MainActor in try await reduceRoutes.prepareAssets(subscriptionID: "source") }
    let sawTarget = await Task.detached { () -> Bool in
      guard waitSemaphore(reduceStarted, seconds: 5) else { return false }
      let target = reduceAssets.appendingPathComponent("\(lock.withLock { reservedRev })/geosite.dat").path
      let deadline = Date().addingTimeInterval(5)
      while Date() < deadline { if FileManager.default.fileExists(atPath: target) { redTask.cancel(); return true }; usleep(200) }
      redTask.cancel(); return false
    }.value
    do { try await redTask.value; XCTFail("mid-reduce cancel succeeded") } catch is CancellationError { }
    XCTAssertTrue(sawTarget)
    XCTAssertEqual(Set(try FileManager.default.contentsOfDirectory(atPath: reduceAssets.path)), dirsBeforeRed)
    XCTAssertEqual(try reduceRoutes.checkpoint(), beforeRed)
  }

  // Local imports join one local group, which an earlier run may have left behind.
  // Starting without it gives the test a group that holds only its own servers.
  private func importLocal(_ model: IOSAppModel, _ input: String) async throws -> ServerSubscription {
    for source in model.subscriptions where source.local { try await model.delete(source) }
    let existing = Set(model.subscriptions.map(\.id))
    try await model.importInput(input)
    return try XCTUnwrap(model.subscriptions.first { !existing.contains($0.id) })
  }

  // Loopback HTTP needs approval once per URL. "/meta" is a 3x-ui account page that names
  // a raw-format link, which the core follows (D-4).
  private func serveFeed() async throws -> (port: UInt16, stop: () -> Void, fail: () -> Void, hwid: (String) -> String?) {
    let queue = DispatchQueue(label: "ios-feed-fixture")
    let parameters = NWParameters.tcp
    parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
    let server = try NWListener(using: parameters)
    let connections = ProbeConnections()
    server.newConnectionHandler = { peer in
      connections.all.append(peer); peer.start(queue: queue)
      peer.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, _, _ in
        guard let data else { return }
        let request = String(decoding: data, as: UTF8.self)
        let lines = request.components(separatedBy: "\r\n")
        if let path = lines.first?.split(separator: " ").dropFirst().first,
           let hwid = lines.first(where: { $0.lowercased().hasPrefix("x-hwid:") }) {
          connections.hwids[String(path)] = hwid.dropFirst("x-hwid:".count).trimmingCharacters(in: .whitespaces)
        }
        var headers = "Connection: close\r\n", body = "socks://127.0.0.1:1080#Feed%20Fixture\n"
        if request.contains("/flaky") && connections.failing {
          peer.send(content: Data("HTTP/1.1 503 Service Unavailable\r\n\(headers)Content-Length: 0\r\n\r\n".utf8),
            completion: .contentProcessed { _ in peer.cancel() })
          return
        } else if request.contains("/flaky") {
          headers += "Profile-Title: Northwind\r\n"
        } else if request.contains("/shrink") {
          body = (connections.failing ? "" : "socks://127.0.0.1:1080#Shrink%20First\n") + "socks://127.0.0.1:1081#Shrink%20Second\n"
        } else if request.contains("/telegram-only") {
          body = connections.failing
            ? "tg://proxy?server=198.51.100.1&port=443&secret=00000000000000000000000000000000\n"
            : "socks://127.0.0.1:1080#Protected%20Node\n"
        } else if request.contains("/meta") {
          body = #"{"sId":"fixture","enabled":true,"subUrl":"http://127.0.0.1:\#(connections.port)/raw"}"#
        }
        peer.send(content: Data("HTTP/1.1 200 OK\r\n\(headers)Content-Length: \(body.utf8.count)\r\n\r\n\(body)".utf8),
          completion: .contentProcessed { _ in peer.cancel() })
      }
    }
    connections.port = try await withCheckedThrowingContinuation { continuation in
      server.stateUpdateHandler = { state in
        switch state {
        case .ready: server.stateUpdateHandler = nil; continuation.resume(returning: server.port!.rawValue)
        case .failed(let error): server.stateUpdateHandler = nil; continuation.resume(throwing: error)
        default: break
        }
      }
      server.start(queue: queue)
    }
    return (connections.port, { queue.sync { connections.all.forEach { $0.cancel() }; server.cancel() } }, { queue.sync { connections.failing = true } },
            { path in queue.sync { connections.hwids[path] } })
  }

  func testAppIntentsRequireLocalDeviceAuthentication() {
    XCTAssertEqual(ConnectionControlIntent.authenticationPolicy, .requiresLocalDeviceAuthentication)
    XCTAssertEqual(ConnectIntent.authenticationPolicy, .requiresLocalDeviceAuthentication)
    XCTAssertEqual(DisconnectIntent.authenticationPolicy, .requiresLocalDeviceAuthentication)
    XCTAssertEqual(ToggleConnectionIntent.authenticationPolicy, .requiresLocalDeviceAuthentication)
  }

  func testClassifyLinkActionMatchesSharedFixture() throws {
    let fixtureURL = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
      .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("native/elarni-domain/tests/fixtures/link_actions.json")
    let root = try XCTUnwrap(JSONSerialization.jsonObject(with: try Data(contentsOf: fixtureURL)) as? [String: Any])
    let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
    XCTAssertGreaterThanOrEqual(cases.count, 40)
    var seenActions = Set<String>(), nonCommands = 0
    for item in cases {
      let name = try XCTUnwrap(item["name"] as? String)
      XCTAssertEqual(item["operation"] as? String, "classifyLinkAction", name)
      let link = try XCTUnwrap((item["payload"] as? [String: Any])?["link"] as? String)
      let response = try XCTUnwrap(item["response"] as? [String: Any])
      let expected: String? = try XCTUnwrap(response["kind"] as? String) == "action" ? try XCTUnwrap(response["action"] as? String) : nil
      if let expected { seenActions.insert(expected) } else { nonCommands += 1 }
      XCTAssertEqual(RoutingDomainDecoder.classifyLinkAction(link), expected, name)
    }
    XCTAssertEqual(seenActions, ["connect", "disconnect", "toggle", "status"])
    XCTAssertGreaterThanOrEqual(nonCommands, 15)
    for bad: [String: Any] in [
      [:], ["schemaVersion": 2, "kind": "action", "action": "connect"], ["schemaVersion": true, "kind": "action", "action": "connect"],
      ["schemaVersion": 1.0, "kind": "action", "action": "connect"], ["schemaVersion": "1", "kind": "action", "action": "connect"],
      ["schemaVersion": 1, "kind": "other", "action": NSNull()], ["schemaVersion": 1, "kind": "action", "action": NSNull()],
      ["schemaVersion": 1, "kind": "action", "action": "open"], ["schemaVersion": 1, "kind": "action", "action": "unknown"],
      ["schemaVersion": 1, "kind": "nonCommand", "action": "connect"],
    ] { XCTAssertNil(RoutingDomainDecoder.decodeLinkAction(bad), "\(bad)") }
  }

  func testExternalConnectionURLsRequireConfirmation() async throws {
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#DeepLink%20Server")
    do {
      try await model.select(try XCTUnwrap(group.nodes.first))
      let tunnel = FixtureTunnel(plan: Data())
      tunnel.session.fixtureStatus = .disconnected
      model.vpn.manager = tunnel
      try await model.vpn.refreshProvider()

      for link in ["elarni://connect", "elarni://open", "elarni://toggle"] {
        model.linkConnectRequested = false
        model.linkStopRequested = false
        model.acceptURL(try XCTUnwrap(URL(string: link)))
        for _ in 0..<20 where !model.linkConnectRequested { try await Task.sleep(for: .milliseconds(20)) }
        XCTAssertTrue(model.linkConnectRequested, "\(link) did not ask for connect confirmation")
        XCTAssertFalse(model.linkStopRequested, "\(link) unexpectedly requested disconnect")
        XCTAssertEqual(tunnel.session.fixtureStatus, .disconnected, "\(link) started tunnel without confirmation")
      }

      tunnel.session.fixtureStatus = .connected
      try await model.vpn.refreshProvider()
      for link in ["elarni://disconnect", "elarni://toggle"] {
        model.linkConnectRequested = false
        model.linkStopRequested = false
        model.acceptURL(try XCTUnwrap(URL(string: link)))
        for _ in 0..<20 where !model.linkStopRequested { try await Task.sleep(for: .milliseconds(20)) }
        XCTAssertTrue(model.linkStopRequested, "\(link) did not ask for disconnect confirmation")
        XCTAssertEqual(tunnel.session.fixtureStatus, .connected, "\(link) stopped tunnel without confirmation")
      }
      model.vpn.manager = nil
      try await model.delete(group)
    } catch {
      model.vpn.manager = nil
      try? await model.delete(group)
      throw error
    }
  }

  func testConnectionWidgetPublishesAndReadsSharedState() {
    let suite = "elarni.ios.widget-test.\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }

    let bootA = "boot-session-A"
    let bootB = "boot-session-B"
    XCTAssertEqual(ConnectionWidgetStatus.state(in: defaults, nowUptime: 100, bootID: bootA), .disconnected)

    ConnectionWidgetStatus.publish(state: .connecting, in: defaults, nowUptime: 100, bootID: bootA, reload: false)
    XCTAssertEqual(ConnectionWidgetStatus.state(in: defaults, nowUptime: 150, bootID: bootA), .connecting)
    // Unrefreshed .connecting expires past connectingTTL.
    XCTAssertEqual(ConnectionWidgetStatus.state(in: defaults, nowUptime: 100 + ConnectionWidgetStatus.connectingTTL + 1, bootID: bootA), .unknown)

    ConnectionWidgetStatus.publish(state: .connected, in: defaults, nowUptime: 200, bootID: bootA, reload: false)
    XCTAssertEqual(ConnectionWidgetStatus.state(in: defaults, nowUptime: 260, bootID: bootA), .connected)
    // Heartbeat extends the connected lease without requiring a stop/start transition.
    ConnectionWidgetStatus.heartbeat(state: .connected, in: defaults, nowUptime: 400, bootID: bootA)
    XCTAssertEqual(ConnectionWidgetStatus.state(in: defaults, nowUptime: 400 + ConnectionWidgetStatus.connectedTTL - 10, bootID: bootA), .connected)
    // Unclean provider exit without stop callback: lease expires to .unknown instead of staying Connected indefinitely.
    XCTAssertEqual(ConnectionWidgetStatus.state(in: defaults, nowUptime: 400 + ConnectionWidgetStatus.connectedTTL + 1, bootID: bootA), .unknown)
    // Device reboot (different boot session UUID) immediately invalidates a previously published .connected state.
    XCTAssertEqual(ConnectionWidgetStatus.state(in: defaults, nowUptime: 410, bootID: bootB), .unknown)
    // Unknown state presents an honest unavailable label and offers Connect.
    XCTAssertEqual(ConnectionWidgetStatus.presentation(state: .unknown, server: "DE Berlin"),
                   .init(status: String(localized: "Status unavailable"), server: "DE Berlin", action: String(localized: "Connect"), connects: true))

    // Disconnected remains disconnected regardless of time elapsed or reboot.
    ConnectionWidgetStatus.publish(state: .disconnected, in: defaults, nowUptime: 500, bootID: bootA, reload: false)
    XCTAssertEqual(ConnectionWidgetStatus.state(in: defaults, nowUptime: 100_000, bootID: bootB), .disconnected)
  }

  func testBackupExclusionAndMissingInboundCredentialDetection() async throws {
    let fixture = try CatalogFixture()
    defer { fixture.remove() }
    let routingDir = fixture.directory.appendingPathComponent("Routing", isDirectory: true)
    let store = try fixture.store()
    for name in ["Revisions", "Assets"] {
      let values = try routingDir.appendingPathComponent(name, isDirectory: true).resourceValues(forKeys: [.isExcludedFromBackupKey])
      XCTAssertEqual(values.isExcludedFromBackup, true, "Routing/\(name) must be excluded from backup")
    }
    let ref = try store.storeInboundCredentials(username: "alice", password: "secret-password")
    XCTAssertFalse(try store.inboundCredentialsMissing(ref: ref))
    fixture.secrets.removeValue(forKey: ref)
    XCTAssertTrue(try store.inboundCredentialsMissing(ref: ref))

    // A temporarily locked Keychain must throw rather than look like a missing item.
    let lockedAccess = SubscriptionSecretAccess(
      add: { _, _ in errSecInteractionNotAllowed },
      copy: { _, _ in errSecInteractionNotAllowed },
      update: { _, _ in errSecInteractionNotAllowed },
      delete: { _ in errSecInteractionNotAllowed },
      accessGroup: { "fixture.ios.shared" }
    )
    let lockedStore = try SubscriptionStore(
      directory: fixture.directory.appendingPathComponent("Locked", isDirectory: true),
      routing: try RoutingStore(directory: fixture.directory.appendingPathComponent("LockedRouting", isDirectory: true)),
      secretAccess: lockedAccess
    )
    XCTAssertThrowsError(try lockedStore.inboundCredentialsMissing(ref: ref))

    // App model creates Logs & Diagnostics with backup exclusion.
    let model = IOSAppModel()
    await model.start()
    if let logsDir = model.logsDirectory {
      XCTAssertEqual(try logsDir.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
      let diagDir = logsDir.deletingLastPathComponent().appendingPathComponent("Diagnostics", isDirectory: true)
      XCTAssertEqual(try diagDir.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
    }
  }

  func testIOSImportReadTextEnforcesSizeBound() throws {
    let file = FileManager.default.temporaryDirectory.appendingPathComponent("ios-import-bound-\(UUID().uuidString).txt")
    defer { try? FileManager.default.removeItem(at: file) }
    try Data(repeating: 0x78, count: 65).write(to: file)
    XCTAssertThrowsError(try IOSImport.readText(file, limit: 64))
    XCTAssertEqual(try IOSImport.readText(file, limit: 65).count, 65)
  }

  func testMakePlanOmitsIPv6DNSOnIPv4OnlyRoutes() async throws {
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#IPv4Only")
    let previous = model.settings
    do {
      let node = try XCTUnwrap(group.nodes.first)
      var ipv4Only = previous
      ipv4Only.includedRoutes = ["10.0.0.0/8"]
      try await model.saveSettings(ipv4Only)
      let encoded = try await model.makePlan(nodeID: node.id)
      let plan = try JSONDecoder().decode(TunnelPlan.self, from: encoded)
      XCTAssertEqual(plan.dnsServers, ["198.18.0.1"])
      try await model.saveSettings(previous)
      try await model.delete(group)
    } catch {
      try? await model.saveSettings(previous)
      try? await model.delete(group)
      throw error
    }
  }

  func testRecoveryTargetsAutomaticWithoutBackups() throws {
    let typed = AutomationConfiguration.Target(id: "primary", url: "https://check.example/204", expectedStatus: 204, expectedBody: "")
    let targets = AutomationConfiguration.resolvedTargets(ownAddress: false, typed: typed, saved: [], hasBackups: false)
    XCTAssertEqual(targets, [AutomationConfiguration.defaultPrimaryTarget])
    XCTAssertEqual(targets.map(\.id), ["primary"])
    let cfg = AutomationConfiguration(enabled: true, policy: .fixed, subscriptionID: "s1", nodeIDs: ["n1"], targets: targets)
    try cfg.validate()
  }

  func testRecoveryTargetsAutomaticWithBackups() throws {
    let typed = AutomationConfiguration.Target(id: "primary", url: "https://check.example/204", expectedStatus: 204, expectedBody: "")
    let targets = AutomationConfiguration.resolvedTargets(ownAddress: false, typed: typed, saved: [], hasBackups: true)
    XCTAssertEqual(targets, [AutomationConfiguration.defaultPrimaryTarget, AutomationConfiguration.defaultSecondaryTarget])
    XCTAssertEqual(targets.map(\.id), ["primary", "secondary"])
    let cfg = AutomationConfiguration(enabled: true, policy: .orderedFallback, subscriptionID: "s1", nodeIDs: ["n1", "n2"], targets: targets)
    try cfg.validate()
  }

  func testRecoveryTargetsOwnAddressWithBackupsUsesCloudflareSecond() throws {
    let typed = AutomationConfiguration.Target(id: "primary", url: "https://check.example/ok", expectedStatus: 200, expectedBody: "ok")
    let withBackups = AutomationConfiguration.resolvedTargets(ownAddress: true, typed: typed, saved: [], hasBackups: true)
    XCTAssertEqual(withBackups, [typed, AutomationConfiguration.defaultSecondaryTarget])
    XCTAssertEqual(withBackups.map(\.id), ["primary", "secondary"])
    try AutomationConfiguration(enabled: true, policy: .orderedFallback, subscriptionID: "s1", nodeIDs: ["n1", "n2"], targets: withBackups).validate()
    let withoutBackups = AutomationConfiguration.resolvedTargets(ownAddress: true, typed: typed, saved: [], hasBackups: false)
    XCTAssertEqual(withoutBackups, [typed])
  }

  func testRecoveryTargetsOwnAddressOnCloudflareUsesGstaticSecond() throws {
    let typed = AutomationConfiguration.Target(id: "primary", url: "https://CP.CLOUDFLARE.COM./generate_204", expectedStatus: 204, expectedBody: "")
    let targets = AutomationConfiguration.resolvedTargets(ownAddress: true, typed: typed, saved: [], hasBackups: true)
    let expectedSecond = AutomationConfiguration.Target(id: "secondary", url: "https://www.gstatic.com/generate_204", expectedStatus: 204, expectedBody: "")
    XCTAssertEqual(targets, [typed, expectedSecond])
    XCTAssertEqual(targets.map(\.id), ["primary", "secondary"])
    try AutomationConfiguration(enabled: true, policy: .orderedFallback, subscriptionID: "s1", nodeIDs: ["n1", "n2"], targets: targets).validate()
  }

  func testRecoveryTargetsKeepsSavedSecond() throws {
    let savedFirst = AutomationConfiguration.Target(id: "primary", url: "https://first.example/ok", expectedStatus: 200, expectedBody: "")
    let savedSecond = AutomationConfiguration.Target(id: "legacy", url: "https://second.example/ping", expectedStatus: 204, expectedBody: "pong")
    let expectedKept = AutomationConfiguration.Target(id: "secondary", url: savedSecond.url, expectedStatus: savedSecond.expectedStatus, expectedBody: savedSecond.expectedBody)
    let typed = AutomationConfiguration.Target(id: "primary", url: "https://updated.example/ok", expectedStatus: 200, expectedBody: "")
    for hasBackups in [false, true] {
      let targets = AutomationConfiguration.resolvedTargets(ownAddress: true, typed: typed, saved: [savedFirst, savedSecond], hasBackups: hasBackups)
      XCTAssertEqual(targets, [typed, expectedKept])
      XCTAssertNotNil(AutomationConfiguration.keptSecondaryTarget(typed: typed, saved: [savedFirst, savedSecond]))
    }
    // Saved automatic defaults do not count as a kept custom second target when switching to own address.
    let fromDefaults = AutomationConfiguration.resolvedTargets(
      ownAddress: true, typed: typed,
      saved: [AutomationConfiguration.defaultPrimaryTarget, AutomationConfiguration.defaultSecondaryTarget],
      hasBackups: false
    )
    XCTAssertEqual(fromDefaults, [typed])
    XCTAssertNil(AutomationConfiguration.keptSecondaryTarget(typed: typed, saved: [AutomationConfiguration.defaultPrimaryTarget, AutomationConfiguration.defaultSecondaryTarget]))
  }

  func testRecoveryTargetsDropsKeptSecondWhenHostMatchesTyped() throws {
    let savedFirst = AutomationConfiguration.Target(id: "primary", url: "https://first.example/ok", expectedStatus: 204, expectedBody: "")
    let savedSecond = AutomationConfiguration.Target(id: "secondary", url: "https://second.example/ping", expectedStatus: 204, expectedBody: "")
    let matchingTyped = AutomationConfiguration.Target(id: "primary", url: "https://SECOND.EXAMPLE./new", expectedStatus: 204, expectedBody: "")
    XCTAssertNil(AutomationConfiguration.keptSecondaryTarget(typed: matchingTyped, saved: [savedFirst, savedSecond]))
    XCTAssertEqual(
      AutomationConfiguration.resolvedTargets(ownAddress: true, typed: matchingTyped, saved: [savedFirst, savedSecond], hasBackups: false),
      [matchingTyped]
    )
    XCTAssertEqual(
      AutomationConfiguration.resolvedTargets(ownAddress: true, typed: matchingTyped, saved: [savedFirst, savedSecond], hasBackups: true),
      [matchingTyped, AutomationConfiguration.defaultSecondaryTarget]
    )
  }

  func testRecoveryTargetsLoadingMode() {
    XCTAssertTrue(AutomationConfiguration.usesAutomaticTargets([]))
    XCTAssertTrue(AutomationConfiguration.usesAutomaticTargets([AutomationConfiguration.defaultPrimaryTarget]))
    XCTAssertTrue(AutomationConfiguration.usesAutomaticTargets([AutomationConfiguration.defaultPrimaryTarget, AutomationConfiguration.defaultSecondaryTarget]))
    let wrongStatus = AutomationConfiguration.Target(id: "primary", url: AutomationConfiguration.defaultPrimaryTarget.url, expectedStatus: 200, expectedBody: "")
    let wrongBody = AutomationConfiguration.Target(id: "primary", url: AutomationConfiguration.defaultPrimaryTarget.url, expectedStatus: 204, expectedBody: "ok")
    let custom = AutomationConfiguration.Target(id: "secondary", url: "https://custom.example/204", expectedStatus: 204, expectedBody: "")
    XCTAssertFalse(AutomationConfiguration.usesAutomaticTargets([wrongStatus]))
    XCTAssertFalse(AutomationConfiguration.usesAutomaticTargets([wrongBody]))
    XCTAssertFalse(AutomationConfiguration.usesAutomaticTargets([custom]))
    XCTAssertFalse(AutomationConfiguration.usesAutomaticTargets([AutomationConfiguration.defaultPrimaryTarget, custom]))
  }

  func testRecoveryDraftPreservesBackupWhenSelectionChanges() throws {
    let saved = AutomationConfiguration(
      enabled: true,
      policy: .orderedFallback,
      subscriptionID: "s1",
      nodeIDs: ["A", "B"],
      targets: [AutomationConfiguration.defaultPrimaryTarget, AutomationConfiguration.defaultSecondaryTarget]
    )
    let available: Set<String> = ["A", "B"]
    let draft = AutomationConfiguration.draftServers(from: saved)
    XCTAssertEqual(draft, ["A", "B"])
    XCTAssertEqual(AutomationConfiguration.activeBackups(from: draft, selectedID: "A", availableNodeIDs: available), ["B"])

    // Selection moves from A to B while the editor is open (e.g. IOSAppModel.followCore).
    XCTAssertEqual(AutomationConfiguration.activeBackups(from: draft, selectedID: "B", availableNodeIDs: available), ["A"])
    let afterMove = AutomationConfiguration.derived(
      saved: saved,
      enabled: true,
      draftEdited: false,
      draftServers: draft,
      selectedID: "B",
      selectedSubscriptionID: "s1",
      availableNodeIDs: available,
      fastest: false,
      ownAddress: false,
      typedTarget: AutomationConfiguration.defaultPrimaryTarget,
      initialTargets: saved.targets
    )
    XCTAssertEqual(afterMove.nodeIDs, ["B", "A"])
    XCTAssertEqual(afterMove.policy, .orderedFallback)
    XCTAssertEqual(afterMove.targets, [AutomationConfiguration.defaultPrimaryTarget, AutomationConfiguration.defaultSecondaryTarget])
    try afterMove.validate()

    // The plan's rows and the save share one list: a removed server and a Telegram proxy are in neither.
    let withRemovedAndTelegram = ["A", "removed", "tg", "B"]
    XCTAssertEqual(
      AutomationConfiguration.activeBackups(from: withRemovedAndTelegram, selectedID: "A", availableNodeIDs: available),
      ["B"]
    )
  }

  func testRecoverySaveDisabledPreservesSavedWhenOnlySwitchChanged() throws {
    let customFirst = AutomationConfiguration.Target(id: "primary", url: "https://first.example/ok", expectedStatus: 200, expectedBody: "")
    let customSecond = AutomationConfiguration.Target(id: "secondary", url: "https://second.example/ok", expectedStatus: 204, expectedBody: "")
    let saved = AutomationConfiguration(
      enabled: true,
      policy: .orderedFallback,
      subscriptionID: "s1",
      nodeIDs: ["A", "removed"],
      targets: [customFirst, customSecond]
    )
    // Derivation from the draft would drop "removed" and switch policy to .fixed; with only
    // the enabled switch changed (`draftEdited: false`), saved nodeIDs, policy and targets stay unchanged.
    let turnedOff = AutomationConfiguration.derived(
      saved: saved,
      enabled: false,
      draftEdited: false,
      draftServers: ["A", "removed"],
      selectedID: "A",
      selectedSubscriptionID: "s1",
      availableNodeIDs: ["A"],
      fastest: false,
      ownAddress: false,
      typedTarget: AutomationConfiguration.defaultPrimaryTarget,
      initialTargets: saved.targets
    )
    XCTAssertFalse(turnedOff.enabled)
    XCTAssertEqual(turnedOff.nodeIDs, ["A", "removed"])
    XCTAssertEqual(turnedOff.policy, .orderedFallback)
    XCTAssertEqual(turnedOff.targets, [customFirst, customSecond])
    try turnedOff.validate()
  }

  func testRecoverySaveDisabledKeepsDraftEditsBeforeSwitchOff() throws {
    let saved = AutomationConfiguration(
      enabled: true,
      policy: .fixed,
      subscriptionID: "s1",
      nodeIDs: ["A"],
      targets: [AutomationConfiguration.defaultPrimaryTarget]
    )

    // Added a backup before turning recovery off.
    let withBackup = AutomationConfiguration.derived(
      saved: saved,
      enabled: false,
      draftEdited: true,
      draftServers: ["A", "B"],
      selectedID: "A",
      selectedSubscriptionID: "s1",
      availableNodeIDs: ["A", "B"],
      fastest: false,
      ownAddress: false,
      typedTarget: AutomationConfiguration.defaultPrimaryTarget,
      initialTargets: saved.targets
    )
    XCTAssertFalse(withBackup.enabled)
    XCTAssertEqual(withBackup.nodeIDs, ["A", "B"])
    XCTAssertEqual(withBackup.policy, .orderedFallback)
    XCTAssertEqual(withBackup.targets, [AutomationConfiguration.defaultPrimaryTarget, AutomationConfiguration.defaultSecondaryTarget])
    try withBackup.validate()

    // Changed to own address before turning recovery off.
    let custom = AutomationConfiguration.Target(id: "primary", url: "https://check.example/ok", expectedStatus: 200, expectedBody: "ok")
    let withOwnAddress = AutomationConfiguration.derived(
      saved: saved,
      enabled: false,
      draftEdited: true,
      draftServers: ["A"],
      selectedID: "A",
      selectedSubscriptionID: "s1",
      availableNodeIDs: ["A", "B"],
      fastest: false,
      ownAddress: true,
      typedTarget: custom,
      initialTargets: saved.targets
    )
    XCTAssertFalse(withOwnAddress.enabled)
    XCTAssertEqual(withOwnAddress.nodeIDs, ["A"])
    XCTAssertEqual(withOwnAddress.policy, .fixed)
    XCTAssertEqual(withOwnAddress.targets, [custom])
    try withOwnAddress.validate()

    // Switched fastest on before turning recovery off.
    let savedWithBackup = AutomationConfiguration(
      enabled: true,
      policy: .orderedFallback,
      subscriptionID: "s1",
      nodeIDs: ["A", "B"],
      targets: [AutomationConfiguration.defaultPrimaryTarget, AutomationConfiguration.defaultSecondaryTarget]
    )
    let withFastest = AutomationConfiguration.derived(
      saved: savedWithBackup,
      enabled: false,
      draftEdited: true,
      draftServers: ["A", "B"],
      selectedID: "A",
      selectedSubscriptionID: "s1",
      availableNodeIDs: ["A", "B"],
      fastest: true,
      ownAddress: false,
      typedTarget: AutomationConfiguration.defaultPrimaryTarget,
      initialTargets: savedWithBackup.targets
    )
    XCTAssertFalse(withFastest.enabled)
    XCTAssertEqual(withFastest.nodeIDs, ["A", "B"])
    XCTAssertEqual(withFastest.policy, .lowestLatency)
    XCTAssertEqual(withFastest.targets, [AutomationConfiguration.defaultPrimaryTarget, AutomationConfiguration.defaultSecondaryTarget])
    try withFastest.validate()
  }

  func testRecoverySwitchedOffWithAnUnusableAddressKeepsTheSavedChecks() throws {
    let custom = AutomationConfiguration.Target(id: "primary", url: "https://check.example/ok", expectedStatus: 200, expectedBody: "ok")
    let saved = AutomationConfiguration(enabled: true, policy: .fixed, subscriptionID: "s1", nodeIDs: ["A"], targets: [custom])
    // "My own address" with an empty, single-slash, or malformed Unicode URL, then the switch turned off.
    for invalidURL in ["", "https:/example.com/", "https:/éxample.com/", "https:é"] {
      let off = AutomationConfiguration.derived(
        saved: saved,
        enabled: false,
        draftEdited: true,
        draftServers: [],
        selectedID: "A",
        selectedSubscriptionID: "s1",
        availableNodeIDs: ["A"],
        fastest: false,
        ownAddress: true,
        typedTarget: .init(id: "primary", url: invalidURL, expectedStatus: 200, expectedBody: "ok"),
        initialTargets: saved.targets
      )
      XCTAssertFalse(off.enabled)
      XCTAssertEqual(off.targets, [custom], "invalidURL=\(invalidURL)")
      try off.validate()
    }

    // Removing a previously Russian-entry backup while editing a valid address and disabling recovery
    // must refresh russianEntryNodeIDs before validating so the edited valid address is preserved.
    let edited = AutomationConfiguration.Target(id: "primary", url: "https://edited.example/204", expectedStatus: 204, expectedBody: "")
    let savedWithRuBackup = AutomationConfiguration(
      enabled: true,
      policy: .orderedFallback,
      subscriptionID: "s1",
      nodeIDs: ["A", "RU"],
      targets: [custom],
      russianEntryNodeIDs: ["RU"]
    )
    let offEdited = AutomationConfiguration.derived(
      saved: savedWithRuBackup,
      enabled: false,
      draftEdited: true,
      draftServers: [],
      selectedID: "A",
      selectedSubscriptionID: "s1",
      availableNodeIDs: ["A", "RU"],
      russianEntryNodeIDs: ["RU"],
      fastest: false,
      ownAddress: true,
      typedTarget: edited,
      initialTargets: savedWithRuBackup.targets
    )
    XCTAssertFalse(offEdited.enabled)
    XCTAssertEqual(offEdited.nodeIDs, ["A"])
    XCTAssertEqual(offEdited.russianEntryNodeIDs, [String]())
    XCTAssertEqual(offEdited.targets, [edited])
    try offEdited.validate()
  }

  func testRecoveryDecisionsFixtureReplayAndSchemaGuard() throws {
    var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    var fixtureURL: URL?
    for _ in 0..<8 {
      let candidate = dir.appendingPathComponent("native/elarni-domain/tests/fixtures/recovery_decisions.json")
      if FileManager.default.fileExists(atPath: candidate.path) {
        fixtureURL = candidate
        break
      }
      dir.deleteLastPathComponent()
    }
    let resolvedURL = try XCTUnwrap(fixtureURL, "recovery_decisions.json not found relative to \(#filePath)")
    let raw = try Data(contentsOf: resolvedURL)
    let doc = try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any])
    XCTAssertEqual(doc["schemaVersion"] as? Int, 1)
    let cases = try XCTUnwrap(doc["cases"] as? [[String: Any]])
    XCTAssertGreaterThanOrEqual(cases.count, 60)

    var opCounts: [String: Int] = [:]
    for entry in cases {
      let name = entry["name"] as? String ?? "unnamed"
      let payload = try XCTUnwrap(entry["payload"] as? [String: Any], name)
      let expected = try XCTUnwrap(entry["response"] as? [String: Any], name)
      let op = payload["op"] as? String ?? ""
      opCounts[op, default: 0] += 1
      let actual = try RecoveryDecisionBridge.call(payload)
      XCTAssertTrue(NSDictionary(dictionary: actual).isEqual(to: expected), "\(name): got \(actual), want \(expected)")
    }
    for op in ["round", "observe", "recoveryOrder", "recoveryCandidates", "choose", "tcp443", "planEditor"] {
      XCTAssertGreaterThanOrEqual(opCounts[op] ?? 0, 3, op)
    }

    for badJSON in [#"{"schemaVersion":2,"tcp443":true}"#, #"{"schemaVersion":0,"tcp443":true}"#, #"{"tcp443":true}"#] {
      let bytes = Array(badJSON.utf8)
      let badHooks = DomainBridge.Hooks(
        abiVersion: { DomainBridge.expectedABIVersion },
        handleNew: { OpaquePointer(bitPattern: 0x1000) },
        handleFree: { _ in },
        request: { _, _, _, out in
          let ptr = UnsafeMutablePointer<UInt8>.allocate(capacity: max(bytes.count, 1))
          bytes.withUnsafeBufferPointer { ptr.initialize(from: $0.baseAddress!, count: bytes.count) }
          out = DomainBridge.OutputBuffer(data: ptr, len: bytes.count, capacity: max(bytes.count, 1))
          return DomainBridge.okStatus
        },
        bufferFree: { $0.data?.deallocate() }
      )
      XCTAssertThrowsError(try RecoveryDecisionBridge.call(["op": "tcp443", "config": [:]], hooks: badHooks)) {
        XCTAssertEqual($0 as? RecoveryDecisionBridge.Failure, .invalidSchemaVersion)
      }
    }
  }

  func testRecoveryLifecycleFixtureReplayAndSchemaGuard() throws {
    var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    var fixtureURL: URL?
    for _ in 0..<8 {
      let candidate = dir.appendingPathComponent("native/elarni-domain/tests/fixtures/recovery_lifecycle.json")
      if FileManager.default.fileExists(atPath: candidate.path) {
        fixtureURL = candidate
        break
      }
      dir.deleteLastPathComponent()
    }
    let resolvedURL = try XCTUnwrap(fixtureURL, "recovery_lifecycle.json not found relative to \(#filePath)")
    let raw = try Data(contentsOf: resolvedURL)
    let doc = try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any])
    XCTAssertEqual(doc["schemaVersion"] as? Int, 1)
    let cases = try XCTUnwrap(doc["cases"] as? [[String: Any]])
    XCTAssertGreaterThanOrEqual(cases.count, 35)

    var opCounts: [String: Int] = [:]
    for entry in cases {
      let name = entry["name"] as? String ?? "unnamed"
      let payload = try XCTUnwrap(entry["payload"] as? [String: Any], name)
      let expected = try XCTUnwrap(entry["response"] as? [String: Any], name)
      let op = payload["op"] as? String ?? ""
      opCounts[op, default: 0] += 1
      let actual = try RecoveryLifecycleBridge.call(payload)
      XCTAssertTrue(NSDictionary(dictionary: actual).isEqual(to: expected), "\(name): got \(actual), want \(expected)")
    }
    for op in ["scheduleRetry", "beginRetry", "classifyHealth", "transition"] {
      XCTAssertGreaterThanOrEqual(opCounts[op] ?? 0, 5, op)
    }

    for badJSON in [#"{"schemaVersion":2,"state":{}}"#, #"{"schemaVersion":0,"state":{}}"#, #"{"schemaVersion":1.5,"state":{}}"#, #"{"schemaVersion":true,"state":{}}"#, #"{"schemaVersion":"1","state":{}}"#, #"{"state":{}}"#] {
      let bytes = Array(badJSON.utf8)
      let badHooks = DomainBridge.Hooks(
        abiVersion: { DomainBridge.expectedABIVersion },
        handleNew: { OpaquePointer(bitPattern: 0x1000) },
        handleFree: { _ in },
        request: { _, _, _, out in
          let ptr = UnsafeMutablePointer<UInt8>.allocate(capacity: max(bytes.count, 1))
          bytes.withUnsafeBufferPointer { ptr.initialize(from: $0.baseAddress!, count: bytes.count) }
          out = DomainBridge.OutputBuffer(data: ptr, len: bytes.count, capacity: max(bytes.count, 1))
          return DomainBridge.okStatus
        },
        bufferFree: { $0.data?.deallocate() }
      )
      XCTAssertThrowsError(try RecoveryLifecycleBridge.call(["op": "transition"], hooks: badHooks)) {
        XCTAssertEqual($0 as? RecoveryLifecycleBridge.Failure, .invalidSchemaVersion)
      }
    }

    var policy = AutomationPolicy()
    _ = policy.pathChanged("wifi", available: true, now: 0)
    XCTAssertEqual(policy.scheduleRetry(now: 0, jitter: -1.0), 0.8)
    let staleEpoch = policy.epoch
    policy.stop()
    XCTAssertGreaterThan(policy.epoch, staleEpoch)
    let stale = policy.acceptCompletion(epoch: staleEpoch, now: 1, intent: false)
    XCTAssertFalse(stale.accepted)
    XCTAssertFalse(stale.allowSwitch)
    policy.rearm(now: 5)
    XCTAssertTrue(policy.coreSwitch(now: 6, switchCountInEvent: 0))
    XCTAssertFalse(policy.coreSwitch(now: 6, switchCountInEvent: 1))
    XCTAssertTrue(policy.switched(now: 7, switchCountInEvent: 0))
    XCTAssertFalse(policy.switched(now: 7, switchCountInEvent: 1))
    XCTAssertTrue(policy.followed(now: 8, switchCountInEvent: 0))
    XCTAssertFalse(policy.followed(now: 8, switchCountInEvent: 1))

    // Negative restored attempts are sanitized and Stop still clears episode & bumps epoch when lifecycle bridge rejects.
    var sanitized = AutomationPolicy(savedEpisode: AutomationPolicy.Episode(schemaVersion: 1, attempts: -1, exhausted: false, interrupted: false))
    XCTAssertEqual(sanitized.episode.attempts, 0)
    _ = sanitized.pathChanged("wifi", available: true, now: 0)
    _ = sanitized.scheduleRetry(now: 0, jitter: 0)
    sanitized.domainHooks = DomainBridge.Hooks(
      abiVersion: { DomainBridge.expectedABIVersion },
      handleNew: { OpaquePointer(bitPattern: 0x1000) },
      handleFree: { _ in },
      request: { _, _, _, _ in 1 },
      bufferFree: { _ in }
    )
    let beforeFailStop = sanitized.epoch
    sanitized.stop()
    XCTAssertGreaterThan(sanitized.epoch, beforeFailStop)
    XCTAssertNil(sanitized.retryAt)
    XCTAssertNil(sanitized.healthAt)
    XCTAssertEqual(sanitized.episode.attempts, 0)
  }

  func testIOSRecoveryIgnoresStaleReplacementAfterPathChange() async throws {
    let model = IOSAppModel(watchesNetworkPath: false)
    await model.start()
    restoreSavedState(of: model)
    let originalSettings = model.settings
    let originalPrefs = model.preferences
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Stale%20A\nsocks://127.0.0.1:1081#Stale%20B")
    let first = try XCTUnwrap(group.nodes.first), second = try XCTUnwrap(group.nodes.last)
    try await model.select(first)

    var strict = model.settings
    strict.includeAllNetworks = true
    strict.onDemandEnabled = true
    strict.excludedRoutes = []
    strict.includedRoutes = ["0.0.0.0/0", "::/0"]
    if strict != model.settings { try await model.saveSettings(strict) }

    let tunnel = try await fixtureTunnel(model, on: first)
    tunnel.isOnDemandEnabled = true
    tunnel.onDemandRules = [NEOnDemandRuleConnect()]
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true
    tunnel.session.reply = "switched"

    var prefs = model.preferences
    prefs.automation = AutomationConfiguration(
      enabled: true, policy: .orderedFallback, subscriptionID: group.id,
      nodeIDs: [first.id, second.id],
      targets: [
        AutomationConfiguration.Target(id: "t1", url: "https://probe-a.invalid/204", expectedStatus: 204, expectedBody: ""),
        AutomationConfiguration.Target(id: "t2", url: "https://probe-b.invalid/204", expectedStatus: 204, expectedBody: ""),
      ]
    )
    try model.savePreferences(prefs)
    model.probeSleep = { _ in }
    addTeardownBlock { @MainActor in
      model.probeReplyOverride = nil
      tunnel.pauseSave = false
      model.foreground = false
      await model.disconnect()
      model.vpn.manager = nil
      model.vpn.loadPreferences = nil
      try? model.savePreferences(originalPrefs)
      if model.settings != originalSettings { try? await model.saveSettings(originalSettings) }
      model.reload()
      for source in model.subscriptions where source.id == group.id { try? await model.delete(source) }
    }

    let wifi = IOSAppModel.PhysicalInterface(index: 12, type: .wifi, name: "en0")
    let cellular = IOSAppModel.PhysicalInterface(index: 14, type: .cellular, name: "pdp_ip0")
    let wifiOnly = IOSAppModel.PhysicalPathSnapshot(available: true, supportsIPv4: true, supportsIPv6: true, interfaces: [wifi], gateways: ["192.0.2.1"])
    let down = IOSAppModel.PhysicalPathSnapshot(available: false, supportsIPv4: false, supportsIPv6: false, interfaces: [])
    let cellUp = IOSAppModel.PhysicalPathSnapshot(available: true, supportsIPv4: true, supportsIPv6: false, interfaces: [cellular], gateways: ["198.51.100.1"])
    let baseNow = ProcessInfo.processInfo.systemUptime
    _ = model.applyPhysicalPath(wifiOnly, monitorIndex: 0, now: baseNow)
    _ = model.applyPhysicalPath(down, monitorIndex: 1, now: baseNow)
    XCTAssertTrue(model.applyPhysicalPath(down, monitorIndex: 2, now: baseNow))
    // Two prior endpoint failures so the next failed health check confirms failure and initiates replacement.
    XCTAssertFalse(model.recovery.failedHealth(.endpointFailure))
    XCTAssertFalse(model.recovery.failedHealth(.endpointFailure))

    var probeCalls = 0
    model.probeReplyOverride = { _ in
      probeCalls += 1
      if probeCalls <= 2 {
        throw IOSProbeFailure(code: "timeout", stage: "target_request", cleanupPending: false, receivedHTTP: false)
      }
      return ["delay": 10, "verdict": "ok"]
    }

    model.foreground = true
    tunnel.pauseSave = true
    let recoveryTask = Task { await model.recoverIfNeeded() }
    while tunnel.pendingSave == nil { await Task.yield() }

    // A network path change occurs mid-replacement: changingTunnel still finishes publication,
    // but the post-replacement acceptCompletion check must discard stale lifecycle success.
    XCTAssertTrue(model.applyPhysicalPath(cellUp, monitorIndex: 1, now: ProcessInfo.processInfo.systemUptime))
    let epochAfterPathChange = model.recovery.epoch
    tunnel.resumeSave(error: nil)
    await recoveryTask.value

    XCTAssertEqual(model.selectedID, second.id, "tunnel publication guarantee must still complete")
    XCTAssertEqual(model.recovery.epoch, epochAfterPathChange, "stale replacement must not apply switched/healthy onto the new path epoch")
    XCTAssertNotEqual(model.recoveryStatus, String(localized: "Recovered"), "stale replacement must not report Recovered")
    XCTAssertNil(model.recovery.lastSwitch, "stale replacement must not record a switch")
  }

  func testIOSRecoveryIgnoresStaleReplacementFailureAfterPathChange() async throws {
    let model = IOSAppModel(watchesNetworkPath: false)
    await model.start()
    restoreSavedState(of: model)
    let originalSettings = model.settings
    let originalPrefs = model.preferences
    let group = try await importLocal(model, "socks://127.0.0.1:1080#StaleFail%20A\nsocks://127.0.0.1:1081#StaleFail%20B")
    let first = try XCTUnwrap(group.nodes.first), second = try XCTUnwrap(group.nodes.last)
    try await model.select(first)

    var strict = model.settings
    strict.includeAllNetworks = true
    strict.onDemandEnabled = true
    strict.excludedRoutes = []
    strict.includedRoutes = ["0.0.0.0/0", "::/0"]
    if strict != model.settings { try await model.saveSettings(strict) }

    let tunnel = try await fixtureTunnel(model, on: first)
    tunnel.isOnDemandEnabled = true
    tunnel.onDemandRules = [NEOnDemandRuleConnect()]
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.includeAllNetworks = true
    tunnel.session.reply = "switched"

    var prefs = model.preferences
    prefs.automation = AutomationConfiguration(
      enabled: true, policy: .orderedFallback, subscriptionID: group.id,
      nodeIDs: [first.id, second.id],
      targets: [
        AutomationConfiguration.Target(id: "t1", url: "https://probe-a.invalid/204", expectedStatus: 204, expectedBody: ""),
        AutomationConfiguration.Target(id: "t2", url: "https://probe-b.invalid/204", expectedStatus: 204, expectedBody: ""),
      ]
    )
    try model.savePreferences(prefs)
    model.probeSleep = { _ in }
    addTeardownBlock { @MainActor in
      model.probeReplyOverride = nil
      tunnel.pauseSave = false
      model.foreground = false
      await model.disconnect()
      model.vpn.manager = nil
      model.vpn.loadPreferences = nil
      try? model.savePreferences(originalPrefs)
      if model.settings != originalSettings { try? await model.saveSettings(originalSettings) }
      model.reload()
      for source in model.subscriptions where source.id == group.id { try? await model.delete(source) }
    }

    let wifi = IOSAppModel.PhysicalInterface(index: 12, type: .wifi, name: "en0")
    let cellular = IOSAppModel.PhysicalInterface(index: 14, type: .cellular, name: "pdp_ip0")
    let wifiOnly = IOSAppModel.PhysicalPathSnapshot(available: true, supportsIPv4: true, supportsIPv6: true, interfaces: [wifi], gateways: ["192.0.2.1"])
    let down = IOSAppModel.PhysicalPathSnapshot(available: false, supportsIPv4: false, supportsIPv6: false, interfaces: [])
    let cellUp = IOSAppModel.PhysicalPathSnapshot(available: true, supportsIPv4: true, supportsIPv6: false, interfaces: [cellular], gateways: ["198.51.100.1"])
    let baseNow = ProcessInfo.processInfo.systemUptime
    _ = model.applyPhysicalPath(wifiOnly, monitorIndex: 0, now: baseNow)
    _ = model.applyPhysicalPath(down, monitorIndex: 1, now: baseNow)
    XCTAssertTrue(model.applyPhysicalPath(down, monitorIndex: 2, now: baseNow))
    XCTAssertFalse(model.recovery.failedHealth(.endpointFailure))
    XCTAssertFalse(model.recovery.failedHealth(.endpointFailure))

    var probeCalls = 0
    model.probeReplyOverride = { _ in
      probeCalls += 1
      if probeCalls <= 2 {
        throw IOSProbeFailure(code: "timeout", stage: "target_request", cleanupPending: false, receivedHTTP: false)
      }
      return ["delay": 10, "verdict": "ok"]
    }

    model.foreground = true
    tunnel.pauseSave = true
    let recoveryTask = Task { await model.recoverIfNeeded() }
    while tunnel.pendingSave == nil { await Task.yield() }

    // Path changes mid-replacement; the candidate save then fails and rollback restores the original plan.
    XCTAssertTrue(model.applyPhysicalPath(cellUp, monitorIndex: 1, now: ProcessInfo.processInfo.systemUptime))
    let epochAfterPathChange = model.recovery.epoch
    let healthAtAfterPathChange = try XCTUnwrap(model.recovery.healthAt)
    tunnel.pauseSave = false
    tunnel.resumeSave(error: IOSAppError.providerUnavailable)
    await recoveryTask.value

    XCTAssertEqual(model.selectedID, first.id, "original selection must survive rollback")
    XCTAssertEqual(model.recovery.epoch, epochAfterPathChange, "stale replacement failure must not mutate the new path epoch")
    XCTAssertNil(model.recovery.retryAt, "stale replacement failure must not schedule a retry on the new path")
    XCTAssertEqual(model.recovery.healthAt, healthAtAfterPathChange, "new path health deadline must remain intact")
    XCTAssertFalse(model.recovery.episode.interrupted, "stale replacement failure must not mark the new episode interrupted")
    XCTAssertNil(model.recovery.cooldown[second.id], "stale replacement failure must not cool down the candidate")
  }

  func testAfterManualChoiceSharedAcrossDisabledFixedAndReorderedBackups() throws {
    let target = AutomationConfiguration.defaultPrimaryTarget
    let disabled = AutomationConfiguration(
      enabled: false, policy: .orderedFallback, subscriptionID: "s1",
      nodeIDs: ["a", "b", "c"], targets: [target], russianEntryNodeIDs: ["b"]
    )
    XCTAssertEqual(disabled.afterManualChoice(nodeID: "d", subscriptionID: "s2"), disabled)

    let fixed = AutomationConfiguration(
      enabled: true, policy: .fixed, subscriptionID: "s1",
      nodeIDs: ["a", "b"], targets: [target], russianEntryNodeIDs: ["a", "b"]
    )
    let fixedNext = fixed.afterManualChoice(nodeID: "c", subscriptionID: "s2")
    XCTAssertEqual(fixedNext.nodeIDs, ["c"])
    XCTAssertEqual(fixedNext.subscriptionID, "s2")
    XCTAssertEqual(fixedNext.russianEntryNodeIDs, [])
    try fixedNext.validate()

    let reordered = AutomationConfiguration(
      enabled: true, policy: .orderedFallback, subscriptionID: "s1",
      nodeIDs: ["a", "c", "b"], targets: [target], russianEntryNodeIDs: ["c", "b"]
    )
    let promoted = reordered.afterManualChoice(nodeID: "b", subscriptionID: "s2")
    XCTAssertEqual(promoted.nodeIDs, ["b", "a", "c"])
    XCTAssertEqual(promoted.subscriptionID, "s2")
    XCTAssertEqual(promoted.russianEntryNodeIDs, ["c", "b"])
    try promoted.validate()

    let newServer = reordered.afterManualChoice(nodeID: "d", subscriptionID: "s3")
    XCTAssertEqual(newServer.nodeIDs, ["d", "a", "c", "b"])
    XCTAssertEqual(newServer.subscriptionID, "s3")
    try newServer.validate()
  }

  func testRecoveryDraftIgnoresOldFixedServerAsBackup() throws {
    let available: Set<String> = ["A", "B", "C"]

    let savedFixed = AutomationConfiguration(
      enabled: false,
      policy: .fixed,
      subscriptionID: "s1",
      nodeIDs: ["A"],
      targets: [AutomationConfiguration.defaultPrimaryTarget]
    )
    let fixedDraft = AutomationConfiguration.draftServers(from: savedFixed)
    XCTAssertEqual(fixedDraft, [])
    XCTAssertEqual(AutomationConfiguration.activeBackups(from: fixedDraft, selectedID: "B", availableNodeIDs: ["A", "B"]), [])
    let derivedFixed = AutomationConfiguration.derived(
      saved: savedFixed,
      enabled: true,
      draftEdited: false,
      draftServers: fixedDraft,
      selectedID: "B",
      selectedSubscriptionID: "s1",
      availableNodeIDs: available,
      fastest: false,
      ownAddress: false,
      typedTarget: AutomationConfiguration.defaultPrimaryTarget,
      initialTargets: savedFixed.targets
    )
    XCTAssertEqual(derivedFixed.policy, .fixed)
    XCTAssertEqual(derivedFixed.nodeIDs, ["B"])
    try derivedFixed.validate()

    let savedFallback = AutomationConfiguration(
      enabled: false,
      policy: .orderedFallback,
      subscriptionID: "s1",
      nodeIDs: ["A", "C"],
      targets: [AutomationConfiguration.defaultPrimaryTarget, AutomationConfiguration.defaultSecondaryTarget]
    )
    let fallbackDraft = AutomationConfiguration.draftServers(from: savedFallback)
    XCTAssertEqual(fallbackDraft, ["A", "C"])
    let derivedFallback = AutomationConfiguration.derived(
      saved: savedFallback,
      enabled: true,
      draftEdited: false,
      draftServers: fallbackDraft,
      selectedID: "B",
      selectedSubscriptionID: "s1",
      availableNodeIDs: available,
      fastest: false,
      ownAddress: false,
      typedTarget: AutomationConfiguration.defaultPrimaryTarget,
      initialTargets: savedFallback.targets
    )
    XCTAssertEqual(derivedFallback.policy, .orderedFallback)
    XCTAssertEqual(derivedFallback.nodeIDs, ["B", "A", "C"])
    try derivedFallback.validate()
  }

  func testSubscriptionFetchDraftRules() {
    let fromSaved = SubscriptionFetchDraft(source: ServerSubscription(raw: [
      "id": "s1",
      "fallbackHosts": ["a.example", "b.example"],
      "fetchOptions": ["refreshHours": "12", "userAgent": "Custom", "httpHost": "mirror.example"],
    ]))
    XCTAssertTrue(fromSaved.ownRefresh)
    XCTAssertEqual(fromSaved.refresh, "12")
    XCTAssertEqual(fromSaved.advancedCount, 2)
    XCTAssertTrue(fromSaved.valid)
    XCTAssertEqual(fromSaved.options["refreshHours"] as? String, "12")
    XCTAssertEqual(fromSaved.options["fallbackHosts"] as? [String], ["a.example", "b.example"])

    let fromDefault = SubscriptionFetchDraft(source: ServerSubscription(raw: ["id": "s2"]))
    XCTAssertFalse(fromDefault.ownRefresh)
    XCTAssertTrue(fromDefault.valid)
    XCTAssertEqual(fromDefault.advancedCount, 0)
    XCTAssertEqual(fromDefault.options["fallbackHosts"] as? [String], [])
    XCTAssertEqual(Array(fromDefault.options.keys), ["fallbackHosts"])

    var draft = SubscriptionFetchDraft(ownRefresh: false, hosts: "one.example\n two.example \none.example", refresh: "6")
    XCTAssertTrue(draft.valid)
    XCTAssertNil(draft.options["refreshHours"])
    XCTAssertEqual(draft.options["fallbackHosts"] as? [String], ["one.example", "two.example"])
    XCTAssertEqual(draft.advancedCount, 0)

    draft.ownRefresh = true
    XCTAssertTrue(draft.valid)
    XCTAssertEqual(draft.options["refreshHours"] as? String, "6")
    for validHours in ["1", "168"] {
      draft.refresh = validHours
      XCTAssertTrue(draft.valid, validHours)
    }
    for invalidHours in ["", "0", "06", "169", "1.5"] {
      draft.refresh = invalidHours
      XCTAssertFalse(draft.valid, invalidHours)
    }

    draft.refresh = "6"
    draft.agent = "Agent"
    draft.address = "198.51.100.1"
    draft.httpHost = "cdn.example"
    draft.length = "10-20"
    draft.interval = "5-10"
    XCTAssertEqual(draft.advancedCount, 5)
    let all = draft.options
    XCTAssertEqual(all["userAgent"] as? String, "Agent")
    XCTAssertEqual(all["connectAddress"] as? String, "198.51.100.1")
    XCTAssertEqual(all["httpHost"] as? String, "cdn.example")
    XCTAssertEqual(all["fragmentLength"] as? String, "10-20")
    XCTAssertEqual(all["fragmentInterval"] as? String, "5-10")
  }

  func testDarkAccentContrastAndSurfaceLuminance() {
    let light = UITraitCollection(userInterfaceStyle: .light)
    let dark = UITraitCollection(userInterfaceStyle: .dark)
    func srgb(_ color: UIColor) -> (Double, Double, Double) {
      var r: CGFloat = 0, g: CGFloat = 0, b: CGFloat = 0, a: CGFloat = 0
      XCTAssertTrue(color.getRed(&r, green: &g, blue: &b, alpha: &a))
      return (Double(r), Double(g), Double(b))
    }
    func hex(_ color: Color, _ traits: UITraitCollection) -> UInt32 {
      let (r, g, b) = srgb(UIColor(color).resolvedColor(with: traits))
      return (UInt32((r * 255).rounded()) << 16) | (UInt32((g * 255).rounded()) << 8) | UInt32((b * 255).rounded())
    }
    func luminance(_ color: UIColor) -> Double {
      func linear(_ c: Double) -> Double { c <= 0.03928 ? c / 12.92 : pow((c + 0.055) / 1.055, 2.4) }
      let (r, g, b) = srgb(color)
      return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
    }
    func contrast(_ a: UIColor, _ b: UIColor) -> Double {
      let l1 = luminance(a), l2 = luminance(b)
      return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)
    }
    let brand: [String: UInt32] = [
      "evergreen": 0x284d42, "teal": 0x006b60, "purple": 0x5546e8, "orange": 0x8c5000, "blue": 0x205bb5
    ]
    XCTAssertEqual(Set(AppPalette.accentNames), Set(brand.keys))
    XCTAssertEqual(hex(AppPalette.onAccent, light), 0xffffff)
    XCTAssertEqual(hex(AppPalette.onAccent, dark), 0xffffff)
    let white = AppPalette.uiColor(0xffffff)
    let darkCard = AppPalette.uiColor(0x25272c)
    let darkPage = AppPalette.uiColor(0x18191c)
    for name in AppPalette.accentNames {
      let entry = AppPalette.accentHex(name)
      let expectedLight = brand[name]!
      XCTAssertEqual(entry.light, expectedLight, name)
      XCTAssertEqual(hex(appFill(name), light), expectedLight, name)
      XCTAssertEqual(hex(appTint(name), light), expectedLight, name)
      XCTAssertEqual(hex(appFill(name), dark), entry.darkFill, name)
      XCTAssertEqual(hex(appTint(name), dark), entry.darkTint, name)
      XCTAssertGreaterThanOrEqual(contrast(white, AppPalette.uiColor(entry.darkFill)), 4.5, "\(name) darkFill")
      XCTAssertGreaterThanOrEqual(contrast(AppPalette.uiColor(entry.darkTint), darkCard), 4.5, "\(name) darkTint on card")
      XCTAssertGreaterThanOrEqual(contrast(AppPalette.uiColor(entry.darkTint), darkPage), 4.5, "\(name) darkTint on page")
    }
    XCTAssertEqual(AppPalette.accentHex("unknown"), AppPalette.accentHex("blue"))
    XCTAssertEqual(hex(appFill("unknown"), dark), hex(appFill("blue"), dark))
    XCTAssertEqual(hex(appTint("unknown"), dark), hex(appTint("blue"), dark))
    XCTAssertEqual(hex(AppPalette.surface, dark), 0x25272c)
    XCTAssertEqual(hex(AppPalette.inset, dark), 0x18191c)
    XCTAssertGreaterThan(luminance(UIColor(AppPalette.surface).resolvedColor(with: dark)),
                         luminance(UIColor(AppPalette.inset).resolvedColor(with: dark)))
    XCTAssertGreaterThan(luminance(UIColor(AppPalette.surface).resolvedColor(with: light)),
                         luminance(UIColor(AppPalette.inset).resolvedColor(with: light)))
    // The Favorite swipe fill comes from the warning roles and carries white text in both themes.
    XCTAssertEqual(hex(AppPalette.favoriteFill, light), hex(AppPalette.warning, light))
    XCTAssertEqual(hex(AppPalette.favoriteFill, dark), hex(AppPalette.warningBackground, dark))
    for traits in [light, dark] {
      XCTAssertGreaterThanOrEqual(contrast(white, UIColor(AppPalette.favoriteFill).resolvedColor(with: traits)), 4.5)
    }
  }

  func testOnlyADeniedCameraOffersSettings() {
    let denied = QRScannerView.accessFailure(.denied)
    XCTAssertTrue(denied.openSettings)
    XCTAssertEqual(denied.message, "Allow camera access in Settings to scan a QR code, or import an image.")
    for status in [AVAuthorizationStatus.restricted, .notDetermined] {
      let failure = QRScannerView.accessFailure(status)
      XCTAssertFalse(failure.openSettings)
      XCTAssertEqual(failure.message, "The camera is unavailable. Import a QR image instead.")
    }
  }

  func testGeofileStatusUpdatedAndStoreFallbacks() throws {
    XCTAssertEqual(RoutingProfile.geofileStatusText(nil), "Not downloaded")
    XCTAssertEqual(RoutingProfile.geofileStatusText("pending"), "Pending")
    XCTAssertEqual(RoutingProfile.geofileStatusText("ready"), "Ready")
    XCTAssertEqual(RoutingProfile.geofileStatusText("failed"), "Failed")
    XCTAssertEqual(RoutingProfile.geofileStatusText("custom-state"), "custom-state")

    XCTAssertEqual(RoutingProfile.geofileSourceText(nil), "Not configured")
    XCTAssertEqual(RoutingProfile.geofileSourceText(""), "Not configured")
    XCTAssertEqual(RoutingProfile.geofileSourceText("https://example.com/geoip.dat"), "https://example.com/geoip.dat")

    var format = Date.FormatStyle(date: .abbreviated, time: .shortened, locale: Locale(identifier: "en_US_POSIX"))
    format.timeZone = TimeZone(secondsFromGMT: 0)!
    let expected = format.format(Date(timeIntervalSince1970: 1_796_653_800)) // 2026-12-07T14:30:00Z
    XCTAssertEqual(RoutingProfile.geofileUpdatedText(nil, format: format), "Never")
    XCTAssertEqual(RoutingProfile.geofileUpdatedText("", format: format), "Never")
    XCTAssertEqual(RoutingProfile.geofileUpdatedText("2026-12-07T14:30:00Z", format: format), expected)
    XCTAssertEqual(RoutingProfile.geofileUpdatedText("2026-12-07T14:30:00.500Z", format: format), expected)
    XCTAssertNotEqual(RoutingProfile.geofileUpdatedText("2026-12-07T14:30:00Z", format: format), "2026-12-07T14:30:00Z")
    XCTAssertEqual(RoutingProfile.geofileUpdatedText("not-a-date", format: format), "not-a-date")

    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-geofile-fallbacks-\(UUID())", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let store = try RoutingStore(directory: dir)
    _ = try store.importContent("{\"Name\":\"Empty\",\"GlobalProxy\":true}", selectedSubscriptionID: nil)
    let profile = try XCTUnwrap((store.snapshot()["profiles"] as? [[String: Any]])?.first)
    let files = try XCTUnwrap(profile["geofiles"] as? [[String: Any]])
    XCTAssertEqual(files.count, 2)
    for file in files {
      XCTAssertNil(file["source"] as? String)
      XCTAssertNil(file["updatedAt"] as? String)
    }
  }

  func testLocalizedActionTitles() {
    XCTAssertEqual(ShortcutsView.actionTitle("connect"), "Connect")
    XCTAssertEqual(ShortcutsView.actionTitle("disconnect"), "Disconnect")
    XCTAssertEqual(ShortcutsView.actionTitle("toggle"), "Toggle")
    XCTAssertEqual(ShortcutsView.actionTitle("status"), "Status")
    XCTAssertEqual(ShortcutsView.actionTitle("custom"), "Custom")

    XCTAssertEqual(SubscriptionDetailView.actionTitle("support"), "Support")
    XCTAssertEqual(SubscriptionDetailView.actionTitle("account"), "Account")
    XCTAssertEqual(SubscriptionDetailView.actionTitle("billing"), "Billing")
  }

  func testRoutesDefaultDraftDoesNotAutosaveEnforcementOffBeforeSave() throws {
    var saved = IOSTunnelSettings()
    saved.includedRoutes = ["10.0.0.0/8"]
    saved.enforceRoutes = true
    try saved.validate()

    var draft = saved
    draft.includedRoutes = ["0.0.0.0/0", "::/0"]

    // Typing a /0 route must not flip switches in the switch-only autosave path.
    let switchOnly = ConnectionEditor.merge(kind: .routes, saved: saved, draft: draft, base: saved, typed: false)
    XCTAssertEqual(switchOnly, saved)
    XCTAssertTrue(switchOnly.enforceRoutes)
    XCTAssertEqual(switchOnly.includedRoutes, ["10.0.0.0/8"])

    // Saving commits /0 with enforceRoutes cleared so validation succeeds.
    let committed = ConnectionEditor.merge(kind: .routes, saved: saved, draft: draft, base: saved, typed: true)
    XCTAssertEqual(committed.includedRoutes, ["0.0.0.0/0", "::/0"])
    XCTAssertFalse(committed.enforceRoutes)
    XCTAssertNoThrow(try committed.validate())

    // A save of another field that ends while the /0 route is being typed leaves the switch alone as well: nothing
    // then saves enforcement off.
    var sent = saved; sent.excludedRoutes = ["10.1.0.0/16"]
    var typing = sent; typing.includedRoutes = ["0.0.0.0/0", "::/0"]
    let rebased = ConnectionEditor.rebased(typing, kind: .routes, next: sent, sent: sent, base: saved)
    XCTAssertTrue(rebased.enforceRoutes)
    XCTAssertEqual(rebased.includedRoutes, ["0.0.0.0/0", "::/0"])
    XCTAssertEqual(ConnectionEditor.merge(kind: .routes, saved: sent, draft: rebased, base: sent, typed: false), sent)
  }

  @MainActor
  func testLogsOffPushesLevelOnConnectingToConnectedWithoutPolling() async throws {
    let model = IOSAppModel()
    await model.start()
    let logs = try XCTUnwrap(model.logsDirectory)
    try? FileManager.default.removeItem(at: logs)
    defer { try? FileManager.default.removeItem(at: logs) }

    try model.setLogLevel("debug")
    let tunnel = FixtureTunnel(plan: Data("{}".utf8))
    tunnel.session.fixtureStatus = .connecting
    model.vpn.manager = tunnel
    defer { model.vpn.manager = nil }
    try await model.vpn.refreshProvider()
    XCTAssertFalse(model.vpn.connected)

    // Selecting Off while connecting writes Off to disk and does not message the provider yet.
    try model.setLogLevel("none")
    XCTAssertEqual(tunnel.session.logReads, [])
    XCTAssertFalse(LogsView.shouldPoll(level: "none"))

    // Transitioning .connecting -> .connected delivers Off automatically via the VPN status observer
    // even when LogsView has already been dismissed, without continued polling.
    tunnel.session.fixtureStatus = .connected
    NotificationCenter.default.post(name: .NEVPNStatusDidChange, object: tunnel.connection)
    for _ in 0..<50 where tunnel.session.logReads.isEmpty {
      try await Task.sleep(for: .milliseconds(20))
    }
    XCTAssertTrue(model.vpn.connected)
    XCTAssertEqual(tunnel.session.logReads, [0])

    // Subsequent status notifications do not re-poll once delivered.
    NotificationCenter.default.post(name: .NEVPNStatusDidChange, object: tunnel.connection)
    try await Task.sleep(for: .milliseconds(100))
    XCTAssertEqual(tunnel.session.logReads, [0])
  }

  func testNetworkPathInterfaceNamesAndLocalizedSort() {
    XCTAssertEqual(IOSAppModel.interfaceTypeName(.wifi), "Wi-Fi")
    XCTAssertEqual(IOSAppModel.interfaceTypeName(.cellular), "Cellular")
    XCTAssertEqual(IOSAppModel.interfaceTypeName(.wiredEthernet), "Wired")
    XCTAssertEqual(IOSAppModel.interfaceTypeName(.loopback), "Loopback")
    XCTAssertEqual(IOSAppModel.interfaceTypeName(.other), "Other")

    let info = ["Constrained": "Нет", "Expensive": "Нет", "Interfaces": "Wi-Fi (en0)", "Status": "Доступно"]
    let russian = ["Constrained": "Экономия данных", "Expensive": "Платная сеть", "Interfaces": "Интерфейсы", "Status": "Состояние"]
    let rows = SystemInformationView.sortedNetworkInfo(info) { russian[$0] ?? $0 }
    XCTAssertEqual(rows.map(\.id), ["Interfaces", "Expensive", "Status", "Constrained"])
    XCTAssertEqual(rows.map(\.label), ["Интерфейсы", "Платная сеть", "Состояние", "Экономия данных"])
  }

  func testHomeServerCountTextInlineSeparator() {
    XCTAssertEqual(HomeView.serverCountText(1, inline: true), "· 1 server")
    XCTAssertEqual(HomeView.serverCountText(1, inline: false), "1 server")
    XCTAssertEqual(HomeView.serverCountText(3, inline: true), "· 3 servers")
    XCTAssertEqual(HomeView.serverCountText(3, inline: false), "3 servers")
  }

  func testServerSecurityLabelMapping() {
    XCTAssertEqual(ServerDetailView.securityLabel(""), "None")
    XCTAssertEqual(ServerDetailView.securityLabel("none"), "None")
    XCTAssertEqual(ServerDetailView.securityLabel("None"), "None")
    XCTAssertEqual(ServerDetailView.securityLabel("tls"), "TLS")
    XCTAssertEqual(ServerDetailView.securityLabel("TLS"), "TLS")
    XCTAssertEqual(ServerDetailView.securityLabel("reality"), "REALITY")
    XCTAssertEqual(ServerDetailView.securityLabel("REALITY"), "REALITY")
    XCTAssertEqual(ServerDetailView.securityLabel("encrypted"), "encrypted")
    XCTAssertEqual(ServerDetailView.securityLabel("xtls"), "xtls")
  }

  func testNetworkPathGatewaysEmptyFallback() {
    XCTAssertEqual(IOSAppModel.gatewaysText([]), "None")
    let gateway = Network.NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)
    XCTAssertEqual(IOSAppModel.gatewaysText([gateway]), "\(gateway)")
  }

  // Catch-22 in ConnectionEditor switch auto-save:
  // Trap A: flipping HTTP inbound ON when socksPort == httpPort waits for the user to edit HTTP port.
  // Trap B: editing Included routes (or SOCKS port) and flipping the switch ON saves the valid full draft.
  func testConnectionEditorSwitchSavePlanAvoidsCatch22Traps() {
    // Trap A: matching ports while HTTP inbound was off -> turning HTTP inbound ON waits instead of snapping off.
    var matchingPorts = IOSTunnelSettings()
    matchingPorts.socksPort = 10891
    matchingPorts.httpPort = 10891
    matchingPorts.httpInboundEnabled = false
    var trapADraft = matchingPorts
    trapADraft.httpInboundEnabled = true
    XCTAssertEqual(
      ConnectionEditor.switchSavePlan(kind: .connection, saved: matchingPorts, draft: trapADraft, base: matchingPorts),
      .waitForEdit
    )

    // Once the user edits HTTP port (or SOCKS port) to differ, switch auto-save commits the valid full draft.
    var fixedPortsDraft = trapADraft
    fixedPortsDraft.httpPort = 10892
    XCTAssertEqual(
      ConnectionEditor.switchSavePlan(kind: .connection, saved: matchingPorts, draft: fixedPortsDraft, base: matchingPorts),
      .fullDraft(fixedPortsDraft)
    )

    // Trap B: default /0 routes edited to a specific subnet, then Enforce tunnel routes flipped ON -> saves full draft.
    let defaultRoutes = IOSTunnelSettings()
    var trapBDraft = defaultRoutes
    trapBDraft.includedRoutes = ["10.0.0.0/8"]
    trapBDraft.enforceRoutes = true
    XCTAssertEqual(
      ConnectionEditor.switchSavePlan(kind: .routes, saved: defaultRoutes, draft: trapBDraft, base: defaultRoutes),
      .fullDraft(trapBDraft)
    )

    // Flipping Enforce tunnel routes ON while /0 is still present waits for the user to edit Included routes.
    var enforceOnlyDraft = defaultRoutes
    enforceOnlyDraft.enforceRoutes = true
    XCTAssertEqual(
      ConnectionEditor.switchSavePlan(kind: .routes, saved: defaultRoutes, draft: enforceOnlyDraft, base: defaultRoutes),
      .waitForEdit
    )

    // Normal switch flip still saves switches only without prematurely committing unrelated typed edits.
    var muxAndTyping = IOSTunnelSettings()
    muxAndTyping.muxEnabled = true
    muxAndTyping.tlsFingerprint = "firefox"
    var expectedSwitchesOnly = IOSTunnelSettings()
    expectedSwitchesOnly.muxEnabled = true
    XCTAssertEqual(
      ConnectionEditor.switchSavePlan(kind: .advanced, saved: IOSTunnelSettings(), draft: muxAndTyping, base: IOSTunnelSettings()),
      .switchesOnly(expectedSwitchesOnly)
    )

    // No switch change returns nil.
    var typedOnly = IOSTunnelSettings()
    typedOnly.socksPort = 10895
    XCTAssertNil(
      ConnectionEditor.switchSavePlan(kind: .connection, saved: IOSTunnelSettings(), draft: typedOnly, base: IOSTunnelSettings())
    )
  }

  // Hidden invalid fields must not lock the Back button when the feature is turned off or switched away.
  func testHiddenInvalidSettingsFieldsDoNotBlockValidationWhenDisabled() throws {
    // 1. Fragmentation turned OFF after typing invalid packets/length/interval keeps saved valid values.
    var savedFrag = IOSTunnelSettings()
    savedFrag.fragmentationEnabled = true
    savedFrag.fragmentPackets = "tlshello"
    savedFrag.fragmentLength = "100-200"
    savedFrag.fragmentInterval = "0-1"
    var fragDraft = savedFrag
    fragDraft.fragmentPackets = "bad"
    fragDraft.fragmentLength = "0-0"
    fragDraft.fragmentInterval = "5000"
    XCTAssertThrowsError(try ConnectionEditor.merge(kind: .advanced, saved: savedFrag, draft: fragDraft, base: savedFrag, typed: true).validate())
    fragDraft.fragmentationEnabled = false
    let fragOff = ConnectionEditor.merge(kind: .advanced, saved: savedFrag, draft: fragDraft, base: savedFrag, typed: true)
    try fragOff.validate()
    XCTAssertFalse(fragOff.fragmentationEnabled)
    XCTAssertEqual(fragOff.fragmentPackets, "tlshello")
    XCTAssertEqual(fragOff.fragmentLength, "100-200")
    XCTAssertEqual(fragOff.fragmentInterval, "0-1")
    // Valid fragment edits made before turning off are still kept.
    fragDraft.fragmentLength = "50-100"
    let fragOffPartial = ConnectionEditor.merge(kind: .advanced, saved: savedFrag, draft: fragDraft, base: savedFrag, typed: true)
    try fragOffPartial.validate()
    XCTAssertEqual(fragOffPartial.fragmentLength, "50-100")

    // 2. HTTP inbound turned OFF after typing httpPort = 0 keeps saved valid httpPort.
    var savedHTTP = IOSTunnelSettings()
    savedHTTP.httpInboundEnabled = true
    savedHTTP.httpPort = 10891
    var httpDraft = savedHTTP
    httpDraft.httpPort = 0
    XCTAssertThrowsError(try ConnectionEditor.merge(kind: .connection, saved: savedHTTP, draft: httpDraft, base: savedHTTP, typed: true).validate())
    httpDraft.httpInboundEnabled = false
    let httpOff = ConnectionEditor.merge(kind: .connection, saved: savedHTTP, draft: httpDraft, base: savedHTTP, typed: true)
    try httpOff.validate()
    XCTAssertFalse(httpOff.httpInboundEnabled)
    XCTAssertEqual(httpOff.httpPort, 10891)

    // 3. Server tests switched from Proxy to Direct TCP / Direct ICMP after invalid URL, status, or HEAD+body.
    let model = IOSAppModel()
    let savedPrefs = IOSPreferences()
    for mode in ["tcp", "icmp"] {
      var badURL = savedPrefs
      badURL.probeURL = "not-a-url"
      XCTAssertThrowsError(try model.validatePreferences(PreferencesEditor.merge(kind: .tests, saved: savedPrefs, draft: badURL, base: savedPrefs)))
      badURL.probeMode = mode
      let mergedURL = PreferencesEditor.merge(kind: .tests, saved: savedPrefs, draft: badURL, base: savedPrefs)
      try model.validatePreferences(mergedURL)
      XCTAssertEqual(mergedURL.probeMode, mode)
      XCTAssertEqual(mergedURL.probeURL, savedPrefs.probeURL)

      var badStatus = savedPrefs
      badStatus.probeExpectedStatus = 0
      badStatus.probeMode = mode
      let mergedStatus = PreferencesEditor.merge(kind: .tests, saved: savedPrefs, draft: badStatus, base: savedPrefs)
      try model.validatePreferences(mergedStatus)
      XCTAssertEqual(mergedStatus.probeExpectedStatus, savedPrefs.probeExpectedStatus)

      var badHead = savedPrefs
      badHead.probeMethod = "HEAD"
      badHead.probeExpectedBody = "ok"
      XCTAssertThrowsError(try model.validatePreferences(PreferencesEditor.merge(kind: .tests, saved: savedPrefs, draft: badHead, base: savedPrefs)))
      badHead.probeMode = mode
      let mergedHead = PreferencesEditor.merge(kind: .tests, saved: savedPrefs, draft: badHead, base: savedPrefs)
      try model.validatePreferences(mergedHead)
      XCTAssertEqual(mergedHead.probeMethod, savedPrefs.probeMethod)
      XCTAssertEqual(mergedHead.probeExpectedBody, savedPrefs.probeExpectedBody)
    }
    // Valid HTTP edits made before switching away from Proxy are still preserved.
    var validHTTP = savedPrefs
    validHTTP.probeURL = "https://example.com/204"
    validHTTP.probeMode = "tcp"
    let mergedValid = PreferencesEditor.merge(kind: .tests, saved: savedPrefs, draft: validHTTP, base: savedPrefs)
    try model.validatePreferences(mergedValid)
    XCTAssertEqual(mergedValid.probeMode, "tcp")
    XCTAssertEqual(mergedValid.probeURL, "https://example.com/204")
  }

  // Routing refresh refreshes both geofiles and ManagedSources on the profile.
  func testRefreshRoutingDataRefreshesGeofilesAndManagedSources() async throws {
    let model = IOSAppModel()
    await model.start()
    let payload: [String: Any] = [
      "Name": "Managed refresh fixture",
      "RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1",
      "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8",
      "ManagedSources": [
        ["id": "src-1", "url": "https://127.0.0.1:1/domains.txt", "destination": "block", "matchMode": "subdomains"],
      ],
    ]
    let encoded = try JSONSerialization.data(withJSONObject: payload).base64EncodedString()
    try await model.importInput("happ://routing/add/" + encoded)
    model.reload()
    let profile = try XCTUnwrap(model.routingProfiles.first { $0.name == "Managed refresh fixture" })
    XCTAssertEqual(profile.raw["geofileStatus"] as? String, "pending")
    XCTAssertNil(profile.managedError)
    var refreshError: Error?
    do {
      try await model.refreshRoutingData(profile)
    } catch {
      refreshError = error
    }
    model.reload()
    let updated = model.routingProfiles.first { $0.id == profile.id }
    try await model.editRouting { _ = try $0.delete(id: profile.id) }
    model.reload()
    XCTAssertNotNil(refreshError, "Loopback managed source without approval must fail refresh")
    let verified = try XCTUnwrap(updated)
    XCTAssertEqual(verified.raw["geofileStatus"] as? String, "ready", "geofiles were not refreshed")
    XCTAssertEqual(verified.managedError, "authorization", "managed source was not refreshed by refreshRoutingData")
  }

  private func makeStorageFixture() throws -> (dir: URL, defaults: UserDefaults, cleanup: () -> Void) {
    let id = UUID().uuidString
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-reset-\(id)", isDirectory: true)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let suite = "elarni.ios.reset.\(id)"
    let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
    defaults.removePersistentDomain(forName: suite)
    return (dir, defaults, {
      try? FileManager.default.removeItem(at: dir)
      defaults.removePersistentDomain(forName: suite)
    })
  }

  private func asideFiles(in dir: URL, stem: String) -> [String] {
    ((try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? [])
      .filter { $0.hasPrefix("\(stem).unreadable-") && $0.hasSuffix(".json") }
  }

  private func seedStorage(dir: URL, defaults: UserDefaults) async throws -> String {
    let seed = IOSAppModel(storageDirectory: dir, userDefaults: defaults)
    await seed.start()
    XCTAssertTrue(seed.loaded)
    try await seed.importInput("socks://127.0.0.1:1080#Kept")
    try await seed.importInput(#"{"Name":"Before","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#)
    var nextSettings = seed.settings; nextSettings.socksPort = 10990
    try await seed.saveSettings(nextSettings)
    var nextPrefs = seed.preferences; nextPrefs.theme = "dark"
    try seed.savePreferences(nextPrefs)
    return try XCTUnwrap(seed.subscriptions.first?.id)
  }

  func testResetStorageCorruptSubscriptionsSetsAsideOnlyCatalog() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    _ = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    try Data("{bad".utf8).write(to: fixture.dir.appendingPathComponent("subscriptions-v1.json"))
    try Data("{bad".utf8).write(to: fixture.dir.appendingPathComponent("refresh-transaction-v1.json"))
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await model.start()
    XCTAssertFalse(model.loaded)
    XCTAssertEqual(model.storageFailure?.code, "storage_corrupt")
    XCTAssertTrue(model.storageResettable)
    XCTAssertEqual(model.recentIssues.last?.code, "storage_corrupt")
    await model.resetStorage()
    XCTAssertTrue(model.loaded)
    XCTAssertFalse(model.storageResettable)
    XCTAssertNil(model.storageFailure)
    XCTAssertTrue(model.subscriptions.isEmpty)
    XCTAssertEqual(model.routingProfiles.map(\.name), ["Before"])
    XCTAssertEqual(model.settings.socksPort, 10990)
    XCTAssertEqual(model.preferences.theme, "dark")
    XCTAssertEqual(asideFiles(in: fixture.dir, stem: "subscriptions-v1").count, 1)
    XCTAssertEqual(asideFiles(in: fixture.dir, stem: "refresh-transaction-v1").count, 1)
    XCTAssertTrue(asideFiles(in: fixture.dir.appendingPathComponent("Routing"), stem: "routing-v1").isEmpty)
    XCTAssertTrue(asideFiles(in: fixture.dir, stem: "ios-settings").isEmpty)
    XCTAssertEqual(model.notice, "Elarni was reset. Restore a backup or add a subscription.")
  }

  func testResetStorageCorruptRoutingKeepsSubscriptions() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let subID = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    let routingDir = fixture.dir.appendingPathComponent("Routing", isDirectory: true)
    try Data("{bad".utf8).write(to: routingDir.appendingPathComponent("routing-v1.json"))
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await model.start()
    XCTAssertFalse(model.loaded)
    XCTAssertEqual(model.storageFailure?.code, "storage_corrupt")
    XCTAssertTrue(model.storageResettable)
    await model.resetStorage()
    XCTAssertTrue(model.loaded)
    XCTAssertFalse(model.storageResettable)
    XCTAssertEqual(model.subscriptions.map(\.id), [subID])
    XCTAssertTrue(model.routingProfiles.isEmpty)
    XCTAssertEqual(asideFiles(in: routingDir, stem: "routing-v1").count, 1)
    XCTAssertTrue(asideFiles(in: fixture.dir, stem: "subscriptions-v1").isEmpty)
  }

  func testResetStorageCorruptRoutingBesideJournalReplaysInterruptedEdit() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let subID = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    let routingDir = fixture.dir.appendingPathComponent("Routing", isDirectory: true)
    let routing = try RoutingStore(directory: routingDir)
    let store = try SubscriptionStore(directory: fixture.dir, routing: routing, secretAccess: IOSAppModel.defaultSecretAccess())
    try store.beginRoutingPublication()
    let journalURL = fixture.dir.appendingPathComponent("refresh-transaction-v1.json")
    XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
    try Data("{bad".utf8).write(to: routingDir.appendingPathComponent("routing-v1.json"))
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await model.start()
    XCTAssertEqual(model.storageFailure?.code, "storage_corrupt")
    await model.resetStorage()
    XCTAssertTrue(model.loaded)
    XCTAssertFalse(model.storageResettable)
    XCTAssertEqual(asideFiles(in: routingDir, stem: "routing-v1").count, 1)
    XCTAssertTrue(asideFiles(in: fixture.dir, stem: "subscriptions-v1").isEmpty)
    XCTAssertTrue(asideFiles(in: fixture.dir, stem: "refresh-transaction-v1").isEmpty)
    XCTAssertFalse(FileManager.default.fileExists(atPath: journalURL.path))
    XCTAssertEqual(model.subscriptions.map(\.id), [subID])
    XCTAssertEqual(model.routingProfiles.map(\.name), ["Before"])
    let reopened = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await reopened.start()
    XCTAssertTrue(reopened.loaded)
    XCTAssertEqual(reopened.subscriptions.map(\.id), [subID])
    XCTAssertEqual(reopened.routingProfiles.map(\.name), ["Before"])
  }

  func testResetStorageCorruptIOSSettingsAndPreferencesPreserveCatalog() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let subID = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    var invalid = IOSTunnelSettings(); invalid.socksPort = 0
    try JSONEncoder().encode(invalid).write(to: fixture.dir.appendingPathComponent("ios-settings.json"))
    let settingsModel = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await settingsModel.start()
    XCTAssertEqual(settingsModel.storageFailure?.code, "storage_corrupt")
    XCTAssertTrue(settingsModel.storageResettable)
    await settingsModel.resetStorage()
    XCTAssertTrue(settingsModel.loaded)
    XCTAssertEqual(asideFiles(in: fixture.dir, stem: "ios-settings").count, 1)
    XCTAssertTrue(asideFiles(in: fixture.dir, stem: "subscriptions-v1").isEmpty)
    XCTAssertEqual(settingsModel.subscriptions.map(\.id), [subID])
    XCTAssertEqual(settingsModel.routingProfiles.map(\.name), ["Before"])
    try Data("{bad".utf8).write(to: fixture.dir.appendingPathComponent("ios-preferences.json"))
    let prefsModel = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await prefsModel.start()
    XCTAssertEqual(prefsModel.storageFailure?.code, "storage_corrupt")
    await prefsModel.resetStorage()
    XCTAssertTrue(prefsModel.loaded)
    XCTAssertEqual(asideFiles(in: fixture.dir, stem: "ios-preferences").count, 1)
    XCTAssertEqual(prefsModel.subscriptions.map(\.id), [subID])
    XCTAssertEqual(prefsModel.routingProfiles.map(\.name), ["Before"])
    try Data("{bad".utf8).write(to: fixture.dir.appendingPathComponent("ios-recovery.json"))
    let recoveryModel = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await recoveryModel.start()
    XCTAssertEqual(recoveryModel.storageFailure?.code, "storage_corrupt")
    await recoveryModel.resetStorage()
    XCTAssertTrue(recoveryModel.loaded)
    XCTAssertEqual(asideFiles(in: fixture.dir, stem: "ios-recovery").count, 1)
    XCTAssertEqual(recoveryModel.subscriptions.map(\.id), [subID])
  }

  func testResetStorageRefusesHealthyAndUnavailableStorage() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let subID = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    let healthy = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await healthy.start()
    XCTAssertTrue(healthy.loaded)
    XCTAssertNil(healthy.storageFailure)
    XCTAssertFalse(healthy.storageResettable)
    await healthy.resetStorage()
    XCTAssertEqual(healthy.subscriptions.map(\.id), [subID])
    XCTAssertTrue(asideFiles(in: fixture.dir, stem: "subscriptions-v1").isEmpty)
    let catalogURL = fixture.dir.appendingPathComponent("subscriptions-v1.json")
    XCTAssertEqual(chmod(catalogURL.path, 0o000), 0)
    defer { _ = chmod(catalogURL.path, 0o644) }
    let unavailable = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await unavailable.start()
    XCTAssertFalse(unavailable.loaded)
    XCTAssertEqual(unavailable.storageFailure?.code, "storage_unavailable")
    XCTAssertFalse(unavailable.storageResettable)
    XCTAssertEqual(unavailable.recentIssues.last?.code, "storage_unavailable")
    await unavailable.resetStorage()
    XCTAssertFalse(unavailable.loaded)
    XCTAssertTrue(asideFiles(in: fixture.dir, stem: "subscriptions-v1").isEmpty)
    XCTAssertTrue(FileManager.default.fileExists(atPath: catalogURL.path))
  }

  func testResetStorageDisconnectsActiveVPNAndClearsSavedPlan() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    _ = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    try Data("{bad".utf8).write(to: fixture.dir.appendingPathComponent("subscriptions-v1.json"))
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    let tunnel = FixtureTunnel(plan: Data("plan".utf8))
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    await model.start()
    XCTAssertFalse(model.loaded)
    XCTAssertTrue(model.storageResettable)
    XCTAssertTrue(model.vpn.active)
    XCTAssertNotNil(model.vpn.savedPlan)
    await model.resetStorage()
    XCTAssertEqual(tunnel.session.stops, 1)
    XCTAssertFalse(model.vpn.active)
    XCTAssertNil(model.vpn.savedPlan)
    XCTAssertTrue(model.loaded)
    XCTAssertFalse(model.storageResettable)
    XCTAssertEqual(asideFiles(in: fixture.dir, stem: "subscriptions-v1").count, 1)
  }

  func testResetStorageCorruptJournalPreservesValidSubscriptions() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let subID = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    let catalogURL = fixture.dir.appendingPathComponent("subscriptions-v1.json")
    let savedCatalog = try Data(contentsOf: catalogURL)
    let journalBytes = Data("{bad".utf8)
    try journalBytes.write(to: fixture.dir.appendingPathComponent("refresh-transaction-v1.json"))
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await model.start()
    XCTAssertFalse(model.loaded)
    XCTAssertEqual(model.storageFailure?.code, "storage_corrupt")
    XCTAssertTrue(model.storageResettable)
    await model.resetStorage()
    XCTAssertTrue(model.loaded)
    XCTAssertFalse(model.storageResettable)
    XCTAssertNil(model.storageFailure)
    XCTAssertEqual(model.subscriptions.map(\.id), [subID])
    XCTAssertEqual(model.routingProfiles.map(\.name), ["Before"])
    XCTAssertTrue(FileManager.default.fileExists(atPath: catalogURL.path))
    XCTAssertEqual(try Data(contentsOf: catalogURL), savedCatalog)
    XCTAssertTrue(asideFiles(in: fixture.dir, stem: "subscriptions-v1").isEmpty)
    let movedJournal = asideFiles(in: fixture.dir, stem: "refresh-transaction-v1")
    XCTAssertEqual(movedJournal.count, 1)
    XCTAssertEqual(try Data(contentsOf: fixture.dir.appendingPathComponent(movedJournal[0])), journalBytes)
  }

  func testResetStoragePropagatesVPNLoadErrorBeforeRenaming() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    _ = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    let catalogURL = fixture.dir.appendingPathComponent("subscriptions-v1.json")
    let corruptBytes = Data("{bad".utf8)
    try corruptBytes.write(to: catalogURL)
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    let plan = Data("plan".utf8)
    let tunnel = FixtureTunnel(plan: plan)
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier = model.vpn.extensionID
    var loadCalls = 0
    model.vpn.loadPreferences = {
      loadCalls += 1
      if loadCalls == 1 { throw IOSAppError.providerUnavailable }
      return [tunnel]
    }
    await model.start()
    XCTAssertFalse(model.loaded)
    XCTAssertTrue(model.storageResettable)
    XCTAssertEqual(loadCalls, 0)
    await model.resetStorage()
    XCTAssertEqual(loadCalls, 1)
    XCTAssertFalse(model.loaded)
    XCTAssertTrue(model.storageResettable)
    XCTAssertEqual(model.storageFailure?.code, "storage_corrupt")
    XCTAssertNotNil(model.errorMessage)
    XCTAssertEqual(model.recentIssues.last?.code, "provider_unavailable")
    XCTAssertNil(model.notice)
    XCTAssertEqual(try Data(contentsOf: catalogURL), corruptBytes)
    XCTAssertTrue(asideFiles(in: fixture.dir, stem: "subscriptions-v1").isEmpty)
    XCTAssertEqual(tunnel.session.stops, 0)
    XCTAssertEqual(tunnel.session.fixtureStatus, .connected)
    XCTAssertEqual((tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["planPayload"] as? Data, plan)
    await model.resetStorage()
    XCTAssertTrue(model.loaded)
    XCTAssertFalse(model.storageResettable)
    XCTAssertNil(model.storageFailure)
    XCTAssertEqual(tunnel.session.stops, 1)
    XCTAssertFalse(model.vpn.active)
    XCTAssertNil(model.vpn.savedPlan)
    XCTAssertEqual(asideFiles(in: fixture.dir, stem: "subscriptions-v1").count, 1)
    XCTAssertEqual(model.notice, "Elarni was reset. Restore a backup or add a subscription.")
  }

  func testResetStorageSkipsTeardownWhenStorageBecomesHealthy() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let subID = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    try TunnelCommandCoordinator(defaults: fixture.defaults).persist(.connected)
    try Data("{bad".utf8).write(to: fixture.dir.appendingPathComponent("ios-preferences.json"))
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    let plan = Data("plan".utf8)
    let tunnel = FixtureTunnel(plan: plan)
    (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier = model.vpn.extensionID
    model.vpn.loadPreferences = { [tunnel] }
    await model.start()
    XCTAssertFalse(model.loaded)
    XCTAssertEqual(model.storageFailure?.code, "storage_corrupt")
    XCTAssertTrue(model.storageResettable)
    var repaired = model.preferences
    repaired.theme = "light"
    try model.savePreferences(repaired)
    await model.resetStorage()
    XCTAssertTrue(model.loaded)
    XCTAssertNil(model.storageFailure)
    XCTAssertFalse(model.storageResettable)
    XCTAssertNil(model.notice)
    XCTAssertEqual(TunnelCommandCoordinator(defaults: fixture.defaults).intent, .connected)
    XCTAssertEqual(tunnel.session.stops, 0)
    XCTAssertTrue(model.vpn.active)
    XCTAssertEqual(model.vpn.savedPlan, plan)
    XCTAssertEqual(model.subscriptions.map(\.id), [subID])
    XCTAssertEqual(model.preferences.theme, "light")
    XCTAssertTrue(asideFiles(in: fixture.dir, stem: "ios-preferences").isEmpty)
  }

  func testResetStorageRefusesUnreadableConnectionIntent() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    _ = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    let catalogURL = fixture.dir.appendingPathComponent("subscriptions-v1.json")
    let corruptBytes = Data("{bad".utf8)
    try corruptBytes.write(to: catalogURL)
    fixture.defaults.set(Data("corrupt intent".utf8), forKey: "ElarniConnectionIntentV1")
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await model.start()
    XCTAssertFalse(model.loaded)
    XCTAssertEqual(model.storageFailure?.code, "storage_corrupt")
    XCTAssertTrue(model.storageResettable)
    await model.resetStorage()
    XCTAssertFalse(model.loaded)
    XCTAssertTrue(model.storageResettable)
    XCTAssertEqual(model.storageFailure?.code, "storage_corrupt")
    XCTAssertNotNil(model.errorMessage)
    XCTAssertEqual(model.recentIssues.last?.code, "connection_intent_unreadable")
    XCTAssertNil(model.notice)
    XCTAssertEqual(try Data(contentsOf: catalogURL), corruptBytes)
    XCTAssertTrue(asideFiles(in: fixture.dir, stem: "subscriptions-v1").isEmpty)
  }

  func testIOSProbeModeSpacingLegacyKeysAndDeadline() async throws {
    // 1. prepareProbe forwards "mode" so libXray budgets doubleModeGap (500 ms) on op.ctx.
    let prepare = IOSAppModel.prepareProbePayload(["timeout": 5, "mode": "double"], operationID: "op-1")
    XCTAssertEqual(prepare["mode"] as? String, "double")
    XCTAssertEqual(prepare["timeout"] as? Int, 5)

    // 2. activeHealth records and respects probeStarts spacing across targets.
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let originalSettings = model.settings, originalPrefs = model.preferences
    let group = try await importLocal(model, [
      "vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443?security=tls&sni=example.com#Pacing%201",
      "vless://22222222-2222-2222-2222-222222222222@192.0.2.2:443?security=tls&sni=example.org#Pacing%202",
    ].joined(separator: "\n"))
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    var strict = model.settings
    strict.includeAllNetworks = true; strict.excludedRoutes = []; strict.includedRoutes = ["0.0.0.0/0", "::/0"]
    try await model.saveSettings(strict)
    addTeardownBlock { @MainActor in
      await model.disconnect()
      model.vpn.manager = nil; model.vpn.loadPreferences = nil
      try? model.savePreferences(originalPrefs)
      if model.settings != originalSettings { try? await model.saveSettings(originalSettings) }
      for source in model.subscriptions where source.id == group.id { try? await model.delete(source) }
    }
    let tunnel = try await fixtureTunnel(model, on: node)
    var prefs = model.preferences
    prefs.automation = AutomationConfiguration(enabled: true, policy: .orderedFallback, subscriptionID: group.id,
      nodeIDs: group.nodes.map(\.id), targets: [
        AutomationConfiguration.Target(id: "t1", url: "https://one.invalid/204", expectedStatus: 204, expectedBody: ""),
        AutomationConfiguration.Target(id: "t2", url: "https://two.invalid/204", expectedStatus: 204, expectedBody: ""),
      ])
    try model.savePreferences(prefs)
    var clock = 10.0, stateQueries = 0, probeTimes: [Double] = []
    model.probeNow = { clock }
    model.probeSleep = { clock += $0 }
    tunnel.session.onStateQuery = {
      stateQueries += 1
      // A slow provider state reply before target 1's native ping must not consume its spacing window.
      if stateQueries == 2 { clock += 0.6 }
    }
    model.probeReplyOverride = { _ in
      probeTimes.append(clock)
      throw IOSProbeFailure(code: "timeout", stage: "target_request", cleanupPending: false, receivedHTTP: false)
    }
    do { try await model.activeHealth(node); XCTFail("expected endpointFailure") }
    catch AutomationFailure.endpointFailure {}
    XCTAssertEqual(probeTimes.count, 2)
    XCTAssertGreaterThanOrEqual(probeTimes[0], 10.6 - 1e-6)
    XCTAssertGreaterThanOrEqual(probeTimes[1] - probeTimes[0], 0.5 - 1e-6)
    XCTAssertGreaterThanOrEqual(model.probeStarts.earliestStart(model.pacingKeys(for: node)), probeTimes[1] + 0.5 - 1e-6)

    // 3. Post-sleep deadline recheck aborts without stamping probeStarts when overslept past deadline.
    let keys = model.pacingKeys(for: node)
    let earliestBefore = model.probeStarts.earliestStart(keys)
    model.probeSleep = { _ in clock += 20.0 } // oversleep past deadline
    do {
      try await model.spaceProbe(node, deadline: clock + 11.0, budget: 10.0)
      XCTFail("expected deadline failure after oversleeping")
    } catch AutomationFailure.deadline {}
    XCTAssertEqual(model.probeStarts.earliestStart(keys), earliestBefore, accuracy: 1e-6)

    // 4. Legacy profile without persisted probeKeys resolves full address + SNI pacing keys.
    let fixture = try CatalogFixture()
    defer { fixture.remove() }
    let store = try fixture.store()
    let sid = try await store.registerProfiles("vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443?security=tls&sni=example.com#Legacy")
    _ = try await store.refresh(id: sid)
    let file = fixture.directory.appendingPathComponent("subscriptions-v1.json")
    var json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
    var subs = try XCTUnwrap(json["subscriptions"] as? [[String: Any]])
    var nodes = try XCTUnwrap(subs[0]["nodes"] as? [[String: Any]])
    nodes[0].removeValue(forKey: "probeKeys"); nodes[0]["probeKey"] = "example.com"
    subs[0]["nodes"] = nodes; json["subscriptions"] = subs
    try JSONSerialization.data(withJSONObject: json).write(to: file)
    let legacyStore = try fixture.store()
    let rawNode = try XCTUnwrap(((legacyStore.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]])?.first)
    let legacyNode = ServerNode(raw: rawNode, subscriptionID: sid)
    XCTAssertEqual(legacyNode.probeKeys, [probeFingerprint("example.com")])
    XCTAssertEqual(model.pacingKeys(for: legacyNode, in: legacyStore), [probeFingerprint("example.com"), probeFingerprint("192.0.2.1")])
  }

  func testSubscriptionDetailDeviceIDTaskKeyInvalidation() {
    func sub(format: String = "source", host: String = "", fetch: Double? = 1000, rev: String? = "r1", local: Bool = false, salt: String? = nil) -> ServerSubscription {
      var raw: [String: Any] = ["id": "sub-1", "isLocal": local, "format": format, "fetchOptions": host.isEmpty ? [:] : ["httpHost": host]]
      if let fetch { raw["lastSuccessfulFetch"] = fetch }
      if let rev { raw["publishedRevision"] = rev }
      if let salt { raw["deviceSalt"] = salt }
      return ServerSubscription(raw: raw)
    }
    let missing = SubscriptionDetailView.deviceIDTaskKey(sourceID: "sub-1", source: nil)
    let base = SubscriptionDetailView.deviceIDTaskKey(sourceID: "sub-1", source: sub())
    XCTAssertNotEqual(missing, base, "nil to loaded transition must trigger reload")
    XCTAssertNotEqual(base, SubscriptionDetailView.deviceIDTaskKey(sourceID: "sub-2", source: sub()), "sourceID change")
    XCTAssertNotEqual(base, SubscriptionDetailView.deviceIDTaskKey(sourceID: "sub-1", source: sub(format: "json")), "format change")
    XCTAssertNotEqual(base, SubscriptionDetailView.deviceIDTaskKey(sourceID: "sub-1", source: sub(host: "cdn.example")), "httpHost change")
    XCTAssertNotEqual(base, SubscriptionDetailView.deviceIDTaskKey(sourceID: "sub-1", source: sub(fetch: 2000)), "lastRefresh change")
    XCTAssertNotEqual(base, SubscriptionDetailView.deviceIDTaskKey(sourceID: "sub-1", source: sub(rev: "r2")), "publishedRevision change")
    XCTAssertNotEqual(base, SubscriptionDetailView.deviceIDTaskKey(sourceID: "sub-1", source: sub(salt: "salt-2")), "deviceSalt change")
    XCTAssertNotEqual(base, SubscriptionDetailView.deviceIDTaskKey(sourceID: "sub-1", source: sub(), version: 1), "learned version change")
    XCTAssertNotEqual(base, SubscriptionDetailView.deviceIDTaskKey(sourceID: "sub-1", source: sub(), retryCount: 1), "retry counter")
    XCTAssertEqual(base, SubscriptionDetailView.deviceIDTaskKey(sourceID: "sub-1", source: sub()), "identical inputs stay stable")
  }

  func testSubscriptionDetailDeviceIDRefreshesWhenAccountPageLearnsActiveFormatHost() async throws {
    let queue = DispatchQueue(label: "ios-device-id-account-fixture"), params = NWParameters.tcp
    params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
    let server = try NWListener(using: params)
    var serverPort: UInt16 = 0
    server.newConnectionHandler = { peer in
      peer.start(queue: queue)
      peer.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, _, _ in
        let path = (data.flatMap { String(data: $0, encoding: .utf8) } ?? "").split(separator: " ").dropFirst().first.map(String.init) ?? "/"
        let (body, type) = path.hasPrefix("/feed.json")
          ? ("{\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"127.0.0.1\",\"port\":1080}]}}]}", "application/json")
          : path.hasPrefix("/feed.raw") ? ("socks://127.0.0.1:1080#NodeA", "text/plain")
          : ("{\"sId\":\"s1\",\"enabled\":true,\"subUrl\":\"http://127.0.0.1:\(serverPort)/feed.raw\",\"subJsonUrl\":\"http://127.0.0.1:\(serverPort)/feed.json\"}", "application/json")
        let reply = "HTTP/1.1 200 OK\r\nContent-Type: \(type)\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
        peer.send(content: Data(reply.utf8), completion: .contentProcessed { _ in peer.cancel() })
      }
    }
    let port: UInt16 = try await withCheckedThrowingContinuation { c in
      server.stateUpdateHandler = { if case .ready = $0 { server.stateUpdateHandler = nil; c.resume(returning: server.port!.rawValue) } else if case .failed(let e) = $0 { server.stateUpdateHandler = nil; c.resume(throwing: e) } }
      server.start(queue: queue)
    }
    serverPort = port; defer { server.cancel() }
    let model = IOSAppModel(); await model.start()
    let beforeIDs = Set(model.subscriptions.map(\.id))
    try await model.importInput("http://127.0.0.1:\(port)/feed?format=info")
    let id = try XCTUnwrap(model.subscriptions.first(where: { !beforeIDs.contains($0.id) })?.id)
    do {
      for _ in 0..<6 { guard let c = model.approval?.challenge else { break }; try await model.refresh(id, challenge: c, explicitImport: true) }
      try await model.refresh(id, format: "json")
      for _ in 0..<6 { guard let c = model.approval?.challenge else { break }; try await model.refresh(id, challenge: c) }
      model.reload()
      let initial = try XCTUnwrap(model.subscriptions.first(where: { $0.id == id })), idA = try model.deviceID(subscriptionID: id)
      XCTAssertEqual(initial.format, "json")
      let refreshBefore = initial.lastRefresh, revisionBefore = initial.raw["publishedRevision"] as? String
      var release: CheckedContinuation<Void, Never>?, entered = false, observedID: String?, copyLatest: (() -> Void)?
      model.accountPageLoader = { store, subID in
        await withCheckedContinuation { c in Task { @MainActor in entered = true; release = c } }
        return try store.accountPage(subscriptionID: subID, info: ["enabled": true, "formatLinks": ["json": "https://host-b.example/feed.json"]])
      }
      let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
      let prev = scene.windows.first(where: \.isKeyWindow), window = UIWindow(windowScene: scene)
      defer { window.isHidden = true; prev?.makeKeyAndVisible() }
      window.rootViewController = UIHostingController(rootView: NavigationStack {
        SubscriptionDetailView(sourceID: id) { observedID = $0; copyLatest = $1 }
      }.environment(model))
      window.makeKeyAndVisible()
      let tA = ProcessInfo.processInfo.systemUptime
      while (observedID != idA || !entered) && ProcessInfo.processInfo.systemUptime - tA < 5 { try await Task.sleep(for: .milliseconds(20)) }
      XCTAssertEqual(observedID, idA); copyLatest?(); XCTAssertEqual(UIPasteboard.general.string, idA)
      release?.resume()
      let tB = ProcessInfo.processInfo.systemUptime
      while observedID == idA && ProcessInfo.processInfo.systemUptime - tB < 5 { try await Task.sleep(for: .milliseconds(20)) }
      let after = try XCTUnwrap(model.subscriptions.first(where: { $0.id == id })), idB = try model.deviceID(subscriptionID: id)
      XCTAssertEqual(after.lastRefresh, refreshBefore); XCTAssertEqual(after.raw["publishedRevision"] as? String, revisionBefore)
      XCTAssertNotEqual(idA, idB); XCTAssertEqual(observedID, idB); copyLatest?(); XCTAssertEqual(UIPasteboard.general.string, idB)
      if let s = model.subscriptions.first(where: { $0.id == id }) { try await model.delete(s) }
    } catch { if let s = model.subscriptions.first(where: { $0.id == id }) { try? await model.delete(s) }; throw error }
  }

  func testCatalogMutationContractAndCancellationSafety() async throws {
    var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    var fixtureURL: URL?
    while dir.path != "/" {
      let candidate = dir.appendingPathComponent("native/elarni-domain/tests/fixtures/catalog_mutations.json")
      if FileManager.default.fileExists(atPath: candidate.path) { fixtureURL = candidate; break }
      dir.deleteLastPathComponent()
    }
    let url = try XCTUnwrap(fixtureURL, "catalog_mutations.json fixture not found from \(#filePath)")
    let fixture = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    try SubscriptionStore.validateCatalogMutationSchemaVersion(fixture)
    let cases = try XCTUnwrap(fixture["cases"] as? [[String: Any]])
    XCTAssertGreaterThanOrEqual(cases.count, 40)

    var ops = Set<String>()
    for entry in cases {
      let name = try XCTUnwrap(entry["name"] as? String)
      let payload = try XCTUnwrap(entry["payload"] as? [String: Any])
      let expected = try XCTUnwrap(entry["response"] as? [String: Any])
      let op = try XCTUnwrap(payload["op"] as? String)
      ops.insert(op)
      let actual = try SubscriptionStore.catalogMutation(payload)
      let actualData = try JSONSerialization.data(withJSONObject: actual, options: [.sortedKeys])
      let expectedData = try JSONSerialization.data(withJSONObject: expected, options: [.sortedKeys])
      XCTAssertEqual(actualData, expectedData, "catalogMutation mismatch for \(name)")
    }
    XCTAssertEqual(ops, Set(["refreshPlan", "deleteNodes", "showNode", "reconcileCatalog"]))

    let invalidVersions: [Any?] = [nil, NSNull(), 0, 2, "1", true, false, 1.0, 1.5]
    for bad in invalidVersions {
      var reply: [String: Any] = ["action": "discardCancelled", "apply": false]
      if let bad { reply["schemaVersion"] = bad }
      XCTAssertThrowsError(try SubscriptionStore.validateCatalogMutationSchemaVersion(reply)) { error in
        XCTAssertEqual(error as? SubscriptionError, .invalidFeed)
      }
    }

    // Cancelled refresh protection on SubscriptionStore: never replaces newer catalog or discards last usable server.
    let catalogFixture = try CatalogFixture()
    defer { catalogFixture.remove() }
    let store = try catalogFixture.store()
    let subID = try await store.registerProfiles("socks://127.0.0.1:1080#Last%20Usable")
    _ = try await store.refresh(id: subID, explicitImport: true)
    let usableID = try XCTUnwrap(store.selectedNodeID())
    XCTAssertThrowsError(try store.deleteNode(id: usableID)) { error in
      XCTAssertEqual(error as? SubscriptionError, .invalidState)
    }
    XCTAssertThrowsError(try store.deleteNode(id: "missing-node")) { error in
      XCTAssertEqual(error as? SubscriptionError, .notFound)
    }
    // A durable catalog mutation while a candidate awaits publication must discard the stale candidate
    // via Rust `refreshPlan(outcome: "staleRevision")` even without `cancelRefreshes()`.
    store.publishRefresh = { [weak store] candidate in
      guard let store else { throw SubscriptionError.invalidState }
      _ = try store.renameNode(id: usableID, name: "Newer Name")
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    do {
      _ = try await store.refresh(id: subID)
      XCTFail("stale refresh must throw CancellationError without cancelRefreshes()")
    } catch is CancellationError {}
    var subs = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    var nodes = subs.first?["nodes"] as? [[String: Any]] ?? []
    XCTAssertEqual(store.selectedNodeID(), usableID)
    XCTAssertEqual(subs.first?["status"] as? String, "ready")
    XCTAssertEqual(nodes.count, 1)
    XCTAssertEqual(nodes.first?["id"] as? String, usableID)
    XCTAssertEqual(nodes.first?["name"] as? String, "Newer Name")

    store.publishRefresh = { [weak store] candidate in
      guard let store else { throw SubscriptionError.invalidState }
      store.cancelRefreshes()
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    do {
      _ = try await store.refresh(id: subID)
      XCTFail("cancelled refresh must throw CancellationError")
    } catch is CancellationError {}
    subs = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    nodes = subs.first?["nodes"] as? [[String: Any]] ?? []
    XCTAssertEqual(store.selectedNodeID(), usableID)
    XCTAssertEqual(subs.first?["status"] as? String, "ready")
    XCTAssertEqual(nodes.count, 1)
    XCTAssertEqual(nodes.first?["id"] as? String, usableID)
    XCTAssertEqual(nodes.first?["name"] as? String, "Newer Name")
  }
}

// A geosite.dat holding one category of domain rules.
/// A call of the core whose refusal says why.
private func coreCall(_ method: String, _ payload: [String: Any]) throws {
  let input = try JSONSerialization.data(withJSONObject: ["apiVersion": 1, "method": method, "payload": payload])
  let reply: [String: Any]? = String(decoding: input, as: UTF8.self).withCString { text in
    guard let output = CGoInvoke(UnsafeMutablePointer(mutating: text)) else { return nil }
    defer { CGoFree(output) }
    return try? JSONSerialization.jsonObject(with: Data(String(cString: output).utf8)) as? [String: Any]
  }
  guard reply?["success"] as? Bool == true else {
    throw NSError(domain: "core", code: 1, userInfo: [NSLocalizedDescriptionKey: "\(method): \(reply?["error"] ?? "no reply")"])
  }
}

/// The footprint iOS holds against a process's memory limit (the extension's is 50 MB).
private func processFootprint() -> Int {
  var info = task_vm_info_data_t()
  var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
  let status = withUnsafeMutablePointer(to: &info) {
    $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
      task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
    }
  }
  return status == KERN_SUCCESS ? Int(info.phys_footprint) : 0
}

/// The highest footprint between its start and `stop`, sampled each millisecond on a thread of its own.
private final class FootprintPeak: @unchecked Sendable {
  private let lock = NSLock()
  private var peak = processFootprint()
  private var running = true
  private let done = DispatchSemaphore(value: 0)
  init() {
    Thread.detachNewThread { [self] in
      while lock.withLock({ running }) {
        let now = processFootprint()
        lock.withLock { peak = max(peak, now) }
        usleep(1000)
      }
      done.signal()
    }
  }
  func stop() -> Int {
    lock.withLock { running = false }
    done.wait()
    return max(lock.withLock { peak }, processFootprint())
  }
}

private func fixtureGeosite(category: String, count: Int) -> Data {
  func field(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
    var length = body.count, varint: [UInt8] = []
    while length >= 0x80 { varint.append(UInt8(length & 0x7f | 0x80)); length >>= 7 }
    return [tag] + varint + [UInt8(length)] + body
  }
  var site = field(0x0a, Array(category.utf8))
  for index in 0..<count {
    // Domain{type: Domain, value}; the real list averages 16 characters a name.
    site += field(0x12, [0x08, 0x02] + field(0x12, Array(String(format: "ads%05d.example", index).utf8)))
  }
  return Data(field(0x0a, site))
}

// A self-signed P-256 certificate, its PKCS#8 key and its SHA-256 pin.
private func fixtureCertificate() throws -> (certificate: String, key: String, pin: String) {
  let key = P256.Signing.PrivateKey()
  func der(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
    let count = body.count
    return [tag] + (count < 0x80 ? [UInt8(count)] : count < 0x100 ? [0x81, UInt8(count)] : [0x82, UInt8(count >> 8), UInt8(count & 0xff)]) + body
  }
  let ecdsaSHA256 = der(0x30, [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])
  let name = der(0x30, der(0x31, der(0x30, [0x06, 0x03, 0x55, 0x04, 0x03] + der(0x0c, Array("fixture".utf8)))))
  let validity = der(0x30, der(0x17, Array("250101000000Z".utf8)) + der(0x17, Array("491231000000Z".utf8)))
  let tbs = der(0x30, der(0xa0, der(0x02, [2])) + der(0x02, [1]) + ecdsaSHA256 + name + validity + name +
    Array(key.publicKey.derRepresentation))
  let signature = try key.signature(for: Data(tbs)).derRepresentation
  let certificate = Data(der(0x30, tbs + ecdsaSHA256 + der(0x03, [0] + Array(signature))))
  let pem = "-----BEGIN CERTIFICATE-----\n" +
    certificate.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]) + "\n-----END CERTIFICATE-----"
  return (pem, key.pemRepresentation, SHA256.hash(data: certificate).map { String(format: "%02x", $0) }.joined())
}

private final class ProbeConnections: @unchecked Sendable {
  var all: [NWConnection] = []
  var waiting: [NWConnection] = []
  var port: UInt16 = 0
  var failing = false
  var received = 0
  var hwids: [String: String] = [:]
  // Reads until the peer closes, counting the bytes; call on the connections' queue.
  func drain(_ peer: NWConnection) {
    peer.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, done, error in
      self.received += data?.count ?? 0
      if !done && error == nil { self.drain(peer) }
    }
  }
}

// A settings page's draft, what it started from and its saves in the queue, as the page keeps them.
@MainActor private final class Page<Value> {
  var value: Value, base: Value, queued: QueuedSaves<Value>?
  init(_ saved: Value) { value = saved; base = saved }
  var valueBinding: Binding<Value> { Binding(get: { self.value }, set: { self.value = $0 }) }
  var baseBinding: Binding<Value> { Binding(get: { self.base }, set: { self.base = $0 }) }
  var queuedBinding: Binding<QueuedSaves<Value>?> { Binding(get: { self.queued }, set: { self.queued = $0 }) }
}

// Every OS preference call is overridden; the fixture never saves a VPN profile.
private final class FixtureTunnel: NETunnelProviderManager {
  let session = FixtureSession()
  init(plan: Data) { super.init(); setPlan(plan) }
  required init?(coder: NSCoder) { fatalError("unused fixture initializer") }
  func setPlan(_ plan: Data) {
    let tunnel = NETunnelProviderProtocol()
    tunnel.providerConfiguration = ["planPayload": plan]
    protocolConfiguration = tunnel
  }
  override var connection: NEVPNConnection { session }
  // What the system answers a save with; a refused one keeps what it had.
  var saveError: Error?
  var failNextSave = false
  var pauseSave = false
  var pendingSave: ((Error?) -> Void)?
  var removeError: Error?
  var removed: (() -> Void)?
  func resumeSave(error: Error? = nil) {
    let handler = pendingSave
    pendingSave = nil
    handler?(error)
  }
  override func saveToPreferences(completionHandler: ((Error?) -> Void)? = nil) {
    if failNextSave { failNextSave = false; completionHandler?(IOSAppError.providerUnavailable); return }
    if pauseSave { pauseSave = false; pendingSave = completionHandler; return }
    completionHandler?(saveError)
  }
  override func loadFromPreferences(completionHandler: @escaping (Error?) -> Void) { completionHandler(nil) }
  override func removeFromPreferences(completionHandler: ((Error?) -> Void)? = nil) {
    if removeError == nil { removed?() }
    completionHandler?(removeError)
  }
}

private final class FixtureSession: NETunnelProviderSession {
  var fixtureStatus = NEVPNStatus.connected
  var providerState = "connected"
  var bridgeLost = false
  var switchBridgeLost = false
  var alwaysSwitchBridgeLost = false
  var failStateQuery = false
  var failStart = false
  var transferStalled = false
  var transferPassed = false
  var reply = "switched"
  var liveness: String?
  var switches = 0
  var onSwitchCount: ((Int) -> Void)?
  var startAttempts = 0
  var starts = 0
  var stops = 0
  var generation: UInt64 = 1
  var logReads: [Int] = []
  // Where the core's own selector stands, in the state answer; nil for a core with one server.
  var failover: [String: Any]?
  // "adopted", a refusal's code, "lost" (takes the plan, then no answer) or "dropped" (no answer, nothing taken).
  var adoptReply = "adopted"
  var adopts = 0
  var adopted: Data?
  // The digest of the plan the fixture runs, as the extension reports it; empty leaves it out.
  var running = ""
  var onStateQuery: (() -> Void)?
  override var status: NEVPNStatus { fixtureStatus }
  override var connectedDate: Date? { nil }
  override func startTunnel(options: [String: Any]? = nil) throws {
    startAttempts += 1
    if failStart { throw IOSAppError.providerUnavailable }
    starts += 1
    generation += 1
    bridgeLost = false
    providerState = "connected"
    fixtureStatus = .connected
  }
  override func stopVPNTunnel() { stops += 1; fixtureStatus = .disconnected }
  override func sendProviderMessage(_ messageData: Data, responseHandler: ((Data?) -> Void)? = nil) throws {
    if messageData == Data("state".utf8) {
      onStateQuery?()
      if failStateQuery { responseHandler?(nil); return }
    }
    var response: [String: Any] = [
      "state": providerState,
      "bridgeLost": bridgeLost,
      "resourceRecoveryRequired": bridgeLost,
      "instanceID": "fixture",
      "generation": generation,
      "liveness": liveness.map { $0 as Any } ?? NSNull(),
    ]
    if transferStalled { response["transferStalled"] = true }
    if transferPassed { response["transferPassed"] = true }
    if !running.isEmpty { response["configurationDigest"] = running }
    if let failover { response["failover"] = failover }
    if let request = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any], request["operation"] as? String == "adopt" {
      let envelope = request["envelope"] as? [String: Any]
      adopts += 1
      if ["adopted", "lost"].contains(adoptReply) {
        adopted = (envelope?["payload"] as? String).flatMap { Data(base64Encoded: $0) }
        running = envelope?["digest"] as? String ?? ""
      }
      if ["lost", "dropped"].contains(adoptReply) { throw IOSAppError.providerUnavailable }
      response = ["code": adoptReply, "digest": envelope?["digest"] ?? ""]
    } else if let request = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any], request["operation"] as? String == "switch" {
      switches += 1
      onSwitchCount?(switches)
      if switchBridgeLost || alwaysSwitchBridgeLost {
        switchBridgeLost = false
        bridgeLost = true
        providerState = "protectedFailure"
        fixtureStatus = .reasserting
        response = ["code": "quarantined"]
      } else {
        if reply == "switched" {
          if !running.isEmpty { running = (request["envelope"] as? [String: Any])?["digest"] as? String ?? "" }
          if !bridgeLost {
            providerState = "connected"
            fixtureStatus = .connected
          }
        }
        response = ["code": reply, "digest": (request["envelope"] as? [String: Any])?["digest"] ?? ""]
      }
    } else if let request = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any], request["operation"] as? String == "logs" {
      let after = request["after"] as? Int ?? 0
      logReads.append(after)
      response = ["level": "debug", "last": after + 1, "entries": [["seq": after + 1, "time": 1_700_000_000_000, "level": "info", "text": "fixture"]]]
    }
    responseHandler?(try JSONSerialization.data(withJSONObject: response))
  }
}

@MainActor
private final class CatalogFixture {
  let directory: URL
  var secrets: [String: Data] = [:]
  init() throws {
    directory = FileManager.default.temporaryDirectory.appendingPathComponent("ios-catalog-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
  }
  func remove() { try? FileManager.default.removeItem(at: directory) }
  func store() throws -> SubscriptionStore {
    func account(_ query: CFDictionary) -> String { (query as NSDictionary)[kSecAttrAccount] as? String ?? "" }
    let access = SubscriptionSecretAccess(
      add: { [self] query, _ in
        let key = account(query)
        guard secrets[key] == nil else { return errSecDuplicateItem }
        secrets[key] = (query as NSDictionary)[kSecValueData] as? Data
        return errSecSuccess
      }, copy: { [self] query, result in
        guard let value = secrets[account(query)] else { return errSecItemNotFound }
        result?.pointee = value as CFData
        return errSecSuccess
      }, update: { [self] query, attributes in
        let key = account(query)
        guard secrets[key] != nil else { return errSecItemNotFound }
        secrets[key] = (attributes as NSDictionary)[kSecValueData] as? Data
        return errSecSuccess
      }, delete: { [self] query in
        secrets.removeValue(forKey: account(query)) == nil ? errSecItemNotFound : errSecSuccess
      }, accessGroup: { "fixture.ios.shared" })
    let routing = try RoutingStore(directory: directory.appendingPathComponent("Routing"))
    let store = try SubscriptionStore(directory: directory, routing: routing, secretAccess: access)
    store.publishRefresh = { [weak store] candidate in
      guard let store else { throw SubscriptionError.invalidState }
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    return store
  }
}

private func pbField(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
  var len = body.count, v: [UInt8] = []
  while len >= 0x80 { v.append(UInt8(len & 0x7f | 0x80)); len >>= 7 }
  return [tag] + v + [UInt8(len)] + body
}
private func waitSemaphore(_ s: DispatchSemaphore, seconds: Double) -> Bool { s.wait(timeout: .now() + seconds) == .success }

private final class IOSAssetFixtureServer: @unchecked Sendable {
  enum Reply { case data(Data), file(URL), hang(onStarted: () -> Void) }
  private let listenFD: Int32, probeRoot: URL, lock = NSLock(), handler: (String) -> Reply
  let port: UInt16
  private var approved: [String: [String]] = [:]

  init(_ handler: @escaping (String) -> Reply) throws {
    self.handler = handler
    probeRoot = FileManager.default.temporaryDirectory.appendingPathComponent("elarni-ios-asset-probe-\(UUID())", isDirectory: true)
    try FileManager.default.createDirectory(at: probeRoot, withIntermediateDirectories: true)
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw NSError(domain: "IOSAssetFixtureServer", code: 1) }
    var one: Int32 = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
    var addr = sockaddr_in(sin_len: UInt8(MemoryLayout<sockaddr_in>.size), sin_family: sa_family_t(AF_INET),
      sin_port: 0, sin_addr: in_addr(s_addr: inet_addr("127.0.0.1")), sin_zero: (0,0,0,0,0,0,0,0))
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    let ok = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, len) } } == 0
      && listen(fd, 16) == 0 && withUnsafeMutablePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } } == 0
    guard ok else { close(fd); throw NSError(domain: "IOSAssetFixtureServer", code: 2) }
    listenFD = fd; port = UInt16(bigEndian: addr.sin_port)
    Thread.detachNewThread { [weak self] in
      while let self, case let c = accept(self.listenFD, nil, nil), c >= 0 { Thread.detachNewThread { self.handle(c) } }
    }
  }
  func stop() { shutdown(listenFD, SHUT_RDWR); close(listenFD); try? FileManager.default.removeItem(at: probeRoot) }
  private func rewrite(_ raw: String) -> String {
    guard let url = URL(string: raw), let host = url.host, host != "127.0.0.1" else { return raw }
    return "http://127.0.0.1:\(port)/\(host)\(url.path)"
  }
  func approve(url raw: String, name: String) async throws {
    let target = rewrite(raw); if lock.withLock({ approved[target] != nil }) { return }
    do {
      _ = try await RoutingResourceFetcher.prepareRoutingAssets(["root": probeRoot.standardizedFileURL.path,
        "revision": "", "previous": "", "files": [name: target], "selectors": [String](), "optional": [String](),
        "reduce": false, "refresh": true, "file": "", "approvedChains": [String: [String]]()])
    } catch let need as SubscriptionApprovalRequirement { lock.withLock { approved[target] = need.candidateChain } }
  }
  func prepare(_ request: [String: Any]) async throws -> [String: Any] {
    var req = request, mapped: [String: String] = [:], chains: [String: [String]] = [:]
    for (name, raw) in (request["files"] as? [String: String] ?? [:]).sorted(by: { $0.key < $1.key }) {
      let target = rewrite(raw); mapped[name] = target; try await approve(url: raw, name: name)
      if let c = lock.withLock({ approved[target] }) { chains[name] = c }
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
    let path = String(decoding: raw, as: UTF8.self).components(separatedBy: "\r\n").first?.split(separator: " ").dropFirst().first.map(String.init) ?? "/"
    switch handler(path) {
    case .hang(let onStarted): onStarted(); var s = [UInt8](repeating: 0, count: 64); while recv(c, &s, s.count, 0) > 0 {}
    case .data(let body):
      write(Data("HTTP/1.1 200 OK\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n".utf8), to: c); write(body, to: c)
    case .file(let url):
      guard let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) else { return }
      let fd = open(url.path, O_RDONLY); guard fd >= 0 else { return }; defer { close(fd) }
      write(Data("HTTP/1.1 200 OK\r\nContent-Length: \(size)\r\nConnection: close\r\n\r\n".utf8), to: c)
      var chunk = [UInt8](repeating: 0, count: 65_536)
      while true {
        let n = read(fd, &chunk, chunk.count); if n < 0 && errno == EINTR { continue }; if n <= 0 { break }
        if !chunk.withUnsafeBytes({ sendAll($0.baseAddress!, n, to: c) }) { break }
      }
    }
  }
  private func write(_ d: Data, to c: Int32) { if !d.isEmpty { d.withUnsafeBytes { _ = sendAll($0.baseAddress!, d.count, to: c) } } }
  private func sendAll(_ p: UnsafeRawPointer, _ count: Int, to c: Int32) -> Bool {
    var off = 0
    while off < count { let n = send(c, p.advanced(by: off), count - off, 0); if n < 0 && errno == EINTR { continue }; if n <= 0 { return false }; off += n }
    return true
  }
}
