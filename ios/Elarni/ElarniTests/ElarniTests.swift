import AVFoundation
import XCTest
import CryptoKit
import Security
import Darwin
import dnssd
import Network
import NetworkExtension
import SwiftUI
import UserNotifications
@testable import Elarni

/// The JSON object of the shared domain fixture `native/elarni-domain/tests/fixtures/<name>`.
func domainFixture(_ name: String) throws -> [String: Any] {
  let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("native/elarni-domain/tests/fixtures/\(name)")
  return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
}

@MainActor private final class RootRedraws { var root = 0; var busy = false; var revision = 0 }
/// Lets SwiftUI fill in the root's state and environment as a part of the view that counts.
extension ContentView: @retroactive DynamicProperty {}
/// The root's body as this view's own: what redraws the root redraws this view, and is counted.
private struct CountedRoot: View {
  private let root = ContentView()
  let redraws: RootRedraws
  init(redraws: RootRedraws) { self.redraws = redraws }
  var body: some View { let _ = redraws.root += 1; root.body }
}
private struct CommandWatch: View {
  @Environment(IOSAppModel.self) private var model
  let redraws: RootRedraws
  var body: some View { let _ = ((redraws.busy, redraws.revision) = (model.busy, model.catalogRevision)); Color.clear.allowsHitTesting(false) }
}

extension RoutingChanges {
  /// The change list the draft tests read: each rule by its own text.
  static func describe(
    _ before: [String: Any], beforePolicy: RoutingPolicyDocument? = nil,
    _ after: [String: Any], afterPolicy: RoutingPolicyDocument? = nil,
    name: (String) -> String, targetName: (PolicyTarget) -> String = { "\($0)" }
  ) -> [RoutingChange] {
    do {
      return try describeResult(
        RoutingDraftState(profile: before, policy: beforePolicy), RoutingDraftState(profile: after, policy: afterPolicy),
        name: { rule, _ in name(rule) }, targetName: targetName
      ).get()
    } catch {
      XCTFail("describe failed: \(error)")
      return []
    }
  }
}

@MainActor
extension RoutingStore {
  /// A provider's profile behind an onadd link: its subscription uses it. Plain JSON only adds the profile.
  func importProviderOn(_ json: String, subscriptionID: String) throws {
    try importProvider("happ://routing/onadd/" + Data(json.utf8).base64EncodedString(), subscriptionID: subscriptionID)
  }
}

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
    } catch {
      XCTAssertEqual(error as? SubscriptionError, .fetchClass("invalid_backup"))
      XCTAssertEqual(store.selectedNodeID(), node)
    }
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

  func testCatalogBackupContractHiddenFallbackAndCrossWriterRoundTrip() async throws {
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

  /// An excluded route is open to every app on every port, and a DNS answer or a subscription chooses a server's
  /// address: no server may be one but under Strict and with Enforce tunnel routes, where the core reaches no server
  /// otherwise. A core without a server is still refused.
  func testServerAddressesLeaveTheTunnelsRoutesOnlyWhereTheCoreNeedsIt() throws {
    func plan(_ format: OutboundFormat) throws -> TunnelPlan {
      TunnelPlan(schemaVersion: 1, secretRef: "fixture", socksPort: 10890, mtu: 1500,
        dnsServers: ["198.18.0.1", "2001:2::1"], controlledRoutes: [], staticHosts: [:], outboundFormat: format,
        fallbackAction: .proxy, routingRevision: nil, routingDigest: nil, assetRevision: nil,
        backend: .nativeTun2Proxy, settings: try IOSTunnelSettings().runtime())
    }
    func excluded(_ network: NEPacketTunnelNetworkSettings) -> [String] {
      (network.ipv4Settings?.excludedRoutes ?? []).map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" } +
        (network.ipv6Settings?.excludedRoutes ?? []).map { "\($0.destinationAddress)/\($0.destinationNetworkPrefixLength)" }
    }
    let core = PreparedXray(config: "{}", addresses: ["2001:db8:1::7", "203.0.113.7"], memoryLimitBytes: 0)
    for format in [OutboundFormat.xrayOutbound, .xrayProfile] {
      let open = try PacketTunnelProvider.settings(plan(format), core, includeAllNetworks: false, enforceRoutes: false)
      XCTAssertEqual(open.ipv4Settings?.includedRoutes?.map(\.destinationAddress), ["0.0.0.0"])
      XCTAssertEqual(excluded(open), ["224.0.0.0/240.0.0.0", "255.255.255.255/255.255.255.255", "ff00::/8"],
                     "\(format): only device discovery leaves the tunnel")
      let strict = try PacketTunnelProvider.settings(plan(format), core, includeAllNetworks: true, enforceRoutes: false)
      XCTAssertEqual(excluded(strict), ["203.0.113.7/255.255.255.255", "2001:db8:1::7/128"], "\(format): Strict")
      let enforced = try PacketTunnelProvider.settings(plan(format), core, includeAllNetworks: false, enforceRoutes: true)
      XCTAssertEqual(excluded(enforced), ["203.0.113.7/255.255.255.255", "224.0.0.0/240.0.0.0", "255.255.255.255/255.255.255.255",
                                          "2001:db8:1::7/128", "ff00::/8"], "\(format): Enforce tunnel routes")
    }
    let none = PreparedXray(config: "{}", addresses: [], memoryLimitBytes: 0)
    for (strict, enforced) in [(false, false), (true, false), (false, true)] {
      XCTAssertThrowsError(try PacketTunnelProvider.settings(plan(.xrayOutbound), none, includeAllNetworks: strict, enforceRoutes: enforced)) {
        XCTAssertEqual($0 as? SettingsError, .missingEndpointExclusion)
      }
    }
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
    XCTAssertTrue(DomainBridge.routePlan(
      includedRoutes: ["10.0.0.0/8"], excludedRoutes: ["1.0.0.0/8", "2606:4700::/32"], extraProtectedDNS: ["1.1.1.1", "2606:4700:4700::1111"]
    )?.preview?.excluded.contains("2606:4700::/32") == true)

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
    XCTAssertTrue(DomainBridge.routePlan(
      includedRoutes: maxExclusions.includedRoutes, excludedRoutes: maxExclusions.excludedRoutes, hideVPNIcon: true
    )?.hasEffectiveRoutes == true)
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
    XCTAssertTrue(DomainBridge.isLegacyMappedIPv6CIDR("::ffff:192.0.2.1/128"))
    XCTAssertTrue(DomainBridge.isLegacyMappedIPv6CIDR("::ffff:c000:201/128"))
    XCTAssertFalse(DomainBridge.isLegacyMappedIPv6CIDR(":::::192.0.2.1/128"))
    XCTAssertFalse(DomainBridge.isLegacyMappedIPv6CIDR("2001:db8::1/128"))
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

  // A tunnel whose configuration sends everything Direct says so before anything a check found, in the app and in the
  // widget; the user's own choice changes nothing on a phone, and a group with no server that answers comes first.
  func testConnectedTunnelThatUsesNoServerSaysSo() async throws {
    let vpn = IOSVPNController()
    let tunnel = FixtureTunnel(plan: Data())
    tunnel.session.liveness = "noTraffic"
    tunnel.session.serverUse = "unused"
    vpn.manager = tunnel
    try await vpn.refreshProvider()
    XCTAssertTrue(vpn.serverUnused)
    XCTAssertEqual(vpn.stateLabel, "Connected · server not used")
    XCTAssertEqual(vpn.widgetState, .serverUnused)
    // The reply reaches the widget itself, without another event.
    XCTAssertEqual(ConnectionWidgetStatus.currentState, .serverUnused)
    tunnel.session.liveness = "ok"
    for use in ["chosen", nil] {
      tunnel.session.serverUse = use
      try await vpn.refreshProvider()
      XCTAssertFalse(vpn.serverUnused)
      XCTAssertEqual(vpn.stateLabel, "Connected")
      XCTAssertEqual(vpn.widgetState, .connected)
      XCTAssertEqual(ConnectionWidgetStatus.currentState, .connected)
    }
    tunnel.session.serverUse = "unused"
    tunnel.session.failover = ["reserveGroup": true, "exhausted": true]
    try await vpn.refreshProvider()
    XCTAssertFalse(vpn.serverUnused)
    XCTAssertEqual(vpn.widgetState, .connecting)
  }

  // The Routing page's last step asks where the selected server's own configuration sends the rest.
  func testServerWhoseConfigurationSendsTheRestDirectIsKnownBeforeConnecting() async throws {
    let model = IOSAppModel(); await model.start()
    let direct = #"{"tag":"direct","protocol":"freedom"}"#
    let server = #"{"tag":"proxy","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}}"#
    for (outbounds, expected) in [("\(direct),\(server)", true), ("\(server),\(direct)", false)] {
      let group = try await importLocal(model, #"{"remarks":"Rest","outbounds":[\#(outbounds)]}"#)
      let answer = await model.serverRestDirect(try XCTUnwrap(group.nodes.first).id)
      XCTAssertEqual(answer, expected, outbounds)
      try await model.delete(group)
    }
    let missing = await model.serverRestDirect("missing")
    XCTAssertFalse(missing)
  }

  // A refresh rewrites the provider's own routing profile, also one the user assigned by hand: when it turns Direct,
  // that is not the user's choice until they edit it.
  func testProviderProfileThatTurnsDirectIsNotTheUsersChoice() async throws {
    let model = IOSAppModel(); await model.start()
    let group = try await importLocal(model, #"{"remarks":"Theirs","outbounds":[{"tag":"proxy","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}},{"tag":"direct","protocol":"freedom"}]}"#)
    let store = try XCTUnwrap(model.store), node = try XCTUnwrap(group.nodes.first).id
    // What the extension's compile of the plan answers.
    func use() async throws -> String? {
      let plan = try await model.makePlan(nodeID: node)
      let choices = try XCTUnwrap(JSONDecoder().decode(TunnelPlan.self, from: plan).choices)
      var payload = try model.compilePayload(try store.outbound(nodeID: node), routes: try store.routing.previewRoutes(subscriptionID: group.id),
                                             preference: nil, port: 10890).payload
      payload["choices"] = ["routing": choices.routing, "groups": choices.groups]
      return try RoutingDomainDecoder.request("compileProfile", payload: payload)["serverUse"] as? String
    }
    func profile(proxy: Bool) -> String { #"{"Name":"Theirs","GlobalProxy":"\#(proxy)"}"# }
    try store.routing.importProvider(profile(proxy: true), subscriptionID: group.id)
    let id = try XCTUnwrap((store.routing.snapshot()["profiles"] as? [[String: Any]])?.first { $0["providerSubscriptionId"] as? String == group.id }?["id"] as? String)
    _ = try store.routing.assign(subscriptionID: group.id, profileID: id)
    let through = try await use()
    XCTAssertNil(through)
    try store.routing.importProvider(profile(proxy: false), subscriptionID: group.id)
    let rewritten = try await use()
    XCTAssertEqual(rewritten, "unused")
    _ = try store.routing.update(id: id, content: profile(proxy: false))
    let edited = try await use()
    XCTAssertEqual(edited, "chosen")
    try await model.delete(group)
  }

  // Home says that the provider moved a subscription to another host until the user dismisses it, after a restart too.
  func testMovedSubscriptionIsSaidUntilDismissed() async throws {
    let feed = try await serveFeed(); defer { feed.stop() }
    let model = IOSAppModel(); await model.start()
    let known = Set(model.subscriptions.map(\.id))
    try await model.importInput("http://127.0.0.1:\(feed.port)/moving")
    for _ in 0..<4 { if let warning = model.approval { try await model.refresh(warning.subscriptionID, challenge: warning.challenge) } }
    model.reload()
    let source = try XCTUnwrap(model.subscriptions.first { !known.contains($0.id) }), moved = try XCTUnwrap(source.moved)
    XCTAssertEqual([moved.from, moved.to], ["127.0.0.1", "localhost"])
    XCTAssertFalse(moved.hidden)
    XCTAssertLessThan(abs(moved.at.timeIntervalSinceNow), 60)
    try model.hideMove(source)
    let reopened = IOSAppModel(); await reopened.start()
    let kept = try XCTUnwrap(reopened.subscriptions.first { $0.id == source.id }?.moved)
    XCTAssertTrue(kept.hidden)
    XCTAssertEqual([kept.from, kept.to], ["127.0.0.1", "localhost"])
    try await model.delete(source)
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

  // A connected tunnel the extension has no verdict on is unverified, which Home says for an XDNS server; any verdict,
  // or a provider not ready yet, is not.
  func testConnectedServerWithoutAVerdictIsUnverified() async throws {
    let vpn = IOSVPNController()
    let tunnel = FixtureTunnel(plan: Data())
    vpn.manager = tunnel
    try await vpn.refreshProvider()
    XCTAssertTrue(vpn.unverified)
    XCTAssertEqual(vpn.stateLabel, "Connected", "the VPN's own status changed")
    for verdict in ["ok", "noTraffic", "stalled"] {
      tunnel.session.liveness = verdict
      try await vpn.refreshProvider()
      XCTAssertFalse(vpn.unverified, verdict)
    }
    tunnel.session.liveness = nil
    tunnel.session.providerState = "starting"
    try await vpn.refreshProvider()
    XCTAssertFalse(vpn.unverified, "a provider not ready yet was unverified")
  }

  // "DNS tunnel" follows the transport of a server the store found to reach its server through XDNS resolvers only.
  func testXDNSServerTransportSaysDNSTunnel() {
    let dns = ServerNode(raw: ["transport": "kcp", "security": "tls", "dnsTunnel": true], subscriptionID: "s")
    XCTAssertEqual(dns.transportParts, ["kcp", "tls", String(localized: "DNS tunnel")])
    XCTAssertEqual(dns.transportLabel, "kcp · " + String(localized: "DNS tunnel"))
    // Ordinary mKCP, and a name that says DNS, are not.
    for raw: [String: Any] in [["transport": "kcp", "security": "none"], ["name": "DNS tunnel", "transport": "kcp", "dnsTunnel": "true"]] {
      let node = ServerNode(raw: raw, subscriptionID: "s")
      XCTAssertEqual(node.transportParts, ["kcp"])
      XCTAssertEqual(node.transportLabel, "kcp")
    }
    XCTAssertNotEqual(IOSAppError.unsupportedProtection.errorDescription, IOSAppError.invalidSettings.errorDescription)
  }

  // The settings are on the disk before the recovery episode is written. When only that one cannot be, the app shows and
  // uses what its next launch reads: turned off, recovery stops, and another setting's save does not bring it back.
  func testSettingsStaySavedWhenTheRecoveryEpisodeCannotBe() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults, watchesNetworkPath: false)
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1081#Tunnel"), node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    var on = model.preferences
    on.automation = AutomationConfiguration(enabled: true, policy: .fixed, subscriptionID: group.id, nodeIDs: [node.id],
      targets: [.init(id: "a", url: "https://a.invalid/204", expectedStatus: 204, expectedBody: "")])
    let off = model.preferences, file = fixture.dir.appendingPathComponent("ios-recovery.json")
    for (name, before, change) in [("on", off, on), ("off", on, off)] {
      try? FileManager.default.removeItem(at: file)
      try model.savePreferences(before)
      // A folder of its name: the episode cannot be written.
      try? FileManager.default.removeItem(at: file)
      try FileManager.default.createDirectory(at: file.appendingPathComponent("taken"), withIntermediateDirectories: true)
      try model.savePreferences(change)
      XCTAssertEqual(model.preferences, change, "turned \(name): not shown")
      var other = model.preferences; other.favoritesFirst = !(other.favoritesFirst ?? false)
      try model.savePreferences(other)
      // What the next launch finds is the record from before.
      try FileManager.default.removeItem(at: file)
      try JSONEncoder().encode(AutomationPolicy.Episode(attempts: 6, exhausted: true)).write(to: file)
      let next = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults, watchesNetworkPath: false)
      await next.start()
      XCTAssertTrue(next.loaded, "turned \(name)")
      XCTAssertEqual(next.preferences.automation, change.automation, "turned \(name): another setting's save undid it")
    }
  }

  // Recovery's record is best effort for the commands, too: without it a retry still brings the tunnel back, and a Stop
  // still ends the VPN.
  func testARetryAndAStopNeedNoRecoveryRecord() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults, watchesNetworkPath: false)
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1081#Tunnel"), node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    let tunnel = try await fixtureTunnel(model, on: node)
    var preferences = model.preferences
    preferences.automation = AutomationConfiguration(enabled: true, policy: .fixed, subscriptionID: group.id, nodeIDs: [node.id],
      targets: [.init(id: "a", url: "https://a.invalid/204", expectedStatus: 204, expectedBody: "")])
    try model.savePreferences(preferences)
    model.foreground = true; defer { model.foreground = false }
    let now = ProcessInfo.processInfo.systemUptime
    _ = model.recovery.pathChanged("fixture", available: true, now: now)
    let file = fixture.dir.appendingPathComponent("ios-recovery.json")
    try? FileManager.default.removeItem(at: file)
    try FileManager.default.createDirectory(at: file.appendingPathComponent("taken"), withIntermediateDirectories: true)

    tunnel.session.fixtureStatus = .reasserting; tunnel.session.providerState = "protectedFailure"
    try await model.vpn.refreshProvider()
    _ = model.recovery.scheduleRetry(now: now - 60, jitter: 0)
    let switches = tunnel.session.switches
    await model.recoverIfNeeded()
    XCTAssertEqual(tunnel.session.switches, switches + 1, "the retry did nothing")

    tunnel.session.fixtureStatus = .connected; tunnel.session.providerState = "connected"
    try await model.vpn.refreshProvider()
    model.errorMessage = nil
    await model.disconnect()
    XCTAssertEqual(tunnel.session.stops, 1, "the VPN was not told to stop")
    XCTAssertFalse(model.vpn.active)
    XCTAssertNil(model.errorMessage)
  }

  // The foreground loop reads the routing repairs every two seconds, and a write redraws the screens that show them even
  // when it is equal. Such a redraw closed the server configuration while its Discard question opened, with the edit in it.
  func testReadingUnchangedRepairsRedrawsNothing() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults, watchesNetworkPath: false)
    await model.start()
    _ = try await importLocal(model, "socks://127.0.0.1:1081#Tunnel")
    await model.reconcileForegroundState()
    let unchanged = expectation(description: "a view that shows the repairs is redrawn"); unchanged.isInverted = true
    withObservationTracking { _ = (model.policyRepairSummary, model.policyRepairStatus) } onChange: { unchanged.fulfill() }
    await model.reconcileForegroundState()
    model.reconcilePolicyDivergence()
    await fulfillment(of: [unchanged], timeout: 0.05)
  }

  // A command turns `busy` on and off and reads the catalog again, also the app's own refresh in the background. The root
  // may show none of it: on iOS 26.4 its redraw while a question opens over a sheet over a sheet closes the upper sheet,
  // with the edit in it.
  func testCommandsLeaveTheRootView() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults, watchesNetworkPath: false)
    model.acceptPrivacyNotice()
    await model.start()
    _ = try await importLocal(model, "socks://127.0.0.1:1081#Tunnel")
    func drawn(_ what: String, _ done: () -> Bool) async throws {
      let deadline = ProcessInfo.processInfo.systemUptime + 10
      while !done() && ProcessInfo.processInfo.systemUptime < deadline { try await Task.sleep(for: .milliseconds(10)) }
      XCTAssertTrue(done(), "\(what) was not drawn")
    }
    // The first test after a launch can be ahead of the app's window.
    func scenes() -> [UIWindowScene] { UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene } }
    try await drawn("the app's window") { !scenes().isEmpty }
    let scene = try XCTUnwrap(scenes().first)
    let previousWindow = scene.windows.first(where: \.isKeyWindow), window = UIWindow(windowScene: scene)
    let redraws = RootRedraws()
    // In the background, so that no loop of the root's own runs.
    window.rootViewController = UIHostingController(rootView: ZStack { CountedRoot(redraws: redraws); CommandWatch(redraws: redraws) }
      .environment(model).environment(\.scenePhase, .background))
    window.makeKeyAndVisible()
    defer { window.isHidden = true; previousWindow?.makeKeyAndVisible() }
    // The watch is drawn in the same update as the root: once it shows the last write, the root's redraw has happened too.
    func settled() -> Bool { redraws.root > 0 && !redraws.busy && redraws.revision == model.catalogRevision }
    try await drawn("the app", settled)

    var before = redraws.root
    let done = await model.perform(automatic: true, reportError: false) { try await drawn("busy") { redraws.busy } }
    XCTAssertTrue(done)
    try await drawn("the end of the command", settled)
    XCTAssertEqual(redraws.root, before, "the app's own command redrew the root")
    _ = try await importLocal(model, "socks://127.0.0.1:1082#Other")
    try await drawn("the import", settled)
    XCTAssertEqual(redraws.root, before, "an import redrew the root")

    // A refresh that drops one of recovery's servers turns recovery off, in the settings that hold the accent and theme.
    let feed = try await serveFeed(); defer { feed.stop() }
    try await model.importInput("http://127.0.0.1:\(feed.port)/shrink")
    for _ in 0..<2 { if let warning = model.approval { try await model.refresh(warning.subscriptionID, challenge: warning.challenge) } }
    model.reload()
    let source = try XCTUnwrap(model.subscriptions.first { !$0.local }), backup = try XCTUnwrap(source.nodes.first), kept = try XCTUnwrap(source.nodes.last)
    try await model.select(kept)
    var strict = model.settings; strict.includeAllNetworks = true; try await model.saveSettings(strict)
    var preferences = model.preferences; preferences.automation = recoveryOver([kept, backup]); try model.savePreferences(preferences)
    try await drawn("recovery turned on", settled)
    before = redraws.root
    feed.fail()
    let refreshed = await model.perform(automatic: true, reportError: false) { _ = try await XCTUnwrap(model.store).refresh(id: source.id, interactive: false) }
    XCTAssertTrue(refreshed)
    XCTAssertFalse(model.preferences.automation.enabled, "the refresh left recovery on")
    try await drawn("the refresh", settled)
    XCTAssertEqual(redraws.root, before, "recovery turned off by a refresh redrew the root")

    // What the root does show still redraws it.
    before = redraws.root
    model.selectedTab = 2
    try await drawn("the other tab") { redraws.root > before }
  }

  // A Connect to an XDNS server under Strict is refused before it changes anything: disconnected intent with fixed
  // recovery stays so through a retry interval, a failed connection keeps its state, and a concurrent Stop is not reversed.
  func testStrictRefusedConnectKeepsIntentAndRecovery() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let seed = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults, watchesNetworkPath: false)
    await seed.start()
    let group = try await importLocal(seed, "socks://127.0.0.1:1081#Tunnel")
    let node = try XCTUnwrap(group.nodes.first)
    try await seed.select(node)
    var strict = seed.settings; strict.killSwitch = .strict; try await seed.saveSettings(strict)
    var recovery = seed.preferences
    recovery.automation = AutomationConfiguration(enabled: true, policy: .fixed, subscriptionID: group.id, nodeIDs: [node.id],
      targets: [.init(id: "a", url: "https://a.invalid/204", expectedStatus: 204, expectedBody: "")])
    try seed.savePreferences(recovery)
    // The app still refuses XDNS profiles at import, so the stored fact is written as an import would store it.
    let catalogURL = fixture.dir.appendingPathComponent("subscriptions-v1.json")
    var catalog = try XCTUnwrap(JSONSerialization.jsonObject(with: savedCatalog(catalogURL)) as? [String: Any])
    catalog["subscriptions"] = (catalog["subscriptions"] as? [[String: Any]] ?? []).map { record in
      var r = record; r["nodes"] = (r["nodes"] as? [[String: Any]] ?? []).map { var n = $0; n["xdns"] = true; return n }; return r
    }
    try JSONSerialization.data(withJSONObject: catalog).write(to: catalogURL, options: .atomic)
    for prior in [TunnelCommandCoordinator.Intent.disconnected, .connected] {
      try TunnelCommandCoordinator(defaults: fixture.defaults).persist(prior)
      let tunnel = FixtureTunnel(plan: Data())
      tunnel.session.fixtureStatus = prior == .connected ? .reasserting : .disconnected
      if prior == .connected { tunnel.session.providerState = "protectedFailure"; tunnel.isOnDemandEnabled = true; tunnel.onDemandRules = [NEOnDemandRuleConnect()] }
      let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults, watchesNetworkPath: false)
      model.vpn.loadPreferences = { [tunnel] }; await model.start(); model.vpn.manager = tunnel
      try await model.vpn.refreshProvider()
      XCTAssertTrue(model.settings.includeAllNetworks && model.store?.xdns(nodeID: node.id) == true && model.selectedID == node.id)
      XCTAssertEqual(model.vpn.failed, prior == .connected)
      var clock = 1_000.0; model.probeNow = { clock }; model.foreground = true
      _ = model.recovery.pathChanged("fixture", available: true, now: clock)
      if prior == .connected { _ = model.recovery.scheduleRetry(now: clock, jitter: 0) }
      let intent = fixture.defaults.data(forKey: "ElarniConnectionIntentV1"), retry = model.recovery.retryAt, episode = model.recovery.episode
      await model.connect()
      XCTAssertEqual(model.errorMessage, IOSAppError.unsupportedProtection.errorDescription, "\(prior)")
      XCTAssertEqual(fixture.defaults.data(forKey: "ElarniConnectionIntentV1"), intent, "a refused Connect from \(prior) saved its intent")
      XCTAssertEqual(model.recovery.retryAt, retry, "a refused Connect from \(prior) rearmed recovery")
      XCTAssertEqual([model.recovery.episode.attempts, model.recovery.episode.exhausted ? 1 : 0, model.recovery.episode.interrupted ? 1 : 0],
        [episode.attempts, episode.exhausted ? 1 : 0, episode.interrupted ? 1 : 0], "a refused Connect from \(prior) changed recovery episode")
      XCTAssertTrue(model.settings.includeAllNetworks && tunnel.isOnDemandEnabled == (prior == .connected), "\(prior)")
      if prior == .disconnected {
        for _ in 0..<2 { await model.recoverIfNeeded(); clock += 5 }
        XCTAssertNil(model.recovery.retryAt, "recovery scheduled a retry after a refused Connect")
        XCTAssertEqual(model.recovery.episode.attempts, 0, "recovery retried after a refused Connect")
      }
      XCTAssertEqual([tunnel.session.startAttempts, tunnel.session.stops, tunnel.session.switches], [0, 0, 0], "\(prior)")
      XCTAssertEqual(model.vpn.status, prior == .connected ? .reasserting : .disconnected, "a refused Connect from \(prior) changed the tunnel")
      if prior == .connected {
        // A Connect refused under Strict while Stop is in flight never reverses Stop's disconnected intent.
        tunnel.pauseSave = true
        let stop = Task { await model.disconnect() }
        while tunnel.pendingSave == nil { await Task.yield() }
        let stoppedIntent = fixture.defaults.data(forKey: "ElarniConnectionIntentV1")
        let raced = Task { await model.connect() }; await Task.yield()
        tunnel.resumeSave(); await stop.value; await raced.value
        XCTAssertEqual(TunnelCommandCoordinator(defaults: fixture.defaults).intent, .disconnected)
        XCTAssertEqual(fixture.defaults.data(forKey: "ElarniConnectionIntentV1"), stoppedIntent)
        XCTAssertEqual(model.errorMessage, IOSAppError.unsupportedProtection.errorDescription)
        XCTAssertEqual(tunnel.session.startAttempts, 0)
      }
      model.foreground = false
    }
  }

  // Manual Connect under Strict excludes incompatible XDNS backups before lowestLatency probing/scoring while
  // keeping ordinary faster backups, Standard selection and explicit rejection of an incompatible selection.
  func testStrictLowestLatencyExcludesXDNSBackups() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let seed = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults, watchesNetworkPath: false)
    await seed.start()
    let group = try await importLocal(seed, "socks://127.0.0.1:1080#Slow\nsocks://127.0.0.1:1081#Tunnel\nsocks://127.0.0.1:1082#Fast")
    let (slow, xdns, fast) = (group.nodes[0], group.nodes[1], group.nodes[2])
    let catalogURL = fixture.dir.appendingPathComponent("subscriptions-v1.json")
    var catalog = try XCTUnwrap(JSONSerialization.jsonObject(with: savedCatalog(catalogURL)) as? [String: Any])
    catalog["subscriptions"] = (catalog["subscriptions"] as? [[String: Any]] ?? []).map { record in
      var r = record; r["nodes"] = (r["nodes"] as? [[String: Any]] ?? []).map { var n = $0; if n["id"] as? String == xdns.id { n["xdns"] = true }; return n }; return r
    }
    try JSONSerialization.data(withJSONObject: catalog).write(to: catalogURL, options: .atomic)
    let targets: [AutomationConfiguration.Target] = [
      .init(id: "a", url: "https://a.invalid/204", expectedStatus: 204, expectedBody: ""),
      .init(id: "b", url: "https://b.invalid/204", expectedStatus: 204, expectedBody: ""),
    ]
    func runCase(strict: Bool, selected: ServerNode, order: [ServerNode], seedStaleXDNSScore: Bool = false) async throws
      -> (model: IOSAppModel, tunnel: FixtureTunnel, probed: [String], savedRef: String?) {
      try TunnelCommandCoordinator(defaults: fixture.defaults).persist(.disconnected)
      let tunnel = FixtureTunnel(plan: Data()); tunnel.session.fixtureStatus = .disconnected
      let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults, watchesNetworkPath: false)
      model.vpn.loadPreferences = { [tunnel] }; await model.start(); model.vpn.manager = tunnel
      try await model.select(selected)
      var nextSettings = model.settings; nextSettings.killSwitch = strict ? .strict : .standard; try await model.saveSettings(nextSettings)
      var nextPrefs = model.preferences
      nextPrefs.automation = AutomationConfiguration(enabled: true, policy: .lowestLatency, subscriptionID: group.id, nodeIDs: order.map(\.id), targets: targets)
      try model.savePreferences(nextPrefs)
      var clock = 1_000.0, probed: [String] = []
      model.probeNow = { clock }; model.probeSleep = { clock += $0 }; model.foreground = true
      model.vpn.allowSimulatorConnect = true; defer { model.vpn.allowSimulatorConnect = false; model.foreground = false }
      if seedStaleXDNSScore, let rev = try model.store?.configurationRevision(nodeID: xdns.id) {
        model.recovery.record(node: xdns.id, reference: rev, samples: [5, 5, 5], now: ProcessInfo.processInfo.systemUptime)
      }
      model.probeReplyOverride = { [weak model] prepare in
        if prepare["transfer"] as? Bool == true { return ["verdict": "ok"] }
        guard let id = model?.testingIDs.first else { throw IOSAppError.nativeFailure }
        probed.append(id)
        let ms = id == xdns.id ? 10 : (id == fast.id ? 30 : 90)
        return ["delay": ms, "delays": [ms, ms, ms].map(NSNumber.init(value:))]
      }
      await model.connect()
      let savedRef = model.vpn.savedPlan.flatMap { try? JSONDecoder().decode(TunnelPlan.self, from: $0).secretRef }
      return (model, tunnel, probed, savedRef)
    }
    // 1. Strict + ordinary selection with faster XDNS backup (and stale fast score) excludes XDNS before probing/scoring.
    let kept = try await runCase(strict: true, selected: slow, order: [slow, xdns], seedStaleXDNSScore: true)
    XCTAssertNil(kept.model.errorMessage); XCTAssertEqual(kept.probed, [slow.id]); XCTAssertNil(kept.model.probes[xdns.id])
    XCTAssertEqual(kept.model.selectedID, slow.id); XCTAssertEqual(kept.tunnel.session.starts, 1)
    XCTAssertEqual(kept.savedRef, try kept.model.store?.outboundRef(nodeID: slow.id))
    // 2. Ordinary control under Strict: faster compatible ordinary backup still wins while faster XDNS is skipped.
    let ordinary = try await runCase(strict: true, selected: slow, order: [slow, xdns, fast])
    XCTAssertNil(ordinary.model.errorMessage); XCTAssertEqual(Set(ordinary.probed), [slow.id, fast.id]); XCTAssertFalse(ordinary.probed.contains(xdns.id))
    XCTAssertEqual(ordinary.model.selectedID, fast.id); XCTAssertEqual(ordinary.tunnel.session.starts, 1)
    XCTAssertEqual(ordinary.savedRef, try ordinary.model.store?.outboundRef(nodeID: fast.id))
    // 3. Explicit selection of incompatible XDNS under Strict is still rejected before intent/recovery/probing.
    let rejected = try await runCase(strict: true, selected: xdns, order: [xdns, slow])
    XCTAssertEqual(rejected.model.errorMessage, IOSAppError.unsupportedProtection.errorDescription)
    XCTAssertTrue(rejected.probed.isEmpty); XCTAssertEqual(rejected.tunnel.session.startAttempts, 0); XCTAssertEqual(rejected.model.selectedID, xdns.id)
    XCTAssertEqual(TunnelCommandCoordinator(defaults: fixture.defaults).intent, .disconnected)
    rejected.model.foreground = true; defer { rejected.model.foreground = false }
    do { _ = try await rejected.model.chooseBeforeConnecting(current: xdns.id); XCTFail("expected unsupportedProtection") }
    catch IOSAppError.unsupportedProtection {}
    XCTAssertNil(rejected.model.probes[xdns.id])
    // 4. Ordinary control under Standard: faster XDNS backup remains eligible and is selected.
    let standard = try await runCase(strict: false, selected: slow, order: [slow, xdns])
    XCTAssertNil(standard.model.errorMessage); XCTAssertEqual(Set(standard.probed), [slow.id, xdns.id])
    XCTAssertEqual(standard.model.selectedID, xdns.id); XCTAssertEqual(standard.tunnel.session.starts, 1)
    XCTAssertEqual(standard.savedRef, try standard.model.store?.outboundRef(nodeID: xdns.id))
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
    XCTAssertEqual(ConnectionWidgetStatus.presentation(state: .serverUnused, server: "DE Berlin"),
                   .init(status: "Server not used", server: "DE Berlin", action: "Disconnect", connects: false))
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
    let fixture = try domainFixture("settings_plan.json")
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

    // Genuinely invalid >11-byte fragment ranges are refused, and cost no other setting.
    var badLegacy = IOSTunnelSettings()
    badLegacy.fragmentLength = "00001-999999"
    badLegacy.socksPort = 20_890
    try JSONEncoder().encode(badLegacy).write(to: fixture.dir.appendingPathComponent("ios-settings.json"))
    let refusedModel = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await refusedModel.start()
    XCTAssertNil(refusedModel.storageFailure)
    XCTAssertEqual(refusedModel.settings.fragmentLength, "100-200")
    XCTAssertEqual(refusedModel.settings.socksPort, 20_890)

    // 2. Fresh iOS install consumes injected Rust settingsPlan defaults while preserving local onDemandEnabled: true.
    let freshFixture = try makeStorageFixture(); defer { freshFixture.cleanup() }
    defer { SettingsPlanDomain.hook = nil }
    SettingsPlanDomain.hook = { payload in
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
  /// Puts back what [lostBridgeFixture] and its test changed: the bridge-restart budget, the preferences, the tunnel.
  private func endLostBridgeFixture(_ model: IOSAppModel, _ previousPrefs: IOSPreferences) {
    model.resetBridgeRestarts()
    try? model.savePreferences(previousPrefs)
    model.vpn.allowSimulatorConnect = false
    model.vpn.manager = nil
  }

  /// A connected fixture tunnel on the first server of `links` in the started `model`, with the kill switch off and
  /// the bridge-restart budget reset.
  private func lostBridgeFixture(_ model: IOSAppModel, _ links: String) async throws
    -> (group: ServerSubscription, first: ServerNode, tunnel: FixtureTunnel, previousSettings: IOSTunnelSettings, noKillSwitch: IOSTunnelSettings) {
    let previousSettings = model.settings
    model.resetBridgeRestarts()
    var noKillSwitch = previousSettings
    noKillSwitch.includeAllNetworks = false
    if noKillSwitch != model.settings { try await model.saveSettings(noKillSwitch) }
    let group = try await importLocal(model, links)
    let first = try XCTUnwrap(group.nodes.first)
    try await model.select(first)
    let tunnel = FixtureTunnel(plan: try await model.makePlan(nodeID: first.id))
    model.vpn.manager = tunnel
    model.vpn.allowSimulatorConnect = true
    // Establish connected intent without triggering iOS's interactive notification-permission prompt.
    let established = await model.perform(intent: .connected) { try await model.vpn.refreshProvider() }
    XCTAssertTrue(established)
    return (group, first, tunnel, previousSettings, noKillSwitch)
  }

  func testLostBridgeRestartsProviderAtMostTwiceInTenMinutes() async throws {
    let model = IOSAppModel()
    await model.start()
    let previousPrefs = model.preferences
    defer { endLostBridgeFixture(model, previousPrefs) }
    let (group, first, tunnel, previousSettings, noKillSwitch) = try await lostBridgeFixture(model, "socks://127.0.0.1:1080#Bridge%20A")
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
    defer { endLostBridgeFixture(model, previousPrefs) }
    let (group, first, tunnel, previousSettings, noKillSwitch) = try await lostBridgeFixture(model,
      "socks://127.0.0.1:1080#Bridge%20First\nsocks://127.0.0.1:1081#Bridge%20Second")
    let second = try XCTUnwrap(group.nodes.last)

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
    var catalogJSON = try XCTUnwrap(JSONSerialization.jsonObject(with: savedCatalog(catalogURL)) as? [String: Any])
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
    try model.store?.routing.importProviderOn(profile, subscriptionID: group.id)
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

  /// A Strict fixture tunnel with On Demand on one imported server, Recovery off and a fresh core-restart budget
  /// timed by `now`; returns a step that crashes its core (reasserting, protectedFailure, bridge intact).
  private func crashedCoreFixture(_ model: IOSAppModel, _ name: String, now: @escaping () -> Double) async throws
    -> (group: ServerSubscription, node: ServerNode, tunnel: FixtureTunnel, crashCore: () async throws -> Void) {
    await model.start(); restoreSavedState(of: model)
    let originalSettings = model.settings, originalPrefs = model.preferences
    model.coreRestartNow = now; model.coreRestarts = CoreRestartBudget()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#\(name)%20Node")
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
    return (group, node, tunnel, {
      tunnel.session.fixtureStatus = .reasserting; tunnel.session.providerState = "protectedFailure"; tunnel.session.bridgeLost = false
      try await model.vpn.refreshProvider(); XCTAssertTrue(model.vpn.failed)
    })
  }

  /// A settings change whose stop reports an error still took the tunnel down, without its On Demand rule: the tunnel
  /// comes back on the settings it had.
  func testSettingsChangeWhoseStopFailsReconnectsOnTheOldSettings() async throws {
    let model = IOSAppModel()
    let (_, _, tunnel, _) = try await crashedCoreFixture(model, "FailedStop") { 1_000 }
    let previous = model.settings
    tunnel.onDemandRules = [NEOnDemandRuleConnect()]; tunnel.isOnDemandEnabled = true
    tunnel.failNextSave = true
    let starts = tunnel.session.starts
    var next = previous; next.muxEnabled.toggle()
    do { try await model.saveSettings(next); XCTFail("a settings change whose stop failed was accepted") } catch IOSAppError.providerUnavailable {}
    XCTAssertEqual(model.settings, previous)
    XCTAssertEqual(tunnel.session.starts, starts + 1, "the tunnel stayed down")
    XCTAssertTrue(model.vpn.connected)
  }

  // #6: Crashed core (reasserting + protectedFailure, !bridgeLost) live-restarts up to 2x/10m when Recovery is off
  // (including under Kill Switch), skips quarantined/bridgeLost/reconciliation/Recovery-on, and connect() recovers it.
  func testStoppedCoreLiveRestartsWithinBudgetAndConnectRecoversFailedProvider() async throws {
    let model = IOSAppModel()
    var clock = 1_000.0
    let (group, node, tunnel, crashCore) = try await crashedCoreFixture(model, "CoreRestart") { clock }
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
    let reopened = try SubscriptionStore(directory: copyDir, routing: RoutingStore(directory: copyDir.appendingPathComponent("Routing", isDirectory: true)),
                                         secretAccess: IOSAppModel.defaultSecretAccess())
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
    var saved = try XCTUnwrap(JSONSerialization.jsonObject(with: savedCatalog(catalog)) as? [String: Any])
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

  // A provider group the core holds without its reserve (its Keychain item is gone) is still the group: the status
  // names it, so the app shows the core's active member, an XDNS one unverified while no check has a verdict on it.
  func testIncompleteProviderGroupShowsTheActiveXDNSMemberUnverified() async throws {
    let fixture = try makeStorageFixture()
    addTeardownBlock { fixture.cleanup() }
    let first = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await first.start()
    try await first.importInput("socks://127.0.0.1:1080#Auto\nsocks://127.0.0.1:1081#NL\nsocks://127.0.0.1:1082#Mobile")
    let imported = try XCTUnwrap(first.subscriptions.first)
    func id(_ name: String) throws -> String { try XCTUnwrap(imported.nodes.first { $0.name == name }).id }
    let files = FileManager.default.enumerator(at: fixture.dir, includingPropertiesForKeys: nil)?.compactMap { $0 as? URL } ?? []
    let catalog = try XCTUnwrap(files.first { $0.lastPathComponent == "subscriptions-v1.json" })
    var saved = try XCTUnwrap(JSONSerialization.jsonObject(with: savedCatalog(catalog)) as? [String: Any])
    var sources = try XCTUnwrap(saved["subscriptions"] as? [[String: Any]])
    let place = try XCTUnwrap(sources.firstIndex { $0["id"] as? String == imported.id })
    sources[place]["reserve"] = ["primary": [try id("Auto"), try id("NL")], "reserve": [try id("Mobile")]]
    // The app still refuses XDNS profiles at import, so NL's stored fact is written as an import would store it.
    let nlID = try id("NL")
    sources[place]["nodes"] = (sources[place]["nodes"] as? [[String: Any]] ?? []).map { node in
      var node = node
      if node["id"] as? String == nlID { node["xdns"] = true }
      return node
    }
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
    let auto = try XCTUnwrap(group.nodes.first { $0.name == "Auto" }), nl = try XCTUnwrap(group.nodes.first { $0.id == nlID })
    XCTAssertTrue(nl.xdns)
    try await model.select(auto)
    let started = try await model.makePlan(nodeID: auto.id)
    let tunnel = FixtureTunnel(plan: started)
    tunnel.session.running = Data(SHA256.hash(data: started)).base64EncodedString()
    tunnel.session.fixtureStatus = .disconnected
    model.vpn.manager = tunnel
    await model.connect()
    tunnel.session.fixtureStatus = .connected
    // The core moved to NL; no reserve is left, and no check has a verdict yet.
    tunnel.session.liveness = nil
    tunnel.session.failover = ["active": try store.outboundRef(nodeID: nl.id), "switches": 1, "exhausted": false,
                               "members": [] as [[String: Any]], "reserveGroup": true]
    try await model.vpn.refreshProvider()
    XCTAssertEqual(model.selectedID, auto.id, "the core's move changed the selection")
    XCTAssertEqual(model.runningNode?.id, nl.id)
    XCTAssertTrue(model.dnsTunnelUnverified)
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
      try $0.importProviderOn(rules("Backup own rules", site: "full:own.example"), subscriptionID: group.id)
      try $0.importProviderOn(rules("Backup other rules", site: "full:other.example"), subscriptionID: apart.id)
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

  // A removal holds its thread until the notification service answers, and a busy simulator's did not for minutes:
  // Connect and Stop then held the main thread.
  func testConnectAndStopDoNotWaitForTheNotificationService() async throws {
    let model = IOSAppModel()
    await model.start()
    let group = try await importLocal(model, "socks://127.0.0.1:1080#Silent%20Alerts")
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    let tunnel = FixtureTunnel(plan: try await model.makePlan(nodeID: node.id))
    tunnel.session.fixtureStatus = .disconnected
    model.vpn.manager = tunnel
    try await model.vpn.refreshProvider()
    let silent = SilentNotificationService()
    let service = IOSNotifications.service
    IOSNotifications.service = { silent }
    defer { silent.release(); IOSNotifications.service = service }
    // The simulator cannot start a tunnel, but Connect still clears the alerts of the one before.
    await model.connect()
    await model.disconnect()
    XCTAssertFalse(silent.gaveUp, "Connect or Stop waited for a notification service that does not answer")
    silent.release()
    let answered = expectation(description: "every call reached the service")
    IOSNotifications.afterAnswers(within: 30) { answered.fulfill() }
    await fulfillment(of: [answered], timeout: 10)
    let cleared = ["remove pending elarni.connection.lost", "remove delivered elarni.connection.lost",
                   "remove delivered elarni.ondemand.restart"]
    // The app that hosts the tests may ask about its expiry reminders meanwhile.
    XCTAssertEqual(silent.asked.filter(cleared.contains), cleared + cleared, "a call was lost or overtook another")

    // The new tunnel's extension arms from a process of its own, ahead of a removal still queued in the app.
    model.vpn.allowSimulatorConnect = true
    let preferences = model.preferences
    var recovering = preferences
    recovering.automation = AutomationConfiguration(enabled: true, policy: .fixed, subscriptionID: group.id, nodeIDs: [node.id],
      targets: [.init(id: "a", url: "https://a.invalid/204", expectedStatus: 204, expectedBody: "")])
    try model.savePreferences(recovering)
    model.foreground = true
    defer { model.vpn.allowSimulatorConnect = false; model.foreground = false; try? model.savePreferences(preferences) }
    let alert = UNNotificationRequest(identifier: IOSConnectionAlerts.identifier, content: UNNotificationContent(), trigger: nil)
    for attempt in ["up", "down", "down, its turn during the start", "down, up by recovery", "down, up by On Demand", "up, then lost"] {
      let late = SilentNotificationService()
      IOSNotifications.service = { late }
      late.add(alert, withCompletionHandler: nil) // the tunnel before
      IOSNotifications.setCategories([]) // holds the app's queue
      tunnel.session.failStart = attempt.hasPrefix("down")
      tunnel.session.onStart = attempt.contains("turn") ? {
        let turn = DispatchSemaphore(value: 0)
        late.release(); IOSNotifications.afterAnswers(within: 10) { turn.signal() }; turn.wait()
      } : nil
      await model.connect()
      XCTAssertEqual(model.vpn.connected, attempt.hasPrefix("up"))
      if attempt.contains("recovery") {
        tunnel.session.failStart = false
        let now = ProcessInfo.processInfo.systemUptime
        _ = model.recovery.pathChanged("late", available: true, now: now)
        model.recovery.rearm(now: now); _ = model.recovery.scheduleRetry(now: now - 60, jitter: 0)
        await model.recoverIfNeeded()
      }
      if attempt.contains("On Demand") { tunnel.session.fixtureStatus = .connected; model.vpn.updateStatus() }
      let up = attempt.contains("up"), lost = attempt.contains("lost")
      XCTAssertEqual(model.vpn.connected, up, attempt)
      if up { late.add(alert, withCompletionHandler: nil) }
      if lost { late.deliver() }
      late.release()
      await withCheckedContinuation { answered in IOSNotifications.afterAnswers(within: 30) { answered.resume() } }
      XCTAssertEqual(late.pending, up && !lost ? [alert.identifier] : [], attempt)
      XCTAssertEqual(late.delivered, lost ? [alert.identifier] : [], attempt)
      await model.disconnect()
    }
    model.vpn.manager = nil
    try await model.delete(group)
  }

  // The pending alert tells the user of a tunnel that died, so its calls keep their order, and the extension reports a
  // stop or a sleep, after which iOS may end or suspend it, once they are out.
  func testTheTunnelsAlertIsOutBeforeItReportsAStop() async throws {
    let service = IOSNotifications.service
    let directory = IOSConnectionAlerts.directory
    IOSConnectionAlerts.directory = nil
    let silent = SilentNotificationService()
    IOSNotifications.service = { silent }
    defer { silent.release(); IOSNotifications.service = service; IOSConnectionAlerts.directory = directory }
    let lost: Set = [IOSConnectionAlerts.identifier]
    func alert(after calls: () -> Void) async -> Set<String> {
      calls()
      return await withCheckedContinuation { reported in
        IOSNotifications.afterAnswers(within: 30) { reported.resume(returning: silent.pending) }
      }
    }

    // A service that does not answer holds neither the tunnel nor, for longer than the limit, its stop.
    IOSConnectionAlerts.connected()
    let unanswered = expectation(description: "a stop is reported without the service's answer")
    IOSNotifications.afterAnswers(within: 0.05) { unanswered.fulfill() }
    await fulfillment(of: [unanswered], timeout: 4)
    XCTAssertFalse(silent.gaveUp, "the tunnel waited for a notification service that does not answer")

    let release = Task.detached { try? await Task.sleep(for: .milliseconds(50)); silent.release() }
    let armed = await alert {}
    XCTAssertEqual(armed, lost, "a tunnel that died right after its start would not be reported")
    await release.value
    let stopped = await alert { IOSConnectionAlerts.arm(); IOSConnectionAlerts.disarm() }
    XCTAssertEqual(stopped, [], "the user's own stop left the alert armed")
    let restarted = await alert { IOSConnectionAlerts.disarm(); IOSConnectionAlerts.arm() }
    XCTAssertEqual(restarted, lost, "an earlier removal took the new tunnel's alert")
    let ended = await alert { IOSConnectionAlerts.disarm(); IOSConnectionAlerts.stopped("fixture") }
    XCTAssertEqual(ended, lost, "a stop by iOS was not reported")
  }

  func testTheNewTunnelsAlertIsOutBeforeItsStartIsReported() async throws {
    let silent = SilentNotificationService(), service = IOSNotifications.service, lifecycle = ProviderLifecycleCoordinator()
    IOSNotifications.service = { silent }
    defer { silent.release(); IOSNotifications.service = service }
    let alerts = ProviderAlertPublisher(lifecycle: lifecycle, actions: .init(
      connected: { IOSConnectionAlerts.connected() }, arm: {}, disarm: {}, failed: {}, stopped: { _ in }))
    let generation = try XCTUnwrap(lifecycle.beginStart())
    XCTAssertTrue(lifecycle.markRunning(generation))
    let pending = await withCheckedContinuation { reported in
      alerts.reportStart(generation) { reported.resume(returning: silent.pending) }
    }
    XCTAssertEqual(pending, [IOSConnectionAlerts.identifier], "a tunnel that dies now would not be reported")
  }

  // Stop ends the wait, not the reminder on its way: turning reminders off still has to remove it.
  func testRemindersCutShortByAStopCanBeTurnedOff() async throws {
    let feed = try await serveFeed(), model = IOSAppModel(), silent = SilentNotificationService(), service = IOSNotifications.service
    defer { feed.stop(); silent.release(); IOSNotifications.service = service; model.approval = nil }
    await model.start()
    let existing = Set(model.subscriptions.map(\.id))
    try await model.importInput("http://127.0.0.1:\(feed.port)/expiring")
    if let warning = model.approval { try await model.refresh(warning.subscriptionID, challenge: warning.challenge) }
    model.reload()
    try await model.setReminders(false)
    IOSNotifications.service = { silent }
    var enabled = model.preferences; enabled.expiryReminders = true
    try model.savePreferences(enabled)
    let turningOn = Task { await model.perform { await model.refreshReminders(force: true) } }
    for _ in 0..<500 where silent.asked.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
    await model.disconnect()
    _ = await turningOn.value
    silent.release()
    try await model.setReminders(false)
    await withCheckedContinuation { answered in IOSNotifications.afterAnswers(within: 30) { answered.resume() } }
    XCTAssertTrue(silent.asked.contains { $0.hasPrefix("add elarni.expiry.") })
    XCTAssertEqual(silent.pending, [], "a reminder stayed after reminders were turned off")
    for source in model.subscriptions where !existing.contains(source.id) { try await model.delete(source) }
  }

  // Stop cancels the commands ahead of it, so one that waits for the service's answer has to let go.
  func testACancelledWaitForTheNotificationServiceEnds() async {
    let waiting = Task { try await IOSNotifications.answer { (_: @escaping @Sendable (Result<Bool, Error>) -> Void) in } }
    waiting.cancel()
    let ended = expectation(description: "the wait ended")
    Task {
      do { _ = try await waiting.value; XCTFail("an answer nobody gave") }
      catch { XCTAssertTrue(error is CancellationError, "\(error)") }
      ended.fulfill()
    }
    await fulfillment(of: [ended], timeout: 5)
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
    let fixture = try domainFixture("routing_presets.json")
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

  // A feed that carries a routing link is servers, whichever comes first.
  func testFeedWithARoutingLinkImportsItsServer() async throws {
    let model = IOSAppModel()
    await model.start(); restoreSavedState(of: model)
    let link = "elarni://routing/add/" + Data(#"{"Name":"In a feed","DirectSites":["full:example.com"]}"#.utf8).base64EncodedString()
    let server = "socks://127.0.0.1:1080#Beside%20Routing"
    for feed in [link + "\n" + server, server + "\n" + link] {
      let group = try await importLocal(model, feed)
      XCTAssertEqual(group.nodes.map(\.name), ["Beside Routing"])
      try await model.delete(group)
    }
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
    let root = try domainFixture("protection_and_wifi.json")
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

    XCTAssertGreaterThanOrEqual(killSwitchChecked, 15)
    XCTAssertGreaterThanOrEqual(onDemandChecked, 15)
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
    var clock = 2_000.0
    let (_, _, tunnel, crashCore) = try await crashedCoreFixture(model, "IntentRecover") { clock }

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

  // Cancel, Disconnect and leaving the app end the whole pass, not only the download it is at.
  func testAnInterruptedRefreshAllStopsAtTheSubscriptionItIsAt() async throws {
    let feed = try await serveFeed()
    defer { feed.stop() }
    let model = IOSAppModel()
    await model.start()
    let existing = Set(model.subscriptions.map(\.id))
    defer { model.approval = nil }
    for name in ["first", "second"] {
      try await model.importInput("http://127.0.0.1:\(feed.port)/flaky/\(name)")
      for _ in 0..<2 {
        guard let warning = model.approval else { break }
        try await model.refresh(warning.subscriptionID, challenge: warning.challenge)
      }
    }
    model.reload()
    XCTAssertEqual(model.subscriptions.filter { !existing.contains($0.id) }.count, 2)
    feed.fail()
    let refused = { model.recentIssues.contains { $0.message.contains("reported an error") } }
    let interruptions: [(String, @MainActor () async -> Void)] = [
      ("Cancel", { model.cancelOperations() }),
      ("leaving the app", { model.setForeground(false) }),
      ("Disconnect", { await model.disconnect() }),
    ]
    for (name, interrupt) in interruptions {
      let pass = Task { await model.refreshAll() }
      while !model.refreshingAll { await Task.yield() }
      await interrupt()
      await pass.value
      XCTAssertFalse(refused(), "\(name) left the pass running")
    }
    await model.refreshAll()
    XCTAssertTrue(refused(), "the next pass did not run")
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
      try routing.importProviderOn(rules, subscriptionID: provider.id)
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

  // A Trojan server with Mux on is named only while it is in use and nothing passes; turning its Mux off changes that
  // one field and reaches the tunnel.
  func testATrojanServerWithMuxIsNamedAndOnlyItsMuxIsTurnedOff() async throws {
    let model = IOSAppModel()
    await model.start()
    restoreSavedState(of: model)
    let config = #"{"outbounds":[{"tag":"proxy","protocol":"trojan","settings":{"servers":[{"address":"127.0.0.1","port":1080,"password":"fixture"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"fixture.example"}},"mux":{"enabled":true,"concurrency":8,"xudpConcurrency":16}}]}"#
    // The second server is the same without Mux.
    let group = try await importLocal(model, "[\(config),\(config.replacingOccurrences(of: "1080", with: "1081").replacingOccurrences(of: #""enabled":true"#, with: #""enabled":false"#))]")
    XCTAssertEqual(group.nodes.count, 2)
    let node = try XCTUnwrap(group.nodes.first)
    try await model.select(node)
    addTeardownBlock { @MainActor in
      await model.disconnect()
      model.vpn.manager = nil
      for source in model.subscriptions where source.id == group.id { try await model.delete(source) }
    }
    XCTAssertNil(model.trojanMux)
    let tunnel = try await fixtureTunnel(model, on: node)
    for liveness in ["ok", "stalled", nil] {
      tunnel.session.liveness = liveness
      try await model.vpn.refreshProvider()
      XCTAssertNil(model.trojanMux, liveness ?? "unchecked")
    }
    tunnel.session.liveness = "noTraffic"
    try await model.vpn.refreshProvider()
    let named = try XCTUnwrap(model.trojanMux)
    XCTAssertEqual(named, TrojanMuxServer(nodeID: node.id, hidden: false))
    // The core's own selector may stand on another server, or on one the app no longer has.
    let backup = try XCTUnwrap(model.store).outboundRef(nodeID: group.nodes[1].id)
    for active in [backup, "retired"] {
      tunnel.session.failover = ["active": active, "switches": 1, "exhausted": false]
      try await model.vpn.refreshProvider()
      XCTAssertTrue(model.vpn.noTraffic)
      XCTAssertNil(model.trojanMux, active)
    }
    tunnel.session.failover = nil
    try await model.vpn.refreshProvider()
    XCTAssertEqual(model.trojanMux, named)
    func object(_ text: String) throws -> NSDictionary { try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? NSDictionary) }
    let before = try model.nodeConfig(node), plan = model.vpn.savedPlan
    XCTAssertEqual(before.components(separatedBy: "\"enabled\" : true").count, 2)
    try await model.turnTrojanMuxOff(named)
    model.reload()
    XCTAssertEqual(try object(model.nodeConfig(node)), try object(before.replacingOccurrences(of: "\"enabled\" : true", with: "\"enabled\" : false")))
    XCTAssertNotEqual(model.vpn.savedPlan, plan, "the connected tunnel kept Mux")
    try await model.vpn.refreshProvider()
    XCTAssertTrue(model.vpn.noTraffic)
    XCTAssertNil(model.trojanMux)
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
    try routes.importProviderOn(#"{"Name":"Legacy iOS","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","DirectSites":["geosite:test"],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#, subscriptionID: "source")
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
    try warmRoutes.importProviderOn(#"{"Name":"Warm","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","ProxySites":["geosite:warm"],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#, subscriptionID: "warm")
    try await warmRoutes.prepareAssets(subscriptionID: "warm")

    let server = try IOSAssetFixtureServer { _ in .file(sourceFile) }; defer { server.stop() }
    let routingDir = dir.appendingPathComponent("routing", isDirectory: true)
    let routes = try RoutingStore(directory: routingDir); routes.publishManaged = { try routes.publish($0) }
    routes.prepareRoutingAssets = { try await server.prepare($0) }
    try routes.importProviderOn(#"{"Name":"Large","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","ProxySites":["geosite:kept"],"Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#, subscriptionID: "source")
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
    try routes.importProviderOn(baseProfile, subscriptionID: "source")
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
    try reduceRoutes.importProviderOn(baseProfile.replacingOccurrences(of: "geosite:test", with: "geosite:c249999"), subscriptionID: "source")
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
        if request.contains("/expiring") { headers += "Subscription-Userinfo: expire=4102444800\r\n" }
        if request.contains("/flaky") && connections.failing {
          peer.send(content: Data("HTTP/1.1 503 Service Unavailable\r\n\(headers)Content-Length: 0\r\n\r\n".utf8),
            completion: .contentProcessed { _ in peer.cancel() })
          return
        } else if request.contains("/flaky") {
          headers += "Profile-Title: Northwind\r\n"
        } else if request.contains("/shrink") {
          body = (connections.failing ? "" : "socks://127.0.0.1:1080#Shrink%20First\n") + "socks://127.0.0.1:1081#Shrink%20Second\n"
        } else if request.contains("/moving") {
          headers += "New-Url: http://localhost:\(connections.port)/moved\r\n"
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

  /// The links every platform is asked about (import_question_tests.rs), read by the linked core.
  func testAnImportedLinkIsAskedAboutByWhatItAddsAndFromWhere() async throws {
    let table = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
      .deletingLastPathComponent().appendingPathComponent("Vendor/libXray/share/testdata/import_question_cases.json")
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: directory) }
    let store = try SubscriptionStore(directory: directory, routing: RoutingStore(directory: directory.appendingPathComponent("routing")))
    for entry in try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: table)) as? [[String: Any]]) {
      let name = try XCTUnwrap(entry["name"] as? String)
      let question = try? await store.importQuestion(try XCTUnwrap(entry["input"] as? String))
      // What the domain's reply says is what the table wants, as the Mac app's check reads it line by line.
      XCTAssertEqual(question, (entry["want"] as? [String: Any]).flatMap(ImportQuestion.init), name)
      XCTAssertEqual(question == nil, entry["want"] is NSNull, name)
    }
  }

  func testAnImportedLinkWaitsForTheAnswer() async throws {
    let model = IOSAppModel()
    await model.start()
    for source in model.subscriptions { try await model.delete(source) }
    func open(_ link: String) async throws {
      model.incoming = nil; model.errorMessage = nil
      model.acceptURL(try XCTUnwrap(URL(string: link)))
      for _ in 0..<100 where model.incoming == nil && model.errorMessage == nil { try await Task.sleep(for: .milliseconds(20)) }
    }
    try await open("https://sub.bovpn.example/feed#Official")
    XCTAssertEqual(model.incoming?.question.title, "Add this subscription?")
    XCTAssertEqual(model.incoming?.question.message, "sub.bovpn.example")
    XCTAssertTrue(model.subscriptions.isEmpty, "a link was added before the answer")
    // A link that adds nothing is refused without a question.
    try await open("elarni://connect?x=1")
    XCTAssertNil(model.incoming)
    XCTAssertNotNil(model.errorMessage)
    model.errorMessage = nil
    // A routing profile inside another link comes in as the one the question names.
    let wrapped = "incy://import/" + Data(("happ://routing/add/" + Data(#"{"Name":"Asked","GlobalProxy":"true"}"#.utf8).base64EncodedString()).utf8).base64EncodedString()
    try await open(wrapped)
    let incoming = try XCTUnwrap(model.incoming)
    XCTAssertEqual(incoming.question.title, "Import this routing profile?")
    try await model.importInput(incoming.text)
    let profile = try XCTUnwrap(model.routingProfiles.first { $0.name == "Asked" })
    try await model.editRouting { _ = try $0.delete(id: profile.id) }
    model.incoming = nil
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
    // A tunnel that uses no server holds the same lease.
    ConnectionWidgetStatus.heartbeat(state: .serverUnused, in: defaults, nowUptime: 400, bootID: bootA)
    XCTAssertEqual(ConnectionWidgetStatus.state(in: defaults, nowUptime: 410, bootID: bootA), .serverUnused)
    XCTAssertEqual(ConnectionWidgetStatus.state(in: defaults, nowUptime: 400 + ConnectionWidgetStatus.connectedTTL + 1, bootID: bootA), .unknown)
    ConnectionWidgetStatus.heartbeat(state: .connected, in: defaults, nowUptime: 400, bootID: bootA)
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
    fixture.locked = true
    XCTAssertThrowsError(try store.inboundCredentialsMissing(ref: ref))
    fixture.locked = false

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

  /// Strict recovery over two servers on a fixture tunnel, the first selected: after two endpoint failures the next
  /// failed check confirms failure and replaces the server. The path changes while the replacement's save waits;
  /// returns the recovery still running and the recovery epoch of the new path.
  private func staleReplacement(_ names: String) async throws
    -> (model: IOSAppModel, first: ServerNode, second: ServerNode, tunnel: FixtureTunnel, recovery: Task<Void, Never>, epoch: UInt64) {
    let model = IOSAppModel(watchesNetworkPath: false)
    await model.start()
    restoreSavedState(of: model)
    let originalSettings = model.settings
    let originalPrefs = model.preferences
    let group = try await importLocal(model, "socks://127.0.0.1:1080#\(names)%20A\nsocks://127.0.0.1:1081#\(names)%20B")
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
    XCTAssertTrue(model.applyPhysicalPath(cellUp, monitorIndex: 1, now: ProcessInfo.processInfo.systemUptime))
    return (model, first, second, tunnel, recoveryTask, model.recovery.epoch)
  }

  func testIOSRecoveryIgnoresStaleReplacementAfterPathChange() async throws {
    // A network path change occurs mid-replacement: changingTunnel still finishes publication,
    // but the post-replacement acceptCompletion check must discard stale lifecycle success.
    let (model, _, second, tunnel, recoveryTask, epochAfterPathChange) = try await staleReplacement("Stale")
    tunnel.resumeSave(error: nil)
    await recoveryTask.value

    XCTAssertEqual(model.selectedID, second.id, "tunnel publication guarantee must still complete")
    XCTAssertEqual(model.recovery.epoch, epochAfterPathChange, "stale replacement must not apply switched/healthy onto the new path epoch")
    XCTAssertNotEqual(model.recoveryStatus, String(localized: "Recovered"), "stale replacement must not report Recovered")
    XCTAssertNil(model.recovery.lastSwitch, "stale replacement must not record a switch")
  }

  func testIOSRecoveryIgnoresStaleReplacementFailureAfterPathChange() async throws {
    // Path changes mid-replacement; the candidate save then fails and rollback restores the original plan.
    let (model, first, second, tunnel, recoveryTask, epochAfterPathChange) = try await staleReplacement("StaleFail")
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
    let model = IOSAppModel(watchesNetworkPath: false)
    model.applyPhysicalPath(IOSAppModel.PhysicalPathSnapshot(available: false, interfaces: []), monitorIndex: 0)
    XCTAssertEqual(model.networkInfo["Gateways"], "None")
    model.applyPhysicalPath(IOSAppModel.PhysicalPathSnapshot(available: true, interfaces: [], gateways: ["198.51.100.1", "192.0.2.1"]), monitorIndex: 0)
    XCTAssertEqual(model.networkInfo["Gateways"], "192.0.2.1, 198.51.100.1")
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

  /// A saved setting that this version refuses is the only one lost, and the saved file stays until the next save,
  /// which first keeps a copy.
  func testARefusedSettingCostsOnlyItselfAndIsKeptAside() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let subID = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    let file = fixture.dir.appendingPathComponent("ios-settings.json")
    var valid = try JSONDecoder().decode(IOSTunnelSettings.self, from: Data(contentsOf: file))
    let reference = try XCTUnwrap(valid.inboundCredentialRef)
    valid.includeAllNetworks = true
    valid.protectOnFailure = true
    valid.inboundAuthEnabled = true
    valid.allowLAN = true
    valid.httpInboundEnabled = true
    // The two ports trade the defaults' places, so each is refused without the other.
    valid.socksPort = 10_891
    valid.httpPort = 10_890
    valid.muxEnabled = true
    valid.trustedWiFiNetworks = ["Home"]
    try valid.validate()
    func open(_ broken: [String: Any], _ expected: IOSTunnelSettings, _ reset: [String], _ name: String) async throws -> IOSAppModel {
      for old in asideFiles(in: fixture.dir, stem: "ios-settings") {
        try FileManager.default.removeItem(at: fixture.dir.appendingPathComponent(old))
      }
      let map = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(valid)) as? [String: Any])
      let saved = try JSONSerialization.data(withJSONObject: map.merging(broken) { $1 })
      try saved.write(to: file)
      let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
      await model.start()
      XCTAssertNil(model.storageFailure, name)
      XCTAssertEqual(model.settings, expected, name)
      XCTAssertEqual(model.subscriptions.map(\.id), [subID], name)
      XCTAssertEqual(try Data(contentsOf: file), saved, "\(name): opening changed the saved file")
      XCTAssertEqual(asideFiles(in: fixture.dir, stem: "ios-settings"), [], name)
      // Home names what was left out: by setting, never with its value, and after a restart too.
      XCTAssertEqual(model.resetSettings.names, reset, name)
      for idle in [600, 601] {
        var next = model.settings; next.idleTimeoutSeconds = idle
        try await model.saveSettings(next)
      }
      let aside = asideFiles(in: fixture.dir, stem: "ios-settings")
      XCTAssertEqual(aside.count, 1, name)
      XCTAssertEqual(try aside.first.map { try Data(contentsOf: fixture.dir.appendingPathComponent($0)) }, saved, name)
      XCTAssertEqual(fixture.defaults.stringArray(forKey: ResetSettings.key), reset, name)
      let restarted = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
      await restarted.start()
      XCTAssertEqual(restarted.resetSettings.names, reset, "\(name): another setting's save lost the names")
      try restarted.hideResetSettings()
      let hidden = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
      await hidden.start()
      XCTAssertNil(hidden.resetSettings.names, "\(name): the hidden notice came back")
      XCTAssertEqual(hidden.settings, model.settings, name)
      return model
    }
    _ = try await open(["socksPort": 0, "httpPort": 10_891], {
      var expected = valid; expected.socksPort = 10_890; expected.httpPort = 10_891; return expected
    }(), ["socksPort"], "a port out of range")
    _ = try await open(["tcpMaxConnections": "many"], valid, ["tcpMaxConnections"], "a limit of a wrong type")
    _ = try await open(["tcpMaxConnections": -1, "preferredIP": 7], valid, ["preferredIP", "tcpMaxConnections"], "two refused settings")
    _ = try await open(["fragmentLength": "100-20000000"], valid, ["fragmentationEnabled"], "a fragment range that is too long")
    _ = try await open(["includeAllNetworks": "strict", "includedRoutes": ["10.0.0.0/8"]], {
      var expected = valid; expected.includeAllNetworks = false; return expected
    }(), ["includeAllNetworks", "includedRoutes"], "a refused kill switch")
    // The login is asked for as in a new install, although the choice itself could not be read.
    let login = try await open(["inboundAuthEnabled": "on"], {
      var expected = valid; expected.allowLAN = false; return expected
    }(), ["allowLAN", "inboundAuthEnabled"], "a refused login choice")
    XCTAssertEqual(login.settings.inboundCredentialRef, reference)
  }

  /// Home names a reset setting until it is set again or the notice is hidden, before any other save too.
  func testAResetSettingIsNamedUntilItIsSetAgainOrHidden() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    _ = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    let file = fixture.dir.appendingPathComponent("ios-settings.json")
    let map = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
    // The path of a DNS address can be a personal key.
    let dns = #"{"DomesticDNSIP":"203.0.113.54","DomesticDNSType":"DoU","RemoteDNSDomain":"https://dns.example/key%zz","RemoteDNSType":"DoH"}"#
    let broken = try JSONSerialization.data(withJSONObject: map.merging(["customDNS": dns, "tcpMaxConnections": -1]) { $1 })
    func open() async -> IOSAppModel {
      let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
      await model.start()
      return model
    }
    try broken.write(to: file)
    let model = await open()
    XCTAssertEqual(model.resetSettings.names, ["customDNS", "tcpMaxConnections"])
    try await model.saveSettings { $0.tcpMaxConnections = 512 }
    XCTAssertEqual(model.resetSettings.names, ["customDNS"])
    var reopened = await open()
    XCTAssertEqual(reopened.resetSettings.names, ["customDNS"])
    try await reopened.saveSettings { $0.profileDNSMode = "default" }
    XCTAssertNil(reopened.resetSettings.names)
    reopened = await open()
    XCTAssertNil(reopened.resetSettings.names)

    try broken.write(to: file)
    try await open().hideResetSettings()
    reopened = await open()
    XCTAssertNil(reopened.resetSettings.names)
    XCTAssertEqual(asideFiles(in: fixture.dir, stem: "ios-settings").count, 2)
    XCTAssertFalse(fixture.defaults.dictionaryRepresentation().values.contains { "\($0)".contains("dns.example") })
  }

  func testTheResetNoticeNamesTheSettingsAndOpensTheirPage() {
    func notice(_ names: [String]?) -> ResetSettingsNotice? { ResetSettingsNotice(ResetSettings(names: names)) }
    XCTAssertNil(notice(nil))
    XCTAssertEqual(notice(["customDNS"])?.title, String(localized: "Setting reset: \(String(localized: "Custom DNS"))"))
    XCTAssertEqual(notice(["customDNS"])?.page, .dns)
    XCTAssertEqual(notice(["fragmentationEnabled"])?.page, .advanced)
    XCTAssertEqual(notice(["customDNS", "fragmentationEnabled"])?.title,
                   String(localized: "Settings reset: \("\(String(localized: "Custom DNS")), \(String(localized: "Fragmentation"))")"))
    XCTAssertNil(notice(["customDNS", "fragmentationEnabled"])?.page)
    // A file that could not be read, or a setting of another version, has no name to say.
    for names in [[], ["ofAnotherVersion"]] {
      XCTAssertEqual(notice(names)?.title, String(localized: "Settings reset"))
      XCTAssertNil(notice(names)?.page)
    }
    // Every setting that can be left out has a title.
    for name in Mirror(reflecting: IOSTunnelSettings()).children.compactMap(\.label) where name != "version" {
      var reset = ResetSettings()
      reset.leaveOut(saved: [name: "saved"], kept: [:], current: [:])
      XCTAssertNotEqual(ResetSettingsNotice(reset)?.title, String(localized: "Settings reset"), name)
    }
  }

  func testSettingsThatCannotBeReadStillAskForALogin() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let subID = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    let file = fixture.dir.appendingPathComponent("ios-settings.json")
    let cut = Data(#"{"socksPort":20890,"inboundAuth"#.utf8)
    try cut.write(to: file)
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await model.start()
    XCTAssertNil(model.storageFailure)
    XCTAssertEqual(model.subscriptions.map(\.id), [subID])
    XCTAssertTrue(model.settings.inboundAuthEnabled)
    XCTAssertNotNil(model.settings.inboundCredentialRef)
    XCTAssertEqual(model.resetSettings.names, [])
    // Saving the new login keeps the file that could not be read.
    let aside = asideFiles(in: fixture.dir, stem: "ios-settings")
    XCTAssertEqual(try aside.map { try Data(contentsOf: fixture.dir.appendingPathComponent($0)) }, [cut])
  }

  /// A login that could not be made yet is not saved as turned off, so the next launch asks for one again.
  func testHidingTheResetNoticeKeepsALoginThatCouldNotBeMade() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    try Data(#"{"socksPort":20890,"inboundAuth"#.utf8).write(to: fixture.dir.appendingPathComponent("ios-settings.json"))
    let locked = SubscriptionSecretAccess(
      add: { _, _ in errSecInteractionNotAllowed },
      copy: { _, _ in errSecInteractionNotAllowed },
      update: { _, _ in errSecInteractionNotAllowed },
      delete: { _ in errSecInteractionNotAllowed },
      accessGroup: { "fixture.ios.shared" }
    )
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults, secretAccess: locked)
    await model.start()
    XCTAssertNil(model.settings.inboundCredentialRef)
    XCTAssertEqual(model.resetSettings.names, [])
    try model.hideResetSettings()
    XCTAssertNil(model.resetSettings.names)
    let reopened = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await reopened.start()
    XCTAssertTrue(reopened.settings.inboundAuthEnabled)
    XCTAssertNotNil(reopened.settings.inboundCredentialRef)
  }

  /// The file holds only how far an automatic reconnect had come, so nothing of it is kept.
  func testABrokenRecoveryFileIsReplacedByTheNextSave() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let subID = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    let saved = try Data(contentsOf: fixture.dir.appendingPathComponent("ios-settings.json"))
    let file = fixture.dir.appendingPathComponent("ios-recovery.json")
    try Data("{bad".utf8).write(to: file)
    let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await model.start()
    XCTAssertTrue(model.loaded)
    XCTAssertNil(model.storageFailure)
    XCTAssertEqual(model.subscriptions.map(\.id), [subID])
    XCTAssertEqual(try Data(contentsOf: fixture.dir.appendingPathComponent("ios-settings.json")), saved)
    await model.disconnect()
    XCTAssertNoThrow(try JSONDecoder().decode(AutomationPolicy.Episode.self, from: Data(contentsOf: file)))
    XCTAssertEqual(asideFiles(in: fixture.dir, stem: "ios-recovery"), [])
  }

  func testResetStorageCorruptPreferencesPreserveCatalog() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let subID = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    try Data("{bad".utf8).write(to: fixture.dir.appendingPathComponent("ios-preferences.json"))
    let prefsModel = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
    await prefsModel.start()
    XCTAssertEqual(prefsModel.storageFailure?.code, "storage_corrupt")
    await prefsModel.resetStorage()
    XCTAssertTrue(prefsModel.loaded)
    XCTAssertEqual(asideFiles(in: fixture.dir, stem: "ios-preferences").count, 1)
    XCTAssertTrue(asideFiles(in: fixture.dir, stem: "subscriptions-v1").isEmpty)
    XCTAssertEqual(prefsModel.subscriptions.map(\.id), [subID])
    XCTAssertEqual(prefsModel.routingProfiles.map(\.name), ["Before"])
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
    let catalogBefore = try Data(contentsOf: catalogURL)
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
    XCTAssertEqual(try Data(contentsOf: catalogURL), catalogBefore)
    XCTAssertTrue(asideFiles(in: fixture.dir, stem: "subscriptions-v1").isEmpty)
    let movedJournal = asideFiles(in: fixture.dir, stem: "refresh-transaction-v1")
    XCTAssertEqual(movedJournal.count, 1)
    XCTAssertEqual(try savedCatalog(fixture.dir.appendingPathComponent(movedJournal[0])), journalBytes)
  }

  private static let catalogFiles = ["Routing/routing-v1.json", "subscriptions-v1.json"]

  /// The device's own Keychain: the files of a version before the encryption are sealed, with a key no backup carries.
  func testPlainCatalogIsSealedWithAKeyThatStaysOnThisDevice() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let subID = try await seedStorage(dir: fixture.dir, defaults: fixture.defaults)
    let files = Self.catalogFiles.map { fixture.dir.appendingPathComponent($0) }
    for file in files { try savedCatalog(file).write(to: file) }
    XCTAssertTrue(try String(contentsOf: files[1], encoding: .utf8).contains("Kept"))
    for _ in 1...2 {
      let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults)
      await model.start()
      XCTAssertNil(model.storageFailure)
      XCTAssertEqual(model.subscriptions.map(\.id), [subID])
      XCTAssertEqual(model.routingProfiles.map(\.name), ["Before"])
      for file in files {
        XCTAssertNotEqual(try Data(contentsOf: file), try savedCatalog(file), "\(file.lastPathComponent) stayed plain")
        XCTAssertFalse(try String(contentsOf: file, encoding: .utf8).contains("Kept"))
      }
    }
    var found: CFTypeRef?
    XCTAssertEqual(SecItemCopyMatching([
      kSecClass: kSecClassGenericPassword, kSecAttrService: SubscriptionSecretAccess.service, kSecAttrAccount: CatalogSeal.keyRef,
      kSecUseDataProtectionKeychain: true, kSecReturnAttributes: true,
    ] as CFDictionary, &found), errSecSuccess)
    let item = try XCTUnwrap(found as? [String: Any])
    XCTAssertEqual(item[kSecAttrAccessible as String] as? String, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
    XCTAssertEqual((item[kSecAttrSynchronizable as String] as? NSNumber)?.boolValue ?? false, false)
  }

  /// A backup restored on another iPhone brings the files without their key.
  func testCatalogOfAnotherDeviceStartsEmptyAndSaysNothing() async throws { try await catalogOfAnotherDevice(cut: false) }

  /// The same when the app ended after it had set the files aside and before it changed recovery.
  func testCutFirstStartWithTheCatalogOfAnotherDeviceSaysNothing() async throws { try await catalogOfAnotherDevice(cut: true) }

  private func catalogOfAnotherDevice(cut: Bool) async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let (old, new) = (try CatalogFixture(), try CatalogFixture()); defer { old.remove(); new.remove() }
    func open(_ device: CatalogFixture) async -> IOSAppModel {
      let model = IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults, watchesNetworkPath: false, secretAccess: device.access())
      await model.start()
      return model
    }
    let seed = await open(old)
    try await seed.importInput("socks://127.0.0.1:1080#Old")
    let group = try XCTUnwrap(seed.subscriptions.first)
    var recovery = seed.preferences
    recovery.theme = "dark"
    recovery.automation = AutomationConfiguration(enabled: true, policy: .fixed, subscriptionID: group.id, nodeIDs: [group.nodes[0].id],
      targets: [.init(id: "a", url: "https://a.invalid/204", expectedStatus: 204, expectedBody: "")])
    try seed.savePreferences(recovery)
    let before = try Self.catalogFiles.map { try Data(contentsOf: fixture.dir.appendingPathComponent($0)) }
    if cut {
      _ = try SubscriptionStore(directory: fixture.dir, routing: RoutingStore(directory: fixture.dir.appendingPathComponent("Routing"),
        secretAccess: new.access()), secretAccess: new.access())
    }
    let model = await open(new)
    XCTAssertTrue(model.loaded)
    XCTAssertNil(model.storageFailure)
    XCTAssertNil(model.errorMessage)
    XCTAssertNil(model.notice)
    XCTAssertTrue(model.subscriptions.isEmpty)
    XCTAssertTrue(model.routingProfiles.isEmpty)
    XCTAssertFalse(model.preferences.automation.enabled)
    XCTAssertEqual(model.preferences.theme, "dark")
    let kept = asideFiles(in: fixture.dir.appendingPathComponent("Routing"), stem: "routing-v1").map { "Routing/" + $0 }
      + asideFiles(in: fixture.dir, stem: "subscriptions-v1")
    XCTAssertEqual(try kept.map { try Data(contentsOf: fixture.dir.appendingPathComponent($0)) }, before)
    try await model.importInput("socks://127.0.0.1:1081#New")
    let again = await open(new)
    XCTAssertEqual(again.subscriptions.flatMap(\.nodes).map(\.name), ["New"])
    XCTAssertNil(again.notice)
  }

  func testLockedKeychainIsNoEmptyCatalog() async throws {
    let fixture = try makeStorageFixture(); defer { fixture.cleanup() }
    let device = try CatalogFixture(); defer { device.remove() }
    func model() -> IOSAppModel {
      IOSAppModel(storageDirectory: fixture.dir, userDefaults: fixture.defaults, watchesNetworkPath: false, secretAccess: device.access())
    }
    let seed = model()
    await seed.start()
    try await seed.importInput("socks://127.0.0.1:1080#Kept")
    let files = Self.catalogFiles.map { fixture.dir.appendingPathComponent($0) }
    let before = try files.map { try Data(contentsOf: $0) }
    device.locked = true
    let locked = model()
    await locked.start()
    XCTAssertFalse(locked.loaded)
    XCTAssertEqual(locked.storageFailure?.code, StorageFailure.unavailable)
    XCTAssertFalse(locked.storageResettable)
    await locked.resetStorage()
    XCTAssertEqual(try files.map { try Data(contentsOf: $0) }, before)
    XCTAssertTrue(asideFiles(in: fixture.dir, stem: "subscriptions-v1").isEmpty)
    device.locked = false
    await locked.start()
    XCTAssertTrue(locked.loaded)
    XCTAssertEqual(locked.subscriptions.flatMap(\.nodes).map(\.name), ["Kept"])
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
    var json = try XCTUnwrap(JSONSerialization.jsonObject(with: savedCatalog(file, fixture.access())) as? [String: Any])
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

  // Off the main thread, as the app reads it: UIKit can hold a read there while its "clipboard changed" notice waits for
  // the main thread, and then neither ends.
  private func clipboardText() async -> String? { await Task.detached { UIPasteboard.general.string }.value }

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
      XCTAssertEqual(observedID, idA); copyLatest?(); let copiedA = await clipboardText(); XCTAssertEqual(copiedA, idA)
      release?.resume()
      let tB = ProcessInfo.processInfo.systemUptime
      while observedID == idA && ProcessInfo.processInfo.systemUptime - tB < 5 { try await Task.sleep(for: .milliseconds(20)) }
      let after = try XCTUnwrap(model.subscriptions.first(where: { $0.id == id })), idB = try model.deviceID(subscriptionID: id)
      XCTAssertEqual(after.lastRefresh, refreshBefore); XCTAssertEqual(after.raw["publishedRevision"] as? String, revisionBefore)
      XCTAssertNotEqual(idA, idB); XCTAssertEqual(observedID, idB); copyLatest?(); let copiedB = await clipboardText(); XCTAssertEqual(copiedB, idB)
      if let s = model.subscriptions.first(where: { $0.id == id }) { try await model.delete(s) }
    } catch { if let s = model.subscriptions.first(where: { $0.id == id }) { try? await model.delete(s) }; throw error }
  }

  func testCatalogMutationContractAndCancellationSafety() async throws {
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

  // MARK: - PR 29 · Apple catalog and revisions (iOS)

  func testPR29CoordinatedCatalogV2EditedRefreshCrossSourceAndKeychain() async throws {
    let fixture = try CatalogFixture(); defer { fixture.remove() }
    let store = try fixture.store(policyGroupsEnabled: true)
    XCTAssertEqual(store.routing.catalogSchemaVersion, 1)

    // Future schemaVersion: 3 must classify as non-resettable storage_unsupported_version on iOS.
    let futureDir = fixture.directory.appendingPathComponent("future-schema")
    try FileManager.default.createDirectory(at: futureDir.appendingPathComponent("Routing"), withIntermediateDirectories: true)
    try Data(#"{"schemaVersion":3,"profiles":[],"assignments":{}}"#.utf8)
      .write(to: futureDir.appendingPathComponent("Routing/routing-v1.json"))
    let futureModel = IOSAppModel(storageDirectory: futureDir, userDefaults: UserDefaults(suiteName: "elarni.pr29.\(UUID().uuidString)")!, watchesNetworkPath: false)
    await futureModel.start()
    XCTAssertFalse(futureModel.loaded)
    XCTAssertEqual(futureModel.storageFailure?.code, StorageFailure.unsupportedVersion)
    XCTAssertFalse(futureModel.storageResettable)

    let vlessA = "vless://11111111-1111-4000-8000-000000000001@198.51.100.11:443?encryption=none&security=tls&sni=alpha.example.invalid&type=tcp#Alpha"
    let vlessB = "vless://22222222-2222-4000-8000-000000000002@198.51.100.12:443?encryption=none&security=tls&sni=beta.example.invalid&type=tcp#Beta"
    let vlessC = "vless://33333333-3333-4000-8000-000000000003@198.51.100.13:443?encryption=none&security=tls&sni=gamma.example.invalid&type=tcp#Gamma"
    let routeV1 = #"{"Name":"IOSRoute","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":["geosite:category-ads-all"],"DirectSites":[],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    let routeV2 = #"{"Name":"IOSRouteUpdated","GlobalProxy":"true","RouteOrder":"block-direct-proxy","BlockSites":["domain:updated.example.invalid"],"DirectSites":[],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    let linkV1 = "elarni://routing/onadd/" + Data(routeV1.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    let linkV2 = "elarni://routing/onadd/" + Data(routeV2.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")

    var providerBody = "\(linkV1)\n\(vlessA)\n"
    let feedA = try IOSAssetFixtureServer { _ in .data(Data(providerBody.utf8)) }
    defer { feedA.stop() }
    let feedB = try IOSAssetFixtureServer { _ in .data(Data((vlessB + "\n" + vlessC).utf8)) }
    defer { feedB.stop() }

    func refreshApproved(_ id: String) async throws {
      var op = try await store.refresh(id: id)
      for _ in 0..<6 {
        guard let c = op.warning?.challenge else { break }
        op = try await store.refresh(id: id, challenge: c)
      }
      XCTAssertNil(op.warning)
    }
    func nodesFor(_ subID: String) -> [String] {
      let subs = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
      return ((subs.first { $0["id"] as? String == subID }?["nodes"] as? [[String: Any]]) ?? []).compactMap { $0["id"] as? String }
    }

    let subA = try store.register(urlText: "http://127.0.0.1:\(feedA.port)/a")
    try await refreshApproved(subA)
    let subB = try store.register(urlText: "http://127.0.0.1:\(feedB.port)/b")
    try await refreshApproved(subB)
    XCTAssertEqual(store.routing.catalogSchemaVersion, 1)

    let nodeA = nodesFor(subA)[0], nodesB = nodesFor(subB), nodeB1 = nodesB[0], nodeB2 = nodesB[1]
    let provProfileID = try XCTUnwrap((store.routing.snapshot()["profiles"] as? [[String: Any]])?.first?["id"] as? String)
    let group = PolicyGroup(
      id: "g-ios", name: "IOSGroup", strategy: .select,
      members: [PolicyGroupMember(id: "m1", server: PolicyServerRef(subscriptionId: subB, nodeId: nodeB1)),
                PolicyGroupMember(id: "m2", server: PolicyServerRef(subscriptionId: subB, nodeId: nodeB2))],
      selectedMemberId: "m1", blockedReason: nil
    )
    _ = try store.savePolicyGroup(group, expectedRevision: store.coordinatedRevision)
    XCTAssertEqual(store.routing.catalogSchemaVersion, 2)
    let policy = RoutingPolicyDocument(rules: [
      .builtin(action: "block"),
      .custom(id: "r1", domains: ["domain:fixed.example.invalid"], ips: [], target: .server(PolicyServerRef(subscriptionId: subB, nodeId: nodeB1))),
      .custom(id: "r2", domains: ["domain:group.example.invalid"], ips: [], target: .group("g-ios")),
      .builtin(action: "proxy"),
      .builtin(action: "direct"),
    ])
    _ = try store.updateRoutingPolicy(profileID: provProfileID, policy: policy, expectedRevision: store.coordinatedRevision)

    // Edited provider refresh preserves local policy & edited working copy while updating original.
    providerBody = "\(linkV2)\n\(vlessA)\n"
    try await refreshApproved(subA)
    XCTAssertEqual(store.routing.profilePolicy(id: provProfileID), policy)
    let editedProfile = (store.routing.snapshot()["profiles"] as? [[String: Any]])?.first { $0["id"] as? String == provProfileID }
    XCTAssertEqual(editedProfile?["name"] as? String, "IOSRoute")

    // Changed secretRef under same node ID invalidates cross-source digest & preserves active snapshot secret.
    let revBefore = try store.configurationRevision(nodeID: nodeA)
    let oldRefB1 = try store.outboundRef(nodeID: nodeB1)
    store.activeSnapshotSecretRefs = { [oldRefB1] }

    // Inaccessible Keychain fails closed cleanly.
    fixture.locked = true
    let secretsBeforeLock = fixture.secrets
    let editedB1 = #"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"203.0.113.77","port":443,"users":[{"id":"77777777-7777-4000-8000-000000000007","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"ios-rotated.example.invalid"}}}]}"#
    do {
      _ = try await store.replaceNodeConfig(nodeID: nodeB1, content: editedB1)
      XCTFail("expected keychainFailure when Keychain is locked")
    } catch SubscriptionError.keychainFailure {}
    XCTAssertEqual(fixture.secrets, secretsBeforeLock)
    fixture.locked = false

    _ = try await store.replaceNodeConfig(nodeID: nodeB1, content: editedB1)
    let newRefB1 = try store.outboundRef(nodeID: nodeB1)
    XCTAssertNotEqual(newRefB1, oldRefB1)
    XCTAssertNotEqual(try store.configurationRevision(nodeID: nodeA), revBefore)
    try store.reclaimRetiredSecrets()
    XCTAssertNotNil(fixture.secrets[oldRefB1], "active snapshot secret was prematurely reclaimed")
    store.activeSnapshotSecretRefs = { [] }
    try store.reclaimRetiredSecrets()
    XCTAssertNil(fixture.secrets[oldRefB1])
    XCTAssertNotNil(fixture.secrets[newRefB1])

    // Reconciliation flagged identityChanged; stale confirmation fails; valid confirmation restores.
    if case .custom("r1", _, _, .unavailable(.identityChanged)) = store.routing.profilePolicy(id: provProfileID)?.rules[1] {} else {
      XCTFail("expected unavailable(identityChanged) after endpoint change under same ID")
    }
    let pendingBinding = try XCTUnwrap(store.routing.policyBindingsSnapshot().first {
      if case .customRule(provProfileID, "r1") = $0.locator { return $0.pending != nil }
      return false
    })
    let pending = try XCTUnwrap(pendingBinding.pending)
    do {
      _ = try store.confirmRoutingTarget(PolicyIdentityConfirmation(
        locator: pendingBinding.locator, expectedRevision: store.coordinatedRevision - 1,
        candidateServer: pending.candidateServer, candidateIdentityDigest: pending.candidateIdentityDigest, decision: .acceptCandidate
      ))
      XCTFail("stale confirmation succeeded")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_revision_conflict") }
    _ = try store.confirmRoutingTarget(PolicyIdentityConfirmation(
      locator: pendingBinding.locator, expectedRevision: store.coordinatedRevision,
      candidateServer: pending.candidateServer, candidateIdentityDigest: pending.candidateIdentityDigest, decision: .acceptCandidate
    ))
    if case .custom("r1", _, _, .server(let ref)) = store.routing.profilePolicy(id: provProfileID)?.rules[1] {
      XCTAssertEqual(ref, PolicyServerRef(subscriptionId: subB, nodeId: nodeB1))
    } else { XCTFail("confirmation did not restore .server target") }

    // In-use group deletion refused.
    do {
      _ = try store.deletePolicyGroup(id: "g-ios", expectedRevision: store.coordinatedRevision)
      XCTFail("in-use group deletion succeeded")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_group_in_use") }
  }

  func testPR29EncryptedBackupV1V2HideURLGoInteropAndPortableExport() async throws {
    let fixture = try CatalogFixture(); defer { fixture.remove() }
    let store = try fixture.store(policyGroupsEnabled: true)
    let vlessPub = "vless://11111111-1111-4000-8000-000000000001@198.51.100.11:443?encryption=none&security=tls&sni=pub.example.invalid&type=tcp#Pub"
    let vlessHid = "vless://99999999-9999-4000-8000-000000000009@198.51.100.99:443?encryption=none&security=tls&sni=ios-hidden-sentinel.invalid&type=tcp#Hidden"
    let routeJSON = #"{"Name":"Exportable","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":["geosite:category-ads-all"],"DirectSites":[],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    let subPub = try await store.registerProfiles(vlessPub)
    _ = try await store.refresh(id: subPub)
    // A backup stays v1 before any v2 state exists.
    let v1 = try await NativeAPI.perform("sealCatalogBackup", ["catalog": store.backupDocument().document, "password": "ios-backup-password-v1"])
    let openedV1 = try await NativeAPI.perform("openCatalogBackup", ["text": XCTUnwrap(v1["text"] as? String), "password": "ios-backup-password-v1"])
    XCTAssertEqual((openedV1["catalog"] as? [String: Any])?["version"] as? Int, 1)

    let subHid = try await store.registerProfiles("#hide-url: yes\n" + vlessHid)
    _ = try await store.refresh(id: subHid)
    let subs = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    let pubNode = try XCTUnwrap((subs.first { $0["id"] as? String == subPub }?["nodes"] as? [[String: Any]])?.first?["id"] as? String)
    let hidNode = try XCTUnwrap((subs.first { $0["id"] as? String == subHid }?["nodes"] as? [[String: Any]])?.first?["id"] as? String)
    let profileID = try store.routing.create(routeJSON)
    _ = try store.routing.assign(subscriptionID: subPub, profileID: profileID)
    _ = try store.savePolicyGroup(PolicyGroup(
      id: "g-ios-mix", name: "Mix", strategy: .select,
      members: [PolicyGroupMember(id: "mp", server: PolicyServerRef(subscriptionId: subPub, nodeId: pubNode)),
                PolicyGroupMember(id: "mh", server: PolicyServerRef(subscriptionId: subHid, nodeId: hidNode))],
      selectedMemberId: "mh", blockedReason: nil
    ), expectedRevision: store.coordinatedRevision)
    let policy = RoutingPolicyDocument(rules: [
      .builtin(action: "block"),
      .custom(id: "rh", domains: ["domain:hid-rule.example.invalid"], ips: [], target: .server(PolicyServerRef(subscriptionId: subHid, nodeId: hidNode))),
      .custom(id: "rg", domains: ["domain:grp-rule.example.invalid"], ips: [], target: .group("g-ios-mix")),
      .builtin(action: "proxy"),
      .builtin(action: "direct"),
    ])
    _ = try store.updateRoutingPolicy(profileID: profileID, policy: policy, expectedRevision: store.coordinatedRevision)

    // Portable export requires loss consent and projects protected targets to Block with zero sentinels.
    let preview = try store.exportRoutingProfile(profileID: profileID, mode: "preview", acceptLoss: false)
    XCTAssertEqual((preview["loss"] as? [String: Any])?["requiresLossConsent"] as? Bool, true)
    XCTAssertNil(preview["exported"])
    let exported = try store.exportRoutingProfile(profileID: profileID, mode: "export", acceptLoss: true)
    let content = try XCTUnwrap((exported["exported"] as? [String: Any])?["content"] as? String)
    XCTAssertTrue(content.contains("hid-rule.example.invalid"))
    XCTAssertFalse(content.contains("ios-hidden-sentinel.invalid"))
    XCTAssertFalse(content.contains("g-ios-mix"))
    XCTAssertEqual(store.routing.profilePolicy(id: profileID), policy)

    // What the domain library sanitized is what Go seals and opens + sentinel scan.
    let pw = "ios-backup-password-v2"
    let backup = try store.backupDocument()
    XCTAssertEqual(backup.excluded.count, 1)
    let sealed = try await NativeAPI.perform("sealCatalogBackup", ["catalog": backup.document, "password": pw])
    let text = try XCTUnwrap(sealed["text"] as? String)
    let goOpened = try await NativeAPI.perform("openCatalogBackup", ["text": text, "password": pw])
    let goPayload = try XCTUnwrap(goOpened["catalog"] as? [String: Any])
    XCTAssertEqual(goPayload["version"] as? Int, 2)
    XCTAssertEqual((goPayload["subscriptions"] as? [[String: Any]])?.count, 1, "the confirmed subscription is kept")
    let plainJSON = String(decoding: try JSONSerialization.data(withJSONObject: goPayload, options: [.sortedKeys]), as: UTF8.self)
    for sentinel in [subHid, hidNode, "ios-hidden-sentinel.invalid", "99999999-9999-4000-8000-000000000009"] {
      XCTAssertFalse(plainJSON.contains(sentinel), "v2 backup leaked sentinel \(sentinel)")
    }
    do {
      _ = try await NativeAPI.perform("openCatalogBackup", ["text": text, "password": "wrong-password-123456"])
      XCTFail("a wrong password opened the backup")
    } catch {}

    // Disconnected v2 restore allocates fresh IDs and keeps repair summary.
    let restoreFixture = try CatalogFixture(); defer { restoreFixture.remove() }
    let restored = try restoreFixture.store(releaseCheckpoint: .groups)
    _ = try await restored.beginBackupRestore(goPayload)
    try restored.finishBackupRestore()
    XCTAssertEqual(restored.routing.catalogSchemaVersion, 2)
    XCTAssertEqual(restored.routing.policyGroupsSnapshot().count, 1)
    XCTAssertNotEqual(restored.routing.policyGroupsSnapshot()[0].id, "g-ios-mix")
    XCTAssertEqual(restored.routing.policyGroupsSnapshot()[0].blockedReason, .excluded)
  }

  func testPR29CrashBetweenWritesAckAndStaleJournalRecovery() async throws {
    let fixture = try CatalogFixture(); defer { fixture.remove() }
    let store = try fixture.store(policyGroupsEnabled: true)
    let vlessA = "vless://11111111-1111-4000-8000-000000000001@198.51.100.11:443?encryption=none&security=tls&sni=j1.example.invalid&type=tcp#J1"
    let vlessB = "vless://22222222-2222-4000-8000-000000000002@198.51.100.12:443?encryption=none&security=tls&sni=j2.example.invalid&type=tcp#J2"
    let sub = try await store.registerProfiles(vlessA + "\n" + vlessB)
    _ = try await store.refresh(id: sub)
    let nodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    let g1 = PolicyGroup(id: "g1", name: "G1", strategy: .fallback,
                         members: [PolicyGroupMember(id: "m1", server: PolicyServerRef(subscriptionId: sub, nodeId: nodes[0]))],
                         selectedMemberId: nil, blockedReason: nil)
    let g2 = PolicyGroup(id: "g2", name: "G2", strategy: .fallback,
                         members: [PolicyGroupMember(id: "m2", server: PolicyServerRef(subscriptionId: sub, nodeId: nodes[1]))],
                         selectedMemberId: nil, blockedReason: nil)
    _ = try store.savePolicyGroup(g1, expectedRevision: store.coordinatedRevision)
    let baseRev = store.coordinatedRevision

    // Crash between writes -> rollback both stores
    store.onTransactionPhase = { if $0 == "afterRoutingWrite" { throw SimulatedCrashError(phase: $0) } }
    XCTAssertThrowsError(try store.savePolicyGroup(g2, expectedRevision: baseRev))
    let rolledBack = try fixture.store(policyGroupsEnabled: true)
    XCTAssertEqual(rolledBack.coordinatedRevision, baseRev)
    XCTAssertEqual(rolledBack.routing.policyGroupsSnapshot().map(\.id), ["g1"])
    XCTAssertTrue(rolledBack.runtimeReconciliationRequired)
    try rolledBack.finishRuntimeReconciliation()

    // Crash after ack -> completes cleanly
    rolledBack.onTransactionPhase = { if $0 == "afterAcknowledge" { throw SimulatedCrashError(phase: $0) } }
    XCTAssertThrowsError(try rolledBack.savePolicyGroup(g2, expectedRevision: baseRev))
    let completed = try fixture.store(policyGroupsEnabled: true)
    XCTAssertEqual(completed.coordinatedRevision, baseRev + 1)
    XCTAssertEqual(completed.routing.policyGroupsSnapshot().map(\.id), ["g1", "g2"])
    XCTAssertFalse(completed.runtimeReconciliationRequired)

    // Stale journal -> discarded without rollback even when subscription-only writes advanced rev ahead of routing rev (Finding 5)
    let oldSubData = try savedCatalog(fixture.directory.appendingPathComponent("subscriptions-v1.json"), fixture.access())
    let oldRoutingData = try completed.routing.checkpoint()
    _ = try completed.rename(id: sub, name: "IOSNewerSubName")
    let newerRev = completed.coordinatedRevision
    XCTAssertEqual(newerRev, baseRev + 2)
    let staleJournal: [String: Any] = [
      "schemaVersion": 2,
      "subscriptions": oldSubData.base64EncodedString(),
      "routing": oldRoutingData.base64EncodedString(),
      "subscriptionID": "",
      "approvedChain": [String](),
      "candidateSecretRefs": ["subscription.stale.node.1"],
      "baseRevision": baseRev,
      "targetRevision": baseRev + 1,
      "phase": "prepared",
      "touchesApprovalChain": false,
    ]
    fixture.secrets["subscription.stale.node.1"] = Data("{}".utf8)
    try JSONSerialization.data(withJSONObject: staleJournal)
      .write(to: fixture.directory.appendingPathComponent("refresh-transaction-v1.json"), options: [.atomic])
    let afterStale = try fixture.store(policyGroupsEnabled: true)
    XCTAssertEqual(afterStale.coordinatedRevision, newerRev)
    XCTAssertEqual(((afterStale.snapshot()["subscriptions"] as? [[String: Any]])?.first?["name"] as? String), "IOSNewerSubName")
    XCTAssertEqual(afterStale.routing.policyGroupsSnapshot().map(\.id), ["g1", "g2"])
    try afterStale.reclaimRetiredSecrets()
    XCTAssertNil(fixture.secrets["subscription.stale.node.1"])
  }

  func testPR29CapabilityOffRejectsAutomaticClashGroupsOnIOS() async throws {
    let fixture = try CatalogFixture(); defer { fixture.remove() }
    let store = try fixture.store()
    store.policyCapabilitiesProvider = { ApplePolicyCapabilities(policyGroupImportVersion: 1) }
    XCTAssertEqual(store.trustedPolicyGroupImportVersion, 0)

    let selectYAML = """
    proxies:
      - {name: one, type: vless, server: 198.51.100.21, port: 443, uuid: 11111111-1111-4000-8000-000000000011, tls: true, servername: s1.example.invalid}
      - {name: two, type: vless, server: 198.51.100.22, port: 443, uuid: 22222222-2222-4000-8000-000000000022, tls: true, servername: s2.example.invalid}
    proxy-groups:
      - {name: PROXY, type: select, proxies: [one, two]}
    rules:
      - MATCH,PROXY
    """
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
    let autoJSON = #"{"policyGroupImportVersion":1,"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"198.51.100.21","port":443,"users":[{"id":"11111111-1111-4000-8000-000000000011","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"s1.example.invalid"}}},{"tag":"b","protocol":"vless","settings":{"vnext":[{"address":"198.51.100.22","port":443,"users":[{"id":"22222222-2222-4000-8000-000000000022","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"s2.example.invalid"}}}],"elarniGroups":[{"name":"AUTO","type":"url-test","options":["a","b"],"intervalSeconds":300,"toleranceMs":50}]}"#

    // Ordinary select succeeds; text/paste & edit reject automatic groups without modifying catalog.
    let localSub = try await store.registerProfiles(selectYAML)
    _ = try await store.refresh(id: localSub)
    let localNode = try XCTUnwrap(((store.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]])?.first?["id"] as? String)
    let before = store.snapshot() as NSDictionary
    do { _ = try await store.registerProfiles(autoYAML); XCTFail("auto YAML paste should fail") } catch {}
    do { _ = try await store.registerProfiles(autoJSON); XCTFail("auto JSON paste should fail") } catch {}
    do { _ = try await store.replaceNodeConfig(nodeID: localNode, content: autoJSON); XCTFail("auto JSON edit should fail") } catch {}
    XCTAssertTrue((store.snapshot() as NSDictionary).isEqual(before))

    // Remote subscription feed rejects automatic Clash YAML without replacing working subscription.
    var body = "vless://11111111-1111-4000-8000-000000000001@198.51.100.11:443?encryption=none&security=tls&sni=alpha.example.invalid&type=tcp#Alpha\n"
    let feed = try IOSAssetFixtureServer { _ in .data(Data(body.utf8)) }
    defer { feed.stop() }
    let remoteSub = try store.register(urlText: "http://127.0.0.1:\(feed.port)/feed")
    var op = try await store.refresh(id: remoteSub)
    for _ in 0..<6 { guard let c = op.warning?.challenge else { break }; op = try await store.refresh(id: remoteSub, challenge: c) }
    XCTAssertNil(op.warning)
    let beforeRemoteNodes = (((store.snapshot()["subscriptions"] as? [[String: Any]])?.first { $0["id"] as? String == remoteSub }?["nodes"] as? [[String: Any]]) ?? []).compactMap { $0["id"] as? String }
    XCTAssertEqual(beforeRemoteNodes.count, 1)
    body = autoYAML
    let subFileBefore = try Data(contentsOf: fixture.directory.appendingPathComponent("subscriptions-v1.json"))
    let routingFileBefore = try Data(contentsOf: fixture.directory.appendingPathComponent("Routing/routing-v1.json"))
    let revBefore = store.coordinatedRevision
    do {
      _ = try await store.refresh(id: remoteSub)
      XCTFail("remote auto-group feed should fail while disabled")
    } catch {}
    let afterRemoteNodes = (((store.snapshot()["subscriptions"] as? [[String: Any]])?.first { $0["id"] as? String == remoteSub }?["nodes"] as? [[String: Any]]) ?? []).compactMap { $0["id"] as? String }
    XCTAssertEqual(afterRemoteNodes, beforeRemoteNodes)
    // Finding 13: F7 refusal performs ZERO store writes on iOS.
    XCTAssertEqual(try Data(contentsOf: fixture.directory.appendingPathComponent("subscriptions-v1.json")), subFileBefore)
    XCTAssertEqual(try Data(contentsOf: fixture.directory.appendingPathComponent("Routing/routing-v1.json")), routingFileBefore)
    XCTAssertEqual(store.coordinatedRevision, revBefore)
  }

  func testPR29Round1HardeningOnIOSModelAndCatalog() async throws {
    // Findings 9, 10, 14 (a & b) through real IOSAppModel!
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-r1-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: dir) }
    let defaults = UserDefaults(suiteName: "elarni.ios.r1.\(UUID().uuidString)")!
    let model = IOSAppModel(storageDirectory: dir, userDefaults: defaults, watchesNetworkPath: false, releaseCheckpoint: .fixed)
    await model.start()
    XCTAssertTrue(model.loaded)

    let vlessA = "vless://11111111-1111-4000-8000-000000000001@198.51.100.11:443?encryption=none&security=tls&sni=ios-a.example.invalid&type=tcp#IOSA"
    let vlessB = "vless://22222222-2222-4000-8000-000000000002@198.51.100.12:443?encryption=none&security=tls&sni=ios-b.example.invalid&type=tcp#IOSB"
    let vlessC = "vless://33333333-3333-4000-8000-000000000003@198.51.100.13:443?encryption=none&security=tls&sni=ios-c.example.invalid&type=tcp#IOSC"
    let routeJSON = #"{"Name":"IOSHardening","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":[],"DirectSites":[],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    let feedB = try IOSAssetFixtureServer { _ in .data(Data((vlessB + "\n" + vlessC).utf8)) }
    defer { feedB.stop() }
    try await model.importInput(vlessA)
    let subBID = try model.addSubscription("http://127.0.0.1:\(feedB.port)/b")
    try await model.refresh(subBID, explicitImport: true)
    while let challenge = model.approval?.challenge {
      try await model.refresh(subBID, challenge: challenge, explicitImport: true)
    }
    model.reload()
    let subB = try XCTUnwrap(model.subscriptions.first { $0.id == subBID })
    XCTAssertEqual(subB.nodes.count, 2)
    let nodeB1 = subB.nodes[0], nodeB2 = subB.nodes[1]

    // Finding 10: Default IOSAppModel disables local policy group creation/mutation (policy_runtime_unsupported)
    let blockedGroup = PolicyGroup(
      id: "g-blocked", name: "Blocked", strategy: .select,
      members: [PolicyGroupMember(id: "m1", server: PolicyServerRef(subscriptionId: subBID, nodeId: nodeB1.id))],
      selectedMemberId: "m1", blockedReason: nil
    )
    do {
      try model.savePolicyGroup(blockedGroup, expectedRevision: model.coordinatedRevision)
      XCTFail("default IOSAppModel allowed creating local policy group")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_runtime_unsupported") }

    // Finding 9: Mixed Happ + automatic elarniGroups / forged policyGroupImportVersion rejected by IOSAppModel.importInput with ZERO writes
    let subBytesBefore = try Data(contentsOf: dir.appendingPathComponent("subscriptions-v1.json"))
    let routeBytesBefore = try Data(contentsOf: dir.appendingPathComponent("Routing/routing-v1.json"))
    let mixedAuto = #"{"Name":"MixedIOS","GlobalProxy":"true","RouteOrder":"block-proxy-direct","outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"198.51.100.21","port":443,"users":[{"id":"11111111-1111-4000-8000-000000000011","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"s1.example.invalid"}}},{"tag":"AUTO","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"AUTO","type":"url-test","options":["a"],"intervalSeconds":300,"toleranceMs":50}]}"#
    let mixedForged = #"{"Name":"ForgedIOS","GlobalProxy":"true","RouteOrder":"block-proxy-direct","policyGroupImportVersion":1}"#
    for bad in [mixedAuto, mixedForged] {
      do {
        try await model.importInput(bad)
        XCTFail("IOSAppModel.importInput accepted mixed/forged F7 payload")
      } catch {}
    }
    XCTAssertEqual(try Data(contentsOf: dir.appendingPathComponent("subscriptions-v1.json")), subBytesBefore)
    XCTAssertEqual(try Data(contentsOf: dir.appendingPathComponent("Routing/routing-v1.json")), routeBytesBefore)

    // Create routing profile via IOSAppModel & bind direct server rules to nodeB1 and nodeB2
    try await model.importInput(routeJSON)
    let profID = try XCTUnwrap(model.routingProfiles.first?.id)
    let subAID = try XCTUnwrap(model.subscriptions.first { $0.id != subBID }?.id)
    let revBeforeAssign = model.coordinatedRevision
    try await model.editRouting { _ = try $0.assign(subscriptionID: subAID, profileID: profID) }
    // Finding 6: IOSAppModel.editRouting advances coordinatedRevision
    XCTAssertGreaterThan(model.coordinatedRevision, revBeforeAssign)
    try model.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-b1", domains: ["domain:b1.example.invalid"], ips: [], target: .server(PolicyServerRef(subscriptionId: subBID, nodeId: nodeB1.id))),
        .custom(id: "r-b2", domains: ["domain:b2.example.invalid"], ips: [], target: .server(PolicyServerRef(subscriptionId: subBID, nodeId: nodeB2.id))),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: model.coordinatedRevision
    )

    // Finding 14a: End-to-end pending identity confirmation via IOSAppModel.pendingIdentityChangeDetails()
    let editedB1JSON = #"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"203.0.113.91","port":443,"users":[{"id":"91919191-1111-4000-8000-000000000091","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"ios-confirm.example.invalid"}}}]}"#
    try await model.replaceNodeConfig(nodeB1, text: editedB1JSON)
    model.reload()
    let iosPendingDetails = model.pendingIdentityChangeDetails(forProfileID: profID)
    let firstPending = try XCTUnwrap(iosPendingDetails.first)
    let iosConfirm = PolicyIdentityConfirmation(
      locator: try RoutingDomainDecoder.decodeJSONObject(PolicyBindingLocator.self, from: try XCTUnwrap(firstPending["locator"])),
      expectedRevision: try XCTUnwrap((firstPending["expectedRevision"] as? NSNumber)?.uint64Value),
      candidateServer: try RoutingDomainDecoder.decodeJSONObject(PolicyServerRef.self, from: try XCTUnwrap(firstPending["candidateServer"])),
      candidateIdentityDigest: try XCTUnwrap(firstPending["candidateIdentityDigest"] as? String),
      decision: .acceptCandidate
    )
    _ = try model.confirmRoutingTarget(iosConfirm)
    if case .custom("r-b1", _, _, .server(let restoredRef)) = model.routingPolicy(profileID: profID)?.rules[1] {
      XCTAssertEqual(restoredRef, PolicyServerRef(subscriptionId: subBID, nodeId: nodeB1.id))
    } else { XCTFail("IOSAppModel pendingIdentityChangeDetails confirmation did not restore server target") }

    // Finding 14b: Impacted deleteNode & delete(subscription) on IOSAppModel require & forward revision-bound approval
    do {
      try await model.deleteNode(nodeB1)
      XCTFail("unapproved impacted IOSAppModel.deleteNode succeeded")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_revision_conflict") }
    try await model.deleteNode(nodeB1, expectedRevision: model.coordinatedRevision, approvedImpact: true)
    model.reload()
    if case .custom("r-b1", _, _, .unavailable(.missing)) = model.routingPolicy(profileID: profID)?.rules[1] {} else {
      XCTFail("approved IOSAppModel.deleteNode did not reconcile policy rule to unavailable(missing)")
    }
    do {
      try await model.delete(subB)
      XCTFail("unapproved impacted IOSAppModel.delete(subscription) succeeded")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_revision_conflict") }
    try await model.delete(subB, expectedRevision: model.coordinatedRevision, approvedImpact: true)
    model.reload()
    XCTAssertNil(model.subscriptions.first { $0.id == subBID })

    // Findings 1, 2, 3, 4, 7, 8, 11, 12 on iOS CatalogFixture!
    let fixture = try CatalogFixture(); defer { fixture.remove() }
    let store = try fixture.store(policyGroupsEnabled: true)
    let restrictedFeed = "#hide-url: yes\nelarni://routing/add/\(Data(routeJSON.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: ""))\n\(vlessA)\n"
    let hidServer = try IOSAssetFixtureServer { _ in .data(Data(restrictedFeed.utf8)) }
    defer { hidServer.stop() }
    let subPub = try await store.registerProfiles(vlessB)
    _ = try await store.refresh(id: subPub)
    let subHid = try store.register(urlText: "http://127.0.0.1:\(hidServer.port)/hid?token=secret-ios-token")
    var op = try await store.refresh(id: subHid)
    for _ in 0..<6 { guard let c = op.warning?.challenge else { break }; op = try await store.refresh(id: subHid, challenge: c) }
    let hidProvID = try XCTUnwrap((store.routing.snapshot()["profiles"] as? [[String: Any]])?.first { $0["providerSubscriptionId"] as? String == subHid }?["id"] as? String)
    let d1 = try XCTUnwrap(try store.routing.duplicate(id: hidProvID)["duplicatedId"] as? String)
    let d2 = try XCTUnwrap(try store.routing.duplicate(id: d1)["duplicatedId"] as? String)
    // Finding 1: v1 backup excludes direct & chained duplicates
    let v1Routes = Set((try store.backupCatalog().document["routes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String })
    XCTAssertFalse(v1Routes.contains(d1) || v1Routes.contains(d2))
    // Finding 3: locked Keychain fails portable export closed
    let cleanID = try store.routing.create(routeJSON)
    fixture.locked = true
    do {
      _ = try store.exportRoutingProfile(profileID: cleanID, mode: "export", acceptLoss: true)
      XCTFail("locked Keychain allowed portable export on iOS")
    } catch SubscriptionError.keychainFailure {}
    fixture.locked = false
    // Finding 2: deleting restricted owner preserves derivative protection & allows clean v2 backup
    _ = try await store.delete(id: subHid)
    XCTAssertTrue(store.routing.isProfileRestrictedLineage(id: d1) && store.routing.isProfileRestrictedLineage(id: d2))
    do {
      _ = try store.exportRoutingProfile(profileID: d2, mode: "export", acceptLoss: true)
      XCTFail("export succeeded on restricted derivative after owner deletion")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "routing_export_not_representable") }
    let v2AfterDel = try store.backupCatalogV2()
    XCTAssertEqual(v2AfterDel.counts["excludedRoutes"] as? Int, 2)

    // Finding 11: Real iOS hostDeviceClass ("ios", cap 4 members/group) refuses restoring a 5-member desktop backup!
    let deskFix = try CatalogFixture(); defer { deskFix.remove() }
    let deskStore = try deskFix.store(policyGroupsEnabled: true)
    deskStore.budgetDeviceClass = "desktop"
    let fiveNodesText = (1...5).map { i in
      "vless://11111111-1111-4000-8000-00000000000\(i)@198.51.100.\(30 + i):443?encryption=none&security=tls&sni=d\(i).example.invalid&type=tcp#D\(i)"
    }.joined(separator: "\n")
    let deskSub = try await deskStore.registerProfiles(fiveNodesText)
    _ = try await deskStore.refresh(id: deskSub)
    let deskNodeIDs = ((deskStore.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    let deskProf = try deskStore.routing.create(routeJSON)
    _ = try deskStore.routing.assign(subscriptionID: deskSub, profileID: deskProf)
    _ = try deskStore.savePolicyGroup(PolicyGroup(
      id: "g-5", name: "Five", strategy: .select,
      members: deskNodeIDs.enumerated().map { PolicyGroupMember(id: "m\($0.offset + 1)", server: PolicyServerRef(subscriptionId: deskSub, nodeId: $0.element)) },
      selectedMemberId: "m1", blockedReason: nil
    ), expectedRevision: deskStore.coordinatedRevision)
    _ = try deskStore.updateRoutingPolicy(
      profileID: deskProf,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-5", domains: ["domain:five-ios.example.invalid"], ips: [], target: .group("g-5")),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: deskStore.coordinatedRevision
    )
    let overBudgetV2 = try deskStore.backupCatalogV2().document
    let iosRestoreFix = try CatalogFixture(); defer { iosRestoreFix.remove() }
    let iosRestoreStore = try iosRestoreFix.store(releaseCheckpoint: .groups)
    XCTAssertEqual(iosRestoreStore.budgetDeviceClass, "ios")
    do {
      _ = try await iosRestoreStore.beginBackupRestore(overBudgetV2)
      XCTFail("iOS restore accepted over-budget 5-member desktop policy")
    } catch RoutingStoreError.policy(let err) {
      XCTAssertEqual(err.code, "policy_budget_exceeded")
      XCTAssertEqual(err.dimension, "membersPerReachableGroup")
      XCTAssertEqual(err.allowed, 4)
    }
    XCTAssertEqual(Array(iosRestoreFix.secrets.keys), [CatalogSeal.keyRef])

    // Finding 4: finishBackupRestore preserves pinned credentials and records failed Keychain deletes before clearing journal
    let pinFix = try CatalogFixture(); defer { pinFix.remove() }
    let pinStore = try pinFix.store()
    let pinSub = try await pinStore.registerProfiles(vlessA + "\n" + vlessB)
    _ = try await pinStore.refresh(id: pinSub)
    let pinNodes = ((pinStore.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    let pinnedRef = try pinStore.outboundRef(nodeID: pinNodes[0])
    let unpinnedRef = try pinStore.outboundRef(nodeID: pinNodes[1])
    let v1Backup = try pinStore.backupCatalog().document
    _ = try await pinStore.beginBackupRestore(v1Backup)
    pinStore.activeSnapshotSecretRefs = { [pinnedRef] }
    pinFix.locked = true
    try pinStore.finishBackupRestore()
    pinFix.locked = false
    XCTAssertNotNil(pinFix.secrets[pinnedRef])
    XCTAssertNotNil(pinFix.secrets[unpinnedRef])
    let pinReopened = try pinFix.store()
    pinReopened.activeSnapshotSecretRefs = { [pinnedRef] }
    try pinReopened.reclaimRetiredSecrets()
    XCTAssertNil(pinFix.secrets[unpinnedRef])
    XCTAssertNotNil(pinFix.secrets[pinnedRef])
    pinReopened.activeSnapshotSecretRefs = { [] }
    try pinReopened.reclaimRetiredSecrets()
    XCTAssertNil(pinFix.secrets[pinnedRef])
  }

  @MainActor
  func testPR29Verify2F7ClashAndRevisionFixes() async throws {
    let fixture = try CatalogFixture(); defer { fixture.remove() }
    let store = try fixture.store()
    var clock = Date(timeIntervalSince1970: 1_800_000_000)
    store.now = { clock }
    let vlessA = "vless://11111111-1111-4000-8000-000000000001@198.51.100.11:443?encryption=none&security=tls&sni=ios-v2.example.invalid&type=tcp#IosA"
    var feedBody = vlessA
    let server = try IOSAssetFixtureServer { _ in .data(Data(feedBody.utf8)) }
    defer { server.stop() }
    let subID = try store.register(urlText: "http://127.0.0.1:\(server.port)/ios-f7")
    var op = try await store.refresh(id: subID)
    for _ in 0..<6 { guard let c = op.warning?.challenge else { break }; op = try await store.refresh(id: subID, challenge: c) }

    // 1. Overdue refresh hitting quoted YAML `"type": "url-test"` performs zero writes + sets in-memory backoff.
    clock = clock.addingTimeInterval(24 * 3600)
    XCTAssertEqual(store.dueSubscriptions(), [subID])
    let subURL = fixture.directory.appendingPathComponent("subscriptions-v1.json")
    let bytesBefore = try Data(contentsOf: subURL)
    let revBefore = store.coordinatedRevision
    feedBody = """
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
      _ = try await store.refresh(id: subID, interactive: false)
      XCTFail("quoted automatic Clash feed succeeded on iOS")
    } catch SubscriptionError.incompatibleProfile {}
    XCTAssertEqual(try Data(contentsOf: subURL), bytesBefore)
    XCTAssertEqual(store.coordinatedRevision, revBefore)
    XCTAssertTrue(store.dueSubscriptions().isEmpty)
    let nextDue = try XCTUnwrap(store.nextRefreshDate())
    XCTAssertGreaterThanOrEqual(nextDue.timeIntervalSince(clock), 300)

    // 1b. JSON-form Clash automatic group (`unsupported_profile` without clash category) is ALSO F7 on iOS (zero writes + backoff).
    clock = nextDue.addingTimeInterval(1)
    let bytesBeforeJSON = try Data(contentsOf: subURL)
    let revBeforeJSON = store.coordinatedRevision
    feedBody = #"{"proxies":[{"name":"p1","type":"ss","server":"198.51.100.40","port":443,"cipher":"aes-128-gcm","password":"test"}],"proxy-groups":[{"name":"AutoJson","type":"url-test","proxies":["p1"]}]}"#
    do {
      _ = try await store.refresh(id: subID, interactive: false)
      XCTFail("JSON-form automatic Clash feed succeeded on iOS")
    } catch SubscriptionError.incompatibleProfile {}
    XCTAssertEqual(try Data(contentsOf: subURL), bytesBeforeJSON)
    XCTAssertEqual(store.coordinatedRevision, revBeforeJSON)
    let nextDueJSON = try XCTUnwrap(store.nextRefreshDate())
    XCTAssertGreaterThanOrEqual(nextDueJSON.timeIntervalSince(clock), 1800)

    // 2. Malformed manual `select` with unknown field (`unsupported Clash group field`) is NOT F7 and records refresh_failed.
    clock = nextDueJSON.addingTimeInterval(1)
    feedBody = """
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
      _ = try await store.refresh(id: subID, interactive: false)
      XCTFail("malformed manual select feed succeeded on iOS")
    } catch SubscriptionError.incompatibleProfile {}
    let subSnap = (store.snapshot()["subscriptions"] as? [[String: Any]])?.first { $0["id"] as? String == subID }
    XCTAssertEqual(subSnap?["status"] as? String, "refresh_failed")

    // 3. Active routing publication (as used by IOSAppModel.commitRouting) never double-bumps past targetRevision.
    let baseRev = store.coordinatedRevision
    let routeJSON = #"{"Name":"IosTx","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#
    try store.beginRoutingPublication()
    _ = try store.routing.create(routeJSON)
    XCTAssertEqual(store.coordinatedRevision, baseRev)
    XCTAssertEqual(store.routing.currentRevision, baseRev + 1)
    try store.finishRoutingPublication()
    XCTAssertEqual(store.coordinatedRevision, baseRev + 1)
    XCTAssertEqual(store.routing.currentRevision, baseRev + 1)
  }

  // MARK: - PR 30: Apple TunnelPlan v2, Per-Endpoint IP Preference, F2 Readiness & F3 Retry

  private func makePR30VlessProfile(host: String, port: Int = 443, uuid: String = "11111111-1111-4000-8000-000000000001") -> [String: Any] {
    [
      "outbounds": [
        [
          "tag": "proxy",
          "protocol": "vless",
          "settings": [
            "vnext": [
              [
                "address": host,
                "port": port,
                "users": [["id": uuid, "encryption": "none"]],
              ],
            ],
          ],
          "streamSettings": [
            "network": "tcp",
            "security": "tls",
            "tlsSettings": ["serverName": host],
          ],
        ],
        ["tag": "direct", "protocol": "freedom"],
        ["tag": "block", "protocol": "blackhole"],
      ],
    ]
  }

  private func writePR30RouteModelV2(_ model: [String: Any], container: URL) throws -> (name: String, digest: String, data: Data) {
    let dir = container.appendingPathComponent("Routing/Revisions", isDirectory: true)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let data = try JSONSerialization.data(withJSONObject: model, options: [.sortedKeys, .withoutEscapingSlashes])
    let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    let name = "route-model-\(digest).json"
    try data.write(to: dir.appendingPathComponent(name), options: [.atomic])
    return (name, digest, data)
  }

  @MainActor
  func testPR30TunnelPlanV2EnvelopeBudgetsAndRejections() async throws {
    // Release capability gates must stay disabled in PR 30.
    XCTAssertEqual(ApplePolicyCapabilities.releasePolicyGroupImportVersion, 0)
    XCTAssertFalse(ApplePolicyCapabilities.releasePolicyGroupsEnabled)

    let digestHex = String(repeating: "b", count: 64)
    let v2Server = TunnelPolicyRouting.Server(
      slot: 0, secretRef: "subscription.s1.node.p1", preferredIP: "ipv6", configDigest: digestHex
    )
    let v2Group = TunnelPolicyRouting.Group(slot: 0, strategy: "select", members: [0], selected: 0)
    let v2CatalogDigest = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 3, primarySecretRef: "subscription.s1.node.main", primaryRoutingDigest: digestHex,
      failover: nil, servers: [v2Server], groups: [v2Group]
    )
    let policy = TunnelPolicyRouting(
      version: 1, revision: 3, catalogDigest: v2CatalogDigest,
      servers: [v2Server],
      groups: [v2Group]
    )
    let v2Plan = TunnelPlan(
      schemaVersion: 2, secretRef: "subscription.s1.node.main", socksPort: 10890, mtu: 1500,
      dnsServers: ["198.18.0.1", "2001:2::1"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayProfile, fallbackAction: .proxy,
      routingRevision: "route-model-\(digestHex).json", routingDigest: digestHex, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: .defaults, failover: nil, policy: policy
    )
    let encoded = try JSONEncoder().encode(v2Plan)
    // 1. Strict 64 KiB envelope boundary: 65_536 passes, 65_537 rejects.
    let exact64 = encoded + Data(repeating: 0x20, count: TunnelPlanEnvelope.maxPayloadBytes - encoded.count)
    XCTAssertEqual(exact64.count, 65_536)
    let validated = try TunnelPlanEnvelope(payload: exact64, digest: Data(SHA256.hash(data: exact64))).validatedPlan(budget: .ios)
    XCTAssertEqual(validated.schemaVersion, 2)
    XCTAssertEqual(validated.allSecretRefs, Set(["subscription.s1.node.main", "subscription.s1.node.p1"]))
    let over64 = exact64 + Data([0x20])
    XCTAssertEqual(over64.count, 65_537)
    XCTAssertThrowsError(try TunnelPlanEnvelope(payload: over64, digest: Data(SHA256.hash(data: over64))).validatedPlan(budget: .ios))

    // 2. Tampered digest, unknown schema, unknown top-level / nested fields, and iOS process rules reject.
    XCTAssertThrowsError(try TunnelPlanEnvelope(payload: encoded, digest: Data(repeating: 1, count: 32)).validatedPlan(budget: .ios))
    for badField in ["unknownField", "routesV2", "config", "credentials"] {
      var obj = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
      obj[badField] = "bad"
      let data = try JSONSerialization.data(withJSONObject: obj)
      XCTAssertThrowsError(try TunnelPlanEnvelope(payload: data, digest: Data(SHA256.hash(data: data))).validatedPlan(budget: .ios))
    }
    var procRuntime = TunnelRuntimeSettings.defaults
    procRuntime.perAppMode = "bypass"; procRuntime.perAppProcesses = ["com.example.app"]; procRuntime.perAppTargets = ["com.example.app": "direct"]
    XCTAssertThrowsError(try procRuntime.validate())

    // 3. Exact iOS active-policy budgets: 768 KiB ± 1 (786_432 pass / 786_433 reject), 1 MiB final, 32 outbounds, 8/4/4/24.
    let ios = TunnelPolicyBudget.ios
    XCTAssertEqual(try ios.validateCombinedInputBytes(
      primarySecretKey: "main", primarySecretBytes: 86_432,
      primaryRouteModelKey: "rm1", primaryRouteModelBytes: 500_000,
      extraPolicyServers: [("p1", 200_000), ("p1", 200_000)],
      backupModels: [("rm1", 500_000, sharesStorageWithPrimary: true)]
    ), 786_432)
    XCTAssertThrowsError(try ios.validateCombinedInputBytes(
      primarySecretKey: "main", primarySecretBytes: 86_433,
      primaryRouteModelKey: "rm1", primaryRouteModelBytes: 500_000,
      extraPolicyServers: [("p1", 200_000)]
    ))
    XCTAssertThrowsError(try ios.validateCombinedInputBytes(
      primarySecretKey: "main", primarySecretBytes: 86_432,
      primaryRouteModelKey: "rm1", primaryRouteModelBytes: 500_000,
      extraPolicyServers: [],
      backupModels: [("rm1", 500_000, sharesStorageWithPrimary: false)]
    ))
    try ios.validateFinalConfig(configBytes: 1_048_576, outboundsCount: 32)
    XCTAssertThrowsError(try ios.validateFinalConfig(configBytes: 1_048_577, outboundsCount: 32))
    XCTAssertThrowsError(try ios.validateFinalConfig(configBytes: 1_048_576, outboundsCount: 33))

    // 4. Stale Keychain secret digest rejection inside NativeXrayCore.prepare.
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr30-stale-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let primaryJSON = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "198.51.100.1"), options: [.sortedKeys])
    let policyJSON = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "198.51.100.2"), options: [.sortedKeys])
    let rmV2 = try writePR30RouteModelV2([
      "version": 2,
      "rules": [
        ["id": "r1", "target": ["kind": "server", "slot": 0], "domains": ["domain:stale.example.invalid"], "ips": [String](),
         "origin": ["kind": "custom", "index": 0]],
      ],
      "dnsServers": ["1.1.1.1"],
      "fallbackAction": "proxy",
      "domainStrategy": "IPIfNonMatch",
    ], container: tmpDir)
    let staleServers: [TunnelPolicyRouting.Server] = [
      .init(slot: 0, secretRef: "srv.p0", preferredIP: "ipv6", configDigest: String(repeating: "f", count: 64)),
    ]
    let staleCatalogDigest = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 1, primarySecretRef: "main", primaryRoutingDigest: rmV2.digest,
      failover: nil, servers: staleServers, groups: []
    )
    let stalePlan = TunnelPlan(
      schemaVersion: 2, secretRef: "main", socksPort: 10890, mtu: 1500,
      dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayProfile, fallbackAction: .proxy,
      routingRevision: rmV2.name, routingDigest: rmV2.digest, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: .defaults, failover: nil,
      policy: TunnelPolicyRouting(
        version: 1, revision: 1, catalogDigest: staleCatalogDigest,
        servers: staleServers,
        groups: []
      )
    )
    let core = NativeXrayCore()
    core.routingContainer = { tmpDir }
    var primarySecret = SecretValue(bytes: primaryJSON)
    do {
      _ = try await core.prepare(
        plan: stalePlan, endpoint: &primarySecret,
        servers: ["srv.p0": SecretValue(bytes: policyJSON)],
        inboundCredentials: nil, attempt: ProviderBoundaryEvidence.reset()
      )
      XCTFail("stale policy server configDigest must be rejected")
    } catch TunnelPlanError.staleDigest {}

    // 5. Host IOSAppModel.makePlan publishes v2, rejects hidden/chained/missing nodes, and keeps legacy v1 untouched.
    let hostDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr30-host-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: hostDir) }
    let suiteName = "pr30-host-\(UUID().uuidString)"
    let suiteDefaults = UserDefaults(suiteName: suiteName)!
    defer { suiteDefaults.removePersistentDomain(forName: suiteName) }
    let model = IOSAppModel(storageDirectory: hostDir, userDefaults: suiteDefaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await model.start()
    XCTAssertTrue(model.loaded)
    let vlessA = "vless://11111111-1111-4000-8000-000000000001@198.51.100.11:443?encryption=none&security=tls&sni=a.example.invalid&type=tcp#A"
    let vlessB = "vless://11111111-1111-4000-8000-000000000002@198.51.100.12:443?encryption=none&security=tls&sni=b.example.invalid&type=tcp#B"
    let chainedProfile = """
    {"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"198.51.100.99","port":443,"users":[{"id":"11111111-1111-4000-8000-000000000009","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","sockopt":{"dialerProxy":"hop"}}},{"tag":"hop","protocol":"vless","settings":{"vnext":[{"address":"198.51.100.98","port":443,"users":[{"id":"11111111-1111-4000-8000-000000000008","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls"}}]}
    """
    let store = try XCTUnwrap(model.store)
    store.publishRefresh = { [weak store] candidate in
      guard let store else { throw SubscriptionError.invalidState }
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }
    let subID = try await store.registerProfiles(vlessA + "\n" + vlessB)
    _ = try await store.refresh(id: subID)
    let initialSubs = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    let initialLocal = initialSubs.first { ($0["id"] as? String) == subID }
    let nodeIDs = (initialLocal?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    XCTAssertEqual(nodeIDs.count, 2)
    let chainedSubID = try await store.registerProfiles(chainedProfile)
    _ = try await store.refresh(id: chainedSubID)
    let afterChainedSubs = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    let afterChainedNodes = (afterChainedSubs.first { ($0["id"] as? String) == chainedSubID }?["nodes"] as? [[String: Any]] ?? [])
      .compactMap { $0["id"] as? String }
    let chainedNodeID = try XCTUnwrap(afterChainedNodes.first { !nodeIDs.contains($0) })
    try store.commitSelection(nodeID: nodeIDs[0])
    // Legacy v1 (no policy) produces schemaVersion == 1.
    let v1Data = try await model.makePlan(nodeID: nodeIDs[0])
    let v1Decoded = try TunnelPlanEnvelope(payload: v1Data, digest: Data(SHA256.hash(data: v1Data))).validatedPlan(budget: .ios)
    XCTAssertEqual(v1Decoded.schemaVersion, 1)
    XCTAssertNil(v1Decoded.policy)
    // Active policy produces schemaVersion == 2 with Keychain secretRef and own IP preference.
    _ = try await store.setNodeIPPreference(nodeID: nodeIDs[0], preference: "ipv4")
    _ = try await store.setNodeIPPreference(nodeID: nodeIDs[1], preference: "ipv6")
    let profID = try store.routing.create(#"{"Name":"IosV2","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    _ = try store.routing.assign(subscriptionID: subID, profileID: profID)
    _ = try store.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-fixed", domains: ["domain:ios-v2.example.invalid"], ips: [],
                target: .server(PolicyServerRef(subscriptionId: subID, nodeId: nodeIDs[1]))),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )
    let v2Data = try await model.makePlan(nodeID: nodeIDs[0])
    let v2Decoded = try TunnelPlanEnvelope(payload: v2Data, digest: Data(SHA256.hash(data: v2Data))).validatedPlan(budget: .ios)
    XCTAssertEqual(v2Decoded.schemaVersion, 2)
    XCTAssertEqual(v2Decoded.policy?.servers.count, 1)
    XCTAssertEqual(v2Decoded.policy?.servers[0].preferredIP, "ipv6")
    // Chained policy node rejection (apply directly to routing store to verify host makePlan gate).
    try store.routing.applyPolicyState(
      groups: [],
      profilePolicies: [profID: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-chained", domains: ["domain:chained.example.invalid"], ips: [],
                target: .server(PolicyServerRef(subscriptionId: chainedSubID, nodeId: chainedNodeID))),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ])],
      bindings: [],
      revision: store.coordinatedRevision + 1
    )
    do {
      _ = try await model.makePlan(nodeID: nodeIDs[0])
      XCTFail("makePlan accepted chained policy node")
    } catch {}
    // Hidden / missing policy node rejection: reference a remote subscription node after hiding it.
    let feedServer = try IOSAssetFixtureServer { _ in .data(Data((vlessA + "\n" + vlessB).utf8)) }
    defer { feedServer.stop() }
    let remoteSub = try store.register(urlText: "http://127.0.0.1:\(feedServer.port)/pr30-hidden")
    var op = try await store.refresh(id: remoteSub)
    for _ in 0..<6 { guard let c = op.warning?.challenge else { break }; op = try await store.refresh(id: remoteSub, challenge: c) }
    let remoteSubs = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    let remoteSubDict = remoteSubs.first { ($0["id"] as? String) == remoteSub }
    let remoteNodeList = remoteSubDict?["nodes"] as? [[String: Any]] ?? []
    let remoteNodes = remoteNodeList.compactMap { $0["id"] as? String }
    let hiddenCandidate = try XCTUnwrap(remoteNodes.last)
    _ = try store.deleteNodes(ids: [hiddenCandidate], approvedImpact: true) // Provider node becomes hidden!
    try store.routing.applyPolicyState(
      groups: [],
      profilePolicies: [profID: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-hidden", domains: ["domain:hidden.example.invalid"], ips: [],
                target: .server(PolicyServerRef(subscriptionId: remoteSub, nodeId: hiddenCandidate))),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ])],
      bindings: [],
      revision: store.coordinatedRevision + 2
    )
    do {
      _ = try await model.makePlan(nodeID: nodeIDs[0])
      XCTFail("makePlan accepted hidden policy node")
    } catch {}
    // IOSVPNController refuses tampered / oversized (> 64 KiB) plan BEFORE touching saved preferences.
    let vpnCtrl = IOSVPNController()
    do {
      try await vpnCtrl.persist(over64, settings: IOSTunnelSettings(), allowOnDemand: false)
      XCTFail("IOSVPNController.persist accepted > 64 KiB plan")
    } catch {}
  }

  @MainActor
  func testPR30PerEndpointIPPreferencePrimaryBackupAndGroups() async throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr30-ippref-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let primaryData = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "primary.example.invalid"), options: [.sortedKeys])
    let backupData = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "backup.example.invalid", uuid: "11111111-1111-4000-8000-000000000002"), options: [.sortedKeys])
    let fixedPrimaryData = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "fixed-primary.example.invalid", uuid: "11111111-1111-4000-8000-000000000003"), options: [.sortedKeys])
    let fixedBackupData = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "fixed-backup.example.invalid", uuid: "11111111-1111-4000-8000-000000000004"), options: [.sortedKeys])
    let groupV6Data = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "group-v6.example.invalid", uuid: "11111111-1111-4000-8000-000000000005"), options: [.sortedKeys])
    let groupAutoData = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "group-auto.example.invalid", uuid: "11111111-1111-4000-8000-000000000006"), options: [.sortedKeys])

    // Primary RouteModelV2: fixed-primary (slot 0, ipv6) + group 0 (members slot 2 [ipv6] and slot 3 [nil/auto]).
    let primaryRM = try writePR30RouteModelV2([
      "version": 2,
      "rules": [
        ["id": "r-fixed-primary", "target": ["kind": "server", "slot": 0],
         "domains": ["domain:fp.example.invalid"], "ips": [String](),
         "origin": ["kind": "custom", "index": 0]],
        ["id": "r-group", "target": ["kind": "group", "slot": 0],
         "domains": ["domain:grp.example.invalid"], "ips": [String](),
         "origin": ["kind": "custom", "index": 1]],
      ],
      "dnsServers": ["1.1.1.1"],
      "fallbackAction": "proxy",
      "domainStrategy": "IPIfNonMatch",
    ], container: tmpDir)
    // Backup RouteModelV2 (compiled into elarniRuleSets.sets[0]): fixed-backup (slot 1, ipv6) + same group 0.
    let backupRM = try writePR30RouteModelV2([
      "version": 2,
      "rules": [
        ["id": "r-fixed-backup", "target": ["kind": "server", "slot": 1],
         "domains": ["domain:fb.example.invalid"], "ips": [String](),
         "origin": ["kind": "custom", "index": 0]],
        ["id": "r-group", "target": ["kind": "group", "slot": 0],
         "domains": ["domain:grp.example.invalid"], "ips": [String](),
         "origin": ["kind": "custom", "index": 1]],
      ],
      "dnsServers": ["1.1.1.1"],
      "fallbackAction": "proxy",
      "domainStrategy": "IPIfNonMatch",
    ], container: tmpDir)

    var settings = TunnelRuntimeSettings.defaults
    settings.profilePreferredIP = "ipv4" // Primary is strictly IPv4!
    let ipFailover = TunnelFailover(
      servers: ["srv.backup"],
      targets: ["https://cp.cloudflare.com/generate_204"],
      members: [TunnelFailover.Member(
        routingRevision: backupRM.name, routingDigest: backupRM.digest,
        assetRevision: nil, preferredIP: "ipv6", sameGeofiles: true, routingVersion: 2
      )]
    )
    let ipServers: [TunnelPolicyRouting.Server] = [
      .init(slot: 0, secretRef: "srv.fixedPrimary", preferredIP: "ipv6"),
      .init(slot: 1, secretRef: "srv.fixedBackup", preferredIP: "ipv6"),
      .init(slot: 2, secretRef: "srv.groupV6", preferredIP: "ipv6"),
      .init(slot: 3, secretRef: "srv.groupAuto", preferredIP: nil),
    ]
    let ipGroups: [TunnelPolicyRouting.Group] = [.init(slot: 0, strategy: "select", members: [2, 3], selected: 0)]
    let ipCatalogDigest = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 11, primarySecretRef: "srv.primary", primaryRoutingDigest: primaryRM.digest,
      failover: ipFailover, servers: ipServers, groups: ipGroups
    )
    let plan = TunnelPlan(
      schemaVersion: 2, secretRef: "srv.primary", socksPort: 10890, mtu: 1500,
      dnsServers: ["198.18.0.1", "2001:2::1"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayProfile, fallbackAction: .proxy,
      routingRevision: primaryRM.name, routingDigest: primaryRM.digest, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: settings,
      failover: ipFailover,
      policy: TunnelPolicyRouting(
        version: 1, revision: 11, catalogDigest: ipCatalogDigest,
        servers: ipServers,
        groups: ipGroups
      )
    )

    final class LookupRecorder: @unchecked Sendable {
      let lock = NSLock()
      var askedByHost: [String: [String]] = [:]
      func record(_ host: String, _ pref: String) {
        lock.withLock { askedByHost[host, default: []].append(pref) }
      }
      func snapshot() -> [String: [String]] { lock.withLock { askedByHost } }
    }
    let recorder = LookupRecorder()
    let core = NativeXrayCore()
    core.routingContainer = { tmpDir }
    core.lookup = { host, pref in
      recorder.record(host, pref)
      switch host {
      case "primary.example.invalid": return ["198.51.100.10", "2001:db8::10"]
      case "backup.example.invalid": return ["198.51.100.11", "2001:db8::11"]
      case "fixed-primary.example.invalid": return ["198.51.100.20", "2001:db8::20"]
      case "fixed-backup.example.invalid": return ["198.51.100.21", "2001:db8::21"]
      case "group-v6.example.invalid": return ["198.51.100.30", "2001:db8::30"]
      case "group-auto.example.invalid": return ["2001:db8::31"]
      default: throw NativeAdapterError.resolutionFailed
      }
    }

    var primarySecret = SecretValue(bytes: primaryData)
    let prepared = try await core.prepare(
      plan: plan, endpoint: &primarySecret,
      servers: [
        "srv.backup": SecretValue(bytes: backupData),
        "srv.fixedPrimary": SecretValue(bytes: fixedPrimaryData),
        "srv.fixedBackup": SecretValue(bytes: fixedBackupData),
        "srv.groupV6": SecretValue(bytes: groupV6Data),
        "srv.groupAuto": SecretValue(bytes: groupAutoData),
      ],
      inboundCredentials: nil, attempt: ProviderBoundaryEvidence.reset()
    )
    let askedByHost = recorder.snapshot()
    // Primary resolved IPv4; primary policyFixed, backup elarniRuleSets policyFixed, backup candidate,
    // and IPv6 group member ALL resolved IPv6; automatic group member did NOT inherit primary's IPv4!
    let debugInfo = "asked=\(askedByHost) outcomes=\(prepared.pathOutcomes.map { "\($0.host):\($0.ownerKind):\($0.status):\($0.resolvedAddress ?? "nil"):ds=\($0.domainStrategy)" })"
    XCTAssertEqual(askedByHost["primary.example.invalid"], ["ipv4"], debugInfo)
    XCTAssertEqual(askedByHost["fixed-primary.example.invalid"], ["ipv6"], debugInfo)
    XCTAssertEqual(askedByHost["fixed-backup.example.invalid"], ["ipv6"], debugInfo)
    XCTAssertEqual(askedByHost["backup.example.invalid"], ["ipv6"], debugInfo)
    XCTAssertEqual(askedByHost["group-v6.example.invalid"], ["ipv6"], debugInfo)
    XCTAssertEqual(askedByHost["group-auto.example.invalid"], ["automatic"], debugInfo)

    let outcomeByHost = Dictionary(uniqueKeysWithValues: prepared.pathOutcomes.map { ($0.host, $0) })
    XCTAssertEqual(outcomeByHost["primary.example.invalid"]?.resolvedAddress, "198.51.100.10", debugInfo)
    XCTAssertEqual(outcomeByHost["fixed-primary.example.invalid"]?.resolvedAddress, "2001:db8::20", debugInfo)
    XCTAssertEqual(outcomeByHost["fixed-backup.example.invalid"]?.resolvedAddress, "2001:db8::21", debugInfo)
    XCTAssertEqual(outcomeByHost["backup.example.invalid"]?.resolvedAddress, "2001:db8::11", debugInfo)
    XCTAssertEqual(outcomeByHost["group-v6.example.invalid"]?.resolvedAddress, "2001:db8::30", debugInfo)
    XCTAssertEqual(outcomeByHost["group-auto.example.invalid"]?.resolvedAddress, "2001:db8::31", debugInfo)
  }

  @MainActor
  func testPR30F2ReadinessSharedIPComparisonF3RetryAndRollback() async throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr30-f2f3-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let primaryData = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "primary.example.invalid"), options: [.sortedKeys])
    let backupData = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "backup.example.invalid", uuid: "11111111-1111-4000-8000-000000000002"), options: [.sortedKeys])
    let member0Data = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "m0.example.invalid", uuid: "11111111-1111-4000-8000-000000000003"), options: [.sortedKeys])
    let member1Data = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "m1.example.invalid", uuid: "11111111-1111-4000-8000-000000000004"), options: [.sortedKeys])

    let rm = try writePR30RouteModelV2([
      "version": 2,
      "rules": [
        ["id": "r-grp", "target": ["kind": "group", "slot": 0],
         "domains": ["domain:policy.example.invalid"], "ips": [String](),
         "origin": ["kind": "custom", "index": 0]],
      ],
      "dnsServers": ["1.1.1.1"],
      "fallbackAction": "proxy",
      "domainStrategy": "IPIfNonMatch",
    ], container: tmpDir)
    let f2Servers: [TunnelPolicyRouting.Server] = [
      .init(slot: 0, secretRef: "srv.m0", preferredIP: "ipv4"),
      .init(slot: 1, secretRef: "srv.m1", preferredIP: "ipv4"),
    ]
    let f2Groups: [TunnelPolicyRouting.Group] = [.init(slot: 0, strategy: "select", members: [0, 1], selected: 0)]
    let noRecoveryDigest = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 12, primarySecretRef: "srv.primary", primaryRoutingDigest: rm.digest,
      failover: nil, servers: f2Servers, groups: f2Groups
    )
    let policy = TunnelPolicyRouting(
      version: 1, revision: 12, catalogDigest: noRecoveryDigest,
      servers: f2Servers,
      groups: f2Groups
    )
    let planNoRecovery = TunnelPlan(
      schemaVersion: 2, secretRef: "srv.primary", socksPort: 10890, mtu: 1500,
      dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayProfile, fallbackAction: .proxy,
      routingRevision: rm.name, routingDigest: rm.digest, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: .defaults, failover: nil, policy: policy
    )

    // 1. F2 Readiness: dead default primary MUST fail closed even when both policy group members are healthy!
    let f2Core = NativeXrayCore()
    f2Core.routingContainer = { tmpDir }
    f2Core.lookup = { host, _ in
      if host == "primary.example.invalid" { throw NativeAdapterError.resolutionFailed }
      return ["203.0.113.10"]
    }
    var pSecret1 = SecretValue(bytes: primaryData)
    do {
      _ = try await f2Core.prepare(
        plan: planNoRecovery, endpoint: &pSecret1,
        servers: ["srv.m0": SecretValue(bytes: member0Data), "srv.m1": SecretValue(bytes: member1Data)],
        inboundCredentials: nil, attempt: ProviderBoundaryEvidence.reset()
      )
      XCTFail("F2 readiness allowed healthy policy servers to mask a dead default proxy")
    } catch NativeAdapterError.resolutionFailed {}

    // 1b. F2 Readiness with a compatible surviving Recovery backup promotes selectedRecoveryTag.
    let recoveryFailover = TunnelFailover(
      servers: ["srv.backup"], targets: ["https://cp.cloudflare.com/generate_204"],
      members: [TunnelFailover.Member(
        routingRevision: rm.name, routingDigest: rm.digest, assetRevision: nil,
        preferredIP: nil, sameGeofiles: true, routingVersion: 2
      )]
    )
    let withRecoveryDigest = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 12, primarySecretRef: "srv.primary", primaryRoutingDigest: rm.digest,
      failover: recoveryFailover, servers: f2Servers, groups: f2Groups
    )
    var planWithRecovery = planNoRecovery
    planWithRecovery.failover = recoveryFailover
    planWithRecovery.policy = TunnelPolicyRouting(
      version: 1, revision: 12, catalogDigest: withRecoveryDigest,
      servers: f2Servers, groups: f2Groups
    )
    var pSecret2 = SecretValue(bytes: primaryData)
    let recoveredDefault = try await f2Core.prepare(
      plan: planWithRecovery, endpoint: &pSecret2,
      servers: [
        "srv.backup": SecretValue(bytes: backupData),
        "srv.m0": SecretValue(bytes: member0Data),
        "srv.m1": SecretValue(bytes: member1Data),
      ],
      inboundCredentials: nil, attempt: ProviderBoundaryEvidence.reset()
    )
    XCTAssertEqual(recoveredDefault.readiness?.defaultReady, true)
    XCTAssertEqual(recoveredDefault.readiness?.primaryUsable, false)
    XCTAssertNotNil(recoveredDefault.readiness?.selectedRecoveryTag)

    // 2. Shared IP + changed per-member availability under IDENTICAL exclusion union + F3 stable-network retry!
    final class RetryFixtureState: @unchecked Sendable {
      let lock = NSLock()
      var m1Resolved = false
      var attempts = 0
      var recovered: PreparedXray?
    }
    let state = RetryFixtureState()
    let sharedCore = NativeXrayCore()
    sharedCore.routingContainer = { tmpDir }
    sharedCore.lookup = { host, _ in
      let allowM1 = state.lock.withLock { state.m1Resolved }
      if host == "m1.example.invalid", !allowM1 { throw NativeAdapterError.resolutionFailed }
      return ["203.0.113.10"] // ALL endpoints share the exact same IP!
    }
    var pSecret3 = SecretValue(bytes: primaryData)
    let run1 = try await sharedCore.prepare(
      plan: planNoRecovery, endpoint: &pSecret3,
      servers: ["srv.m0": SecretValue(bytes: member0Data), "srv.m1": SecretValue(bytes: member1Data)],
      inboundCredentials: nil, attempt: ProviderBoundaryEvidence.reset()
    )
    XCTAssertEqual(run1.addresses, ["203.0.113.10"])
    XCTAssertTrue(run1.hasRetryableOptionalEndpoints)
    let manifest1 = try XCTUnwrap(JSONSerialization.jsonObject(with: try XCTUnwrap(run1.policyManifest)) as? [String: Any])
    let groups1 = manifest1["groups"] as? [[String: Any]] ?? []
    let members1 = groups1.first?["members"] as? [[String: Any]] ?? []
    XCTAssertEqual(members1.count, 2)
    XCTAssertEqual(members1[1]["prepared"] as? Bool, false)

    // Drive F3 EndpointRetryCoordinator on a STABLE network (no network move!):
    // attempt 1 throws an error (defer releases inFlight -> no wedge), attempt 2 resolves m1 to SAME shared IP!
    struct SyntheticBoom: Error {}
    let retryCoord = EndpointRetryCoordinator(backoffSeconds: [0.005, 0.005]) { _ in
      try await Task.sleep(for: .milliseconds(2))
    }
    let doneExp = expectation(description: "F3 retry recovered m1 on stable network")
    let ctx = EndpointRetryCoordinator.Context(generation: 1, session: 0, planDigest: "stable", pathToken: 42)
    retryCoord.arm(context: ctx, unresolvedPaths: run1.retryableOptionalPaths) { _ in
      let n = state.lock.withLock { state.attempts += 1; return state.attempts }
      if n == 1 { throw SyntheticBoom() }
      state.lock.withLock { state.m1Resolved = true }
      var s = SecretValue(bytes: primaryData)
      let next = try await sharedCore.prepare(
        plan: planNoRecovery, endpoint: &s,
        servers: ["srv.m0": SecretValue(bytes: member0Data), "srv.m1": SecretValue(bytes: member1Data)],
        inboundCredentials: nil, attempt: ProviderBoundaryEvidence.reset()
      )
      state.lock.withLock { state.recovered = next }
      doneExp.fulfill()
      return next.hasRetryableOptionalEndpoints ? .stillUnresolved(ctx, next.retryableOptionalPaths) : .resolved
    }
    await fulfillment(of: [doneExp], timeout: 5)
    for _ in 0..<20 where retryCoord.isArmed || retryCoord.isInFlight {
      try await Task.sleep(for: .milliseconds(2))
    }
    XCTAssertFalse(retryCoord.isArmed)
    XCTAssertFalse(retryCoord.isInFlight)
    let run2 = try XCTUnwrap(state.lock.withLock { state.recovered })
    // Exclusion union is IDENTICAL (["203.0.113.10"]), yet preparationMatches MUST be false!
    XCTAssertEqual(run1.addresses, run2.addresses)
    XCTAssertFalse(run1.preparationMatches(run2))
    XCTAssertNotEqual(run1.preparationDigest, run2.preparationDigest)
    XCTAssertFalse(run2.hasRetryableOptionalEndpoints)
    let manifest2 = try XCTUnwrap(JSONSerialization.jsonObject(with: try XCTUnwrap(run2.policyManifest)) as? [String: Any])
    let groups2 = manifest2["groups"] as? [[String: Any]] ?? []
    let members2 = groups2.first?["members"] as? [[String: Any]] ?? []
    XCTAssertEqual(members2.count, 2)
    XCTAssertEqual(members2[1]["prepared"] as? Bool, true)

    // 3. Host exclusion rollback/rejection guard: never expand /32 or /128 exclusions into subnets.
    XCTAssertThrowsError(try TunnelSettingsFactory.make(plan: planNoRecovery, excludedEndpointAddresses: ["203.0.113.0/24"]))
    XCTAssertThrowsError(try TunnelSettingsFactory.make(plan: planNoRecovery, excludedEndpointAddresses: ["2001:db8::/64"]))
    let cleanSettings = try TunnelSettingsFactory.make(plan: planNoRecovery, excludedEndpointAddresses: run2.addresses)
    let v4Excluded = (cleanSettings.ipv4Settings?.excludedRoutes ?? []).filter { $0.destinationAddress == "203.0.113.10" }
    XCTAssertEqual(v4Excluded.count, 1)
    XCTAssertEqual(v4Excluded[0].destinationSubnetMask, "255.255.255.255")
  }

  // MARK: - PR 30 Round 1 Review Regression Tests (Findings #1–#9)

  @MainActor
  func testPR30Round1Findings1_2_6_7_SchemaProcessRulesDesktopLimitsAndCatalogDigest() async throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr30-r1-1267-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let rm = try writePR30RouteModelV2([
      "version": 2,
      "rules": [
        ["id": "r-fixed", "target": ["kind": "server", "slot": 0],
         "domains": ["domain:r1.example.invalid"], "ips": [String](),
         "origin": ["kind": "custom", "index": 0]],
      ],
      "dnsServers": ["1.1.1.1"],
      "fallbackAction": "proxy",
      "domainStrategy": "IPIfNonMatch",
    ], container: tmpDir)

    let primaryData = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "198.51.100.1"), options: [.sortedKeys])
    let policyData = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "198.51.100.2", uuid: "11111111-1111-4000-8000-000000000002"), options: [.sortedKeys])
    let policyDigest = SHA256.hash(data: policyData).map { String(format: "%02x", $0) }.joined()
    let srv = TunnelPolicyRouting.Server(slot: 0, secretRef: "srv.p0", preferredIP: "ipv4", configDigest: policyDigest)
    let validCatDigest = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 5, primarySecretRef: "srv.primary", primaryRoutingDigest: rm.digest,
      failover: nil, servers: [srv], groups: []
    )
    let validPlan = TunnelPlan(
      schemaVersion: 2, secretRef: "srv.primary", socksPort: 10890, mtu: 1500,
      dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayProfile, fallbackAction: .proxy,
      routingRevision: rm.name, routingDigest: rm.digest, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: .defaults, failover: nil,
      policy: TunnelPolicyRouting(version: 1, revision: 5, catalogDigest: validCatDigest, servers: [srv], groups: [])
    )

    // Finding #1: macOS v2 plan settings (both stripped and connectionPlanSettings-rewritten) pass `.desktop`,
    // reject actual unknown keys on `.desktop` & `.ios`, and reject desktop manager keys on `.ios`.
    let baseData = try JSONEncoder().encode(validPlan)
    var macPlanObj = try XCTUnwrap(JSONSerialization.jsonObject(with: baseData) as? [String: Any])
    var macSettings = (macPlanObj["settings"] as? [String: Any]) ?? [:]
    macSettings["disconnectOnSleep"] = false
    macSettings["enforceRoutes"] = false
    macSettings["includeAllNetworks"] = true
    macSettings["onDemandEnabled"] = true
    macSettings["socksPort"] = 10890
    macPlanObj["settings"] = macSettings
    let macPlanData = try JSONSerialization.data(withJSONObject: macPlanObj, options: [.sortedKeys])
    let decodedMac = try TunnelPlanEnvelope(payload: macPlanData, digest: Data(SHA256.hash(data: macPlanData)))
      .validatedPlan(budget: .desktop)
    XCTAssertEqual(decodedMac.schemaVersion, 2)
    XCTAssertThrowsError(try TunnelPlanEnvelope(payload: macPlanData, digest: Data(SHA256.hash(data: macPlanData)))
      .validatedPlan(budget: .ios))
    macSettings["unknownMacKey"] = "bad"
    macPlanObj["settings"] = macSettings
    let badMacData = try JSONSerialization.data(withJSONObject: macPlanObj, options: [.sortedKeys])
    XCTAssertThrowsError(try TunnelPlanEnvelope(payload: badMacData, digest: Data(SHA256.hash(data: badMacData)))
      .validatedPlan(budget: .desktop))

    // Finding #7: syntactically valid all-zero or mutated catalogDigest MUST reject with staleDigest
    // in BOTH TunnelPlanEnvelope.validatedPlan AND NativeXrayCore.prepare.
    for staleDigest in [String(repeating: "0", count: 64), String(repeating: "e", count: 64)] {
      var stalePlan = validPlan
      stalePlan.policy = TunnelPolicyRouting(version: 1, revision: 5, catalogDigest: staleDigest, servers: [srv], groups: [])
      let staleBytes = try JSONEncoder().encode(stalePlan)
      do {
        _ = try TunnelPlanEnvelope(payload: staleBytes, digest: Data(SHA256.hash(data: staleBytes))).validatedPlan(budget: .ios)
        XCTFail("stale catalogDigest \(staleDigest) passed envelope validation")
      } catch TunnelPlanError.staleDigest {}
      let core = NativeXrayCore()
      core.routingContainer = { tmpDir }
      var primarySecret = SecretValue(bytes: primaryData)
      do {
        _ = try await core.prepare(
          plan: stalePlan, endpoint: &primarySecret,
          servers: ["srv.p0": SecretValue(bytes: policyData)],
          inboundCredentials: nil, attempt: ProviderBoundaryEvidence.reset()
        )
        XCTFail("stale catalogDigest \(staleDigest) passed NativeXrayCore.prepare")
      } catch TunnelPlanError.staleDigest {}
    }

    // Finding #6: Desktop limits align with Rust & Plan §2.2 (64 servers, 24 groups, 16 members, 256 endpoints).
    let desktop = TunnelPolicyBudget.desktop
    XCTAssertEqual(desktop.maxAdditionalPolicyServers, 64)
    XCTAssertEqual(desktop.maxReachableGroups, 24)
    XCTAssertEqual(desktop.maxMembersPerGroup, 16)
    let servers64 = (0..<64).map { TunnelPolicyRouting.Server(slot: UInt32($0), secretRef: "d.\($0)") }
    let groups24 = (0..<24).map { TunnelPolicyRouting.Group(slot: UInt32($0), strategy: "fallback", members: Array(0..<16).map(UInt32.init)) }
    let dig64 = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 1, primarySecretRef: "primary", primaryRoutingDigest: rm.digest,
      failover: nil, servers: servers64, groups: groups24
    )
    try TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: dig64, servers: servers64, groups: groups24)
      .validate(primarySecretRef: "primary", primaryRoutingDigest: rm.digest, failover: nil, budget: desktop)
    let servers65 = (0..<65).map { TunnelPolicyRouting.Server(slot: UInt32($0), secretRef: "d.\($0)") }
    XCTAssertThrowsError(try TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: dig64, servers: servers65, groups: [])
      .validate(primarySecretRef: "primary", budget: desktop))
    let groups25 = (0..<25).map { TunnelPolicyRouting.Group(slot: UInt32($0), strategy: "fallback", members: [0]) }
    XCTAssertThrowsError(try TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: dig64, servers: servers64, groups: groups25)
      .validate(primarySecretRef: "primary", budget: desktop))

    // Finding #2: iOS rejects process rules (both array-valued AND string-valued, and case-folded keys)
    // across mixed policy primary + legacy backup (NO routing revision) in BOTH NativeXrayCore AND IOSAppModel.
    let processVariants: [(label: String, rule: [String: Any])] = [
      ("array", ["type": "field", "process": ["foo"], "outboundTag": "direct"]),
      ("string", ["type": "field", "process": "bar", "outboundTag": "direct"]),
      ("case-folded", ["type": "field", "Process": "baz", "outboundTag": "direct"]),
    ]
    for variant in processVariants {
      var backupObj = makePR30VlessProfile(host: "198.51.100.9", uuid: "11111111-1111-4000-8000-000000000009")
      backupObj["routing"] = ["rules": [variant.rule]]
      let backupData = try JSONSerialization.data(withJSONObject: backupObj, options: [.sortedKeys])
      // 2a. Extension NativeXrayCore.prepare rejects legacy backup without routing revision carrying process rules.
      let mixedFailover = TunnelFailover(
        servers: ["srv.legacyBackup"],
        targets: ["https://cp.cloudflare.com/generate_204"],
        members: [TunnelFailover.Member(routingRevision: nil, routingDigest: nil, assetRevision: nil, preferredIP: nil, sameGeofiles: true, routingVersion: 1)]
      )
      let mixedDigest = try TunnelPolicyRouting.canonicalCatalogDigest(
        revision: 5, primarySecretRef: "srv.primary", primaryRoutingDigest: rm.digest,
        failover: mixedFailover, servers: [srv], groups: []
      )
      let mixedPlan = TunnelPlan(
        schemaVersion: 2, secretRef: "srv.primary", socksPort: 10890, mtu: 1500,
        dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:],
        outboundFormat: .xrayProfile, fallbackAction: .proxy,
        routingRevision: rm.name, routingDigest: rm.digest, assetRevision: nil,
        backend: .nativeTun2Proxy, settings: .defaults, failover: mixedFailover,
        policy: TunnelPolicyRouting(version: 1, revision: 5, catalogDigest: mixedDigest, servers: [srv], groups: [])
      )
      let core = NativeXrayCore()
      core.routingContainer = { tmpDir }
      core.policyBudget = .ios
      var primarySecret = SecretValue(bytes: primaryData)
      do {
        _ = try await core.prepare(
          plan: mixedPlan, endpoint: &primarySecret,
          servers: ["srv.p0": SecretValue(bytes: policyData), "srv.legacyBackup": SecretValue(bytes: backupData)],
          inboundCredentials: nil, attempt: ProviderBoundaryEvidence.reset()
        )
        XCTFail("extension accepted iOS process rule (\(variant.label)) on mixed policy + legacy backup")
      } catch TunnelPlanError.invalidBounds {}

      // 2b. Host IOSAppModel.makePlan rejects the same policy primary + legacy backup with process rules.
      let hostDir = tmpDir.appendingPathComponent("host-\(variant.label)")
      let suite = "pr30-proc-\(UUID().uuidString)"
      let defaults = UserDefaults(suiteName: suite)!
      defer { defaults.removePersistentDomain(forName: suite) }
      let model = IOSAppModel(storageDirectory: hostDir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
      await model.start()
      let store = try XCTUnwrap(model.store)
      store.publishRefresh = { [weak store] candidate in
        guard let store else { throw SubscriptionError.invalidState }
        _ = try store.beginPublication(candidate)
        try store.finishPublication(candidate)
      }
      let primaryStr = String(decoding: primaryData, as: UTF8.self)
      let policyStr = String(decoding: policyData, as: UTF8.self)
      let backupStr = String(decoding: backupData, as: UTF8.self)
      let primaryFeed = try IOSAssetFixtureServer { _ in .data(Data(primaryStr.utf8)) }
      defer { primaryFeed.stop() }
      let backupFeed = try IOSAssetFixtureServer { _ in .data(Data(backupStr.utf8)) }
      defer { backupFeed.stop() }
      let localSub = try await store.registerProfiles(policyStr)
      _ = try await store.refresh(id: localSub)
      let primarySub = try store.register(urlText: "http://127.0.0.1:\(primaryFeed.port)/primary")
      var op1 = try await store.refresh(id: primarySub)
      for _ in 0..<6 { guard let c = op1.warning?.challenge else { break }; op1 = try await store.refresh(id: primarySub, challenge: c) }
      let backupSub = try store.register(urlText: "http://127.0.0.1:\(backupFeed.port)/backup")
      // 2b-i. Import/refresh preview rejects process rules immediately on iOS.
      do {
        var op2 = try await store.refresh(id: backupSub)
        for _ in 0..<6 { guard let c = op2.warning?.challenge else { break }; op2 = try await store.refresh(id: backupSub, challenge: c) }
        XCTFail("SubscriptionStore.refresh preview accepted iOS process rule (\(variant.label))")
      } catch IOSAppError.unsupportedProcessRouting {}
      // 2b-ii. Even if a legacy backup with process rules is already persisted in the catalog without a routing
      // revision (bypassing compilePreview), IOSAppModel.makePlan MUST still reject it on iOS.
      let savedPreview = store.compilePreview
      store.compilePreview = nil
      var op2 = try await store.refresh(id: backupSub)
      for _ in 0..<6 { guard let c = op2.warning?.challenge else { break }; op2 = try await store.refresh(id: backupSub, challenge: c) }
      store.compilePreview = savedPreview
      let subs = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
      let pNode = try XCTUnwrap(((subs.first { $0["id"] as? String == primarySub })?["nodes"] as? [[String: Any]])?.first?["id"] as? String)
      let polNode = try XCTUnwrap(((subs.first { $0["id"] as? String == localSub })?["nodes"] as? [[String: Any]])?.first?["id"] as? String)
      let bNode = try XCTUnwrap(((subs.first { $0["id"] as? String == backupSub })?["nodes"] as? [[String: Any]])?.first?["id"] as? String)
      let profID = try store.routing.create(#"{"Name":"PolPrimary","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
      _ = try store.routing.assign(subscriptionID: primarySub, profileID: profID)
      _ = try store.updateRoutingPolicy(
        profileID: profID,
        policy: RoutingPolicyDocument(rules: [
          .builtin(action: "block"),
          .custom(id: "r-fixed", domains: ["domain:p.example.invalid"], ips: [],
                  target: .server(PolicyServerRef(subscriptionId: localSub, nodeId: polNode))),
          .builtin(action: "proxy"),
          .builtin(action: "direct"),
        ]),
        expectedRevision: store.coordinatedRevision
      )
      let autoCfg = AutomationConfiguration(
        enabled: true,
        policy: .orderedFallback,
        subscriptionID: primarySub,
        nodeIDs: [pNode, bNode],
        targets: [.init(id: "t1", url: "https://a.invalid/204", expectedStatus: 204, expectedBody: "")]
      )
      var strictSettings = model.settings
      strictSettings.includeAllNetworks = true
      strictSettings.excludedRoutes = []
      strictSettings.includedRoutes = ["0.0.0.0/0", "::/0"]
      do {
        _ = try await model.makePlan(nodeID: pNode, automation: autoCfg, settings: strictSettings)
        XCTFail("IOSAppModel.makePlan accepted iOS process rule (\(variant.label)) on mixed policy primary + legacy backup")
      } catch IOSAppError.unsupportedProcessRouting {}
    }
  }

  @MainActor
  func testPR30Round1Findings8_9_IncrementalBudgetAndExplicitDNSDenials() async throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr30-r1-89-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    // Finding #8: Incremental Keychain input loader enforces 768 KiB cap BEFORE reading remaining secrets.
    final class CountingKeychain: KeychainSecretStore, @unchecked Sendable {
      let lock = NSLock()
      let items: [String: Data]
      var resolved: [String] = []
      var found: [String] = []
      init(items: [String: Data]) { self.items = items }
      func resolve(secretRef: String, attempt: ProviderBoundaryAttempt) throws -> SecretValue {
        lock.withLock { resolved.append(secretRef) }
        guard let data = items[secretRef] else { throw KeychainError.invalidSecret }
        return SecretValue(bytes: data)
      }
      func find(secretRef: String) -> SecretValue? {
        lock.withLock { found.append(secretRef) }
        return items[secretRef].map { SecretValue(bytes: $0) }
      }
    }
    let rmSmall = try writePR30RouteModelV2([
      "version": 2, "rules": [[String: Any]](), "dnsServers": ["1.1.1.1"],
      "fallbackAction": "proxy", "domainStrategy": "IPIfNonMatch",
    ], container: tmpDir)
    let budgetServers: [TunnelPolicyRouting.Server] = [
      .init(slot: 0, secretRef: "srv.p0"),
      .init(slot: 1, secretRef: "srv.p1"),
      .init(slot: 2, secretRef: "srv.p2"),
    ]
    let budgetFailover = TunnelFailover(servers: ["srv.b0"], targets: ["https://cp.cloudflare.com/generate_204"])
    let budgetCatDig = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 1, primarySecretRef: "srv.primary", primaryRoutingDigest: rmSmall.digest,
      failover: budgetFailover, servers: budgetServers, groups: []
    )
    let budgetPlan = TunnelPlan(
      schemaVersion: 2, secretRef: "srv.primary", socksPort: 10890, mtu: 1500,
      dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayProfile, fallbackAction: .proxy,
      routingRevision: rmSmall.name, routingDigest: rmSmall.digest, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: .defaults, failover: budgetFailover,
      policy: TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: budgetCatDig, servers: budgetServers, groups: [])
    )
    let counting = CountingKeychain(items: [
      "srv.primary": Data(repeating: 0x41, count: 350 * 1024),
      "srv.p0": Data(repeating: 0x42, count: 350 * 1024),
      "srv.p1": Data(repeating: 0x43, count: 150 * 1024), // cumulative 850 KiB > 768 KiB
      "srv.p2": Data(repeating: 0x44, count: 10 * 1024),
      "srv.b0": Data(repeating: 0x45, count: 10 * 1024),
    ])
    do {
      _ = try await TunnelPlanInputLoader.load(
        plan: budgetPlan, secretStore: counting, attempt: ProviderBoundaryEvidence.reset(),
        budget: .ios, routingContainer: { tmpDir }
      )
      XCTFail("incremental loader did not reject exceeding 768 KiB cap")
    } catch TunnelPlanError.budgetExceeded("inputBytes") {}
    XCTAssertEqual(counting.lock.withLock { counting.resolved }, ["srv.primary", "srv.p0", "srv.p1"])
    XCTAssertEqual(counting.lock.withLock { counting.found }, [])

    // R2 #8: Optional backup overflow clears the overflowing backup and stops reading subsequent backups.
    let optFailover = TunnelFailover(servers: ["srv.b0", "srv.b1"], targets: ["https://cp.cloudflare.com/generate_204"])
    let optCatDig = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 2, primarySecretRef: "srv.primary", primaryRoutingDigest: rmSmall.digest,
      failover: optFailover, servers: [], groups: []
    )
    let optPlan = TunnelPlan(
      schemaVersion: 2, secretRef: "srv.primary", socksPort: 10890, mtu: 1500,
      dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayProfile, fallbackAction: .proxy,
      routingRevision: rmSmall.name, routingDigest: rmSmall.digest, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: .defaults, failover: optFailover,
      policy: TunnelPolicyRouting(version: 1, revision: 2, catalogDigest: optCatDig, servers: [], groups: [])
    )
    let optCounting = CountingKeychain(items: [
      "srv.primary": Data(repeating: 0x41, count: 500 * 1024),
      "srv.b0": Data(repeating: 0x45, count: 300 * 1024), // 500 + 300 = 800 KiB > 768 KiB
      "srv.b1": Data(repeating: 0x46, count: 10 * 1024),  // MUST NOT be read after b0 overflows
    ])
    var optLoaded = try await TunnelPlanInputLoader.load(
      plan: optPlan, secretStore: optCounting, attempt: ProviderBoundaryEvidence.reset(),
      budget: .ios, routingContainer: { tmpDir }
    )
    defer { optLoaded.clear() }
    XCTAssertEqual(optCounting.lock.withLock { optCounting.found }, ["srv.b0"],
                   "loader continued reading subsequent optional backups after budget overflow")
    XCTAssertNil(optLoaded.servers["srv.b0"])
    XCTAssertNil(optLoaded.servers["srv.b1"])

    // R2 #9: Production resolver classifiers distinguish explicit DNS denials (SDK constants) from transient failures.
    for (domain, code) in [
      (CFIndex(kCFStreamErrorDomainNetDB), Int32(HOST_NOT_FOUND)),
      (CFIndex(kCFStreamErrorDomainNetDB), Int32(NO_DATA)),
      (CFIndex(kCFStreamErrorDomainNetDB), Int32(EAI_NODATA)),
      (CFIndex(kCFStreamErrorDomainNetServices), Int32(kDNSServiceErr_NoSuchName)),
      (CFIndex(kCFStreamErrorDomainNetServices), Int32(kDNSServiceErr_NoSuchRecord)),
      (CFIndex(kCFStreamErrorDomainNetServices), Int32(kDNSServiceErr_Refused)),
      (CFIndex(kCFStreamErrorDomainNetServices), Int32(kDNSServiceErr_PolicyDenied)),
    ] {
      if case .dnsDenied = SystemEndpointResolver.classifyResolutionError(domain: domain, code: code) {
        // expected
      } else {
        XCTFail("expected dnsDenied for domain=\(domain) code=\(code)")
      }
    }
    for (domain, code) in [
      (CFIndex(kCFStreamErrorDomainNetDB), Int32(TRY_AGAIN)),
      // CFHost gives this one too when it reaches no resolver.
      (CFIndex(kCFStreamErrorDomainNetDB), Int32(EAI_NONAME)),
      (CFIndex(kCFStreamErrorDomainNetServices), Int32(kDNSServiceErr_Timeout)),
      (CFIndex(kCFStreamErrorDomainNetServices), Int32(kDNSServiceErr_DefunctConnection)),
      (CFIndex(kCFStreamErrorDomainNetServices), Int32(kDNSServiceErr_NameConflict)),
    ] {
      if case .resolutionFailed = SystemEndpointResolver.classifyResolutionError(domain: domain, code: code) {
        // expected
      } else {
        XCTFail("expected retryable resolutionFailed for domain=\(domain) code=\(code)")
      }
    }
    switch SystemEndpointResolver.classifyResolvedAddresses([(AF_INET, "0.0.0.0"), (AF_INET6, "::")], preferredIP: "automatic") {
    case .failure(NativeAdapterError.dnsDenied): break
    default: XCTFail("sinkhole unspecified addresses must classify as dnsDenied")
    }
    switch SystemEndpointResolver.classifyResolvedAddresses([(AF_INET, "203.0.113.10")], preferredIP: "ipv4") {
    case .success(let ips): XCTAssertEqual(ips, ["203.0.113.10"])
    default: XCTFail("valid IPv4 answer failed classification")
    }

    // Finding #9: Explicit DNS denials (static blocked host "#3" AND NativeAdapterError.dnsDenied) stay closed
    // and NEVER enter transient F3 retry, while transient resolutionFailed DOES enter F3 retry.
    var primaryWithBlockedHost = makePR30VlessProfile(host: "primary.example.invalid")
    primaryWithBlockedHost["dns"] = ["hosts": ["blocked-static.example.invalid": "#3"]]
    let primaryData = try JSONSerialization.data(withJSONObject: primaryWithBlockedHost, options: [.sortedKeys])
    let blockedStaticData = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "blocked-static.example.invalid", uuid: "11111111-1111-4000-8000-000000000002"), options: [.sortedKeys])
    let dnsDeniedData = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "denied-lookup.example.invalid", uuid: "11111111-1111-4000-8000-000000000003"), options: [.sortedKeys])
    let transientData = try JSONSerialization.data(withJSONObject: makePR30VlessProfile(host: "transient.example.invalid", uuid: "11111111-1111-4000-8000-000000000004"), options: [.sortedKeys])

    let rmDeny = try writePR30RouteModelV2([
      "version": 2,
      "rules": [
        ["id": "r-blocked", "target": ["kind": "server", "slot": 0],
         "domains": ["domain:blocked.example.invalid"], "ips": [String](),
         "origin": ["kind": "custom", "index": 0]],
        ["id": "r-denied", "target": ["kind": "server", "slot": 1],
         "domains": ["domain:denied.example.invalid"], "ips": [String](),
         "origin": ["kind": "custom", "index": 1]],
        ["id": "r-transient", "target": ["kind": "server", "slot": 2],
         "domains": ["domain:transient.example.invalid"], "ips": [String](),
         "origin": ["kind": "custom", "index": 2]],
      ],
      "dnsServers": ["1.1.1.1"],
      "fallbackAction": "proxy",
      "domainStrategy": "IPIfNonMatch",
    ], container: tmpDir)
    let denyServers: [TunnelPolicyRouting.Server] = [
      .init(slot: 0, secretRef: "srv.blocked", preferredIP: "ipv4"),
      .init(slot: 1, secretRef: "srv.denied", preferredIP: "ipv4"),
      .init(slot: 2, secretRef: "srv.transient", preferredIP: "ipv4"),
    ]
    let denyCatDig = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 3, primarySecretRef: "srv.primary", primaryRoutingDigest: rmDeny.digest,
      failover: nil, servers: denyServers, groups: []
    )
    let denyPlan = TunnelPlan(
      schemaVersion: 2, secretRef: "srv.primary", socksPort: 10890, mtu: 1500,
      dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayProfile, fallbackAction: .proxy,
      routingRevision: rmDeny.name, routingDigest: rmDeny.digest, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: .defaults, failover: nil,
      policy: TunnelPolicyRouting(version: 1, revision: 3, catalogDigest: denyCatDig, servers: denyServers, groups: [])
    )

    final class TransientBox: @unchecked Sendable {
      let lock = NSLock()
      var transientResolved = false
    }
    let box = TransientBox()
    let core = NativeXrayCore()
    core.routingContainer = { tmpDir }
    core.lookup = { host, _ in
      switch host {
      case "primary.example.invalid": return ["203.0.113.10"]
      case "denied-lookup.example.invalid": throw NativeAdapterError.dnsDenied
      case "transient.example.invalid":
        if box.lock.withLock({ box.transientResolved }) { return ["203.0.113.12"] }
        throw NativeAdapterError.resolutionFailed
      default:
        throw NativeAdapterError.resolutionFailed
      }
    }
    var pSecretA = SecretValue(bytes: primaryData)
    let prep1 = try await core.prepare(
      plan: denyPlan, endpoint: &pSecretA,
      servers: [
        "srv.blocked": SecretValue(bytes: blockedStaticData),
        "srv.denied": SecretValue(bytes: dnsDeniedData),
        "srv.transient": SecretValue(bytes: transientData),
      ],
      inboundCredentials: nil, attempt: ProviderBoundaryEvidence.reset()
    )
    // Only the transient endpoint enters F3 retry; static blocked + dnsDenied stay closed with NO retry!
    let outcomes1 = Dictionary(uniqueKeysWithValues: prep1.pathOutcomes.map { ($0.host, $0) })
    XCTAssertEqual(outcomes1["blocked-static.example.invalid"]?.status, "failed")
    XCTAssertEqual(outcomes1["denied-lookup.example.invalid"]?.status, "failed")
    XCTAssertEqual(outcomes1["transient.example.invalid"]?.status, "failed")
    let transientPath = try XCTUnwrap(outcomes1["transient.example.invalid"]?.addressPath)
    XCTAssertEqual(prep1.retryableOptionalPaths, [transientPath])
    XCTAssertTrue(prep1.hasRetryableOptionalEndpoints)

    // Once the transient endpoint resolves, retryableOptionalPaths becomes EMPTY even though
    // blocked-static and denied-lookup are still failed/closed!
    box.lock.withLock { box.transientResolved = true }
    var pSecretB = SecretValue(bytes: primaryData)
    let prep2 = try await core.prepare(
      plan: denyPlan, endpoint: &pSecretB,
      servers: [
        "srv.blocked": SecretValue(bytes: blockedStaticData),
        "srv.denied": SecretValue(bytes: dnsDeniedData),
        "srv.transient": SecretValue(bytes: transientData),
      ],
      inboundCredentials: nil, attempt: ProviderBoundaryEvidence.reset()
    )
    let outcomes2 = Dictionary(uniqueKeysWithValues: prep2.pathOutcomes.map { ($0.host, $0) })
    XCTAssertEqual(outcomes2["blocked-static.example.invalid"]?.status, "failed")
    XCTAssertEqual(outcomes2["denied-lookup.example.invalid"]?.status, "failed")
    XCTAssertEqual(outcomes2["transient.example.invalid"]?.status, "prepared")
    XCTAssertEqual(prep2.retryableOptionalPaths, [])
    XCTAssertFalse(prep2.hasRetryableOptionalEndpoints)
  }

  // MARK: - Provider-Level Fixtures for Findings #3, #4, #5

  private final class PR30MockSecretStore: KeychainSecretStore, @unchecked Sendable {
    let items: [String: Data]
    init(items: [String: Data]) { self.items = items }
    func resolve(secretRef: String, attempt: ProviderBoundaryAttempt) throws -> SecretValue {
      guard let data = items[secretRef] else { throw KeychainError.invalidSecret }
      return SecretValue(bytes: data)
    }
    func find(secretRef: String) -> SecretValue? { items[secretRef].map { SecretValue(bytes: $0) } }
  }

  private final class PR30MockXrayCore: XrayCore, @unchecked Sendable {
    let onPrepare: @Sendable () async throws -> PreparedXray
    let onStart: @Sendable (PreparedXray) async throws -> Void
    let onStop: @Sendable () async throws -> Void
    let onReadPolicyGroups: (@Sendable () async throws -> ProviderPolicySnapshot)?
    let onReloadWithPolicy: (@Sendable (String, Data, String, UInt64) async throws -> ProviderPolicySnapshot)?
    let onFailover: (@Sendable () async -> ProviderFailoverStatus?)?
    let onRestoreFailover: (@Sendable ([Data], String) async throws -> Void)?
    init(
      onPrepare: @escaping @Sendable () async throws -> PreparedXray,
      onStart: @escaping @Sendable (PreparedXray) async throws -> Void = { _ in },
      onStop: @escaping @Sendable () async throws -> Void = {},
      onReadPolicyGroups: (@Sendable () async throws -> ProviderPolicySnapshot)? = nil,
      onReloadWithPolicy: (@Sendable (String, Data, String, UInt64) async throws -> ProviderPolicySnapshot)? = nil,
      onFailover: (@Sendable () async -> ProviderFailoverStatus?)? = nil,
      onRestoreFailover: (@Sendable ([Data], String) async throws -> Void)? = nil
    ) {
      self.onPrepare = onPrepare
      self.onStart = onStart
      self.onStop = onStop
      self.onReadPolicyGroups = onReadPolicyGroups
      self.onReloadWithPolicy = onReloadWithPolicy
      self.onFailover = onFailover
      self.onRestoreFailover = onRestoreFailover
    }
    func prepare(plan: TunnelPlan, endpoint: inout SecretValue, servers: [String: SecretValue],
                 inboundCredentials: InboundCredentials?, attempt: ProviderBoundaryAttempt) async throws -> PreparedXray {
      try await onPrepare()
    }
    func start(_ prepared: PreparedXray, attempt: ProviderBoundaryAttempt) async throws {
      try await onStart(prepared)
    }
    func stop() async throws { try await onStop() }
    func runPolicyCommand(_ method: String, payload: Data) async throws -> ProviderPolicySnapshot {
      if method == "readPolicyGroups", let onReadPolicyGroups { return try await onReadPolicyGroups() }
      throw ProviderPolicyError.code("policy_runtime_unsupported")
    }
    func reloadRoutingWithPolicy(
      configJSON: String,
      policyManifest: Data,
      session: String,
      expectedRevision: UInt64
    ) async throws -> ProviderPolicySnapshot {
      if let onReloadWithPolicy {
        return try await onReloadWithPolicy(configJSON, policyManifest, session, expectedRevision)
      }
      throw ProviderPolicyError.code("restart_needed")
    }
    func runningState() async -> CoreRunningState { .running }
    func metrics() async -> [String: UInt64] { [:] }
    func passesTraffic(url: String, timeout: Int) async -> Bool { true }
    func transfer(url: String, timeout: Int, idleMs: Int?) async -> String { "ok" }
    func failover() async -> ProviderFailoverStatus? {
      if let onFailover { return await onFailover() }
      return nil
    }
    func restoreFailover(_ outbounds: [Data], token: String) async throws {
      if let onRestoreFailover { try await onRestoreFailover(outbounds, token) }
    }
    func socketPathChanged() async -> Bool { true }
    func moveOpenedConnections(shouldRun: @escaping @Sendable () -> Bool) async {}
    #if DEBUG
    func injectExit() {}
    #endif
  }

  private actor PR30AsyncGate {
    private var signaled = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    func open() {
      signaled = true
      let list = waiters
      waiters.removeAll()
      list.forEach { $0.resume() }
    }
    func wait() async {
      if signaled { return }
      await withCheckedContinuation { waiters.append($0) }
    }
  }

  private func makePR30ProviderPlan(tmpDir: URL) throws -> (plan: TunnelPlan, digest: Data) {
    let rm = try writePR30RouteModelV2([
      "version": 2,
      "rules": [
        ["id": "r-p0", "target": ["kind": "server", "slot": 0],
         "domains": ["domain:opt.example.invalid"], "ips": [String](),
         "origin": ["kind": "custom", "index": 0]],
      ],
      "dnsServers": ["1.1.1.1"], "fallbackAction": "proxy", "domainStrategy": "IPIfNonMatch",
    ], container: tmpDir)
    let srv = TunnelPolicyRouting.Server(slot: 0, secretRef: "srv.opt", preferredIP: "ipv4")
    let catDig = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 1, primarySecretRef: "srv.primary", primaryRoutingDigest: rm.digest,
      failover: nil, servers: [srv], groups: []
    )
    let plan = TunnelPlan(
      schemaVersion: 2, secretRef: "srv.primary", socksPort: 10890, mtu: 1500,
      dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayProfile, fallbackAction: .proxy,
      routingRevision: rm.name, routingDigest: rm.digest, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: .defaults, failover: nil,
      policy: TunnelPolicyRouting(version: 1, revision: 1, catalogDigest: catDig, servers: [srv], groups: [])
    )
    let data = try JSONEncoder().encode(plan)
    return (plan, Data(SHA256.hash(data: data)))
  }

  private final class PR30ProviderHarness: @unchecked Sendable {
    let lifecycle = ProviderLifecycleCoordinator()
    let runtime = ProviderLifecycleRuntime()
    let endpointRetry: EndpointRetryCoordinator
    let secretStore: KeychainSecretStore
    let xray: XrayCore
    let routingContainer: () -> URL?
    let lock = NSLock()
    var pathTracker = ProviderPathTracker()
    var activeConfiguration: (TunnelPlan, PreparedXray)?
    var activePlanDigest: Data?
    var coreStops: UInt64 = 0
    var switchCommitted: ProviderLifecycleGeneration?
    var pathCheckScheduledCount = 0
    var monitorLaunchCount = 0
    var sessionCredentials: InboundCredentials? = try? InboundCredentials(data: Data(#"{"username":"u","password":"p"}"#.utf8))
    var engine: ProviderEndpointRetryEngine!
    let onMonitorPaused: (@Sendable () -> Void)?

    /// The IPv4 hosts `settings` takes out of the tunnel's routes, without the limited broadcast of device discovery.
    static func excludedServers(_ settings: NEPacketTunnelNetworkSettings) -> [String] {
      (settings.ipv4Settings?.excludedRoutes ?? [])
        .filter { $0.destinationSubnetMask == "255.255.255.255" && $0.destinationAddress != "255.255.255.255" }
        .map(\.destinationAddress)
    }

    /// `includeAllNetworks` (Strict) or `enforceRoutes`: a server's address changes the tunnel's settings only with one of them.
    init(
      secretStore: KeychainSecretStore,
      xray: XrayCore,
      endpointRetry: EndpointRetryCoordinator,
      routingContainer: @escaping () -> URL?,
      includeAllNetworks: Bool = false,
      enforceRoutes: Bool = false,
      applySettings: @escaping @Sendable (NEPacketTunnelNetworkSettings) async throws -> Void,
      onMonitorPaused: (@Sendable () -> Void)? = nil
    ) {
      self.secretStore = secretStore
      self.xray = xray
      self.endpointRetry = endpointRetry
      self.routingContainer = routingContainer
      self.onMonitorPaused = onMonitorPaused
      self.engine = ProviderEndpointRetryEngine(
        lifecycle: lifecycle,
        runtime: runtime,
        endpointRetry: endpointRetry,
        xray: xray,
        hooks: .init(
          snapshot: { [weak self] in
            guard let self else { return nil }
            return self.lock.withLock {
              guard let active = self.activeConfiguration else { return nil }
              return ProviderEndpointRetryEngine.Snapshot(
                plan: active.0,
                oldCore: active.1,
                digest: self.activePlanDigest?.base64EncodedString() ?? "",
                session: self.coreStops,
                pathToken: self.pathTracker.token(),
                sleeping: false,
                satisfied: self.pathTracker.satisfied
              )
            }
          },
          currentContext: { [weak self] generation in
            guard let self else {
              return EndpointRetryCoordinator.Context(generation: generation.rawValue, session: 0, planDigest: "", pathToken: 0)
            }
            return self.lock.withLock {
              EndpointRetryCoordinator.Context(
                generation: generation.rawValue,
                session: self.coreStops,
                planDigest: self.activePlanDigest?.base64EncodedString() ?? "",
                pathToken: self.pathTracker.token().version
              )
            }
          },
          isCurrent: { [weak self] generation, expectedContext, preparedPath in
            guard let self else { return false }
            return self.lock.withLock {
              !self.lifecycle.bridgeLost(generation) &&
                self.activePlanDigest?.base64EncodedString() ?? "" == expectedContext.planDigest &&
                self.coreStops == expectedContext.session &&
                self.pathTracker.token() == preparedPath &&
                self.pathTracker.satisfied
            }
          },
          isPathCurrent: { [weak self] generation, expectedPath in
            guard let self else { return false }
            return self.lock.withLock {
              !self.lifecycle.bridgeLost(generation) &&
                self.pathTracker.token() == expectedPath &&
                self.pathTracker.satisfied
            }
          },
          pathMoved: { [weak self] in
            guard let self else { return false }
            return self.lock.withLock { self.pathTracker.moved }
          },
          beginCoreStop: { [weak self] generation in
            guard let self else { return }
            self.lock.withLock {
              self.switchCommitted = generation
              self.coreStops &+= 1
            }
          },
          markSwitchCommitted: { [weak self] generation in
            guard let self else { return }
            self.lock.withLock {
              self.switchCommitted = generation
            }
          },
          clearSwitchCommitted: { [weak self] generation in
            guard let self else { return }
            self.lock.withLock {
              if self.switchCommitted == generation { self.switchCommitted = nil }
            }
          },
          commitCandidate: { [weak self] generation, plan, candidate, expectedPath in
            guard let self else { return false }
            return self.lock.withLock {
              guard !self.lifecycle.bridgeLost(generation),
                    self.pathTracker.token() == expectedPath,
                    self.pathTracker.satisfied else {
                return false
              }
              self.pathTracker.noteCore(expectedPath)
              self.activeConfiguration = (plan, candidate)
              if self.switchCommitted == generation { self.switchCommitted = nil }
              return true
            }
          },
          noteCorePath: { [weak self] token in
            self?.lock.withLock { self?.pathTracker.noteCore(token) }
          },
          schedulePathCheck: { [weak self] _ in
            self?.lock.withLock { self?.pathCheckScheduledCount += 1 }
          },
          includeAllNetworks: { includeAllNetworks },
          enforceRoutes: { enforceRoutes },
          setReasserting: { _ in },
          applySettings: { try await applySettings($0.value) },
          launchMonitor: { [weak self] generation, _ in
            self?.startTestMonitor(generation: generation)
          },
          resolveInputs: { [weak self] plan, attempt in
            guard let self else { throw ProviderError.startCancelled }
            return try await TunnelPlanInputLoader.load(
              plan: plan,
              secretStore: self.secretStore,
              attempt: attempt,
              budget: .ios,
              routingContainer: self.routingContainer
            )
          },
          resolveInboundCredentials: { [weak self] _, _ in
            self?.lock.withLock { self?.sessionCredentials }
          }
        )
      )
    }

    func start(plan: TunnelPlan, digest: Data) async throws {
      guard let generation = lifecycle.beginStart(reserving: { runtime.reserve($0) }) else {
        throw ProviderError.invalidState
      }
      let attempt = ProviderBoundaryEvidence.reset()
      runtime.setAttempt(attempt, generation: generation)
      let preparedPath = lock.withLock { pathTracker.token() }
      var loaded = try await TunnelPlanInputLoader.load(
        plan: plan, secretStore: secretStore, attempt: attempt, budget: .ios, routingContainer: routingContainer
      )
      defer { loaded.clear() }
      let prepared = try await xray.prepare(
        plan: plan, endpoint: &loaded.endpoint, servers: loaded.servers,
        inboundCredentials: lock.withLock { sessionCredentials }, attempt: attempt
      )
      try await xray.start(prepared, attempt: attempt)
      lock.withLock {
        pathTracker.noteCore(preparedPath)
        activePlanDigest = digest
        activeConfiguration = (plan, prepared)
      }
      guard lifecycle.markRunning(generation) else { throw ProviderError.startCancelled }
      startTestMonitor(generation: generation)
      engine.update(generation: generation, plan: plan, prepared: prepared)
    }

    private func startTestMonitor(generation: ProviderLifecycleGeneration) {
      lock.withLock { monitorLaunchCount += 1 }
      guard let onMonitorPaused else { return }
      _ = runtime.launchMonitor(generation: generation) {
        while !Task.isCancelled {
          try? await Task.sleep(for: .milliseconds(5))
        }
        onMonitorPaused()
      }
    }

    func simulatePathChange(signature: String, satisfied: Bool) {
      let version: UInt64 = lock.withLock {
        pathTracker.pathChanged(signature: signature, satisfied: satisfied, running: activeConfiguration != nil)
        pathCheckScheduledCount += 1
        return pathTracker.token().version
      }
      if satisfied {
        endpointRetry.triggerNow(newPathToken: version)
      }
    }

    func stopAndWait() async {
      await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
        let action = lifecycle.beginStop {
          continuation.resume()
        }
        guard case .cleanup(let generation) = action else { return }
        let detached = runtime.detach(generation)
        let pendingRetryTasks = engine.captureAndCancelRetries()
        ProviderLifecycleRuntime.cleanup(
          detached: detached,
          clearSettings: { true },
          stopBridge: { true },
          stopXray: {
            await self.engine.joinRetriesAndStopXray(
              pendingRetryTasks: pendingRetryTasks,
              attempt: detached.attempt
            )
          },
          completion: { ownersRemain in
            self.endpointRetry.cancel()
            self.lock.withLock {
              self.activeConfiguration = nil
              self.activePlanDigest = nil
              self.switchCommitted = nil
              self.pathTracker.reset()
            }
            self.lifecycle.finishStop(generation, ownersRemain: ownersRemain)
          }
        )
      }
    }

    var isPathMoved: Bool { lock.withLock { pathTracker.moved } }
    var pathCheckScheduled: Int { lock.withLock { pathCheckScheduledCount } }
    var monitorLaunches: Int { lock.withLock { monitorLaunchCount } }
    var retryArmed: Bool { endpointRetry.isArmed }
    var retryContext: EndpointRetryCoordinator.Context? { endpointRetry.currentContext }
    var activePrepared: PreparedXray? { lock.withLock { activeConfiguration?.1 } }
    var stopsCount: UInt64 { lock.withLock { coreStops } }
  }

  /// Finding #3: Rollback after injected settings-apply failure AND candidate-start failure MUST rebind
  /// the retry context to the incremented `coreStops` session so endpoint recovery stays armed and succeeds.
  @MainActor
  func testPR30Round1Finding3_ProviderRollbackRebindsEndpointRecovery() async throws {
    enum SyntheticFault: Error { case applyFailed, startFailed }
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr30-r1-f3-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let (plan, planDigest) = try makePR30ProviderPlan(tmpDir: tmpDir)
    let secrets = PR30MockSecretStore(items: [
      "srv.primary": Data("{\"outbounds\":[]}".utf8),
      "srv.opt": Data("{\"outbounds\":[]}".utf8),
    ])

    let initialPrepared = PreparedXray(
      config: "initial", addresses: ["198.51.100.1"], memoryLimitBytes: 0, source: Data([1]),
      preparationDigest: "init-dig", retryableOptionalPaths: ["/outbounds/4/settings/vnext/0/address"]
    )
    let recoveredPrepared = PreparedXray(
      config: "recovered", addresses: ["198.51.100.1", "198.51.100.2"], memoryLimitBytes: 0, source: Data([2]),
      preparationDigest: "rec-dig", retryableOptionalPaths: []
    )

    for failMode in ["apply", "start"] {
      final class RollbackState: @unchecked Sendable {
        let lock = NSLock()
        var prepareCalls = 0
        var candidateApplyAttempts = 0
        var candidateStartAttempts = 0
        var rollbackObserved = false
        var switchedSucceeded = false
      }
      let state = RollbackState()
      let rollbackDone = PR30AsyncGate()
      let allowSecondRetry = PR30AsyncGate()
      let switchDone = PR30AsyncGate()

      let retryCoord = EndpointRetryCoordinator(backoffSeconds: [0.002, 0.002]) { _ in
        let shouldWait = state.lock.withLock { state.rollbackObserved && !state.switchedSucceeded }
        if shouldWait { await allowSecondRetry.wait() }
        try await Task.sleep(for: .milliseconds(2))
      }
      let mockCore = PR30MockXrayCore(
        onPrepare: {
          let call = state.lock.withLock { state.prepareCalls += 1; return state.prepareCalls }
          return call == 1 ? initialPrepared : recoveredPrepared
        },
        onStart: { prepared in
          if prepared.config == "recovered" {
            let n = state.lock.withLock { state.candidateStartAttempts += 1; return state.candidateStartAttempts }
            if failMode == "start" && n == 1 {
              throw SyntheticFault.startFailed
            }
            state.lock.withLock { state.switchedSucceeded = true }
            await switchDone.open()
          } else if prepared.config == "initial" {
            let sawFault = state.lock.withLock { state.candidateApplyAttempts > 0 || state.candidateStartAttempts > 0 }
            if sawFault {
              state.lock.withLock { state.rollbackObserved = true }
              await rollbackDone.open()
            }
          }
        }
      )
      let harness = PR30ProviderHarness(
        secretStore: secrets, xray: mockCore, endpointRetry: retryCoord, routingContainer: { tmpDir },
        includeAllNetworks: true,
        applySettings: { settings in
          let hasNewIP = (settings.ipv4Settings?.excludedRoutes ?? []).contains { $0.destinationAddress == "198.51.100.2" }
          if hasNewIP {
            let n = state.lock.withLock { state.candidateApplyAttempts += 1; return state.candidateApplyAttempts }
            if failMode == "apply" && n == 1 {
              throw SyntheticFault.applyFailed
            }
          }
        }
      )

      harness.simulatePathChange(signature: "wifi-A", satisfied: true)
      try await harness.start(plan: plan, digest: planDigest)
      XCTAssertTrue(harness.retryArmed, "\(failMode): retry should arm on unresolved optional endpoint")

      // Wait for first retry to fail + roll back to initialPrepared.
      await rollbackDone.wait()
      for _ in 0..<40 {
        if let ctx = harness.retryContext, ctx.session == harness.stopsCount, ctx.session >= 1 { break }
        try await Task.sleep(for: .milliseconds(5))
      }
      // Recovery MUST remain armed and rebound to the incremented `coreStops` session!
      XCTAssertTrue(harness.retryArmed, "\(failMode): rollback disarmed endpoint recovery!")
      XCTAssertEqual(harness.retryContext?.session, harness.stopsCount,
                     "\(failMode): retry session was not rebound after rollback")
      XCTAssertGreaterThanOrEqual(harness.stopsCount, 1)
      XCTAssertEqual(harness.activePrepared?.config, "initial")

      // Release second retry and verify it retries against the rebound session and succeeds!
      await allowSecondRetry.open()
      await switchDone.wait()
      for _ in 0..<40 where harness.activePrepared?.config != "recovered" || harness.retryArmed {
        try await Task.sleep(for: .milliseconds(5))
      }
      XCTAssertEqual(harness.activePrepared?.config, "recovered", "\(failMode): second retry did not switch")
      XCTAssertFalse(harness.retryArmed, "\(failMode): retry did not disarm after resolving")
      await harness.stopAndWait()
    }
  }

  /// Findings #4 & #5:
  /// - #4: Network change A -> B during replacement (`prepare on A -> stop -> move to B -> apply/start`
  ///       AND `move to B during candidate start`) aborts publishing stale candidate A and preserves
  ///       `pathTracker.moved == true` plus schedules a clean refresh.
  /// - #5: Shutdown (`beginCleanup` / `joinRetriesAndStopXray`) awaits and drains an in-flight retry's
  ///       native `xray.start` BEFORE running the final `xray.stop`.
  @MainActor
  func testPR30Round1Findings4_5_ProviderPathMoveDuringReplacementAndShutdownJoin() async throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr30-r1-f45-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let (plan, planDigest) = try makePR30ProviderPlan(tmpDir: tmpDir)
    let secrets = PR30MockSecretStore(items: [
      "srv.primary": Data("{\"outbounds\":[]}".utf8),
      "srv.opt": Data("{\"outbounds\":[]}".utf8),
    ])

    let oldPrepared = PreparedXray(
      config: "old-on-A", addresses: ["198.51.100.1"], memoryLimitBytes: 0, source: Data([1]),
      preparationDigest: "old-dig", retryableOptionalPaths: ["/outbounds/4/settings/vnext/0/address"]
    )
    let candidateOnA = PreparedXray(
      config: "candidate-on-A", addresses: ["198.51.100.1", "198.51.100.2"], memoryLimitBytes: 0, source: Data([2]),
      preparationDigest: "cand-A-dig", retryableOptionalPaths: []
    )

    // --- Finding #4a: prepare on A -> stop -> move to B -> verify candidate A is NOT applied/started/published ---
    // --- Finding #4b: prepare on A -> stop -> apply -> start (move to B during start) -> verify rollback & moved == true ---
    for movePhase in ["afterStop", "duringStart"] {
      final class RaceState: @unchecked Sendable {
        let lock = NSLock()
        var prepareCalls = 0
        var stopCalls = 0
        var appliedCandidateA = false
        var startedCandidateA = false
        var moved = false
        weak var harness: PR30ProviderHarness?
      }
      let state = RaceState()
      let rollbackDone = PR30AsyncGate()
      let blockNextRetry = PR30AsyncGate()

      let retryCoord = EndpointRetryCoordinator(backoffSeconds: [0.002, 0.002]) { _ in
        try await Task.sleep(for: .milliseconds(2))
      }
      let mockCore = PR30MockXrayCore(
        onPrepare: {
          let call = state.lock.withLock { state.prepareCalls += 1; return state.prepareCalls }
          // The move wakes the retry on B at once, without its delay. Hold it: what it applies is not stale.
          if call >= 3 { await blockNextRetry.wait() }
          return call == 1 ? oldPrepared : candidateOnA
        },
        onStart: { prepared in
          if prepared.config == "candidate-on-A" {
            let shouldMove = state.lock.withLock { () -> Bool in
              state.startedCandidateA = true
              guard movePhase == "duringStart", !state.moved else { return false }
              state.moved = true
              return true
            }
            if shouldMove {
              state.lock.withLock { state.harness }?.simulatePathChange(signature: "cell-B", satisfied: true)
            }
          } else if prepared.config == "old-on-A" {
            let afterStop = state.lock.withLock { state.stopCalls > 0 }
            if afterStop {
              await rollbackDone.open()
            }
          }
        },
        onStop: {
          let shouldMove = state.lock.withLock { () -> Bool in
            state.stopCalls += 1
            guard movePhase == "afterStop", state.stopCalls == 1, !state.moved else { return false }
            state.moved = true
            return true
          }
          if shouldMove {
            state.lock.withLock { state.harness }?.simulatePathChange(signature: "cell-B", satisfied: true)
          }
        }
      )
      let harness = PR30ProviderHarness(
        secretStore: secrets, xray: mockCore, endpointRetry: retryCoord, routingContainer: { tmpDir },
        includeAllNetworks: true,
        applySettings: { settings in
          let hasNewIP = (settings.ipv4Settings?.excludedRoutes ?? []).contains { $0.destinationAddress == "198.51.100.2" }
          if hasNewIP {
            state.lock.withLock { state.appliedCandidateA = true }
          }
        }
      )
      state.lock.withLock { state.harness = harness }

      harness.simulatePathChange(signature: "wifi-A", satisfied: true)
      try await harness.start(plan: plan, digest: planDigest)
      await rollbackDone.wait()
      for _ in 0..<40 where !harness.retryArmed || harness.retryContext?.session != harness.stopsCount {
        try await Task.sleep(for: .milliseconds(5))
      }
      if movePhase == "afterStop" {
        XCTAssertFalse(state.lock.withLock { state.appliedCandidateA }, "stale candidate A settings were applied on network B")
        XCTAssertFalse(state.lock.withLock { state.startedCandidateA }, "stale candidate A core was started on network B")
      }
      XCTAssertEqual(harness.activePrepared?.config, "old-on-A", "\(movePhase): stale candidate A was published as active on B")
      XCTAssertTrue(harness.isPathMoved, "\(movePhase): noteCorePath cleared pending network move A -> B")
      XCTAssertGreaterThan(harness.pathCheckScheduled, 0, "\(movePhase): pending network refresh was not scheduled")
      await blockNextRetry.open()
      await harness.stopAndWait()
    }

    // --- Finding #4c: move to B while pauseMonitor is awaiting -> provider returns to .running WITH monitor relaunched ---
    do {
      final class PauseRaceState: @unchecked Sendable {
        let lock = NSLock()
        var prepareCalls = 0
        var stopCalls = 0
        var moved = false
        weak var harness: PR30ProviderHarness?
      }
      let state = PauseRaceState()
      let moveTriggered = PR30AsyncGate()
      let blockNextRetry = PR30AsyncGate()
      let retryCoord = EndpointRetryCoordinator(backoffSeconds: [0.002, 0.002]) { _ in
        let hold = state.lock.withLock { state.moved }
        if hold { await blockNextRetry.wait() }
        try await Task.sleep(for: .milliseconds(2))
      }
      let mockCore = PR30MockXrayCore(
        onPrepare: {
          let call = state.lock.withLock { state.prepareCalls += 1; return state.prepareCalls }
          if call >= 3 { await blockNextRetry.wait() }
          return call == 1 ? oldPrepared : candidateOnA
        },
        onStop: {
          state.lock.withLock { state.stopCalls += 1 }
        }
      )
      let harness = PR30ProviderHarness(
        secretStore: secrets, xray: mockCore, endpointRetry: retryCoord, routingContainer: { tmpDir },
        applySettings: { _ in },
        onMonitorPaused: {
          let shouldMove = state.lock.withLock { () -> Bool in
            guard !state.moved else { return false }
            state.moved = true
            return true
          }
          if shouldMove {
            state.lock.withLock { state.harness }?.simulatePathChange(signature: "cell-B", satisfied: true)
            Task { await moveTriggered.open() }
          }
        }
      )
      state.lock.withLock { state.harness = harness }

      harness.simulatePathChange(signature: "wifi-A", satisfied: true)
      try await harness.start(plan: plan, digest: planDigest)
      await moveTriggered.wait()
      for _ in 0..<40 where harness.monitorLaunches < 2 {
        try await Task.sleep(for: .milliseconds(5))
      }
      XCTAssertEqual(state.lock.withLock { state.stopCalls }, 0, "core should not stop when path moved during pauseMonitor")
      XCTAssertEqual(harness.activePrepared?.config, "old-on-A", "stale candidate A was published after pauseMonitor move")
      XCTAssertGreaterThanOrEqual(harness.monitorLaunches, 2, "monitor was NOT relaunched after path moved during pauseMonitor")
      XCTAssertTrue(harness.isPathMoved, "pending network move A -> B was cleared")
      XCTAssertGreaterThan(harness.pathCheckScheduled, 0, "pending network refresh was not scheduled")
      await blockNextRetry.open()
      await harness.stopAndWait()
    }

    // --- Finding #5: shutdown awaits and joins in-flight retry native startup BEFORE final core stop ---
    do {
      final class ShutdownState: @unchecked Sendable {
        let lock = NSLock()
        var prepareCalls = 0
        var events: [String] = []
      }
      let state = ShutdownState()
      let retryStartEntered = PR30AsyncGate()
      let releaseRetryStart = PR30AsyncGate()

      let retryCoord = EndpointRetryCoordinator(backoffSeconds: [0.002]) { _ in
        try await Task.sleep(for: .milliseconds(2))
      }
      let mockCore = PR30MockXrayCore(
        onPrepare: {
          let call = state.lock.withLock { state.prepareCalls += 1; return state.prepareCalls }
          return call == 1 ? oldPrepared : candidateOnA
        },
        onStart: { prepared in
          if prepared.config == "candidate-on-A" {
            state.lock.withLock { state.events.append("retry-start-entered") }
            await retryStartEntered.open()
            await releaseRetryStart.wait()
            state.lock.withLock { state.events.append("retry-start-completed") }
          }
        },
        onStop: {
          state.lock.withLock {
            if state.events.contains("stop-tunnel-called") {
              state.events.append("final-stop-called")
            }
          }
        }
      )
      let harness = PR30ProviderHarness(
        secretStore: secrets, xray: mockCore, endpointRetry: retryCoord, routingContainer: { tmpDir },
        applySettings: { _ in }
      )

      harness.simulatePathChange(signature: "wifi-A", satisfied: true)
      try await harness.start(plan: plan, digest: planDigest)
      // Wait until retry enters blocking native xray.start(candidate).
      await retryStartEntered.wait()

      // Initiate shutdown while retry's native startup is in flight.
      state.lock.withLock { state.events.append("stop-tunnel-called") }
      let stopTask = Task {
        await harness.stopAndWait()
      }
      // Give cleanup a moment to reach its join point; final stop MUST NOT have run yet!
      try await Task.sleep(for: .milliseconds(30))
      XCTAssertFalse(state.lock.withLock { state.events.contains("final-stop-called") },
                     "final xray.stop ran BEFORE in-flight retry native startup finished!")

      // Release blocking native retry startup and await shutdown completion.
      await releaseRetryStart.open()
      await stopTask.value

      let events = state.lock.withLock { state.events }
      let completedIdx = try XCTUnwrap(events.firstIndex(of: "retry-start-completed"), "events=\(events)")
      let finalStopIdx = try XCTUnwrap(events.firstIndex(of: "final-stop-called"), "events=\(events)")
      XCTAssertLessThan(completedIdx, finalStopIdx,
                        "retry native startup finished AFTER final core stop: events=\(events)")
    }
  }

  /// A path that moves or goes away, or a path refresh that holds the lifecycle, only delays an endpoint retry.
  @MainActor
  func testEndpointRetryOutlivesPathChanges() async throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("retry-path-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let (plan, planDigest) = try makePR30ProviderPlan(tmpDir: tmpDir)
    let secrets = PR30MockSecretStore(items: [
      "srv.primary": Data("{\"outbounds\":[]}".utf8),
      "srv.opt": Data("{\"outbounds\":[]}".utf8),
    ])
    let missing = ["/outbounds/4/settings/vnext/0/address"]
    let prepared = PreparedXray(config: "running", addresses: ["198.51.100.1"], memoryLimitBytes: 0, source: Data([1]),
                                preparationDigest: "dig", retryableOptionalPaths: missing)
    final class Lookup: @unchecked Sendable {
      let lock = NSLock()
      var during: (@Sendable () -> Void)?
    }
    let lookup = Lookup()
    let harness = PR30ProviderHarness(
      secretStore: secrets,
      xray: PR30MockXrayCore(onPrepare: {
        lookup.lock.withLock { lookup.during }?()
        return prepared
      }),
      endpointRetry: EndpointRetryCoordinator(backoffSeconds: [60]), routingContainer: { tmpDir }, applySettings: { _ in }
    )
    harness.simulatePathChange(signature: "wifi-A", satisfied: true)
    try await harness.start(plan: plan, digest: planDigest)
    // The attempts below are made by hand.
    _ = harness.engine.captureAndCancelRetries()
    guard case .running(let generation) = harness.lifecycle.state else { return XCTFail("not running") }
    func context(session: UInt64 = 0) -> EndpointRetryCoordinator.Context {
      .init(generation: generation.rawValue, session: session, planDigest: planDigest.base64EncodedString(),
            pathToken: harness.lock.withLock { harness.pathTracker.token().version })
    }

    // The network moves during the lookup, and the path refresh starts before it ends.
    var asked = context()
    lookup.lock.withLock {
      lookup.during = { [weak harness] in
        harness?.simulatePathChange(signature: "cell-B", satisfied: true)
        _ = harness?.lifecycle.beginSwitch()
      }
    }
    var outcome = try await harness.engine.runEndpointRetry(expectedContext: asked)
    XCTAssertNotEqual(context(), asked)
    XCTAssertEqual(outcome, .stillUnresolved(context(), missing), "moved during the lookup")
    lookup.lock.withLock { lookup.during = nil }

    // The timer fires during the refresh.
    outcome = try await harness.engine.runEndpointRetry(expectedContext: context())
    XCTAssertEqual(outcome, .stillUnresolved(context(), missing), "path refresh in progress")
    XCTAssertTrue(harness.lifecycle.finishSwitch(generation, restored: true))

    // The timer fires without a network.
    asked = context()
    harness.simulatePathChange(signature: "", satisfied: false)
    outcome = try await harness.engine.runEndpointRetry(expectedContext: asked)
    XCTAssertEqual(outcome, .stillUnresolved(context(), missing), "no network")

    // Another core ran since.
    outcome = try await harness.engine.runEndpointRetry(expectedContext: context(session: 7))
    XCTAssertEqual(outcome, .stale)
    await harness.stopAndWait()
  }

  @MainActor
  private func assertLiveRefusal(_ code: String, line: UInt = #line, _ operation: () async throws -> Void) async {
    do {
      try await operation()
      XCTFail("expected \(code)", line: line)
    } catch {
      XCTAssertEqual((error as? PolicyLiveControlError)?.errorCode, code, "\(error)", line: line)
    }
  }

  @MainActor
  func testPR31IOSLivePolicyControlCompensationAndConnections() async throws {
    XCTAssertEqual(ApplePolicyCapabilities.releasePolicyGroupImportVersion, 0)
    XCTAssertFalse(ApplePolicyCapabilities.releasePolicyGroupsEnabled)

    let hostDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr31-ios-live-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: hostDir) }
    let suiteName = "pr31-ios-live-\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suiteName)!
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let model = IOSAppModel(storageDirectory: hostDir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await model.start()
    XCTAssertTrue(model.loaded)
    let store = try XCTUnwrap(model.store)
    store.publishRefresh = { [weak store] candidate in
      guard let store else { throw SubscriptionError.invalidState }
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }

    let vlessA = "vless://11111111-1111-4000-8000-000000000001@198.51.100.11:443?encryption=none&security=tls&sni=a.example.invalid&type=tcp#ExitA"
    let vlessB = "vless://11111111-1111-4000-8000-000000000002@198.51.100.12:443?encryption=none&security=tls&sni=b.example.invalid&type=tcp#ExitB"
    let vlessC = "vless://11111111-1111-4000-8000-000000000003@198.51.100.13:443?encryption=none&security=tls&sni=c.example.invalid&type=tcp#ExitC"
    let subID = try await store.registerProfiles("\(vlessA)\n\(vlessB)\n\(vlessC)")
    _ = try await store.refresh(id: subID)
    let subNodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?
      .first(where: { $0["id"] as? String == subID })?["nodes"] as? [[String: Any]] ?? [])
      .compactMap { $0["id"] as? String }
    XCTAssertEqual(subNodes.count, 3)
    let (nodeA, nodeB, nodeC) = (subNodes[0], subNodes[1], subNodes[2])
    try store.commitSelection(nodeID: nodeA)
    model.reload()

    let g1 = PolicyGroup(
      id: "grp-g1", name: "G1 Manual", strategy: .select,
      members: [
        PolicyGroupMember(id: "m-a", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeA)),
        PolicyGroupMember(id: "m-b", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeB)),
      ],
      selectedMemberId: "m-a"
    )
    let g2 = PolicyGroup(
      id: "grp-g2", name: "G2 Auto", strategy: .fallback,
      members: [PolicyGroupMember(id: "m-c", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeC))]
    )
    _ = try store.savePolicyGroup(g1, expectedRevision: store.coordinatedRevision)
    _ = try store.savePolicyGroup(g2, expectedRevision: store.coordinatedRevision)
    let profID = try store.routing.create(#"{"Name":"IOSLiveV2","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    _ = try store.routing.assign(subscriptionID: subID, profileID: profID)
    _ = try store.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        // Finding 6 pinning: Direct rule BEFORE G1 and fixed server rule BEFORE G2 must NOT consume
        // PolicyRuleManifest rule slots (compiler.rs assigns slots 0, 1, ... exclusively to group rules).
        .custom(id: "rule-direct-first", domains: ["domain:direct-first.example.invalid"], ips: [], target: .direct),
        .custom(id: "rule-g1", domains: ["domain:g1.example.invalid"], ips: [], target: .group("grp-g1")),
        .custom(id: "rule-server-mid", domains: ["domain:server-mid.example.invalid"], ips: [],
                target: .server(PolicyServerRef(subscriptionId: subID, nodeId: nodeC))),
        .custom(id: "rule-g2", domains: ["domain:g2.example.invalid"], ips: [], target: .group("grp-g2")),
        .custom(id: "rule-direct", domains: ["domain:direct.example.invalid"], ips: [], target: .direct),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )
    // A plan over the extension's limits says so.
    let limits = TunnelPolicyBudget.ios
    let tight = TunnelPolicyBudget(
      budgetClass: limits.budgetClass, maxInputBytes: limits.maxInputBytes, maxFinalConfigBytes: limits.maxFinalConfigBytes,
      maxFinalOutbounds: limits.maxFinalOutbounds, maxEffectiveRouteModelBytes: limits.maxEffectiveRouteModelBytes,
      maxAdditionalPolicyServers: limits.maxAdditionalPolicyServers, maxReachableGroups: 1,
      maxMembersPerGroup: limits.maxMembersPerGroup)
    XCTAssertThrowsError(try PolicyPlan(store: store, nodeID: nodeA, failover: nil, budget: tight)?.inputBytes()) { error in
      guard case RoutingStoreError.policy(let refusal) = error else { return XCTFail("\(error)") }
      XCTAssertEqual(refusal.code, "policy_budget_exceeded")
    }
    let planData = try await model.makePlan(nodeID: nodeA)
    let installedRev = store.coordinatedRevision
    let tunnel = FixtureTunnel(plan: planData)
    model.vpn.manager = tunnel
    model.runningPolicyPlanData = planData
    tunnel.session.running = Data(SHA256.hash(data: planData)).base64EncodedString()
    try await model.vpn.refreshProvider()
    defer { model.vpn.manager = nil }

    let core = RunningGroupsFake(session: "ios-sess-1", revision: installedRev, groups: [
      .init(), .init(strategy: "fallback", members: 1),
    ])
    core.connections = [
      ["seq": 1, "policyRevision": installedRev, "policyGroupSlot": 0, "policyMemberSlot": 1, "policyRuleSlot": 0],
      ["seq": 2, "policyRevision": installedRev, "policyGroupSlot": 1, "policyMemberSlot": 0, "policyRuleSlot": 1],
      ["seq": 3, "policyRevision": 88888, "policyGroupSlot": 0, "policyMemberSlot": 0, "policyRuleSlot": 0],
    ]
    tunnel.session.livePolicyHandler = { core.reply($0) }
    func select(_ memberID: String, generation: UInt64, requestID: String) async throws {
      try await model.selectPolicyMember(
        groupID: "grp-g1", memberID: memberID, session: "ios-sess-1", expectedLiveRevision: installedRev,
        expectedGroupGeneration: generation, requestID: requestID)
    }
    func savedMember() -> String? { store.routing.policyGroupsSnapshot().first { $0.id == "grp-g1" }?.selectedMemberId }

    // 1. Live snapshot read + malformed / unknown-version strict errors.
    await model.readLivePolicy()
    XCTAssertFalse(model.isLivePolicyUnknown)
    XCTAssertEqual(model.livePolicy.snapshot?.session, "ios-sess-1")
    XCTAssertNil(model.livePolicy.error)
    XCTAssertEqual(model.livePolicy.snapshot?.groups.first?.groupId, "grp-g1",
                   "missing mapping for installedRev=\(installedRev) storeRev=\(store.coordinatedRevision) historyCount=\(model.policyRevisionHistory.count)")
    XCTAssertNotNil(model.policyRevisionHistory.mapping(for: installedRev),
                    "policyRevisionHistory missing installedRev=\(installedRev) storeRev=\(store.coordinatedRevision)")

    let malformed: [String: Any] = ["schemaVersion": 1, "code": "ok", "snapshot": [
      "session": "ios-sess-1", "revision": installedRev, "policySequence": 1,
      "groups": [["slot": 0, "generation": 1, "strategy": "select", "state": "ready", "active": 0,
                  "members": [["slot": 0, "state": "available"]]]],
    ]]
    let unknownVersion: [String: Any] = ["schemaVersion": 2, "code": "ok", "snapshot": core.snapshot]
    for (reply, code) in [(malformed, "policy_invalid"), (unknownVersion, "policy_runtime_unsupported")] {
      tunnel.session.livePolicyHandler = { _ in reply }
      await model.readLivePolicy()
      XCTAssertTrue(model.isLivePolicyUnknown)
      XCTAssertEqual(model.livePolicy.error, code)
    }
    tunnel.session.livePolicyHandler = { core.reply($0) }
    await model.readLivePolicy()

    // 2. Live selectPolicyMember: zero tunnel switches/restarts, repeated request, conflict, lost reply, compensation.
    try await select("m-b", generation: 1, requestID: "ios-req-1")
    XCTAssertEqual(savedMember(), "m-b")
    XCTAssertEqual(tunnel.session.switches, 0)
    XCTAssertEqual(tunnel.session.starts, 0)
    XCTAssertEqual(tunnel.session.stops, 0)
    XCTAssertEqual(core.count["select"], 1)

    try await select("m-b", generation: 1, requestID: "ios-req-1")
    XCTAssertEqual(core.count["select"], 1)
    await assertLiveRefusal("policy_invalid") { try await select("m-a", generation: 1, requestID: "ios-req-1") }
    XCTAssertEqual(savedMember(), "m-b")

    // Lost reply survival (B -> A).
    core.lostSelections = 1
    try await select("m-a", generation: core.groups[0].generation, requestID: "ios-req-lost")
    XCTAssertEqual(savedMember(), "m-a")
    XCTAssertEqual(core.groups[0].active, 0)
    XCTAssertEqual(core.count["select"], 2)

    // A selection that cannot be saved is taken back in the core, and its requestId does not bring it back.
    model.liveSelectPersistenceFailure = { throw SubscriptionError.invalidState }
    let failGen = core.groups[0].generation
    do {
      try await select("m-b", generation: failGen, requestID: "ios-req-rb")
      XCTFail("expected persistence failure")
    } catch {
      XCTAssertEqual(error as? SubscriptionError, .invalidState)
    }
    model.liveSelectPersistenceFailure = nil
    XCTAssertEqual(core.groups[0].active, 0)
    XCTAssertEqual(core.groups[0].generation, failGen + 2)
    XCTAssertEqual(model.livePolicy.snapshot?.groups[0].generation, failGen + 2)
    for _ in 0..<2 {
      await assertLiveRefusal("policy_revision_conflict") {
        try await select("m-b", generation: failGen, requestID: "ios-req-rb")
      }
      XCTAssertEqual(core.groups[0].active, 0)
      XCTAssertEqual(savedMember(), "m-a")
      // Nor does it after the app forgot the running groups.
      model.clearLivePolicySessionState()
      model.runningPolicyPlanData = planData
    }

    // 3. A check needs the generation that the group has now.
    let staleGen = core.groups[1].generation
    core.groups[1].generation += 1
    func check(generation: UInt64) async throws {
      try await model.checkLivePolicyGroup(.init(
        groupID: "grp-g2", session: "ios-sess-1", expectedRevision: installedRev, expectedGroupGeneration: generation))
    }
    await assertLiveRefusal("policy_revision_conflict") { try await check(generation: staleGen) }
    XCTAssertNil(core.count["check"])
    try await check(generation: core.groups[1].generation)
    XCTAssertEqual(model.livePolicy.snapshot?.session, "ios-sess-1")
    await assertLiveRefusal("policy_reference_missing") { try await model.checkPolicyGroupFromUI(groupID: "grp-none") }
    XCTAssertEqual(core.count["check"], 1)

    // 4. readConnections preserves immutable dispatch-time revision labels across newer catalog rename.
    var renamed = g1; renamed.name = "G1 Renamed Later"
    _ = try store.savePolicyGroup(renamed, expectedRevision: store.coordinatedRevision)
    let conns = try await model.readConnections(epoch: 0, after: 0)
    let entries = conns["connections"] as? [[String: Any]] ?? []
    XCTAssertEqual(entries.count, 3)
    XCTAssertEqual(entries[0]["policyGroupName"] as? String, "G1 Manual")
    XCTAssertEqual(entries[0]["policyMemberLabel"] as? String, "ExitB")
    XCTAssertEqual(entries[0]["policyRuleId"] as? String, "rule-g1")
    XCTAssertEqual(entries[1]["policyGroupName"] as? String, "G2 Auto")
    XCTAssertEqual(entries[1]["policyRuleId"] as? String, "rule-g2")
    XCTAssertEqual(entries[2]["policyLabelUnavailable"] as? Bool, true)
    XCTAssertNil(entries[2]["policyGroupName"])
  }

  @MainActor
  func testPR31IOSRecoveryAdoptionAndDirectSourcesV2() async throws {
    let hostDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr31-ios-adopt-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: hostDir) }
    let suiteName = "pr31-ios-adopt-\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suiteName)!
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let model = IOSAppModel(storageDirectory: hostDir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await model.start()
    let store = try XCTUnwrap(model.store)
    store.publishRefresh = { [weak store] candidate in
      guard let store else { throw SubscriptionError.invalidState }
      _ = try store.beginPublication(candidate)
      try store.finishPublication(candidate)
    }

    let vlessA = "vless://11111111-1111-4000-8000-000000000001@198.51.100.41:443?encryption=none&security=tls&sni=a.example.invalid&type=tcp#PrimaryA"
    let vlessB = "vless://11111111-1111-4000-8000-000000000002@198.51.100.42:443?encryption=none&security=tls&sni=b.example.invalid&type=tcp#BackupB"
    let subID = try await store.registerProfiles("\(vlessA)\n\(vlessB)")
    _ = try await store.refresh(id: subID)
    let nodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?
      .first(where: { $0["id"] as? String == subID })?["nodes"] as? [[String: Any]] ?? [])
      .compactMap { $0["id"] as? String }
    let (nodeA, nodeB) = (nodes[0], nodes[1])
    try store.commitSelection(nodeID: nodeA)
    model.reload()

    let grp = PolicyGroup(
      id: "grp-ios", name: "IOS Select", strategy: .select,
      members: [
        PolicyGroupMember(id: "ma", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeA)),
        PolicyGroupMember(id: "mb", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeB)),
      ],
      selectedMemberId: "ma"
    )
    _ = try store.savePolicyGroup(grp, expectedRevision: store.coordinatedRevision)
    let profID = try store.routing.create(#"{"Name":"IOSDirectV2","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    _ = try store.routing.assign(subscriptionID: subID, profileID: profID)
    _ = try store.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-sel", domains: ["domain:ios-sel.example.invalid"], ips: [], target: .group("grp-ios")),
        .custom(id: "r-dir", domains: ["domain:ios-dir.example.invalid"], ips: [], target: .direct),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )

    // 1. Direct warnings v2 honor Standard vs Strict kill switch and fail closed without policyVersion marker.
    for strict in [false, true] {
      var s = model.settings
      s.includeAllNetworks = strict
      s.onDemandEnabled = true
      let sources = await model.directSources(settings: s)
      XCTAssertEqual(sources?.contains { $0.id == .rules }, true, "strict=\(strict) sources=\(String(describing: sources))")
    }
    var capturedStrictPayload: [String: Any]?
    var strictSettings = model.settings
    strictSettings.includeAllNetworks = true
    strictSettings.socksPort += 1 // Bypass previous cache entry to exercise domain override.
    model.directSourcesDomainOverride = { payload in
      capturedStrictPayload = payload
      return try RoutingExplain.decode(Data(#"{"schemaVersion":1,"sources":[{"id":"rules","certainty":"certain"}]}"#.utf8),
                                       as: DirectSourcesData.self)
    }
    let missingMarker = await model.directSources(settings: strictSettings)
    XCTAssertNil(missingMarker, "v2 directSources accepted response missing policyVersion: 1 marker")
    XCTAssertEqual(capturedStrictPayload?["policyVersion"] as? Int, 1)
    XCTAssertEqual(capturedStrictPayload?["strictKillSwitch"] as? Bool, true)
    XCTAssertEqual(capturedStrictPayload?["systemDnsUnavailable"] as? Bool, true)
    XCTAssertNotNil(capturedStrictPayload?["routesV2"])
    model.directSourcesDomainOverride = nil

    // 2. Independent Recovery adoption (lost reply + Standard/Strict + On Demand + live select topology parity).
    let planA = try await model.makePlan(nodeID: nodeA)
    _ = try store.selectPolicyMember(groupID: "grp-ios", memberID: "mb", expectedRevision: nil)
    let planAMovedSelect = try await model.makePlan(nodeID: nodeA)
    model.runningPolicyPlanData = planA
    let tunnel = FixtureTunnel(plan: planA)
    tunnel.isOnDemandEnabled = true
    tunnel.onDemandRules = [NEOnDemandRuleConnect()]
    model.vpn.manager = tunnel
    defer { model.vpn.manager = nil }
    XCTAssertTrue(model.providerMatchesPlan(Data(SHA256.hash(data: planA)).base64EncodedString(), plan: planAMovedSelect))
    _ = try store.selectPolicyMember(groupID: "grp-ios", memberID: "ma", expectedRevision: nil)

    let planB = try await model.makePlan(nodeID: nodeB)
    tunnel.session.adoptReply = "lost"
    tunnel.session.running = Data(SHA256.hash(data: planA)).base64EncodedString()
    let outcome = try await model.vpn.adoptPlan(planB, previousDigest: Data(SHA256.hash(data: planA)).base64EncodedString())
    XCTAssertTrue(outcome)
    XCTAssertEqual(tunnel.session.adopts, 1)
    XCTAssertEqual(tunnel.session.switches, 0)
    XCTAssertEqual(tunnel.session.starts, 0)
    XCTAssertEqual(tunnel.session.stops, 0)
    XCTAssertTrue(tunnel.isOnDemandEnabled)
  }

  @MainActor
  func testPR31IOSProtectedRepairPublication() async throws {
    let hostDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr31-ios-repair-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: hostDir) }
    let suiteName = "pr31-ios-repair-\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suiteName)!
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let vlessPrimary = "vless://11111111-1111-4000-8000-000000000001@198.51.100.51:443?encryption=none&security=tls&sni=p.example.invalid&type=tcp#Primary"
    let vlessTarget = "vless://11111111-1111-4000-8000-000000000002@198.51.100.52:443?encryption=none&security=tls&sni=t.example.invalid&type=tcp#Target"
    let feedBody = NSLock()
    var currentFeed = "\(vlessPrimary)\n\(vlessTarget)"
    let feedServer = try IOSAssetFixtureServer { _ in
      let body = feedBody.withLock { currentFeed }
      return .data(Data(body.utf8))
    }
    defer { feedServer.stop() }

    let model = IOSAppModel(storageDirectory: hostDir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await model.start()
    let store = try XCTUnwrap(model.store)
    let subID = try store.register(urlText: "http://127.0.0.1:\(feedServer.port)/pr31-repair-feed")
    var op = try await store.refresh(id: subID)
    for _ in 0..<6 { guard let c = op.warning?.challenge else { break }; op = try await store.refresh(id: subID, challenge: c) }
    model.reload()
    let nodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?
      .first(where: { $0["id"] as? String == subID })?["nodes"] as? [[String: Any]] ?? [])
      .compactMap { $0["id"] as? String }
    XCTAssertEqual(nodes.count, 2)
    let (primaryID, targetID) = (nodes[0], nodes[1])
    try store.commitSelection(nodeID: primaryID)
    model.reload()

    let profID = try store.routing.create(#"{"Name":"IOSRepairV2","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    _ = try store.routing.assign(subscriptionID: subID, profileID: profID)
    _ = try store.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-repair", domains: ["domain:ios-repair.example.invalid"], ips: [],
                target: .server(PolicyServerRef(subscriptionId: subID, nodeId: targetID))),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )

    var strict = model.settings
    strict.includeAllNetworks = true
    strict.onDemandEnabled = true
    try await model.saveSettings(strict)

    let initialPlan = try await model.makePlan(nodeID: primaryID)
    let tunnel = FixtureTunnel(plan: initialPlan)
    tunnel.isOnDemandEnabled = true
    tunnel.onDemandRules = [NEOnDemandRuleConnect()]
    model.vpn.manager = tunnel
    model.runningPolicyPlanData = initialPlan
    try await model.vpn.refreshProvider()
    defer { model.vpn.manager = nil }

    // Remote feed removes the policy target while connected under Strict kill switch!
    feedBody.withLock { currentFeed = vlessPrimary }
    try await model.refresh(subID)

    XCTAssertEqual(tunnel.session.switches, 0)
    XCTAssertEqual(tunnel.session.starts, 0)
    XCTAssertEqual(tunnel.session.stops, 0)
    XCTAssertTrue(tunnel.isOnDemandEnabled)
    XCTAssertTrue(model.usingPreviousConfig)
    XCTAssertTrue(model.runningSnapshotDiverged)
    XCTAssertEqual(model.policyRepairStatus.divergenceReason, "policy_repair_required")
    XCTAssertGreaterThanOrEqual(model.policyRepairStatus.unavailableRules, 1)
    let repairMap = model.policyRepairState()
    XCTAssertEqual(repairMap["usingPreviousConfig"] as? Bool, true)
    XCTAssertEqual(repairMap["runningSnapshotDiverged"] as? Bool, true)
    XCTAssertNotNil(model.notice)

    // Finding 4 pinning: a SECOND consecutive connected refresh with the same unresolved target
    // (equal repair counts) MUST keep the preserved running configuration instead of overwriting it.
    feedBody.withLock { currentFeed = vlessPrimary.replacingOccurrences(of: "#Primary", with: "#PrimaryV2") }
    try await model.refresh(subID)

    XCTAssertEqual(tunnel.session.switches, 0)
    XCTAssertEqual(tunnel.session.starts, 0)
    XCTAssertEqual(tunnel.session.stops, 0)
    XCTAssertEqual(model.vpn.savedPlan, initialPlan)
    XCTAssertTrue(tunnel.isOnDemandEnabled)
    XCTAssertTrue(model.usingPreviousConfig)
    XCTAssertTrue(model.runningSnapshotDiverged)
    XCTAssertGreaterThanOrEqual(model.policyRepairStatus.unavailableRules, 1)

    // The tunnel does not run what is stored now, so a stored Trojan server with Mux is not blamed for it.
    _ = try await store.replaceNodeConfig(nodeID: primaryID, content: #"{"outbounds":[{"tag":"proxy","protocol":"trojan","settings":{"servers":[{"address":"127.0.0.1","port":1080,"password":"fixture"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"fixture.example"}},"mux":{"enabled":true}}]}"#)
    XCTAssertNotNil(store.trojanMux(nodeID: primaryID))
    tunnel.session.liveness = "noTraffic"
    try await model.vpn.refreshProvider()
    XCTAssertTrue(model.vpn.noTraffic)
    XCTAssertTrue(model.usingPreviousConfig)
    XCTAssertNil(model.trojanMux)
  }

  /// Finding 1 & Finding 3 iOS pinning:
  /// (1) Live selection (`applyLiveSelection`) and adoption live-select preservation (`preservingLiveSelections`)
  ///     recompute `policy.catalogDigest` so subsequent `TunnelPlan.validate` and `NativeXrayCore.prepare` succeed.
  /// (3) `ProviderAtomicReloadCoordinator` fences cancellation and path movement and never falsely reports
  ///     the old configuration untouched when rollback fails.
  func testPR31Round1LiveSelectCatalogDigestAndAtomicReloadFencing() async throws {
    // 1. Real v2 TunnelPlan validation + NativeXrayCore.prepare re-preparation after live select A -> B.
    let container = FileManager.default.temporaryDirectory.appendingPathComponent("pr31-r1-ios-f1-\(UUID().uuidString)")
    let revDir = container.appendingPathComponent("Routing/Revisions", isDirectory: true)
    try FileManager.default.createDirectory(at: revDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: container) }

    let routeObj: [String: Any] = [
      "version": 2,
      "rules": [[
        "id": "rule-g1",
        "target": ["kind": "group", "slot": 0],
        "domains": ["domain:g1.example.invalid"],
        "ips": [String](),
        "origin": ["kind": "custom", "index": 0],
      ]],
      "fallbackAction": "proxy",
      "domainStrategy": "IPIfNonMatch",
      "dnsServers": ["1.1.1.1"],
    ]
    let routeData = try JSONSerialization.data(withJSONObject: routeObj, options: [.sortedKeys, .withoutEscapingSlashes])
    let routeDig = SHA256.hash(data: routeData).map { String(format: "%02x", $0) }.joined()
    let routeName = "route-model-\(routeDig).json"
    try routeData.write(to: revDir.appendingPathComponent(routeName), options: [.atomic])

    let servers: [TunnelPolicyRouting.Server] = [
      .init(slot: 0, secretRef: "ios.srv.a"),
      .init(slot: 1, secretRef: "ios.srv.b"),
    ]
    let groups: [TunnelPolicyRouting.Group] = [
      .init(slot: 0, strategy: "select", members: [0, 1], selected: 0),
    ]
    let initialCatDig = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 7, primarySecretRef: "ios.srv.a", primaryRoutingDigest: routeDig,
      failover: nil, servers: servers, groups: groups
    )
    var plan = TunnelPlan(
      schemaVersion: 2, secretRef: "ios.srv.a", socksPort: 10890, mtu: 1500,
      dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayProfile, fallbackAction: .proxy,
      routingRevision: routeName, routingDigest: routeDig, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: .defaults, failover: nil,
      policy: TunnelPolicyRouting(version: 1, revision: 7, catalogDigest: initialCatDig, servers: servers, groups: groups)
    )
    try plan.validate(budget: .ios)
    XCTAssertTrue(plan.applyLiveSelection(groupSlot: 0, memberSlot: 1))
    XCTAssertEqual(plan.policy?.groups[0].selected, 1)
    XCTAssertNotEqual(plan.policy?.catalogDigest, initialCatDig)
    try plan.validate(budget: .ios)

    func makeSecret(_ host: String) throws -> SecretValue {
      let profile: [String: Any] = [
        "outbounds": [[
          "tag": "proxy", "protocol": "vless",
          "settings": ["vnext": [["address": host, "port": 443, "users": [["id": "11111111-1111-4000-8000-000000000001", "encryption": "none"]]]]],
          "streamSettings": ["network": "tcp", "security": "none"],
        ]],
      ]
      return SecretValue(bytes: try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys]))
    }
    let core = NativeXrayCore()
    core.routingContainer = { container }
    var endpoint = try makeSecret("198.51.100.71")
    defer { endpoint.clear() }
    let secretMap: [String: SecretValue] = [
      "ios.srv.a": try makeSecret("198.51.100.71"),
      "ios.srv.b": try makeSecret("198.51.100.72"),
    ]
    let prepared = try await core.prepare(
      plan: plan, endpoint: &endpoint, servers: secretMap, inboundCredentials: nil, attempt: ProviderBoundaryEvidence.reset()
    )
    let manifestObj = try JSONSerialization.jsonObject(with: try XCTUnwrap(prepared.policyManifest)) as? [String: Any]
    let manifestGroups = manifestObj?["groups"] as? [[String: Any]] ?? []
    XCTAssertEqual((manifestGroups.first?["selected"] as? NSNumber)?.intValue, 1)

    // Sibling: preservingLiveSelections during Recovery adoption also recomputes catalogDigest cleanly.
    var adoptedPlan = TunnelPlan(
      schemaVersion: 2, secretRef: "ios.srv.b", socksPort: 10890, mtu: 1500,
      dnsServers: ["198.18.0.1"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayProfile, fallbackAction: .proxy,
      routingRevision: routeName, routingDigest: routeDig, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: .defaults, failover: nil,
      policy: TunnelPolicyRouting(
        version: 1, revision: 7,
        catalogDigest: try TunnelPolicyRouting.canonicalCatalogDigest(
          revision: 7, primarySecretRef: "ios.srv.b", primaryRoutingDigest: routeDig,
          failover: nil, servers: servers, groups: groups
        ),
        servers: servers, groups: groups
      )
    )
    adoptedPlan.preservingLiveSelections(from: plan.policy)
    XCTAssertEqual(adoptedPlan.policy?.groups[0].selected, 1)
    try adoptedPlan.validate(budget: .ios)

    // 2. ProviderAtomicReloadCoordinator fencing against cancellation and path move.
    final class ReloadStub: XrayCore, @unchecked Sendable {
      let lock = NSLock()
      var calls = 0
      var activeConfig = "old"
      var failRollback: Bool
      var entered: CheckedContinuation<Void, Never>?
      var release: CheckedContinuation<Void, Never>?
      var didEnter = false
      var didRelease = false
      init(failRollback: Bool) { self.failRollback = failRollback }
      func waitEntered() async {
        await withCheckedContinuation { cont in
          lock.withLock {
            if didEnter { cont.resume() } else { entered = cont }
          }
        }
      }
      func resumeReload() {
        let cont = lock.withLock { () -> CheckedContinuation<Void, Never>? in
          didRelease = true
          let c = release; release = nil; return c
        }
        cont?.resume()
      }
      func prepare(plan: TunnelPlan, endpoint: inout SecretValue, servers: [String: SecretValue],
                   inboundCredentials: InboundCredentials?, attempt: ProviderBoundaryAttempt) async throws -> PreparedXray {
        PreparedXray(config: "", addresses: [], memoryLimitBytes: 0)
      }
      func start(_ prepared: PreparedXray, attempt: ProviderBoundaryAttempt) async throws {}
      func stop() async throws {}
      func runningState() async -> CoreRunningState { .running }
      func metrics() async -> [String: UInt64] { [:] }
      func passesTraffic(url: String, timeout: Int) async -> Bool { true }
      func transfer(url: String, timeout: Int, idleMs: Int?) async -> String { "passed" }
      func failover() async -> ProviderFailoverStatus? { nil }
      func socketPathChanged() async -> Bool { false }
      func moveOpenedConnections(shouldRun: @escaping @Sendable () -> Bool) async {}
      func runPolicyCommand(_ method: String, payload: Data) async throws -> ProviderPolicySnapshot {
        ProviderPolicySnapshot(session: "ios-atomic", revision: 10, policySequence: 10, groups: [])
      }
      func reloadRoutingWithPolicy(
        configJSON: String, policyManifest: Data, session: String, expectedRevision: UInt64
      ) async throws -> ProviderPolicySnapshot {
        let num = lock.withLock { () -> Int in calls += 1; return calls }
        if num == 1 {
          let enterCont = lock.withLock { () -> CheckedContinuation<Void, Never>? in
            didEnter = true; let c = entered; entered = nil; return c
          }
          enterCont?.resume()
          await withCheckedContinuation { cont in
            lock.withLock {
              if didRelease { cont.resume() } else { release = cont }
            }
          }
        } else if failRollback {
          throw ProviderPolicyError.code("restart_needed")
        }
        lock.withLock { activeConfig = configJSON }
        return ProviderPolicySnapshot(session: session, revision: expectedRevision + 1, policySequence: expectedRevision + 1, groups: [])
      }
      #if DEBUG
      func injectExit() {}
      #endif
    }

    let mOld = Data("{\"version\":1,\"revision\":10}".utf8)
    let mNew = Data("{\"version\":1,\"revision\":11}".utf8)
    let oldCore = PreparedXray(config: "old", addresses: ["198.51.100.1"], memoryLimitBytes: 0, policyManifest: mOld)
    let newCore = PreparedXray(config: "new", addresses: ["198.51.100.1"], memoryLimitBytes: 0, policyManifest: mNew)

    final class AtomicFenceBox: @unchecked Sendable {
      let lock = NSLock()
      var tracker = ProviderPathTracker()
      var mutatedGen: ProviderLifecycleGeneration?
      var committed = false
    }

    // 2a. Mid-invoke path move with atomic rollback success.
    do {
      let lifecycle = ProviderLifecycleCoordinator()
      let gen = try XCTUnwrap(lifecycle.beginStart())
      lifecycle.markRunning(gen)
      guard case .admitted(gen) = lifecycle.beginSwitch() else { XCTFail("switch not admitted"); return }
      let box = AtomicFenceBox()
      let expectedPath = box.lock.withLock { () -> ProviderPathTracker.Token in
        box.tracker.pathChanged(signature: "wifi", satisfied: true, running: true)
        box.tracker.noteCore(box.tracker.token())
        return box.tracker.token()
      }
      let stub = ReloadStub(failRollback: false)
      let task = Task {
        await ProviderAtomicReloadCoordinator.attemptReload(
          xray: stub, generation: gen, oldCore: oldCore, candidate: newCore, expectedPath: expectedPath,
          hooks: .init(
            isActive: { lifecycle.isActive($0) },
            isPathCurrent: { _, tok in box.lock.withLock { box.tracker.token() == tok && box.tracker.satisfied } },
            markMutated: { g in box.lock.withLock { box.mutatedGen = g } },
            clearMutated: { g in box.lock.withLock { if box.mutatedGen == g { box.mutatedGen = nil } } },
            commitCandidate: { g, tok in
              box.lock.withLock {
                guard lifecycle.isActive(g), !Task.isCancelled, box.tracker.token() == tok, box.tracker.satisfied else { return false }
                box.tracker.noteCore(tok); box.committed = true; box.mutatedGen = nil; return true
              }
            }
          )
        )
      }
      await stub.waitEntered()
      XCTAssertEqual(box.lock.withLock { box.mutatedGen }, gen)
      box.lock.withLock { box.tracker.pathChanged(signature: "cell", satisfied: true, running: true) }
      stub.resumeReload()
      let outcome = await task.value
      XCTAssertEqual(outcome, .pathMoved(needsRestartRollback: false))
      XCTAssertFalse(box.lock.withLock { box.committed })
      XCTAssertNil(box.lock.withLock { box.mutatedGen })
      XCTAssertTrue(box.lock.withLock { box.tracker.moved })
      XCTAssertEqual(stub.lock.withLock { stub.activeConfig }, "old")
    }

    // 2b. Mid-invoke cancellation with failed rollback keeps mutation armed -> protectedFailure.
    do {
      let lifecycle = ProviderLifecycleCoordinator()
      let gen = try XCTUnwrap(lifecycle.beginStart())
      lifecycle.markRunning(gen)
      guard case .admitted(gen) = lifecycle.beginSwitch() else { XCTFail("switch not admitted"); return }
      let box = AtomicFenceBox()
      let expectedPath = box.lock.withLock { () -> ProviderPathTracker.Token in
        box.tracker.pathChanged(signature: "wifi", satisfied: true, running: true)
        box.tracker.noteCore(box.tracker.token())
        return box.tracker.token()
      }
      let stub = ReloadStub(failRollback: true)
      let task = Task {
        await ProviderAtomicReloadCoordinator.attemptReload(
          xray: stub, generation: gen, oldCore: oldCore, candidate: newCore, expectedPath: expectedPath,
          hooks: .init(
            isActive: { lifecycle.isActive($0) },
            isPathCurrent: { _, tok in box.lock.withLock { box.tracker.token() == tok && box.tracker.satisfied } },
            markMutated: { g in box.lock.withLock { box.mutatedGen = g } },
            clearMutated: { g in box.lock.withLock { if box.mutatedGen == g { box.mutatedGen = nil } } },
            commitCandidate: { g, tok in
              box.lock.withLock {
                guard lifecycle.isActive(g), !Task.isCancelled, box.tracker.token() == tok, box.tracker.satisfied else { return false }
                box.tracker.noteCore(tok); box.mutatedGen = nil; return true
              }
            }
          )
        )
      }
      await stub.waitEntered()
      task.cancel()
      stub.resumeReload()
      let outcome = await task.value
      XCTAssertEqual(outcome, .cancelled(restored: false))
      let stillMutated = box.lock.withLock { box.mutatedGen == gen }
      XCTAssertTrue(stillMutated)
      lifecycle.finishSwitch(gen, restored: !stillMutated)
      if stillMutated { lifecycle.protectFailure(gen) }
      XCTAssertEqual(lifecycle.state, .protectedFailure(gen))
    }
  }

  /// PR 31 R2 Finding 3: Production `ProviderEndpointRetryEngine` MUST arm `switchCommitted`
  /// BEFORE invoking native `reloadRoutingWithPolicy`, keep it armed across fallback restart
  /// rollback (e.g. when Go rejects lower-revision atomic rollback per reload.go:537), clear it
  /// ONLY after old-core restoration is confirmed, and leave it armed if restoration fails.
  @MainActor
  func testPR31Round2Finding3_ProductionEndpointRetryArmsSwitchCommittedAcrossAtomicReload() async throws {
    enum SyntheticFault: Error { case restoreStartFailed }
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr31-r2-f3-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let (plan, planDigest) = try makePR30ProviderPlan(tmpDir: tmpDir)
    let secrets = PR30MockSecretStore(items: [
      "srv.primary": Data("{\"outbounds\":[]}".utf8),
      "srv.opt": Data("{\"outbounds\":[]}".utf8),
    ])
    let oldManifest = Data(#"{"version":1,"revision":1,"groups":[]}"#.utf8)
    let newManifest = Data(#"{"version":1,"revision":2,"groups":[]}"#.utf8)
    let initialPrepared = PreparedXray(
      config: "old-policy-config", addresses: ["198.51.100.1"], memoryLimitBytes: 0, source: Data([1]),
      policyManifest: oldManifest, preparationDigest: "old-dig",
      retryableOptionalPaths: ["/outbounds/4/settings/vnext/0/address"]
    )
    let recoveredPrepared = PreparedXray(
      config: "new-policy-config", addresses: ["198.51.100.1"], memoryLimitBytes: 0, source: Data([2]),
      policyManifest: newManifest, preparationDigest: "new-dig",
      retryableOptionalPaths: []
    )
    let snapV1 = ProviderPolicySnapshot(session: "sess-retry", revision: 1, policySequence: 1, groups: [])
    let snapV2 = ProviderPolicySnapshot(session: "sess-retry", revision: 2, policySequence: 2, groups: [])

    for failFallbackRestore in [false, true] {
      final class ProbeState: @unchecked Sendable {
        let lock = NSLock()
        var prepareCalls = 0
        var reloadCalls = 0
        var sawMutatedInReload = false
        var sawMutatedInStop = false
        var sawMutatedInRestoreStart = false
        var harness: PR30ProviderHarness?
        var gen: ProviderLifecycleGeneration?
      }
      let probe = ProbeState()
      let retryCoord = EndpointRetryCoordinator(backoffSeconds: [60.0]) { _ in
        try await Task.sleep(for: .seconds(60))
      }
      let mockCore = PR30MockXrayCore(
        onPrepare: {
          let n = probe.lock.withLock { probe.prepareCalls += 1; return probe.prepareCalls }
          return n == 1 ? initialPrepared : recoveredPrepared
        },
        onStart: { prepared in
          if prepared.config == "old-policy-config" && probe.lock.withLock({ probe.reloadCalls > 0 }) {
            let (h, g) = probe.lock.withLock { (probe.harness, probe.gen) }
            let armed = h?.lock.withLock { h?.switchCommitted == g } ?? false
            probe.lock.withLock { probe.sawMutatedInRestoreStart = armed }
            if failFallbackRestore {
              throw SyntheticFault.restoreStartFailed
            }
          }
        },
        onStop: {
          let (h, g) = probe.lock.withLock { (probe.harness, probe.gen) }
          let armed = h?.lock.withLock { h?.switchCommitted == g } ?? false
          probe.lock.withLock { probe.sawMutatedInStop = armed }
        },
        onReadPolicyGroups: { snapV1 },
        onReloadWithPolicy: { config, _, _, _ in
          let call = probe.lock.withLock { probe.reloadCalls += 1; return probe.reloadCalls }
          let (h, g) = probe.lock.withLock { (probe.harness, probe.gen) }
          if call == 1 {
            let armed = h?.lock.withLock { h?.switchCommitted == g } ?? false
            probe.lock.withLock { probe.sawMutatedInReload = armed }
            // Simulate a network path move during the blocking native reload so commitCandidate returns false.
            h?.lock.withLock { h?.pathTracker.pathChanged(signature: "cellular", satisfied: true, running: true) }
            return snapV2
          }
          // Second call is atomic rollback to lower-revision oldManifest: simulate Go reload.go:537 rejection.
          throw ProviderPolicyError.code("policy_revision_conflict")
        }
      )
      let harness = PR30ProviderHarness(
        secretStore: secrets, xray: mockCore, endpointRetry: retryCoord,
        routingContainer: { tmpDir }, applySettings: { _ in }
      )
      harness.simulatePathChange(signature: "wifi-A", satisfied: true)
      try await harness.start(plan: plan, digest: planDigest)
      defer { _ = harness.engine.captureAndCancelRetries() }
      guard case .running(let gen) = harness.lifecycle.state else {
        XCTFail("expected harness in .running state after start, got \(harness.lifecycle.state)")
        return
      }
      probe.lock.withLock { probe.harness = harness; probe.gen = gen }
      let ctx = EndpointRetryCoordinator.Context(
        generation: gen.rawValue,
        session: harness.stopsCount,
        planDigest: planDigest.base64EncodedString(),
        pathToken: harness.lock.withLock { harness.pathTracker.token().version }
      )
      let outcome = try await harness.engine.runEndpointRetry(expectedContext: ctx)

      let (sawReload, sawStop, sawRestore, reloadCount) = probe.lock.withLock {
        (probe.sawMutatedInReload, probe.sawMutatedInStop, probe.sawMutatedInRestoreStart, probe.reloadCalls)
      }
      XCTAssertEqual(reloadCount, 2, "expected candidate reload + attempted atomic rollback")
      XCTAssertTrue(sawReload, "switchCommitted MUST be armed BEFORE blocking reloadRoutingWithPolicy in production retry engine")
      XCTAssertTrue(sawStop, "switchCommitted MUST remain armed during fallback xray.stop()")
      XCTAssertTrue(sawRestore, "switchCommitted MUST remain armed until oldCore restart completes")

      let finalCommitted = harness.lock.withLock { harness.switchCommitted }
      if failFallbackRestore {
        if case .stale = outcome {} else {
          XCTFail("expected .stale outcome when fallback restore fails, got \(outcome)")
        }
        XCTAssertEqual(finalCommitted, gen, "failed fallback restore MUST keep switchCommitted armed")
        if case .running(gen) = harness.lifecycle.state {
          XCTFail("failed fallback restore must not leave lifecycle in running state")
        }
      } else {
        if case .stillUnresolved = outcome {} else {
          XCTFail("expected .stillUnresolved outcome after path-moved rollback, got \(outcome)")
        }
        XCTAssertNil(finalCommitted, "confirmed oldCore restoration should clear switchCommitted")
        if case .running(gen) = harness.lifecycle.state {} else {
          XCTFail("confirmed oldCore restoration should remain in running state, got \(harness.lifecycle.state)")
        }
        XCTAssertTrue(harness.isPathMoved)
      }
    }
  }

  // MARK: - PR 35A: iOS SwiftUI Policy Editing, Groups, Impact, Repair & Safe Export

  @MainActor
  func testPR35ASingleSnapshotAtomicReloadConflictsAndDisambiguation() async throws {
    // Release capability gates MUST remain disabled in PR 35A (PR 36 controls rollout).
    XCTAssertEqual(ApplePolicyCapabilities.releasePolicyGroupImportVersion, 0)
    XCTAssertFalse(ApplePolicyCapabilities.releasePolicyGroupsEnabled)

    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-35a-snap-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: dir) }
    let defaults = UserDefaults(suiteName: "elarni.ios.35a.snap.\(UUID().uuidString)")!
    let model = IOSAppModel(storageDirectory: dir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await model.start()
    XCTAssertTrue(model.loaded)

    let longName = "Very Long International Streaming Edge Node Name For Dynamic Type And VoiceOver Verification 01"
    let feed1 = try IOSAssetFixtureServer { _ in
      .data(Data("""
      #profile-title: Alpha Provider
      vless://11111111-1111-4000-8000-000000000001@198.51.100.11:443?encryption=none&security=tls&sni=edge1.example.invalid&type=tcp#Edge%20Node
      vless://11111111-1111-4000-8000-000000000002@198.51.100.12:443?encryption=none&security=tls&sni=long1.example.invalid&type=tcp#\(longName.addingPercentEncoding(withAllowedCharacters: .urlFragmentAllowed)!)
      """.utf8))
    }
    let feed2 = try IOSAssetFixtureServer { _ in
      .data(Data("""
      #profile-title: Beta Provider
      vless://22222222-2222-4000-8000-000000000001@198.51.100.21:443?encryption=none&security=tls&sni=edge2.example.invalid&type=tcp#Edge%20Node
      vless://22222222-2222-4000-8000-000000000002@198.51.100.22:443?encryption=none&security=tls&sni=unique.example.invalid&type=tcp#Unique%20Node
      """.utf8))
    }
    defer { feed1.stop(); feed2.stop() }

    let sub1ID = try model.addSubscription("http://127.0.0.1:\(feed1.port)/sub-alpha")
    try await model.refresh(sub1ID, explicitImport: true)
    while let c = model.approval?.challenge { try await model.refresh(sub1ID, challenge: c, explicitImport: true) }

    let sub2ID = try model.addSubscription("http://127.0.0.1:\(feed2.port)/sub-beta")
    try await model.refresh(sub2ID, explicitImport: true)
    while let c = model.approval?.challenge { try await model.refresh(sub2ID, challenge: c, explicitImport: true) }

    let routeJSON = #"{"Name":"SnapshotProfile","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":[],"DirectSites":[],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    try await model.importInput(routeJSON)
    model.reload()

    // Single-snapshot open captures revision, profiles, groups, and disambiguated server choices atomically.
    let snap1 = model.policyEditingSnapshot()
    XCTAssertEqual(snap1.revision, model.coordinatedRevision)
    XCTAssertTrue(snap1.policyGroupsEnabled)
    let profile = try XCTUnwrap(snap1.profiles.first { $0.name == "SnapshotProfile" })

    // Duplicate server names across two subscriptions are disambiguated; unique and long names work cleanly.
    let edgeChoices = snap1.serverChoices.filter { $0.name == "Edge Node" }
    XCTAssertEqual(edgeChoices.count, 2)
    XCTAssertTrue(edgeChoices.allSatisfy(\.isDuplicateName))
    XCTAssertEqual(Set(edgeChoices.map(\.disambiguatedName)).count, 2, "disambiguated names must distinguish subscriptions")
    let uniqueChoice = try XCTUnwrap(snap1.serverChoices.first { $0.name == "Unique Node" })
    XCTAssertFalse(uniqueChoice.isDuplicateName)
    XCTAssertEqual(uniqueChoice.disambiguatedName, "Unique Node")
    let longChoice = try XCTUnwrap(snap1.serverChoices.first { $0.name == longName })
    XCTAssertTrue(longChoice.eligibility.isEligible)
    XCTAssertTrue(longChoice.matches("VoiceOver"))

    // Create a group at snap1.revision -> advances catalog to rev N+1 while snap1 stays frozen at rev N.
    var gDraft = PolicyGroupDraft(newID: "g-stream")
    gDraft.name = "Streaming"
    try gDraft.addMember(edgeChoices[0].ref, eligibility: .eligible)
    try model.saveEditedPolicyGroup(gDraft, expectedRevision: snap1.revision)
    XCTAssertEqual(snap1.policyGroups.count, 0, "snap1 must never mix stale rev-N content with rev-(N+1)")
    XCTAssertGreaterThan(model.coordinatedRevision, snap1.revision)

    // Every policy mutation using stale snap1.revision MUST refuse with policy_revision_conflict without silent overwrite.
    var stalePolicy = RoutingPolicyDocument(rules: [
      .builtin(action: "block"),
      .custom(id: "r-1", domains: ["domain:conflict.example.invalid"], ips: [], target: .server(uniqueChoice.ref)),
      .builtin(action: "proxy"),
      .builtin(action: "direct"),
    ])
    do {
      _ = try await model.saveRoutingProfile(profileID: profile.id, content: profile.json, policy: stalePolicy, expectedRevision: snap1.revision)
      XCTFail("stale saveRoutingProfile succeeded")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_revision_conflict") }

    do {
      try await model.saveRoutingProfileJSON(profileID: profile.id, content: profile.json, expectedRevision: snap1.revision)
      XCTFail("stale saveRoutingProfileJSON succeeded")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_revision_conflict") }

    do {
      try model.saveEditedPolicyGroup(gDraft, expectedRevision: snap1.revision)
      XCTFail("stale saveEditedPolicyGroup succeeded")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_revision_conflict") }

    do {
      try await model.deletePolicyGroupWithResolution(id: "g-stream", expectedRevision: snap1.revision, resolution: .block)
      XCTFail("stale deletePolicyGroupWithResolution succeeded")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_revision_conflict") }

    let sub1Node = try XCTUnwrap(model.subscriptions.first { $0.id == sub1ID }?.nodes.first)
    do {
      try await model.deleteServerWithResolution(sub1Node, expectedRevision: snap1.revision, resolution: .block)
      XCTFail("stale deleteServerWithResolution succeeded")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_revision_conflict") }

    let sub2 = try XCTUnwrap(model.subscriptions.first { $0.id == sub2ID })
    do {
      try await model.deleteSubscriptionWithResolution(sub2, expectedRevision: snap1.revision, resolution: .block)
      XCTFail("stale deleteSubscriptionWithResolution succeeded")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_revision_conflict") }

    // Atomic reload resolves both fresh revision and groups list together, allowing the save to succeed.
    let snap2 = model.policyEditingSnapshot()
    XCTAssertEqual(snap2.revision, model.coordinatedRevision)
    XCTAssertEqual(snap2.policyGroups.map(\.id), ["g-stream"])
    stalePolicy.rules.insert(.custom(id: "r-g", domains: ["domain:group.example.invalid"], ips: [], target: .group("g-stream")), at: 1)
    _ = try await model.saveRoutingProfile(profileID: profile.id, content: profile.json, policy: stalePolicy, expectedRevision: snap2.revision)
    XCTAssertEqual(model.policyEditingSnapshot().linkedProfileCount(for: "g-stream"), 1)
  }

  @MainActor
  func testPR35ALegacyPreservationSingleServerBudgetAndJSONReconciliation() async throws {
    // Default release-gated model (policyGroupsEnabled == false): single fixed-server rules still work without groups!
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-35a-legacy-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: dir) }
    let defaults = UserDefaults(suiteName: "elarni.ios.35a.legacy.\(UUID().uuidString)")!
    let defaultModel = IOSAppModel(storageDirectory: dir, userDefaults: defaults, watchesNetworkPath: false, releaseCheckpoint: .fixed)
    await defaultModel.start()
    XCTAssertFalse(defaultModel.isPolicyGroupsEnabled)

    let serverLinks = (1...9).map { i in
      "vless://11111111-1111-4000-8000-00000000000\(i)@198.51.100.\(10 + i):443?encryption=none&security=tls&sni=srv\(i).example.invalid&type=tcp#Srv\(i)"
    }.joined(separator: "\n")
    try await defaultModel.importInput(serverLinks)

    let legacyJSON = #"{"Name":"LegacyKeep","GlobalProxy":"true","RouteOrder":"block-direct-proxy","DomainStrategy":"IPIfNonMatch","BlockSites":["geosite:category-ads-all"],"DirectSites":["domain:local.example"],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[],"ManagedSources":[{"id":"m-list","url":"https://lists.example/keep.txt","destination":"direct","matchMode":"exact"}]}"#
    try await defaultModel.importInput(legacyJSON)
    defaultModel.reload()

    let routingURL = dir.appendingPathComponent("Routing/routing-v1.json")
    let snap0 = defaultModel.policyEditingSnapshot()
    let prof0 = try XCTUnwrap(snap0.profiles.first { $0.name == "LegacyKeep" })
    let rawBeforeOpen = try Data(contentsOf: routingURL)

    // 1. Opening and dismissing (or saving with zero edits) a legacy profile leaves disk JSON byte-for-byte untouched.
    let untouchedDraft = RoutingDraft(prof0, policy: snap0.policy(profileID: prof0.id))
    XCTAssertNil(untouchedDraft.policy)
    _ = try await defaultModel.saveRoutingProfile(
      profileID: prof0.id,
      content: String(decoding: try JSONSerialization.data(withJSONObject: untouchedDraft.validated(), options: [.sortedKeys]), as: UTF8.self),
      policy: untouchedDraft.policy,
      expectedRevision: snap0.revision
    )
    XCTAssertEqual(try Data(contentsOf: routingURL), rawBeforeOpen, "opening/saving untouched legacy draft must not rewrite JSON")

    // 2. Pure legacy edit keeps schemaVersion == 1 and preserves provider keys.
    var legacyDraft = RoutingDraft(prof0, policy: nil)
    legacyDraft.add("domain:more.example", to: .direct, network: false)
    let legacyUpdatedContent = String(decoding: try JSONSerialization.data(withJSONObject: try legacyDraft.validated(), options: [.sortedKeys]), as: UTF8.self)
    _ = try await defaultModel.saveRoutingProfile(profileID: prof0.id, content: legacyUpdatedContent, policy: nil, expectedRevision: snap0.revision)
    let onDiskAfterLegacy = try XCTUnwrap(JSONSerialization.jsonObject(with: savedCatalog(routingURL)) as? [String: Any])
    XCTAssertEqual(onDiskAfterLegacy["schemaVersion"] as? Int, 1)
    let profAfterLegacy = try XCTUnwrap(defaultModel.routingProfiles.first { $0.id == prof0.id })
    let profAfterLegacyObj = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(profAfterLegacy.json.utf8)) as? [String: Any])
    XCTAssertEqual(profAfterLegacyObj["DomainStrategy"] as? String, "IPIfNonMatch")

    // 3. Single fixed-server rule works WITHOUT any PolicyGroup even with policyGroupsEnabled == false,
    //    and preserves untouched managed list provider keys.
    let snap1 = defaultModel.policyEditingSnapshot()
    XCTAssertEqual(snap1.serverChoices.count, 9)
    var policyDraft = RoutingDraft(profAfterLegacy, policy: snap1.policy(profileID: prof0.id))
    policyDraft.setManagedTarget(sourceID: "m-list", target: .server(snap1.serverChoices[0].ref))
    _ = policyDraft.addCustomRule(domains: ["domain:single-server.example.invalid"], ips: [], target: .server(snap1.serverChoices[1].ref))
    let policyDraftContent = String(decoding: try JSONSerialization.data(withJSONObject: try policyDraft.validated(), options: [.sortedKeys]), as: UTF8.self)
    _ = try await defaultModel.saveRoutingProfile(
      profileID: prof0.id,
      content: policyDraftContent,
      policy: policyDraft.policy,
      expectedRevision: snap1.revision
    )
    let profAfterPolicy = try XCTUnwrap(defaultModel.routingProfiles.first { $0.id == prof0.id })
    let profAfterPolicyObj = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(profAfterPolicy.json.utf8)) as? [String: Any])
    XCTAssertEqual(profAfterPolicyObj["DomainStrategy"] as? String, "IPIfNonMatch")
    let managedEntry = try XCTUnwrap((profAfterPolicyObj["ManagedSources"] as? [[String: Any]])?.first)
    XCTAssertEqual(managedEntry["url"] as? String, "https://lists.example/keep.txt")
    XCTAssertEqual(managedEntry["matchMode"] as? String, "exact")

    // 4. Over-budget (> 8 unique policy servers on iOS) is refused BEFORE saving with zero store mutation.
    let snap2 = defaultModel.policyEditingSnapshot()
    var overBudgetRules: [PolicyRule] = [.builtin(action: "block"), .managed(sourceId: "m-list", target: .server(snap2.serverChoices[0].ref))]
    for (i, choice) in snap2.serverChoices.enumerated() {
      overBudgetRules.append(.custom(id: "r-over-\(i)", domains: ["domain:over\(i).example.invalid"], ips: [], target: .server(choice.ref)))
    }
    overBudgetRules.append(.builtin(action: "proxy"))
    overBudgetRules.append(.builtin(action: "direct"))
    let overBudgetPolicy = RoutingPolicyDocument(rules: overBudgetRules)
    let budgetProblem = defaultModel.draftPolicyProblem(
      profileID: prof0.id,
      profileObject: profAfterPolicyObj,
      policy: overBudgetPolicy,
      groups: snap2.policyGroups
    )
    XCTAssertEqual(budgetProblem?.dimension, "additionalUniquePolicyServers")
    let revBeforeOverBudget = defaultModel.coordinatedRevision
    do {
      _ = try await defaultModel.saveRoutingProfile(
        profileID: prof0.id,
        content: profAfterPolicy.json,
        policy: overBudgetPolicy,
        expectedRevision: snap2.revision
      )
      XCTFail("over-budget 9-server policy saved on iOS")
    } catch RoutingStoreError.policy(let err) {
      XCTAssertEqual(err.code, "policy_budget_exceeded")
      XCTAssertEqual(err.dimension, "additionalUniquePolicyServers")
    }
    XCTAssertEqual(defaultModel.coordinatedRevision, revBeforeOverBudget)

    // 5. Raw JSON editor (`saveRoutingProfileJSON`): removing a bound managed list prompts (throws
    //    policy_reference_missing / managedSourceRemoved) with zero mutation, then succeeds when explicitly confirmed.
    var strippedObj = profAfterPolicyObj
    strippedObj["ManagedSources"] = []
    let strippedJSON = String(decoding: try JSONSerialization.data(withJSONObject: strippedObj, options: [.sortedKeys]), as: UTF8.self)
    do {
      try await defaultModel.saveRoutingProfileJSON(
        profileID: prof0.id,
        content: strippedJSON,
        expectedRevision: defaultModel.coordinatedRevision,
        discardRemovedPolicyRules: false
      )
      XCTFail("removing bound managed list via raw JSON succeeded without approval")
    } catch RoutingStoreError.policy(let err) {
      XCTAssertEqual(err.code, "policy_reference_missing")
      XCTAssertEqual(err.reason, "managedSourceRemoved")
    }
    try await defaultModel.saveRoutingProfileJSON(
      profileID: prof0.id,
      content: strippedJSON,
      expectedRevision: defaultModel.coordinatedRevision,
      discardRemovedPolicyRules: true
    )
    let reconciledPolicy = try XCTUnwrap(defaultModel.routingPolicy(profileID: prof0.id))
    XCTAssertFalse(reconciledPolicy.rules.contains(where: {
      if case .managed("m-list", _) = $0 { return true }
      return false
    }))
    XCTAssertTrue(reconciledPolicy.rules.contains(where: {
      if case .custom(_, let d, _, _) = $0 { return d == ["domain:single-server.example.invalid"] }
      return false
    }))

    // 6. Removing a bound managed list inside RoutingEditor (`saveRoutingProfile`) reconciles cleanly in one call.
    let snap3 = defaultModel.policyEditingSnapshot()
    let prof3 = try XCTUnwrap(snap3.profile(id: prof0.id))
    var editorDraft = RoutingDraft(prof3, policy: snap3.policy(profileID: prof0.id))
    editorDraft.addSource(url: "https://lists.example/temp.txt", destination: "proxy", target: .server(snap3.serverChoices[0].ref))
    let addedContent = String(decoding: try JSONSerialization.data(withJSONObject: try editorDraft.validated(), options: [.sortedKeys]), as: UTF8.self)
    _ = try await defaultModel.saveRoutingProfile(profileID: prof0.id, content: addedContent, policy: editorDraft.policy, expectedRevision: snap3.revision)

    let snap4 = defaultModel.policyEditingSnapshot()
    let prof4 = try XCTUnwrap(snap4.profile(id: prof0.id))
    var removeDraft = RoutingDraft(prof4, policy: snap4.policy(profileID: prof0.id))
    XCTAssertEqual(removeDraft.sources.count, 1)
    removeDraft.removeSource(at: 0)
    let removedContent = String(decoding: try JSONSerialization.data(withJSONObject: try removeDraft.validated(), options: [.sortedKeys]), as: UTF8.self)
    _ = try await defaultModel.saveRoutingProfile(profileID: prof0.id, content: removedContent, policy: removeDraft.policy, expectedRevision: snap4.revision)
    let finalPolicy = defaultModel.policyEditingSnapshot().policy(profileID: prof0.id)
    XCTAssertFalse(finalPolicy?.rules.contains(where: { if case .managed = $0 { return true }; return false }) == true)
  }

  @MainActor
  func testPR35ADeleteImpactConfirmationRepairAndSafePortableExport() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-35a-impact-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: dir) }
    let defaults = UserDefaults(suiteName: "elarni.ios.35a.impact.\(UUID().uuidString)")!
    let model = IOSAppModel(storageDirectory: dir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await model.start()

    let localServers = """
    vless://11111111-1111-4000-8000-000000000001@198.51.100.41:443?encryption=none&security=tls&sni=a.example.invalid&type=tcp#LocalA
    vless://22222222-2222-4000-8000-000000000002@198.51.100.42:443?encryption=none&security=tls&sni=b.example.invalid&type=tcp#LocalB
    vless://33333333-3333-4000-8000-000000000003@198.51.100.43:443?encryption=none&security=tls&sni=c.example.invalid&type=tcp#LocalC
    vless://44444444-4444-4000-8000-000000000004@198.51.100.44:443?encryption=none&security=tls&sni=d.example.invalid&type=tcp#LocalD
    """
    try await model.importInput(localServers)

    let remoteFeed = try IOSAssetFixtureServer { _ in
      .data(Data("""
      #hide-url: yes
      vless://55555555-5555-4000-8000-000000000005@198.51.100.45:443?encryption=none&security=tls&sni=r1.example.invalid&type=tcp#Remote1
      """.utf8))
    }
    defer { remoteFeed.stop() }
    let remoteSubID = try model.addSubscription("http://127.0.0.1:\(remoteFeed.port)/restricted")
    try await model.refresh(remoteSubID, explicitImport: true)
    while let c = model.approval?.challenge { try await model.refresh(remoteSubID, challenge: c, explicitImport: true) }

    let baseProfileJSON = #"{"Name":"PolicyExport","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":["geosite:category-ads-all"],"DirectSites":["domain:direct.example"],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    let legacyProfileJSON = #"{"Name":"PlainLegacy","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":[],"DirectSites":["domain:ok.example"],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    try await model.importInput(baseProfileJSON)
    try await model.importInput(legacyProfileJSON)
    model.reload()

    let snap0 = model.policyEditingSnapshot()
    let localSub = try XCTUnwrap(snap0.subscriptions.first { $0.id != remoteSubID })
    let nodeA = try XCTUnwrap(localSub.nodes.first { $0.name == "LocalA" })
    let nodeB = try XCTUnwrap(localSub.nodes.first { $0.name == "LocalB" })
    let nodeC = try XCTUnwrap(localSub.nodes.first { $0.name == "LocalC" })
    let nodeD = try XCTUnwrap(localSub.nodes.first { $0.name == "LocalD" })
    let remoteSub = try XCTUnwrap(snap0.subscriptions.first { $0.id == remoteSubID })
    let remoteNode = try XCTUnwrap(remoteSub.nodes.first)
    let refA = PolicyServerRef(subscriptionId: localSub.id, nodeId: nodeA.id)
    let refB = PolicyServerRef(subscriptionId: localSub.id, nodeId: nodeB.id)
    let refC = PolicyServerRef(subscriptionId: localSub.id, nodeId: nodeC.id)
    let refD = PolicyServerRef(subscriptionId: localSub.id, nodeId: nodeD.id)
    let refR = PolicyServerRef(subscriptionId: remoteSub.id, nodeId: remoteNode.id)
    let policyProf = try XCTUnwrap(snap0.profiles.first { $0.name == "PolicyExport" })
    let legacyProf = try XCTUnwrap(snap0.profiles.first { $0.name == "PlainLegacy" })

    // Select nodeD so nodeA/nodeB/nodeC can be deleted cleanly (Catalog forbids deleting the active selected node).
    try await model.select(nodeD)
    model.reload()

    // Create two shared groups and attach them + fixed servers to PolicyExport.
    var g1 = PolicyGroupDraft(newID: "g-alpha")
    g1.name = "SecretAlphaGroup"
    try g1.addMember(refA, eligibility: .eligible)
    try g1.addMember(refB, eligibility: .eligible)
    try model.saveEditedPolicyGroup(g1, expectedRevision: model.coordinatedRevision)

    var g2 = PolicyGroupDraft(newID: "g-beta")
    g2.name = "SecretBetaGroup"
    g2.setStrategy(.fallback)
    try g2.addMember(refC, eligibility: .eligible)
    try model.saveEditedPolicyGroup(g2, expectedRevision: model.coordinatedRevision)

    let policyDoc = RoutingPolicyDocument(rules: [
      .builtin(action: "block"),
      .custom(id: "r-srv", domains: ["domain:fixed-a.example.invalid"], ips: [], target: .server(refA)),
      .custom(id: "r-grp1", domains: ["domain:grp-alpha.example.invalid"], ips: [], target: .group("g-alpha")),
      .custom(id: "r-grp2", domains: ["domain:grp-beta.example.invalid"], ips: [], target: .group("g-beta")),
      .custom(id: "r-rem", domains: ["domain:remote-r.example.invalid"], ips: [], target: .server(refR)),
      .builtin(action: "proxy"),
      .builtin(action: "direct"),
    ])
    _ = try await model.saveRoutingProfile(
      profileID: policyProf.id,
      content: policyProf.json,
      policy: policyDoc,
      expectedRevision: model.coordinatedRevision
    )

    // 1. Safe portable export: lossless legacy vs lossy policy (consent required, zero leaks, catalog untouched).
    let legacyPreview = try model.previewRoutingExport(profileID: legacyProf.id)
    XCTAssertTrue(legacyPreview.representable)
    XCTAssertFalse(legacyPreview.requiresLossConsent)
    let legacyExport = try model.performRoutingExport(profileID: legacyProf.id, acceptLoss: false, allowManagedSnapshot: false)
    XCTAssertNotNil(legacyExport.exportedContent)

    let policyBeforeExport = model.routingPolicy(profileID: policyProf.id)
    let lossPreview = try model.previewRoutingExport(profileID: policyProf.id)
    XCTAssertTrue(lossPreview.representable)
    XCTAssertTrue(lossPreview.hasLoss)
    XCTAssertTrue(lossPreview.requiresLossConsent)
    XCTAssertEqual(lossPreview.downgradedServerRules, 2)
    XCTAssertEqual(lossPreview.downgradedGroupRules, 2)
    let unconsented = try model.performRoutingExport(profileID: policyProf.id, acceptLoss: false, allowManagedSnapshot: false)
    XCTAssertEqual(unconsented.status, "consentRequired")
    XCTAssertEqual(unconsented.refusalReason, "lossConsentRequired")
    XCTAssertNil(unconsented.exportedContent, "lossy export MUST NOT return content without explicit acceptLoss consent")
    let exported = try model.performRoutingExport(profileID: policyProf.id, acceptLoss: true, allowManagedSnapshot: false)
    let exportedContent = try XCTUnwrap(exported.exportedContent)
    XCTAssertFalse(exportedContent.contains("SecretAlphaGroup"), "private group name leaked into portable export")
    XCTAssertFalse(exportedContent.contains("SecretBetaGroup"), "private group name leaked into portable export")
    XCTAssertFalse(exportedContent.contains(nodeA.id), "local server ID leaked into portable export")
    XCTAssertFalse(exportedContent.contains("g-alpha"), "local group ID leaked into portable export")
    XCTAssertTrue(exportedContent.contains("domain:fixed-a.example.invalid"), "rule matcher projected to Block")
    XCTAssertEqual(model.routingPolicy(profileID: policyProf.id), policyBeforeExport, "export MUST NOT mutate catalog")

    // Unrepresentable rule ordering (overlapping Block-projected rule before Direct before broader Block -> cycle!) fails closed.
    let unsafeOrderProfile = #"{"Name":"UnsafeOrder","GlobalProxy":"true","RouteOrder":"direct-block-proxy","BlockSites":["domain:com"],"DirectSites":["domain:example.com"],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    try await model.importInput(unsafeOrderProfile)
    model.reload()
    let unsafeProf = try XCTUnwrap(model.routingProfiles.first { $0.name == "UnsafeOrder" })
    _ = try await model.saveRoutingProfile(
      profileID: unsafeProf.id,
      content: unsafeProf.json,
      policy: RoutingPolicyDocument(rules: [
        .custom(id: "r-top", domains: ["full:first.example.com"], ips: [], target: .server(refA)),
        .builtin(action: "direct"),
        .builtin(action: "block"),
        .builtin(action: "proxy"),
      ]),
      expectedRevision: model.coordinatedRevision
    )
    let unsafePreview = try model.previewRoutingExport(profileID: unsafeProf.id)
    XCTAssertFalse(unsafePreview.representable)
    XCTAssertEqual(unsafePreview.status, "notRepresentable")
    XCTAssertEqual(unsafePreview.refusalReason, "unsafeRuleOrdering")
    do {
      _ = try model.performRoutingExport(profileID: unsafeProf.id, acceptLoss: true, allowManagedSnapshot: false)
      XCTFail("unrepresentable profile exported")
    } catch RoutingStoreError.policy(let err) {
      XCTAssertEqual(err.code, "routing_export_not_representable")
    }

    // 2. Delete impact preview + revision-bound resolution for in-use PolicyGroup (replaceWithServer & block).
    let groupImpact = try model.previewPolicyImpact(mutations: [.deleteGroup("g-beta")])
    XCTAssertTrue(groupImpact.hasImpact)
    XCTAssertEqual(groupImpact.affectedRules.count, 1)
    do {
      try await model.deletePolicyGroupWithResolution(id: "g-beta", expectedRevision: groupImpact.revision, resolution: nil)
      XCTFail("in-use group deleted without resolution")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_group_in_use") }
    try await model.deletePolicyGroupWithResolution(id: "g-beta", expectedRevision: groupImpact.revision, resolution: .replaceWithServer(refD))
    XCTAssertNil(model.policyGroupsList.first { $0.id == "g-beta" })
    if case .custom("r-grp2", _, _, .server(refD)) = model.routingPolicy(profileID: policyProf.id)?.rules.first(where: {
      if case .custom("r-grp2", _, _, _) = $0 { return true }; return false
    }) {} else {
      XCTFail("r-grp2 was not updated to replacement server refD")
    }

    // 3. Delete impact preview + replacement resolution for single server referenced by both rule and group.
    let srvImpact = try model.previewPolicyImpact(mutations: [.deleteServer(refA)])
    XCTAssertTrue(srvImpact.hasImpact)
    XCTAssertGreaterThanOrEqual(srvImpact.affectedRules.count, 1)
    XCTAssertEqual(srvImpact.affectedGroups.map(\.id), ["g-alpha"])
    try await model.deleteServerWithResolution(nodeA, expectedRevision: srvImpact.revision, resolution: .replaceWithServer(refC))
    let updatedAlpha = try XCTUnwrap(model.policyGroupsList.first { $0.id == "g-alpha" })
    XCTAssertEqual(updatedAlpha.members.map(\.server), [refC, refB])
    XCTAssertNil(updatedAlpha.blockedReason)
    if case .custom("r-srv", _, _, .server(refC)) = model.routingPolicy(profileID: policyProf.id)?.rules.first(where: {
      if case .custom("r-srv", _, _, _) = $0 { return true }; return false
    }) {} else {
      XCTFail("r-srv was not rewritten to replacement refC")
    }

    // 4. Pending identity confirmation & unavailable rule repair via PolicyEditingSnapshot + Repair APIs.
    let editedCJSON = #"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"203.0.113.99","port":443,"users":[{"id":"99999999-1111-4000-8000-000000000099","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"changed-c.example.invalid"}}}]}"#
    try await model.replaceNodeConfig(nodeC, text: editedCJSON)
    model.reload()
    let repairSnap = model.policyEditingSnapshot()
    XCTAssertGreaterThan(repairSnap.repairSummary.affectedCount, 0)
    XCTAssertFalse(repairSnap.pendingIdentityItems.isEmpty, "editing referenced server must produce pending identity items")

    for pending in repairSnap.pendingIdentityItems {
      let fresh = model.policyEditingSnapshot()
      if case .customRule(let pid, let rid) = pending.locator, pid == policyProf.id, rid == "r-srv" {
        _ = try model.confirmRoutingTarget(PolicyIdentityConfirmation(
          locator: pending.locator,
          expectedRevision: fresh.revision,
          candidateServer: pending.candidateServer,
          candidateIdentityDigest: pending.candidateIdentityDigest,
          decision: .acceptCandidate
        ))
      } else {
        _ = try model.confirmRoutingTarget(PolicyIdentityConfirmation(
          locator: pending.locator,
          expectedRevision: fresh.revision,
          candidateServer: pending.candidateServer,
          candidateIdentityDigest: pending.candidateIdentityDigest,
          decision: .acceptCandidate
        ))
      }
    }
    XCTAssertTrue(model.policyEditingSnapshot().pendingIdentityItems.isEmpty)

    // Delete subscription with approvedImpact=true (without rewriting rule first) -> leaves unavailable rule, then repair it!
    let subImpact = try model.previewPolicyImpact(mutations: [.removeSubscription(remoteSubID)])
    XCTAssertTrue(subImpact.hasImpact)
    try await model.delete(remoteSub, expectedRevision: subImpact.revision, approvedImpact: true)
    model.reload()
    let unavailSnap = model.policyEditingSnapshot()
    let brokenRule = try XCTUnwrap(unavailSnap.unavailableRules.first { $0.profileID == policyProf.id && $0.ruleID == "r-rem" })
    XCTAssertEqual(brokenRule.reason, .missing)
    try model.repairUnavailableRule(
      profileID: brokenRule.profileID,
      ruleKind: brokenRule.ruleKind,
      ruleID: brokenRule.ruleID,
      replacement: .server(refD),
      expectedRevision: unavailSnap.revision
    )
    XCTAssertTrue(model.policyEditingSnapshot().unavailableRules.filter { $0.profileID == policyProf.id && $0.ruleID == "r-rem" }.isEmpty)
    if case .custom("r-rem", _, _, .server(refD)) = model.routingPolicy(profileID: policyProf.id)?.rules.first(where: {
      if case .custom("r-rem", _, _, _) = $0 { return true }; return false
    }) {} else {
      XCTFail("repairUnavailableRule did not update r-rem to refD")
    }

    // 5. Batch server deletion impact preview + .block resolution across rule & shared group.
    let batchImpact = try model.previewPolicyImpact(mutations: [.deleteServer(refB), .deleteServer(refC)])
    XCTAssertTrue(batchImpact.hasImpact)
    XCTAssertEqual(batchImpact.affectedGroups.first(where: { $0.id == "g-alpha" })?.wouldEmptyGroup, true)
    XCTAssertEqual(batchImpact.affectedRules.first(where: { $0.ruleID == "r-grp1" })?.consequence, "groupBecomesBlocked")
    try await model.deleteNodesWithResolution([nodeB, nodeC], expectedRevision: batchImpact.revision, resolution: .block)
    if case .custom("r-srv", _, _, .block) = model.routingPolicy(profileID: policyProf.id)?.rules.first(where: {
      if case .custom("r-srv", _, _, _) = $0 { return true }; return false
    }) {} else {
      XCTFail("batch deleteNodesWithResolution(.block) did not rewrite r-srv to .block")
    }
    let emptiedAlpha = try XCTUnwrap(model.policyGroupsList.first { $0.id == "g-alpha" })
    XCTAssertTrue(emptiedAlpha.members.isEmpty)
    XCTAssertNotNil(emptiedAlpha.blockedReason)

    // Deleting emptied in-use group with .block rewrites referencing rule to .block and deletes group cleanly.
    let alphaDelImpact = try model.previewPolicyImpact(mutations: [.deleteGroup("g-alpha")])
    XCTAssertTrue(alphaDelImpact.hasImpact)
    try await model.deletePolicyGroupWithResolution(id: "g-alpha", expectedRevision: alphaDelImpact.revision, resolution: .block)
    XCTAssertNil(model.policyGroupsList.first { $0.id == "g-alpha" })
    if case .custom("r-grp1", _, _, .block) = model.routingPolicy(profileID: policyProf.id)?.rules.first(where: {
      if case .custom("r-grp1", _, _, _) = $0 { return true }; return false
    }) {} else {
      XCTFail("deletePolicyGroupWithResolution(.block) did not rewrite r-grp1 to .block")
    }
  }

  // MARK: - PR 35A Round 1 Regression Tests (Findings 1–6)

  /// Round 1 Findings 1 & 5:
  /// - Cancelling group deletion keeps `PolicyGroupEditorState.snapshot.revision` pinned so Save conflicts on concurrent edits.
  /// - Reloading after concurrent group deletion marks `deletedRemotely` / disables Save, and `saveEditedPolicyGroup` refuses recreation.
  /// - Two empty groups in the catalog do not deadlock repairing one group, creating a profile, or performing combined profile edits.
  @MainActor
  func testPR35ARound1GroupDeleteCancelReloadAndMultipleEmptyGroupRepair() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-35a-r1-g-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: dir) }
    let defaults = UserDefaults(suiteName: "elarni.ios.35a.r1.g.\(UUID().uuidString)")!
    let model = IOSAppModel(storageDirectory: dir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await model.start()

    let links = """
    vless://11111111-1111-4000-8000-000000000001@198.51.100.51:443?encryption=none&security=tls&sni=g1.example.invalid&type=tcp#Node1
    vless://22222222-2222-4000-8000-000000000002@198.51.100.52:443?encryption=none&security=tls&sni=g2.example.invalid&type=tcp#Node2
    vless://33333333-3333-4000-8000-000000000003@198.51.100.53:443?encryption=none&security=tls&sni=g3.example.invalid&type=tcp#Node3
    vless://44444444-4444-4000-8000-000000000004@198.51.100.54:443?encryption=none&security=tls&sni=g4.example.invalid&type=tcp#Node4
    """
    try await model.importInput(links)
    let routeJSON = #"{"Name":"TwoEmptyBase","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":[],"DirectSites":[],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    try await model.importInput(routeJSON)
    model.reload()

    let sub = try XCTUnwrap(model.subscriptions.first)
    let n1 = try XCTUnwrap(sub.nodes.first { $0.name == "Node1" })
    let n2 = try XCTUnwrap(sub.nodes.first { $0.name == "Node2" })
    let n3 = try XCTUnwrap(sub.nodes.first { $0.name == "Node3" })
    let n4 = try XCTUnwrap(sub.nodes.first { $0.name == "Node4" })
    try await model.select(n4)
    model.reload()

    let ref1 = PolicyServerRef(subscriptionId: sub.id, nodeId: n1.id)
    let ref2 = PolicyServerRef(subscriptionId: sub.id, nodeId: n2.id)
    let ref3 = PolicyServerRef(subscriptionId: sub.id, nodeId: n3.id)

    // Create g-edit at rev N and open PolicyGroupEditorState at rev N.
    var gEdit = PolicyGroupDraft(newID: "g-edit")
    gEdit.name = "OriginalGroup"
    try gEdit.addMember(ref1, eligibility: .eligible)
    try model.saveEditedPolicyGroup(gEdit, expectedRevision: model.coordinatedRevision)

    let snapN = model.policyEditingSnapshot()
    let loadedGroup = try XCTUnwrap(snapN.group(id: "g-edit"))
    var editor = PolicyGroupEditorState(group: loadedGroup, snapshot: snapN)
    editor.draft.name = "LocalEdit"

    // A change elsewhere leaves what the editors opened as it was, so their saves name the new revision.
    let profileID = try XCTUnwrap(snapN.profiles.first { $0.name == "TwoEmptyBase" }).id
    var other = PolicyGroupDraft(newID: "g-other")
    other.name = "Other"
    try other.addMember(ref2, eligibility: .eligible)
    try model.saveEditedPolicyGroup(other, expectedRevision: snapN.revision)
    let later = model.policyEditingSnapshot()
    XCTAssertGreaterThan(later.revision, snapN.revision)
    XCTAssertTrue(snapN.same(in: later, group: "g-edit"))
    XCTAssertTrue(snapN.same(in: later, profile: profileID))
    try await model.saveRoutingProfileJSON(
      profileID: profileID, content: routeJSON.replacingOccurrences(
        of: #""DirectSites":[]"#, with: #""DirectSites":["domain:elsewhere.example"]"#),
      expectedRevision: later.revision, discardRemovedPolicyRules: false)
    XCTAssertFalse(snapN.same(in: model.policyEditingSnapshot(), profile: profileID))

    // Concurrent edit of the group itself advances the catalog again.
    var concurrent = PolicyGroupDraft(group: loadedGroup)
    concurrent.name = "ConcurrentEdit"
    try model.saveEditedPolicyGroup(concurrent, expectedRevision: model.coordinatedRevision)
    XCTAssertFalse(snapN.same(in: model.policyEditingSnapshot(), group: "g-edit"))
    XCTAssertGreaterThan(model.coordinatedRevision, snapN.revision)

    // Finding 1a: Tapping Delete and cancelling MUST NOT advance editor.snapshot.revision!
    let impact = try model.previewPolicyImpact(mutations: [.deleteGroup("g-edit")])
    let action = editor.evaluateDelete(freshSnapshot: model.policyEditingSnapshot(), impact: impact)
    if case .confirmUnused(let delRev) = action {
      XCTAssertEqual(delRev, snapN.revision)
    } else {
      XCTFail("expected confirmUnused pinned to snapN.revision")
    }
    XCTAssertEqual(editor.snapshot.revision, snapN.revision, "cancelling delete must keep editor pinned to original loaded revision")
    do {
      try model.saveEditedPolicyGroup(editor.draft, expectedRevision: editor.snapshot.revision)
      XCTFail("Save after cancelled delete bypassed revision protection")
    } catch RoutingStoreError.policy(let err) {
      XCTAssertEqual(err.code, "policy_revision_conflict")
    }
    XCTAssertEqual(model.policyGroupsList.first(where: { $0.id == "g-edit" })?.name, "ConcurrentEdit")

    // Finding 1b: Concurrently deleting the group + Reloading marks deletedRemotely, disables Save, and model refuses recreation.
    try await model.deletePolicyGroupWithResolution(id: "g-edit", expectedRevision: model.coordinatedRevision, resolution: nil)
    editor.reloadAtomically(from: model.policyEditingSnapshot())
    XCTAssertTrue(editor.deletedRemotely)
    XCTAssertFalse(editor.canSave, "Reload after concurrent deletion must disable Save")
    do {
      try model.saveEditedPolicyGroup(editor.draft, expectedRevision: editor.snapshot.revision)
      XCTFail("saveEditedPolicyGroup silently recreated a concurrently deleted group")
    } catch RoutingStoreError.policy(let err) {
      XCTAssertEqual(err.code, "policy_reference_missing")
      XCTAssertEqual(err.reason, "groupDeleted")
    }
    XCTAssertNil(model.policyGroupsList.first { $0.id == "g-edit" })

    // Finding 5: Two empty groups referenced by a profile must NOT deadlock repairing one group,
    // creating a new profile, or saving a combined JSON + policy edit on another profile.
    var g1 = PolicyGroupDraft(newID: "g-empty-1"); g1.name = "EmptyOne"
    try g1.addMember(ref1, eligibility: .eligible)
    try model.saveEditedPolicyGroup(g1, expectedRevision: model.coordinatedRevision)

    var g2 = PolicyGroupDraft(newID: "g-empty-2"); g2.name = "EmptyTwo"
    try g2.addMember(ref2, eligibility: .eligible)
    try model.saveEditedPolicyGroup(g2, expectedRevision: model.coordinatedRevision)

    let baseProf = try XCTUnwrap(model.routingProfiles.first { $0.name == "TwoEmptyBase" })
    _ = try await model.saveRoutingProfile(
      profileID: baseProf.id,
      content: baseProf.json,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-e1", domains: ["domain:e1.example.invalid"], ips: [], target: .group("g-empty-1")),
        .custom(id: "r-e2", domains: ["domain:e2.example.invalid"], ips: [], target: .group("g-empty-2")),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: model.coordinatedRevision
    )

    // Delete [n1, n2] -> BOTH g-empty-1 and g-empty-2 become empty!
    let batchImp = try model.previewPolicyImpact(mutations: [.deleteServer(ref1), .deleteServer(ref2)])
    try await model.deleteNodesWithResolution([n1, n2], expectedRevision: batchImp.revision, resolution: .block)
    XCTAssertTrue(model.policyGroupsList.first(where: { $0.id == "g-empty-1" })?.members.isEmpty == true)
    XCTAssertTrue(model.policyGroupsList.first(where: { $0.id == "g-empty-2" })?.members.isEmpty == true)

    // A connect under those rules names what is wrong.
    let store = try XCTUnwrap(model.store)
    _ = try store.routing.assign(subscriptionID: ref3.subscriptionId, profileID: baseProf.id)
    do {
      _ = try await model.makePlan(nodeID: ref3.nodeId)
      XCTFail("a tunnel was planned with an empty group")
    } catch RoutingStoreError.policy(let err) {
      XCTAssertEqual(err.code, "policy_group_empty")
    }
    _ = try store.routing.assign(subscriptionID: ref3.subscriptionId, profileID: nil)

    // Repair g-empty-1 while g-empty-2 is STILL empty (and both are referenced by baseProf) -> MUST SUCCEED!
    var repairG1 = PolicyGroupDraft(group: try XCTUnwrap(model.policyGroupsList.first { $0.id == "g-empty-1" }))
    try repairG1.addMember(ref3, eligibility: .eligible)
    try model.saveEditedPolicyGroup(repairG1, expectedRevision: model.coordinatedRevision)
    XCTAssertEqual(model.policyGroupsList.first(where: { $0.id == "g-empty-1" })?.members.map(\.server), [ref3])

    // Creating a new profile referencing g-empty-1 while g-empty-2 is still empty -> MUST SUCCEED!
    let newProfJSON = #"{"Name":"SecondProfile","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":[],"DirectSites":["domain:a.example"],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    let createdID = try await model.saveRoutingProfile(
      profileID: nil,
      content: newProfJSON,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-new", domains: ["domain:new.example.invalid"], ips: [], target: .group("g-empty-1")),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: model.coordinatedRevision
    )

    // Combined JSON + policy edit on SecondProfile while g-empty-2 is still empty -> MUST SUCCEED!
    let editedNewJSON = #"{"Name":"SecondProfile","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":[],"DirectSites":["domain:a.example","domain:b.example"],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    _ = try await model.saveRoutingProfile(
      profileID: createdID,
      content: editedNewJSON,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-new", domains: ["domain:new.example.invalid"], ips: [], target: .group("g-empty-1")),
        .custom(id: "r-new2", domains: ["domain:new2.example.invalid"], ips: [], target: .server(ref3)),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: model.coordinatedRevision
    )

    // Referencing the STILL-empty g-empty-2 from SecondProfile MUST still be refused (`policy_group_empty`)!
    do {
      _ = try await model.saveRoutingProfile(
        profileID: createdID,
        content: editedNewJSON,
        policy: RoutingPolicyDocument(rules: [
          .builtin(action: "block"),
          .custom(id: "r-bad", domains: ["domain:bad.example.invalid"], ips: [], target: .group("g-empty-2")),
          .builtin(action: "proxy"),
          .builtin(action: "direct"),
        ]),
        expectedRevision: model.coordinatedRevision
      )
      XCTFail("referencing an empty group in userEdit should still be rejected")
    } catch RoutingStoreError.policy(let err) {
      XCTAssertEqual(err.code, "policy_group_empty")
    }
  }

  /// Round 1 Findings 2, 3, 4 & 6:
  /// - Combined profile save publishes ONCE without intermediate configuration; policy-only save syncs tunnel; sync failure rolls back completely.
  /// - Group, single-server, batch-server, and subscription delete resolutions roll back completely on failed deletion or failed tunnel sync.
  /// - Repairing one unavailable rule preserves another rule's pending `.identityChanged` confirmation & evidence intact.
  /// - Raw JSON save adding a non-DNS managed source onto an unassigned 128-rule policy profile fails closed with catalog untouched.
  @MainActor
  func testPR35ARound1AtomicSavesDeleteRollbackPendingIdentityAndRawJSONAdmission() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-35a-r1-tx-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: dir) }
    let defaults = UserDefaults(suiteName: "elarni.ios.35a.r1.tx.\(UUID().uuidString)")!
    let model = IOSAppModel(storageDirectory: dir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await model.start()

    let localLinks = """
    vless://11111111-1111-4000-8000-000000000001@198.51.100.61:443?encryption=none&security=tls&sni=tx1.example.invalid&type=tcp#TxMain
    vless://22222222-2222-4000-8000-000000000002@198.51.100.62:443?encryption=none&security=tls&sni=tx2.example.invalid&type=tcp#TxA
    vless://33333333-3333-4000-8000-000000000003@198.51.100.63:443?encryption=none&security=tls&sni=tx3.example.invalid&type=tcp#TxB
    vless://44444444-4444-4000-8000-000000000004@198.51.100.64:443?encryption=none&security=tls&sni=tx4.example.invalid&type=tcp#TxC
    """
    try await model.importInput(localLinks)

    let sub2Feed = try IOSAssetFixtureServer { _ in
      .data(Data("""
      #profile-title: RemoteTwo
      vless://55555555-5555-4000-8000-000000000005@198.51.100.65:443?encryption=none&security=tls&sni=txr.example.invalid&type=tcp#TxRemote
      """.utf8))
    }
    defer { sub2Feed.stop() }
    let sub2ID = try model.addSubscription("http://127.0.0.1:\(sub2Feed.port)/remote-two")
    try await model.refresh(sub2ID, explicitImport: true)
    while let c = model.approval?.challenge { try await model.refresh(sub2ID, challenge: c, explicitImport: true) }

    let baseJSON = #"{"Name":"TxProfile","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":[],"DirectSites":["domain:init.example"],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    try await model.importInput(baseJSON)
    model.reload()

    let localSub = try XCTUnwrap(model.subscriptions.first { $0.id != sub2ID })
    let mainNode = try XCTUnwrap(localSub.nodes.first { $0.name == "TxMain" })
    let nodeA = try XCTUnwrap(localSub.nodes.first { $0.name == "TxA" })
    let nodeB = try XCTUnwrap(localSub.nodes.first { $0.name == "TxB" })
    let nodeC = try XCTUnwrap(localSub.nodes.first { $0.name == "TxC" })
    let remoteSub = try XCTUnwrap(model.subscriptions.first { $0.id == sub2ID })
    let remoteNode = try XCTUnwrap(remoteSub.nodes.first)
    let refA = PolicyServerRef(subscriptionId: localSub.id, nodeId: nodeA.id)
    let refB = PolicyServerRef(subscriptionId: localSub.id, nodeId: nodeB.id)
    let refC = PolicyServerRef(subscriptionId: localSub.id, nodeId: nodeC.id)
    let refR = PolicyServerRef(subscriptionId: remoteSub.id, nodeId: remoteNode.id)
    let prof = try XCTUnwrap(model.routingProfiles.first { $0.name == "TxProfile" })

    try await model.select(mainNode)
    try await model.editRouting { _ = try $0.assign(subscriptionID: localSub.id, profileID: prof.id) }
    model.reload()

    var gRoll = PolicyGroupDraft(newID: "g-roll"); gRoll.name = "RollGroup"
    try gRoll.addMember(refA, eligibility: .eligible)
    try model.saveEditedPolicyGroup(gRoll, expectedRevision: model.coordinatedRevision)

    // Attach connected FixtureTunnel so every save & delete synchronizes against a live tunnel fixture.
    let initialPlan = try await model.makePlan(nodeID: mainNode.id)
    let tunnel = FixtureTunnel(plan: initialPlan)
    model.vpn.manager = tunnel
    tunnel.session.running = Data(SHA256.hash(data: initialPlan)).base64EncodedString()
    try await model.vpn.refreshProvider()
    defer { model.vpn.manager = nil }

    // --- Finding 2a: Combined JSON + policy save publishes ONCE (no intermediate config) under single expectedRevision ---
    let combinedJSON = #"{"Name":"TxProfile","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":[],"DirectSites":["domain:init.example","domain:combined.example"],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    let combinedPolicy = RoutingPolicyDocument(rules: [
      .builtin(action: "block"),
      .custom(id: "r-a", domains: ["domain:r-a.example.invalid"], ips: [], target: .server(refA)),
      .custom(id: "r-g", domains: ["domain:r-g.example.invalid"], ips: [], target: .group("g-roll")),
      .custom(id: "r-rem", domains: ["domain:r-rem.example.invalid"], ips: [], target: .server(refR)),
      .builtin(action: "proxy"),
      .builtin(action: "direct"),
    ])
    let revBeforeCombined = model.coordinatedRevision
    let switchesBeforeCombined = tunnel.session.switches
    _ = try await model.saveRoutingProfile(
      profileID: prof.id,
      content: combinedJSON,
      policy: combinedPolicy,
      expectedRevision: revBeforeCombined
    )
    XCTAssertEqual(tunnel.session.switches, switchesBeforeCombined + 1, "combined save must publish ONCE with zero intermediate publication")
    XCTAssertEqual(model.coordinatedRevision, revBeforeCombined + 1, "combined save must advance revision atomically by 1")

    // --- Finding 2b: Policy-only save MUST synchronize the tunnel ---
    let policyOnlyDoc = RoutingPolicyDocument(rules: [
      .builtin(action: "block"),
      .custom(id: "r-a", domains: ["domain:r-a.example.invalid"], ips: [], target: .server(refB)),
      .custom(id: "r-g", domains: ["domain:r-g.example.invalid"], ips: [], target: .group("g-roll")),
      .custom(id: "r-rem", domains: ["domain:r-rem.example.invalid"], ips: [], target: .server(refR)),
      .builtin(action: "proxy"),
      .builtin(action: "direct"),
    ])
    let switchesBeforePolicyOnly = tunnel.session.switches
    _ = try await model.saveRoutingProfile(
      profileID: prof.id,
      content: combinedJSON,
      policy: policyOnlyDoc,
      expectedRevision: model.coordinatedRevision
    )
    XCTAssertEqual(tunnel.session.switches, switchesBeforePolicyOnly + 1, "policy-only save must synchronize the active tunnel")

    // --- Finding 2c: Combined save failure rolls back BOTH JSON and policy completely ---
    let routingFileURL = dir.appendingPathComponent("Routing/routing-v1.json")
    let revBeforeFailedSave = model.coordinatedRevision
    let jsonBeforeFailedSave = try XCTUnwrap(model.routingProfiles.first { $0.id == prof.id }?.json)
    let policyBeforeFailedSave = model.routingPolicy(profileID: prof.id)
    tunnel.session.reply = "rejected"
    let failedCombinedJSON = #"{"Name":"TxProfile","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":[],"DirectSites":["domain:should-rollback.example"],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    let failedCombinedPolicy = RoutingPolicyDocument(rules: [
      .builtin(action: "block"),
      .custom(id: "r-a", domains: ["domain:r-a.example.invalid"], ips: [], target: .server(refC)),
      .custom(id: "r-g", domains: ["domain:r-g.example.invalid"], ips: [], target: .group("g-roll")),
      .custom(id: "r-rem", domains: ["domain:r-rem.example.invalid"], ips: [], target: .server(refR)),
      .builtin(action: "proxy"),
      .builtin(action: "direct"),
    ])
    do {
      _ = try await model.saveRoutingProfile(
        profileID: prof.id,
        content: failedCombinedJSON,
        policy: failedCombinedPolicy,
        expectedRevision: revBeforeFailedSave
      )
      XCTFail("combined save should have failed when tunnel switch was rejected")
    } catch {}
    XCTAssertEqual(model.coordinatedRevision, revBeforeFailedSave)
    XCTAssertEqual(model.routingProfiles.first { $0.id == prof.id }?.json, jsonBeforeFailedSave)
    XCTAssertEqual(model.routingPolicy(profileID: prof.id), policyBeforeFailedSave)

    // --- Finding 3: Delete resolutions roll back completely on failed tunnel sync & failed deletion ---
    // 3a. Group delete with replacement fails on rejected tunnel sync -> neither profile rewrite nor group deletion survives.
    do {
      try await model.deletePolicyGroupWithResolution(
        id: "g-roll",
        expectedRevision: model.coordinatedRevision,
        resolution: .replaceWithServer(refC)
      )
      XCTFail("group deletion should fail on rejected tunnel sync")
    } catch {}
    XCTAssertEqual(model.coordinatedRevision, revBeforeFailedSave)
    XCTAssertNotNil(model.policyGroupsList.first { $0.id == "g-roll" })
    XCTAssertEqual(model.routingPolicy(profileID: prof.id), policyBeforeFailedSave)

    // 3b. Single-server delete with replacement fails on rejected tunnel sync -> group, profile, and server all roll back.
    do {
      try await model.deleteServerWithResolution(
        nodeA,
        expectedRevision: model.coordinatedRevision,
        resolution: .replaceWithServer(refC)
      )
      XCTFail("server deletion should fail on rejected tunnel sync")
    } catch {}
    XCTAssertEqual(model.coordinatedRevision, revBeforeFailedSave)
    XCTAssertEqual(model.policyGroupsList.first(where: { $0.id == "g-roll" })?.members.map(\.server), [refA])
    XCTAssertTrue(model.nodes.contains(where: { $0.id == nodeA.id }))
    XCTAssertEqual(model.routingPolicy(profileID: prof.id), policyBeforeFailedSave)

    // 3c. Subscription delete with replacement fails on rejected tunnel sync -> rules and subscription roll back completely.
    do {
      try await model.deleteSubscriptionWithResolution(
        remoteSub,
        expectedRevision: model.coordinatedRevision,
        resolution: .replaceWithServer(refC)
      )
      XCTFail("subscription deletion should fail on rejected tunnel sync")
    } catch {}
    XCTAssertEqual(model.coordinatedRevision, revBeforeFailedSave)
    XCTAssertNotNil(model.subscriptions.first { $0.id == sub2ID })
    XCTAssertEqual(model.routingPolicy(profileID: prof.id), policyBeforeFailedSave)

    // 3d. Synchronous deletion precondition failure (deleting selected node + referenced node in batch) leaves zero rewrites!
    tunnel.session.reply = "switched"
    do {
      try await model.deleteNodesWithResolution(
        [mainNode, nodeA],
        expectedRevision: model.coordinatedRevision,
        resolution: .replaceWithServer(refC)
      )
      XCTFail("deleting batch containing selectedNode must fail")
    } catch {}
    XCTAssertEqual(model.coordinatedRevision, revBeforeFailedSave)
    XCTAssertEqual(model.policyGroupsList.first(where: { $0.id == "g-roll" })?.members.map(\.server), [refA])
    XCTAssertEqual(model.routingPolicy(profileID: prof.id), policyBeforeFailedSave)

    // Disconnect fixture tunnel before testing Finding 4 & Finding 6 offline catalog operations.
    tunnel.session.fixtureStatus = .disconnected
    try await model.vpn.refreshProvider()

    // --- Finding 4: Repairing one unavailable rule preserves another rule's pending `.identityChanged` confirmation & evidence ---
    let editedBJSON = #"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"203.0.113.88","port":443,"users":[{"id":"88888888-1111-4000-8000-000000000088","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"changed-b.example.invalid"}}}]}"#
    try await model.replaceNodeConfig(nodeB, text: editedBJSON)
    model.reload()
    // Also remove remoteSub with approvedImpact=true (without rewriting r-rem) so r-rem becomes .unavailable(.missing)
    // while r-a stays .unavailable(.identityChanged) with a pending confirmation!
    try await model.delete(remoteSub, expectedRevision: model.coordinatedRevision, approvedImpact: true)
    model.reload()

    let snapWithBoth = model.policyEditingSnapshot()
    let pendingForRA = try XCTUnwrap(snapWithBoth.pendingIdentityItems.first {
      if case .customRule(prof.id, "r-a") = $0.locator { return true }
      return false
    })
    let missingForRRem = try XCTUnwrap(snapWithBoth.unavailableRules.first {
      $0.profileID == prof.id && $0.ruleID == "r-rem" && $0.reason == .missing
    })
    // Repair ONLY r-rem!
    try model.repairUnavailableRule(
      profileID: missingForRRem.profileID,
      ruleKind: missingForRRem.ruleKind,
      ruleID: missingForRRem.ruleID,
      replacement: .server(refC),
      expectedRevision: snapWithBoth.revision
    )
    let snapAfterRepair = model.policyEditingSnapshot()
    let preservedPending = try XCTUnwrap(snapAfterRepair.pendingIdentityItems.first {
      if case .customRule(prof.id, "r-a") = $0.locator { return true }
      return false
    }, "repairing r-rem MUST NOT wipe r-a's pending identity confirmation or evidence")
    XCTAssertEqual(preservedPending.candidateServer, pendingForRA.candidateServer)
    XCTAssertEqual(preservedPending.candidateIdentityDigest, pendingForRA.candidateIdentityDigest)
    XCTAssertEqual(preservedPending.previousLabel, pendingForRA.previousLabel)
    // Accepting the preserved pending confirmation still restores r-a cleanly!
    _ = try model.confirmRoutingTarget(PolicyIdentityConfirmation(
      locator: preservedPending.locator,
      expectedRevision: snapAfterRepair.revision,
      candidateServer: preservedPending.candidateServer,
      candidateIdentityDigest: preservedPending.candidateIdentityDigest,
      decision: .acceptCandidate
    ))
    if case .custom("r-a", _, _, .server(refB)) = model.routingPolicy(profileID: prof.id)?.rules.first(where: {
      if case .custom("r-a", _, _, _) = $0 { return true }; return false
    }) {} else {
      XCTFail("accepting preserved pending confirmation did not restore r-a")
    }

    // --- Finding 6: Raw JSON save on an UNASSIGNED 128-rule policy profile fails closed on 129th managed source ---
    let unassignedJSON = #"{"Name":"Unassigned128","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":[],"DirectSites":[],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    var rules128: [PolicyRule] = [.builtin(action: "block")]
    for i in 1...125 {
      rules128.append(.custom(id: "r-\(i)", domains: ["domain:u\(i).example.invalid"], ips: [], target: .server(refC)))
    }
    rules128.append(.builtin(action: "proxy"))
    rules128.append(.builtin(action: "direct"))
    XCTAssertEqual(rules128.count, 128)
    let unassignedID = try await model.saveRoutingProfile(
      profileID: nil,
      content: unassignedJSON,
      policy: RoutingPolicyDocument(rules: rules128),
      expectedRevision: model.coordinatedRevision
    )
    // Confirm it is NOT assigned to any subscription.
    XCTAssertFalse(model.policyEditingSnapshot().assignments.values.contains(unassignedID))
    let revBefore129 = model.coordinatedRevision
    let diskBefore129 = try Data(contentsOf: routingFileURL)
    let rawJSONWith129th = #"{"Name":"Unassigned128","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":[],"DirectSites":[],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[],"ManagedSources":[{"id":"m-129","url":"https://lists.example/overflow.txt","destination":"proxy","matchMode":"subdomains"}]}"#
    do {
      try await model.saveRoutingProfileJSON(
        profileID: unassignedID,
        content: rawJSONWith129th,
        expectedRevision: revBefore129
      )
      XCTFail("raw JSON save bypassed 128-rule policy admission on an unassigned profile")
    } catch RoutingStoreError.policy(let err) {
      XCTAssertTrue(err.code == "policy_invalid" || err.code == "policy_budget_exceeded", "unexpected policy error: \(err.code)")
    }
    XCTAssertEqual(model.coordinatedRevision, revBefore129)
    XCTAssertEqual(model.routingPolicy(profileID: unassignedID)?.rules.count, 128)
    XCTAssertEqual(try Data(contentsOf: routingFileURL), diskBefore129, "refused raw JSON save must leave catalog untouched")
  }

  /// Round 2 pinning test covering:
  /// - Non-empty blocked manual `select` groups (surviving member, `selectedMemberId == nil`, `blockedReason != nil`)
  ///   never deadlock repairing another blocked group or editing unrelated profiles, while referencing a blocked group is refused.
  /// - Coordinated routing publication advances `coordinatedRevision` before `synchronize()` so the installed `TunnelPlan`
  ///   and `policyRevisionHistory` carry the new committed revision and slot mapping, and rejected switches roll back history.
  /// - Filtering repair-blocked groups for `userEdit` still enforces the full 128-group catalog limit (`policyGroups`) via Rust.
  @MainActor
  func testPR35ARound2NonEmptyBlockedGroupsInstalledPlanRevisionAndCatalogCap() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-35a-r2-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: dir) }
    let defaults = UserDefaults(suiteName: "elarni.ios.35a.r2.\(UUID().uuidString)")!
    let model = IOSAppModel(storageDirectory: dir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await model.start()

    let links = """
    vless://11111111-2222-4000-8000-000000000001@198.51.100.81:443?encryption=none&security=tls&sni=r2main.example.invalid&type=tcp#R2Main
    vless://22222222-2222-4000-8000-000000000002@198.51.100.82:443?encryption=none&security=tls&sni=r2sela.example.invalid&type=tcp#R2SelA
    vless://33333333-2222-4000-8000-000000000003@198.51.100.83:443?encryption=none&security=tls&sni=r2selb.example.invalid&type=tcp#R2SelB
    vless://44444444-2222-4000-8000-000000000004@198.51.100.84:443?encryption=none&security=tls&sni=r2keep.example.invalid&type=tcp#R2Keep
    vless://55555555-2222-4000-8000-000000000005@198.51.100.85:443?encryption=none&security=tls&sni=r2alt.example.invalid&type=tcp#R2Alt
    """
    try await model.importInput(links)
    let routeJSON = #"{"Name":"R2Profile","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":[],"DirectSites":[],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    try await model.importInput(routeJSON)
    model.reload()

    let sub = try XCTUnwrap(model.subscriptions.first)
    let mainNode = try XCTUnwrap(sub.nodes.first { $0.name == "R2Main" })
    let selANode = try XCTUnwrap(sub.nodes.first { $0.name == "R2SelA" })
    let selBNode = try XCTUnwrap(sub.nodes.first { $0.name == "R2SelB" })
    let keepNode = try XCTUnwrap(sub.nodes.first { $0.name == "R2Keep" })
    let altNode = try XCTUnwrap(sub.nodes.first { $0.name == "R2Alt" })
    let prof = try XCTUnwrap(model.routingProfiles.first { $0.name == "R2Profile" })

    let refSelA = PolicyServerRef(subscriptionId: sub.id, nodeId: selANode.id)
    let refSelB = PolicyServerRef(subscriptionId: sub.id, nodeId: selBNode.id)
    let refKeep = PolicyServerRef(subscriptionId: sub.id, nodeId: keepNode.id)
    let refAlt = PolicyServerRef(subscriptionId: sub.id, nodeId: altNode.id)

    try await model.select(mainNode)
    try await model.editRouting { _ = try $0.assign(subscriptionID: sub.id, profileID: prof.id) }
    model.reload()

    // --- 1. Two non-empty blocked manual groups (selected member deleted, surviving member kept) ---
    var gManual1 = PolicyGroupDraft(newID: "g-manual-1")
    gManual1.name = "ManualOne"
    gManual1.strategy = .select
    try gManual1.addMember(refSelA, eligibility: .eligible)
    try gManual1.addMember(refKeep, eligibility: .eligible)
    gManual1.selectedMemberId = gManual1.members.first?.id
    try model.saveEditedPolicyGroup(gManual1, expectedRevision: model.coordinatedRevision)

    var gManual2 = PolicyGroupDraft(newID: "g-manual-2")
    gManual2.name = "ManualTwo"
    gManual2.strategy = .select
    try gManual2.addMember(refSelB, eligibility: .eligible)
    try gManual2.addMember(refKeep, eligibility: .eligible)
    gManual2.selectedMemberId = gManual2.members.first?.id
    try model.saveEditedPolicyGroup(gManual2, expectedRevision: model.coordinatedRevision)

    // Delete both selected members with approvedImpact=true so both groups remain non-empty (1 surviving member)
    // yet carry `selectedMemberId == nil` and `blockedReason == .missing`.
    try await model.deleteNodes([selANode, selBNode], expectedRevision: model.coordinatedRevision, approvedImpact: true)
    model.reload()

    let blocked1 = try XCTUnwrap(model.policyGroupsList.first { $0.id == "g-manual-1" })
    let blocked2 = try XCTUnwrap(model.policyGroupsList.first { $0.id == "g-manual-2" })
    XCTAssertEqual(blocked1.members.count, 1)
    XCTAssertEqual(blocked2.members.count, 1)
    XCTAssertNil(blocked1.selectedMemberId)
    XCTAssertNil(blocked2.selectedMemberId)
    XCTAssertNotNil(blocked1.blockedReason)
    XCTAssertNotNil(blocked2.blockedReason)

    // Repair g-manual-1 while g-manual-2 remains a non-empty blocked manual group -> MUST SUCCEED.
    var repair1 = PolicyGroupDraft(group: blocked1)
    repair1.selectedMemberId = repair1.members.first?.id
    repair1.blockedReason = nil
    try model.saveEditedPolicyGroup(repair1, expectedRevision: model.coordinatedRevision)
    model.reload()
    let repaired1 = try XCTUnwrap(model.policyGroupsList.first { $0.id == "g-manual-1" })
    XCTAssertNil(repaired1.blockedReason)
    XCTAssertEqual(repaired1.selectedMemberId, repaired1.members.first?.id)

    // Also create a second healthy group g-alt for revision-transition slot assertions below.
    var gAlt = PolicyGroupDraft(newID: "g-alt")
    gAlt.name = "AltGroup"
    gAlt.strategy = .select
    try gAlt.addMember(refAlt, eligibility: .eligible)
    try model.saveEditedPolicyGroup(gAlt, expectedRevision: model.coordinatedRevision)

    // Editing an unrelated profile referencing healthy g-manual-1 while g-manual-2 is STILL blocked -> MUST SUCCEED.
    let policyUsingManual1 = RoutingPolicyDocument(rules: [
      .builtin(action: "block"),
      .custom(id: "r-grp", domains: ["domain:r2grp.example.invalid"], ips: [], target: .group("g-manual-1")),
      .builtin(action: "proxy"),
      .builtin(action: "direct"),
    ])
    _ = try await model.saveRoutingProfile(
      profileID: prof.id,
      content: routeJSON,
      policy: policyUsingManual1,
      expectedRevision: model.coordinatedRevision
    )

    // Directly referencing the still-blocked non-empty manual group g-manual-2 in a new edit -> MUST FAIL.
    let policyUsingBlocked2 = RoutingPolicyDocument(rules: [
      .builtin(action: "block"),
      .custom(id: "r-grp", domains: ["domain:r2grp.example.invalid"], ips: [], target: .group("g-manual-2")),
      .builtin(action: "proxy"),
      .builtin(action: "direct"),
    ])
    do {
      _ = try await model.saveRoutingProfile(
        profileID: prof.id,
        content: routeJSON,
        policy: policyUsingBlocked2,
        expectedRevision: model.coordinatedRevision
      )
      XCTFail("userEdit must reject directly referencing a non-empty blocked manual group")
    } catch RoutingStoreError.policy(let err) {
      XCTAssertEqual(err.code, "policy_group_empty")
    }

    // --- 2. Connected coordinated publication installs the NEW revision & slot mapping in TunnelPlan & history ---
    let plan0Data = try await model.makePlan(nodeID: mainNode.id)
    let rev0 = model.coordinatedRevision
    let plan0 = try TunnelPlanEnvelope(payload: plan0Data, digest: Data(SHA256.hash(data: plan0Data))).validatedPlan(budget: .ios)
    XCTAssertEqual(plan0.policy?.revision, rev0)
    XCTAssertEqual(model.policyRevisionHistory.mapping(for: rev0)?.groupsBySlot[0]?.groupID, "g-manual-1")

    let tunnel = FixtureTunnel(plan: plan0Data)
    model.vpn.manager = tunnel
    tunnel.session.running = Data(SHA256.hash(data: plan0Data)).base64EncodedString()
    try await model.vpn.refreshProvider()
    defer { model.vpn.manager = nil }

    // Policy-only save changing the rule target from g-manual-1 -> g-alt while connected.
    let policyUsingAlt = RoutingPolicyDocument(rules: [
      .builtin(action: "block"),
      .custom(id: "r-grp", domains: ["domain:r2grp.example.invalid"], ips: [], target: .group("g-alt")),
      .builtin(action: "proxy"),
      .builtin(action: "direct"),
    ])
    _ = try await model.saveRoutingProfile(
      profileID: prof.id,
      content: routeJSON,
      policy: policyUsingAlt,
      expectedRevision: rev0
    )
    let rev1 = rev0 + 1
    XCTAssertEqual(model.coordinatedRevision, rev1)
    let plan1Data = try XCTUnwrap(model.vpn.savedPlan)
    let plan1 = try TunnelPlanEnvelope(payload: plan1Data, digest: Data(SHA256.hash(data: plan1Data))).validatedPlan(budget: .ios)
    XCTAssertEqual(plan1.policy?.revision, rev1, "installed tunnel plan must carry the new committed revision")
    XCTAssertEqual(model.policyRevisionHistory.mapping(for: rev1)?.groupsBySlot[0]?.groupID, "g-alt",
                   "policyRevisionHistory must record new slot assignment under the new revision")
    XCTAssertEqual(model.policyRevisionHistory.mapping(for: rev0)?.groupsBySlot[0]?.groupID, "g-manual-1",
                   "prior revision mapping must stay immutable")

    // Rejected tunnel switch must roll back coordinatedRevision AND must not poison policyRevisionHistory[rev1 + 1].
    tunnel.session.reply = "rejected"
    do {
      _ = try await model.saveRoutingProfile(
        profileID: prof.id,
        content: routeJSON,
        policy: policyUsingManual1,
        expectedRevision: rev1
      )
      XCTFail("rejected tunnel switch should fail")
    } catch {}
    XCTAssertEqual(model.coordinatedRevision, rev1)
    XCTAssertNil(model.policyRevisionHistory.mapping(for: rev1 + 1),
                 "aborted revision must not poison policyRevisionHistory before a subsequent commit")

    // Now delete g-alt with replacement -> g-manual-1 while connected; installed plan & history must use rev2 = rev1 + 1.
    tunnel.session.reply = "switched"
    try await model.deletePolicyGroupWithResolution(
      id: "g-alt",
      expectedRevision: rev1,
      resolution: .replaceWithTarget(.group("g-manual-1"))
    )
    let rev2 = rev1 + 1
    XCTAssertEqual(model.coordinatedRevision, rev2)
    let plan2Data = try XCTUnwrap(model.vpn.savedPlan)
    let plan2 = try TunnelPlanEnvelope(payload: plan2Data, digest: Data(SHA256.hash(data: plan2Data))).validatedPlan(budget: .ios)
    XCTAssertEqual(plan2.policy?.revision, rev2, "group-delete tunnel plan must carry the new committed revision")
    XCTAssertEqual(model.policyRevisionHistory.mapping(for: rev2)?.groupsBySlot[0]?.groupID, "g-manual-1",
                   "policyRevisionHistory must map rev2 to the surviving replacement group")

    // --- 2b. Disconnected On Demand waiting save failure must restore policyRevisionHistory in both publication paths ---
    var onDemandSettings = model.settings
    onDemandSettings.onDemandEnabled = true
    try await model.saveSettings(onDemandSettings)
    try TunnelCommandCoordinator(defaults: defaults).persist(.connected)
    let waitingModel = IOSAppModel(storageDirectory: dir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await waitingModel.start()
    tunnel.isOnDemandEnabled = true
    tunnel.onDemandRules = [NEOnDemandRuleConnect()]
    tunnel.session.fixtureStatus = .disconnected
    waitingModel.vpn.manager = tunnel
    try await waitingModel.vpn.refreshProvider()
    defer { waitingModel.vpn.manager = nil }
    let switchesBeforeWaiting = tunnel.session.switches
    let savedPlanBeforeWaiting = try XCTUnwrap(waitingModel.vpn.savedPlan)

    // Create a second healthy group g-wait to verify a subsequent commit at revWaitBase + 1 overwrites nothing stale.
    var gWait = PolicyGroupDraft(newID: "g-wait")
    gWait.name = "WaitGroup"
    gWait.strategy = .select
    try gWait.addMember(refAlt, eligibility: .eligible)
    try waitingModel.saveEditedPolicyGroup(gWait, expectedRevision: rev2)
    let revWaitBase = waitingModel.coordinatedRevision
    XCTAssertEqual(revWaitBase, rev2 + 1)

    // (i) Failed waiting save in commitCoordinatedRouting (`saveRoutingProfile`) restores history & revision.
    let policyUsingWait = RoutingPolicyDocument(rules: [
      .builtin(action: "block"),
      .custom(id: "r-grp", domains: ["domain:r2grp.example.invalid"], ips: [], target: .group("g-wait")),
      .builtin(action: "proxy"),
      .builtin(action: "direct"),
    ])
    tunnel.failNextSave = true
    do {
      _ = try await waitingModel.saveRoutingProfile(
        profileID: prof.id,
        content: routeJSON,
        policy: policyUsingWait,
        expectedRevision: revWaitBase
      )
      XCTFail("failed waiting saveToPreferences should throw")
    } catch {}
    XCTAssertEqual(waitingModel.coordinatedRevision, revWaitBase)
    XCTAssertEqual(waitingModel.vpn.savedPlan, savedPlanBeforeWaiting)
    XCTAssertEqual(tunnel.session.switches, switchesBeforeWaiting)
    XCTAssertNil(waitingModel.policyRevisionHistory.mapping(for: revWaitBase + 1),
                 "failed On Demand waiting save in commitCoordinatedRouting must not leave stale history")

    // (ii) Failed waiting save in commitRouting (`editRouting`) restores history & revision as well.
    let editedWaitingJSON = #"{"Name":"R2Profile","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":[],"DirectSites":["domain:wait-edit.example"],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
    tunnel.failNextSave = true
    do {
      try await waitingModel.editRouting { _ = try $0.update(id: prof.id, content: editedWaitingJSON) }
      XCTFail("failed waiting editRouting should throw")
    } catch {}
    XCTAssertEqual(waitingModel.coordinatedRevision, revWaitBase)
    XCTAssertEqual(waitingModel.vpn.savedPlan, savedPlanBeforeWaiting)
    XCTAssertNil(waitingModel.policyRevisionHistory.mapping(for: revWaitBase + 1),
                 "failed On Demand waiting save in commitRouting must not leave stale history")

    // (iii) Subsequent successful waiting save at revWaitBase + 1 installs & records its true mapping (`g-wait`).
    _ = try await waitingModel.saveRoutingProfile(
      profileID: prof.id,
      content: routeJSON,
      policy: policyUsingWait,
      expectedRevision: revWaitBase
    )
    let revAfterWait = revWaitBase + 1
    XCTAssertEqual(waitingModel.coordinatedRevision, revAfterWait)
    let waitPlanData = try XCTUnwrap(waitingModel.vpn.savedPlan)
    let waitPlan = try TunnelPlanEnvelope(payload: waitPlanData, digest: Data(SHA256.hash(data: waitPlanData))).validatedPlan(budget: .ios)
    XCTAssertEqual(waitPlan.policy?.revision, revAfterWait)
    XCTAssertEqual(waitingModel.policyRevisionHistory.mapping(for: revAfterWait)?.groupsBySlot[0]?.groupID, "g-wait",
                   "subsequent commit after failed waiting save must record its real group mapping")

    // --- 3. Shared store 128-group catalog limit cannot be bypassed when an empty/blocked group exists ---
    let capDir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-35a-r2-cap-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: capDir) }
    var capSecrets: [String: Data] = [:]
    let capStore = try SubscriptionStore(
      directory: capDir,
      routing: RoutingStore(directory: capDir.appendingPathComponent("Routing")),
      secretAccess: SubscriptionSecretAccess(
        add: { attrs, _ in
          guard let acct = (attrs as NSDictionary)[kSecAttrAccount] as? String,
                let data = (attrs as NSDictionary)[kSecValueData] as? Data else { return errSecParam }
          capSecrets[acct] = data
          return errSecSuccess
        },
        copy: { query, out in
          guard let acct = (query as NSDictionary)[kSecAttrAccount] as? String,
                let data = capSecrets[acct] else { return errSecItemNotFound }
          out?.pointee = data as CFData
          return errSecSuccess
        },
        update: { query, update in
          guard let acct = (query as NSDictionary)[kSecAttrAccount] as? String,
                let data = (update as NSDictionary)[kSecValueData] as? Data else { return errSecItemNotFound }
          capSecrets[acct] = data
          return errSecSuccess
        },
        delete: { query in
          guard let acct = (query as NSDictionary)[kSecAttrAccount] as? String else { return errSecItemNotFound }
          return capSecrets.removeValue(forKey: acct) != nil ? errSecSuccess : errSecItemNotFound
        },
        accessGroup: { "TEST.elarni.r2cap" }
      ),
      policyGroupsEnabled: true
    )
    capStore.publishRefresh = { candidate in
      _ = try capStore.beginPublication(candidate)
      try capStore.finishPublication(candidate)
    }
    let capLinks = """
    vless://aaaaaaaa-2222-4000-8000-000000000001@198.51.100.91:443?encryption=none&security=tls&sni=cap1.example.invalid&type=tcp#Cap1
    vless://bbbbbbbb-2222-4000-8000-000000000002@198.51.100.92:443?encryption=none&security=tls&sni=cap2.example.invalid&type=tcp#Cap2
    """
    let capSubID = try await capStore.registerProfiles(capLinks)
    _ = try await capStore.refresh(id: capSubID)
    let capSubs = capStore.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    let capNodes = capSubs.first(where: { ($0["id"] as? String) == capSubID })?["nodes"] as? [[String: Any]] ?? []
    let capNode1ID = try XCTUnwrap(capNodes.first(where: { ($0["name"] as? String) == "Cap1" })?["id"] as? String)
    let capNode2ID = try XCTUnwrap(capNodes.first(where: { ($0["name"] as? String) == "Cap2" })?["id"] as? String)
    try capStore.commitSelection(nodeID: capNode1ID)
    let capRef1 = PolicyServerRef(subscriptionId: capSubID, nodeId: capNode1ID)
    let capRef2 = PolicyServerRef(subscriptionId: capSubID, nodeId: capNode2ID)

    // Create 127 healthy groups on Cap1 + 1 group on Cap2 (total = 128), then delete Cap2 so group 128 becomes empty/blocked.
    for idx in 1...127 {
      let g = PolicyGroup(
        id: "g-cap-\(idx)",
        name: "CapGroup \(idx)",
        strategy: .select,
        members: [PolicyGroupMember(id: "m1", server: capRef1)],
        selectedMemberId: "m1",
        blockedReason: nil
      )
      _ = try capStore.savePolicyGroup(g, expectedRevision: capStore.coordinatedRevision)
    }
    let gEmptyCandidate = PolicyGroup(
      id: "g-cap-128",
      name: "CapGroup 128",
      strategy: .select,
      members: [PolicyGroupMember(id: "m2", server: capRef2)],
      selectedMemberId: "m2",
      blockedReason: nil
    )
    _ = try capStore.savePolicyGroup(gEmptyCandidate, expectedRevision: capStore.coordinatedRevision)
    _ = try capStore.deleteNodes(ids: [capNode2ID], expectedRevision: capStore.coordinatedRevision, approvedImpact: true)
    XCTAssertEqual(capStore.routing.policyGroupsSnapshot().count, 128)
    XCTAssertTrue(capStore.routing.policyGroupsSnapshot().first(where: { $0.id == "g-cap-128" })?.members.isEmpty == true)

    // Adding a 129th healthy group must fail closed with policy_budget_exceeded (policyGroups, 129 > 128).
    let revAt128 = capStore.coordinatedRevision
    let gOverflow = PolicyGroup(
      id: "g-cap-129",
      name: "CapGroup 129",
      strategy: .select,
      members: [PolicyGroupMember(id: "m1", server: capRef1)],
      selectedMemberId: "m1",
      blockedReason: nil
    )
    do {
      _ = try capStore.savePolicyGroup(gOverflow, expectedRevision: revAt128)
      XCTFail("129th group must be rejected even when one existing group is empty/blocked")
    } catch RoutingStoreError.policy(let err) {
      XCTAssertEqual(err.code, "policy_budget_exceeded")
      XCTAssertEqual(err.dimension, "policyGroups")
      XCTAssertEqual(err.actual, 129)
      XCTAssertEqual(err.allowed, 128)
    }
    XCTAssertEqual(capStore.routing.policyGroupsSnapshot().count, 128)
    XCTAssertEqual(capStore.coordinatedRevision, revAt128)
  }

  /// PR 35B: Consecutive live member selections A -> B -> A without reconnect (strictly separating
  /// catalog `expectedRevision` from live manifest `expectedLiveRevision`), unchanged-reselect live
  /// guard enforcement, disabled release-gate rejection, and a check that needs the present generation.
  @MainActor
  func testPR35BConsecutiveLiveSelectUnchangedGuardsDisabledGateAndFreshCheck() async throws {
    XCTAssertEqual(ApplePolicyCapabilities.releasePolicyGroupImportVersion, 0)
    XCTAssertFalse(ApplePolicyCapabilities.releasePolicyGroupsEnabled)

    let hostDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr35b-select-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: hostDir) }
    let suite = "pr35b-select-\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }

    // 1. Default release-gated model (`policyGroupsEnabled == false`) rejects offline & live select + check.
    let gated = IOSAppModel(storageDirectory: hostDir.appendingPathComponent("gated"), userDefaults: defaults, watchesNetworkPath: false)
    await gated.start()
    XCTAssertFalse(gated.isPolicyGroupsEnabled)
    await assertLiveRefusal("policy_runtime_unsupported") { try await gated.selectPolicyMember(groupID: "g1", memberID: "m1") }
    await assertLiveRefusal("policy_runtime_unsupported") { try await gated.checkPolicyGroupFromUI(groupID: "g1") }

    // 2. Opt-in policyGroupsEnabled model with v2 live tunnel.
    let model = IOSAppModel(storageDirectory: hostDir.appendingPathComponent("live"), userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await model.start()
    let store = try XCTUnwrap(model.store)
    let vlessA = "vless://11111111-1111-4000-8000-000000000011@198.51.100.81:443?encryption=none&security=tls&sni=a.example.invalid&type=tcp#ExitA"
    let vlessB = "vless://11111111-1111-4000-8000-000000000012@198.51.100.82:443?encryption=none&security=tls&sni=b.example.invalid&type=tcp#ExitB"
    let subID = try await store.registerProfiles("\(vlessA)\n\(vlessB)")
    _ = try await store.refresh(id: subID)
    let nodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?.first(where: { $0["id"] as? String == subID })?["nodes"] as? [[String: Any]] ?? [])
      .compactMap { $0["id"] as? String }
    let (nodeA, nodeB) = (nodes[0], nodes[1])
    try store.commitSelection(nodeID: nodeA)

    let g1 = PolicyGroup(
      id: "grp-manual", name: "Media", strategy: .select,
      members: [
        PolicyGroupMember(id: "m-a", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeA)),
        PolicyGroupMember(id: "m-b", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeB)),
      ],
      selectedMemberId: "m-a"
    )
    let g2 = PolicyGroup(
      id: "grp-auto", name: "Fast", strategy: .urlTest,
      members: [PolicyGroupMember(id: "f-a", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeB))]
    )
    _ = try store.savePolicyGroup(g1, expectedRevision: store.coordinatedRevision)
    _ = try store.savePolicyGroup(g2, expectedRevision: store.coordinatedRevision)
    let profID = try store.routing.create(#"{"Name":"LiveSel","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    _ = try store.routing.assign(subscriptionID: subID, profileID: profID)
    _ = try store.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-man", domains: ["domain:media.example.invalid"], ips: [], target: .group("grp-manual")),
        .custom(id: "r-auto", domains: ["domain:fast.example.invalid"], ips: [], target: .group("grp-auto")),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )
    model.reload()

    let planData = try await model.makePlan(nodeID: nodeA)
    let installedRev = store.coordinatedRevision
    model.reload()
    let tunnel = FixtureTunnel(plan: planData)
    model.vpn.manager = tunnel
    model.runningPolicyPlanData = planData
    tunnel.session.running = Data(SHA256.hash(data: planData)).base64EncodedString()
    try await model.vpn.refreshProvider()
    defer { model.vpn.manager = nil }

    let core = RunningGroupsFake(session: "sess-35b", revision: installedRev, groups: [
      .init(), .init(strategy: "url-test", members: 1),
    ])
    tunnel.session.livePolicyHandler = { core.reply($0) }
    func select(
      _ memberID: String, session: String = "sess-35b", catalog: UInt64? = nil, live: UInt64? = nil,
      generation: UInt64? = nil, requestID: String?
    ) async throws {
      try await model.selectPolicyMember(
        groupID: "grp-manual", memberID: memberID, session: session,
        expectedRevision: catalog ?? model.coordinatedRevision, expectedLiveRevision: live ?? installedRev,
        expectedGroupGeneration: generation ?? core.groups[0].generation, requestID: requestID)
    }

    await model.readLivePolicy()
    XCTAssertEqual(model.activeLivePolicyGroups().count, 2)

    // Consecutive A -> B -> A using separate catalog (`expectedRevision`) and live (`expectedLiveRevision`) revisions!
    try await select("m-b", requestID: "req-ab")
    XCTAssertGreaterThan(model.coordinatedRevision, installedRev)
    XCTAssertEqual(model.livePolicy.snapshot?.revision, installedRev)
    XCTAssertEqual(core.groups[0].active, 1)

    // Stale catalog expectedRevision (installedRev) must fail BEFORE mutating provider.
    let messagesBeforeStale = core.count["message"]
    await assertLiveRefusal("policy_revision_conflict") {
      try await select("m-a", catalog: installedRev, requestID: "req-stale-cat")
    }
    XCTAssertEqual(core.count["message"], messagesBeforeStale)

    // B -> A via UI entry point succeeds with zero switches/starts/stops!
    try await model.selectPolicyMemberFromUI(groupID: "grp-manual", memberID: "m-a")
    XCTAssertEqual(core.groups[0].active, 0)
    XCTAssertEqual(store.routing.policyGroupsSnapshot().first(where: { $0.id == "grp-manual" })?.selectedMemberId, "m-a")
    XCTAssertEqual(tunnel.session.switches, 0)
    XCTAssertEqual(tunnel.session.starts, 0)
    XCTAssertEqual(tunnel.session.stops, 0)

    // Unchanged re-selection (A -> A) STILL validates session, expectedLiveRevision, expectedGroupGeneration, requestId!
    await assertLiveRefusal("policy_invalid") { try await select("m-a", requestID: nil) }
    await assertLiveRefusal("policy_session_changed") {
      try await select("m-a", session: "wrong-session", requestID: "req-same-bad-sess")
    }
    await assertLiveRefusal("policy_revision_conflict") {
      try await select("m-a", live: installedRev + 99, requestID: "req-same-bad-rev")
    }
    await assertLiveRefusal("policy_revision_conflict") {
      try await select("m-a", generation: core.groups[0].generation - 1, requestID: "req-same-bad-gen")
    }

    // Unchanged re-selection with ALL valid live guards succeeds cleanly.
    try await select("m-a", requestID: "req-same-ok")
    XCTAssertEqual(core.groups[0].active, 0)

    // The generation that the screen shows is stale until the groups are read again.
    core.groups[1].generation += 1
    await assertLiveRefusal("policy_revision_conflict") { try await model.checkPolicyGroupFromUI(groupID: "grp-auto") }
    XCTAssertNil(core.count["check"])
    await model.readLivePolicy()
    try await model.checkPolicyGroupFromUI(groupID: "grp-auto")
    XCTAssertEqual(core.count["check"], 1)
  }

  /// PR 35B: Strict unknown snapshot decoding (unknown version / invalid slot), monotonic epoch + policySequence
  /// fencing across server switch / rollback / out-of-order async polls, foreground reconciliation, lost/blocked
  /// member indicators, and active vs pending revision divergence banners.
  @MainActor
  func testPR35BStrictUnknownSnapshotFencingForegroundReconciliationAndDivergence() async throws {
    let hostDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr35b-fence-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: hostDir) }
    let suite = "pr35b-fence-\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }

    let model = IOSAppModel(storageDirectory: hostDir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await model.start()
    let store = try XCTUnwrap(model.store)
    let vlessA = "vless://11111111-1111-4000-8000-000000000021@198.51.100.91:443?encryption=none&security=tls&sni=fa.example.invalid&type=tcp#FenceA"
    let vlessB = "vless://11111111-1111-4000-8000-000000000022@198.51.100.92:443?encryption=none&security=tls&sni=fb.example.invalid&type=tcp#FenceB"
    let subID = try await store.registerProfiles("\(vlessA)\n\(vlessB)")
    _ = try await store.refresh(id: subID)
    let nodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?.first(where: { $0["id"] as? String == subID })?["nodes"] as? [[String: Any]] ?? [])
      .compactMap { $0["id"] as? String }
    let (nodeA, nodeB) = (nodes[0], nodes[1])
    try store.commitSelection(nodeID: nodeA)

    let g1 = PolicyGroup(
      id: "grp-f1", name: "Office", strategy: .select,
      members: [
        PolicyGroupMember(id: "m-1", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeA)),
        PolicyGroupMember(id: "m-2", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeB)),
      ],
      selectedMemberId: "m-1"
    )
    _ = try store.savePolicyGroup(g1, expectedRevision: store.coordinatedRevision)
    let profID = try store.routing.create(#"{"Name":"FenceV2","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    _ = try store.routing.assign(subscriptionID: subID, profileID: profID)
    _ = try store.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-f1", domains: ["domain:office.example.invalid"], ips: [], target: .group("grp-f1")),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )
    model.reload()

    let planData = try await model.makePlan(nodeID: nodeA)
    let installedRev = store.coordinatedRevision
    model.reload()
    let tunnel = FixtureTunnel(plan: planData)
    model.vpn.manager = tunnel
    model.runningPolicyPlanData = planData
    tunnel.session.running = Data(SHA256.hash(data: planData)).base64EncodedString()
    try await model.vpn.refreshProvider()
    defer { model.vpn.manager = nil }

    // 1. Strict decoding fails closed to unknown on unknown schemaVersion & non-active slot, disabling UI controls.
    tunnel.session.livePolicyHandler = { _ in
      ["schemaVersion": 9, "code": "ok", "snapshot": ["session": "s", "revision": installedRev, "policySequence": 1, "groups": [Any]()]]
    }
    await model.readLivePolicy()
    XCTAssertTrue(model.isLivePolicyUnknown)
    XCTAssertEqual(model.livePolicy.error, "policy_runtime_unsupported")
    XCTAssertNil(model.livePolicy.snapshot)
    XCTAssertTrue(model.activeLivePolicyGroups().isEmpty)
    do {
      try await model.selectPolicyMemberFromUI(groupID: "grp-f1", memberID: "m-2")
      XCTFail("unknown live state must disable selectPolicyMemberFromUI")
    } catch let err as PolicyLiveControlError { XCTAssertEqual(err.errorCode, "policy_runtime_unsupported") }
    do {
      try await model.checkPolicyGroupFromUI(groupID: "grp-f1")
      XCTFail("unknown live state must disable checkPolicyGroupFromUI")
    } catch let err as PolicyLiveControlError { XCTAssertEqual(err.errorCode, "policy_runtime_unsupported") }

    tunnel.session.livePolicyHandler = { _ in
      ["schemaVersion": 1, "code": "ok", "snapshot": [
        "session": "s1", "revision": installedRev, "policySequence": 2,
        "groups": [["slot": 0, "generation": 1, "strategy": "select", "state": "ready", "active": 0,
                    "members": [["slot": 0, "state": "available"], ["slot": 1, "state": "available"]]]],
      ]]
    }
    await model.readLivePolicy()
    XCTAssertTrue(model.isLivePolicyUnknown)
    XCTAssertEqual(model.livePolicy.error, "policy_invalid")

    // 2. Out-of-order policySequence fence + monotonic epoch fence across server switch / rollback.
    var delayedReply: (([String: Any]?) -> Void)?
    tunnel.session.livePolicyHandler = nil
    tunnel.session.asyncLivePolicyHandler = { req, complete in
      guard req["operation"] as? String == "readPolicyGroups" else { complete(nil); return }
      if delayedReply == nil {
        delayedReply = complete // Hold first async poll in flight!
      } else {
        complete(["schemaVersion": 1, "code": "ok", "snapshot": [
          "session": "s1", "revision": installedRev, "policySequence": 10,
          "groups": [["slot": 0, "generation": 2, "strategy": "select", "state": "ready", "active": 1,
                      "members": [["slot": 0, "state": "available"], ["slot": 1, "state": "active", "latencyMs": 12]]]],
        ]])
      }
    }
    let firstPoll = Task { await model.readLivePolicy() }
    while delayedReply == nil { await Task.yield() }
    // Newer poll completes first with seq=10, active=1.
    await model.readLivePolicy()
    XCTAssertEqual(model.livePolicy.snapshot?.policySequence, 10)
    XCTAssertEqual(model.livePolicy.snapshot?.groups.first?.active, 1)
    // Now deliver delayed older seq=5 reply: policySequence fence MUST drop it!
    delayedReply?(["schemaVersion": 1, "code": "ok", "snapshot": [
      "session": "s1", "revision": installedRev, "policySequence": 5,
      "groups": [["slot": 0, "generation": 1, "strategy": "select", "state": "ready", "active": 0,
                  "members": [["slot": 0, "state": "active"], ["slot": 1, "state": "available"]]]],
    ]])
    await firstPoll.value
    XCTAssertEqual(model.livePolicy.snapshot?.policySequence, 10)
    XCTAssertEqual(model.livePolicy.snapshot?.groups.first?.active, 1)

    // Hold a poll across a real server switch (`select(nodeB)`) -> delayed pre-switch reply is dropped even with higher seq!
    let targetNodeB = try XCTUnwrap(model.nodes.first(where: { $0.id == nodeB }))
    delayedReply = nil
    var switchReads = 0
    tunnel.session.asyncLivePolicyHandler = { req, complete in
      guard req["operation"] as? String == "readPolicyGroups" else { complete(nil); return }
      switchReads += 1
      if switchReads == 1 {
        delayedReply = complete // Hold pre-switch poll in flight!
      } else {
        let activeRev = store.coordinatedRevision
        complete(["schemaVersion": 1, "code": "ok", "snapshot": [
          "session": "s2-after-switch", "revision": activeRev, "policySequence": 11,
          "groups": [["slot": 0, "generation": 2, "strategy": "select", "state": "ready", "active": 1,
                      "members": [["slot": 0, "state": "available"], ["slot": 1, "state": "active", "latencyMs": 14]]]],
        ]])
      }
    }
    let preSwitchPoll = Task { await model.readLivePolicy() }
    while delayedReply == nil { await Task.yield() }
    try await model.select(targetNodeB)
    let postSwitchRev = store.coordinatedRevision
    XCTAssertGreaterThan(postSwitchRev, installedRev)
    XCTAssertEqual(model.livePolicy.snapshot?.session, "s2-after-switch")
    XCTAssertEqual(model.livePolicy.snapshot?.policySequence, 11)
    // Deliver delayed pre-switch reply with higher seq=99: epoch fence MUST drop it!
    delayedReply?(["schemaVersion": 1, "code": "ok", "snapshot": [
      "session": "s1", "revision": installedRev, "policySequence": 99,
      "groups": [["slot": 0, "generation": 9, "strategy": "select", "state": "ready", "active": 0,
                  "members": [["slot": 0, "state": "active"], ["slot": 1, "state": "available"]]]],
    ]])
    await preSwitchPoll.value
    XCTAssertEqual(model.livePolicy.snapshot?.session, "s2-after-switch")
    XCTAssertEqual(model.livePolicy.snapshot?.policySequence, 11)

    // Rollback on failed switch (`failNextSave`) bumps epoch and refreshes live status after restoring previous plan!
    let targetNodeA = try XCTUnwrap(model.nodes.first(where: { $0.id == nodeA }))
    var rollbackReads = 0
    tunnel.session.asyncLivePolicyHandler = nil
    tunnel.session.livePolicyHandler = { req in
      guard req["operation"] as? String == "readPolicyGroups" else { return nil }
      rollbackReads += 1
      return ["schemaVersion": 1, "code": "ok", "snapshot": [
        "session": "s2-after-rollback", "revision": postSwitchRev, "policySequence": 12,
        "groups": [["slot": 0, "generation": 2, "strategy": "select", "state": "ready", "active": 1,
                    "members": [["slot": 0, "state": "available"], ["slot": 1, "state": "active", "latencyMs": 16]]]],
      ]]
    }
    tunnel.failNextSave = true
    do {
      try await model.select(targetNodeA)
      XCTFail("failed save during switch must throw and roll back")
    } catch {}
    XCTAssertEqual(rollbackReads, 1)
    XCTAssertEqual(model.livePolicy.snapshot?.session, "s2-after-rollback")
    XCTAssertEqual(model.livePolicy.snapshot?.policySequence, 12)

    // 3. Foreground reconciliation updates blocked/lost member & active vs pending revision divergence banner
    // using real Go wire codes (`member_unavailable`, `unprepared`).
    tunnel.session.asyncLivePolicyHandler = nil
    tunnel.session.livePolicyHandler = { req in
      if req["operation"] as? String == "readPolicyGroups" {
        return ["schemaVersion": 1, "code": "ok", "snapshot": [
          "session": "s1", "revision": postSwitchRev, "policySequence": 15,
          "groups": [["slot": 0, "generation": 3, "strategy": "select", "state": "blocked", "reason": "member_unavailable",
                      "members": [["slot": 0, "state": "unavailable", "reason": "unprepared"],
                                  ["slot": 1, "state": "available", "latencyMs": 33, "sampleAgeMs": 5000]]]],
        ]]
      }
      return nil
    }
    // Advance running provider configuration digest mismatch to simulate active vs pending divergence.
    tunnel.session.running = "diverged-old-digest"
    await model.reconcileForegroundState()
    let liveGroups = model.activeLivePolicyGroups(forProfileID: profID)
    XCTAssertEqual(liveGroups.count, 1)
    XCTAssertEqual(liveGroups[0].state, "blocked")
    XCTAssertTrue(liveGroups[0].isBlockedOrLost)
    XCTAssertEqual(liveGroups[0].reason, "member_unavailable")
    XCTAssertEqual(liveGroups[0].members[0].reason, "unprepared")
    XCTAssertEqual(liveGroups[0].members[1].sampleAgeMs, 5000)
    XCTAssertTrue(model.usingPreviousConfig)
    XCTAssertTrue(model.runningSnapshotDiverged)
  }

  /// PR 35B: Immutable dispatch-time connection history labels (never leaking newer/pending catalog labels),
  /// unified v2 Rust explain with live vs viewed-only snapshot separation, and zero private target metadata
  /// across Share export, diagnostics JSON, logs, and connection recordings.
  @MainActor
  func testPR35BImmutableConnectionHistoryAndZeroPrivateTargetMetadataRedaction() async throws {
    let hostDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr35b-priv-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: hostDir) }
    let suite = "pr35b-priv-\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }

    let sentinelHost = "198.51.100.77"
    let sentinelSNI = "sentinel-sni-secret.example.invalid"
    let sentinelUUID = "99999999-8888-4777-8666-555555555555"
    let sentinelServerName = "SENTINEL-SRV-ALPHA"
    let sentinelGroupName = "SENTINEL-GRP-MEDIA"
    let sentinelRuleID = "sentinel-rule-99"
    let sentinelHiddenURL = "https://sentinel-hidden.example.invalid/feed"

    let model = IOSAppModel(storageDirectory: hostDir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await model.start()
    let store = try XCTUnwrap(model.store)
    let vless = "vless://\(sentinelUUID)@\(sentinelHost):443?encryption=none&security=tls&sni=\(sentinelSNI)&type=tcp#\(sentinelServerName)"
    let subID = try await store.registerProfiles(vless)
    _ = try await store.refresh(id: subID)
    let nodeID = try XCTUnwrap(((store.snapshot()["subscriptions"] as? [[String: Any]])?.first(where: { $0["id"] as? String == subID })?["nodes"] as? [[String: Any]])?.first?["id"] as? String)
    try store.commitSelection(nodeID: nodeID)

    let grp = PolicyGroup(
      id: "grp-sentinel", name: sentinelGroupName, strategy: .select,
      members: [PolicyGroupMember(id: "m-s1", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeID))],
      selectedMemberId: "m-s1"
    )
    _ = try store.savePolicyGroup(grp, expectedRevision: store.coordinatedRevision)
    let profID = try store.routing.create(#"{"Name":"PrivProfile","GlobalProxy":"true","RouteOrder":"block-proxy-direct","ManagedSources":[{"id":"m1","url":"https://sentinel-hidden.example.invalid/feed","destination":"block","matchMode":"subdomains"}]}"#)
    _ = try store.routing.assign(subscriptionID: subID, profileID: profID)
    _ = try store.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: sentinelRuleID, domains: ["domain:private.example.invalid"], ips: [], target: .group("grp-sentinel")),
        .managed(sourceId: "m1", target: .block),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )
    model.reload()

    let planData = try await model.makePlan(nodeID: nodeID)
    let dispatchRev = store.coordinatedRevision
    model.reload()
    let tunnel = FixtureTunnel(plan: planData)
    model.vpn.manager = tunnel
    model.runningPolicyPlanData = planData
    tunnel.session.running = Data(SHA256.hash(data: planData)).base64EncodedString()
    try await model.vpn.refreshProvider()
    defer { model.vpn.manager = nil }

    tunnel.session.livePolicyHandler = { req in
      switch req["operation"] as? String {
      case "readPolicyGroups":
        return ["schemaVersion": 1, "code": "ok", "snapshot": [
          "session": "sess-priv", "revision": dispatchRev, "policySequence": 2,
          "groups": [["slot": 0, "generation": 1, "strategy": "select", "state": "ready", "active": 0,
                      "members": [["slot": 0, "state": "active", "latencyMs": 19]]]],
        ]]
      case "connections":
        return [
          "epoch": 7, "seq": 2,
          "connections": [
            ["key": 1, "seq": 1, "time": 1_700_000_000_000, "network": "tcp", "host": "private.example.invalid", "port": 443,
             "kind": "proxy", "policyRevision": dispatchRev, "policyGroupSlot": 0, "policyMemberSlot": 0, "policyRuleSlot": 0],
            ["key": 2, "seq": 2, "time": 1_700_000_001_000, "network": "tcp", "host": "evicted.example.invalid", "port": 443,
             "kind": "proxy", "policyRevision": 77777, "policyGroupSlot": 0, "policyMemberSlot": 0, "policyRuleSlot": 0],
          ],
        ]
      default: return nil
      }
    }
    await model.readLivePolicy()

    // Unified v2 Rust explain from IOSAppModel: active profile gets live runtimeSnapshot, viewed-only omits it!
    let profile = try XCTUnwrap(model.routingProfiles.first(where: { $0.id == profID }))
    let liveCheck = try await model.checkPolicyRoute(profile: profile, isViewedOnly: false, target: "private.example.invalid", routes: RoutingNetworkRoutes(model.settings))
    XCTAssertNotNil(liveCheck.runtime)
    XCTAssertNotNil(liveCheck.decision?.actualChoice)
    let previewCheck = try await model.checkPolicyRoute(profile: profile, isViewedOnly: true, target: "private.example.invalid", routes: RoutingNetworkRoutes(model.settings))
    XCTAssertNil(previewCheck.runtime)
    XCTAssertNil(previewCheck.decision?.actualChoice)

    // Rename group in a NEWER catalog revision, then verify connection history keeps immutable dispatch-time labels!
    var renamed = grp; renamed.name = "NEWER-CATALOG-NAME"
    _ = try store.savePolicyGroup(renamed, expectedRevision: store.coordinatedRevision)
    model.reload()

    let connReply = try await model.readConnections(epoch: 0, after: 0)
    let rows = (connReply["connections"] as? [[String: Any]] ?? []).compactMap(RecentConnectionRow.init)
    XCTAssertEqual(rows.count, 2)
    XCTAssertEqual(rows[0].exitLabel, "\(sentinelGroupName) · \(sentinelServerName)")
    XCTAssertFalse(rows[0].policyLabelUnavailable)
    XCTAssertTrue(rows[1].policyLabelUnavailable)
    XCTAssertEqual(rows[1].exitLabel, String(localized: "Unavailable"))
    XCTAssertFalse(rows[1].exitLabel.contains("NEWER-CATALOG-NAME"))

    // Audit ZERO private target metadata across Share export, diagnostics JSON, and log redaction!
    let sentinels = [
      sentinelHost, sentinelSNI, sentinelUUID, sentinelServerName, sentinelGroupName,
      "NEWER-CATALOG-NAME", sentinelRuleID, "grp-sentinel", "elarni-policy-", "elarni-rule-",
    ]
    let diagnosticsJSON = try model.diagnostics()
    for sentinel in sentinels + [sentinelHiddenURL, "private.example.invalid", "evicted.example.invalid"] {
      XCTAssertFalse(diagnosticsJSON.contains(sentinel), "diagnostics leaked sentinel \(sentinel)")
    }
    let diagObj = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(diagnosticsJSON.utf8)) as? [String: Any])
    let policyDiag = try XCTUnwrap(diagObj["policy"] as? [String: Any])
    XCTAssertEqual(policyDiag["activeGroupCount"] as? Int, 1)
    XCTAssertEqual(policyDiag["liveUnknown"] as? Bool, false)

    let exported = try model.performRoutingExport(profileID: profID, format: "json", acceptLoss: true, allowManagedSnapshot: false)
    let exportedContent = try XCTUnwrap(exported.exportedContent)
    XCTAssertFalse(exportedContent.isEmpty)
    for sentinel in sentinels {
      XCTAssertFalse(exportedContent.contains(sentinel), "portable export leaked sentinel \(sentinel)")
    }

    let rawLog = "dial elarni-policy-client-deadbeef rule elarni-rule-0-domain selector elarni-exact:elarni-policy-block"
    let scrubbed = IOSAppModel.sanitizeLogText(rawLog)
    XCTAssertFalse(scrubbed.contains("elarni-policy-"))
    XCTAssertFalse(scrubbed.contains("elarni-rule-"))
    XCTAssertFalse(scrubbed.contains("elarni-exact:"))
    let logLine = try XCTUnwrap(LogLine(["seq": 1, "time": 1_700_000_000_000, "level": "info", "text": rawLog]))
    XCTAssertFalse(logLine.text.contains("elarni-policy-"))

    // Verify native diagnostics recording path: when compiled with ELARNI_RECORDING, inspect the exported ZIP
    // and raw recording files for zero sentinels; in standard builds verify recording fails closed without writing catalog data.
    let recDir = hostDir.appendingPathComponent("recording", isDirectory: true)
    let recZip = hostDir.appendingPathComponent("recording-export.zip")
    try FileManager.default.createDirectory(at: recDir, withIntermediateDirectories: true)
    do {
      try coreCall("diagnostics", ["action": "start", "directory": recDir.path, "role": "host"])
      defer { try? coreCall("diagnostics", ["action": "stop"]) }
      try coreCall("diagnostics", ["action": "event", "kind": "app_state", "values": ["build": 1]])
      try coreCall("diagnostics", ["action": "mark"])
      try coreCall("diagnostics", ["action": "export", "directory": recDir.path, "destination": recZip.path])
      let recFiles = try FileManager.default.contentsOfDirectory(at: recDir, includingPropertiesForKeys: nil)
      XCTAssertFalse(recFiles.isEmpty)
      for fileURL in recFiles + [recZip] {
        let rawText = String(decoding: try Data(contentsOf: fileURL), as: UTF8.self)
        for sentinel in sentinels + [sentinelHiddenURL, "private.example.invalid", "evicted.example.invalid"] {
          XCTAssertFalse(rawText.contains(sentinel), "recording artifact \(fileURL.lastPathComponent) leaked sentinel \(sentinel)")
        }
      }
    } catch {
      XCTAssertTrue(error.localizedDescription.contains("diagnostics unavailable"), "unexpected diagnostics error: \(error)")
      XCTAssertFalse(FileManager.default.fileExists(atPath: recZip.path))
    }
  }

  /// Round 1 Findings 1 & 4:
  /// - Switching from subscription A to subscription B (each with a different group at slot 0) advances
  ///   `coordinatedRevision` BEFORE `makePlan`, giving each distinct mapping its own immutable revision.
  /// - Pre-activation refusal cleans up candidate history; post-activation rollback preserves candidate history
  ///   AND prevents subsequent switches from reusing that revision.
  /// - Live switch clears divergence flags cleanly (never stuck by mid-switch `refreshProvider`), acknowledged
  ///   live manual selections do not falsely trigger divergence, while unsynchronized catalog/group edits DO
  ///   flag `usingPreviousConfig` + `runningSnapshotDiverged`.
  @MainActor
  func testPR35BRound1SubscriptionSwitchDistinctRevisionsRollbackAndDivergence() async throws {
    let hostDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr35b-r1-f1f4-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: hostDir) }
    let suite = "pr35b-r1-f1f4-\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }

    let model = IOSAppModel(storageDirectory: hostDir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await model.start()
    let store = try XCTUnwrap(model.store)

    // Two distinct subscriptions (hidden URL keeps them in separate subscriptions).
    let vlessA1 = "vless://11111111-1111-4000-8000-000000000101@198.51.100.101:443?encryption=none&security=tls&sni=sa1.example.invalid&type=tcp#SubA-1"
    let vlessA2 = "vless://11111111-1111-4000-8000-000000000102@198.51.100.102:443?encryption=none&security=tls&sni=sa2.example.invalid&type=tcp#SubA-2"
    let vlessB1 = "vless://11111111-1111-4000-8000-000000000201@198.51.100.201:443?encryption=none&security=tls&sni=sb1.example.invalid&type=tcp#SubB-1"
    let vlessB2 = "vless://11111111-1111-4000-8000-000000000202@198.51.100.202:443?encryption=none&security=tls&sni=sb2.example.invalid&type=tcp#SubB-2"
    let subA = try await store.registerProfiles("#hide-url: yes\n\(vlessA1)\n\(vlessA2)")
    _ = try await store.refresh(id: subA)
    let subB = try await store.registerProfiles("#hide-url: yes\n\(vlessB1)\n\(vlessB2)")
    _ = try await store.refresh(id: subB)

    let subsRaw = store.snapshot()["subscriptions"] as? [[String: Any]] ?? []
    let nodesA = (subsRaw.first(where: { $0["id"] as? String == subA })?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    let nodesB = (subsRaw.first(where: { $0["id"] as? String == subB })?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    let (nodeA1, nodeA2) = (nodesA[0], nodesA[1])
    let (nodeB1, nodeB2) = (nodesB[0], nodesB[1])
    try store.commitSelection(nodeID: nodeA1)

    let grpA = PolicyGroup(
      id: "grp-sub-a", name: "Group A", strategy: .select,
      members: [
        PolicyGroupMember(id: "ma-1", server: PolicyServerRef(subscriptionId: subA, nodeId: nodeA1)),
        PolicyGroupMember(id: "ma-2", server: PolicyServerRef(subscriptionId: subA, nodeId: nodeA2)),
      ],
      selectedMemberId: "ma-1"
    )
    let grpB = PolicyGroup(
      id: "grp-sub-b", name: "Group B", strategy: .select,
      members: [
        PolicyGroupMember(id: "mb-1", server: PolicyServerRef(subscriptionId: subB, nodeId: nodeB1)),
        PolicyGroupMember(id: "mb-2", server: PolicyServerRef(subscriptionId: subB, nodeId: nodeB2)),
      ],
      selectedMemberId: "mb-1"
    )
    _ = try store.savePolicyGroup(grpA, expectedRevision: store.coordinatedRevision)
    _ = try store.savePolicyGroup(grpB, expectedRevision: store.coordinatedRevision)

    let profA = try store.routing.create(#"{"Name":"ProfA","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    let profB = try store.routing.create(#"{"Name":"ProfB","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    _ = try store.routing.assign(subscriptionID: subA, profileID: profA)
    _ = try store.routing.assign(subscriptionID: subB, profileID: profB)
    _ = try store.updateRoutingPolicy(
      profileID: profA,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-a", domains: ["domain:a.example.invalid"], ips: [], target: .group("grp-sub-a")),
        .builtin(action: "proxy"), .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )
    _ = try store.updateRoutingPolicy(
      profileID: profB,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-b", domains: ["domain:b.example.invalid"], ips: [], target: .group("grp-sub-b")),
        .builtin(action: "proxy"), .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )
    model.reload()

    // Connect on Subscription A (slot 0 = grp-sub-a).
    let planA = try await model.makePlan(nodeID: nodeA1)
    let revA = try XCTUnwrap(IOSAppModel.policyRevision(in: planA))
    model.reload()
    let tunnel = FixtureTunnel(plan: planA)
    model.vpn.manager = tunnel
    model.runningPolicyPlanData = planA
    tunnel.session.running = Data(SHA256.hash(data: planA)).base64EncodedString()
    try await model.vpn.refreshProvider()
    defer { model.vpn.manager = nil }

    let core = RunningGroupsFake(session: "sess-switch", revision: revA, groups: [.init()])
    tunnel.session.livePolicyHandler = { core.reply($0) }

    await model.readLivePolicy()
    XCTAssertEqual(model.activeLivePolicyGroups().first?.groupId, "grp-sub-a")
    XCTAssertFalse(model.usingPreviousConfig)
    XCTAssertFalse(model.runningSnapshotDiverged)

    // Switch live from Sub A -> Sub B!
    let targetB1 = try XCTUnwrap(model.nodes.first(where: { $0.id == nodeB1 }))
    core.revision = store.coordinatedRevision + 1 // Expected next revision for Sub B's plan
    try await model.select(targetB1)
    let revB = try XCTUnwrap(IOSAppModel.policyRevision(in: model.vpn.savedPlan))
    XCTAssertGreaterThan(revB, revA, "switching subscription must assign a strictly distinct revision before makePlan")
    XCTAssertEqual(revB, core.revision)
    XCTAssertEqual(model.policyRevisionHistory.mapping(for: revA)?.groupsBySlot[0]?.groupID, "grp-sub-a")
    XCTAssertEqual(model.policyRevisionHistory.mapping(for: revB)?.groupsBySlot[0]?.groupID, "grp-sub-b")
    XCTAssertEqual(model.activeLivePolicyGroups().first?.groupId, "grp-sub-b")
    // Finding 4: live switch (which ran refreshProvider before persist) must NOT leave stuck divergence!
    XCTAssertFalse(model.usingPreviousConfig)
    XCTAssertFalse(model.runningSnapshotDiverged)

    // Connections at revA resolve to Group A, while connections at revB resolve to Group B!
    core.connections = [
      ["key": 1, "seq": 1, "time": 1_700_000_000_000, "network": "tcp", "host": "a.example.invalid", "port": 443,
       "kind": "proxy", "policyRevision": revA, "policyGroupSlot": 0, "policyMemberSlot": 0, "policyRuleSlot": 0],
      ["key": 2, "seq": 2, "time": 1_700_000_001_000, "network": "tcp", "host": "b.example.invalid", "port": 443,
       "kind": "proxy", "policyRevision": revB, "policyGroupSlot": 0, "policyMemberSlot": 0, "policyRuleSlot": 0],
    ]
    let connReply = try await model.readConnections(epoch: 0, after: 0)
    let connRows = (connReply["connections"] as? [[String: Any]] ?? []).compactMap(RecentConnectionRow.init)
    XCTAssertEqual(connRows[0].exitLabel, "Group A · SubA-1")
    XCTAssertEqual(connRows[1].exitLabel, "Group B · SubB-1")

    // R2 Finding 4: Unrelated catalog metadata mutations (Favorite, node display rename) advance
    // `coordinatedRevision` WITHOUT modifying `routing.persistedRoutingRevision` or triggering false divergence,
    // including across app relaunches while the tunnel remains connected on `revB`!
    let coordRevBeforeMetadata = store.coordinatedRevision
    let routingRevBeforeMetadata = store.routing.persistedRoutingRevision
    try model.setFavorite(targetB1)
    model.reload()
    XCTAssertGreaterThan(store.coordinatedRevision, coordRevBeforeMetadata)
    XCTAssertEqual(store.routing.persistedRoutingRevision, routingRevBeforeMetadata)
    XCTAssertFalse(model.usingPreviousConfig, "toggling Favorite must not trigger false routing divergence")
    XCTAssertFalse(model.runningSnapshotDiverged)
    XCTAssertNil(model.policyRepairStatus.divergenceReason)
    try model.renameNode(targetB1, name: "SubB-1 Starred")
    model.reload()
    XCTAssertEqual(store.routing.persistedRoutingRevision, routingRevBeforeMetadata)
    XCTAssertFalse(model.usingPreviousConfig, "renaming a node must not trigger false routing divergence")
    XCTAssertFalse(model.runningSnapshotDiverged)

    for attempt in 1...2 {
      let relaunched = IOSAppModel(storageDirectory: hostDir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
      await relaunched.start()
      let relaunchedStore = try XCTUnwrap(relaunched.store)
      XCTAssertEqual(relaunchedStore.coordinatedRevision, store.coordinatedRevision, "relaunch \(attempt) preserves coordinatedRevision")
      XCTAssertEqual(relaunchedStore.routing.onDiskRevision(), store.coordinatedRevision, "relaunch \(attempt) aligns on-disk revision")
      XCTAssertEqual(relaunchedStore.routing.persistedRoutingRevision, routingRevBeforeMetadata, "relaunch \(attempt) keeps persistedRoutingRevision at actual routing mutation")
      let relaunchTunnel = FixtureTunnel(plan: try XCTUnwrap(model.vpn.savedPlan))
      relaunched.vpn.manager = relaunchTunnel
      relaunched.runningPolicyPlanData = model.vpn.savedPlan
      relaunchTunnel.session.running = Data(SHA256.hash(data: try XCTUnwrap(model.vpn.savedPlan))).base64EncodedString()
      if let mappingB = model.policyRevisionHistory.mapping(for: revB) {
        relaunched.policyRevisionHistory.record(mappingB)
      }
      relaunchTunnel.session.livePolicyHandler = tunnel.session.livePolicyHandler
      try await relaunched.vpn.refreshProvider()
      await relaunched.readLivePolicy()
      XCTAssertFalse(relaunched.usingPreviousConfig, "relaunch \(attempt) after Favorite must not report false divergence")
      XCTAssertFalse(relaunched.runningSnapshotDiverged, "relaunch \(attempt) after Favorite must not report false divergence")
      XCTAssertNil(relaunched.policyRepairStatus.divergenceReason)
      relaunched.vpn.manager = nil
    }

    // Finding 4: Acknowledged live manual selection on Sub B after metadata changes advances catalog rev WITHOUT false divergence!
    try await model.selectPolicyMemberFromUI(groupID: "grp-sub-b", memberID: "mb-2")
    XCTAssertFalse(model.usingPreviousConfig)
    XCTAssertFalse(model.runningSnapshotDiverged)
    try await model.selectPolicyMemberFromUI(groupID: "grp-sub-b", memberID: "mb-1")
    XCTAssertFalse(model.usingPreviousConfig)
    XCTAssertFalse(model.runningSnapshotDiverged)

    // R2 Finding 1a: Refused pre-activation selection rollback MUST restore BOTH `coordinatedRevision`
    // and `routing.currentRevision` (not leak candidate revision) and leave divergence clear!
    let targetA1 = try XCTUnwrap(model.nodes.first(where: { $0.id == nodeA1 }))
    let revBeforeRefused = store.coordinatedRevision
    let routingRevBeforeRefused = store.routing.currentRevision
    let refusedRev = revBeforeRefused + 1
    tunnel.session.reply = "rejected"
    do { try await model.select(targetA1); XCTFail("rejected switch must throw") } catch {}
    tunnel.session.reply = "switched"
    XCTAssertNil(model.policyRevisionHistory.mapping(for: refusedRev), "refused pre-activation revision must be cleaned up")
    XCTAssertEqual(store.coordinatedRevision, revBeforeRefused, "refused selection rollback must restore coordinatedRevision")
    XCTAssertEqual(store.routing.currentRevision, routingRevBeforeRefused, "refused selection rollback must restore routing.currentRevision")
    model.reload()
    XCTAssertEqual(model.coordinatedRevision, revBeforeRefused)
    XCTAssertFalse(model.usingPreviousConfig, "refused selection rollback must not trigger false divergence")
    XCTAssertFalse(model.runningSnapshotDiverged)

    // Finding 4: Unsynchronized policy group edit advances `routing.persistedRoutingRevision` past acknowledged -> MUST flag divergence!
    var editedB = grpB; editedB.name = "Group B Edited"
    _ = try store.savePolicyGroup(editedB, expectedRevision: store.coordinatedRevision)
    model.reload()
    XCTAssertTrue(model.usingPreviousConfig)
    XCTAssertTrue(model.runningSnapshotDiverged)
    XCTAssertEqual(model.policyRepairStatus.divergenceReason, "pending_catalog_revision")
    // Verify genuine unsynchronized policy edit STILL reports divergence after app relaunch!
    do {
      let relaunchedEdited = IOSAppModel(storageDirectory: hostDir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
      await relaunchedEdited.start()
      let relaunchTunnel = FixtureTunnel(plan: try XCTUnwrap(model.vpn.savedPlan))
      relaunchedEdited.vpn.manager = relaunchTunnel
      relaunchedEdited.runningPolicyPlanData = model.vpn.savedPlan
      relaunchTunnel.session.running = Data(SHA256.hash(data: try XCTUnwrap(model.vpn.savedPlan))).base64EncodedString()
      if let mappingB = model.policyRevisionHistory.mapping(for: revB) {
        relaunchedEdited.policyRevisionHistory.record(mappingB)
      }
      relaunchTunnel.session.livePolicyHandler = tunnel.session.livePolicyHandler
      try await relaunchedEdited.vpn.refreshProvider()
      await relaunchedEdited.readLivePolicy()
      XCTAssertTrue(relaunchedEdited.usingPreviousConfig, "relaunch after unsynchronized policy edit must still flag divergence")
      XCTAssertTrue(relaunchedEdited.runningSnapshotDiverged)
      XCTAssertEqual(relaunchedEdited.policyRepairStatus.divergenceReason, "pending_catalog_revision")
      relaunchedEdited.vpn.manager = nil
    }

    // R2 Finding 1b: Post-activation rollback (`failNextSave`) restores `coordinatedRevision` and `routing.currentRevision`
    // while retaining the immutable activated candidate mapping and forcing the next switch onto a strictly higher revision!
    let revBeforePostAct = store.coordinatedRevision
    let postActRollbackRev = revBeforePostAct + 1
    tunnel.failNextSave = true
    do { try await model.select(targetA1); XCTFail("failNextSave switch must roll back") } catch {}
    XCTAssertEqual(store.coordinatedRevision, revBeforePostAct, "post-activation rollback must restore coordinatedRevision")
    XCTAssertEqual(store.routing.currentRevision, revBeforePostAct, "post-activation rollback must restore routing.currentRevision")
    XCTAssertEqual(model.policyRevisionHistory.mapping(for: postActRollbackRev)?.groupsBySlot[0]?.groupID, "grp-sub-a",
                   "activated candidate revision must remain immutable after post-activation rollback")
    // Unsynchronized group edit divergence from `revBeforePostAct` must remain surfaced even after rollback re-persisted `previous`.
    XCTAssertTrue(model.usingPreviousConfig)
    XCTAssertTrue(model.runningSnapshotDiverged)

    // Next switch to A1 MUST allocate > postActRollbackRev (never reusing postActRollbackRev)!
    core.revision = postActRollbackRev + 1
    core.sequence += 1
    try await model.select(targetA1)
    let revAfterRollback = try XCTUnwrap(IOSAppModel.policyRevision(in: model.vpn.savedPlan))
    XCTAssertGreaterThan(revAfterRollback, postActRollbackRev)
    XCTAssertEqual(model.policyRevisionHistory.mapping(for: revAfterRollback)?.groupsBySlot[0]?.groupID, "grp-sub-a")
    XCTAssertFalse(model.usingPreviousConfig)
    XCTAssertFalse(model.runningSnapshotDiverged)
  }

  /// Round 1 Findings 2 & 3:
  /// - Structurally inconsistent live snapshots (extra member slot, empty groups against non-empty mapping,
  ///   mismatched strategy) fail closed to `isLivePolicyUnknown == true` and disable live controls.
  /// - Delayed `checkPolicyGroup` replies are fenced by epoch + session + revision + monotonic `policySequence`.
  /// - Unsupported/malformed check reply and persistence-rollback compensation replies fail closed
  ///   to `isLivePolicyUnknown == true` instead of leaving stale controls actionable.
  @MainActor
  func testPR35BRound1InconsistentSnapshotsAndCheckFencingFailClosed() async throws {
    let hostDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr35b-r1-f2f3-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: hostDir) }
    let suite = "pr35b-r1-f2f3-\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }

    let model = IOSAppModel(storageDirectory: hostDir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await model.start()
    let store = try XCTUnwrap(model.store)
    let vlessA = "vless://11111111-1111-4000-8000-000000000301@198.51.100.131:443?encryption=none&security=tls&sni=f2a.example.invalid&type=tcp#OneA"
    let vlessB = "vless://11111111-1111-4000-8000-000000000302@198.51.100.132:443?encryption=none&security=tls&sni=f2b.example.invalid&type=tcp#OneB"
    let subID = try await store.registerProfiles("\(vlessA)\n\(vlessB)")
    _ = try await store.refresh(id: subID)
    let nodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?.first(where: { $0["id"] as? String == subID })?["nodes"] as? [[String: Any]] ?? [])
      .compactMap { $0["id"] as? String }
    let (nodeA, nodeB) = (nodes[0], nodes[1])
    try store.commitSelection(nodeID: nodeA)

    let gManual = PolicyGroup(
      id: "grp-one-man", name: "ManualOne", strategy: .select,
      members: [
        PolicyGroupMember(id: "mm-1", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeA)),
        PolicyGroupMember(id: "mm-2", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeB)),
      ],
      selectedMemberId: "mm-1"
    )
    let gAuto = PolicyGroup(
      id: "grp-one-auto", name: "AutoOne", strategy: .fallback,
      members: [PolicyGroupMember(id: "fa-1", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeA))]
    )
    _ = try store.savePolicyGroup(gManual, expectedRevision: store.coordinatedRevision)
    _ = try store.savePolicyGroup(gAuto, expectedRevision: store.coordinatedRevision)
    let profID = try store.routing.create(#"{"Name":"F2F3","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    _ = try store.routing.assign(subscriptionID: subID, profileID: profID)
    _ = try store.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-man", domains: ["domain:man.example.invalid"], ips: [], target: .group("grp-one-man")),
        .custom(id: "r-auto", domains: ["domain:auto.example.invalid"], ips: [], target: .group("grp-one-auto")),
        .builtin(action: "proxy"), .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )
    model.reload()

    let planData = try await model.makePlan(nodeID: nodeA)
    let installedRev = store.coordinatedRevision
    model.reload()
    let tunnel = FixtureTunnel(plan: planData)
    model.vpn.manager = tunnel
    model.runningPolicyPlanData = planData
    tunnel.session.running = Data(SHA256.hash(data: planData)).base64EncodedString()
    try await model.vpn.refreshProvider()
    defer { model.vpn.manager = nil }

    func validSnap(
      session: String = "sess-f23",
      revision: UInt64? = nil,
      seq: UInt64,
      manActive: Int = 0,
      manGen: UInt64 = 1,
      autoGen: UInt64 = 1
    ) -> [String: Any] {
      [
        "session": session, "revision": revision ?? installedRev, "policySequence": seq,
        "groups": [
          [
            "slot": 0, "generation": manGen, "strategy": "select", "state": "ready", "active": manActive,
            "members": [
              ["slot": 0, "state": manActive == 0 ? "active" : "available"],
              ["slot": 1, "state": manActive == 1 ? "active" : "available"],
            ],
          ],
          [
            "slot": 1, "generation": autoGen, "strategy": "fallback", "state": "ready", "active": 0,
            "members": [["slot": 0, "state": "active"]],
          ],
        ],
      ]
    }

    func checkAuto(session: String = "sess-f23") async throws {
      try await model.checkLivePolicyGroup(.init(
        groupID: "grp-one-auto", session: session, expectedRevision: installedRev, expectedGroupGeneration: 1))
    }

    // Finding 2a: Two-member snapshot with active slot 1 against 1-member AutoOne mapping -> MUST fail closed!
    tunnel.session.livePolicyHandler = { _ in
      ["schemaVersion": 1, "code": "ok", "snapshot": [
        "session": "sess-f23", "revision": installedRev, "policySequence": 1,
        "groups": [
          [
            "slot": 0, "generation": 1, "strategy": "select", "state": "ready", "active": 0,
            "members": [["slot": 0, "state": "active"], ["slot": 1, "state": "available"]],
          ],
          [
            "slot": 1, "generation": 1, "strategy": "fallback", "state": "ready", "active": 1,
            "members": [["slot": 0, "state": "available"], ["slot": 1, "state": "active"]],
          ],
        ],
      ]]
    }
    await model.readLivePolicy()
    XCTAssertTrue(model.isLivePolicyUnknown)
    XCTAssertNil(model.livePolicy.snapshot)
    XCTAssertTrue(model.activeLivePolicyGroups().isEmpty)

    // Finding 2b: Empty group array against non-empty installed mapping -> MUST fail closed!
    tunnel.session.livePolicyHandler = { _ in
      ["schemaVersion": 1, "code": "ok", "snapshot": [
        "session": "sess-f23", "revision": installedRev, "policySequence": 2, "groups": [Any](),
      ]]
    }
    await model.readLivePolicy()
    XCTAssertTrue(model.isLivePolicyUnknown)
    XCTAssertNil(model.livePolicy.snapshot)

    // Finding 2c: Strategy mismatch (`url-test` instead of `fallback`) -> MUST fail closed!
    tunnel.session.livePolicyHandler = { _ in
      ["schemaVersion": 1, "code": "ok", "snapshot": [
        "session": "sess-f23", "revision": installedRev, "policySequence": 3,
        "groups": [
          ["slot": 0, "generation": 1, "strategy": "select", "state": "ready", "active": 0,
           "members": [["slot": 0, "state": "active"], ["slot": 1, "state": "available"]]],
          ["slot": 1, "generation": 1, "strategy": "url-test", "state": "ready", "active": 0,
           "members": [["slot": 0, "state": "active"]]],
        ],
      ]]
    }
    await model.readLivePolicy()
    XCTAssertTrue(model.isLivePolicyUnknown)

    // Recover to valid state (seq = 1).
    tunnel.session.livePolicyHandler = { _ in ["schemaVersion": 1, "code": "ok", "snapshot": validSnap(seq: 1)] }
    await model.readLivePolicy()
    XCTAssertFalse(model.isLivePolicyUnknown)
    XCTAssertEqual(model.livePolicy.snapshot?.policySequence, 1)

    // Finding 3a: Delayed `checkPolicyGroup` reply with older seq=1 MUST NOT overwrite newer seq=2!
    var heldCheckReply: (([String: Any]?) -> Void)?
    var readSeq: UInt64 = 1
    tunnel.session.livePolicyHandler = nil
    tunnel.session.asyncLivePolicyHandler = { req, complete in
      switch req["operation"] as? String {
      case "readPolicyGroups":
        complete(["schemaVersion": 1, "code": "ok", "snapshot": validSnap(seq: readSeq)])
      case "checkPolicyGroup":
        heldCheckReply = complete
      default:
        complete(nil)
      }
    }
    let checkTask = Task {
      try await checkAuto()
    }
    while heldCheckReply == nil { await Task.yield() }
    // Concurrent poll advances live policySequence to 2!
    readSeq = 2
    await model.readLivePolicy()
    XCTAssertEqual(model.livePolicy.snapshot?.policySequence, 2)
    // Deliver delayed check reply with seq=1 -> MUST NOT revert sequence 2 -> 1!
    heldCheckReply?(["schemaVersion": 1, "code": "ok", "snapshot": validSnap(seq: 1, autoGen: 2)])
    try await checkTask.value
    XCTAssertEqual(model.livePolicy.snapshot?.policySequence, 2)

    // Finding 3b: Delayed `checkPolicyGroup` reply across epoch bump MUST throw `policy_session_changed` and not overwrite!
    heldCheckReply = nil
    let checkEpochTask = Task {
      try await checkAuto()
    }
    while heldCheckReply == nil { await Task.yield() }
    model.livePolicy.bump()
    heldCheckReply?(["schemaVersion": 1, "code": "ok", "snapshot": validSnap(seq: 99, autoGen: 5)])
    do {
      _ = try await checkEpochTask.value
      XCTFail("checkPolicyGroup across epoch change must fail closed")
    } catch let err as PolicyLiveControlError {
      XCTAssertEqual(err.errorCode, "policy_session_changed")
    }
    XCTAssertEqual(model.livePolicy.snapshot?.policySequence, 2)

    tunnel.session.asyncLivePolicyHandler = nil

    // Finding 3d: Recover, then unsupported `checkPolicyGroup` reply MUST fail closed (`isLivePolicyUnknown == true`)!
    tunnel.session.livePolicyHandler = { req in
      switch req["operation"] as? String {
      case "readPolicyGroups": return ["schemaVersion": 1, "code": "ok", "snapshot": validSnap(seq: 3)]
      case "checkPolicyGroup": return ["schemaVersion": 9, "code": "ok", "snapshot": validSnap(seq: 4)]
      default: return nil
      }
    }
    await model.readLivePolicy()
    XCTAssertFalse(model.isLivePolicyUnknown)
    do {
      try await checkAuto()
      XCTFail("unsupported check reply must throw")
    } catch let err as PolicyLiveControlError {
      XCTAssertEqual(err.errorCode, "policy_runtime_unsupported")
    }
    XCTAssertTrue(model.isLivePolicyUnknown)

    // Finding 3e: Recover, then persistence-rollback compensation returning unsupported version MUST fail closed!
    var selectCount = 0
    tunnel.session.livePolicyHandler = { req in
      switch req["operation"] as? String {
      case "readPolicyGroups": return ["schemaVersion": 1, "code": "ok", "snapshot": validSnap(seq: 5)]
      case "selectPolicyMember":
        selectCount += 1
        if selectCount == 1 {
          return ["schemaVersion": 1, "code": "ok", "snapshot": validSnap(seq: 6, manActive: 1, manGen: 2)]
        }
        return ["schemaVersion": 9, "code": "ok", "snapshot": validSnap(seq: 7, manActive: 0, manGen: 3)]
      default: return nil
      }
    }
    await model.readLivePolicy()
    XCTAssertFalse(model.isLivePolicyUnknown)
    model.liveSelectPersistenceFailure = { throw IOSAppError.providerUnavailable }
    defer { model.liveSelectPersistenceFailure = nil }
    do {
      try await model.selectPolicyMember(
        groupID: "grp-one-man", memberID: "mm-2", session: "sess-f23",
        expectedRevision: model.coordinatedRevision, expectedLiveRevision: installedRev,
        expectedGroupGeneration: 1, requestID: "req-comp-badver"
      )
      XCTFail("injected persistence failure must throw")
    } catch {}
    XCTAssertTrue(model.isLivePolicyUnknown, "unsupported compensation reply must fail closed to unknown")
    XCTAssertTrue(model.activeLivePolicyGroups().isEmpty)
    model.liveSelectPersistenceFailure = nil

    // R2 Finding 3f: Concurrent `readLivePolicy()` replacing session (`sess-f23` -> `sess-replacement`)
    // WITHOUT an external epoch bump MUST bump the epoch and fence a delayed `checkPolicyGroup` reply for `sess-f23`,
    // also when a read between them failed!
    tunnel.session.asyncLivePolicyHandler = nil
    tunnel.session.livePolicyHandler = { _ in ["schemaVersion": 1, "code": "ok", "snapshot": validSnap(session: "sess-f23", seq: 10)] }
    await model.readLivePolicy()
    XCTAssertEqual(model.livePolicy.snapshot?.session, "sess-f23")
    heldCheckReply = nil
    var currentReadSession = "sess-f23"
    var currentReadRev = installedRev
    var currentReadSeq: UInt64 = 10
    var readFails = false
    tunnel.session.livePolicyHandler = nil
    tunnel.session.asyncLivePolicyHandler = { req, complete in
      switch req["operation"] as? String {
      case "readPolicyGroups":
        complete(readFails ? nil : ["schemaVersion": 1, "code": "ok", "snapshot": validSnap(session: currentReadSession, revision: currentReadRev, seq: currentReadSeq)])
      case "checkPolicyGroup":
        heldCheckReply = complete
      default:
        complete(nil)
      }
    }
    let crossSessionCheck = Task {
      try await checkAuto()
    }
    while heldCheckReply == nil { await Task.yield() }
    readFails = true
    await model.readLivePolicy()
    XCTAssertTrue(model.isLivePolicyUnknown)
    readFails = false
    currentReadSession = "sess-replacement"
    currentReadSeq = 1
    await model.readLivePolicy()
    XCTAssertEqual(model.livePolicy.snapshot?.session, "sess-replacement")
    heldCheckReply?(["schemaVersion": 1, "code": "ok", "snapshot": validSnap(session: "sess-f23", seq: 99, autoGen: 5)])
    do {
      _ = try await crossSessionCheck.value
      XCTFail("delayed check reply from previous session must fail closed")
    } catch let err as PolicyLiveControlError {
      XCTAssertEqual(err.errorCode, "policy_session_changed")
    }
    XCTAssertEqual(model.livePolicy.snapshot?.session, "sess-replacement", "delayed check reply must never overwrite replacement session")

    // R2 Finding 3g: Concurrent `readLivePolicy()` replacing revision (`installedRev` -> `revReplacement`)
    // within the same session MUST also fence a delayed `checkPolicyGroup` reply for `installedRev`!
    let revReplacement = installedRev + 1
    let baseMapping = try XCTUnwrap(model.policyRevisionHistory.mapping(for: installedRev))
    model.policyRevisionHistory.record(PolicyRevisionMapping(
      policyRevision: revReplacement,
      groupsBySlot: baseMapping.groupsBySlot,
      serversBySlot: baseMapping.serversBySlot,
      rulesBySlot: baseMapping.rulesBySlot
    ))
    heldCheckReply = nil
    let crossRevCheck = Task {
      try await checkAuto(session: "sess-replacement")
    }
    while heldCheckReply == nil { await Task.yield() }
    currentReadRev = revReplacement
    currentReadSeq = 1
    await model.readLivePolicy()
    XCTAssertEqual(model.livePolicy.snapshot?.revision, revReplacement)
    heldCheckReply?(["schemaVersion": 1, "code": "ok", "snapshot": validSnap(session: "sess-replacement", revision: installedRev, seq: 99, autoGen: 5)])
    do {
      _ = try await crossRevCheck.value
      XCTFail("delayed check reply from previous revision must fail closed")
    } catch let err as PolicyLiveControlError {
      XCTAssertEqual(err.errorCode, "policy_session_changed")
    }
    XCTAssertEqual(model.livePolicy.snapshot?.revision, revReplacement, "delayed check reply must never overwrite replacement revision")

    // R2 Finding 3h: Transport failures of `checkPolicyGroup` and of a repeated `selectPolicyMember` MUST fail closed!
    tunnel.session.asyncLivePolicyHandler = nil
    func restoreValidLiveState(seq: UInt64) async {
      tunnel.session.livePolicyHandler = { _ in
        ["schemaVersion": 1, "code": "ok", "snapshot": validSnap(session: "sess-f23", revision: installedRev, seq: seq)]
      }
      await model.readLivePolicy()
      XCTAssertFalse(model.isLivePolicyUnknown)
      XCTAssertFalse(model.activeLivePolicyGroups().isEmpty)
    }

    // (h1) Check IPC transport error in `checkPolicyGroup`.
    await restoreValidLiveState(seq: 21)
    tunnel.session.livePolicyHandler = { req in
      switch req["operation"] as? String {
      case "readPolicyGroups": return ["schemaVersion": 1, "code": "ok", "snapshot": validSnap(session: "sess-f23", revision: installedRev, seq: 21)]
      case "checkPolicyGroup": throw IOSAppError.providerUnavailable
      default: return nil
      }
    }
    do {
      try await checkAuto()
      XCTFail("check transport error must throw")
    } catch let err as PolicyLiveControlError {
      XCTAssertEqual(err.errorCode, "policy_session_changed")
    }
    XCTAssertTrue(model.isLivePolicyUnknown, "check transport error must fail closed")
    XCTAssertTrue(model.activeLivePolicyGroups().isEmpty)

    // (h2) Transport error of the lost reply and of the repeated request in `selectPolicyMember`.
    await restoreValidLiveState(seq: 22)
    tunnel.session.livePolicyHandler = { _ in throw IOSAppError.providerUnavailable }
    do {
      try await model.selectPolicyMember(
        groupID: "grp-one-man", memberID: "mm-2", session: "sess-f23",
        expectedRevision: model.coordinatedRevision, expectedLiveRevision: installedRev,
        expectedGroupGeneration: 1, requestID: "req-lost-transport-fail"
      )
      XCTFail("lost-reply transport error must throw")
    } catch let err as PolicyLiveControlError {
      XCTAssertEqual(err.errorCode, "policy_session_changed")
    }
    XCTAssertTrue(model.isLivePolicyUnknown, "lost-reply recovery transport error must fail closed")
    XCTAssertTrue(model.activeLivePolicyGroups().isEmpty)

    // R2 Finding 3i: Delayed successful reply to session A's selection arriving AFTER `readLivePolicy()` switched to
    // session B MUST fail with `policy_session_changed` BEFORE persisting session A's selection to the catalog!
    await restoreValidLiveState(seq: 30)
    let revBeforeRace = store.coordinatedRevision
    var heldSelectReply: (([String: Any]?) -> Void)?
    tunnel.session.livePolicyHandler = nil
    tunnel.session.asyncLivePolicyHandler = { req, complete in
      switch req["operation"] as? String {
      case "selectPolicyMember" where req["session"] as? String == "sess-f23":
        heldSelectReply = complete
      case "selectPolicyMember":
        complete(["schemaVersion": 1, "code": "ok", "snapshot": validSnap(session: "sess-b", seq: 2, manActive: 0, manGen: 2)])
      case "readPolicyGroups":
        complete(["schemaVersion": 1, "code": "ok", "snapshot": validSnap(session: "sess-b", seq: 1)])
      default:
        complete(nil)
      }
    }
    let raceSelectA = Task {
      try await model.selectPolicyMember(
        groupID: "grp-one-man", memberID: "mm-2", session: "sess-f23",
        expectedRevision: revBeforeRace, expectedLiveRevision: installedRev,
        expectedGroupGeneration: 1, requestID: "req-delayed-a"
      )
    }
    while heldSelectReply == nil { await Task.yield() }
    // Concurrent poll installs session B, and session B completes a real select (`mm-1`)!
    await model.readLivePolicy()
    XCTAssertEqual(model.livePolicy.snapshot?.session, "sess-b")
    try await model.selectPolicyMember(
      groupID: "grp-one-man", memberID: "mm-1", session: "sess-b",
      expectedRevision: model.coordinatedRevision, expectedLiveRevision: installedRev,
      expectedGroupGeneration: 1, requestID: "req-session-b"
    )
    let revAfterBSelect = store.coordinatedRevision

    heldSelectReply?(["schemaVersion": 1, "code": "ok", "snapshot": validSnap(session: "sess-f23", seq: 31, manActive: 1, manGen: 2)])
    await assertLiveRefusal("policy_session_changed") { try await raceSelectA.value }
    // Session A must NOT have mutated catalog selection/revision or overwritten session B's snapshot!
    XCTAssertEqual(store.coordinatedRevision, revAfterBSelect, "delayed session A reply must not persist into catalog")
    XCTAssertEqual(store.routing.policyGroupsSnapshot().first(where: { $0.id == "grp-one-man" })?.selectedMemberId, "mm-1",
                   "delayed session A reply must not overwrite persisted member selection")
    XCTAssertEqual(model.livePolicy.snapshot?.session, "sess-b")
  }

  /// Without its servers a catalog's rules would all read as usable: a Keychain that cannot be read fails the
  /// explanation, and the next one asks again.
  @MainActor
  func testAnUnreadableKeychainFailsTheRoutingExplanation() async throws {
    let fixture = try CatalogFixture()
    defer { fixture.remove() }
    let suite = "ios-explain-keychain-\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }
    let model = IOSAppModel(storageDirectory: fixture.directory, userDefaults: defaults, watchesNetworkPath: false,
                            policyGroupsEnabled: true, secretAccess: fixture.access())
    await model.start()
    let store = try XCTUnwrap(model.store)
    let chained = #"{"remarks":"Chained","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"198.51.100.21","port":443,"users":[{"id":"11111111-1111-4000-8000-000000000021","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"chained.example.invalid"},"sockopt":{"dialerProxy":"hop"}}},{"tag":"hop","protocol":"trojan","settings":{"servers":[{"address":"198.51.100.22","port":443,"password":"hop"}]},"streamSettings":{"network":"tcp","security":"tls"}}]}"#
    let id = try await store.registerProfiles(chained)
    _ = try await store.refresh(id: id)
    let profileID = try store.routing.create(#"{"Name":"Locked","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    model.reload()
    let profile = try XCTUnwrap(model.routingProfiles.first { $0.id == profileID })

    fixture.locked = true
    do {
      _ = try await model.checkPolicyRoute(profile: profile, isViewedOnly: true, target: "one.test", routes: nil)
      XCTFail("a catalog that cannot be read was explained")
    } catch SubscriptionError.keychainFailure {}
    fixture.locked = false
    let catalog = try model.policyOverviewPayload(profile: profile, isViewedOnly: true)["catalog"] as? [String: Any]
    XCTAssertEqual((catalog?["servers"] as? [[String: Any]])?.map { $0["eligibility"] as? String }, ["chained"])
  }

  /// Round 1 Finding 7: `policyOverviewCacheKey` computes cheaply from scalars without rebuilding explain catalog or
  /// reading Keychain, and `policyOverviewPayload` memoizes server metadata per `(catalogRevision, coordinatedRevision)`.
  @MainActor
  func testPR35BRound1ExplainCatalogCaching() async throws {
    let hostDir = FileManager.default.temporaryDirectory.appendingPathComponent("pr35b-r1-f7f8-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: hostDir) }
    let suite = "pr35b-r1-f7f8-\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }

    let model = IOSAppModel(storageDirectory: hostDir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
    await model.start()
    let store = try XCTUnwrap(model.store)
    let vlessA = "vless://11111111-1111-4000-8000-000000000401@198.51.100.141:443?encryption=none&security=tls&sni=c1.example.invalid&type=tcp#CacheA"
    let vlessB = "vless://11111111-1111-4000-8000-000000000402@198.51.100.142:443?encryption=none&security=tls&sni=c2.example.invalid&type=tcp#CacheB"
    let subID = try await store.registerProfiles("\(vlessA)\n\(vlessB)")
    _ = try await store.refresh(id: subID)
    let nodes = ((store.snapshot()["subscriptions"] as? [[String: Any]])?.first(where: { $0["id"] as? String == subID })?["nodes"] as? [[String: Any]] ?? [])
      .compactMap { $0["id"] as? String }
    let (nodeA, nodeB) = (nodes[0], nodes[1])
    try store.commitSelection(nodeID: nodeA)

    let grp = PolicyGroup(
      id: "grp-cache", name: "CacheGroup", strategy: .select,
      members: [
        PolicyGroupMember(id: "m-a", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeA)),
        PolicyGroupMember(id: "m-b", server: PolicyServerRef(subscriptionId: subID, nodeId: nodeB)),
      ],
      selectedMemberId: "m-a"
    )
    _ = try store.savePolicyGroup(grp, expectedRevision: store.coordinatedRevision)
    let profID = try store.routing.create(#"{"Name":"CacheProf","GlobalProxy":"true","RouteOrder":"block-proxy-direct"}"#)
    _ = try store.routing.assign(subscriptionID: subID, profileID: profID)
    _ = try store.updateRoutingPolicy(
      profileID: profID,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-c", domains: ["domain:cache.example.invalid"], ips: [], target: .group("grp-cache")),
        .builtin(action: "proxy"), .builtin(action: "direct"),
      ]),
      expectedRevision: store.coordinatedRevision
    )
    model.reload()

    // Finding 7: computing `policyOverviewCacheKey` 20x triggers ZERO explain catalog builds / Keychain scans.
    let profile = try XCTUnwrap(model.routingProfiles.first(where: { $0.id == profID }))
    let buildsBeforeKey = model.explainCatalogBuildCount
    var key1: RoutingExplainCache.PolicyKey?
    for _ in 0..<20 {
      key1 = model.policyOverviewCacheKey(profile: profile, isViewedOnly: false)
    }
    XCTAssertEqual(model.explainCatalogBuildCount, buildsBeforeKey, "policyOverviewCacheKey must not build FFI payloads")
    XCTAssertNotEqual(key1, model.policyOverviewCacheKey(profile: profile, isViewedOnly: true))

    // Calling `policyOverviewPayload` twice at the same revision hits the memoized catalog (exactly 1 build).
    _ = try model.policyOverviewPayload(profile: profile, isViewedOnly: false)
    XCTAssertEqual(model.explainCatalogBuildCount, buildsBeforeKey + 1)
    _ = try model.policyOverviewPayload(profile: profile, isViewedOnly: false)
    XCTAssertEqual(model.explainCatalogBuildCount, buildsBeforeKey + 1)
    // Reloading invalidates cache so next payload rebuilds once.
    model.reload()
    _ = try model.policyOverviewPayload(profile: profile, isViewedOnly: false)
    XCTAssertEqual(model.explainCatalogBuildCount, buildsBeforeKey + 2)
  }

  func testPR36ReleaseCheckpointsCapabilityIntersectionAndCatalogRollback() async throws {
    // 1. Compiled build-time checkpoint derives consistent immutable gates (works on legacy, fixed, or groups builds).
    let compiled = ApplePolicyCapabilities.releaseCheckpoint
    XCTAssertEqual(ApplePolicyCapabilities.releaseFixedTargetsEnabled, compiled != .legacy)
    XCTAssertEqual(ApplePolicyCapabilities.releasePolicyGroupsEnabled, compiled == .groups)
    XCTAssertEqual(ApplePolicyCapabilities.releasePolicyGroupImportVersion, compiled == .groups ? 1 : 0)
    // Unnegotiated default capabilities MUST leave core and helper closed (0).
    XCTAssertEqual(ApplePolicyCapabilities.releaseDefault.corePolicyGroupImportVersion, 0)
    XCTAssertEqual(ApplePolicyCapabilities.releaseDefault.helperPolicyGroupImportVersion, 0)

    // 2. Capability intersection keeps old/unnegotiated libraries and helpers closed even in .groups.
    XCTAssertEqual(ApplePolicyCapabilities.intersect(checkpoint: .legacy, host: 1, domain: 1, core: 1, helper: 1), 0)
    XCTAssertEqual(ApplePolicyCapabilities.intersect(checkpoint: .fixed, host: 1, domain: 1, core: 1, helper: 1), 0)
    XCTAssertEqual(ApplePolicyCapabilities.intersect(checkpoint: .groups, host: 1, domain: 1, core: 0, helper: 1), 0)
    XCTAssertEqual(ApplePolicyCapabilities.intersect(checkpoint: .groups, host: 1, domain: 1, core: 1, helper: 0), 0)
    XCTAssertEqual(ApplePolicyCapabilities.intersect(checkpoint: .groups, host: 1, domain: 1, core: 1), 0, "default omitted helper must fail closed to 0")
    XCTAssertEqual(ApplePolicyCapabilities.intersect(checkpoint: .groups, host: 1, domain: 1, core: 1, helper: 1), 1)

    let vlessA = "vless://11111111-1111-4000-8000-000000000001@198.51.100.11:443?encryption=none&security=tls&sni=a.example.invalid&type=tcp#ExitA"
    let vlessB = "vless://22222222-2222-4000-8000-000000000002@198.51.100.12:443?encryption=none&security=tls&sni=b.example.invalid&type=tcp#ExitB"
    let baseProfile = #"{"Name":"QualRoute","GlobalProxy":"true","RouteOrder":"block-direct-proxy","RemoteDNSType":"DoU","RemoteDNSIP":"192.0.2.53","DomesticDNSType":"DoU","DomesticDNSIP":"198.51.100.53"}"#
    let clashAutoYAML = """
      proxies:
        - name: NodeA
          type: socks5
          server: 127.0.0.1
          port: 1080
        - name: NodeB
          type: socks5
          server: 127.0.0.1
          port: 1081
      proxy-groups:
        - name: Auto
          type: url-test
          proxies: [NodeA, NodeB]
          interval: 300
      rules:
        - MATCH,Auto
      """
    let rawAutoJSON = #"{"outbounds":[{"tag":"a","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}},{"tag":"b","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1081}]}},{"tag":"AutoRaw","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"AutoRaw","type":"fallback","options":["a","b"],"intervalSeconds":300}]}"#

    // Seed a group-bearing v2 backup using a .groups store.
    let seedFx = try CatalogFixture(); defer { seedFx.remove() }
    let seedStore = try seedFx.store(releaseCheckpoint: .groups)
    let seedSub = try await seedStore.registerProfiles(vlessA + "\n" + vlessB)
    _ = try await seedStore.refresh(id: seedSub)
    let seedNodes = ((seedStore.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    let seedProfileID = try seedStore.routing.create(baseProfile)
    let seedGroup = PolicyGroup(
      id: "g-qual", name: "QualGroup", strategy: .select,
      members: [
        PolicyGroupMember(id: "mA", server: PolicyServerRef(subscriptionId: seedSub, nodeId: seedNodes[0])),
        PolicyGroupMember(id: "mB", server: PolicyServerRef(subscriptionId: seedSub, nodeId: seedNodes[1])),
      ],
      selectedMemberId: "mA", blockedReason: nil
    )
    _ = try seedStore.savePolicyGroup(seedGroup, expectedRevision: seedStore.coordinatedRevision)
    let groupPolicy = RoutingPolicyDocument(rules: [
      .builtin(action: "block"), .builtin(action: "direct"), .builtin(action: "proxy"),
      .custom(id: "r-g", domains: ["full:group.example.invalid"], ips: [], target: .group("g-qual")),
    ])
    _ = try seedStore.updateRoutingPolicy(profileID: seedProfileID, policy: groupPolicy, expectedRevision: seedStore.coordinatedRevision)
    _ = try seedStore.routing.assign(subscriptionID: seedSub, profileID: seedProfileID)
    let groupBackupDoc = try seedStore.backupCatalogV2().document

    // 3. Production default constructor (releaseCheckpoint: nil) ALWAYS enforces the compiled checkpoint without bypass.
    let prodFx = try CatalogFixture(); defer { prodFx.remove() }
    let prodStore = try prodFx.store()
    XCTAssertEqual(prodStore.releaseCheckpoint, compiled)
    XCTAssertEqual(prodStore.trustedFixedTargetsEnabled, compiled.fixedTargetsEnabled)
    XCTAssertEqual(prodStore.trustedPolicyGroupsEnabled, compiled.policyGroupsEnabled)
    // Unnegotiated helperPolicyGroupImportVersion == 0 keeps automatic Clash import closed even on .groups builds!
    XCTAssertEqual(prodStore.trustedPolicyGroupImportVersion, 0)
    let prodSub = try await prodStore.registerProfiles(vlessA + "\n" + vlessB)
    _ = try await prodStore.refresh(id: prodSub)
    let prodNodes = ((prodStore.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    let prodProfileID = try prodStore.routing.create(baseProfile)
    let prodFixedPolicy = RoutingPolicyDocument(rules: [
      .builtin(action: "block"), .builtin(action: "direct"), .builtin(action: "proxy"),
      .custom(id: "r-prod-fix", domains: ["full:prod-fixed.example.invalid"], ips: [], target: .server(PolicyServerRef(subscriptionId: prodSub, nodeId: prodNodes[1]))),
    ])
    if compiled == .legacy {
      do {
        _ = try prodStore.updateRoutingPolicy(profileID: prodProfileID, policy: prodFixedPolicy, expectedRevision: prodStore.coordinatedRevision)
        XCTFail("production default .legacy SubscriptionStore() allowed fixed policy write")
      } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_runtime_unsupported") }
      do {
        _ = try await prodStore.beginBackupRestore(groupBackupDoc)
        XCTFail("production default .legacy SubscriptionStore() allowed v2 backup restore")
      } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_runtime_unsupported") }
      XCTAssertEqual(prodStore.routing.catalogSchemaVersion, 1)
    }

    // 3b. Explicit LEGACY checkpoint rejects fixed rules, group creation, and v2 policy backup without mutating prior catalog.
    let legacyFx = try CatalogFixture(); defer { legacyFx.remove() }
    let legacyStore = try legacyFx.store(releaseCheckpoint: .legacy)
    let legSub = try await legacyStore.registerProfiles(vlessA + "\n" + vlessB)
    _ = try await legacyStore.refresh(id: legSub)
    let legNodes = ((legacyStore.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    let legProfileID = try legacyStore.routing.create(baseProfile)
    let fixedPolicyForLeg = RoutingPolicyDocument(rules: [
      .builtin(action: "block"), .builtin(action: "direct"), .builtin(action: "proxy"),
      .custom(id: "r-fix", domains: ["full:fixed.example.invalid"], ips: [], target: .server(PolicyServerRef(subscriptionId: legSub, nodeId: legNodes[1]))),
    ])
    do {
      _ = try legacyStore.updateRoutingPolicy(profileID: legProfileID, policy: fixedPolicyForLeg, expectedRevision: legacyStore.coordinatedRevision)
      XCTFail("legacy checkpoint allowed fixed policy write")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_runtime_unsupported") }
    do {
      _ = try await legacyStore.beginBackupRestore(groupBackupDoc)
      XCTFail("legacy checkpoint allowed v2 backup restore")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_runtime_unsupported") }
    XCTAssertEqual(legacyStore.routing.catalogSchemaVersion, 1)

    // 4. FIXED-ONLY checkpoint allows fixed targets while rejecting groups, live select, automatic YAML, raw group JSON, and group backup without mutating catalog.
    let fixedFx = try CatalogFixture(); defer { fixedFx.remove() }
    let fixedStore = try fixedFx.store(releaseCheckpoint: .fixed)
    XCTAssertTrue(fixedStore.trustedFixedTargetsEnabled)
    XCTAssertFalse(fixedStore.trustedPolicyGroupsEnabled)
    XCTAssertEqual(fixedStore.trustedPolicyGroupImportVersion, 0)
    let fixSub = try await fixedStore.registerProfiles(vlessA + "\n" + vlessB)
    _ = try await fixedStore.refresh(id: fixSub)
    let fixNodes = ((fixedStore.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    let fixProfileID = try fixedStore.routing.create(baseProfile)
    let fixedPolicy = RoutingPolicyDocument(rules: [
      .builtin(action: "block"), .builtin(action: "direct"), .builtin(action: "proxy"),
      .custom(id: "r-fix", domains: ["full:fixed.example.invalid"], ips: [], target: .server(PolicyServerRef(subscriptionId: fixSub, nodeId: fixNodes[1]))),
    ])
    _ = try fixedStore.updateRoutingPolicy(profileID: fixProfileID, policy: fixedPolicy, expectedRevision: fixedStore.coordinatedRevision)
    XCTAssertEqual(fixedStore.routing.catalogSchemaVersion, 2)
    let revBeforeRefusals = fixedStore.coordinatedRevision

    do {
      _ = try fixedStore.savePolicyGroup(seedGroup, expectedRevision: revBeforeRefusals)
      XCTFail("fixed checkpoint allowed savePolicyGroup")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_runtime_unsupported") }
    do {
      _ = try fixedStore.selectPolicyMember(groupID: "g-qual", memberID: "mB", expectedRevision: revBeforeRefusals)
      XCTFail("fixed checkpoint allowed selectPolicyMember")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_runtime_unsupported") }
    do {
      _ = try fixedStore.updateRoutingPolicy(profileID: fixProfileID, policy: groupPolicy, expectedRevision: revBeforeRefusals)
      XCTFail("fixed checkpoint allowed group target in updateRoutingPolicy")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_runtime_unsupported") }
    do {
      _ = try await fixedStore.registerProfiles(clashAutoYAML)
      XCTFail("fixed checkpoint allowed automatic Clash YAML")
    } catch {}
    do {
      _ = try await fixedStore.registerProfiles(rawAutoJSON)
      XCTFail("fixed checkpoint allowed raw automatic elarniGroups JSON")
    } catch {}
    do {
      _ = try await fixedStore.beginBackupRestore(groupBackupDoc)
      XCTFail("fixed checkpoint allowed group-bearing v2 backup")
    } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_runtime_unsupported") }
    XCTAssertEqual(fixedStore.coordinatedRevision, revBeforeRefusals)
    XCTAssertEqual(fixedStore.routing.profilePolicy(id: fixProfileID), fixedPolicy)

    // 5. GROUPS checkpoint: unnegotiated helper & old core stay closed; full F7 follows linked libXray stage and supports live switch!
    let groupsFx = try CatalogFixture(); defer { groupsFx.remove() }
    let groupsStore = try groupsFx.store(releaseCheckpoint: .groups)
    XCTAssertEqual(groupsStore.trustedPolicyGroupImportVersion, 0, "unnegotiated helper must keep F7 closed even in .groups")
    groupsStore.policyCapabilitiesProvider = {
      ApplePolicyCapabilities(policyGroupImportVersion: 1, policyGroupsEnabled: true, fixedTargetsEnabled: true, corePolicyGroupImportVersion: 0, helperPolicyGroupImportVersion: 1)
    }
    XCTAssertEqual(groupsStore.trustedPolicyGroupImportVersion, 0, "old core must keep F7 closed even in groups release")
    groupsStore.policyCapabilitiesProvider = {
      ApplePolicyCapabilities(policyGroupImportVersion: 1, policyGroupsEnabled: true, fixedTargetsEnabled: true, corePolicyGroupImportVersion: 1, helperPolicyGroupImportVersion: 0)
    }
    XCTAssertEqual(groupsStore.trustedPolicyGroupImportVersion, 0, "stale/missing helper must keep F7 closed even in groups release")
    let linkedCoreCaps = SubscriptionFeedFetcher.corePolicyCapabilities()
    let linkedCoreClashCap = (linkedCoreCaps?["clashGroupImport"] as? Int) ?? 0
    groupsStore.policyCapabilitiesProvider = {
      ApplePolicyCapabilities(policyGroupImportVersion: 1, policyGroupsEnabled: true, fixedTargetsEnabled: true, corePolicyGroupImportVersion: 1, helperPolicyGroupImportVersion: 1)
    }
    XCTAssertEqual(groupsStore.trustedPolicyGroupImportVersion, 1)
    if linkedCoreClashCap >= 1 {
      let autoYAMLSub = try await groupsStore.registerProfiles(clashAutoYAML)
      XCTAssertFalse(autoYAMLSub.isEmpty)
      let rawJSONSub = try await groupsStore.registerProfiles(rawAutoJSON)
      XCTAssertFalse(rawJSONSub.isEmpty)
    } else {
      // Defense-in-depth: a legacy/fixed linked libXray.a still refuses policyGroupImportVersion=1 at the Go boundary!
      do {
        _ = try await groupsStore.registerProfiles(clashAutoYAML)
        XCTFail("legacy/fixed libXray.a unexpectedly accepted automatic Clash YAML")
      } catch {}
    }
    // Restore groupsStore's core capability to the real linked libXray.a stage before restoring manual-group v2 backup.
    groupsStore.policyCapabilitiesProvider = {
      ApplePolicyCapabilities(
        policyGroupImportVersion: 1,
        policyGroupsEnabled: true,
        fixedTargetsEnabled: true,
        corePolicyGroupImportVersion: linkedCoreClashCap,
        helperPolicyGroupImportVersion: linkedCoreClashCap
      )
    }
    let selResult = try seedStore.selectPolicyMember(groupID: "g-qual", memberID: "mB", expectedRevision: seedStore.coordinatedRevision)
    XCTAssertEqual(selResult.group.selectedMemberId, "mB")

    // 6. Actual v1 & v2 catalog rollback: untouched v1 stays v1; future schemaVersion fails closed without Reset; v2 -> v1 backup rollback restores v1 cleanly.
    let v1Fx = try CatalogFixture(); defer { v1Fx.remove() }
    let v1Store = try v1Fx.store(releaseCheckpoint: .fixed)
    let v1Sub = try await v1Store.registerProfiles(vlessA)
    _ = try await v1Store.refresh(id: v1Sub)
    XCTAssertEqual(v1Store.routing.catalogSchemaVersion, 1)
    let v1Backup = try v1Store.backupCatalog().document
    XCTAssertEqual(v1Backup["version"] as? Int, 1)

    _ = try await groupsStore.beginBackupRestore(groupBackupDoc)
    try groupsStore.finishBackupRestore()
    XCTAssertEqual(groupsStore.routing.catalogSchemaVersion, 2)
    _ = try await groupsStore.beginBackupRestore(v1Backup)
    try groupsStore.finishBackupRestore()
    XCTAssertEqual(groupsStore.routing.catalogSchemaVersion, 1)
    XCTAssertTrue(groupsStore.routing.policyGroupsSnapshot().isEmpty)

    // Future schemaVersion (99) on disk refuses to open with non-resettable unsupportedVersion and leaves file untouched.
    let futureDir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-future-v99-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: futureDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: futureDir) }
    let routingFile = futureDir.appendingPathComponent("routing-v1.json")
    let futureBytes = Data(#"{"schemaVersion":99,"profiles":[],"assignments":{}}"#.utf8)
    try futureBytes.write(to: routingFile)
    do {
      _ = try RoutingStore(directory: futureDir)
      XCTFail("future schemaVersion 99 was accepted")
    } catch {
      let failure = StorageFailure(error)
      XCTAssertEqual(failure.code, StorageFailure.unsupportedVersion)
      XCTAssertFalse(failure.resettable)
      XCTAssertEqual(try Data(contentsOf: routingFile), futureBytes)
    }

    // 7. Production default `IOSAppModel()` enforces compiled checkpoint directly, and delayed
    // `vpn.policyCapabilities()` replies arriving after disconnect or epoch change never restore stale capability `1`.
    let defaultModelDir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-pr36-default-model-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: defaultModelDir) }
    let defaultModelSuite = "ios-pr36-default-model-\(UUID().uuidString)"
    let defaultModelDefaults = UserDefaults(suiteName: defaultModelSuite)!
    defer { defaultModelDefaults.removePersistentDomain(forName: defaultModelSuite) }
    let defaultModel = IOSAppModel(storageDirectory: defaultModelDir, userDefaults: defaultModelDefaults, watchesNetworkPath: false)
    await defaultModel.start()
    let defaultStore = try XCTUnwrap(defaultModel.store)
    XCTAssertEqual(defaultStore.releaseCheckpoint, compiled)
    XCTAssertEqual(defaultStore.trustedFixedTargetsEnabled, compiled.fixedTargetsEnabled)
    XCTAssertEqual(defaultStore.trustedPolicyGroupsEnabled, compiled.policyGroupsEnabled)
    XCTAssertEqual(defaultStore.trustedPolicyGroupImportVersion, 0)
    if compiled == .legacy {
      let dmSub = try await defaultStore.registerProfiles(vlessA + "\n" + vlessB)
      _ = try await defaultStore.refresh(id: dmSub)
      let dmNodes = ((defaultStore.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
      let dmProf = try defaultStore.routing.create(baseProfile)
      let dmFixedPolicy = RoutingPolicyDocument(rules: [
        .builtin(action: "block"), .builtin(action: "direct"), .builtin(action: "proxy"),
        .custom(id: "r-dm", domains: ["full:dm.example.invalid"], ips: [], target: .server(PolicyServerRef(subscriptionId: dmSub, nodeId: dmNodes[1]))),
      ])
      do {
        _ = try defaultStore.updateRoutingPolicy(profileID: dmProf, policy: dmFixedPolicy, expectedRevision: defaultStore.coordinatedRevision)
        XCTFail("production default IOSAppModel() under .legacy allowed fixed policy write")
      } catch RoutingStoreError.policy(let err) { XCTAssertEqual(err.code, "policy_runtime_unsupported") }
    }

    // Delayed extension policyCapabilities reply fencing across session replacement and disconnect.
    let capModelDir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-pr36-cap-fence-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: capModelDir) }
    let capModelSuite = "ios-pr36-cap-fence-\(UUID().uuidString)"
    let capModelDefaults = UserDefaults(suiteName: capModelSuite)!
    defer { capModelDefaults.removePersistentDomain(forName: capModelSuite) }
    let capModel = IOSAppModel(storageDirectory: capModelDir, userDefaults: capModelDefaults, watchesNetworkPath: false, releaseCheckpoint: .groups)
    await capModel.start()
    let capStore = try XCTUnwrap(capModel.store)
    let capSub = try await capStore.registerProfiles(vlessA + "\n" + vlessB)
    _ = try await capStore.refresh(id: capSub)
    let capNodes = ((capStore.snapshot()["subscriptions"] as? [[String: Any]])?.first?["nodes"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
    try capStore.commitSelection(nodeID: capNodes[0])
    let capProf = try capStore.routing.create(baseProfile)
    _ = try capStore.routing.assign(subscriptionID: capSub, profileID: capProf)
    _ = try capStore.updateRoutingPolicy(
      profileID: capProf,
      policy: RoutingPolicyDocument(rules: [
        .builtin(action: "block"), .builtin(action: "direct"), .builtin(action: "proxy"),
        .custom(id: "r-cap", domains: ["full:cap.example.invalid"], ips: [], target: .server(PolicyServerRef(subscriptionId: capSub, nodeId: capNodes[1]))),
      ]),
      expectedRevision: capStore.coordinatedRevision
    )
    capModel.reload()
    let capPlan = try await capModel.makePlan(nodeID: capNodes[0])
    let capTunnel = FixtureTunnel(plan: capPlan)
    capModel.vpn.manager = capTunnel
    capModel.runningPolicyPlanData = capPlan
    capTunnel.session.running = Data(SHA256.hash(data: capPlan)).base64EncodedString()
    defer { capModel.vpn.manager = nil }

    var heldCapReply: (([String: Any]?) -> Void)?
    capTunnel.session.asyncLivePolicyHandler = { req, complete in
      if req["operation"] as? String == "policyCapabilities" {
        heldCapReply = complete
      } else {
        complete(nil)
      }
    }
    try await capModel.vpn.refreshProvider()
    var yieldCount = 0
    while heldCapReply == nil && yieldCount < 100 {
      await Task.yield()
      yieldCount += 1
    }
    XCTAssertNotNil(heldCapReply, "reconcilePolicyDivergence must query policyCapabilities when absent from provider state")
    // Disconnect / replace session BEFORE the older reply returns!
    capModel.clearLivePolicySessionState()
    heldCapReply?(["schemaVersion": 1, "code": "ok", "capabilities": ["manifest": 1, "selection": 1, "reload": 1, "dns": 1, "clashGroupImport": 1]])
    for _ in 0..<20 { await Task.yield() }
    XCTAssertEqual(capModel.negotiatedExtensionGroupImportVersion, 0, "delayed policyCapabilities reply after session reset must not restore capability 1")
    XCTAssertEqual(capStore.trustedPolicyGroupImportVersion, 0)

    // Delayed policyCapabilities reply captured while `livePolicy.snapshot?.session == nil` must also be
    // discarded after the first live snapshot establishes a session WITHOUT bumping `livePolicy.epoch`!
    capModel.runningPolicyPlanData = capPlan
    let capPlanRev = try XCTUnwrap(IOSAppModel.policyRevision(in: capPlan))
    var capReplies: [([String: Any]?) -> Void] = []
    capTunnel.session.asyncLivePolicyHandler = { req, complete in
      switch req["operation"] as? String {
      case "policyCapabilities":
        capReplies.append(complete)
      case "readPolicyGroups":
        complete(["schemaVersion": 1, "code": "ok", "snapshot": [
          "session": "sess-first-established", "revision": capPlanRev, "policySequence": 1, "groups": [Any](),
        ]])
      default:
        complete(nil)
      }
    }
    XCTAssertNil(capModel.livePolicy.snapshot)
    let epochBeforeFirstSnap = capModel.livePolicy.epoch
    try await capModel.vpn.refreshProvider()
    try await capModel.vpn.refreshProvider()
    yieldCount = 0
    while capReplies.count < 2 && yieldCount < 100 {
      await Task.yield()
      yieldCount += 1
    }
    XCTAssertEqual(capReplies.count, 2)
    let nilSessionCapReply = capReplies[0]
    let nilSessionLateFailureReply = capReplies[1]
    // First live snapshot establishes `sess-first-established` WITHOUT incrementing `livePolicy.epoch`.
    await capModel.readLivePolicy()
    XCTAssertEqual(capModel.livePolicy.snapshot?.session, "sess-first-established")
    XCTAssertEqual(capModel.livePolicy.epoch, epochBeforeFirstSnap)
    yieldCount = 0
    while capReplies.count < 3 && yieldCount < 100 {
      await Task.yield()
      yieldCount += 1
    }
    XCTAssertEqual(capReplies.count, 3)
    let establishedSessionCapReply = capReplies[2]
    // A refresh before the answer asks this session a second time.
    try await capModel.vpn.refreshProvider()
    yieldCount = 0
    while capReplies.count < 4 && yieldCount < 100 {
      await Task.yield()
      yieldCount += 1
    }
    XCTAssertEqual(capReplies.count, 4)
    // 1) Delivering the older `nil`-session reply (`clashGroupImport: 1`) must NOT overwrite the established session!
    nilSessionCapReply(["schemaVersion": 1, "code": "ok", "capabilities": ["manifest": 1, "selection": 1, "reload": 1, "dns": 1, "clashGroupImport": 1]])
    for _ in 0..<20 { await Task.yield() }
    XCTAssertEqual(capModel.negotiatedExtensionGroupImportVersion, 0, "delayed nil-session policyCapabilities reply must not overwrite established session")
    XCTAssertEqual(capStore.trustedPolicyGroupImportVersion, 0)
    // 2) Delivering the current established-session reply (`clashGroupImport: 1`) DOES update the cache,
    //    and a delayed `nil`-session failure arriving afterwards must NOT clobber it back to `0`!
    establishedSessionCapReply(["schemaVersion": 1, "code": "ok", "capabilities": ["manifest": 1, "selection": 1, "reload": 1, "dns": 1, "clashGroupImport": 1]])
    for _ in 0..<20 { await Task.yield() }
    XCTAssertEqual(capModel.negotiatedExtensionGroupImportVersion, 1, "matching established-session policyCapabilities reply updates negotiated capability")
    nilSessionLateFailureReply(nil)
    for _ in 0..<20 { await Task.yield() }
    XCTAssertEqual(capModel.negotiatedExtensionGroupImportVersion, 1, "delayed nil-session failure must not clobber established session capability")
    capReplies[3](nil)
    for _ in 0..<20 { await Task.yield() }
    XCTAssertEqual(capModel.negotiatedExtensionGroupImportVersion, 1, "a second request that failed took the session's answer back")
    // The session has answered: later refreshes do not ask it again.
    try await capModel.vpn.refreshProvider()
    await capModel.readLivePolicy()
    for _ in 0..<20 { await Task.yield() }
    XCTAssertEqual(capReplies.count, 4, "an answered session was asked for its capabilities again")
  }

  /// Defect 1: v2 `TunnelPlanEnvelope` accepts `failover.reserve` alongside all merged v2 + wave-2026-12-16 fields,
  /// and still rejects unknown keys inside `failover` with `TunnelPlanError.unknownField`.
  func testV2TunnelPlanEnvelopeAcceptsFailoverReserveAndRejectsUnknownFailoverKey() throws {
    let digestHex = String(repeating: "a", count: 64)
    let memberDigest = String(repeating: "b", count: 64)
    let memberAssets = String(repeating: "c", count: 64)
    let failover = TunnelFailover(
      servers: ["subscription.s1.node.standby", "subscription.s1.node.reserve"],
      targets: ["https://www.gstatic.com/generate_204"],
      members: [
        TunnelFailover.Member(
          routingRevision: "route-model-\(memberDigest).json",
          routingDigest: memberDigest,
          assetRevision: memberAssets,
          preferredIP: "ipv4",
          sameGeofiles: true,
          routingVersion: 2
        ),
        TunnelFailover.Member(
          routingRevision: nil,
          routingDigest: nil,
          assetRevision: nil,
          preferredIP: "automatic",
          sameGeofiles: true,
          routingVersion: 1
        ),
      ],
      reserve: ["subscription.s1.node.reserve"]
    )
    let policyServer = TunnelPolicyRouting.Server(
      slot: 0,
      secretRef: "subscription.s1.node.policy",
      preferredIP: "ipv6",
      configDigest: digestHex
    )
    let policyGroup = TunnelPolicyRouting.Group(slot: 0, strategy: "select", members: [0], selected: 0)
    let catalogDigest = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 9,
      primarySecretRef: "subscription.s1.node.entry",
      primaryRoutingDigest: digestHex,
      failover: failover,
      servers: [policyServer],
      groups: [policyGroup]
    )
    var settings = TunnelRuntimeSettings.defaults
    settings.profileDNSMode = "custom"
    settings.customDNS = #"{"servers":["1.1.1.1"]}"#
    settings.tlsFingerprint = "chrome"
    settings.inboundAuthEnabled = true
    settings.inboundCredentialRef = "inbound.main"
    let plan = TunnelPlan(
      schemaVersion: 2,
      secretRef: "subscription.s1.node.entry",
      socksPort: 10890,
      mtu: 1500,
      dnsServers: ["198.18.0.1"],
      controlledRoutes: [],
      staticHosts: [:],
      outboundFormat: .xrayProfile,
      fallbackAction: .proxy,
      routingRevision: "route-model-\(digestHex).json",
      routingDigest: digestHex,
      assetRevision: nil,
      backend: .nativeTun2Proxy,
      settings: settings,
      failover: failover,
      policy: TunnelPolicyRouting(
        version: 1,
        revision: 9,
        catalogDigest: catalogDigest,
        servers: [policyServer],
        groups: [policyGroup]
      )
    )
    let payload = try JSONEncoder().encode(plan)
    let validatedIOS = try TunnelPlanEnvelope(payload: payload, digest: Data(SHA256.hash(data: payload)))
      .validatedPlan(budget: .ios)
    XCTAssertEqual(validatedIOS.failover?.reserve, ["subscription.s1.node.reserve"])
    XCTAssertEqual(validatedIOS.failover?.members?.count, 2)
    XCTAssertEqual(validatedIOS.runtimeSettings.profileDNSMode, "custom")
    XCTAssertEqual(validatedIOS.runtimeSettings.customDNS, #"{"servers":["1.1.1.1"]}"#)
    XCTAssertEqual(validatedIOS.runtimeSettings.tlsFingerprint, "chrome")
    XCTAssertEqual(validatedIOS.runtimeSettings.inboundCredentialRef, "inbound.main")

    var desktopObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: payload) as? [String: Any])
    var desktopSettings = try XCTUnwrap(desktopObj["settings"] as? [String: Any])
    desktopSettings["disconnectOnSleep"] = true
    desktopSettings["enforceRoutes"] = false
    desktopSettings["includeAllNetworks"] = true
    desktopSettings["onDemandEnabled"] = true
    desktopSettings["socksPort"] = 10890
    desktopObj["settings"] = desktopSettings
    let desktopPayload = try JSONSerialization.data(withJSONObject: desktopObj, options: [.sortedKeys])
    let validatedDesktop = try TunnelPlanEnvelope(payload: desktopPayload, digest: Data(SHA256.hash(data: desktopPayload)))
      .validatedPlan(budget: .desktop)
    XCTAssertEqual(validatedDesktop.failover?.reserve, ["subscription.s1.node.reserve"])

    var badObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: payload) as? [String: Any])
    var badFailover = try XCTUnwrap(badObj["failover"] as? [String: Any])
    badFailover["unexpected"] = true
    badObj["failover"] = badFailover
    let badPayload = try JSONSerialization.data(withJSONObject: badObj, options: [.sortedKeys])
    XCTAssertThrowsError(
      try TunnelPlanEnvelope(payload: badPayload, digest: Data(SHA256.hash(data: badPayload))).validatedPlan(budget: .ios)
    ) { error in
      XCTAssertEqual(error as? TunnelPlanError, .unknownField("unexpected"))
    }
  }

  /// The cores of an endpoint retry during which the monitor gives a standby server back. The missing standby server had
  /// one of its addresses. It comes back with another, and the optional server that the retry finds is at the first:
  /// the retry's servers have the addresses of its snapshot, and not those installed. `unmoved`: the optional server has
  /// no address after all, so that nothing but its next lookup differs from the snapshot.
  private struct RetryRestoreCores {
    static let addresses = (entry: "198.51.100.1", shared: "198.51.100.2", returned: "198.51.100.3")
    let initial, resolved, candidate, unmoved: PreparedXray

    init() throws {
      let (entry, shared, returned) = Self.addresses
      initial = try Self.core("initial", standby: "blackhole", ["proxy": [entry], "elarni-failover-1": [shared]],
                              optional: ["/outbounds/4/settings/vnext/0/address"])
      resolved = try Self.core("resolved", standby: "vless", ["proxy": [entry], "elarni-failover-1": [returned]])
      candidate = try Self.core("candidate", standby: "blackhole", ["proxy": [entry], "elarni-policy-fixed-0": [shared]])
      unmoved = try Self.core("candidate", standby: "blackhole", ["proxy": [entry], "elarni-failover-1": [shared]])
    }

    private static func core(_ digest: String, standby: String, _ byTag: [String: Set<String>],
                             optional: [String] = []) throws -> PreparedXray {
      let config: [String: Any] = [
        "routing": ["balancers": [["tag": "elarni-failover"]]],
        "outbounds": [["tag": "proxy", "protocol": "vless"], ["tag": "elarni-failover-1", "protocol": standby],
                      ["tag": "elarni-failover-2", "protocol": "vless"]],
      ]
      let failover = try XCTUnwrap(PreparedFailover(
        compiled: ["balancer": "elarni-failover", "members": [
          ["tag": "proxy"], ["tag": "elarni-failover-1", "server": 0], ["tag": "elarni-failover-2", "server": 1]]],
        config: config, selected: "ref.a", backups: ["ref.b", "ref.r"], order: ["ref.b", "ref.r"],
        targets: ["https://edited.invalid/"], transfers: [], reserve: ["ref.r"]))
      return PreparedXray(
        config: String(decoding: try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys]), as: UTF8.self),
        addresses: byTag.values.reduce(into: Set()) { $0.formUnion($1) }.sorted(), memoryLimitBytes: 0,
        failover: failover, addressesByTag: byTag, standbyTags: ["elarni-failover-1", "elarni-failover-2"],
        preparationDigest: digest, retryableOptionalPaths: optional)
    }
  }

  /// While an endpoint retry prepares, the monitor can give a standby server back and so change the exclusions Strict
  /// installs. The retry's candidate must have its servers excluded before it starts, also when they are the ones its
  /// own snapshot had: under Strict the system drops the core's connections to any other address.
  @MainActor
  func testEndpointRetryExcludesItsServersAfterAStandbyCameBackMeanwhile() async throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("retry-restore-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let (plan, planDigest) = try makePR30ProviderPlan(tmpDir: tmpDir)
    let secrets = PR30MockSecretStore(items: [
      "srv.primary": Data("{\"outbounds\":[]}".utf8),
      "srv.opt": Data("{\"outbounds\":[]}".utf8),
    ])
    let (entryIP, sharedIP, returnedIP) = RetryRestoreCores.addresses
    let cores = try RetryRestoreCores()
    let (initial, resolved) = (cores.initial, cores.resolved)
    XCTAssertEqual(initial.failover?.missing, ["elarni-failover-1"])
    XCTAssertEqual(cores.candidate.addresses, initial.addresses)
    XCTAssertTrue(cores.unmoved.sameEndpointAddresses(as: initial))

    for (strict, enforced, candidate) in [(true, false, cores.candidate), (false, true, cores.candidate), (false, false, cores.candidate),
                                          (true, false, cores.unmoved), (false, true, cores.unmoved)] {
      final class Capture: @unchecked Sendable {
        let lock = NSLock()
        var prepares = 0
        var restored = false
        var applied: [[String]] = []
        var atCandidateStart: [[String]]?
        weak var harness: PR30ProviderHarness?
      }
      let capture = Capture()
      let started = PR30AsyncGate()
      let record: @Sendable (NEPacketTunnelNetworkSettings) async throws -> Void = { settings in
        let hosts = PR30ProviderHarness.excludedServers(settings)
        capture.lock.withLock { capture.applied.append(hosts) }
      }
      let monitored = PR30MockXrayCore(onPrepare: { resolved }, onFailover: {
        ProviderFailoverStatus(active: "ref.a", switches: 0, exhausted: false, members: [], restoreToken: "token")
      })
      let mockCore = PR30MockXrayCore(
        onPrepare: {
          guard capture.lock.withLock({ capture.prepares += 1; return capture.prepares }) == 2 else { return initial }
          // The monitor's restore, as the provider runs it.
          let restored = try await PacketTunnelProvider.restoreMissing(
            plan: plan, running: initial, next: resolved, onlyMissing: false, token: "token", xray: monitored,
            includeAllNetworks: strict, enforceRoutes: enforced, holds: { true }, applySettings: record, isStillRunning: { true },
            commitRestored: { tags, config, next in
              guard let harness = capture.harness else { return }
              harness.lock.withLock { harness.activeConfiguration = (plan, initial.restoring(tags, config: config, from: next)) }
            }
          )
          capture.lock.withLock { capture.restored = restored }
          return candidate
        },
        onStart: { prepared in
          guard prepared.preparationDigest == "candidate" else { return }
          capture.lock.withLock { capture.atCandidateStart = capture.applied }
          await started.open()
        }
      )
      let harness = PR30ProviderHarness(
        secretStore: secrets, xray: mockCore,
        endpointRetry: EndpointRetryCoordinator(backoffSeconds: [0.002]) { _ in try await Task.sleep(for: .milliseconds(2)) },
        routingContainer: { tmpDir }, includeAllNetworks: strict, enforceRoutes: enforced, applySettings: record
      )
      capture.harness = harness
      harness.simulatePathChange(signature: "wifi-restore", satisfied: true)
      try await harness.start(plan: plan, digest: planDigest)
      await started.wait()
      let (restored, applied) = capture.lock.withLock { (capture.restored, capture.atCandidateStart) }
      XCTAssertTrue(restored, "strict \(strict), enforced \(enforced): the standby server did not come back")
      XCTAssertEqual(applied, strict || enforced ? [[entryIP, returnedIP], [entryIP, sharedIP]] : [],
                     "strict \(strict), enforced \(enforced): exclusions applied before the retry's core started")
      await harness.stopAndWait()
    }
  }

  /// A failed endpoint retry starts the core again that ran when it stopped it. While the retry prepared, or until the
  /// monitor it pauses ended, the monitor can have given a standby server back: the core of the retry's own snapshot
  /// lacks that server, while the provider takes it for running and never asks for it again.
  @MainActor
  func testFailedEndpointRetryKeepsAStandbyThatCameBackMeanwhile() async throws {
    enum RetryFault: Error { case startFailed }
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("retry-rollback-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let (plan, planDigest) = try makePR30ProviderPlan(tmpDir: tmpDir)
    let secrets = PR30MockSecretStore(items: [
      "srv.primary": Data("{\"outbounds\":[]}".utf8),
      "srv.opt": Data("{\"outbounds\":[]}".utf8),
    ])
    let (entryIP, sharedIP, returnedIP) = RetryRestoreCores.addresses
    let cores = try RetryRestoreCores()

    for (strict, enforced, whilePausing) in [(true, false, false), (true, false, true), (false, true, false), (false, true, true),
                                             (false, false, false), (false, false, true)] {
      let label = "strict \(strict), enforced \(enforced), restored while \(whilePausing ? "pausing the monitor" : "preparing")"
      final class Capture: @unchecked Sendable {
        let lock = NSLock()
        var prepares = 0
        var retryFailed = false
        var restored: PreparedXray?
        var applied: [[String]] = []
        var rollback: (core: PreparedXray, applied: [[String]])?
        weak var harness: PR30ProviderHarness?

        func commit() {
          guard let harness, let restored = lock.withLock({ restored }) else { return }
          harness.lock.withLock {
            guard let (plan, core) = harness.activeConfiguration, core.failover?.missing.isEmpty == false else { return }
            harness.activeConfiguration = (plan, restored)
          }
        }
      }
      let capture = Capture()
      let rolledBack = PR30AsyncGate(), holdSecondRetry = PR30AsyncGate()
      let record: @Sendable (NEPacketTunnelNetworkSettings) async throws -> Void = { settings in
        let hosts = PR30ProviderHarness.excludedServers(settings)
        capture.lock.withLock { capture.applied.append(hosts) }
      }
      let monitored = PR30MockXrayCore(onPrepare: { cores.resolved }, onFailover: {
        ProviderFailoverStatus(active: "ref.a", switches: 0, exhausted: false, members: [], restoreToken: "token")
      })
      let mockCore = PR30MockXrayCore(
        onPrepare: {
          guard capture.lock.withLock({ capture.prepares += 1; return capture.prepares }) == 2 else { return cores.initial }
          // The monitor's restore, as the provider runs it. The core takes the server before the provider notes it.
          _ = try await PacketTunnelProvider.restoreMissing(
            plan: plan, running: cores.initial, next: cores.resolved, onlyMissing: false, token: "token", xray: monitored,
            includeAllNetworks: strict, enforceRoutes: enforced, holds: { true }, applySettings: record, isStillRunning: { true },
            commitRestored: { tags, config, next in
              capture.lock.withLock { capture.restored = cores.initial.restoring(tags, config: config, from: next) }
              if !whilePausing { capture.commit() }
            }
          )
          return cores.candidate
        },
        onStart: { prepared in
          if prepared.preparationDigest == "candidate" {
            capture.lock.withLock { capture.retryFailed = true }
            throw RetryFault.startFailed
          }
          guard capture.lock.withLock({
            guard capture.retryFailed, capture.rollback == nil else { return false }
            capture.rollback = (prepared, capture.applied)
            return true
          }) else { return }
          await rolledBack.open()
        }
      )
      let harness = PR30ProviderHarness(
        secretStore: secrets, xray: mockCore,
        endpointRetry: EndpointRetryCoordinator(backoffSeconds: [0.002, 0.002]) { _ in
          if capture.lock.withLock({ capture.retryFailed }) { await holdSecondRetry.wait() }
          try await Task.sleep(for: .milliseconds(2))
        },
        routingContainer: { tmpDir }, includeAllNetworks: strict, enforceRoutes: enforced, applySettings: record,
        onMonitorPaused: { capture.commit() }
      )
      capture.harness = harness
      harness.simulatePathChange(signature: "wifi-rollback", satisfied: true)
      try await harness.start(plan: plan, digest: planDigest)
      await rolledBack.wait()
      let rollback = try XCTUnwrap(capture.lock.withLock { capture.rollback })
      let running = try XCTUnwrap(harness.activePrepared)
      XCTAssertEqual(running.failover?.missing, [], "\(label): the provider did not note the standby server")
      XCTAssertEqual(rollback.core.config, running.config, "\(label): the core that started is not the one noted")
      XCTAssertEqual(rollback.core.failover?.missing, [], "\(label): the standby server is missing again")
      XCTAssertEqual(rollback.applied, strict || enforced ? [[entryIP, returnedIP], [entryIP, sharedIP], [entryIP, returnedIP]] : [],
                     "\(label): exclusions applied before the rollback started")
      await holdSecondRetry.open()
      await harness.stopAndWait()
    }
  }

  /// Defect 2:
  /// - F3 endpoint retry changes the tunnel's settings, forward and back, only under Strict or with Enforce tunnel
  ///   routes: otherwise no server's address is in excludedRoutes, so the installed settings stay.
  /// - F3 endpoint retry detects an entry/standby address swap via `sameEndpointAddresses`.
  /// - Reserve-group `missing` members are NOT placed in `retryableOptionalPaths`, while genuine optional policy
  ///   endpoints still are.
  @MainActor
  func testF3EndpointRetryUsesRouteExclusionsDetectsSwapAndExcludesReserveMissing() async throws {
    enum RetryFault: Error { case startFailed }
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("merge-d2-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }
    let (plan, planDigest) = try makePR30ProviderPlan(tmpDir: tmpDir)
    let secrets = PR30MockSecretStore(items: [
      "srv.primary": Data("{\"outbounds\":[]}".utf8),
      "srv.opt": Data("{\"outbounds\":[]}".utf8),
    ])
    let entryIP = "198.51.100.1", standbyIP = "198.51.100.2", reserveIP = "198.51.100.3", policyIP = "198.51.100.9"
    let standbyTags: Set<String> = ["elarni-failover-1", "elarni-failover-2"]

    // 1) A new server address restarts the core behind the installed settings; under Strict or with Enforce tunnel
    //    routes the forward and the rollback settings each exclude that core's own servers.
    for (strict, enforced) in [(false, false), (true, false), (false, true)] {
      let initialCore = PreparedXray(
        config: "initial",
        addresses: [entryIP, standbyIP, reserveIP].sorted(),
        memoryLimitBytes: 0,
        source: Data([1]),
        addressesByTag: ["proxy": [entryIP], "elarni-failover-1": [standbyIP], "elarni-failover-2": [reserveIP]],
        standbyTags: standbyTags,
        preparationDigest: "d2-init",
        retryableOptionalPaths: ["/outbounds/4/settings/vnext/0/address"]
      )
      let candidateCore = PreparedXray(
        config: "candidate",
        addresses: [entryIP, standbyIP, reserveIP, policyIP].sorted(),
        memoryLimitBytes: 0,
        source: Data([2]),
        addressesByTag: [
          "proxy": [entryIP],
          "elarni-failover-1": [standbyIP],
          "elarni-failover-2": [reserveIP],
          "elarni-policy-fixed-0": [policyIP],
        ],
        standbyTags: standbyTags,
        preparationDigest: "d2-cand",
        retryableOptionalPaths: []
      )
      final class Capture: @unchecked Sendable {
        let lock = NSLock()
        var prepares = 0
        var candidateStarts = 0
        var appliedExclusions: [[String]] = []
      }
      let capture = Capture()
      let rollbackDone = PR30AsyncGate()
      let holdSecondRetry = PR30AsyncGate()
      let retryCoord = EndpointRetryCoordinator(backoffSeconds: [0.002, 0.002]) { _ in
        if capture.lock.withLock({ capture.candidateStarts > 0 }) {
          await holdSecondRetry.wait()
        }
        try await Task.sleep(for: .milliseconds(2))
      }
      let mockCore = PR30MockXrayCore(
        onPrepare: {
          let n = capture.lock.withLock { capture.prepares += 1; return capture.prepares }
          return n == 1 ? initialCore : candidateCore
        },
        onStart: { prepared in
          if prepared.config == "candidate" {
            let n = capture.lock.withLock { capture.candidateStarts += 1; return capture.candidateStarts }
            if n == 1 { throw RetryFault.startFailed }
          } else if prepared.config == "initial", capture.lock.withLock({ capture.candidateStarts > 0 }) {
            await rollbackDone.open()
          }
        }
      )
      let harness = PR30ProviderHarness(
        secretStore: secrets,
        xray: mockCore,
        endpointRetry: retryCoord,
        routingContainer: { tmpDir },
        includeAllNetworks: strict,
        enforceRoutes: enforced,
        applySettings: { settings in
          let hosts = PR30ProviderHarness.excludedServers(settings)
          capture.lock.withLock { capture.appliedExclusions.append(hosts) }
        }
      )
      harness.simulatePathChange(signature: "wifi-d2", satisfied: true)
      try await harness.start(plan: plan, digest: planDigest)
      await rollbackDone.wait()
      let recorded = capture.lock.withLock { capture.appliedExclusions }
      XCTAssertEqual(recorded.map { $0.sorted() }, strict || enforced ? [candidateCore.addresses, initialCore.addresses] : [],
                     "strict \(strict), enforced \(enforced): forward and rollback settings")
      await holdSecondRetry.open()
      await harness.stopAndWait()
    }

    // 2) An entry/standby address swap under an identical `addresses.sorted()` union restarts the core and changes no
    //    route: neither address leaves the tunnel.
    do {
      let beforeSwap = PreparedXray(
        config: "before-swap",
        addresses: [entryIP, standbyIP].sorted(),
        memoryLimitBytes: 0,
        source: Data([3]),
        addressesByTag: ["proxy": [entryIP], "elarni-failover-1": [standbyIP]],
        standbyTags: ["elarni-failover-1"],
        preparationDigest: "d2-swap-before",
        retryableOptionalPaths: ["/outbounds/4/settings/vnext/0/address"]
      )
      let afterSwap = PreparedXray(
        config: "after-swap",
        addresses: [entryIP, standbyIP].sorted(),
        memoryLimitBytes: 0,
        source: Data([4]),
        addressesByTag: ["proxy": [standbyIP], "elarni-failover-1": [entryIP]],
        standbyTags: ["elarni-failover-1"],
        preparationDigest: "d2-swap-after",
        retryableOptionalPaths: []
      )
      XCTAssertEqual(beforeSwap.addresses.sorted(), afterSwap.addresses.sorted())
      XCTAssertFalse(afterSwap.sameEndpointAddresses(as: beforeSwap))

      final class SwapCapture: @unchecked Sendable {
        let lock = NSLock()
        var prepares = 0
        var appliedExclusions: [[String]] = []
      }
      let capture = SwapCapture()
      let switched = PR30AsyncGate()
      let retryCoord = EndpointRetryCoordinator(backoffSeconds: [0.002]) { _ in
        try await Task.sleep(for: .milliseconds(2))
      }
      let mockCore = PR30MockXrayCore(
        onPrepare: {
          let n = capture.lock.withLock { capture.prepares += 1; return capture.prepares }
          return n == 1 ? beforeSwap : afterSwap
        },
        onStart: { prepared in
          if prepared.config == "after-swap" { await switched.open() }
        }
      )
      let harness = PR30ProviderHarness(
        secretStore: secrets,
        xray: mockCore,
        endpointRetry: retryCoord,
        routingContainer: { tmpDir },
        applySettings: { settings in
          let hosts = PR30ProviderHarness.excludedServers(settings)
          capture.lock.withLock { capture.appliedExclusions.append(hosts) }
        }
      )
      harness.simulatePathChange(signature: "wifi-swap", satisfied: true)
      try await harness.start(plan: plan, digest: planDigest)
      await switched.wait()
      let recorded = capture.lock.withLock { capture.appliedExclusions }
      XCTAssertEqual(recorded, [], "an entry/standby swap changed the tunnel's settings")
      await harness.stopAndWait()
    }

    // 3) Real `NativeXrayCore.prepare` on a v2 reserve group: a missing reserve-group member MUST NOT enter
    //    `retryableOptionalPaths`, while a failed genuine optional policy endpoint STILL enters `retryableOptionalPaths`.
    do {
      let entryData = try JSONSerialization.data(
        withJSONObject: makePR30VlessProfile(host: "entry.example.invalid", uuid: "11111111-1111-4000-8000-000000000010"),
        options: [.sortedKeys]
      )
      let standbyData = try JSONSerialization.data(
        withJSONObject: makePR30VlessProfile(host: "standby.example.invalid", uuid: "11111111-1111-4000-8000-000000000011"),
        options: [.sortedKeys]
      )
      let reserveData = try JSONSerialization.data(
        withJSONObject: makePR30VlessProfile(host: "reserve.example.invalid", uuid: "11111111-1111-4000-8000-000000000012"),
        options: [.sortedKeys]
      )
      let optData = try JSONSerialization.data(
        withJSONObject: makePR30VlessProfile(host: "opt.example.invalid", uuid: "11111111-1111-4000-8000-000000000013"),
        options: [.sortedKeys]
      )
      let rm = try writePR30RouteModelV2([
        "version": 2,
        "rules": [
          ["id": "r-opt", "target": ["kind": "server", "slot": 0],
           "domains": ["domain:opt.example.invalid"], "ips": [String](),
           "origin": ["kind": "custom", "index": 0]],
        ],
        "dnsServers": ["1.1.1.1"],
        "fallbackAction": "proxy",
        "domainStrategy": "IPIfNonMatch",
      ], container: tmpDir)
      let failover = TunnelFailover(
        servers: ["srv.standby", "srv.reserve"],
        targets: ["https://www.gstatic.com/generate_204"],
        reserve: ["srv.reserve"]
      )
      let policyServers: [TunnelPolicyRouting.Server] = [
        .init(slot: 0, secretRef: "srv.opt", preferredIP: "ipv4"),
      ]
      let catDig = try TunnelPolicyRouting.canonicalCatalogDigest(
        revision: 4,
        primarySecretRef: "srv.entry",
        primaryRoutingDigest: rm.digest,
        failover: failover,
        servers: policyServers,
        groups: []
      )
      let reservePlan = TunnelPlan(
        schemaVersion: 2,
        secretRef: "srv.entry",
        socksPort: 10890,
        mtu: 1500,
        dnsServers: ["198.18.0.1"],
        controlledRoutes: [],
        staticHosts: [:],
        outboundFormat: .xrayProfile,
        fallbackAction: .proxy,
        routingRevision: rm.name,
        routingDigest: rm.digest,
        assetRevision: nil,
        backend: .nativeTun2Proxy,
        settings: .defaults,
        failover: failover,
        policy: TunnelPolicyRouting(version: 1, revision: 4, catalogDigest: catDig, servers: policyServers, groups: [])
      )
      final class LookupState: @unchecked Sendable {
        let lock = NSLock()
        var optResolves = false
      }
      let lookupState = LookupState()
      let core = NativeXrayCore()
      core.routingContainer = { tmpDir }
      core.lookup = { host, _ in
        switch host {
        case "entry.example.invalid": return ["203.0.113.10"]
        case "reserve.example.invalid": return ["203.0.113.12"]
        case "standby.example.invalid": throw NativeAdapterError.resolutionFailed
        case "opt.example.invalid":
          if lookupState.lock.withLock({ lookupState.optResolves }) { return ["203.0.113.20"] }
          throw NativeAdapterError.resolutionFailed
        default: throw NativeAdapterError.resolutionFailed
        }
      }
      var entrySecret1 = SecretValue(bytes: entryData)
      let prepBothFailed = try await core.prepare(
        plan: reservePlan,
        endpoint: &entrySecret1,
        servers: [
          "srv.standby": SecretValue(bytes: standbyData),
          "srv.reserve": SecretValue(bytes: reserveData),
          "srv.opt": SecretValue(bytes: optData),
        ],
        inboundCredentials: nil,
        attempt: ProviderBoundaryEvidence.reset()
      )
      let outcomes1 = Dictionary(uniqueKeysWithValues: prepBothFailed.pathOutcomes.map { ($0.host, $0) })
      let standbyOutcome = try XCTUnwrap(outcomes1["standby.example.invalid"])
      let optOutcome = try XCTUnwrap(outcomes1["opt.example.invalid"])
      XCTAssertEqual(prepBothFailed.failover?.missing, [standbyOutcome.outboundTag],
                     "standby member must be tracked in failover.missing")
      XCTAssertEqual(prepBothFailed.retryableOptionalPaths, [optOutcome.addressPath],
                     "only the genuine optional policy endpoint may enter retryableOptionalPaths")
      XCTAssertFalse(prepBothFailed.retryableOptionalPaths.contains(standbyOutcome.addressPath),
                     "reserve-group missing member must NOT arm F3 retry")

      // When only the reserve-group missing member is unresolved, F3 retry must not arm at all.
      lookupState.lock.withLock { lookupState.optResolves = true }
      var entrySecret2 = SecretValue(bytes: entryData)
      let prepOnlyReserveMissing = try await core.prepare(
        plan: reservePlan,
        endpoint: &entrySecret2,
        servers: [
          "srv.standby": SecretValue(bytes: standbyData),
          "srv.reserve": SecretValue(bytes: reserveData),
          "srv.opt": SecretValue(bytes: optData),
        ],
        inboundCredentials: nil,
        attempt: ProviderBoundaryEvidence.reset()
      )
      XCTAssertEqual(prepOnlyReserveMissing.failover?.missing, [standbyOutcome.outboundTag])
      XCTAssertEqual(prepOnlyReserveMissing.retryableOptionalPaths, [])
      XCTAssertFalse(prepOnlyReserveMissing.hasRetryableOptionalEndpoints)
    }
  }

  /// Defect 3:
  /// - `PreparedXray.restoring` rebinds `policyManifest.configDigest` to `SHA256(config)` and drops restored paths
  ///   from `retryableOptionalPaths`.
  /// - `refreshPath` on a v2 reserve group with a newly resolved missing member takes the in-place `restoreMissing`
  ///   fast path without restarting Xray, and a subsequent rollback/re-validation sees matching `configDigest`.
  func testPreparedXrayRestoringRebindsManifestDigestAndRefreshPathFastPath() async throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("merge-d3-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let entryData = try JSONSerialization.data(
      withJSONObject: makePR30VlessProfile(host: "entry.example.invalid", uuid: "11111111-1111-4000-8000-000000000020"),
      options: [.sortedKeys]
    )
    // The WebSocket path has a slash: written again by Foundation the same configuration has other bytes.
    var standby = makePR30VlessProfile(host: "standby.example.invalid", uuid: "11111111-1111-4000-8000-000000000021")
    var standbyOutbounds = try XCTUnwrap(standby["outbounds"] as? [[String: Any]])
    standbyOutbounds[0]["streamSettings"] = [
      "network": "ws", "security": "tls",
      "tlsSettings": ["serverName": "standby.example.invalid"],
      "wsSettings": ["path": "/ws"],
    ]
    standby["outbounds"] = standbyOutbounds
    let standbyData = try JSONSerialization.data(withJSONObject: standby, options: [.sortedKeys])
    let reserveData = try JSONSerialization.data(
      withJSONObject: makePR30VlessProfile(host: "reserve.example.invalid", uuid: "11111111-1111-4000-8000-000000000022"),
      options: [.sortedKeys]
    )
    let optData = try JSONSerialization.data(
      withJSONObject: makePR30VlessProfile(host: "opt.example.invalid", uuid: "11111111-1111-4000-8000-000000000023"),
      options: [.sortedKeys]
    )
    let rm = try writePR30RouteModelV2([
      "version": 2,
      "rules": [
        ["id": "r-opt", "target": ["kind": "server", "slot": 0],
         "domains": ["domain:opt.example.invalid"], "ips": [String](),
         "origin": ["kind": "custom", "index": 0]],
      ],
      "dnsServers": ["1.1.1.1"],
      "fallbackAction": "proxy",
      "domainStrategy": "IPIfNonMatch",
    ], container: tmpDir)
    let failover = TunnelFailover(
      servers: ["srv.standby", "srv.reserve"],
      targets: ["https://www.gstatic.com/generate_204"],
      reserve: ["srv.reserve"]
    )
    let policyServers: [TunnelPolicyRouting.Server] = [
      .init(slot: 0, secretRef: "srv.opt", preferredIP: "ipv4"),
    ]
    let catDig = try TunnelPolicyRouting.canonicalCatalogDigest(
      revision: 5,
      primarySecretRef: "srv.entry",
      primaryRoutingDigest: rm.digest,
      failover: failover,
      servers: policyServers,
      groups: []
    )
    let plan = TunnelPlan(
      schemaVersion: 2,
      secretRef: "srv.entry",
      socksPort: 10890,
      mtu: 1500,
      dnsServers: ["198.18.0.1"],
      controlledRoutes: [],
      staticHosts: [:],
      outboundFormat: .xrayProfile,
      fallbackAction: .proxy,
      routingRevision: rm.name,
      routingDigest: rm.digest,
      assetRevision: nil,
      backend: .nativeTun2Proxy,
      settings: .defaults,
      failover: failover,
      policy: TunnelPolicyRouting(version: 1, revision: 5, catalogDigest: catDig, servers: policyServers, groups: [])
    )
    final class DNSState: @unchecked Sendable {
      let lock = NSLock()
      var entryResolved = false
    }
    let dns = DNSState()
    let nativeCore = NativeXrayCore()
    nativeCore.routingContainer = { tmpDir }
    nativeCore.lookup = { host, _ in
      switch host {
      case "entry.example.invalid":
        if dns.lock.withLock({ dns.entryResolved }) { return ["203.0.113.10"] }
        throw NativeAdapterError.resolutionFailed
      case "standby.example.invalid": return ["203.0.113.11"]
      case "reserve.example.invalid": return ["203.0.113.12"]
      case "opt.example.invalid": return ["203.0.113.20"]
      default: throw NativeAdapterError.resolutionFailed
      }
    }
    var entrySecret1 = SecretValue(bytes: entryData)
    let oldCore = try await nativeCore.prepare(
      plan: plan,
      endpoint: &entrySecret1,
      servers: [
        "srv.standby": SecretValue(bytes: standbyData),
        "srv.reserve": SecretValue(bytes: reserveData),
        "srv.opt": SecretValue(bytes: optData),
      ],
      inboundCredentials: nil,
      attempt: ProviderBoundaryEvidence.reset()
    )
    XCTAssertEqual(oldCore.failover?.missing.count, 1)
    let missingTag = try XCTUnwrap(oldCore.failover?.missing.first)

    dns.lock.withLock { dns.entryResolved = true }
    var entrySecret2 = SecretValue(bytes: entryData)
    let candidate = try await nativeCore.prepare(
      plan: plan,
      endpoint: &entrySecret2,
      servers: [
        "srv.standby": SecretValue(bytes: standbyData),
        "srv.reserve": SecretValue(bytes: reserveData),
        "srv.opt": SecretValue(bytes: optData),
      ],
      inboundCredentials: nil,
      attempt: ProviderBoundaryEvidence.reset()
    )
    XCTAssertEqual(candidate.failover?.missing, [])
    XCTAssertNotNil(oldCore.policyManifest)
    XCTAssertNotNil(candidate.policyManifest)
    XCTAssertNotEqual(oldCore.policyManifest, candidate.policyManifest,
                      "raw PolicyManifest bytes differ because configDigest changed when missing member resolved")
    XCTAssertTrue(PacketTunnelProvider.samePolicyManifestIgnoringConfigDigest(oldCore.policyManifest, candidate.policyManifest))

    final class RestoreTracker: @unchecked Sendable {
      let lock = NSLock()
      var restoreCalls = 0
      var restoredOutboundCount = 0
      var startCalls = 0
      var stopCalls = 0
      var appliedHosts: [[String]] = []
      var committedCore: PreparedXray?
      var rollbackManifestDigests: [(String, String)] = []
    }
    let tracker = RestoreTracker()
    let mockCore = PR30MockXrayCore(
      onPrepare: { candidate },
      onStart: { _ in tracker.lock.withLock { tracker.startCalls += 1 } },
      onStop: { tracker.lock.withLock { tracker.stopCalls += 1 } },
      onReadPolicyGroups: {
        ProviderPolicySnapshot(session: "sess-d3", revision: 5, policySequence: 1, groups: [])
      },
      onReloadWithPolicy: { configJSON, manifestData, session, expectedRevision in
        let actualDigest = SHA256.hash(data: Data(configJSON.utf8)).map { String(format: "%02x", $0) }.joined()
        let obj = (try? JSONSerialization.jsonObject(with: manifestData)) as? [String: Any]
        let manifestDigest = obj?["configDigest"] as? String ?? ""
        tracker.lock.withLock { tracker.rollbackManifestDigests.append((actualDigest, manifestDigest)) }
        guard actualDigest == manifestDigest else {
          throw ProviderPolicyError.code("policy_digest_mismatch")
        }
        return ProviderPolicySnapshot(session: session, revision: expectedRevision + 1, policySequence: 2, groups: [])
      },
      onFailover: {
        ProviderFailoverStatus(active: "srv.standby", switches: 0, exhausted: false, members: [], restoreToken: "tok-d3")
      },
      onRestoreFailover: { outbounds, token in
        XCTAssertEqual(token, "tok-d3")
        tracker.lock.withLock {
          tracker.restoreCalls += 1
          tracker.restoredOutboundCount += outbounds.count
        }
      }
    )

    // The settings follow the restored server under Strict and with Enforce tunnel routes. Otherwise no server is in
    // the routes, so none change.
    for (strict, enforced) in [(true, false), (false, true), (false, false)] {
      tracker.lock.withLock {
        tracker.restoreCalls = 0; tracker.restoredOutboundCount = 0; tracker.appliedHosts = []; tracker.committedCore = nil
      }
      let tookFastPath = try await PacketTunnelProvider.attemptPathRefreshRestoreMissing(
        oldPlan: plan,
        plan: plan,
        oldCore: oldCore,
        candidate: candidate,
        token: "tok-d3",
        xray: mockCore,
        includeAllNetworks: strict,
        enforceRoutes: enforced,
        holds: { true },
        applySettings: { settings in
          let hosts = PR30ProviderHarness.excludedServers(settings)
          tracker.lock.withLock { tracker.appliedHosts.append(hosts) }
        },
        isStillRunning: { true },
        commitRestored: { tags, config, next in
          tracker.lock.withLock {
            tracker.committedCore = oldCore.restoring(tags, config: config, from: next)
          }
        }
      )
      XCTAssertTrue(tookFastPath, "refreshPath on v2 reserve group must take in-place restoreMissing fast path")
      XCTAssertEqual(tracker.lock.withLock { tracker.restoreCalls }, 1)
      XCTAssertEqual(tracker.lock.withLock { tracker.restoredOutboundCount }, 1)
      XCTAssertEqual(tracker.lock.withLock { tracker.startCalls }, 0, "restoreMissing fast path must not restart Xray")
      XCTAssertEqual(tracker.lock.withLock { tracker.stopCalls }, 0, "restoreMissing fast path must not stop Xray")
      XCTAssertEqual(tracker.lock.withLock { tracker.appliedHosts }.map { $0.sorted() },
                     strict || enforced ? [["203.0.113.10", "203.0.113.11", "203.0.113.12", "203.0.113.20"]] : [],
                     "strict \(strict), enforced \(enforced)")
    }

    let restoredCore = try XCTUnwrap(tracker.lock.withLock { tracker.committedCore })
    XCTAssertEqual(restoredCore.failover?.missing, [])
    let restoredManifest = try XCTUnwrap(
      JSONSerialization.jsonObject(with: try XCTUnwrap(restoredCore.policyManifest)) as? [String: Any]
    )
    let expectedDigest = SHA256.hash(data: Data(restoredCore.config.utf8)).map { String(format: "%02x", $0) }.joined()
    XCTAssertEqual(restoredManifest["configDigest"] as? String, expectedDigest,
                   "PreparedXray.restoring must rebind policyManifest.configDigest to SHA256(config)")
    XCTAssertTrue(restoredCore.preparationMatches(candidate),
                  "the next path change restarts a core that already runs what was prepared")

    // Also verify PreparedXray.restoring drops restored tag paths from retryableOptionalPaths while keeping others.
    let missingOutcome = try XCTUnwrap(oldCore.pathOutcomes.first { $0.outboundTag == missingTag })
    var oldWithRetryable = oldCore
    oldWithRetryable.retryableOptionalPaths = [missingOutcome.addressPath, "/outbounds/99/settings/vnext/0/address"]
    let restoredRetryCheck = oldWithRetryable.restoring([missingTag], config: restoredCore.config, from: candidate)
    XCTAssertEqual(restoredRetryCheck.retryableOptionalPaths, ["/outbounds/99/settings/vnext/0/address"])

    // A subsequent atomic reload rollback using `restoredCore` MUST pass configDigest validation!
    let lifecycle = ProviderLifecycleCoordinator()
    let gen = try XCTUnwrap(lifecycle.beginStart())
    XCTAssertTrue(lifecycle.markRunning(gen))
    guard case .admitted(gen) = lifecycle.beginSwitch() else { XCTFail("switch not admitted"); return }
    var pathTracker = ProviderPathTracker()
    pathTracker.pathChanged(signature: "wifi-1", satisfied: true, running: true)
    let tokenA = pathTracker.token()
    pathTracker.noteCore(tokenA)
    let nextCandidateConfig = "{\"outbounds\":[{\"tag\":\"proxy\"}]}"
    let nextCandidateDigest = SHA256.hash(data: Data(nextCandidateConfig.utf8)).map { String(format: "%02x", $0) }.joined()
    let nextCandidateManifest = try JSONSerialization.data(
      withJSONObject: ["version": 1, "revision": 6, "configDigest": nextCandidateDigest],
      options: [.sortedKeys]
    )
    let nextCandidate = PreparedXray(
      config: nextCandidateConfig,
      addresses: restoredCore.addresses,
      memoryLimitBytes: 0,
      policyManifest: nextCandidateManifest
    )
    // Simulate path move occurring right after the forward reload so atomic coordinator rolls back to `restoredCore`.
    let rollbackOutcome = await ProviderAtomicReloadCoordinator.attemptReload(
      xray: mockCore,
      generation: gen,
      oldCore: restoredCore,
      candidate: nextCandidate,
      expectedPath: tokenA,
      hooks: .init(
        isActive: { _ in true },
        isPathCurrent: { _, _ in true },
        markMutated: { _ in },
        clearMutated: { _ in },
        commitCandidate: { _, _ in false }
      )
    )
    XCTAssertEqual(rollbackOutcome, .pathMoved(needsRestartRollback: false),
                   "subsequent atomic reload rollback after restoreMissing must succeed with matching configDigest")
    let digestsSeen = tracker.lock.withLock { tracker.rollbackManifestDigests }
    XCTAssertEqual(digestsSeen.count, 2)
    XCTAssertEqual(digestsSeen[1].0, digestsSeen[1].1, "rollback reload must supply matching configDigest")

    // Non-configDigest PolicyManifest change (e.g. revision bump) MUST NOT take restoreMissing fast path.
    var bumpedManifestObj = try XCTUnwrap(
      JSONSerialization.jsonObject(with: try XCTUnwrap(candidate.policyManifest)) as? [String: Any]
    )
    bumpedManifestObj["revision"] = 99
    var bumpedCandidate = candidate
    bumpedCandidate.policyManifest = try JSONSerialization.data(withJSONObject: bumpedManifestObj, options: [.sortedKeys])
    let bypassed = try await PacketTunnelProvider.attemptPathRefreshRestoreMissing(
      oldPlan: plan,
      plan: plan,
      oldCore: oldCore,
      candidate: bumpedCandidate,
      token: "tok-d3",
      xray: mockCore,
      includeAllNetworks: false,
      enforceRoutes: false,
      holds: { true },
      applySettings: { _ in },
      isStillRunning: { true },
      commitRestored: { _, _, _ in }
    )
    XCTAssertFalse(bypassed, "non-configDigest policyManifest change must bypass restoreMissing fast path")
  }

  /// Defect 4:
  /// - Disconnected `deleteNodesWithResolution` on a reserve-group member updates the saved VPN plan atomically
  ///   (and rolls back the catalog hide when updating the saved plan fails).
  /// - Rollback in BOTH `deleteNodesWithResolution` AND `commitCoordinatedRouting` passes `running: attemptedPlan`
  ///   to `vpn.replacePlan(...)`.
  @MainActor
  func testDeleteNodesWithResolutionReserveGroupDisconnectedAndRollbackRunningPlan() async throws {
    // 1) Disconnected reserve-group `deleteNodesWithResolution`: atomic saved-plan update + rollback on save failure.
    do {
      let model = IOSAppModel()
      await model.start()
      restoreSavedState(of: model)
      let group = try await importLocal(model, "socks://127.0.0.1:1080#Res%20Entry\nsocks://127.0.0.1:1081#Res%20Reserve")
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
      let groupedData = try JSONEncoder().encode(grouped)
      let tunnel = FixtureTunnel(plan: groupedData)
      tunnel.session.fixtureStatus = .disconnected
      model.vpn.manager = tunnel
      model.vpn.updateStatus()

      // Failed saved-plan update rolls back the catalog hide atomically.
      tunnel.failNextSave = true
      let failed = await model.perform(reportError: false) {
        try await model.deleteNodesWithResolution([reserve], expectedRevision: model.coordinatedRevision, resolution: nil)
      }
      XCTAssertFalse(failed, "failed disconnected reserve-group plan update must throw and undo hide")
      XCTAssertTrue(model.nodes.contains { $0.id == reserve.id }, "failed save must roll back catalog hide")
      XCTAssertEqual(model.vpn.savedPlan, groupedData, "failed save must leave previous saved plan intact")

      // Successful disconnected delete updates the saved VPN plan atomically (before any applyRecoveryPlan tick).
      tunnel.failNextSave = false
      try await model.deleteNodesWithResolution([reserve], expectedRevision: model.coordinatedRevision, resolution: nil)
      XCTAssertFalse(model.nodes.contains { $0.id == reserve.id })
      let saved = try JSONDecoder().decode(TunnelPlan.self, from: try XCTUnwrap(model.vpn.savedPlan))
      XCTAssertEqual(saved.secretRef, grouped.secretRef)
      XCTAssertNil(saved.failover, "disconnected deleteNodesWithResolution must strip hidden reserve server atomically")
      XCTAssertFalse(tunnel.isOnDemandEnabled)
      XCTAssertEqual(tunnel.session.starts, 0)
    }

    // 2) Connected rollback in BOTH `deleteNodesWithResolution` AND `commitCoordinatedRouting` MUST pass
    //    `running: attemptedPlan` to `vpn.replacePlan(...)`.
    do {
      let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ios-merge-d4-\(UUID().uuidString)")
      defer { try? FileManager.default.removeItem(at: dir) }
      let suiteName = "elarni.merge.d4.\(UUID().uuidString)"
      let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
      defer { defaults.removePersistentDomain(forName: suiteName) }

      let model = IOSAppModel(storageDirectory: dir, userDefaults: defaults, watchesNetworkPath: false, policyGroupsEnabled: true)
      await model.start()
      let imported = try await importLocal(
        model,
        "vless://11111111-1111-4000-8000-000000000041@198.51.100.41:443?encryption=none&security=tls&sni=a.example.invalid&type=tcp#NodeA\n" +
        "vless://11111111-1111-4000-8000-000000000042@198.51.100.42:443?encryption=none&security=tls&sni=b.example.invalid&type=tcp#NodeB"
      )
      let nodeA = try XCTUnwrap(imported.nodes.first { $0.name == "NodeA" })
      let nodeB = try XCTUnwrap(imported.nodes.first { $0.name == "NodeB" })
      try await model.select(nodeA)
      let refB = PolicyServerRef(subscriptionId: imported.id, nodeId: nodeB.id)
      let routeJSON = #"{"Name":"D4Profile","GlobalProxy":"true","RouteOrder":"block-proxy-direct","BlockSites":[],"DirectSites":[],"ProxySites":[],"BlockIp":[],"DirectIp":[],"ProxyIp":[]}"#
      try await model.addRoutingProfile(routeJSON)
      let prof = try XCTUnwrap(model.routingProfiles.first { $0.name == "D4Profile" })
      try await model.editRouting { _ = try $0.assign(subscriptionID: imported.id, profileID: prof.id) }
      model.reload()
      let initialPolicy = RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-srv", domains: ["domain:d4-srv.example.invalid"], ips: [], target: .server(refB)),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ])
      _ = try await model.saveRoutingProfile(
        profileID: prof.id,
        content: routeJSON,
        policy: initialPolicy,
        expectedRevision: model.coordinatedRevision
      )

      let initialPlan = try await model.makePlan(nodeID: nodeA.id)
      let tunnel = FixtureTunnel(plan: initialPlan)
      tunnel.session.fixtureStatus = .connected
      tunnel.session.providerState = "connected"
      tunnel.session.reply = "switched"
      tunnel.session.running = IOSAppModel.planDigest(initialPlan)
      model.vpn.manager = tunnel
      defer { model.vpn.manager = nil }
      try await model.vpn.refreshProvider()

      var replaceCalls: [(data: Data, running: Data?)] = []
      model.vpn.onReplacePlan = { data, running in
        replaceCalls.append((data, running))
      }

      // (a) `deleteNodesWithResolution` rollback passes `running: attemptedPlan`.
      let revBeforeDelete = model.coordinatedRevision
      tunnel.failNextSave = true
      do {
        try await model.deleteNodesWithResolution([nodeB], expectedRevision: revBeforeDelete, resolution: .block)
        XCTFail("expected deleteNodesWithResolution to fail when persist fails")
      } catch {}
      XCTAssertEqual(replaceCalls.count, 2, "expected forward switch + rollback replacePlan in deleteNodesWithResolution")
      let deleteAttempted = replaceCalls[0].data
      XCTAssertNil(replaceCalls[0].running)
      XCTAssertNotEqual(deleteAttempted, initialPlan)
      XCTAssertEqual(replaceCalls[1].data, initialPlan, "rollback must restore previous plan")
      XCTAssertEqual(replaceCalls[1].running, deleteAttempted,
                     "deleteNodesWithResolution rollback MUST pass running: attemptedPlan")
      XCTAssertTrue(model.nodes.contains { $0.id == nodeB.id }, "failed deleteNodesWithResolution must roll back node hide")
      XCTAssertEqual(model.coordinatedRevision, revBeforeDelete)

      // (b) `commitCoordinatedRouting` (`saveRoutingProfile`) rollback passes `running: attemptedPlan`.
      replaceCalls.removeAll()
      let updatedPolicy = RoutingPolicyDocument(rules: [
        .builtin(action: "block"),
        .custom(id: "r-srv", domains: ["domain:d4-srv-updated.example.invalid"], ips: [], target: .server(refB)),
        .builtin(action: "proxy"),
        .builtin(action: "direct"),
      ])
      tunnel.failNextSave = true
      do {
        _ = try await model.saveRoutingProfile(
          profileID: prof.id,
          content: routeJSON,
          policy: updatedPolicy,
          expectedRevision: revBeforeDelete
        )
        XCTFail("expected saveRoutingProfile (commitCoordinatedRouting) to fail when persist fails")
      } catch {}
      XCTAssertEqual(replaceCalls.count, 2, "expected forward switch + rollback replacePlan in commitCoordinatedRouting")
      let routingAttempted = replaceCalls[0].data
      XCTAssertNil(replaceCalls[0].running)
      XCTAssertNotEqual(routingAttempted, initialPlan)
      XCTAssertEqual(replaceCalls[1].data, initialPlan, "rollback must restore previous plan")
      XCTAssertEqual(replaceCalls[1].running, routingAttempted,
                     "commitCoordinatedRouting rollback MUST pass running: attemptedPlan")
      XCTAssertEqual(model.coordinatedRevision, revBeforeDelete)
    }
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

/// A notification service that answers nothing until it is released. It keeps what it was asked, in order, and the
/// alerts that are left pending.
private final class SilentNotificationService: NotificationService, @unchecked Sendable {
  private let lock = NSLock()
  private let answers = DispatchGroup()
  private var state = (asked: [String](), pending: Set<String>(), delivered: Set<String>(), released: false, gaveUp: false)
  init() { answers.enter() }
  var asked: [String] { lock.withLock { state.asked } }
  var pending: Set<String> { lock.withLock { state.pending } }
  var delivered: Set<String> { lock.withLock { state.delivered } }
  /// The pending alerts' time has come: the user sees them.
  func deliver() { lock.withLock { state.delivered.formUnion(state.pending); state.pending = [] } }
  /// Whether a caller was held until the time ran out.
  var gaveUp: Bool { lock.withLock { state.gaveUp } }

  func release() {
    let first = lock.withLock { defer { state.released = true }; return !state.released }
    if first { answers.leave() }
  }

  private func take(_ call: String, _ change: (inout Set<String>) -> Void = { _ in }) {
    lock.withLock { state.asked.append(call); change(&state.pending) }
    // Lets a held main thread go in the end, so the test fails instead of hanging.
    guard answers.wait(timeout: .now() + 10) == .timedOut else { return }
    lock.withLock { state.gaveUp = true }
    release()
  }

  func add(_ request: UNNotificationRequest, withCompletionHandler completionHandler: (@Sendable (Error?) -> Void)?) {
    // As the system's own: handed over at once, answered later.
    lock.withLock { state.asked.append("add \(request.identifier)"); _ = state.pending.insert(request.identifier) }
    answers.notify(queue: .global()) { completionHandler?(nil) }
  }
  func removePendingNotificationRequests(withIdentifiers identifiers: [String]) {
    take("remove pending \(identifiers.joined(separator: " "))") { $0.subtract(identifiers) }
  }
  func removeDeliveredNotifications(withIdentifiers identifiers: [String]) {
    lock.withLock { state.delivered.subtract(identifiers) }
    take("remove delivered \(identifiers.joined(separator: " "))")
  }
  func setNotificationCategories(_ categories: Set<UNNotificationCategory>) { take("categories") }
  func getPendingNotificationRequests(completionHandler: @escaping @Sendable ([UNNotificationRequest]) -> Void) {
    completionHandler(pending.map { UNNotificationRequest(identifier: $0, content: UNNotificationContent(), trigger: nil) })
  }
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
  var onStart: (() -> Void)?
  var transferStalled = false
  var transferPassed = false
  var reply = "switched"
  var liveness: String?
  var serverUse: String?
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
  var livePolicyHandler: (([String: Any]) throws -> [String: Any]?)?
  var asyncLivePolicyHandler: (([String: Any], @escaping ([String: Any]?) -> Void) -> Void)?
  override var status: NEVPNStatus { fixtureStatus }
  override var connectedDate: Date? { nil }
  override func startTunnel(options: [String: Any]? = nil) throws {
    startAttempts += 1
    onStart?()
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
    response["serverUse"] = serverUse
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
    } else if let request = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any],
              let op = request["operation"] as? String,
              ["policyCapabilities", "readPolicyGroups", "selectPolicyMember", "checkPolicyGroup", "connections"].contains(op),
              let asyncHandler = asyncLivePolicyHandler {
      asyncHandler(request) { reply in
        guard let reply, let data = try? JSONSerialization.data(withJSONObject: reply) else {
          responseHandler?(nil)
          return
        }
        responseHandler?(data)
      }
      return
    } else if let request = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any],
              let op = request["operation"] as? String,
              ["policyCapabilities", "readPolicyGroups", "selectPolicyMember", "checkPolicyGroup", "connections"].contains(op),
              let handler = livePolicyHandler {
      if let reply = try handler(request) {
        response = reply
      } else {
        throw IOSAppError.providerUnavailable
      }
    }
    responseHandler?(try JSONSerialization.data(withJSONObject: response))
  }
}

extension RoutingStore {
  convenience init(directory: URL) throws { try self.init(directory: directory, secretAccess: IOSAppModel.defaultSecretAccess()) }
}

/// What a store saved in `file`, or the file as it is when it was not sealed.
@MainActor private func savedCatalog(_ file: URL, _ access: SubscriptionSecretAccess? = nil) throws -> Data {
  try XCTUnwrap(CatalogSeal(access ?? IOSAppModel.defaultSecretAccess()).read(file)).data
}

@MainActor
private final class CatalogFixture {
  let directory: URL
  var secrets: [String: Data] = [:]
  var locked = false
  init() throws {
    directory = FileManager.default.temporaryDirectory.appendingPathComponent("ios-catalog-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
  }
  func remove() { try? FileManager.default.removeItem(at: directory) }
  func access() -> SubscriptionSecretAccess {
    func account(_ query: CFDictionary) -> String { (query as NSDictionary)[kSecAttrAccount] as? String ?? "" }
    return SubscriptionSecretAccess(
      add: { [self] query, _ in
        if locked { return errSecInteractionNotAllowed }
        let key = account(query)
        guard secrets[key] == nil else { return errSecDuplicateItem }
        secrets[key] = (query as NSDictionary)[kSecValueData] as? Data
        return errSecSuccess
      }, copy: { [self] query, result in
        if locked { return errSecInteractionNotAllowed }
        guard let value = secrets[account(query)] else { return errSecItemNotFound }
        result?.pointee = value as CFData
        return errSecSuccess
      }, update: { [self] query, attributes in
        if locked { return errSecInteractionNotAllowed }
        let key = account(query)
        guard secrets[key] != nil else { return errSecItemNotFound }
        secrets[key] = (attributes as NSDictionary)[kSecValueData] as? Data
        return errSecSuccess
      }, delete: { [self] query in
        if locked { return errSecInteractionNotAllowed }
        return secrets.removeValue(forKey: account(query)) == nil ? errSecItemNotFound : errSecSuccess
      }, accessGroup: { "fixture.ios.shared" })
  }
  func store(policyGroupsEnabled: Bool = false, releaseCheckpoint: ApplePolicyReleaseCheckpoint? = nil) throws -> SubscriptionStore {
    let routing = try RoutingStore(directory: directory.appendingPathComponent("Routing"), secretAccess: access())
    let store = try SubscriptionStore(directory: directory, routing: routing, secretAccess: access(), policyGroupsEnabled: policyGroupsEnabled, releaseCheckpoint: releaseCheckpoint)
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
