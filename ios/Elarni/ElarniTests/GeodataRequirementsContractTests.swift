import CryptoKit
import XCTest
@testable import Elarni

@MainActor
final class GeodataRequirementsContractTests: XCTestCase {
  private struct ProbeCancel: Error {}

  func testLiveFFIAndRoutingStoreCutoverOnApple() async throws {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let data = try Data(contentsOf: root.appendingPathComponent("native/elarni-domain/tests/fixtures/geodata_requirements.json"))
    let cases = try XCTUnwrap((JSONSerialization.jsonObject(with: data) as? [String: Any])?["cases"] as? [[String: Any]])
    XCTAssertGreaterThanOrEqual(cases.count, 15)
    XCTAssertEqual(try RoutingDomainDecoder.requestStatus("geodataRequirements", payload: ["routeModel": [:], "unknownField": true]).status, ElarniStatus(ELARNI_STATUS_INVALID_ARGUMENT))
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("geodata-req-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let base = #"{"Name":"Own","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8","Geoipurl":"https://fixture.invalid/geoip.dat","Geositeurl":"https://fixture.invalid/geosite.dat","UseChunkFiles":"true"}"#

    for (idx, tc) in cases.enumerated() {
      let name = try XCTUnwrap(tc["name"] as? String), payload = try XCTUnwrap(tc["payload"] as? [String: Any]), want = try XCTUnwrap(tc["response"] as? [String: Any])
      let got = try RoutingDomainDecoder.request("geodataRequirements", payload: payload)
      let wantSel = try XCTUnwrap(want["selectors"] as? [String]), wantOpt = try XCTUnwrap(want["optional"] as? [String])
      XCTAssertEqual(got["schemaVersion"] as? Int, 1, name); XCTAssertEqual(got["selectors"] as? [String], wantSel, name); XCTAssertEqual(got["optional"] as? [String], wantOpt, name)
      XCTAssertEqual(got["lists"] as? [String], want["lists"] as? [String], name); XCTAssertEqual(got["hasExternal"] as? Bool, want["hasExternal"] as? Bool, name)
      let sha = SHA256.hash(data: try JSONSerialization.data(withJSONObject: ["optional": wantOpt, "selectors": wantSel], options: [.sortedKeys, .withoutEscapingSlashes])).map { String(format: "%02x", $0) }.joined()
      XCTAssertEqual(got["digest"] as? String, want["digest"] as? String, name); XCTAssertEqual(got["digest"] as? String, sha, name)

      let routeModel = payload["routeModel"] as? [String: Any] ?? [:], servers = payload["servers"] as? [Any] ?? [], related = payload["relatedProfiles"] as? [[String: Any]] ?? []
      // Exercise RoutingDomainDecoder.geodataRequirements in both iOS (includeRelated: false) and macOS (includeRelated: true) modes.
      for includeRelated in [false, true] {
        let decoded = try RoutingDomainDecoder.geodataRequirements(routeModel: routeModel, servers: servers, relatedProfiles: related, includeRelated: includeRelated)
        var applePayload = payload; applePayload["includeRelated"] = includeRelated; applePayload["includeRelatedExternal"] = false; applePayload["preserveExternalCase"] = false
        let appleWant = try RoutingDomainDecoder.request("geodataRequirements", payload: applePayload)
        XCTAssertEqual(decoded.selectors, appleWant["selectors"] as? [String], "\(name): includeRelated=\(includeRelated) selectors")
        XCTAssertEqual(decoded.optional, appleWant["optional"] as? [String], "\(name): includeRelated=\(includeRelated) optional")
        XCTAssertEqual(decoded.lists, Set(appleWant["lists"] as? [String] ?? []), "\(name): includeRelated=\(includeRelated) lists")
        XCTAssertEqual(decoded.hasExternal, appleWant["hasExternal"] as? Bool, "\(name): includeRelated=\(includeRelated) hasExternal")
        XCTAssertEqual(decoded.digest, appleWant["digest"] as? String, "\(name): includeRelated=\(includeRelated) digest")
      }

      // Replay through live RoutingStore.prepareAssets on iOS (always excludes relatedProfiles to protect PacketTunnel memory).
      let store = try RoutingStore(directory: dir.appendingPathComponent("c-\(idx)", isDirectory: true))
      store.publishManaged = { try store.publish($0) }; try store.importProvider(base, subscriptionID: "own")
      for rIdx in related.indices { try store.importProvider(base.replacingOccurrences(of: "\"Own\"", with: "\"Rel\(rIdx)\""), subscriptionID: "rel-\(rIdx)") }
      var cp = try XCTUnwrap(JSONSerialization.jsonObject(with: store.checkpoint()) as? [String: Any]), profiles = try XCTUnwrap(cp["profiles"] as? [[String: Any]])
      profiles[0]["routeModel"] = try JSONSerialization.data(withJSONObject: routeModel).base64EncodedString()
      for (rIdx, rel) in related.enumerated() {
        profiles[rIdx + 1]["routeModel"] = try JSONSerialization.data(withJSONObject: rel["routeModel"] ?? [:]).base64EncodedString()
        if let relServers = rel["servers"] as? [String] { profiles[rIdx + 1]["serverGeodata"] = relServers }
      }
      cp["profiles"] = profiles; try store.restore(JSONSerialization.data(withJSONObject: cp))
      store.serverConfigs = { $0 == ["own"] ? servers : [] }; store.serverRefs = { $0 == ["own"] && !servers.isEmpty ? ["srv"] : [] }
      var captured: [String: Any]?; store.prepareRoutingAssets = { captured = $0; throw ProbeCancel() }
      do { try await store.prepareAssets(subscriptionID: "own") } catch is ProbeCancel {}
      var iosPayload = payload; iosPayload["includeRelated"] = false; iosPayload["includeRelatedExternal"] = false; iosPayload["preserveExternalCase"] = false
      let iosWant = try RoutingDomainDecoder.request("geodataRequirements", payload: iosPayload)
      XCTAssertEqual(captured?["selectors"] as? [String], iosWant["selectors"] as? [String], "\(name): iOS RoutingStore selectors")
      XCTAssertEqual(captured?["optional"] as? [String], iosWant["optional"] as? [String], "\(name): iOS RoutingStore optional")
    }
  }
}
