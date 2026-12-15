import CryptoKit
import XCTest
@testable import Elarni

@MainActor
final class GeodataRequirementsContractTests: XCTestCase {
  private struct ProbeCancel: Error {}

  private func canonicalize(_ raw: String) -> String? {
    let lower = String(raw.drop(while: { $0 == "!" })).lowercased()
    if ["ext:", "ext-ip:", "ext-site:", "ext-domain:"].contains(where: lower.hasPrefix) { return lower }
    for kind in ["geoip:", "geosite:"] where lower.hasPrefix(kind) {
      let code = lower.dropFirst(kind.count).drop(while: { $0 == "!" }).split(separator: "@", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
      return code.isEmpty ? nil : kind + code
    }
    return nil
  }

  func testLiveFFIAndRoutingStoreParityOnIOS() async throws {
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

      // Replay through live RoutingStore on iOS (excludes relatedProfiles per RoutingStore.swift:645).
      let store = try RoutingStore(directory: dir.appendingPathComponent("c-\(idx)", isDirectory: true))
      store.publishManaged = { try store.publish($0) }; try store.importProvider(base, subscriptionID: "own")
      let related = payload["relatedProfiles"] as? [[String: Any]] ?? []
      for rIdx in related.indices { try store.importProvider(base.replacingOccurrences(of: "\"Own\"", with: "\"Rel\(rIdx)\""), subscriptionID: "rel-\(rIdx)") }
      var cp = try XCTUnwrap(JSONSerialization.jsonObject(with: store.checkpoint()) as? [String: Any]), profiles = try XCTUnwrap(cp["profiles"] as? [[String: Any]])
      profiles[0]["routeModel"] = try JSONSerialization.data(withJSONObject: payload["routeModel"] ?? [:]).base64EncodedString()
      for (rIdx, rel) in related.enumerated() { profiles[rIdx + 1]["routeModel"] = try JSONSerialization.data(withJSONObject: rel["routeModel"] ?? [:]).base64EncodedString() }
      cp["profiles"] = profiles; try store.restore(JSONSerialization.data(withJSONObject: cp))
      let servers = payload["servers"] as? [Any] ?? []
      store.serverConfigs = { $0 == ["own"] ? servers : [] }; store.serverRefs = { $0 == ["own"] && !servers.isEmpty ? ["srv"] : [] }
      var captured: [String: Any]?; store.prepareRoutingAssets = { captured = $0; throw ProbeCancel() }
      do { try await store.prepareAssets(subscriptionID: "own") } catch is ProbeCancel {}
      let rawSel = try XCTUnwrap(captured?["selectors"] as? [String]), rawOpt = try XCTUnwrap(captured?["optional"] as? [String])
      // Pin Swift collectAssetSelectors:1469 quirk on "geosite:@cn" (omittingEmptySubsequences defaults to true).
      if name == "empty-code selectors are ignored" { XCTAssertEqual(rawSel, ["geosite:@cn", "geosite:test"]); XCTAssertEqual(rawOpt, []); continue }
      var iosPayload = payload; iosPayload["includeRelated"] = false; iosPayload["preserveExternalCase"] = false
      let iosWant = try RoutingDomainDecoder.request("geodataRequirements", payload: iosPayload)
      if name == "mixed-case external selector with list lowercases for Apple" { XCTAssertTrue(rawSel.contains("ext:custom.dat:foo"), name) }
      let storeReq = Set(rawSel.compactMap(canonicalize)), storeOpt = Set(rawOpt.compactMap(canonicalize)).subtracting(storeReq)
      XCTAssertEqual(storeReq.sorted(), iosWant["selectors"] as? [String], "\(name): iOS selectors"); XCTAssertEqual(storeOpt.sorted(), iosWant["optional"] as? [String], "\(name): iOS optional")
    }
  }
}
