import Foundation
import XCTest
@testable import Elarni

/// Replays all 34 cases of the shared Rust contract fixture `native/elarni-domain/tests/fixtures/routing_changes.json`
/// live through Swift's `RoutingDraftDomain`, `RoutingChanges`, and `RoutingDraft` with zero divergences.
@MainActor
final class RoutingChangesContractTests: XCTestCase {
  private func loadCases() throws -> [[String: Any]] {
    var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    for _ in 0..<8 {
      let candidate = dir.appendingPathComponent("native/elarni-domain/tests/fixtures/routing_changes.json")
      if FileManager.default.fileExists(atPath: candidate.path) {
        let data = try Data(contentsOf: candidate)
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        return try XCTUnwrap(root["cases"] as? [[String: Any]])
      }
      dir = dir.deletingLastPathComponent()
    }
    XCTFail("Could not locate native/elarni-domain/tests/fixtures/routing_changes.json from \(#filePath)")
    return []
  }

  private func destinationLabel(_ value: String) -> String {
    RuleAction(rawValue: value).map(RoutingWords.action) ?? String(localized: "Direct DNS")
  }

  private func settingLabel(_ settingID: String) -> String {
    switch settingID {
    case "profileName": String(localized: "Profile name")
    case "remoteDns": String(localized: "Remote DNS")
    case "directDns": String(localized: "Direct DNS")
    case "domainsUsingDirectDns": String(localized: "Domains using direct DNS")
    case "dnsLookups": String(localized: "Lookups")
    case "keepDomainIdentity": String(localized: "Keep domain identity for routing")
    case "staticDnsHosts": String(localized: "Static DNS hosts")
    case "resolveDomainsForRouting": String(localized: "Resolve domains for routing")
    case "reduceRoutingDataSize": String(localized: "Reduce routing-data size")
    case "geoipUrl": String(localized: "GeoIP URL")
    case "geositeUrl": String(localized: "GeoSite URL")
    default: settingID
    }
  }

  private func formatExpectedChange(_ change: [String: Any], name: (String, Bool) -> String) throws -> String {
    let sign = try XCTUnwrap(change["sign"] as? String)
    let kind = try XCTUnwrap(change["kind"] as? String)
    let text: String
    switch kind {
    case "ruleAdded":
      let rule = try XCTUnwrap(change["rule"] as? String)
      let network = try XCTUnwrap(change["network"] as? Bool)
      let to = try XCTUnwrap(RuleAction(rawValue: try XCTUnwrap(change["to"] as? String)))
      text = String(localized: "\(name(rule, network)), in \(RoutingWords.action(to))")
    case "ruleMoved":
      let rule = try XCTUnwrap(change["rule"] as? String)
      let network = try XCTUnwrap(change["network"] as? Bool)
      let from = try XCTUnwrap(RuleAction(rawValue: try XCTUnwrap(change["from"] as? String)))
      let to = try XCTUnwrap(RuleAction(rawValue: try XCTUnwrap(change["to"] as? String)))
      text = String(localized: "\(name(rule, network)): \(RoutingWords.action(from)) to \(RoutingWords.action(to))")
    case "ruleRemoved":
      let rule = try XCTUnwrap(change["rule"] as? String)
      let network = try XCTUnwrap(change["network"] as? Bool)
      let from = try XCTUnwrap(RuleAction(rawValue: try XCTUnwrap(change["from"] as? String)))
      text = String(localized: "\(name(rule, network)), from \(RoutingWords.action(from))")
    case "sourceAdded":
      let host = try XCTUnwrap(change["host"] as? String)
      let to = try XCTUnwrap(change["to"] as? String)
      text = String(localized: "\(host), in \(destinationLabel(to))")
    case "sourceMoved":
      let host = try XCTUnwrap(change["host"] as? String)
      let from = try XCTUnwrap(change["from"] as? String)
      let to = try XCTUnwrap(change["to"] as? String)
      text = String(localized: "\(host): \(destinationLabel(from)) to \(destinationLabel(to))")
    case "sourceEdited":
      let host = try XCTUnwrap(change["host"] as? String)
      text = String(localized: "\(host) changed")
    case "sourceRemoved":
      let host = try XCTUnwrap(change["host"] as? String)
      let from = try XCTUnwrap(change["from"] as? String)
      text = String(localized: "\(host), from \(destinationLabel(from))")
    case "managedSourcesOrder":
      let hosts = try XCTUnwrap(change["orderHosts"] as? [String])
      let label = hosts.map { $0.isEmpty ? String(localized: "downloaded list") : $0 }.joined(separator: " → ")
      text = String(localized: "Downloaded lists order: \(label)")
    case "order":
      let order = try XCTUnwrap(change["order"] as? [String]).compactMap(RuleAction.init(rawValue:))
      text = String(localized: "Order: \(order.map(RoutingWords.action).joined(separator: " → "))")
    case "fallback":
      let proxy = try XCTUnwrap(change["proxy"] as? Bool)
      text = String(localized: "Everything else: \(proxy ? String(localized: "Use proxy") : String(localized: "Connect directly"))")
    case "setting":
      let sid = try XCTUnwrap(change["settingId"] as? String)
      let label = (change["rawKey"] as? Bool == true) ? sid : settingLabel(sid)
      text = String(localized: "\(label) changed")
    default:
      XCTFail("Unexpected change kind: \(kind)")
      text = ""
    }
    return "\(sign) \(text)"
  }

  private func canonicalJSON(_ object: [String: Any]) throws -> Data {
    try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
  }

  func testFixtureCoversAll34CasesAcrossAllFourOperations() throws {
    let cases = try loadCases()
    XCTAssertEqual(cases.count, 34)
    let ops = Set(cases.compactMap { ($0["payload"] as? [String: Any])?["op"] as? String })
    XCTAssertEqual(ops, ["normalize", "describe", "undo", "matchPending"])
  }

  func testNormalizeFixtureParityWithZeroDivergences() throws {
    let cases = try loadCases().filter { ($0["payload"] as? [String: Any])?["op"] as? String == "normalize" }
    XCTAssertFalse(cases.isEmpty)
    for entry in cases {
      let name = try XCTUnwrap(entry["name"] as? String)
      let profile = try XCTUnwrap((entry["payload"] as? [String: Any])?["profile"] as? [String: Any])
      let response = try XCTUnwrap(entry["response"] as? [String: Any])
      let expectedProfile = try XCTUnwrap(response["profile"] as? [String: Any])
      let expectedOrder = try XCTUnwrap(response["routeOrder"] as? [String])
      let expectedFallback: Bool? = response["proxyFallback"] is NSNull ? nil : response["proxyFallback"] as? Bool

      let actual = try RoutingDraftDomain.normalize(profile)
      XCTAssertEqual(try canonicalJSON(actual.profile), try canonicalJSON(expectedProfile), name)
      XCTAssertEqual(actual.routeOrder.map(\.rawValue), expectedOrder, name)
      XCTAssertEqual(RoutingDraft.order(profile).map(\.rawValue), expectedOrder, name)
      XCTAssertEqual(actual.proxyFallback, expectedFallback, name)
    }
  }

  func testDescribeFixtureParityWithZeroDivergences() throws {
    let cases = try loadCases().filter { ($0["payload"] as? [String: Any])?["op"] as? String == "describe" }
    XCTAssertFalse(cases.isEmpty)

    func taggedName(_ rule: String, _ network: Bool) -> String { "\(network ? "ip" : "site"):\(rule)" }

    for entry in cases {
      let name = try XCTUnwrap(entry["name"] as? String)
      let payload = try XCTUnwrap(entry["payload"] as? [String: Any])
      let before = try XCTUnwrap(payload["before"] as? [String: Any])
      let after = try XCTUnwrap(payload["after"] as? [String: Any])
      let response = try XCTUnwrap(entry["response"] as? [String: Any])
      let expectedChanges = try XCTUnwrap(response["changes"] as? [[String: Any]])

      let actual = RoutingChanges.describe(before, after, name: taggedName)
      let expected = try expectedChanges.map { try formatExpectedChange($0, name: taggedName) }
      XCTAssertEqual(actual.map { "\($0.sign) \($0.text)" }, expected, name)
      XCTAssertEqual(actual.map(\.changeID), expectedChanges.compactMap { $0["id"] as? String }, name)
    }
  }

  func testUndoFixtureParityWithZeroDivergences() throws {
    let undoCases = try loadCases().filter { ($0["payload"] as? [String: Any])?["op"] as? String == "undo" }
    XCTAssertFalse(undoCases.isEmpty)

    for entry in undoCases {
      let name = try XCTUnwrap(entry["name"] as? String)
      let payload = try XCTUnwrap(entry["payload"] as? [String: Any])
      let before = try XCTUnwrap(payload["before"] as? [String: Any])
      let after = try XCTUnwrap(payload["after"] as? [String: Any])
      let changeID = try XCTUnwrap(payload["changeId"] as? String)
      let expectedProfile = try XCTUnwrap((entry["response"] as? [String: Any])?["profile"] as? [String: Any])

      let changes = RoutingChanges.describe(before, after, name: { $0 })
      let match = try XCTUnwrap(changes.first { $0.changeID == changeID }, "Missing \(changeID) in \(name)")
      let reverted = match.revert()
      XCTAssertEqual(try canonicalJSON(reverted), try canonicalJSON(expectedProfile), name)
    }
  }

  func testMatchPendingFixtureParityWithZeroDivergences() throws {
    let matchCases = try loadCases().filter { ($0["payload"] as? [String: Any])?["op"] as? String == "matchPending" }
    XCTAssertFalse(matchCases.isEmpty)

    func parseRows(_ raw: [[String: Any]]) -> [PendingResolverRow] {
      raw.map { row in
        PendingResolverRow(
          type: row["type"] as? String,
          ip: row["ip"] as? String ?? "",
          url: row["url"] as? String ?? "",
          domains: row["domains"] as? [String],
          lists: row["lists"] as? [String] ?? []
        )
      }
    }

    for entry in matchCases {
      let name = try XCTUnwrap(entry["name"] as? String)
      let payload = try XCTUnwrap(entry["payload"] as? [String: Any])
      let previous = parseRows(try XCTUnwrap(payload["previous"] as? [[String: Any]]))
      let next = parseRows(try XCTUnwrap(payload["next"] as? [[String: Any]]))
      let expectedRaw = try XCTUnwrap((entry["response"] as? [String: Any])?["matches"] as? [Any])
      let expected: [Int?] = try expectedRaw.map { item in
        if item is NSNull { return nil }
        return try XCTUnwrap(item as? Int, name)
      }

      let actual = try RoutingDraftDomain.matchPending(previous: previous, next: next)
      XCTAssertEqual(actual, expected, name)
      var seen = Set<Int>()
      for idx in actual.compactMap({ $0 }) {
        XCTAssertTrue((0..<previous.count).contains(idx), "\(name): index \(idx) out of bounds")
        XCTAssertTrue(seen.insert(idx).inserted, "\(name): duplicate previous index \(idx)")
      }
    }
  }

  func testDecodersRejectUnsupportedSchemaVersionAndMalformedShapes() {
    let savedRequest = RoutingDraftDomain.requestDomain
    defer { RoutingDraftDomain.requestDomain = savedRequest }

    let badVersions: [Any?] = [nil, 0, 2, "1", true, 1.0, 1.5]
    for version in badVersions {
      func withVersion(_ base: [String: Any]) -> [String: Any] {
        var copy = base
        if let version { copy["schemaVersion"] = version } else { copy.removeValue(forKey: "schemaVersion") }
        return copy
      }
      XCTAssertThrowsError(try RoutingDraftDomain.decodeNormalize(withVersion(["profile": [:], "routeOrder": ["block", "proxy", "direct"], "proxyFallback": true])))
      XCTAssertThrowsError(try RoutingDraftDomain.decodeDescribe(withVersion(["changes": []])))
      XCTAssertThrowsError(try RoutingDraftDomain.decodeUndo(withVersion(["profile": [:]])))
      XCTAssertThrowsError(try RoutingDraftDomain.decodeMatchPending(withVersion(["matches": []]), previousCount: 1))
    }

    RoutingDraftDomain.requestDomain = { _, _ in
      ["schemaVersion": 2, "changes": []]
    }
    XCTAssertThrowsError(try RoutingDraftDomain.describe(before: [:], after: [:]))

    XCTAssertThrowsError(try RoutingDraftDomain.decodeNormalize(["schemaVersion": 1, "profile": [:], "routeOrder": ["block", "block", "direct"], "proxyFallback": true]))
    XCTAssertThrowsError(try RoutingDraftDomain.decodeDescribe(["schemaVersion": 1, "changes": [["id": "x", "sign": "~", "kind": "futureKind"]]]))
    XCTAssertThrowsError(try RoutingDraftDomain.decodeMatchPending(["schemaVersion": 1, "matches": [3]], previousCount: 2))
    XCTAssertThrowsError(try RoutingDraftDomain.decodeDescribePage(["schemaVersion": 1, "changes": [], "total": -1, "hasMore": false]))
    XCTAssertThrowsError(try RoutingDraftDomain.decodeDescribePage(["schemaVersion": 1, "changes": [], "total": 1.0, "hasMore": false]))
  }

  func testDescribeFallsBackToPaginationOnResponseTooLargeAndPreservesFailure() throws {
    let savedRequest = RoutingDraftDomain.requestDomain
    defer { RoutingDraftDomain.requestDomain = savedRequest }

    let all: [[String: Any]] = [
      ["id": "rule:add:direct:site:a.example", "sign": "+", "kind": "ruleAdded", "rule": "a.example", "to": "direct", "network": false],
      ["id": "rule:add:direct:site:b.example", "sign": "+", "kind": "ruleAdded", "rule": "b.example", "to": "direct", "network": false],
      ["id": "rule:add:direct:site:c.example", "sign": "+", "kind": "ruleAdded", "rule": "c.example", "to": "direct", "network": false],
    ]
    var sawUnpaged = false
    RoutingDraftDomain.requestDomain = { _, payload in
      guard let limit = payload["limit"] as? Int else {
        sawUnpaged = true
        throw RoutingStoreError.responseTooLarge
      }
      if limit > 2 { throw RoutingStoreError.responseTooLarge }
      let offset = payload["offset"] as? Int ?? 0
      let end = min(offset + limit, all.count)
      return [
        "schemaVersion": 1,
        "changes": Array(all[offset..<end]),
        "total": all.count,
        "hasMore": end < all.count,
      ]
    }

    let result = RoutingChanges.describeResult([:], [:], name: { rule, _ in rule })
    let changes = try result.get()
    XCTAssertTrue(sawUnpaged)
    XCTAssertEqual(changes.count, 3)
    XCTAssertEqual(changes.map(\.changeID), [
      "rule:add:direct:site:a.example",
      "rule:add:direct:site:b.example",
      "rule:add:direct:site:c.example",
    ])

    // Failed describe surfaces as .failure instead of silent empty success.
    RoutingDraftDomain.requestDomain = { _, _ in throw RoutingStoreError.invalidImport }
    let failed = RoutingChanges.describeResult([:], [:], name: { rule, _ in rule })
    if case .success = failed {
      XCTFail("expected describeResult failure to be preserved")
    }
  }

  func testLiveFFILarge100kAdditionsDescribeAndUndo() throws {
    let total = 100_000
    let rules = (0..<total).map { "domain:s\($0).example" }
    let before: [String: Any] = ["Name": "Large", "RouteOrder": "block-direct-proxy", "GlobalProxy": "true", "DirectSites": []]
    let after: [String: Any] = ["Name": "Large", "RouteOrder": "block-direct-proxy", "GlobalProxy": "true", "DirectSites": rules]
    let changes = try RoutingDraftDomain.describe(before: before, after: after)
    XCTAssertEqual(changes.count, total)
    let undone = try RoutingDraftDomain.undo(before: before, after: after, changeID: changes[42_000].id)
    let remaining = try XCTUnwrap(undone["DirectSites"] as? [String])
    XCTAssertEqual(remaining.count, total - 1)
    XCTAssertFalse(remaining.contains("domain:s42000.example"))
  }
}
