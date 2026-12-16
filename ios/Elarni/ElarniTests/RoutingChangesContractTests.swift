import Foundation
import XCTest
@testable import Elarni

/// Replays the shared Rust contract fixture `native/elarni-domain/tests/fixtures/routing_changes.json`
/// against Swift's existing `RoutingChanges.describe`, `RoutingDraft.order`, and `revert()` while
/// explicitly pinning known pre-cutover Swift differences that Step 2 will unify.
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

  private func formatExpectedChange(_ change: [String: Any]) throws -> String {
    let sign = try XCTUnwrap(change["sign"] as? String)
    let kind = try XCTUnwrap(change["kind"] as? String)
    let text: String
    switch kind {
    case "ruleAdded":
      let rule = try XCTUnwrap(change["rule"] as? String)
      let to = try XCTUnwrap(RuleAction(rawValue: try XCTUnwrap(change["to"] as? String)))
      text = String(localized: "\(rule), in \(RoutingWords.action(to))")
    case "ruleMoved":
      let rule = try XCTUnwrap(change["rule"] as? String)
      let from = try XCTUnwrap(RuleAction(rawValue: try XCTUnwrap(change["from"] as? String)))
      let to = try XCTUnwrap(RuleAction(rawValue: try XCTUnwrap(change["to"] as? String)))
      text = String(localized: "\(rule): \(RoutingWords.action(from)) to \(RoutingWords.action(to))")
    case "ruleRemoved":
      let rule = try XCTUnwrap(change["rule"] as? String)
      let from = try XCTUnwrap(RuleAction(rawValue: try XCTUnwrap(change["from"] as? String)))
      text = String(localized: "\(rule), from \(RoutingWords.action(from))")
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

  func testFixtureCoversAllFourOperations() throws {
    let cases = try loadCases()
    let ops = Set(cases.compactMap { ($0["payload"] as? [String: Any])?["op"] as? String })
    XCTAssertEqual(ops, ["normalize", "describe", "undo", "matchPending"])
  }

  func testDescribeFixtureParityAgainstSwiftRoutingChanges() throws {
    let cases = try loadCases().filter { ($0["payload"] as? [String: Any])?["op"] as? String == "describe" }
    XCTAssertFalse(cases.isEmpty)

    // Known pre-cutover Swift differences in RoutingDraft.swift that Step 2 will unify:
    // - line 391: `RoutingChanges.same` coerces `"true"`/`"false"` to Bool on non-flag unknown keys.
    // - line 376: `settingLabel` maps `"FakeDNS"` but not legacy `"FakeDns"`.
    // - line 571: `RoutingDraft(object:).proxyFallback` defaults invalid `GlobalProxy` to `true`
    //   instead of omitting the fallback change.
    let preCutoverDiffs: [String: [String]] = [
      "describe: non-flag unknown key bool vs string is a change": [],
      "describe: legacy FakeDns value change maps to keepDomainIdentity": [
        "~ \(String(localized: "\("FakeDns") changed"))",
      ],
      "describe: invalid GlobalProxy omits fallback change": [
        "~ \(String(localized: "Everything else: \(String(localized: "Use proxy"))"))",
      ],
    ]

    for entry in cases {
      let name = try XCTUnwrap(entry["name"] as? String)
      let payload = try XCTUnwrap(entry["payload"] as? [String: Any])
      let before = try XCTUnwrap(payload["before"] as? [String: Any])
      let after = try XCTUnwrap(payload["after"] as? [String: Any])
      let response = try XCTUnwrap(entry["response"] as? [String: Any])
      let expectedChanges = try XCTUnwrap(response["changes"] as? [[String: Any]])
      let actual = RoutingChanges.describe(before, after, name: { $0 }).map { "\($0.sign) \($0.text)" }

      if let pinned = preCutoverDiffs[name] {
        XCTAssertEqual(actual, pinned, name)
        continue
      }

      let expected = try expectedChanges.map(formatExpectedChange)
      XCTAssertEqual(actual, expected, name)
    }
  }

  func testUndoFixtureParityAgainstSwiftRevert() throws {
    let allCases = try loadCases()
    let describeCases = allCases.filter { ($0["payload"] as? [String: Any])?["op"] as? String == "describe" }
    let undoCases = allCases.filter { ($0["payload"] as? [String: Any])?["op"] as? String == "undo" }
    XCTAssertFalse(undoCases.isEmpty)

    func targetLine(for entry: [String: Any]) throws -> String {
      let payload = try XCTUnwrap(entry["payload"] as? [String: Any])
      let before = try XCTUnwrap(payload["before"] as? [String: Any])
      let after = try XCTUnwrap(payload["after"] as? [String: Any])
      let changeID = try XCTUnwrap(payload["changeId"] as? String)
      let beforeData = try canonicalJSON(before)
      let afterData = try canonicalJSON(after)
      for desc in describeCases {
        let dp = try XCTUnwrap(desc["payload"] as? [String: Any])
        if try canonicalJSON(try XCTUnwrap(dp["before"] as? [String: Any])) == beforeData &&
            canonicalJSON(try XCTUnwrap(dp["after"] as? [String: Any])) == afterData {
          let changes = try XCTUnwrap((desc["response"] as? [String: Any])?["changes"] as? [[String: Any]])
          if let match = changes.first(where: { $0["id"] as? String == changeID }) {
            return try formatExpectedChange(match)
          }
        }
      }
      if changeID == "source:order" {
        let beforeIDs = Set((before["ManagedSources"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String })
        let hosts = (after["ManagedSources"] as? [[String: Any]] ?? [])
          .filter { beforeIDs.contains($0["id"] as? String ?? "") }
          .map { URL(string: $0["url"] as? String ?? "")?.host ?? ($0["url"] as? String ?? "") }
          .joined(separator: " → ")
        return "~ \(String(localized: "Downloaded lists order: \(hosts)"))"
      }
      if changeID.hasPrefix("rule:add:") {
        let parts = changeID.split(separator: ":", maxSplits: 3, omittingEmptySubsequences: false).map(String.init)
        let key = parts[2]
        let rule = parts[3]
        let action: RuleAction = key.hasPrefix("Block") ? .block : key.hasPrefix("Direct") ? .direct : .proxy
        return "+ \(String(localized: "\(rule), in \(RoutingWords.action(action))"))"
      }
      if changeID.hasPrefix("source:add:") {
        let id = String(changeID.dropFirst("source:add:".count))
        let sources = after["ManagedSources"] as? [[String: Any]] ?? []
        let src = try XCTUnwrap(sources.first { $0["id"] as? String == id })
        let url = src["url"] as? String ?? ""
        let host = URL(string: url)?.host ?? url
        return "+ \(String(localized: "\(host), in \(destinationLabel(src["destination"] as? String ?? ""))"))"
      }
      if changeID.hasPrefix("source:remove:") {
        let id = String(changeID.dropFirst("source:remove:".count))
        let sources = before["ManagedSources"] as? [[String: Any]] ?? []
        let src = try XCTUnwrap(sources.first { $0["id"] as? String == id })
        let url = src["url"] as? String ?? ""
        let host = URL(string: url)?.host ?? url
        return "− \(String(localized: "\(host), from \(destinationLabel(src["destination"] as? String ?? ""))"))"
      }
      XCTFail("Unhandled undo changeId: \(changeID)")
      return ""
    }

    for entry in undoCases {
      let name = try XCTUnwrap(entry["name"] as? String)
      let payload = try XCTUnwrap(entry["payload"] as? [String: Any])
      let before = try XCTUnwrap(payload["before"] as? [String: Any])
      let after = try XCTUnwrap(payload["after"] as? [String: Any])
      let expectedProfile = try XCTUnwrap((entry["response"] as? [String: Any])?["profile"] as? [String: Any])
      let target = try targetLine(for: entry)
      let changes = RoutingChanges.describe(before, after, name: { $0 })
      let match = try XCTUnwrap(changes.first { "\($0.sign) \($0.text)" == target }, "Missing \(target) in \(name)")
      let reverted = match.revert()

      switch name {
      case "undo: duplicate rule add removes all copies cleanly":
        // Pre-cutover Swift `drop` (RoutingDraft.swift:437) removes only the first occurrence.
        XCTAssertEqual(reverted["DirectSites"] as? [String], ["domain:keep.example", "domain:new.example"], name)
      case "undo: managed source add when absent from before removes ManagedSources key":
        // Pre-cutover Swift `putBack` (RoutingDraft.swift:480) leaves an empty `ManagedSources` array.
        XCTAssertEqual((reverted["ManagedSources"] as? [[String: Any]])?.count, 0, name)
      default:
        XCTAssertEqual(try canonicalJSON(reverted), try canonicalJSON(expectedProfile), name)
      }
    }
  }

  func testNormalizeRouteOrderAndMatchPendingInvariants() throws {
    let allCases = try loadCases()
    for entry in allCases where (entry["payload"] as? [String: Any])?["op"] as? String == "normalize" {
      let name = try XCTUnwrap(entry["name"] as? String)
      let profile = try XCTUnwrap((entry["payload"] as? [String: Any])?["profile"] as? [String: Any])
      let expectedOrder = try XCTUnwrap((entry["response"] as? [String: Any])?["routeOrder"] as? [String])
      XCTAssertEqual(RoutingDraft.order(profile).map(\.rawValue), expectedOrder, name)
    }

    for entry in allCases where (entry["payload"] as? [String: Any])?["op"] as? String == "matchPending" {
      let name = try XCTUnwrap(entry["name"] as? String)
      let payload = try XCTUnwrap(entry["payload"] as? [String: Any])
      let previousCount = try XCTUnwrap(payload["previous"] as? [[String: Any]]).count
      let nextCount = try XCTUnwrap(payload["next"] as? [[String: Any]]).count
      let matches = try XCTUnwrap((entry["response"] as? [String: Any])?["matches"] as? [Any])
      XCTAssertEqual(matches.count, nextCount, name)
      var seen = Set<Int>()
      for item in matches {
        if item is NSNull { continue }
        let idx = try XCTUnwrap(item as? Int, name)
        XCTAssertTrue((0..<previousCount).contains(idx), "\(name): index \(idx) out of bounds")
        XCTAssertTrue(seen.insert(idx).inserted, "\(name): duplicate previous index \(idx)")
      }
    }
  }
}
