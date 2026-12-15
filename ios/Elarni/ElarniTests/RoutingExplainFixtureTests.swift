import XCTest
@testable import Elarni

@MainActor
final class RoutingExplainFixtureTests: XCTestCase {
  private func fixtureURL() -> URL {
    URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
      .deletingLastPathComponent().deletingLastPathComponent()
      .appendingPathComponent("native/elarni-domain/tests/fixtures/routing_explain.json")
  }

  private func action(_ value: Any?) -> RuleAction? { (value as? String).flatMap(RuleAction.init(rawValue:)) }
  private func listKind(_ value: Any?) -> RuleListKind? { (value as? String).flatMap(RuleListKind.init(rawValue:)) }

  private func expectedRule(_ d: [String: Any]) throws -> RuleView {
    let label = try XCTUnwrap(d["label"] as? [String: Any])
    let list = (d["list"] as? [String: Any]).flatMap { l -> RuleListView? in
      guard let kind = listKind(l["kind"]), let code = l["code"] as? String else { return nil }
      return RuleListView(kind: kind, code: code, count: l["count"] as? Int)
    }
    return RuleView(
      text: try XCTUnwrap(d["text"] as? String), field: try XCTUnwrap(d["field"] as? String),
      label: RuleLabel(kind: try XCTUnwrap(label["kind"] as? String), value: try XCTUnwrap(label["value"] as? String)),
      list: list, inverted: try XCTUnwrap(d["inverted"] as? Bool), plain: try XCTUnwrap(d["plain"] as? Bool))
  }

  private func expectedHost(_ d: [String: Any]) throws -> HostView {
    HostView(name: try XCTUnwrap(d["name"] as? String), address: try XCTUnwrap(d["address"] as? String), wildcard: try XCTUnwrap(d["wildcard"] as? Bool))
  }

  private func expectedOverview(_ d: [String: Any]) throws -> RoutingOverviewData {
    let eDns = try XCTUnwrap(d["dns"] as? [String: Any])
    let resolvers = try XCTUnwrap(eDns["resolvers"] as? [[String: Any]]).map { r in
      ResolverView(
        type: try XCTUnwrap(r["type"] as? String), address: try XCTUnwrap(r["address"] as? String),
        host: try XCTUnwrap(r["host"] as? String), route: action(r["route"]),
        forced: try XCTUnwrap(r["forced"] as? Bool), answers: try XCTUnwrap(r["answers"] as? String),
        sites: try XCTUnwrap(r["sites"] as? [[String: Any]]).map(expectedRule), lists: try XCTUnwrap(r["lists"] as? [String]))
    }
    let system = (eDns["system"] as? [String: Any]).flatMap { ($0["names"] as? [String]).map(DNSSystemView.init(names:)) }
    let overlaps = try (d["overlaps"] as? [[String: Any]])?.map { o in
      OverlapView(
        action: try XCTUnwrap(action(o["action"])), rule: try XCTUnwrap(o["rule"] as? String),
        sites: try XCTUnwrap(o["sites"] as? Bool), taken: try XCTUnwrap(o["taken"] as? Int), never: try XCTUnwrap(o["never"] as? Bool),
        examples: try XCTUnwrap(o["examples"] as? [[String: Any]]).map {
          OverlapExampleView(item: try XCTUnwrap($0["item"] as? String), action: try XCTUnwrap(action($0["action"])), rule: try XCTUnwrap($0["rule"] as? String))
        })
    }
    return RoutingOverviewData(
      groups: try XCTUnwrap(d["groups"] as? [[String: Any]]).map {
        RuleGroupView(action: try XCTUnwrap(action($0["action"])), rules: try XCTUnwrap($0["rules"] as? [[String: Any]]).map(expectedRule))
      },
      managed: try XCTUnwrap(d["managed"] as? [[String: Any]]).map {
        ManagedListView(action: try XCTUnwrap(action($0["action"])), url: try XCTUnwrap($0["url"] as? String))
      },
      proxyFallback: try XCTUnwrap(d["proxyFallback"] as? Bool), domainStrategy: try XCTUnwrap(d["domainStrategy"] as? String),
      networkNote: d["networkNote"] as? String,
      dns: DNSView(resolvers: resolvers, system: system, hosts: try XCTUnwrap(eDns["hosts"] as? [[String: Any]]).map(expectedHost), fakeDns: try XCTUnwrap(eDns["fakeDns"] as? Bool)),
      overlaps: overlaps)
  }

  private func assertCheck(_ name: String, _ d: [String: Any], _ actual: RoutingCheckData) throws {
    let target: RoutingCheckData.Target? = try (d["target"] as? [String: Any]).map { t in
      if let host = t["name"] as? String { return .name(host) }
      return .address(try XCTUnwrap(t["address"] as? String, name))
    }
    let hit = try (d["hit"] as? [String: Any]).map { RuleHit(action: try XCTUnwrap(action($0["action"])), rule: try XCTUnwrap($0["rule"] as? String)) }
    let also = try XCTUnwrap(d["alsoMatch"] as? [[String: Any]]).map { RuleHit(action: try XCTUnwrap(action($0["action"])), rule: try XCTUnwrap($0["rule"] as? String)) }
    let dns = try (d["dns"] as? [String: Any]).map {
      DNSCheckView(
        fixed: try ($0["fixed"] as? [String: Any]).map(expectedHost), system: $0["system"] as? String,
        fake: try XCTUnwrap($0["fake"] as? Bool), resolvers: try XCTUnwrap($0["resolvers"] as? [Int]), uncertain: try XCTUnwrap($0["uncertain"] as? Bool))
    }
    XCTAssertEqual(actual.target, target, name)
    XCTAssertEqual(actual.outsideVpn, d["outsideVpn"] as? Bool, name)
    XCTAssertEqual(actual.action, action(d["action"]), name)
    XCTAssertEqual(actual.hit, hit, name)
    XCTAssertEqual(actual.alsoMatch, also, name)
    XCTAssertEqual(actual.unchecked, d["unchecked"] as? [String], name)
    XCTAssertEqual(actual.note, d["note"] as? String, name)
    XCTAssertEqual(actual.uncertain, d["uncertain"] as? Bool, name)
    XCTAssertEqual(actual.dns, dns, name)
  }

  private func expectedLists(_ d: [String: Any]) throws -> RoutingListsData {
    func items(_ key: String) throws -> [RuleListItem]? {
      try (d[key] as? [[String: Any]])?.map {
        let label = try XCTUnwrap($0["label"] as? [String: Any])
        return RuleListItem(rule: try XCTUnwrap($0["rule"] as? String), code: try XCTUnwrap($0["code"] as? String),
          label: RuleLabel(kind: try XCTUnwrap(label["kind"] as? String), value: try XCTUnwrap(label["value"] as? String)), count: try XCTUnwrap($0["count"] as? Int))
      }
    }
    return RoutingListsData(sites: try items("sites"), networks: try items("networks"))
  }

  private func assertMeaning(_ name: String, _ d: [String: Any], _ actual: RuleMeaning) {
    let form = d["form"] as? String ?? ""
    let actualStrings: [String?] = [actual.form, actual.url, actual.matchMode, actual.kind?.rawValue, actual.code, actual.state, actual.file,
      actual.network, actual.address, actual.pattern, actual.tld, actual.domain, actual.name, actual.keyword, actual.value, actual.text, actual.suggestion]
    let expectedStrings: [String?] = ["form", "url", "matchMode", "kind", "code", "state", "file",
      "network", "address", "pattern", "tld", "domain", "name", "keyword", "value", "text", "suggestion"].map { d[$0] as? String }
    XCTAssertEqual(actualStrings, expectedStrings, name)
    XCTAssertEqual(actual.inverted, d["inverted"] as? Bool, name)
    XCTAssertEqual(actual.count, d["count"] as? Int, name)
    XCTAssertEqual(actual.examples, d["examples"] as? [String], name)
    XCTAssertEqual(actual.valid, d["valid"] as? Bool, name)
    let isNet = ["notNetwork", "network", "address"].contains(form) || (["list", "extFile"].contains(form) && d["kind"] as? String == "networks")
    XCTAssertEqual(actual.isNetwork, isNet, "\(name) isNetwork")
    XCTAssertEqual(actual.invalidAddress, ["address", "network", "notNetwork"].contains(form) && (d["valid"] as? Bool) == false, "\(name) invalidAddress")
  }

  func testReplaysAllGoldenFixtureCasesAcrossAllFiveOperations() throws {
    let root = try XCTUnwrap(try JSONSerialization.jsonObject(with: try Data(contentsOf: fixtureURL())) as? [String: Any])
    let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
    XCTAssertFalse(cases.isEmpty)

    var counts: [String: Int] = [:]
    var describeForms = Set<String>()
    for item in cases {
      let name = try XCTUnwrap(item["name"] as? String)
      let op = try XCTUnwrap(item["operation"] as? String)
      let resp = try XCTUnwrap(item["response"] as? [String: Any])
      let data = try JSONSerialization.data(withJSONObject: resp)
      counts[op, default: 0] += 1
      switch op {
      case "routingOverview": XCTAssertEqual(try RoutingExplain.decode(data, as: RoutingOverviewData.self), try expectedOverview(resp), name)
      case "routingCheck": try assertCheck(name, resp, try RoutingExplain.decode(data, as: RoutingCheckData.self))
      case "routingLists": XCTAssertEqual(try RoutingExplain.decode(data, as: RoutingListsData.self), try expectedLists(resp), name)
      case "routingEntries":
        let expected = RoutingEntriesData(unread: resp["unread"] as? Bool, kind: listKind(resp["kind"]), code: resp["code"] as? String,
          inverted: resp["inverted"] as? Bool, missing: resp["missing"] as? Bool, count: resp["count"] as? Int, examples: resp["examples"] as? [String])
        XCTAssertEqual(try RoutingExplain.decode(data, as: RoutingEntriesData.self), expected, name)
      case "routingDescribe":
        let decoded: RuleMeaning = try RoutingExplain.decode(data)
        describeForms.insert(decoded.form)
        assertMeaning(name, resp, decoded)
      default: XCTFail("Unknown operation \(op) in \(name)")
      }
    }

    let expectedOps: Set<String> = ["routingOverview", "routingCheck", "routingLists", "routingEntries", "routingDescribe"]
    XCTAssertEqual(Set(counts.keys), expectedOps)
    for op in expectedOps { XCTAssertGreaterThan(counts[op] ?? 0, 0, op) }
    XCTAssertEqual(counts.values.reduce(0, +), cases.count)
    XCTAssertEqual(describeForms, ["managedList", "list", "extFile", "notNetwork", "network", "address", "regexp", "tld", "domain", "full", "keyword", "dotless", "plain"])
  }

  func testMissingRequiredFieldsAndUnknownEnumsFailOrDegradeAsDesigned() throws {
    func assertFail<T: Decodable>(_ json: String, as type: T.Type, _ label: String) {
      XCTAssertThrowsError(try RoutingExplain.decode(Data(json.utf8), as: type), label) { XCTAssertEqual($0 as? RoutingExplain.Failure, .failed, label) }
    }
    assertFail("not-json", as: RoutingOverviewData.self, "malformed json")
    assertFail("{}", as: RoutingOverviewData.self, "overview missing fields")
    assertFail(#"{"outsideVpn":false,"target":{}}"#, as: RoutingCheckData.self, "empty target")
    assertFail("{}", as: RoutingCheckData.self, "check missing outsideVpn")
    assertFail(#"{"sites":[{"rule":"geosite:a"}]}"#, as: RoutingListsData.self, "list item missing fields")
    assertFail("{}", as: RuleMeaning.self, "meaning missing form")
    assertFail(#"{"outsideVpn":false,"action":"future"}"#, as: RoutingCheckData.self, "unknown RuleAction")
    assertFail(#"{"kind":"future","code":"a"}"#, as: RoutingEntriesData.self, "unknown RuleListKind in entries")
    assertFail(#"{"form":"list","kind":"future","code":"a"}"#, as: RuleMeaning.self, "unknown RuleListKind in meaning")
    assertFail(#"{"schemaVersion":1,"sources":[{"id":"rules","certainty":"future"}]}"#, as: DirectSourcesData.self, "unknown certainty")
    assertFail(#"{"schemaVersion":2,"sources":[]}"#, as: DirectSourcesData.self, "unsupported schemaVersion")

    let filtered: DirectSourcesData = try RoutingExplain.decode(Data(#"{"schemaVersion":1,"sources":[{"id":"futureSource","certainty":"certain"},{"id":"rules","certainty":"possible"}]}"#.utf8))
    XCTAssertEqual(filtered.sources, [DirectSource(id: .rules, certainty: .possible)])
    let futureMeaning: RuleMeaning = try RoutingExplain.decode(Data(#"{"form":"futureForm","text":"fallback"}"#.utf8))
    XCTAssertEqual(futureMeaning.form, "futureForm")
    XCTAssertFalse(futureMeaning.isNetwork || futureMeaning.invalidAddress)
    XCTAssertTrue(RoutingWords.meaning(futureMeaning).contains("fallback"))
    let minimalCheck: RoutingCheckData = try RoutingExplain.decode(Data(#"{"outsideVpn":false}"#.utf8))
    XCTAssertNil(minimalCheck.target)
    XCTAssertTrue(minimalCheck.alsoMatch.isEmpty && minimalCheck.unchecked.isEmpty && !minimalCheck.uncertain)
  }

  func testRefusedInputMalformedPayloadAndCancelledTaskContracts() async throws {
    XCTAssertThrowsError(try RoutingExplain.request("routingOverview", payload: ["profile": "{bad"])) { XCTAssertEqual($0 as? RoutingExplain.Failure, .invalidRouting) }
    XCTAssertThrowsError(try RoutingExplain.request("routingEntries", payload: ["rule": "domain:ru"])) { XCTAssertEqual($0 as? RoutingExplain.Failure, .notAList) }
    XCTAssertThrowsError(try RoutingExplain.request("routingCheck", payload: ["profile": "{}"])) { XCTAssertEqual($0 as? RoutingExplain.Failure, .failed) }
    let nonList = try await RoutingExplain.entries(rule: "domain:ru", files: RoutingFiles())
    XCTAssertNil(nonList)

    let validProfile = #"{"RouteOrder":"block-direct-proxy","DirectSites":["domain:ru"]}"#
    let cancelDirect = Task { @MainActor in
      XCTAssertTrue(Task.isCancelled)
      _ = try await RoutingExplain.describe(rule: "domain:ru", files: RoutingFiles())
    }
    cancelDirect.cancel()
    do { try await cancelDirect.value; XCTFail("Expected CancellationError") } catch is CancellationError {}

    let cache = RoutingExplainCache()
    let key = RoutingExplainCache.OverviewKey(profile: validProfile, files: RoutingFiles(), udp: true)
    let cancelLoad = Task { @MainActor in XCTAssertTrue(Task.isCancelled); await cache.load(key) }
    cancelLoad.cancel()
    await cancelLoad.value
    XCTAssertNil(cache.overview(key), "Cancelled load must clear .loading and leave no entry")
    XCTAssertFalse(cache.counts.keys.contains(validProfile))

    let cancelCounts = Task { @MainActor in XCTAssertTrue(Task.isCancelled); await cache.loadCounts([validProfile]) }
    cancelCounts.cancel()
    await cancelCounts.value
    XCTAssertFalse(cache.counts.keys.contains(validProfile))

    await cache.load(key)
    XCTAssertEqual(cache.overview(key)?.data?.ruleCount, 1)
    XCTAssertEqual(cache.counts[validProfile], 1)
  }
}
