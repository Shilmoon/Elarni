import XCTest
@testable import Elarni

/// The rules editor's draft: where its edits put each rule, what Save writes, and the change list with its undo.
/// Desktop reference: test/routing_rules_editor_test.dart (describeChanges). Local data only.
@MainActor
final class RoutingDraftTests: XCTestCase {
  private let base: [String: Any] = [
    "Name": "Draft", "RouteOrder": "block-direct-proxy", "GlobalProxy": "true",
    "BlockSites": ["geosite:category-ads-all"], "DirectSites": ["domain:ru", "full:intranet.example"], "DirectIp": ["192.0.2.0/24"],
    "ProxySites": ["geosite:youtube"], "RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1", "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8",
    // A provider's own keys: the editor must keep them as they are.
    "GeositeHash": "abc123", "UseTags": ["one", "two"], "Extra": ["nested": 1],
  ]

  private func json(_ object: [String: Any]) throws -> String {
    String(decoding: try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]), as: UTF8.self)
  }

  func testAMovedRuleKeepsItsKindAndLeavesItsGroup() throws {
    var draft = RoutingDraft(object: base)
    draft.move("domain:ru", from: .direct, to: .proxy)
    draft.move("192.0.2.0/24", from: .direct, to: .proxy)
    XCTAssertEqual(draft.lines("ProxySites"), ["geosite:youtube", "domain:ru"])
    XCTAssertEqual(draft.lines("ProxyIp"), ["192.0.2.0/24"])
    XCTAssertEqual(draft.lines("DirectSites"), ["full:intranet.example"])
    XCTAssertEqual(draft.lines("DirectIp"), [])
    // A rule the target group has already is not added twice.
    draft.add("geosite:youtube", to: .block, network: false)
    draft.move("geosite:youtube", from: .block, to: .proxy)
    XCTAssertEqual(draft.lines("ProxySites"), ["geosite:youtube", "domain:ru"])
    XCTAssertEqual(draft.lines("BlockSites"), ["geosite:category-ads-all"])
  }

  func testMovingAGroupRewritesRouteOrder() {
    var draft = RoutingDraft(object: base)
    XCTAssertEqual(draft.order, [.block, .direct, .proxy])
    draft.shift(.proxy, by: -1)
    XCTAssertEqual(draft["RouteOrder"] as? String, "block-proxy-direct")
    draft.shift(.block, by: -1)
    XCTAssertEqual(draft.order, [.block, .proxy, .direct], "the first group moved up")
    draft.shift(.block, by: 1)
    XCTAssertEqual(draft["RouteOrder"] as? String, "proxy-block-direct")
    // A profile without a readable order shows the decoder's default and saves the moved one.
    var other = RoutingDraft(object: ["RouteOrder": "nonsense"])
    XCTAssertEqual(other.order, [.block, .proxy, .direct])
    other.shift(.direct, by: -1)
    XCTAssertEqual(other["RouteOrder"] as? String, "block-direct-proxy")
  }

  func testEditAsTextRoundTrips() throws {
    var draft = RoutingDraft(object: base)
    let sites = draft.text(.direct, network: false), ips = draft.text(.direct, network: true)
    XCTAssertEqual(sites, "domain:ru\nfull:intranet.example")
    draft.setText(.direct, network: false, sites)
    draft.setText(.direct, network: true, ips)
    XCTAssertTrue(RoutingChanges.describe(RoutingDraft(object: base).composed(), draft.composed(), name: { $0 }).isEmpty, "text written back unchanged is no change")
    // Blank lines and repeats go; the order stays.
    draft.setText(.direct, network: false, "  domain:ru \n\nexample.org\ndomain:ru\n")
    XCTAssertEqual(draft.lines("DirectSites"), ["domain:ru", "example.org"])
    XCTAssertEqual(draft.rules(.direct), ["domain:ru", "example.org", "192.0.2.0/24"])
  }

  func testEachChangeIsListedAndUndoneAlone() throws {
    let before = RoutingDraft(object: base).composed()
    var draft = RoutingDraft(object: base)
    draft.add("domain:example.org", to: .direct, network: false)
    draft.remove("geosite:category-ads-all", from: .block)
    draft.move("geosite:youtube", from: .proxy, to: .direct)
    draft.shift(.proxy, by: -1)
    draft.proxyFallback = false
    draft["Name"] = "Renamed"
    draft.addSource(url: "https://lists.example/ads.txt", destination: "block")
    let changes = RoutingChanges.describe(before, draft.composed(), name: { $0 })
    XCTAssertEqual(changes.map { "\($0.sign) \($0.text)" }, [
      "+ domain:example.org, in Direct",
      "→ geosite:youtube: Proxy to Direct",
      "− geosite:category-ads-all, from Block",
      "+ lists.example, in Block",
      "~ Order: Block → Proxy → Direct",
      "~ Everything else: Connect directly",
      "~ Profile name changed",
    ])
    for change in changes {
      var undone = RoutingDraft(object: [:])
      undone.load(change.revert())
      let left = RoutingChanges.describe(before, undone.composed(), name: { $0 }).map { "\($0.sign) \($0.text)" }
      XCTAssertEqual(left, changes.filter { $0.id != change.id }.map { "\($0.sign) \($0.text)" }, "undoing \(change.text) undid something else")
    }
    // The move undone puts the rule back where it was.
    var moved = RoutingDraft(object: [:])
    moved.load(changes[1].revert())
    XCTAssertEqual(moved.lines("ProxySites"), ["geosite:youtube"])
    XCTAssertEqual(moved.lines("DirectSites"), ["domain:ru", "full:intranet.example", "domain:example.org"])
  }

  func testUnknownKeysAreSavedAsTheyCame() throws {
    var draft = RoutingDraft(object: base)
    draft.add("example.net", to: .proxy, network: false)
    draft.hosts.append(DNSHostDraft(host: "router.lan", address: "192.168.1.1"))
    let saved = try draft.validated()
    XCTAssertEqual(saved["GeositeHash"] as? String, "abc123")
    XCTAssertEqual(saved["UseTags"] as? [String], ["one", "two"])
    XCTAssertEqual(saved["Extra"] as? [String: Int], ["nested": 1])
    XCTAssertEqual(saved["DnsHosts"] as? [String: String], ["router.lan": "192.168.1.1"])
    // A host without an address is refused, as before.
    draft.hosts.append(DNSHostDraft(host: "nas.lan", address: ""))
    XCTAssertThrowsError(try draft.validated())
  }

  func testAProfileOpenedAndUntouchedHasNoChanges() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("routing-draft-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: directory) }
    let routing = try RoutingStore(directory: directory)
    try routing.importProvider(#"{"Name":"Legacy","RemoteDNSType":"DoU","RemoteDns":"8.8.8.8","DomesticDNSType":"DoU","DomesticDNSIP":"1.1.1.1","FakeDns":"true"}"#,
      subscriptionID: "fixture")
    let profile = RoutingProfile(raw: try XCTUnwrap((routing.snapshot()["profiles"] as? [[String: Any]])?.first))
    let draft = RoutingDraft(profile)
    XCTAssertTrue(RoutingChanges.describe(draft.composed(), draft.composed(), name: { $0 }).isEmpty)
    XCTAssertTrue(draft.flag("FakeDNS"))
    XCTAssertTrue(draft.flag("UseChunkFiles"), "a profile without the key is reduced, as the decoder reads it")
    XCTAssertTrue(draft.proxyFallback, "a profile without GlobalProxy sends the rest to the server")
    XCTAssertTrue(RoutingChanges.same("true", true), "a flag written either way is the same")
  }

  /// The same edits made through the previous editor's bindings and save, and through the draft, save the same profile.
  func testSaveWritesWhatThePreviousEditorWrote() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("routing-draft-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: directory) }
    let routing = try RoutingStore(directory: directory)
    var provider = base
    // A legacy resolver key, which the previous editor showed under the current one.
    provider.removeValue(forKey: "RemoteDNSIP"); provider["RemoteDns"] = "9.9.9.9"; provider["DnsHosts"] = ["router.lan": "192.168.1.1"]
    try routing.importProvider(try json(provider), subscriptionID: "fixture")
    let profile = RoutingProfile(raw: try XCTUnwrap((routing.snapshot()["profiles"] as? [[String: Any]])?.first))

    // The previous editor: `value` edited by its bindings, then save().
    var value = RoutingDraft.draft(profile)
    var explicitDNS = value["DomesticDNSDomains"] is [String]
    var hosts = (value["DnsHosts"] as? [String: String] ?? [:]).sorted { $0.key < $1.key }.map { ($0.key, $0.value) }
    value["Name"] = "Edited"
    value["DirectSites"] = lines(((value["DirectSites"] as? [String]) ?? []).joined(separator: "\n") + "\nexample.org\n")
    value["ProxyIp"] = lines("203.0.113.0/24")
    value["GlobalProxy"] = false
    value["FakeDNS"] = true
    value["UseChunkFiles"] = false
    value["DomesticDNSType"] = "DoH"; value["DomesticDNSDomain"] = "https://dns.example/dns-query"
    explicitDNS = true; value["DomesticDNSDomains"] = lines("domain:ru\ngeosite:category-ru")
    hosts.append(("nas.lan", "192.168.1.2"))
    value["ManagedSources"] = [["id": "fixed", "url": "https://lists.example/ads.txt", "destination": "block", "matchMode": "subdomains"]]
    var saved = value
    saved["DnsHosts"] = Dictionary(uniqueKeysWithValues: hosts)
    for alias in ["FakeDns", "RemoteDNSIp", "DomesticDNSIp", "RemoteDns", "DomesticDns"] { saved.removeValue(forKey: alias) }
    if !explicitDNS { saved.removeValue(forKey: "DomesticDNSDomains") }

    // The new editor: the same edits through the draft.
    var draft = RoutingDraft(profile)
    draft["Name"] = "Edited"
    draft.add("example.org", to: .direct, network: false)
    draft.add("203.0.113.0/24", to: .proxy, network: true)
    draft.proxyFallback = false
    draft["FakeDNS"] = true
    draft["UseChunkFiles"] = false
    draft["DomesticDNSType"] = "DoH"; draft["DomesticDNSDomain"] = "https://dns.example/dns-query"
    draft.explicitDNS = true; draft.write("DomesticDNSDomains", ["domain:ru", "geosite:category-ru"])
    draft.hosts.append(DNSHostDraft(host: "nas.lan", address: "192.168.1.2"))
    draft.addSource(url: "https://lists.example/ads.txt", destination: "block")
    draft.sources[0]["id"] = "fixed"

    XCTAssertEqual(try json(draft.validated()), try json(saved))
  }

  func testLargeRuleListsDiffInLinearTime() {
    let count = 10_000
    let beforeDirect = (0..<count).map { "domain:s\($0).example" }
    let afterDirect = Array(beforeDirect.prefix(count - 2)) + ["domain:added.example"]
    let before: [String: Any] = ["RouteOrder": "block-direct-proxy", "DirectSites": beforeDirect, "ProxySites": ["domain:keep.example"]]
    let after: [String: Any] = ["RouteOrder": "block-direct-proxy", "DirectSites": afterDirect, "ProxySites": ["domain:keep.example", beforeDirect[count - 2]]]
    let start = Date()
    let changes = RoutingChanges.describe(before, after, name: { $0 })
    let elapsed = Date().timeIntervalSince(start)
    XCTAssertEqual(changes.map { "\($0.sign) \($0.text)" }, [
      "+ domain:added.example, in Direct",
      "→ domain:s\(count - 2).example: Direct to Proxy",
      "− domain:s\(count - 1).example, from Direct",
    ])
    XCTAssertLessThan(elapsed, 2.0, "O(N) diff took \(elapsed)s")
  }

  func testExplicitDNSWithoutDomainsWritesEmptyList() throws {
    var draft = RoutingDraft(object: base)
    let before = draft.composed()
    XCTAssertFalse(draft.explicitDNS)
    XCTAssertNil(before["DomesticDNSDomains"])

    draft.explicitDNS = true
    let composed = draft.composed()
    XCTAssertEqual(composed["DomesticDNSDomains"] as? [String], [], "explicit mode without domains must persist an empty list")

    var reloaded = RoutingDraft(object: composed)
    XCTAssertTrue(reloaded.explicitDNS)
    XCTAssertEqual(reloaded.lines("DomesticDNSDomains"), [])

    let changes = RoutingChanges.describe(before, composed, name: { $0 })
    XCTAssertEqual(changes.count, 1)
    reloaded.load(changes[0].revert())
    XCTAssertFalse(reloaded.explicitDNS)
    XCTAssertNil(reloaded.composed()["DomesticDNSDomains"])

    draft.explicitDNS = false
    XCTAssertNil(draft.composed()["DomesticDNSDomains"])
  }

  func testReorderingManagedSourcesDescribesAndUndoesOrderIndependently() throws {
    var initial = base
    initial["ManagedSources"] = [
      ["id": "a", "url": "https://first.example/list.txt", "destination": "block", "matchMode": "subdomains"],
      ["id": "b", "url": "https://second.example/list.txt", "destination": "direct", "matchMode": "exact"],
      ["id": "c", "url": "https://third.example/list.txt", "destination": "proxy", "matchMode": "subdomains"],
    ]
    let before = RoutingDraft(object: initial).composed()
    var draft = RoutingDraft(object: initial)

    // Out-of-bounds or no-op moves leave order intact.
    draft.moveSource(from: 0, to: -1)
    draft.moveSource(from: 2, to: 3)
    draft.moveSource(from: 1, to: 1)
    XCTAssertEqual(draft.sources.compactMap { $0["id"] as? String }, ["a", "b", "c"])
    XCTAssertTrue(RoutingChanges.describe(before, draft.composed(), name: { $0 }).isEmpty)

    // Move "c" to the top and also edit "a" + add a new source "d".
    draft.moveSource(from: 2, to: 0)
    XCTAssertEqual(draft.sources.compactMap { $0["id"] as? String }, ["c", "a", "b"])
    draft.sources[1]["matchMode"] = "exact"
    draft.addSource(url: "https://fourth.example/list.txt", destination: "block")
    let changes = RoutingChanges.describe(before, draft.composed(), name: { $0 })
    XCTAssertEqual(changes.map { "\($0.sign) \($0.text)" }, [
      "~ first.example changed",
      "+ fourth.example, in Block",
      "~ Downloaded lists order: third.example → first.example → second.example",
    ])

    // Undoing each change individually leaves all other changes intact.
    for change in changes {
      var undone = RoutingDraft(object: [:])
      undone.load(change.revert())
      let remaining = RoutingChanges.describe(before, undone.composed(), name: { $0 }).map { "\($0.sign) \($0.text)" }
      XCTAssertEqual(remaining, changes.filter { $0.id != change.id }.map { "\($0.sign) \($0.text)" }, "undoing \(change.text) affected other changes")
    }

    // Undoing just the reorder restores [a, b, c] order while keeping a's edit and d.
    var orderUndone = RoutingDraft(object: [:])
    orderUndone.load(changes[2].revert())
    XCTAssertEqual(orderUndone.sources.prefix(3).compactMap { $0["id"] as? String }, ["a", "b", "c"])
    XCTAssertEqual(orderUndone.sources[0]["matchMode"] as? String, "exact")
    XCTAssertEqual(orderUndone.sources.count, 4)
  }

  func testDuplicatedProfileDraftKeepsCopyName() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("routing-dup-draft-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: directory) }
    let routing = try RoutingStore(directory: directory)
    try routing.importProvider(#"{"Name":"Provider rules","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#,
      subscriptionID: "fixture")
    let id = try XCTUnwrap((routing.snapshot()["assignments"] as? [String: String])?["fixture"])
    let duplicated = try routing.duplicate(id: id)
    let copyID = try XCTUnwrap(duplicated["duplicatedId"] as? String)
    let rawCopy = try XCTUnwrap((duplicated["profiles"] as? [[String: Any]])?.first { $0["id"] as? String == copyID })
    let profile = RoutingProfile(raw: rawCopy)
    XCTAssertEqual(profile.name, "Provider rules Copy")
    let draft = RoutingDraft(profile)
    XCTAssertEqual(draft.string("Name"), "Provider rules Copy")
    let saved = try draft.validated()
    XCTAssertEqual(saved["Name"] as? String, "Provider rules Copy")
  }
}
