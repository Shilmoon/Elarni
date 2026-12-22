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
    // Decoder flags compare equal across Bool vs String, while unknown provider keys do not.
    XCTAssertTrue(RoutingChanges.describe(["GlobalProxy": true, "FakeDNS": false, "UseChunkFiles": true],
      ["GlobalProxy": "true", "FakeDNS": "false", "UseChunkFiles": "true"], name: { $0 }).isEmpty)
    let unknownDiff = RoutingChanges.describe(["CustomFlag": "true"], ["CustomFlag": true], name: { $0 })
    XCTAssertEqual(unknownDiff.map { "\($0.sign) \($0.text)" }, ["~ CustomFlag changed"])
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
    value["FakeDNS"] = "true"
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
    draft.setDNSType(1, "DoH"); draft.setDNSField(1, \.url, "https://dns.example/dns-query")
    draft.setDNSScope(1, true); draft.setDNSSites(1, ["domain:ru", "geosite:category-ru"])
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
    XCTAssertTrue(draft.dnsRows[1].general)
    XCTAssertNil(before["DomesticDNSDomains"])

    draft.setDNSScope(1, true)
    let composed = draft.composed()
    XCTAssertEqual(composed["DomesticDNSDomains"] as? [String], [], "explicit mode without domains must persist an empty list")

    var reloaded = RoutingDraft(object: composed)
    XCTAssertEqual(reloaded.dnsRows[1].domains, [])

    let changes = RoutingChanges.describe(before, composed, name: { $0 })
    XCTAssertEqual(changes.count, 1)
    reloaded.load(changes[0].revert())
    XCTAssertTrue(reloaded.dnsRows[1].general)
    XCTAssertNil(reloaded.composed()["DomesticDNSDomains"])

    draft.setDNSScope(1, false)
    XCTAssertNil(draft.composed()["DomesticDNSDomains"])
  }

  /// Live Rust FFI round-trips and list placement via `DNSDomain.draft` and `DNSDomain.compose`.
  func testDNSDomainRoundTripAndPlaceLists() throws {
    func dnsList(_ id: String) -> [String: Any] { ["id": id, "url": "https://lists.example/\(id).txt", "destination": "dns", "matchMode": "subdomains"] }
    func roundTrip(_ profile: [String: Any], _ edit: (inout [DNSRow], inout [String]?) -> Void = { _, _ in }) throws -> [String: Any] {
      let draft = try DNSDomain.draft(profile: profile)
      var rows = draft.rows
      var system = draft.system
      edit(&rows, &system)
      let composed = try DNSDomain.compose(
        original: profile,
        rows: rows,
        system: system,
        domesticDomainsAbsent: draft.domesticDomainsAbsent,
        implicitOwnerID: draft.implicitOwnerID,
        unsupported: draft.unsupported
      )
      XCTAssertTrue(composed.ok, "unexpected issues: \(composed.issues)")
      var copy = profile
      DNSDomain.applyPatch(&copy, set: composed.set, remove: composed.remove)
      return copy
    }
    let legacy: [String: Any] = ["RemoteDNSType": "DoH", "RemoteDNSDomain": "https://resolver.example/dns-query", "RemoteDNSIP": "192.0.2.53",
                                 "DomesticDNSType": "DoU", "DomesticDNSDomain": "", "DomesticDNSIP": "198.51.100.53"]
    XCTAssertEqual(try json(try roundTrip(legacy)), try json(legacy))
    for domains in [[], ["domain:example.cn"]] {
      let profile = legacy.merging(["DomesticDNSDomains": domains]) { $1 }
      XCTAssertEqual(try json(try roundTrip(profile)), try json(profile))
    }
    // DNS lists and no DomesticDNSDomains: raw rows stay general, placedRows gives the second the lists, saved as it came.
    let implicit = legacy.merging(["ManagedSources": [dnsList("a"), dnsList("b")]]) { $1 }
    let read = try DNSDomain.draft(profile: implicit)
    XCTAssertTrue(read.rows[1].general)
    XCTAssertEqual(read.placedRows[1].domains, [])
    XCTAssertEqual(read.placedRows[1].lists, ["a", "b"])
    let withoutLists = try DNSDomain.compose(
      original: implicit,
      rows: read.rows,
      system: read.system,
      managedListIDs: [],
      domesticDomainsAbsent: read.domesticDomainsAbsent,
      implicitOwnerID: read.implicitOwnerID
    )
    XCTAssertTrue(withoutLists.placedRows[1].general)
    XCTAssertEqual(try json(try roundTrip(implicit)), try json(implicit))
    // A third resolver: DnsLookups, and a pair for older readers.
    let third = try roundTrip(legacy.merging(["DomesticDNSDomains": ["domain:example.cn"]]) { $1 }) { rows, _ in
      rows.append(DNSRow(id: "r2", type: "DoU", ip: "203.0.113.53", domains: ["full:corp.example"]))
    }
    let resolvers = try XCTUnwrap((third["DnsLookups"] as? [String: Any])?["Resolvers"] as? [[String: Any]])
    XCTAssertEqual(try json(["Resolvers": resolvers]), try json(["Resolvers": [
      ["Type": "DoH", "Url": "https://resolver.example/dns-query", "IP": "192.0.2.53"],
      ["Type": "DoU", "IP": "198.51.100.53", "Domains": ["domain:example.cn"]],
      ["Type": "DoU", "IP": "203.0.113.53", "Domains": ["full:corp.example"]],
    ]]))
    XCTAssertEqual(third["RemoteDNSDomain"] as? String, "https://resolver.example/dns-query")
    XCTAssertEqual(third["DomesticDNSDomains"] as? [String], [])
    // System DNS off again: back to Remote and Domestic.
    let system = try roundTrip(legacy) { _, sys in sys = ["*.internal.lan"] }
    XCTAssertEqual((system["DnsLookups"] as? [String: Any])?["SystemDomains"] as? [String], ["*.internal.lan"])
    let back = try roundTrip(system) { _, sys in sys = nil }
    XCTAssertNil(back["DnsLookups"]); XCTAssertNil(back["DomesticDNSDomains"])
    // An unknown version marks unsupported=true and refuses compose instead of overwriting.
    let v2Profile = legacy.merging(["DnsLookups": ["Version": 2, "Resolvers": [["Type": "DoU", "IP": "192.0.2.1"]]]]) { $1 }
    let v2Draft = try DNSDomain.draft(profile: v2Profile)
    XCTAssertTrue(v2Draft.unsupported)
    XCTAssertEqual(v2Draft.rows.map(\.ip), ["192.0.2.53", "198.51.100.53"])
    let v2Composed = try DNSDomain.compose(original: v2Profile, rows: v2Draft.rows, system: v2Draft.system, unsupported: v2Draft.unsupported)
    XCTAssertFalse(v2Composed.ok)
    XCTAssertEqual(v2Composed.issues.map(\.code), ["unsupportedDnsLookups"])
    // Lists gone, named twice or on a general resolver are dropped; one nobody names goes to the first scoped resolver.
    let placed = try DNSDomain.draft(profile: legacy.merging(["ManagedSources": [dnsList("a"), dnsList("b")], "DnsLookups": ["Version": 1, "Resolvers": [
      ["Type": "DoU", "IP": "192.0.2.1", "Lists": ["a"]],
      ["Type": "DoU", "IP": "192.0.2.2", "Domains": [String](), "Lists": ["gone", "b", "b"]],
      ["Type": "DoU", "IP": "192.0.2.3", "Domains": [String]()],
    ]]]) { $1 }).placedRows
    XCTAssertEqual(placed.map(\.lists), [[], ["b", "a"], []])
  }

  func testAddSystemNamesDeduplicatesAndRejectsInvalidWithoutMutating() throws {
    var draft = RoutingDraft(object: base)
    draft.system = ["*.internal.lan"]
    XCTAssertNil(draft.addSystemNames("  nas.home.arpa, *.Internal.LAN., _srv.example, пример.рф, ПРИМЕР.РФ.  "))
    XCTAssertEqual(draft.system, ["*.internal.lan", "nas.home.arpa", "_srv.example", "пример.рф"])
    // Whitespace / comma-only input is a no-op.
    XCTAssertNil(draft.addSystemNames(" ,  "))
    XCTAssertEqual(draft.system, ["*.internal.lan", "nas.home.arpa", "_srv.example", "пример.рф"])
    // Invalid tokens return a localized error and never mutate draft.system.
    for bad in ["*", "*.", "**.lan", "a.*.lan", "internal.*", "*internal.lan", "192.0.2.1", "::1", "2001:db8::1",
                "a..lan", "-a.lan", "a-.lan", "host:53", "a/b", "123.456", "bad!.lan"] {
      let error = draft.addSystemNames("good.lan, \(bad)")
      XCTAssertNotNil(error, "expected rejection for \(bad)")
      XCTAssertEqual(draft.system, ["*.internal.lan", "nas.home.arpa", "_srv.example", "пример.рф"], bad)
    }
    // Over-limit rejection does not mutate draft.system.
    draft.system = (0..<RoutingDraft.maxSystemDNSNames).map { "s\($0).lan" }
    XCTAssertEqual(draft.addSystemNames("overflow.lan"), String(localized: "System DNS takes at most \(RoutingDraft.maxSystemDNSNames) names."))
    XCTAssertEqual(draft.system?.count, RoutingDraft.maxSystemDNSNames)
    // Duplicate against existing at exact max still succeeds without exceeding limit.
    XCTAssertNil(draft.addSystemNames("S0.LAN."))
    XCTAssertEqual(draft.system?.count, RoutingDraft.maxSystemDNSNames)
    // Valid System DNS add still succeeds while another resolver's IP is temporarily empty.
    draft.system = ["nas.home.arpa"]
    draft.setDNSField(1, \.ip, "")
    XCTAssertNil(draft.addSystemNames("git.internal.lan"))
    XCTAssertEqual(draft.system, ["nas.home.arpa", "git.internal.lan"])
  }

  func testUnsupportedDNSLookupsPreservedAndRejectedOnSave() throws {
    let v2Lookups: [String: Any] = ["Version": 2, "Resolvers": [["Type": "DoU", "IP": "192.0.2.1"]]]
    let initial = base.merging(["DnsLookups": v2Lookups]) { $1 }
    var draft = RoutingDraft(object: initial)
    XCTAssertTrue(draft.isDNSUnsupported)
    XCTAssertNotNil(draft.dnsUnsupportedProblem)
    XCTAssertNotNil(draft.dnsProblem)
    // composed() must preserve DnsLookups v2 untouched rather than overwriting it.
    let preview = draft.composed()
    XCTAssertEqual(preview["DnsLookups"] as? NSDictionary, v2Lookups as NSDictionary)
    // validated() must refuse Save with IOSAppError.invalidDNS.
    XCTAssertThrowsError(try draft.validated()) { error in
      XCTAssertEqual(error as? IOSAppError, .invalidDNS(draft.dnsProblem ?? ""))
    }
    // addSystemNames must also refuse without mutating draft.system.
    draft.system = []
    XCTAssertNotNil(draft.addSystemNames("nas.home.arpa"))
    XCTAssertEqual(draft.system, [])
  }

  func testStashAndPendingFollowIdentityAcrossReorderAndUndo() {
    var draft = RoutingDraft(object: base)
    draft.setDNSScope(1, true)
    draft.setDNSSites(1, ["domain:corp.example"])
    draft.setDNSField(1, \.pending, "draft.corp.example")
    // Toggle off so domains move into stash, then reorder and reload via Undo.
    draft.setDNSScope(1, false)
    XCTAssertEqual(draft.dnsRows[1].stash, ["domain:corp.example"])
    let beforeReorder = draft.composed()
    draft.moveDNSRow(1, by: -1)
    XCTAssertEqual(draft.dnsRows[0].stash, ["domain:corp.example"])
    XCTAssertEqual(draft.dnsRows[0].pending, "draft.corp.example")
    draft.load(beforeReorder)
    XCTAssertEqual(draft.dnsRows[1].stash, ["domain:corp.example"])
    XCTAssertEqual(draft.dnsRows[1].pending, "draft.corp.example")
    XCTAssertEqual(draft.dnsRows[0].pending, "")
  }

  func testCustomDNSProjectionReturnsOnlyCustomFieldsAndEnforcesRules() throws {
    var draft = RoutingDraft(object: base, customDNS: true)
    XCTAssertTrue(draft.addDNSRow())
    draft.setDNSField(2, \.ip, "9.9.9.9")
    draft.setDNSScope(2, true)
    draft.setDNSSites(2, ["domain:corp.example"])
    draft.system = ["*.internal.lan"]
    draft.hosts = [DNSHostDraft(host: "nas.lan", address: "192.0.2.10")]
    draft["FakeDNS"] = true
    let saved = try draft.validated()
    XCTAssertTrue(Set(saved.keys).isSubset(of: RoutingDraft.customDNSFields), "unrelated keys leaked: \(saved.keys)")
    XCTAssertNil(saved["Name"])
    XCTAssertNil(saved["DirectSites"])
    XCTAssertNil(saved["GeositeHash"])
    XCTAssertNil(saved["Extra"])
    XCTAssertEqual(saved["FakeDNS"] as? String, "true")
    XCTAssertNotNil(RoutingDomainDecoder.customDNSText(saved))
    // Custom DNS rejects geodata site rules.
    draft.setDNSSites(2, ["geosite:cn"])
    XCTAssertThrowsError(try draft.validated()) { XCTAssertEqual($0 as? IOSAppError, .invalidSettings) }
    // Custom DNS rejects managed DNS lists.
    draft.setDNSSites(2, ["domain:corp.example"])
    draft.addSource(url: "https://lists.example/corp.txt", destination: "dns")
    XCTAssertThrowsError(try draft.validated()) { XCTAssertEqual($0 as? IOSAppError, .invalidSettings) }
  }

  func testDNSDomainFFIErrorHandlingAndStrictDecoding() throws {
    // Live Rust FFI rejects unknown payload keys and missing required fields.
    let extraField = try RoutingDomainDecoder.requestStatus("dnsDraft", payload: ["profile": [:], "extra": true])
    XCTAssertEqual(extraField.status, ElarniStatus(ELARNI_STATUS_INVALID_ARGUMENT))
    let missingRows = try RoutingDomainDecoder.requestStatus("dnsCompose", payload: ["original": [:]])
    XCTAssertEqual(missingRows.status, ElarniStatus(ELARNI_STATUS_INVALID_ARGUMENT))
    // Strict JSON decoding distinguishes CFBoolean from NSNumber integers.
    XCTAssertThrowsError(try DNSDomain.decodeDraftResponse(["schemaVersion": true]))
    XCTAssertThrowsError(try DNSDomain.decodeDraftResponse(["schemaVersion": 2]))
    XCTAssertThrowsError(try DNSDomain.decodeDraftResponse([
      "schemaVersion": 1, "rows": [], "placedRows": [], "hosts": [], "importedHosts": [],
      "fakeDns": 1, "domesticDomainsAbsent": false, "unsupported": false,
    ]))
    XCTAssertThrowsError(try DNSDomain.decodeComposeResponse([
      "schemaVersion": 1, "ok": 1, "placedRows": [], "issues": [], "set": [:], "remove": [],
    ]))
    // RoutingDraft fails closed when FFI cannot serialize/decode a profile.
    let invalidProfile: [String: Any] = ["Name": "Broken", "RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1", "Bad": Double.nan]
    var broken = RoutingDraft(object: invalidProfile)
    XCTAssertTrue(broken.dnsBridgeFailed)
    XCTAssertTrue(broken.isDNSUnsupported)
    XCTAssertNotNil(broken.dnsProblem)
    XCTAssertEqual(broken.composed()["RemoteDNSIP"] as? String, "1.1.1.1")
    XCTAssertThrowsError(try broken.validated()) { error in
      XCTAssertEqual(error as? IOSAppError, .invalidDNS(broken.dnsProblem ?? ""))
    }
    broken.system = []
    XCTAssertNotNil(broken.addSystemNames("nas.lan"))
  }

  func testPendingSitesFollowTheirResolver() {
    var draft = RoutingDraft(object: base)
    draft.setDNSScope(1, true)
    draft.setDNSField(1, \.pending, "private.lan")
    draft.moveDNSRow(1, by: -1)
    XCTAssertEqual(draft.dnsRows[0].pending, "private.lan")
    draft.removeDNSRow(0)
    XCTAssertEqual(draft.dnsRows[0].pending, "")
  }

  func testUndoDoesNotCloneAnUnsubmittedSite() {
    var draft = RoutingDraft(object: base)
    draft.setDNSScope(1, true)
    draft.addDNSRow()
    draft.setDNSField(2, \.ip, draft.dnsRows[1].ip)
    draft.setDNSScope(2, true)
    draft.setDNSSites(2, ["full:corp.example"])
    let before = draft.composed()
    draft.setDNSField(2, \.pending, "private.lan")
    draft.removeDNSRow(1)
    draft.load(before)
    XCTAssertEqual(draft.dnsRows.map(\.pending), ["", "", "private.lan"])
  }

  func testExplicitDNSScopeAndEmptyFields() throws {
    var draft = RoutingDraft(object: base)
    draft.setDNSScope(1, true)
    draft.addSource(url: "https://lists.example/corp", destination: "dns")
    XCTAssertEqual(try draft.validated()["DomesticDNSDomains"] as? [String], [])
    draft.setDNSType(1, "DoH")
    draft.setDNSField(1, \.url, "")
    XCTAssertThrowsError(try draft.validated())
    draft.setDNSType(1, "DoU")
    draft.setDNSField(1, \.ip, "")
    XCTAssertThrowsError(try draft.validated())
  }

  func testDNSUndoKeepsListOwnerAndRejectsNewInvalidHosts() throws {
    var draft = RoutingDraft(object: base)
    draft.setDNSScope(1, true)
    draft.addSource(url: "https://lists.example/corp", destination: "dns")
    let id = try XCTUnwrap(draft.dnsRows[1].lists.first)
    draft.addDNSRow()
    draft.setDNSField(2, \.ip, "127.0.0.3")
    draft.setDNSScope(2, true)
    draft.moveDNSList(id, to: 2)
    draft.setDNSField(1, \.ip, "127.0.0.3")
    draft.setDNSSites(1, ["full:corp.example"])
    let before = draft.composed()
    draft.setDNSField(2, \.ip, "127.0.0.4")
    draft.sources.removeAll { $0["id"] as? String == id }
    let changes = RoutingChanges.describe(before, draft.composed(), name: { $0 })
    let change = try XCTUnwrap(changes.first { $0.text.contains("lists.example") })
    draft.load(change.revert())
    XCTAssertEqual(draft.dnsRows[2].lists, [id])
    draft.hosts = [DNSHostDraft(host: "a..lan", address: "127.0.0.1")]
    draft.load(draft.composed())
    XCTAssertThrowsError(try draft.validated())
  }

  func testResolversAreAddedMovedRemovedAndChecked() throws {
    var draft = RoutingDraft(object: base)
    XCTAssertTrue(draft.addDNSRow())
    draft.setDNSField(2, \.ip, " 203.0.113.53 ")
    draft.setDNSScope(2, true)
    draft.setDNSSites(2, [" full:corp.example ", "full:corp.example"])
    let saved = try draft.validated()
    let resolvers = try XCTUnwrap((saved["DnsLookups"] as? [String: Any])?["Resolvers"] as? [[String: Any]])
    XCTAssertEqual(resolvers.count, 3)
    XCTAssertEqual(resolvers[2]["IP"] as? String, "203.0.113.53")
    XCTAssertEqual(resolvers[2]["Domains"] as? [String], ["full:corp.example"], "trimmed and once each")
    // One change, undone as one.
    let changes = RoutingChanges.describe(RoutingDraft(object: base).composed(), saved, name: { $0 })
    XCTAssertEqual(changes.map(\.text), ["Lookups changed"])
    XCTAssertTrue(RoutingChanges.describe(RoutingDraft(object: base).composed(), changes[0].revert(), name: { $0 }).isEmpty)
    // Moved first, the scoped resolver is asked first; the general one stays Remote for older readers.
    var moved = draft
    moved.moveDNSRow(2, by: -1); moved.moveDNSRow(1, by: -1)
    let first = try moved.validated()
    XCTAssertEqual(((first["DnsLookups"] as? [String: Any])?["Resolvers"] as? [[String: Any]])?.first?["IP"] as? String, "203.0.113.53")
    XCTAssertEqual(first["RemoteDNSIP"] as? String, "1.1.1.1")
    // Back to two: saved as it came.
    var removed = draft
    removed.removeDNSRow(2)
    XCTAssertEqual(try json(removed.composed()), try json(RoutingDraft(object: base).composed()))
    // At most four.
    XCTAssertTrue(draft.addDNSRow())
    XCTAssertFalse(draft.addDNSRow())
    // No resolver for every other site: Save refuses it.
    var none = RoutingDraft(object: base)
    none.setDNSScope(0, true); none.setDNSScope(1, true)
    XCTAssertThrowsError(try none.validated()) { XCTAssertEqual($0 as? IOSAppError, .invalidDNS(none.dnsProblem ?? "")) }
  }

  func testSystemDNSAndWildcardHostsAreCheckedOnSave() throws {
    var draft = RoutingDraft(object: base)
    draft.system = []
    XCTAssertEqual(draft.dnsProblem, "System DNS needs at least one name.")
    draft.system = ["*.internal.lan", "NAS.lan.", "nas.lan"]
    XCTAssertNotNil(draft.dnsProblem, "a name twice, ignoring case and a final dot")
    draft.system = [" *.internal.lan ", "nas.home.arpa"]
    let saved = try draft.validated()
    XCTAssertEqual((saved["DnsLookups"] as? [String: Any])?["SystemDomains"] as? [String], ["*.internal.lan", "nas.home.arpa"])
    var hosts = RoutingDraft(object: base)
    hosts.hosts = [DNSHostDraft(host: "*.internal.lan", address: "192.0.2.11"), DNSHostDraft(host: "db.internal.lan", address: "192.0.2.10")]
    XCTAssertEqual(try hosts.validated()["DnsHosts"] as? [String: String], ["*.internal.lan": "192.0.2.11", "db.internal.lan": "192.0.2.10"])
    for rows in [[("a.*.lan", "192.0.2.1")], [("*.lan", "192.0.2.1"), ("*.LAN.", "192.0.2.2")], [("nas.lan", "192.0.2.1"), ("nas.lan.", "192.0.2.2")]] {
      hosts.hosts = rows.map { DNSHostDraft(host: $0.0, address: $0.1) }
      XCTAssertThrowsError(try hosts.validated())
    }
  }

  func testAListAddedToAPairWithoutDomesticDomainsGoesToTheSecond() throws {
    var draft = RoutingDraft(object: base)
    draft.addSource(url: "https://lists.example/corp.txt", destination: "dns")
    XCTAssertEqual(draft.dnsRows[1].domains, [])
    XCTAssertEqual(draft.dnsRows[1].lists.count, 1)
    let saved = try draft.validated()
    XCTAssertNil(saved["DnsLookups"]); XCTAssertNil(saved["DomesticDNSDomains"])
    // A third resolver keeps the list on the second.
    XCTAssertTrue(draft.addDNSRow())
    draft.setDNSField(2, \.ip, "203.0.113.53")
    let resolvers = try XCTUnwrap((draft.validated()["DnsLookups"] as? [String: Any])?["Resolvers"] as? [[String: Any]])
    XCTAssertEqual(resolvers[1]["Domains"] as? [String], [])
    XCTAssertEqual((resolvers[1]["Lists"] as? [String])?.count, 1)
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
    try routing.importProviderOn(#"{"Name":"Provider rules","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}"#,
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

  func testUndoUnrelatedChangePreservesPendingTextAcrossImplicitToExplicitPlacement() throws {
    var draft = RoutingDraft(nil)
    let before = draft.composed()
    XCTAssertTrue(draft.addSource(url: "https://lists.example/a.txt", destination: "dns"))
    // Raw rows remain general while Rust implicitly places the DNS list on the second 1.1.1.1 resolver.
    XCTAssertTrue(draft.dns.rows.allSatisfy(\.general))
    XCTAssertFalse(draft.dnsRows[1].general)
    draft.setDNSField(1, \.pending, "pending.example")
    draft.system = ["nas.lan"]
    draft["FakeDNS"] = "true"

    let changes = RoutingChanges.describe(before, draft.composed(), name: { $0 })
    let fakeDNSLabel = RoutingChanges.settingLabel("keepDomainIdentity")
    let fakeDNSChange = try XCTUnwrap(changes.first { $0.text.contains(fakeDNSLabel) })
    draft.load(fakeDNSChange.revert())

    // Materialized DnsLookups now holds row 1 explicitly scoped with the DNS list, while pending text survives.
    XCTAssertTrue(draft.dns.rows[0].general)
    XCTAssertFalse(draft.dns.rows[1].general)
    XCTAssertEqual(draft.dnsField(0, \.pending), "")
    XCTAssertEqual(draft.dnsField(1, \.pending), "pending.example")
  }

  func testCollidingProviderKeysAndIdenticalResolverPendingMatching() throws {
    // Unknown provider keys named like built-in setting IDs keep rawKey: true and never mislocalize.
    var before = base
    before["dnsLookups"] = "v1"
    before["profileName"] = "p1"
    var after = before
    after["dnsLookups"] = "v2"
    after["profileName"] = "p2"
    after["Name"] = "Renamed"
    let changes = RoutingChanges.describe(before, after, name: { $0 })
    XCTAssertEqual(changes.map { "\($0.sign) \($0.text)" }, [
      "~ Profile name changed",
      "~ dnsLookups changed",
      "~ profileName changed",
    ])
    for change in changes {
      let undone = change.revert()
      let remaining = RoutingChanges.describe(before, undone, name: { $0 }).map { "\($0.sign) \($0.text)" }
      XCTAssertEqual(remaining, changes.filter { $0.id != change.id }.map { "\($0.sign) \($0.text)" })
    }

    // Two identical resolver addresses with different lists: reorder + undo neither loses nor duplicates pending text.
    var listed = base
    listed["ManagedSources"] = [
      ["id": "l1", "url": "https://lists.example/l1.txt", "destination": "dns", "matchMode": "subdomains"],
      ["id": "l2", "url": "https://lists.example/l2.txt", "destination": "dns", "matchMode": "subdomains"],
      ["id": "l3", "url": "https://lists.example/l3.txt", "destination": "dns", "matchMode": "subdomains"],
    ]
    listed["DnsLookups"] = [
      "Version": 1,
      "Resolvers": [
        ["Type": "DoU", "IP": "1.1.1.1"],
        ["Type": "DoU", "IP": "127.0.0.2", "Domains": [String](), "Lists": ["l1"]],
        ["Type": "DoU", "IP": "127.0.0.2", "Domains": [String](), "Lists": ["l2", "l3"]],
      ],
    ]
    var draft = RoutingDraft(object: listed)
    let initial = draft.composed()
    draft.setDNSField(1, \.pending, "first.lan")
    draft.setDNSField(2, \.pending, "second.lan")
    draft.moveDNSRow(2, by: -1)
    XCTAssertEqual(draft.dnsRows.map(\.pending), ["", "second.lan", "first.lan"])
    let lookupChanges = RoutingChanges.describe(initial, draft.composed(), name: { $0 })
    XCTAssertEqual(lookupChanges.count, 1)
    draft.load(lookupChanges[0].revert())
    XCTAssertEqual(draft.dnsRows.map(\.pending), ["", "first.lan", "second.lan"])
  }
}
