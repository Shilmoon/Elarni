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

  // MARK: - PR 35A: Policy Drafts, Managed Targets, Undo/Redo, Group Draft & Server Eligibility

  func testPolicyDraftLegacyFidelityAndSingleServerWithoutGroup() throws {
    let refA = PolicyServerRef(subscriptionId: "sub-1", nodeId: "node-a")
    let refB = PolicyServerRef(subscriptionId: "sub-2", nodeId: "node-b")

    // Opening a legacy profile leaves policy nil and preserves JSON byte-for-byte on no-op.
    var draft = RoutingDraft(object: base, policy: nil)
    XCTAssertNil(draft.policy)
    let beforeJSON = try json(draft.validated())
    XCTAssertEqual(beforeJSON, try json(RoutingDraft(object: base).validated()))

    // Adding a single fixed-server custom rule requires NO PolicyGroup and keeps provider keys intact.
    let ruleID = try XCTUnwrap(draft.addCustomRule(domains: ["domain:media.example.invalid"], ips: [], target: .server(refA)))
    let pol = try XCTUnwrap(draft.policy)
    XCTAssertTrue(pol.referencedGroupIDs.isEmpty)
    XCTAssertEqual(pol.referencedServers, [refA])
    XCTAssertEqual(pol.rules.count, 4, "3 builtin buckets + 1 single-server custom rule")

    let saved = try draft.validated()
    XCTAssertEqual(saved["GeositeHash"] as? String, "abc123")
    XCTAssertEqual(saved["UseTags"] as? [String], ["one", "two"])
    XCTAssertEqual(saved["Extra"] as? [String: Int], ["nested": 1])

    // Moving a chip directly to a fixed server removes it from DirectSites and appends a fixed-server custom rule.
    draft.moveChip("full:intranet.example", from: .direct, to: .server(refB))
    XCTAssertFalse(draft.lines("DirectSites").contains("full:intranet.example"))
    XCTAssertTrue(draft.policy?.rules.contains(where: {
      if case .custom(_, let domains, let ips, .server(refB)) = $0 {
        return domains == ["full:intranet.example"] && ips.isEmpty
      }
      return false
    }) == true)

    // Target-only edit preserves the rule's ID, matchers, and exact index.
    let idxBefore = try XCTUnwrap(draft.policy?.rules.firstIndex(where: {
      if case .custom(let id, _, _, _) = $0 { return id == ruleID }
      return false
    }))
    draft.setCustomRuleTarget(id: ruleID, target: .server(refB))
    let idxAfter = try XCTUnwrap(draft.policy?.rules.firstIndex(where: {
      if case .custom(let id, _, _, _) = $0 { return id == ruleID }
      return false
    }))
    XCTAssertEqual(idxBefore, idxAfter)
    if case .custom(let id, let domains, let ips, let target) = draft.policy?.rules[idxAfter] {
      XCTAssertEqual(id, ruleID)
      XCTAssertEqual(domains, ["domain:media.example.invalid"])
      XCTAssertEqual(ips, [])
      XCTAssertEqual(target, .server(refB))
    } else {
      XCTFail("expected custom rule preserved in place after target-only edit")
    }
  }

  func testPolicyDraftManagedListTargetOnlyEditAndUnifiedReordering() throws {
    let refA = PolicyServerRef(subscriptionId: "sub-1", nodeId: "node-a")
    var initial = base
    initial["ManagedSources"] = [
      [
        "id": "src-1",
        "url": "https://lists.example/media.txt",
        "destination": "direct",
        "matchMode": "exact",
        "providerOpaqueKey": "keep-me",
      ],
    ]
    var draft = RoutingDraft(object: initial, policy: nil)
    XCTAssertNil(draft.policy)

    // Target-only edit binds managed source to fixed server while keeping untouched provider keys.
    draft.setManagedTarget(sourceID: "src-1", target: .server(refA))
    XCTAssertEqual(draft.managedTarget(for: "src-1"), .server(refA))
    XCTAssertEqual(draft.sources[0]["url"] as? String, "https://lists.example/media.txt")
    XCTAssertEqual(draft.sources[0]["matchMode"] as? String, "exact")
    XCTAssertEqual(draft.sources[0]["providerOpaqueKey"] as? String, "keep-me")
    XCTAssertEqual(draft.sources[0]["destination"] as? String, "block", "fail-closed portable projection for bound managed list")

    // Reordering in unified sequence moves the managed rule above builtin buckets and syncs RouteOrder.
    let managedIdx = try XCTUnwrap(draft.policy?.rules.firstIndex(where: {
      if case .managed("src-1", _) = $0 { return true }
      return false
    }))
    draft.shiftPolicyRule(at: managedIdx, by: -managedIdx)
    if case .managed("src-1", .server(refA)) = draft.policy?.rules[0] {} else {
      XCTFail("managed rule did not move to index 0")
    }
    let proxyIdx = try XCTUnwrap(draft.policy?.rules.firstIndex(where: {
      if case .builtin("proxy") = $0 { return true }
      return false
    }))
    draft.shiftPolicyRule(at: proxyIdx, by: 1 - proxyIdx)
    XCTAssertEqual(draft["RouteOrder"] as? String, "proxy-block-direct")

    // Switching the managed list to Direct DNS detaches it from policy routing and attaches it to DNS.
    draft.setSourceDestination(at: 0, destination: "dns")
    XCTAssertFalse(draft.policy?.rules.contains(where: {
      if case .managed("src-1", _) = $0 { return true }
      return false
    }) == true)
    XCTAssertEqual(draft.sources[0]["destination"] as? String, "dns")
    XCTAssertTrue(draft.dnsRows.contains { $0.lists.contains("src-1") })

    // Switching back to proxy and removing the source removes both the source and any policy managed rule.
    draft.setSourceDestination(at: 0, destination: "proxy")
    draft.setManagedTarget(sourceID: "src-1", target: .server(refA))
    draft.removeSource(at: 0)
    XCTAssertTrue(draft.sources.isEmpty)
    XCTAssertFalse(draft.policy?.rules.contains(where: {
      if case .managed("src-1", _) = $0 { return true }
      return false
    }) == true)
  }

  func testPolicyDraftUndoRedoAndSingleChangeRevertWithoutDoubleReporting() throws {
    let refA = PolicyServerRef(subscriptionId: "sub-1", nodeId: "node-a")
    var initial = base
    initial["ManagedSources"] = [
      ["id": "src-1", "url": "https://lists.example/stream.txt", "destination": "direct", "matchMode": "subdomains"],
    ]
    var draft = RoutingDraft(object: initial, policy: nil)
    let beforeObj = draft.composed()

    XCTAssertFalse(draft.canUndo)
    XCTAssertFalse(draft.canRedo)

    draft.setManagedTarget(sourceID: "src-1", target: .server(refA))
    XCTAssertTrue(draft.canUndo)
    XCTAssertFalse(draft.canRedo)

    // Describe changes MUST emit exactly ONE managed target change (NOT a duplicate Direct -> Block line).
    let changesAfterManaged = RoutingChanges.describe(
      beforeObj, beforePolicy: nil,
      draft.composed(), afterPolicy: draft.policy,
      name: { $0 },
      targetName: { target in
        switch target {
        case .server(refA): return "Tokyo-01"
        case .server: return "Other server"
        case .direct: return "Direct"
        case .block: return "Block"
        case .proxy: return "Default proxy"
        case .group(let id): return "Group \(id)"
        case .unavailable: return "Unavailable"
        }
      }
    )
    let managedDescriptions = changesAfterManaged.map { "\($0.sign) \($0.text)" }
    XCTAssertEqual(managedDescriptions, ["→ lists.example: Direct to Tokyo-01"])

    // Single-change revert restores legacy policy == nil and base destination == "direct".
    var reverted = RoutingDraft(object: [:])
    let onlyChange = try XCTUnwrap(changesAfterManaged.first)
    reverted.load(onlyChange.revert(), policy: onlyChange.revertPolicy?() ?? nil)
    XCTAssertNil(reverted.policy)
    XCTAssertEqual(reverted.sources[0]["destination"] as? String, "direct")
    XCTAssertTrue(RoutingChanges.describe(
      beforeObj, beforePolicy: nil,
      reverted.composed(), afterPolicy: reverted.policy,
      name: { $0 }, targetName: { _ in "" }
    ).isEmpty)

    // Multi-step undo / redo stack restores exact snapshots back to legacy nil policy and forward again.
    let customID = try XCTUnwrap(draft.addCustomRule(domains: ["domain:video.example.invalid"], ips: [], target: .server(refA)))
    XCTAssertTrue(draft.policy?.rules.contains(where: {
      if case .custom(customID, _, _, _) = $0 { return true }
      return false
    }) == true)

    XCTAssertTrue(draft.undo())
    XCTAssertFalse(draft.policy?.rules.contains(where: {
      if case .custom(customID, _, _, _) = $0 { return true }
      return false
    }) == true)
    XCTAssertEqual(draft.managedTarget(for: "src-1"), .server(refA))
    XCTAssertTrue(draft.canRedo)

    XCTAssertTrue(draft.undo())
    XCTAssertNil(draft.policy)
    XCTAssertEqual(draft.sources[0]["destination"] as? String, "direct")
    XCTAssertFalse(draft.canUndo)

    XCTAssertTrue(draft.redo())
    XCTAssertEqual(draft.managedTarget(for: "src-1"), .server(refA))
    XCTAssertTrue(draft.redo())
    XCTAssertTrue(draft.policy?.rules.contains(where: {
      if case .custom(customID, _, _, _) = $0 { return true }
      return false
    }) == true)
    XCTAssertFalse(draft.canRedo)
  }

  func testPolicyGroupDraftLimitsStrategiesAndEligibility() throws {
    let refs = (1...5).map { PolicyServerRef(subscriptionId: "s1", nodeId: "n\($0)") }
    var draft = PolicyGroupDraft(newID: "g-media")
    draft.name = "Media"

    // Ineligible servers are rejected before saving with the right policy error codes.
    let badCases: [(PolicyServerEligibility, String)] = [
      (.chained, "policy_target_chained"),
      (.ambiguous, "policy_target_ambiguous"),
      (.hidden, "policy_member_unavailable"),
      (.cycle, "policy_group_cycle"),
      (.unsupported(reason: "automaticGroupDisabled"), "policy_runtime_unsupported"),
      (.missing, "policy_reference_missing"),
    ]
    for (elig, expectedCode) in badCases {
      do {
        try draft.addMember(refs[0], eligibility: elig)
        XCTFail("expected \(expectedCode) for \(elig)")
      } catch RoutingStoreError.policy(let err) {
        XCTAssertEqual(err.code, expectedCode)
      }
    }

    // Add 4 eligible members (iOS cap); 5th rejected with policy_budget_exceeded; duplicate rejected.
    for idx in 0..<4 {
      try draft.addMember(refs[idx], eligibility: .eligible)
    }
    XCTAssertEqual(draft.selectedMemberId, draft.members[0].id)
    do {
      try draft.addMember(refs[4], eligibility: .eligible)
      XCTFail("5th member exceeded iOS member cap")
    } catch RoutingStoreError.policy(let err) {
      XCTAssertEqual(err.code, "policy_budget_exceeded")
      XCTAssertEqual(err.dimension, "membersPerReachableGroup")
      XCTAssertEqual(err.allowed, 4)
    }

    // Remove down to 1 member, verify duplicate check & last-member deletion refusal.
    try draft.removeMember(id: draft.members[3].id)
    do {
      try draft.addMember(refs[0], eligibility: .eligible)
      XCTFail("duplicate member accepted")
    } catch RoutingStoreError.policy(let err) {
      XCTAssertEqual(err.code, "policy_invalid")
      XCTAssertEqual(err.reason, "duplicateMember")
    }
    try draft.removeMember(id: draft.members[2].id)
    try draft.removeMember(id: draft.members[1].id)
    XCTAssertFalse(draft.canRemoveMember)
    do {
      try draft.removeMember(id: draft.members[0].id)
      XCTFail("removing last member should be refused")
    } catch RoutingStoreError.policy(let err) {
      XCTAssertEqual(err.code, "policy_group_empty")
      XCTAssertEqual(err.reason, "lastMemberCannotBeRemoved")
    }

    // Strategy switches preserve invariants: fallback/urlTest clear selectedMemberId; select restores it.
    draft.setStrategy(.fallback)
    XCTAssertNil(draft.selectedMemberId)
    let fallbackGroup = try draft.validate(existingGroupCount: 0, eligibility: { _ in .eligible })
    XCTAssertNil(fallbackGroup.selectedMemberId)
    draft.setStrategy(.urlTest)
    XCTAssertNil(draft.selectedMemberId)
    draft.setStrategy(.select)
    XCTAssertEqual(draft.selectedMemberId, draft.members[0].id)
    let selectGroup = try draft.validate(existingGroupCount: 15, eligibility: { _ in .eligible })
    XCTAssertEqual(selectGroup.selectedMemberId, draft.members[0].id)

    // 16-group catalog cap refuses a 17th new group, while editing an existing group at count 16 succeeds.
    do {
      _ = try draft.validate(existingGroupCount: 16, eligibility: { _ in .eligible })
      XCTFail("17th policy group accepted")
    } catch RoutingStoreError.policy(let err) {
      XCTAssertEqual(err.code, "policy_budget_exceeded")
      XCTAssertEqual(err.dimension, "policyGroups")
      XCTAssertEqual(err.allowed, 16)
    }
    let existingDraft = PolicyGroupDraft(group: selectGroup)
    XCTAssertNoThrow(try existingDraft.validate(existingGroupCount: 16, eligibility: { _ in .eligible }))

    // Empty or >128-UTF8-byte names rejected.
    var badName = draft
    badName.name = "   "
    XCTAssertThrowsError(try badName.validate(existingGroupCount: 0, eligibility: { _ in .eligible }))
    badName.name = String(repeating: "a", count: 129)
    XCTAssertThrowsError(try badName.validate(existingGroupCount: 0, eligibility: { _ in .eligible }))
  }

  func testServerOutboundEligibilityClassifier() {
    let cleanVless: [String: Any] = [
      "outbounds": [
        [
          "tag": "proxy",
          "protocol": "vless",
          "settings": ["vnext": [["address": "198.51.100.1", "port": 443, "users": [["id": "11111111-1111-4000-8000-000000000001"]]]]],
          "streamSettings": ["network": "tcp", "security": "tls"],
        ],
        ["tag": "direct", "protocol": "freedom"],
      ],
    ]
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(cleanVless, format: "xray_profile", groupImportVersion: 0), .eligible)

    // Chained via dialerProxy, echSockopt, xhttp downloadSettings, and proxySettings.tag.
    var chainedDialer = cleanVless
    chainedDialer["outbounds"] = [[
      "tag": "proxy", "protocol": "vless",
      "streamSettings": ["network": "tcp", "sockopt": ["dialerProxy": "hop"]],
    ]]
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(chainedDialer, format: "xray_profile", groupImportVersion: 0), .chained)

    var chainedECH = cleanVless
    chainedECH["outbounds"] = [[
      "tag": "proxy", "protocol": "vless",
      "streamSettings": ["network": "tcp", "tlsSettings": ["echSockopt": ["dialerProxy": "hop"]]],
    ]]
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(chainedECH, format: "xray_profile", groupImportVersion: 0), .chained)

    var chainedXhttp = cleanVless
    chainedXhttp["outbounds"] = [[
      "tag": "proxy", "protocol": "vless",
      "streamSettings": ["network": "xhttp", "xhttpSettings": ["downloadSettings": ["sockopt": ["dialerProxy": "hop"]]]],
    ]]
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(chainedXhttp, format: "xray_profile", groupImportVersion: 0), .chained)

    var chainedProxyTag = cleanVless
    chainedProxyTag["outbounds"] = [[
      "tag": "proxy", "protocol": "vless",
      "proxySettings": ["tag": "upstream"],
    ]]
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(chainedProxyTag, format: "xray_profile", groupImportVersion: 0), .chained)

    // Ambiguous: freedom/blackhole primary outbound, multi-server balancers, unselected select group.
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(["outbounds": [["tag": "direct", "protocol": "freedom"]]], format: "xray_profile", groupImportVersion: 0), .ambiguous)
    let multiServer: [String: Any] = [
      "outbounds": [
        ["tag": "p1", "protocol": "vless"],
        ["tag": "p2", "protocol": "trojan"],
      ],
      "routing": [
        "balancers": [["tag": "bal", "selector": ["p1", "p2"]]],
        "rules": [["type": "field", "network": "tcp,udp", "balancerTag": "bal"]],
      ],
    ]
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(multiServer, format: "xray_profile", groupImportVersion: 0), .ambiguous)

    let unselectedSelect: [String: Any] = [
      "outbounds": [["tag": "p1", "protocol": "vless"]],
      "elarniGroups": [["name": "G", "type": "select", "options": ["p1"]]],
    ]
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(unselectedSelect, format: "xray_profile", groupImportVersion: 0), .ambiguous)

    let selectedClean: [String: Any] = [
      "outbounds": [["tag": "p1", "protocol": "vless"]],
      "elarniGroups": [["name": "G", "type": "select", "options": ["p1"], "selected": "p1"]],
    ]
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(selectedClean, format: "xray_profile", groupImportVersion: 0), .eligible)

    // Cycle in elarniGroups.
    let cyclic: [String: Any] = [
      "outbounds": [["tag": "p1", "protocol": "vless"]],
      "elarniGroups": [
        ["name": "A", "type": "select", "options": ["B"], "selected": "B"],
        ["name": "B", "type": "select", "options": ["A"], "selected": "A"],
      ],
    ]
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(cyclic, format: "xray_profile", groupImportVersion: 0), .cycle)

    // F7-gated automatic group: unsupported at version 0, ambiguous at version 1.
    let autoGroup: [String: Any] = [
      "outbounds": [["tag": "p1", "protocol": "vless"]],
      "elarniGroups": [["name": "Auto", "type": "url-test", "options": ["p1"]]],
    ]
    XCTAssertEqual(
      IOSAppModel.classifyServerOutbound(autoGroup, format: "xray_profile", groupImportVersion: 0),
      .unsupported(reason: "automaticGroupDisabled")
    )
    XCTAssertEqual(
      IOSAppModel.classifyServerOutbound(autoGroup, format: "xray_profile", groupImportVersion: 1),
      .ambiguous
    )

    // Unsupported protocols: Telegram and Hysteria v1; TUIC & Hysteria v2 are eligible (`compiler.rs:614`).
    XCTAssertEqual(IOSAppModel.classifyServerOutbound([:], format: "telegram", groupImportVersion: 0), .unsupported(reason: "telegram"))
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(["outbounds": [["tag": "p1", "protocol": "hysteria"]]], format: "xray_profile", groupImportVersion: 0), .unsupported(reason: "protocol"))
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(["outbounds": [["tag": "p1", "protocol": "hysteria", "settings": ["version": 2]]]], format: "xray_profile", groupImportVersion: 0), .eligible)
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(["outbounds": [["tag": "p1", "protocol": "tuic"]]], format: "xray_profile", groupImportVersion: 0), .eligible)

    // XHTTP/SplitHTTP downloadSettings dialerProxy MUST be rejected unconditionally even when `penetrate: true` (`compiler.rs:3481`).
    let xhttpPenetrateChained: [String: Any] = [
      "outbounds": [[
        "tag": "proxy",
        "protocol": "vless",
        "streamSettings": [
          "network": "xhttp",
          "sockopt": ["penetrate": true],
          "xhttpSettings": ["downloadSettings": ["sockopt": ["dialerProxy": "hop"]]],
        ],
      ]],
    ]
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(xhttpPenetrateChained, format: "xray_profile", groupImportVersion: 0), .chained)

    let xhttpExtraPenetrateChained: [String: Any] = [
      "outbounds": [[
        "tag": "proxy",
        "protocol": "vless",
        "streamSettings": [
          "network": "xhttp",
          "sockopt": ["penetrate": true],
          "xhttpSettings": ["extra": ["downloadSettings": ["sockopt": ["dialerProxy": "hop"]]]],
        ],
      ]],
    ]
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(xhttpExtraPenetrateChained, format: "xray_profile", groupImportVersion: 0), .chained)

    let splitHttpPenetrateEchChained: [String: Any] = [
      "outbounds": [[
        "tag": "proxy",
        "protocol": "vless",
        "streamSettings": [
          "network": "splithttp",
          "sockopt": ["penetrate": true],
          "splithttpSettings": ["downloadSettings": ["tlsSettings": ["echSockopt": ["dialerProxy": "hop"]]]],
        ],
      ]],
    ]
    XCTAssertEqual(IOSAppModel.classifyServerOutbound(splitHttpPenetrateEchChained, format: "xray_profile", groupImportVersion: 0), .chained)
  }

  /// Round 1 Finding 7: `draft.applyRevert(change)` (used verbatim by `RoutingEditor`) restores an intentional
  /// `nil` policy back to legacy v1 AND keeps ManagedSources and policy managed-rule IDs in sync on source add/remove reverts.
  func testSingleChangeRevertRestoresNilPolicyAndReconcilesManagedSources() throws {
    let refA = PolicyServerRef(subscriptionId: "sub-1", nodeId: "node-a")
    let refB = PolicyServerRef(subscriptionId: "sub-2", nodeId: "node-b")
    var initial = base
    initial["ManagedSources"] = [
      ["id": "src-1", "url": "https://lists.example/one.txt", "destination": "direct", "matchMode": "subdomains"],
    ]

    // 1. Reverting the first fixed-server change on a legacy profile via `applyRevert` restores `policy == nil` and `.direct`.
    var legacyDraft = RoutingDraft(object: initial, policy: nil)
    let legacyBefore = legacyDraft.composed()
    legacyDraft.setManagedTarget(sourceID: "src-1", target: .server(refA))
    XCTAssertNotNil(legacyDraft.policy)
    XCTAssertEqual(legacyDraft.managedTarget(for: "src-1"), .server(refA))
    let firstChanges = RoutingChanges.describe(
      legacyBefore, beforePolicy: nil,
      legacyDraft.composed(), afterPolicy: legacyDraft.policy,
      name: { $0 },
      targetName: { target in
        switch target {
        case .server(refA): return "Node A"
        case .direct: return "Direct"
        default: return "Other"
        }
      }
    )
    XCTAssertEqual(firstChanges.count, 1)
    legacyDraft.applyRevert(firstChanges[0])
    XCTAssertNil(legacyDraft.policy, "applyRevert MUST apply intentional nil policy rather than preserving draft.policy")
    XCTAssertEqual(legacyDraft.managedTarget(for: "src-1"), .direct)
    XCTAssertEqual(legacyDraft.sources[0]["destination"] as? String, "direct")
    XCTAssertTrue(RoutingChanges.describe(
      legacyBefore, beforePolicy: nil,
      legacyDraft.composed(), afterPolicy: legacyDraft.policy,
      name: { $0 }, targetName: { _ in "" }
    ).isEmpty)

    // 2. Reverting a managed-source addition removes BOTH the ManagedSources entry AND its policy managed rule.
    var policyDraft = RoutingDraft(object: initial, policy: nil)
    policyDraft.setManagedTarget(sourceID: "src-1", target: .server(refA))
    _ = try XCTUnwrap(policyDraft.addCustomRule(domains: ["domain:keep.example.invalid"], ips: [], target: .server(refA)))
    let beforeAddObj = policyDraft.composed()
    let beforeAddPolicy = policyDraft.policy

    policyDraft.addSource(url: "https://lists.example/added.txt", destination: "proxy", target: .server(refB))
    let addedID = try XCTUnwrap(policyDraft.sources.last?["id"] as? String)
    XCTAssertTrue(policyDraft.policy?.rules.contains(where: { if case .managed(addedID, .server(refB)) = $0 { return true }; return false }) == true)
    let addChanges = RoutingChanges.describe(
      beforeAddObj, beforePolicy: beforeAddPolicy,
      policyDraft.composed(), afterPolicy: policyDraft.policy,
      name: { $0 }, targetName: { _ in "Target" }
    )
    let addChange = try XCTUnwrap(addChanges.first { $0.sign == "+" && $0.text.contains("lists.example") })
    policyDraft.applyRevert(addChange)
    XCTAssertFalse(policyDraft.sources.contains(where: { $0["id"] as? String == addedID }))
    XCTAssertFalse(policyDraft.policy?.rules.contains(where: { if case .managed(addedID, _) = $0 { return true }; return false }) == true,
                   "reverting managed-source addition must remove its matching policy rule ID")
    XCTAssertEqual(policyDraft.policy, beforeAddPolicy)

    // 3. Reverting a managed-source removal restores BOTH the ManagedSources entry AND its original server-bound policy rule.
    policyDraft.removeSource(at: 0)
    XCTAssertTrue(policyDraft.sources.isEmpty)
    XCTAssertFalse(policyDraft.policy?.rules.contains(where: { if case .managed("src-1", _) = $0 { return true }; return false }) == true)
    let removeChanges = RoutingChanges.describe(
      beforeAddObj, beforePolicy: beforeAddPolicy,
      policyDraft.composed(), afterPolicy: policyDraft.policy,
      name: { $0 }, targetName: { _ in "Target" }
    )
    let removeChange = try XCTUnwrap(removeChanges.first { $0.sign == "−" && $0.text.contains("lists.example") })
    policyDraft.applyRevert(removeChange)
    XCTAssertEqual(policyDraft.sources.compactMap { $0["id"] as? String }, ["src-1"])
    XCTAssertTrue(policyDraft.policy?.rules.contains(where: { if case .managed("src-1", .server(refA)) = $0 { return true }; return false }) == true,
                  "reverting managed-source removal must restore its matching policy rule ID and target")
    XCTAssertEqual(policyDraft.policy, beforeAddPolicy)
  }
}
