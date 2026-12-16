import XCTest
@testable import Elarni

/// The Routing tab's answers come from the Rust domain crate; these decode its real responses into the Swift model.
/// Local files only: a geosite file written here, and paths that do not exist.
@MainActor
final class RoutingExplainTests: XCTestCase {
  private var directory: URL!

  func testStrictOmitsSystemStepButKeepsFallback() {
    let dns = DNSCheckView(fixed: nil, system: "*.internal.lan", fake: false, resolvers: [0], uncertain: false)
    let fallback = DNSCheckView(fixed: nil, system: nil, fake: false, resolvers: [0], uncertain: false)
    let ordinary = RoutingWords.checkDNS(fallback, nil, systemDNSUnavailable: false)
    XCTAssertEqual(RoutingWords.checkDNS(dns, nil, systemDNSUnavailable: true), ordinary)
    XCTAssertNotEqual(RoutingWords.checkDNS(dns, nil, systemDNSUnavailable: false), ordinary)
  }

  override func setUpWithError() throws {
    directory = FileManager.default.temporaryDirectory.appendingPathComponent("routing-explain-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
  }

  override func tearDownWithError() throws { try? FileManager.default.removeItem(at: directory) }

  private let profile = """
  {"RouteOrder":"block-direct-proxy","DomainStrategy":"IPIfNonMatch","BlockSites":["geosite:unread-list","keyword:tracker"],
   "DirectSites":["domain:ru","lkfl2.nalog.ru","geosite:private"],"DirectIp":["geoip:ru","192.0.2.0/24"],
   "ProxySites":["geosite:youtube","full:example.com"],
   "ManagedSources":[{"id":"a","url":"https://lists.example/block.txt","destination":"block","matchMode":"subdomains"}],
   "RemoteDNSType":"DoH","RemoteDNSDomain":"https://dns.example/dns-query","RemoteDNSIP":"192.0.2.53",
   "DomesticDNSType":"DoU","DomesticDNSIP":"192.0.2.54","DnsHosts":{"router.lan":"192.168.1.1"},"FakeDNS":"true"}
  """

  /// A geosite file in the protobuf format Xray reads: each list's code and its domains.
  private func geosite(_ lists: [String: [String]]) throws -> String {
    func varint(_ value: Int) -> [UInt8] {
      var value = UInt64(value), out: [UInt8] = []
      repeat { var byte = UInt8(value & 0x7f); value >>= 7; if value != 0 { byte |= 0x80 }; out.append(byte) } while value != 0
      return out
    }
    func field(_ number: Int, _ bytes: [UInt8]) -> [UInt8] { varint(number << 3 | 2) + varint(bytes.count) + bytes }
    // Domain { type = 2 (a domain and its subdomains); value }
    let bytes = lists.sorted { $0.key < $1.key }.flatMap { code, domains in
      field(1, field(1, Array(code.uppercased().utf8)) + domains.flatMap { field(2, varint(1 << 3) + varint(2) + field(2, Array($0.utf8))) })
    }
    let url = directory.appendingPathComponent("geosite.dat")
    try Data(bytes).write(to: url)
    return url.path
  }

  private func overview(_ files: RoutingFiles) throws -> RoutingOverviewData {
    try RoutingExplain.decode(RoutingExplain.request("routingOverview", payload: ["profile": profile, "files": files.payload]))
  }

  func testOverviewDecodesGroupsInRunOrderWithListSizesAndLabels() throws {
    let sites = try geosite(["youtube": ["youtube.com", "youtube.ru", "ytimg.com"], "private": ["lan", "local"]])
    let data = try overview(RoutingFiles(sites: sites, networks: directory.appendingPathComponent("missing-geoip.dat").path))
    XCTAssertEqual(data.groups.map(\.action), [.block, .direct, .proxy])
    // Site rules, then network rules, each as the profile writes it.
    XCTAssertEqual(data.groups[1].rules.map(\.text), ["domain:ru", "lkfl2.nalog.ru", "geosite:private", "geoip:ru", "192.0.2.0/24"])
    XCTAssertEqual(data.groups[1].rules.map(\.field), ["sites", "sites", "sites", "ips", "ips"])
    XCTAssertEqual(data.groups[1].rules[0].label, RuleLabel(kind: "tld", value: "ru"))
    XCTAssertEqual(data.groups[1].rules[2].label, RuleLabel(kind: "private", value: "private"))
    XCTAssertEqual(data.groups[1].rules[3].label, RuleLabel(kind: "country", value: "RU"))
    XCTAssertEqual(data.groups[2].rules[0].label, RuleLabel(kind: "brand", value: "YouTube"))
    // The read site file gives sizes; a list it lacks and the missing network file give none.
    XCTAssertEqual(data.groups[2].rules[0].list, RuleListView(kind: .sites, code: "youtube", count: 3))
    XCTAssertEqual(data.groups[1].rules[2].list?.count, 2)
    XCTAssertNil(data.groups[0].rules[0].list?.count)
    XCTAssertNil(data.groups[1].rules[3].list?.count)
    XCTAssertEqual(data.managed, [ManagedListView(action: .block, url: "https://lists.example/block.txt")])
    XCTAssertTrue(data.proxyFallback)
    XCTAssertEqual(data.networkNote, data.domainStrategy, "the profile has network rules")
    XCTAssertEqual(data.ruleCount, 10)
    XCTAssertEqual(data.dns.resolvers.map(\.type), ["DoH", "DoU"])
    XCTAssertEqual(data.dns.resolvers[0].host, "dns.example")
    XCTAssertEqual(data.dns.resolvers[0].route, .proxy)
    XCTAssertEqual(data.dns.resolvers[1].answers, "all")
    XCTAssertEqual(data.dns.hosts, [HostView(name: "router.lan", address: "192.168.1.1")])
    XCTAssertTrue(data.dns.fakeDns)

    // Chips: named lists and labels first, then single sites; sizes from the file.
    let direct = RuleChips.chips(data.groups[1], overview: data)
    XCTAssertEqual(direct.map(\.rule), ["domain:ru", "geosite:private", "geoip:ru", "lkfl2.nalog.ru", "192.0.2.0/24"])
    XCTAssertEqual(direct[0].text, String(localized: "All .\("ru") sites"))
    XCTAssertEqual(direct[1].text, "\(String(localized: "Local network")) · \(String(localized: "\(2) sites"))")
    XCTAssertEqual(RuleChips.chips(data.groups[2], overview: data).first?.text, "YouTube · \(String(localized: "\(3) sites"))")
  }

  func testUnreadFilesLeaveListsWithoutSizes() throws {
    let missing = RoutingFiles(sites: directory.appendingPathComponent("none/geosite.dat").path,
                               networks: directory.appendingPathComponent("none/geoip.dat").path)
    for files in [missing, RoutingFiles()] {
      let data = try overview(files)
      let lists = data.groups.flatMap(\.rules).compactMap(\.list)
      XCTAssertEqual(lists.count, 4)
      XCTAssertTrue(lists.allSatisfy { $0.count == nil }, "an unread file has no sizes")
      // Its chips show only the kind of list.
      let chip = RuleChips.chips(data.groups[2], overview: data)[0]
      XCTAssertEqual(chip.text, "YouTube · \(String(localized: "sites"))")
      XCTAssertNil(data.overlaps, "overlaps wait for the lists")
    }
  }

  func testARefusedProfileIsInvalidRoutingNotACrash() async throws {
    XCTAssertThrowsError(try RoutingExplain.request("routingOverview", payload: ["profile": "[1, 2]"])) {
      XCTAssertEqual($0 as? RoutingExplain.Failure, .invalidRouting)
    }
    XCTAssertThrowsError(try RoutingExplain.request("routingCheck", payload: ["profile": "not a profile", "target": "example.com"])) {
      XCTAssertEqual($0 as? RoutingExplain.Failure, .invalidRouting)
    }
    // A malformed request is another failure.
    XCTAssertThrowsError(try RoutingExplain.request("routingOverview", payload: ["profiles": "{}"])) {
      XCTAssertEqual($0 as? RoutingExplain.Failure, .failed)
    }
    let cache = RoutingExplainCache()
    let key = RoutingExplainCache.OverviewKey(profile: "[1, 2]", files: RoutingFiles(), udp: true)
    await cache.load(key)
    XCTAssertEqual(cache.overview(key), .invalid)
    await cache.loadCounts(["[1, 2]", profile])
    XCTAssertEqual(cache.counts["[1, 2]"], .some(nil))
    XCTAssertEqual(cache.counts[profile], 10)
  }

  func testCheckSaysWhereASiteOrAnAddressStops() async throws {
    let files = RoutingFiles(sites: try geosite(["youtube": ["youtube.com", "youtube.ru"]]))
    var settings = IOSTunnelSettings()
    let all = RoutingNetworkRoutes(settings)
    // The first group that matches decides; later ones are named.
    let ru = try await RoutingExplain.check(profile: profile, files: files, target: "https://www.youtube.ru/watch", routes: all)
    XCTAssertEqual(ru.target, .name("www.youtube.ru"))
    XCTAssertEqual(ru.hit, RuleHit(action: .direct, rule: "domain:ru"))
    XCTAssertEqual(ru.alsoMatch, [RuleHit(action: .proxy, rule: "geosite:youtube")])
    XCTAssertEqual(ru.unchecked, [], "the read file has no such list: it takes nothing")
    XCTAssertFalse(ru.uncertain)
    XCTAssertEqual(RoutingCheckOutcome.site(ru).step, 2)
    XCTAssertEqual(RoutingCheckOutcome.site(ru).marked, ru.hit)
    // Without the file, the lists before the decision are not checked.
    let unread = try await RoutingExplain.check(profile: profile, files: RoutingFiles(), target: "www.youtube.ru", routes: all)
    XCTAssertEqual(unread.hit, RuleHit(action: .direct, rule: "domain:ru"))
    XCTAssertEqual(unread.unchecked, ["geosite:unread-list"])
    XCTAssertTrue(unread.uncertain)
    // No rule: everything else, the server (provisional while DirectIp can still win).
    let other = try await RoutingExplain.check(profile: profile, files: files, target: "example.org", routes: all)
    XCTAssertNil(other.hit)
    XCTAssertEqual(other.action, .proxy)
    XCTAssertEqual(other.note, "addressNext")
    XCTAssertTrue(other.uncertain)
    XCTAssertEqual(RoutingCheckOutcome.site(other).step, 3)
    // No profile: nothing takes it.
    let none = try await RoutingExplain.check(profile: nil, files: RoutingFiles(), target: "192.0.2.1", routes: all)
    XCTAssertEqual(none.target, .address("192.0.2.1"))
    XCTAssertEqual(none.action, .proxy)
    XCTAssertFalse(none.uncertain)
    // Effective tunnel routes exclude discovery multicast when includeAllNetworks is off.
    let multicast = try await RoutingExplain.check(profile: profile, files: files, target: "224.0.0.251", routes: all)
    XCTAssertTrue(multicast.outsideVpn)
    // The network routes keep an address out of the VPN: the rules never see it,
    // while the required FakeDNS pool stays inside the VPN.
    settings.includedRoutes = ["10.0.0.0/8"]
    let narrow = RoutingNetworkRoutes(settings)
    let outside = try await RoutingExplain.check(profile: profile, files: files, target: "192.0.2.1", routes: narrow)
    XCTAssertTrue(outside.outsideVpn)
    XCTAssertEqual(RoutingCheckOutcome.site(outside).step, 1)
    let fakeDns = try await RoutingExplain.check(profile: profile, files: files, target: "198.18.0.5", routes: narrow)
    XCTAssertFalse(fakeDns.outsideVpn)
    // Neither a site nor an address.
    let typo = try await RoutingExplain.check(profile: profile, files: files, target: "exa mple", routes: all)
    XCTAssertNil(typo.target)
    XCTAssertNil(RoutingCheckOutcome.site(typo).step)
  }

  func testAWordFindsTheRuleNamedLikeIt() throws {
    let data = try overview(RoutingFiles())
    XCTAssertTrue(RoutingCheckOutcome.isWord("youtube"))
    XCTAssertFalse(RoutingCheckOutcome.isWord("youtube.com"))
    XCTAssertEqual(RoutingCheckOutcome.namedRule("YouTube", in: data), RuleHit(action: .proxy, rule: "geosite:youtube"))
    XCTAssertEqual(RoutingCheckOutcome.namedRule("tracker", in: data), RuleHit(action: .block, rule: "keyword:tracker"))
    // Downloaded lists come after every rule.
    XCTAssertEqual(RoutingCheckOutcome.namedRule("lists", in: data), RuleHit(action: .block, rule: "https://lists.example/block.txt"))
    XCTAssertNil(RoutingCheckOutcome.namedRule("discord", in: data))
    XCTAssertEqual(RoutingCheckOutcome.named(RuleHit(action: .block, rule: "keyword:tracker")).step, 2)
    XCTAssertNil(RoutingCheckOutcome.nothingNamed("discord").step)
  }

  func testChipsFoldIntoTwoRowsAndTheCheckedOneIsPulledOut() {
    let widths: [CGFloat] = [60, 60, 60, 60, 60, 60, 60, 60]
    let more: (Int) -> CGFloat = { _ in 40 }
    // 130 points hold two chips a row: all eight do not fit in two rows.
    let folded = RuleChips.fold(widths: widths, moreWidth: more, width: 130, spacing: 5, rows: 2)
    XCTAssertEqual(folded.shown, [0, 1, 2])
    XCTAssertEqual(folded.more, 5)
    // The chip a check stops at is shown in place of the last one that fits.
    let pinned = RuleChips.fold(widths: widths, moreWidth: more, width: 130, spacing: 5, rows: 2, pinned: [6])
    XCTAssertEqual(pinned.shown, [0, 1, 6])
    XCTAssertEqual(pinned.more, 5)
    // Few enough chips all show, without "N more".
    XCTAssertEqual(RuleChips.fold(widths: [60, 60], moreWidth: more, width: 130, spacing: 5, rows: 2).more, 0)
  }

  func testCountryNamesComeFromThePlatform() {
    let country = RuleLabel(kind: "country", value: "RU")
    XCTAssertEqual(RoutingWords.label(country, locale: Locale(identifier: "en")), "Russia")
    XCTAssertEqual(RoutingWords.label(country, locale: Locale(identifier: "ru")), "Россия")
    XCTAssertEqual(RoutingWords.label(RuleLabel(kind: "list", value: "category-ru")), "category-ru")
    XCTAssertEqual(RoutingWords.label(RuleLabel(kind: "site", value: "example.com")), "example.com")
    let inverted = RuleView(text: "geoip:!ru", field: "ips", label: country, list: RuleListView(kind: .networks, code: "ru", count: nil), inverted: true)
    XCTAssertEqual(RoutingWords.label(inverted, locale: Locale(identifier: "en")), String(localized: "Not \("Russia")"))
    let cidr = RuleView(text: "!192.0.2.0/24", field: "ips", label: RuleLabel(kind: "raw", value: "!192.0.2.0/24"), list: nil, inverted: true)
    XCTAssertEqual(RoutingWords.label(cidr, locale: Locale(identifier: "en")), "!192.0.2.0/24")
  }

  func testDescribeReportsExtFileKindAndPlainRuleFlagFromRust() throws {
    let extIp: RuleMeaning = try RoutingExplain.decode(RoutingExplain.request("routingDescribe", payload: ["rule": "ext-ip:custom.dat:ru"]))
    XCTAssertEqual(extIp.form, "extFile")
    XCTAssertEqual(extIp.kind, .networks)
    XCTAssertTrue(extIp.isNetwork)
    let extSite: RuleMeaning = try RoutingExplain.decode(RoutingExplain.request("routingDescribe", payload: ["rule": "ext:custom.dat:ru"]))
    XCTAssertEqual(extSite.form, "extFile")
    XCTAssertEqual(extSite.kind, .sites)
    XCTAssertFalse(extSite.isNetwork)
    let data = try overview(RoutingFiles())
    XCTAssertTrue(data.groups[1].rules[1].plain)
    XCTAssertFalse(data.groups[1].rules[0].plain)
  }

  func testEditorViewAndChipMeaningKeepSameTextSiteAndIpRulesSeparate() throws {
    let json = """
    {"RouteOrder":"block-direct-proxy","DirectSites":["192.0.2.1"],"ProxyIp":["192.0.2.1"]}
    """
    let data: RoutingOverviewData = try RoutingExplain.decode(RoutingExplain.request("routingOverview", payload: ["profile": json]))
    var labels: [RuleViewKey: RuleView] = [:]
    for group in data.groups { for rule in group.rules { labels[RuleViewKey(field: rule.field, text: rule.text)] = rule } }
    let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
    var draft = RoutingDraft(nil)
    draft.load(object)
    let directView = RoutingWords.editorView(rule: "192.0.2.1", sites: draft.sites(.direct), labels: labels)
    let proxyView = RoutingWords.editorView(rule: "192.0.2.1", sites: draft.sites(.proxy), labels: labels)
    XCTAssertEqual(directView?.field, "sites")
    XCTAssertEqual(directView?.plain, true)
    XCTAssertEqual(proxyView?.field, "ips")
    XCTAssertEqual(proxyView?.plain, false)

    // Reverse group order must yield the exact same per-field plain flags.
    let reversed = """
    {"RouteOrder":"proxy-direct-block","DirectSites":["192.0.2.1"],"ProxyIp":["192.0.2.1"]}
    """
    let revData: RoutingOverviewData = try RoutingExplain.decode(RoutingExplain.request("routingOverview", payload: ["profile": reversed]))
    var revLabels: [RuleViewKey: RuleView] = [:]
    for group in revData.groups { for rule in group.rules { revLabels[RuleViewKey(field: rule.field, text: rule.text)] = rule } }
    XCTAssertEqual(RoutingWords.editorView(rule: "192.0.2.1", sites: draft.sites(.direct), labels: revLabels)?.plain, true)
    XCTAssertEqual(RoutingWords.editorView(rule: "192.0.2.1", sites: draft.sites(.proxy), labels: revLabels)?.plain, false)

    // Chip detail meaning distinguishes IP-shaped site rule (plain substring match) from IP rule (address match).
    let described: RuleMeaning = try RoutingExplain.decode(RoutingExplain.request("routingDescribe", payload: ["rule": "192.0.2.1"]))
    XCTAssertEqual(described.form, "address")
    let directMeaning = try XCTUnwrap(RoutingWords.chipMeaning(rule: "192.0.2.1", view: directView, described: described))
    XCTAssertEqual(directMeaning.form, "plain")
    XCTAssertEqual(directMeaning.suggestion, "domain:192.0.2.1")
    XCTAssertTrue(RoutingWords.meaning(directMeaning).contains("192.0.2.1.example.net"))
    let proxyMeaning = try XCTUnwrap(RoutingWords.chipMeaning(rule: "192.0.2.1", view: proxyView, described: described))
    XCTAssertEqual(proxyMeaning.form, "address")
    XCTAssertEqual(RoutingWords.meaning(proxyMeaning), String(localized: "The address \("192.0.2.1")."))
  }

  func testServerNodeDistinguishesPlainLinksFromProviderRouting() {
    let plain = ServerNode(raw: ["id": "n1", "name": "VLESS", "format": "xrayProfile"], subscriptionID: "s1")
    XCTAssertFalse(plain.serverRouting)
    let routed = ServerNode(raw: ["id": "n2", "name": "Config", "format": "xrayProfile", "serverRouting": true], subscriptionID: "s1")
    XCTAssertTrue(routed.serverRouting)
  }

  func testKillSwitchWithIPv4OnlyIncludedRoutesMatchesTunnelSettingsFactoryIPv6Protection() {
    var ipv4Only = IOSTunnelSettings()
    ipv4Only.includeAllNetworks = false
    ipv4Only.includedRoutes = ["10.0.0.0/8"]
    ipv4Only.excludedRoutes = ["198.18.0.0/15", "fc00::/7"]
    XCTAssertFalse(TunnelSettingsFactory.routesIPv6(includedRoutes: ipv4Only.includedRoutes))
    XCTAssertEqual(TunnelSettingsFactory.dnsServers(includedRoutes: ipv4Only.includedRoutes), ["198.18.0.1"])
    let ipv4Payload = RoutingNetworkRoutes(ipv4Only).payload
    let ipv4Excluded = (ipv4Payload["excluded"] as? [String]) ?? []
    XCTAssertFalse(ipv4Excluded.contains("198.18.0.0/15"), "IPv4 FakeDNS/DNS must stay protected")
    XCTAssertTrue(ipv4Excluded.contains("fc00::/7"), "IPv6 exclusions must not claim IPv6 protection when includedRoutes is IPv4-only")

    // With includeAllNetworks=true, Rust routePlan preview expands baseIncluded to dual-stack
    // (0.0.0.0/0 and ::/0) so IPv4 and IPv6 FakeDNS are both protected in the preview.
    var strictIPv4Only = ipv4Only
    strictIPv4Only.includeAllNetworks = true
    let strictPayload = RoutingNetworkRoutes(strictIPv4Only).payload
    XCTAssertEqual(strictPayload["included"] as? [String], ["0.0.0.0/0", "::/0"])
    XCTAssertEqual(strictPayload["includeAll"] as? Bool, true)
    let strictExcluded = (strictPayload["excluded"] as? [String]) ?? []
    XCTAssertFalse(strictExcluded.contains("198.18.0.0/15"), "IPv4 FakeDNS/DNS must stay protected")
    XCTAssertFalse(strictExcluded.contains("fc00::/7"), "IPv6 FakeDNS must be protected when includeAllNetworks captures dual-stack")
    XCTAssertTrue(strictExcluded.contains("fd00::/8"), "Non-overlapping ULA remainder must stay excluded")

    var dualStack = strictIPv4Only
    dualStack.includedRoutes = ["10.0.0.0/8", "::/0"]
    XCTAssertTrue(TunnelSettingsFactory.routesIPv6(includedRoutes: dualStack.includedRoutes))
    XCTAssertEqual(TunnelSettingsFactory.dnsServers(includedRoutes: dualStack.includedRoutes), ["198.18.0.1", "2001:2::1"])
    let dualPayload = RoutingNetworkRoutes(dualStack).payload
    let dualExcluded = (dualPayload["excluded"] as? [String]) ?? []
    XCTAssertFalse(dualExcluded.contains("fc00::/7"), "IPv6 FakeDNS must be protected when IPv6 is routed")
    XCTAssertTrue(dualExcluded.contains("fd00::/8"), "Non-overlapping ULA remainder must stay excluded")

    var splitV6Excluded = IOSTunnelSettings()
    splitV6Excluded.includedRoutes = ["10.0.0.0/8", "2001:db8::/32"]
    splitV6Excluded.excludedRoutes = ["2001:db8::/32", "fc00::/7"]
    let splitPayload = RoutingNetworkRoutes(splitV6Excluded).payload
    let splitIncluded = (splitPayload["included"] as? [String]) ?? []
    let splitExcluded = (splitPayload["excluded"] as? [String]) ?? []
    XCTAssertFalse(splitIncluded.contains("fc00::/18"))
    XCTAssertFalse(splitIncluded.contains("2001:2::1/128"))
    XCTAssertTrue(splitExcluded.contains("fc00::/7"))
  }
}
