import XCTest
@testable import Elarni

/// The cache key of a profile's overview without a selected server or a running tunnel.
func policyKey(_ profileJSON: String) -> RoutingExplainCache.PolicyKey {
  RoutingExplainCache.PolicyKey(
    profileID: "p1", profileJSON: profileJSON, files: RoutingFiles(), isViewedOnly: false,
    catalogRevision: 1, coordinatedRevision: 1, selectedID: nil, serverCarriesUdp: true,
    serverRouting: false, systemDNSUnavailable: false, liveSession: nil, liveRevision: nil,
    livePolicySequence: nil, liveUnknown: false, usingPreviousConfig: false
  )
}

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

  private func policyOverview(_ files: RoutingFiles) throws -> PolicyOverviewData {
    try RoutingExplain.decode(RoutingExplain.request("routingOverview", payload: ["policyVersion": 1, "profile": profile, "files": files.payload]))
  }

  /// The chips of one of the profile's own groups.
  private func chips(_ action: RuleAction, _ overview: PolicyOverviewData) throws -> [RuleChip] {
    let rule = try XCTUnwrap(overview.rules.first { if case .builtin(action, _) = $0.origin { true } else { false } })
    return RuleChips.policyChips(rule, overview: overview)
  }

  func testOverviewDecodesGroupsInRunOrderWithListSizesAndLabels() throws {
    let sites = try geosite(["youtube": ["youtube.com", "youtube.ru", "ytimg.com"], "private": ["lan", "local"]])
    let files = RoutingFiles(sites: sites, networks: directory.appendingPathComponent("missing-geoip.dat").path)
    let data = try overview(files)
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
    let policy = try policyOverview(files)
    let direct = try chips(.direct, policy)
    XCTAssertEqual(direct.map(\.rule), ["domain:ru", "geosite:private", "geoip:ru", "lkfl2.nalog.ru", "192.0.2.0/24"])
    XCTAssertEqual(direct[0].text, String(localized: "All .\("ru") sites"))
    XCTAssertEqual(direct[1].text, "\(String(localized: "Local network")) · \(String(localized: "\(2) sites"))")
    XCTAssertEqual(try chips(.proxy, policy).first?.text, "YouTube · \(String(localized: "\(3) sites"))")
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
      let chip = try chips(.proxy, policyOverview(files))[0]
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
    let key = policyKey("[1, 2]")
    await cache.loadPolicy(key, profileJSON: "[1, 2]") { ["policyVersion": 1, "profile": "[1, 2]"] }
    XCTAssertEqual(cache.policyOverview(key), .invalid)
    await cache.loadCounts(["[1, 2]", profile])
    XCTAssertEqual(cache.counts["[1, 2]"], .some(nil))
    XCTAssertEqual(cache.counts[profile], 10)
  }

  func testCheckSaysWhereASiteOrAnAddressStops() async throws {
    let files = RoutingFiles(sites: try geosite(["youtube": ["youtube.com", "youtube.ru"]]))
    var settings = IOSTunnelSettings()
    let all = RoutingNetworkRoutes(settings)
    // The step of the path the page marks, and its rule.
    func outcome(_ target: String, _ routes: RoutingNetworkRoutes) async throws -> PolicyCheckOutcome {
      .site(try await RoutingExplain.policyCheck(["policyVersion": 1, "profile": profile, "files": files.payload, "target": target, "routes": routes.payload]))
    }
    // The first group that matches decides; later ones are named.
    let ru = try await RoutingExplain.check(profile: profile, files: files, target: "https://www.youtube.ru/watch", routes: all)
    XCTAssertEqual(ru.target, .name("www.youtube.ru"))
    XCTAssertEqual(ru.hit, RuleHit(action: .direct, rule: "domain:ru"))
    XCTAssertEqual(ru.alsoMatch, [RuleHit(action: .proxy, rule: "geosite:youtube")])
    XCTAssertEqual(ru.unchecked, [], "the read file has no such list: it takes nothing")
    XCTAssertFalse(ru.uncertain)
    let ruOutcome = try await outcome("https://www.youtube.ru/watch", all)
    XCTAssertEqual(ruOutcome.step, 2)
    XCTAssertEqual(ruOutcome.markedHit?.matcher, "domain:ru")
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
    let otherStep = try await outcome("example.org", all).step
    XCTAssertEqual(otherStep, 3)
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
    let outsideStep = try await outcome("192.0.2.1", narrow).step
    XCTAssertEqual(outsideStep, 1)
    let fakeDns = try await RoutingExplain.check(profile: profile, files: files, target: "198.18.0.5", routes: narrow)
    XCTAssertFalse(fakeDns.outsideVpn)
    // Neither a site nor an address.
    let typo = try await RoutingExplain.check(profile: profile, files: files, target: "exa mple", routes: all)
    XCTAssertNil(typo.target)
    let typoStep = try await outcome("exa mple", all).step
    XCTAssertNil(typoStep)
  }

  func testAWordFindsTheRuleNamedLikeIt() throws {
    let data = try policyOverview(RoutingFiles())
    XCTAssertTrue(PolicyCheckOutcome.isWord("youtube"))
    XCTAssertFalse(PolicyCheckOutcome.isWord("youtube.com"))
    func found(_ word: String) -> [String]? {
      PolicyCheckOutcome.namedRule(word, in: data).map { [$0.target.ruleAction?.rawValue ?? "", $0.matcher] }
    }
    XCTAssertEqual(found("YouTube"), ["proxy", "geosite:youtube"])
    XCTAssertEqual(found("tracker"), ["block", "keyword:tracker"])
    XCTAssertEqual(found("lists"), ["block", "https://lists.example/block.txt"])
    XCTAssertNil(found("discord"))
    XCTAssertEqual(PolicyCheckOutcome.named(try XCTUnwrap(PolicyCheckOutcome.namedRule("tracker", in: data))).step, 2)
    XCTAssertNil(PolicyCheckOutcome.nothingNamed("discord").step)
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

  func testPolicyV2OverviewCheckManagedListsDNSEvidenceOverlapUncertaintyAndUnsupportedVersion() async throws {
    let sites = try geosite(["youtube": ["youtube.com"]])
    let files = RoutingFiles(sites: sites, networks: nil)
    let profileJSON = """
    {"Name":"PolicyExplainV2","GlobalProxy":"true","RouteOrder":"block-direct-proxy","DomainStrategy":"IPOnDemand",
     "DirectSites":["domain:direct.lan"],"DirectIp":["10.0.0.0/8"],
     "ManagedSources":[
       {"id":"ml-ready","url":"https://lists.example/media.txt","destination":"block","matchMode":"subdomains"},
       {"id":"ml-missing","url":"https://lists.example/pending.txt","destination":"block","matchMode":"subdomains"}
     ],
     "DnsLookups":{"Version":1,"Resolvers":[{"Type":"DoU","IP":"1.1.1.1"}],"SystemDomains":["secret.corp.lan","direct.lan"]},
     "DnsHosts":{"fixed.lan":"192.0.2.10"},"FakeDNS":"false"}
    """
    let catalog: [String: Any] = [
      "servers": [
        ["server": ["subscriptionId": "s1", "nodeId": "n-a"], "label": "Exit A", "sourceLabel": "Sub1", "carriesUdp": true],
        ["server": ["subscriptionId": "s1", "nodeId": "n-b"], "label": "Exit B", "sourceLabel": "Sub1", "carriesUdp": true],
        ["server": ["subscriptionId": "s1", "nodeId": "n-http"], "label": "HTTP Only", "sourceLabel": "Sub1", "carriesUdp": false],
      ],
      "groups": [
        [
          "id": "g-media", "name": "Media", "strategy": "select", "selectedMemberId": "m-a",
          "members": [
            ["id": "m-a", "server": ["subscriptionId": "s1", "nodeId": "n-a"]],
            ["id": "m-b", "server": ["subscriptionId": "s1", "nodeId": "n-b"]],
          ],
        ],
        [
          "id": "g-auto", "name": "Auto", "strategy": "fallback",
          "members": [["id": "f-1", "server": ["subscriptionId": "s1", "nodeId": "n-a"]]],
        ],
      ],
    ]
    let policy: [String: Any] = [
      "version": 1,
      "rules": [
        ["kind": "custom", "id": "r-secret", "domains": ["full:secret.corp.lan"], "ips": [String](),
         "target": ["kind": "server", "server": ["subscriptionId": "s1", "nodeId": "n-http"]]],
        ["kind": "custom", "id": "r-media", "domains": ["domain:media.test"], "ips": [String](),
         "target": ["kind": "group", "groupId": "g-media"]],
        ["kind": "custom", "id": "r-conflict", "domains": ["domain:media.test"], "ips": [String](),
         "target": ["kind": "server", "server": ["subscriptionId": "s1", "nodeId": "n-a"]]],
        ["kind": "managed", "sourceId": "ml-ready", "target": ["kind": "group", "groupId": "g-media"]],
        ["kind": "managed", "sourceId": "ml-missing", "target": ["kind": "block"]],
        ["kind": "custom", "id": "r-auto", "domains": ["domain:auto.test"], "ips": [String](),
         "target": ["kind": "group", "groupId": "g-auto"]],
        ["kind": "builtin", "action": "block"],
        ["kind": "builtin", "action": "direct"],
        ["kind": "builtin", "action": "proxy"],
      ],
    ]
    let managedLists: [String: Any] = [
      "ml-ready": ["state": "ready", "domains": ["domain:managed-hit.test"]],
      "ml-missing": ["state": "missing"],
    ]
    let runtimeSnapshot: [String: Any] = [
      "policyVersion": 1, "session": "s", "revision": 7, "policySequence": 3, "usingPreviousConfig": false,
      "groups": [
        [
          "groupId": "g-media", "strategy": "select", "generation": 2, "state": "ready", "activeMemberId": "m-b",
          "members": [
            ["memberId": "m-a", "server": ["subscriptionId": "s1", "nodeId": "n-a"], "state": "available", "latencyMs": 95],
            ["memberId": "m-b", "server": ["subscriptionId": "s1", "nodeId": "n-b"], "state": "active", "latencyMs": 21],
          ],
        ],
        [
          "groupId": "g-auto", "strategy": "fallback", "generation": 1, "state": "blocked",
          "members": [
            ["memberId": "f-1", "server": ["subscriptionId": "s1", "nodeId": "n-a"], "state": "unavailable", "reason": "timeout"],
          ],
        ],
      ],
    ]

    let ovPayload: [String: Any] = [
      "policyVersion": 1, "profile": profileJSON, "policy": policy, "catalog": catalog,
      "managedLists": managedLists, "files": files.payload, "runtimeSnapshot": runtimeSnapshot,
      "systemDnsUnavailable": false,
    ]
    let overview = try await RoutingExplain.policyOverview(ovPayload)
    XCTAssertEqual(overview.policyVersion, 1)
    XCTAssertFalse(overview.overlapsComplete)
    XCTAssertTrue(overview.overlaps.contains { $0.ruleId == "r-conflict" && $0.kind == "identicalTextDifferentTarget" })
    XCTAssertTrue((overview.dns.systemSuppressed ?? []).contains { $0.domain == "secret.corp.lan" && $0.ruleId == "r-secret" })
    XCTAssertTrue(overview.warnings.contains { $0.code == "policy_dns_conflict" })

    // Managed ready list matches cleanly with live group active member Exit B and pinned protected DNS.
    var checkBase = ovPayload
    checkBase["target"] = "sub.managed-hit.test"
    let managedCheck = try await RoutingExplain.policyCheck(checkBase)
    XCTAssertEqual(managedCheck.hit?.ruleId, "managed:ml-ready")
    XCTAssertEqual(managedCheck.uncertain, false)
    if case .groupMember(let gName, let member)? = managedCheck.decision?.actualChoice {
      XCTAssertEqual(gName, "Media")
      XCTAssertEqual(member.label, "Exit B")
    } else {
      XCTFail("expected live groupMember actualChoice, got \(String(describing: managedCheck.decision?.actualChoice))")
    }
    XCTAssertEqual(managedCheck.dns?.path, "pinnedToTarget")
    let dnsLines = RoutingWords.policyCheckDNS(try XCTUnwrap(managedCheck.dns), overview.dns, systemDNSUnavailable: false)
    XCTAssertTrue(dnsLines.contains { $0.contains("Media") && $0.contains("Exit B") })

    // Rule after missing managed list + exhausted blocked automatic group -> uncertain + blocked + blocked protected DNS.
    checkBase["target"] = "auto.test"
    let autoCheck = try await RoutingExplain.policyCheck(checkBase)
    XCTAssertEqual(autoCheck.hit?.ruleId, "r-auto")
    XCTAssertTrue(autoCheck.uncertain)
    XCTAssertTrue(autoCheck.uncertaintyReasons.contains("missingManagedList"))
    XCTAssertEqual(autoCheck.decision?.blocked, true)
    XCTAssertEqual(autoCheck.decision?.blockedReason, "no_available_members")
    XCTAssertEqual(autoCheck.dns?.path, "blocked")

    // Protected domain suppresses SystemDomains and flags F6 TCP-only / UDP-DNS conflict.
    checkBase["target"] = "secret.corp.lan"
    let secretCheck = try await RoutingExplain.policyCheck(checkBase)
    XCTAssertEqual(secretCheck.dns?.systemSuppressed, true)
    XCTAssertTrue(secretCheck.dns?.warnings?.contains { $0.code == "policy_dns_conflict" } == true)
    let secretDNSLines = RoutingWords.policyCheckDNS(try XCTUnwrap(secretCheck.dns), overview.dns, systemDNSUnavailable: false)
    XCTAssertTrue(secretDNSLines.contains { $0.contains("HTTP Only") })
    XCTAssertTrue(secretDNSLines.contains { $0.contains("System DNS") })
    XCTAssertTrue(secretDNSLines.contains { $0.contains("TCP") })

    // With FakeDNS enabled, Rust reports `fakeDns` while preserving `pinnedTarget` and Fake DNS evidence.
    var fakePayload = checkBase
    fakePayload["profile"] = profileJSON.replacingOccurrences(of: "\"FakeDNS\":\"false\"", with: "\"FakeDNS\":\"true\"")
    fakePayload["target"] = "sub.managed-hit.test"
    let fakeCheck = try await RoutingExplain.policyCheck(fakePayload)
    XCTAssertEqual(fakeCheck.dns?.path, "fakeDns")
    XCTAssertEqual(fakeCheck.dns?.fake, true)
    let fakeDNSLines = RoutingWords.policyCheckDNS(try XCTUnwrap(fakeCheck.dns), overview.dns, systemDNSUnavailable: false)
    XCTAssertTrue(fakeDNSLines.contains { $0.contains("Media") && $0.contains("Exit B") })
    XCTAssertTrue(fakeDNSLines.contains { $0.contains("Fake DNS") })

    // Unknown response/request policyVersion fails closed with unsupportedVersion.
    var badPayload = ovPayload
    badPayload["policyVersion"] = 2
    do {
      _ = try await RoutingExplain.policyOverview(badPayload)
      XCTFail("unsupported policyVersion 2 must fail closed")
    } catch let failure as RoutingExplain.Failure {
      XCTAssertEqual(failure, .unsupportedVersion)
    }
    // A policy the library refuses keeps the library's code.
    badPayload["policyVersion"] = 1
    badPayload["policy"] = ["version": 1, "rules": "none"] as [String: Any]
    do {
      _ = try await RoutingExplain.policyOverview(badPayload)
      XCTFail("a policy without a list of rules must be refused")
    } catch RoutingStoreError.policy(let refusal) {
      XCTAssertEqual(refusal.code, "policy_invalid")
    }
  }

  func testDirectSourcesWarningsHonorBothStandardAndStrictModes() async throws {
    let outbound: [String: Any] = [
      "protocol": "vless",
      "settings": ["vnext": [["address": "198.51.100.70", "port": 443,
                              "users": [["id": "11111111-1111-4000-8000-000000000001", "encryption": "none"]]]]],
      "streamSettings": ["network": "tcp", "security": "tls", "tlsSettings": ["serverName": "a.example.invalid"]],
    ]
    let routesV2WithDirectAndSystemDNS: [String: Any] = [
      "version": 2,
      "rules": [[
        "id": "builtin:direct", "target": ["kind": "direct"],
        "domains": ["domain:direct.lan"], "ips": [String](),
        "origin": ["kind": "builtin", "action": "direct", "index": 0],
      ]],
      "fallbackAction": "proxy",
      "domainStrategy": "AsIs",
      "dnsServers": ["1.1.1.1"],
      "dnsPolicy": [
        "remote": ["address": "1.1.1.1", "bootstrapIps": [String]()],
        "domestic": ["address": "8.8.8.8", "bootstrapIps": [String]()],
        "lookups": [["address": "1.1.1.1", "bootstrapIps": [String]()]],
        "systemDomains": ["corp.lan"],
      ],
    ]
    let baseRuntime: [String: Any] = ["udpSocketFlows": true, "policyRouting": [
      "version": 1, "revision": 1, "budgetClass": "ios", "servers": [Any](), "groups": [Any](),
    ]]

    // Standard mode (includeAllNetworks == false): SystemDomains keeps DNS Direct alongside routing rules.
    let standardResp = try await RoutingExplain.directSources([
      "policyVersion": 1, "outbound": outbound, "routesV2": routesV2WithDirectAndSystemDNS,
      "socksPort": 10808, "packetBackend": "nativeTun2Proxy", "runtime": baseRuntime,
      "strictKillSwitch": false, "systemDnsUnavailable": false,
    ])
    XCTAssertEqual(standardResp.policyVersion, 1)
    XCTAssertTrue(standardResp.sources.contains { $0.id == .rules })
    XCTAssertTrue(standardResp.sources.contains { $0.id == .dns })
    var standardSettings = IOSTunnelSettings()
    standardSettings.killSwitch = .standard
    let stdWarning = try XCTUnwrap(standardSettings.directWarning(standardResp.sources))
    XCTAssertEqual(stdWarning.mode, .standard)
    XCTAssertNil(standardSettings.strictDirectWarning(standardResp.sources))

    // Strict mode (includeAllNetworks == true): SystemDomains suppressed (no .dns), Direct rules still warned.
    let strictResp = try await RoutingExplain.directSources([
      "policyVersion": 1, "outbound": outbound, "routesV2": routesV2WithDirectAndSystemDNS,
      "socksPort": 10808, "packetBackend": "nativeTun2Proxy", "runtime": baseRuntime,
      "strictKillSwitch": true, "systemDnsUnavailable": true,
    ])
    XCTAssertTrue(strictResp.sources.contains { $0.id == .rules })
    XCTAssertFalse(strictResp.sources.contains { $0.id == .dns })
    var strictSettings = IOSTunnelSettings()
    strictSettings.killSwitch = .strict
    let strWarning = try XCTUnwrap(strictSettings.directWarning(strictResp.sources))
    XCTAssertEqual(strWarning.mode, .strict)
    XCTAssertNil(strictSettings.standardDirectWarning(strictResp.sources))

    // Server-only policy group with no Direct rules and no SystemDomains -> empty directSources in both modes.
    let serverOnlyRoutes: [String: Any] = [
      "version": 2,
      "rules": [[
        "id": "r-grp", "target": ["kind": "group", "slot": 0],
        "domains": ["domain:media.test"], "ips": [String](),
        "origin": ["kind": "custom", "index": 0],
      ]],
      "fallbackAction": "proxy", "domainStrategy": "AsIs", "dnsServers": ["1.1.1.1"],
    ]
    let serverOnlyRuntime: [String: Any] = [
      "udpSocketFlows": true,
      "policyRouting": [
        "version": 1, "revision": 1, "budgetClass": "ios",
        "servers": [["slot": 0, "server": outbound, "preferredIp": "automatic"]],
        "groups": [["slot": 0, "strategy": "select", "members": [0], "selected": 0]],
      ],
    ]
    for strict in [false, true] {
      let resp = try await RoutingExplain.directSources([
        "policyVersion": 1, "outbound": outbound, "routesV2": serverOnlyRoutes,
        "socksPort": 10808, "packetBackend": "nativeTun2Proxy", "runtime": serverOnlyRuntime,
        "strictKillSwitch": strict, "systemDnsUnavailable": strict,
      ])
      XCTAssertTrue(resp.sources.isEmpty, "server-only group must not trigger Direct warning (strict=\(strict))")
      XCTAssertNil(standardSettings.directWarning(resp.sources))
      XCTAssertNil(strictSettings.directWarning(resp.sources))
    }
  }

  // The page left and opened again while its overview loads: the second visit waits for the running load.
  @MainActor
  func testAnOverviewWhoseFirstReaderLeftIsReadyForTheNext() async {
    let cache = RoutingExplainCache()
    let profileJSON = #"{"Name":"Reopened","GlobalProxy":"true","RouteOrder":"block-direct-proxy","BlockSites":["domain:blocked.test"]}"#
    let key = policyKey(profileJSON)
    let load = { await cache.loadPolicy(key, profileJSON: profileJSON) {
      ["policyVersion": 1, "profile": profileJSON, "files": RoutingFiles().payload]
    } }
    let left = Task { await load() }
    while cache.policyOverview(key) == nil { await Task.yield() }
    left.cancel()
    await load()
    XCTAssertNotNil(cache.policyOverview(key)?.data)
    await left.value
    XCTAssertNotNil(cache.policyOverview(key)?.data, "the cancelled load removed the overview")
  }

  // A full cache makes room before a load, not after it: by then another profile may be on the screen.
  @MainActor
  func testALoadThatEndsLateKeepsTheOverviewOnTheScreen() async {
    let cache = RoutingExplainCache()
    func load(_ id: Int) async -> RoutingExplainCache.PolicyKey {
      let profileJSON = #"{"Name":"\#(id)","GlobalProxy":"true","RouteOrder":"block-direct-proxy","BlockSites":["domain:blocked.test"]}"#
      let key = RoutingExplainCache.PolicyKey(
        profileID: "p\(id)", profileJSON: profileJSON, files: RoutingFiles(), isViewedOnly: false,
        catalogRevision: 1, coordinatedRevision: 1, selectedID: nil, serverCarriesUdp: true,
        serverRouting: false, systemDNSUnavailable: false, liveSession: nil, liveRevision: nil,
        livePolicySequence: nil, liveUnknown: false, usingPreviousConfig: false
      )
      await cache.loadPolicy(key, profileJSON: profileJSON) {
        ["policyVersion": 1, "profile": profileJSON, "files": RoutingFiles().payload]
      }
      return key
    }
    for id in 0..<24 { _ = await load(id) }
    let late = Task { await load(24) }
    while !cache.policyOverviews.values.contains(.loading) { await Task.yield() }
    let shown = await load(0)
    XCTAssertNotNil(cache.policyOverview(shown)?.data)
    let other = await late.value
    XCTAssertNotNil(cache.policyOverview(other)?.data)
    XCTAssertNotNil(cache.policyOverview(shown)?.data, "the late load removed the overview on the screen")
  }

  /// - Unsupported Overview fails closed to `.unavailable` (never falling back to `nil` profile / Default Proxy).
  /// - Exact Go wire reason codes map to localized group/degraded/member copy without falsely marking
  ///   individual member failures as whole-group traffic blocks.
  @MainActor
  func testUnsupportedOverviewDecisionFailsClosedAndWireReasonMappings() async throws {
    // Finding 5: resolveCheckProfile fails closed on `.unsupportedVersion`, unlike `.invalid`.
    XCTAssertEqual(RoutingView.resolveCheckProfile(activeProfileID: "p1", overviewState: .unsupportedVersion), .unavailable)
    XCTAssertEqual(RoutingView.resolveCheckProfile(activeProfileID: "p1", overviewState: .loading), .wait)
    XCTAssertEqual(RoutingView.resolveCheckProfile(activeProfileID: "p1", overviewState: .invalid), .check(profileID: nil))
    XCTAssertEqual(RoutingView.resolveCheckProfile(activeProfileID: "p1", overviewState: .failed), .check(profileID: "p1"))
    XCTAssertEqual(RoutingView.resolveCheckProfile(activeProfileID: nil, overviewState: .unsupportedVersion), .check(profileID: nil))

    // Verify RoutingExplainCache transitions to `.unsupportedVersion` on an unsupported policyVersion via real Rust FFI,
    // and that a subsequent `resolveCheckProfile` blocks calling `routingCheck` with a nil profile fallback.
    let cache = RoutingExplainCache()
    let profileJSON = #"{"Name":"BlockedRules","GlobalProxy":"true","RouteOrder":"block-direct-proxy","BlockSites":["domain:blocked.test"]}"#
    let key = policyKey(profileJSON)
    await cache.loadPolicy(key, profileJSON: profileJSON) {
      ["policyVersion": 2, "profile": profileJSON, "files": RoutingFiles().payload]
    }
    XCTAssertEqual(cache.policyOverview(key), .unsupportedVersion)
    XCTAssertEqual(RoutingView.resolveCheckProfile(activeProfileID: "p1", overviewState: cache.policyOverview(key)), .unavailable)

    // Finding 6: exact Go wire group codes (`Vendor/libXray/xray/policy.go`) & member failure codes.
    let genericBlocked = RoutingWords.blockedReason("unknown_code_xyz")
    for (code, expected) in [
      ("empty_group", "Group has no servers"),
      ("member_unavailable", "Selected server unavailable"),
      ("no_available_members", "No available servers"),
      ("all_members_failed", "All servers failed health checks"),
      ("unselected", "No server is selected"),
    ] {
      XCTAssertEqual(RoutingWords.blockedReason(code), expected)
      XCTAssertEqual(RoutingWords.blocked(code), "Blocked · \(expected)")
      XCTAssertNotEqual(expected, genericBlocked, "wire code \(code) fell through to generic blocked text")
    }

    // Every shared code has its own words, as a group's reason or as a member's.
    let genericMember = RoutingWords.memberReason("unknown_code_xyz")
    for code in DiagnosticsAllowlists.policyReasonCodes where code != "unavailable" {
      XCTAssertTrue(RoutingWords.blockedReason(code) != genericBlocked || RoutingWords.memberReason(code) != genericMember,
        "\(code) has no text")
    }

    // `higher_priority_unavailable` is a non-blocked degraded fallback state.
    let degraded = RoutingWords.degradedReason("higher_priority_unavailable")
    XCTAssertEqual(degraded, "Higher-priority server is unavailable")
    XCTAssertEqual(RoutingWords.blockedReason("higher_priority_unavailable"), degraded)

    // Individual member failure reasons NEVER claim whole-group traffic is blocked.
    for (code, expectedSubstring) in [
      ("unprepared", "Not prepared"),
      ("unavailable", "Unavailable"),
      ("probe", "Health check failed"),
      ("stalled", "stalled"),
      ("dial", "Connection failed"),
      ("silent", "No response"),
      ("unresolved", "resolved"),
    ] {
      let text = RoutingWords.memberReason(code)
      XCTAssertTrue(text.localizedCaseInsensitiveContains(expectedSubstring), "\(code) -> \(text)")
      XCTAssertFalse(text.localizedCaseInsensitiveContains("blocked"), "member failure \(code) falsely says blocked: \(text)")
    }
  }
}
