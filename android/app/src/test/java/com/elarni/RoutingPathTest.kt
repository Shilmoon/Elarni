package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class RoutingPathTest {
    @get:Rule val folder = TemporaryFolder()

    // routingOverview's answer for native/elarni-domain's ffi_profile() with its test geofiles read (routing_explain_tests.rs).
    private val overviewJson = """{
        "schemaVersion": 1,
        "groups": [
          {"action": "block", "rules": [
            {"text": "geosite:google@cn", "field": "sites", "label": {"kind": "list", "value": "google@cn"}, "list": {"kind": "sites", "code": "google", "count": 2}, "inverted": false}]},
          {"action": "direct", "rules": [
            {"text": "domain:ru", "field": "sites", "label": {"kind": "tld", "value": "ru"}, "list": null, "inverted": false},
            {"text": "geoip:ru", "field": "ips", "label": {"kind": "country", "value": "RU"}, "list": {"kind": "networks", "code": "ru", "count": 3}, "inverted": false},
            {"text": "geoip:!cn", "field": "ips", "label": {"kind": "country", "value": "CN"}, "list": {"kind": "networks", "code": "cn", "count": 1}, "inverted": true, "plain": false}]},
          {"action": "proxy", "rules": [
            {"text": "geosite:youtube", "field": "sites", "label": {"kind": "brand", "value": "YouTube"}, "list": {"kind": "sites", "code": "youtube", "count": 26}, "inverted": false, "plain": false},
            {"text": "geosite:telegram", "field": "sites", "label": {"kind": "brand", "value": "Telegram"}, "list": {"kind": "sites", "code": "telegram", "count": 26}, "inverted": false, "plain": false},
            {"text": "full:www.google.cn", "field": "sites", "label": {"kind": "site", "value": "www.google.cn"}, "list": null, "inverted": false, "plain": false},
            {"text": "DOMAIN:example.com", "field": "sites", "label": {"kind": "raw", "value": "DOMAIN:example.com"}, "list": null, "inverted": false, "plain": true}]}
        ],
        "managed": [{"action": "block", "url": "https://lists.example/ads.txt"}],
        "proxyFallback": true,
        "domainStrategy": "IPIfNonMatch",
        "networkNote": "IPIfNonMatch",
        "dns": {
          "resolvers": [
            {"type": "DoH", "address": "https://cloudflare-dns.com/dns-query", "host": "cloudflare-dns.com", "route": "proxy", "forced": true, "answers": "all", "sites": [], "lists": []},
            {"type": "DoU", "address": "77.88.8.8", "host": "77.88.8.8", "route": null, "forced": false, "answers": "sites",
             "sites": [{"text": "domain:ru", "field": "sites", "label": {"kind": "tld", "value": "ru"}, "list": null, "inverted": false}], "lists": ["https://lists.example/ru.txt"]}],
          "system": {"names": ["*.corp.lan", "nas.home.arpa"]},
          "hosts": [{"name": "*.internal.lan", "address": "192.0.2.11", "wildcard": true}, {"name": "router.lan", "address": "192.168.1.1", "wildcard": false}],
          "fakeDns": true
        },
        "overlaps": [
          {"action": "proxy", "rule": "full:www.google.cn", "sites": true, "taken": 1, "whole": 1, "checked": 1, "complete": true, "never": true,
           "examples": [{"item": "www.google.cn", "action": "block", "rule": "geosite:google@cn"}]},
          {"action": "proxy", "rule": "geosite:youtube", "sites": true, "taken": 3, "whole": 0, "checked": 26, "complete": true, "never": false, "examples": []}
        ]
    }"""
    private val overview = RoutingExplain.overview(JSONObject(overviewJson))

    @Test fun overviewReadsGroupsListsDnsAndOverlaps() {
        assertEquals(listOf(PathAction.Block, PathAction.Direct, PathAction.Proxy), overview.groups.map { it.action })
        val google = overview.groups[0].rules.single()
        assertEquals(PathRule("geosite:google@cn", "sites", PathLabel("list", "google@cn"), "sites", 2, false), google)
        val country = overview.groups[1].rules[1]
        assertEquals("ips", country.field); assertEquals(PathLabel("country", "RU"), country.label); assertEquals("networks", country.listKind); assertEquals(3, country.count)
        assertTrue(overview.groups[1].rules[2].inverted)
        assertEquals(PathLabel("country", "CN"), overview.groups[1].rules[2].label)
        assertTrue(overview.groups[2].rules[3].plain)
        assertFalse(overview.groups[2].rules[2].plain)
        val tld = overview.groups[1].rules[0]
        assertNull("A rule that names no list has no kind", tld.listKind); assertNull(tld.count)
        assertEquals(listOf(PathList(PathAction.Block, "https://lists.example/ads.txt")), overview.managed)
        assertTrue(overview.proxyFallback)
        assertEquals("IPIfNonMatch", overview.networkNote)
        // Eight rules and one downloaded list.
        assertEquals(9, overview.ruleCount)
        assertEquals(PathResolver("DoH", "cloudflare-dns.com", PathAction.Proxy), overview.dns.resolvers[0])
        val second = overview.dns.resolvers[1]
        assertEquals("sites", second.answers); assertNull(second.route)
        assertEquals(listOf("domain:ru"), second.sites.map { it.text })
        assertEquals(listOf("https://lists.example/ru.txt"), second.lists)
        assertEquals(listOf("*.corp.lan", "nas.home.arpa"), overview.dns.system)
        assertEquals(listOf(PathHost("*.internal.lan", "192.0.2.11", true), PathHost("router.lan", "192.168.1.1")), overview.dns.hosts)
        assertTrue(overview.dns.fakeDns)
        assertEquals(PathOverlap(never = true, taken = 1, sites = true, examples = listOf(PathOverlapExample("www.google.cn", PathAction.Block, "geosite:google@cn"))),
            overview.overlaps[PathAction.Proxy to "full:www.google.cn"])
        assertEquals(PathOverlap(never = false, taken = 3, sites = true, examples = emptyList()), overview.overlaps[PathAction.Proxy to "geosite:youtube"])
        assertNull(overview.overlaps[PathAction.Block to "geosite:google@cn"])
        assertEquals("geoip:ru", overview.rule("geoip:ru")?.text)
        assertNull("A downloaded list is no group rule", overview.rule("https://lists.example/ads.txt"))
    }

    @Test fun unreadFilesLeaveSizesAndOverlapsUntold() {
        val unread = JSONObject(overviewJson).apply {
            getJSONArray("groups").getJSONObject(0).getJSONArray("rules").getJSONObject(0).getJSONObject("list").put("count", JSONObject.NULL)
            put("overlaps", JSONObject.NULL); put("networkNote", JSONObject.NULL)
            getJSONObject("dns").put("system", JSONObject.NULL)
        }
        val read = RoutingExplain.overview(unread)
        val rule = read.groups[0].rules.single()
        assertEquals("The kind stays: chips say \"sites\" without a count", "sites", rule.listKind)
        assertNull(rule.count)
        assertTrue(read.overlaps.isEmpty())
        assertNull(read.networkNote)
        assertNull("System DNS off", read.dns.system)
    }

    @Test fun aRefusedProfileIsNoOverviewAndIsNotReadAgain() {
        val request = RoutingExplain.overviewRequest("{\"DirectIp\": [\"not an address\"]}", JSONObject(), true)
        var reads = 0
        // The native bridge reports invalidRouting, as every refusal, as one failure.
        val refused = RoutingExplain.overview(request) { reads++; throw AppFailure("invalid_input") }
        assertNull(refused)
        assertNull(RoutingExplain.overview(request) { reads++; JSONObject(overviewJson) })
        assertEquals(1, reads)
        assertEquals(Result.success<PathOverview?>(null), RoutingExplain.cached(request))
        val other = RoutingExplain.overviewRequest("{}", JSONObject(), false)
        assertNull(RoutingExplain.cached(other))
        assertEquals(9, RoutingExplain.overview(other) { JSONObject(overviewJson) }?.ruleCount)
        assertNull("A refused check is no answer", RoutingExplain.check(RoutingExplain.checkRequest(null, JSONObject(), "x", null)) { throw AppFailure("invalid_input") })
    }

    @Test fun checkReadsTargetHitAndWhatItCannotSee() {
        val site = RoutingExplain.check(JSONObject("""{"schemaVersion": 1, "target": {"name": "www.youtube.com"}, "outsideVpn": false, "action": "proxy",
            "hit": {"action": "proxy", "rule": "geosite:youtube"}, "alsoMatch": [], "unchecked": [], "note": null, "uncertain": false}"""))
        assertEquals(PathCheck("www.youtube.com", null, false, PathAction.Proxy, PathAction.Proxy to "geosite:youtube", emptyList(), null, uncertain = false), site)
        assertTrue(site.valid)
        val unread = RoutingExplain.check(JSONObject("""{"target": {"name": "example.org"}, "outsideVpn": false, "action": "proxy", "hit": null, "alsoMatch": [],
            "unchecked": ["geosite:google@cn", "https://lists.example/ads.txt"], "note": "addressNext", "uncertain": true}"""))
        assertNull(unread.hit); assertEquals("addressNext", unread.note); assertEquals(2, unread.unchecked.size); assertTrue(unread.uncertain)
        val outside = RoutingExplain.check(JSONObject("""{"target": {"address": "192.168.1.10"}, "outsideVpn": true, "action": null, "hit": null, "alsoMatch": [], "unchecked": [], "note": null}"""))
        assertEquals("192.168.1.10", outside.address); assertTrue(outside.outsideVpn); assertNull(outside.action); assertFalse(outside.uncertain)
        val none = RoutingExplain.check(JSONObject("""{"target": null, "outsideVpn": false, "action": null, "hit": null, "alsoMatch": [], "unchecked": [], "note": null}"""))
        assertFalse(none.valid); assertNull(none.dns)
        // How the name is looked up (native/elarni-domain/tests/fixtures/routing_explain.json's dns cases).
        val fixed = RoutingExplain.check(JSONObject("""{"target": {"name": "db.internal.lan"}, "outsideVpn": false, "action": "proxy", "hit": null, "alsoMatch": [], "unchecked": [],
            "note": null, "dns": {"fake": false, "fixed": {"address": "192.0.2.10", "name": "db.internal.lan", "wildcard": false}, "resolvers": [], "system": null, "uncertain": false}}"""))
        assertEquals(PathDnsCheck(PathHost("db.internal.lan", "192.0.2.10"), null, false, emptyList(), false), fixed.dns)
        val system = RoutingExplain.check(JSONObject("""{"target": {"name": "git.corp.lan"}, "outsideVpn": false, "action": "proxy", "hit": null, "alsoMatch": [], "unchecked": [],
            "note": null, "dns": {"fake": true, "fixed": null, "resolvers": [0, 2], "system": "*.corp.lan", "uncertain": true}}"""))
        assertEquals(PathDnsCheck(null, "*.corp.lan", true, listOf(0, 2), true), system.dns)
        val extIp = RoutingExplain.meaning(JSONObject("""{"form": "extFile", "file": "custom.dat", "kind": "networks"}"""))
        assertTrue(extIp.network)
        val extSite = RoutingExplain.meaning(JSONObject("""{"form": "extFile", "file": "custom.dat", "kind": "sites"}"""))
        assertFalse(extSite.network)
    }

    @Test fun editorViewAndChipMeaningKeepSameTextSiteAndIpRulesSeparate() {
        val draft = RoutingDraft.load(JSONObject("""{"RouteOrder":"block-direct-proxy","DirectSites":["192.0.2.1"],"ProxyIp":["192.0.2.1"]}"""))
        val sameTextOverview = RoutingExplain.overview(JSONObject("""{
            "schemaVersion": 1,
            "groups": [
              {"action": "direct", "rules": [{"text": "192.0.2.1", "field": "sites", "label": {"kind": "raw", "value": "192.0.2.1"}, "list": null, "inverted": false, "plain": true}]},
              {"action": "proxy", "rules": [{"text": "192.0.2.1", "field": "ips", "label": {"kind": "raw", "value": "192.0.2.1"}, "list": null, "inverted": false, "plain": false}]}
            ],
            "managed": [], "proxyFallback": true, "domainStrategy": "IPIfNonMatch", "networkNote": "IPIfNonMatch",
            "dns": {"resolvers": [], "second": null, "hosts": [], "fakeDns": false}, "overlaps": []
        }"""))
        val labels = mutableMapOf<Pair<String, String>, PathRule>()
        sameTextOverview.groups.forEach { group -> group.rules.forEach { labels[it.field to it.text] = it } }
        val directView = RoutingExplain.editorView("192.0.2.1", draft.sites(PathAction.Direct), labels)
        val proxyView = RoutingExplain.editorView("192.0.2.1", draft.sites(PathAction.Proxy), labels)
        assertEquals("sites", directView?.field); assertEquals(true, directView?.plain)
        assertEquals("ips", proxyView?.field); assertEquals(false, proxyView?.plain)
        val described = RoutingExplain.meaning(JSONObject("""{"form": "address", "address": "192.0.2.1", "valid": true}"""))
        val directMeaning = RoutingExplain.chipMeaning("192.0.2.1", directView, described)!!
        assertEquals("plain", directMeaning.form); assertEquals("domain:192.0.2.1", directMeaning.suggestion)
        val proxyMeaning = RoutingExplain.chipMeaning("192.0.2.1", proxyView, described)!!
        assertEquals("address", proxyMeaning.form); assertNull(proxyMeaning.suggestion)
    }

    @Test fun requestsCarryTheProfileFilesAndRoutesTheLibraryReads() {
        val files = obj("sites" to "/a/geosite.original.dat")
        val check = RoutingExplain.checkRequest(null, files, "example.org", null)
        assertFalse("No profile runs: the library checks with no rules", check.has("profile"))
        assertFalse(check.has("routes"))
        assertEquals("/a/geosite.original.dat", check.getJSONObject("files").getString("sites"))
        val overviewRequest = RoutingExplain.overviewRequest("{}", files, false)
        assertEquals(setOf("profile", "files", "serverCarriesUdp"), overviewRequest.keys().asSequence().toSet())
        assertFalse(overviewRequest.getBoolean("serverCarriesUdp"))
        fun explainRoutes(settings: JSONObject, lockdown: Boolean = false) =
            RoutingExplain.routes(settings, lockdown = lockdown)
        // Outside System VPN the network routes do not apply.
        assertNull(explainRoutes(obj("xrayTunEnabled" to false, "includedRoutes" to org.json.JSONArray(listOf("10.0.0.0/8")))))
        val routes = explainRoutes(obj("xrayTunEnabled" to true, "includedRoutes" to org.json.JSONArray(listOf("10.0.0.0/8")),
            "excludedRoutes" to org.json.JSONArray(listOf("10.1.0.0/16")), "includeAllNetworks" to true))!!
        // includeAllNetworks expands included routes to all IPv4/IPv6 while excluding discovery/loopback.
        assertEquals(listOf("0.0.0.0/0", "::/0"), routes.strings("included"))
        assertTrue(routes.strings("excluded").containsAll(listOf("10.1.0.0/16", "127.0.0.0/8", "224.0.0.0/4")))
        assertTrue(routes.getBoolean("includeAll"))
        // With custom included routes, required FakeDNS / tunnel DNS pools are appended.
        val custom = explainRoutes(obj("xrayTunEnabled" to true, "includedRoutes" to org.json.JSONArray(listOf("10.0.0.0/8")),
            "excludedRoutes" to org.json.JSONArray(listOf("10.1.0.0/16")), "includeAllNetworks" to false))!!
        assertTrue(custom.strings("included").containsAll(listOf("10.0.0.0/8", "198.18.0.0/15", "198.51.100.252/30")))
        assertTrue(custom.strings("excluded").containsAll(listOf("10.1.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "ff00::/8", "127.0.0.0/8", "::1/128")))
        // With IPv6 included, IPv6 FakeDNS / tunnel DNS pools are appended too.
        val defaultRoutes = explainRoutes(obj("xrayTunEnabled" to true, "includedRoutes" to org.json.JSONArray(listOf("0.0.0.0/0", "::/0")),
            "excludedRoutes" to org.json.JSONArray(), "includeAllNetworks" to false))!!
        assertTrue(defaultRoutes.strings("included").containsAll(listOf("198.18.0.0/15", "fc00::/18")))
        assertTrue(defaultRoutes.strings("excluded").containsAll(listOf("224.0.0.0/4", "255.255.255.255/32", "ff00::/8", "127.0.0.0/8", "::1/128")))
        // Under Android lockdown ("Block connections without VPN"), discovery multicast stays inside the VPN while loopback stays excluded.
        val lockdownRoutes = explainRoutes(obj("xrayTunEnabled" to true, "includedRoutes" to org.json.JSONArray(listOf("0.0.0.0/0", "::/0")),
            "excludedRoutes" to org.json.JSONArray(), "includeAllNetworks" to false), lockdown = true)!!
        assertFalse(lockdownRoutes.strings("excluded").contains("224.0.0.0/4"))
        assertFalse(lockdownRoutes.strings("excluded").contains("255.255.255.255/32"))
        assertFalse(lockdownRoutes.strings("excluded").contains("ff00::/8"))
        assertTrue(lockdownRoutes.strings("excluded").containsAll(listOf("127.0.0.0/8", "::1/128")))
        // An open tunnel built before lockdown turned on still excludes discovery until reconnected;
        // when disconnected, lockdown predicts the next tunnel.
        val activeBeforeLockdown = explainRoutes(
            obj("xrayTunEnabled" to true, "includedRoutes" to org.json.JSONArray(listOf("0.0.0.0/0", "::/0")), "excludedRoutes" to org.json.JSONArray()),
            lockdown = RoutingExplain.keepDiscovery(tunnelOpen = true, tunnelKeepDiscovery = false, lockdown = true),
        )!!
        assertTrue(activeBeforeLockdown.strings("excluded").contains("224.0.0.0/4"))
        assertTrue(RoutingExplain.keepDiscovery(tunnelOpen = true, tunnelKeepDiscovery = true, lockdown = false))
        assertTrue(RoutingExplain.keepDiscovery(tunnelOpen = false, tunnelKeepDiscovery = false, lockdown = true))
        assertFalse(RoutingExplain.keepDiscovery(tunnelOpen = false, tunnelKeepDiscovery = true, lockdown = false))
        // Observable AppState carries tunnelOpen, keepDiscovery, and last-observed lockdown across disconnect.
        val disconnectedLockdown = AppState(catalog = org.json.JSONObject(), tunnelOpen = false, keepDiscovery = false, lockdown = true)
        assertTrue(RoutingExplain.keepDiscovery(disconnectedLockdown.tunnelOpen, disconnectedLockdown.keepDiscovery, disconnectedLockdown.lockdown))
        val connectedWithoutDiscovery = disconnectedLockdown.copy(tunnelOpen = true, keepDiscovery = false)
        assertFalse(RoutingExplain.keepDiscovery(connectedWithoutDiscovery.tunnelOpen, connectedWithoutDiscovery.keepDiscovery, connectedWithoutDiscovery.lockdown))
        val connectedWithDiscovery = connectedWithoutDiscovery.copy(keepDiscovery = true, lockdown = false)
        assertTrue(RoutingExplain.keepDiscovery(connectedWithDiscovery.tunnelOpen, connectedWithDiscovery.keepDiscovery, connectedWithDiscovery.lockdown))
    }

    @Test fun routesMirrorsCidrRoutesWhenExclusionsOverlapRequiredDnsOrFakeDns() {
        fun excludedCovers(routes: JSONObject, ip: String): Boolean =
            routes.strings("excluded").any { RoutePlanFixture.prefixStringCovers(it, ip) }
        val overlapping = RoutingExplain.routes(obj(
            "xrayTunEnabled" to true,
            "includedRoutes" to org.json.JSONArray(listOf("0.0.0.0/0", "::/0")),
            "excludedRoutes" to org.json.JSONArray(listOf("198.18.0.0/15", "198.51.100.0/24", "fc00::/7")),
            "includeAllNetworks" to false,
        ))!!
        // Required IPv4 & IPv6 tunnel DNS and FakeDNS addresses stay inside the tunnel (not in excluded).
        assertFalse("IPv4 FakeDNS must not be excluded", excludedCovers(overlapping, "198.18.0.81"))
        assertFalse("IPv4 tunnel DNS must not be excluded", excludedCovers(overlapping, "198.51.100.254"))
        assertFalse("IPv6 FakeDNS must not be excluded", excludedCovers(overlapping, "fc00::5"))
        assertFalse("IPv6 tunnel DNS must not be excluded", excludedCovers(overlapping, "fdfe:dcba:9876::2"))
        // Non-required portions of the user's exclusions remain excluded.
        assertTrue("Non-DNS part of 198.51.100.0/24 stays excluded", excludedCovers(overlapping, "198.51.100.1"))
        assertTrue("Non-FakeDNS/DNS part of fc00::/7 stays excluded", excludedCovers(overlapping, "fd00::1"))

        // Excluding all IPv6 omits IPv6 required ranges while still protecting IPv4 DNS/FakeDNS.
        val ipv6Excluded = RoutingExplain.routes(obj(
            "xrayTunEnabled" to true,
            "includedRoutes" to org.json.JSONArray(listOf("0.0.0.0/0", "::/0")),
            "excludedRoutes" to org.json.JSONArray(listOf("::/0", "198.18.0.0/15")),
            "includeAllNetworks" to false,
        ))!!
        assertFalse("IPv6 FakeDNS not added when ::/0 is excluded", ipv6Excluded.strings("included").contains("fc00::/18"))
        assertTrue("::/0 remains excluded", excludedCovers(ipv6Excluded, "fc00::5"))
        assertFalse("IPv4 FakeDNS stays inside the tunnel", excludedCovers(ipv6Excluded, "198.18.0.81"))
    }

    // The overview reads the full lists: <name>.original.dat of the revision the route uses, or of the one it reduces again.
    @Test fun originalsAreTheFullFilesOfTheRoutesRevision() {
        val root = folder.newFolder("routing-assets")
        val committed = "a".repeat(64); val kept = "b".repeat(64)
        fun write(revision: String, vararg names: String) = names.forEach { File(root, revision).apply { mkdirs() }.resolve(it).writeText(it) }
        write(committed, "geosite.dat", "geosite.original.dat", "geoip.dat", "geoip.original.dat")
        write(kept, "geosite.dat", "geosite.original.dat")
        val both = RoutingAssets.originals(root, obj("assetRevision" to committed))
        assertEquals(File(root, "$committed/geosite.original.dat").absolutePath, both.getString("sites"))
        assertEquals(File(root, "$committed/geoip.original.dat").absolutePath, both.getString("networks"))
        // After a rule edit the route keeps only the download it reduces again; the reduced file is never the one read.
        val edited = RoutingAssets.originals(root, obj("originalAssetRevision" to kept))
        assertEquals(File(root, "$kept/geosite.original.dat").absolutePath, edited.getString("sites"))
        assertFalse("A missing file leaves its lists unread", edited.has("networks"))
        assertEquals(both.toString(), RoutingAssets.originals(root, obj("assetRevision" to committed, "originalAssetRevision" to kept)).toString())
        assertEquals(0, RoutingAssets.originals(root, obj()).length())
        assertEquals("A revision is never a path", 0, RoutingAssets.originals(root, obj("assetRevision" to "../$committed")).length())
        assertEquals(0, RoutingAssets.originals(root, obj("assetRevision" to "c".repeat(64))).length())
    }

    // The desktop's app check (test/routing_overview_test.dart), with Android packages for the Apps list.
    private val iterm = "com.googlecode.iterm"; private val telegram = "org.telegram.messenger"; private val discord = "com.discord"
    private val labels = mapOf(iterm to "iTerm", telegram to "Telegram", discord to "Discord")
    private val apps = PathApps(tun = true, mode = "bypass", processes = listOf(iterm, telegram, discord), targets = mapOf(telegram to "routing", discord to "node:de"))
    private fun named(word: String) = RoutingPathCheck.namedRule(overview, word, { rule -> labelOf(rule) }, { "List from " + java.net.URI(it).host })
    private fun labelOf(rule: PathRule) = rule.label.value
    private fun find(text: String, apps: PathApps = this.apps, check: PathCheck? = null) = RoutingPathCheck.find(text, apps, { labels[it] ?: it }, ::named, check)

    @Test fun aListedAppWithItsOwnRouteStopsAtStepTwo() {
        val found = find("iterm")!!
        assertEquals(iterm, found.app); assertTrue(found.word); assertEquals(2, found.step)
        assertNull("The word is not checked as a site", found.check); assertFalse(found.pending)
        assertEquals("direct", apps.target(iterm))
        // Several listed apps match: the first one answers.
        assertEquals(iterm, find("r")!!.app)
        // A name with a dot is an app and a site: the app's own route comes first, so the site is not checked.
        val dotted = find(discord)!!
        assertEquals(discord, dotted.app); assertEquals(2, dotted.step); assertFalse(dotted.word); assertFalse(dotted.pending)
        assertEquals("node:de", apps.target(discord))
    }

    @Test fun anAppThatFollowsTheRulesStopsAtTheRuleNamedLikeIt() {
        val found = find("TELEGRAM")!!
        assertEquals(telegram, found.app)
        assertEquals(3, found.step)
        assertEquals(PathNamed(PathAction.Proxy, "geosite:telegram"), found.named)
        assertEquals(found.named, found.marked)
    }

    @Test fun aWordNeitherTheListNorARuleHasStopsNowhere() {
        val found = find("zoom")!!
        assertNull(found.app); assertTrue(found.word); assertNull(found.named); assertNull(found.step); assertFalse(found.pending)
        assertNull(find("   "))
        // Text that names neither a site nor an address: the library's check says so.
        assertTrue(find("bad site.com")!!.pending)
        val invalid = find("bad site.com", check = PathCheck(null, null, false, null, null, emptyList(), null))!!
        assertFalse(invalid.pending); assertNull(invalid.step); assertNull(invalid.check)
    }

    // A user typed "telegram" and read "Direct, by Local network": the word was checked as a host.
    @Test fun anAppMissingFromTheListIsNotCheckedAsAHost() {
        val listed = PathApps(true, "bypass", listOf(iterm), emptyMap())
        val found = find("telegram", listed)!!
        assertNull(found.app); assertEquals(3, found.step); assertFalse(found.pending)
        assertEquals(PathNamed(PathAction.Proxy, "geosite:telegram"), found.named)
        // With only listed apps in the VPN, a word named by a rule is still the rule's answer...
        assertEquals(3, find("telegram", listed.copy(mode = "proxyOnly"))!!.step)
        // ...and a word no rule names is an app the list leaves out: direct at step 2.
        val other = find("zzqx", listed.copy(mode = "proxyOnly"))!!
        assertNull(other.app); assertEquals(2, other.step)
        // Outside System VPN the list does not apply.
        val off = find("iterm", apps.copy(tun = false))!!
        assertEquals(iterm, off.app); assertNull(off.step); assertFalse(off.pending)
        assertTrue("Off, the mode keeps the list", PathApps(true, "off", listOf(iterm), emptyMap()).named("iterm") { it }.isEmpty())
    }

    @Test fun aSiteStopsWhereTheLibrarysCheckStopsIt() {
        val hit = find("music.example.ru", check = PathCheck("music.example.ru", null, false, PathAction.Direct, PathAction.Direct to "domain:ru", emptyList(), null))!!
        assertEquals(3, hit.step); assertEquals(PathNamed(PathAction.Direct, "domain:ru"), hit.marked)
        val nothing = find("example.org", check = PathCheck("example.org", null, false, PathAction.Proxy, null, emptyList(), "addressNext"))!!
        assertEquals(4, nothing.step); assertNull(nothing.marked)
        val outside = find("192.168.1.10", check = PathCheck(null, "192.168.1.10", true, null, null, emptyList(), null))!!
        assertEquals(1, outside.step); assertNull(outside.marked)
        assertTrue("Until the check comes, the step is unknown", find("example.org")!!.let { it.pending && it.step == null })
    }

    // The Apps step's lanes, as the desktop's appLanes sorts them (test/routing_overview_test.dart).
    @Test fun theAppsStepSortsTheListedAppsIntoLanesByTarget() {
        fun lanes(apps: PathApps) = apps.lanes().map { Triple(it.target, it.apps, it.others) }
        // Only selected: apps without a target follow the rules first, then each own target by its first app, the apps outside the list last.
        val only = PathApps(true, "proxyOnly", listOf("a", "b", "c", "d", "e"), mapOf("b" to "node:de", "c" to "direct", "d" to "block", "e" to "node:de"))
        assertEquals(listOf(Triple("routing", listOf("a"), false), Triple("node:de", listOf("b", "e"), false), Triple("block", listOf("d"), false),
            Triple("direct", listOf("c"), true)), lanes(only))
        // Bypass selected: direct is the list's own target and the apps outside it follow the rules.
        assertEquals(listOf(Triple("direct", listOf(iterm), false), Triple("node:de", listOf(discord), false), Triple("routing", listOf(telegram), true)), lanes(apps))
        // An empty default lane is left out; the others' lane is always there and last, empty of listed apps.
        assertEquals(listOf(Triple("proxy:socks5://127.0.0.1:1080", listOf("a"), false), Triple("direct", emptyList<String>(), true)),
            lanes(PathApps(true, "proxyOnly", listOf("a"), mapOf("a" to "proxy:socks5://127.0.0.1:1080"))))
        assertEquals(listOf(Triple("block", listOf(iterm), false), Triple("routing", emptyList<String>(), true)),
            lanes(PathApps(true, "bypass", listOf(iterm), mapOf(iterm to "block"))))
        // An empty target is the list's default.
        assertEquals(listOf(Triple("direct", listOf(iterm), false), Triple("routing", emptyList<String>(), true)),
            lanes(PathApps(true, "bypass", listOf(iterm), mapOf(iterm to ""))))
    }

    // The row after step 2: which listed apps go on to the rules, and which leave the path there.
    @Test fun theForkSplitsTheListedAppsByWhetherTheyFollowTheRules() {
        assertEquals(listOf(telegram), apps.followers); assertEquals(listOf(iterm, discord), apps.leavers)
        val only = PathApps(true, "proxyOnly", listOf("a", "b", "c"), mapOf("b" to "node:de", "c" to "direct"))
        assertEquals(listOf("a"), only.followers); assertEquals(listOf("b", "c"), only.leavers)
        val own = only.copy(targets = mapOf("a" to "block", "b" to "node:de", "c" to "direct"))
        assertTrue(own.followers.isEmpty()); assertEquals(listOf("a", "b", "c"), own.leavers)
        val all = apps.copy(targets = mapOf(iterm to "routing", telegram to "routing", discord to "routing"))
        assertEquals(listOf(iterm, telegram, discord), all.followers); assertTrue(all.leavers.isEmpty())
    }

    @Test fun aRuleIsNamedByItsValueOrNameButNeverInverted() {
        assertEquals(PathNamed(PathAction.Proxy, "geosite:youtube"), named("youtube"))
        // By the rule's own value without its prefix: "google" is in geosite:google@cn, checked first.
        assertEquals(PathNamed(PathAction.Block, "geosite:google@cn"), named("GOOGLE"))
        // geoip:!cn takes what is outside it: it names nothing.
        assertNull(named("!c"))
        // Downloaded lists come after every rule, by their name.
        assertEquals(PathNamed(PathAction.Block, "https://lists.example/ads.txt"), named("lists.example"))
        assertNull(RoutingPathCheck.namedRule(null, "youtube", { it.text }, { it }))
        assertTrue(RoutingPathCheck.isWord("telegram")); assertFalse(RoutingPathCheck.isWord("t.me")); assertFalse(RoutingPathCheck.isWord("a:b"))
        assertFalse(RoutingPathCheck.isWord("a/b")); assertFalse(RoutingPathCheck.isWord("a\\b"))
    }

    // --- PR 35D · v2 policy explain, live status, historical exits & redaction tests ---

    private fun repoFile(relative: String): File {
        val candidates = listOf(File(relative), File("..", relative), File("../..", relative))
        return candidates.firstOrNull(File::exists)
            ?: throw AssertionError("Could not locate $relative from ${File(".").absolutePath}")
    }

    private fun policyCatalogFixture(): Catalog {
        fun node(id: String, name: String, host: String, secret: String = "secret-uuid-$id") = obj(
            "id" to id,
            "name" to name,
            "format" to "xrayProfile",
            "configurationRevision" to "rev-$id",
            "config" to obj("outbounds" to JSONArray(listOf(
                obj("tag" to "proxy", "protocol" to "vless", "settings" to obj("address" to host, "port" to 443, "id" to secret)),
            ))),
        )
        val policy = obj(
            "version" to 1,
            "rules" to JSONArray(listOf(
                obj("kind" to "builtin", "action" to "block"),
                obj("kind" to "custom", "id" to "r-office", "domains" to JSONArray(listOf("domain:office.sentinel.invalid")), "ips" to JSONArray(),
                    "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-corp-99", "nodeId" to "node-office-99"))),
                obj("kind" to "custom", "id" to "r-media", "domains" to JSONArray(listOf("geosite:youtube")), "ips" to JSONArray(),
                    "target" to obj("kind" to "group", "groupId" to "grp-media-88")),
                obj("kind" to "builtin", "action" to "proxy"),
                obj("kind" to "builtin", "action" to "direct"),
            )),
        )
        val profile = obj(
            "Name" to "Everyday",
            "GlobalProxy" to "true",
            "RouteOrder" to "block-proxy-direct",
            "ManagedSources" to JSONArray(listOf(
                obj("id" to "list-1", "url" to "https://lists.example/media.txt", "destination" to "block", "matchMode" to "subdomains"),
            )),
        )
        return Catalog(obj(
            "version" to 2,
            "revision" to 42L,
            "installationID" to "a".repeat(64),
            "selectedNodeId" to "node-office-99",
            "subscriptions" to JSONArray(listOf(
                obj("id" to "sub-corp-99", "name" to "CorpSub", "url" to "https://hidden-sentinel.invalid/sub",
                    "status" to "ready", "metadata" to obj("hideURL" to true),
                    "nodes" to JSONArray(listOf(
                        node("node-office-99", "SENTINEL_OFFICE_DE", "office-ep.invalid"),
                        node("node-media-11", "SENTINEL_MEDIA_US", "media1-ep.invalid"),
                        node("node-media-22", "SENTINEL_SHARED_NL", "media2-ep.invalid"),
                    ))),
            )),
            "profiles" to JSONArray(listOf(
                obj("id" to "route-1", "name" to "Everyday", "enabled" to true, "edited" to true,
                    "profile" to profile, "original" to profile.copy(),
                    "lists" to obj("list-1" to JSONArray(listOf("domain:stream.example"))),
                    "listRevisions" to obj("list-1" to obj("digest" to "ml-rev-3", "count" to 1)),
                    "assetRevision" to "assets-42",
                    "routeModel" to obj("rules" to JSONArray()),
                    "policy" to policy),
            )),
            "policyGroups" to JSONArray(listOf(
                obj("id" to "grp-media-88", "name" to "SENTINEL_MEDIA_GROUP", "strategy" to "select",
                    "selectedMemberId" to "mem-us-1",
                    "members" to JSONArray(listOf(
                        obj("id" to "mem-us-1", "server" to obj("subscriptionId" to "sub-corp-99", "nodeId" to "node-media-11")),
                        obj("id" to "mem-nl-2", "server" to obj("subscriptionId" to "sub-corp-99", "nodeId" to "node-media-22")),
                    ))),
            )),
            "assignments" to obj("sub-corp-99" to "route-1"),
            "settings" to obj("xrayTunEnabled" to true, "perAppMode" to "off"),
        ))
    }

    @Test fun rustGoldenPolicyExplainFixturesDecodeCompletely() {
        val fixture = JSONObject(repoFile("native/elarni-domain/tests/fixtures/routing_explain.json").readText())
        val cases = fixture.getJSONArray("policyCases")
        assertTrue("Expected at least 8 golden Rust policy cases", cases.length() >= 8)

        // Case 0: Overview with ordered rules, fixed server, live group, empty blocked group, unavailable, overlaps, DNS, warnings.
        val overviewCase = cases.getJSONObject(0)
        assertEquals("routingOverview", overviewCase.getString("operation"))
        val ov = RoutingExplain.policyOverview(overviewCase.getJSONObject("response"))
        assertEquals(1, ov.policyVersion)
        assertTrue(ov.rules.size >= 8)
        assertEquals(PolicyExplainTarget.Proxy("providerProfile", "Provider NL", null), ov.fallback)
        assertTrue(ov.rules.any { (it.target as? PolicyExplainTarget.Server)?.label == "Office DE" })
        val mediaGroup = ov.referencedGroups().first { it.groupId == "g-media" }
        assertEquals("url-test", mediaGroup.strategy)
        assertEquals("ready", mediaGroup.state)
        assertEquals("Shared NL", mediaGroup.activeMember?.label)
        assertEquals(32L, mediaGroup.activeMember?.latencyMs)
        val emptyGroup = ov.referencedGroups().first { it.groupId == "g-empty" }
        assertTrue(emptyGroup.blocked)
        assertEquals("blocked", emptyGroup.state)
        assertTrue(ov.rules.any { (it.target as? PolicyExplainTarget.Unavailable)?.reason == "missing" })
        assertTrue(ov.overlaps.any { it.kind == "identicalTextDifferentTarget" })
        assertTrue(ov.overlaps.any { it.kind == "duplicateSameTarget" })
        assertTrue(ov.dns.preliminaryLookupPossible)
        assertEquals(42L, ov.runtime?.revision)
        assertTrue(ov.warnings.any { it.code == "policy_dns_conflict" })

        // Cases 1..7: Policy checks covering overlaps, live group hit, offline preview, shadowed hit, blocked group, missing managed list, outside VPN.
        val checks = (1 until cases.length()).map { idx ->
            val c = cases.getJSONObject(idx)
            assertEquals("routingCheck", c.getString("operation"))
            RoutingExplain.policyCheck(c.getJSONObject("response"))
        }
        // Case 1: identical text different target + duplicate same target in alsoMatch
        assertTrue(checks[0].alsoMatch.any { it.kind == "identicalTextDifferentTarget" })
        assertTrue(checks[0].alsoMatch.any { it.kind == "duplicateSameTarget" })
        // Case 2: live group hit + pinned DNS
        val liveCheck = checks[1]
        assertEquals("www.youtube.com", liveCheck.name)
        val liveDecision = requireNotNull(liveCheck.decision)
        assertTrue(liveDecision.actualChoice is PolicyExplainChoice.GroupMember)
        assertEquals("Shared NL", (liveDecision.actualChoice as PolicyExplainChoice.GroupMember).member.label)
        assertEquals(2, liveDecision.possibleChoices.size)
        assertEquals("pinnedToTarget", liveCheck.dns?.path)
        assertNotNull(liveCheck.dns?.pinnedTarget)
        // Case 3: offline preview has null actualChoice + possibleChoices
        assertNull(checks[2].decision?.actualChoice)
        assertTrue(checks[2].decision?.possibleChoices?.isNotEmpty() == true)
        // Case 4: shadowed hit with alternate match
        assertTrue(checks[3].alsoMatch.isNotEmpty())
        // Case 5: blocked empty group fails closed + blocked DNS
        val blockedCheck = checks[4]
        assertEquals(true, blockedCheck.decision?.blocked)
        assertTrue(blockedCheck.decision?.actualChoice is PolicyExplainChoice.Blocked)
        assertEquals("blocked", blockedCheck.dns?.path)
        // Case 6: missing managed list marks uncertain
        assertTrue(checks[5].uncertain)
        assertTrue(checks[5].unchecked.isNotEmpty())
        // Case 7: outside VPN skips rules
        assertTrue(checks[6].outsideVpn)
        assertNull(checks[6].decision)
    }

    @Test fun policyExplainRequestsCarryContextWithoutServerSecrets() {
        val cat = policyCatalogFixture()
        val route = cat.routes.single()
        val node = cat.node("node-office-99")
        val liveRaw = obj(
            "session" to "sess-7", "revision" to 42L, "policySequence" to 9L,
            "groups" to JSONArray(listOf(obj(
                "slot" to 0, "groupId" to "grp-media-88", "generation" to 3L, "strategy" to "select",
                "state" to "ready", "active" to 0, "activeMemberId" to "mem-us-1",
                "members" to JSONArray(listOf(
                    obj("slot" to 0, "memberId" to "mem-us-1", "state" to "active", "latencyMs" to 28L, "sampleAgeMs" to 4000L),
                    obj("slot" to 1, "memberId" to "mem-nl-2", "state" to "available"),
                )),
            ))),
        )
        val live = PolicyLiveSnapshot.parse(liveRaw, connected = true, expectPolicySession = true, catalogRevision = 42L, runningCatalogRevision = 42L, installedPolicyRevision = 42L)!!
        assertFalse(live.unknown); assertFalse(live.stale)

        val ovReq = RoutingExplain.policyOverviewRequest(cat, route, obj("sites" to "/s.dat"), node, serverRouting = false, serverCarriesUdp = true, liveSnapshot = live)
        assertEquals(1, ovReq.getInt("policyVersion"))
        // No mode: the overview of a saved policy shows a server that a connect would refuse as blocking.
        assertFalse(ovReq.has("validationMode"))
        assertEquals("42", ovReq.getString("draftRevision"))
        assertEquals("assets-42", ovReq.getString("assetRevision"))
        assertEquals("ml-rev-3", ovReq.getJSONObject("managedLists").getJSONObject("list-1").getString("revision"))
        assertTrue(ovReq.has("policy")); assertTrue(ovReq.has("catalog")); assertTrue(ovReq.has("managedLists")); assertTrue(ovReq.has("runtimeSnapshot"))
        val serialized = ovReq.toString()
        // Never leak server credentials, raw Xray configs, endpoints, or hidden subscription URLs to explanation calls.
        for (secret in listOf("secret-uuid-node-office-99", "secret-uuid-node-media-11", "office-ep.invalid", "media1-ep.invalid", "hidden-sentinel.invalid", "\"outbounds\"")) {
            assertFalse("Explain request must not leak $secret", serialized.contains(secret))
        }

        // Preview of a non-active profile omits runtimeSnapshot ("Never imply that a preview is a running session").
        val previewReq = RoutingExplain.policyOverviewRequest(cat, route, JSONObject(), node, false, true, liveSnapshot = live, includeRuntime = false)
        assertFalse(previewReq.has("runtimeSnapshot"))

        // Corrupt blocked group carrying activeMemberId is rejected into explicit unknown; valid blocked group omits activeMemberId for Rust.
        val corruptBlockedSnap = PolicyLiveSnapshot.parse(obj(
            "session" to "sess-7", "revision" to 42L, "policySequence" to 10L,
            "groups" to JSONArray(listOf(obj(
                "slot" to 0, "groupId" to "grp-media-88", "generation" to 4L, "strategy" to "select",
                "state" to "blocked", "activeMemberId" to "mem-us-1",
                "members" to JSONArray(listOf(obj("slot" to 0, "memberId" to "mem-us-1", "state" to "unavailable", "reason" to "unresolved"))),
            ))),
        ), connected = true, expectPolicySession = true, catalogRevision = 42L, runningCatalogRevision = 42L, installedPolicyRevision = 42L)!!
        assertTrue(corruptBlockedSnap.unknown)
        assertNull(RoutingExplain.buildRuntimeExplainSnapshot(corruptBlockedSnap, cat, usingPreviousConfig = false))

        val blockedSnap = PolicyLiveSnapshot.parse(obj(
            "session" to "sess-7", "revision" to 42L, "policySequence" to 10L,
            "groups" to JSONArray(listOf(obj(
                "slot" to 0, "groupId" to "grp-media-88", "generation" to 4L, "strategy" to "select",
                "state" to "blocked",
                "members" to JSONArray(listOf(obj("slot" to 0, "memberId" to "mem-us-1", "state" to "unavailable", "reason" to "unresolved"))),
            ))),
        ), connected = true, expectPolicySession = true, catalogRevision = 42L, runningCatalogRevision = 42L, installedPolicyRevision = 42L)!!
        assertFalse(blockedSnap.unknown)
        val rt = RoutingExplain.buildRuntimeExplainSnapshot(blockedSnap, cat, usingPreviousConfig = false)!!
        assertFalse("Blocked group must omit activeMemberId for Rust", rt.objects("groups").single().has("activeMemberId"))

        val chkReq = RoutingExplain.policyCheckRequest(cat, route, JSONObject(), "youtube.com", null, node, false, true, liveSnapshot = live)
        assertEquals(1, chkReq.getInt("policyVersion"))
        assertEquals("youtube.com", chkReq.getString("target"))
    }

    @Test fun unknownVersionsAndUnknownTargetsRejectExplicitlyNeverDropped() {
        fun expectUnsupported(block: () -> Unit) {
            try { block(); fail("Expected policy_runtime_unsupported") }
            catch (e: AppFailure) { assertEquals(PolicyRouting.ERR_RUNTIME_UNSUPPORTED, e.code) }
        }
        val fixture = JSONObject(repoFile("native/elarni-domain/tests/fixtures/routing_explain.json").readText())
        val baseOv = fixture.getJSONArray("policyCases").getJSONObject(0).getJSONObject("response")
        val baseChk = fixture.getJSONArray("policyCases").getJSONObject(2).getJSONObject("response")

        // Unknown schemaVersion or policyVersion
        expectUnsupported { RoutingExplain.policyOverview(baseOv.copy().put("schemaVersion", 2)) }
        expectUnsupported { RoutingExplain.policyOverview(baseOv.copy().put("policyVersion", 2)) }
        expectUnsupported { RoutingExplain.policyOverview(baseOv.copy().apply { remove("policyVersion") }) }
        expectUnsupported { RoutingExplain.policyCheck(baseChk.copy().put("policyVersion", 99)) }
        expectUnsupported { RoutingExplain.overview(JSONObject(overviewJson).put("schemaVersion", 2)) }
        expectUnsupported { RoutingExplain.overview(JSONObject(overviewJson).put("policyVersion", 1)) }
        expectUnsupported { RoutingExplain.check(JSONObject("""{"schemaVersion":2,"target":null,"outsideVpn":false}""")) }

        // Unknown target kind in rule, fallback, hit, or choice -> explicit error, NEVER silently dropped!
        val badRuleOv = baseOv.copy().apply {
            getJSONArray("rules").getJSONObject(0).put("target", obj("kind" to "roundRobin"))
        }
        expectUnsupported { RoutingExplain.policyOverview(badRuleOv) }
        assertEquals(RoutingExplainResult.Error(PolicyRouting.ERR_RUNTIME_UNSUPPORTED),
            RoutingExplain.policyOverviewResult(obj("k" to "bad-target")) { badRuleOv })

        val badFallbackOv = baseOv.copy().put("fallback", obj("kind" to "futureTarget"))
        expectUnsupported { RoutingExplain.policyOverview(badFallbackOv) }

        val badHitChk = baseChk.copy().apply {
            getJSONObject("hit").put("target", obj("kind" to "futureGroup"))
        }
        expectUnsupported { RoutingExplain.policyCheck(badHitChk) }
        assertEquals(RoutingExplainResult.Error(PolicyRouting.ERR_RUNTIME_UNSUPPORTED),
            RoutingExplain.policyCheckResult(obj("k" to "bad-hit")) { badHitChk })

        val badChoiceChk = baseChk.copy().apply {
            getJSONObject("decision").put("actualChoice", obj("kind" to "loadBalance"))
        }
        expectUnsupported { RoutingExplain.policyCheck(badChoiceChk) }

        val badDnsChk = baseChk.copy().apply {
            getJSONObject("dns").put("path", "futureDnsPath")
        }
        expectUnsupported { RoutingExplain.policyCheck(badDnsChk) }

        // DirectSources strict validation
        val validDs = RoutingExplain.directSources(obj(
            "schemaVersion" to 1, "policyVersion" to 1,
            "sources" to JSONArray(listOf(obj("id" to "rules", "certainty" to "certain"), obj("id" to "dns", "certainty" to "possible"))),
        ))
        assertEquals(listOf(DirectSourceView("rules", "certain"), DirectSourceView("dns", "possible")), validDs)
        expectUnsupported { RoutingExplain.directSources(obj("schemaVersion" to 2, "sources" to JSONArray())) }
        expectUnsupported { RoutingExplain.directSources(obj("schemaVersion" to 1, "policyVersion" to 2, "sources" to JSONArray())) }
        expectUnsupported { RoutingExplain.directSources(obj("schemaVersion" to 1, "sources" to JSONArray(listOf(obj("id" to "rules", "certainty" to "maybe"))))) }
        expectUnsupported { RoutingExplain.directSources(obj("schemaVersion" to 1, "sources" to JSONArray(listOf(obj("id" to "unknownSource", "certainty" to "certain"))))) }
    }

    @Test fun liveSnapshotHandlesUnknownCorruptStaleAndSwitchArgs() {
        // Offline / disconnected -> null (not unknown)
        assertNull(PolicyLiveSnapshot.parse(null, connected = false, expectPolicySession = true))

        // Connected policy session with missing snapshot -> explicit unknown
        val missing = PolicyLiveSnapshot.parse(null, connected = true, expectPolicySession = true, catalogRevision = 5L, runningCatalogRevision = 5L)!!
        assertTrue(missing.unknown); assertFalse(missing.stale)

        // Corrupt / unknown state / unknown strategy / unsupported version -> explicit unknown (never crash or coerce)
        assertTrue(PolicyLiveSnapshot.parse(obj("session" to "", "revision" to 1L, "groups" to JSONArray()), true, true)!!.unknown)
        assertTrue(PolicyLiveSnapshot.parse(obj("version" to 2, "session" to "s1", "revision" to 1L, "groups" to JSONArray()), true, true)!!.unknown)
        assertTrue(PolicyLiveSnapshot.parse(obj("session" to "s1", "revision" to 1L, "groups" to JSONArray(listOf(
            obj("slot" to 0, "groupId" to "g1", "strategy" to "select", "state" to "mystery", "members" to JSONArray()),
        ))), true, true)!!.unknown)
        assertTrue(PolicyLiveSnapshot.parse(obj("session" to "s1", "revision" to 1L, "groups" to JSONArray(listOf(
            obj("slot" to 0, "groupId" to "g1", "strategy" to "round-robin", "state" to "ready", "members" to JSONArray()),
        ))), true, true)!!.unknown)
        assertTrue(PolicyLiveSnapshot.parse(obj("session" to "s1", "revision" to 1L, "groups" to JSONArray(listOf(
            obj("slot" to 0, "groupId" to "g1", "strategy" to "select", "state" to "ready", "members" to JSONArray(listOf(
                obj("slot" to 0, "state" to "mystery_member"),
            ))),
        ))), true, true)!!.unknown)

        // Valid live snapshot + stale detection (revision mismatch, usingPreviousConfig, session change)
        val rawSnap = obj(
            "session" to "sess-9", "revision" to 42L, "policySequence" to 14L,
            "groups" to JSONArray(listOf(obj(
                "slot" to 0, "groupId" to "grp-media-88", "generation" to 7L, "strategy" to "select",
                "state" to "degraded", "active" to 1, "activeMemberId" to "mem-nl-2", "reason" to "higher_priority_unavailable",
                "members" to JSONArray(listOf(
                    obj("slot" to 0, "memberId" to "mem-us-1", "state" to "unavailable", "reason" to "unresolved"),
                    obj("slot" to 1, "memberId" to "mem-nl-2", "state" to "active", "latencyMs" to 41L, "sampleAgeMs" to 8000L),
                )),
            ))),
        )
        // After an in-place live manual switch, catalogRevision & runningCatalogRevision both bumped to 43 while installed manifest revision stays 42 -> NOT stale!
        val freshAfterSwitch = PolicyLiveSnapshot.parse(
            rawSnap, connected = true, expectPolicySession = true,
            catalogRevision = 43L, runningCatalogRevision = 43L, installedPolicyRevision = 42L,
        )!!
        assertFalse(freshAfterSwitch.unknown)
        assertFalse("In-place manual switch keeps running/catalog in sync and must not mark stale", freshAfterSwitch.stale)

        val selectArgs = freshAfterSwitch.selectArgs("grp-media-88", "mem-us-1", requestId = "req-123")!!
        assertEquals("grp-media-88", selectArgs.getString("groupId"))
        assertEquals("mem-us-1", selectArgs.getString("memberId"))
        assertEquals("req-123", selectArgs.getString("requestId"))
        assertEquals("sess-9", selectArgs.getString("session"))
        assertEquals(42L, selectArgs.getLong("expectedRevision"))
        assertEquals(7L, selectArgs.getLong("expectedGroupGeneration"))

        val checkArgs = freshAfterSwitch.checkArgs("grp-media-88")!!
        assertEquals("grp-media-88", checkArgs.getString("groupId"))
        assertEquals("sess-9", checkArgs.getString("session"))
        assertEquals(42L, checkArgs.getLong("expectedRevision"))
        assertEquals(7L, checkArgs.getLong("expectedGroupGeneration"))
        assertFalse("checkPolicyGroup must never carry caller URL", checkArgs.has("url") || checkArgs.has("target"))

        // Stale when snapshot revision != installedPolicyRevision, or usingPreviousConfig, or catalog diverged, or session changed
        assertTrue(PolicyLiveSnapshot.parse(rawSnap, true, true, catalogRevision = 44L, runningCatalogRevision = 43L, installedPolicyRevision = 42L)!!.stale)
        assertTrue(PolicyLiveSnapshot.parse(rawSnap, true, true, catalogRevision = 42L, runningCatalogRevision = 42L, installedPolicyRevision = 45L)!!.stale)
        assertTrue(PolicyLiveSnapshot.parse(rawSnap, true, true, catalogRevision = 42L, runningCatalogRevision = 42L, installedPolicyRevision = 42L, usingPreviousConfig = true)!!.stale)
        assertTrue(PolicyLiveSnapshot.parse(rawSnap, true, true, catalogRevision = 42L, runningCatalogRevision = 42L, installedPolicyRevision = 42L, expectedSession = "sess-10")!!.stale)

        // publishSignature tracks snapshot errors and revision divergence for foreground/recreation reconciliation
        val sigA = Repository.publishSignature(false, 1L, null, "healthy", false, "connected", "ok", null, 1L, false, 42L, 42L, 42L, true, null)
        val sigB = Repository.publishSignature(false, 1L, null, "healthy", false, "connected", "ok", null, 1L, false, 42L, 42L, 42L, true, "policy_invalid")
        val sigC = Repository.publishSignature(false, 1L, null, "healthy", false, "connected", "ok", null, 1L, true, 42L, 43L, 42L, true, null)
        assertNotEquals(sigA, sigB)
        assertNotEquals(sigA, sigC)
    }

    @Test fun policyPathCheckEnforcesAppPrecedenceAndZeroKotlinMatcher() {
        val fixture = JSONObject(repoFile("native/elarni-domain/tests/fixtures/routing_explain.json").readText())
        val ov = RoutingExplain.policyOverview(fixture.getJSONArray("policyCases").getJSONObject(0).getJSONObject("response"))
        val liveHit = RoutingExplain.policyCheck(fixture.getJSONArray("policyCases").getJSONObject(2).getJSONObject("response"))
        val named = { w: String -> RoutingPathCheck.namedPolicyRule(ov, w, { it.label.value }, { it }) }

        // Explicit Per-App target beats site rule at step 2 (pending == false, site check never invoked).
        val explicitApp = RoutingPathCheck.findPolicy(discord, apps, { labels[it] ?: it }, named, check = null)!!
        assertEquals(2, explicitApp.step); assertFalse(explicitApp.pending); assertEquals(discord, explicitApp.app)

        // Listed app set to "routing" (Follow routing rules) defers site check to Rust.
        val sitePending = RoutingPathCheck.findPolicy("www.youtube.com", apps, { labels[it] ?: it }, named, check = null)!!
        assertTrue(sitePending.pending); assertNull(sitePending.step)

        val siteResolved = RoutingPathCheck.findPolicy("www.youtube.com", apps, { labels[it] ?: it }, named, check = liveHit)!!
        assertFalse(siteResolved.pending); assertEquals(3, siteResolved.step); assertEquals("r-media", siteResolved.markedRuleId)

        // Explicit checkError (unknown version/target) surfaces cleanly and never falls back to step 4 Direct/Proxy!
        val errored = RoutingPathCheck.findPolicy("www.youtube.com", apps, { labels[it] ?: it }, named, check = null, checkError = PolicyRouting.ERR_RUNTIME_UNSUPPORTED)!!
        assertFalse(errored.pending); assertNull(errored.step); assertEquals(PolicyRouting.ERR_RUNTIME_UNSUPPORTED, errored.checkError)
    }

    @Test fun historicalExitLabelsSurviveLiveSwitchReloadRenameAndDeletion() {
        val catRev1 = policyCatalogFixture()
        val revLabels = LinkedHashMap<Long, PolicyRevisionLabels>()
        revLabels[42L] = PolicyRevisionLabels.capture(catRev1, 42L)

        // Connection 1 dispatched on rev 42 via mem-us-1 (SENTINEL_MEDIA_US).
        val page1 = obj("epoch" to 100L, "seq" to 1L, "connections" to JSONArray(listOf(
            obj("key" to 1L, "host" to "video.example", "port" to 443, "network" to "tcp", "kind" to "proxy", "time" to 1000L,
                "policyRevision" to 42L, "policyGroupSlot" to 0, "policyMemberSlot" to 0,
                "policyGroupId" to "grp-media-88", "policyMemberId" to "mem-us-1",
                "policyServer" to obj("subscriptionId" to "sub-corp-99", "nodeId" to "node-media-11")),
        )))
        val (ep1, entries1, exits1) = ConnectionHistoryResolver.mergePage(0L, emptyMap(), emptyMap(), page1, revLabels, catRev1)
        assertEquals(100L, ep1)
        assertEquals(HistoricalExitView("SENTINEL_MEDIA_GROUP", "SENTINEL_MEDIA_US", 42L, false), exits1[1L])

        // Now switch active member to mem-nl-2, rename group to "RenamedGroup", and delete node-media-11 from catalog!
        val catRev2 = catRev1.copy()
        catRev2.data.put("revision", 43L)
        catRev2.policyGroup("grp-media-88").put("name", "RenamedGroup").put("selectedMemberId", "mem-nl-2")
        val nodesArr = catRev2.sources.single().getJSONArray("nodes")
        val kept = JSONArray()
        for (i in 0 until nodesArr.length()) {
            val n = nodesArr.getJSONObject(i)
            if (n.string("id") != "node-media-11") kept.put(n)
        }
        catRev2.sources.single().put("nodes", kept)
        revLabels[43L] = PolicyRevisionLabels.capture(catRev2, 43L)

        // Connection 2 dispatched on rev 43 via mem-nl-2; Connection 1 is re-polled in same epoch.
        val page2 = obj("epoch" to 100L, "seq" to 2L, "connections" to JSONArray(listOf(
            obj("key" to 2L, "host" to "stream.example", "port" to 443, "network" to "tcp", "kind" to "proxy", "time" to 2000L,
                "policyRevision" to 43L, "policyGroupSlot" to 0, "policyMemberSlot" to 1,
                "policyGroupId" to "grp-media-88", "policyMemberId" to "mem-nl-2",
                "policyServer" to obj("subscriptionId" to "sub-corp-99", "nodeId" to "node-media-22")),
            // Deleted historical member on unknown revision 99 must report unavailable, NEVER today's active mem-nl-2!
            obj("key" to 3L, "host" to "old.example", "port" to 443, "network" to "tcp", "kind" to "proxy", "time" to 500L,
                "policyRevision" to 99L, "policyGroupSlot" to 0, "policyMemberSlot" to 0,
                "policyGroupId" to "grp-media-88", "policyMemberId" to "mem-deleted"),
        )))
        val (ep2, entries2, exits2) = ConnectionHistoryResolver.mergePage(ep1, entries1, exits1, page2, revLabels, catRev2)
        assertEquals(100L, ep2)
        assertEquals(3, entries2.size)
        // Old connection #1 MUST preserve its original rev 42 exit ("SENTINEL_MEDIA_GROUP" / "SENTINEL_MEDIA_US")!
        assertEquals(HistoricalExitView("SENTINEL_MEDIA_GROUP", "SENTINEL_MEDIA_US", 42L, false), exits2[1L])
        // New connection #2 shows rev 43 exit ("RenamedGroup" / "SENTINEL_SHARED_NL").
        assertEquals(HistoricalExitView("RenamedGroup", "SENTINEL_SHARED_NL", 43L, false), exits2[2L])
        // Connection #3 whose member is missing reports unavailable = true and NEVER substitutes SENTINEL_SHARED_NL.
        assertEquals(true, exits2[3L]?.unavailable)
        assertNull(exits2[3L]?.serverLabel)

        // New core epoch resets old entries & exits cleanly.
        val page3 = obj("epoch" to 200L, "seq" to 1L, "connections" to JSONArray())
        val (ep3, entries3, exits3) = ConnectionHistoryResolver.mergePage(ep2, entries2, exits2, page3, revLabels, catRev2)
        assertEquals(200L, ep3); assertTrue(entries3.isEmpty()); assertTrue(exits3.isEmpty())

        // Evicted revision labels on a mismatched revision (99 != catRev2's 43) MUST fail closed to unavailable
        // and NEVER fall back to current/pending catalog labels; only a matching catalog revision (43) resolves.
        val evictedMismatchedRev = obj("policyRevision" to 99L, "policyGroupId" to "grp-media-88", "policyMemberId" to "mem-nl-2",
            "policyServer" to obj("subscriptionId" to "sub-corp-99", "nodeId" to "node-media-22"))
        assertEquals(HistoricalExitView(null, null, 99L, true),
            ConnectionHistoryResolver.resolve(evictedMismatchedRev, emptyMap(), catRev2))
        val matchingCurrentRev = obj("policyRevision" to 43L, "policyGroupId" to "grp-media-88", "policyMemberId" to "mem-nl-2",
            "policyServer" to obj("subscriptionId" to "sub-corp-99", "nodeId" to "node-media-22"))
        assertEquals(HistoricalExitView("RenamedGroup", "SENTINEL_SHARED_NL", 43L, false),
            ConnectionHistoryResolver.resolve(matchingCurrentRev, emptyMap(), catRev2))
        val evictedSlotOnly = obj("policyRevision" to 99L, "policyGroupSlot" to 0, "policyMemberSlot" to 0)
        val slotOnlyExit = ConnectionHistoryResolver.resolve(evictedSlotOnly, emptyMap(), catRev2)!!
        assertTrue(slotOnlyExit.unavailable); assertNull(slotOnlyExit.serverLabel); assertNull(slotOnlyExit.groupName)
    }

    @Test fun directSourcesLiveStateAndResultErrorCachingWorkCleanly() {
        val cat = policyCatalogFixture()
        val slotMap = PolicyRouting.PolicySlotMap(
            revision = 42L,
            serverSlots = listOf("sub-corp-99" to "node-media-11", "sub-corp-99" to "node-media-22"),
            groupIds = listOf("grp-media-88"),
            groupMemberIds = listOf(listOf("mem-us-1", "mem-nl-2")),
            groupMemberServers = listOf(listOf("sub-corp-99" to "node-media-11", "sub-corp-99" to "node-media-22")),
        )
        val readySnap = PolicyLiveSnapshot.parse(
            obj("session" to "s1", "revision" to 42L, "policySequence" to 2L, "groups" to JSONArray(listOf(
                obj("slot" to 0, "groupId" to "grp-media-88", "generation" to 1L, "strategy" to "select", "state" to "ready",
                    "active" to 1, "activeMemberId" to "mem-nl-2",
                    "members" to JSONArray(listOf(
                        obj("slot" to 0, "memberId" to "mem-us-1", "state" to "available"),
                        obj("slot" to 1, "memberId" to "mem-nl-2", "state" to "active"),
                    ))),
            ))), connected = true, expectPolicySession = true, installedPolicyRevision = 42L,
        )!!
        val dsReady = RoutingExplain.directSourcesLiveState(readySnap, slotMap)!!
        assertEquals("active", dsReady.getJSONArray("groups").getJSONObject(0).getString("state"))
        assertEquals(1, dsReady.getJSONArray("groups").getJSONObject(0).getInt("activeMember"))

        val dsUnknown = RoutingExplain.directSourcesLiveState(PolicyLiveSnapshot.unknown(), slotMap)!!
        assertEquals("unknown", dsUnknown.getJSONArray("groups").getJSONObject(0).getString("state"))
        assertFalse(dsUnknown.getJSONArray("groups").getJSONObject(0).has("activeMember"))

        val dsDecoded = RoutingExplain.directSources(obj("schemaVersion" to 1, "policyVersion" to 1,
            "sources" to JSONArray(listOf(obj("id" to "rules", "certainty" to "certain"), obj("id" to "dns", "certainty" to "possible")))))
        assertEquals(listOf(DirectSourceView("rules", "certain"), DirectSourceView("dns", "possible")), dsDecoded)

        // policyOverviewResult preserves errors without caching them, and caches Ok responses.
        val req = obj("policyVersion" to 1, "profile" to "{}", "draftRevision" to "cache-test-${System.nanoTime()}")
        var calls = 0
        val errOutcome = RoutingExplain.policyOverviewResult(req) { calls++; obj("schemaVersion" to 99, "policyVersion" to 1) }
        assertEquals(RoutingExplainResult.Error(PolicyRouting.ERR_RUNTIME_UNSUPPORTED), errOutcome)
        val fixture = JSONObject(repoFile("native/elarni-domain/tests/fixtures/routing_explain.json").readText())
        val goodResp = fixture.getJSONArray("policyCases").getJSONObject(0).getJSONObject("response")
        val ok1 = RoutingExplain.policyOverviewResult(req) { calls++; goodResp }
        val ok2 = RoutingExplain.policyOverviewResult(req) { calls++; error("should have hit cache") }
        assertTrue(ok1 is RoutingExplainResult.Ok)
        assertEquals(ok1, ok2)
        assertEquals(2, calls)

        // Live manual switch via applyLivePolicySelection keeps installedPolicyRevision aligned (not stale).
        var persisted: Catalog? = null
        val liveOutcome = Repository.applyLivePolicySelection(
            currentCatalog = cat,
            groupId = "grp-media-88",
            memberId = "mem-nl-2",
            requestId = "req-switch-1",
            expectedSession = "s1",
            expectedRevision = 42L,
            expectedGroupGeneration = 1L,
            previousSnapshot = null,
            selectLive = { _, _, _, _, _, _ ->
                Engine.PolicySelectionResult(
                    snapshot = obj("session" to "s1", "revision" to 42L, "policySequence" to 3L, "groups" to JSONArray(listOf(
                        obj("slot" to 0, "groupId" to "grp-media-88", "generation" to 2L, "strategy" to "select", "state" to "ready",
                            "active" to 1, "activeMemberId" to "mem-nl-2",
                            "members" to JSONArray(listOf(
                                obj("slot" to 0, "memberId" to "mem-us-1", "state" to "available"),
                                obj("slot" to 1, "memberId" to "mem-nl-2", "state" to "active"),
                            ))),
                    ))),
                    replayed = false,
                )
            },
            invalidateReplay = { _, _ -> fail("should not invalidate") },
            persistCatalog = { persisted = it },
            validateCatalog = {},
        )
        val saved = requireNotNull(persisted)
        assertEquals("mem-nl-2", saved.policyGroup("grp-media-88").string("selectedMemberId"))
        val afterSwitch = PolicyLiveSnapshot.parse(
            raw = liveOutcome.publishedSnapshot,
            connected = true,
            expectPolicySession = true,
            catalogRevision = saved.revision,
            runningCatalogRevision = saved.revision,
            installedPolicyRevision = 42L,
        )!!
        assertFalse(afterSwitch.unknown)
        assertFalse(afterSwitch.stale)
        assertEquals("mem-nl-2", afterSwitch.group("grp-media-88")?.activeMemberId)
    }

    @Test fun diagnosticsAndRedactionGuardLeakZeroTargetMetadataAndKeepGroupImportOff() {
        val cat = policyCatalogFixture()
        val liveRaw = obj(
            "session" to "sess-sentinel-99", "revision" to 42L, "policySequence" to 5L,
            "groups" to JSONArray(listOf(obj(
                "slot" to 0, "groupId" to "grp-media-88", "generation" to 2L, "strategy" to "select",
                "state" to "degraded", "active" to 0, "activeMemberId" to "mem-us-1",
                "reason" to "SENTINEL_MEDIA_GROUP", // hostile non-allowlisted reason must be dropped!
                "members" to JSONArray(listOf(
                    obj("slot" to 0, "memberId" to "mem-us-1", "state" to "active", "latencyMs" to 20L),
                    obj("slot" to 1, "memberId" to "mem-nl-2", "state" to "unavailable", "reason" to "unresolved"),
                )),
            ))),
        )
        val appState = AppState(
            catalog = cat.data,
            connection = "connected",
            isPolicySession = true,
            runningCatalogRevision = 42L,
            pendingCatalogRevision = 43L,
            installedPolicyRevision = 42L,
            usingPreviousConfig = true,
            policyGroupsSnapshot = liveRaw,
        )
        val diag = Repository.buildDiagnostics(cat, appState, coreVersion = "25.0.0", automationStatus = "healthy", appVersion = "0.7.0", sdk = 36)
        val diagText = diag.toString()
        val extraSecrets = listOf("secret-uuid-node-office-99", "secret-uuid-node-media-11", "domain:office.sentinel.invalid", "sess-sentinel-99", "policyGroups", "selectedMemberId")
        val leaked = PolicyRedactionGuard.leakedSentinels(diagText, cat, extraSecrets)
        assertTrue("Diagnostics leaked private metadata: $leaked", leaked.isEmpty())

        val policySummary = diag.getJSONObject("policy")
        assertEquals(1, policySummary.getInt("policyProfileCount"))
        assertEquals(1, policySummary.getInt("policyGroupCount"))
        assertEquals(2, policySummary.getInt("policyRuleCount"))
        assertTrue(policySummary.getBoolean("usingPreviousConfig"))
        assertTrue(policySummary.getBoolean("revisionDiverged"))
        assertEquals("stale", policySummary.getString("liveState"))
        assertEquals(1, policySummary.getJSONObject("groupStrategies").getInt("select"))
        assertEquals(1, policySummary.getJSONObject("groupStates").getInt("degraded"))
        assertEquals(listOf("unresolved"), policySummary.strings("reasonCodes"))

        // One list of reasons for the core, the other apps and this one.
        assertEquals(JSONObject(repoFile("design/diagnostics_allowlists.json").readText()).strings("policyReasonCodes").toSet(), PolicyDiagnosticsSummary.reasonCodes)

        // Redaction guard catches leaks if a naive string includes any private label/ID/endpoint/URL
        assertTrue(PolicyRedactionGuard.leakedSentinels("exported SENTINEL_OFFICE_DE", cat).contains("SENTINEL_OFFICE_DE"))
        assertTrue(PolicyRedactionGuard.leakedSentinels("https://hidden-sentinel.invalid/sub", cat).contains("https://hidden-sentinel.invalid/sub"))
    }

    @Test fun englishAndRussianDisplayStringsStayInParity() {
        fun loadStrings(path: String): Set<String> {
            val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(repoFile(path))
            val nodes = doc.getElementsByTagName("string")
            return (0 until nodes.length).map { nodes.item(it).attributes.getNamedItem("name").nodeValue }.toSet()
        }
        val en = loadStrings("android/app/src/main/res/values/strings.xml")
        val ru = loadStrings("android/app/src/main/res/values-ru/strings.xml")
        val required = setOf(
            "connection_through_group_member", "connection_through_group_unavailable", "connection_exit_unavailable",
            "policy_state_ready", "policy_state_degraded", "policy_state_blocked", "policy_state_checking",
            "policy_state_inactive", "policy_state_unknown", "policy_group_no_available_blocked",
            "policy_switch_server", "policy_check_now", "policy_stale_status_title", "policy_live_unknown_title",
            "policy_direct_provenance_title", "policy_check_dns_pinned", "policy_connections_private_note",
        )
        assertTrue("Missing EN strings: ${required - en}", (required - en).isEmpty())
        assertTrue("Missing RU strings: ${required - ru}", (required - ru).isEmpty())
    }

    // -----------------------------------------------------------------------
    // Round 1 Review Pinning Regression Tests (Findings #1–#8)
    // -----------------------------------------------------------------------

    @Test fun finding1_overviewErrorPreservesErrorAndNeverYieldsFalseProxy() {
        val proxyFallbackCheck = PolicyPathCheck(
            policyVersion = 1,
            name = "example.com",
            address = null,
            outsideVpn = false,
            decision = PolicyCheckDecision(
                target = PolicyExplainTarget.Proxy("node", "Default", null),
                blocked = false,
                blockedReason = null,
                origin = PolicyRuleOrigin.Fallback,
                actualChoice = PolicyExplainChoice.Proxy("node", "Default", null),
                intendedChoice = null,
                possibleChoices = emptyList(),
            ),
            hit = null,
            alsoMatch = emptyList(),
            unchecked = emptyList(),
            note = null,
            uncertain = false,
            uncertaintyReasons = emptyList(),
            dns = null,
            runtime = null,
            cacheKey = "fallback-proxy",
        )
        // Even if a fallback Proxy check object were supplied, an active Overview error MUST suppress it and surface the error.
        val found = RoutingPathCheck.findPolicy(
            input = "example.com",
            apps = apps,
            label = { labels[it] ?: it },
            named = { null },
            check = proxyFallbackCheck,
            checkError = null,
            overviewError = PolicyRouting.ERR_POLICY_INVALID,
        )!!
        assertNull("Overview error must never yield a false Proxy decision", found.check)
        assertNull("Overview error must never resolve to step 4 Proxy", found.step)
        assertFalse(found.pending)
        assertEquals(PolicyRouting.ERR_POLICY_INVALID, found.checkError)

        // Explicit step-2 Per-App target does not depend on the profile rules and still stops at step 2.
        val appFound = RoutingPathCheck.findPolicy(
            input = discord,
            apps = apps,
            label = { labels[it] ?: it },
            named = { null },
            check = null,
            overviewError = PolicyRouting.ERR_POLICY_INVALID,
        )!!
        assertEquals(2, appFound.step)
        assertNull(appFound.checkError)

        // Legacy unreadable profile also surfaces an explicit check error for sites,
        // while explicit Per-App step-2 targets never display the Overview error.
        assertEquals("invalid_input", RoutingPathCheck.effectiveCheckError(null, null, profileUnreadable = true))
        assertEquals(PolicyRouting.ERR_RUNTIME_UNSUPPORTED, RoutingPathCheck.effectiveCheckError(PolicyRouting.ERR_RUNTIME_UNSUPPORTED, null, profileUnreadable = false))
        assertNull("Explicit step-2 Per-App target must not show Overview error",
            RoutingPathCheck.effectiveCheckError(PolicyRouting.ERR_POLICY_INVALID, null, profileUnreadable = true, step = 2))
        val legacyBlockedApp = RoutingPathCheck.find(discord, apps, { labels[it] ?: it }, { null }, null)!!
        assertEquals(2, legacyBlockedApp.step)
        assertNull(RoutingPathCheck.effectiveCheckError(PolicyRouting.ERR_POLICY_INVALID, null, profileUnreadable = true, step = legacyBlockedApp.step))
    }

    @Test fun finding2_corruptLiveSnapshotsRejectedIntoExplicitUnknown() {
        val twoMembers = JSONArray(listOf(
            obj("slot" to 0, "memberId" to "m0", "state" to "active"),
            obj("slot" to 1, "memberId" to "m1", "state" to "available"),
        ))
        // Missing policySequence
        val missingSeq = obj("session" to "s1", "revision" to 10L, "groups" to JSONArray(listOf(
            obj("slot" to 0, "groupId" to "g1", "generation" to 2L, "strategy" to "select", "state" to "ready", "active" to 0, "members" to twoMembers),
        )))
        val parsedMissingSeq = PolicyLiveSnapshot.parse(missingSeq, connected = true, expectPolicySession = true, installedPolicyRevision = 10L)!!
        assertTrue("Missing policySequence must decode as unknown", parsedMissingSeq.unknown)
        assertNull(parsedMissingSeq.selectArgs("g1", "m1"))

        // Missing per-group generation
        val missingGen = obj("session" to "s1", "revision" to 10L, "policySequence" to 4L, "groups" to JSONArray(listOf(
            obj("slot" to 0, "groupId" to "g1", "strategy" to "select", "state" to "ready", "active" to 0, "members" to twoMembers),
        )))
        val parsedMissingGen = PolicyLiveSnapshot.parse(missingGen, connected = true, expectPolicySession = true, installedPolicyRevision = 10L)!!
        assertTrue("Missing generation must decode as unknown", parsedMissingGen.unknown)
        assertNull(parsedMissingGen.selectArgs("g1", "m1"))

        // Out-of-bounds active slot (active = 19 with 2 members)
        val oobActive = obj("session" to "s1", "revision" to 10L, "policySequence" to 4L, "groups" to JSONArray(listOf(
            obj("slot" to 0, "groupId" to "g1", "generation" to 2L, "strategy" to "select", "state" to "ready", "active" to 19, "members" to twoMembers),
        )))
        val parsedOob = PolicyLiveSnapshot.parse(oobActive, connected = true, expectPolicySession = true, installedPolicyRevision = 10L)!!
        assertTrue("Out-of-bounds active slot must decode as unknown", parsedOob.unknown)
        assertNull(parsedOob.selectArgs("g1", "m1"))

        // Inconsistent states: ready without active, blocked with active, active pointing to unavailable member, multiple active members
        val readyNoActive = obj("session" to "s1", "revision" to 10L, "policySequence" to 4L, "groups" to JSONArray(listOf(
            obj("slot" to 0, "groupId" to "g1", "generation" to 2L, "strategy" to "select", "state" to "ready",
                "members" to JSONArray(listOf(obj("slot" to 0, "memberId" to "m0", "state" to "available")))),
        )))
        assertTrue(PolicyLiveSnapshot.parse(readyNoActive, true, true, installedPolicyRevision = 10L)!!.unknown)

        val blockedWithActive = obj("session" to "s1", "revision" to 10L, "policySequence" to 4L, "groups" to JSONArray(listOf(
            obj("slot" to 0, "groupId" to "g1", "generation" to 2L, "strategy" to "select", "state" to "blocked", "active" to 0, "members" to twoMembers),
        )))
        assertTrue(PolicyLiveSnapshot.parse(blockedWithActive, true, true, installedPolicyRevision = 10L)!!.unknown)

        val activeUnavailable = obj("session" to "s1", "revision" to 10L, "policySequence" to 4L, "groups" to JSONArray(listOf(
            obj("slot" to 0, "groupId" to "g1", "generation" to 2L, "strategy" to "select", "state" to "ready", "active" to 0,
                "members" to JSONArray(listOf(obj("slot" to 0, "memberId" to "m0", "state" to "unavailable")))),
        )))
        assertTrue(PolicyLiveSnapshot.parse(activeUnavailable, true, true, installedPolicyRevision = 10L)!!.unknown)

        val doubleActive = obj("session" to "s1", "revision" to 10L, "policySequence" to 4L, "groups" to JSONArray(listOf(
            obj("slot" to 0, "groupId" to "g1", "generation" to 2L, "strategy" to "select", "state" to "ready", "active" to 0,
                "members" to JSONArray(listOf(
                    obj("slot" to 0, "memberId" to "m0", "state" to "active"),
                    obj("slot" to 1, "memberId" to "m1", "state" to "active"),
                ))),
        )))
        assertTrue(PolicyLiveSnapshot.parse(doubleActive, true, true, installedPolicyRevision = 10L)!!.unknown)

        // R2 #2a: out-of-bounds group slot (slot 9 in a 1-group snapshot) MUST decode as unknown and disable controls.
        val oobGroupSlot = obj("session" to "s1", "revision" to 10L, "policySequence" to 4L, "groups" to JSONArray(listOf(
            obj("slot" to 9, "groupId" to "g1", "generation" to 2L, "strategy" to "select", "state" to "ready", "active" to 0, "members" to twoMembers),
        )))
        val parsedOobGroup = PolicyLiveSnapshot.parse(oobGroupSlot, true, true, installedPolicyRevision = 10L)!!
        assertTrue("Out-of-bounds group slot must decode as unknown", parsedOobGroup.unknown)
        assertFalse(PolicyLiveSelectionGuard.canSelect(true, false, parsedOobGroup, "g1"))
        assertNull(parsedOobGroup.selectArgs("g1", "m1"))

        // R2 #2b: ready group whose active member is merely 'available' (not 'active') MUST decode as unknown.
        val readyActiveOnlyAvailable = obj("session" to "s1", "revision" to 10L, "policySequence" to 4L, "groups" to JSONArray(listOf(
            obj("slot" to 0, "groupId" to "g1", "generation" to 2L, "strategy" to "select", "state" to "ready", "active" to 0,
                "members" to JSONArray(listOf(
                    obj("slot" to 0, "memberId" to "m0", "state" to "available"),
                    obj("slot" to 1, "memberId" to "m1", "state" to "available"),
                ))),
        )))
        val parsedAvailActive = PolicyLiveSnapshot.parse(readyActiveOnlyAvailable, true, true, installedPolicyRevision = 10L)!!
        assertTrue("Ready group with active member in 'available' state must decode as unknown", parsedAvailActive.unknown)
        assertFalse(PolicyLiveSelectionGuard.canSelect(true, false, parsedAvailActive, "g1"))
        assertNull(parsedAvailActive.selectArgs("g1", "m1"))
    }

    @Test fun finding3_pendingCatalogNeverMisidentifiesRunningExitOrOverwritesRevisionLabels() {
        val catRev42 = policyCatalogFixture() // revision 42: mem-us-1 -> node-media-11 ("SENTINEL_MEDIA_US")
        val catRev43 = catRev42.copy()
        catRev43.data.put("revision", 43L)
        // Pending rev 43 replaces the server behind the same member ID mem-us-1 with node-office-99 ("SENTINEL_OFFICE_DE")!
        catRev43.policyGroup("grp-media-88").getJSONArray("members").getJSONObject(0)
            .put("server", obj("subscriptionId" to "sub-corp-99", "nodeId" to "node-office-99"))

        // 1. Reconciliation must NEVER overwrite captured rev 42 labels with pending rev 43 catalog.
        val revLabels = LinkedHashMap<Long, PolicyRevisionLabels>()
        Repository.recordRevisionLabels(revLabels, catRev42, manifestRevision = 42L, exactInstall = true)
        assertEquals("SENTINEL_MEDIA_US", revLabels[42L]?.members?.get("grp-media-88" to "mem-us-1"))
        Repository.recordRevisionLabels(revLabels, catRev43, manifestRevision = 42L, exactInstall = false)
        assertEquals("Reconciliation must preserve rev 42's real server label", "SENTINEL_MEDIA_US", revLabels[42L]?.members?.get("grp-media-88" to "mem-us-1"))

        // Even when revLabels is initially empty (e.g. after process recreation), reconciliation must NEVER bind rev 43 under rev 42!
        val emptyRevLabels = LinkedHashMap<Long, PolicyRevisionLabels>()
        Repository.recordRevisionLabels(emptyRevLabels, catRev43, manifestRevision = 42L, exactInstall = false)
        assertNull("Pending rev 43 catalog must never be stored under installed rev 42", emptyRevLabels[42L])

        // 2. Runtime snapshot from installed rev 42 (with mem-us-1 pointing to node-media-11) joined against pending catRev43
        val liveRaw42 = obj(
            "session" to "s42", "revision" to 42L, "policySequence" to 3L,
            "groups" to JSONArray(listOf(obj(
                "slot" to 0, "groupId" to "grp-media-88", "generation" to 1L, "strategy" to "select",
                "state" to "ready", "active" to 0, "activeMemberId" to "mem-us-1",
                "members" to JSONArray(listOf(
                    obj("slot" to 0, "memberId" to "mem-us-1", "state" to "active", "server" to obj("subscriptionId" to "sub-corp-99", "nodeId" to "node-media-11")),
                    obj("slot" to 1, "memberId" to "mem-nl-2", "state" to "available", "server" to obj("subscriptionId" to "sub-corp-99", "nodeId" to "node-media-22")),
                )),
            ))),
        )
        val snap42Diverged = PolicyLiveSnapshot.parse(
            liveRaw42, connected = true, expectPolicySession = true,
            catalogRevision = 43L, runningCatalogRevision = 42L, installedPolicyRevision = 42L, usingPreviousConfig = true,
        )!!
        assertTrue(snap42Diverged.stale)

        // buildRuntimeExplainSnapshot MUST refuse to join rev 42 runtime IDs onto pending rev 43 catalog!
        assertNull(RoutingExplain.buildRuntimeExplainSnapshot(snap42Diverged, catRev43, usingPreviousConfig = true, revisionLabels = revLabels))
        // Even if stale/usingPreviousConfig were false, mismatched server binding behind mem-us-1 still refuses join!
        val snap42NoStale = snap42Diverged.copy(stale = false)
        assertNull(RoutingExplain.buildRuntimeExplainSnapshot(snap42NoStale, catRev43, usingPreviousConfig = false, revisionLabels = revLabels))

        // directSourcesLiveState must report "unknown" rather than claiming replacement server is active!
        val slotMap43 = PolicyRouting.PolicySlotMap(
            revision = 43L,
            serverSlots = listOf("sub-corp-99" to "node-office-99", "sub-corp-99" to "node-media-22"),
            groupIds = listOf("grp-media-88"),
            groupMemberIds = listOf(listOf("mem-us-1", "mem-nl-2")),
            groupMemberServers = listOf(listOf("sub-corp-99" to "node-office-99", "sub-corp-99" to "node-media-22")),
        )
        val dsLive = RoutingExplain.directSourcesLiveState(snap42NoStale, slotMap43, revLabels)!!
        assertEquals("unknown", dsLive.getJSONArray("groups").getJSONObject(0).getString("state"))

        // 3. UI display resolver: resolves installed rev 42's SENTINEL_MEDIA_US when captured, and fails closed to unknown when missing!
        val pendingServerLabels = PolicyPickerHelper.serverCandidates(catRev43, includeHidden = true).associate { it.ref to it.displayLabel }
        val resolvedWithLabels = PolicyLiveDisplayResolver.resolveActiveExit(
            catRev43, catRev43.policyGroup("grp-media-88"), snap42Diverged,
            connected = true, usingPreviousConfig = true, revisionLabels = revLabels, catalogServerLabels = pendingServerLabels,
        )
        assertFalse(resolvedWithLabels.unknown)
        assertEquals("SENTINEL_MEDIA_US", resolvedWithLabels.serverLabel)

        val resolvedWithoutLabels = PolicyLiveDisplayResolver.resolveActiveExit(
            catRev43, catRev43.policyGroup("grp-media-88"), snap42Diverged,
            connected = true, usingPreviousConfig = true, revisionLabels = emptyMap(), catalogServerLabels = pendingServerLabels,
        )
        assertTrue("Missing installed-revision labels must fail closed to unknown, never show pending replacement server", resolvedWithoutLabels.unknown)
        assertEquals("unknown", resolvedWithoutLabels.state)
        assertNull(resolvedWithoutLabels.serverLabel)

        // R2 #3: Historical rev-42 connection without captured rev-42 labels must NEVER fall back to pending rev-43 catalog labels.
        catRev43.policyGroup("grp-media-88").put("name", "PENDING GROUP")
        catRev43.sources.single().getJSONArray("nodes").getJSONObject(0).put("name", "PENDING SERVER")
        val histEntry42 = obj(
            "policyRevision" to 42L,
            "policyGroupId" to "grp-media-88",
            "policyMemberId" to "mem-us-1",
            "policyServer" to obj("subscriptionId" to "sub-corp-99", "nodeId" to "node-media-11"),
        )
        val resolvedHistMissing = ConnectionHistoryResolver.resolve(
            entry = histEntry42,
            revisionLabels = emptyMap(),
            catalog = catRev43,
        )!!
        assertTrue("Historical rev-42 entry without rev-42 labels must be unavailable", resolvedHistMissing.unavailable)
        assertNull("Must never fall back to rev-43 PENDING GROUP", resolvedHistMissing.groupName)
        assertNull("Must never fall back to rev-43 PENDING SERVER", resolvedHistMissing.serverLabel)
    }

    @Test fun finding4_previewControlsAndRepositoryRequireFullLiveConcurrencyGuards() {
        val validSnap = PolicyLiveSnapshot.parse(
            obj("session" to "sess-live", "revision" to 42L, "policySequence" to 5L, "groups" to JSONArray(listOf(
                obj("slot" to 0, "groupId" to "grp-media-88", "generation" to 3L, "strategy" to "select", "state" to "ready",
                    "active" to 0, "activeMemberId" to "mem-us-1",
                    "members" to JSONArray(listOf(
                        obj("slot" to 0, "memberId" to "mem-us-1", "state" to "active"),
                        obj("slot" to 1, "memberId" to "mem-nl-2", "state" to "available"),
                    ))),
            ))), connected = true, expectPolicySession = true, catalogRevision = 42L, runningCatalogRevision = 42L, installedPolicyRevision = 42L,
        )!!
        // Previewing a non-active profile while VPN is connected MUST disable live switching and refuse to build command args.
        assertFalse(PolicyLiveSelectionGuard.canSelect(vpnConnected = true, viewingPreview = true, liveSnapshot = validSnap, groupId = "grp-media-88"))
        assertNull(PolicyLiveSelectionGuard.buildSelectCommandArgs(vpnConnected = true, viewingPreview = true, liveSnapshot = validSnap, groupId = "grp-media-88", memberId = "mem-nl-2"))
        assertFalse(PolicyLiveSelectionGuard.canCheck(vpnConnected = true, viewingPreview = true, liveSnapshot = validSnap, groupId = "grp-media-88"))
        assertNull(PolicyLiveSelectionGuard.buildCheckCommandArgs(vpnConnected = true, viewingPreview = true, liveSnapshot = validSnap, groupId = "grp-media-88"))

        // Stale, unknown, or usingPreviousConfig while connected MUST also refuse live selection.
        assertNull(PolicyLiveSelectionGuard.buildSelectCommandArgs(true, false, validSnap.copy(stale = true), "grp-media-88", "mem-nl-2"))
        assertNull(PolicyLiveSelectionGuard.buildSelectCommandArgs(true, false, PolicyLiveSnapshot.unknown(), "grp-media-88", "mem-nl-2"))
        assertNull(PolicyLiveSelectionGuard.buildSelectCommandArgs(true, false, validSnap, "grp-media-88", "mem-nl-2", usingPreviousConfig = true))
        assertNull(PolicyLiveSelectionGuard.buildSelectCommandArgs(true, false, validSnap, "grp-other", "mem-nl-2"))

        // Active profile with fresh live snapshot produces complete concurrency-guarded args.
        val guarded = PolicyLiveSelectionGuard.buildSelectCommandArgs(true, false, validSnap, "grp-media-88", "mem-nl-2", requestId = "req-ok")!!
        assertEquals("sess-live", guarded.getString("session"))
        assertEquals(42L, guarded.getLong("expectedRevision"))
        assertEquals(3L, guarded.getLong("expectedGroupGeneration"))

        // Repository guard enforces ALL three identifiers on live VPN selectPolicyMember and checkPolicyGroup.
        val parsedGuards = Repository.requireLivePolicySelectionGuards(guarded)
        assertEquals(Repository.LivePolicySelectionGuards("sess-live", 42L, 3L), parsedGuards)
        listOf(
            obj("groupId" to "grp-media-88", "memberId" to "mem-nl-2"),
            obj("session" to "sess-live", "expectedRevision" to 42L),
            obj("session" to "sess-live", "expectedGroupGeneration" to 3L),
            obj("expectedRevision" to 42L, "expectedGroupGeneration" to 3L),
            obj("session" to "", "expectedRevision" to 42L, "expectedGroupGeneration" to 3L),
        ).forEach { badArgs ->
            val err = assertThrows(AppFailure::class.java) { Repository.requireLivePolicySelectionGuards(badArgs) }
            assertEquals(PolicyRouting.ERR_REVISION_CONFLICT, err.code)
        }
        val checkGuarded = PolicyLiveSelectionGuard.buildCheckCommandArgs(true, false, validSnap, "grp-media-88")!!
        assertEquals("sess-live", checkGuarded.getString("session"))
        assertEquals(42L, checkGuarded.getLong("expectedRevision"))
        assertEquals(3L, checkGuarded.getLong("expectedGroupGeneration"))
        assertEquals(PolicyRouting.ERR_REVISION_CONFLICT,
            assertThrows(AppFailure::class.java) { Repository.requireLivePolicyCheckGuards(obj("groupId" to "grp-media-88")) }.code)
        assertEquals(PolicyRouting.ERR_REVISION_CONFLICT,
            assertThrows(AppFailure::class.java) { Repository.requireLivePolicyCheckGuards(obj("session" to "sess-live", "expectedRevision" to 42L)) }.code)
        val parsedCheckGuards = Repository.requireLivePolicyCheckGuards(checkGuarded)
        assertEquals(Repository.LivePolicyCheckGuards("sess-live", 42L, 3L), parsedCheckGuards)

        val liveRaw = obj("session" to "sess-live", "revision" to 42L, "policySequence" to 5L, "groups" to JSONArray(listOf(
            obj("slot" to 0, "groupId" to "grp-media-88", "generation" to 3L, "strategy" to "select", "state" to "ready",
                "active" to 0, "activeMemberId" to "mem-us-1",
                "members" to JSONArray(listOf(
                    obj("slot" to 0, "memberId" to "mem-us-1", "state" to "active"),
                    obj("slot" to 1, "memberId" to "mem-nl-2", "state" to "available"),
                ))),
        )))
        // Matching generation passes; stale generation or missing snapshot fails closed.
        Repository.verifyLivePolicyCheckGeneration(liveRaw, "grp-media-88", parsedCheckGuards)
        assertEquals(PolicyRouting.ERR_REVISION_CONFLICT,
            assertThrows(AppFailure::class.java) {
                Repository.verifyLivePolicyCheckGeneration(liveRaw, "grp-media-88", parsedCheckGuards.copy(expectedGroupGeneration = 2L))
            }.code)
        assertEquals(PolicyRouting.ERR_REVISION_CONFLICT,
            assertThrows(AppFailure::class.java) {
                Repository.verifyLivePolicyCheckGeneration(null, "grp-media-88", parsedCheckGuards)
            }.code)

        // Repository command path unconditionally reads fresh native state even when engine.policy.latestSnapshot
        // is populated with matching generation 3 while native has already advanced to generation 4.
        var nativeGeneration = 3L
        var nativeReadCalls = 0
        var nativeCheckCalls = 0
        val fakeBridge = object : Engine.PolicyRuntimeBridge {
            private fun snapshot(): JSONObject = obj(
                "session" to "sess-live",
                "revision" to 42L,
                "policySequence" to 5L,
                "groups" to JSONArray(listOf(
                    obj(
                        "slot" to 0,
                        "strategy" to "fallback",
                        "generation" to nativeGeneration,
                        "state" to "ready",
                        "active" to 0,
                        "members" to JSONArray(listOf(
                            obj("slot" to 0, "state" to "active"),
                            obj("slot" to 1, "state" to "available"),
                        )),
                    ),
                )),
            )
            override fun policyCapabilities(): JSONObject = obj(
                "manifest" to 1,
                "selection" to 1,
                "reload" to 1,
                "dns" to 1,
                "clashGroupImport" to 0,
            )
            override fun runXrayFromJson(payload: JSONObject) = Unit
            override fun stopXray() = Unit
            override fun xrayRunning(): Boolean = true
            override fun reloadRouting(configUtf8: String) = Unit
            override fun reloadRoutingWithPolicy(configUtf8: String, manifest: JSONObject, session: String, expectedRevision: Long): JSONObject = snapshot()
            override fun readPolicyGroups(): JSONObject {
                nativeReadCalls++
                return snapshot()
            }
            override fun selectPolicyMember(request: JSONObject): JSONObject = snapshot()
            override fun checkPolicyGroup(session: String, expectedRevision: Long, groupSlot: Int): JSONObject {
                nativeCheckCalls++
                return snapshot()
            }
            override fun readConnections(epoch: Long, after: Long): JSONObject = obj("connections" to JSONArray())
            override fun readFailover(): JSONObject = obj("running" to true)
            override fun activeCoreSessionId(): String = "sess-live"
            override fun reserveProbeStart(request: JSONObject): JSONObject = obj("permitId" to "p-1")
            override fun releaseProbeStart(request: JSONObject): JSONObject = obj("released" to true)
        }
        val controller = Engine.PolicySessionController(bridge = fakeBridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        val manifest = obj(
            "version" to 1,
            "revision" to 42L,
            "groups" to JSONArray(listOf(
                obj("slot" to 0, "strategy" to "fallback", "members" to JSONArray(listOf(obj("slot" to 0), obj("slot" to 1)))),
            )),
        )
        val slotMap = PolicyRouting.PolicySlotMap(
            revision = 42L,
            serverSlots = listOf("sub-1" to "n1", "sub-1" to "n2"),
            groupIds = listOf("grp-media-88"),
            groupMemberIds = listOf(listOf("mem-us-1", "mem-nl-2")),
            groupMemberServers = listOf(listOf("sub-1" to "n1", "sub-1" to "n2")),
        )
        controller.startCore(
            configUtf8 = """{"outbounds":[]}""",
            policyManifest = manifest,
            slotMap = slotMap,
            failoverSpec = null,
            probeTargets = emptyList(),
            transferTargets = emptyList(),
            failedTargets = emptyList(),
            networkGeneration = 1L,
            now = 0.0,
            online = true,
            doze = false,
        )
        assertEquals(
            "Engine cache must be populated with generation 3 before exercising command path",
            3L,
            controller.latestSnapshot!!.getJSONArray("groups").getJSONObject(0).getLong("generation"),
        )
        // Reset startup counters and advance native generation to 4 while cached latestSnapshot stays at 3.
        nativeReadCalls = 0
        nativeCheckCalls = 0
        nativeGeneration = 4L

        assertEquals(PolicyRouting.ERR_REVISION_CONFLICT,
            assertThrows(AppFailure::class.java) {
                Repository.executeCheckPolicyGroup(checkGuarded, "", controller)
            }.code)
        assertEquals("Command path must read fresh native snapshot once despite populated gen-3 cache", 1, nativeReadCalls)
        assertEquals("Stale expectedGroupGeneration must reject before dispatching checkPolicyGroup", 0, nativeCheckCalls)

        // Matching the fresh native generation 4 dispatches checkPolicyGroup once.
        val checkGuardedGen4 = JSONObject(checkGuarded.toString()).put("expectedGroupGeneration", 4L)
        val checked = Repository.executeCheckPolicyGroup(checkGuardedGen4, "", controller)
        assertEquals(4L, checked.getJSONArray("groups").getJSONObject(0).getLong("generation"))
        assertEquals(2, nativeReadCalls)
        assertEquals(1, nativeCheckCalls)

        // Caller URL/target is still rejected before touching native state.
        assertEquals("invalid_input",
            assertThrows(AppFailure::class.java) {
                Repository.executeCheckPolicyGroup(JSONObject(checkGuardedGen4.toString()).put("url", "https://evil.example"), "", controller)
            }.code)
        assertEquals(2, nativeReadCalls)
        assertEquals(1, nativeCheckCalls)
    }

    @Test fun finding5_v2BackupLeavesOutTheNullsOfImportedXrayConfigs() {
        val cat = policyCatalogFixture()
        val nodeCfg = cat.sources.single().getJSONArray("nodes").getJSONObject(0).getJSONObject("config")
        nodeCfg.getJSONArray("outbounds").getJSONObject(0)
            .put("sendThrough", JSONObject.NULL)
            .put("proxySettings", JSONObject.NULL)
            .put("mux", JSONObject.NULL)
        // The fixture's policy has no rule for its list, which a backup refuses.
        cat.routes.single().getJSONObject("profile").put("LastUpdated", JSONObject.NULL).remove("ManagedSources")
        cat.sources.single().put("metadata", obj("hideURL" to false)) // a hidden address would keep the source out

        var sealed: JSONObject? = null
        PolicyRouting.sealBackup(cat, "secret", invoke = { _, payload -> sealed = payload.getJSONObject("catalog"); obj("text" to "blob") })
        val cleanOutbound = sealed!!.objects("subscriptions").single().objects("nodes").first()
            .getJSONObject("config").objects("outbounds").first()
        for (key in listOf("sendThrough", "proxySettings", "mux")) assertFalse(key, cleanOutbound.has(key))
        assertEquals("vless", cleanOutbound.getString("protocol"))
        assertFalse(sealed.objects("routes").single().getJSONObject("profile").has("LastUpdated"))
        // Original catalog remains unmutated
        assertTrue(nodeCfg.getJSONArray("outbounds").getJSONObject(0).has("sendThrough"))
    }

    @Test fun finding6_sharedUidAppPrecedenceAgreesWithCompilation() {
        val pkgA = "com.shared.alpha"
        val pkgB = "com.shared.beta"
        val uids = mapOf(pkgA to 10001, pkgB to 10001)
        val sharedSettings = obj(
            "xrayTunEnabled" to true,
            "perAppMode" to "bypass",
            "perAppProcesses" to JSONArray(listOf(pkgA, pkgB)),
            "perAppTargets" to obj(pkgA to "block", pkgB to "direct"),
        )
        val sharedApps = PathApps.of(sharedSettings, uids)
        // Compilation (Catalog.perAppTargets) emits Block for UID 10001 because pkgA comes first; pkgB MUST agree!
        assertEquals("block", sharedApps.target(pkgA))
        assertEquals("block", sharedApps.target(pkgB))
        val blockLane = sharedApps.lanes().first { it.target == "block" }
        assertEquals(listOf(pkgA, pkgB), blockLane.apps)
        val foundB = RoutingPathCheck.findPolicy(pkgB, sharedApps, { it }, { null }, null)!!
        assertEquals(2, foundB.step)
        assertEquals(pkgB, foundB.app)
        assertEquals("block", sharedApps.target(foundB.app!!))

        // When first package on shared UID targets "routing" and second targets "block", compilation emits "routing".
        val routingFirst = PathApps.of(obj(
            "xrayTunEnabled" to true,
            "perAppMode" to "bypass",
            "perAppProcesses" to JSONArray(listOf(pkgA, pkgB)),
            "perAppTargets" to obj(pkgA to "routing", pkgB to "block"),
        ), uids)
        assertEquals("routing", routingFirst.target(pkgB))
        val foundFollow = RoutingPathCheck.findPolicy(pkgB, routingFirst, { it }, { null }, null)!!
        assertNull("Shared UID owned by 'routing' must not stop at step 2", foundFollow.step)
    }

    @Test fun finding7_directSourcesCacheKeyInvalidatesOnLegacyProfileFallbackEdits() {
        val node = obj("id" to "n1", "name" to "Node 1", "format" to "xrayProfile",
            "config" to obj("outbounds" to JSONArray(listOf(obj("tag" to "proxy", "protocol" to "vless")))))
        fun legacyCatalog(globalProxy: String, directSites: List<String> = emptyList(), enabled: Boolean = true): Catalog {
            val prof = obj("Name" to "Legacy", "GlobalProxy" to globalProxy, "RouteOrder" to "block-proxy-direct",
                "DirectSites" to JSONArray(directSites))
            val route = obj("id" to "r1", "name" to "Legacy", "enabled" to enabled, "profile" to prof, "routeModel" to obj("rules" to JSONArray()))
            return Catalog(obj("version" to 1, "subscriptions" to JSONArray(listOf(obj("id" to "s1", "name" to "S1", "nodes" to JSONArray(listOf(node))))),
                "profiles" to JSONArray(listOf(route)), "assignments" to obj("s1" to "r1"), "selectedNodeId" to "n1", "settings" to JSONObject()))
        }
        val catProxy = legacyCatalog(globalProxy = "true")
        val catDirect = legacyCatalog(globalProxy = "false")
        val catSites = legacyCatalog(globalProxy = "true", directSites = listOf("domain:local.test"))
        val catOff = legacyCatalog(globalProxy = "false", enabled = false)
        assertEquals(0L, catProxy.revision)
        assertEquals(0L, catDirect.revision)

        val settings = JSONObject()
        val keyProxy = RoutingExplain.directSourcesCacheKey(catProxy, node, catProxy.routes.single(), settings, null, false)
        val keyDirect = RoutingExplain.directSourcesCacheKey(catDirect, node, catDirect.routes.single(), settings, null, false)
        val keySites = RoutingExplain.directSourcesCacheKey(catSites, node, catSites.routes.single(), settings, null, false)
        val keyOff = RoutingExplain.directSourcesCacheKey(catOff, node, catOff.routes.single(), settings, null, false)
        assertNotEquals("Toggling legacy GlobalProxy (Proxy <-> Direct) must invalidate directSources key", keyProxy, keyDirect)
        assertNotEquals("Editing legacy DirectSites must invalidate directSources key", keyProxy, keySites)
        assertNotEquals("Toggling legacy profile enabled must invalidate directSources key", keyDirect, keyOff)
    }

    @Test fun finding8_strictVersionValidationRejectsLongWraparoundAndMissingDirectSourcesPolicyVersion() {
        val wrappedOne = 4294967297L // (1L shl 32) + 1: wraps to Int 1 if narrowed!
        assertEquals(1, wrappedOne.toInt())

        // v1 overview & check reject schemaVersion = 4294967297L, float 1.0, string "1", and null
        for (badVer in listOf<Any>(wrappedOne, 1.0, "1", JSONObject.NULL)) {
            assertEquals(PolicyRouting.ERR_RUNTIME_UNSUPPORTED,
                assertThrows(AppFailure::class.java) { RoutingExplain.overview(obj("schemaVersion" to badVer, "groups" to JSONArray(), "dns" to obj())) }.code)
            assertEquals(PolicyRouting.ERR_RUNTIME_UNSUPPORTED,
                assertThrows(AppFailure::class.java) { RoutingExplain.check(obj("schemaVersion" to badVer)) }.code)
            assertEquals(PolicyRouting.ERR_RUNTIME_UNSUPPORTED,
                assertThrows(AppFailure::class.java) { RoutingExplain.policyOverview(obj("schemaVersion" to badVer, "policyVersion" to 1, "rules" to JSONArray(), "fallback" to obj("kind" to "proxy"), "dns" to obj())) }.code)
            assertEquals(PolicyRouting.ERR_RUNTIME_UNSUPPORTED,
                assertThrows(AppFailure::class.java) { RoutingExplain.policyOverview(obj("schemaVersion" to 1, "policyVersion" to badVer, "rules" to JSONArray(), "fallback" to obj("kind" to "proxy"), "dns" to obj())) }.code)
            assertEquals(PolicyRouting.ERR_RUNTIME_UNSUPPORTED,
                assertThrows(AppFailure::class.java) { RoutingExplain.policyCheck(obj("schemaVersion" to 1, "policyVersion" to badVer)) }.code)
            assertEquals(PolicyRouting.ERR_RUNTIME_UNSUPPORTED,
                assertThrows(AppFailure::class.java) { RoutingExplain.directSources(obj("schemaVersion" to badVer, "sources" to JSONArray())) }.code)
            assertEquals(PolicyRouting.ERR_RUNTIME_UNSUPPORTED,
                assertThrows(AppFailure::class.java) { RoutingExplain.directSources(obj("schemaVersion" to 1, "policyVersion" to badVer, "sources" to JSONArray()), expectPolicyVersion = true) }.code)
            val snapBadVer = PolicyLiveSnapshot.parse(
                obj("version" to badVer, "session" to "s1", "revision" to 1L, "policySequence" to 1L, "groups" to JSONArray()),
                connected = true, expectPolicySession = true,
            )!!
            assertTrue("Snapshot version $badVer must be rejected into unknown", snapBadVer.unknown)
            assertEquals(PolicyRouting.ERR_RUNTIME_UNSUPPORTED, snapBadVer.errorCode)
        }

        // v2 directSources MUST reject missing policyVersion marker!
        val missingPolicyVer = obj("schemaVersion" to 1, "sources" to JSONArray(listOf(obj("id" to "rules", "certainty" to "certain"))))
        assertEquals(PolicyRouting.ERR_RUNTIME_UNSUPPORTED,
            assertThrows(AppFailure::class.java) { RoutingExplain.directSources(missingPolicyVer, expectPolicyVersion = true) }.code)
        // v1 directSources without policyVersion still succeeds when expectPolicyVersion = false
        assertEquals(listOf(DirectSourceView("rules", "certain")), RoutingExplain.directSources(missingPolicyVer, expectPolicyVersion = false))
    }
}
