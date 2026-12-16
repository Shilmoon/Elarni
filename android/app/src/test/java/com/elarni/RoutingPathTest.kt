package com.elarni

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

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
        val draft = RoutingDraft.load(JSONObject("""{"RouteOrder":"block-direct-proxy","DirectSites":["192.0.2.1"],"ProxyIp":["192.0.2.1"]}"""), domain = DnsReplayFixture.domain)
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
            RoutingExplain.routes(settings, lockdown = lockdown, resolve = java.net.InetAddress::getByName)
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
        fun excludedCovers(routes: JSONObject, ip: String): Boolean {
            val addr = java.net.InetAddress.getByName(ip)
            return routes.strings("excluded").any { addr in Cidr.parse(it, java.net.InetAddress::getByName) }
        }
        val overlapping = RoutingExplain.routes(obj(
            "xrayTunEnabled" to true,
            "includedRoutes" to org.json.JSONArray(listOf("0.0.0.0/0", "::/0")),
            "excludedRoutes" to org.json.JSONArray(listOf("198.18.0.0/15", "198.51.100.0/24", "fc00::/7")),
            "includeAllNetworks" to false,
        ), resolve = java.net.InetAddress::getByName)!!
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
        ), resolve = java.net.InetAddress::getByName)!!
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
}
