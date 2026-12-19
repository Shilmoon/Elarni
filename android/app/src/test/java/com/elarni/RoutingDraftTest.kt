package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

/**
 * Pure-JVM (100% JNI-free) tests for [RoutingDraft] mutations, validation, serialization,
 * and delegation onto Rust `"routingDraft"` via [RoutingDraftDomain].
 */
class RoutingDraftTest {
    private val replay = DnsReplayFixture.routingDomain

    @Before fun installFixture() {
        RoutingPresets.setLoaderForTest(::loadRoutingPresetsFixture)
    }

    @After fun resetPresets() {
        RoutingPresets.resetForTest()
    }
    private val profile = """{"Name": "Home", "RouteOrder": "block-direct-proxy", "GlobalProxy": "true",
        "DirectSites": ["domain:ru", " domain:example.ru ", "domain:ru", ""], "DirectIp": ["geoip:ru"],
        "ProxySites": ["geosite:youtube"], "ProxyIp": [], "BlockSites": ["geosite:category-ads"],
        "RemoteDNSType": "DoH", "RemoteDNSDomain": "https://dns.example/dns-query", "RemoteDNSIP": "", "RemoteDns": "9.9.9.9",
        "DomesticDNSType": "DoU", "DomesticDNSIP": "77.88.8.8", "DomesticDns": "8.8.8.8",
        "DnsHosts": {"router.lan": "192.168.1.1", "nas.lan": "192.168.1.2"},
        "ManagedSources": [{"id": "a", "url": "https://lists.example/ads.txt", "destination": "block", "matchMode": "subdomains"}],
        "ProviderNote": {"from": "the subscription", "keep": [1, 2]}, "UseChunkFiles": "true"}"""

    /** The earlier Android editor's Save (Editors.kt formContent before the rules editor), kept to compare with. */
    private fun earlierSave(draft: JSONObject, inputs: Map<String, String>): JSONObject {
        fun lines(value: String) = value.lines().map(String::trim).filter(String::isNotEmpty).distinct()
        val keys = listOf("DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp", "DomesticDNSDomains")
        val value = draft.copy()
        keys.filter { it != "DomesticDNSDomains" || draft.has(it) }.forEach { value.put(it, JSONArray(lines(inputs[it] ?: ""))) }
        val rows = inputs["DnsHosts"].orEmpty().let { if (it.isEmpty()) emptyList() else it.lines().map { row -> row.split('=', limit = 2) } }
        val hosts = JSONObject(); val seen = mutableSetOf<String>()
        rows.forEach { row ->
            if (row.size != 2 || row.any { it.isBlank() } || !seen.add(row[0].trim().lowercase())) throw AppFailure("invalid_input")
            hosts.put(row[0].trim(), row[1].trim())
        }
        return value.put("DnsHosts", hosts)
    }
    /** The earlier editor's draft as it opened: the legacy DNS keys folded in, the lists as typed text. */
    private fun earlierOpen(original: JSONObject) = original.copy().apply {
        for (prefix in listOf("Remote", "Domestic")) {
            val legacy = string("${prefix}Dns"); remove("${prefix}Dns")
            if (string("${prefix}DNSIP").isEmpty() && legacy.isNotEmpty()) put("${prefix}DNSIP", legacy)
        }
    }
    private fun earlierInputs(original: JSONObject) = buildMap {
        listOf("DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp", "DomesticDNSDomains").forEach { put(it, original.strings(it).joinToString("\n")) }
        put("DnsHosts", original.mapObject("DnsHosts").let { map -> map.keys().asSequence().sorted().joinToString("\n") { "$it=${map.getString(it)}" } })
    }.toMutableMap()

    @Test fun aNewProfileOpensWithTheEarlierEditorsDefaults() {
        val draft = RoutingDraft.open(null, domain = replay).compose()
        val defaults = RoutingPresets.current().profileDefaults
        assertEquals("block-direct-proxy", draft.string("RouteOrder"))
        assertEquals("AsIs", draft.string("DomainStrategy"))
        assertEquals("My routing", draft.string("Name"))
        // Rust dnsCompose omits DnsHosts when absent in the opening profile and still empty.
        assertFalse(draft.has("DnsHosts"))
        val expected = earlierSave(earlierOpen(defaults), earlierInputs(defaults)).apply { remove("DnsHosts") }
        assertEquals(Catalog.canonical(expected), Catalog.canonical(draft))
    }

    @Test fun legacyDnsKeysFillAnEmptyAddressAndGo() {
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay).compose()
        assertFalse(draft.has("RemoteDns")); assertFalse(draft.has("DomesticDns"))
        assertEquals("An empty address takes the legacy one", "9.9.9.9", draft.string("RemoteDNSIP"))
        assertEquals("A set address stays", "77.88.8.8", draft.string("DomesticDNSIP"))
        // Cleared here, the legacy address does not come back on Save.
        val opened = RoutingDraft.open(JSONObject(profile), domain = replay)
        val cleared = opened.dnsRow(0) { it.copy(ip = "") }.compose(strict = true)
        assertEquals("", cleared.string("RemoteDNSIP")); assertFalse(cleared.has("RemoteDns"))
    }

    @Test fun keysTheEditorDoesNotKnowStay() {
        val saved = RoutingDraft.open(JSONObject(profile), domain = replay).add(PathAction.Proxy, "domain:example.org", false).flag("GlobalProxy", false)
            .set("DomainStrategy", "IPOnDemand").shift(PathAction.Proxy, -1).compose(strict = true)
        assertEquals(
            Catalog.canonical(JSONObject(profile).getJSONObject("ProviderNote")),
            Catalog.canonical(saved.getJSONObject("ProviderNote")),
        )
        assertEquals("https://dns.example/dns-query", saved.string("RemoteDNSDomain"))
        assertEquals("a", saved.getJSONArray("ManagedSources").getJSONObject(0).string("id"))
        // Survives the trip through the saved state too.
        val again = RoutingDraft.decode(RoutingDraft.open(JSONObject(profile), domain = replay).encode(), domain = replay).compose()
        assertTrue(again.has("ProviderNote"))
    }

    @Test fun saveWritesWhatTheEarlierEditorWroteForTheSameEdits() {
        val original = JSONObject(profile)
        val opened = earlierOpen(original)
        val inputs = earlierInputs(original)
        inputs["DirectSites"] = inputs["DirectSites"] + "\n domain:new.ru \ndomain:ru"
        inputs["BlockSites"] = ""
        inputs["ProxyIp"] = "10.0.0.0/8"
        inputs["DnsHosts"] = inputs["DnsHosts"] + "\nprinter.lan=192.168.1.3"
        val earlierDraft = opened.copy().put("GlobalProxy", "false").put("RemoteDNSType", "DoU").put("FakeDNS", "true").put("DomesticDNSDomains", JSONArray())
        inputs["DomesticDNSDomains"] = "domain:ru"
        val earlier = earlierSave(earlierDraft, inputs)
        // The same edits here.
        val draft = RoutingDraft.open(original, domain = replay).add(PathAction.Direct, "domain:new.ru", false).remove(PathAction.Block, "geosite:category-ads")
            .add(PathAction.Proxy, "10.0.0.0/8", true).flag("GlobalProxy", false).dnsRow(0) { it.copy(type = "DoU") }.flag("FakeDNS", true)
            .dnsScope(1, true).dnsSites(1, listOf("domain:ru"))
        val now = draft.hosts(draft.hosts + ("printer.lan" to "192.168.1.3")).compose(strict = true)
        assertEquals(Catalog.canonical(earlier), Catalog.canonical(now))
        assertEquals(listOf("domain:ru", "domain:example.ru", "domain:new.ru"), now.strings("DirectSites"))
    }

    @Test fun hostsAreCheckedOnSaveOnly() {
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay)
        for (rows in listOf(listOf("" to "1.1.1.1"), listOf("a.lan" to " "), listOf("A.lan" to "1.1.1.1", " a.LAN " to "1.1.1.2"))) {
            val edited = draft.hosts(rows)
            val failure = assertThrows(AppFailure::class.java) { edited.compose(strict = true) }
            assertEquals("invalid_input", failure.code)
            edited.compose()
        }
        assertEquals(listOf("nas.lan", "router.lan"), draft.hosts.map { it.first })
        val hosts = draft.hosts(listOf(" b.lan " to " 10.0.0.1 ")).compose(strict = true).getJSONObject("DnsHosts")
        assertEquals(setOf("b.lan"), hosts.keys().asSequence().toSet()); assertEquals("10.0.0.1", hosts.string("b.lan"))
    }

    @Test fun rulesMoveBetweenGroupsAsSitesOrNetworks() {
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay)
        val moved = draft.move(PathAction.Direct, PathAction.Proxy, "domain:ru").move(PathAction.Direct, PathAction.Block, "geoip:ru")
        assertEquals(listOf("domain:example.ru"), moved.list("DirectSites"))
        assertEquals(listOf("geosite:youtube", "domain:ru"), moved.list("ProxySites"))
        assertEquals(listOf("geoip:ru"), moved.list("BlockIp"))
        assertTrue(moved.list("DirectIp").isEmpty())
        val twice = draft.add(PathAction.Proxy, "domain:ru", false).move(PathAction.Direct, PathAction.Proxy, "domain:ru")
        assertEquals(listOf("geosite:youtube", "domain:ru"), twice.list("ProxySites"))
        assertSame(draft, draft.move(PathAction.Direct, PathAction.Direct, "domain:ru"))
        val plain = draft.add(PathAction.Direct, "example", false).add(PathAction.Direct, "geosite:x", false).replace(PathAction.Direct, "example", "domain:example")
        assertEquals(listOf("domain:example", "geosite:x"), plain.list("DirectSites").takeLast(2))
        assertEquals(listOf("domain:ru", "domain:example.ru", "geoip:ru"), RoutingDraft.open(JSONObject(profile), domain = replay).compose().let { RoutingDraft.load(it, domain = replay) }.rules(PathAction.Direct))
    }

    @Test fun groupOrderMovesAndFallsBackToTheDecodersDefault() {
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay)
        assertEquals(listOf(PathAction.Block, PathAction.Direct, PathAction.Proxy), draft.order)
        assertEquals("proxy-block-direct", draft.shift(PathAction.Proxy, -1).shift(PathAction.Proxy, -1).string("RouteOrder"))
        assertSame(draft, draft.shift(PathAction.Block, -1))
        assertSame(draft, draft.shift(PathAction.Proxy, 1))
        for (order in listOf("", "block-block-proxy", "block-direct", "first-second-third"))
            assertEquals(listOf(PathAction.Block, PathAction.Proxy, PathAction.Direct), draft.set("RouteOrder", order).order)
        assertEquals("proxy-block-direct", draft.set("RouteOrder", "x").shift(PathAction.Proxy, -1).string("RouteOrder"))
    }

    @Test fun editAsTextRoundTrips() {
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay)
        val sites = draft.text(PathAction.Direct, false); val networks = draft.text(PathAction.Direct, true)
        val same = draft.text(PathAction.Direct, sites, networks)
        assertEquals(Catalog.canonical(draft.compose()), Catalog.canonical(same.compose()))
        val typed = draft.text(PathAction.Proxy, "  geosite:youtube\n\nfull:a.example  \n", " 10.0.0.0/8 ")
        assertEquals(listOf("geosite:youtube", "full:a.example"), typed.list("ProxySites"))
        assertEquals(listOf("10.0.0.0/8"), typed.list("ProxyIp"))
        assertEquals("geosite:youtube\nfull:a.example", typed.text(PathAction.Proxy, false))
    }

    @Test fun aResolversSitesComeBackWhenTurnedOnAgain() {
        val on = RoutingDraft.open(JSONObject(profile), domain = replay).dnsScope(1, true).dnsSites(1, listOf("domain:ru", "geosite:x"))
        val off = on.dnsScope(1, false)
        assertFalse(off.compose().has("DomesticDNSDomains"))
        assertEquals(listOf("domain:ru", "geosite:x"), RoutingDraft.decode(off.encode(), domain = replay).dnsScope(1, true).dnsRows[1].domains)
        assertEquals(emptyList<String>(), RoutingDraft.open(JSONObject(profile), domain = replay).dnsScope(1, true).compose().strings("DomesticDNSDomains"))
        // An undo reload carries stashed sites through Rust matchPending.
        var matchCalled = false
        val matchDomain: (String, JSONObject) -> JSONObject = { op, payload ->
            if (op == "routingDraft" && payload.getString("op") == "matchPending") {
                matchCalled = true
                assertEquals(2, payload.getJSONArray("previous").length())
                assertEquals(2, payload.getJSONArray("next").length())
                obj("schemaVersion" to 1, "matches" to JSONArray(listOf(0, 1)))
            } else replay(op, payload)
        }
        assertEquals(listOf("domain:ru", "geosite:x"), RoutingDraft.load(off.compose(), off, matchDomain).dnsScope(1, true).dnsRows[1].domains)
        assertTrue(matchCalled)
    }

    @Test fun resolversAreAddedMovedAndRemoved() {
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay)
        val third = draft.addDnsRow()!!.dnsRow(2) { it.copy(ip = "203.0.113.53") }.dnsScope(2, true).dnsSites(2, listOf(" full:corp.example ", "full:corp.example"))
        val saved = third.compose(strict = true)
        val resolvers = saved.getJSONObject("DnsLookups").getJSONArray("Resolvers")
        assertEquals(3, resolvers.length())
        assertEquals("Trimmed and once each", listOf("full:corp.example"), resolvers.getJSONObject(2).strings("Domains"))
        assertEquals("The pair older readers use", "9.9.9.9", saved.string("RemoteDNSIP"))
        val moved = third.moveDnsRow(2, -1).moveDnsRow(1, -1).compose(strict = true)
        assertEquals("203.0.113.53", moved.getJSONObject("DnsLookups").getJSONArray("Resolvers").getJSONObject(0).string("IP"))
        assertEquals("9.9.9.9", moved.string("RemoteDNSIP"))
        assertSame(third, third.moveDnsRow(0, -1)); assertSame(third, third.moveDnsRow(2, 1))
        assertEquals(Catalog.canonical(draft.compose()), Catalog.canonical(third.removeDnsRow(2).compose()))
        val four = third.addDnsRow()!!
        assertNull(four.addDnsRow())
        val none = draft.dnsScope(0, true).dnsScope(1, true)
        assertEquals(DnsProblem.NoGeneral, none.dnsProblem())
        assertEquals("invalid_input", assertThrows(AppFailure::class.java) { none.compose(strict = true) }.code)
    }

    @Test fun dnsListsMoveBetweenResolversWithSites() {
        val lists = JSONObject(profile).put("ManagedSources", JSONArray(listOf(
            obj("id" to "a", "url" to "https://lists.example/a.txt", "destination" to "dns", "matchMode" to "subdomains"),
            obj("id" to "b", "url" to "https://lists.example/b.txt", "destination" to "dns", "matchMode" to "subdomains"))))
        val draft = RoutingDraft.open(lists, domain = replay)
        assertEquals("The second answers them, as the decoder reads it", listOf("a", "b"), draft.dnsRows[1].lists)
        assertEquals(Catalog.canonical(RoutingDraft.open(lists, domain = replay).compose()), Catalog.canonical(draft.dnsRow(0) { it }.compose()))
        assertFalse(draft.compose().has("DomesticDNSDomains"))
        // A list added to a profile that names no sites for the second resolver goes to it, as before.
        val plain = RoutingDraft.open(JSONObject(profile), domain = replay)
        assertTrue(plain.dnsRows[1].general)
        val added = plain.addSource("https://lists.example/c.txt", "dns")!!
        assertEquals(emptyList<String>(), added.dnsRows[1].domains)
        assertEquals(1, added.dnsRows[1].lists.size)
        val saved = added.dnsRow(0) { it.copy(ip = "192.0.2.1") }.compose(strict = true)
        assertFalse(saved.has("DnsLookups")); assertFalse(saved.has("DomesticDNSDomains"))
        // Removed again, it answers every name again.
        assertTrue(RoutingDraft.load(saved, domain = replay).sources(emptyList()).dnsRows[1].general)
        val three = draft.addDnsRow()!!.dnsScope(2, true).moveDnsList("b", 2)
        assertEquals(listOf(listOf("a"), listOf("b")), three.dnsRows.drop(1).map(DnsRow::lists))
        val resolvers = three.compose().getJSONObject("DnsLookups").getJSONArray("Resolvers")
        assertEquals(listOf("b"), resolvers.getJSONObject(2).strings("Lists"))
        assertSame("Not onto a resolver for every other site", three, three.moveDnsList("a", 0))
        assertEquals(listOf(listOf("a"), emptyList()), three.sources(three.sources.take(1)).dnsRows.drop(1).map(DnsRow::lists))
    }

    @Test fun systemDnsNamesAreCheckedOnSave() {
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay)
        assertEquals(DnsProblem.NoSystemName, draft.system(emptyList()).dnsProblem())
        assertEquals(DnsProblem.BadName("a.*.lan"), draft.system(listOf("*.internal.lan", "a.*.lan")).dnsProblem())
        assertEquals("Twice, ignoring case and a final dot", DnsProblem.BadName("NAS.lan."), draft.system(listOf("nas.lan", "NAS.lan.")).dnsProblem())
        assertEquals(DnsProblem.TooManySystemNames, draft.system((0..DnsDomain.MAX_SYSTEM_NAMES).map { "n$it.lan" }).dnsProblem())
        val saved = draft.system(listOf(" *.internal.lan ", "nas.home.arpa")).compose(strict = true)
        assertEquals(listOf("*.internal.lan", "nas.home.arpa"), saved.getJSONObject("DnsLookups").strings("SystemDomains"))
        // Off again: the profile goes back to Remote and Domestic.
        assertFalse(RoutingDraft.load(saved, domain = replay).system(null).compose().has("DnsLookups"))
        // Through the saved state.
        assertEquals(listOf("nas.home.arpa"), RoutingDraft.decode(draft.system(listOf("nas.home.arpa")).encode(), domain = replay).dns.system)
    }

    @Test fun rejectBlankResolversAndNewMalformedFixedNames() {
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay)
        for (row in listOf(DnsRow(type = "DoU"), DnsRow(type = "DoH", ip = "127.0.0.1"))) {
            assertThrows(AppFailure::class.java) { draft.dnsRow(1) { row }.compose(strict = true) }
        }
        assertThrows(AppFailure::class.java) { draft.hosts(listOf("a..lan" to "127.0.0.1")).compose(strict = true) }
        val original = JSONObject(profile).put("DnsHosts", obj("bad!name" to "127.0.0.1"))
        assertTrue(RoutingDraft.open(original, domain = replay).compose(strict = true).getJSONObject("DnsHosts").has("bad!name"))
    }

    @Test fun unsubmittedSitesStayWithTheResolver() {
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay).dnsScope(1, true)
            .dnsRow(1) { it.copy(pending = "private.lan") }.moveDnsRow(1, -1)
        val moved = RoutingDraft.decode(draft.encode(), domain = replay)
        assertEquals("private.lan", moved.dnsRows.first().pending)
        assertEquals("", moved.dnsRows.last().pending)
        assertEquals("private.lan", RoutingDraft.load(moved.moveDnsRow(0, 1).compose(), moved).dnsRows.last().pending)
    }

    @Test fun matchPendingPreservesPendingTextOnIdenticalEndpointsWithDifferentListsAndNeverDuplicates() {
        // Two identical endpoints (127.0.0.2) with different lists ([l1] vs [l2, l3]) reordered + undo.
        val base = JSONObject(profile)
            .put("ManagedSources", JSONArray(listOf(
                obj("id" to "l1", "url" to "https://lists.example/l1", "destination" to "dns", "matchMode" to "subdomains"),
                obj("id" to "l2", "url" to "https://lists.example/l2", "destination" to "dns", "matchMode" to "subdomains"),
                obj("id" to "l3", "url" to "https://lists.example/l3", "destination" to "dns", "matchMode" to "subdomains"),
            )))
            .put("DnsLookups", obj("Version" to 1, "Resolvers" to JSONArray(listOf(
                obj("Type" to "DoU", "IP" to "1.1.1.1"),
                obj("Type" to "DoU", "IP" to "127.0.0.2", "Domains" to JSONArray(), "Lists" to JSONArray(listOf("l1"))),
                obj("Type" to "DoU", "IP" to "127.0.0.2", "Domains" to JSONArray(), "Lists" to JSONArray(listOf("l2", "l3"))),
            ))))
        val draft = RoutingDraft.open(base, domain = replay)
            .dnsRow(1) { it.copy(pending = "first.lan") }
            .dnsRow(2) { it.copy(pending = "second.lan") }
        val moved = draft.moveDnsRow(2, -1)
        assertEquals(listOf("", "second.lan", "first.lan"), moved.dnsRows.map(DnsRow::pending))

        // Reload via matchPending: Rust returns [0, 2, 1] matching identical endpoints by their lists.
        var capturedPayload: JSONObject? = null
        val matchDomain: (String, JSONObject) -> JSONObject = { op, payload ->
            if (op == "routingDraft" && payload.getString("op") == "matchPending") {
                capturedPayload = payload
                obj("schemaVersion" to 1, "matches" to JSONArray(listOf(0, 2, 1)))
            } else replay(op, payload)
        }
        val reloaded = RoutingDraft.load(draft.compose(), moved, matchDomain)
        assertEquals(listOf("", "first.lan", "second.lan"), reloaded.dnsRows.map(DnsRow::pending))
        assertEquals(listOf("l2", "l3"), capturedPayload!!.getJSONArray("previous").getJSONObject(1).strings("lists"))
        assertEquals(listOf("l1"), capturedPayload.getJSONArray("next").getJSONObject(1).strings("lists"))

        // Undo restoring a removed identical endpoint returns [0, null, 1]: pending text is not cloned.
        val removed = draft.removeDnsRow(1)
        val noCloneDomain: (String, JSONObject) -> JSONObject = { op, payload ->
            if (op == "routingDraft" && payload.getString("op") == "matchPending") {
                obj("schemaVersion" to 1, "matches" to JSONArray(listOf(0, JSONObject.NULL, 1)))
            } else replay(op, payload)
        }
        val restored = RoutingDraft.load(draft.compose(), removed, noCloneDomain)
        assertEquals(listOf("", "", "second.lan"), restored.dnsRows.map(DnsRow::pending))
    }

    @Test fun unrelatedUndoPreservesPendingInputAndImportedKeys() {
        val edited = RoutingDraft.open(null, domain = replay).dnsScope(1, true).dnsRow(1) { it.copy(pending = "private.lan") }
            .hosts(listOf("a..lan" to "127.0.0.1"))
        val matchDomain: (String, JSONObject) -> JSONObject = { op, payload ->
            if (op == "routingDraft" && payload.getString("op") == "matchPending") {
                obj("schemaVersion" to 1, "matches" to JSONArray(listOf(0, 1)))
            } else replay(op, payload)
        }
        val loaded = RoutingDraft.load(edited.compose(), edited, matchDomain)
        assertEquals("private.lan", loaded.dnsRows[1].pending)
        assertThrows(AppFailure::class.java) { loaded.compose(strict = true) }
    }

    @Test fun wildcardHostsAreNamesAndExactOnesStayDistinct() {
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay)
        val hosts = draft.hosts(listOf("*.internal.lan" to "192.0.2.11", "db.internal.lan" to "192.0.2.10", "*.dev.internal.lan" to "192.0.2.12")).compose(strict = true)
        assertEquals(setOf("*.internal.lan", "db.internal.lan", "*.dev.internal.lan"), hosts.getJSONObject("DnsHosts").keys().asSequence().toSet())
        for (rows in listOf(listOf("a.*.lan" to "192.0.2.1"), listOf("*.lan" to "192.0.2.1", "*.LAN." to "192.0.2.2"), listOf("nas.lan" to "192.0.2.1", "nas.lan." to "192.0.2.2")))
            assertThrows(AppFailure::class.java) { draft.hosts(rows).compose(strict = true) }
    }

    @Test fun flagsReadAsTheDecoderReadsThem() {
        val draft = RoutingDraft.open(JSONObject("""{"FakeDns": true, "GlobalProxy": false}"""), domain = replay)
        assertTrue("The legacy key counts", draft.flag("FakeDNS"))
        assertFalse(draft.flag("GlobalProxy"))
        assertFalse(draft.proxyFallback)
        assertTrue("Missing: the decoder's default", draft.flag("UseChunkFiles"))
        val off = draft.flag("FakeDNS", false).compose()
        assertEquals("false", off.string("FakeDNS")); assertFalse("Both keys would be refused", off.has("FakeDns"))
    }

    @Test fun downloadedListsStopAtTheLimit() {
        var draft = RoutingDraft.open(null, domain = replay)
        repeat(RoutingDraft.MAX_SOURCES) { draft = draft.addSource("https://lists.example/$it.txt", "proxy")!! }
        assertNull(draft.addSource("https://lists.example/more.txt", "proxy"))
        assertEquals("subdomains", draft.sources.first().string("matchMode"))
    }

    @Test fun describeAndUndoForwardPayloadsAndDecodeAllChangeKinds() {
        val before = RoutingDraft.open(JSONObject(profile), domain = replay).compose()
        val after = RoutingDraft.load(before, domain = replay)
            .add(PathAction.Direct, "domain:example.org", false)
            .shift(PathAction.Proxy, -1)
            .flag("GlobalProxy", false)
            .set("Name", "Away")
            .compose()

        val calls = mutableListOf<Pair<String, JSONObject>>()
        val stubDomain: (String, JSONObject) -> JSONObject = { op, payload ->
            calls += op to payload
            when (payload.getString("op")) {
                "describe" -> obj(
                    "schemaVersion" to 1,
                    "changes" to JSONArray(listOf(
                        obj("id" to "rule:add:DirectSites:domain:example.org", "sign" to "+", "kind" to "ruleAdded", "rule" to "domain:example.org", "to" to "direct", "network" to false),
                        obj("id" to "rule:move:ProxyIp->DirectIp:192.0.2.1", "sign" to "→", "kind" to "ruleMoved", "rule" to "192.0.2.1", "from" to "proxy", "to" to "direct", "network" to true),
                        obj("id" to "source:edit:a", "sign" to "~", "kind" to "sourceEdited", "sourceId" to "a", "host" to "lists.example"),
                        obj("id" to "source:order", "sign" to "~", "kind" to "managedSourcesOrder", "orderHosts" to JSONArray(listOf("b.example", "a.example"))),
                        obj("id" to "order", "sign" to "~", "kind" to "order", "order" to JSONArray(listOf("block", "proxy", "direct"))),
                        obj("id" to "fallback", "sign" to "~", "kind" to "fallback", "proxy" to false),
                        obj("id" to "setting:profileName", "sign" to "~", "kind" to "setting", "settingId" to "profileName"),
                        obj("id" to "setting:raw:profileName", "sign" to "~", "kind" to "setting", "settingId" to "profileName", "rawKey" to true),
                    )),
                )
                "undo" -> {
                    val undone = after.copy()
                    if (payload.getString("changeId") == "setting:profileName") undone.put("Name", "Home")
                    obj("schemaVersion" to 1, "profile" to undone)
                }
                else -> error("Unexpected op: $payload")
            }
        }

        val changes = RoutingChanges.describe(before, after, stubDomain)
        assertEquals(listOf(
            "+ Added domain:example.org →direct []",
            "→ Moved 192.0.2.1 proxy→direct []",
            "~ Edited lists.example → []",
            "~ Setting managedSourcesOrder → []",
            "~ Order RouteOrder → [Block, Proxy, Direct]",
            "~ Fallback GlobalProxy → []",
            "~ Setting profileName → []",
            "~ Setting profileName → []",
        ), changes.map { it.toString() })
        assertFalse(changes[0].network)
        assertTrue(changes[1].network)
        assertFalse(changes[5].proxy)
        assertFalse(changes[6].rawKey)
        assertTrue(changes[7].rawKey)

        val reverted = changes[6].revert()
        assertEquals("Home", reverted.string("Name"))
        assertEquals("routingDraft", calls[0].first)
        assertEquals("describe", calls[0].second.getString("op"))
        assertEquals("undo", calls[1].second.getString("op"))
        assertEquals("setting:profileName", calls[1].second.getString("changeId"))
    }

    @Test fun largeRuleListsForwardWithoutQuadraticPreprocessing() {
        val count = 20000
        val beforeDirect = (0 until count).map { "domain:s$it.example" }
        val afterDirect = beforeDirect.subList(0, count - 2) + "domain:added.example"
        val before = obj("RouteOrder" to "block-direct-proxy", "DirectSites" to JSONArray(beforeDirect), "ProxySites" to JSONArray(listOf("domain:keep.example")))
        val after = obj("RouteOrder" to "block-direct-proxy", "DirectSites" to JSONArray(afterDirect), "ProxySites" to JSONArray(listOf("domain:keep.example", beforeDirect[count - 2])))
        val start = System.nanoTime()
        val changes = RoutingChanges.describe(before, after) { op, payload ->
            assertEquals("routingDraft", op)
            assertEquals("describe", payload.getString("op"))
            assertEquals(count, payload.getJSONObject("before").getJSONArray("DirectSites").length())
            obj(
                "schemaVersion" to 1,
                "changes" to JSONArray(listOf(
                    obj("id" to "rule:add:DirectSites:domain:added.example", "sign" to "+", "kind" to "ruleAdded", "rule" to "domain:added.example", "to" to "direct", "network" to false),
                    obj("id" to "rule:move:DirectSites->ProxySites:domain:s${count - 2}.example", "sign" to "→", "kind" to "ruleMoved", "rule" to "domain:s${count - 2}.example", "from" to "direct", "to" to "proxy", "network" to false),
                    obj("id" to "rule:remove:DirectSites:domain:s${count - 1}.example", "sign" to "−", "kind" to "ruleRemoved", "rule" to "domain:s${count - 1}.example", "from" to "direct", "network" to false),
                )),
            )
        }
        val elapsedMs = (System.nanoTime() - start) / 1_000_000
        assertEquals(listOf(
            "+ Added domain:added.example →direct []",
            "→ Moved domain:s${count - 2}.example direct→proxy []",
            "− Removed domain:s${count - 1}.example direct→ []",
        ), changes.map { it.toString() })
        assertTrue("Expected linear forwarding under 2s, took ${elapsedMs}ms", elapsedMs < 2000)
    }

    @Test fun downloadedListsShiftBoundsKeepSameDraftAndReorderCleanly() {
        val base = JSONObject(profile).put("ManagedSources", JSONArray(listOf(
            obj("id" to "a", "url" to "https://a.example/list.txt", "destination" to "block", "matchMode" to "subdomains"),
            obj("id" to "b", "url" to "https://b.example/list.txt", "destination" to "direct", "matchMode" to "subdomains"),
            obj("id" to "c", "url" to "https://c.example/list.txt", "destination" to "proxy", "matchMode" to "exact"),
        )))
        val before = RoutingDraft.open(base, domain = replay).compose()
        val draft = RoutingDraft.load(before, domain = replay)

        assertSame(draft, draft.shiftSource(0, -1))
        assertSame(draft, draft.shiftSource(2, 1))
        assertSame(draft, draft.shiftSource(1, 0))
        assertSame(draft, draft.shiftSource(-1, 1))
        assertSame(draft, draft.shiftSource(3, -1))

        val reordered = draft.shiftSource(2, -1).shiftSource(0, 1)
        assertEquals(listOf("c", "a", "b"), reordered.sources.map { it.string("id") })
        assertNotEquals(Catalog.canonical(before), Catalog.canonical(reordered.compose()))
    }

    @Test fun unsupportedDnsLookupsArePreservedAndRefuseOverwrite() {
        val v2 = JSONObject(profile).put("DnsLookups", JSONObject("""{"Version": 2, "Resolvers": [{"Type": "DoU", "IP": "192.0.2.1"}]}"""))
        val before = v2.toString()
        val draft = RoutingDraft.open(v2, domain = replay)
        assertTrue(draft.dns.unsupported)
        assertEquals(DnsProblem.Unsupported, draft.dnsProblem())
        assertNull(draft.addDnsRow())
        assertSame(draft, draft.removeDnsRow(0))
        assertSame(draft, draft.moveDnsRow(1, -1))
        assertSame(draft, draft.dnsScope(1, true))
        // Non-strict preview preserves the unknown DnsLookups verbatim.
        val preview = draft.compose(strict = false)
        assertEquals(2, preview.getJSONObject("DnsLookups").getInt("Version"))
        // Strict save refuses without mutating the original profile.
        assertEquals("invalid_input", assertThrows(AppFailure::class.java) { draft.compose(strict = true) }.code)
        assertEquals(before, v2.toString())
        assertEquals(AddSystemNamesResult.Rejected(DnsProblem.Unsupported), draft.addSystemNames("one.lan"))
        // Encoded/decoded draft preserves unsupported state, and the editor maps it to a dedicated unsupported-version message.
        val restored = RoutingDraft.decode(draft.encode(), domain = replay)
        assertTrue(restored.dns.unsupported)
        assertEquals(DnsProblem.Unsupported, restored.dnsProblem())
        assertEquals(R.string.dns_lookups_unsupported, dnsProblemStringRes(DnsProblem.Unsupported))
        assertTrue(R.string.dns_lookups_unsupported != R.string.check_the_entered_value_and_try_again)
        val saveRejected = DnsEditorBoundary.save(restored)
        assertEquals(DnsEditorBoundary.SaveResult.Rejected(DnsProblem.Unsupported), saveRejected)
        val enXml = DnsReplayFixture.locateFixture("android/app/src/main/res/values/strings.xml").readText()
        val ruXml = DnsReplayFixture.locateFixture("android/app/src/main/res/values-ru/strings.xml").readText()
        assertTrue(enXml.contains("""name="dns_lookups_unsupported">"""))
        assertTrue(ruXml.contains("""name="dns_lookups_unsupported">"""))
    }

    @Test fun encodeDecodeRemainsBackwardCompatibleWithLegacySavedDrafts() {
        val legacySaved = """{
            "profile": {"Name": "Old", "RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1", "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8", "DnsHosts": {"bad!name": "127.0.0.1"}},
            "hosts": [["bad!name", "127.0.0.1"]],
            "dns": {
                "rows": [
                    {"type": "DoU", "url": "", "ip": "1.1.1.1", "lists": [], "stash": [], "pending": ""},
                    {"type": "DoU", "url": "", "ip": "8.8.8.8", "lists": [], "stash": ["domain:ru"], "pending": "wip.lan"}
                ],
                "domesticDomainsAbsent": true
            }
        }"""
        val decoded = RoutingDraft.decode(legacySaved, domain = replay)
        assertEquals(listOf("r0", "r1"), decoded.dns.rows.map(DnsRow::id))
        assertFalse(decoded.dns.unsupported)
        assertFalse(decoded.customDns)
        assertEquals(listOf("bad!name"), decoded.importedHosts)
        assertEquals(listOf("domain:ru"), decoded.dnsRows[1].stash)
        assertEquals("wip.lan", decoded.dnsRows[1].pending)
        assertEquals("r2", decoded.addDnsRow()!!.dns.rows.last().id)
        val composed = decoded.compose(strict = true)
        assertEquals("127.0.0.1", composed.getJSONObject("DnsHosts").string("bad!name"))
    }

    @Test fun stashAndPendingRestoreByRowIdentityAcrossReorderAndScopeUndo() {
        val opened = RoutingDraft.open(JSONObject(profile), domain = replay)
            .dnsScope(1, true).dnsSites(1, listOf("domain:ru")).dnsRow(1) { it.copy(pending = "stay-on-domestic") }
            .dnsScope(1, false)
            .moveDnsRow(1, -1)
        // Reorder in composed profile swaps positions back so row identity must NOT follow r0/r1 index.
        val swappedBack = opened.moveDnsRow(0, 1).compose()
        val reloaded = RoutingDraft.load(swappedBack, opened)
        assertEquals("", reloaded.dnsRows[0].pending)
        assertEquals(emptyList<String>(), reloaded.dnsRows[0].stash)
        assertEquals("stay-on-domestic", reloaded.dnsRows[1].pending)
        assertEquals(listOf("domain:ru"), reloaded.dnsRows[1].stash)
        // Unique endpoint fallback when Undo changes a row's domains.
        val scoped = RoutingDraft.open(JSONObject(profile), domain = replay)
            .dnsScope(1, true).dnsSites(1, listOf("domain:a.example")).dnsRow(1) { it.copy(pending = "keep-me") }
        val changedDomains = scoped.dnsSites(1, listOf("domain:b.example")).compose()
        val afterDomainUndo = RoutingDraft.load(changedDomains, scoped)
        assertEquals("keep-me", afterDomainUndo.dnsRows[1].pending)
    }

    @Test fun undoUnrelatedChangePreservesPendingTextAcrossImplicitToExplicitPlacement() {
        val base = RoutingDraft.open(null, domain = replay)
        val before = base.compose()
        val edited = base.addSource("https://lists.example/a.txt", "dns")!!
            .dnsRow(1) { it.copy(pending = "pending.example") }
            .system(listOf("nas.lan"))
            .flag("FakeDNS", true)
        // Raw rows remain general while Rust implicitly places the DNS list on the second 1.1.1.1 resolver.
        assertTrue(edited.dns.rows.all(DnsRow::general))
        assertFalse(edited.dnsRows[1].general)

        val after = edited.compose()
        val fakeDnsUndoDomain: (String, JSONObject) -> JSONObject = { op, payload ->
            if (op == "routingDraft" && payload.getString("op") == "describe") {
                obj("schemaVersion" to 1, "changes" to JSONArray(listOf(
                    obj("id" to "setting:keepDomainIdentity", "sign" to "~", "kind" to "setting", "settingId" to "keepDomainIdentity"),
                )))
            } else if (op == "routingDraft" && payload.getString("op") == "undo") {
                val reverted = after.copy().apply {
                    if (before.has("FakeDNS")) put("FakeDNS", before.get("FakeDNS")) else remove("FakeDNS")
                }
                obj("schemaVersion" to 1, "profile" to reverted)
            } else {
                replay(op, payload)
            }
        }
        val changes = RoutingChanges.describe(before, after, domain = fakeDnsUndoDomain)
        val fakeDnsChange = changes.single { it.subject == "keepDomainIdentity" }
        val reloaded = RoutingDraft.load(fakeDnsChange.revert(), edited)

        // Materialized DnsLookups now holds row 1 explicitly scoped with the DNS list, while pending text survives.
        assertTrue(reloaded.dns.rows[0].general)
        assertFalse(reloaded.dns.rows[1].general)
        assertEquals("", reloaded.dnsRows[0].pending)
        assertEquals("pending.example", reloaded.dnsRows[1].pending)
    }

    @Test fun addSystemNamesDeduplicatesAndRejectsInvalidWithoutMutating() {
        val base = RoutingDraft.open(JSONObject(profile), domain = replay).system(listOf("nas.lan"))
        val added = base.addSystemNames("NAS.lan., *.internal.lan   пример.рф, xn--e1afmkfd.xn--p1ai")
        assertTrue(added is AddSystemNamesResult.Added)
        val next = (added as AddSystemNamesResult.Added).draft
        assertEquals(listOf("nas.lan", "*.internal.lan", "пример.рф"), next.dns.system)
        // Invalid entry returns typed error without mutating draft.dns.system.
        val rejected = next.addSystemNames("good.lan a.*.lan")
        assertEquals(AddSystemNamesResult.Rejected(DnsProblem.BadName("a.*.lan")), rejected)
        assertEquals(listOf("nas.lan", "*.internal.lan", "пример.рф"), next.dns.system)
        // Over-limit rejects cleanly without mutating.
        val atLimit = base.system((0 until DnsDomain.MAX_SYSTEM_NAMES).map { "s$it.lan" })
        assertEquals(AddSystemNamesResult.Rejected(DnsProblem.TooManySystemNames), atLimit.addSystemNames("overflow.lan"))
        // Blank input is a no-op.
        val blank = next.addSystemNames(" ,  ")
        assertTrue(blank is AddSystemNamesResult.Added && blank.draft === next)
    }

    @Test fun customDnsProjectsOnlyCustomFieldsAndEnforcesCustomInvariants() {
        val custom = RoutingDraft.open(JSONObject(profile), customDns = true, domain = replay)
        assertTrue(custom.customDns)
        assertTrue(RoutingDraft.decode(custom.encode(), domain = replay).customDns)
        val saved = custom.compose(strict = true)
        assertTrue(RoutingPresets.current().customDnsFields.containsAll(saved.keys().asSequence().toList()))
        assertFalse(saved.has("Name"))
        assertFalse(saved.has("DirectSites"))
        assertFalse(saved.has("ProviderNote"))
        // Custom DNS rejects geodata rules in resolver domains.
        val geo = custom.dnsScope(1, true).dnsSites(1, listOf("geosite:cn"))
        assertTrue(geo.dnsProblem() is DnsProblem.InvalidResolver)
        assertEquals("invalid_input", assertThrows(AppFailure::class.java) { geo.compose(strict = true) }.code)
        // Custom DNS rejects managed DNS lists.
        val withList = custom.addSource("https://lists.example/a.txt", "dns")!!
        assertEquals(DnsProblem.Other("customDnsListsForbidden"), withList.dnsProblem())
        assertEquals("invalid_input", assertThrows(AppFailure::class.java) { withList.compose(strict = true) }.code)
    }

    @Test fun dnsComposeIsCachedOncePerImmutableRevision() {
        var composeCalls = 0
        val counting: (String, JSONObject) -> JSONObject = { op, payload ->
            if (op == "dnsCompose") composeCalls++
            replay(op, payload)
        }
        val draft = RoutingDraft.open(JSONObject(profile), domain = counting)
        assertEquals(0, composeCalls)
        assertEquals(2, draft.dnsRows.size)
        assertNull(draft.dnsProblem())
        val preview = draft.compose(strict = false)
        val saved = draft.compose(strict = true)
        assertEquals(Catalog.canonical(preview), Catalog.canonical(saved))
        assertEquals("dnsRows, dnsProblem, preview compose, and strict compose must share one dnsCompose call", 1, composeCalls)
    }

    @Test fun domainTransportErrorsPropagateWithoutFallback() {
        val failing: (String, JSONObject) -> JSONObject = { _, _ -> throw AppFailure("invalid_input") }
        assertEquals("invalid_input", assertThrows(AppFailure::class.java) { RoutingDraft.open(JSONObject(profile), domain = failing) }.code)
        assertEquals("invalid_input", assertThrows(AppFailure::class.java) { RoutingDraft.load(JSONObject(profile), domain = failing) }.code)
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay)
        val decodedFailing = RoutingDraft.decode(draft.system(listOf("nas.lan")).encode(), domain = failing)
        assertEquals("invalid_input", assertThrows(AppFailure::class.java) { decodedFailing.dnsRows }.code)
        assertEquals("invalid_input", assertThrows(AppFailure::class.java) { decodedFailing.dnsProblem() }.code)
        assertEquals("invalid_input", assertThrows(AppFailure::class.java) { decodedFailing.compose(strict = false) }.code)
        assertEquals("invalid_input", assertThrows(AppFailure::class.java) { decodedFailing.addSystemNames("extra.lan") }.code)
        // RoutingChanges.describe propagates domain errors when reverting a removed DNS source with DnsLookups.
        val before = draft.dnsScope(1, true).addSource("https://lists.example/a.txt", "dns")!!.addDnsRow()!!.dnsRow(2) { it.copy(ip = "203.0.113.53") }.compose()
        val after = RoutingDraft.load(before, domain = replay).sources(emptyList()).compose()
        assertEquals("invalid_input", assertThrows(AppFailure::class.java) { RoutingChanges.describe(before, after, domain = failing) }.code)
    }

    @Test fun editorBoundaryHandlesTransportFailuresWithoutCrashingOrSaving() {
        val original = JSONObject(profile)
        val snapshot = original.toString()

        // 1. Failing dnsDraft on open/decode/baseline preserves the original profile and blocks Save.
        val alwaysFailing: (String, JSONObject) -> JSONObject = { _, _ -> throw AppFailure("invalid_input") }
        val failedOpen = DnsEditorBoundary.open(original, domain = alwaysFailing)
        assertTrue(failedOpen.transportFailed)
        val roundTripped = DnsEditorBoundary.decode(failedOpen.encode(), original, domain = alwaysFailing)
        assertTrue(roundTripped.transportFailed)
        val failedBaseline = DnsEditorBoundary.baseline(original, domain = alwaysFailing)
        assertEquals("Home", failedBaseline.string("Name"))
        val failedOpenPreview = DnsEditorBoundary.preview(roundTripped)
        assertTrue(failedOpenPreview.transportFailed)
        assertTrue(DnsEditorBoundary.save(roundTripped) is DnsEditorBoundary.SaveResult.Rejected)

        // 2. Succeeding dnsDraft with failing dnsCompose (e.g. RESPONSE_TOO_LARGE on an imported profile
        //    or after switching DoU -> DoH) preserves the draft rows, surfaces an error, and prevents Save.
        val composeFailing: (String, JSONObject) -> JSONObject = { op, payload ->
            if (op == "dnsCompose") throw AppFailure("invalid_input") else replay(op, payload)
        }
        val opened = DnsEditorBoundary.open(original, domain = composeFailing)
        assertFalse(opened.transportFailed)
        val edited = opened.dnsRow(1) { it.copy(type = "DoH", url = "https://oversized.example/dns-query") }
        val preview = DnsEditorBoundary.preview(edited)
        assertTrue(preview.transportFailed)
        assertEquals(2, preview.rows.size)
        assertEquals("DoH", preview.rows[1].type)
        assertEquals("https://oversized.example/dns-query", preview.rows[1].url)
        assertNull(DnsEditorBoundary.mutate(edited) { it.moveDnsRow(1, -1) })
        assertNull(DnsEditorBoundary.load(original, edited, domain = alwaysFailing))
        assertTrue(DnsEditorBoundary.save(edited) is DnsEditorBoundary.SaveResult.Rejected)
        assertEquals(snapshot, original.toString())

        // 3. Untouched failed preview is not dirty, while an edit whose subsequent preview fails
        //    stays dirty in both routing and Custom DNS modes so Back still asks before discarding.
        val untouchedBaseline = DnsEditorBoundary.baseline(original, domain = composeFailing)
        val untouchedPreview = DnsEditorBoundary.preview(opened)
        assertTrue(untouchedPreview.transportFailed)
        assertFalse(DnsEditorBoundary.isDirty(opened, untouchedPreview, untouchedBaseline, opened))
        assertTrue(DnsEditorBoundary.isDirty(edited, preview, untouchedBaseline, opened))

        var failComposeOnDoH = false
        val transitionTransport: (String, JSONObject) -> JSONObject = { op, payload ->
            if (op == "dnsCompose" && failComposeOnDoH) throw AppFailure("invalid_input")
            else replay(op, payload)
        }
        val cleanRoutingProfile = RoutingDraft.open(null, domain = replay).compose()
        val cleanCustomProfile = obj(
            "DnsHosts" to JSONObject(), "DomesticDNSDomain" to "", "DomesticDNSIP" to "198.51.100.53",
            "DomesticDNSType" to "DoU", "FakeDNS" to "true", "RemoteDNSDomain" to "https://resolver.example/dns-query",
            "RemoteDNSIP" to "192.0.2.53", "RemoteDNSType" to "DoH",
        )
        for (customMode in listOf(false, true)) {
            failComposeOnDoH = false
            val baseInput = if (customMode) cleanCustomProfile else cleanRoutingProfile
            val cleanOpen = DnsEditorBoundary.open(baseInput, customDns = customMode, domain = transitionTransport)
            val cleanBaseline = DnsEditorBoundary.baseline(baseInput, customDns = customMode, domain = transitionTransport)
            val cleanPreview = DnsEditorBoundary.preview(cleanOpen)
            assertFalse(cleanPreview.transportFailed)
            assertFalse(DnsEditorBoundary.isDirty(cleanOpen, cleanPreview, cleanBaseline, cleanOpen))
            // Switch resolver 1 to DoH while compose now fails (mirroring RESPONSE_TOO_LARGE after an edit):
            // rawProfileCopy() still matches cleanBaseline, yet dirty must stay true to guard Back navigation.
            failComposeOnDoH = true
            val editedIntoFailure = cleanOpen.dnsRow(1) { it.copy(type = "DoH", url = "https://oversized.example/dns-query") }
            val failedPreview = DnsEditorBoundary.preview(editedIntoFailure)
            assertTrue(failedPreview.transportFailed)
            assertEquals(
                "raw fallback profile equals baseline when compose fails (customDns=$customMode)",
                Catalog.canonical(cleanBaseline),
                Catalog.canonical(failedPreview.profile),
            )
            assertTrue(
                "dirty must stay true when preview fails after a resolver edit (customDns=$customMode)",
                DnsEditorBoundary.isDirty(editedIntoFailure, failedPreview, cleanBaseline, cleanOpen),
            )
        }
    }

    @Test fun legacyV1OpenAndDismissNeverRewritesOrMaterializesPolicy() {
        val original = JSONObject(profile)
        val opened = RoutingDraft.open(original)
        assertFalse(opened.hasPolicy)
        assertNull(opened.composePolicy())
        assertFalse("Encoded v1 draft must omit policy", JSONObject(opened.encode()).has("policy"))
        val restored = RoutingDraft.decode(opened.encode())
        assertFalse(restored.hasPolicy)
        assertNull(restored.composePolicy())
        assertTrue(RoutingChanges.describe(opened.compose(), restored.compose(), null, restored.composePolicy()).isEmpty())

        // Ordinary legacy edits (chip moves, RouteOrder shift, built-in managed destination change) stay v1.
        val legacyEdited = opened
            .add(PathAction.Direct, "domain:stay-v1.example", false)
            .moveChipToTarget(PathAction.Proxy, "geosite:youtube", false, PolicyDestination.Direct)
            .setManagedTarget("a", PolicyDestination.Proxy)
            .shift(PathAction.Proxy, -1)
        assertFalse(legacyEdited.hasPolicy)
        assertNull(legacyEdited.composePolicy())
        assertEquals("proxy", legacyEdited.sources.single().string("destination"))
    }

    @Test fun policyMaterializationCustomRulesManagedTargetsAndRouteOrderSync() {
        val withDns = JSONObject(profile).put("ManagedSources", JSONArray(listOf(
            obj("id" to "m-ads", "url" to "https://lists.example/ads.txt", "destination" to "direct", "matchMode" to "subdomains"),
            obj("id" to "m-dns", "url" to "https://lists.example/dns.txt", "destination" to "dns", "matchMode" to "exact"),
        )))
        val base = RoutingDraft.open(withDns)
        val office = PolicyDestination.Server("sub-1", "node-office")
        val media = PolicyDestination.Group("g-media")

        // First local binding materializes 3 built-ins + non-DNS managed sources (never DNS lists) and adds custom rule.
        val d1 = base.addCustomRule(listOf("domain:office.example.invalid"), listOf("10.20.0.0/16"), office, id = "r-office")
        assertTrue(d1.hasPolicy)
        val pol1 = d1.composePolicy(strict = true)!!
        val rules1 = pol1.objects("rules")
        assertEquals(listOf("builtin", "builtin", "builtin", "custom", "managed"), rules1.map { it.string("kind") })
        assertTrue("DNS list must never enter policy rules", rules1.none { it.string("sourceId") == "m-dns" })
        assertEquals("block-direct-proxy", d1.compose().string("RouteOrder"))

        // Target-only edit on managed list binds it to Media group, sets base Happ destination to "block",
        // and preserves id/url/matchMode untouched.
        val d2 = d1.setManagedTarget("m-ads", media)
        val managedSrc = d2.compose().objects("ManagedSources").first { it.string("id") == "m-ads" }
        assertEquals("block", managedSrc.string("destination"))
        assertEquals("https://lists.example/ads.txt", managedSrc.string("url"))
        assertEquals("subdomains", managedSrc.string("matchMode"))
        assertEquals(media, d2.managedTarget("m-ads"))

        // Move custom rule above built-in proxy and shift built-in proxy up: RouteOrder stays synced!
        val d3 = d2.shiftPolicyRule(3, -1).shiftPolicyRule(2, -1) // move r-office up, then move r-office/proxy
        val pol3 = d3.composePolicy(strict = true)!!
        assertEquals(PolicyRouting.deriveRouteOrder(pol3), d3.compose().string("RouteOrder"))

        // Shift built-in Direct up above Block -> RouteOrder flips to direct-block-proxy.
        val d4 = d2.shift(PathAction.Direct, -1)
        assertEquals("direct-block-proxy", d4.compose().string("RouteOrder"))
        assertEquals("direct-block-proxy", PolicyRouting.deriveRouteOrder(d4.composePolicy(strict = true)!!))

        // Single fixed server target works without any group; moving chip to Server materializes cleanly.
        val chipMoved = base.moveChipToTarget(PathAction.Proxy, "geosite:youtube", false, office, customRuleId = "r-yt")
        assertTrue(chipMoved.hasPolicy)
        assertFalse("geosite:youtube" in chipMoved.rules(PathAction.Proxy))
        val ytRule = chipMoved.composePolicy(strict = true)!!.objects("rules").single { it.string("id") == "r-yt" }
        assertEquals(listOf("geosite:youtube"), ytRule.strings("domains"))
        assertEquals("server", ytRule.getJSONObject("target").string("kind"))

        // Never allow constructing an unavailable target as a new user edit shortcut.
        val unavail = PolicyDestination.Unavailable("missing")
        assertEquals(PolicyRouting.ERR_POLICY_INVALID, assertThrows(AppFailure::class.java) {
            base.addCustomRule(listOf("domain:x.example"), emptyList(), unavail)
        }.code)
        assertEquals(PolicyRouting.ERR_POLICY_INVALID, assertThrows(AppFailure::class.java) {
            d1.setCustomRuleTarget("r-office", unavail)
        }.code)
        assertEquals(PolicyRouting.ERR_POLICY_INVALID, assertThrows(AppFailure::class.java) {
            d1.setManagedTarget("m-ads", unavail)
        }.code)
        assertEquals(PolicyRouting.ERR_POLICY_INVALID, assertThrows(AppFailure::class.java) {
            base.moveChipToTarget(PathAction.Direct, "domain:ru", false, unavail)
        }.code)

        // Rotation / Activity recreation round-trip preserves full policy and matchers.
        val decoded = RoutingDraft.decode(d4.encode())
        assertTrue(RoutingChanges.same(d4.compose(), decoded.compose()))
        assertTrue(RoutingChanges.same(d4.composePolicy(), decoded.composePolicy()))
    }

    @Test fun undoRedoAndPerChangeRevertWorkForTargetOnlyEditsChipMovesAndReorders() {
        val original = JSONObject(profile)
        val serverA = PolicyDestination.Server("s1", "n1")
        val serverB = PolicyDestination.Server("s2", "n2")
        val start = RoutingDraft.open(original)
        var history = RoutingDraftHistory()
        var current = start

        fun applyEdit(next: RoutingDraft) {
            history = history.push(current.encode())
            current = next
        }

        // 1. Target-only edit on managed list (materializes policy from legacy v1)
        applyEdit(current.setManagedTarget("a", serverA))
        assertTrue(current.hasPolicy)
        assertEquals(serverA, current.managedTarget("a"))

        // 2. Move chip to fixed server B
        applyEdit(current.moveChipToTarget(PathAction.Proxy, "geosite:youtube", false, serverB, customRuleId = "r-yt"))
        // 3. Reorder custom rule up
        val ytIdx = current.policyRules().indexOfFirst { it.string("id") == "r-yt" }
        applyEdit(current.shiftPolicyRule(ytIdx, -1))
        // 4. Target-only edit on custom rule (server B -> server A)
        applyEdit(current.setCustomRuleTarget("r-yt", serverA))

        // History survives rotation via encode/decode.
        history = RoutingDraftHistory.decode(history.encode())
        assertTrue(history.canUndo)
        assertFalse(history.canRedo)

        // Step-by-step Undo returns through every edit all the way back to pure v1 (hasPolicy == false).
        val (u1, h1) = history.undo(current.encode())!!
        current = RoutingDraft.decode(u1); history = h1
        assertEquals(serverB, PolicyDestination.fromJson(current.policyRules().single { it.string("id") == "r-yt" }.getJSONObject("target")))
        assertTrue(history.canRedo)

        // Redo restores the target-only edit cleanly.
        val (r1, hr1) = history.redo(current.encode())!!
        current = RoutingDraft.decode(r1); history = hr1
        assertEquals(serverA, PolicyDestination.fromJson(current.policyRules().single { it.string("id") == "r-yt" }.getJSONObject("target")))

        // Undo all 4 edits -> back to original v1 profile with policy == null!
        repeat(4) {
            val (prev, nextH) = history.undo(current.encode())!!
            current = RoutingDraft.decode(prev); history = nextH
        }
        assertFalse(history.canUndo)
        assertFalse("Undoing back to legacy baseline restores null policy", current.hasPolicy)
        assertTrue(RoutingChanges.same(start.compose(), current.compose()))

        // Per-change revert via RoutingChanges.describe(..., beforePolicy, afterPolicy)
        val afterTarget = start.setManagedTarget("a", serverA)
        val changes = RoutingChanges.describe(start.compose(), afterTarget.compose(), null, afterTarget.composePolicy()) {
            when (it) {
                is PolicyDestination.Server -> "Server ${it.nodeId}"
                else -> it.kind
            }
        }
        assertEquals(1, changes.size)
        assertEquals(ChangeKind.Moved, changes.single().kind)
        assertEquals("Server n1", changes.single().to)
        val reverted = changes.single().revertDraft(afterTarget)
        assertFalse("Reverting the only policy edit restores legacy v1 (null policy)", reverted.hasPolicy)
        assertTrue(RoutingChanges.same(start.compose(), reverted.compose()))
    }

    @Test fun undoingManagedAndCustomRuleDeletionRestoresOriginalPriorityPosition() {
        val m1 = obj("id" to "m1", "url" to "https://first.example/list.txt", "destination" to "block", "matchMode" to "subdomains")
        val m2 = obj("id" to "m2", "url" to "https://second.example/list.txt", "destination" to "block", "matchMode" to "subdomains")
        val baseProfile = JSONObject(profile).put("ManagedSources", JSONArray(listOf(m1, m2)))
        val srv = PolicyDestination.Server("sub-1", "n1")
        val basePolicy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "managed", "sourceId" to "m1", "target" to srv.toJson()),
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "custom", "id" to "c1", "domains" to JSONArray(listOf("domain:mid.example")), "target" to srv.toJson()),
            obj("kind" to "managed", "sourceId" to "m2", "target" to obj("kind" to "direct")),
            obj("kind" to "builtin", "action" to "direct"),
            obj("kind" to "builtin", "action" to "proxy"),
        )))
        fun keysOf(d: RoutingDraft) = d.policyRules().map { r ->
            when (r.string("kind")) {
                "builtin" -> "b:${r.string("action")}"
                "custom" -> "c:${r.string("id")}"
                "managed" -> "m:${r.string("sourceId")}"
                else -> r.string("kind")
            }
        }
        val opened = RoutingDraft.open(baseProfile, basePolicy)
        val expectedOrder = listOf("m:m1", "b:block", "c:c1", "m:m2", "b:direct", "b:proxy")
        assertEquals(expectedOrder, keysOf(opened))

        // 1. Delete managed list m1 (at index 0): step undo restores m1 at index 0.
        var history = RoutingDraftHistory().push(opened.encode())
        val afterDeleteM1 = opened.sources(listOf(m2))
        assertEquals(listOf("b:block", "c:c1", "m:m2", "b:direct", "b:proxy"), keysOf(afterDeleteM1))
        val (stepUndoneEnc, _) = history.undo(afterDeleteM1.encode())!!
        assertEquals(expectedOrder, keysOf(RoutingDraft.decode(stepUndoneEnc)))

        // 2. Changes-sheet undo of deleting m1 ALSO restores m1 at index 0 with its original Server target!
        val changesM1 = RoutingChanges.describe(opened.compose(), afterDeleteM1.compose(), opened.composePolicy(), afterDeleteM1.composePolicy())
        val removeM1Change = changesM1.single { it.kind == ChangeKind.Removed && it.subject == "first.example" }
        val sheetUndoneM1 = removeM1Change.revertDraft(afterDeleteM1)
        assertEquals("Changes-sheet undo must restore m1 at index 0, not append to end", expectedOrder, keysOf(sheetUndoneM1))
        assertEquals(srv, sheetUndoneM1.managedTarget("m1"))

        // 3. Delete m1 AND add a new custom rule c2, then undo m1 via changes sheet:
        //    m1 still restores before b:block (index 0), preserving overlapping-rule precedence!
        val deleteM1AndAddC2 = afterDeleteM1.addCustomRule(listOf("domain:new.example"), emptyList(), srv, id = "c2")
        val changesCombo = RoutingChanges.describe(opened.compose(), deleteM1AndAddC2.compose(), opened.composePolicy(), deleteM1AndAddC2.composePolicy())
        val undoneM1KeepC2 = changesCombo.single { it.kind == ChangeKind.Removed && it.subject == "first.example" }.revertDraft(deleteM1AndAddC2)
        assertEquals(listOf("m:m1", "b:block", "c:c1", "c:c2", "m:m2", "b:direct", "b:proxy"), keysOf(undoneM1KeepC2))

        // 4. Delete custom rule c1 (middle) AND delete m1 (index 0), then undo c1 via changes sheet:
        //    c1 restores between b:block and m:m2 (neighbor-anchored)!
        val deleteBoth = afterDeleteM1.removeCustomRule("c1")
        val changesBoth = RoutingChanges.describe(opened.compose(), deleteBoth.compose(), opened.composePolicy(), deleteBoth.composePolicy())
        val undoneC1Only = changesBoth.single { it.kind == ChangeKind.Removed && it.subject == "domain:mid.example" }.revertDraft(deleteBoth)
        assertEquals(listOf("b:block", "c:c1", "m:m2", "b:direct", "b:proxy"), keysOf(undoneC1Only))

        // 5. Delete custom rule A at index 0, insert new custom rule B at index 0 ([B, M, built-ins]),
        //    then undo deletion of A via changes sheet -> A MUST restore ahead of B ([A, B, M, built-ins])!
        val policyAFirst = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "custom", "id" to "ruleA", "domains" to JSONArray(listOf("domain:overlap.example")), "target" to obj("kind" to "block")),
            obj("kind" to "managed", "sourceId" to "m1", "target" to srv.toJson()),
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "builtin", "action" to "direct"),
            obj("kind" to "builtin", "action" to "proxy"),
        )))
        val profileOneM = JSONObject(profile).put("ManagedSources", JSONArray(listOf(m1)))
        val openedA = RoutingDraft.open(profileOneM, policyAFirst)
        assertEquals(listOf("c:ruleA", "m:m1", "b:block", "b:direct", "b:proxy"), keysOf(openedA))
        val deletedA = openedA.removeCustomRule("ruleA")
        val bAtZero = deletedA.addCustomRule(listOf("domain:overlap.example"), emptyList(), PolicyDestination.Direct, id = "ruleB", insertAt = 0)
        assertEquals(listOf("c:ruleB", "m:m1", "b:block", "b:direct", "b:proxy"), keysOf(bAtZero))
        val changesAB = RoutingChanges.describe(openedA.compose(), bAtZero.compose(), openedA.composePolicy(), bAtZero.composePolicy())
        val undoneA = changesAB.single { it.kind == ChangeKind.Removed && it.subject == "domain:overlap.example" }.revertDraft(bAtZero)
        assertEquals(
            "Undoing deleted rule A at original index 0 must place A ahead of newly added rule B",
            listOf("c:ruleA", "c:ruleB", "m:m1", "b:block", "b:direct", "b:proxy"),
            keysOf(undoneA),
        )

        // 6. Sibling managed case: delete managed rule m1 at index 0, add new custom rule B at index 0,
        //    then undo deletion of m1 via changes sheet -> m1 restores ahead of B ([m:m1, c:ruleB, built-ins])!
        val deletedM1AtZero = opened.sources(listOf(m2))
        val bForM1AtZero = deletedM1AtZero.addCustomRule(listOf("domain:overlap.example"), emptyList(), PolicyDestination.Direct, id = "ruleB", insertAt = 0)
        val changesM1B = RoutingChanges.describe(opened.compose(), bForM1AtZero.compose(), opened.composePolicy(), bForM1AtZero.composePolicy())
        val undoneM1AheadOfB = changesM1B.single { it.kind == ChangeKind.Removed && it.subject == "first.example" }.revertDraft(bForM1AtZero)
        assertEquals(
            "Undoing deleted managed rule m1 at original index 0 must place m1 ahead of newly added rule B",
            listOf("m:m1", "c:ruleB", "b:block", "c:c1", "m:m2", "b:direct", "b:proxy"),
            keysOf(undoneM1AheadOfB),
        )
    }

    @Test fun policyDescribeForwardsInjectedDomainToRouteOrderWithoutTouchingNative() {
        val before = obj("Name" to "Home", "RouteOrder" to "block-direct-proxy", "GlobalProxy" to "true")
        val after = obj("Name" to "Home", "RouteOrder" to "direct-block-proxy", "GlobalProxy" to "true")
        val beforePolicy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "builtin", "action" to "direct"),
            obj("kind" to "builtin", "action" to "proxy"),
        )))
        val afterPolicy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "direct"),
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "builtin", "action" to "proxy"),
        )))

        var normalizeCalls = 0
        val injectedDomain: (String, JSONObject) -> JSONObject = { op, payload ->
            assertEquals("routingDraft", op)
            when (payload.getString("op")) {
                "normalize" -> {
                    normalizeCalls++
                    DnsReplayFixture.routingDraftStandIn(payload)
                }
                "describe" -> obj("schemaVersion" to 1, "changes" to JSONArray(listOf(
                    obj("id" to "order", "sign" to "~", "kind" to "order", "order" to JSONArray(listOf("direct", "block", "proxy"))),
                )))
                "undo" -> obj("schemaVersion" to 1, "profile" to before.copy())
                else -> error("Unexpected op: ${payload.getString("op")}")
            }
        }

        // Built-in order change exercises BOTH line 1464 routeOrder(before/after, domain) AND line 1570 routeOrder(after, domain).
        val orderChanges = RoutingChanges.describe(before, after, beforePolicy, afterPolicy, domain = injectedDomain)
        assertEquals(1, orderChanges.size)
        val orderChange = orderChanges.single()
        assertEquals(ChangeKind.Order, orderChange.kind)
        assertEquals("RouteOrder", orderChange.subject)
        assertEquals(listOf(PathAction.Direct, PathAction.Block, PathAction.Proxy), orderChange.order)
        assertEquals("routeOrder must invoke injected domain for before, after, and ChangeKind.Order output", 3, normalizeCalls)

        // Reordering a custom rule alongside built-ins produces policyRuleOrder while still using injected domain.
        normalizeCalls = 0
        val customRule = obj("kind" to "custom", "id" to "c1", "domains" to JSONArray(listOf("domain:example.com")), "ips" to JSONArray(), "target" to obj("kind" to "proxy"))
        val beforeWithCustom = obj("version" to 1, "rules" to JSONArray(listOf(
            customRule,
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "builtin", "action" to "direct"),
            obj("kind" to "builtin", "action" to "proxy"),
        )))
        val afterWithCustom = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            customRule,
            obj("kind" to "builtin", "action" to "direct"),
            obj("kind" to "builtin", "action" to "proxy"),
        )))
        val customOrderChanges = RoutingChanges.describe(before, before, beforeWithCustom, afterWithCustom, domain = injectedDomain)
        val settingChange = customOrderChanges.single { it.kind == ChangeKind.Setting && it.subject == "policyRuleOrder" }
        assertTrue(settingChange.order.isEmpty())
        assertEquals(2, normalizeCalls)
    }

    @Test fun editAsTextPreservesOriginalPolicyOnDecodeAndTransportFallback() {
        val original = JSONObject(profile)
        val originalPolicy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj(
                "kind" to "custom",
                "id" to "c-keep",
                "domains" to JSONArray(listOf("domain:pinned.example")),
                "ips" to JSONArray(),
                "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n1")),
            ),
            obj("kind" to "builtin", "action" to "direct"),
            obj("kind" to "builtin", "action" to "proxy"),
        )))

        // 1. Normal encoded policy draft: Edit as text preserves policy and updates sites/networks.
        val opened = RoutingDraft.open(original, policy = originalPolicy, domain = replay)
        val edited = applyEditAsText(
            encoded = opened.encode(),
            original = original,
            originalPolicy = originalPolicy,
            action = PathAction.Direct,
            sites = "domain:one.example\ndomain:two.example",
            networks = "198.51.100.0/24",
            domain = replay,
        )
        assertTrue(edited.hasPolicy)
        assertTrue(RoutingChanges.same(originalPolicy, edited.policy))
        assertEquals(listOf("domain:one.example", "domain:two.example"), edited.list("DirectSites"))
        assertEquals(listOf("198.51.100.0/24"), edited.list("DirectIp"))

        // 2. Transport failure during decode (encoded draft without cached `dns` triggers `dnsDraft`, which throws AppFailure):
        //    DnsEditorBoundary.decode falls back to transportFailedDraft and MUST retain originalPolicy!
        val legacyEncodedWithoutDns = obj("profile" to original).toString()
        val failingDomain: (String, JSONObject) -> JSONObject = { _, _ -> throw AppFailure("response_too_large") }
        val fallbackEdited = applyEditAsText(
            encoded = legacyEncodedWithoutDns,
            original = original,
            originalPolicy = originalPolicy,
            action = PathAction.Direct,
            sites = "domain:fallback.example",
            networks = "203.0.113.0/24",
            domain = failingDomain,
        )
        assertTrue(fallbackEdited.transportFailed)
        assertTrue("Edit as text must pass policy = originalPolicy so fallback preserves policy", fallbackEdited.hasPolicy)
        assertTrue(RoutingChanges.same(originalPolicy, fallbackEdited.policy))
        assertEquals(listOf("domain:fallback.example"), fallbackEdited.list("DirectSites"))
        assertEquals(listOf("203.0.113.0/24"), fallbackEdited.list("DirectIp"))
    }
}
