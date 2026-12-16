package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

class RoutingDraftTest {
    private val replay = DnsReplayFixture.domain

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
        assertTrue("Expected $expected\nGot $draft", RoutingChanges.same(expected, draft))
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
        assertTrue(RoutingChanges.same(JSONObject(profile).getJSONObject("ProviderNote"), saved.getJSONObject("ProviderNote")))
        assertEquals("https://dns.example/dns-query", saved.string("RemoteDNSDomain"))
        assertEquals("a", saved.getJSONArray("ManagedSources").getJSONObject(0).string("id"))
        // Survives the trip through the saved state too.
        val again = RoutingDraft.decode(RoutingDraft.open(JSONObject(profile), domain = replay).encode(), domain = replay).compose()
        assertTrue(again.has("ProviderNote"))
    }

    @Test fun saveWritesWhatTheEarlierEditorWroteForTheSameEdits() {
        val original = JSONObject(profile)
        // The earlier editor: lines typed into the Direct and Block fields, a switch, a DNS field, a host added, direct DNS by domain.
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
        assertTrue("Earlier: $earlier\nNow: $now", RoutingChanges.same(earlier, now))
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
        // Opened sorted, as the earlier editor listed them.
        assertEquals(listOf("nas.lan", "router.lan"), draft.hosts.map { it.first })
        val hosts = draft.hosts(listOf(" b.lan " to " 10.0.0.1 ")).compose(strict = true).getJSONObject("DnsHosts")
        assertEquals(setOf("b.lan"), hosts.keys().asSequence().toSet()); assertEquals("10.0.0.1", hosts.string("b.lan"))
    }

    @Test fun rulesMoveBetweenGroupsAsSitesOrNetworks() {
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay)
        val moved = draft.move(PathAction.Direct, PathAction.Proxy, "domain:ru").move(PathAction.Direct, PathAction.Block, "geoip:ru")
        assertEquals(listOf("domain:example.ru"), moved.list("DirectSites").filter(String::isNotBlank).map(String::trim))
        assertEquals(listOf("geosite:youtube", "domain:ru"), moved.list("ProxySites"))
        assertEquals(listOf("geoip:ru"), moved.list("BlockIp"))
        assertTrue(moved.list("DirectIp").isEmpty())
        // Into a group that has it already: no second copy.
        val twice = draft.add(PathAction.Proxy, "domain:ru", false).move(PathAction.Direct, PathAction.Proxy, "domain:ru")
        assertEquals(listOf("geosite:youtube", "domain:ru"), twice.list("ProxySites"))
        assertSame(draft, draft.move(PathAction.Direct, PathAction.Direct, "domain:ru"))
        // A plain rule's domain: replaces it in place.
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
        // Moving from the default writes all three groups.
        assertEquals("proxy-block-direct", draft.set("RouteOrder", "x").shift(PathAction.Proxy, -1).string("RouteOrder"))
    }

    @Test fun editAsTextRoundTrips() {
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay)
        val sites = draft.text(PathAction.Direct, false); val networks = draft.text(PathAction.Direct, true)
        val same = draft.text(PathAction.Direct, sites, networks)
        assertEquals(draft.compose().toString(), same.compose().toString())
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
        // An undo that loads a profile without them keeps them too.
        assertEquals(listOf("domain:ru", "geosite:x"), RoutingDraft.load(off.compose(), off).dnsScope(1, true).dnsRows[1].domains)
    }

    @Test fun resolversAreAddedMovedAndRemoved() {
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay)
        val third = draft.addDnsRow()!!.dnsRow(2) { it.copy(ip = "203.0.113.53") }.dnsScope(2, true).dnsSites(2, listOf(" full:corp.example ", "full:corp.example"))
        val saved = third.compose(strict = true)
        val resolvers = saved.getJSONObject("DnsLookups").getJSONArray("Resolvers")
        assertEquals(3, resolvers.length())
        assertEquals("Trimmed and once each", listOf("full:corp.example"), resolvers.getJSONObject(2).strings("Domains"))
        assertEquals("The pair older readers use", "9.9.9.9", saved.string("RemoteDNSIP"))
        // Moved first, the scoped resolver is asked first for its sites; the general one stays Remote for older readers.
        val moved = third.moveDnsRow(2, -1).moveDnsRow(1, -1).compose(strict = true)
        assertEquals("203.0.113.53", moved.getJSONObject("DnsLookups").getJSONArray("Resolvers").getJSONObject(0).string("IP"))
        assertEquals("9.9.9.9", moved.string("RemoteDNSIP"))
        assertSame(third, third.moveDnsRow(0, -1)); assertSame(third, third.moveDnsRow(2, 1))
        // Back to two general resolvers: saved as it came.
        assertTrue(RoutingChanges.same(draft.compose(), third.removeDnsRow(2).compose()))
        // At most four.
        val four = third.addDnsRow()!!
        assertNull(four.addDnsRow())
        // Every resolver answering only some sites leaves the rest unanswered: Save refuses it.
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
        assertTrue("Saved as it came", RoutingChanges.same(RoutingDraft.open(lists, domain = replay).compose(), draft.dnsRow(0) { it }.compose()))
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
        // A list removed under Advanced goes from its resolver too.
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

    @Test fun explicitDnsScopeSurvivesEmptyListsAndUndoRestoresTheOwner() {
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay).dnsScope(1, true).addSource("https://lists.example/a.txt", "dns")!!
        assertTrue(draft.compose(strict = true).has("DomesticDNSDomains"))
        val id = draft.dnsRows[1].lists.single()
        val three = draft.addDnsRow()!!.dnsRow(2) { it.copy(ip = "127.0.0.3") }.dnsScope(2, true).moveDnsList(id, 2)
        val duplicate = three.dnsRow(2) { it.copy(ip = three.dnsRows[1].ip) }.dnsSites(2, listOf("full:internal.lan"))
        val undo = RoutingChanges.describe(duplicate.compose(), duplicate.sources(three.sources.filterNot { it.string("id") == id }).compose(), domain = replay)
            .single { it.kind == ChangeKind.Removed }.revert()
        assertEquals(listOf(id), RoutingDraft.load(undo, domain = replay).dnsRows[2].lists)
        val edited = duplicate.dnsRow(2) { it.copy(ip = "127.0.0.4") }.sources(duplicate.sources.filterNot { it.string("id") == id })
        val restoredEdit = RoutingChanges.describe(duplicate.compose(), edited.compose(), domain = replay)
            .single { it.kind == ChangeKind.Removed }.revert()
        assertEquals(listOf(id), RoutingDraft.load(restoredEdit, domain = replay).dnsRows[2].lists)
        val before = three.compose()
        val after = three.sources(three.sources.filterNot { it.string("id") == id }).compose()
        val restored = RoutingChanges.describe(before, after, domain = replay).single { it.kind == ChangeKind.Removed }.revert()
        assertEquals(listOf(id), RoutingDraft.load(restored, domain = replay).dnsRows[2].lists)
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

    @Test fun unrelatedUndoPreservesPendingInputAndImportedKeys() {
        val edited = RoutingDraft.open(null, domain = replay).dnsScope(1, true).dnsRow(1) { it.copy(pending = "private.lan") }
            .hosts(listOf("a..lan" to "127.0.0.1"))
        val loaded = RoutingDraft.load(edited.compose(), edited)
        assertEquals("private.lan", loaded.dnsRows[1].pending)
        assertThrows(AppFailure::class.java) { loaded.compose(strict = true) }
    }

    @Test fun sameEndpointReorderKeepsRemainingListsAndSites() {
        var draft = RoutingDraft.open(null, domain = replay).dnsScope(1, true)
        for (name in listOf("a", "b", "c")) draft = draft.addSource("https://lists.example/$name", "dns")!!
        val ids = draft.dnsRows[1].lists
        draft = draft.addDnsRow()!!.dnsRow(2) { it.copy(ip = draft.dnsRows[1].ip) }.dnsScope(2, true)
            .moveDnsList(ids[1], 2).moveDnsList(ids[2], 2)
        val moved = draft.moveDnsRow(2, -1).sources(draft.sources.dropLast(1))
        val undo = RoutingChanges.describe(draft.compose(), moved.compose(), domain = replay).single { it.kind == ChangeKind.Removed }.revert()
        assertEquals(ids.drop(1), RoutingDraft.load(undo, domain = replay).dnsRows[1].lists)
        val pending = RoutingDraft.open(null, domain = replay).dnsScope(1, true).dnsSites(1, listOf("full:a.lan", "full:a.lan"))
            .dnsRow(1) { it.copy(pending = "private.lan") }
        assertEquals("private.lan", RoutingDraft.load(pending.compose(), pending).dnsRows[1].pending)
    }

    @Test fun wildcardHostsAreNamesAndExactOnesStayDistinct() {
        val draft = RoutingDraft.open(JSONObject(profile), domain = replay)
        val hosts = draft.hosts(listOf("*.internal.lan" to "192.0.2.11", "db.internal.lan" to "192.0.2.10", "*.dev.internal.lan" to "192.0.2.12")).compose(strict = true)
        assertEquals(setOf("*.internal.lan", "db.internal.lan", "*.dev.internal.lan"), hosts.getJSONObject("DnsHosts").keys().asSequence().toSet())
        for (rows in listOf(listOf("a.*.lan" to "192.0.2.1"), listOf("*.lan" to "192.0.2.1", "*.LAN." to "192.0.2.2"), listOf("nas.lan" to "192.0.2.1", "nas.lan." to "192.0.2.2")))
            assertThrows(AppFailure::class.java) { draft.hosts(rows).compose(strict = true) }
    }

    @Test fun dnsLookupsChangesAreOneLineUndoneTogether() {
        val before = RoutingDraft.open(JSONObject(profile), domain = replay).compose()
        val after = RoutingDraft.load(before, domain = replay).addDnsRow()!!.dnsRow(2) { it.copy(ip = "203.0.113.53") }.set("Name", "Away").compose()
        val changes = RoutingChanges.describe(before, after, domain = replay)
        assertEquals(setOf("~ Setting dnsLookups → []", "~ Setting profileName → []"), changes.map { it.toString() }.toSet())
        val undone = changes.single { it.subject == "dnsLookups" }.revert()
        assertEquals(listOf("~ Setting profileName → []"), RoutingChanges.describe(before, undone, domain = replay).map { it.toString() })
        assertEquals("dnsLookups", RoutingChanges.settingLabel("DnsLookups"))
    }

    @Test fun flagsReadAsTheDecoderReadsThem() {
        val draft = RoutingDraft.open(JSONObject("""{"FakeDns": true, "GlobalProxy": false}"""), domain = replay)
        assertTrue("The legacy key counts", draft.flag("FakeDNS"))
        assertFalse(draft.flag("GlobalProxy"))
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

    @Test fun eachChangeIsListedAndUndoneAlone() {
        val before = RoutingDraft.open(JSONObject(profile), domain = replay).compose()
        val after = RoutingDraft.load(before, domain = replay).add(PathAction.Direct, "domain:example.org", false).move(PathAction.Proxy, PathAction.Direct, "geosite:youtube")
            .remove(PathAction.Direct, "domain:ru").shift(PathAction.Proxy, -1).flag("GlobalProxy", false)
            .dnsRow(0) { it.copy(type = "DoU", ip = "1.1.1.1") }.set("Name", "Away")
            .sources(listOf(JSONObject(before.getJSONArray("ManagedSources").getJSONObject(0).toString()).put("destination", "proxy"),
                obj("id" to "b", "url" to "https://other.example/list.txt", "destination" to "dns", "matchMode" to "exact"))).compose()
        val changes = RoutingChanges.describe(before, after, domain = replay)
        assertEquals(listOf("+ Added domain:example.org →direct []", "→ Moved geosite:youtube proxy→direct []", "− Removed domain:ru direct→ []",
            "→ Moved lists.example block→proxy []", "+ Added other.example →dns []", "~ Order RouteOrder → [Block, Proxy, Direct]",
            "~ Fallback GlobalProxy → []"), changes.take(7).map { it.toString() })
        // The settings, one line per name: both Remote DNS keys make one.
        assertEquals(setOf("~ Setting remoteDns → []", "~ Setting profileName → []"), changes.drop(7).map { it.toString() }.toSet())
        assertEquals(9, changes.size)
        assertFalse(changes.single { it.kind == ChangeKind.Fallback }.proxy)
        // Each undo takes back its own change and leaves the others.
        for (change in changes) {
            val undone = change.revert()
            val left = RoutingChanges.describe(before, undone, domain = replay)
            assertEquals("Undo of $change", changes.filter { it !== change }.map { it.toString() }, left.map { it.toString() })
        }
        // A removal comes back where it was.
        assertEquals(listOf("domain:ru", "domain:example.ru", "domain:example.org"), changes.single { it.kind == ChangeKind.Removed }.revert().strings("DirectSites").take(3))
        // A moved rule goes back into its own group.
        assertEquals(listOf("geosite:youtube"), changes.first { it.kind == ChangeKind.Moved }.revert().strings("ProxySites"))
        // Everything undone: nothing left.
        val all = changes.fold(after) { value, change -> RoutingChanges.describe(before, value, domain = replay).first { it.toString() == change.toString() }.revert() }
        assertTrue(RoutingChanges.describe(before, all, domain = replay).isEmpty())
        assertTrue(RoutingChanges.same(before, all))
    }

    @Test fun otherSourceEditsAndRemovalsAreListed() {
        val before = RoutingDraft.open(JSONObject(profile), domain = replay).compose()
        val edited = RoutingDraft.load(before, domain = replay).sources(listOf(JSONObject(before.getJSONArray("ManagedSources").getJSONObject(0).toString()).put("matchMode", "exact"))).compose()
        assertEquals(listOf("~ Edited lists.example → []"), RoutingChanges.describe(before, edited, domain = replay).map { it.toString() })
        val removed = RoutingDraft.load(before, domain = replay).sources(emptyList()).compose()
        val line = RoutingChanges.describe(before, removed, domain = replay).single()
        assertEquals("− Removed lists.example block→ []", line.toString())
        assertEquals(1, line.revert().getJSONArray("ManagedSources").length())
        // Hosts, Fake DNS and the list files each have their own name.
        val settings = RoutingDraft.load(before, domain = replay).flag("FakeDNS", true).set("UseChunkFiles", "false").set("Geoipurl", "https://x/geoip.dat").compose()
        assertEquals(setOf("keepDomainIdentity", "reduceRoutingDataSize", "geoipUrl"), RoutingChanges.describe(before, settings, domain = replay).map { it.subject }.toSet())
        assertTrue(RoutingChanges.describe(before, RoutingDraft.load(before, domain = replay).compose(), domain = replay).isEmpty())
    }

    @Test fun largeRuleListsDiffInLinearTime() {
        val count = 20000
        val beforeDirect = (0 until count).map { "domain:s$it.example" }
        val afterDirect = beforeDirect.subList(0, count - 2) + "domain:added.example"
        val before = obj("RouteOrder" to "block-direct-proxy", "DirectSites" to JSONArray(beforeDirect), "ProxySites" to JSONArray(listOf("domain:keep.example")))
        val after = obj("RouteOrder" to "block-direct-proxy", "DirectSites" to JSONArray(afterDirect), "ProxySites" to JSONArray(listOf("domain:keep.example", beforeDirect[count - 2])))
        val start = System.nanoTime()
        val changes = RoutingChanges.describe(before, after, domain = replay)
        val elapsedMs = (System.nanoTime() - start) / 1_000_000
        assertEquals(listOf(
            "+ Added domain:added.example →direct []",
            "→ Moved domain:s${count - 2}.example direct→proxy []",
            "− Removed domain:s${count - 1}.example direct→ []",
        ), changes.map { it.toString() })
        assertTrue("Expected O(N) diff under 2s, took ${elapsedMs}ms", elapsedMs < 2000)
    }

    @Test fun downloadedListsReorderUpdatesDraftTracksChangeAndUndoesCleanly() {
        val base = JSONObject(profile).put("ManagedSources", JSONArray(listOf(
            obj("id" to "a", "url" to "https://a.example/list.txt", "destination" to "block", "matchMode" to "subdomains"),
            obj("id" to "b", "url" to "https://b.example/list.txt", "destination" to "direct", "matchMode" to "subdomains"),
            obj("id" to "c", "url" to "https://c.example/list.txt", "destination" to "proxy", "matchMode" to "exact"),
        )))
        val before = RoutingDraft.open(base, domain = replay).compose()
        val draft = RoutingDraft.load(before, domain = replay)

        // Bounds and zero-step no-ops keep the same draft instance.
        assertSame(draft, draft.shiftSource(0, -1))
        assertSame(draft, draft.shiftSource(2, 1))
        assertSame(draft, draft.shiftSource(1, 0))
        assertSame(draft, draft.shiftSource(-1, 1))
        assertSame(draft, draft.shiftSource(3, -1))

        // Reorder c up then a down: [a, b, c] -> [a, c, b] -> [c, a, b].
        val reordered = draft.shiftSource(2, -1).shiftSource(0, 1)
        assertEquals(listOf("c", "a", "b"), reordered.sources.map { it.string("id") })
        val reorderedComposed = reordered.compose()
        assertFalse(RoutingChanges.same(before, reorderedComposed))
        val onlyOrder = RoutingChanges.describe(before, reorderedComposed, domain = replay)
        assertEquals(listOf("~ Setting managedSourcesOrder → []"), onlyOrder.map { it.toString() })
        val undoneOrder = onlyOrder.single().revert()
        assertTrue(RoutingChanges.describe(before, undoneOrder, domain = replay).isEmpty())
        assertTrue(RoutingChanges.same(before, undoneOrder))

        // Adding or removing without reordering surviving sources does not report an order change.
        val addedOnly = draft.addSource("https://d.example/list.txt", "block")!!.compose()
        assertFalse(RoutingChanges.describe(before, addedOnly, domain = replay).any { it.subject == "managedSourcesOrder" })
        val removedOnly = draft.sources(draft.sources.filterIndexed { index, _ -> index != 1 }).compose()
        assertFalse(RoutingChanges.describe(before, removedOnly, domain = replay).any { it.subject == "managedSourcesOrder" })

        // Reorder + edit + add: each change undoes independently and undoing all returns to baseline.
        val editedSources = draft.shiftSource(2, -1).sources.map { item ->
            if (item.string("id") == "b") item.copy().put("matchMode", "exact") else item
        } + obj("id" to "d", "url" to "https://d.example/list.txt", "destination" to "dns", "matchMode" to "exact")
        val combined = draft.sources(editedSources).compose()
        val changes = RoutingChanges.describe(before, combined, domain = replay)
        assertEquals(listOf(
            "~ Edited b.example → []",
            "+ Added d.example →dns []",
            "~ Setting managedSourcesOrder → []",
        ), changes.map { it.toString() })
        for (change in changes) {
            val undone = change.revert()
            assertEquals("Undo of $change", changes.filter { it !== change }.map { it.toString() }, RoutingChanges.describe(before, undone, domain = replay).map { it.toString() })
        }
        val allUndone = changes.fold(combined) { value, change -> RoutingChanges.describe(before, value, domain = replay).first { it.toString() == change.toString() }.revert() }
        assertTrue(RoutingChanges.describe(before, allUndone, domain = replay).isEmpty())
        assertTrue(RoutingChanges.same(before, allUndone))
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

        val changes = RoutingChanges.describe(before, edited.compose(), domain = replay)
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
        assertTrue(DnsChoice.CUSTOM_FIELDS.containsAll(saved.keys().asSequence().toList()))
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
        assertTrue(RoutingChanges.same(preview, saved))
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
        val removed = RoutingChanges.describe(before, after, domain = failing).single { it.kind == ChangeKind.Removed && it.from == "dns" }
        assertEquals("invalid_input", assertThrows(AppFailure::class.java) { removed.revert() }.code)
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
            assertTrue(
                "raw fallback profile equals baseline when compose fails (customDns=$customMode)",
                RoutingChanges.same(failedPreview.profile, cleanBaseline),
            )
            assertTrue(
                "dirty must stay true when preview fails after a resolver edit (customDns=$customMode)",
                DnsEditorBoundary.isDirty(editedIntoFailure, failedPreview, cleanBaseline, cleanOpen),
            )
        }
    }
}
