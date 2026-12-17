package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class RoutingDraftTest {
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
        val draft = RoutingDraft.open(null).compose()
        assertEquals("block-direct-proxy", draft.string("RouteOrder"))
        assertEquals("AsIs", draft.string("DomainStrategy"))
        assertEquals("My routing", draft.string("Name"))
        assertEquals(earlierSave(earlierOpen(RoutingDraft.DEFAULTS), earlierInputs(RoutingDraft.DEFAULTS)).toString(), draft.toString())
    }

    @Test fun legacyDnsKeysFillAnEmptyAddressAndGo() {
        val draft = RoutingDraft.open(JSONObject(profile)).compose()
        assertFalse(draft.has("RemoteDns")); assertFalse(draft.has("DomesticDns"))
        assertEquals("An empty address takes the legacy one", "9.9.9.9", draft.string("RemoteDNSIP"))
        assertEquals("A set address stays", "77.88.8.8", draft.string("DomesticDNSIP"))
        // Cleared here, the legacy address does not come back on Save.
        val opened = RoutingDraft.open(JSONObject(profile))
        val cleared = opened.dnsRow(0) { it.copy(ip = "") }.compose(strict = true)
        assertEquals("", cleared.string("RemoteDNSIP")); assertFalse(cleared.has("RemoteDns"))
    }

    @Test fun keysTheEditorDoesNotKnowStay() {
        val saved = RoutingDraft.open(JSONObject(profile)).add(PathAction.Proxy, "domain:example.org", false).flag("GlobalProxy", false)
            .set("DomainStrategy", "IPOnDemand").shift(PathAction.Proxy, -1).compose(strict = true)
        assertTrue(RoutingChanges.same(JSONObject(profile).getJSONObject("ProviderNote"), saved.getJSONObject("ProviderNote")))
        assertEquals("https://dns.example/dns-query", saved.string("RemoteDNSDomain"))
        assertEquals("a", saved.getJSONArray("ManagedSources").getJSONObject(0).string("id"))
        // Survives the trip through the saved state too.
        val again = RoutingDraft.decode(RoutingDraft.open(JSONObject(profile)).encode()).compose()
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
        val draft = RoutingDraft.open(original).add(PathAction.Direct, "domain:new.ru", false).remove(PathAction.Block, "geosite:category-ads")
            .add(PathAction.Proxy, "10.0.0.0/8", true).flag("GlobalProxy", false).dnsRow(0) { it.copy(type = "DoU") }.flag("FakeDNS", true)
            .dnsScope(1, true).dnsSites(1, listOf("domain:ru"))
        val now = draft.hosts(draft.hosts + ("printer.lan" to "192.168.1.3")).compose(strict = true)
        assertTrue("Earlier: $earlier\nNow: $now", RoutingChanges.same(earlier, now))
        assertEquals(listOf("domain:ru", "domain:example.ru", "domain:new.ru"), now.strings("DirectSites"))
    }

    @Test fun hostsAreCheckedOnSaveOnly() {
        val draft = RoutingDraft.open(JSONObject(profile))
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
        val draft = RoutingDraft.open(JSONObject(profile))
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
        assertEquals(listOf("domain:ru", "domain:example.ru", "geoip:ru"), RoutingDraft.open(JSONObject(profile)).compose().let { RoutingDraft.load(it) }.rules(PathAction.Direct))
    }

    @Test fun groupOrderMovesAndFallsBackToTheDecodersDefault() {
        val draft = RoutingDraft.open(JSONObject(profile))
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
        val draft = RoutingDraft.open(JSONObject(profile))
        val sites = draft.text(PathAction.Direct, false); val networks = draft.text(PathAction.Direct, true)
        val same = draft.text(PathAction.Direct, sites, networks)
        assertEquals(draft.compose().toString(), same.compose().toString())
        val typed = draft.text(PathAction.Proxy, "  geosite:youtube\n\nfull:a.example  \n", " 10.0.0.0/8 ")
        assertEquals(listOf("geosite:youtube", "full:a.example"), typed.list("ProxySites"))
        assertEquals(listOf("10.0.0.0/8"), typed.list("ProxyIp"))
        assertEquals("geosite:youtube\nfull:a.example", typed.text(PathAction.Proxy, false))
    }

    @Test fun aResolversSitesComeBackWhenTurnedOnAgain() {
        val on = RoutingDraft.open(JSONObject(profile)).dnsScope(1, true).dnsSites(1, listOf("domain:ru", "geosite:x"))
        val off = on.dnsScope(1, false)
        assertFalse(off.compose().has("DomesticDNSDomains"))
        assertEquals(listOf("domain:ru", "geosite:x"), RoutingDraft.decode(off.encode()).dnsScope(1, true).dnsRows[1].domains)
        assertEquals(emptyList<String>(), RoutingDraft.open(JSONObject(profile)).dnsScope(1, true).compose().strings("DomesticDNSDomains"))
        // An undo that loads a profile without them keeps them too.
        assertEquals(listOf("domain:ru", "geosite:x"), RoutingDraft.load(off.compose(), off).dnsScope(1, true).dnsRows[1].domains)
    }

    @Test fun resolversAreAddedMovedAndRemoved() {
        val draft = RoutingDraft.open(JSONObject(profile))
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
        val draft = RoutingDraft.open(lists)
        assertEquals("The second answers them, as the decoder reads it", listOf("a", "b"), draft.dnsRows[1].lists)
        assertTrue("Saved as it came", RoutingChanges.same(RoutingDraft.open(lists).compose(), draft.dnsRow(0) { it }.compose()))
        assertFalse(draft.compose().has("DomesticDNSDomains"))
        // A list added to a profile that names no sites for the second resolver goes to it, as before.
        val plain = RoutingDraft.open(JSONObject(profile))
        assertTrue(plain.dnsRows[1].general)
        val added = plain.addSource("https://lists.example/c.txt", "dns")!!
        assertEquals(emptyList<String>(), added.dnsRows[1].domains)
        assertEquals(1, added.dnsRows[1].lists.size)
        val saved = added.dnsRow(0) { it.copy(ip = "192.0.2.1") }.compose(strict = true)
        assertFalse(saved.has("DnsLookups")); assertFalse(saved.has("DomesticDNSDomains"))
        // Removed again, it answers every name again.
        assertTrue(RoutingDraft.load(saved).sources(emptyList()).dnsRows[1].general)
        val three = draft.addDnsRow()!!.dnsScope(2, true).moveDnsList("b", 2)
        assertEquals(listOf(listOf("a"), listOf("b")), three.dnsRows.drop(1).map(DnsRow::lists))
        val resolvers = three.compose().getJSONObject("DnsLookups").getJSONArray("Resolvers")
        assertEquals(listOf("b"), resolvers.getJSONObject(2).strings("Lists"))
        assertSame("Not onto a resolver for every other site", three, three.moveDnsList("a", 0))
        // A list removed under Advanced goes from its resolver too.
        assertEquals(listOf(listOf("a"), emptyList()), three.sources(three.sources.take(1)).dnsRows.drop(1).map(DnsRow::lists))
    }

    @Test fun systemDnsNamesAreCheckedOnSave() {
        val draft = RoutingDraft.open(JSONObject(profile))
        assertEquals(DnsProblem.NoSystemName, draft.system(emptyList()).dnsProblem())
        assertEquals(DnsProblem.BadName("a.*.lan"), draft.system(listOf("*.internal.lan", "a.*.lan")).dnsProblem())
        assertEquals("Twice, ignoring case and a final dot", DnsProblem.BadName("NAS.lan."), draft.system(listOf("nas.lan", "NAS.lan.")).dnsProblem())
        assertEquals(DnsProblem.TooManySystemNames, draft.system((0..DnsLookups.MAX_SYSTEM_NAMES).map { "n$it.lan" }).dnsProblem())
        val saved = draft.system(listOf(" *.internal.lan ", "nas.home.arpa")).compose(strict = true)
        assertEquals(listOf("*.internal.lan", "nas.home.arpa"), saved.getJSONObject("DnsLookups").strings("SystemDomains"))
        // Off again: the profile goes back to Remote and Domestic.
        assertFalse(RoutingDraft.load(saved).system(null).compose().has("DnsLookups"))
        // Through the saved state.
        assertEquals(listOf("nas.home.arpa"), RoutingDraft.decode(draft.system(listOf("nas.home.arpa")).encode()).dns.system)
    }

    @Test fun explicitDnsScopeSurvivesEmptyListsAndUndoRestoresTheOwner() {
        val draft = RoutingDraft.open(JSONObject(profile)).dnsScope(1,true).addSource("https://lists.example/a.txt","dns")!!
        assertTrue(draft.compose(strict = true).has("DomesticDNSDomains"))
        val id = draft.dnsRows[1].lists.single()
        val three = draft.addDnsRow()!!.dnsRow(2) { it.copy(ip = "127.0.0.3") }.dnsScope(2,true).moveDnsList(id,2)
        val duplicate = three.dnsRow(2) { it.copy(ip = three.dnsRows[1].ip) }.dnsSites(2,listOf("full:internal.lan"))
        val undo = RoutingChanges.describe(duplicate.compose(),duplicate.sources(three.sources.filterNot { it.string("id") == id }).compose()).single { it.kind == ChangeKind.Removed }.revert()
        assertEquals(listOf(id),RoutingDraft.load(undo).dnsRows[2].lists)
        val edited = duplicate.dnsRow(2) { it.copy(ip = "127.0.0.4") }.sources(duplicate.sources.filterNot { it.string("id") == id })
        val restoredEdit = RoutingChanges.describe(duplicate.compose(),edited.compose()).single { it.kind == ChangeKind.Removed }.revert()
        assertEquals(listOf(id),RoutingDraft.load(restoredEdit).dnsRows[2].lists)
        val before = three.compose()
        val after = three.sources(three.sources.filterNot { it.string("id") == id }).compose()
        val restored = RoutingChanges.describe(before, after).single { it.kind == ChangeKind.Removed }.revert()
        assertEquals(listOf(id), RoutingDraft.load(restored).dnsRows[2].lists)
    }

    @Test fun rejectBlankResolversAndNewMalformedFixedNames() {
        val draft = RoutingDraft.open(JSONObject(profile))
        for (row in listOf(DnsRow("DoU"), DnsRow("DoH", ip = "127.0.0.1"))) {
            assertThrows(AppFailure::class.java) { draft.dnsRow(1) { row }.compose(strict = true) }
        }
        assertThrows(AppFailure::class.java) { draft.hosts(listOf("a..lan" to "127.0.0.1")).compose(strict = true) }
        val original = JSONObject(profile).put("DnsHosts",obj("bad!name" to "127.0.0.1"))
        assertTrue(RoutingDraft.open(original).compose(strict = true).getJSONObject("DnsHosts").has("bad!name"))
    }

    @Test fun unsubmittedSitesStayWithTheResolver() {
        val draft = RoutingDraft.open(JSONObject(profile)).dnsScope(1,true)
            .dnsRow(1) { it.copy(pending = "private.lan") }.moveDnsRow(1,-1)
        val moved = RoutingDraft.decode(draft.encode())
        assertEquals("private.lan", moved.dnsRows.first().pending)
        assertEquals("", moved.dnsRows.last().pending)
        assertEquals("private.lan", RoutingDraft.load(moved.moveDnsRow(0,1).compose(), moved).dnsRows.last().pending)
    }

    @Test fun unrelatedUndoPreservesPendingInputAndImportedKeys() {
        val edited = RoutingDraft.open(null).dnsScope(1,true).dnsRow(1) { it.copy(pending = "private.lan") }
            .hosts(listOf("a..lan" to "127.0.0.1"))
        val loaded = RoutingDraft.load(edited.compose(),edited)
        assertEquals("private.lan",loaded.dnsRows[1].pending)
        assertThrows(AppFailure::class.java) { loaded.compose(strict = true) }
    }

    @Test fun sameEndpointReorderKeepsRemainingListsAndSites() {
        var draft = RoutingDraft.open(null).dnsScope(1,true)
        for (name in listOf("a","b","c")) draft = draft.addSource("https://lists.example/$name","dns")!!
        val ids = draft.dnsRows[1].lists
        draft = draft.addDnsRow()!!.dnsRow(2) { it.copy(ip = draft.dnsRows[1].ip) }.dnsScope(2,true)
            .moveDnsList(ids[1],2).moveDnsList(ids[2],2)
        val moved = draft.moveDnsRow(2,-1).sources(draft.sources.dropLast(1))
        val undo = RoutingChanges.describe(draft.compose(),moved.compose()).single { it.kind == ChangeKind.Removed }.revert()
        assertEquals(ids.drop(1), RoutingDraft.load(undo).dnsRows[1].lists)
        val pending = RoutingDraft.open(null).dnsScope(1,true).dnsSites(1,listOf("full:a.lan","full:a.lan"))
            .dnsRow(1) { it.copy(pending = "private.lan") }
        assertEquals("private.lan",RoutingDraft.load(pending.compose(),pending).dnsRows[1].pending)
    }

    @Test fun wildcardHostsAreNamesAndExactOnesStayDistinct() {
        val draft = RoutingDraft.open(JSONObject(profile))
        val hosts = draft.hosts(listOf("*.internal.lan" to "192.0.2.11", "db.internal.lan" to "192.0.2.10", "*.dev.internal.lan" to "192.0.2.12")).compose(strict = true)
        assertEquals(setOf("*.internal.lan", "db.internal.lan", "*.dev.internal.lan"), hosts.getJSONObject("DnsHosts").keys().asSequence().toSet())
        for (rows in listOf(listOf("a.*.lan" to "192.0.2.1"), listOf("*.lan" to "192.0.2.1", "*.LAN." to "192.0.2.2"), listOf("nas.lan" to "192.0.2.1", "nas.lan." to "192.0.2.2")))
            assertThrows(AppFailure::class.java) { draft.hosts(rows).compose(strict = true) }
    }

    @Test fun dnsLookupsChangesAreOneLineUndoneTogether() {
        val before = RoutingDraft.open(JSONObject(profile)).compose()
        val after = RoutingDraft.load(before).addDnsRow()!!.dnsRow(2) { it.copy(ip = "203.0.113.53") }.set("Name", "Away").compose()
        val changes = RoutingChanges.describe(before, after)
        assertEquals(setOf("~ Setting dnsLookups → []", "~ Setting profileName → []"), changes.map { it.toString() }.toSet())
        val undone = changes.single { it.subject == "dnsLookups" }.revert()
        assertEquals(listOf("~ Setting profileName → []"), RoutingChanges.describe(before, undone).map { it.toString() })
        assertEquals("dnsLookups", RoutingChanges.settingLabel("DnsLookups"))
    }

    @Test fun flagsReadAsTheDecoderReadsThem() {
        val draft = RoutingDraft.open(JSONObject("""{"FakeDns": true, "GlobalProxy": false}"""))
        assertTrue("The legacy key counts", draft.flag("FakeDNS"))
        assertFalse(draft.flag("GlobalProxy"))
        assertTrue("Missing: the decoder's default", draft.flag("UseChunkFiles"))
        val off = draft.flag("FakeDNS", false).compose()
        assertEquals("false", off.string("FakeDNS")); assertFalse("Both keys would be refused", off.has("FakeDns"))
    }

    @Test fun downloadedListsStopAtTheLimit() {
        var draft = RoutingDraft.open(null)
        repeat(RoutingDraft.MAX_SOURCES) { draft = draft.addSource("https://lists.example/$it.txt", "proxy")!! }
        assertNull(draft.addSource("https://lists.example/more.txt", "proxy"))
        assertEquals("subdomains", draft.sources.first().string("matchMode"))
    }

    @Test fun eachChangeIsListedAndUndoneAlone() {
        val before = RoutingDraft.open(JSONObject(profile)).compose()
        val after = RoutingDraft.load(before).add(PathAction.Direct, "domain:example.org", false).move(PathAction.Proxy, PathAction.Direct, "geosite:youtube")
            .remove(PathAction.Direct, "domain:ru").shift(PathAction.Proxy, -1).flag("GlobalProxy", false)
            .dnsRow(0) { it.copy(type = "DoU", ip = "1.1.1.1") }.set("Name", "Away")
            .sources(listOf(JSONObject(before.getJSONArray("ManagedSources").getJSONObject(0).toString()).put("destination", "proxy"),
                obj("id" to "b", "url" to "https://other.example/list.txt", "destination" to "dns", "matchMode" to "exact"))).compose()
        val changes = RoutingChanges.describe(before, after)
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
            val left = RoutingChanges.describe(before, undone)
            assertEquals("Undo of $change", changes.filter { it !== change }.map { it.toString() }, left.map { it.toString() })
        }
        // A removal comes back where it was.
        assertEquals(listOf("domain:ru", "domain:example.ru", "domain:example.org"), changes.single { it.kind == ChangeKind.Removed }.revert().strings("DirectSites").take(3))
        // A moved rule goes back into its own group.
        assertEquals(listOf("geosite:youtube"), changes.first { it.kind == ChangeKind.Moved }.revert().strings("ProxySites"))
        // Everything undone: nothing left.
        val all = changes.fold(after) { value, change -> RoutingChanges.describe(before, value).first { it.toString() == change.toString() }.revert() }
        assertTrue(RoutingChanges.describe(before, all).isEmpty())
        assertTrue(RoutingChanges.same(before, all))
    }

    @Test fun otherSourceEditsAndRemovalsAreListed() {
        val before = RoutingDraft.open(JSONObject(profile)).compose()
        val edited = RoutingDraft.load(before).sources(listOf(JSONObject(before.getJSONArray("ManagedSources").getJSONObject(0).toString()).put("matchMode", "exact"))).compose()
        assertEquals(listOf("~ Edited lists.example → []"), RoutingChanges.describe(before, edited).map { it.toString() })
        val removed = RoutingDraft.load(before).sources(emptyList()).compose()
        val line = RoutingChanges.describe(before, removed).single()
        assertEquals("− Removed lists.example block→ []", line.toString())
        assertEquals(1, line.revert().getJSONArray("ManagedSources").length())
        // Hosts, Fake DNS and the list files each have their own name.
        val settings = RoutingDraft.load(before).flag("FakeDNS", true).set("UseChunkFiles", "false").set("Geoipurl", "https://x/geoip.dat").compose()
        assertEquals(setOf("keepDomainIdentity", "reduceRoutingDataSize", "geoipUrl"), RoutingChanges.describe(before, settings).map { it.subject }.toSet())
        assertTrue(RoutingChanges.describe(before, RoutingDraft.load(before).compose()).isEmpty())
    }

    @Test fun largeRuleListsDiffInLinearTime() {
        val count = 20000
        val beforeDirect = (0 until count).map { "domain:s$it.example" }
        val afterDirect = beforeDirect.subList(0, count - 2) + "domain:added.example"
        val before = obj("RouteOrder" to "block-direct-proxy", "DirectSites" to JSONArray(beforeDirect), "ProxySites" to JSONArray(listOf("domain:keep.example")))
        val after = obj("RouteOrder" to "block-direct-proxy", "DirectSites" to JSONArray(afterDirect), "ProxySites" to JSONArray(listOf("domain:keep.example", beforeDirect[count - 2])))
        val start = System.nanoTime()
        val changes = RoutingChanges.describe(before, after)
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
        val before = RoutingDraft.open(base).compose()
        val draft = RoutingDraft.load(before)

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
        val onlyOrder = RoutingChanges.describe(before, reorderedComposed)
        assertEquals(listOf("~ Setting managedSourcesOrder → []"), onlyOrder.map { it.toString() })
        val undoneOrder = onlyOrder.single().revert()
        assertTrue(RoutingChanges.describe(before, undoneOrder).isEmpty())
        assertTrue(RoutingChanges.same(before, undoneOrder))

        // Adding or removing without reordering surviving sources does not report an order change.
        val addedOnly = draft.addSource("https://d.example/list.txt", "block")!!.compose()
        assertFalse(RoutingChanges.describe(before, addedOnly).any { it.subject == "managedSourcesOrder" })
        val removedOnly = draft.sources(draft.sources.filterIndexed { index, _ -> index != 1 }).compose()
        assertFalse(RoutingChanges.describe(before, removedOnly).any { it.subject == "managedSourcesOrder" })

        // Reorder + edit + add: each change undoes independently and undoing all returns to baseline.
        val editedSources = draft.shiftSource(2, -1).sources.map { item ->
            if (item.string("id") == "b") item.copy().put("matchMode", "exact") else item
        } + obj("id" to "d", "url" to "https://d.example/list.txt", "destination" to "dns", "matchMode" to "exact")
        val combined = draft.sources(editedSources).compose()
        val changes = RoutingChanges.describe(before, combined)
        assertEquals(listOf(
            "~ Edited b.example → []",
            "+ Added d.example →dns []",
            "~ Setting managedSourcesOrder → []",
        ), changes.map { it.toString() })
        for (change in changes) {
            val undone = change.revert()
            assertEquals("Undo of $change", changes.filter { it !== change }.map { it.toString() }, RoutingChanges.describe(before, undone).map { it.toString() })
        }
        val allUndone = changes.fold(combined) { value, change -> RoutingChanges.describe(before, value).first { it.toString() == change.toString() }.revert() }
        assertTrue(RoutingChanges.describe(before, allUndone).isEmpty())
        assertTrue(RoutingChanges.same(before, allUndone))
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
}
