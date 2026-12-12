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
        val cleared = RoutingDraft.open(JSONObject(profile)).set("RemoteDNSIP", "").compose(strict = true)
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
            .add(PathAction.Proxy, "10.0.0.0/8", true).flag("GlobalProxy", false).set("RemoteDNSType", "DoU").flag("FakeDNS", true)
            .explicitDns(true).dnsSites(listOf("domain:ru"))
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

    @Test fun theDirectDnsSitesComeBackWhenTurnedOnAgain() {
        val on = RoutingDraft.open(JSONObject(profile)).explicitDns(true).dnsSites(listOf("domain:ru", "geosite:x"))
        val off = on.explicitDns(false)
        assertFalse(off.compose().has("DomesticDNSDomains"))
        assertEquals(listOf("domain:ru", "geosite:x"), RoutingDraft.decode(off.encode()).explicitDns(true).dnsSites)
        assertEquals(emptyList<String>(), RoutingDraft.open(JSONObject(profile)).explicitDns(true).compose().strings("DomesticDNSDomains"))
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
            .set("RemoteDNSType", "DoU").set("RemoteDNSIP", "1.1.1.1").set("Name", "Away")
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
}
