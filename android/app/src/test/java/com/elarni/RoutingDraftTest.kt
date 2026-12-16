package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/**
 * Pure-JVM (100% JNI-free) tests for [RoutingDraft] mutations, validation, serialization,
 * and delegation onto Rust `"routingDraft"` via [RoutingDraftDomain].
 */
class RoutingDraftTest {
    private val profile = """{"Name": "Home", "RouteOrder": "block-direct-proxy", "GlobalProxy": "true",
        "DirectSites": ["domain:ru", " domain:example.ru ", "domain:ru", ""], "DirectIp": ["geoip:ru"],
        "ProxySites": ["geosite:youtube"], "ProxyIp": [], "BlockSites": ["geosite:category-ads"],
        "RemoteDNSType": "DoH", "RemoteDNSDomain": "https://dns.example/dns-query", "RemoteDNSIP": "", "RemoteDns": "9.9.9.9",
        "DomesticDNSType": "DoU", "DomesticDNSIP": "77.88.8.8", "DomesticDns": "8.8.8.8",
        "DnsHosts": {"router.lan": "192.168.1.1", "nas.lan": "192.168.1.2"},
        "ManagedSources": [{"id": "a", "url": "https://lists.example/ads.txt", "destination": "block", "matchMode": "subdomains"}],
        "ProviderNote": {"from": "the subscription", "keep": [1, 2]}, "UseChunkFiles": "true"}"""

    /** Minimal JNI-free normalize stub for local draft-editing tests; full Rust contract parity is verified in [RoutingChangesContractTest]. */
    private val normalizeStub: (String, JSONObject) -> JSONObject = { operation, payload ->
        assertEquals("routingDraft", operation)
        when (val op = payload.getString("op")) {
            "normalize" -> {
                val p = payload.getJSONObject("profile").copy()
                for (key in RoutingDraft.LIST_KEYS) {
                    if (p.has(key)) {
                        val raw = p.opt(key)
                        val items = if (raw is JSONArray) {
                            (0 until raw.length()).mapNotNull { raw.opt(it) as? String }
                        } else if (raw is String) {
                            raw.lines()
                        } else {
                            emptyList()
                        }
                        p.put(key, JSONArray(items.map(String::trim).filter(String::isNotEmpty).distinct()))
                    }
                }
                for ((canonical, aliases) in listOf(
                    "RemoteDNSIP" to listOf("RemoteDNSIp", "RemoteDns"),
                    "DomesticDNSIP" to listOf("DomesticDNSIp", "DomesticDns"),
                )) {
                    val empty = p.string(canonical).isEmpty()
                    var promoted: String? = null
                    for (alias in aliases) {
                        val v = p.opt(alias)
                        p.remove(alias)
                        if (empty && promoted == null && v is String && v.isNotEmpty()) promoted = v
                    }
                    if (promoted != null) p.put(canonical, promoted)
                }
                val legacyFake = p.opt("FakeDns").also { p.remove("FakeDns") }
                if ((!p.has("FakeDNS") || p.isNull("FakeDNS")) && legacyFake != null && legacyFake != JSONObject.NULL) {
                    p.put("FakeDNS", legacyFake)
                }
                val rawOrder = p.string("RouteOrder").lowercase().replace('_', '-').split('-')
                val validOrder = rawOrder.size == 3 && rawOrder.toSet().size == 3 && rawOrder.all { it in setOf("block", "direct", "proxy") }
                val routeOrder = if (validOrder) rawOrder else listOf("block", "proxy", "direct")
                val gp = p.opt("GlobalProxy")
                val fallback: Any = if (gp == null || gp == JSONObject.NULL || gp == true || gp == "true") {
                    true
                } else if (gp == false || gp == "false") {
                    false
                } else {
                    JSONObject.NULL
                }
                obj("schemaVersion" to 1, "profile" to p, "routeOrder" to JSONArray(routeOrder), "proxyFallback" to fallback)
            }
            else -> error("Unexpected routingDraft op in normalizeStub: $op")
        }
    }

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
        val draft = RoutingDraft.open(null, normalizeStub).compose()
        assertEquals("block-direct-proxy", draft.string("RouteOrder"))
        assertEquals("AsIs", draft.string("DomainStrategy"))
        assertEquals("My routing", draft.string("Name"))
        assertEquals(
            Catalog.canonical(earlierSave(earlierOpen(RoutingDraft.DEFAULTS), earlierInputs(RoutingDraft.DEFAULTS))),
            Catalog.canonical(draft),
        )
    }

    @Test fun legacyDnsKeysFillAnEmptyAddressAndGo() {
        val draft = RoutingDraft.open(JSONObject(profile), normalizeStub).compose()
        assertFalse(draft.has("RemoteDns")); assertFalse(draft.has("DomesticDns"))
        assertEquals("An empty address takes the legacy one", "9.9.9.9", draft.string("RemoteDNSIP"))
        assertEquals("A set address stays", "77.88.8.8", draft.string("DomesticDNSIP"))
        // Cleared here, the legacy address does not come back on Save.
        val opened = RoutingDraft.open(JSONObject(profile), normalizeStub)
        val cleared = opened.dnsRow(0) { it.copy(ip = "") }.compose(strict = true)
        assertEquals("", cleared.string("RemoteDNSIP")); assertFalse(cleared.has("RemoteDns"))
    }

    @Test fun keysTheEditorDoesNotKnowStay() {
        val saved = RoutingDraft.open(JSONObject(profile), normalizeStub).add(PathAction.Proxy, "domain:example.org", false).flag("GlobalProxy", false)
            .set("DomainStrategy", "IPOnDemand").shift(PathAction.Proxy, -1).compose(strict = true)
        assertEquals(
            Catalog.canonical(JSONObject(profile).getJSONObject("ProviderNote")),
            Catalog.canonical(saved.getJSONObject("ProviderNote")),
        )
        assertEquals("https://dns.example/dns-query", saved.string("RemoteDNSDomain"))
        assertEquals("a", saved.getJSONArray("ManagedSources").getJSONObject(0).string("id"))
        // Survives the trip through the saved state too.
        val again = RoutingDraft.decode(RoutingDraft.open(JSONObject(profile), normalizeStub).encode(), normalizeStub).compose()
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
        val draft = RoutingDraft.open(original, normalizeStub).add(PathAction.Direct, "domain:new.ru", false).remove(PathAction.Block, "geosite:category-ads")
            .add(PathAction.Proxy, "10.0.0.0/8", true).flag("GlobalProxy", false).dnsRow(0) { it.copy(type = "DoU") }.flag("FakeDNS", true)
            .dnsScope(1, true).dnsSites(1, listOf("domain:ru"))
        val now = draft.hosts(draft.hosts + ("printer.lan" to "192.168.1.3")).compose(strict = true)
        assertEquals(Catalog.canonical(earlier), Catalog.canonical(now))
        assertEquals(listOf("domain:ru", "domain:example.ru", "domain:new.ru"), now.strings("DirectSites"))
    }

    @Test fun hostsAreCheckedOnSaveOnly() {
        val draft = RoutingDraft.open(JSONObject(profile), normalizeStub)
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
        val draft = RoutingDraft.open(JSONObject(profile), normalizeStub)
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
        assertEquals(listOf("domain:ru", "domain:example.ru", "geoip:ru"), RoutingDraft.open(JSONObject(profile), normalizeStub).compose().let { RoutingDraft.load(it, domain = normalizeStub) }.rules(PathAction.Direct))
    }

    @Test fun groupOrderMovesAndFallsBackToTheDecodersDefault() {
        val draft = RoutingDraft.open(JSONObject(profile), normalizeStub)
        assertEquals(listOf(PathAction.Block, PathAction.Direct, PathAction.Proxy), draft.order)
        assertEquals("proxy-block-direct", draft.shift(PathAction.Proxy, -1).shift(PathAction.Proxy, -1).string("RouteOrder"))
        assertSame(draft, draft.shift(PathAction.Block, -1))
        assertSame(draft, draft.shift(PathAction.Proxy, 1))
        for (order in listOf("", "block-block-proxy", "block-direct", "first-second-third"))
            assertEquals(listOf(PathAction.Block, PathAction.Proxy, PathAction.Direct), draft.set("RouteOrder", order).order)
        assertEquals("proxy-block-direct", draft.set("RouteOrder", "x").shift(PathAction.Proxy, -1).string("RouteOrder"))
    }

    @Test fun editAsTextRoundTrips() {
        val draft = RoutingDraft.open(JSONObject(profile), normalizeStub)
        val sites = draft.text(PathAction.Direct, false); val networks = draft.text(PathAction.Direct, true)
        val same = draft.text(PathAction.Direct, sites, networks)
        assertEquals(Catalog.canonical(draft.compose()), Catalog.canonical(same.compose()))
        val typed = draft.text(PathAction.Proxy, "  geosite:youtube\n\nfull:a.example  \n", " 10.0.0.0/8 ")
        assertEquals(listOf("geosite:youtube", "full:a.example"), typed.list("ProxySites"))
        assertEquals(listOf("10.0.0.0/8"), typed.list("ProxyIp"))
        assertEquals("geosite:youtube\nfull:a.example", typed.text(PathAction.Proxy, false))
    }

    @Test fun aResolversSitesComeBackWhenTurnedOnAgain() {
        val on = RoutingDraft.open(JSONObject(profile), normalizeStub).dnsScope(1, true).dnsSites(1, listOf("domain:ru", "geosite:x"))
        val off = on.dnsScope(1, false)
        assertFalse(off.compose().has("DomesticDNSDomains"))
        assertEquals(listOf("domain:ru", "geosite:x"), RoutingDraft.decode(off.encode(), normalizeStub).dnsScope(1, true).dnsRows[1].domains)
        assertEquals(emptyList<String>(), RoutingDraft.open(JSONObject(profile), normalizeStub).dnsScope(1, true).compose().strings("DomesticDNSDomains"))
        // An undo reload carries stashed sites through Rust matchPending.
        val matchDomain: (String, JSONObject) -> JSONObject = { op, payload ->
            if (payload.getString("op") == "matchPending") {
                assertEquals(2, payload.getJSONArray("previous").length())
                assertEquals(2, payload.getJSONArray("next").length())
                obj("schemaVersion" to 1, "matches" to JSONArray(listOf(0, 1)))
            } else normalizeStub(op, payload)
        }
        assertEquals(listOf("domain:ru", "geosite:x"), RoutingDraft.load(off.compose(), off, matchDomain).dnsScope(1, true).dnsRows[1].domains)
    }

    @Test fun resolversAreAddedMovedAndRemoved() {
        val draft = RoutingDraft.open(JSONObject(profile), normalizeStub)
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
        val draft = RoutingDraft.open(lists, normalizeStub)
        assertEquals("The second answers them, as the decoder reads it", listOf("a", "b"), draft.dnsRows[1].lists)
        assertEquals(Catalog.canonical(RoutingDraft.open(lists, normalizeStub).compose()), Catalog.canonical(draft.dnsRow(0) { it }.compose()))
        assertFalse(draft.compose().has("DomesticDNSDomains"))
        val plain = RoutingDraft.open(JSONObject(profile), normalizeStub)
        assertTrue(plain.dnsRows[1].general)
        val added = plain.addSource("https://lists.example/c.txt", "dns")!!
        assertEquals(emptyList<String>(), added.dnsRows[1].domains)
        assertEquals(1, added.dnsRows[1].lists.size)
        val saved = added.dnsRow(0) { it.copy(ip = "192.0.2.1") }.compose(strict = true)
        assertFalse(saved.has("DnsLookups")); assertFalse(saved.has("DomesticDNSDomains"))
        assertTrue(RoutingDraft.load(saved, domain = normalizeStub).sources(emptyList()).dnsRows[1].general)
        val three = draft.addDnsRow()!!.dnsScope(2, true).moveDnsList("b", 2)
        assertEquals(listOf(listOf("a"), listOf("b")), three.dnsRows.drop(1).map(DnsRow::lists))
        val resolvers = three.compose().getJSONObject("DnsLookups").getJSONArray("Resolvers")
        assertEquals(listOf("b"), resolvers.getJSONObject(2).strings("Lists"))
        assertSame("Not onto a resolver for every other site", three, three.moveDnsList("a", 0))
        assertEquals(listOf(listOf("a"), emptyList()), three.sources(three.sources.take(1)).dnsRows.drop(1).map(DnsRow::lists))
    }

    @Test fun systemDnsNamesAreCheckedOnSave() {
        val draft = RoutingDraft.open(JSONObject(profile), normalizeStub)
        assertEquals(DnsProblem.NoSystemName, draft.system(emptyList()).dnsProblem())
        assertEquals(DnsProblem.BadName("a.*.lan"), draft.system(listOf("*.internal.lan", "a.*.lan")).dnsProblem())
        assertEquals("Twice, ignoring case and a final dot", DnsProblem.BadName("NAS.lan."), draft.system(listOf("nas.lan", "NAS.lan.")).dnsProblem())
        assertEquals(DnsProblem.TooManySystemNames, draft.system((0..DnsLookups.MAX_SYSTEM_NAMES).map { "n$it.lan" }).dnsProblem())
        val saved = draft.system(listOf(" *.internal.lan ", "nas.home.arpa")).compose(strict = true)
        assertEquals(listOf("*.internal.lan", "nas.home.arpa"), saved.getJSONObject("DnsLookups").strings("SystemDomains"))
        assertFalse(RoutingDraft.load(saved, domain = normalizeStub).system(null).compose().has("DnsLookups"))
        assertEquals(listOf("nas.home.arpa"), RoutingDraft.decode(draft.system(listOf("nas.home.arpa")).encode(), normalizeStub).dns.system)
    }

    @Test fun rejectBlankResolversAndNewMalformedFixedNames() {
        val draft = RoutingDraft.open(JSONObject(profile), normalizeStub)
        for (row in listOf(DnsRow("DoU"), DnsRow("DoH", ip = "127.0.0.1"))) {
            assertThrows(AppFailure::class.java) { draft.dnsRow(1) { row }.compose(strict = true) }
        }
        assertThrows(AppFailure::class.java) { draft.hosts(listOf("a..lan" to "127.0.0.1")).compose(strict = true) }
        val original = JSONObject(profile).put("DnsHosts", obj("bad!name" to "127.0.0.1"))
        assertTrue(RoutingDraft.open(original, normalizeStub).compose(strict = true).getJSONObject("DnsHosts").has("bad!name"))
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
        val draft = RoutingDraft.open(base, normalizeStub)
            .dnsRow(1) { it.copy(pending = "first.lan") }
            .dnsRow(2) { it.copy(pending = "second.lan") }
        val moved = draft.moveDnsRow(2, -1)
        assertEquals(listOf("", "second.lan", "first.lan"), moved.dnsRows.map(DnsRow::pending))

        // Reload via matchPending: Rust returns [0, 2, 1] matching identical endpoints by their lists.
        var capturedPayload: JSONObject? = null
        val matchDomain: (String, JSONObject) -> JSONObject = { op, payload ->
            assertEquals("routingDraft", op)
            if (payload.getString("op") == "matchPending") {
                capturedPayload = payload
                obj("schemaVersion" to 1, "matches" to JSONArray(listOf(0, 2, 1)))
            } else normalizeStub(op, payload)
        }
        val reloaded = RoutingDraft.load(draft.compose(), moved, matchDomain)
        assertEquals(listOf("", "first.lan", "second.lan"), reloaded.dnsRows.map(DnsRow::pending))
        assertEquals(listOf("l2", "l3"), capturedPayload!!.getJSONArray("previous").getJSONObject(1).strings("lists"))
        assertEquals(listOf("l1"), capturedPayload.getJSONArray("next").getJSONObject(1).strings("lists"))

        // Undo restoring a removed identical endpoint returns [0, null, 1]: pending text is not cloned.
        val removed = draft.removeDnsRow(1)
        val noCloneDomain: (String, JSONObject) -> JSONObject = { op, payload ->
            if (payload.getString("op") == "matchPending") {
                obj("schemaVersion" to 1, "matches" to JSONArray(listOf(0, JSONObject.NULL, 1)))
            } else normalizeStub(op, payload)
        }
        val restored = RoutingDraft.load(draft.compose(), removed, noCloneDomain)
        assertEquals(listOf("", "", "second.lan"), restored.dnsRows.map(DnsRow::pending))
    }

    @Test fun unrelatedUndoPreservesPendingInputAndImportedKeys() {
        val edited = RoutingDraft.open(null, normalizeStub).dnsScope(1, true).dnsRow(1) { it.copy(pending = "private.lan") }
            .hosts(listOf("a..lan" to "127.0.0.1"))
        val matchDomain: (String, JSONObject) -> JSONObject = { op, payload ->
            if (payload.getString("op") == "matchPending") obj("schemaVersion" to 1, "matches" to JSONArray(listOf(0, 1)))
            else normalizeStub(op, payload)
        }
        val loaded = RoutingDraft.load(edited.compose(), edited, matchDomain)
        assertEquals("private.lan", loaded.dnsRows[1].pending)
        assertThrows(AppFailure::class.java) { loaded.compose(strict = true) }
    }

    @Test fun wildcardHostsAreNamesAndExactOnesStayDistinct() {
        val draft = RoutingDraft.open(JSONObject(profile), normalizeStub)
        val hosts = draft.hosts(listOf("*.internal.lan" to "192.0.2.11", "db.internal.lan" to "192.0.2.10", "*.dev.internal.lan" to "192.0.2.12")).compose(strict = true)
        assertEquals(setOf("*.internal.lan", "db.internal.lan", "*.dev.internal.lan"), hosts.getJSONObject("DnsHosts").keys().asSequence().toSet())
        for (rows in listOf(listOf("a.*.lan" to "192.0.2.1"), listOf("*.lan" to "192.0.2.1", "*.LAN." to "192.0.2.2"), listOf("nas.lan" to "192.0.2.1", "nas.lan." to "192.0.2.2")))
            assertThrows(AppFailure::class.java) { draft.hosts(rows).compose(strict = true) }
    }

    @Test fun flagsReadAsTheDecoderReadsThem() {
        val draft = RoutingDraft.open(JSONObject("""{"FakeDns": true, "GlobalProxy": false}"""), normalizeStub)
        assertTrue("The legacy key counts", draft.flag("FakeDNS"))
        assertFalse(draft.flag("GlobalProxy"))
        assertFalse(draft.proxyFallback)
        assertTrue("Missing: the decoder's default", draft.flag("UseChunkFiles"))
        val off = draft.flag("FakeDNS", false).compose()
        assertEquals("false", off.string("FakeDNS")); assertFalse("Both keys would be refused", off.has("FakeDns"))
    }

    @Test fun downloadedListsStopAtTheLimit() {
        var draft = RoutingDraft.open(null, normalizeStub)
        repeat(RoutingDraft.MAX_SOURCES) { draft = draft.addSource("https://lists.example/$it.txt", "proxy")!! }
        assertNull(draft.addSource("https://lists.example/more.txt", "proxy"))
        assertEquals("subdomains", draft.sources.first().string("matchMode"))
    }

    @Test fun describeAndUndoForwardPayloadsAndDecodeAllChangeKinds() {
        val before = RoutingDraft.open(JSONObject(profile), normalizeStub).compose()
        val after = RoutingDraft.load(before, domain = normalizeStub)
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
        val before = RoutingDraft.open(base, normalizeStub).compose()
        val draft = RoutingDraft.load(before, domain = normalizeStub)

        assertSame(draft, draft.shiftSource(0, -1))
        assertSame(draft, draft.shiftSource(2, 1))
        assertSame(draft, draft.shiftSource(1, 0))
        assertSame(draft, draft.shiftSource(-1, 1))
        assertSame(draft, draft.shiftSource(3, -1))

        val reordered = draft.shiftSource(2, -1).shiftSource(0, 1)
        assertEquals(listOf("c", "a", "b"), reordered.sources.map { it.string("id") })
        assertNotEquals(Catalog.canonical(before), Catalog.canonical(reordered.compose()))
    }
}
