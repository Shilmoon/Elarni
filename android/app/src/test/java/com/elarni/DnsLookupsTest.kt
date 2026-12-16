package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** The DNS tab's model, as test/routing_dns_lookups_test.dart checks the desktop's. */
class DnsLookupsTest {
    private fun legacy(more: String = "") = JSONObject("""{"RemoteDNSType": "DoH", "RemoteDNSDomain": "https://resolver.example/dns-query", "RemoteDNSIP": "192.0.2.53",
        "DomesticDNSType": "DoU", "DomesticDNSDomain": "", "DomesticDNSIP": "198.51.100.53"${if (more.isEmpty()) "" else ", $more"}}""")
    private fun dnsList(id: String) = """{"id": "$id", "url": "https://lists.example/$id.txt", "destination": "dns", "matchMode": "subdomains"}"""
    private fun listed(rows: String, more: String = "") = legacy(""""DomesticDNSDomains": [], "DnsLookups": {"Version": 1, "Resolvers": $rows}${if (more.isEmpty()) "" else ", $more"}""")

    /** [profile] after the editor reads it, [edit]s the rows and saves. */
    private fun roundTrip(profile: JSONObject, edit: (DnsLookupsDraft) -> DnsLookupsDraft = { it }): JSONObject {
        val copy = profile.copy()
        DnsLookups.write(copy, edit(DnsLookups.read(copy)))
        return copy
    }
    private fun assertSame(expected: JSONObject, actual: JSONObject) = assertEquals("Expected $expected\nGot $actual", Catalog.canonical(expected), Catalog.canonical(actual))
    private fun resolvers(saved: JSONObject) = saved.getJSONObject("DnsLookups").getJSONArray("Resolvers")

    @Test fun aLegacyProfileWithoutDomesticDomainsSavesAsItCame() {
        val profile = legacy()
        assertEquals(listOf(true, true), DnsLookups.read(profile).rows.map(DnsRow::general))
        assertSame(profile, roundTrip(profile))
    }

    @Test fun aLegacyProfileWithDomesticDomainsSavesAsItCame() {
        for (domains in listOf("[]", """["domain:example.cn"]""")) {
            val profile = legacy(""""DomesticDNSDomains": $domains""")
            assertEquals(JSONArray(domains).strings(), DnsLookups.read(profile).rows[1].domains)
            assertSame(profile, roundTrip(profile))
        }
    }

    @Test fun legacyDnsListsWithoutDomesticDomainsStayImplicit() {
        val profile = legacy(""""ManagedSources": [${dnsList("a")}, ${dnsList("b")}]""")
        val read = DnsLookups.read(profile)
        assertTrue("Stored as it came: for every name", read.rows[1].general)
        val second = DnsLookups.place(read, listOf("a", "b"))[1]
        assertEquals(emptyList<String>(), second.domains)
        assertEquals(listOf("a", "b"), second.lists)
        assertSame(profile, roundTrip(profile))
        // Without the lists, it answers every name again.
        assertTrue(DnsLookups.place(read, emptyList())[1].general)
        // With sites of its own too, both stay.
        val both = legacy(""""DomesticDNSDomains": ["full:example.cn"], "ManagedSources": [${dnsList("a")}]""")
        assertEquals(listOf("a"), DnsLookups.read(both).rows[1].lists)
        assertSame(both, roundTrip(both))
        // An explicit empty list stays explicit.
        val empty = legacy(""""DomesticDNSDomains": [], "ManagedSources": [${dnsList("a")}]""")
        assertFalse(DnsLookups.read(empty).domesticDomainsAbsent)
        assertSame(empty, roundTrip(empty))
    }

    @Test fun theAddressAliasesAreRead() {
        val profile = legacy().apply { remove("RemoteDNSIP"); remove("DomesticDNSIP"); put("RemoteDNSIp", "192.0.2.9"); put("DomesticDns", "192.0.2.8") }
        assertEquals(listOf("192.0.2.9", "192.0.2.8"), DnsLookups.read(profile).rows.map(DnsRow::ip))
    }

    @Test fun anImplicitSecondResolverKeepsItsListsWhenAThirdIsAdded() {
        val profile = legacy(""""ManagedSources": [${dnsList("a")}]""")
        val saved = roundTrip(profile) { draft -> draft.copy(rows = DnsLookups.place(draft, listOf("a")) + DnsRow("DoU", ip = "203.0.113.53")) }
        assertSame(JSONObject("""{"Type": "DoU", "IP": "198.51.100.53", "Domains": [], "Lists": ["a"]}"""), resolvers(saved).getJSONObject(1))
    }

    @Test fun aThirdResolverWritesDnsLookupsAndAPairForOlderReaders() {
        val saved = roundTrip(legacy(""""DomesticDNSDomains": ["domain:example.cn"]""")) {
            it.copy(rows = it.rows + DnsRow("DoU", ip = "203.0.113.53", domains = listOf("full:corp.example")))
        }
        assertSame(JSONObject("""{"Version": 1, "Resolvers": [
            {"Type": "DoH", "Url": "https://resolver.example/dns-query", "IP": "192.0.2.53"},
            {"Type": "DoU", "IP": "198.51.100.53", "Domains": ["domain:example.cn"]},
            {"Type": "DoU", "IP": "203.0.113.53", "Domains": ["full:corp.example"]}]}"""), saved.getJSONObject("DnsLookups"))
        assertEquals("https://resolver.example/dns-query", saved.string("RemoteDNSDomain"))
        assertEquals("198.51.100.53", saved.string("DomesticDNSIP"))
        assertEquals(0, saved.getJSONArray("DomesticDNSDomains").length())
    }

    @Test fun systemDnsWritesDnsLookupsEvenForTwoResolvers() {
        val saved = roundTrip(legacy()) { it.copy(system = listOf("*.internal.lan", "nas.home.arpa")) }
        assertEquals(listOf("*.internal.lan", "nas.home.arpa"), saved.getJSONObject("DnsLookups").strings("SystemDomains"))
        assertEquals(2, resolvers(saved).length())
    }

    @Test fun dnsLookupsGoBackToRemoteAndDomesticOnceTheySayAllOfIt() {
        val profile = legacy(""""DomesticDNSDomains": [], "DnsLookups": {"Version": 1, "SystemDomains": ["corp.example"],
            "Resolvers": [{"Type": "DoU", "IP": "192.0.2.1"}, {"Type": "DoU", "IP": "192.0.2.2"}]}""")
        val saved = roundTrip(profile) { it.copy(system = null) }
        assertFalse(saved.has("DnsLookups")); assertFalse(saved.has("DomesticDNSDomains"))
        assertEquals(listOf("192.0.2.1", "192.0.2.2"), listOf(saved.string("RemoteDNSIP"), saved.string("DomesticDNSIP")))
    }

    @Test fun aSingleGeneralResolverStaysAList() {
        val saved = roundTrip(listed("""[{"Type": "DoU", "IP": "192.0.2.1"}]"""))
        assertEquals(1, resolvers(saved).length())
        assertEquals("192.0.2.1", saved.string("RemoteDNSIP")); assertEquals("192.0.2.1", saved.string("DomesticDNSIP"))
    }

    @Test fun aScopedResolverFirstLeavesRemoteToTheGeneralOne() {
        val saved = roundTrip(listed("""[{"Type": "DoU", "IP": "192.0.2.7", "Domains": ["full:corp.example"]}, {"Type": "DoU", "IP": "192.0.2.1"}]"""))
        assertEquals("192.0.2.1", saved.string("RemoteDNSIP")); assertEquals("192.0.2.1", saved.string("DomesticDNSIP"))
        assertEquals(listOf("full:corp.example"), resolvers(saved).getJSONObject(0).strings("Domains"))
    }

    @Test fun aListNobodyNamesGoesToTheFirstScopedResolver() {
        val rows = DnsLookups.read(listed("""[{"Type": "DoU", "IP": "192.0.2.1"}, {"Type": "DoU", "IP": "192.0.2.2", "Domains": [], "Lists": ["b"]},
            {"Type": "DoU", "IP": "192.0.2.3", "Domains": []}]""", """"ManagedSources": [${dnsList("a")}, ${dnsList("b")}]""")).rows
        assertEquals(listOf("b", "a"), rows[1].lists)
        assertEquals(emptyList<String>(), rows[2].lists)
    }

    @Test fun aMovedResolverKeepsItsLists() {
        val saved = roundTrip(listed("""[{"Type": "DoU", "IP": "192.0.2.1"}, {"Type": "DoU", "IP": "192.0.2.2", "Domains": []},
            {"Type": "DoU", "IP": "192.0.2.3", "Domains": [], "Lists": ["a"]}]""", """"ManagedSources": [${dnsList("a")}]""")) {
            it.copy(rows = it.rows.toMutableList().apply { add(1, removeAt(2)) })
        }
        assertSame(JSONObject("""{"Type": "DoU", "IP": "192.0.2.3", "Domains": [], "Lists": ["a"]}"""), resolvers(saved).getJSONObject(1))
        assertFalse(resolvers(saved).getJSONObject(2).has("Lists"))
    }

    @Test fun listsGoneNamedTwiceOrOnAGeneralResolverAreDropped() {
        val rows = DnsLookups.read(listed("""[{"Type": "DoU", "IP": "192.0.2.1", "Lists": ["a"]},
            {"Type": "DoU", "IP": "192.0.2.2", "Domains": [], "Lists": ["gone", "a", "a"]},
            {"Type": "DoU", "IP": "192.0.2.3", "Domains": [], "Lists": ["a"]}]""", """"ManagedSources": [${dnsList("a")}]""")).rows
        assertEquals(listOf(emptyList(), listOf("a"), emptyList<String>()), rows.map(DnsRow::lists))
    }

    @Test fun anUnknownVersionReadsAsRemoteAndDomestic() {
        val profile = legacy(""""DnsLookups": {"Version": 2, "Resolvers": [{"Type": "DoU", "IP": "192.0.2.1"}]}""")
        assertEquals(listOf("192.0.2.53", "198.51.100.53"), DnsLookups.read(profile).rows.map(DnsRow::ip))
    }

    @Test fun aDoUUrlStaysOutOfTheList() {
        val saved = roundTrip(listed("""[{"Type": "DoU", "IP": "192.0.2.1"}]""")) { it.copy(rows = listOf(it.rows[0].copy(url = "https://typed.example/dns-query"))) }
        assertSame(JSONObject("""{"Type": "DoU", "IP": "192.0.2.1"}"""), resolvers(saved).getJSONObject(0))
    }

    @Test fun nameKeyAcceptsNamesAndWildcards() {
        for ((text, key) in listOf("Git.Internal.LAN." to "git.internal.lan", "*.internal.lan" to "*.internal.lan", "*.Dev.Internal.Lan." to "*.dev.internal.lan",
                "_srv.example" to "_srv.example", "пример.рф" to "пример.рф"))
            assertEquals(text, key, DnsLookups.nameKey(text))
    }

    @Test fun nameKeyRefusesWhatIsNoName() {
        for (text in listOf("", "*", "*.", "**.lan", "a.*.lan", "internal.*", "*internal.lan", "192.0.2.1", "::1", "2001:db8::1", "a..lan", "-a.lan", "a-.lan",
                "a b.lan", "host:53", "a/b", "123.456", "bad!.lan", "tab\tname"))
            assertNull(text, DnsLookups.nameKey(text))
    }

    @Test fun hostKeyKeepsOlderNamesAndChecksNewOnes() {
        assertEquals("domain:corp.example", DnsLookups.hostKey(" Domain:Corp.Example "))
        assertEquals("router.lan", DnsLookups.hostKey("Router.LAN"))
        assertEquals("Older plain names stay as they were saved", "bad!name", DnsLookups.hostKey("bad!name"))
        assertEquals("*.internal.lan", DnsLookups.hostKey("*.Internal.lan"))
        assertEquals("nas.lan", DnsLookups.hostKey("nas.lan."))
        for (text in listOf("", "  ", "a.*.lan", "*.", "a..lan.")) assertNull(text, DnsLookups.hostKey(text))
    }
}
