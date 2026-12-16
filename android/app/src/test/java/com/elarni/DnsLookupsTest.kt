package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** Rust-backed DNS bridge and replay tests (`DnsDomain` + `dns_android_replay.json`, 100% JNI-free). */
class DnsLookupsTest {
    private val replay = DnsReplayFixture.domain

    private fun legacy(more: String = "") = JSONObject("""{"RemoteDNSType": "DoH", "RemoteDNSDomain": "https://resolver.example/dns-query", "RemoteDNSIP": "192.0.2.53",
        "DomesticDNSType": "DoU", "DomesticDNSDomain": "", "DomesticDNSIP": "198.51.100.53"${if (more.isEmpty()) "" else ", $more"}}""")
    private fun dnsList(id: String) = """{"id": "$id", "url": "https://lists.example/$id.txt", "destination": "dns", "matchMode": "subdomains"}"""
    private fun listed(rows: String, more: String = "") = legacy(""""DomesticDNSDomains": [], "DnsLookups": {"Version": 1, "Resolvers": $rows}${if (more.isEmpty()) "" else ", $more"}""")

    /** [profile] after Rust `dnsDraft` reads it, [edit] mutates it, and Rust `dnsCompose` + `applyDnsPatch` writes it. */
    private fun roundTrip(profile: JSONObject, edit: (DnsLookupsDraft, List<DnsRow>) -> DnsLookupsDraft = { draft, _ -> draft }): JSONObject {
        val copy = profile.copy()
        val drafted = DnsDomain.dnsDraft(copy, domain = replay)
        val edited = edit(drafted.toDraft(), drafted.placedRows)
        val composed = DnsDomain.dnsCompose(
            original = copy,
            rows = edited.rows,
            system = edited.system,
            domesticDomainsAbsent = edited.domesticDomainsAbsent,
            implicitOwnerId = edited.implicitOwnerId,
            unsupported = edited.unsupported,
            managedListIds = DnsDomain.listIds(copy),
            domain = replay,
        )
        assertTrue("Expected ok=true, got issues=${composed.issues}", composed.ok)
        DnsDomain.applyDnsPatch(copy, composed.set, composed.remove)
        return copy
    }
    private fun assertSame(expected: JSONObject, actual: JSONObject) = assertEquals("Expected $expected\nGot $actual", Catalog.canonical(expected), Catalog.canonical(actual))
    private fun resolvers(saved: JSONObject) = saved.getJSONObject("DnsLookups").getJSONArray("Resolvers")

    @Test fun aLegacyProfileWithoutDomesticDomainsSavesAsItCame() {
        val profile = legacy()
        assertEquals(listOf(true, true), DnsDomain.dnsDraft(profile, domain = replay).rows.map(DnsRow::general))
        assertSame(profile, roundTrip(profile))
    }

    @Test fun aLegacyProfileWithDomesticDomainsSavesAsItCame() {
        for (domains in listOf("[]", """["domain:example.cn"]""")) {
            val profile = legacy(""""DomesticDNSDomains": $domains""")
            assertEquals(JSONArray(domains).strings(), DnsDomain.dnsDraft(profile, domain = replay).rows[1].domains)
            assertSame(profile, roundTrip(profile))
        }
    }

    @Test fun legacyDnsListsWithoutDomesticDomainsStayImplicit() {
        val profile = legacy(""""ManagedSources": [${dnsList("a")}, ${dnsList("b")}]""")
        val read = DnsDomain.dnsDraft(profile, domain = replay)
        assertTrue("Stored as it came: for every name", read.rows[1].general)
        val second = read.placedRows[1]
        assertEquals(emptyList<String>(), second.domains)
        assertEquals(listOf("a", "b"), second.lists)
        assertSame(profile, roundTrip(profile))
        // Without the lists, it answers every name again.
        val withoutLists = DnsDomain.dnsCompose(
            original = profile,
            rows = read.rows,
            domesticDomainsAbsent = read.domesticDomainsAbsent,
            implicitOwnerId = read.implicitOwnerId,
            managedListIds = emptyList(),
            domain = replay,
        )
        assertTrue(withoutLists.placedRows[1].general)
        // With sites of its own too, both stay.
        val both = legacy(""""DomesticDNSDomains": ["full:example.cn"], "ManagedSources": [${dnsList("a")}]""")
        assertEquals(listOf("a"), DnsDomain.dnsDraft(both, domain = replay).placedRows[1].lists)
        assertSame(both, roundTrip(both))
        // An explicit empty list stays explicit.
        val empty = legacy(""""DomesticDNSDomains": [], "ManagedSources": [${dnsList("a")}]""")
        assertFalse(DnsDomain.dnsDraft(empty, domain = replay).domesticDomainsAbsent)
        assertSame(empty, roundTrip(empty))
    }

    @Test fun theAddressAliasesAreReadAndStrippedOnCompose() {
        val profile = legacy().apply { remove("RemoteDNSIP"); remove("DomesticDNSIP"); put("RemoteDNSIp", "192.0.2.9"); put("DomesticDns", "192.0.2.8") }
        assertEquals(listOf("192.0.2.9", "192.0.2.8"), DnsDomain.dnsDraft(profile, domain = replay).rows.map(DnsRow::ip))
        val saved = roundTrip(profile)
        assertEquals("192.0.2.9", saved.string("RemoteDNSIP"))
        assertEquals("192.0.2.8", saved.string("DomesticDNSIP"))
        assertFalse(saved.has("RemoteDNSIp"))
        assertFalse(saved.has("DomesticDns"))
    }

    @Test fun anImplicitSecondResolverKeepsItsListsWhenAThirdIsAdded() {
        val profile = legacy(""""ManagedSources": [${dnsList("a")}]""")
        val saved = roundTrip(profile) { draft, placed -> draft.copy(rows = placed + DnsRow(id = "r2", type = "DoU", ip = "203.0.113.53")) }
        assertSame(JSONObject("""{"Type": "DoU", "IP": "198.51.100.53", "Domains": [], "Lists": ["a"]}"""), resolvers(saved).getJSONObject(1))
    }

    @Test fun aThirdResolverWritesDnsLookupsAndAPairForOlderReaders() {
        val saved = roundTrip(legacy(""""DomesticDNSDomains": ["domain:example.cn"]""")) { draft, _ ->
            draft.copy(rows = draft.rows + DnsRow(id = "r2", type = "DoU", ip = "203.0.113.53", domains = listOf("full:corp.example")))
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
        val saved = roundTrip(legacy()) { draft, _ -> draft.copy(system = listOf("*.internal.lan", "nas.home.arpa")) }
        assertEquals(listOf("*.internal.lan", "nas.home.arpa"), saved.getJSONObject("DnsLookups").strings("SystemDomains"))
        assertEquals(2, resolvers(saved).length())
    }

    @Test fun dnsLookupsGoBackToRemoteAndDomesticOnceTheySayAllOfIt() {
        val profile = legacy(""""DomesticDNSDomains": [], "DnsLookups": {"Version": 1, "SystemDomains": ["corp.example"],
            "Resolvers": [{"Type": "DoU", "IP": "192.0.2.1"}, {"Type": "DoU", "IP": "192.0.2.2"}]}""")
        val saved = roundTrip(profile) { draft, _ -> draft.copy(system = null) }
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
        val rows = DnsDomain.dnsDraft(listed("""[{"Type": "DoU", "IP": "192.0.2.1"}, {"Type": "DoU", "IP": "192.0.2.2", "Domains": [], "Lists": ["b"]},
            {"Type": "DoU", "IP": "192.0.2.3", "Domains": []}]""", """"ManagedSources": [${dnsList("a")}, ${dnsList("b")}]"""), domain = replay).placedRows
        assertEquals(listOf("b", "a"), rows[1].lists)
        assertEquals(emptyList<String>(), rows[2].lists)
    }

    @Test fun aMovedResolverKeepsItsLists() {
        val saved = roundTrip(listed("""[{"Type": "DoU", "IP": "192.0.2.1"}, {"Type": "DoU", "IP": "192.0.2.2", "Domains": []},
            {"Type": "DoU", "IP": "192.0.2.3", "Domains": [], "Lists": ["a"]}]""", """"ManagedSources": [${dnsList("a")}]""")) { draft, _ ->
            draft.copy(rows = draft.rows.toMutableList().apply { add(1, removeAt(2)) })
        }
        assertSame(JSONObject("""{"Type": "DoU", "IP": "192.0.2.3", "Domains": [], "Lists": ["a"]}"""), resolvers(saved).getJSONObject(1))
        assertFalse(resolvers(saved).getJSONObject(2).has("Lists"))
    }

    @Test fun listsGoneNamedTwiceOrOnAGeneralResolverAreDropped() {
        val rows = DnsDomain.dnsDraft(listed("""[{"Type": "DoU", "IP": "192.0.2.1", "Lists": ["a"]},
            {"Type": "DoU", "IP": "192.0.2.2", "Domains": [], "Lists": ["gone", "a", "a"]},
            {"Type": "DoU", "IP": "192.0.2.3", "Domains": [], "Lists": ["a"]}]""", """"ManagedSources": [${dnsList("a")}]"""), domain = replay).placedRows
        assertEquals(listOf(emptyList(), listOf("a"), emptyList<String>()), rows.map(DnsRow::lists))
    }

    @Test fun anUnknownVersionReadsFallbackRowsAndRefusesOverwrite() {
        val profile = legacy(""""DnsLookups": {"Version": 2, "Resolvers": [{"Type": "DoU", "IP": "192.0.2.1"}]}""")
        val drafted = DnsDomain.dnsDraft(profile, domain = replay)
        assertTrue(drafted.unsupported)
        assertEquals(listOf("192.0.2.53", "198.51.100.53"), drafted.rows.map(DnsRow::ip))
        val composed = DnsDomain.dnsCompose(
            original = profile,
            rows = drafted.rows,
            domesticDomainsAbsent = drafted.domesticDomainsAbsent,
            unsupported = drafted.unsupported,
            managedListIds = emptyList(),
            previewPatch = true,
            domain = replay,
        )
        assertFalse(composed.ok)
        assertEquals(listOf("unsupportedDnsLookups"), composed.issues.map(DnsIssue::code))
        assertEquals(0, composed.set.length())
        assertTrue(composed.remove.isEmpty())
        assertNull(composed.previewSet)
        assertNull(composed.previewRemove)
    }

    @Test fun aDoUUrlStaysOutOfTheList() {
        val saved = roundTrip(listed("""[{"Type": "DoU", "IP": "192.0.2.1"}]""")) { draft, _ ->
            draft.copy(rows = listOf(draft.rows[0].copy(url = "https://typed.example/dns-query")))
        }
        assertSame(JSONObject("""{"Type": "DoU", "IP": "192.0.2.1"}"""), resolvers(saved).getJSONObject(0))
    }

    @Test fun systemNamesAcceptValidNamesWildcardsAndDeduplicate() {
        val profile = legacy()
        val rows = DnsDomain.dnsDraft(profile, domain = replay).rows
        val composed = DnsDomain.dnsCompose(
            original = profile,
            rows = rows,
            system = listOf(
                "Git.Internal.LAN.", "git.internal.lan",
                "*.internal.lan", "*.INTERNAL.LAN.",
                "*.Dev.Internal.Lan.",
                "_srv.example",
                "пример.рф", "xn--e1afmkfd.xn--p1ai",
            ),
            domesticDomainsAbsent = true,
            managedListIds = emptyList(),
            deduplicateSystem = true,
            domain = replay,
        )
        assertTrue("Expected ok=true, got ${composed.issues}", composed.ok)
        assertEquals(
            listOf("Git.Internal.LAN.", "*.internal.lan", "*.Dev.Internal.Lan.", "_srv.example", "пример.рф"),
            composed.normalizedSystem,
        )
    }

    @Test fun systemNamesRefuseWhatIsNoName() {
        val profile = legacy()
        val rows = DnsDomain.dnsDraft(profile, domain = replay).rows
        val invalid = listOf("", "*", "*.", "**.lan", "a.*.lan", "internal.*", "*internal.lan", "192.0.2.1", "::1", "2001:db8::1",
            "a..lan", "-a.lan", "a-.lan", "a b.lan", "host:53", "a/b", "123.456", "bad!.lan", "tab\tname")
        val composed = DnsDomain.dnsCompose(
            original = profile,
            rows = rows,
            system = invalid,
            domesticDomainsAbsent = true,
            managedListIds = emptyList(),
            domain = replay,
        )
        assertFalse(composed.ok)
        assertEquals(invalid.size, composed.issues.size)
        invalid.forEachIndexed { index, name ->
            assertEquals("invalidSystemName", composed.issues[index].code)
            assertEquals(index, composed.issues[index].rowIndex)
            assertEquals(name.trim(), composed.issues[index].value)
        }
    }

    @Test fun hostsKeepImportedLegacyNamesAndCheckNewOnes() {
        val profile = legacy()
        val rows = DnsDomain.dnsDraft(profile, domain = replay).rows
        val imported = listOf("Domain:Corp.Example", "Router.LAN", "bad!name", "*.Internal.lan", "nas.lan.")
        val accepted = DnsDomain.dnsCompose(
            original = profile,
            rows = rows,
            hosts = listOf(
                " Domain:Corp.Example " to "192.0.2.1",
                "Router.LAN" to "192.0.2.2",
                "bad!name" to "192.0.2.3",
                "*.Internal.lan" to "192.0.2.4",
                "nas.lan." to "192.0.2.5",
            ),
            importedHosts = imported,
            domesticDomainsAbsent = true,
            managedListIds = emptyList(),
            domain = replay,
        )
        assertTrue("Expected imported hosts accepted, got ${accepted.issues}", accepted.ok)
        val bad = listOf("", "  ", "a.*.lan", "*.", "a..lan.")
        val rejected = DnsDomain.dnsCompose(
            original = profile,
            rows = rows,
            hosts = bad.map { it to "192.0.2.1" },
            importedHosts = bad.map(String::trim),
            domesticDomainsAbsent = true,
            managedListIds = emptyList(),
            domain = replay,
        )
        assertFalse(rejected.ok)
        assertEquals(bad.size, rejected.issues.count { it.code == "invalidHostName" })
        val freshBad = DnsDomain.dnsCompose(
            original = profile,
            rows = rows,
            hosts = listOf("bad!name" to "192.0.2.1"),
            importedHosts = emptyList(),
            domesticDomainsAbsent = true,
            managedListIds = emptyList(),
            domain = replay,
        )
        assertFalse(freshBad.ok)
        assertEquals(listOf("invalidHostName"), freshBad.issues.map(DnsIssue::code))
    }

    @Test fun bridgeStrictlyValidatesSchemaVersionAndPayloadShape() {
        val profile = legacy()
        for (bad in listOf(
            JSONObject("""{"schemaVersion": 2}"""),
            JSONObject("""{"schemaVersion": "1"}"""),
            JSONObject("""{}"""),
            JSONObject("""{"schemaVersion": 1, "rows": "not-array"}"""),
        )) {
            assertEquals("invalid_input", assertThrows(AppFailure::class.java) {
                DnsDomain.dnsDraft(profile, domain = { _, _ -> bad })
            }.code)
            assertEquals("invalid_input", assertThrows(AppFailure::class.java) {
                DnsDomain.dnsCompose(original = profile, rows = listOf(DnsRow(id = "r0", type = "DoU", ip = "1.1.1.1")), domain = { _, _ -> bad })
            }.code)
        }
    }

    @Test fun applyDnsPatchDeepCopiesValuesAndPreservesUnrelatedKeys() {
        val target = JSONObject("""{"Name": "Keep", "RemoteDns": "1.1.1.1", "ProviderNote": {"from": "sub"}}""")
        val set = JSONObject("""{"RemoteDNSIP": "9.9.9.9", "DnsLookups": {"Version": 1, "Resolvers": [{"Type": "DoU", "IP": "9.9.9.9"}]}}""")
        DnsDomain.applyDnsPatch(target, set, listOf("RemoteDns"))
        assertFalse(target.has("RemoteDns"))
        assertEquals("Keep", target.string("Name"))
        assertEquals("9.9.9.9", target.string("RemoteDNSIP"))
        // Mutating target's nested object must never alias the patch's JSONObject.
        target.getJSONObject("DnsLookups").put("Version", 99)
        assertEquals(1, set.getJSONObject("DnsLookups").getInt("Version"))
    }
}
