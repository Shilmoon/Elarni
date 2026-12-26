package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** Rust-backed DNS bridge tests (`DnsDomain`). */
class DnsLookupsTest {
    private fun legacy() = JSONObject("""{"RemoteDNSType": "DoH", "RemoteDNSDomain": "https://resolver.example/dns-query", "RemoteDNSIP": "192.0.2.53",
        "DomesticDNSType": "DoU", "DomesticDNSDomain": "", "DomesticDNSIP": "198.51.100.53"}""")

    @Test fun aLegacyProfileWithItsOwnSitesAndAListSavesAsItCame() {
        val both = legacy().put("DomesticDNSDomains", JSONArray(listOf("full:example.cn"))).put("ManagedSources", JSONArray(listOf(
            obj("id" to "a", "url" to "https://lists.example/a.txt", "destination" to "dns", "matchMode" to "subdomains"))))
        // The rule lists, which a save always writes.
        for (key in listOf("DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp")) both.put(key, JSONArray())
        val draft = RoutingDraft.open(both)
        assertEquals(listOf("a"), draft.dnsRows[1].lists)
        assertEquals(Catalog.canonical(both), Catalog.canonical(draft.compose(strict = true)))
    }

    @Test fun systemNamesAcceptValidNamesWildcardsAndDeduplicate() {
        val profile = legacy()
        val rows = DnsDomain.dnsDraft(profile).rows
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
        )
        assertTrue("Expected ok=true, got ${composed.issues}", composed.ok)
        assertEquals(
            listOf("Git.Internal.LAN.", "*.internal.lan", "*.Dev.Internal.Lan.", "_srv.example", "пример.рф"),
            composed.normalizedSystem,
        )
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
        val refused = DnsDomain.dnsCompose(original = profile, rows = DnsDomain.dnsDraft(profile).rows, system = listOf("nas.lan", "a/b"), managedListIds = emptyList())
        assertEquals(listOf(DnsIssue("invalidSystemName", 1, "a/b")), refused.issues)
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
