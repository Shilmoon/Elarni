package com.elarni

import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

class DnsChoiceTest {
    @Before fun installFixture() {
        RoutingPresets.setLoaderForTest { fixture("routing_presets.json") }
    }

    @After fun resetPresets() {
        RoutingPresets.resetForTest()
    }

    private fun saved(flag: Boolean, mode: String) = JSONObject().put("useDNSFromJSON", flag).put("profileDNSMode", mode).put("socksPort", 10890)
    private fun pair(value: JSONObject) = value.getBoolean("useDNSFromJSON") to value.getString("profileDNSMode")

    @Test fun eachSavedPairBecomesOneChoice() {
        // The stored pair, the pair after the load, and whether the load must save it.
        val cases = listOf(
            Triple(saved(false, "inherit"), false to "default", true),
            Triple(saved(false, "routing"), true to "routing", true),
            Triple(saved(false, "default"), false to "default", false),
            Triple(saved(true, "inherit"), true to "inherit", false),
            Triple(saved(true, "routing"), true to "routing", false),
            Triple(saved(true, "default"), false to "default", true),
        )
        for ((value, expected, changed) in cases) {
            val before = value.toString()
            assertEquals(before, changed, DnsChoice.migrate(value))
            assertEquals(before, expected, pair(value))
            assertEquals("Other settings stay", 10890, value.getInt("socksPort"))
            val once = value.toString()
            assertFalse("A second load changes nothing: $before", DnsChoice.migrate(value))
            assertEquals(once, value.toString())
            DnsChoice.derive(value)
            assertEquals("Saving after the load keeps the choice: $before", once, value.toString())
        }
    }

    // Custom DNS is chosen on purpose: a load keeps it whatever the old flag said, and a save keeps it.
    @Test fun customDnsIsKeptByALoadAndASave() {
        for (flag in listOf(true, false)) {
            val value = saved(flag, "custom").put("customDNS", RoutingPresets.current().customDnsDefaults)
            assertEquals(!flag, DnsChoice.migrate(value))
            assertEquals(true to "custom", pair(value))
            assertFalse(DnsChoice.migrate(value))
            assertEquals("1.1.1.1", value.getJSONObject("customDNS").getString("RemoteDNSIP"))
        }
    }

    @Test fun customDnsKeepsOnlyItsResolverKeys() {
        val presets = RoutingPresets.current()
        val profile = presets.customDnsDefaults.put("Name", "Profile").put("DirectSites", org.json.JSONArray(listOf("domain:example.test")))
            .put("DnsHosts", JSONObject().put("fixture.test", "192.0.2.1")).put("DomesticDNSDomains", org.json.JSONArray(listOf("domain:example.test")))
        val fields = DnsChoice.customFields(profile)
        assertEquals(setOf("RemoteDNSType", "RemoteDNSIP", "DomesticDNSType", "DomesticDNSIP", "FakeDNS", "DnsHosts", "DomesticDNSDomains"), fields.keys().asSequence().toSet())
        assertTrue(presets.customDnsFields.containsAll(fields.keys().asSequence().toList()))
    }

    // The Routing card and the Settings tile name each resolver once: a DoH resolver by its URL's host.
    @Test fun customDnsSummaryNamesEachResolver() {
        val defaults = RoutingPresets.current().customDnsDefaults
        assertEquals("1.1.1.1 · UDP", DnsChoice.customSummary(defaults))
        val doh = RoutingPresets.current().customDnsDefaults.put("RemoteDNSType", "DoH").put("RemoteDNSDomain", "https://dns.example.test/dns-query").put("RemoteDNSIP", "192.0.2.53")
        assertEquals("dns.example.test · DoH, 1.1.1.1 · UDP", DnsChoice.customSummary(doh))
        // A DoH URL with no host is named by its bootstrap address.
        assertEquals("192.0.2.53 · DoH, 1.1.1.1 · UDP", DnsChoice.customSummary(doh.put("RemoteDNSDomain", "")))
    }

    // An edit merges the new mode into settings whose flag still follows the old one.
    @Test fun anEditedModeIsNotTurnedBackByTheOldFlag() {
        for ((mode, flag) in listOf("inherit" to true, "routing" to true, "default" to false)) {
            val edited = saved(false, "default").put("profileDNSMode", mode)
            DnsChoice.derive(edited)
            assertEquals(flag to mode, pair(edited))
        }
        val off = saved(true, "inherit").put("profileDNSMode", "default")
        DnsChoice.derive(off)
        assertEquals(false to "default", pair(off))
    }
}
