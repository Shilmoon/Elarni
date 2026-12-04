package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class CidrRoutesTest {
    private fun settings(
        included: List<String> = listOf("0.0.0.0/0", "::/0"),
        excluded: List<String> = emptyList(),
        includeAll: Boolean = false,
    ): JSONObject = JSONObject()
        .put("includeAllNetworks", includeAll)
        .put("includedRoutes", JSONArray(included))
        .put("excludedRoutes", JSONArray(excluded))

    private fun routes(
        included: List<String> = listOf("0.0.0.0/0", "::/0"),
        excluded: List<String> = emptyList(),
        includeAll: Boolean = false,
        keepDiscovery: Boolean = false,
    ): List<Cidr> = Cidr.routes(settings(included, excluded, includeAll), keepDiscovery = keepDiscovery, resolve = InetAddress::getByName)

    private fun List<Cidr>.covers(ip: String): Boolean {
        val address = InetAddress.getByName(ip)
        return any { address in it }
    }

    @Test fun excludedRangesCannotCarveOutTunnelDnsOrFakeDns() {
        val list = routes(excluded = listOf("10.0.0.0/8", "198.18.0.0/15", "198.51.100.0/24", "fc00::/7"))
        // Required IPv4 DNS & FakeDNS ranges remain routed inside the tunnel.
        assertTrue("IPv4 tunnel DNS stays routed", list.covers("198.51.100.254"))
        assertTrue("IPv4 FakeDNS start stays routed", list.covers("198.18.0.1"))
        assertTrue("IPv4 FakeDNS end stays routed", list.covers("198.19.255.254"))
        // Required IPv6 DNS & FakeDNS ranges remain routed when IPv6 is routed.
        assertTrue("IPv6 tunnel DNS stays routed", list.covers("fdfe:dcba:9876::2"))
        assertTrue("IPv6 FakeDNS stays routed", list.covers("fc00::5"))
        // Non-required portions of the user's exclusions still stay excluded.
        assertFalse("Excluded 10.0.0.0/8 stays excluded", list.covers("10.0.0.1"))
        assertFalse("Excluded non-DNS 198.51.100.x stays excluded", list.covers("198.51.100.1"))
        assertFalse("Excluded non-FakeDNS/DNS ULA stays excluded", list.covers("fd00::1"))
        // Discovery stays excluded unless keepDiscovery = true.
        assertFalse(list.covers("224.0.0.251"))
        assertFalse(list.covers("ff02::fb"))
    }

    @Test fun partialFakeDnsExclusionRestoresOnlyCarvedSubrange() {
        val list = routes(included = listOf("0.0.0.0/0"), excluded = listOf("198.18.0.0/16"))
        assertTrue(list.covers("198.18.0.81"))
        assertTrue(list.covers("198.19.0.1"))
        assertTrue(list.covers("198.51.100.254"))
        assertFalse("IPv4-only list omits IPv6 FakeDNS", list.covers("fc00::5"))
    }

    @Test fun ipv4OnlyListOmitsIpv6RequiredRangesAndDualStackIncludesBoth() {
        val narrow = routes(included = listOf("10.0.0.0/8"))
        assertEquals(3, narrow.size)
        assertTrue(narrow.covers("198.51.100.254"))
        assertTrue(narrow.covers("198.18.9.9"))
        assertFalse(narrow.covers("fc00::5"))
        assertFalse(narrow.covers("fdfe:dcba:9876::2"))

        val wide = routes(included = listOf("198.0.0.0/8", "2001:db8::/32"))
        assertEquals(4, wide.size)
        assertTrue(wide.covers("198.51.100.254"))
        assertTrue(wide.covers("fdfe:dcba:9876::2"))
        assertTrue(wide.covers("fc00::5"))
    }

    @Test fun excludingAllIpv6DoesNotReAddIpv6RequiredRanges() {
        val list = routes(included = listOf("0.0.0.0/0", "::/0"), excluded = listOf("::/0"))
        assertTrue(list.covers("8.8.8.8"))
        assertTrue(list.covers("198.51.100.254"))
        assertTrue(list.covers("198.18.0.81"))
        assertFalse(list.covers("2001:db8::1"))
        assertFalse(list.covers("fc00::5"))
        assertFalse(list.covers("fdfe:dcba:9876::2"))
    }

    @Test fun excludingEveryListedRouteIsRefusedAndLockdownKeepsDiscovery() {
        val error = runCatching { routes(included = listOf("10.0.0.0/8"), excluded = listOf("10.0.0.0/8")) }.exceptionOrNull()
        assertEquals("invalid_settings", (error as? AppFailure)?.code)

        val locked = routes(excluded = listOf("10.0.0.0/8", "fc00::/7"), keepDiscovery = true)
        for (ip in listOf("224.0.0.251", "239.255.255.250", "255.255.255.255", "ff02::fb", "fdfe:dcba:9876::2", "fc00::5")) {
            assertTrue("Lockdown route should cover $ip", locked.covers(ip))
        }
    }

    @Test fun addingRequiredDnsRangesNeverFailsValidRemainingRouteLists() {
        // 33 scattered IPv6 /128 exclusions plus overlapping FakeDNS/DNS exclusions stay below left()'s bound
        // while requiring all four DNS/FakeDNS ranges to be restored without failing a post-merge cap.
        val excluded = (1..32).map { index -> "2001:db8:${index.toString(16)}::1/128" } + listOf("198.18.0.0/15", "fc00::/7")
        val list = routes(included = listOf("0.0.0.0/0", "::/0"), excluded = excluded)
        assertTrue(list.covers("198.51.100.254"))
        assertTrue(list.covers("198.18.0.81"))
        assertTrue(list.covers("fdfe:dcba:9876::2"))
        assertTrue(list.covers("fc00::5"))
        assertFalse(list.covers("2001:db8:1::1"))
    }
}
