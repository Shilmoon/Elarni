package com.elarni

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class AndroidDnsTest {
    private fun address(last: Int) = InetAddress.getByAddress(byteArrayOf(192.toByte(), 0, 2, last.toByte()))

    @Test fun networkServersComeFirstWithTheDefaultAndAreDeduplicatedAndCapped() {
        val bootstrap = address(9)
        assertEquals("192.0.2.1:53,192.0.2.2:53,192.0.2.3:53,192.0.2.9:53",
            androidResolverServers(bootstrap, true, listOf(
                InetAddress.getLoopbackAddress(), address(1), address(1), address(2), address(3), address(4))))
        assertEquals("192.0.2.9:53,192.0.2.1:53",
            androidResolverServers(bootstrap, false, listOf(address(1), bootstrap)))
        // The JVM writes IPv6 addresses in full, Android compressed; either way the core takes it bracketed.
        val v6 = InetAddress.getByName("2001:db8::53")
        assertEquals("[${v6.hostAddress}]:53,192.0.2.9:53", androidResolverServers(bootstrap, true, listOf(v6)))
        assertEquals("Without network servers the bootstrap server alone", "192.0.2.9:53", androidResolverServers(bootstrap, true, emptyList()))
    }

    // With Private DNS on (strict or opportunistic) the network's servers would get the core's lookups in plain text, which
    // Android itself sends them over TLS: the bootstrap server alone, as before the network's servers were added.
    @Test fun privateDnsLeavesTheBootstrapServerAlone() {
        val bootstrap = address(9)
        assertEquals("192.0.2.9:53", androidResolverServers(bootstrap, true, listOf(address(1), address(2)), privateDns = true))
        assertEquals("192.0.2.9:53", androidResolverServers(bootstrap, false, listOf(address(1)), privateDns = true))
        assertEquals("192.0.2.9:53,192.0.2.1:53", androidResolverServers(bootstrap, false, listOf(address(1)), privateDns = false))
    }

    // Go names a link-local server's interface by its number: the name Android writes may not resolve in the core.
    @Test fun aLinkLocalServerKeepsItsScopeAsANumber() {
        val bytes = InetAddress.getByName("fe80::1").address
        val scoped = java.net.Inet6Address.getByAddress(null, bytes, 3)
        val plain = InetAddress.getByAddress(bytes).hostAddress
        assertEquals("[$plain%3]:53,192.0.2.9:53", androidResolverServers(address(9), true, listOf(scoped)))
        assertEquals("Without a scope it cannot be reached", "192.0.2.9:53",
            androidResolverServers(address(9), true, listOf(InetAddress.getByAddress(bytes))))
        // Android's addresses carry their interface, which the JVM then writes by name, as on a host with a link-local
        // address (macOS's lo0; Linux's lo has none, where the numeric check above is all).
        val named = java.util.Collections.list(java.net.NetworkInterface.getNetworkInterfaces()).firstNotNullOfOrNull { network: java.net.NetworkInterface ->
            java.util.Collections.list(network.inetAddresses).filterIsInstance<java.net.Inet6Address>().firstOrNull { it.isLinkLocalAddress && it.scopedInterface != null }
        }
        if (named != null) {
            val unscoped = InetAddress.getByAddress(named.address).hostAddress
            assertEquals("[$unscoped%${named.scopeId}]:53,192.0.2.9:53", androidResolverServers(address(9), true, listOf(named)))
        }
    }

    @Test fun privateDnsNoticeFollowsTheConnectedProviderAndItsDismissal() {
        val host = "resolver.test"
        assertEquals(host, privateDnsNotice("connected", true, host, setOf("previous.test")))
        assertNull(privateDnsNotice("connected", true, host, setOf(host)))
        assertNull(privateDnsNotice("connecting", true, host, emptySet()))
        assertNull(privateDnsNotice("connected", false, host, emptySet()))
        assertNull(privateDnsNotice("connected", true, null, emptySet()))
    }

    // A DNS change (servers, Private DNS) of the network the running core's resolver follows re-applies the resolver at once,
    // without the repository's lock: the core must not keep sending plain-text lookups to the old servers meanwhile.
    @Test fun aDnsChangeReappliesTheResolverOnlyForTheNetworkItFollows() {
        assertTrue(resolverFollows(running = true, followed = 7, changed = 7))
        assertFalse("Another network", resolverFollows(running = true, followed = 7, changed = 8))
        assertFalse("No core runs", resolverFollows(running = false, followed = 7, changed = 7))
        assertFalse("The resolver follows no network", resolverFollows(running = true, followed = null, changed = 7))
    }

    // A link change that touches only its DNS servers or its Private DNS provider is no change of the core's sockets' path, but
    // reaches the app: the core's resolver takes the new servers, and Home shows or drops the Private DNS notice.
    @Test fun aDnsOnlyLinkChangeIsReportedWithoutChangingThePath() {
        val servers = listOf(address(1), address(2))
        val signature = dnsSignature(servers, false, null)
        assertEquals(signature, dnsSignature(listOf(address(1), address(2)), false, null))
        assertNotEquals("Another server", signature, dnsSignature(listOf(address(1), address(3)), false, null))
        assertNotEquals("The order the resolver asks in", signature, dnsSignature(servers.reversed(), false, null))
        assertNotEquals("Strict Private DNS on", signature, dnsSignature(servers, true, "resolver.test"))
        assertNotEquals("Opportunistic Private DNS on", signature, dnsSignature(servers, true, null))
        assertNotEquals("Another provider", dnsSignature(servers, true, "resolver.test"), dnsSignature(servers, true, "other.test"))

        val watch = NetworkWatch()
        watch.available(1)
        assertFalse("The first link properties are part of the arrival", watch.link(1, "wlan0 10.0.0.5/24"))
        assertFalse(watch.dns(1, signature))
        assertFalse(watch.changed(used = 1, selected = 1))
        val generation = watch.generation
        assertFalse("The same DNS servers again", watch.dns(1, signature))
        assertFalse("A DNS-only change leaves the path's link unchanged", watch.link(1, "wlan0 10.0.0.5/24"))
        assertTrue("Another DNS server", watch.dns(1, dnsSignature(listOf(address(3)), false, null)))
        assertTrue("Private DNS turned on", watch.dns(1, dnsSignature(listOf(address(3)), true, "resolver.test")))
        assertEquals("No change of the core's path", generation, watch.generation)
        assertTrue(watch.lost(1))
        assertFalse("A late update of a lost network", watch.dns(1, signature))
        assertTrue(watch.available(1))
        assertFalse("Back again: its first reading", watch.dns(1, dnsSignature(listOf(address(3)), true, "resolver.test")))
    }
}
