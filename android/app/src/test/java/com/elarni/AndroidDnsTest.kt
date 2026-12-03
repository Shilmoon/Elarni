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

    @Test fun privateDnsNoticeFollowsTheConnectedProviderAndItsDismissal() {
        val host = "resolver.test"
        assertEquals(host, privateDnsNotice("connected", true, host, setOf("previous.test")))
        assertNull(privateDnsNotice("connected", true, host, setOf(host)))
        assertNull(privateDnsNotice("connecting", true, host, emptySet()))
        assertNull(privateDnsNotice("connected", false, host, emptySet()))
        assertNull(privateDnsNotice("connected", true, null, emptySet()))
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
