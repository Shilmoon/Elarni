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

    // Inside the app's own VPN the physical network is a guess, and the protected sockets may leave over another one (whose
    // Private DNS may be on): the network's servers are used only when the app's default network is the one read.
    @Test fun anUnidentifiedNetworkLeavesTheBootstrapServerAlone() {
        val bootstrap = address(9)
        assertEquals("192.0.2.9:53", androidResolverServers(bootstrap, true, listOf(address(1)), identified = false))
        assertEquals("192.0.2.9:53", androidResolverServers(bootstrap, false, listOf(address(1)), identified = false))
        assertEquals("192.0.2.1:53,192.0.2.9:53", androidResolverServers(bootstrap, true, listOf(address(1)), identified = true))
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
        assertTrue(resolverFollows(installed = true, followed = 7, changed = 7))
        assertFalse("Another network", resolverFollows(installed = true, followed = 7, changed = 8))
        assertFalse("Removed with the core (halt), or not installed yet", resolverFollows(installed = false, followed = 7, changed = 7))
        assertFalse("The resolver follows no network", resolverFollows(installed = true, followed = null, changed = 7))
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

    // A default-network move switches the resolver immediately (outside the repository and runtime locks): Wi-Fi's plain
    // servers and cache are retired when moving to cellular with Private DNS, even when both networks end up on bootstrap.
    @Test fun defaultNetworkMoveSwitchesResolverAndRetiresPreviousNetwork() {
        val bootstrap = address(9)
        var active: Long? = 1L
        val links = mutableMapOf(
            1L to ResolverLink(listOf(address(1)), privateDnsActive = false, privateDnsServer = null),
            2L to ResolverLink(listOf(address(2)), privateDnsActive = true, privateDnsServer = "dot.test"),
            3L to ResolverLink(listOf(address(3)), privateDnsActive = true, privateDnsServer = null),
        )
        val applied = mutableListOf<String>()
        var resets = 0
        val state = ResolverState(currentNetwork = { active }, readLink = { links[it] }, apply = applied::add, clear = { resets++ })

        state.install(bootstrap, useDefault = true)
        assertEquals(listOf("192.0.2.1:53,192.0.2.9:53"), applied)
        assertNull(state.privateDnsHost)
        assertTrue(state.follows(1L))
        assertFalse(state.follows(2L))

        // Move from Wi-Fi (plaintext) to cellular (strict Private DNS): bootstrap alone, follows cellular.
        active = 2L
        state.networkChanged()
        assertEquals(listOf("192.0.2.1:53,192.0.2.9:53", "192.0.2.9:53"), applied)
        assertEquals("dot.test", state.privateDnsHost)
        assertFalse(state.follows(1L))
        assertTrue(state.follows(2L))

        // Move to another network that also uses bootstrap alone: still calls apply so Go retires the old network's cache.
        active = 3L
        state.networkChanged()
        assertEquals(3, applied.size)
        assertEquals("192.0.2.9:53", applied.last())
        assertNull(state.privateDnsHost)
        assertTrue(state.follows(3L))

        // Offline: bootstrap alone, follows nothing.
        active = null
        state.networkChanged()
        assertEquals(4, applied.size)
        assertEquals("192.0.2.9:53", applied.last())
        assertFalse(state.follows(3L))
        assertEquals(0, resets)
    }

    // Callbacks before install() or after reset() (halt) do nothing: a late DNS or network callback never re-installs the
    // resolver after the core stops.
    @Test fun resetPreventsLaterCallbacksFromReapplyingResolver() {
        val bootstrap = address(9)
        var active: Long? = 7L
        val links = mutableMapOf(
            7L to ResolverLink(listOf(address(1)), privateDnsActive = false, privateDnsServer = null),
            8L to ResolverLink(listOf(address(2)), privateDnsActive = false, privateDnsServer = null),
        )
        val applied = mutableListOf<String>()
        var resets = 0
        val state = ResolverState(currentNetwork = { active }, readLink = { links[it] }, apply = applied::add, clear = { resets++ })

        // Before install: all callbacks are no-ops.
        state.networkChanged()
        assertFalse(state.linkChanged(7L))
        state.update()
        assertTrue(applied.isEmpty())

        state.install(bootstrap, useDefault = true)
        assertEquals(listOf("192.0.2.1:53,192.0.2.9:53"), applied)

        // Private DNS turns on for another network: ignored.
        links[8L] = ResolverLink(listOf(address(2)), privateDnsActive = true, privateDnsServer = "other.test")
        assertFalse(state.linkChanged(8L))
        assertEquals(1, applied.size)

        // Private DNS turns on for the followed network: re-applied immediately.
        links[7L] = ResolverLink(listOf(address(1)), privateDnsActive = true, privateDnsServer = "strict.test")
        assertTrue(state.linkChanged(7L))
        assertEquals(listOf("192.0.2.1:53,192.0.2.9:53", "192.0.2.9:53"), applied)
        assertEquals("strict.test", state.privateDnsHost)

        // Reset (halt): clears state and blocks every later callback.
        state.reset()
        assertEquals(1, resets)
        assertNull(state.privateDnsHost)
        assertFalse(state.follows(7L))
        links[7L] = ResolverLink(listOf(address(3)), privateDnsActive = false, privateDnsServer = null)
        assertFalse(state.linkChanged(7L))
        active = 8L
        state.networkChanged()
        state.update()
        assertEquals(2, applied.size)
    }

    // Repository passes reuse the bootstrap server and order installed when the core started, never live edits.
    @Test fun updateReusesInstalledBootstrapAndOrder() {
        val bootstrap = address(9)
        var active: Long? = 1L
        val links = mutableMapOf(
            1L to ResolverLink(listOf(address(1)), privateDnsActive = false, privateDnsServer = null),
            2L to ResolverLink(listOf(address(2)), privateDnsActive = false, privateDnsServer = null),
        )
        val applied = mutableListOf<String>()
        val state = ResolverState(currentNetwork = { active }, readLink = { links[it] }, apply = applied::add, clear = {})

        state.install(bootstrap, useDefault = false)
        assertEquals(listOf("192.0.2.9:53,192.0.2.1:53"), applied)
        active = 2L
        state.update()
        assertEquals(listOf("192.0.2.9:53,192.0.2.1:53", "192.0.2.9:53,192.0.2.2:53"), applied)
    }

    // Inside the app's own VPN (self-only), no physical network is reliably identified (currentNetwork returns null):
    // bootstrap alone is installed, no network is followed, and link callbacks do not apply a guessed network's servers.
    @Test fun unidentifiedNetworkAtInstallUsesBootstrapAloneAndFollowsNothing() {
        val bootstrap = address(9)
        val applied = mutableListOf<String>()
        val state = ResolverState<Long>(
            currentNetwork = { null },
            readLink = { ResolverLink(listOf(address(1)), privateDnsActive = false, privateDnsServer = null) },
            apply = applied::add,
            clear = {},
        )
        state.install(bootstrap, useDefault = true)
        assertEquals(listOf("192.0.2.9:53"), applied)
        assertNull(state.privateDnsHost)
        assertFalse(state.follows(1L))
        assertFalse(state.linkChanged(1L))
        assertEquals(1, applied.size)
    }

    // A rejected apply during install leaves the resolver uninstalled; one during a link change keeps the previous state.
    @Test fun rejectedApplyLeavesStateConsistent() {
        val bootstrap = address(9)
        var fail = true
        val applied = mutableListOf<String>()
        val links = mutableMapOf(1L to ResolverLink(listOf(address(1)), privateDnsActive = false, privateDnsServer = null))
        val state = ResolverState(
            currentNetwork = { 1L },
            readLink = { links[it] },
            apply = { if (fail) throw IllegalStateException("rejected"); applied.add(it) },
            clear = {},
        )
        assertTrue(runCatching { state.install(bootstrap, useDefault = true) }.isFailure)
        assertFalse(state.follows(1L))
        fail = false
        state.networkChanged()
        assertTrue("Still not installed after failed install", applied.isEmpty())

        state.install(bootstrap, useDefault = true)
        assertEquals(listOf("192.0.2.1:53,192.0.2.9:53"), applied)
        fail = true
        links[1L] = ResolverLink(listOf(address(2)), privateDnsActive = true, privateDnsServer = "dot.test")
        assertFalse(state.linkChanged(1L))
        assertNull("Previous host kept when apply fails", state.privateDnsHost)
        fail = false
        assertTrue(state.linkChanged(1L))
        assertEquals("dot.test", state.privateDnsHost)
        assertEquals("192.0.2.9:53", applied.last())
    }

    // System DNS asks the physical network's own servers only: never the bootstrap server, which knows no name only the
    // network knows, and none with Private DNS on or without an identified network (Elarni: System DNS).
    @Test fun systemDnsAsksTheNetworksOwnServersOnly() {
        assertEquals("192.0.2.1:53,192.0.2.2:53,192.0.2.3:53",
            androidSystemServers(listOf(InetAddress.getLoopbackAddress(), address(1), address(1), address(2), address(3), address(4))))
        assertEquals("", androidSystemServers(emptyList()))
        assertEquals("", androidSystemServers(listOf(address(1)), privateDns = true))
        assertEquals("", androidSystemServers(listOf(address(1)), identified = false))
    }

    @Test fun systemDnsFollowsTheNetworkAndEndsWithTheResolver() {
        var active: Long? = 1L
        val links = mutableMapOf(
            1L to ResolverLink(listOf(address(1)), privateDnsActive = false, privateDnsServer = null),
            2L to ResolverLink(listOf(address(2)), privateDnsActive = true, privateDnsServer = "dot.test"),
            3L to ResolverLink(listOf(address(3)), privateDnsActive = false, privateDnsServer = null),
        )
        val system = mutableListOf<String>()
        val state = ResolverState(currentNetwork = { active }, readLink = { links[it] }, apply = {}, clear = {}, applySystem = system::add)
        state.install(address(9), useDefault = true)
        assertEquals(listOf("192.0.2.1:53"), system)
        // The same network again: nothing to give.
        state.update()
        assertEquals(1, system.size)
        // Private DNS: no servers.
        active = 2L
        state.networkChanged()
        assertEquals(listOf("192.0.2.1:53", ""), system)
        active = 3L
        state.networkChanged()
        assertEquals("192.0.2.3:53", system.last())
        // Offline: no servers.
        active = null
        state.networkChanged()
        assertEquals("", system.last())
        state.reset()
        active = 1L
        state.networkChanged()
        assertEquals("After the reset nothing is given", 4, system.size)
    }

    @Test fun changingNetworksReplacesSystemDnsEvenAtTheSameAddress() {
        var active = 1L
        val system = mutableListOf<String>()
        val state = ResolverState(currentNetwork = { active }, readLink = { ResolverLink(listOf(address(1)), false, null) },
            apply = {}, clear = {}, applySystem = system::add)
        state.install(address(9), useDefault = true)
        active = 2L
        state.networkChanged()
        assertEquals(listOf("192.0.2.1:53", "192.0.2.1:53"), system)
    }

    // A list the core refuses for System DNS leaves it without servers rather than with the network that was left, and the
    // core's own resolver still gets its list.
    @Test fun aRefusedSystemDnsListLeavesItWithoutServers() {
        var active: Long? = 1L
        val links = mapOf(
            1L to ResolverLink(listOf(address(1)), privateDnsActive = false, privateDnsServer = null),
            2L to ResolverLink(listOf(address(2)), privateDnsActive = false, privateDnsServer = null),
        )
        val system = mutableListOf<String>()
        val applied = mutableListOf<String>()
        val state = ResolverState(currentNetwork = { active }, readLink = { links[it] }, apply = applied::add, clear = {},
            applySystem = { servers -> if (servers == "192.0.2.2:53") error("refused"); system.add(servers) })
        state.install(address(9), useDefault = true)
        active = 2L
        state.networkChanged()
        assertEquals(listOf("192.0.2.1:53", ""), system)
        assertEquals("192.0.2.2:53,192.0.2.9:53", applied.last())
    }
}
