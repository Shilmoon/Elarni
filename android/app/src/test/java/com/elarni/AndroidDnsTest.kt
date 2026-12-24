package com.elarni

import org.json.JSONArray
import org.json.JSONObject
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
    // Only "Only listed apps" leaves Android's resolver out of the VPN, so only its rules name the provider.
    @Test fun onlyListedAppsRouteTheStrictPrivateDnsProvider() {
        val strict = ResolverLink(listOf(address(1)), privateDnsActive = true, privateDnsServer = "dot.test")
        fun route(mode: String, vpn: Boolean = true, link: ResolverLink? = strict) =
            privateDnsRoute(JSONObject().put("xrayTunEnabled", vpn).put("perAppMode", mode)) { link }
        assertEquals("dot.test", route("proxyOnly"))
        assertEquals("", route("bypass"))
        assertEquals("", route("off"))
        assertEquals("Proxy mode has no tunnel", "", route("proxyOnly", vpn = false))
        assertEquals("Automatic", "", route("proxyOnly", link = strict.copy(privateDnsServer = null)))
        assertEquals("Off", "", route("proxyOnly", link = strict.copy(privateDnsActive = false, privateDnsServer = null)))
        assertNull("Without a network nothing tells the provider", route("proxyOnly", link = null))
    }

    // Android may set another provider while the tunnel is compiled: what is recorded must be the one its rules name.
    @Test fun aCompiledTunnelNamesTheProviderItsRulesCarry() {
        val links = ArrayDeque(listOf("first.test", "second.test", "third.test"))
        val node = obj("id" to "n", "format" to "xrayProfile", "config" to JSONObject())
        val catalog = Catalog(obj("subscriptions" to JSONArray(listOf(obj("id" to "s", "nodes" to JSONArray(listOf(node)))))))
        val settings = obj("socksPort" to 10808, "httpInboundEnabled" to false, "httpPort" to 10809, "allowLAN" to false,
            "fragmentationEnabled" to false, "fragmentPackets" to "tlshello", "fragmentLength" to "100-200", "fragmentInterval" to "10-20",
            "muxEnabled" to false, "tlsFingerprint" to "chrome", "preferredIP" to "automatic", "profilePreferredIP" to "inherit",
            "idleTimeoutSeconds" to 300, "sniffingEnabled" to true, "useDNSFromJSON" to true, "profileDNSMode" to "routing",
            "perAppMode" to "proxyOnly", "perAppProcesses" to JSONArray(), "xrayTunEnabled" to true, "inboundAuthEnabled" to false)
        var asked: String? = null
        val compiled = catalog.compileTunnelWithPolicy("n", emptyList(), null, settingsOverride = settings,
            link = { ResolverLink(emptyList(), privateDnsActive = true, privateDnsServer = links.removeFirst()) }) { _, request ->
            asked = request.getJSONObject("runtime").getString("privateDnsHost")
            obj("configUtf8" to "{}")
        }
        assertEquals("first.test", asked)
        assertEquals(asked, compiled.privateDnsHost)
    }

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

    // System DNS asks the identified physical network's own resolver (DnsResolver on that Network), whatever its Private
    // DNS: Android applies strict or opportunistic Private DNS there itself. Never a list of servers this app would ask in
    // plain text, and nothing without an identified network (Elarni: System DNS).
    @Test fun systemDnsAsksTheIdentifiedNetworkWhateverItsPrivateDns() {
        var active: Long? = 1L
        val links = mutableMapOf(
            1L to ResolverLink(listOf(address(1)), privateDnsActive = false, privateDnsServer = null),
            2L to ResolverLink(listOf(address(2)), privateDnsActive = true, privateDnsServer = "dot.test"),
            3L to ResolverLink(listOf(address(3)), privateDnsActive = true, privateDnsServer = null),
        )
        val system = mutableListOf<Long?>()
        val state = ResolverState(currentNetwork = { active }, readLink = { links[it] }, apply = {}, clear = {}, applySystem = system::add)
        state.install(address(9), useDefault = true)
        assertEquals(listOf<Long?>(1L), system)
        // The same network and DNS again: nothing to bind.
        state.update()
        assertEquals(1, system.size)
        // Strict Private DNS: the network's resolver still, which sends the question over TLS.
        active = 2L
        state.networkChanged()
        assertEquals(listOf<Long?>(1L, 2L), system)
        // Opportunistic Private DNS: the same.
        active = 3L
        state.networkChanged()
        assertEquals(3L, system.last())
        // Offline: none.
        active = null
        state.networkChanged()
        assertEquals(listOf<Long?>(1L, 2L, 3L, null), system)
        state.update()
        assertEquals("Still none: nothing to bind", 4, system.size)
        // Stopping the core leaves System DNS without a network; later callbacks bind nothing.
        active = 1L
        state.networkChanged()
        assertEquals(1L, system.last())
        state.reset()
        assertEquals(listOf<Long?>(1L, 2L, 3L, null, 1L, null), system)
        active = 2L
        state.networkChanged()
        assertFalse(state.linkChanged(2L))
        assertEquals("After the reset nothing is bound", 6, system.size)
    }

    // Inside the app's own VPN (self-only) no physical network is identified: no System DNS, and the profile's resolvers
    // answer the listed names.
    @Test fun withoutAnIdentifiedNetworkSystemDnsHasNone() {
        val system = mutableListOf<Long?>()
        val state = ResolverState<Long>(currentNetwork = { null }, readLink = { ResolverLink(listOf(address(1)), false, null) },
            apply = {}, clear = {}, applySystem = system::add)
        state.install(address(9), useDefault = true)
        assertEquals(listOf<Long?>(null), system)
        state.update()
        assertEquals(1, system.size)
    }

    // A DNS change of the bound network (its servers, Private DNS turned on or off, another strict host) binds it again,
    // so the core takes no answer the earlier configuration gives; another link change of that network binds nothing.
    @Test fun aDnsChangeOfTheBoundNetworkBindsItAgain() {
        var link = ResolverLink(listOf(address(1)), privateDnsActive = false, privateDnsServer = null)
        val system = mutableListOf<Long?>()
        val state = ResolverState(currentNetwork = { 1L }, readLink = { link }, apply = {}, clear = {}, applySystem = system::add)
        state.install(address(9), useDefault = true)
        assertEquals(1, system.size)
        assertFalse("The same DNS", state.linkChanged(1L))
        assertEquals(1, system.size)
        for (next in listOf(
            ResolverLink(listOf(address(2)), privateDnsActive = false, privateDnsServer = null),
            ResolverLink(listOf(address(2)), privateDnsActive = true, privateDnsServer = null),
            ResolverLink(listOf(address(2)), privateDnsActive = true, privateDnsServer = "dot.test"),
            ResolverLink(listOf(address(2)), privateDnsActive = true, privateDnsServer = "other.test"),
            ResolverLink(listOf(address(2)), privateDnsActive = false, privateDnsServer = null),
        )) {
            val before = system.size
            link = next
            state.linkChanged(1L)
            assertEquals("Bound again for $next", before + 1, system.size)
            assertEquals(1L, system.last())
        }
    }

    @Test fun changingNetworksBindsTheNewOneEvenWithTheSameServers() {
        var active = 1L
        val system = mutableListOf<Long?>()
        val state = ResolverState(currentNetwork = { active }, readLink = { ResolverLink(listOf(address(1)), false, null) },
            apply = {}, clear = {}, applySystem = system::add)
        state.install(address(9), useDefault = true)
        active = 2L
        state.networkChanged()
        assertEquals(listOf<Long?>(1L, 2L), system)
    }

    // A network System DNS cannot bind leaves it without one rather than with the network that was left, and the core's own
    // resolver still gets its list.
    @Test fun aNetworkSystemDnsCannotBindLeavesItWithNone() {
        var active: Long? = 1L
        val links = mapOf(
            1L to ResolverLink(listOf(address(1)), privateDnsActive = false, privateDnsServer = null),
            2L to ResolverLink(listOf(address(2)), privateDnsActive = false, privateDnsServer = null),
        )
        val system = mutableListOf<Long?>()
        val applied = mutableListOf<String>()
        val state = ResolverState(currentNetwork = { active }, readLink = { links[it] }, apply = applied::add, clear = {},
            applySystem = { network -> if (network == 2L) error("refused"); system.add(network) })
        state.install(address(9), useDefault = true)
        active = 2L
        state.networkChanged()
        assertEquals(listOf<Long?>(1L, null), system)
        assertEquals("192.0.2.2:53,192.0.2.9:53", applied.last())
    }

    // The resolver of one network: each question asked on it is cancellable, answered or failed once, and closing it (another
    // network, a DNS change, the core's stop) cancels every question still open and fails any asked after.
    @Test fun theNetworksResolverAnswersCancelsAndCloses() {
        val queried = mutableListOf<Pair<Long, ByteArray>>()
        val callbacks = mutableMapOf<Int, Pair<(ByteArray) -> Unit, () -> Unit>>()
        val cancelled = mutableListOf<Int>()
        val answers = mutableListOf<Pair<Long, String>>()
        val failures = mutableListOf<Long>()
        val asker = SystemDnsAsker(network = 7L,
            query = { network, query, onAnswer, onError ->
                queried += network to query
                val token = queried.size
                callbacks[token] = onAnswer to onError
                ({ cancelled += token })
            },
            answer = { id, reply -> answers += id to String(reply) },
            failed = failures::add)
        asker.ask(1, "q1".toByteArray())
        asker.ask(2, "q2".toByteArray())
        asker.ask(3, "q3".toByteArray())
        assertEquals(listOf(7L, 7L, 7L), queried.map { it.first })
        assertEquals("q2", String(queried[1].second))
        callbacks.getValue(1).first("a1".toByteArray())
        callbacks.getValue(2).second()
        assertEquals(listOf(1L to "a1"), answers)
        assertEquals(listOf(2L), failures)
        // Answered once only.
        callbacks.getValue(1).first("again".toByteArray())
        callbacks.getValue(2).second()
        assertEquals(1, answers.size)
        assertEquals(1, failures.size)
        // A cancelled question is cancelled on the network and its late answer dropped.
        asker.cancel(3)
        assertEquals(listOf(3), cancelled)
        callbacks.getValue(3).first("late".toByteArray())
        assertEquals(1, answers.size)
        asker.cancel(3)
        assertEquals("Cancelled once", 1, cancelled.size)
        // Closing cancels what is open and fails what is asked later, without asking the network.
        asker.ask(4, "q4".toByteArray())
        asker.close()
        assertEquals(listOf(3, 4), cancelled)
        callbacks.getValue(4).first("late".toByteArray())
        assertEquals(1, answers.size)
        asker.ask(5, "q5".toByteArray())
        assertEquals(4, queried.size)
        assertEquals(listOf(2L, 5L), failures)
    }

    // A network whose resolver refuses the question at once (the network went) fails it, and it is not left open.
    @Test fun aQuestionTheNetworkRefusesFails() {
        val failures = mutableListOf<Long>()
        val asker = SystemDnsAsker(network = 7L, query = { _, _, _, _ -> throw IllegalStateException("gone") },
            answer = { _, _ -> error("answered") }, failed = failures::add)
        asker.ask(1, byteArrayOf(1))
        assertEquals(listOf(1L), failures)
        asker.close()
    }

    // A network that answers inside the query call answers the question it was asked.
    @Test fun anAnswerGivenWhileAskingIsTaken() {
        val answers = mutableListOf<Long>()
        val asker = SystemDnsAsker(network = 7L, query = { _, query, onAnswer, _ -> onAnswer(query); ({}) },
            answer = { id, _ -> answers += id }, failed = { error("failed") })
        asker.ask(1, byteArrayOf(1))
        assertEquals(listOf(1L), answers)
    }
}
