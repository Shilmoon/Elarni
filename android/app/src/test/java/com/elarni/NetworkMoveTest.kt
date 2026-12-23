package com.elarni

import com.elarni.NetworkMove.Link
import com.elarni.NetworkMove.Route
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

/** When the network the core started on leaves (Wi-Fi to mobile data), the core keeps running and its connections with it.
 *  It restarts only when an address the start wrote into its config cannot work on the new network, or an outbound the
 *  start closed now resolves: each row of the decision table. */
class NetworkMoveTest {
    private fun ip(text: String): InetAddress = InetAddress.getByName(text)
    /** Mobile data with IPv4 only. */
    private val ipv4Only = Link(listOf(ip("10.20.30.40")), listOf(Route(ip("0.0.0.0"), 0), Route(ip("10.20.30.0"), 24)), nat64 = false)
    /** Mobile data with IPv4 and IPv6. */
    private val dualStack = Link(listOf(ip("10.20.30.40"), ip("2001:db8:1::40"), ip("fe80::40")),
        listOf(Route(ip("0.0.0.0"), 0), Route(ip("::"), 0), Route(ip("fe80::"), 64)), nat64 = false)
    /** Mobile data with IPv6 only; with [nat64], 464XLAT carries IPv4 over it. */
    private fun ipv6Only(nat64: Boolean) = Link(listOf(ip("2001:db8:1::40"), ip("fe80::40")), listOf(Route(ip("::"), 0), Route(ip("fe80::"), 64)), nat64)
    private fun entry(selected: String?, host: String = "server.example", preference: String = "automatic", strategy: String = "UseIP",
        pinned: Boolean = false, fixed: Boolean = false, written: Boolean = true, closed: String? = null, path: String = "/outbounds/0/settings/address") =
        EndpointTable.Entry(path, "proxy", host, selected?.let(::ip), preference, strategy, pinned, fixed, written, closed)
    private fun answer(vararg addresses: String, host: String = "server.example") = mapOf(host to Result.success(addresses.map(::ip)))
    private fun failed(host: String = "server.example") = mapOf(host to Result.failure<List<InetAddress>>(java.net.UnknownHostException(host)))
    private fun reason(entry: EndpointTable.Entry, answers: Map<String, Result<List<InetAddress>>>, link: Link = dualStack) =
        NetworkMove.restartReason(EndpointTable(listOf(entry)), answers, link)

    @Test fun theSameAddressNeedsNoRestart() {
        assertNull(reason(entry("203.0.113.7"), answer("203.0.113.7")))
        assertNull("A private address the new network gives as well", reason(entry("192.168.1.10"), answer("192.168.1.10")))
    }

    @Test fun anAnswerThatStillHoldsTheAddressNeedsNoRestart() {
        assertNull(reason(entry("192.168.1.10"), answer("192.168.1.11", "192.168.1.10")))
        assertNull(reason(entry("203.0.113.7"), answer("203.0.113.8", "203.0.113.7")))
    }

    // Geo DNS gives each network its nearest address; the old one still reaches the same server from anywhere.
    @Test fun aPublicAddressThatChangedNeedsNoRestart() {
        assertNull(reason(entry("203.0.113.7"), answer("198.51.100.9")))
        assertNull(reason(entry("2001:db8:2::7"), answer("2001:db8:3::9")))
        assertNull("Not private: 172.32/12 lies past 172.16/12", reason(entry("172.32.0.1"), answer("198.51.100.9")))
        assertNull("Not shared address space: 100.128/10 lies past 100.64/10", reason(entry("100.128.0.1"), answer("198.51.100.9")))
    }

    // Wi-Fi's own DNS gave the server's address inside that network; mobile data cannot reach it.
    @Test fun splitDnsAddressThatTheNewNetworkAnswersOtherwiseRestarts() {
        for (local in listOf("192.168.1.10", "10.1.2.3", "172.16.5.5", "169.254.1.1", "100.64.0.1", "100.127.255.254", "fd00::10", "fe80::10")) {
            assertNotNull("$local is reachable only inside the network that gave it", reason(entry(local), answer("203.0.113.7", "2001:db8:2::7")))
        }
    }

    // The new network's resolver sorts the family it can route first, and a restart takes the first address.
    @Test fun anAddressWhoseFamilyTheNewNetworkCannotRouteRestarts() {
        assertNotNull("IPv6 address on IPv4-only mobile data", reason(entry("2001:db8:2::7"), answer("203.0.113.7", "2001:db8:2::7"), ipv4Only))
        assertNotNull("IPv4 address on IPv6-only mobile data", reason(entry("203.0.113.7"), answer("2001:db8:2::7", "203.0.113.7"), ipv6Only(nat64 = false)))
        assertNull("464XLAT carries IPv4 over IPv6-only mobile data", reason(entry("203.0.113.7"), answer("2001:db8:2::7", "203.0.113.7"), ipv6Only(nat64 = true)))
        assertNull("Both families route on a dual-stack network", reason(entry("2001:db8:2::7"), answer("203.0.113.7", "2001:db8:2::7")))
        assertNull("A restart would choose the same address again", reason(entry("2001:db8:2::7"), answer("2001:db8:2::7"), ipv4Only))
        assertNull("The family the preference allows cannot route either", reason(entry("2001:db8:2::7", preference = "ipv6"), answer("2001:db8:2::8", "203.0.113.7"), ipv4Only))
    }

    // "Resolve server until reconnect" keeps the address until the user reconnects.
    @Test fun anExplicitPinNeverRestarts() {
        assertNull(reason(entry("192.168.1.10", pinned = true), answer("203.0.113.7")))
        assertNull(reason(entry("2001:db8:2::7", pinned = true), answer("203.0.113.7"), ipv4Only))
    }

    // A host mapping's or the profile's own addresses, or a numeric server address, are the same on every network.
    @Test fun aStaticMappingNeverRestarts() {
        assertNull(reason(entry("192.168.1.10", fixed = true), answer("203.0.113.7")))
        assertNull(reason(entry("2001:db8:2::7", fixed = true), emptyMap(), ipv4Only))
        assertNull("Blocked by a host mapping", reason(entry(null, fixed = true, closed = "blocked"), answer("203.0.113.7")))
    }

    @Test fun aFailedLookupNeverRestarts() {
        assertNull(reason(entry("192.168.1.10"), failed()))
        assertNull(reason(entry("2001:db8:2::7"), failed(), ipv4Only))
        assertNull("No answer at all", reason(entry("192.168.1.10"), emptyMap()))
        assertNull("An answer without an address the preference allows", reason(entry("192.168.1.10", preference = "ipv4"), answer("2001:db8:2::7")))
    }

    // Without a pin the config holds the server's name, which the core looks up itself for each connection.
    @Test fun anAddressTheConfigDoesNotHoldNeverRestarts() {
        assertNull(reason(entry("192.168.1.10", written = false), answer("203.0.113.7")))
        assertNull(reason(entry("2001:db8:2::7", written = false), answer("203.0.113.7"), ipv4Only))
    }

    @Test fun anOutboundClosedAtStartThatNowResolvesRestarts() {
        assertNotNull(reason(entry(null, closed = "lookup"), answer("203.0.113.7")))
        assertNotNull("Explicit pins do not hold a closed outbound back: it has no address", reason(entry(null, pinned = true, closed = "lookup"), answer("203.0.113.7")))
        assertNotNull("Not written: the start closed it all the same", reason(entry(null, written = false, closed = "lookup"), answer("203.0.113.7")))
        assertNull("Still no answer", reason(entry(null, closed = "lookup"), failed()))
        assertNull("Still no address of the preferred family", reason(entry(null, preference = "ipv6", closed = "noAddress"), answer("203.0.113.7")))
        assertNotNull("Now an address of the preferred family", reason(entry(null, preference = "ipv6", closed = "noAddress"), answer("203.0.113.7", "2001:db8:2::7")))
    }

    // A per-app target closed at start comes back beside the main server, which keeps its address.
    @Test fun oneEndpointDecidesForTheTableAndAHealthyOneHoldsNothingBack() {
        val main = entry("203.0.113.7", host = "main.example")
        val target = entry(null, host = "target.example", closed = "lookup", path = "/outbounds/1/settings/address")
        val answers = answer("203.0.113.7", host = "main.example") + answer("198.51.100.9", host = "target.example")
        assertNotNull(NetworkMove.restartReason(EndpointTable(listOf(main, target)), answers, dualStack))
        assertNull(NetworkMove.restartReason(EndpointTable(listOf(main, target)), answers + failed("target.example"), dualStack))
        assertNull(NetworkMove.restartReason(EndpointTable(listOf(main)), answers, dualStack))
    }

    // Review-2 finding 15: on IPv6-only mobile data without 464XLAT, an optional outbound closed at start whose name now
    // answers with IPv4 only still cannot work; a restart for it would cut the main server's IPv6 flows for nothing.
    @Test fun anAnswerCountsOnlyWhenTheAddressAStartWouldTakeRoutesOnTheNewNetwork() {
        val main = entry("2001:db8:2::7", host = "main.example")
        val optional = entry(null, host = "optional.example", closed = "lookup", path = "/outbounds/1/settings/address")
        val answers = answer("2001:db8:2::7", host = "main.example") + answer("198.51.100.9", host = "optional.example")
        assertNull("A held IPv6 main flow stays; the IPv4-only optional endpoint cannot route",
            NetworkMove.restartReason(EndpointTable(listOf(main, optional)), answers, ipv6Only(nat64 = false)))
        assertNotNull("With 464XLAT it can", NetworkMove.restartReason(EndpointTable(listOf(main, optional)), answers, ipv6Only(nat64 = true)))
        assertNotNull("Dual stack too", NetworkMove.restartReason(EndpointTable(listOf(main, optional)), answers, dualStack))
        assertNotNull("The first address a start takes routes", reason(entry(null, closed = "noAddress"), answer("2001:db8:2::9", "198.51.100.9"), ipv6Only(nat64 = false)))
        // Wi-Fi's split DNS gave a private address; the new network's answer is one it cannot route either.
        assertNull("A private address whose replacement cannot route either", reason(entry("192.168.1.10"), answer("198.51.100.9"), ipv6Only(nat64 = false)))
        assertNotNull(reason(entry("192.168.1.10"), answer("198.51.100.9"), ipv4Only))
    }

    // Review-2 finding 16: a lookup on the new network that fails once (a timeout as mobile data comes up) is tried again,
    // 1 s later and then doubling to 30 s, and the move is complete only once every name answered.
    @Test fun aLookupThatFailedOnTheNewNetworkIsTriedAgainUntilItAnswers() {
        val main = entry("203.0.113.7", host = "main.example")
        val target = entry(null, host = "target.example", closed = "lookup", path = "/outbounds/1/settings/address")
        val move = MoveLookups(EndpointTable(listOf(main, target)))
        assertEquals(listOf("main.example", "target.example"), move.pending)
        assertNull(move.answered(answer("203.0.113.7", host = "main.example") + failed("target.example"), dualStack))
        assertFalse("A name without an answer keeps the move open", move.complete)
        assertEquals("Only it is looked up again", listOf("target.example"), move.pending)
        assertEquals(1.0, move.delay(), 0.0)
        assertNotNull("The retry on the same network answers with a routable address: the core restarts",
            move.answered(answer("198.51.100.9", host = "target.example"), dualStack))
        assertTrue(move.complete)

        val local = MoveLookups(EndpointTable(listOf(entry("192.168.1.10"))))
        assertNull(local.answered(failed(), dualStack))
        assertNull("Still no answer", local.answered(emptyMap(), dualStack))
        assertFalse(local.complete)
        assertNotNull("Wi-Fi's private address is replaced once the new network answers", local.answered(answer("203.0.113.7"), dualStack))

        val backoff = MoveLookups(EndpointTable(listOf(target)))
        assertEquals(listOf(1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0), List(7) { backoff.delay() })
        val gone = MoveLookups(EndpointTable(listOf(target)))
        assertNull("Without the new network's link nothing is decided", gone.answered(answer("198.51.100.9", host = "target.example"), null))
        assertEquals(listOf("target.example"), gone.pending)
        val answered = MoveLookups(EndpointTable(listOf(main)))
        assertNull(answered.answered(answer("203.0.113.7", host = "main.example"), dualStack))
        assertTrue("Every name answered: the move is complete", answered.complete)
    }

    // Review-3 finding 38: A left and the core followed B, where the optional endpoint's lookup timed out. C then becomes the
    // default while B stays. B's retry answers with an address that works on B: acting on it would restart the core's
    // sessions, which already use C. The answer is dropped, and the names stay for the check of the network that follows.
    @Test fun aRetryOnTheNetworkTheCoreFollowedDoesNotActOnceAnotherOneIsSelected() {
        val main = entry("203.0.113.7", host = "main.example")
        val optional = entry(null, host = "optional.example", closed = "lookup", path = "/outbounds/1/settings/address")
        val watch = NetworkWatch()
        for (network in 1L..3L) { watch.available(network); watch.link(network, "if$network") }
        assertFalse(watch.changed(used = 1, selected = 1))
        assertTrue(watch.defaultAvailable(2))
        assertTrue("A leaves", watch.changed(left = 1, used = 1, selected = 2))
        val check = MoveCheck(2L, path = 1, table = EndpointTable(listOf(main, optional)), generation = watch.generation)
        val first = check.generation
        assertTrue(check.holds(first, watch.generation))
        assertNull(check.lookups.answered(answer("203.0.113.7", host = "main.example") + failed("optional.example"), dualStack))
        check.followed = true
        assertEquals(listOf("optional.example"), check.lookups.pending)
        // B's retry is under way; C becomes the default while B stays.
        val retry = check.generation
        assertTrue(watch.defaultAvailable(3))
        assertFalse("B's retry answers on a newer path: dropped", check.holds(retry, watch.generation))
        assertFalse("The repository's pass for C ends the check", check.moved(3L, watch.generation))
        assertEquals("The names stay pending for the next network's check", listOf("optional.example"), check.lookups.pending)
        // B's own link changing keeps the check, which holds for that newer generation; a round begun before does not act.
        val kept = MoveCheck(2L, path = 1, table = EndpointTable(listOf(optional)), generation = watch.generation)
        val begun = kept.generation
        assertTrue(watch.link(2, "rmnet0 100.64.0.9/30"))
        assertTrue(watch.changed(link = 2, used = 2, selected = 2))
        assertTrue(kept.moved(2L, watch.generation))
        assertFalse(kept.holds(begun, watch.generation))
        assertTrue(kept.holds(kept.generation, watch.generation))
    }

    // Review-3 finding 39: Android publishes a NAT64 prefix before 464XLAT runs, and keeps it when CLAT failed. IPv4 counts as
    // routed on an IPv6-only link only once CLAT's interface ("v4-" and the link's own, as AOSP's Nat464Xlat names it) is
    // up with an IPv4 address.
    @Test fun aNat64PrefixCountsOnlyOnceTheClatInterfaceCarriesIPv4() {
        assertEquals("v4-rmnet0", NetworkMove.clatInterface("rmnet0"))
        val optional = entry(null, host = "optional.example", closed = "lookup")
        val answers = answer("198.51.100.9", host = "optional.example")
        fun restarts(translates: Boolean) = reason(optional, answers, ipv6Only(translates))
        assertNull("Prefix, CLAT absent: no restart for an IPv4-only endpoint", restarts(NetworkMove.translates(prefix = true, clat = null)))
        assertNull("CLAT up without its IPv4 address yet", restarts(NetworkMove.translates(prefix = true, clat = listOf(ip("fe80::4")))))
        assertNotNull("CLAT up: the restart takes the IPv4 address", restarts(NetworkMove.translates(prefix = true, clat = listOf(ip("192.0.0.4")))))
        assertNull("No prefix: no 464XLAT", restarts(NetworkMove.translates(prefix = false, clat = listOf(ip("192.0.0.4")))))
        assertNull("An interface this host does not have", NetworkMove.clat("elarni-test-absent0"))
        assertNull(NetworkMove.clat(null))
    }

    // Review-3 finding 40: B's DNS answers before B has a route to the address. The answer stays, waiting for the route, and
    // is judged again on each change of B's link; the move is complete only once nothing waits. The route then arriving on the
    // same network restarts the core for the closed outbound without B leaving first.
    @Test fun anAnswerBeforeItsRouteIsJudgedAgainWhenTheRouteArrives() {
        val main = entry("2001:db8:2::7", host = "main.example")
        val optional = entry(null, host = "optional.example", closed = "lookup", path = "/outbounds/1/settings/address")
        val answers = answer("2001:db8:2::7", host = "main.example") + answer("198.51.100.9", host = "optional.example")
        val move = MoveLookups(EndpointTable(listOf(main, optional)))
        assertNull("No IPv4 route on B yet", move.answered(answers, ipv6Only(nat64 = false)))
        assertFalse("The answer waits for its route", move.complete)
        assertEquals("No new lookups for it", emptyList<String>(), move.pending)
        assertEquals(listOf("optional.example"), move.routePending)
        assertNull("Another change of B's link without the route", move.relinked(ipv6Only(nat64 = false)))
        assertFalse(move.complete)
        assertNotNull("The route arrives on the same network: the core restarts", move.relinked(dualStack))
        assertTrue(move.complete)

        // CLAT coming up on B, a change of its link too.
        val clat = MoveLookups(EndpointTable(listOf(main, optional)))
        assertNull(clat.answered(answers, ipv6Only(NetworkMove.translates(prefix = true, clat = null))))
        assertFalse(clat.complete)
        assertNotNull(clat.relinked(ipv6Only(NetworkMove.translates(prefix = true, clat = listOf(ip("192.0.0.4"))))))

        // A failed lookup keeps its timed retries beside an answer that waits for its route.
        val other = entry(null, host = "other.example", closed = "lookup", path = "/outbounds/2/settings/address")
        val both = MoveLookups(EndpointTable(listOf(main, optional, other)))
        assertNull(both.answered(answers + failed("other.example"), ipv6Only(nat64 = false)))
        assertEquals(listOf("other.example"), both.pending)
        assertEquals(listOf("optional.example"), both.routePending)
        assertEquals(1.0, both.delay(), 0.0)
        // An answer whose address routes, and needs no restart, waits for nothing.
        val done = MoveLookups(EndpointTable(listOf(main)))
        assertNull(done.answered(answer("2001:db8:2::7", host = "main.example"), ipv6Only(nat64 = false)))
        assertTrue(done.complete)
    }

    @Test fun aRoutablePublicSelectedAddressDoesNotStayRoutePending() {
        val publicEntry = entry("203.0.113.7", host = "main.example")
        val move = MoveLookups(EndpointTable(listOf(publicEntry)))
        assertNull(move.answered(answer("2001:db8::7", "203.0.113.7", host = "main.example"), ipv4Only))
        assertEquals("Public routable address never needs a restart when IPv6 arrives", emptyList<String>(), move.routePending)
        assertTrue("Move completes without waiting on an irrelevant IPv6 route", move.complete)

        // A local selected address that is still present in the new network's answer needs no restart either.
        val localKept = MoveLookups(EndpointTable(listOf(entry("192.168.1.10", host = "lan.example"))))
        assertNull(localKept.answered(answer("2001:db8::7", "192.168.1.10", host = "lan.example"), ipv4Only))
        assertEquals(emptyList<String>(), localKept.routePending)
        assertTrue(localKept.complete)

        // A local selected address absent from the new answer DOES wait when the replacement's route is missing.
        val localMissing = MoveLookups(EndpointTable(listOf(entry("192.168.1.10", host = "lan.example"))))
        assertNull(localMissing.answered(answer("2001:db8::7", host = "lan.example"), ipv4Only))
        assertEquals(listOf("lan.example"), localMissing.routePending)
        assertFalse(localMissing.complete)
        assertNotNull(localMissing.relinked(dualStack))
        assertTrue(localMissing.complete)

        // An unroutable selected address DOES wait when the replacement's route is not yet installed.
        val noRoutesYet = Link(emptyList(), emptyList(), nat64 = false)
        val unroutable = MoveLookups(EndpointTable(listOf(entry("2001:db8::7", host = "main.example"))))
        assertNull(unroutable.answered(answer("203.0.113.7", host = "main.example"), noRoutesYet))
        assertEquals(listOf("main.example"), unroutable.routePending)
        assertNotNull(unroutable.relinked(ipv4Only))
        assertTrue(unroutable.complete)
    }

    @Test fun linkSignatureIgnoresAddressRotationsWithinTheSameFamily() {
        val routes = listOf("0.0.0.0/0>10.0.0.1@wlan0:1", "::/0>fe80::1@wlan0:1")
        val initial = NetworkMove.linkSignature("wlan0", nat64 = false,
            listOf(ip("10.0.0.5"), ip("2001:db8:1::10"), ip("fe80::10")), routes)
        val privacyAdded = NetworkMove.linkSignature("wlan0", nat64 = false,
            listOf(ip("10.0.0.5"), ip("2001:db8:1::10"), ip("2001:db8:1::abcd"), ip("fe80::10")), routes)
        val privacyRotated = NetworkMove.linkSignature("wlan0", nat64 = false,
            listOf(ip("10.0.0.5"), ip("2001:db8:1::ef01"), ip("fe80::10")), routes)
        assertEquals("Adding an IPv6 temporary privacy address does not move the path", initial, privacyAdded)
        assertEquals("Rotating an IPv6 temporary privacy address does not move the path", initial, privacyRotated)

        val gatewayChanged = NetworkMove.linkSignature("wlan0", nat64 = false,
            listOf(ip("10.0.0.5"), ip("2001:db8:1::10"), ip("fe80::10")),
            listOf("0.0.0.0/0>10.0.0.254@wlan0:1", "::/0>fe80::1@wlan0:1"))
        val clatUp = NetworkMove.linkSignature("wlan0", nat64 = true,
            listOf(ip("10.0.0.5"), ip("2001:db8:1::10"), ip("fe80::10")), routes)
        val v4Lost = NetworkMove.linkSignature("wlan0", nat64 = false,
            listOf(ip("2001:db8:1::10"), ip("fe80::10")), routes)
        val v6OnlyLinkLocal = NetworkMove.linkSignature("wlan0", nat64 = false,
            listOf(ip("10.0.0.5"), ip("fe80::10")), routes)
        assertFalse("Gateway change moves the path", initial == gatewayChanged)
        assertFalse("464XLAT change moves the path", initial == clatUp)
        assertFalse("Losing IPv4 moves the path", initial == v4Lost)
        assertFalse("Losing global IPv6 moves the path", initial == v6OnlyLinkLocal)
    }

    @Test fun moveCheckTracksDroppedRestartAcrossLinkUpdate() {
        val watch = NetworkWatch()
        watch.available(1); watch.available(2)
        watch.defaultAvailable(2)
        val check = MoveCheck(2L, path = 1, table = EndpointTable(listOf(entry("192.168.1.10"))), generation = watch.generation)
        check.followed = true
        val begun = check.generation
        assertNotNull(check.lookups.answered(answer("203.0.113.7"), ipv6Only(nat64 = true)))
        // Restart decided at `begun` is dropped when CLAT/route updates on network 2.
        watch.link(2, "rmnet0 464xlat:true v4:false v6:true")
        assertFalse(watch.link(2, "rmnet0 464xlat:true v4:false v6:true"))
        assertTrue(watch.link(2, "rmnet0 464xlat:true v4:true v6:true"))
        assertTrue(watch.changed(link = 2, used = 2, selected = 2))
        assertFalse("Decision from old generation is dropped", PathDecision(watch, begun).current)
        check.restartDropped = true
        // When observeNetwork runs for the new generation, check stays on network 2 and relinked re-decides the restart.
        assertTrue(check.moved(2L, watch.generation))
        assertTrue(PathDecision(watch, check.generation).current)
        assertNotNull(check.lookups.relinked(dualStack))
    }

    @Test fun theFamilyPreferenceAndStrategySelectAsTheStartDid() {
        val both = listOf(ip("2001:db8:2::7"), ip("203.0.113.7"))
        assertEquals(listOf(ip("203.0.113.7")), Engine.select(both, "ipv4", "UseIPv6"))
        assertEquals(listOf(ip("2001:db8:2::7")), Engine.select(both, "ipv6", "UseIPv4"))
        assertEquals(listOf(ip("203.0.113.7"), ip("2001:db8:2::7")), Engine.select(both, "automatic", "UseIPv4v6"))
        assertEquals(listOf(ip("2001:db8:2::7")), Engine.select(both, "automatic", "ForceIPv6"))
        assertEquals(both, Engine.select(both, "automatic", "AsIs"))
        assertEquals(listOf(ip("2001:db8:2::7")), Engine.select(listOf(ip("2001:db8:2::7")), "automatic", "UseIPv4"))
        assertEquals(emptyList<InetAddress>(), Engine.select(listOf(ip("2001:db8:2::7")), "automatic", "ForceIPv4"))
    }

    @Test fun onlyNamesThatCanChangeTheDecisionAreLookedUpAgain() {
        val table = EndpointTable(listOf(
            entry("203.0.113.7", host = "written.example"),
            entry("203.0.113.8", host = "pinned.example", pinned = true),
            entry("203.0.113.9", host = "unwritten.example", written = false),
            entry("203.0.113.10", host = "static.example", fixed = true),
            entry(null, host = "closed.example", closed = "lookup"),
            entry(null, host = "blocked.example", fixed = true, closed = "blocked"),
            entry("203.0.113.7", host = "written.example", path = "/outbounds/2/settings/address")))
        assertEquals(listOf("written.example", "closed.example"), table.names())
    }

    /** An XDNS outbound's resolver at [address] as a start records it (Engine.prepareTunnel): used when [selected], else left
     *  out for its route ("noRoute") or as [closed] says. */
    private fun resolver(address: String, index: Int, selected: Boolean = true, closed: String? = if (selected) null else "noRoute", preference: String = "automatic") =
        entry(address.takeIf { selected }, host = address, preference = preference, strategy = "AsIs", fixed = true, written = false, closed = closed,
            path = "/outbounds/0/streamSettings/finalmask/udp/0/settings/resolvers/0/addrs/$index").copy(resolver = ip(address))

    // An XDNS outbound's resolvers are the provider's literals: a move looks no resolver up. One the family preference left out
    // at start stays out: nothing on another network changes that, and the one in use is all a restart would take.
    @Test fun anXdnsOutboundsResolversAreNeverLookedUpOrRestartedForOnAMove() {
        val table = EndpointTable(listOf(resolver("192.0.2.53", 0), resolver("2001:db8::53", 1, selected = false, closed = "noAddress", preference = "ipv4")))
        assertEquals(emptyList<String>(), table.names())
        val answers = answer("198.51.100.53", host = "192.0.2.53") + answer("2001:db8::54", host = "2001:db8::53")
        for (link in listOf(ipv4Only, dualStack, ipv6Only(nat64 = false), ipv6Only(nat64 = true))) {
            assertNull(NetworkMove.restartReason(table, answers, link))
            val lookups = MoveLookups(table)
            assertTrue(lookups.complete)
            assertNull(lookups.answered(answers, link))
            assertTrue(lookups.complete)
        }
    }

    // A start leaves out an XDNS resolver its link cannot route (Engine.leftOut). A move restarts the core only when none of the
    // resolvers it uses routes on the new link and one the start left out does; one the family preference left out never.
    @Test fun anXdnsOutboundRestartsOnlyWhenNoResolverItUsesRoutesAndOneLeftOutWould() {
        fun move(table: EndpointTable, link: Link) = NetworkMove.restartReason(table, emptyMap(), link)
        // Started on IPv4-only Wi-Fi, which left the IPv6 resolver out.
        val fromIpv4 = EndpointTable(listOf(resolver("192.0.2.53", 0), resolver("2001:db8::53", 1, selected = false)))
        assertNotNull("IPv6-only mobile data without 464XLAT", move(fromIpv4, ipv6Only(nat64 = false)))
        assertNotNull("A NAT64 prefix alone", move(fromIpv4, ipv6Only(nat64 = NetworkMove.translates(prefix = true, clat = null))))
        assertNull("464XLAT carries the IPv4 resolver", move(fromIpv4, ipv6Only(nat64 = true)))
        assertNull(move(fromIpv4, dualStack))
        // Started on IPv6-only data without 464XLAT, which left the IPv4 resolver out.
        val fromIpv6 = EndpointTable(listOf(resolver("192.0.2.53", 0, selected = false), resolver("2001:db8::53", 1)))
        assertNotNull(move(fromIpv6, ipv4Only))
        assertNull(move(fromIpv6, dualStack))
        // Mixed in use: the resolver that routes keeps the outbound working.
        assertNull(move(EndpointTable(listOf(resolver("192.0.2.53", 0), resolver("2001:db8::53", 1))), ipv6Only(nat64 = false)))
        // None was usable and the outbound closed: a link that routes one restarts the core, another does not.
        val closed = EndpointTable(listOf(resolver("192.0.2.53", 0, selected = false), resolver("198.51.100.53", 1, selected = false)))
        assertNotNull(move(closed, ipv4Only))
        assertNull(move(closed, ipv6Only(nat64 = false)))
        // An ordinary endpoint beside them keeps its own decision.
        assertNull(move(EndpointTable(fromIpv4.entries + entry("203.0.113.7", fixed = true)), dualStack))
    }

    // Mobile data comes up before its route: with no resolver it uses routing, the move check waits for a link that routes one
    // the start left out, instead of ending with the outbound stuck; a resolver in use that routes again ends the wait.
    @Test fun anXdnsMoveWaitsForTheRouteOfAResolverTheStartLeftOut() {
        val noRoutes = Link(listOf(ip("10.20.30.40")), emptyList(), nat64 = false)
        val lookups = MoveLookups(EndpointTable(listOf(resolver("2001:db8::53", 0), resolver("192.0.2.53", 1, selected = false))))
        assertNull(lookups.answered(emptyMap(), noRoutes))
        assertFalse(lookups.complete)
        assertNotNull(lookups.relinked(ipv4Only))
        val back = MoveLookups(EndpointTable(listOf(resolver("2001:db8::53", 0), resolver("192.0.2.53", 1, selected = false))))
        assertNull(back.answered(emptyMap(), noRoutes))
        assertNull(back.relinked(dualStack))
        assertTrue(back.complete)
        // One the family preference left out gives nothing to wait for.
        val preferred = MoveLookups(EndpointTable(listOf(resolver("2001:db8::53", 0), resolver("192.0.2.53", 1, selected = false, closed = "noAddress"))))
        assertNull(preferred.answered(emptyMap(), noRoutes))
        assertTrue(preferred.complete)
    }

    /** Started on IPv4-only Wi-Fi, which left the IPv6 resolver out. */
    private val fromIpv4 = EndpointTable(listOf(resolver("192.0.2.53", 0), resolver("2001:db8::53", 1, selected = false)))

    // Wi-Fi loses IPv4 and keeps IPv6 without leaving the network list, or a new physical default replaces it while the old
    // network stays listed: no move check runs yet, as ordinary endpoints wait for the old network to leave. The repository
    // judges XDNS resolvers on the selected link (which new sockets use), without a lookup.
    @Test fun anXdnsOutboundRestartsWhenItsNetworksLinkChangesInPlace() {
        var reads = 0
        fun relink(table: EndpointTable, link: Link?, selected: String? = "wifi", networks: List<String> = listOf("wifi", "data")) =
            NetworkMove.relinkReason(table, "wifi", selected, networks) { reads++; link }
        assertNotNull("IPv4-only becomes IPv6-only", relink(fromIpv4, ipv6Only(nat64 = false)))
        assertNull("The resolver in use still routes", relink(fromIpv4, dualStack))
        assertNull("464XLAT carries the resolver in use", relink(fromIpv4, ipv6Only(nat64 = true)))
        assertNull("No link to judge", relink(fromIpv4, null))
        reads = 0
        assertNull("The network left: its move check decides", relink(fromIpv4, ipv6Only(nat64 = false), networks = listOf("data")))
        assertNull("Offline has no selected link", relink(fromIpv4, ipv6Only(nat64 = false), selected = null))
        assertNull("Ordinary endpoints keep the core", relink(EndpointTable(listOf(entry("203.0.113.7"))), ipv6Only(nat64 = false)))
        assertEquals("None of these reads the link", 0, reads)
    }

    @Test fun aNewPhysicalDefaultWithPreviousNetworkStillListedReevaluatesXdnsResolvers() {
        val fromIpv6 = EndpointTable(listOf(resolver("192.0.2.53", 0, selected = false), resolver("2001:db8::53", 1)))
        val both = listOf("wifi", "data")
        // IPv4 -> IPv6 and reverse with previous network still listed (reads selected link, not retained old link).
        val readFrom = mutableListOf<String>()
        val v4ToV6 = mapOf("wifi" to ipv4Only, "data" to ipv6Only(nat64 = false))
        assertNotNull(NetworkMove.relinkReason(fromIpv4, "wifi", "data", both) { readFrom += it; v4ToV6[it] })
        assertEquals(listOf("data"), readFrom)
        readFrom.clear()
        val v6ToV4 = mapOf("data" to ipv6Only(nat64 = false), "wifi" to ipv4Only)
        assertNotNull(NetworkMove.relinkReason(fromIpv6, "data", "wifi", both) { readFrom += it; v6ToV4[it] })
        assertEquals(listOf("wifi"), readFrom)

        // Compatible changes require no restart; retained old link becoming incompatible does not override selected link.
        val relink = ResolverRelink<String>(); var reads = 0
        val links = mutableMapOf<String, Link?>("wifi" to ipv4Only, "data" to dualStack)
        assertNull(relink.reason(fromIpv4, "wifi", "data", both, observed = 2L) { reads++; links[it] })
        assertEquals(1, reads)
        links["wifi"] = ipv6Only(nat64 = false)
        assertNull(relink.reason(fromIpv4, "wifi", "data", both, observed = 2L) { reads++; links[it] })
        assertEquals("Cached for same generation and selected link", 1, reads)
        assertNull(NetworkMove.relinkReason(fromIpv4, "wifi", "data", both) { ipv6Only(nat64 = true) })
        assertNull(NetworkMove.relinkReason(fromIpv6, "data", "wifi", both) { dualStack })
        assertNull(NetworkMove.relinkReason(EndpointTable(listOf(resolver("192.0.2.53", 0),
            resolver("2001:db8::53", 1, selected = false, closed = "noAddress"))), "wifi", "data", both) { ipv6Only(nat64 = false) })
        links["data"] = ipv6Only(nat64 = false)
        assertNotNull(relink.reason(fromIpv4, "wifi", "data", both, observed = 3L) { reads++; links[it] })

        // Late link data: null leaves generation unjudged; first link sets hasLink without bumping path; later routes restart.
        val late = ResolverRelink<String>(); val watch = NetworkWatch()
        watch.available(1); watch.link(1, "wlan0 v4"); watch.defaultAvailable(1)
        watch.available(2); assertFalse(watch.hasLink(2)); assertTrue(watch.defaultAvailable(2))
        val gen = watch.generation
        assertNull(late.reason(fromIpv4, "wifi", "data", both, gen, watch.generation) { null })
        assertFalse(watch.link(2, "rmnet0 v6")); assertTrue(watch.hasLink(2)); assertEquals(gen, watch.generation)
        assertNotNull(late.reason(fromIpv4, "wifi", "data", both, gen, watch.generation) { ipv6Only(nat64 = false) })
        val noRoutes = Link(listOf(ip("2001:db8:1::40")), emptyList(), nat64 = false)
        val lateRoute = ResolverRelink<String>()
        assertNull(lateRoute.reason(fromIpv4, "wifi", "data", both, 10L) { noRoutes })
        assertNotNull(lateRoute.reason(fromIpv4, "wifi", "data", both, 11L) { ipv6Only(nat64 = false) })

        // Generation protection and ordinary endpoint policy preservation.
        val guarded = ResolverRelink<String>(); val decision = PathDecision(watch, gen)
        assertTrue(decision.current); assertTrue(watch.defaultAvailable(3)); assertFalse(decision.current)
        var skippedReads = 0
        assertNull(guarded.reason(fromIpv4, "wifi", "data", both, gen, watch.generation) { skippedReads++; ipv6Only(nat64 = false) })
        assertNull(relink.reason(EndpointTable(listOf(entry("203.0.113.7"))), "wifi", "data", both, 99L) { skippedReads++; ipv6Only(nat64 = false) })
        assertEquals(0, skippedReads)
        assertNotNull(guarded.reason(fromIpv4, "wifi", "data", both, watch.generation, watch.generation) { ipv6Only(nat64 = false) })
        val mixed = EndpointTable(listOf(entry("203.0.113.7"), resolver("192.0.2.53", 0), resolver("2001:db8::53", 1)))
        assertNull(NetworkMove.relinkReason(mixed, "wifi", "data", both) { ipv6Only(nat64 = false) })
    }

    // Mobile data replaced Wi-Fi before Android had its link: with no name to look up, the first round judged nothing and the
    // check ended, and the link that came later was never judged. The check reads the link again until it has one.
    @Test fun anXdnsMoveCheckWaitsForTheLinkOfANetworkThatHasNoneYet() {
        val check = MoveCheck("data", 1, fromIpv4, 1)
        val lookups = check.lookups
        assertEquals(emptyList<String>(), lookups.pending)
        assertNull(lookups.answered(emptyMap(), null))
        assertFalse("No link judged yet", lookups.complete)
        assertTrue("The next round reads the link", lookups.again)
        assertNotNull("That round finds IPv6-only data", lookups.answered(emptyMap(), ipv6Only(nat64 = false)))
        // A change of the link that comes first is judged on it, as a route that came later is.
        val relinked = MoveCheck("data", 1, fromIpv4, 1)
        assertNull(relinked.lookups.answered(emptyMap(), null))
        assertTrue(relinked.moved("data", 2))
        assertNotNull(relinked.lookups.relinked(ipv6Only(nat64 = false)))
        // A link where the resolver in use routes ends the check, and nothing is read again.
        val routed = MoveLookups(fromIpv4)
        assertNull(routed.answered(emptyMap(), null))
        assertNull(routed.answered(emptyMap(), ipv4Only))
        assertTrue(routed.complete)
        assertFalse(routed.again)
        // Nothing left out for its route, or ordinary endpoints with no name to look up: no link can restart, as before.
        for (table in listOf(EndpointTable(listOf(resolver("192.0.2.53", 0), resolver("2001:db8::53", 1))), EndpointTable(listOf(entry("203.0.113.7", fixed = true))))) {
            val other = MoveLookups(table)
            assertNull(other.answered(emptyMap(), null))
            assertTrue(other.complete)
            assertFalse(other.again)
        }
    }

    @Test fun localAddresses() {
        for (address in listOf("10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.0.1", "169.254.0.1", "100.64.0.1", "fc00::1", "fdff::1", "fe80::1", "febf::1"))
            assertTrue(address, NetworkMove.local(ip(address)))
        for (address in listOf("9.255.255.255", "172.15.0.1", "172.32.0.1", "100.63.255.255", "100.128.0.1", "203.0.113.7", "2001:db8::1", "fec0::1", "fbff::1"))
            assertFalse(address, NetworkMove.local(ip(address)))
    }

    // Registering a callback replays each network's state; Android also repeats capability updates such as signal strength.
    @Test fun networkCallbacksCountOnlyWhatChanged() {
        val watch = NetworkWatch()
        assertTrue("A new network", watch.available(1))
        assertFalse("Its first capabilities are part of its arrival", watch.capabilities(1, "validated wifi"))
        assertFalse("Its first link properties too", watch.link(1, "10.0.0.5/24 default"))
        assertFalse("The same network again", watch.available(1))
        assertFalse("A signal strength update", watch.capabilities(1, "validated wifi"))
        assertTrue("Validation lost", watch.capabilities(1, "wifi"))
        assertFalse(watch.link(1, "10.0.0.5/24 default"))
        assertTrue("Another address", watch.link(1, "10.0.0.6/24 default"))
        assertTrue(watch.lost(1))
        assertFalse("Lost once", watch.lost(1))
        assertFalse("A late update of a lost network", watch.link(1, "10.0.0.7/24 default"))
        assertTrue("Back again", watch.available(1))
        assertFalse(watch.capabilities(1, "wifi"))
    }

    @Test fun theDefaultNetworkMovesOnlyToAnotherOne() {
        val watch = NetworkWatch()
        assertTrue(watch.defaultAvailable(1))
        assertFalse("The same default again", watch.defaultAvailable(1))
        assertTrue(watch.defaultAvailable(2))
        assertFalse("The old default's loss after the move", watch.defaultLost(1))
        assertTrue(watch.defaultLost(2))
        assertTrue(watch.defaultAvailable(2))
    }

    // Android may report this app's own VPN as its default network although the VPN leaves the app out; its core's sockets
    // keep the physical network, so neither the VPN's coming nor its going is a change of their path. Found on a OnePlus 12.
    @Test fun thisAppsOwnVpnAsTheDefaultIsNoMove() {
        val watch = NetworkWatch()
        assertTrue(watch.defaultAvailable(1))
        val generation = watch.generation
        assertFalse("This app's own VPN became the default", watch.defaultAvailable(9, ownVpn = true))
        assertFalse("Its loss", watch.defaultLost(9))
        assertFalse("The physical default again", watch.defaultAvailable(1))
        assertEquals(generation, watch.generation)
        assertTrue("Another physical network after it", watch.defaultAvailable(2))
    }

    // While Android reports this app's own VPN as default, the default callback stops reporting physical handovers;
    // changed() must track selected physical network moves instead, and disconnecting the VPN must not fire a second move.
    @Test fun physicalMoveWhileOwnVpnShadowsDefaultStillMovesAndDoesNotReplayOnStop() {
        val watch = NetworkWatch()
        assertFalse(watch.changed(used = 2, selected = 2))
        assertTrue(watch.defaultAvailable(2))
        assertFalse("Own VPN shadows default", watch.defaultAvailable(9, ownVpn = true))
        val before = watch.generation

        // A standby network that does not change the selected physical network is no move.
        assertFalse("Standby network arriving", watch.changed(used = 2, selected = 2))
        assertEquals(before, watch.generation)

        // Wi-Fi (1) arrives and becomes preferred over Cellular (2), while Cellular stays up (left = null, selfOnly = false).
        assertTrue("Physical move while shadowed", watch.changed(used = 2, selected = 1))
        assertEquals(before + 1, watch.generation)

        // Going offline and coming back online on Wi-Fi (3) while shadowed both count as moves.
        assertTrue("Offline while shadowed", watch.changed(left = 1, used = 1, selected = null))
        assertTrue("Back online while shadowed", watch.changed(used = 1, selected = 3))
        val afterOnline = watch.generation

        // Rebuilding the own VPN (10 arrives before old 9 is lost) keeps shadowing without a spurious move.
        assertFalse("Replacement own VPN", watch.defaultAvailable(10, ownVpn = true))
        assertFalse("Old own VPN lost", watch.defaultLost(9))
        assertTrue("Physical move after rebuild", watch.changed(used = 3, selected = 4))
        val afterMove = watch.generation
        assertEquals(afterOnline + 1, afterMove)

        // Stopping the VPN hands default back to physical network 4, which is already the active path.
        assertFalse("Own VPN stopped", watch.defaultLost(10))
        assertFalse("Physical default restored to same network", watch.defaultAvailable(4))
        assertEquals(afterMove, watch.generation)

        // Another app's VPN (ownVpn = false) DOES move the path both when arriving and leaving.
        assertTrue("Third-party VPN became default", watch.defaultAvailable(88, ownVpn = false))
        assertTrue("Third-party VPN left", watch.defaultLost(88))
        assertTrue("Physical default after third-party VPN", watch.defaultAvailable(4))
    }

    @Test fun ownVpnAlreadyDefaultAtStartupDoesNotFireSpuriousMoveOnStop() {
        // Order A: changed() sees physical network 1 before default callback replays own VPN 9.
        val first = NetworkWatch()
        assertFalse(first.changed(used = 1, selected = 1))
        assertFalse(first.defaultAvailable(9, ownVpn = true))
        val genA = first.generation
        assertFalse(first.defaultLost(9))
        assertFalse(first.defaultAvailable(1))
        assertEquals(genA, first.generation)

        // Order B: default callback replays own VPN 9 before changed() sees physical network 1.
        val second = NetworkWatch()
        assertFalse(second.defaultAvailable(9, ownVpn = true))
        assertFalse(second.changed(used = 1, selected = 1))
        val genB = second.generation
        assertFalse(second.defaultLost(9))
        assertFalse(second.defaultAvailable(1))
        assertEquals(genB, second.generation)
    }

    // P1 #1: Wi-Fi joins while VPN is establishing on cellular; physical callback updates selected to Wi-Fi before
    // own VPN enters shadowing. Entering shadowing must reconcile cellular -> Wi-Fi once and not replay it on VPN stop.
    @Test fun handoverObservedJustBeforeOwnVpnEntersShadowingIsReconciledOnce() {
        val watch = NetworkWatch()
        assertFalse(watch.changed(used = 2, selected = 2))
        assertTrue(watch.defaultAvailable(2))
        val before = watch.generation
        // Physical callback observes Wi-Fi (1) while still unshadowed (cellular 2 still up, selfOnly = false).
        assertFalse("Unshadowed physical callback records selected without moving", watch.changed(used = 2, selected = 1))
        assertEquals(before, watch.generation)
        // Own VPN (9) now becomes default before defaultCallback delivered Wi-Fi (1).
        assertTrue("Entering shadowing must report the pending 2 -> 1 handover once", watch.defaultAvailable(9, ownVpn = true))
        assertEquals(before + 1, watch.generation)
        // Repeating own VPN capabilities or stopping the VPN on Wi-Fi (1) must NOT fire another move.
        assertFalse("Repeat own VPN callback", watch.defaultAvailable(9, ownVpn = true))
        assertFalse("Own VPN lost", watch.defaultLost(9))
        assertFalse("Default restored to Wi-Fi (1)", watch.defaultAvailable(1))
        assertEquals(before + 1, watch.generation)
    }

    // P1 #2: After Wi-Fi takes over from cellular, cellular later leaves while Engine.network still names cellular.
    // Core cleanup still runs (moved = true), but activePathChanged must be false so fetches started on Wi-Fi stay alive.
    @Test fun lateLossOfRetiredNetworkDoesNotCancelFetchesOnReplacementPath() {
        val watch = NetworkWatch()
        assertFalse(watch.changed(used = 2, selected = 2))
        assertTrue(watch.defaultAvailable(2))
        assertFalse(watch.defaultAvailable(9, ownVpn = true))

        // Handover cellular (2) -> Wi-Fi (1) while cellular remains up: both moved and activePathChanged are true.
        val handover = watch.changedDetails(used = 2, selected = 1)
        assertEquals(NetworkWatch.Change(moved = true, activePathChanged = true), handover)

        // Later cellular (2) finally disconnects while Wi-Fi (1) stays selected: core cleans up (moved = true),
        // but new sockets' active path did not change again (activePathChanged = false).
        val retired = watch.changedDetails(left = 2, used = 2, selected = 1)
        assertEquals(NetworkWatch.Change(moved = true, activePathChanged = false), retired)

        // A link-property change on the active Wi-Fi (1) tells the core (moved = true) without cancelling in-flight fetches.
        val linkMoved = watch.changedDetails(link = 1, used = 1, selected = 1)
        assertEquals(NetworkWatch.Change(moved = true, activePathChanged = false), linkMoved)

        // Same when unshadowed (VPN off): a link-property change on the selected network never cancels in-flight fetches.
        val unshadowed = NetworkWatch()
        assertFalse(unshadowed.changed(used = 1, selected = 1))
        assertTrue(unshadowed.defaultAvailable(1))
        assertEquals(NetworkWatch.Change(moved = true, activePathChanged = false),
            unshadowed.changedDetails(link = 1, used = 1, selected = 1))
    }

    // Inside its own VPN the app's default network is the VPN, so the physical network the core uses changes without it.
    @Test fun theSelectedPhysicalNetworkChangesOnlyWhenAnotherIsSelected() {
        val watch = NetworkWatch()
        assertFalse("The first reading is no change", watch.selected(1))
        assertFalse(watch.selected(1))
        assertTrue(watch.selected(2))
        assertTrue("Offline", watch.selected(null))
        assertFalse(watch.selected(null))
        assertTrue(watch.selected(2))
    }

    @Test fun sleepClockIgnoresShortSleepAndFiresOnceOnLongSleep() {
        val clock = SleepClock()
        assertFalse("Wake without prior sleep", clock.noteWake(10_000L))
        clock.noteSleep(0L)
        assertFalse("Short sleep under 10m does not fire", clock.noteWake(SleepClock.LONG_SLEEP_MS - 1L))
        assertFalse("Repeated wake without sleep does not fire", clock.noteWake(SleepClock.LONG_SLEEP_MS + 10_000L))
        val long = SleepClock()
        long.noteSleep(1_000L)
        assertTrue("Long sleep >= 10m fires", long.noteWake(1_000L + SleepClock.LONG_SLEEP_MS))
        assertFalse("Resets after firing", long.noteWake(1_000L + SleepClock.LONG_SLEEP_MS + 1_000L))
        long.noteSleep(700_000L)
        assertFalse("Following short sleep starts from zero", long.noteWake(800_000L))
    }

    @Test fun sleepClockAccumulatesAcrossBriefWakesAndResetsAfterLongAwake() {
        val clock = SleepClock()
        clock.noteSleep(0L); assertFalse(clock.noteWake(240_000L))
        clock.noteSleep(245_000L); assertFalse("5s brief wake keeps accumulated", clock.noteWake(485_000L))
        clock.noteSleep(490_000L); assertTrue("Cumulative 10m fires", clock.noteWake(610_000L))
        clock.noteSleep(615_000L); assertFalse("Reset after firing", clock.noteWake(700_000L))
        val awake = SleepClock()
        awake.noteSleep(0L); assertFalse(awake.noteWake(400_000L))
        awake.noteSleep(400_000L + SleepClock.BRIEF_WAKE_MS)
        assertFalse("Awake >= 60s clears prior 400s sleep", awake.noteWake(400_000L + SleepClock.BRIEF_WAKE_MS + 300_000L))
    }

    @Test fun sleepClockResetClearsAccumulatedSleepAndRebasesActiveSleep() {
        val clock = SleepClock()
        clock.noteSleep(0L); assertFalse(clock.noteWake(400_000L))
        clock.noteReset()
        clock.noteSleep(410_000L); assertFalse("noteReset clears prior sleep", clock.noteWake(700_000L))
        val midSleep = SleepClock()
        midSleep.noteSleep(0L); midSleep.noteDozeEnter(100_000L)
        midSleep.noteReset(500_000L)
        assertFalse("Network change during Doze prevents immediate Doze-exit fire", midSleep.noteDozeExit(650_000L))
        assertTrue("Staying asleep 10m after rebase still fires on wake", midSleep.noteWake(500_000L + SleepClock.LONG_SLEEP_MS))
    }

    @Test fun sleepClockDozeExitFiresOnceAndNeverRepeatsWithoutNewSleepOrDoze() {
        val clock = SleepClock()
        assertFalse("Doze exit without sleep or Doze", clock.noteDozeExit(1_000L))
        clock.noteSleep(0L); clock.noteDozeEnter(30_000L)
        assertTrue("Doze exit fires once", clock.noteDozeExit(90_000L))
        assertFalse("Immediate duplicate Doze exit does not fire", clock.noteDozeExit(91_000L))
        assertFalse("Immediate screen-on after Doze exit does not double-fire", clock.noteWake(92_000L))
        // When screen stays off after Doze exit, sleep rebases from exit and fires after another 10m.
        val rebases = SleepClock()
        rebases.noteSleep(0L); rebases.noteDozeEnter(30_000L)
        assertTrue("Doze exit notifies while screen stays off", rebases.noteDozeExit(90_000L))
        assertFalse("Duplicate exit shortly after stays quiet", rebases.noteDozeExit(95_000L))
        assertTrue("Screen-on 10m after Doze exit fires again", rebases.noteWake(90_000L + SleepClock.LONG_SLEEP_MS))
        // Startup while already in Doze seeds inDoze so exit under 10m still notifies once.
        val startedIdle = SleepClock()
        startedIdle.seed(nowMs = 10_000L, asleep = true, idle = true)
        assertTrue("Doze exit 2m after starting idle fires", startedIdle.noteDozeExit(130_000L))
        assertFalse("Immediate screen-on after seeded Doze exit stays quiet", startedIdle.noteWake(131_000L))
        // Event timestamp captured at screen-off (before 5s mutex wait) still measures the full 602s sleep.
        val delayed = SleepClock()
        delayed.noteSleep(1_000L) // captured in onReceive even if processed at 6_000L
        assertTrue("602s sleep crosses 10m threshold", delayed.noteWake(603_000L))
        // Screen-on arriving before Doze-exit broadcast still fires once and suppresses the trailing broadcast.
        val reverse = SleepClock()
        reverse.noteSleep(0L); reverse.noteDozeEnter(30_000L)
        assertTrue("Screen-on while in Doze fires immediately", reverse.noteWake(90_000L))
        assertFalse("Trailing Doze-exit broadcast does not double-fire", reverse.noteDozeExit(90_500L))
        // Spurious Doze exit during short sleep (< 10m) without Doze does not fire or clear sleep.
        val spurious = SleepClock()
        spurious.noteSleep(0L)
        assertFalse(spurious.noteDozeExit(120_000L))
        assertTrue("Uninterrupted sleep still fires at 10m", spurious.noteWake(SleepClock.LONG_SLEEP_MS))
    }

    // A provider group's live selector restores a member whose name had no address at the start ([Engine.restore]); a network
    // move never restarts the core for it, whichever comes first, and once restored its address follows the usual rules.
    @Test fun aClosedMemberTheSelectorRestoresTakesNoRestart() {
        val member = entry(null, host = "member.example", written = false, closed = "lookup", path = "/outbounds/1/settings/address").copy(managed = true)
        val other = entry("192.168.1.10")
        // The move comes first: the member is not looked up, and its answer is no reason.
        val table = EndpointTable(listOf(other, member))
        val move = MoveLookups(table)
        assertEquals(listOf("server.example"), move.pending)
        assertNull(NetworkMove.restartReason(table, answer("203.0.113.9", host = "member.example"), dualStack))
        assertNotNull("Unrelated endpoints restart as before", NetworkMove.restartReason(table, answer("203.0.113.7"), dualStack))
        // The restore comes during the move: the table stays the running core's, and its entry now says what was applied.
        val restored = entry("203.0.113.9", host = "member.example", path = "/outbounds/1/settings/address")
        table.restored(listOf(restored))
        assertEquals(listOf(other, restored), table.entries)
        assertNull(move.answered(answer("192.168.1.10") + answer("203.0.113.9", host = "member.example"), dualStack))
        assertTrue(move.complete)
        // The restore came first: a later move judges the restored address like any written one.
        val later = EndpointTable(listOf(member)).apply { restored(listOf(restored)) }
        assertEquals(listOf("member.example"), MoveLookups(later).pending)
        assertNull("A public address that changed", NetworkMove.restartReason(later, answer("198.51.100.9", host = "member.example"), dualStack))
        assertNotNull("No route for it", NetworkMove.restartReason(later, answer("2001:db8:2::7", host = "member.example"), ipv6Only(nat64 = false)))
        // Without the selector a closed outbound that resolves still restarts the core.
        assertNotNull(NetworkMove.restartReason(EndpointTable(listOf(member.copy(managed = false))), answer("203.0.113.9", host = "member.example"), dualStack))
    }
}
