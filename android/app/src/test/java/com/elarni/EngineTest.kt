package com.elarni

import com.elarni.Engine.Companion.Transport
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

class EngineTest {
    private data class Path(val name: String, val validated: Boolean, val transport: Transport)
    private fun pick(vararg paths: Path) = Engine.preferredPhysical(paths.toList(), Path::validated, Path::transport)?.name

    // Inside its own VPN (Only listed apps with none of its apps installed) the app's default network is the VPN, and the
    // physical networks come in no defined order: lookups and connect checks could take mobile data while the core used Wi-Fi.
    @Test fun physicalNetworkIsTheOneTheSystemWouldMakeTheDefault() {
        val wifi = Path("wifi", validated = true, Transport.WiFi)
        val mobile = Path("mobile", validated = true, Transport.Cellular)
        assertEquals("Validated Wi-Fi before validated mobile data", "wifi", pick(mobile, wifi))
        assertEquals("Validated Wi-Fi before validated mobile data, whatever the order", "wifi", pick(wifi, mobile))
        val unvalidated = Path("unvalidated wifi", validated = false, Transport.WiFi)
        assertEquals("Validated mobile data before Wi-Fi that is not validated", "mobile", pick(unvalidated, mobile))
        assertEquals("Validated mobile data before Wi-Fi that is not validated, whatever the order", "mobile", pick(mobile, unvalidated))
        assertEquals("Not validated: Wi-Fi before mobile data", "unvalidated wifi", pick(mobile.copy(validated = false), unvalidated))
        assertEquals("A single network is taken", "unvalidated wifi", pick(unvalidated))
        assertEquals("A single network is taken", "mobile", pick(mobile))
        assertNull("No physical network", pick())
    }

    // Wi-Fi listed first was taken over Ethernet, which the system's default prefers.
    @Test fun ethernetComesBeforeWiFiAndOtherNetworksLast() {
        val wifi = Path("wifi", validated = true, Transport.WiFi)
        val ethernet = Path("ethernet", validated = true, Transport.Ethernet)
        assertEquals("Validated Ethernet before validated Wi-Fi", "ethernet", pick(wifi, ethernet))
        assertEquals("Validated Ethernet before validated Wi-Fi, whatever the order", "ethernet", pick(ethernet, wifi))
        val unvalidated = ethernet.copy(name = "unvalidated ethernet", validated = false)
        assertEquals("Validated Wi-Fi before Ethernet that is not validated", "wifi", pick(unvalidated, wifi))
        assertEquals("Validated Wi-Fi before Ethernet that is not validated, whatever the order", "wifi", pick(wifi, unvalidated))
        val mobile = Path("mobile", validated = true, Transport.Cellular)
        val other = Path("other", validated = true, Transport.Other)
        assertEquals("Mobile data before another kind of network", "mobile", pick(other, mobile))
        assertEquals("Ethernet before every other kind", "ethernet", pick(other, mobile, wifi, ethernet))
        assertEquals("A validated network of another kind before mobile data that is not validated", "other", pick(mobile.copy(validated = false), other))
        val second = wifi.copy(name = "second wifi")
        assertEquals("Equal ones keep the list order", "wifi", pick(wifi, second))
        assertEquals("Equal ones keep the list order", "second wifi", pick(second, wifi))
    }

    // When the VPN shadows activeNetwork, Android's best-matching non-VPN internet network (e.g. an
    // unvalidated Wi-Fi the user chose to keep) takes precedence over preferredPhysical()'s ranked guess,
    // while dropping to null (e.g. during the LOST-before-AVAILABLE handover gap) falls back to the ranked
    // physical network so no spurious offline blip happens while another physical network is still up.
    @Test fun bestMatchingPhysicalNetworkOverridesRankedGuessAndFallsBackWhenAbsent() {
        val unvalidatedWifi = Path("unvalidated-wifi", validated = false, Transport.WiFi)
        val validatedCellular = Path("cellular", validated = true, Transport.Cellular)
        val rankedFallback = { Engine.preferredPhysical(listOf(unvalidatedWifi, validatedCellular), Path::validated, Path::transport) }
        assertEquals("Fallback ranks validated cellular first", validatedCellular, rankedFallback())
        assertEquals("Best-matching unvalidated Wi-Fi wins over ranked guess",
            unvalidatedWifi, Engine.choosePhysical(active = null, best = unvalidatedWifi, fallback = rankedFallback))
        assertEquals("Null best (LOST-before-AVAILABLE gap or API 30) falls back to remaining physical network",
            validatedCellular, Engine.choosePhysical(active = null, best = null, fallback = rankedFallback))
        assertNull("Returns null when neither best nor fallback finds a physical network",
            Engine.choosePhysical(active = null, best = null, fallback = { null }))
        assertEquals("Physical activeNetwork always wins",
            unvalidatedWifi, Engine.choosePhysical(active = unvalidatedWifi, best = validatedCellular, fallback = rankedFallback))
    }

    // Saturating the bulk probe DNS pool (e.g. uninterruptible getAllByName calls on dead Wi-Fi)
    // must not starve connection-critical startup, handover, or StartRetry lookups.
    @Test fun criticalDnsPoolIsIsolatedFromSaturatedBulkProbePool() {
        val pools = DnsPools(
            critical = Executors.newFixedThreadPool(2),
            probe = Executors.newFixedThreadPool(2),
        )
        val entered = CountDownLatch(2)
        val release = CountDownLatch(1)
        try {
            // Pin every worker in the probe pool.
            pools.lookUp(listOf("dead-1.invalid", "dead-2.invalid"), bulk = true) {
                entered.countDown()
                release.await(5, TimeUnit.SECONDS)
                listOf(InetAddress.getByName("192.0.2.1"))
            }
            assertTrue("Both probe workers must be pinned", entered.await(2, TimeUnit.SECONDS))

            // A third bulk probe lookup starves and times out behind the pinned probe pool.
            val bulkResult = pools.lookUp(listOf("dead-3.invalid"), bulk = true) {
                listOf(InetAddress.getByName("192.0.2.2"))
            }.await(timeoutMs = 100)
            assertTrue("Queued bulk lookup times out when probe pool is saturated",
                bulkResult.getValue("dead-3.invalid").exceptionOrNull() is TimeoutException)

            // Meanwhile a connection-critical lookup succeeds immediately on its isolated pool.
            val criticalResult = pools.lookUp(listOf("tunnel.example"), bulk = false) {
                listOf(InetAddress.getByName("198.51.100.10"))
            }.await(timeoutMs = 1000)
            assertEquals(listOf(InetAddress.getByName("198.51.100.10")),
                criticalResult.getValue("tunnel.example").getOrThrow())
        } finally {
            release.countDown()
            pools.shutdownNow()
        }
    }

    // The default critical pool retains full 32-worker concurrency so failover groups with 20+ hosts do not queue behind each other.
    @Test fun criticalDnsPoolRetainsFullFailoverBatchConcurrency() {
        assertTrue("Critical DNS pool must have at least 32 workers", DnsPools.CRITICAL_THREADS >= 32)
        val pools = DnsPools()
        val count = 24
        val arrived = CountDownLatch(count)
        try {
            val lookups = pools.lookUp((1..count).map { "node-$it.invalid" }, bulk = false) {
                arrived.countDown()
                assertTrue("All $count critical lookups should execute concurrently without queueing", arrived.await(2, TimeUnit.SECONDS))
                listOf(InetAddress.getByName("198.51.100.10"))
            }
            val answers = lookups.await(timeoutMs = 3000)
            assertEquals(count, answers.size)
            for (result in answers.values) {
                assertEquals(listOf(InetAddress.getByName("198.51.100.10")), result.getOrThrow())
            }
        } finally {
            pools.shutdownNow()
        }
    }

    @Test fun perAppOnlyEndpointMatchesDesktopSemantics() {
        fun path(index: Int) = "/outbounds/$index/settings/vnext/0/address"
        fun outbound(tag: String, protocol: String) = JSONObject().put("tag", tag).put("protocol", protocol)
        fun rule(ruleTag: String?, outboundTag: String) = JSONObject().put("outboundTag", outboundTag).apply {
            if (ruleTag != null) put("ruleTag", ruleTag)
        }
        for (prefix in listOf("elarni-", "elarni1-")) {
            val own = if (prefix == "elarni-") "provider-app" else "elarni-app-0"
            val compiled = JSONObject()
                .put("outbounds", JSONArray()
                    .put(outbound("proxy", "vless"))
                    .put(outbound(own, "vless"))
                    .put(outbound("${prefix}direct", "freedom"))
                    .put(outbound("${prefix}app-0", "vless"))
                    .put(outbound("${prefix}app-1", "socks"))
                    .put(outbound("elarni-failover-1", "vless")))
                .put("routing", JSONObject().put("rules", JSONArray()
                    .put(rule("elarni-per-app-listed-0", "${prefix}app-0"))
                    .put(rule("elarni-per-app-listed-1", "${prefix}direct"))
                    .put(rule("provider-rule", own))
                    .put(rule(null, "proxy"))))
            val resolver = "/outbounds/3/$resolvers/0"
            assertFalse("another resolver still works", Engine.perAppOnlyEndpoint(compiled, listOf(resolver)))
            compiled.getJSONArray("outbounds").put(3, outbound("${prefix}app-0", "blackhole"))
            assertTrue("no resolver left", Engine.perAppOnlyEndpoint(compiled, listOf(resolver, "/outbounds/3/$resolvers/1")))
            assertTrue(prefix, Engine.perAppOnlyEndpoint(compiled, listOf(path(3))))
            assertTrue(prefix, Engine.perAppOnlyEndpoint(compiled, listOf(path(0), path(3))))
            assertFalse(prefix, Engine.perAppOnlyEndpoint(compiled, listOf(path(0), path(1), path(2), path(4), path(5))))
            assertFalse(prefix, Engine.perAppOnlyEndpoint(compiled, emptyList()))
            assertFalse(prefix, Engine.perAppOnlyEndpoint(compiled, listOf("/outbounds/99/address", "/inbounds/3/address", "host")))
        }
        val hashed = JSONObject()
            .put("outbounds", JSONArray()
                .put(outbound("proxy", "vless"))
                .put(outbound("elarni-app-9f86d081884c7d65", "vless"))
                .put(outbound("elarni2-app-9f86d081884c7d65-1", "vless"))
                .put(outbound("elarni-app-gateway", "vless"))
                .put(outbound("elarni-app-4e07408562bedb8b", "vless")))
            .put("routing", JSONObject().put("rules", JSONArray()
                .put(rule("elarni-per-app-listed-0", "elarni-app-9f86d081884c7d65"))
                .put(rule("elarni-per-app-listed-1", "elarni2-app-9f86d081884c7d65-1"))
                .put(rule("elarni-per-app-listed-2", "elarni-app-gateway"))
                .put(rule("provider-rule", "elarni-app-4e07408562bedb8b"))))
        for (index in 1..4) hashed.getJSONArray("outbounds").getJSONObject(index).put("protocol", "blackhole")
        assertTrue(Engine.perAppOnlyEndpoint(hashed, listOf(path(1))))
        assertTrue(Engine.perAppOnlyEndpoint(hashed, listOf(path(2))))
        assertFalse(Engine.perAppOnlyEndpoint(hashed, listOf(path(3))))
        assertFalse(Engine.perAppOnlyEndpoint(hashed, listOf(path(4))))
        assertFalse(Engine.perAppOnlyEndpoint(hashed, listOf(path(0))))
    }

    private val resolvers = "streamSettings/finalmask/udp/0/settings/resolvers/0/addrs"
    /** An XDNS resolver as profileEndpoints reports it (native/elarni-domain/src/xdns_endpoints_tests.rs). */
    private fun resolver(host: String, index: Int, outbound: Int = 0) = JSONObject().put("host", host).put("port", 53)
        .put("addressPath", "/outbounds/$outbound/$resolvers/$index").put("streamPath", JSONObject.NULL).put("endpointString", true)
        .put("physical", true).put("supportsTcpProbe", false).put("addresses", JSONArray(listOf(host))).put("domainStrategy", "AsIs")
        .put("role", Engine.XDNS_RESOLVER)
    private fun server(host: String, path: String, endpointString: Boolean = false) = JSONObject().put("host", host).put("port", 443)
        .put("addressPath", path).put("endpointString", endpointString).put("physical", true).put("supportsTcpProbe", true)
        .put("addresses", JSONArray()).put("domainStrategy", "AsIs")

    // The start read a resolver's URL back like a server's "host:port": a bare literal, or the next resolver that moved into
    // the path of one the runtime copy left out, counted as an address the start wrote.
    @Test fun aResolverUrlIsNeverReadBackAsAnAddressTheStartWrote() {
        // Example A after its first resolver left the runtime copy: the second moved to index 0, written bare.
        val prepared = JSONObject("""{"outbounds": [
            {"tag": "proxy", "streamSettings": {"finalmask": {"udp": [{"type": "xdns", "settings": {"resolvers": [{"addrs": ["192.0.2.53"]}]}}]}}},
            {"tag": "backup", "settings": {"vnext": [{"address": "203.0.113.7"}]}},
            {"tag": "wireguard", "settings": {"peers": [{"endpoint": "[2001:db8::7]:51820"}]}}]}""")
        assertNull(Engine.readBack(prepared, resolver("2001:db8::53", 0)))
        assertNull(Engine.readBack(prepared, resolver("2001:db8::53", 1)))
        assertNull(Engine.readBack(prepared, resolver("192.0.2.53", 0)))
        val url = JSONObject(prepared.toString()).apply {
            getJSONArray("outbounds").getJSONObject(0).getJSONObject("streamSettings").getJSONObject("finalmask").getJSONArray("udp")
                .getJSONObject(0).getJSONObject("settings").getJSONArray("resolvers").getJSONObject(0).put("addrs", JSONArray(listOf("udp://192.0.2.53:53")))
        }
        assertNull(Engine.readBack(url, resolver("192.0.2.53", 0)))
        // Ordinary endpoints read back as before.
        assertEquals("203.0.113.7", Engine.readBack(prepared, server("backup.example", "/outbounds/1/settings/vnext/0/address")))
        assertEquals("2001:db8::7", Engine.readBack(prepared, server("wg.example", "/outbounds/2/settings/peers/0/endpoint", endpointString = true)))
        assertNull(Engine.readBack(prepared, server("gone.example", "/outbounds/9/settings/vnext/0/address")))
    }

    // A direct test of an XDNS server measured its resolver, and a probe core, like the running core's routing, may be answered
    // by Direct or another outbound: neither may stand for the server, so it is refused before anything is sent.
    @Test fun aServerWithXdnsResolversIsRefusedADirectOrProbeCoreTest() {
        val ordinary = listOf(server("server.example", "/outbounds/0/settings/vnext/0/address"))
        assertEquals(ordinary, Engine.probeable(ordinary))
        assertEquals(emptyList<JSONObject>(), Engine.probeable(emptyList()))
        for (endpoints in listOf(listOf(resolver("192.0.2.53", 0), resolver("2001:db8::53", 1)),
            listOf(server("server.example", "/outbounds/1/settings/vnext/0/address"), resolver("192.0.2.53", 0)))) {
            val refusal = assertThrows(AppFailure::class.java) { Engine.probeable(endpoints) }
            assertEquals("unsupported_ping_method", refusal.code)
        }
    }

    // A check through the running core of a server it carries over XDNS says nothing of it; the start records which servers
    // those are: the selected one's own outbound and any backup's, by the backup's outbound tag.
    @Test fun theStartRecordsWhichOfItsServersItCarriesOverXdns() {
        val config = JSONObject().put("outbounds", JSONArray()
            .put(JSONObject().put("tag", "proxy")).put(JSONObject().put("tag", "elarni-failover-1")).put(JSONObject().put("tag", "elarni-failover-2")))
        val owners = mapOf("elarni-failover-1" to "backup-xdns", "elarni-failover-2" to "backup-plain")
        val ordinary = server("plain.example", "/outbounds/2/settings/vnext/0/address")
        assertEquals(setOf("selected", "backup-xdns"), Engine.xdnsServers(config,
            listOf(resolver("192.0.2.53", 0), resolver("2001:db8::53", 1), resolver("198.51.100.53", 0, outbound = 1), ordinary), owners, "selected"))
        assertEquals(setOf("backup-xdns"), Engine.xdnsServers(config, listOf(resolver("198.51.100.53", 0, outbound = 1), ordinary), owners, "selected"))
        assertEquals(emptySet<String>(), Engine.xdnsServers(config, listOf(ordinary), owners, "selected"))
    }

    // A start on IPv6-only mobile data without 464XLAT kept an IPv4 resolver, whose datagrams have no route there. It leaves
    // that one out and keeps the outbound's others; with none left, the outbound closes. No link known keeps every address.
    @Test fun aStartLeavesOutAnXdnsResolverItsLinkCannotRoute() {
        fun ip(text: String) = InetAddress.getByName(text)
        fun ipv6Only(translates: Boolean) = NetworkMove.Link(listOf(ip("2001:db8:1::40")), listOf(NetworkMove.Route(ip("::"), 0)), translates)
        val ipv4Only = NetworkMove.Link(listOf(ip("10.20.30.40")), listOf(NetworkMove.Route(ip("0.0.0.0"), 0)), nat64 = false)
        fun kept(endpoints: List<JSONObject>, link: NetworkMove.Link?) = endpoints.filterNot { Engine.leftOut(it, ip(it.getString("host")), link) }
        val v4 = resolver("192.0.2.53", 0); val v6 = resolver("2001:db8::53", 1); val other = resolver("198.51.100.53", 1)
        assertEquals("mixed", listOf(v6), kept(listOf(v4, v6), ipv6Only(false)))
        assertEquals("mixed", listOf(v4), kept(listOf(v4, v6), ipv4Only))
        assertEquals("none usable", emptyList<JSONObject>(), kept(listOf(v4, other), ipv6Only(false)))
        // A NAT64 prefix alone (DNS64) carries no IPv4; 464XLAT running does.
        assertEquals(emptyList<JSONObject>(), kept(listOf(v4), ipv6Only(NetworkMove.translates(prefix = true, clat = null))))
        assertEquals(listOf(v4, v6), kept(listOf(v4, v6), ipv6Only(NetworkMove.translates(prefix = true, clat = listOf(ip("192.0.0.4"))))))
        assertEquals(listOf(v4, v6), kept(listOf(v4, v6), null))
        val ordinary = server("192.0.2.7", "/outbounds/1/settings/vnext/0/address")
        assertEquals(listOf(ordinary), kept(listOf(ordinary), ipv6Only(false)))
    }

    // On IPv4-only Wi-Fi the start left out the IPv6 resolver of the XDNS reserve and counted its whole outbound as lost:
    // the group was not whole, so the core ran without the reserve and without strict pages. The outbound is lost only
    // when preparation closed it, with no resolver left.
    @Test fun aReserveGroupKeepsAnXdnsMemberWithAResolverLeft() {
        fun ip(text: String) = InetAddress.getByName(text)
        val ipv4Only = NetworkMove.Link(listOf(ip("10.20.30.40")), listOf(NetworkMove.Route(ip("0.0.0.0"), 0)), nat64 = false)
        val noRoute = NetworkMove.Link(listOf(ip("10.20.30.40")), emptyList(), nat64 = false)
        val tags = listOf("proxy", "f-1", "f-2")
        val config = obj("outbounds" to JSONArray(tags.map { obj("tag" to it) }))
        val endpoints = listOf(server("own.example", "/outbounds/0/settings/vnext/0/address"), server("x.example", "/outbounds/1/settings/vnext/0/address"),
            resolver("192.0.2.53", 0, outbound = 2), resolver("2001:db8::53", 1, outbound = 2))
        // As the start builds them: an ordinary name resolved, a resolver its link cannot route left out ("noRoute").
        fun entries(link: NetworkMove.Link) = endpoints.map { endpoint ->
            val host = endpoint.getString("host"); val xdns = Engine.xdnsResolver(endpoint)
            val address = if (xdns) ip(host) else ip("203.0.113.7")
            val out = Engine.leftOut(endpoint, address, link)
            endpoint to EndpointTable.Entry(endpoint.getString("addressPath"), host, address.takeUnless { out }, "", "AsIs", false,
                fixed = xdns, written = false, closed = if (out) "noRoute" else null, resolver = if (xdns) address else null)
        }
        fun prepared(vararg closed: String) = obj("routing" to obj("balancers" to JSONArray(listOf(obj("tag" to "elarni-failover")))),
            "outbounds" to JSONArray(tags.map { obj("tag" to it, "protocol" to if (it in closed) "blackhole" else "vless") }))
        val compiled = obj("balancer" to "elarni-failover", "members" to JSONArray(listOf(obj("tag" to "proxy"),
            obj("tag" to "f-1", "candidate" to 0), obj("tag" to "f-2", "candidate" to 1))))
        val targets = listOf(obj("id" to "one", "url" to "https://one.example/", "expectedStatus" to 204))
        fun plan(prepared: JSONObject, link: NetworkMove.Link) = Automation.corePlan(prepared, compiled, "own", listOf("x", "z"), targets, emptyList(),
            setOf("z"), listOf("x", "z"), Engine.excludedOutbounds(config, prepared, entries(link), emptySet()))?.spec?.let(Catalog::canonical)
        val kept = prepared()
        assertEquals(emptySet<String>(), Engine.excludedOutbounds(config, kept, entries(ipv4Only), emptySet()))
        assertEquals("""{"balancer":"elarni-failover","members":["proxy","f-1","f-2"],"reserve":["f-2"],"targets":[{"expectedStatus":204,"url":"https://one.example/"}]}""",
            plan(kept, ipv4Only))
        // With no resolver left preparation closes the outbound: the group is not whole and goes on without its reserve.
        val closed = prepared("f-2")
        assertEquals(setOf("f-2"), Engine.excludedOutbounds(config, closed, entries(noRoute), emptySet()))
        assertEquals("""{"balancer":"elarni-failover","members":["proxy","f-1"],"targets":[{"url":"https://one.example/"}]}""", plan(closed, noRoute))
        // An ordinary endpoint keeps its rule: without an address, a fixed one or one whose mapping failed is lost, and a name
        // another lookup may answer is not.
        val (own, x) = entries(ipv4Only).take(2).map { (endpoint, entry) -> endpoint to entry.copy(selected = null, closed = "noAddress") }
        assertEquals(emptySet<String>(), Engine.excludedOutbounds(config, kept, listOf(own, x), emptySet()))
        assertEquals(setOf("proxy", "f-1"), Engine.excludedOutbounds(config, kept, listOf(own.first to own.second.copy(fixed = true), x),
            setOf("/outbounds/1/settings/vnext/0/address")))
    }

    // A refresh changed backup b from ordinary to XDNS and kept the core, which carries the old b, and the core then moved to b.
    // A success through the core is the old b's and must not stand for the revision the refresh brought.
    @Test fun aCheckThroughTheCoreCarriesTheRevisionItStartedWith() {
        fun catalog(revision: String, selected: String) = Catalog(JSONObject().put("selectedNodeId", selected).put("subscriptions", JSONArray().put(
            JSONObject().put("id", "s").put("nodes", JSONArray().put(JSONObject().put("id", "a").put("configurationRevision", "a1"))
                .put(JSONObject().put("id", "b").put("configurationRevision", revision))))))
        val carried = mapOf("a" to "a1", "b" to "b1")
        val refreshed = catalog("b2", selected = "b")
        for (method in listOf("activeProxy", "proxy")) assertEquals(method, "b1", Engine.checkedRevision(refreshed, "b", method, carried))
        // A direct test, and any check with no core running, measure the configuration the refresh brought.
        assertEquals("b2", Engine.checkedRevision(refreshed, "b", "tcp", carried))
        assertEquals("b2", Engine.checkedRevision(refreshed, "b", "activeProxy", null))
        // Without a refresh the revisions agree; a server not selected is checked by a probe core of the catalog's.
        assertEquals("b1", Engine.checkedRevision(catalog("b1", selected = "b"), "b", "activeProxy", carried))
        assertEquals("a1", Engine.checkedRevision(refreshed, "a", "proxy", carried))
        assertNull(Engine.checkedRevision(refreshed, "gone", "proxy", carried))
    }

    // The logical server address of an XDNS outbound is no endpoint, and its resolvers are literals: a start looks neither up.
    @Test fun aStartLooksUpNoXdnsResolverOrLogicalServer() {
        val endpoints = listOf(resolver("192.0.2.53", 0), resolver("2001:db8::53", 1),
            server("server.example", "/outbounds/1/settings/vnext/0/address"))
        assertEquals(listOf("server.example"), Engine.lookupNames(endpoints, emptyMap()))
        assertEquals(emptyList<String>(), Engine.lookupNames(endpoints.take(2), emptyMap()))
    }

    // A refused check of an XDNS server carries why, so the screens say it cannot be checked rather than that it failed; an
    // ordinary refusal of a test method keeps its own message.
    @Test fun anXdnsRefusalSaysTheServerCannotBeChecked() {
        val refusal = assertThrows(AppFailure::class.java) { Engine.probeable(listOf(resolver("192.0.2.53", 0))) }
        assertEquals("unsupported_ping_method", refusal.code)
        assertTrue(Engine.uncheckable(refusal))
        assertFalse(Engine.uncheckable(AppFailure("unsupported_ping_method")))
        assertFalse(Engine.uncheckable(AppFailure("ping_failed")))
        assertFalse(Engine.uncheckable(IllegalStateException("unsupported_ping_method")))
    }

    private fun profile(vararg protocols: String) = JSONObject().put("outbounds", JSONArray(protocols.map { JSONObject().put("protocol", it) }))
    private fun node(id: String, config: JSONObject, revision: String = "r1") =
        JSONObject().put("id", id).put("name", id).put("format", "xrayProfile").put("configurationRevision", revision).put("config", config)
    private fun catalog(vararg nodes: JSONObject) =
        Catalog(JSONObject().put("subscriptions", JSONArray().put(JSONObject().put("id", "s").put("nodes", JSONArray(nodes.toList())))))

    // The DNS tunnel label is the shown profile's own: a resolver profileEndpoints reports on the outbound its summary
    // describes (its first proxy outbound). Ordinary mKCP, another outbound's resolver (a hop's), an unreadable profile, one
    // with no proxy outbound and what the catalog itself says of a server give none.
    @Test fun onlyTheSummarizedOutboundOfAProfileIsADnsTunnel() {
        val profiles = mapOf("xdns" to profile("vless", "freedom", "blackhole"), "afterDirect" to profile("freedom", "dns", "vless"),
            "hop" to profile("vless", "vless"), "mkcp" to profile("vless"), "unreadable" to profile("vless"), "direct" to profile("freedom"),
            "claimed" to profile("vless"), "telegram" to JSONObject().put("url", "tg://proxy?server=192.0.2.1"))
        val endpoints = mapOf(
            "xdns" to listOf(resolver("192.0.2.53", 0), resolver("2001:db8::53", 1)),
            "afterDirect" to listOf(resolver("192.0.2.53", 0, outbound = 2)),
            "hop" to listOf(server("hop.example", "/outbounds/0/settings/vnext/0/address"), resolver("192.0.2.53", 0, outbound = 1)),
            "mkcp" to listOf(server("kcp.example", "/outbounds/0/settings/vnext/0/address")),
            "direct" to listOf(resolver("192.0.2.53", 0)),
            "claimed" to listOf(server("claimed.example", "/outbounds/0/settings/vnext/0/address")))
        val read = mutableListOf<String>()
        val tunnels = DnsTunnels { config ->
            val id = profiles.entries.first { it.value === config }.key
            read.add(id)
            endpoints[id] ?: throw AppFailure("invalid_input")
        }
        val nodes = profiles.map { (id, config) -> node(id, config) }.onEach { if (it.string("id") == "claimed") it.put("name", "DNS tunnel").put("dnsTunnel", true) }
        assertEquals(setOf("xdns", "afterDirect"), tunnels.of(catalog(*nodes.toTypedArray())))
        assertFalse("No proxy outbound asks nothing", "telegram" in read || "direct" in read)
        assertFalse(tunnels.of(null))
    }

    // The label follows the profile shown, not a start: a server no core runs has it, a refresh that keeps a server's ID gives
    // or takes it with the new configuration, and a replacement under a new ID is read as its own. A revision read before is
    // not read again, so publishing asks the domain engine nothing until the catalog changes.
    @Test fun aDnsTunnelIsReadOncePerConfigurationRevision() {
        val xdns = profile("vless"); val plain = profile("vless")
        val reads = mutableListOf<JSONObject>()
        val tunnels = DnsTunnels { config -> reads.add(config); if (config === xdns) listOf(resolver("192.0.2.53", 0)) else emptyList() }
        assertEquals(setOf("a"), tunnels.of(catalog(node("a", xdns), node("b", plain))))
        assertEquals(setOf("a"), tunnels.of(catalog(node("a", xdns), node("b", plain))))
        assertTrue(tunnels.of(node("a", xdns)))
        assertEquals(2, reads.size)
        assertEquals(setOf("b"), tunnels.of(catalog(node("a", plain, "r2"), node("b", xdns, "r2"))))
        assertEquals(setOf("b", "c"), tunnels.of(catalog(node("a", plain, "r2"), node("b", xdns, "r2"), node("c", xdns))))
        assertEquals(5, reads.size)
    }

    // A check through the running core says nothing of a selection whose own profile is a DNS tunnel, nor of a server the core
    // carries over XDNS, whatever revision the catalog holds now, though the core started with that server at that revision.
    @Test fun aSelectionTheCoreDoesNotRunOverXdnsIsUncheckableByItsOwnProfile() {
        val xdns = profile("vless"); val plain = profile("vless")
        val tunnels = DnsTunnels { config -> if (config === xdns) listOf(resolver("192.0.2.53", 0)) else emptyList() }
        val replaced = catalog(node("old", plain), node("new", xdns))
        assertTrue(Engine.uncheckable(emptySet(), mapOf("new" to "r1"), "new", replaced, tunnels))
        assertFalse(Engine.uncheckable(emptySet(), mapOf("old" to "r1"), "old", replaced, tunnels))
        assertTrue(Engine.uncheckable(setOf("old"), mapOf("old" to "r2"), "old", catalog(node("old", plain, "r2")), tunnels))
        assertTrue(Engine.uncheckable(emptySet(), mapOf("old" to "r2"), "old", catalog(node("old", xdns, "r2")), tunnels))
    }

    // A refresh that kept the core running selected a replacement the core does not run: its listener answered a check of the
    // replacement as a success. The selection is checkable only as a server the core started with, at the revision it started
    // with, in either direction between XDNS and an ordinary server. The server it runs and a backup it carries (followed after
    // a failover) stay checkable at their own revisions.
    @Test fun aCheckThroughTheCoreSaysNothingOfAServerItDidNotStartWith() {
        val xdns = profile("vless"); val plain = profile("vless")
        val tunnels = DnsTunnels { config -> if (config === xdns) listOf(resolver("192.0.2.53", 0)) else emptyList() }
        // The core runs XDNS server a; the refresh selected ordinary b.
        assertTrue("XDNS to ordinary", Engine.uncheckable(setOf("a"), mapOf("a" to "r1"), "b", catalog(node("a", xdns), node("b", plain)), tunnels))
        // The core runs ordinary a; the refresh selected b, which is XDNS or ordinary.
        assertTrue("ordinary to XDNS", Engine.uncheckable(emptySet(), mapOf("a" to "r1"), "b", catalog(node("a", plain), node("b", xdns)), tunnels))
        assertTrue("ordinary to ordinary", Engine.uncheckable(emptySet(), mapOf("a" to "r1"), "b", catalog(node("a", plain), node("b", plain)), tunnels))
        // No server the core started with is known, or the selection is gone from the catalog.
        assertTrue("unknown member", Engine.uncheckable(emptySet(), emptyMap(), "a", catalog(node("a", plain)), tunnels))
        assertTrue("missing", Engine.uncheckable(emptySet(), mapOf("missing" to "r1"), "missing", catalog(node("a", plain)), tunnels))
        // The core started with a at r1, and the catalog now holds r2.
        assertTrue("changed revision", Engine.uncheckable(emptySet(), mapOf("a" to "r1"), "a", catalog(node("a", plain, "r2")), tunnels))
        // The ordinary server the core started with, and an ordinary backup it carries, each at the revision it started with.
        val ordinary = catalog(node("a", plain), node("c", plain))
        assertFalse("ordinary", Engine.uncheckable(emptySet(), mapOf("a" to "r1", "c" to "r1"), "a", ordinary, tunnels))
        assertFalse("matching backup", Engine.uncheckable(emptySet(), mapOf("a" to "r1", "c" to "r1"), "c", ordinary, tunnels))
        assertTrue("backup over XDNS", Engine.uncheckable(setOf("c"), mapOf("a" to "r1", "c" to "r1"), "c", ordinary, tunnels))
    }

    @Test fun requiresNativeIdentityOnlyForSessionsWithXdnsOrRevisedCarriedMembers() {
        fun cat(a: String = "a1", b: String? = "b1", c: String = "c1") = Catalog(JSONObject().put("selectedNodeId", "a").put("subscriptions",
            JSONArray().put(JSONObject().put("id", "s").put("nodes", JSONArray().apply {
                put(JSONObject().put("id", "a").put("configurationRevision", a))
                if (b != null) put(JSONObject().put("id", "b").put("configurationRevision", b))
                put(JSONObject().put("id", "c").put("configurationRevision", c))
            }))))
        val nodes = mapOf("proxy" to "a", "f-1" to "b"); val carried = mapOf("a" to "a1", "b" to "b1")
        assertFalse(Engine.requiresNativeIdentity(true, nodes, emptySet(), carried, cat()))
        assertFalse(Engine.requiresNativeIdentity(true, nodes, emptySet(), carried, cat(c = "c2")))
        assertFalse(Engine.requiresNativeIdentity(true, null, setOf("a"), mapOf("a" to "a1"), cat(a = "a2")))
        assertFalse(Engine.requiresNativeIdentity(false, nodes, setOf("b"), carried, cat(b = "b2")))
        assertTrue(Engine.requiresNativeIdentity(true, nodes, setOf("b"), carried, cat()))
        assertTrue(Engine.requiresNativeIdentity(true, nodes, setOf("a"), carried, cat()))
        assertTrue(Engine.requiresNativeIdentity(true, nodes, emptySet(), carried, cat(b = "b2")))
        assertTrue(Engine.requiresNativeIdentity(true, nodes, emptySet(), carried, cat(b = null)))
    }

    @Test fun listenerChecksRequireIntendedNativeMemberAndSwitchIdentityWhenStrict() {
        val a0 = CoreState("a", true, 0); val b1 = CoreState("b", true, 1); val a2 = CoreState("a", true, 2); val noSw = CoreState("a", true, null)
        fun expectCode(expected: String, block: () -> Any?) = assertEquals(expected, assertThrows(AppFailure::class.java) { block() }.code)

        // Before-follow (reused and fresh): refuses before sending; reused status makes 0 extra native reads.
        for (bad in listOf(b1, null, noSw)) {
            var reads = 0; var ran = 0
            expectCode("unsupported_ping_method") { Engine.runAttributedListenerProbe("a", true, true, bad, { reads++; a0 }) { ran++; "ok" } }
            expectCode("unsupported_ping_method") { Engine.attributedRunningTransfer("a", true, true, bad, { reads++; a0 }) { ran++; TransferCheck.OK } }
            assertEquals(0, reads); assertEquals(0, ran)
        }
        var manualRan = 0
        expectCode("unsupported_ping_method") { Engine.runAttributedListenerProbe("a", true, readNative = { b1 }) { manualRan++; "ok" } }
        assertEquals(0, manualRan)

        // During-check (A -> B) and out-and-back (A -> B -> A): passing/failing probes refuse; transfers become inconclusive.
        for (after in listOf(b1, a2, null, noSw)) {
            val ok = ArrayDeque(listOf(a0, after))
            expectCode("unsupported_ping_method") { Engine.runAttributedListenerProbe("a", true, readNative = ok::removeFirst) { 42L } }
            val fail = ArrayDeque(listOf(a0, after))
            expectCode("unsupported_ping_method") { Engine.runAttributedListenerProbe<Long>("a", true, readNative = fail::removeFirst) { throw AppFailure("ping_failed") } }
            for (raw in listOf(TransferCheck.OK, TransferCheck.STALLED)) {
                val tx = ArrayDeque(listOf(a0, after))
                assertEquals(TransferCheck.INCONCLUSIVE, Engine.attributedRunningTransfer("a", true, readNative = tx::removeFirst) { raw }())
            }
        }
        for (code in listOf("probe_cancelled", "cancelled", "deadline")) {
            val states = ArrayDeque(listOf(a0, b1))
            expectCode(code) { Engine.runAttributedListenerProbe<Long>("a", true, readNative = states::removeFirst) { throw AppFailure(code) } }
        }
        // Verified stable tenure reuses before (1 post-check read) and keeps genuine outcomes; ordinary control skips native reads.
        var reads = 0
        assertEquals(18L, Engine.runAttributedListenerProbe("a", true, true, a0, { reads++; a0 }) { 18L })
        assertEquals(1, reads)
        expectCode("ping_failed") { Engine.runAttributedListenerProbe<Long>("a", true, true, a0, { a0 }) { throw AppFailure("ping_failed") } }
        assertEquals(TransferCheck.STALLED, Engine.attributedRunningTransfer("a", true, true, a0, { a0 }) { TransferCheck.STALLED }())
        var ordinaryReads = 0
        assertEquals(25L, Engine.runAttributedListenerProbe("a", false, readNative = { ordinaryReads++; b1 }) { 25L })
        expectCode("ping_failed") { Engine.runAttributedListenerProbe<Long>("a", false, readNative = { ordinaryReads++; b1 }) { throw AppFailure("ping_failed") } }
        assertEquals(TransferCheck.STALLED, Engine.attributedRunningTransfer("a", false, readNative = { ordinaryReads++; b1 }) { TransferCheck.STALLED }())
        assertEquals(0, ordinaryReads)
        val nodeA = JSONObject().put("id", "a").put("configurationRevision", "a1")
        for (protocol in listOf("proxy", "activeProxy")) assertFalse(protocol, pingUnreachable(nodeA,
            JSONObject().put("nodeId", "a").put("status", "failed").put("error", "unsupported_ping_method")
                .put("protocol", protocol).put("configurationRevision", "a1").put("timestamp", 100.0), 101.0))
    }
}
