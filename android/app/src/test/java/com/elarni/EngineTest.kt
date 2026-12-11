package com.elarni

import com.elarni.Engine.Companion.Transport
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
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
        assertTrue(Engine.perAppOnlyEndpoint(hashed, listOf(path(1))))
        assertTrue(Engine.perAppOnlyEndpoint(hashed, listOf(path(2))))
        assertFalse(Engine.perAppOnlyEndpoint(hashed, listOf(path(3))))
        assertFalse(Engine.perAppOnlyEndpoint(hashed, listOf(path(4))))
        assertFalse(Engine.perAppOnlyEndpoint(hashed, listOf(path(0))))
    }
}
