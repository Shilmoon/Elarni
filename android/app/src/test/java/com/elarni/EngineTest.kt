package com.elarni

import com.elarni.Engine.Companion.Transport
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger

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

    /** Stateful fake [Engine.PolicyRuntimeBridge] modeling Go's manifest install, atomic reload,
     *  `requestId` replay/dedup, probe permits, and independent failover/connection state. */
    private class FakePolicyBridge : Engine.PolicyRuntimeBridge {
        var caps: JSONObject = obj("manifest" to 1, "selection" to 1, "reload" to 1, "dns" to 1, "clashGroupImport" to 0)
        var failStartWith: String? = null
        var failReloadWith: String? = null
        var running = false
        var startCount = 0
        var stopCount = 0
        var legacyReloadCount = 0
        var policyReloadCount = 0
        var checkGroupCalls = mutableListOf<Triple<String, Long, Int>>()
        var lastStartPayload: JSONObject? = null
        var lastReloadConfig: String? = null
        var lastReloadManifest: JSONObject? = null
        var sessionId = ""
        var revision = 0L
        var policySequence = 0L
        var pathGen = 1L
        var activeMemberByGroup = mutableMapOf<Int, Int>()
        var groupGenerations = mutableMapOf<Int, Long>()
        var failoverActive = "proxy"
        var connectionsResponse = obj("connections" to JSONArray())
        val reservedPermits = mutableListOf<JSONObject>()
        val releasedPermits = mutableListOf<JSONObject>()
        private var permitSeq = 0
        private var sessionSeq = 0

        override fun policyCapabilities(): JSONObject = caps.copy()

        override fun runXrayFromJson(payload: JSONObject) {
            lastStartPayload = payload.copy()
            failStartWith?.let { throw AppFailure(it) }
            startCount++
            running = true
            sessionSeq++
            sessionId = "sess-$sessionSeq"
            val manifest = payload.optJSONObject("policyManifest")
            if (manifest != null) {
                val cfgUtf8 = payload.getString("configJSON")
                val expectedDigest = PolicyRouting.sha256Hex(cfgUtf8.toByteArray(Charsets.UTF_8))
                if (manifest.string("configDigest") != expectedDigest) {
                    running = false
                    throw AppFailure("policy_invalid")
                }
                revision = manifest.optLong("revision", 1L)
                policySequence = 1L
                activeMemberByGroup.clear()
                groupGenerations.clear()
                manifest.objects("groups").forEach { g ->
                    val slot = g.getInt("slot")
                    groupGenerations[slot] = 1L
                    if (g.has("selected") && !g.isNull("selected")) activeMemberByGroup[slot] = g.getInt("selected")
                }
            } else {
                revision = 0L
                policySequence = 0L
            }
        }

        override fun stopXray() { stopCount++; running = false; sessionId = "" }
        override fun xrayRunning(): Boolean = running

        override fun reloadRouting(configUtf8: String) {
            failReloadWith?.let { throw AppFailure(it) }
            legacyReloadCount++
            lastReloadConfig = configUtf8
        }

        override fun reloadRoutingWithPolicy(configUtf8: String, manifest: JSONObject, session: String, expectedRevision: Long): JSONObject {
            if (!running || session != sessionId) throw AppFailure("policy_session_changed")
            if (expectedRevision != revision) throw AppFailure("policy_revision_conflict")
            failReloadWith?.let { throw AppFailure(it) }
            val nextRev = manifest.optLong("revision", revision)
            if (nextRev <= revision) throw AppFailure("policy_revision_conflict")
            policyReloadCount++
            lastReloadConfig = configUtf8
            lastReloadManifest = manifest.copy()
            revision = nextRev
            policySequence++
            // Compatible live manual choices stay intact across atomic reload.
            return buildSnapshot()
        }

        override fun readPolicyGroups(): JSONObject {
            if (!running || revision == 0L) throw AppFailure("policy_session_changed")
            return buildSnapshot()
        }

        override fun selectPolicyMember(request: JSONObject): JSONObject {
            if (!running || request.string("session") != sessionId) throw AppFailure("policy_session_changed")
            if (request.optLong("revision") != revision) throw AppFailure("policy_revision_conflict")
            val g = request.getInt("group")
            val m = request.getInt("member")
            val curGen = groupGenerations[g] ?: 1L
            if (request.optLong("expectedGroupGeneration") != curGen) throw AppFailure("policy_revision_conflict")
            activeMemberByGroup[g] = m
            groupGenerations[g] = curGen + 1L
            policySequence++
            return buildSnapshot()
        }

        override fun checkPolicyGroup(session: String, expectedRevision: Long, groupSlot: Int): JSONObject {
            if (!running || session != sessionId) throw AppFailure("policy_session_changed")
            if (expectedRevision != revision) throw AppFailure("policy_revision_conflict")
            if (groupSlot == 0) throw AppFailure("policy_strategy_unsupported")
            checkGroupCalls.add(Triple(session, expectedRevision, groupSlot))
            policySequence++
            return buildSnapshot()
        }

        override fun readConnections(epoch: Long, after: Long): JSONObject = connectionsResponse.copy()
        override fun readFailover(): JSONObject = obj("running" to running, "status" to obj("active" to failoverActive, "exhausted" to false))
        override fun activeCoreSessionId(): String = if (running) sessionId else ""
        override fun socketPathGeneration(): Long = pathGen

        override fun reserveProbeStart(request: JSONObject): JSONObject {
            reservedPermits.add(request.copy())
            permitSeq++
            return obj(
                "permitId" to "permit-$permitSeq",
                "session" to request.string("session"),
                "networkGeneration" to request.optLong("networkGeneration"),
                "expiresAtMs" to 60_000L,
                "ttlMs" to request.optLong("ttlMs", 10_000L),
            )
        }

        override fun releaseProbeStart(request: JSONObject): JSONObject {
            releasedPermits.add(request.copy())
            return obj("released" to true)
        }

        private fun buildSnapshot(): JSONObject {
            val g0Active = activeMemberByGroup[0] ?: 0
            return obj(
                "session" to sessionId,
                "revision" to revision,
                "policySequence" to policySequence,
                "groups" to JSONArray(listOf(
                    obj(
                        "slot" to 0, "generation" to (groupGenerations[0] ?: 1L), "strategy" to "select",
                        "state" to "ready", "active" to g0Active,
                        "members" to JSONArray(listOf(
                            obj("slot" to 0, "state" to if (g0Active == 0) "active" else "available"),
                            obj("slot" to 1, "state" to if (g0Active == 1) "active" else "available"),
                        )),
                    ),
                    obj(
                        "slot" to 1, "generation" to (groupGenerations[1] ?: 1L), "strategy" to "fallback",
                        "state" to "ready", "active" to 0,
                        "members" to JSONArray(listOf(
                            obj("slot" to 0, "state" to "active"),
                            obj("slot" to 1, "state" to "available"),
                        )),
                    ),
                )),
            )
        }
    }

    private fun sampleSlotMap(rev: Long = 1L) = PolicyRouting.PolicySlotMap(
        revision = rev,
        serverSlots = listOf("sub-1" to "n1", "sub-1" to "n2"),
        groupIds = listOf("g-select", "g-fallback"),
        groupMemberIds = listOf(listOf("m-a", "m-b"), listOf("m-f0", "m-f1")),
        groupMemberServers = listOf(
            listOf("sub-1" to "n1", "sub-1" to "n2"),
            listOf("sub-1" to "n1", "sub-1" to "n2"),
        ),
    )

    private fun sampleCompiledManifest(rev: Long = 1L, cfgUtf8: String = """{"elarniPolicy":{"version":1,"revision":$rev},"outbounds":[{"tag":"proxy","protocol":"socks"}]}"""): Pair<String, JSONObject> {
        val manifest = obj(
            "version" to 1,
            "revision" to rev,
            "configDigest" to PolicyRouting.sha256Hex(cfgUtf8.toByteArray(Charsets.UTF_8)),
            "blockTag" to "elarni-policy-block",
            "requiresDefaultProxy" to true,
            "groups" to JSONArray(listOf(
                obj("slot" to 0, "balancer" to "elarni-policy-g0", "strategy" to "select", "selected" to 0,
                    "members" to JSONArray(listOf(
                        obj("slot" to 0, "tag" to "elarni-policy-m0", "prepared" to true),
                        obj("slot" to 1, "tag" to "elarni-policy-m1", "prepared" to true),
                    ))),
                obj("slot" to 1, "balancer" to "elarni-policy-g1", "strategy" to "fallback",
                    "members" to JSONArray(listOf(
                        obj("slot" to 0, "tag" to "elarni-policy-m0", "prepared" to true),
                        obj("slot" to 1, "tag" to "elarni-policy-m1", "prepared" to true),
                    ))),
            )),
            "rules" to JSONArray(),
            "owners" to JSONArray(),
        )
        return cfgUtf8 to manifest
    }

    private fun expectFailureCode(expected: String, block: () -> Unit) {
        try {
            block()
            fail("Expected AppFailure($expected)")
        } catch (error: AppFailure) {
            assertEquals(expected, error.code)
        }
    }

    @Test fun policyCompileContractEmitsRoutesV2ManifestDigestAndRefusesMissingManagedLists() {
        assertEquals(0, PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY)
        val n1 = obj("id" to "n1", "name" to "N1", "format" to "xrayProfile", "configurationRevision" to "r1",
            "config" to obj("outbounds" to JSONArray(listOf(obj("tag" to "proxy", "protocol" to "socks")))))
        val n2 = obj("id" to "n2", "name" to "N2", "format" to "xrayProfile", "configurationRevision" to "r2",
            "config" to obj("outbounds" to JSONArray(listOf(obj("tag" to "proxy", "protocol" to "socks")))))
        val group = obj("id" to "g-media", "name" to "Media", "strategy" to "select", "selectedMemberId" to "m1",
            "members" to JSONArray(listOf(
                obj("id" to "m1", "server" to obj("subscriptionId" to "s1", "nodeId" to "n1")),
                obj("id" to "m2", "server" to obj("subscriptionId" to "s1", "nodeId" to "n2")),
            )))
        val policy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "custom", "id" to "c-media", "domains" to JSONArray(listOf("domain:media.example")), "ips" to JSONArray(),
                "target" to obj("kind" to "group", "groupId" to "g-media")),
            obj("kind" to "managed", "sourceId" to "list.one", "target" to obj("kind" to "direct")),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))
        val profile = obj("Name" to "Policy", "RouteOrder" to "block-proxy-direct", "GlobalProxy" to "true", "DomainStrategy" to "IPIfNonMatch",
            "ManagedSources" to JSONArray(listOf(obj("id" to "list.one", "url" to "https://lists.example/one.txt", "destination" to "direct", "matchMode" to "domain"))))
        // Legacy routeModel has 1 builtin block rule + 1 trailing merged managed rule: resolveRoutingPolicy MUST strip the trailing managed rule!
        val legacyRouteModel = obj("rules" to JSONArray(listOf(
            obj("action" to "block", "domains" to JSONArray(listOf("domain:ads.example")), "ips" to JSONArray()),
            obj("action" to "direct", "domains" to JSONArray(listOf("domain:managed.example")), "ips" to JSONArray()),
        )), "dnsPolicy" to obj("domesticDomains" to JSONArray(), "nullableField" to JSONObject.NULL))
        val route = obj("id" to "r1", "name" to "Policy", "enabled" to true, "profile" to profile, "original" to profile.copy(),
            "policy" to policy, "lists" to obj("list.one" to JSONArray(listOf("domain:managed.example"))), "routeModel" to legacyRouteModel)
        val testSettings = obj(
            "socksPort" to 10808, "httpInboundEnabled" to false, "httpPort" to 10809, "allowLAN" to false,
            "fragmentationEnabled" to false, "fragmentPackets" to "tlshello", "fragmentLength" to "100-200", "fragmentInterval" to "10-20",
            "muxEnabled" to false, "tlsFingerprint" to "chrome", "preferredIP" to "automatic", "profilePreferredIP" to "inherit",
            "idleTimeoutSeconds" to 300, "sniffingEnabled" to true, "useDNSFromJSON" to true, "profileDNSMode" to "routing",
            "perAppMode" to "off", "perAppProcesses" to JSONArray(), "xrayTunEnabled" to true, "inboundAuthEnabled" to false,
        )
        val cat = Catalog(obj(
            "version" to 2, "revision" to 5L, "installationID" to "a".repeat(64), "selectedNodeId" to "n1",
            "settings" to testSettings, "assignments" to obj("s1" to "r1"),
            "subscriptions" to JSONArray(listOf(obj("id" to "s1", "name" to "Sub", "format" to "source", "nodes" to JSONArray(listOf(n1, n2))))),
            "profiles" to JSONArray(listOf(route)), "policyGroups" to JSONArray(listOf(group)),
        ))

        var capturedRequest: JSONObject? = null
        val compiled = cat.compileTunnelWithPolicy("n1", emptyList(), context = null, settingsOverride = testSettings) { op, req ->
            assertEquals("compileProfile", op)
            capturedRequest = req.copy()
            val outCfg = obj("elarniPolicy" to obj("version" to 1, "revision" to 5),
                "inbounds" to JSONArray(listOf(obj("protocol" to "tun", "settings" to obj("autoSystemRoutingTable" to true)))),
                "outbounds" to JSONArray(listOf(obj("tag" to "proxy", "protocol" to "socks"))))
            obj("policyVersion" to 1, "configUtf8" to outCfg.toString(), "policyManifest" to sampleCompiledManifest(5L, outCfg.toString()).second)
        }
        val req = capturedRequest!!
        assertEquals(1, req.getInt("policyVersion"))
        assertEquals(0, req.getInt("policyGroupImportVersion"))
        assertFalse("Policy compile must emit routesV2, never legacy routes", req.has("routes"))
        val rulesV2 = req.getJSONObject("routesV2").objects("rules")
        assertEquals(listOf("builtin:block", "c-media", "managed:list.one"), rulesV2.map { it.getString("id") })
        // Strictly increasing origin.index with zero duplicated managed rules inside builtins.
        val indices = rulesV2.map { it.getJSONObject("origin").getInt("index") }
        assertEquals(indices.sorted().distinct(), indices)
        assertFalse("Explicit null fields in dnsPolicy must be stripped for Rust some_non_null",
            req.getJSONObject("routesV2").getJSONObject("dnsPolicy").has("nullableField"))
        // Digest must match exact post-tunnelConfig configUtf8 bytes.
        val expectedDigest = PolicyRouting.sha256Hex(compiled.configUtf8.toByteArray(Charsets.UTF_8))
        assertEquals(expectedDigest, compiled.policyManifest!!.getString("configDigest"))
        assertFalse(compiled.config.objects("inbounds").single().getJSONObject("settings").has("autoSystemRoutingTable"))

        // Missing policyVersion or manifest in compiler response fails closed.
        expectFailureCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
            cat.compileTunnelWithPolicy("n1", emptyList(), null, settingsOverride = testSettings) { _, _ -> obj("configUtf8" to "{}") }
        }
        expectFailureCode(PolicyRouting.ERR_POLICY_INVALID) {
            cat.compileTunnelWithPolicy("n1", emptyList(), null, settingsOverride = testSettings) { _, _ -> obj("policyVersion" to 1, "configUtf8" to "{}") }
        }

        // Unfetched managed source fails closed on live compileTunnelWithPolicy.
        val missingListCat = cat.copy()
        missingListCat.route("r1").put("lists", JSONObject())
        expectFailureCode(PolicyRouting.ERR_ASSETS_MISSING) {
            missingListCat.compileTunnelWithPolicy("n1", emptyList(), null, settingsOverride = testSettings) { _, _ -> fail("Must fail before compileProfile"); JSONObject() }
        }
    }

    @Test fun manifestInstallationCapabilityRefusalAndStartupAbortOnFailure() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any())
        val (cfgUtf8, manifest) = sampleCompiledManifest(1L)

        // Missing capability (manifest == 0) refuses startup fail-closed BEFORE runXrayFromJson.
        bridge.caps = obj("manifest" to 0, "selection" to 1, "reload" to 1, "dns" to 1, "clashGroupImport" to 0)
        expectFailureCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
            controller.startCore(cfgUtf8, manifest, sampleSlotMap(), null, emptyList(), emptyList(), emptyList(), 1L, 10.0, online = true, doze = false)
        }
        assertEquals(0, bridge.startCount)
        assertFalse(controller.policyManaged)

        // Manifest installation failure inside runXrayFromJson aborts startup cleanly.
        bridge.caps = obj("manifest" to 1, "selection" to 1, "reload" to 1, "dns" to 1, "clashGroupImport" to 0)
        bridge.failStartWith = "policy_install_failed"
        expectFailureCode("policy_install_failed") {
            controller.startCore(cfgUtf8, manifest, sampleSlotMap(), null, emptyList(), emptyList(), emptyList(), 1L, 10.0, online = true, doze = false)
        }
        assertFalse(bridge.running)
        assertFalse(controller.policyManaged)
        assertEquals("", controller.activeSessionId)

        // Valid startup installs manifest and emits closed policyFallback probe targets (url-only objects).
        bridge.failStartWith = null
        val snap = controller.startCore(
            cfgUtf8, manifest, sampleSlotMap(), null,
            probeTargets = listOf(obj("id" to "t1", "url" to "https://probe.example/204", "expectedStatus" to 204)),
            transferTargets = listOf(obj("id" to "x1", "url" to "https://probe.example/big")),
            failedTargets = emptyList(), networkGeneration = 1L, now = 10.0, online = true, doze = false,
        )!!
        assertTrue(controller.policyManaged)
        assertEquals("sess-1", snap.string("session"))
        val sentFallback = bridge.lastStartPayload!!.getJSONObject("policyFallback")
        assertEquals(listOf("url"), sentFallback.objects("targets").single().keys().asSequence().toList())
        assertEquals("https://probe.example/204", sentFallback.objects("targets").single().getString("url"))
        assertEquals("https://probe.example/big", sentFallback.objects("transfers").single().getString("url"))
    }

    @Test fun selectPolicyMemberNoTunRecreationRequestIdDedupAndStaleRejection() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any())
        val (cfgUtf8, manifest) = sampleCompiledManifest(1L)
        val tunEstablishCalls = AtomicInteger(1)
        val initial = controller.startCore(cfgUtf8, manifest, sampleSlotMap(), null, emptyList(), emptyList(), emptyList(), 1L, 0.0, online = true, doze = false)!!
        assertEquals(1, bridge.startCount)
        assertEquals("m-a", initial.objects("groups")[0].string("activeMemberId"))

        // Switch manual group member m-a -> m-b: zero TUN recreation, zero Xray restart.
        val ack1 = controller.selectPolicyMember(
            groupId = "g-select", memberId = "m-b", requestId = "req-1",
            expectedSession = "sess-1", expectedRevision = 1L, expectedGroupGeneration = 1L,
        )
        assertEquals("m-b", ack1.objects("groups")[0].string("activeMemberId"))
        assertEquals(2L, ack1.objects("groups")[0].getLong("generation"))
        assertEquals("TUN must NOT be recreated", 1, tunEstablishCalls.get())
        assertEquals("Xray must NOT be restarted", 1, bridge.startCount)
        assertEquals(0, bridge.stopCount)

        // Advance group generation to 3 via a second request, then replay req-1: MUST return recorded ack BEFORE stale-generation check!
        val ack2 = controller.selectPolicyMember("g-select", "m-a", "req-2", "sess-1", 1L, 2L)
        assertEquals(3L, ack2.objects("groups")[0].getLong("generation"))
        val replay = controller.selectPolicyMember("g-select", "m-b", "req-1", "sess-1", 1L, 1L)
        assertEquals("Replay must return recorded ack before stale-generation check", 2L, replay.objects("groups")[0].getLong("generation"))
        assertEquals("m-b", replay.objects("groups")[0].string("activeMemberId"))

        // Reusing req-1 with a mismatched payload fails closed with policy_invalid.
        expectFailureCode(PolicyRouting.ERR_POLICY_INVALID) {
            controller.selectPolicyMember("g-select", "m-a", "req-1", "sess-1", 1L, 1L)
        }
        // Stale group generation, stale revision, and stale session fail closed.
        expectFailureCode(PolicyRouting.ERR_REVISION_CONFLICT) {
            controller.selectPolicyMember("g-select", "m-b", "req-stale-gen", "sess-1", 1L, 1L)
        }
        expectFailureCode(PolicyRouting.ERR_REVISION_CONFLICT) {
            controller.selectPolicyMember("g-select", "m-b", "req-stale-rev", "sess-1", 99L, 3L)
        }
        expectFailureCode(PolicyRouting.ERR_SESSION_CHANGED) {
            controller.selectPolicyMember("g-select", "m-b", "req-stale-sess", "sess-other", 1L, 3L)
        }
    }

    @Test fun atomicReloadRoutingPreservesLiveChoicesRollsBackOnFailureAndKeepsLegacyValid() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any())
        val (cfg1, m1) = sampleCompiledManifest(1L)
        controller.startCore(cfg1, m1, sampleSlotMap(1L), null, emptyList(), emptyList(), emptyList(), 1L, 0.0, online = true, doze = false)
        controller.selectPolicyMember("g-select", "m-b", "req-live", "sess-1", 1L, 1L)

        // Missing reload capability fails closed without touching running state.
        bridge.caps = obj("manifest" to 1, "selection" to 1, "reload" to 0, "dns" to 1, "clashGroupImport" to 0)
        val (cfg2, m2) = sampleCompiledManifest(2L)
        expectFailureCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
            controller.reloadRouting(cfg2, m2, sampleSlotMap(2L), emptyList(), emptySet(), 10.0, online = true)
        }
        assertEquals(1L, controller.activeRevision)
        assertEquals(0, bridge.policyReloadCount)

        // Atomic reload succeeds, advances revision, preserves live choice m-b, and does not restart Xray.
        bridge.caps = obj("manifest" to 1, "selection" to 1, "reload" to 1, "dns" to 1, "clashGroupImport" to 0)
        val reloaded = controller.reloadRouting(cfg2, m2, sampleSlotMap(2L), emptyList(), emptySet(), 10.0, online = true)!!
        assertEquals(2L, controller.activeRevision)
        assertEquals(2L, reloaded.getLong("revision"))
        assertEquals("m-b", reloaded.objects("groups")[0].string("activeMemberId"))
        assertEquals(1, bridge.startCount)
        assertEquals(1, bridge.policyReloadCount)

        // Failed reload rolls back cleanly with zero state mutation.
        bridge.failReloadWith = "policy_invalid"
        val (cfg3, m3) = sampleCompiledManifest(3L)
        expectFailureCode(PolicyRouting.ERR_POLICY_INVALID) {
            controller.reloadRouting(cfg3, m3, sampleSlotMap(3L), emptyList(), emptySet(), 20.0, online = true)
        }
        assertEquals(2L, controller.activeRevision)
        assertEquals("m-b", controller.latestSnapshot!!.objects("groups")[0].string("activeMemberId"))

        // Legacy non-policy session keeps config-only ReloadRouting working.
        bridge.failReloadWith = null
        controller.onStopped()
        bridge.stopXray()
        controller.startCore("""{"outbounds":[{"tag":"proxy"}]}""", null, null, null, emptyList(), emptyList(), emptyList(), 1L, 30.0, online = true, doze = false)
        assertFalse(controller.policyManaged)
        assertNull(controller.reloadRouting("""{"outbounds":[{"tag":"proxy"}],"routing":{}}""", null, null, emptyList(), emptySet(), 35.0, online = true))
        assertEquals(1, bridge.legacyReloadCount)
    }

    @Test fun f3StartupFailureRecoversOnStableNetworkAndRejectsObsoleteCompletions() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any())
        val (cfg1, m1) = sampleCompiledManifest(1L)
        val failedMember = EndpointRecoveryBackoff.Target("/outbounds/2/address", "member-b.example", "elarni-policy-m1", "g:g-select:m-b", retryable = true)

        controller.startCore(cfg1, m1, sampleSlotMap(1L), null, emptyList(), emptyList(), listOf(failedMember), networkGeneration = 5L, now = 100.0, online = true, doze = false)
        assertEquals(130.0, controller.endpointRecovery.nextRetryAt!!, 0.0)

        // 1. On the SAME stable network (networkGeneration == 5L, zero network loss), retry at t=130 fails -> backs off to +60 s.
        val attempt1 = controller.endpointRecovery.begin(130.0, online = true)!!
        val outcome1 = controller.applyEndpointRecovery(
            attempt = attempt1,
            newlyResolvedByHost = mapOf("member-b.example" to Result.failure(java.net.UnknownHostException("member-b.example"))),
            reprepare = { _, _ -> fail("Should not reprepare when still unresolved"); error("unreachable") },
            onRestartNeeded = { _, _ -> fail("Should not restart") },
            now = 130.0,
            online = true,
        )
        assertEquals(Engine.RecoveryOutcome.STILL_FAILED, outcome1)
        assertEquals(190.0, controller.endpointRecovery.nextRetryAt!!, 0.0)

        // 2. Obsolete network completion is rejected with zero mutation.
        val staleAttempt = controller.endpointRecovery.begin(190.0, online = true)!!
        controller.endpointRecovery.onNetworkChanged(newNetworkGeneration = 6L, now = 191.0, online = true)
        val staleOutcome = controller.applyEndpointRecovery(
            attempt = staleAttempt,
            newlyResolvedByHost = mapOf("member-b.example" to Result.success(listOf(InetAddress.getByName("198.51.100.2")))),
            reprepare = { _, _ -> fail("Obsolete network completion must not reprepare"); error("unreachable") },
            onRestartNeeded = { _, _ -> fail("Obsolete network completion must not restart") },
            now = 192.0,
            online = true,
        )
        assertEquals(Engine.RecoveryOutcome.STALE, staleOutcome)
        assertEquals(0, bridge.policyReloadCount)

        // 3. Recovery on stable network (networkGeneration == 6L) resolves member-b and promotes it via atomic reload (or protected restart on restart_needed).
        val attempt2 = controller.endpointRecovery.begin(191.0, online = true)!!
        val (cfg2, m2) = sampleCompiledManifest(2L)
        val recoveredOutcome = controller.applyEndpointRecovery(
            attempt = attempt2,
            newlyResolvedByHost = mapOf("member-b.example" to Result.success(listOf(InetAddress.getByName("198.51.100.2")))),
            reprepare = { nextRev, _ ->
                assertEquals(2L, nextRev)
                Engine.RepreparedRecovery(JSONObject(cfg2), cfg2, m2, sampleSlotMap(2L), null, EndpointTable(emptyList()), emptyList())
            },
            onRestartNeeded = { _, _ -> fail("Compatible reload should succeed without restart") },
            now = 191.0,
            online = true,
        )
        assertEquals(Engine.RecoveryOutcome.RECOVERED, recoveredOutcome)
        assertEquals(2L, controller.activeRevision)
        assertNull("All endpoints recovered: backoff cleared", controller.endpointRecovery.nextRetryAt)

        // 4. When replacing a blackhole stub triggers restart_needed, protected in-tunnel switch runs preserving live manual choices.
        controller.endpointRecovery.arm("sess-1", 6L, listOf(failedMember), now = 300.0, online = true)
        val attempt3 = controller.endpointRecovery.begin(330.0, online = true)!!
        bridge.failReloadWith = "restart_needed"
        var restartChoices: Map<String, String>? = null
        val restartOutcome = controller.applyEndpointRecovery(
            attempt = attempt3,
            newlyResolvedByHost = mapOf("member-b.example" to Result.success(listOf(InetAddress.getByName("198.51.100.3")))),
            reprepare = { nextRev, _ ->
                val (c, man) = sampleCompiledManifest(nextRev)
                Engine.RepreparedRecovery(JSONObject(c), c, man, sampleSlotMap(nextRev), null, EndpointTable(emptyList()), emptyList())
            },
            onRestartNeeded = { _, choices -> restartChoices = choices },
            now = 330.0,
            online = true,
        )
        assertEquals(Engine.RecoveryOutcome.RECOVERED, restartOutcome)
        assertNotNull("restart_needed must invoke protected in-tunnel switch with preserved manual choices", restartChoices)
        assertEquals("m-a", restartChoices!!["g-select"])
    }

    @Test fun deniedVpnProtectFailsTcpDialImmediatelyWithZeroUnprotectedDialsOrRetries() {
        val events = mutableListOf<String>()
        var protectCalls = 0
        var connectCalls = 0
        expectFailureCode("socket_protection_denied") {
            Engine.connectProtectedTcp(
                address = InetAddress.getByName("127.0.0.1"),
                port = 443,
                timeoutMs = 1000,
                bind = { events.add("bind") },
                protect = { protectCalls++; events.add("protect-deny"); false },
                connect = { _, _, _ -> connectCalls++; events.add("connect") },
            )
        }
        assertEquals(1, protectCalls)
        assertEquals("Denied VpnService.protect must allow zero unprotected dials or retries", 0, connectCalls)
        assertEquals(listOf("bind", "protect-deny"), events)

        events.clear()
        val latency = Engine.connectProtectedTcp(
            address = InetAddress.getByName("127.0.0.1"),
            port = 443,
            timeoutMs = 1000,
            bind = { events.add("bind") },
            protect = { events.add("protect-allow"); true },
            connect = { _, _, _ -> connectCalls++; events.add("connect") },
        )
        assertTrue(latency >= 0L)
        assertEquals(1, connectCalls)
        assertEquals(listOf("bind", "protect-allow", "connect"), events)
    }

    @Test fun probePermitCoordinatorReleasesInFinallyAndNonFailureErrorsAreClassified() = runBlocking {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any())
        val (cfg, manifest) = sampleCompiledManifest(1L)
        controller.startCore(cfg, manifest, sampleSlotMap(), null, emptyList(), emptyList(), emptyList(), 1L, 0.0, online = true, doze = false)

        // Permit is always released even if the probe throws.
        var threw = false
        try {
            controller.probeCoordinator.withPermit(outboundTag = "proxy", keys = setOf("sni:example.com"), priority = "normal", ttlMs = 5000L, maxQueueWaitMs = 1000L) { permit ->
                assertNotNull(permit)
                assertEquals("permit-1", permit!!.permitId)
                throw IllegalStateException("probe error")
            }
        } catch (_: IllegalStateException) {
            threw = true
        }
        assertTrue(threw)
        assertEquals(1, bridge.reservedPermits.size)
        assertEquals(1, bridge.releasedPermits.size)
        assertEquals("permit-1", bridge.releasedPermits.single().getString("permitId"))

        // Non-failure probe scheduler codes cut the attempt instead of counting as server failures.
        for (code in PROBE_NON_FAILURE_CODES) {
            val attempt = spacedProbeAttempt(
                targets = listOf(obj("url" to "https://a.example/"), obj("url" to "https://b.example/")),
                keys = setOf("host:a"),
                starts = ProbeStarts(),
                nowMs = { 1_000L },
                wait = {},
            ) { throw AppFailure(code) }
            assertTrue("$code must cut without failure evidence", attempt.cut)
            assertNull(attempt.value)
        }
    }

    @Test fun readConnectionsOwnerSlotHistoryAndReadFailoverIndependence() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any())
        val (cfg1, m1) = sampleCompiledManifest(1L)
        controller.startCore(cfg1, m1, sampleSlotMap(1L), null, emptyList(), emptyList(), emptyList(), 1L, 0.0, online = true, doze = false)
        // Reload to revision 2 with a renamed member slot to prove rev-1 connections resolve against rev-1 slots.
        val slots2 = sampleSlotMap(2L).copy(groupMemberIds = listOf(listOf("m-a-v2", "m-b-v2"), listOf("m-f0", "m-f1")))
        val (cfg2, m2) = sampleCompiledManifest(2L)
        controller.reloadRouting(cfg2, m2, slots2, emptyList(), emptySet(), 10.0, online = true)

        bridge.connectionsResponse = obj("connections" to JSONArray(listOf(
            obj("id" to 1, "policyRevision" to 1, "policyGroupSlot" to 0, "policyMemberSlot" to 0),
            obj("id" to 2, "policyRevision" to 2, "policyGroupSlot" to 0, "policyMemberSlot" to 1),
        )))
        val conns = controller.readConnections().objects("connections")
        assertEquals("g-select", conns[0].getString("policyGroupId"))
        assertEquals("m-a", conns[0].getString("policyMemberId"))
        assertEquals("m-b-v2", conns[1].getString("policyMemberId"))

        // Selecting a policy member and checking a fallback group leaves readFailover completely independent.
        controller.selectPolicyMember("g-select", "m-b-v2", "req-indep", "sess-1", 2L, 1L)
        controller.checkPolicyGroup("g-fallback", "sess-1", 2L)
        assertEquals("proxy", controller.readFailover().getJSONObject("status").getString("active"))
        assertEquals(listOf(Triple("sess-1", 2L, 1)), bridge.checkGroupCalls)
        // Checking a manual select group fails closed with policy_strategy_unsupported.
        expectFailureCode(PolicyRouting.ERR_STRATEGY_UNSUPPORTED) {
            controller.checkPolicyGroup("g-select", "sess-1", 2L)
        }
    }

    @Test fun nativeErrorDecodingPreservesPolicyReloadAndProbeCodes() {
        fun decodedCode(method: String, err: String): String = try {
            Native.decode(method, obj("success" to false, "data" to null, "error" to err).toString())
            fail("Expected AppFailure")
            ""
        } catch (e: AppFailure) {
            e.code
        }
        assertEquals("policy_revision_conflict", decodedCode("selectPolicyMember", "policy_revision_conflict: manifest revision mismatch"))
        assertEquals("policy_runtime_unsupported", decodedCode("runXrayFromJson", "policy_invalid: policy_manifest_unsupported_version: 2"))
        assertEquals("policy_manifest_required", decodedCode("runXrayFromJson", "policy_invalid: policy_manifest_required: marker present"))
        assertEquals("policy_manifest_oversized", decodedCode("reloadRoutingWithPolicy", "policy_invalid: policy_manifest_oversized: exceeds 1 MiB"))
        assertEquals("restart_needed", decodedCode("reloadRoutingWithPolicy", "restart_needed: outbound changed"))
        assertEquals("probe_queue_timeout", decodedCode("reserveProbeStart", "probe_queue_timeout: busy"))
    }
}
