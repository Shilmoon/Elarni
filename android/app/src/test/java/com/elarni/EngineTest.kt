package com.elarni

import com.elarni.Engine.Companion.Transport
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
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

    /** Stateful fake [Engine.PolicyRuntimeBridge] modeling Go's manifest install, atomic reload,
     *  `requestId` replay/dedup, probe permits, and independent failover/connection state. */
    internal class FakePolicyBridge : Engine.PolicyRuntimeBridge {
        var caps: JSONObject = obj("manifest" to 1, "selection" to 1, "reload" to 1, "dns" to 1, "clashGroupImport" to 0)
        var failStartWith: String? = null
        var failReloadWith: String? = null
        var running = false
        var startCount = 0
        var legacyReloadCount = 0
        var policyReloadCount = 0
        var reloadAttempts = 0
        val selectRequests = mutableListOf<JSONObject>()
        val checkRequests = mutableListOf<JSONObject>()
        /** Accepted checks. */
        var checkCount = 0
        var readCount = 0
        /** Changes the status on its way out, as a core that contradicts itself. */
        var spoilStatus: (JSONObject) -> Unit = {}
        private val replays = mutableMapOf<String, Pair<List<Any>, Long>>()
        var lastStartPayload: JSONObject? = null
        var lastReloadConfig: String? = null
        var lastReloadManifest: JSONObject? = null
        var sessionId = ""
        var revision = 0L
        var policySequence = 0L
        var activeMemberByGroup = mutableMapOf<Int, Int>()
        var groupGenerations = mutableMapOf<Int, Long>()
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
            replays.clear()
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

        override fun xrayRunning(): Boolean = running

        override fun reloadRouting(configUtf8: String) {
            failReloadWith?.let { throw AppFailure(it) }
            legacyReloadCount++
            lastReloadConfig = configUtf8
        }

        override fun reloadRoutingWithPolicy(configUtf8: String, manifest: JSONObject, session: String, expectedRevision: Long): JSONObject {
            reloadAttempts++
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
            readCount++
            if (!running || revision == 0L) throw AppFailure("policy_session_changed")
            return buildSnapshot()
        }

        /** The generation of the group of [request], whose session and revision must be the running ones. */
        private fun checkGuards(request: JSONObject): Long {
            if (!running || request.string("session") != sessionId) throw AppFailure("policy_session_changed")
            if (request.getLong("revision") != revision) throw AppFailure("policy_revision_conflict")
            return groupGenerations[request.getInt("group")] ?: 1L
        }

        override fun selectPolicyMember(request: JSONObject): JSONObject {
            selectRequests.add(request.copy())
            val requestId = request.string("requestId")
            if (requestId.isBlank()) throw AppFailure("policy_invalid")
            val curGen = checkGuards(request)
            val g = request.getInt("group")
            if (g != 0) throw AppFailure("policy_strategy_unsupported")
            val key = listOf<Any>(revision, request.getLong("expectedGroupGeneration"), g, request.getInt("member"))
            replays[requestId]?.let { (doneKey, doneGen) ->
                if (doneKey != key) throw AppFailure("policy_invalid")
                if (doneGen != curGen) throw AppFailure("policy_revision_conflict")
                return buildSnapshot()
            }
            if (request.getLong("expectedGroupGeneration") != curGen) throw AppFailure("policy_revision_conflict")
            activeMemberByGroup[g] = request.getInt("member")
            groupGenerations[g] = curGen + 1L
            replays[requestId] = key to curGen + 1L
            policySequence++
            return buildSnapshot()
        }

        override fun checkPolicyGroup(request: JSONObject): JSONObject {
            checkRequests.add(request.copy())
            val curGen = checkGuards(request)
            if (request.getInt("group") == 0) throw AppFailure("policy_strategy_unsupported")
            if (request.getLong("expectedGroupGeneration") != curGen) throw AppFailure("policy_revision_conflict")
            checkCount++
            policySequence++
            return buildSnapshot()
        }

        override fun readConnections(epoch: Long, after: Long): JSONObject = connectionsResponse.copy()
        override fun activeCoreSessionId(): String = if (running) sessionId else ""

        override fun reserveProbeStart(request: JSONObject): JSONObject {
            reservedPermits.add(request.copy())
            permitSeq++
            return obj(
                "permitId" to "permit-$permitSeq",
                "session" to request.string("session"),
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
            ).also(spoilStatus)
        }
    }

    private fun expectFailureCode(expected: String, block: () -> Unit) =
        assertEquals(expected, assertThrows(AppFailure::class.java) { block() }.code)

    private fun reprepared(rev: Long): Engine.Prepared {
        val (cfg, manifest) = sampleCompiledManifest(rev)
        return Engine.Prepared(JSONObject(cfg), cfg, manifest, sampleSlotMap(rev), null, EndpointTable(emptyList()), emptyList())
    }

    @Test fun policyCompileContractEmitsRoutesV2ManifestDigestAndRefusesMissingManagedLists() {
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
        val profile = storedProfile("Name" to "Policy", "RouteOrder" to "block-proxy-direct", "GlobalProxy" to "true", "DomainStrategy" to "IPIfNonMatch",
            "BlockSites" to JSONArray(listOf("domain:ads.example")),
            "ManagedSources" to JSONArray(listOf(obj("id" to "list.one", "url" to "https://lists.example/one.txt", "destination" to "direct", "matchMode" to "subdomains"))))
        // The legacy routeModel has the managed list as a rule of its own: the policy must not get it twice.
        val legacyRouteModel = obj("rules" to JSONArray(listOf(
            obj("action" to "block", "domains" to JSONArray(listOf("domain:ads.example")), "ips" to JSONArray()),
            obj("action" to "direct", "domains" to JSONArray(listOf("domain:managed.example")), "ips" to JSONArray()),
        )))
        val route = obj("id" to "r1", "name" to "Policy", "enabled" to true, "profile" to profile, "original" to profile.copy(),
            "policy" to policy, "lists" to obj("list.one" to JSONArray(listOf("domain:managed.example"))), "routeModel" to legacyRouteModel)
        val testSettings = tunnelSettings()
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
        assertEquals("The compiler refuses explicit nulls", PolicyRouting.stripNullFields(req.getJSONObject("routesV2")).toString(), req.getJSONObject("routesV2").toString())
        // Digest must match exact post-tunnelConfig configUtf8 bytes.
        val expectedDigest = PolicyRouting.sha256Hex(compiled.configUtf8.toByteArray(Charsets.UTF_8))
        assertEquals(expectedDigest, compiled.policyManifest!!.getString("configDigest"))
        assertFalse(compiled.config.objects("inbounds").single().getJSONObject("settings").has("autoSystemRoutingTable"))

        // A test's core goes to the server past every rule, a tunnel's never.
        assertFalse(req.getJSONObject("runtime").has("probe"))
        expectFailureCode("asked") {
            cat.compileTunnelWithPolicy("n1", emptyList(), null, allowPolicy = false, probe = true, settingsOverride = testSettings) { _, asked ->
                assertTrue(asked.getJSONObject("runtime").getBoolean("probe")); throw AppFailure("asked")
            }
        }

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
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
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

    @Test fun selectPolicyMemberNoTunRecreationReplayAndStaleRejection() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        val (cfgUtf8, manifest) = sampleCompiledManifest(1L)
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
        assertEquals("Xray must NOT be restarted", 1, bridge.startCount)

        // Once another request changed the group, the core's refusal of the first one reaches the caller.
        val ack2 = controller.selectPolicyMember("g-select", "m-a", "req-2", "sess-1", 1L, 2L)
        assertEquals(3L, ack2.objects("groups")[0].getLong("generation"))
        expectFailureCode(PolicyRouting.ERR_REVISION_CONFLICT) {
            controller.selectPolicyMember("g-select", "m-b", "req-1", "sess-1", 1L, 1L)
        }
        assertEquals("m-a", controller.latestSnapshot!!.objects("groups")[0].string("activeMemberId"))

        // An unknown revision and another session fail closed.
        expectFailureCode(PolicyRouting.ERR_REVISION_CONFLICT) {
            controller.selectPolicyMember("g-select", "m-b", "req-stale-rev", "sess-1", 99L, 3L)
        }
        expectFailureCode(PolicyRouting.ERR_SESSION_CHANGED) {
            controller.selectPolicyMember("g-select", "m-b", "req-stale-sess", "sess-other", 1L, 3L)
        }
        // The core knows slots only, so an unknown group or member is refused before it.
        val sent = bridge.selectRequests.size
        expectFailureCode(PolicyRouting.ERR_REFERENCE_MISSING) {
            controller.selectPolicyMember("g-gone", "m-b", "req-no-group", "sess-1", 1L, 3L)
        }
        expectFailureCode(PolicyRouting.ERR_REFERENCE_MISSING) {
            controller.selectPolicyMember("g-select", "m-gone", "req-no-member", "sess-1", 1L, 3L)
        }
        assertEquals(sent, bridge.selectRequests.size)
    }

    @Test fun aStatusThatDoesNotFitItsGroupsIsUnknownWhileTheCoreRunsOn() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        val (cfgUtf8, manifest) = sampleCompiledManifest(1L)
        controller.startCore(cfgUtf8, manifest, sampleSlotMap(), null, emptyList(), emptyList(), emptyList(), 1L, 0.0, online = true, doze = false)
        controller.selectPolicyMember("g-select", "m-b", "req-1", "sess-1", 1L, 1L)
        val chosen = controller.manualSelectionsSnapshot()
        assertEquals("m-b", chosen["g-select"])

        fun JSONObject.group() = objects("groups")[0]
        fun assertUnknown(status: JSONObject, code: String) {
            assertEquals(Catalog.canonical(obj("session" to "sess-1", "revision" to bridge.revision, "policySequence" to status.opt("policySequence"),
                "unknown" to true, "error" to code)), Catalog.canonical(status))
            assertSame(status, controller.latestSnapshot)
            assertEquals(chosen, controller.manualSelectionsSnapshot())
            assertTrue(controller.policyManaged)
            assertTrue(bridge.running)
            val live = PolicyLiveSnapshot.parse(status, connected = true, expectPolicySession = true)!!
            assertTrue(live.unknown)
            assertEquals(code, live.errorCode)
            assertFalse(PolicyLiveSelectionGuard.canSelect(true, false, live, "g-select"))
            assertNull(live.selectArgs("g-select", "m-a"))
            assertNull(live.explained())
        }
        listOf<(JSONObject) -> Unit>(
            { it.remove("policySequence") },
            { it.group().remove("generation") },
            { it.group().put("active", 19) },
            { it.group().objects("members")[0].put("state", "mystery") },
            { it.getJSONArray("groups").remove(1) },
        ).forEach { spoil ->
            bridge.spoilStatus = spoil
            assertUnknown(controller.readPolicyGroups(), PolicyRouting.ERR_POLICY_INVALID)
        }
        bridge.spoilStatus = {}
        assertEquals("m-b", controller.readPolicyGroups().objects("groups")[0].string("activeMemberId"))

        // A revision whose groups are not known here has no names either.
        val (cfg2, m2) = sampleCompiledManifest(2L)
        assertUnknown(controller.reloadRouting(cfg2, m2, null, emptyList(), emptySet(), 10.0, online = true)!!, PolicyRouting.ERR_REVISION_CONFLICT)
        assertEquals(2L, controller.activeRevision)
    }

    // A change that fails after the core took it, for want of memory, is taken back only when its caller knows that it was taken.
    @Test fun aReloadSaysThatTheCoreTookItBeforeAnythingElseCanFail() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        val (cfg1, m1) = sampleCompiledManifest(1L); val (cfg2, m2) = sampleCompiledManifest(2L)
        controller.startCore(cfg1, m1, sampleSlotMap(1L), null, emptyList(), emptyList(), emptyList(), 1L, 0.0, online = true, doze = false)
        var taken = 0
        bridge.failReloadWith = "policy_invalid"
        expectFailureCode(PolicyRouting.ERR_POLICY_INVALID) {
            controller.reloadRouting(cfg2, m2, sampleSlotMap(2L), emptyList(), emptySet(), 10.0, online = true) { taken++ }
        }
        assertEquals("Refused by the core", 0, taken)
        bridge.failReloadWith = null
        assertThrows(OutOfMemoryError::class.java) {
            controller.reloadRouting(cfg2, m2, sampleSlotMap(2L), emptyList(), emptySet(), 10.0, online = true) { taken++; throw OutOfMemoryError("test") }
        }
        assertEquals(1, taken); assertEquals(1, bridge.policyReloadCount)
        assertEquals("Told before the controller's own state changed", 1L, controller.activeRevision)
        controller.onStopped()
        controller.startCore("""{"outbounds":[{"tag":"proxy"}]}""", null, null, null, emptyList(), emptyList(), emptyList(), 1L, 30.0, online = true, doze = false)
        controller.reloadRouting("""{"outbounds":[{"tag":"proxy"}],"routing":{}}""", null, null, emptyList(), emptySet(), 35.0, online = true) { taken++ }
        assertEquals(2, taken)
    }

    // The memory ran out while the app read the core's answer: the core has the reload, and the reload back must be one it takes.
    @Test fun aReloadWhoseAnswerDoesNotFitTheMemoryCanBeTakenBack() {
        fun started(): Pair<FakePolicyBridge, Engine.PolicySessionController> {
            val bridge = FakePolicyBridge()
            val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
            val (config, manifest) = sampleCompiledManifest(1L)
            controller.startCore(config, manifest, sampleSlotMap(1L), null, emptyList(), emptyList(), emptyList(), 1L, 0.0, online = true, doze = false)
            return bridge to controller
        }
        fun Engine.PolicySessionController.reload(revision: Long, taken: () -> Unit = {}): JSONObject {
            val (config, manifest) = sampleCompiledManifest(revision)
            return reloadRouting(config, manifest, sampleSlotMap(revision), emptyList(), emptySet(), 10.0, online = true, taken = taken)!!
        }
        val (bridge, controller) = started()
        var taken = 0
        bridge.spoilStatus = { bridge.spoilStatus = {}; throw OutOfMemoryError("test") }
        assertThrows(OutOfMemoryError::class.java) { controller.reload(2L) { taken++ } }
        assertEquals("The core has it", 2L, bridge.revision); assertEquals(1, taken)
        assertEquals(2L, controller.activeRevision)
        assertFalse(controller.reload(3L).optBoolean("unknown"))
        assertEquals(3L, bridge.revision)

        // No memory to ask the core either: the caller still knows, and the refused reload back makes it start the core again.
        val (full, other) = started()
        full.spoilStatus = { throw OutOfMemoryError("test") }
        assertThrows(OutOfMemoryError::class.java) { other.reload(2L) { taken++ } }
        assertEquals(2, taken)
        full.spoilStatus = {}
        expectFailureCode(PolicyRouting.ERR_REVISION_CONFLICT) { other.reload(3L) }
    }

    @Test fun atomicReloadRoutingPreservesLiveChoicesRollsBackOnFailureAndKeepsLegacyValid() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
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
        controller.startCore("""{"outbounds":[{"tag":"proxy"}]}""", null, null, null, emptyList(), emptyList(), emptyList(), 1L, 30.0, online = true, doze = false)
        assertFalse(controller.policyManaged)
        assertNull(controller.reloadRouting("""{"outbounds":[{"tag":"proxy"}],"routing":{}}""", null, null, emptyList(), emptySet(), 35.0, online = true))
        assertEquals(1, bridge.legacyReloadCount)
    }

    @Test fun f3StartupFailureRecoversOnStableNetworkAndRejectsObsoleteCompletions() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        val (cfg1, m1) = sampleCompiledManifest(1L)
        val failedMember = EndpointRecoveryBackoff.Target("/outbounds/2/address", "member-b.example", "elarni-policy-m1", "g:g-select:m-b")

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
                Engine.Prepared(JSONObject(cfg2), cfg2, m2, sampleSlotMap(2L), null, EndpointTable(emptyList()), emptyList())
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
            reprepare = { nextRev, _ -> reprepared(nextRev) },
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
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        val (cfg, manifest) = sampleCompiledManifest(1L)
        controller.startCore(cfg, manifest, sampleSlotMap(), null, emptyList(), emptyList(), emptyList(), 1L, 0.0, online = true, doze = false)

        // Permit is always released even if the probe throws.
        assertThrows(IllegalStateException::class.java) {
            controller.probeCoordinator.withPermit(outboundTag = "proxy", priority = "normal", ttlMs = 5000L, maxQueueWaitMs = 1000L) { permit ->
                assertNotNull(permit)
                assertEquals("permit-1", permit!!.permitId)
                throw IllegalStateException("probe error")
            }
        }
        assertEquals(1, bridge.reservedPermits.size)
        assertEquals(1, bridge.releasedPermits.size)
        assertEquals("permit-1", bridge.releasedPermits.single().getString("permitId"))
    }

    @Test fun readConnectionsOwnerSlotHistoryAndReadFailoverIndependence() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        val (cfg1, m1) = sampleCompiledManifest(1L)
        controller.startCore(cfg1, m1, sampleSlotMap(1L), null, emptyList(), emptyList(), emptyList(), 1L, 0.0, online = true, doze = false)
        // Reload to revision 2 with a renamed member slot to prove rev-1 connections resolve against rev-1 slots.
        val slots2 = sampleSlotMap(2L, listOf("m-a-v2" to "n1", "m-b-v2" to "n2"))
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
        controller.checkPolicyGroup("g-fallback", "sess-1", 2L, 1L)
        assertEquals(Catalog.canonical(obj("session" to "sess-1", "revision" to 2L, "expectedGroupGeneration" to 1L, "group" to 1)),
            Catalog.canonical(bridge.checkRequests.single()))
        // Checking a manual select group fails closed with policy_strategy_unsupported.
        expectFailureCode(PolicyRouting.ERR_STRATEGY_UNSUPPORTED) {
            controller.checkPolicyGroup("g-select", "sess-1", 2L, 2L)
        }
    }

    @Test fun nativeErrorDecodingPreservesPolicyReloadAndProbeCodes() {
        fun decodedCode(method: String, err: String): String = assertThrows(AppFailure::class.java) {
            Native.decode(method, obj("success" to false, "data" to null, "error" to err).toString())
        }.code
        assertEquals("policy_revision_conflict", decodedCode("selectPolicyMember", "policy_revision_conflict: manifest revision mismatch"))
        assertEquals("policy_runtime_unsupported", decodedCode("runXrayFromJson", "policy_invalid: policy_manifest_unsupported_version: 2"))
        assertEquals("policy_manifest_required", decodedCode("runXrayFromJson", "policy_invalid: policy_manifest_required: marker present"))
        assertEquals("policy_manifest_oversized", decodedCode("reloadRoutingWithPolicy", "policy_invalid: policy_manifest_oversized: exceeds 1 MiB"))
        assertEquals("restart_needed", decodedCode("reloadRoutingWithPolicy", "restart_needed: outbound changed"))
        assertEquals("probe_queue_timeout", decodedCode("reserveProbeStart", "probe_queue_timeout: busy"))
    }

    @Test fun finding1_legacyPrimaryWithPolicyBackupEmitsRoutesV2AndValidPolicyRouting() {
        val primaryNode = obj(
            "id" to "n-primary",
            "format" to "xrayProfile",
            "ipPreference" to "ipv4",
            "config" to obj("outbounds" to JSONArray(listOf(obj("tag" to "proxy", "protocol" to "vless")))),
        )
        val backupNode = obj(
            "id" to "n-backup",
            "format" to "xrayProfile",
            "config" to obj("outbounds" to JSONArray(listOf(obj("tag" to "proxy", "protocol" to "vless")))),
        )
        val fixedNode = obj(
            "id" to "n-fixed",
            "format" to "xrayProfile",
            "config" to obj("outbounds" to JSONArray(listOf(obj("tag" to "proxy", "protocol" to "vless")))),
        )
        val legacyRoute = obj(
            "id" to "r-legacy",
            "enabled" to true,
            "profile" to storedProfile("DirectSites" to JSONArray(listOf("domain:local.test")), "RouteOrder" to "block-proxy-direct", "GlobalProxy" to "true", "DomainStrategy" to "IPIfNonMatch"),
            "routeModel" to obj(
                "fallbackAction" to "proxy",
                "domainStrategy" to "IPIfNonMatch",
                "rules" to JSONArray(listOf(obj("action" to "direct", "domains" to JSONArray(listOf("domain:local.test"))))),
            ),
            "lists" to obj(),
        )
        val policyBackupRoute = obj(
            "id" to "r-policy-backup",
            "enabled" to true,
            "profile" to storedProfile("RouteOrder" to "block-proxy-direct", "GlobalProxy" to "true", "DomainStrategy" to "IPIfNonMatch"),
            "routeModel" to obj("rules" to JSONArray()),
            "lists" to obj(),
            "policy" to obj(
                "version" to 1,
                "rules" to JSONArray(listOf(
                    obj("kind" to "builtin", "action" to "block"),
                    obj("kind" to "builtin", "action" to "proxy"),
                    obj("kind" to "builtin", "action" to "direct"),
                    obj(
                        "kind" to "custom",
                        "id" to "fixed-backup-rule",
                        "domains" to JSONArray(listOf("domain:fixed.example")),
                        "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-backup", "nodeId" to "n-fixed")),
                    ),
                )),
            ),
        )
        val testSettings = tunnelSettings("useDNSFromJSON" to false, "profileDNSMode" to "default")

        fun assertCompileRequest(assignments: JSONObject, expectLegacyDirectRule: Boolean) {
            val catalog = Catalog(obj(
                "version" to 2,
                "installationID" to "a".repeat(64),
                "revision" to 5L,
                "selectedNodeId" to "n-primary",
                "settings" to testSettings,
                "subscriptions" to JSONArray(listOf(
                    obj("id" to "sub-primary", "nodes" to JSONArray(listOf(primaryNode))),
                    obj("id" to "sub-backup", "nodes" to JSONArray(listOf(backupNode, fixedNode))),
                )),
                "profiles" to JSONArray(listOf(legacyRoute, policyBackupRoute)),
                "assignments" to assignments,
                "policyGroups" to JSONArray(),
            ))
            var capturedReq: JSONObject? = null
            val compiled = catalog.compileTunnelWithPolicy(
                id = "n-primary",
                backups = listOf("n-backup"),
                context = null,
                settingsOverride = testSettings,
            ) { op, req ->
                assertEquals("compileProfile", op)
                capturedReq = req.copy()
                val runtime = req.getJSONObject("runtime")
                // Exact Rust ffi.rs:2054 invariant: policyRouting requires routesV2 and forbids legacy routes.
                assertTrue("policyRouting present must always provide routesV2", !runtime.has("policyRouting") || req.has("routesV2"))
                assertFalse("routes and routesV2 are mutually exclusive", req.has("routes") && req.has("routesV2"))
                val cfg = obj("outbounds" to JSONArray(listOf(obj("tag" to "proxy", "protocol" to "vless"))))
                val utf8 = cfg.toString()
                obj(
                    "configUtf8" to utf8,
                    "policyVersion" to 1,
                    "policyManifest" to obj(
                        "version" to 1, "revision" to 5L, "blockTag" to "elarni-policy-block",
                        "configDigest" to PolicyRouting.sha256Hex(utf8.toByteArray(Charsets.UTF_8)),
                        "groups" to JSONArray(), "rules" to JSONArray(), "owners" to JSONArray(),
                    ),
                )
            }
            assertNotNull(compiled.policyManifest)
            val req = capturedReq!!
            assertEquals(1, req.getInt("policyVersion"))
            assertTrue(req.has("routesV2"))
            assertFalse(req.has("routes"))
            val v2 = req.getJSONObject("routesV2")
            assertEquals(2, v2.getInt("version"))
            if (expectLegacyDirectRule) {
                assertEquals(1, v2.objects("rules").size)
                assertEquals("builtin:direct", v2.objects("rules").single().getString("id"))
            } else {
                assertEquals(0, v2.objects("rules").size)
                // The provider's own rules keep their strategy.
                assertFalse(v2.has("domainStrategy"))
            }
            val candidates = req.getJSONObject("runtime").objects("failoverCandidates")
            assertEquals(1, candidates.size)
            assertTrue(candidates.single().has("routesV2"))
        }

        // Case A: legacy primary route + policy-enabled backup.
        assertCompileRequest(
            obj("sub-primary" to "r-legacy", "sub-backup" to "r-policy-backup"),
            expectLegacyDirectRule = true,
        )
        // Case B: unassigned primary (route == null) + policy-enabled backup.
        assertCompileRequest(
            obj("sub-backup" to "r-policy-backup"),
            expectLegacyDirectRule = false,
        )
        // Case C: a backup whose policy lacks a managed list is passed over, so it does not refuse the primary's connect.
        fun backupsWith(policyBackup: JSONObject) = Catalog(obj(
            "version" to 2, "installationID" to "a".repeat(64), "revision" to 5L, "selectedNodeId" to "n-primary", "settings" to testSettings,
            "subscriptions" to JSONArray(listOf(
                obj("id" to "sub-primary", "nodes" to JSONArray(listOf(primaryNode))),
                obj("id" to "sub-backup", "nodes" to JSONArray(listOf(backupNode))),
            )),
            "profiles" to JSONArray(listOf(policyBackup)), "assignments" to obj("sub-backup" to "r-policy-backup"),
            "automation" to Automation.defaults().put("enabled", true).put("policy", "orderedFallback").put("nodeIDs", JSONArray(listOf("n-primary", "n-backup"))),
        )).coreBackups()
        val listed = policyBackupRoute.copy().apply {
            getJSONObject("policy").getJSONArray("rules").put(obj("kind" to "managed", "sourceId" to "list.one", "target" to obj("kind" to "direct")))
        }
        assertEquals(emptyList<String>(), backupsWith(listed))
        assertEquals(listOf("n-backup"), backupsWith(listed.copy().put("lists", obj("list.one" to JSONArray()))))
    }

    @Test fun finding2_liveReloadRollbackRestoresPreviousRuntimeWhenCatalogCommitFails() {
        var activeConfig = ""
        var connectedCount = 0
        var failedCount = 0
        var pendingCleared = false
        // The live reload succeeds and persist(candidate) throws.
        fun rollBack(reloadBefore: () -> Unit, startBefore: () -> Unit) {
            activeConfig = "before"; connectedCount = 0; failedCount = 0; pendingCleared = false
            var liveReloaded = false
            expectFailureCode("storage_unavailable") {
                Repository.commitStagedTransaction(
                    stageJournal = true,
                    runtimeChanged = true,
                    stage = {},
                    applyRuntime = { activeConfig = "candidate"; liveReloaded = true },
                    commit = { throw AppFailure("storage_unavailable") },
                    rollbackRuntime = { err ->
                        Repository.rollbackAppliedRuntime(
                            error = err, started = false, liveReloaded = liveReloaded, wasRunning = true,
                            engineRunning = { true }, isDropped = { false }, stopRequested = { false }, isCurrentGeneration = { true },
                            reloadBefore = reloadBefore,
                            stopEngine = { activeConfig = "stopped" },
                            startBefore = startBefore,
                            onConnected = { connectedCount++ },
                            onFailed = { failedCount++ },
                        )
                    },
                    clearPending = { pendingCleared = true },
                )
            }
        }

        // Case A: rollback restores previous runtime via reloadBefore.
        rollBack(reloadBefore = { activeConfig = "before" }, startBefore = { activeConfig = "restarted-before" })
        assertEquals("Live reload rollback must restore previous runtime", "before", activeConfig)
        assertEquals(1, connectedCount)
        assertEquals(0, failedCount)
        assertTrue(pendingCleared)

        // Case B: reloadBefore fails -> falls back to stopEngine + startBefore.
        rollBack(reloadBefore = { throw AppFailure("restart_needed") }, startBefore = { activeConfig = "restarted-before" })
        assertEquals("restarted-before", activeConfig)
        assertEquals(1, connectedCount)
        assertEquals(0, failedCount)

        // Case C: both reloadBefore and startBefore fail -> publishes failed state (never leaves candidate/dead as connected).
        rollBack(reloadBefore = { throw AppFailure("xray_reload_failed") }, startBefore = { throw AppFailure("connection_failed") })
        assertEquals("stopped", activeConfig)
        assertEquals(0, connectedCount)
        assertEquals(1, failedCount)
    }

    @Test fun finding3_aRefusedReplayPreservesTheNewerChoiceAndACompensatedOneIsRefused() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        val (cfg, manifest) = sampleCompiledManifest(1L)
        controller.startCore(cfg, manifest, sampleSlotMap(), null, emptyList(), emptyList(), emptyList(), 1L, 0.0, online = true, doze = false)

        var catalog = Catalog(obj(
            "version" to 2,
            "installationID" to "a".repeat(64),
            "revision" to 1L,
            "selectedNodeId" to "n-a",
            "subscriptions" to JSONArray(listOf(obj(
                "id" to "sub-1",
                "nodes" to JSONArray(listOf(
                    obj("id" to "n-a", "format" to "xrayProfile", "config" to obj("outbounds" to JSONArray(listOf(obj("tag" to "p", "protocol" to "vless"))))),
                    obj("id" to "n-b", "format" to "xrayProfile", "config" to obj("outbounds" to JSONArray(listOf(obj("tag" to "p", "protocol" to "vless"))))),
                )),
            ))),
            "profiles" to JSONArray(),
            "assignments" to obj(),
            "policyGroups" to JSONArray(listOf(obj(
                "id" to "g-select",
                "name" to "Select",
                "strategy" to "select",
                "selectedMemberId" to "m-a",
                "members" to JSONArray(listOf(
                    obj("id" to "m-a", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n-a")),
                    obj("id" to "m-b", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n-b")),
                )),
            ))),
        ))
        var persistedCount = 0
        var failNextPersist = false
        var publishedSnapshot = controller.latestSnapshot!!.copy()
        var restarts = 0

        fun runSelect(memberId: String, requestId: String, expectedGen: Long,
                      select: (String, String, String, String, Long, Long) -> JSONObject = controller::selectPolicyMember): JSONObject {
            val outcome = Repository.applyLivePolicySelection(
                currentCatalog = catalog,
                groupId = "g-select",
                memberId = memberId,
                requestId = requestId,
                expectedSession = "sess-1",
                expectedRevision = 1L,
                expectedGroupGeneration = expectedGen,
                previousSnapshot = publishedSnapshot,
                selectLive = select,
                readLive = controller::readPolicyGroups,
                persistCatalog = { next ->
                    if (failNextPersist) throw AppFailure("storage_unavailable")
                    persistedCount++
                    catalog = next
                },
                restartCore = { restarts++ },
                validateCatalog = { PolicyRouting.validateCatalogV2(it) },
            )
            publishedSnapshot = outcome.publishedSnapshot
            return outcome.response
        }

        // Step 1: req-1 selects m-b (gen 1 -> 2).
        val r1 = runSelect("m-b", "req-1", 1L)
        assertTrue(r1.getBoolean("persisted"))
        assertEquals("m-b", catalog.policyGroup("g-select").getString("selectedMemberId"))
        assertEquals("m-b", publishedSnapshot.objects("groups")[0].getString("activeMemberId"))
        assertEquals(1, persistedCount)

        // Step 2: req-2 selects m-a (gen 2 -> 3).
        runSelect("m-a", "req-2", 2L)
        assertEquals("m-a", catalog.policyGroup("g-select").getString("selectedMemberId"))
        assertEquals("m-a", publishedSnapshot.objects("groups")[0].getString("activeMemberId"))
        assertEquals(2, persistedCount)

        // Step 3: replaying req-1 is refused WITHOUT overwriting newer catalog/UI/core choice m-a.
        expectFailureCode(PolicyRouting.ERR_REVISION_CONFLICT) { runSelect("m-b", "req-1", 1L) }
        assertEquals("Catalog choice must remain m-a on replay", "m-a", catalog.policyGroup("g-select").getString("selectedMemberId"))
        assertEquals("Published snapshot must remain m-a on replay", "m-a", publishedSnapshot.objects("groups")[0].getString("activeMemberId"))
        assertEquals("Live core must remain m-a on replay", 0, bridge.activeMemberByGroup[0])
        assertEquals("Replay must not call persist again", 2, persistedCount)

        // Step 4: failed persist on req-3 -> m-b compensates core back to m-a and blocks req-3 replay.
        failNextPersist = true
        expectFailureCode("storage_unavailable") { runSelect("m-b", "req-3", 3L) }
        assertEquals("Core must be compensated back to m-a", 0, bridge.activeMemberByGroup[0])
        assertEquals("Catalog must stay m-a", "m-a", catalog.policyGroup("g-select").getString("selectedMemberId"))

        failNextPersist = false
        expectFailureCode(PolicyRouting.ERR_REVISION_CONFLICT) { runSelect("m-b", "req-3", 3L) }
        assertEquals("Compensated replay must never persist", 2, persistedCount)
        assertEquals("Compensated replay must never mutate core", 0, bridge.activeMemberByGroup[0])
        expectFailureCode(PolicyRouting.ERR_POLICY_INVALID) { runSelect("m-a", "req-3", 3L) }

        // Step 5: the core took m-b and its answer did not fit the memory: the core goes back to m-a, and nothing is saved.
        fun generation() = bridge.groupGenerations.getValue(0)
        val before = generation()
        bridge.spoilStatus = { bridge.spoilStatus = {}; throw OutOfMemoryError("test") }
        expectFailureCode("input_too_large") { runSelect("m-b", "req-4", before) }
        assertEquals("Chosen and taken back", before + 2, generation())
        assertEquals(0, bridge.activeMemberByGroup[0]); assertEquals(2, persistedCount)

        // Step 6: the memory ran out before the core had the choice: there is nothing to take back.
        val requests = bridge.selectRequests.size
        expectFailureCode("input_too_large") { runSelect("m-b", "req-5", generation(), select = { _, _, _, _, _, _ -> throw OutOfMemoryError("test") }) }
        assertEquals(requests, bridge.selectRequests.size); assertEquals(before + 2, generation())

        // Step 7: a refusal by the core asks nothing further.
        val reads = bridge.readCount
        expectFailureCode(PolicyRouting.ERR_REVISION_CONFLICT) { runSelect("m-b", "req-6", 1L) }
        assertEquals(reads, bridge.readCount)
        assertEquals("None of these needed a new core", 0, restarts)

        // Step 8: the choice is in the core and cannot be taken back: a new core starts with the saved catalog.
        /** The restarts of a choice of m-b that fails with [code], from a core on m-a or, [blocked], on a group without a member. */
        fun restartsOf(code: String, blocked: Boolean = false, select: (String, String, String, String, Long, Long) -> JSONObject = controller::selectPolicyMember): Int {
            bridge.activeMemberByGroup[0] = 0; restarts = 0
            val kept = catalog; val shown = publishedSnapshot
            if (blocked) {
                catalog = catalog.copy().also { it.policyGroup("g-select").remove("selectedMemberId") }
                publishedSnapshot = shown.copy().also { it.objects("groups")[0].remove("activeMemberId") }
            }
            try { expectFailureCode(code) { runSelect("m-b", newId(), generation(), select) } } finally { catalog = kept; publishedSnapshot = shown; failNextPersist = false; bridge.spoilStatus = {} }
            assertEquals("Nothing is saved", 2, persistedCount)
            return restarts
        }
        val left = LinkedHashMap<String, Int>()
        bridge.spoilStatus = { throw OutOfMemoryError("test") }
        left["the memory is gone twice"] = restartsOf("input_too_large")
        failNextPersist = true
        left["the group had no member"] = restartsOf("storage_unavailable", blocked = true)
        failNextPersist = true
        left["the core refuses the way back"] = restartsOf("storage_unavailable") { group, member, request, session, revision, generation ->
            if (member == "m-a") throw AppFailure("policy_member_unavailable")
            controller.selectPolicyMember(group, member, request, session, revision, generation)
        }
        assertEquals(mapOf("the memory is gone twice" to 1, "the group had no member" to 1, "the core refuses the way back" to 1), left)
        // Refused by the core, or never there: the core runs on, also with a group without a member.
        assertEquals(0, restartsOf("policy_member_unavailable", blocked = true) { _, _, _, _, _, _ -> throw AppFailure("policy_member_unavailable") })
        assertEquals(0, restartsOf("input_too_large", blocked = true) { _, _, _, _, _, _ -> throw OutOfMemoryError("test") })
    }

    @Test fun finding4_f3RecoveryExceptionNeverStallsInFlightAndRetriesAfterBackoff() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        val (cfg1, m1) = sampleCompiledManifest(1L)
        val failed = listOf(EndpointRecoveryBackoff.Target("/outbounds/2/settings/vnext/0/address", "member-b.example", "elarni-pg-0-1", "g:g-select:m-b"))
        controller.startCore(cfg1, m1, sampleSlotMap(1L), null, emptyList(), emptyList(), failed, 1L, now = 0.0, online = true, doze = false)

        // Attempt 1 at t=30s throws during reprepare -> must release inFlight and back off to t=90s (30s + 60s).
        val attempt1 = controller.endpointRecovery.begin(30.0, online = true)!!
        expectFailureCode("compile_transient") {
            controller.applyEndpointRecovery(
                attempt = attempt1,
                newlyResolvedByHost = mapOf("member-b.example" to Result.success(listOf(InetAddress.getByName("198.51.100.20")))),
                reprepare = { _, _ -> throw AppFailure("compile_transient") },
                onRestartNeeded = { _, _ -> fail("Should not restart") },
                now = 30.0,
                online = true,
            )
        }
        assertFalse("Must wait for backoff after error", controller.endpointRecovery.due(89.9, online = true))
        assertTrue("inFlight must be released so backoff retry is due at t=90s", controller.endpointRecovery.due(90.0, online = true))

        // Attempt 2 at t=90s throws during reloadRoutingWithPolicy -> must release inFlight and back off to t=210s (90s + 120s).
        val attempt2 = controller.endpointRecovery.begin(90.0, online = true)!!
        bridge.failReloadWith = "xray_reload_failed"
        expectFailureCode("xray_reload_failed") {
            controller.applyEndpointRecovery(
                attempt = attempt2,
                newlyResolvedByHost = mapOf("member-b.example" to Result.success(listOf(InetAddress.getByName("198.51.100.20")))),
                reprepare = { nextRev, _ -> reprepared(nextRev) },
                onRestartNeeded = { _, _ -> fail("Should not restart on xray_reload_failed") },
                now = 90.0,
                online = true,
            )
        }
        bridge.failReloadWith = null
        assertFalse(controller.endpointRecovery.due(209.9, online = true))
        assertTrue(controller.endpointRecovery.due(210.0, online = true))

        // Attempt 3 at t=210s succeeds cleanly!
        val attempt3 = controller.endpointRecovery.begin(210.0, online = true)!!
        val outcome = controller.applyEndpointRecovery(
            attempt = attempt3,
            newlyResolvedByHost = mapOf("member-b.example" to Result.success(listOf(InetAddress.getByName("198.51.100.20")))),
            reprepare = { nextRev, _ -> reprepared(nextRev) },
            onRestartNeeded = { _, _ -> fail("Should reload without restart") },
            now = 210.0,
            online = true,
        )
        assertEquals(Engine.RecoveryOutcome.RECOVERED, outcome)
        assertNull(controller.endpointRecovery.nextRetryAt)

        // Sibling case: command-epoch staleness in Repository.handleEndpointRecoveryCompletion aborts inFlight.
        val backoff = EndpointRecoveryBackoff()
        backoff.arm("sess-1", 1L, failed, now = 0.0, online = true)
        val staleEpochAttempt = backoff.begin(30.0, online = true)!!
        val staleOut = Repository.handleEndpointRecoveryCompletion(
            attempt = staleEpochAttempt,
            isGenerationCurrent = { false },
            stopRequested = { false },
            engineRunning = { true },
            networkCurrent = { true },
            abortAttempt = { backoff.abort(staleEpochAttempt) },
            finishAttempt = { error("Must not finish stale epoch") },
            onRecovered = { fail("Must not report recovered") },
            rollbackCore = { false },
            onCoreStoppedFailure = { fail("Core still running") },
        )
        assertEquals(Engine.RecoveryOutcome.STALE, staleOut)
        assertTrue("Aborted epoch-stale attempt must release inFlight for next tick", backoff.due(30.0, online = true))
    }

    @Test fun finding5_f3ObsoleteNetworkGenerationAbortsBeforePublishOrRestart() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        val (cfg1, m1) = sampleCompiledManifest(1L)
        val failed = listOf(EndpointRecoveryBackoff.Target("/outbounds/2/settings/vnext/0/address", "member-b.example", "elarni-pg-0-1", "g:g-select:m-b"))
        controller.startCore(cfg1, m1, sampleSlotMap(1L), null, emptyList(), emptyList(), failed, networkGeneration = 1L, now = 0.0, online = true, doze = false)

        // Subcase A: watch.generation moves (1 -> 2) mid-reprepare, before reloadRoutingWithPolicy publication.
        var watchGen = 1L
        val attempt1 = controller.endpointRecovery.begin(30.0, online = true)!!
        val outcome1 = controller.applyEndpointRecovery(
            attempt = attempt1,
            newlyResolvedByHost = mapOf("member-b.example" to Result.success(listOf(InetAddress.getByName("198.51.100.20")))),
            reprepare = { nextRev, _ ->
                watchGen = 2L // Path moved before observeNetwork() acquired mutex!
                reprepared(nextRev)
            },
            onRestartNeeded = { _, _ -> fail("Must not restart on obsolete network") },
            now = 30.0,
            online = true,
            networkCurrent = { watchGen == attempt1.networkGeneration },
        )
        assertEquals(Engine.RecoveryOutcome.STALE, outcome1)
        assertEquals("Obsolete network must not publish reload", 0, bridge.policyReloadCount)
        assertEquals(1L, controller.activeRevision)

        // Subcase B: watch.generation moves (2 -> 3) after restart_needed, right before onRestartNeeded stops the core.
        controller.endpointRecovery.onNetworkChanged(2L, now = 31.0, online = true)
        watchGen = 2L
        val attempt2 = controller.endpointRecovery.begin(31.0, online = true)!!
        bridge.failReloadWith = "restart_needed"
        var restartCalls = 0
        val outcome2 = controller.applyEndpointRecovery(
            attempt = attempt2,
            newlyResolvedByHost = mapOf("member-b.example" to Result.success(listOf(InetAddress.getByName("198.51.100.20")))),
            reprepare = { nextRev, _ -> reprepared(nextRev) },
            onRestartNeeded = { _, _ ->
                restartCalls++
            },
            now = 31.0,
            online = true,
            networkCurrent = {
                // Simulate move occurring during bridge.reloadRoutingWithPolicy before onRestartNeeded runs.
                if (bridge.reloadAttempts >= 1) watchGen = 3L
                watchGen == attempt2.networkGeneration
            },
        )
        assertEquals(Engine.RecoveryOutcome.STALE, outcome2)
        assertEquals("Obsolete network must never invoke onRestartNeeded/stop core", 0, restartCalls)

        // Subcase C: watch.generation moved BEFORE Repository.handleEndpointRecoveryCompletion runs finishAttempt.
        controller.endpointRecovery.onNetworkChanged(3L, now = 32.0, online = true)
        val attempt3 = controller.endpointRecovery.begin(32.0, online = true)!!
        watchGen = 4L
        val outcome3 = Repository.handleEndpointRecoveryCompletion(
            attempt = attempt3,
            isGenerationCurrent = { true },
            stopRequested = { false },
            engineRunning = { true },
            networkCurrent = { watchGen == attempt3.networkGeneration },
            abortAttempt = { controller.endpointRecovery.abort(attempt3) },
            finishAttempt = { error("Must abort before calling finishAttempt on obsolete watch.generation") },
            onRecovered = { fail("Must not report recovered") },
            rollbackCore = { false },
            onCoreStoppedFailure = { fail("Core still running") },
        )
        assertEquals(Engine.RecoveryOutcome.STALE, outcome3)
    }

    @Test fun finding6_f3FailedRestartReplacementRollsBackOrPublishesTruthfulFailedState() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        val (cfg1, m1) = sampleCompiledManifest(1L)
        val failed = listOf(EndpointRecoveryBackoff.Target("/outbounds/2/settings/vnext/0/address", "member-b.example", "elarni-pg-0-1", "g:g-select:m-b"))
        controller.startCore(cfg1, m1, sampleSlotMap(1L), null, emptyList(), emptyList(), failed, 1L, now = 0.0, online = true, doze = false)

        bridge.failReloadWith = "restart_needed"
        var engineRunning = true
        // restart_needed stops the old core, and the replacement start() fails.
        fun complete(now: Double, rollbackCore: () -> Boolean, onCoreStoppedFailure: (Exception) -> Unit): Engine.RecoveryOutcome {
            val attempt = controller.endpointRecovery.begin(now, online = true)!!
            return Repository.handleEndpointRecoveryCompletion(
                attempt = attempt,
                isGenerationCurrent = { true },
                stopRequested = { false },
                engineRunning = { engineRunning },
                networkCurrent = { true },
                abortAttempt = { controller.endpointRecovery.abort(attempt) },
                finishAttempt = {
                    controller.applyEndpointRecovery(
                        attempt = attempt,
                        newlyResolvedByHost = mapOf("member-b.example" to Result.success(listOf(InetAddress.getByName("198.51.100.20")))),
                        reprepare = { nextRev, _ -> reprepared(nextRev) },
                        onRestartNeeded = { _, _ ->
                            engineRunning = false
                            controller.onStopped()
                            throw AppFailure("connection_failed")
                        },
                        now = now,
                        online = true,
                    )
                },
                onRecovered = { fail("Must not report recovered on failed replacement start") },
                rollbackCore = rollbackCore,
                onCoreStoppedFailure = onCoreStoppedFailure,
            )
        }

        // Subcase A: rollback succeeds -> engine restored.
        var rollbackCalls = 0
        var failureCallbacks = 0
        val out1 = complete(30.0, rollbackCore = { rollbackCalls++; engineRunning = true; true }, onCoreStoppedFailure = { failureCallbacks++ })
        assertEquals(Engine.RecoveryOutcome.STALE, out1)
        assertEquals(1, rollbackCalls)
        assertEquals(0, failureCallbacks)
        assertTrue(engineRunning)

        // Subcase B: rollback also fails -> publishes truthful failed state + schedules recovery.
        controller.startCore(cfg1, m1, sampleSlotMap(1L), null, emptyList(), emptyList(), failed, 1L, now = 40.0, online = true, doze = false)
        val automation = Automation(JSONObject()).apply { intent = true; online = true }
        var failedErr: Exception? = null
        complete(70.0, rollbackCore = { throw AppFailure("connection_failed") }, onCoreStoppedFailure = { err -> failedErr = err; automation.schedule(70.0) })
        assertFalse("Engine is stopped", engineRunning)
        assertEquals("connection_failed", (failedErr as? AppFailure)?.code)
        assertNotNull("Recovery retry must be scheduled after failed replacement + rollback", automation.retryAt)
    }

    @Test fun finding7_schedulerCutOutcomesNeverIncrementFailureCountersRestartOrTriggerRecovery() = runBlocking {
        // 1. Liveness consumer: repeated scheduler refusals never count as failures or trigger restartInTunnel.
        val liveness = LivenessCheck()
        liveness.checked("srv-1:rev1", ok = true, time = 10.0) // Server passed once (eligible for DeadCore restart on 2 failures).
        var measuredCalls = 0
        for (code in listOf("probe_queue_timeout", "probe_busy", "probe_admission_failed", "probe_scheduler_closed", "probe_rate_limited", "probe_cancelled")) {
            val attempt = spacedProbeAttempt<JSONObject>(
                targets = listOf(obj("url" to "https://a.example/")),
                keys = setOf("host:a"),
                starts = ProbeStarts(),
                nowMs = { 1_000L },
                wait = {},
            ) { throw AppFailure(code) }
            assertTrue("$code must produce cut = true", attempt.cut && attempt.value == null)
            val restart = Repository.applyLivenessProbeOutcome(
                attempt = attempt,
                online = true,
                connectionWanted = true,
                failoverEnabled = false,
                onMeasured = { ok -> measuredCalls++; liveness.checked("srv-1:rev1", ok, 20.0) },
            )
            assertFalse("$code must never trigger restart", restart)
        }
        assertEquals("Scheduler cuts must never invoke checked()", 0, measuredCalls)

        // Contrast: two genuine proxy failures (cut = false) still trigger restartInTunnel.
        val fail1 = Repository.applyLivenessProbeOutcome(ProbeAttempt<JSONObject>(null, cut = false), true, true, false) { ok ->
            liveness.checked("srv-1:rev1", ok, 30.0)
        }
        val fail2 = Repository.applyLivenessProbeOutcome(ProbeAttempt<JSONObject>(null, cut = false), true, true, false) { ok ->
            liveness.checked("srv-1:rev1", ok, 40.0)
        }
        assertFalse(fail1)
        assertTrue("Two real proxy failures must still trigger restart", fail2)

        // 2. Recovery health consumer: repeated scheduler refusals never increment automation.failures or trigger Recovery.
        val automation = Automation(JSONObject()).apply { intent = true; online = true }
        var healthMeasured = 0
        for (idx in 0 until 6) {
            val code = listOf("probe_queue_timeout", "probe_busy", "probe_admission_failed", "probe_scheduler_closed", "probe_rate_limited", "probe_cancelled")[idx]
            val attempt = spacedProbeAttempt(
                targets = listOf(obj("url" to "https://a.example/")),
                keys = setOf("host:a"),
                starts = ProbeStarts(),
                nowMs = { 1_000L },
                wait = {},
            ) { throw AppFailure(code) }
            val outcome = Repository.applyHealthProbeOutcome(
                stalled = false,
                attempt = attempt,
                engineRunning = true,
                automation = automation,
                selectedId = "srv-1",
                isRussian = false,
                time = 100.0 + idx * 10.0,
                onMeasured = { healthMeasured++ },
            )
            assertTrue(outcome.skipped)
            assertTrue(outcome.healthy)
            assertEquals("Scheduler refusal must never increment automation.failures", 0, automation.failures)
        }
        assertEquals(0, healthMeasured)

        // Contrast: 3 real proxy failures (cut = false) increment automation.failures to 3.
        repeat(3) { idx ->
            val out = Repository.applyHealthProbeOutcome(
                stalled = false,
                attempt = ProbeAttempt<JSONObject>(null, cut = false),
                engineRunning = true,
                automation = automation,
                selectedId = "srv-1",
                isRussian = false,
                time = 200.0 + idx * 10.0,
                onMeasured = { healthMeasured++ },
            )
            assertFalse(out.skipped)
            assertFalse(out.healthy)
        }
        assertEquals(3, automation.failures)
        assertEquals(3, healthMeasured)
    }

    @Test fun finding8_postPreparationBudgetEnforcesExact8MiBBoundaryWithoutLiveStateMutation() {
        fun jsonOfExactBytes(totalBytes: Int): String {
            val prefix = """{"outbounds":[{"tag":"proxy","protocol":"vless"}],"elarniPolicy":{"version":1,"revision":1},"pad":""""
            val suffix = """"}"""
            val padLen = totalBytes - prefix.toByteArray(Charsets.UTF_8).size - suffix.toByteArray(Charsets.UTF_8).size
            assertTrue(padLen >= 0)
            val result = prefix + "a".repeat(padLen) + suffix
            assertEquals(totalBytes, result.toByteArray(Charsets.UTF_8).size)
            return result
        }

        val exactLimitUtf8 = jsonOfExactBytes(PolicyRouting.MAX_FINAL_CONFIG_BYTES) // 8,388,608 bytes
        val overLimitUtf8 = jsonOfExactBytes(PolicyRouting.MAX_FINAL_CONFIG_BYTES + 1) // 8,388,609 bytes

        // Direct budget helper exact boundary: 8,388,608 admitted, 8,388,609 rejected.
        PolicyRouting.enforceFinalAndroidBudget(exactLimitUtf8)
        expectFailureCode(PolicyRouting.ERR_BUDGET_EXCEEDED) {
            PolicyRouting.enforceFinalAndroidBudget(overLimitUtf8)
        }

        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        val (_, manifest1) = sampleCompiledManifest(1L)
        manifest1.put("configDigest", PolicyRouting.sha256Hex(overLimitUtf8.toByteArray(Charsets.UTF_8)))

        // Start with post-preparation 8,388,609 bytes fails closed BEFORE calling runXrayFromJson.
        expectFailureCode(PolicyRouting.ERR_BUDGET_EXCEEDED) {
            controller.startCore(overLimitUtf8, manifest1, sampleSlotMap(1L), null, emptyList(), emptyList(), emptyList(), 1L, 0.0, online = true, doze = false)
        }
        assertEquals("Oversized post-prep config must never reach Go start", 0, bridge.startCount)
        assertFalse(controller.policyManaged)

        // Start with exact 8,388,608 bytes succeeds.
        manifest1.put("configDigest", PolicyRouting.sha256Hex(exactLimitUtf8.toByteArray(Charsets.UTF_8)))
        controller.startCore(exactLimitUtf8, manifest1, sampleSlotMap(1L), null, emptyList(), emptyList(), emptyList(), 1L, 0.0, online = true, doze = false)
        assertEquals(1, bridge.startCount)
        assertEquals(1L, controller.activeRevision)

        // Reload with post-preparation 8,388,609 bytes fails closed with ZERO live state mutation.
        val (_, manifest2Over) = sampleCompiledManifest(2L)
        manifest2Over.put("configDigest", PolicyRouting.sha256Hex(overLimitUtf8.toByteArray(Charsets.UTF_8)))
        expectFailureCode(PolicyRouting.ERR_BUDGET_EXCEEDED) {
            controller.reloadRouting(overLimitUtf8, manifest2Over, sampleSlotMap(2L), emptyList(), emptySet(), 10.0, online = true)
        }
        assertEquals("Oversized reload must never call Go reload", 0, bridge.policyReloadCount)
        assertEquals("Live revision must remain untouched", 1L, controller.activeRevision)

        // Reload with exact 8,388,608 bytes succeeds.
        val (_, manifest2Ok) = sampleCompiledManifest(2L)
        manifest2Ok.put("configDigest", PolicyRouting.sha256Hex(exactLimitUtf8.toByteArray(Charsets.UTF_8)))
        controller.reloadRouting(exactLimitUtf8, manifest2Ok, sampleSlotMap(2L), emptyList(), emptySet(), 11.0, online = true)
        assertEquals(1, bridge.policyReloadCount)
        assertEquals(2L, controller.activeRevision)
    }

    @Test fun finding9_policyFixedTargetHonorsOwnPreferenceAndForceIPv6UnderPrimaryIPv4Preference() {
        val primaryNode = obj(
            "id" to "n-primary",
            "format" to "xrayProfile",
            "ipPreference" to "ipv4",
            "config" to obj("outbounds" to JSONArray(listOf(obj("tag" to "proxy", "protocol" to "vless")))),
        )
        val fixedForceV6Node = obj(
            "id" to "n-fixed-forcev6",
            "format" to "xrayProfile",
            "ipPreference" to "",
            "config" to obj("outbounds" to JSONArray(listOf(obj(
                "tag" to "fixed-v6",
                "protocol" to "vless",
                "streamSettings" to obj("sockopt" to obj("domainStrategy" to "ForceIPv6")),
            )))),
        )
        val fixedPrefV6Node = obj(
            "id" to "n-fixed-prefv6",
            "format" to "xrayProfile",
            "ipPreference" to "ipv6",
            "config" to obj("outbounds" to JSONArray(listOf(obj("tag" to "fixed-pref", "protocol" to "vless")))),
        )
        fun app(preferredIP: String) = obj("preferredIP" to preferredIP, "profilePreferredIP" to "inherit")
        fun catalog(preferredIP: String) = Catalog(obj(
            "schemaVersion" to 2,
            "revision" to 1L,
            "selectedNodeId" to "n-primary",
            "settings" to app(preferredIP),
            "subscriptions" to JSONArray(listOf(obj("id" to "sub-1", "nodes" to JSONArray(listOf(primaryNode, fixedForceV6Node, fixedPrefV6Node))))),
        ))
        val v4 = InetAddress.getByName("198.51.100.10")
        val v6 = InetAddress.getByName("2001:db8::10")

        /** What a start takes of [values] for an endpoint of n-primary's tunnel, under the app's setting [app]. */
        fun reached(app: String, kind: String, strategy: String, values: List<InetAddress> = listOf(v4, v6), tag: String = "proxy", standby: Map<String, String> = emptyMap()) =
            Engine.select(values, Engine.preference(Engine.endpointSettings(catalog(app), "n-primary",
                obj("ownerKind" to kind, "outboundTag" to tag, "domainStrategy" to strategy), standby, app(app))), strategy)
        assertEquals("The primary's own preference", listOf(v4), reached("automatic", "defaultPrimary", ""))
        assertEquals("A backup's own preference", listOf(v6), reached("ipv4", "recovery", "", tag = "b0", standby = mapOf("b0" to "n-fixed-prefv6")))
        assertEquals("A backup without one takes the app's", listOf(v4), reached("ipv4", "recovery", "", tag = "b0", standby = mapOf("b0" to "n-fixed-forcev6")))
        for (kind in listOf("policyFixed", "policyGroup")) {
            assertEquals("$kind: its config names the family, not the primary or the app", listOf(v6), reached("ipv4", kind, "ForceIPv6"))
            assertEquals("$kind: its config leaves the family open", listOf(v6), reached("ipv4", kind, "AsIs", listOf(v6)))
        }
        assertEquals("An app's server takes the app's setting", listOf(v4), reached("ipv4", "perApp", "AsIs"))
        assertEquals("An app's server whose config names a family", listOf(v6), reached("ipv4", "perApp", "ForceIPv6"))

        // Each policy server has its own effective preferredIp, so Rust never stamps primary's ipv4 onto fixed servers.
        val plan = obj(
            "routes" to JSONArray(listOf(obj("routesV2" to obj("rules" to JSONArray())))),
            "servers" to JSONArray(listOf("n-fixed-forcev6", "n-fixed-prefv6").map { obj("subscriptionId" to "sub-1", "nodeId" to it) }),
            "groupIds" to JSONArray(), "groups" to JSONArray(),
        )
        val (policyRouting, _) = PolicyRouting.policyRouting(catalog("automatic"), plan, revision = 1L)
        val runtimeServers = policyRouting.objects("servers")
        assertEquals("automatic", runtimeServers[0].getString("preferredIp"))
        assertEquals("ipv6", runtimeServers[1].getString("preferredIp"))
    }

    @Test
    fun r2Finding3_theCallersRequestIdAndGuardsReachTheCoreUnchangedAcrossAMemberReorder() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(bridge, Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        val (cfg1, manifestV1) = sampleCompiledManifest(1L)
        controller.startCore(cfg1, manifestV1, sampleSlotMap(1L), null, emptyList(), emptyList(), emptyList(), 1L, 0.0, online = true, doze = false)

        fun assertSent(revision: Long, generation: Long, member: Int) = assertEquals(
            Catalog.canonical(obj("session" to "sess-1", "revision" to revision, "expectedGroupGeneration" to generation,
                "requestId" to "req-exact", "group" to 0, "member" to member)),
            Catalog.canonical(bridge.selectRequests.last()),
        )
        controller.selectPolicyMember("g-select", "m-b", "req-exact", "sess-1", 1L, 1L)
        assertSent(revision = 1L, generation = 1L, member = 1)

        // A same-session reload reorders the members: the slots are those of the revision the caller saw, and the core refuses it.
        val (cfg2, manifestV2) = sampleCompiledManifest(2L)
        controller.reloadRouting(cfg2, manifestV2, sampleSlotMap(2L, listOf("m-b" to "n2", "m-a" to "n1")), emptyList(), emptySet(), 5.0, online = true)
        expectFailureCode(PolicyRouting.ERR_REVISION_CONFLICT) { controller.selectPolicyMember("g-select", "m-b", "req-exact", "sess-1", 1L, 1L) }
        assertSent(revision = 1L, generation = 1L, member = 1)

        // The same requestId for another member is refused by the core, with its own code.
        expectFailureCode(PolicyRouting.ERR_POLICY_INVALID) { controller.selectPolicyMember("g-select", "m-a", "req-exact", "sess-1", 2L, 2L) }
        assertSent(revision = 2L, generation = 2L, member = 1)
    }

    @Test
    fun r2Finding5_replacementStartValidCallbackRejectsMidStartNetworkMove() {
        var epochCurrent = true
        var networkGeneration = 7L
        val expectedGeneration = 7L
        val valid = Engine.replacementValidityCheck(
            valid = { if (!epochCurrent) throw AppFailure("cancelled") },
            networkCurrent = { networkGeneration == expectedGeneration },
        )
        // Before path move: valid passes.
        valid()
        // Path moves while tunnel establishment is in progress (epoch still unchanged): valid throws MOVED before startCore().
        networkGeneration = 8L
        expectFailureCode(PathDecision.MOVED) { valid() }
        // Epoch cancellation also still throws cancelled.
        networkGeneration = 7L
        epochCurrent = false
        expectFailureCode("cancelled") { valid() }
    }

    @Test
    fun r2Finding9_backupOnlyFixedTargetPreservesExplicitAutomaticPreference() {
        val vlessConfig = { tag: String, host: String ->
            obj(
                "outbounds" to JSONArray(listOf(
                    obj(
                        "tag" to tag,
                        "protocol" to "vless",
                        "settings" to obj("vnext" to JSONArray(listOf(obj(
                            "address" to host,
                            "port" to 443,
                            "users" to JSONArray(listOf(obj("id" to "11111111-1111-4000-8000-000000000001", "encryption" to "none"))),
                        )))),
                        "streamSettings" to obj("network" to "tcp", "security" to "tls", "tlsSettings" to obj("serverName" to host)),
                    ),
                )),
            )
        }
        val primaryNode = obj("id" to "n-primary", "format" to "xrayProfile", "config" to vlessConfig("proxy", "primary.example.invalid"))
        val backupNode = obj("id" to "n-backup", "format" to "xrayProfile", "config" to vlessConfig("backup", "backup.example.invalid"))
        val fixedAutoNode = obj(
            "id" to "n-fixed-auto",
            "format" to "xrayProfile",
            "ipPreference" to "automatic",
            "config" to vlessConfig("fixed", "fixed-v6.example.invalid"),
        )
        val backupRoute = obj(
            "id" to "route-backup",
            "enabled" to true,
            "profile" to storedProfile("Name" to "BackupPolicy", "GlobalProxy" to "true", "RouteOrder" to "block-proxy-direct"),
            "routeModel" to obj("rules" to JSONArray()),
            "lists" to obj(),
            "policy" to obj(
                "version" to 1,
                "rules" to JSONArray(listOf(
                    obj("kind" to "builtin", "action" to "block"),
                    obj(
                        "kind" to "custom",
                        "id" to "r-backup-fixed",
                        "domains" to JSONArray(listOf("domain:fixed-backup.example.invalid")),
                        "ips" to JSONArray(),
                        "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n-fixed-auto")),
                    ),
                    obj("kind" to "builtin", "action" to "proxy"),
                    obj("kind" to "builtin", "action" to "direct"),
                )),
            ),
        )
        val appSettingsV4 = tunnelSettings("preferredIP" to "ipv4", "useDNSFromJSON" to false, "profileDNSMode" to "default")
        // Put backupNode in a separate source so primary has no route while backup candidate 0 has backupRoute.
        val catalogSplit = Catalog(obj(
            "version" to 2,
            "installationID" to "a".repeat(64),
            "revision" to 1L,
            "selectedNodeId" to "n-primary",
            "settings" to appSettingsV4,
            "subscriptions" to JSONArray(listOf(
                obj("id" to "sub-primary", "nodes" to JSONArray(listOf(primaryNode))),
                obj("id" to "sub-1", "nodes" to JSONArray(listOf(backupNode, fixedAutoNode))),
            )),
            "profiles" to JSONArray(listOf(backupRoute)),
            "assignments" to obj("sub-1" to "route-backup"),
        ))
        val (request, policyActive) = catalogSplit.buildCompileRequest(
            node = primaryNode,
            route = null,
            setting = appSettingsV4,
            context = null,
            vpn = true,
            inboundAuth = null,
            backups = listOf("n-backup"),
            requireManagedLists = false,
            allowPolicy = true,
        )
        assertTrue(policyActive)
        val server = request.getJSONObject("runtime").getJSONObject("policyRouting").objects("servers").single()
        assertEquals(fixedAutoNode.getJSONObject("config").toString(), server.getJSONObject("server").toString())
        assertEquals("The server's own preference, not the app's", "automatic", server.getString("preferredIp"))
    }

    @Test
    fun providerReserveMissingMemberDoesNotArmEndpointRecoveryWhilePolicyEndpointStillDoes() {
        val bridge = FakePolicyBridge()
        val controller = Engine.PolicySessionController(
            bridge = bridge,
            runtimeLock = Any(),
            releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS,
        )
        val (cfg1, m1) = sampleCompiledManifest(1L)

        val reserveTarget = EndpointRecoveryBackoff.Target(
            path = "/outbounds/1/settings/vnext/0/address",
            host = "reserve.example.invalid",
            ownerTag = "elarni-failover-b0",
            memberKey = "tag:elarni-failover-b0:/outbounds/1/settings/vnext/0/address",
        )
        val policyTarget = EndpointRecoveryBackoff.Target(
            path = "/outbounds/2/settings/vnext/0/address",
            host = "member-b.example.invalid",
            ownerTag = "elarni-pg-0-1",
            memberKey = "g:g-select:m-b",
        )

        // 1. Only provider-reserve `missing` outbound failed: F3 endpointRecovery must NOT arm (RestoreFailover owns it).
        val (onlyReserveFailed, onlyReserveKeys) = Engine.filterProviderManagedRecovery(
            failedTargets = listOf(reserveTarget),
            optionalEndpointMembers = listOf(reserveTarget.ownerTag to reserveTarget.memberKey),
            missingTags = setOf("elarni-failover-b0"),
        )
        assertTrue("Provider-reserve missing member must be excluded from F3 failedTargets", onlyReserveFailed.isEmpty())
        assertTrue("Provider-reserve-only missing member key must be excluded from activeMemberKeys", onlyReserveKeys.isEmpty())
        controller.startCore(
            cfg1, m1, sampleSlotMap(1L), null, emptyList(), emptyList(),
            failedTargets = onlyReserveFailed,
            networkGeneration = 1L,
            now = 10.0,
            online = true,
            doze = false,
        )
        assertFalse("Provider-reserve missing member must not arm endpointRecovery", controller.endpointRecovery.hasPending)
        assertNull(controller.endpointRecovery.nextRetryAt)

        // 2. Provider-reserve `missing` outbound AND an optional policy group member failed:
        //    only the optional policy endpoint arms endpointRecovery and remains in activeMemberKeys.
        val (mixedFailed, mixedKeys) = Engine.filterProviderManagedRecovery(
            failedTargets = listOf(reserveTarget, policyTarget),
            optionalEndpointMembers = listOf(
                reserveTarget.ownerTag to reserveTarget.memberKey,
                policyTarget.ownerTag to policyTarget.memberKey,
            ),
            missingTags = setOf("elarni-failover-b0"),
        )
        assertEquals(listOf(policyTarget), mixedFailed)
        assertEquals(setOf("g:g-select:m-b"), mixedKeys)
        controller.startCore(
            cfg1, m1, sampleSlotMap(1L), null, emptyList(), emptyList(),
            failedTargets = mixedFailed,
            networkGeneration = 1L,
            now = 20.0,
            online = true,
            doze = false,
        )
        assertTrue("Optional policy endpoint must still arm endpointRecovery", controller.endpointRecovery.hasPending)
        assertEquals(setOf(policyTarget.path), controller.endpointRecovery.pendingPaths)
        assertNotNull(controller.endpointRecovery.nextRetryAt)

        // Live reload keeps policy membership armed while keeping provider-reserve missing members excluded.
        val (cfg2, m2) = sampleCompiledManifest(2L)
        controller.reloadRouting(
            cfg2, m2, sampleSlotMap(2L),
            failedTargets = mixedFailed,
            activeMemberKeys = mixedKeys,
            now = 25.0,
            online = true,
        )
        assertEquals(setOf(policyTarget.path), controller.endpointRecovery.pendingPaths)
    }

    @Test
    fun liveReloadRefreshesCoreStartForShiftedRestorePathsAndPreservesCoreNodesIdentity() {
        val v4Primary = InetAddress.getByName("198.51.100.1")
        val v4Policy = InetAddress.getByName("198.51.100.10")
        val v4Restored = InetAddress.getByName("198.51.100.20")
        fun vless(tag: String, address: String) = obj(
            "tag" to tag,
            "protocol" to "vless",
            "settings" to obj("vnext" to JSONArray(listOf(obj("address" to address, "port" to 443)))),
        )
        fun blackhole(tag: String) = obj("tag" to tag, "protocol" to "blackhole")

        // Initial start: proxy at /outbounds/0, missing reserve backup at /outbounds/1.
        val initialConfig = obj(
            "outbounds" to JSONArray(listOf(vless("proxy", "198.51.100.1"), blackhole("elarni-failover-b0"))),
        )
        val initialNodes = linkedMapOf("proxy" to "p1", "elarni-failover-b0" to "b1")
        val initialStart = Engine.CoreStart(
            config = initialConfig,
            selected = "p1",
            backups = listOf("b1"),
            revisions = mapOf("p1" to "rev-p1", "b1" to "rev-b1"),
        )

        // Live routing reload inserts policy outbound at /outbounds/1, shifting elarni-failover-b0 to /outbounds/2.
        val reloadedConfig = obj(
            "outbounds" to JSONArray(listOf(
                vless("proxy", "198.51.100.1"),
                vless("elarni-pg-0-0", "198.51.100.10"),
                blackhole("elarni-failover-b0"),
            )),
        )
        val reloadedEndpoints = EndpointTable(listOf(
            EndpointTable.Entry("/outbounds/0/settings/vnext/0/address", "proxy", "primary.example", v4Primary, "automatic", "", false, false, true, null),
            EndpointTable.Entry("/outbounds/1/settings/vnext/0/address", "elarni-pg-0-0", "policy.example", v4Policy, "automatic", "", false, false, true, null),
            EndpointTable.Entry("/outbounds/2/settings/vnext/0/address", "elarni-failover-b0", "backup.example", null, "automatic", "", false, false, false, "lookup", managed = true),
        ))
        val freshlyAllocatedEqualNodes = linkedMapOf("proxy" to "p1", "elarni-failover-b0" to "b1")

        val afterReload = Engine.applyLiveReloadState(
            currentNodes = initialNodes,
            currentStart = initialStart,
            config = reloadedConfig,
            core = CorePlan(obj("balancer" to "elarni-failover"), freshlyAllocatedEqualNodes),
            endpoints = reloadedEndpoints,
            perAppTargetUnresolved = false,
        )
        assertSame(
            "Unchanged coreNodes content must preserve reference identity so Repository does not spuriously forgetChecks",
            initialNodes,
            afterReload.coreNodes,
        )
        assertNotNull(afterReload.coreStart)
        assertSame(reloadedConfig, afterReload.coreStart!!.config)
        assertEquals("p1", afterReload.coreStart!!.selected)
        assertEquals(listOf("b1"), afterReload.coreStart!!.backups)
        assertEquals(initialStart.revisions, afterReload.coreStart!!.revisions)
        assertEquals("proxy", afterReload.activePrimaryOutboundTag)

        // Subsequent restore after DNS resolves backup.example: post-reload path /outbounds/2 matches refreshed coreStart!
        val restoredConfig = obj(
            "outbounds" to JSONArray(listOf(
                vless("proxy", "198.51.100.1"),
                vless("elarni-pg-0-0", "198.51.100.10"),
                vless("elarni-failover-b0", "198.51.100.20"),
            )),
        )
        val restoredNextEndpoints = EndpointTable(listOf(
            EndpointTable.Entry("/outbounds/0/settings/vnext/0/address", "proxy", "primary.example", v4Primary, "automatic", "", false, false, true, null),
            EndpointTable.Entry("/outbounds/1/settings/vnext/0/address", "elarni-pg-0-0", "policy.example", v4Policy, "automatic", "", false, false, true, null),
            EndpointTable.Entry("/outbounds/2/settings/vnext/0/address", "elarni-failover-b0", "backup.example", v4Restored, "automatic", "", false, false, true, null, managed = false),
        ))
        val outbounds = Automation.restoredOutbounds(afterReload.coreStart!!.config, restoredConfig, setOf("elarni-failover-b0"))
        assertEquals(listOf("elarni-failover-b0"), outbounds.map { it.string("tag") })

        val afterRestore = Engine.applyRestoredOutbounds(
            start = afterReload.coreStart!!,
            nextEndpoints = restoredNextEndpoints,
            runningEndpoints = afterReload.endpoints,
            outbounds = outbounds,
        )
        val restoredEntry = afterReload.endpoints.entries.single { it.path == "/outbounds/2/settings/vnext/0/address" }
        assertEquals("Shifted outbound endpoint must be updated on restore", v4Restored, restoredEntry.selected)
        assertFalse("Restored outbound must no longer be marked managed-missing", restoredEntry.managed)
        assertEquals("vless", afterRestore.config.objects("outbounds")[2].string("protocol"))

        // Contrast: when coreNodes content actually changes, reference is updated.
        val changedNodes = linkedMapOf("proxy" to "p1", "elarni-failover-b0" to "b2")
        val afterChanged = Engine.applyLiveReloadState(
            currentNodes = initialNodes,
            currentStart = afterRestore,
            config = restoredConfig,
            core = CorePlan(obj("balancer" to "elarni-failover"), changedNodes),
            endpoints = restoredNextEndpoints,
            perAppTargetUnresolved = false,
        )
        assertSame(changedNodes, afterChanged.coreNodes)
    }

    @Test
    fun prepareConfigAlwaysDisablesAllowRecoveryFallbackOnPolicyActiveTunnels() {
        val baseConfig = obj("outbounds" to JSONArray(listOf(obj("tag" to "proxy", "protocol" to "vless"))))
        val failover = obj(
            "balancer" to "elarni-failover",
            "members" to JSONArray(listOf(obj("tag" to "proxy"), obj("tag" to "elarni-failover-b0", "candidate" to 0))),
        )
        val manifest = obj("version" to 1, "revision" to 1L, "configDigest" to "a".repeat(64))
        val compiledWithFailover = Catalog.CompiledTunnel(
            config = baseConfig,
            configUtf8 = baseConfig.toString(),
            failover = failover,
            policyManifest = manifest,
        )

        // 1. Policy-active tunnel with ordinary failover: allowRecoveryFallback MUST be false, preserveFailoverMembers omitted.
        val ordinaryReq = Engine.buildPrepareConfigRequest(
            compiled = compiledWithFailover,
            resolved = JSONObject(),
            unavailable = listOf("/outbounds/0/settings/vnext/0/address"),
            pin = false,
            pinHosts = JSONArray(),
            reserveFailover = null,
        )
        assertFalse(
            "Policy-active ordinary failover must send allowRecoveryFallback = false",
            ordinaryReq.getBoolean("allowRecoveryFallback"),
        )
        assertTrue(ordinaryReq.has("failover"))
        assertFalse(ordinaryReq.has("preserveFailoverMembers"))

        // 2. Policy-active tunnel with valid provider reserve group: allowRecoveryFallback MUST still be false,
        //    while preserveFailoverMembers = true keeps reserve balancer startup working.
        val reserveFailover = Automation.preparedFailover(failover, setOf("reserve-1"))
        assertNotNull(reserveFailover)
        val reserveReq = Engine.buildPrepareConfigRequest(
            compiled = compiledWithFailover,
            resolved = JSONObject(),
            unavailable = listOf("/outbounds/0/settings/vnext/0/address"),
            pin = false,
            pinHosts = JSONArray(),
            reserveFailover = reserveFailover,
        )
        assertFalse(
            "Policy-active reserve failover must send allowRecoveryFallback = false",
            reserveReq.getBoolean("allowRecoveryFallback"),
        )
        assertTrue(reserveReq.has("failover"))
        assertTrue("Valid reserve group must keep preserveFailoverMembers = true", reserveReq.getBoolean("preserveFailoverMembers"))

        // 3. Legacy v1 tunnel (policyManifest == null) keeps legacy config shape without allowRecoveryFallback.
        val legacyReq = Engine.buildPrepareConfigRequest(
            compiled = compiledWithFailover.copy(policyManifest = null),
            resolved = JSONObject(),
            unavailable = emptyList(),
            pin = false,
            pinHosts = JSONArray(),
            reserveFailover = reserveFailover,
        )
        assertFalse(legacyReq.has("allowRecoveryFallback"))
        assertTrue(legacyReq.has("config"))
        assertTrue(legacyReq.has("failover"))
    }

    // An unavailable endpoint blocked the apps of a server that still had another resolver.
    @Test fun aPerAppServerIsUnresolvedOnlyWhenPreparationClosedIt() {
        fun prepared(protocol: String) = obj("outbounds" to JSONArray(listOf(obj("tag" to "proxy", "protocol" to "blackhole"),
            obj("tag" to "elarni-app-9f86d081884c7d65", "protocol" to protocol))))
        val endpoints = listOf(server("own.example", "/outbounds/0/settings/vnext/0/address").put("ownerKind", "defaultPrimary"),
            resolver("192.0.2.53", 0, outbound = 1).put("ownerKind", "perApp"), resolver("2001:db8::53", 1, outbound = 1).put("ownerKind", "perApp"))
        val paths = endpoints.map { it.getString("addressPath") }
        assertFalse("another resolver still works", Engine.perAppClosed(endpoints, prepared("vless"), paths.take(2)))
        assertTrue("no resolver left", Engine.perAppClosed(endpoints, prepared("blackhole"), paths.drop(1)))
        assertFalse("the tunnel's own server", Engine.perAppClosed(endpoints, prepared("blackhole"), paths.take(1)))
        assertFalse(Engine.perAppClosed(endpoints, prepared("blackhole"), emptyList()))
    }

    private val resolvers = "streamSettings/finalmask/udp/0/settings/resolvers/0/addrs"
    /** An XDNS resolver as profileEndpoints reports it (native/elarni-domain/src/xdns_endpoints_tests.rs). */
    private fun resolver(host: String, index: Int, outbound: Int = 0) = JSONObject().put("host", host).put("port", 53)
        .put("addressPath", "/outbounds/$outbound/$resolvers/$index").put("streamPath", JSONObject.NULL).put("endpointString", true)
        .put("physical", true).put("supportsTcpProbe", false).put("addresses", JSONArray(listOf(host))).put("domainStrategy", "AsIs")
        .put("role", Engine.XDNS_RESOLVER).put("outboundTag", if (outbound == 0) "proxy" else "elarni-failover-$outbound")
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
        val owners = mapOf("elarni-failover-1" to "backup-xdns", "elarni-failover-2" to "backup-plain")
        val ordinary = server("plain.example", "/outbounds/2/settings/vnext/0/address")
        assertEquals(setOf("selected", "backup-xdns"), Engine.xdnsServers(
            listOf(resolver("192.0.2.53", 0), resolver("2001:db8::53", 1), resolver("198.51.100.53", 0, outbound = 1), ordinary), owners, "selected"))
        assertEquals(setOf("backup-xdns"), Engine.xdnsServers(listOf(resolver("198.51.100.53", 0, outbound = 1), ordinary), owners, "selected"))
        assertEquals(emptySet<String>(), Engine.xdnsServers(listOf(ordinary), owners, "selected"))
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
        val endpoints = listOf(server("own.example", "/outbounds/0/settings/vnext/0/address"), server("x.example", "/outbounds/1/settings/vnext/0/address"),
            resolver("192.0.2.53", 0, outbound = 2), resolver("2001:db8::53", 1, outbound = 2))
        // As the start builds them: an ordinary name resolved, a resolver its link cannot route left out ("noRoute").
        fun entries(link: NetworkMove.Link) = endpoints.zip(listOf("proxy", "f-1", "f-2", "f-2")).map { (endpoint, tag) ->
            val host = endpoint.getString("host"); val xdns = Engine.xdnsResolver(endpoint)
            val address = if (xdns) ip(host) else ip("203.0.113.7")
            val out = Engine.leftOut(endpoint, address, link)
            endpoint to EndpointTable.Entry(endpoint.getString("addressPath"), tag, host, address.takeUnless { out }, "", "AsIs", false,
                fixed = xdns, written = false, closed = if (out) "noRoute" else null, resolver = if (xdns) address else null)
        }
        fun prepared(vararg closed: String) = obj("routing" to obj("balancers" to JSONArray(listOf(obj("tag" to "elarni-failover")))),
            "outbounds" to JSONArray(tags.map { obj("tag" to it, "protocol" to if (it in closed) "blackhole" else "vless") }))
        val compiled = obj("balancer" to "elarni-failover", "members" to JSONArray(listOf(obj("tag" to "proxy"),
            obj("tag" to "f-1", "candidate" to 0), obj("tag" to "f-2", "candidate" to 1))))
        val targets = listOf(obj("id" to "one", "url" to "https://one.example/", "expectedStatus" to 204))
        fun plan(prepared: JSONObject, link: NetworkMove.Link) = Automation.corePlan(prepared, compiled, "own", listOf("x", "z"), targets, emptyList(),
            setOf("z"), listOf("x", "z"), Engine.excludedOutbounds(prepared, entries(link), emptySet()))?.spec?.let(Catalog::canonical)
        val kept = prepared()
        assertEquals(emptySet<String>(), Engine.excludedOutbounds(kept, entries(ipv4Only), emptySet()))
        assertEquals("""{"balancer":"elarni-failover","members":["proxy","f-1","f-2"],"reserve":["f-2"],"targets":[{"expectedStatus":204,"url":"https://one.example/"}]}""",
            plan(kept, ipv4Only))
        // With no resolver left preparation closes the outbound: the group is not whole and goes on without its reserve.
        val closed = prepared("f-2")
        assertEquals(setOf("f-2"), Engine.excludedOutbounds(closed, entries(noRoute), emptySet()))
        assertEquals("""{"balancer":"elarni-failover","members":["proxy","f-1"],"targets":[{"url":"https://one.example/"}]}""", plan(closed, noRoute))
        // An ordinary endpoint keeps its rule: without an address, a fixed one or one whose mapping failed is lost, and a name
        // another lookup may answer is not.
        val (own, x) = entries(ipv4Only).take(2).map { (endpoint, entry) -> endpoint to entry.copy(selected = null, closed = "noAddress") }
        assertEquals(emptySet<String>(), Engine.excludedOutbounds(kept, listOf(own, x), emptySet()))
        assertEquals(setOf("proxy", "f-1"), Engine.excludedOutbounds(kept, listOf(own.first to own.second.copy(fixed = true), x),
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

    // The domain library is asked only about a configuration with such a mask: whatever it reports a resolver for has one,
    // in any spelling it takes, and no ordinary configuration costs a call.
    @Test fun everyConfigurationWithAResolverIsAskedAbout() {
        fun resolvers(config: JSONObject) = try { Native.domain("profileEndpoints", obj("config" to config)).objects("endpoints").count { Engine.xdnsResolver(it) } } catch (_: AppFailure) { 0 }
        val cases = JSONObject(repoFile("Vendor/libXray/share/testdata/xdns_cases.json").readText()).getJSONArray("cases").objects()
        val spellings = listOf<(String) -> String>({ it }, { it.replace("\"xdns\"", "\"XDNS\"") }, { it.replace("\"streamSettings\"", "\"STREAMSETTINGS\"") },
            { it.replace("\"finalmask\"", "\"FinalMask\"") }, { it.replace("\"streamSettings\"", "\"\u017ftreamSettings\"") },
            { it.replace("\"finalmask\"", "\"finalma\u017f\u212a\"") }, { it.replace("\"xdns\"", "\"xdn\u017f\"") }, { it.replace("\"xdns\"", "\"\\u0078dns\"") })
        val found = IntArray(spellings.size)
        for (case in cases) spellings.forEachIndexed { index, spell ->
            val config = try { JSONObject(spell(case.getString("raw"))) } catch (_: org.json.JSONException) { return@forEachIndexed }
            if (resolvers(config) > 0) { found[index]++; assertTrue("$index ${case.getString("name")}", DnsTunnels.masked(config)) }
        }
        assertTrue(found.toList().toString(), found[0] > 0 && found.last() == found[0])
        for (plain in listOf(profile("vless"), JSONObject(), obj("outbounds" to "xdns"), obj("remarks" to "xdns", "outbounds" to JSONArray(listOf(
            obj("tag" to "xdns", "streamSettings" to obj("network" to "kcp", "finalmask" to obj("udp" to JSONArray(listOf(obj("type" to "mkcp-aes128gcm")))))), "xdns"))))) {
            assertFalse(plain.toString(), DnsTunnels.masked(plain)); assertEquals(0, resolvers(plain))
        }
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
    }
}

internal fun sampleSlotMap(rev: Long = 1L, selectMembers: List<Pair<String, String>> = listOf("m-a" to "n1", "m-b" to "n2")) =
    PolicyRouting.PolicySlotMap(rev, listOf(
        obj("id" to "g-select", "name" to "Select", "strategy" to "select", "members" to slotMembers(selectMembers)),
        obj("id" to "g-fallback", "name" to "Fallback", "strategy" to "fallback", "members" to slotMembers(listOf("m-f0" to "n1", "m-f1" to "n2"))),
    ))

private fun slotMembers(members: List<Pair<String, String>>) = JSONArray(members.map { (id, node) ->
    obj("id" to id, "server" to obj("subscriptionId" to "sub-1", "nodeId" to node))
})

internal fun sampleCompiledManifest(rev: Long = 1L, cfgUtf8: String = """{"elarniPolicy":{"version":1,"revision":$rev},"outbounds":[{"tag":"proxy","protocol":"socks"}]}"""): Pair<String, JSONObject> {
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
