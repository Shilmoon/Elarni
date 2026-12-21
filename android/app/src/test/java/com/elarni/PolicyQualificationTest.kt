package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/**
 * PR 36 Android deterministic release checkpoint, F7 capability intersection,
 * old-library refusal, and actual v1/v2 catalog rollback qualification (Plan §§4.7, 5.1, 6.1, 6.2).
 */
class PolicyQualificationTest {
    private val installId = "b".repeat(64)

    private fun expectCode(expected: String, block: () -> Unit) {
        val err = runCatching(block).exceptionOrNull()
        assertTrue("Expected AppFailure($expected), got $err", err is AppFailure && err.code == expected)
    }

    private fun stubDomain(op: String, req: JSONObject): JSONObject = when (op) {
        "decodeRouting" -> obj("import" to obj("profile" to JSONObject(req.getString("content"))))
        "mergeManagedRouting" -> obj("routeModel" to obj("rules" to JSONArray()))
        "routingPolicyBudget" -> obj("policyVersion" to 1, "admitted" to true, "counts" to obj(), "limits" to obj())
        "routingPolicyImpact" -> obj("policyVersion" to 1, "requiresResolution" to false, "affectedProfiles" to JSONArray(), "affectedGroups" to JSONArray())
        "catalogBackup" -> Native.domain(op, req)
        else -> obj("policyVersion" to 1)
    }

    private fun xrayNode(id: String, host: String = "$id.example.invalid"): JSONObject = obj(
        "id" to id, "name" to "Node $id", "format" to "xrayProfile",
        "config" to obj("outbounds" to JSONArray(listOf(obj("protocol" to "vless", "settings" to obj("address" to host, "port" to 443))))),
        "configurationRevision" to "rev-$id",
    )

    private fun baseV1Catalog(): Catalog = Catalog(obj(
        "version" to 1,
        "installationID" to installId,
        "subscriptions" to JSONArray(listOf(
            obj("id" to "sub-a", "name" to "Sub A", "status" to "ready", "metadata" to obj("hideURL" to false),
                "nodes" to JSONArray(listOf(xrayNode("nA"), xrayNode("nB")))),
        )),
        "profiles" to JSONArray(listOf(
            obj("id" to "r1", "name" to "Route 1", "enabled" to true, "edited" to false,
                "profile" to obj("Name" to "Route 1", "RouteOrder" to "block-proxy-direct", "ManagedSources" to JSONArray()),
                "original" to obj("Name" to "Route 1", "RouteOrder" to "block-proxy-direct", "ManagedSources" to JSONArray()),
                "lists" to JSONObject(), "routeModel" to obj("rules" to JSONArray())),
        )),
        "assignments" to obj("sub-a" to "r1"),
        "settings" to JSONObject(),
        "selectedNodeId" to "nA",
    ))

    private fun fixedPolicy() = obj(
        "version" to 1,
        "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "custom", "id" to "c-fix", "domains" to JSONArray(listOf("full:fixed.example.invalid")),
                "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-a", "nodeId" to "nB"))),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )),
    )

    private fun groupPolicy(groupId: String = "g1") = obj(
        "version" to 1,
        "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "custom", "id" to "c-grp", "domains" to JSONArray(listOf("full:group.example.invalid")),
                "target" to obj("kind" to "group", "groupId" to groupId)),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )),
    )

    private fun selectGroup(id: String = "g1") = obj(
        "id" to id, "name" to "Qual Group", "strategy" to "select",
        "members" to JSONArray(listOf(
            obj("id" to "mA", "server" to obj("subscriptionId" to "sub-a", "nodeId" to "nA")),
            obj("id" to "mB", "server" to obj("subscriptionId" to "sub-a", "nodeId" to "nB")),
        )),
        "selectedMemberId" to "mA",
    )

    private class FakeRuntimeBridge(var caps: JSONObject) : Engine.PolicyRuntimeBridge {
        var running = false
        var selectCalls = 0
        var checkCalls = 0
        override fun policyCapabilities(): JSONObject = caps
        override fun runXrayFromJson(payload: JSONObject) { running = true }
        override fun stopXray() { running = false }
        override fun xrayRunning(): Boolean = running
        override fun readFailover(): JSONObject = obj()
        override fun activeCoreSessionId(): String = if (running) "sess-qual" else ""
        override fun readPolicyGroups(): JSONObject = obj(
            "session" to "sess-qual", "revision" to 1L, "policySequence" to 1L,
            "groups" to JSONArray(listOf(obj("slot" to 0, "generation" to 1L, "strategy" to "select", "state" to "ready", "active" to 0,
                "members" to JSONArray(listOf(obj("slot" to 0, "state" to "active"), obj("slot" to 1, "state" to "available")))))),
        )
        override fun selectPolicyMember(request: JSONObject): JSONObject {
            selectCalls++
            val active = request.getInt("member")
            return obj("session" to "sess-qual", "revision" to 1L, "policySequence" to 2L,
                "groups" to JSONArray(listOf(obj("slot" to 0, "generation" to 2L, "strategy" to "select", "state" to "ready", "active" to active,
                    "members" to JSONArray(listOf(obj("slot" to 0, "state" to if (active == 0) "active" else "available"),
                        obj("slot" to 1, "state" to if (active == 1) "active" else "available")))))))
        }
        override fun checkPolicyGroup(session: String, expectedRevision: Long, groupSlot: Int): JSONObject { checkCalls++; return readPolicyGroups() }
        override fun reloadRouting(configUtf8: String) {}
        override fun reloadRoutingWithPolicy(configUtf8: String, manifest: JSONObject, session: String, expectedRevision: Long): JSONObject = readPolicyGroups()
        override fun readConnections(epoch: Long, after: Long): JSONObject = obj("epoch" to epoch, "connections" to JSONArray())
        override fun reserveProbeStart(request: JSONObject): JSONObject = obj("permitId" to "p1")
        override fun releaseProbeStart(request: JSONObject): JSONObject = obj("released" to true)
    }

    @Test fun compiledReleaseCheckpointMatchesDerivedFlagsAndParsesFlagsStrictly() {
        val compiled = PolicyRouting.RELEASE_CHECKPOINT
        assertEquals("A build that was not asked for more is legacy",
            PolicyRouting.PolicyReleaseCheckpoint.fromBuildFlag(System.getenv("ELARNI_POLICY_RELEASE")), compiled)
        assertEquals(compiled.fixedTargetsEnabled, PolicyRouting.RELEASE_FIXED_TARGETS_ENABLED)
        assertEquals(compiled.policyGroupsEnabled, PolicyRouting.RELEASE_POLICY_GROUPS_ENABLED)
        assertEquals(compiled.groupImportCapability, PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY)
        assertEquals(if (compiled.fixedTargetsEnabled) PolicyRouting.ROUTING_POLICY_VERSION else 0, PolicyRouting.HOST_CAPABILITIES.manifest)
        assertEquals(if (compiled.policyGroupsEnabled) 1 else 0, PolicyRouting.HOST_CAPABILITIES.selection)
        assertEquals(compiled.groupImportCapability, PolicyRouting.HOST_CAPABILITIES.clashGroupImport)

        assertEquals(PolicyRouting.PolicyReleaseCheckpoint.LEGACY, PolicyRouting.PolicyReleaseCheckpoint.fromBuildFlag("legacy"))
        assertEquals(PolicyRouting.PolicyReleaseCheckpoint.FIXED, PolicyRouting.PolicyReleaseCheckpoint.fromBuildFlag("fixed"))
        assertEquals(PolicyRouting.PolicyReleaseCheckpoint.GROUPS, PolicyRouting.PolicyReleaseCheckpoint.fromBuildFlag("groups"))
        assertEquals(PolicyRouting.PolicyReleaseCheckpoint.LEGACY, PolicyRouting.PolicyReleaseCheckpoint.fromBuildFlag(null))
        assertEquals(PolicyRouting.PolicyReleaseCheckpoint.LEGACY, PolicyRouting.PolicyReleaseCheckpoint.fromBuildFlag(""))
        assertEquals(PolicyRouting.PolicyReleaseCheckpoint.LEGACY, PolicyRouting.PolicyReleaseCheckpoint.fromBuildFlag("GROUPS"))
        assertEquals(PolicyRouting.PolicyReleaseCheckpoint.LEGACY, PolicyRouting.PolicyReleaseCheckpoint.fromBuildFlag("experimental"))

        // Production constructors (no test override) enforce the compiled release checkpoint unconditionally.
        val prodCat = baseV1Catalog()
        assertNull(prodCat.testReleaseCheckpoint)
        val beforeProd = Catalog.canonical(prodCat.data)
        if (!compiled.fixedTargetsEnabled) {
            expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
                prodCat.updateRoutingPolicy("r1", fixedPolicy(), domain = ::stubDomain)
            }
            expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
                Repository.saveRoutingWithPolicy(prodCat, "r1", """{"Name":"Route 1","RouteOrder":"block-proxy-direct"}""", fixedPolicy(), domain = ::stubDomain)
            }
            val fixedBackup = obj(
                "version" to 2, "subscriptions" to JSONArray(),
                "routes" to JSONArray(listOf(obj("id" to "r1", "profile" to obj("Name" to "R1", "RouteOrder" to "block-proxy-direct"), "policy" to fixedPolicy()))),
                "assignments" to JSONObject(), "policyGroups" to JSONArray(),
            )
            expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
                prodCat.restoreBackupV2(fixedBackup, domain = ::stubDomain)
            }
            expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
                PolicyRouting.openBackupForRestore(
                    "blob", "pw",
                    invoke = { _, _ -> obj("version" to 2, "catalog" to fixedBackup) },
                    domain = ::stubDomain,
                )
            }
            assertEquals(beforeProd, Catalog.canonical(prodCat.data))
            val prodBridge = FakeRuntimeBridge(obj("manifest" to 1, "selection" to 1, "reload" to 1, "dns" to 1, "clashGroupImport" to 1))
            val prodController = Engine.PolicySessionController(bridge = prodBridge, runtimeLock = Any())
            expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
                prodController.verifyCapabilities(requireReload = false, requireSelection = false)
            }
        }
        if (!compiled.policyGroupsEnabled) {
            expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
                prodCat.upsertPolicyGroup(selectGroup(), domain = ::stubDomain)
            }
            assertEquals(beforeProd, Catalog.canonical(prodCat.data))
        }
    }

    @Test fun capabilityIntersectionKeepsOldLibrariesAndUnknownVersionsClosedAcrossCheckpoints() {
        val fullLib = obj("manifest" to 1, "selection" to 1, "reload" to 1, "dns" to 1, "clashGroupImport" to 1)
        val oldLib = obj("manifest" to 1, "selection" to 1, "reload" to 1, "dns" to 1, "clashGroupImport" to 0)
        val ancientLib = obj("manifest" to 0, "selection" to 0, "reload" to 0, "dns" to 0, "clashGroupImport" to 0)
        val futureLib = obj("manifest" to 2, "selection" to 1, "reload" to 1, "dns" to 1, "clashGroupImport" to 1)

        val leg = PolicyRouting.intersectCapabilities(fullLib, checkpoint = PolicyRouting.PolicyReleaseCheckpoint.LEGACY)
        assertEquals(0, leg.manifest); assertEquals(0, leg.selection); assertEquals(0, leg.clashGroupImport)

        val fix = PolicyRouting.intersectCapabilities(fullLib, checkpoint = PolicyRouting.PolicyReleaseCheckpoint.FIXED)
        assertEquals(1, fix.manifest); assertEquals(0, fix.selection); assertEquals(1, fix.reload); assertEquals(1, fix.dns); assertEquals(0, fix.clashGroupImport)
        assertTrue(fix.supportsActivation(requireReload = true, requireSelection = false))
        assertFalse(fix.supportsActivation(requireReload = false, requireSelection = true))

        val grpOld = PolicyRouting.intersectCapabilities(oldLib, checkpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        assertEquals(1, grpOld.selection); assertEquals(0, grpOld.clashGroupImport)

        val grpAncient = PolicyRouting.intersectCapabilities(ancientLib, checkpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        assertFalse(grpAncient.supportsActivation(requireReload = false, requireSelection = false))

        val grpFuture = PolicyRouting.intersectCapabilities(futureLib, checkpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        assertEquals(0, grpFuture.manifest)
        assertFalse(grpFuture.supportsActivation(requireReload = false, requireSelection = false))

        val grpFull = PolicyRouting.intersectCapabilities(fullLib, checkpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        assertEquals(1, grpFull.manifest); assertEquals(1, grpFull.selection); assertEquals(1, grpFull.clashGroupImport)

        // Negotiated F7 import capability stays closed when core reports 0 or fails, even under GROUPS.
        assertEquals(0, PolicyRouting.negotiatedGroupImportCapability(PolicyRouting.PolicyReleaseCheckpoint.LEGACY) { _, _ -> fullLib })
        assertEquals(0, PolicyRouting.negotiatedGroupImportCapability(PolicyRouting.PolicyReleaseCheckpoint.FIXED) { _, _ -> fullLib })
        assertEquals(0, PolicyRouting.negotiatedGroupImportCapability(PolicyRouting.PolicyReleaseCheckpoint.GROUPS) { _, _ -> oldLib })
        assertEquals(0, PolicyRouting.negotiatedGroupImportCapability(PolicyRouting.PolicyReleaseCheckpoint.GROUPS) { _, _ -> throw AppFailure("unavailable") })
        assertEquals(0, PolicyRouting.negotiatedGroupImportCapability(PolicyRouting.PolicyReleaseCheckpoint.GROUPS) { _, _ -> futureLib })
        assertEquals(1, PolicyRouting.negotiatedGroupImportCapability(PolicyRouting.PolicyReleaseCheckpoint.GROUPS) { _, _ -> fullLib })
    }

    @Test fun fixedCheckpointRejectsGroupsYamlRawJsonAndGroupBackupsWithoutMutatingCatalogOrSession() {
        val cat = baseV1Catalog()
        // LEGACY rejects fixed rule without upgrading v1 catalog.
        expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
            cat.updateRoutingPolicy("r1", fixedPolicy(), domain = ::stubDomain, releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.LEGACY)
        }
        assertEquals(1, cat.version)

        // FIXED accepts fixed-target rule and lazily migrates to v2.
        cat.updateRoutingPolicy("r1", fixedPolicy(), domain = ::stubDomain, releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.FIXED)
        assertEquals(2, cat.version)
        val beforeSnapshot = Catalog.canonical(cat.data)

        // FIXED rejects group creation, group deletion, group-targeting policy, automatic Clash YAML, raw group JSON, and group-bearing backup with zero mutations.
        expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
            cat.upsertPolicyGroup(selectGroup(), domain = ::stubDomain, releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.FIXED)
        }
        expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
            cat.deletePolicyGroup("g1", domain = ::stubDomain, releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.FIXED)
        }
        expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
            cat.updateRoutingPolicy("r1", groupPolicy(), domain = ::stubDomain, releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.FIXED)
        }
        val clashAuto = "proxies:\n  - {name: A, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: Auto, type: url-test, proxies: [A], interval: 300}\nrules:\n  - MATCH,Auto\n"
        val rawAuto = """{"outbounds":[{"tag":"a","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}},{"tag":"Auto","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"Auto","type":"fallback","options":["a"],"intervalSeconds":300}]}"""
        assertTrue(PolicyRouting.rawInputHasDisabledClashOrForgedCap(clashAuto, PolicyRouting.PolicyReleaseCheckpoint.FIXED.groupImportCapability))
        assertTrue(PolicyRouting.rawInputHasDisabledClashOrForgedCap(rawAuto, PolicyRouting.PolicyReleaseCheckpoint.FIXED.groupImportCapability))
        assertFalse(PolicyRouting.rawInputHasDisabledClashOrForgedCap(clashAuto, PolicyRouting.PolicyReleaseCheckpoint.GROUPS.groupImportCapability))
        assertFalse(PolicyRouting.rawInputHasDisabledClashOrForgedCap(rawAuto, PolicyRouting.PolicyReleaseCheckpoint.GROUPS.groupImportCapability))

        val groupBackup = obj(
            "version" to 2,
            "subscriptions" to JSONArray(),
            "routes" to JSONArray(),
            "assignments" to JSONObject(),
            "policyGroups" to JSONArray(listOf(selectGroup())),
        )
        expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
            cat.restoreBackupV2(groupBackup, domain = ::stubDomain, releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.FIXED)
        }
        assertEquals(beforeSnapshot, Catalog.canonical(cat.data))

        // FIXED also rejects offline selectPolicyMember on an existing group-bearing catalog without mutating selectedMemberId.
        val groupBearing = baseV1Catalog().apply {
            upsertPolicyGroup(selectGroup(), domain = ::stubDomain, releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
            testReleaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.FIXED
        }
        val beforeOfflineSelect = Catalog.canonical(groupBearing.data)
        expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
            groupBearing.selectPolicyMemberOffline("g1", "mB")
        }
        assertEquals(beforeOfflineSelect, Catalog.canonical(groupBearing.data))
        assertEquals("mA", groupBearing.policyGroup("g1").string("selectedMemberId"))

        // FIXED runtime controller accepts fixed-only manifest (zero groups) across startup preflight, startCore, and endpoint recovery,
        // while rejecting group-bearing manifests and live select/check without touching session.
        val bridge = FakeRuntimeBridge(obj("manifest" to 1, "selection" to 0, "reload" to 1, "dns" to 1, "clashGroupImport" to 0))
        val fixedController = Engine.PolicySessionController(bridge = bridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.FIXED)
        val fixedManifest = obj("version" to 1, "revision" to 1L, "blockTag" to "elarni-policy-block", "requiresDefaultProxy" to true,
            "groups" to JSONArray(), "rules" to JSONArray(), "owners" to JSONArray())
        val groupManifest = obj("version" to 1, "revision" to 1L, "blockTag" to "elarni-policy-block", "requiresDefaultProxy" to true,
            "groups" to JSONArray(listOf(obj("slot" to 0, "balancer" to "elarni-policy-g0", "strategy" to "select", "selected" to 0,
                "members" to JSONArray(listOf(obj("slot" to 0, "tag" to "elarni-policy-s0", "prepared" to true)))))),
            "rules" to JSONArray(), "owners" to JSONArray())

        // Outer Engine.start production preflight (`verifyStartPreflight`) passes for null and fixed-only
        // manifests (groups empty) under FIXED (`selection == 0`), and fails closed for group-bearing manifests.
        fixedController.verifyStartPreflight(null)
        fixedController.verifyStartPreflight(fixedManifest)
        expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
            fixedController.verifyStartPreflight(groupManifest)
        }
        expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
            fixedController.startCore("{}", groupManifest, null, null, emptyList(), emptyList(), emptyList(), 1L, 0.0, true, false)
        }
        assertFalse(bridge.running)
        val failedTarget = EndpointRecoveryBackoff.Target(
            path = "outbounds[1]", host = "fixed-b.example.invalid", ownerTag = "elarni-policy-s0",
            memberKey = "s:sub-a:nB",
        )
        fixedController.startCore("{}", fixedManifest, null, null, emptyList(), emptyList(), listOf(failedTarget), 1L, 0.0, true, false)
        assertTrue(bridge.running)
        // Endpoint recovery under FIXED succeeds on a fixed-only manifest even when selection == 0.
        val recoveryAttempt = fixedController.endpointRecovery.begin(30.0, online = true)!!
        val recoveryOutcome = fixedController.applyEndpointRecovery(
            attempt = recoveryAttempt,
            newlyResolvedByHost = mapOf("fixed-b.example.invalid" to Result.success(listOf(java.net.InetAddress.getByName("198.51.100.10")))),
            reprepare = { nextRev, _ ->
                Engine.RepreparedRecovery(
                    config = JSONObject(),
                    configUtf8 = "{}",
                    policyManifest = fixedManifest.copy().put("revision", nextRev),
                    slotMap = null,
                    core = null,
                    endpoints = EndpointTable(emptyList()),
                    failedTargets = emptyList(),
                )
            },
            onRestartNeeded = { _, _ -> fail("Fixed-only recovery must reload cleanly without restart") },
            now = 30.0,
            online = true,
        )
        assertEquals(Engine.RecoveryOutcome.RECOVERED, recoveryOutcome)
        expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
            fixedController.selectPolicyMember("g1", "mB", "req-denied", "sess-qual", 1L, 1L)
        }
        expectCode(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) {
            fixedController.checkPolicyGroup("g1", "sess-qual", 1L)
        }
        assertEquals(0, bridge.selectCalls)
        assertEquals(0, bridge.checkCalls)

        // GROUPS runtime controller enables live select when library supports selection.
        val grpBridge = FakeRuntimeBridge(obj("manifest" to 1, "selection" to 1, "reload" to 1, "dns" to 1, "clashGroupImport" to 1))
        val grpController = Engine.PolicySessionController(bridge = grpBridge, runtimeLock = Any(), releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        val slotMap = PolicyRouting.PolicySlotMap(
            revision = 1L,
            serverSlots = listOf("s1" to "n1", "s1" to "n2"),
            groupIds = listOf("g1"),
            groupMemberIds = listOf(listOf("mA", "mB")),
            groupMemberServers = listOf(listOf("s1" to "n1", "s1" to "n2")),
        )
        grpController.startCore("{}", groupManifest, slotMap, null, emptyList(), emptyList(), emptyList(), 1L, 0.0, true, false)
        val switched = grpController.selectPolicyMember("g1", "mB", "req-ok-1", "sess-qual", 1L, 1L)
        assertEquals("mB", switched.objects("groups").single().string("activeMemberId"))
        assertEquals(1, grpBridge.selectCalls)
    }

    @Test fun actualV1AndV2CatalogForwardMigrationAndSafeRollback() {
        val cat = baseV1Catalog()
        PolicyRouting.validateCatalogV2(cat)
        assertEquals(1, cat.version)
        val v1BackupDoc = cat.backup().document
        assertEquals(1, v1BackupDoc.getInt("version"))

        // Upgrade to v2 with a group and group-targeting rule.
        cat.upsertPolicyGroup(selectGroup(), domain = ::stubDomain, releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        cat.updateRoutingPolicy("r1", groupPolicy(), domain = ::stubDomain, releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        assertEquals(2, cat.version)
        assertEquals(1, cat.policyGroups.size)
        PolicyRouting.validateCatalogV2(cat)

        // Safe rollback to v1 backup restores version == 1 and preserves servers without silent Reset.
        cat.restoreBackup(v1BackupDoc, domain = ::stubDomain)
        assertEquals(1, cat.version)
        assertTrue(cat.policyGroups.isEmpty())
        assertEquals(2, cat.nodes.size)
        PolicyRouting.validateCatalogV2(cat)

        // Future catalog version fails closed with storage_corrupt without mutating raw data.
        val futureRaw = cat.data.copy().put("version", 99)
        val beforeFuture = Catalog.canonical(futureRaw)
        expectCode("storage_corrupt") { PolicyRouting.validateCatalogV2(Catalog(futureRaw)) }
        assertEquals(beforeFuture, Catalog.canonical(futureRaw))
    }
}
