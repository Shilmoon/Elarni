package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class PolicyRoutingTest {
    private val installId = "a".repeat(64)

    private fun xrayNode(id: String, host: String = "$id.example", chained: Boolean = false, groups: JSONArray? = null): JSONObject {
        val outbound = obj("protocol" to "vless",
            "settings" to obj("address" to host, "port" to 443, "id" to "11111111-1111-4111-8111-111111111111", "encryption" to "none"))
        if (chained) outbound.put("streamSettings", obj("sockopt" to obj("dialerProxy" to "hop")))
        val cfg = obj("outbounds" to JSONArray(listOf(outbound)))
        if (groups != null) cfg.put("elarniGroups", groups)
        return obj("id" to id, "name" to "Node $id", "format" to "xrayProfile", "config" to cfg, "configurationRevision" to "rev-$id")
    }

    private fun sampleRoute(id: String, name: String = "Route $id", enabled: Boolean = true, provider: String? = null,
        policy: JSONObject? = null, managed: List<JSONObject> = emptyList(), lists: JSONObject = JSONObject()): JSONObject {
        val profile = storedProfile("Name" to name, "RouteOrder" to "block-proxy-direct", "ManagedSources" to JSONArray(managed))
        return obj("id" to id, "name" to name, "enabled" to enabled, "edited" to false, "profile" to profile,
            "original" to profile.copy(), "lists" to lists, "routeModel" to obj("rules" to JSONArray())).apply {
            if (provider != null) put("providerSubscriptionId", provider)
            if (policy != null) put("policy", policy)
        }
    }

    private fun sampleCatalog(
        version: Int = 1,
        revision: Long? = null,
        sources: List<JSONObject> = listOf(
            obj("id" to "sub-a", "name" to "Sub A", "url" to "https://a.example/sub", "status" to "ready",
                "metadata" to obj("hideURL" to false), "nodes" to JSONArray(listOf(xrayNode("n1"), xrayNode("n2"))),
                "hiddenNodes" to JSONArray(listOf(xrayNode("h1")))),
            obj("id" to "sub-b", "name" to "Sub B", "status" to "ready", "metadata" to obj("hideURL" to false),
                "nodes" to JSONArray(listOf(xrayNode("b1"), xrayNode("c1", chained = true)))),
        ),
        routes: List<JSONObject> = listOf(sampleRoute("r1")),
        policyGroups: List<JSONObject> = emptyList(),
        assignments: JSONObject = obj("sub-a" to "r1"),
        settings: JSONObject = JSONObject(),
        selected: String? = "n1",
    ): Catalog = Catalog(obj(
        "version" to version,
        "installationID" to installId,
        "subscriptions" to JSONArray(sources),
        "profiles" to JSONArray(routes),
        "assignments" to assignments,
        "settings" to settings,
    ).apply {
        if (revision != null) put("revision", revision)
        if (selected != null) put("selectedNodeId", selected)
        if (policyGroups.isNotEmpty()) put("policyGroups", JSONArray(policyGroups))
    }).apply { testReleaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS }

    private fun serverPolicy(subId: String, nodeId: String, ruleId: String = "custom-1") = obj(
        "version" to 1,
        "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "custom", "id" to ruleId, "domains" to JSONArray(listOf("geosite:netflix", "example.com")),
                "target" to obj("kind" to "server", "server" to obj("subscriptionId" to subId, "nodeId" to nodeId))),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )),
    )

    private fun groupPolicy(groupId: String, ruleId: String = "custom-g") = obj(
        "version" to 1,
        "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "custom", "id" to ruleId, "domains" to JSONArray(listOf("geosite:youtube")),
                "target" to obj("kind" to "group", "groupId" to groupId)),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )),
    )

    private fun selectGroup(id: String, members: List<Triple<String, String, String>>, selectedMemberId: String? = members.firstOrNull()?.first) = obj(
        "id" to id, "name" to "Group $id", "strategy" to "select",
        "members" to JSONArray(members.map { (mid, sid, nid) -> obj("id" to mid, "server" to obj("subscriptionId" to sid, "nodeId" to nid)) }),
    ).apply { if (selectedMemberId != null) put("selectedMemberId", selectedMemberId) }

    // -----------------------------------------------------------------------
    // 1. Lazy v1 -> v2 migration, closed validation & resolution
    // -----------------------------------------------------------------------

    @Test fun lazyMigrationKeepsV1IntactUntilPolicyWriteAndValidatesClosedV2Graph() {
        val v1 = sampleCatalog(version = 1)
        PolicyRouting.validateCatalogV2(v1)
        assertEquals(1, v1.version)
        assertFalse(v1.isV2)
        assertFalse(v1.needsBackupV2())

        // Smuggling policyGroups or route policy into version 1 fails closed.
        val smuggled = v1.copy()
        smuggled.data.put("policyGroups", JSONArray(listOf(selectGroup("g1", listOf(Triple("m1", "sub-a", "n1"))))))
        assertEquals("storage_corrupt", assertThrows(AppFailure::class.java) { PolicyRouting.validateCatalogV2(smuggled) }.code)

        // Future version or missing revision in v2 fails closed.
        val future = v1.copy().apply { data.put("version", 3).put("revision", 1L) }
        assertEquals("storage_corrupt", assertThrows(AppFailure::class.java) { PolicyRouting.validateCatalogV2(future) }.code)
        val noRev = v1.copy().apply { data.put("version", 2) }
        assertEquals("storage_corrupt", assertThrows(AppFailure::class.java) { PolicyRouting.validateCatalogV2(noRev) }.code)

        // First policy group write lazily upgrades v1 -> v2 with monotonic revision.
        val g1 = selectGroup("g-media", listOf(Triple("m1", "sub-a", "n1"), Triple("m2", "sub-b", "b1")), "m1")
        v1.upsertPolicyGroup(g1)
        assertEquals(2, v1.version)
        assertTrue(v1.isV2)
        assertEquals(1L, v1.revision)
        assertTrue(v1.needsBackupV2())
        PolicyRouting.validateCatalogV2(v1)

        // Update route policy referencing group & verify resolution produces deterministic routeModelV2 & policyRouting.
        v1.updateRoutingPolicy("r1", groupPolicy("g-media"))
        PolicyRouting.validateCatalogV2(v1)
        val plan = PolicyRouting.policyPlan(v1, listOf(v1.route("r1")))
        assertEquals(2, plan.objects("routes").single().getJSONObject("routesV2").getInt("version"))
        val (policyRouting, slots) = PolicyRouting.policyRouting(v1, plan, v1.revision)
        assertEquals("android", policyRouting.getString("budgetClass"))
        assertEquals(2, policyRouting.objects("servers").size)
        assertEquals(listOf(0, 1), policyRouting.objects("groups").single().getJSONArray("members").let { m -> List(m.length(), m::getInt) })
        assertEquals(0, policyRouting.objects("groups").single().getInt("selected"))
        assertEquals(listOf("g-media"), slots.groupIds)
        assertEquals(listOf("sub-a" to "n1", "sub-b" to "b1", null), List(3) { slots.serverFor(0, it) })
    }

    @Test fun closedValidationRejectsHiddenChainedCyclicEmptyAndUnknownFieldTargets() {
        val cat = sampleCatalog(version = 2, revision = 1L)
        // Hidden node cannot be targeted.
        assertEquals(PolicyRouting.ERR_REFERENCE_MISSING, assertThrows(AppFailure::class.java) {
            cat.updateRoutingPolicy("r1", serverPolicy("sub-a", "h1"))
        }.code)
        // Chained node cannot be targeted.
        assertEquals(PolicyRouting.ERR_TARGET_CHAINED, assertThrows(AppFailure::class.java) {
            cat.updateRoutingPolicy("r1", serverPolicy("sub-b", "c1"))
        }.code)
        // Empty user group rejected in USER_EDIT.
        assertEquals(PolicyRouting.ERR_GROUP_EMPTY, assertThrows(AppFailure::class.java) {
            cat.upsertPolicyGroup(selectGroup("g-empty", emptyList(), null))
        }.code)
        // Unknown key in policy rule rejected.
        val extraKey = serverPolicy("sub-a", "n1").apply { getJSONArray("rules").getJSONObject(1).put("unexpected", 1) }
        assertEquals(PolicyRouting.ERR_POLICY_INVALID, assertThrows(AppFailure::class.java) {
            cat.updateRoutingPolicy("r1", extraKey)
        }.code)
        // A group cannot be a member of a group.
        val nested = obj("id" to "g-nest", "name" to "Nest", "strategy" to "fallback",
            "members" to JSONArray(listOf(obj("id" to "m1", "groupId" to "g-other"))))
        assertEquals(PolicyRouting.ERR_POLICY_INVALID, assertThrows(AppFailure::class.java) {
            cat.upsertPolicyGroup(nested)
        }.code)
        // Server containing elarniGroups cycle rejected as policy_group_cycle.
        val cyclicGroups = JSONArray(listOf(
            obj("name" to "g1", "type" to "select", "options" to JSONArray(listOf("g2")), "selected" to "g2"),
            obj("name" to "g2", "type" to "select", "options" to JSONArray(listOf("g1")), "selected" to "g1"),
        ))
        val cyclic = xrayNode("cyc1", groups = cyclicGroups)
        // An import names each group after an outbound.
        listOf("g1", "g2").forEach { cyclic.getJSONObject("config").getJSONArray("outbounds").put(obj("tag" to it, "protocol" to "blackhole")) }
        cat.source("sub-b").getJSONArray("nodes").put(cyclic)
        assertEquals(PolicyRouting.ERR_GROUP_CYCLE, assertThrows(AppFailure::class.java) {
            cat.updateRoutingPolicy("r1", serverPolicy("sub-b", "cyc1"))
        }.code)
        // Automatic group with selectedMemberId rejected.
        val badAuto = obj("id" to "g-auto", "name" to "Auto", "strategy" to "fallback",
            "selectedMemberId" to "m1",
            "members" to JSONArray(listOf(obj("id" to "m1", "server" to obj("subscriptionId" to "sub-a", "nodeId" to "n1")))))
        assertEquals(PolicyRouting.ERR_POLICY_INVALID, assertThrows(AppFailure::class.java) {
            cat.upsertPolicyGroup(badAuto)
        }.code)
        // A stored group or policy that no edit writes fails closed.
        val strayChoice = selectGroup("g1", listOf(Triple("m1", "sub-a", "n1")), "m9")
        for ((key, value) in listOf("policyGroups" to JSONArray(listOf(strayChoice)), "policyGroups" to "none", "policyBindings" to JSONArray(listOf(1)))) {
            val broken = cat.copy().apply { data.put(key, value) }
            assertEquals(key, "storage_corrupt", assertThrows(AppFailure::class.java) { PolicyRouting.validateCatalogV2(broken) }.code)
        }
        // So does a policy that names other lists than its profile, or another order.
        val otherList = serverPolicy("sub-a", "n1").apply {
            getJSONArray("rules").put(obj("kind" to "managed", "sourceId" to "gone", "target" to obj("kind" to "block")))
        }
        val otherOrder = serverPolicy("sub-a", "n1").apply {
            getJSONArray("rules").put(0, obj("kind" to "builtin", "action" to "direct")).put(3, obj("kind" to "builtin", "action" to "block"))
        }
        PolicyRouting.validateCatalogV2(cat.copy().apply { route("r1").put("policy", serverPolicy("sub-a", "n1")) })
        for (policy in listOf(extraKey, otherList, otherOrder)) {
            val broken = cat.copy().apply { route("r1").put("policy", policy) }
            assertEquals("storage_corrupt", assertThrows(AppFailure::class.java) { PolicyRouting.validateCatalogV2(broken) }.code)
        }
        // No tunnel uses a hidden server that a stored rule still names.
        val hidden = cat.copy().apply { route("r1").put("policy", serverPolicy("sub-a", "h1")) }
        val plan = PolicyRouting.policyPlan(hidden, listOf(hidden.route("r1")))
        assertEquals(PolicyRouting.ERR_REFERENCE_MISSING, assertThrows(AppFailure::class.java) {
            PolicyRouting.policyRouting(hidden, plan, 1L)
        }.code)
    }

    @Test fun aDeletedSubscriptionTakesTheServersItLostBefore() {
        val rules = serverPolicy("sub-a", "gone").apply {
            getJSONArray("rules").put(obj("kind" to "custom", "id" to "by-group", "domains" to JSONArray(listOf("group.example")),
                "target" to obj("kind" to "group", "groupId" to "g1")))
        }
        val cat = sampleCatalog(version = 2, revision = 1L, routes = listOf(sampleRoute("r1", policy = rules)),
            policyGroups = listOf(selectGroup("g1", listOf(Triple("m1", "sub-a", "gone")))))
        val b1 = obj("subscriptionId" to "sub-b", "nodeId" to "b1")
        cat.applyPolicyRemoval(emptySet(), resolution = "replace", replacement = b1, removedSource = "sub-a")
        val target = cat.route("r1").getJSONObject("policy").objects("rules").first { it.string("kind") == "custom" }.getJSONObject("target")
        assertEquals("b1", target.getJSONObject("server").getString("nodeId"))
        assertEquals("b1", cat.policyGroup("g1").objects("members").single().getJSONObject("server").getString("nodeId"))
    }

    // -----------------------------------------------------------------------
    // 2. Normalized Backup v1/v2 sealing & restore (NEVER raw JSON)
    // -----------------------------------------------------------------------

    @Test fun backupV1AndV2AlwaysSealAndRestoreNormalizedValidatedDtoNeverRawJson() {
        // V1: catalog without policy state seals the v1 document (Go validates it before it encrypts).
        val v1 = sampleCatalog(version = 1)
        var sealedV1Input: JSONObject? = null
        val v1Sealed = PolicyRouting.sealBackup(v1, "secret", invoke = { method, payload ->
            assertEquals("sealCatalogBackup", method)
            sealedV1Input = payload.getJSONObject("catalog"); obj("text" to "ELARNI-V1-BLOB")
        })
        assertEquals(1, v1Sealed.getInt("version"))
        assertEquals(1, sealedV1Input!!.getInt("version"))
        assertEquals("v1-normalized", PolicyRouting.openBackupForRestore("ELARNI-V1-BLOB", "secret", invoke = { method, payload ->
            when (method) {
                "openCatalogBackup" -> obj("catalog" to sealedV1Input)
                "validateCatalogBackup" -> obj("catalog" to payload.getJSONObject("catalog").copy().put("normalizedMarker", "v1-normalized"))
                else -> error("unexpected $method")
            }
        }).normalizedCatalog.string("normalizedMarker"))

        // V2: catalog with policy state excludes Hide-Url/refresh-required/unconfirmed, seals Rust-normalized DTO.
        val v2 = sampleCatalog(
            version = 2, revision = 3L,
            sources = listOf(
                obj("id" to "sub-ok", "name" to "OK", "url" to "https://ok.example/sub", "status" to "ready",
                    "metadata" to obj("hideURL" to false),
                    "nodes" to JSONArray(listOf(xrayNode("ok1"))),
                    "hiddenNodes" to JSONArray(listOf(xrayNode("hid1")))),
                obj("id" to "sub-hide", "name" to "Hidden URL", "url" to "https://hide.example/sub", "status" to "ready",
                    "metadata" to obj("hideURL" to true), "nodes" to JSONArray(listOf(xrayNode("h-node")))),
                obj("id" to "sub-unconf", "name" to "Unconfirmed", "url" to "https://pend.example/sub", "status" to "needsApproval",
                    "metadata" to obj("hideURL" to false), "nodes" to JSONArray(listOf(xrayNode("p-node")))),
            ),
            routes = listOf(sampleRoute("r1", policy = serverPolicy("sub-ok", "ok1"))),
            assignments = obj("sub-ok" to "r1"),
            selected = "ok1",
        )
        var sanitizeExportInput: JSONObject? = null
        var sealedV2Input: JSONObject? = null
        val v2Sealed = PolicyRouting.sealBackup(
            v2, "secret",
            domain = { op, payload ->
                assertEquals("sanitizeCatalogBackupV2", op)
                assertEquals(PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY, payload.getInt("policyGroupImportVersion"))
                sanitizeExportInput = payload.getJSONObject("catalog")
                // Return Rust's sanitized normalized DTO (only eligible sub-ok).
                val normalized = obj(
                    "version" to 2,
                    "subscriptions" to JSONArray(listOf(obj("id" to "sub-ok", "name" to "OK", "url" to "https://ok.example/sub",
                        "nodes" to JSONArray(listOf(xrayNode("ok1"))), "hiddenNodes" to JSONArray(listOf(xrayNode("hid1")))))),
                    "routes" to JSONArray(listOf(obj("id" to "r1", "profile" to v2.route("r1").getJSONObject("profile"),
                        "enabled" to true, "edited" to false, "policy" to serverPolicy("sub-ok", "ok1")))),
                    "assignments" to obj("sub-ok" to "r1"),
                    "selectedNodeId" to "ok1",
                    "policyGroups" to JSONArray(),
                )
                obj("version" to 2, "catalog" to normalized, "excluded" to obj("totalExcludedSources" to 2))
            },
            invoke = { method, payload ->
                assertEquals("sealCatalogBackup", method)
                sealedV2Input = payload.getJSONObject("catalog")
                obj("text" to "ELARNI-V2-BLOB")
            },
        )
        assertEquals(2, v2Sealed.getInt("version"))
        assertEquals(listOf("Hidden URL" to "sharing_disabled", "Unconfirmed" to "unconfirmed"),
            v2Sealed.objects("excluded").map { it.getString("name") to it.getString("reason") })
        // Pre-sanitization doc had 3 subs; Go sealCatalogBackup MUST receive ONLY Rust's normalized sanitized DTO (1 sub).
        assertEquals(3, sanitizeExportInput!!.objects("subscriptions").size)
        assertEquals(1, sealedV2Input!!.objects("subscriptions").size)
        assertEquals("sub-ok", sealedV2Input.objects("subscriptions")[0].getString("id"))
        assertEquals(2, v2Sealed.getJSONObject("excludedCounts").getInt("totalExcludedSources"))

        // Restore v2: ALWAYS consumes normalized remapped DTO from validateCatalogBackupV2(remapIds = true).
        val remappedDto = obj(
            "version" to 2,
            "subscriptions" to JSONArray(listOf(obj("id" to "fresh-sub-1", "name" to "OK", "url" to "https://ok.example/sub",
                "nodes" to JSONArray(listOf(xrayNode("fresh-ok1"))),
                "hiddenNodes" to JSONArray(listOf(xrayNode("fresh-hid1")))))),
            "routes" to JSONArray(listOf(obj("id" to "fresh-r1", "profile" to storedProfile("Name" to "Route r1", "RouteOrder" to "block-proxy-direct"),
                "enabled" to true, "edited" to true, "policy" to serverPolicy("fresh-sub-1", "fresh-ok1")))),
            "assignments" to obj("fresh-sub-1" to "fresh-r1"),
            "selectedNodeId" to "fresh-ok1",
            "policyGroups" to JSONArray(),
        )
        val opened = PolicyRouting.openBackupForRestore(
            "ELARNI-V2-BLOB", "secret",
            policyGroupImportVersion = 0,
            releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS,
            invoke = { method, _ ->
                assertEquals("openCatalogBackup", method)
                // Raw Go opened DTO contains original pre-remap IDs + extra raw marker.
                obj("catalog" to obj("version" to 2, "rawMarker" to "MUST_NOT_USE", "subscriptions" to JSONArray()))
            },
            domain = { op, payload ->
                assertEquals("validateCatalogBackupV2", op)
                assertTrue(payload.getBoolean("remapIds"))
                assertEquals(0, payload.getInt("policyGroupImportVersion"))
                obj("version" to 2, "catalog" to remappedDto,
                    "remap" to obj("nodes" to obj("ok1" to "fresh-ok1", "hid1" to "fresh-hid1")),
                    "repair" to obj("unavailableTargets" to 0, "blockedManualGroups" to 0, "emptyGroups" to 0))
            },
        )
        assertEquals(2, opened.version)
        assertFalse("Must consume Rust validated/remapped DTO, never raw opened JSON", opened.normalizedCatalog.has("rawMarker"))
        assertEquals("fresh-ok1", opened.normalizedCatalog.getString("selectedNodeId"))

        // Apply normalized v2 restore onto a catalog with existing Per-App targets (including one targeting hidden node + shared UID).
        val targetCatalog = sampleCatalog(
            version = 1,
            settings = obj(
                "perAppMode" to "bypass",
                "perAppProcesses" to JSONArray(listOf("com.visible", "com.hidden", "com.gone")),
                "perAppTargets" to obj("com.visible" to "node:ok1", "com.hidden" to "node:hid1", "com.gone" to "node:deleted"),
            ),
        )
        val summary = targetCatalog.restoreBackupV2(opened.normalizedCatalog, opened.remap, opened.repair)
        assertEquals(2, targetCatalog.version)
        assertEquals("fresh-ok1", targetCatalog.selected)
        // Hidden node stays hidden and CANNOT carry a Per-App target!
        assertEquals(listOf("fresh-hid1"), targetCatalog.source("fresh-sub-1").objects("hiddenNodes").map { it.getString("id") })
        val restoredTargets = targetCatalog.data.mapObject("settings").getJSONObject("perAppTargets")
        assertEquals("node:fresh-ok1", restoredTargets.getString("com.visible"))
        assertEquals("routing", restoredTargets.getString("com.hidden"))
        assertEquals("routing", restoredTargets.getString("com.gone"))
        assertEquals(listOf("com.hidden", "com.gone"), summary.strings("perAppTargetsRouted"))
    }

    // -----------------------------------------------------------------------
    // 3. Journaled manual & scheduled refresh, crash recovery, rollback & live tunnel
    // -----------------------------------------------------------------------

    @Test fun journaledRefreshPreservesLiveTunnelOnPolicyLossesAndRollsBackOnFailure() {
        val before = sampleCatalog(version = 2, revision = 4L, routes = listOf(sampleRoute("r1", policy = serverPolicy("sub-a", "n1"))))
        // Candidate refresh lost target server n1 -> rule became unavailable(identityChanged) with pending binding.
        val lostPolicy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "custom", "id" to "custom-1", "domains" to JSONArray(listOf("example.com")),
                "target" to obj("kind" to "unavailable", "reason" to "identityChanged")),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))
        val after = sampleCatalog(version = 2, revision = 4L, routes = listOf(sampleRoute("r1", policy = lostPolicy)))
        after.data.put("policyBindings", JSONArray(listOf(obj(
            "locator" to obj("kind" to "customRule", "profileId" to "r1", "ruleId" to "custom-1"),
            "evidence" to obj("server" to obj("subscriptionId" to "sub-a", "nodeId" to "n1"),
                "identityDigest" to "a".repeat(64), "stableIdentityDigest" to "b".repeat(64)),
            "pending" to obj("candidateServer" to obj("subscriptionId" to "sub-a", "nodeId" to "n1"),
                "candidateIdentityDigest" to "c".repeat(64), "candidateStableIdentityDigest" to "d".repeat(64),
                "reason" to "weakMatchNameOnly", "detectedRevision" to 4),
        ))))

        // Test BOTH manual and scheduled refresh while VPN tunnel is live!
        for (kind in listOf(PolicyRouting.TransactionKind.MANUAL_REFRESH, PolicyRouting.TransactionKind.SCHEDULED_REFRESH)) {
            val writes = mutableListOf<JSONObject>()
            var runtimeApplied = false
            val res = PolicyRouting.runTransaction(
                before = before.copy(), candidate = after.copy(), kind = kind, sourceId = "sub-a",
                liveTunnel = true, runtimeChanged = true,
                validateCandidate = { PolicyRouting.validateCatalogV2(it) },
                saveJournal = { writes += it.copy() },
                applyRuntime = { runtimeApplied = true },
            )
            assertFalse("$kind must NOT tear down or restart live VPN tunnel on policy loss", runtimeApplied)
            assertTrue(res.preservedLiveTunnel)
            val div = res.divergence!!
            assertTrue(div.usingPreviousConfig)
            assertEquals(4L, div.runningRevision)
            assertEquals(5L, div.pendingRevision)
            assertEquals(1, div.health.pendingIdentityChanges)
            assertEquals(1, div.health.unavailableRules)
            // Verify staged journal -> clean committed journal write sequence!
            assertEquals(2, writes.size)
            assertTrue(writes[0].has("pending"))
            assertEquals(kind.wire, writes[0].getJSONObject("transaction").getString("kind"))
            assertEquals("sub-a", writes[0].getJSONObject("transaction").getString("sourceId"))
            assertFalse(writes[1].has("pending"))
            assertEquals(5L, writes[1].getJSONObject("committed").getLong("revision"))

            // Interrupted crash recovery discards pending & returns committed.
            val (recovered, hadPending) = PolicyRouting.recoverJournal(writes[0])
            assertTrue(hadPending)
            assertEquals(4L, recovered.revision)
        }

        // Rollback on failure after runtime apply restores previous runtime AND committed journal.
        val rollbackWrites = mutableListOf<JSONObject>()
        var rolledBackToRev = -1L
        val healthyAfter = before.copy()
        assertEquals("disk_full", assertThrows(AppFailure::class.java) {
            PolicyRouting.runTransaction(
                before = before.copy(), candidate = healthyAfter, kind = PolicyRouting.TransactionKind.MANUAL_REFRESH,
                liveTunnel = true, runtimeChanged = true,
                validateCandidate = { PolicyRouting.validateCatalogV2(it) },
                saveJournal = { env ->
                    rollbackWrites += env.copy()
                    if (!env.has("pending") && rollbackWrites.size == 2) throw AppFailure("disk_full")
                },
                applyRuntime = {},
                rollbackRuntime = { rolledBackToRev = it.revision },
            )
        }.code)
        assertEquals(4L, rolledBackToRev)
        assertEquals(3, rollbackWrites.size)
        assertFalse("Final rollback write clears pending", rollbackWrites.last().has("pending"))
        assertEquals(4L, rollbackWrites.last().getJSONObject("committed").getLong("revision"))

        // Revision conflict throws policy_revision_conflict with zero writes.
        val zeroWrites = mutableListOf<JSONObject>()
        assertEquals(PolicyRouting.ERR_REVISION_CONFLICT, assertThrows(AppFailure::class.java) {
            PolicyRouting.runTransaction(
                before = before.copy(), candidate = before.copy(), kind = PolicyRouting.TransactionKind.MUTATION,
                expectedRevision = 99L, validateCandidate = {}, saveJournal = { zeroWrites += it },
            )
        }.code)
        assertTrue(zeroWrites.isEmpty())
    }

    // -----------------------------------------------------------------------
    // 4. Cross-source impact, deletion resolution, in-use group & shared UIDs
    // -----------------------------------------------------------------------

    @Test fun crossSourceImpactCoversDisabledProfilesOriginalsGroupsAndSharedUidPerAppTargets() {
        val g1 = selectGroup("g1", listOf(Triple("m1", "sub-a", "n1"), Triple("m2", "sub-b", "b1")), "m1")
        val disabledRoute = sampleRoute("r-off", enabled = false, provider = "sub-a", policy = groupPolicy("g1")).apply { put("edited", true) }
        val activeRoute = sampleRoute("r-on", enabled = true, policy = serverPolicy("sub-a", "n1"))
        val cat = sampleCatalog(
            version = 2, revision = 2L,
            routes = listOf(activeRoute, disabledRoute),
            policyGroups = listOf(g1),
            settings = obj(
                "perAppMode" to "off",
                "perAppProcesses" to JSONArray(listOf("com.first", "com.second", "com.other")),
                "perAppTargets" to obj("com.first" to "direct", "com.second" to "node:n1", "com.other" to "node:b1"),
            ),
        )
        // Shared UID: com.first (uid 10200, target=direct) shadows com.second (uid 10200, target=node:n1)!
        val uids = mapOf("com.first" to 10200, "com.second" to 10200, "com.other" to 10300)
        val snapshot = PolicyRouting.buildImpactSnapshot(cat, uids::get)
        val profiles = snapshot.objects("profiles")
        assertTrue("Disabled profile included", profiles.any { it.getString("id") == "r-off" && !it.getBoolean("enabled") })
        assertTrue("Edited provider original included", profiles.any { it.getString("id") == "r-off" && it.optBoolean("isProviderOriginal") })
        assertEquals("Shared-UID shadowed app must NOT appear as effective server target",
            listOf("com.other"), snapshot.objects("perAppTargets").map { it.getString("appId") })

        // Deleting an in-use group throws policy_group_in_use even when referenced only by disabled profile!
        assertEquals(PolicyRouting.ERR_GROUP_IN_USE, assertThrows(AppFailure::class.java) {
            cat.deletePolicyGroup("g1")
        }.code)

        // Removing referenced server without explicit resolution throws policy_reference_missing.
        assertEquals(PolicyRouting.ERR_REFERENCE_MISSING, assertThrows(AppFailure::class.java) {
            cat.applyPolicyRemoval(setOf("sub-a" to "n1"))
        }.code)

        // With resolution = "replace" -> atomically replaces direct rule AND group member across both routes.
        val replaced = cat.copy()
        replaced.applyPolicyRemoval(setOf("sub-a" to "n1"), resolution = "replace", replacement = obj("subscriptionId" to "sub-a", "nodeId" to "n2"))
        assertEquals("n2", replaced.route("r-on").getJSONObject("policy").objects("rules")[1].getJSONObject("target").getJSONObject("server").getString("nodeId"))
        assertEquals("n2", replaced.policyGroup("g1").objects("members")[0].getJSONObject("server").getString("nodeId"))
        PolicyRouting.validateCatalogV2(replaced)

        // With resolution = "block" -> direct rule becomes block, the group that loses its chosen server blocks what its rule matches.
        val blocked = cat.copy()
        blocked.applyPolicyRemoval(setOf("sub-a" to "n1"), resolution = "block")
        assertEquals("block", blocked.route("r-on").getJSONObject("policy").objects("rules")[1].getJSONObject("target").getString("kind"))
        assertEquals("g1", blocked.route("r-off").getJSONObject("policy").objects("rules")[1].getJSONObject("target").getString("groupId"))
        assertEquals("missing", blocked.policyGroup("g1").getString("blockedReason"))
        assertEquals(listOf("m2"), blocked.policyGroup("g1").objects("members").map { it.getString("id") })
        PolicyRouting.validateCatalogV2(blocked)
    }

    // -----------------------------------------------------------------------
    // 5. Safe portable export (`exportRoutingProfile` / `Repository.exportRoutingResult`)
    // -----------------------------------------------------------------------

    @Test fun safePortableExportPreviewsLossRefusesUnrepresentableAndNeverMutatesCatalog() {
        val cat = sampleCatalog(version = 2, revision = 2L, routes = listOf(sampleRoute("r1", policy = serverPolicy("sub-a", "n1"))))
        val beforeJson = Catalog.canonical(cat.data)

        // Unrepresentable profile: preview returns representable=false -> throws routing_export_not_representable!
        assertEquals(PolicyRouting.ERR_EXPORT_NOT_REPRESENTABLE, assertThrows(AppFailure::class.java) {
            cat.exportRouting("r1") { op, payload ->
                assertEquals("exportRoutingProfile", op)
                assertEquals("preview", payload.getString("mode"))
                obj("policyVersion" to 1, "mode" to "preview", "status" to "notRepresentable",
                    "representable" to false, "refusalCode" to PolicyRouting.ERR_EXPORT_NOT_REPRESENTABLE, "loss" to obj("hasLoss" to true))
            }
        }.code)

        // Lossy profile without acceptLoss: legacy "exportRouting" refuses with routing_export_not_representable;
        // structured "exportRoutingProfile" returns consentRequired preview with no bytes; with acceptLoss=true emits safe JSON.
        val mockExportDomain: (String, JSONObject) -> JSONObject = { _, payload ->
            val mode = payload.getString("mode"); val acceptLoss = payload.getBoolean("acceptLoss")
            val loss = obj("hasLoss" to true, "downgradedServerRules" to 1, "requiresLossConsent" to true)
            when {
                mode == "preview" -> obj("policyVersion" to 1, "mode" to "preview", "status" to "preview", "representable" to true, "loss" to loss)
                !acceptLoss -> obj("policyVersion" to 1, "mode" to "export", "status" to "consentRequired", "representable" to true,
                    "refusalCode" to PolicyRouting.ERR_EXPORT_NOT_REPRESENTABLE, "loss" to loss)
                else -> obj("policyVersion" to 1, "mode" to "export", "status" to "exported", "representable" to true,
                    "loss" to loss, "exported" to obj("format" to "json", "content" to """{"Name":"Route r1","RouteOrder":"block-proxy-direct"}""", "byteLen" to 52))
            }
        }
        assertEquals(PolicyRouting.ERR_EXPORT_NOT_REPRESENTABLE, assertThrows(AppFailure::class.java) {
            Repository.exportRoutingResult(cat, "r1", obj("id" to "r1"), legacyTextOnly = true, domain = mockExportDomain)
        }.code)
        val consent = Repository.exportRoutingResult(cat, "r1", obj("id" to "r1"), legacyTextOnly = false, domain = mockExportDomain)
        assertEquals("consentRequired", consent.getString("status"))
        assertFalse(consent.has("exported"))
        val exported = Repository.exportRoutingResult(cat, "r1", obj("id" to "r1", "acceptLoss" to true), legacyTextOnly = true, domain = mockExportDomain)
        assertEquals("""{"Name":"Route r1","RouteOrder":"block-proxy-direct"}""", exported.getString("text"))
        assertEquals("Export never mutates catalog", beforeJson, Catalog.canonical(cat.data))
    }

    // -----------------------------------------------------------------------
    // 6. F7 capability gating & ZERO catalog writes on paste, feed, and edit
    // -----------------------------------------------------------------------

    @Test fun f7GatingDefaultsDisabledAndProducesZeroCatalogWritesOnPasteFeedAndEdit() {
        assertEquals(PolicyRouting.RELEASE_CHECKPOINT.groupImportCapability, PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY)
        assertEquals(0, PolicyRouting.trustedPolicyGroupImportVersion(obj("clashGroupImport" to 1), releaseGroupImportVersion = 0, checkpoint = PolicyRouting.PolicyReleaseCheckpoint.FIXED))
        assertEquals(0, PolicyRouting.intersectCapabilities(obj("manifest" to 1, "clashGroupImport" to 1), checkpoint = PolicyRouting.PolicyReleaseCheckpoint.FIXED).clashGroupImport)

        val autoGroupConfig = obj("outbounds" to JSONArray(listOf(obj("protocol" to "vless"))),
            "elarniGroups" to JSONArray(listOf(obj("name" to "Auto", "type" to "url-test", "options" to JSONArray(listOf("n1"))))))
        val forgedCapConfig = obj("outbounds" to JSONArray(listOf(obj("protocol" to "vless"))), "policyGroupImportVersion" to 1)
        val seenCapVersions = mutableListOf<Int>()
        val rejectingInvoke: (String, JSONObject) -> JSONObject = { method, payload ->
            assertEquals("importClientProfiles", method)
            seenCapVersions += payload.getInt("policyGroupImportVersion")
            // Even if a faulty/mocked importer returned an automatic group or forged capability key, F7 defense-in-depth rejects it!
            if (payload.getString("text").contains("forged")) obj("profiles" to JSONArray(listOf(obj("format" to "xrayProfile", "name" to "F", "config" to forgedCapConfig))))
            else obj("profiles" to JSONArray(listOf(obj("format" to "xrayProfile", "name" to "A", "config" to autoGroupConfig))))
        }

        // 1) PASTE path (Catalog.importText)
        val pasteCat = sampleCatalog(version = 1)
        val pasteBefore = Catalog.canonical(pasteCat.data)
        val pasteErr = assertThrows(AppFailure::class.java) {
            pasteCat.importText(
                "proxies: []\nproxy-groups:\n  - name: Auto\n    type: url-test\n    policyGroupImportVersion: 1",
                normalize = { obj("kind" to "text", "text" to it) },
                decodeRouting = { null },
                policyGroupImportVersion = 0,
                importProfiles = { t, u, h -> PolicyRouting.importClientProfiles(t, u, h, policyGroupImportVersion = 0, invoke = rejectingInvoke) },
            )
        }
        assertTrue(PolicyRouting.isCapabilityRefusal(pasteErr))
        assertEquals("Zero mutations on paste", pasteBefore, Catalog.canonical(pasteCat.data))

        // 2) FEED path (Catalog.refresh + Repository.shouldRecordRefreshFailure)
        val feedCat = sampleCatalog(version = 1)
        val feedBefore = Catalog.canonical(feedCat.data)
        val feedErr = assertThrows(AppFailure::class.java) {
            feedCat.refresh(
                "sub-a",
                fetchFeed = { obj("url" to "https://a.example/sub", "body" to "type: fallback\npolicyGroupImportVersion: 1", "headers" to obj("X-Policy-Group-Import" to "1")) },
                importProfiles = { t, u, h -> PolicyRouting.importClientProfiles(t, u, h, policyGroupImportVersion = 0, invoke = rejectingInvoke) },
            )
        }
        assertTrue(PolicyRouting.isCapabilityRefusal(feedErr))
        assertFalse("Repository.recordingFailure MUST write zero failure records on F7 refusal",
            Repository.shouldRecordRefreshFailure(feedErr, feedErr.code))
        assertEquals("Zero mutations on feed refresh", feedBefore, Catalog.canonical(feedCat.data))

        // 3) EDIT path (Catalog.replaceNodeConfig) — also test forged capability key!
        val editCat = sampleCatalog(version = 1)
        val editBefore = Catalog.canonical(editCat.data)
        val editErr = assertThrows(AppFailure::class.java) {
            editCat.replaceNodeConfig("n1", """{"forged":true,"policyGroupImportVersion":1}""",
                importProfiles = { t, u, h -> PolicyRouting.importClientProfiles(t, u, h, policyGroupImportVersion = 0, invoke = rejectingInvoke) })
        }
        assertTrue(PolicyRouting.isCapabilityRefusal(editErr))
        assertEquals("Zero mutations on edit", editBefore, Catalog.canonical(editCat.data))

        assertEquals("ALL 3 input paths sent host-computed policyGroupImportVersion == 0", listOf(0, 0, 0), seenCapVersions)
    }

    @Test fun aFeedWithoutHeadersIsStillReadAsAProvidersReply() {
        val sent = mutableListOf<JSONObject>()
        val invoke = { _: String, payload: JSONObject -> sent.add(payload); obj("profiles" to JSONArray()) }
        PolicyRouting.importClientProfiles("vless://feed", "https://a.example/sub", JSONObject(), invoke = invoke)
        PolicyRouting.importClientProfiles("vless://pasted", invoke = invoke)
        assertEquals(0, sent[0].getJSONObject("headers").length())
        assertFalse(sent[1].has("headers"))
    }

    // -----------------------------------------------------------------------
    // 7. Weak identity confirmation, policy-aware assets & automation tracking
    // -----------------------------------------------------------------------

    @Test fun weakIdentityConfirmationEnforcesRevisionAndAssetsTrackCrossSourcePolicyDependencies() {
        val waiting = serverPolicy("sub-b", "b1").apply {
            objects("rules")[1].put("target", obj("kind" to "unavailable", "reason" to "identityChanged"))
        }
        val cat = sampleCatalog(version = 2, revision = 7L, routes = listOf(sampleRoute("r1", policy = waiting)))
        val digest = PolicyRouting.nodeFacts(listOf(cat.node("b1")), Native::domain).single().identityDigest
        val rule = obj("kind" to "customRule", "profileId" to "r1", "ruleId" to "custom-1")
        val b1 = obj("subscriptionId" to "sub-b", "nodeId" to "b1")
        cat.data.put("policyBindings", JSONArray(listOf(obj("locator" to rule,
            "evidence" to obj("server" to b1, "identityDigest" to "a".repeat(64), "stableIdentityDigest" to "b".repeat(64)),
            "pending" to obj("candidateServer" to b1, "candidateIdentityDigest" to digest, "candidateStableIdentityDigest" to "d".repeat(64),
                "reason" to "weakMatchNameOnly", "detectedRevision" to 7)))))
        // Stale revision rejected before invoking Rust domain!
        assertEquals(PolicyRouting.ERR_REVISION_CONFLICT, assertThrows(AppFailure::class.java) {
            cat.confirmPolicyTarget(obj("expectedRevision" to 6L)) { _, _ -> error("must not invoke domain on stale revision") }
        }.code)
        // At the matching revision the rule gets the server the user accepted.
        cat.confirmPolicyTarget(obj("locator" to rule, "expectedRevision" to 7L, "candidateServer" to b1,
            "candidateIdentityDigest" to digest, "decision" to obj("kind" to "acceptCandidate")))
        assertEquals("b1", cat.route("r1").getJSONObject("policy").objects("rules")[1].getJSONObject("target").getJSONObject("server").getString("nodeId"))
        assertFalse(cat.policyBindings.single().has("pending"))

        // Policy-aware assetSelectors & RoutingAssets.dependencyDigest track cross-source server config & listRevisions.
        cat.source("sub-b").objects("nodes")[0].getJSONObject("config").put("routing", obj("rules" to JSONArray(listOf(obj("domain" to JSONArray(listOf("geosite:steam")))))))
        val (needed, _) = cat.assetSelectors("r1")
        assertTrue("Policy custom rule selector is needed", "geosite:netflix" in needed)
        assertTrue("Cross-source policy target server selector is needed", "geosite:steam" in needed)

        val digest1 = RoutingAssets.dependencyDigest(cat, "r1")
        cat.source("sub-b").objects("nodes")[0].put("configurationRevision", "rev-b1-v2")
        val digest2 = RoutingAssets.dependencyDigest(cat, "r1")
        assertNotEquals("Cross-source target server config change invalidates dependency digest", digest1, digest2)

        val coreBefore = Automation.coreRules(cat.sources, cat.routes, cat.assignments, cat.data.mapObject("settings"), "n1", listOf("n1"), cat.policyGroups)
        cat.route("r1").put("listRevisions", obj("m1" to obj("digest" to "e".repeat(64), "status" to "ready")))
        val coreAfter = Automation.coreRules(cat.sources, cat.routes, cat.assignments, cat.data.mapObject("settings"), "n1", listOf("n1"), cat.policyGroups)
        assertNotEquals("Managed list revision change invalidates coreRules", coreBefore, coreAfter)
        assertNotEquals("Managed list revision change invalidates dependency digest", digest2, RoutingAssets.dependencyDigest(cat, "r1"))
    }

    @Test fun refreshReconcilesWeakIdentityAcrossRepeatedRefreshesAndUnhideRestoresTarget() {
        val cat = sampleCatalog(version = 2, revision = 1L, routes = listOf(sampleRoute("r1", policy = serverPolicy("sub-a", "n1"))))
        cat.reconcilePolicy()
        val movedNode = xrayNode("n1", host = "different-server.example")
        val keptHidden = xrayNode("h1")
        fun runRefresh() = cat.refresh(
            "sub-a",
            fetchFeed = { obj("url" to "https://a.example/sub", "body" to "vless://moved", "headers" to JSONObject()) },
            importProfiles = { _, _, _ -> obj("profiles" to JSONArray(listOf(
                obj("name" to "Node n1", "format" to "xrayProfile", "config" to movedNode.getJSONObject("config")),
                obj("name" to "Node h1", "format" to "xrayProfile", "config" to keptHidden.getJSONObject("config")),
            ))) },
            validateRefused = { _, _, _ -> },
        )
        runRefresh()
        assertEquals("unavailable", cat.route("r1").getJSONObject("policy").objects("rules")[1].getJSONObject("target").getString("kind"))
        assertEquals("identityChanged", cat.route("r1").getJSONObject("policy").objects("rules")[1].getJSONObject("target").getString("reason"))
        assertEquals(1, PolicyRouting.summarizePolicyHealth(cat).pendingIdentityChanges)
        // Second refresh MUST still pass the original pending binding and NOT auto-approve!
        runRefresh()
        assertNotNull(cat.policyBindings.single().optJSONObject("pending"))
        assertEquals("identityChanged", cat.route("r1").getJSONObject("policy").objects("rules")[1].getJSONObject("target").getString("reason"))
        assertEquals(1, PolicyRouting.summarizePolicyHealth(cat).pendingIdentityChanges)

        // A rule kept for a hidden server is back with it.
        val hiding = sampleCatalog(version = 2, revision = 1L, routes = listOf(sampleRoute("r1", policy = serverPolicy("sub-a", "n2"))))
        hiding.reconcilePolicy()
        fun target() = hiding.route("r1").getJSONObject("policy").objects("rules")[1].getJSONObject("target")
        hiding.applyPolicyRemoval(setOf("sub-a" to "n2"), resolution = "repair")
        hiding.deleteNodes(listOf("n2"))
        assertEquals("missing", target().getString("reason"))
        hiding.reconcilePolicy()
        assertEquals("missing", target().getString("reason"))
        hiding.showNode("n2")
        hiding.reconcilePolicy()
        assertEquals("n2", target().getJSONObject("server").getString("nodeId"))
        assertEquals(0, PolicyRouting.summarizePolicyHealth(hiding).affectedCount)
    }

    // -----------------------------------------------------------------------
    // 8. Round 1 Pinning Regression Tests (Findings 1–14)
    // -----------------------------------------------------------------------

    @Test fun duplicatedProviderRoutePreservesProvenanceAcrossBackupV1V2ExportAndSourceDeletion() {
        val cat = sampleCatalog(
            version = 2, revision = 1L,
            sources = listOf(
                obj("id" to "sub-ok", "name" to "OK", "url" to "https://ok.example/sub", "status" to "ready",
                    "metadata" to obj("hideURL" to false), "nodes" to JSONArray(listOf(xrayNode("ok1")))),
                obj("id" to "sub-hide", "name" to "SecretSub", "url" to "https://secret.example/sub", "status" to "ready",
                    "metadata" to obj("hideURL" to true), "nodes" to JSONArray(listOf(xrayNode("sec1")))),
                obj("id" to "sub-unconf", "name" to "PendingSub", "url" to "https://pend.example/sub", "status" to "needsApproval",
                    "metadata" to obj("hideURL" to false), "nodes" to JSONArray(listOf(xrayNode("pen1")))),
            ),
            routes = listOf(
                sampleRoute("r-hide", name = "Provider Secret", provider = "sub-hide"),
                sampleRoute("r-unconf", name = "Provider Pending", provider = "sub-unconf"),
                sampleRoute("r-ok", name = "Provider OK", provider = "sub-ok"),
            ),
            assignments = obj("sub-ok" to "r-ok"),
            selected = "ok1",
        )
        // Duplicate restricted provider route AND chain-duplicate the duplicate!
        val dupHide1 = cat.duplicateRouting("r-hide")
        val dupHide2 = cat.duplicateRouting(dupHide1)
        val dupUnconf = cat.duplicateRouting("r-unconf")
        val dupOk = cat.duplicateRouting("r-ok")

        for (rid in listOf(dupHide1, dupHide2)) {
            assertEquals(listOf("sub-hide"), cat.route(rid).strings("derivedFromSubscriptionIds"))
            assertTrue(cat.route(rid).optBoolean("hideURL"))
            assertTrue(PolicyRouting.isRouteRestricted(cat, cat.route(rid)))
        }
        assertEquals(listOf("sub-unconf"), cat.route(dupUnconf).strings("derivedFromSubscriptionIds"))
        assertTrue(PolicyRouting.isRouteRestricted(cat, cat.route(dupUnconf)))
        assertEquals(listOf("sub-ok"), cat.route(dupOk).strings("derivedFromSubscriptionIds"))
        assertFalse(PolicyRouting.isRouteRestricted(cat, cat.route(dupOk)))

        // Backup v2 export MUST include derivedFromSubscriptionIds and hideURL on duplicated provider routes!
        val prepared = PolicyRouting.buildBackupV2Export(cat)
        val byId = prepared.exportDocument.objects("routes").associateBy { it.getString("id") }
        assertEquals(listOf("sub-hide"), byId.getValue(dupHide2).strings("derivedFromSubscriptionIds"))
        assertTrue(byId.getValue(dupHide2).optBoolean("hideURL"))
        assertEquals(listOf("sub-unconf"), byId.getValue(dupUnconf).strings("derivedFromSubscriptionIds"))
        assertEquals(listOf("sub-ok"), byId.getValue(dupOk).strings("derivedFromSubscriptionIds"))

        // V1 backup excludes ALL restricted/unconfirmed duplicates identically to v2.
        val v1BackupIds = cat.backup().document.objects("routes").map { it.getString("id") }.toSet()
        assertEquals(setOf("r-ok", dupOk), v1BackupIds)

        // Portable export MUST pass hideUrl = true & restrictedUrls (covering BOTH hideURL and unconfirmed sources)!
        var seenHideUrl: Boolean? = null
        var seenRestrictedUrls: List<String>? = null
        assertEquals(PolicyRouting.ERR_EXPORT_NOT_REPRESENTABLE, assertThrows(AppFailure::class.java) {
            cat.exportRouting(dupHide2) { op, req ->
                assertEquals("exportRoutingProfile", op)
                seenHideUrl = req.getBoolean("hideUrl")
                seenRestrictedUrls = req.strings("restrictedUrls")
                obj("policyVersion" to 1, "mode" to "preview", "status" to "notRepresentable",
                    "representable" to false, "refusalCode" to PolicyRouting.ERR_EXPORT_NOT_REPRESENTABLE)
            }
        }.code)
        assertEquals(true, seenHideUrl)
        assertEquals(setOf("https://secret.example/sub", "https://pend.example/sub"), seenRestrictedUrls!!.toSet())

        // Deleting a restricted source stamps hideURL=true permanently and removes the dangling subscriptionId.
        Repository.cleanDeletedSourceProvenance(cat.routes, "sub-hide", sourceRestricted = true)
        cat.data.put("subscriptions", JSONArray(cat.sources.filter { it.string("id") != "sub-hide" }))
        assertTrue(cat.route(dupHide2).optBoolean("hideURL"))
        assertFalse(cat.route(dupHide2).has("derivedFromSubscriptionIds"))
        assertTrue(PolicyRouting.isRouteRestricted(cat, cat.route(dupHide2)))

        // Deleting an eligible source cleans dangling derivedFromSubscriptionIds WITHOUT falsely marking hideURL.
        Repository.cleanDeletedSourceProvenance(cat.routes, "sub-ok", sourceRestricted = false)
        assertFalse(cat.route(dupOk).optBoolean("hideURL"))
        assertFalse(cat.route(dupOk).has("derivedFromSubscriptionIds"))
        assertFalse(PolicyRouting.isRouteRestricted(cat, cat.route(dupOk)))
    }

    @Test fun mixedJsonAndForgedCapabilityInputsCannotBypassF7ViaDecodeRoutingOnPasteOrEdit() {
        val cat = sampleCatalog(version = 1)
        val before = Catalog.canonical(cat.data)
        var decodeCalls = 0
        val mixedHappAndClient = """{"Name":"R","RouteOrder":"block-proxy-direct","outbounds":[{"protocol":"vless"}],"elarniGroups":[{"name":"Auto","type":"url-test","options":["n1"]}]}"""
        val forgedCapRouting = """{"Name":"R","RouteOrder":"block-proxy-direct","policyGroupImportVersion":1}"""
        val encodedMixedLink = "happ://routing/add/" + java.util.Base64.getEncoder().encodeToString(mixedHappAndClient.toByteArray(Charsets.UTF_8))

        // 1) Pasted mixed Happ+Xray JSON with automatic elarniGroups MUST skip decodeRouting and be refused by F7 with zero writes!
        val err1 = assertThrows(AppFailure::class.java) {
            cat.importText(
                mixedHappAndClient,
                normalize = { obj("kind" to "text", "text" to it) },
                decodeRouting = { decodeCalls++; obj("import" to obj("profile" to JSONObject(it))) },
                importProfiles = { t, u, h ->
                    PolicyRouting.importClientProfiles(t, u, h, invoke = { _, _ ->
                        PolicyRouting.decodeLibXray("importClientProfiles",
                            """{"success":false,"error":"invalid or unsupported elarniGroups: unsupported Clash group type"}""")
                    })
                },
            )
        }
        assertEquals(0, decodeCalls)
        assertTrue(PolicyRouting.isCapabilityRefusal(err1))
        assertEquals(before, Catalog.canonical(cat.data))

        // 2) Pasted routing link with base64-encoded mixed/elarniGroups JSON rejected BEFORE decodeRouting with zero writes!
        val err2 = assertThrows(AppFailure::class.java) {
            cat.importText(
                encodedMixedLink,
                normalize = { obj("kind" to "text", "text" to it) },
                decodeRouting = { decodeCalls++; obj("import" to obj("profile" to JSONObject())) },
            )
        }
        assertEquals(0, decodeCalls)
        assertTrue(PolicyRouting.isCapabilityRefusal(err2))
        assertEquals(before, Catalog.canonical(cat.data))

        // 3) Raw routing edit (`importRouting`) rejects forged policyGroupImportVersion and mixed outbounds/elarniGroups with zero writes!
        for (bad in listOf(mixedHappAndClient, forgedCapRouting, encodedMixedLink)) {
            val editErr = assertThrows(AppFailure::class.java) {
                cat.importRouting(bad, own = true, domain = { _, _ -> error("must reject before decodeRouting") })
            }
            assertTrue(PolicyRouting.isCapabilityRefusal(editErr))
        }
        assertEquals(before, Catalog.canonical(cat.data))
    }

    @Test fun realGoClashAndForgedCapabilityErrorsProduceZeroWritesAndNeverRecordRefreshFailure() {
        val realGoErrors = listOf(
            "unsupported Clash top-level field policyGroupImportVersion",
            "unsupported Clash top-level field proxy-providers",
            "unsupported Clash top-level field rule-providers",
            "unsupported Clash top-level field allowBuiltinProbeSubstitution",
            "unsupported Clash top-level field elarniPolicy",
            "unsupported Clash group type",
            "unsupported Clash group field",
            "invalid Clash group",
            "invalid Clash groups",
            "Clash automatic group can only include terminal client proxies",
            "clash_probe_url_consent_required: Clash group custom probe url requires explicit substitution consent",
            "invalid or unsupported elarniGroups: unsupported Clash group type",
            "unsupported policyGroupImportVersion: 2",
        )
        for (goErr in realGoErrors) {
            val cat = sampleCatalog(version = 1)
            val before = Catalog.canonical(cat.data)
            val failure = assertThrows(AppFailure::class.java) {
                cat.refresh(
                    "sub-a",
                    fetchFeed = { obj("url" to "https://a.example/sub", "body" to "proxies: []\npolicyGroupImportVersion: 1", "headers" to JSONObject()) },
                    importProfiles = { t, u, h ->
                        PolicyRouting.importClientProfiles(t, u, h, policyGroupImportVersion = 0, invoke = { _, _ ->
                            PolicyRouting.decodeLibXray("importClientProfiles", obj("success" to false, "error" to goErr).toString())
                        })
                    },
                )
            }
            assertTrue("Expected capability refusal for Go error: $goErr", PolicyRouting.isCapabilityRefusal(failure))
            assertFalse("Must NOT record refresh failure or failed new sub for Go error: $goErr",
                Repository.shouldRecordRefreshFailure(failure, failure.code))
            assertEquals("Zero mutations for Go error: $goErr", before, Catalog.canonical(cat.data))
        }
        // Even if Go rejects an earlier unrelated unknown field on a feed that also declares url-test proxy-groups, raw-input check catches it.
        val comboFeed = "custom-unknown: 1\nproxies:\n  - name: a\nproxy-groups:\n  - name: Auto\n    type: url-test\n    proxies: [a]"
        val comboErr = assertThrows(AppFailure::class.java) {
            PolicyRouting.importClientProfiles(comboFeed, policyGroupImportVersion = 0, invoke = { _, _ ->
                PolicyRouting.decodeLibXray("importClientProfiles", obj("success" to false, "error" to "unsupported Clash top-level field custom-unknown").toString())
            })
        }
        assertTrue(PolicyRouting.isCapabilityRefusal(comboErr))
        assertFalse(Repository.shouldRecordRefreshFailure(comboErr, comboErr.code))
        // Ordinary network error still records refresh failure normally.
        assertTrue(Repository.shouldRecordRefreshFailure(AppFailure("fetch_failed"), "fetch_failed"))
    }

    @Test fun v1BackupUsesSameUnifiedEligibilityAsV2IncludingUnconfirmedAndHiddenNodeHideUrl() {
        val hiddenRestrictedNode = xrayNode("h-sec").put("hideURL", true)
        val v1 = sampleCatalog(
            version = 1,
            sources = listOf(
                obj("id" to "sub-ok", "name" to "Eligible", "url" to "https://ok.example/sub", "status" to "ready",
                    "metadata" to obj("hideURL" to false), "nodes" to JSONArray(listOf(xrayNode("ok1")))),
                obj("id" to "sub-unconf", "name" to "NeedsApproval", "url" to "https://pend.example/sub", "status" to "needsApproval",
                    "metadata" to obj("hideURL" to false), "nodes" to JSONArray(listOf(xrayNode("p1")))),
                obj("id" to "sub-hidden-hideurl", "name" to "HiddenNodeRestricted", "url" to "https://hid.example/sub", "status" to "ready",
                    "metadata" to obj("hideURL" to false), "nodes" to JSONArray(listOf(xrayNode("vis1"))),
                    "hiddenNodes" to JSONArray(listOf(hiddenRestrictedNode))),
            ),
            routes = listOf(sampleRoute("r-ok", provider = "sub-ok"), sampleRoute("r-unconf", provider = "sub-unconf")),
            assignments = obj("sub-ok" to "r-ok", "sub-unconf" to "r-unconf"),
            selected = "ok1",
        )
        assertFalse(v1.needsBackupV2())
        val v1Backup = v1.backup()
        assertEquals(listOf("sub-ok"), v1Backup.document.objects("subscriptions").map { it.getString("id") })
        assertEquals(listOf("r-ok"), v1Backup.document.objects("routes").map { it.getString("id") })
        assertEquals(
            listOf("NeedsApproval" to "unconfirmed", "HiddenNodeRestricted" to "sharing_disabled"),
            v1Backup.excluded.map { it.getString("name") to it.getString("reason") },
        )
        // Verify exact parity with v2 eligibility!
        val v2Prepared = PolicyRouting.buildBackupV2Export(v1)
        assertEquals(
            v1Backup.excluded.map { it.getString("name") to it.getString("reason") },
            v2Prepared.excludedUi.map { it.getString("name") to it.getString("reason") },
        )
    }

    @Test fun routingExportStripsNullOptionalFieldsMatchingRustContractAndMapsPreviewErrors() {
        val routeWithNulls = sampleRoute("r1").apply {
            getJSONObject("profile")
                .put("Name", JSONObject.NULL)
                .put("LastUpdated", JSONObject.NULL)
                .put("ManagedSources", JSONArray(listOf(obj("id" to "m1", "url" to "https://list.example/a.txt",
                    "destination" to "block", "matchMode" to "exact", "optionalNull" to JSONObject.NULL))))
                .put("DnsLookups", obj("Version" to 1, "Resolvers" to JSONArray(), "ExtraNull" to JSONObject.NULL))
        }
        val cat = sampleCatalog(version = 1, routes = listOf(routeWithNulls))
        fun assertNoNulls(value: Any?) {
            when (value) {
                is JSONObject -> value.keys().forEach { k ->
                    if (value.isNull(k)) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
                    assertNoNulls(value.get(k))
                }
                is JSONArray -> for (i in 0 until value.length()) {
                    if (value.isNull(i)) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
                    assertNoNulls(value.get(i))
                }
            }
        }
        val exported = cat.exportRouting("r1") { op, req ->
            assertEquals("exportRoutingProfile", op)
            // Enforce real Rust routing_export.rs:311, 350, 360: ANY explicit null throws policy_invalid!
            assertNoNulls(req.getJSONObject("profile"))
            if (req.getString("mode") == "preview") obj("policyVersion" to 1, "mode" to "preview", "status" to "preview", "representable" to true)
            else obj("policyVersion" to 1, "mode" to "export", "status" to "exported", "representable" to true,
                "exported" to obj("format" to "json", "content" to """{"RouteOrder":"block-proxy-direct"}"""))
        }
        assertEquals("exported", exported.getString("status"))

        // A profile of a subscription that hides its address cannot leave, and the library says so.
        val hidden = sampleCatalog(routes = listOf(sampleRoute("r1").put("hideURL", true)))
        assertEquals("notRepresentable", hidden.exportRouting("r1", mode = "preview").getString("status"))
        assertEquals(PolicyRouting.ERR_EXPORT_NOT_REPRESENTABLE,
            assertThrows(AppFailure::class.java) { hidden.exportRouting("r1", mode = "export") }.code)
    }

    @Test fun managedTargetChangesRebuildLegacyRouteModelAcrossAllWritePaths() {
        val m1 = obj("id" to "m1", "url" to "https://lists.example/a.txt", "destination" to "direct", "matchMode" to "exact")
        val route = sampleRoute("r1", managed = listOf(m1), lists = obj("m1" to JSONArray(listOf("full:a.example")))).apply {
            put("routeModel", obj("rules" to JSONArray(listOf(obj("action" to "direct", "domains" to JSONArray(listOf("full:a.example")))))))
        }
        val cat = sampleCatalog(version = 2, revision = 1L, routes = listOf(route))
        // 1) Binding previously `direct` managed list to a server MUST set destination=block AND rebuild routeModel!
        val boundPolicy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "managed", "sourceId" to "m1", "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-a", "nodeId" to "n1"))),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))
        cat.updateRoutingPolicy("r1", boundPolicy)
        assertEquals("block", cat.route("r1").getJSONObject("profile").objects("ManagedSources")[0].getString("destination"))
        assertEquals("block", cat.route("r1").getJSONObject("routeModel").objects("rules").single().getString("action"))

        // 2) Raw edit with destination="direct" on a policy-bound managed list MUST sync BEFORE mergeManagedRouting!
        val rawEdit = storedProfile("Name" to "Route r1", "RouteOrder" to "block-proxy-direct", "ManagedSources" to JSONArray(listOf(m1.copy())))
        cat.importRouting(rawEdit.toString(), update = "r1", own = true)
        assertEquals("block", cat.route("r1").getJSONObject("profile").objects("ManagedSources")[0].getString("destination"))
        assertEquals("block", cat.route("r1").getJSONObject("routeModel").objects("rules").single().getString("action"))

        // 3) Switching the managed target back to `direct` MUST rebuild routeModel to `direct`!
        val directPolicy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "managed", "sourceId" to "m1", "target" to obj("kind" to "direct")),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))
        cat.updateRoutingPolicy("r1", directPolicy)
        assertEquals("direct", cat.route("r1").getJSONObject("routeModel").objects("rules").single().getString("action"))
    }

    @Test fun explicitlyRemovedGroupMembersArePrunedAndNeverResurrectedOnNextReconcile() {
        val cat = sampleCatalog(version = 2, revision = 1L)
        cat.upsertPolicyGroup(selectGroup("g1", listOf(Triple("m1", "sub-a", "n1"), Triple("m2", "sub-b", "b1")), "m1"))
        cat.updateRoutingPolicy("r1", groupPolicy("g1"))
        assertEquals(setOf("m1", "m2"), cat.policyBindings.map { it.getJSONObject("locator").getString("memberId") }.toSet())

        // User intentionally removes m1 -> m1's tracked binding MUST be pruned!
        cat.upsertPolicyGroup(selectGroup("g1", listOf(Triple("m2", "sub-b", "b1")), "m2"))
        assertEquals(listOf("m2"), cat.policyBindings.map { it.getJSONObject("locator").getString("memberId") })

        // Nothing is left that could bring m1 back.
        cat.reconcilePolicy()
        assertEquals(listOf("m2"), cat.policyGroup("g1").objects("members").map { it.getString("id") })
    }

    @Test fun policyAdmissionAndBackupV2RestoreEnforceAndroidActivationBudgetsAndPreview() {
        val nodes25 = (1..25).map { xrayNode("n$it") }
        val bigCat = sampleCatalog(
            version = 2, revision = 1L,
            sources = listOf(obj("id" to "sub-big", "name" to "Big", "status" to "ready",
                "metadata" to obj("hideURL" to false), "nodes" to JSONArray(nodes25))),
            routes = listOf(sampleRoute("r1")),
            assignments = obj("sub-big" to "r1"),
            selected = "n1",
        )
        // 1) updateRoutingPolicy with 25 unique servers exceeds Android 24-server cap -> refused with zero catalog mutation!
        val over25Rules = JSONArray().apply {
            put(obj("kind" to "builtin", "action" to "block"))
            for (i in 1..25) {
                put(obj("kind" to "custom", "id" to "c$i", "domains" to JSONArray(listOf("s$i.example")),
                    "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-big", "nodeId" to "n$i"))))
            }
            put(obj("kind" to "builtin", "action" to "proxy"))
            put(obj("kind" to "builtin", "action" to "direct"))
        }
        val beforeBig = Catalog.canonical(bigCat.data)
        assertEquals(PolicyRouting.ERR_BUDGET_EXCEEDED, assertThrows(AppFailure::class.java) {
            bigCat.updateRoutingPolicy("r1", obj("version" to 1, "rules" to over25Rules))
        }.code)
        assertEquals("Rejected over-budget policy write leaves catalog untouched", beforeBig, Catalog.canonical(bigCat.data))

        // 2) upsertPolicyGroup growing a referenced group to 13 members (>12 Android cap) -> refused with zero mutation!
        val g12 = selectGroup("g12", (1..12).map { Triple("m$it", "sub-big", "n$it") }, "m1")
        bigCat.upsertPolicyGroup(g12)
        bigCat.updateRoutingPolicy("r1", groupPolicy("g12"))
        val beforeGrow = Catalog.canonical(bigCat.data)
        val g13 = selectGroup("g12", (1..13).map { Triple("m$it", "sub-big", "n$it") }, "m1")
        assertEquals(PolicyRouting.ERR_BUDGET_EXCEEDED, assertThrows(AppFailure::class.java) {
            bigCat.upsertPolicyGroup(g13)
        }.code)
        assertEquals(beforeGrow, Catalog.canonical(bigCat.data))

        // 3) restoreBackupV2 refuses over-budget restored route BEFORE publication, and preview=true reports oversized + repair!
        val overBudgetRemapped = obj(
            "version" to 2,
            "subscriptions" to JSONArray(listOf(obj("id" to "sub-big", "name" to "Big", "nodes" to JSONArray(nodes25)))),
            "routes" to JSONArray(listOf(obj("id" to "r1", "profile" to storedProfile("Name" to "Big", "RouteOrder" to "block-proxy-direct"),
                "enabled" to true, "edited" to true, "policy" to obj("version" to 1, "rules" to over25Rules)))),
            "assignments" to obj("sub-big" to "r1"),
            "selectedNodeId" to "n1",
            "policyGroups" to JSONArray(),
        )
        val restoreTarget = sampleCatalog(version = 1)
        assertEquals(PolicyRouting.ERR_BUDGET_EXCEEDED, assertThrows(AppFailure::class.java) {
            restoreTarget.copy().restoreBackupV2(overBudgetRemapped, preview = false)
        }.code)
        val preview = restoreTarget.copy().restoreBackupV2(
            overBudgetRemapped,
            repair = obj("unavailableTargets" to 2, "blockedManualGroups" to 1, "emptyGroups" to 0),
            preview = true,
        )
        assertFalse(preview.getJSONObject("budget").getBoolean("admitted"))
        assertEquals(PolicyRouting.ERR_BUDGET_EXCEEDED, preview.getJSONObject("budget").getString("code"))
        assertEquals(1, preview.getJSONObject("budget").objects("oversizedRoutes").size)
        assertEquals(2, preview.getJSONObject("repair").getInt("unavailableTargets"))
    }

    @Test fun domainAndIpMatcherValidationMatchesRustClosedContract() {
        val rejectedDomains = listOf(
            "https://example.com", "http://example.com/a", "example.com/path", "foo\\bar",
            "geoip:us", "ext-ip:geoip.dat:us", "domain:", "domain:...", "full:", "keyword:",
            "regexp:", "regexp:[unclosed", "regexp:(?=lookahead)", "regexp:a{2,1}", "regexp:a{1001}",
            "regexp:[\uD83D\uDE00-\uFF3A]", "dotless:a.b", "!dotless:a.b", "!dotless:(unclosed",
            "geosite:", "geosite:@cn", "ext:../evil.dat:ads", "bad host",
        )
        for (d in rejectedDomains) assertFalse("Domain must be rejected: $d", PolicyRouting.validMatcher(d, isIp = false))

        val acceptedDomains = listOf(
            "example.com", "domain:example.com", "full:sub.example.com", "keyword:video",
            "regexp:^foo\\.bar$", "regexp:[\\x{1F600}-\uD83D\uDE00]", "dotless:localhost", "!dotless:localhost",
            "geosite:netflix", "geosite:google@cn", "ext:custom.dat:ads", "!geosite:cn",
        )
        for (d in acceptedDomains) assertTrue("Domain must be accepted: $d", PolicyRouting.validMatcher(d, isIp = false))

        val rejectedIps = listOf(
            "1.2.3.4/+24", "1.2.3.4/33", "127.1", "01.2.3.4", "not-an-ip", "geosite:cn", "2001:db8::/129",
            "::ffff:192.000.2.1/32", "::ffff:192.0.2.1/33", "00001::1", "1:2:3:4:5:6:7::8", "192.0.2.1::",
        )
        for (ip in rejectedIps) assertFalse("IP must be rejected: $ip", PolicyRouting.validMatcher(ip, isIp = true))

        val acceptedIps = listOf(
            "192.0.2.0/24", "10.0.0.1", "2001:db8::/32", "::ffff:192.0.2.1/32", "::ffff:c000:0201/32",
            "1:2:3:4:5:6:7::", "geoip:private", "!geoip:cn", "ext-ip:geoip.dat:us",
        )
        for (ip in acceptedIps) assertTrue("IP must be accepted: $ip", PolicyRouting.validMatcher(ip, isIp = true))
    }

    @Test fun aGroupThatLosesItsLastServerStaysBlockedUntilItGetsOneAgain() {
        val cat = sampleCatalog(version = 2, revision = 1L, routes = listOf(sampleRoute("r1", policy = groupPolicy("g1"))),
            policyGroups = listOf(selectGroup("g1", listOf(Triple("m1", "sub-a", "n1")))))
        cat.applyPolicyRemoval(setOf("sub-a" to "n1"), resolution = "repair")
        fun blockedReason() = cat.policyGroup("g1").string("blockedReason")
        assertEquals("missing", blockedReason())
        PolicyRouting.validateCatalogV2(cat)

        // It stays when the last rule that names it is gone too.
        cat.resetRouting("r1")
        assertEquals("missing", blockedReason())
        PolicyRouting.validateCatalogV2(cat)

        cat.upsertPolicyGroup(selectGroup("g1", listOf(Triple("m2", "sub-a", "n2"))))
        assertEquals("", blockedReason())
        cat.deletePolicyGroup("g1")
        assertTrue(cat.policyGroups.isEmpty() && cat.policyBindings.isEmpty())
        PolicyRouting.validateCatalogV2(cat)
    }

    @Test fun mixedQueryLinksBareBase64AndUnicodeEscapedKeysCannotBypassF7() {
        val cat = sampleCatalog(version = 1)
        val before = Catalog.canonical(cat.data)
        val mixedJson = """{"Name":"R","RouteOrder":"block-proxy-direct","outbounds":[{"protocol":"vless"}],"elarniGroups":[{"name":"Auto","type":"url-test","options":["n1"]}]}"""
        val escapedGroupsJson = """{"Name":"R","RouteOrder":"block-proxy-direct","\u0065larniGroups":[{"name":"Auto","type":"url-test","options":["n1"]}]}"""
        val longSEscapedJson = """{"Name":"R","RouteOrder":"block-proxy-direct","elarniGroup\u017f":[{"name":"Auto","type":"url-test","options":["n1"]}]}"""
        val escapedForgedJson = """{"Name":"R","RouteOrder":"block-proxy-direct","\u0070olicyGroupImportVersion":1}"""

        val b64Std = java.util.Base64.getEncoder().encodeToString(mixedJson.toByteArray(Charsets.UTF_8))
        val b64Pct = b64Std.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
        val b64UrlNoPad = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(escapedGroupsJson.toByteArray(Charsets.UTF_8))

        val routingLinks = listOf(
            "elarni://routing/add?data=$b64Pct",
            "happ://routing/onadd?data=$b64Std",
            "incy://routing/onadd/$b64UrlNoPad",
            "://routing/add/$b64UrlNoPad",
            "://routing/onadd?data=$b64Pct",
        )
        for (link in routingLinks) {
            assertTrue("Must recognize routing link: $link", PolicyRouting.isRoutingLink(link))
            var decodeCalls = 0
            val err = assertThrows(AppFailure::class.java) {
                cat.importText(link, normalize = { obj("kind" to "text", "text" to it) },
                    decodeRouting = { decodeCalls++; error("must not reach decodeRouting") })
            }
            assertEquals(0, decodeCalls)
            assertTrue("Must classify as capability refusal: $link", PolicyRouting.isCapabilityRefusal(err))
            val editErr = assertThrows(AppFailure::class.java) {
                cat.importRouting(link, own = true, domain = { _, _ -> error("must reject before decodeRouting") })
            }
            assertTrue(PolicyRouting.isCapabilityRefusal(editErr))
        }

        // Bare Base64 & Unicode-escaped mixed JSON must trigger looksLikeClientProfileJson & rejectUntrustedRoutingInput!
        val bareAndEscaped = listOf(b64Std, b64UrlNoPad, escapedGroupsJson, longSEscapedJson, escapedForgedJson)
        for (payload in bareAndEscaped) {
            assertTrue("Must flag as client/untrusted JSON: $payload", PolicyRouting.looksLikeClientProfileJson(payload))
            assertTrue("rawInputHasDisabledClashOrForgedCap must detect: $payload",
                PolicyRouting.rawInputHasDisabledClashOrForgedCap(payload, policyGroupImportVersion = 0))
            val editErr = assertThrows(AppFailure::class.java) {
                cat.importRouting(payload, own = true, domain = { _, _ -> error("must reject before decodeRouting") })
            }
            assertTrue(PolicyRouting.isCapabilityRefusal(editErr))
        }

        // Clean bare Base64 Happ routing JSON (no outbounds/elarniGroups/forged keys) is STILL accepted normally.
        val cleanB64 = java.util.Base64.getEncoder().encodeToString("""{"Name":"Clean","RouteOrder":"block-proxy-direct"}""".toByteArray(Charsets.UTF_8))
        assertFalse(PolicyRouting.looksLikeClientProfileJson(cleanB64))
        PolicyRouting.rejectUntrustedRoutingInput(cleanB64)
        assertEquals(before, Catalog.canonical(cat.data))
    }

    @Test fun duplicateRoutingPreservesVerifiedManagedListsAndRebuildsRouteModel() {
        val m1 = obj("id" to "m1", "url" to "https://lists.example/a.txt", "destination" to "direct", "matchMode" to "exact")
        val lists = obj("m1" to JSONArray(listOf("full:a.example")))
        val rev = obj("m1" to obj("digest" to PolicyRouting.managedListDigest(JSONArray(listOf("full:a.example"))),
            "count" to 1, "url" to "https://lists.example/a.txt", "matchMode" to "exact", "status" to "ready", "updatedAt" to 100.0))
        val boundPolicy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "managed", "sourceId" to "m1", "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-a", "nodeId" to "n1"))),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))
        // A list with a server of its own is stored as "block" for an app version that knows no policies.
        val rPolicy = sampleRoute("r-pol", managed = listOf(m1.copy().put("destination", "block")), lists = lists, policy = boundPolicy).apply {
            put("listRevisions", rev.copy())
        }
        val rPlain = sampleRoute("r-plain", managed = listOf(m1.copy()), lists = lists.copy()).apply {
            put("listRevisions", rev.copy())
        }
        val cat = sampleCatalog(version = 2, revision = 1L, routes = listOf(rPolicy, rPlain))

        val dupPolId = cat.duplicateRouting("r-pol")
        val dupPol = cat.route(dupPolId)
        assertEquals(listOf("full:a.example"), dupPol.mapObject("lists").strings("m1"))
        assertEquals("ready", dupPol.mapObject("listRevisions").mapObject("m1").string("status"))
        assertEquals("block", dupPol.getJSONObject("profile").objects("ManagedSources").single().string("destination"))
        assertEquals("block", dupPol.getJSONObject("routeModel").objects("rules").single().string("action"))
        assertEquals(listOf("full:a.example"), dupPol.getJSONObject("routeModel").objects("rules").single().strings("domains"))

        val dupPlainId = cat.duplicateRouting("r-plain")
        val dupPlain = cat.route(dupPlainId)
        assertEquals(listOf("full:a.example"), dupPlain.mapObject("lists").strings("m1"))
        assertEquals("direct", dupPlain.getJSONObject("routeModel").objects("rules").single().string("action"))
    }

    @Test fun renamingGroupDuringTemporaryDisappearancePreservesAbsentMemberRepairBinding() {
        val nodes = listOf(xrayNode("n1"), xrayNode("n2"), xrayNode("n3"))
        val cat = sampleCatalog(
            version = 2, revision = 1L,
            sources = listOf(obj("id" to "sub-a", "name" to "A", "status" to "ready",
                "metadata" to obj("hideURL" to false), "nodes" to JSONArray(nodes))),
            routes = listOf(sampleRoute("r1")),
            assignments = obj("sub-a" to "r1"),
            selected = "n1",
        )
        cat.upsertPolicyGroup(selectGroup("g1", listOf(Triple("m1", "sub-a", "n1"), Triple("m2", "sub-a", "n2"), Triple("m3", "sub-a", "n3")), "m1"))
        cat.updateRoutingPolicy("r1", groupPolicy("g1"))
        val allThreeBindings = cat.policyBindings.map { it.copy() }
        assertEquals(setOf("m1", "m2", "m3"), allThreeBindings.map { it.getJSONObject("locator").getString("memberId") }.toSet())

        // Simulate temporary disappearance of n3 after refresh: g1 has [m1, m2], while m3's repair binding remains stored.
        cat.source("sub-a").put("nodes", JSONArray(nodes.take(2)))
        cat.data.put("policyGroups", JSONArray(listOf(selectGroup("g1", listOf(Triple("m1", "sub-a", "n1"), Triple("m2", "sub-a", "n2")), "m1"))))
        cat.data.put("policyBindings", JSONArray(allThreeBindings))

        // Renaming g1 while n3 is temporarily gone MUST preserve m3's absent repair binding!
        val renamed = selectGroup("g1", listOf(Triple("m1", "sub-a", "n1"), Triple("m2", "sub-a", "n2")), "m1").put("name", "Renamed Group")
        cat.upsertPolicyGroup(renamed)
        assertEquals(setOf("m1", "m2", "m3"), cat.policyBindings.map { it.getJSONObject("locator").getString("memberId") }.toSet())

        // Explicitly removing m2 MUST prune ONLY m2, leaving m3's absent repair binding intact!
        val withoutM2 = selectGroup("g1", listOf(Triple("m1", "sub-a", "n1")), "m1").put("name", "Renamed Group")
        cat.upsertPolicyGroup(withoutM2)
        assertEquals(setOf("m1", "m3"), cat.policyBindings.map { it.getJSONObject("locator").getString("memberId") }.toSet())

        // Replacing a deleted server with an EXISTING group member drops the duplicate member AND prunes its stale binding,
        // while still preserving an unrelated absent repair binding (m4)!
        val nodes4 = listOf(xrayNode("n1"), xrayNode("n2"), xrayNode("n3"), xrayNode("n4"))
        val catReplace = sampleCatalog(
            version = 2, revision = 1L,
            sources = listOf(obj("id" to "sub-a", "name" to "A", "status" to "ready",
                "metadata" to obj("hideURL" to false), "nodes" to JSONArray(nodes4))),
            routes = listOf(sampleRoute("r1")),
            assignments = obj("sub-a" to "r1"),
            selected = "n2",
        )
        catReplace.upsertPolicyGroup(
            selectGroup("g1", listOf(Triple("m1", "sub-a", "n1"), Triple("m2", "sub-a", "n2"), Triple("m3", "sub-a", "n3"), Triple("m4", "sub-a", "n4")), "m2"),
        )
        catReplace.updateRoutingPolicy("r1", groupPolicy("g1"))
        val fourBindings = catReplace.policyBindings.map { it.copy() }
        // Simulate m4 temporarily missing (absent from members, repair binding kept).
        catReplace.source("sub-a").put("nodes", JSONArray(nodes4.take(3)))
        catReplace.data.put("policyGroups", JSONArray(listOf(selectGroup("g1", listOf(Triple("m1", "sub-a", "n1"), Triple("m2", "sub-a", "n2"), Triple("m3", "sub-a", "n3")), "m2"))))
        catReplace.data.put("policyBindings", JSONArray(fourBindings))

        // Delete n1 and replace with existing member n2 -> m1 adopts n2, duplicate m2 is dropped AND its binding pruned,
        // selectedMemberId migrates cleanly from dropped m2 to m1, and unrelated m4 repair binding stays intact!
        catReplace.applyPolicyRemoval(
            removedServers = setOf("sub-a" to "n1"),
            resolution = "replace",
            replacement = obj("subscriptionId" to "sub-a", "nodeId" to "n2"),
        )
        val afterGroup = catReplace.policyGroup("g1")
        assertEquals(listOf("m1", "m3"), afterGroup.objects("members").map { it.getString("id") })
        assertEquals("m1", afterGroup.getString("selectedMemberId"))
        assertEquals(setOf("m1", "m3", "m4"), catReplace.policyBindings.map { it.getJSONObject("locator").getString("memberId") }.toSet())
        PolicyRouting.validateCatalogV2(catReplace)
    }

    @Test fun budgetAdmissionExcludesVerifiedEmptyManagedListAndEmitsValidRouteModelV2() {
        val nodes25 = (1..25).map { xrayNode("n$it") }
        val emptySrc = obj("id" to "m-empty", "url" to "https://lists.example/empty.txt", "destination" to "block", "matchMode" to "exact")
        val route = sampleRoute("r1", managed = listOf(emptySrc), lists = obj("m-empty" to JSONArray())).apply {
            getJSONObject("profile").put("DnsHosts", obj("example.test" to "192.0.2.1"))
        }
        val cat = sampleCatalog(
            version = 2, revision = 1L,
            sources = listOf(obj("id" to "sub-big", "name" to "Big", "status" to "ready",
                "metadata" to obj("hideURL" to false), "nodes" to JSONArray(nodes25))),
            routes = listOf(route),
            assignments = obj("sub-big" to "r1"),
            selected = "n1",
        )
        // 24 custom server targets + 1 managed target pointing to 25th server backed by verified empty list -> 24 reachable -> ADMITTED!
        val rules = JSONArray().apply {
            put(obj("kind" to "builtin", "action" to "block"))
            for (i in 1..24) {
                put(obj("kind" to "custom", "id" to "c$i", "domains" to JSONArray(listOf("s$i.example")),
                    "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-big", "nodeId" to "n$i"))))
            }
            put(obj("kind" to "managed", "sourceId" to "m-empty",
                "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-big", "nodeId" to "n25"))))
            put(obj("kind" to "builtin", "action" to "proxy"))
            put(obj("kind" to "builtin", "action" to "direct"))
        }
        val policy = obj("version" to 1, "rules" to rules)
        cat.updateRoutingPolicy("r1", policy)

        val plan = PolicyRouting.policyPlan(cat, listOf(cat.route("r1")))
        assertEquals(24, plan.objects("servers").size)
        val routesV2 = plan.objects("routes").single().getJSONObject("routesV2")
        assertTrue(routesV2.has("staticHosts"))
        assertFalse(routesV2.has("dnsHosts"))

        // When the same managed source is MISSING (unfetched), it is conservatively counted -> 25 servers -> REJECTED!
        val missingCat = cat.copy()
        missingCat.route("r1").put("lists", JSONObject())
        val rejected = PolicyRouting.oversizedPolicies(missingCat).single()
        assertEquals("r1", rejected.getString("routeId"))
        assertEquals("""{"actual":25,"allowed":24,"dimension":"additionalUniquePolicyServers"}""", Catalog.canonical(rejected.getJSONObject("rejected")))
        assertEquals(PolicyRouting.ERR_BUDGET_EXCEEDED, assertThrows(AppFailure::class.java) { PolicyRouting.enforcePolicyBudget(missingCat, setOf("r1")) }.code)
    }
}
