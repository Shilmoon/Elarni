package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class PolicyRoutingTest {
    private val installId = "a".repeat(64)

    private fun xrayNode(id: String, host: String = "$id.example", chained: Boolean = false, groups: JSONArray? = null): JSONObject {
        val outbound = obj("protocol" to "vless", "settings" to obj("address" to host, "port" to 443))
        if (chained) outbound.put("streamSettings", obj("sockopt" to obj("dialerProxy" to "hop")))
        val cfg = obj("outbounds" to JSONArray(listOf(outbound)))
        if (groups != null) cfg.put("elarniGroups", groups)
        return obj("id" to id, "name" to "Node $id", "format" to "xrayProfile", "config" to cfg, "configurationRevision" to "rev-$id")
    }

    private fun sampleRoute(id: String, name: String = "Route $id", enabled: Boolean = true, provider: String? = null,
        policy: JSONObject? = null, managed: List<JSONObject> = emptyList(), lists: JSONObject = JSONObject()): JSONObject {
        val profile = obj("Name" to name, "RouteOrder" to "block-proxy-direct", "ManagedSources" to JSONArray(managed))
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
    })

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
        val resolved = PolicyRouting.resolveRoutingPolicy(v1, v1.route("r1"))
        assertEquals(2, resolved.routeModelV2.getInt("version"))
        assertEquals("android", resolved.policyRouting.getString("budgetClass"))
        assertEquals(listOf("sub-a" to "n1", "sub-b" to "b1"), resolved.serverSlots)
        assertEquals(listOf("g-media"), resolved.groupSlots)
        assertTrue(resolved.dependencyDigest.matches(Regex("^[a-f0-9]{64}$")))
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
        // Nested groupId member rejected as cycle.
        val nested = obj("id" to "g-nest", "name" to "Nest", "strategy" to "fallback",
            "members" to JSONArray(listOf(obj("id" to "m1", "groupId" to "g-other"))))
        assertEquals(PolicyRouting.ERR_GROUP_CYCLE, assertThrows(AppFailure::class.java) {
            cat.upsertPolicyGroup(nested)
        }.code)
        // Server containing elarniGroups cycle rejected as policy_group_cycle.
        val cyclicGroups = JSONArray(listOf(
            obj("name" to "g1", "type" to "select", "options" to JSONArray(listOf("g2")), "selected" to "g2"),
            obj("name" to "g2", "type" to "select", "options" to JSONArray(listOf("g1")), "selected" to "g1"),
        ))
        cat.source("sub-b").getJSONArray("nodes").put(xrayNode("cyc1", groups = cyclicGroups))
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
        // Unreferenced empty group rejected even in TRUSTED_REPAIR.
        val orphanEmpty = cat.copy().apply {
            data.put("policyGroups", JSONArray(listOf(obj("id" to "g-orphan", "name" to "Orphan",
                "strategy" to "fallback", "members" to JSONArray(), "blockedReason" to "missing"))))
        }
        assertEquals("storage_corrupt", assertThrows(AppFailure::class.java) { PolicyRouting.validateCatalogV2(orphanEmpty) }.code)
    }

    // -----------------------------------------------------------------------
    // 2. Normalized Backup v1/v2 sealing & restore (NEVER raw JSON)
    // -----------------------------------------------------------------------

    @Test fun backupV1AndV2AlwaysSealAndRestoreNormalizedValidatedDtoNeverRawJson() {
        // V1: catalog without policy state seals v1 normalized DTO (never raw document).
        val v1 = sampleCatalog(version = 1)
        var sealedV1Input: JSONObject? = null
        val v1Sealed = PolicyRouting.sealBackup(v1, "secret", invoke = { method, payload ->
            when (method) {
                "validateCatalogBackup" -> obj("catalog" to payload.getJSONObject("catalog").copy().put("normalizedMarker", "v1-normalized"))
                "sealCatalogBackup" -> { sealedV1Input = payload.getJSONObject("catalog"); obj("text" to "ELARNI-V1-BLOB") }
                else -> error("unexpected $method")
            }
        })
        assertEquals(1, v1Sealed.getInt("version"))
        assertEquals("v1-normalized", sealedV1Input!!.string("normalizedMarker"))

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
                assertEquals(0, payload.getInt("policyGroupImportVersion"))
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
                assertEquals("sealCatalogBackupV2", method)
                assertEquals(0, payload.getInt("policyGroupImportVersion"))
                sealedV2Input = payload.getJSONObject("catalog")
                obj("version" to 2, "text" to "ELARNI-V2-BLOB", "excluded" to obj("totalExcludedSources" to 2))
            },
        )
        assertEquals(2, v2Sealed.getInt("version"))
        assertEquals(listOf("Hidden URL" to "sharing_disabled", "Unconfirmed" to "unconfirmed"),
            v2Sealed.objects("excluded").map { it.getString("name") to it.getString("reason") })
        // Pre-sanitization doc had 3 subs; Go sealCatalogBackupV2 MUST receive ONLY Rust's normalized sanitized DTO (1 sub).
        assertEquals(3, sanitizeExportInput!!.objects("subscriptions").size)
        assertEquals(1, sealedV2Input!!.objects("subscriptions").size)
        assertEquals("sub-ok", sealedV2Input.objects("subscriptions")[0].getString("id"))

        // Restore v2: ALWAYS consumes normalized remapped DTO from validateCatalogBackupV2(remapIds = true).
        val remappedDto = obj(
            "version" to 2,
            "subscriptions" to JSONArray(listOf(obj("id" to "fresh-sub-1", "name" to "OK", "url" to "https://ok.example/sub",
                "nodes" to JSONArray(listOf(xrayNode("fresh-ok1"))),
                "hiddenNodes" to JSONArray(listOf(xrayNode("fresh-hid1")))))),
            "routes" to JSONArray(listOf(obj("id" to "fresh-r1", "profile" to obj("Name" to "Route r1", "RouteOrder" to "block-proxy-direct"),
                "enabled" to true, "edited" to true, "policy" to serverPolicy("fresh-sub-1", "fresh-ok1")))),
            "assignments" to obj("fresh-sub-1" to "fresh-r1"),
            "selectedNodeId" to "fresh-ok1",
            "policyGroups" to JSONArray(),
        )
        val opened = PolicyRouting.openBackupForRestore(
            "ELARNI-V2-BLOB", "secret",
            invoke = { method, payload ->
                assertEquals("openCatalogBackupV2", method)
                assertFalse("Must NOT ask Go openCatalogBackupV2 to remapIds (fails on v1)", payload.has("remapIds"))
                // Raw Go opened DTO contains original pre-remap IDs + extra raw marker.
                obj("version" to 2, "catalog" to obj("version" to 2, "rawMarker" to "MUST_NOT_USE", "subscriptions" to JSONArray()))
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
        val summary = targetCatalog.restoreBackupV2(opened.normalizedCatalog, opened.remap, opened.repair, domain = { op, payload ->
            when (op) {
                "decodeRouting" -> obj("import" to obj("profile" to JSONObject(payload.getString("content"))))
                "mergeManagedRouting" -> obj("routeModel" to obj("rules" to JSONArray()))
                "catalogIdentity" -> obj("identity" to payload.toString())
                else -> error("unexpected $op")
            }
        })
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
            "pending" to obj("candidate" to obj("subscriptionId" to "sub-a", "nodeId" to "n1"),
                "candidateIdentityDigest" to "c".repeat(64), "reason" to "weakMatch"),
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
            cat.deletePolicyGroup("g1") { _, _ -> obj("policyVersion" to 1, "requiresResolution" to true, "affectedProfiles" to JSONArray(listOf(obj("profileId" to "r-off")))) }
        }.code)

        // Removing referenced server without explicit resolution throws policy_reference_missing.
        val delMut = listOf(obj("kind" to "hideServer", "server" to obj("subscriptionId" to "sub-a", "nodeId" to "n1")))
        assertEquals(PolicyRouting.ERR_REFERENCE_MISSING, assertThrows(AppFailure::class.java) {
            cat.applyPolicyRemoval(delMut, setOf("sub-a" to "n1"), resolution = null) { _, _ ->
                obj("policyVersion" to 1, "requiresResolution" to true, "affectedProfiles" to JSONArray(listOf(obj("profileId" to "r-on"))),
                    "affectedGroups" to JSONArray(listOf(obj("groupId" to "g1"))))
            }
        }.code)

        // With resolution = "replace" -> atomically replaces direct rule AND group member across both routes.
        val replaced = cat.copy()
        assertTrue(replaced.applyPolicyRemoval(delMut, setOf("sub-a" to "n1"), resolution = "replace",
            replacement = obj("subscriptionId" to "sub-a", "nodeId" to "n2")) { _, _ ->
            obj("policyVersion" to 1, "requiresResolution" to true, "affectedProfiles" to JSONArray(listOf(obj("profileId" to "r-on"))),
                "affectedGroups" to JSONArray(listOf(obj("groupId" to "g1"))))
        })
        assertEquals("n2", replaced.route("r-on").getJSONObject("policy").objects("rules")[1].getJSONObject("target").getJSONObject("server").getString("nodeId"))
        assertEquals("n2", replaced.policyGroup("g1").objects("members")[0].getJSONObject("server").getString("nodeId"))
        PolicyRouting.validateCatalogV2(replaced)

        // With resolution = "block" -> direct rule becomes block, blocked group rule becomes block.
        val blocked = cat.copy()
        assertTrue(blocked.applyPolicyRemoval(delMut, setOf("sub-a" to "n1"), resolution = "block") { _, _ ->
            obj("policyVersion" to 1, "requiresResolution" to true, "affectedProfiles" to JSONArray(listOf(obj("profileId" to "r-on"))),
                "affectedGroups" to JSONArray(listOf(obj("groupId" to "g1"))))
        })
        assertEquals("block", blocked.route("r-on").getJSONObject("policy").objects("rules")[1].getJSONObject("target").getString("kind"))
        assertEquals("block", blocked.route("r-off").getJSONObject("policy").objects("rules")[1].getJSONObject("target").getString("kind"))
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
        assertEquals(0, PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY)
        assertEquals(0, PolicyRouting.trustedPolicyGroupImportVersion(obj("clashGroupImport" to 1)))
        assertEquals(0, PolicyRouting.intersectCapabilities(obj("manifest" to 1, "clashGroupImport" to 1)).clashGroupImport)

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
                importProfiles = { t, u, h -> PolicyRouting.importClientProfiles(t, u, h, invoke = rejectingInvoke) },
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
                importProfiles = { t, u, h -> PolicyRouting.importClientProfiles(t, u, h, invoke = rejectingInvoke) },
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
                importProfiles = { t, u, h -> PolicyRouting.importClientProfiles(t, u, h, invoke = rejectingInvoke) })
        }
        assertTrue(PolicyRouting.isCapabilityRefusal(editErr))
        assertEquals("Zero mutations on edit", editBefore, Catalog.canonical(editCat.data))

        assertEquals("ALL 3 input paths sent host-computed policyGroupImportVersion == 0", listOf(0, 0, 0), seenCapVersions)
    }

    // -----------------------------------------------------------------------
    // 7. Weak identity confirmation, policy-aware assets & automation tracking
    // -----------------------------------------------------------------------

    @Test fun weakIdentityConfirmationEnforcesRevisionAndAssetsTrackCrossSourcePolicyDependencies() {
        val cat = sampleCatalog(version = 2, revision = 7L, routes = listOf(sampleRoute("r1", policy = serverPolicy("sub-b", "b1"))))
        // Stale revision rejected before invoking Rust domain!
        assertEquals(PolicyRouting.ERR_REVISION_CONFLICT, assertThrows(AppFailure::class.java) {
            cat.confirmPolicyTarget(obj("expectedRevision" to 6L)) { _, _ -> error("must not invoke domain on stale revision") }
        }.code)
        // Matching revision invokes reconcileRoutingPolicy and applies reconciled profiles/bindings.
        var called = false
        cat.confirmPolicyTarget(obj(
            "locator" to obj("kind" to "customRule", "profileId" to "r1", "ruleId" to "custom-1"),
            "expectedRevision" to 7L,
            "candidateServer" to obj("subscriptionId" to "sub-b", "nodeId" to "b1"),
            "candidateIdentityDigest" to "d".repeat(64),
            "decision" to obj("kind" to "acceptCandidate"),
        )) { op, req ->
            called = true
            assertEquals("reconcileRoutingPolicy", op)
            assertEquals(1, req.objects("confirmations").size)
            obj("policyVersion" to 1, "revision" to 8L,
                "profiles" to JSONArray(listOf(obj("id" to "r1", "policy" to serverPolicy("sub-b", "b1")))),
                "policyGroups" to JSONArray(), "bindings" to JSONArray(), "outcomes" to JSONArray(),
                "cacheInvalidated" to false, "pendingIdentityChanges" to 0)
        }
        assertTrue(called)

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
        cat.data.put("policyBindings", JSONArray(PolicyRouting.collectTrackedBindings(cat)))
        val reconcileRequests = mutableListOf<JSONObject>()
        val weakDomain: (String, JSONObject) -> JSONObject = { op, req ->
            when (op) {
                "subscriptionMerge" -> obj("policyVersion" to 1, "nodes" to JSONArray(listOf(
                    obj("position" to 0, "previousId" to "n1", "unchanged" to false, "hidden" to false,
                        "matchQuality" to "nameOnly", "ambiguous" to false,
                        "identityDigest" to "9".repeat(64), "stableIdentityDigest" to "8".repeat(64)),
                    obj("position" to 1, "previousId" to "h1", "unchanged" to true, "hidden" to true,
                        "matchQuality" to "exact", "ambiguous" to false,
                        "identityDigest" to "7".repeat(64), "stableIdentityDigest" to "7".repeat(64)),
                )), "selection" to obj("action" to "keep"), "skipped" to obj("count" to 0, "kinds" to JSONArray()))
                "subscriptionSchedule" -> obj("state" to obj("status" to "ready", "lastSuccessfulFetch" to 100.0, "nextRefreshAt" to 200.0))
                "reconcileRoutingPolicy" -> {
                    reconcileRequests += req.copy()
                    val unavailPolicy = obj("version" to 1, "rules" to JSONArray(listOf(
                        obj("kind" to "builtin", "action" to "block"),
                        obj("kind" to "custom", "id" to "custom-1", "domains" to JSONArray(listOf("geosite:netflix", "example.com")),
                            "target" to obj("kind" to "unavailable", "reason" to "identityChanged")),
                        obj("kind" to "builtin", "action" to "proxy"),
                        obj("kind" to "builtin", "action" to "direct"),
                    )))
                    // Preserve original tracked binding + pending candidate across repeated refreshes!
                    val origEv = req.objects("bindings").first().getJSONObject("evidence")
                    val pendingBinding = obj(
                        "locator" to obj("kind" to "customRule", "profileId" to "r1", "ruleId" to "custom-1"),
                        "evidence" to origEv,
                        "pending" to obj("candidate" to obj("subscriptionId" to "sub-a", "nodeId" to "n1"),
                            "candidateIdentityDigest" to "9".repeat(64), "reason" to "weakMatch"),
                    )
                    obj("policyVersion" to 1, "revision" to req.getLong("revision"),
                        "profiles" to JSONArray(listOf(obj("id" to "r1", "policy" to unavailPolicy))),
                        "policyGroups" to JSONArray(), "bindings" to JSONArray(listOf(pendingBinding)),
                        "outcomes" to JSONArray(listOf(obj("action" to "markedIdentityChanged", "requiresConfirmation" to true))),
                        "cacheInvalidated" to false, "pendingIdentityChanges" to 1)
                }
                else -> error("unexpected $op")
            }
        }
        val movedNode = xrayNode("n1", host = "different-server.example")
        val keptHidden = xrayNode("h1")
        fun runRefresh() = cat.refresh(
            "sub-a",
            fetchFeed = { obj("url" to "https://a.example/sub", "body" to "vless://moved", "headers" to JSONObject()) },
            importProfiles = { _, _, _ -> obj("profiles" to JSONArray(listOf(
                obj("name" to "Node n1", "format" to "xrayProfile", "config" to movedNode.getJSONObject("config")),
                obj("name" to "Node h1", "format" to "xrayProfile", "config" to keptHidden.getJSONObject("config")),
            ))) },
            domain = weakDomain,
            validateRefused = { _, _, _ -> },
        )
        runRefresh()
        assertEquals("unavailable", cat.route("r1").getJSONObject("policy").objects("rules")[1].getJSONObject("target").getString("kind"))
        assertEquals("identityChanged", cat.route("r1").getJSONObject("policy").objects("rules")[1].getJSONObject("target").getString("reason"))
        assertEquals(1, PolicyRouting.summarizePolicyHealth(cat).pendingIdentityChanges)
        // Second refresh MUST still pass the original pending binding and NOT auto-approve!
        runRefresh()
        assertEquals(2, reconcileRequests.size)
        assertNotNull("Second refresh still carries pending binding for Rust", reconcileRequests[1].objects("bindings").first().optJSONObject("pending"))
        assertEquals("identityChanged", cat.route("r1").getJSONObject("policy").objects("rules")[1].getJSONObject("target").getString("reason"))
        assertEquals(1, PolicyRouting.summarizePolicyHealth(cat).pendingIdentityChanges)

        // Unhide reconciliation: moving hidden node h1 back to visible invokes reconcileRoutingPolicy and restores target.
        val sourceA = cat.source("sub-a")
        val (unhidden, stillHidden) = sourceA.objects("hiddenNodes").partition { it.string("id") == "h1" }
        sourceA.put("hiddenNodes", JSONArray(stillHidden)).put("nodes", JSONArray(sourceA.objects("nodes") + unhidden))
        cat.reconcilePolicy(PolicyRouting.collectTrackedBindings(cat)) { op, req ->
            assertEquals("reconcileRoutingPolicy", op)
            val h1Snap = req.objects("catalogNodes").first { it.getJSONObject("server").getString("nodeId") == "h1" }
            assertFalse("Unhidden node reported as hidden=false", h1Snap.getBoolean("hidden"))
            obj("policyVersion" to 1, "revision" to req.getLong("revision"),
                "profiles" to JSONArray(listOf(obj("id" to "r1", "policy" to serverPolicy("sub-a", "h1")))),
                "policyGroups" to JSONArray(), "bindings" to JSONArray(),
                "outcomes" to JSONArray(listOf(obj("action" to "restoredFromUnavailable"))),
                "cacheInvalidated" to false, "pendingIdentityChanges" to 0)
        }
        assertEquals("h1", cat.route("r1").getJSONObject("policy").objects("rules")[1].getJSONObject("target").getJSONObject("server").getString("nodeId"))
        assertEquals(0, PolicyRouting.summarizePolicyHealth(cat).affectedCount)
    }
}
