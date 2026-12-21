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

    /**
     * Rust-faithful mock domain enforcing real `mergeManagedRouting` and `routingPolicyBudget`
     * (Android hard caps: 24 unique servers, 12 reachable groups, 12 members/group) contracts.
     */
    private fun strictPolicyDomain(op: String, req: JSONObject): JSONObject = when (op) {
        "decodeRouting" -> obj("import" to obj("profile" to JSONObject(req.getString("content"))))
        "catalogIdentity" -> obj("identity" to Catalog.canonical(req))
        "catalogMutation" -> Native.domain(op, req)
        "mergeManagedRouting" -> {
            val profile = req.getJSONObject("profile")
            val lists = req.mapObject("lists")
            val rules = JSONArray()
            profile.objects("ManagedSources").forEach { src ->
                val dest = src.string("destination")
                val sid = src.string("id")
                val domains = lists.optJSONArray(sid)
                if (dest != "dns" && domains != null && domains.length() > 0) {
                    rules.put(obj("action" to dest, "domains" to domains))
                }
            }
            obj("routeModel" to obj("rules" to rules))
        }
        "routingPolicyBudget" -> {
            assertEquals(1, req.getInt("policyVersion"))
            assertEquals("android", req.getString("deviceClass"))
            assertTrue(req.getBoolean("policyActive"))
            assertEquals("json", req.getJSONObject("effectiveRouteModel").getJSONObject("payload").getString("kind"))
            val uniqueServers = LinkedHashSet<Pair<String, String>>()
            req.objects("directPolicyServers").forEach { uniqueServers.add(it.getString("subscriptionId") to it.getString("nodeId")) }
            val groups = req.objects("reachableGroups")
            var maxMembers = 0
            groups.forEach { g ->
                val members = g.objects("members")
                if (members.size > maxMembers) maxMembers = members.size
                members.forEach { uniqueServers.add(it.getString("subscriptionId") to it.getString("nodeId")) }
            }
            req.objects("policyServers").forEach { item ->
                val srv = item.getJSONObject("server")
                uniqueServers.add(srv.getString("subscriptionId") to srv.getString("nodeId"))
                assertEquals("json", item.getJSONObject("config").getJSONObject("payload").getString("kind"))
            }
            val counts = obj("additionalUniquePolicyServers" to uniqueServers.size, "reachablePolicyGroups" to groups.size, "maxMembersPerReachableGroup" to maxMembers)
            val rejected = when {
                uniqueServers.size > 24 -> obj("dimension" to "additionalUniquePolicyServers", "actual" to uniqueServers.size, "allowed" to 24)
                groups.size > 12 -> obj("dimension" to "reachablePolicyGroups", "actual" to groups.size, "allowed" to 12)
                maxMembers > 12 -> obj("dimension" to "membersPerReachableGroup", "actual" to maxMembers, "allowed" to 12)
                else -> null
            }
            if (rejected != null) {
                obj("policyVersion" to 1, "deviceClass" to "android", "policyActive" to true,
                    "admitted" to false, "code" to PolicyRouting.ERR_BUDGET_EXCEEDED, "counts" to counts, "rejected" to rejected)
            } else {
                obj("policyVersion" to 1, "deviceClass" to "android", "policyActive" to true, "admitted" to true, "counts" to counts)
            }
        }
        else -> error("unexpected domain op: $op")
    }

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
        v1.upsertPolicyGroup(g1, domain = ::strictPolicyDomain)
        assertEquals(2, v1.version)
        assertTrue(v1.isV2)
        assertEquals(1L, v1.revision)
        assertTrue(v1.needsBackupV2())
        PolicyRouting.validateCatalogV2(v1)

        // Update route policy referencing group & verify resolution produces deterministic routeModelV2 & policyRouting.
        v1.updateRoutingPolicy("r1", groupPolicy("g-media"), domain = ::strictPolicyDomain)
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
            cat.updateRoutingPolicy("r1", serverPolicy("sub-a", "h1"), domain = ::strictPolicyDomain)
        }.code)
        // Chained node cannot be targeted.
        assertEquals(PolicyRouting.ERR_TARGET_CHAINED, assertThrows(AppFailure::class.java) {
            cat.updateRoutingPolicy("r1", serverPolicy("sub-b", "c1"), domain = ::strictPolicyDomain)
        }.code)
        // Empty user group rejected in USER_EDIT.
        assertEquals(PolicyRouting.ERR_GROUP_EMPTY, assertThrows(AppFailure::class.java) {
            cat.upsertPolicyGroup(selectGroup("g-empty", emptyList(), null), domain = ::strictPolicyDomain)
        }.code)
        // Unknown key in policy rule rejected.
        val extraKey = serverPolicy("sub-a", "n1").apply { getJSONArray("rules").getJSONObject(1).put("unexpected", 1) }
        assertEquals(PolicyRouting.ERR_POLICY_INVALID, assertThrows(AppFailure::class.java) {
            cat.updateRoutingPolicy("r1", extraKey, domain = ::strictPolicyDomain)
        }.code)
        // Nested groupId member rejected as cycle.
        val nested = obj("id" to "g-nest", "name" to "Nest", "strategy" to "fallback",
            "members" to JSONArray(listOf(obj("id" to "m1", "groupId" to "g-other"))))
        assertEquals(PolicyRouting.ERR_GROUP_CYCLE, assertThrows(AppFailure::class.java) {
            cat.upsertPolicyGroup(nested, domain = ::strictPolicyDomain)
        }.code)
        // Server containing elarniGroups cycle rejected as policy_group_cycle.
        val cyclicGroups = JSONArray(listOf(
            obj("name" to "g1", "type" to "select", "options" to JSONArray(listOf("g2")), "selected" to "g2"),
            obj("name" to "g2", "type" to "select", "options" to JSONArray(listOf("g1")), "selected" to "g1"),
        ))
        cat.source("sub-b").getJSONArray("nodes").put(xrayNode("cyc1", groups = cyclicGroups))
        assertEquals(PolicyRouting.ERR_GROUP_CYCLE, assertThrows(AppFailure::class.java) {
            cat.updateRoutingPolicy("r1", serverPolicy("sub-b", "cyc1"), domain = ::strictPolicyDomain)
        }.code)
        // Automatic group with selectedMemberId rejected.
        val badAuto = obj("id" to "g-auto", "name" to "Auto", "strategy" to "fallback",
            "selectedMemberId" to "m1",
            "members" to JSONArray(listOf(obj("id" to "m1", "server" to obj("subscriptionId" to "sub-a", "nodeId" to "n1")))))
        assertEquals(PolicyRouting.ERR_POLICY_INVALID, assertThrows(AppFailure::class.java) {
            cat.upsertPolicyGroup(badAuto, domain = ::strictPolicyDomain)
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
            "routes" to JSONArray(listOf(obj("id" to "fresh-r1", "profile" to obj("Name" to "Route r1", "RouteOrder" to "block-proxy-direct"),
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
        val summary = targetCatalog.restoreBackupV2(opened.normalizedCatalog, opened.remap, opened.repair, domain = ::strictPolicyDomain)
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
            replacement = obj("subscriptionId" to "sub-a", "nodeId" to "n2")) { op, req ->
            if (op == "routingPolicyImpact") obj("policyVersion" to 1, "requiresResolution" to true,
                "affectedProfiles" to JSONArray(listOf(obj("profileId" to "r-on"))),
                "affectedGroups" to JSONArray(listOf(obj("groupId" to "g1"))))
            else strictPolicyDomain(op, req)
        })
        assertEquals("n2", replaced.route("r-on").getJSONObject("policy").objects("rules")[1].getJSONObject("target").getJSONObject("server").getString("nodeId"))
        assertEquals("n2", replaced.policyGroup("g1").objects("members")[0].getJSONObject("server").getString("nodeId"))
        PolicyRouting.validateCatalogV2(replaced)

        // With resolution = "block" -> direct rule becomes block, blocked group rule becomes block.
        val blocked = cat.copy()
        assertTrue(blocked.applyPolicyRemoval(delMut, setOf("sub-a" to "n1"), resolution = "block") { op, req ->
            if (op == "routingPolicyImpact") obj("policyVersion" to 1, "requiresResolution" to true,
                "affectedProfiles" to JSONArray(listOf(obj("profileId" to "r-on"))),
                "affectedGroups" to JSONArray(listOf(obj("groupId" to "g1"))))
            else strictPolicyDomain(op, req)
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
        val cat = sampleCatalog(version = 2, revision = 7L, routes = listOf(sampleRoute("r1", policy = serverPolicy("sub-b", "b1"))))
        // Stale revision rejected before invoking Rust domain!
        assertEquals(PolicyRouting.ERR_REVISION_CONFLICT, assertThrows(AppFailure::class.java) {
            cat.confirmPolicyTarget(obj("expectedRevision" to 6L)) { _, _ -> error("must not invoke domain on stale revision") }
        }.code)
        // Matching revision invokes reconcileRoutingPolicy with exact matching revision (Rust policy_references.rs:2433) and rebuilds routeModel.
        var called = false
        cat.confirmPolicyTarget(obj(
            "locator" to obj("kind" to "customRule", "profileId" to "r1", "ruleId" to "custom-1"),
            "expectedRevision" to 7L,
            "candidateServer" to obj("subscriptionId" to "sub-b", "nodeId" to "b1"),
            "candidateIdentityDigest" to "d".repeat(64),
            "decision" to obj("kind" to "acceptCandidate"),
        )) { op, req ->
            when (op) {
                "reconcileRoutingPolicy" -> {
                    called = true
                    val conf = req.objects("confirmations").single()
                    // Enforce real Rust contract: confirmation.expectedRevision == request.revision!
                    if (conf.getLong("expectedRevision") != req.getLong("revision")) {
                        throw AppFailure(PolicyRouting.ERR_REVISION_CONFLICT)
                    }
                    assertEquals(7L, req.getLong("revision"))
                    obj("policyVersion" to 1, "revision" to 7L,
                        "profiles" to JSONArray(listOf(obj("id" to "r1", "policy" to serverPolicy("sub-b", "b1")))),
                        "policyGroups" to JSONArray(), "bindings" to JSONArray(), "outcomes" to JSONArray(),
                        "cacheInvalidated" to false, "pendingIdentityChanges" to 0)
                }
                else -> strictPolicyDomain(op, req)
            }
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
                )), "selection" to obj("action" to "keep", "candidates" to JSONArray()), "skipped" to obj("count" to 0, "kinds" to JSONArray()))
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
                else -> strictPolicyDomain(op, req)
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
            if (op != "reconcileRoutingPolicy") return@reconcilePolicy strictPolicyDomain(op, req)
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
        val dupHide1 = cat.duplicateRouting("r-hide", domain = ::strictPolicyDomain)
        val dupHide2 = cat.duplicateRouting(dupHide1, domain = ::strictPolicyDomain)
        val dupUnconf = cat.duplicateRouting("r-unconf", domain = ::strictPolicyDomain)
        val dupOk = cat.duplicateRouting("r-ok", domain = ::strictPolicyDomain)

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
                    "destination" to "block", "matchMode" to "full", "optionalNull" to JSONObject.NULL))))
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
        val m1 = obj("id" to "m1", "url" to "https://lists.example/a.txt", "destination" to "direct", "matchMode" to "full")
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
        cat.updateRoutingPolicy("r1", boundPolicy, domain = ::strictPolicyDomain)
        assertEquals("block", cat.route("r1").getJSONObject("profile").objects("ManagedSources")[0].getString("destination"))
        assertEquals("block", cat.route("r1").getJSONObject("routeModel").objects("rules").single().getString("action"))

        // 2) Raw edit with destination="direct" on a policy-bound managed list MUST sync BEFORE mergeManagedRouting!
        val rawEdit = obj("Name" to "Route r1", "RouteOrder" to "block-proxy-direct", "ManagedSources" to JSONArray(listOf(m1.copy())))
        cat.importRouting(rawEdit.toString(), update = "r1", own = true, domain = ::strictPolicyDomain)
        assertEquals("block", cat.route("r1").getJSONObject("profile").objects("ManagedSources")[0].getString("destination"))
        assertEquals("block", cat.route("r1").getJSONObject("routeModel").objects("rules").single().getString("action"))

        // 3) Reconciliation switching managed target back to `direct` MUST rebuild routeModel to `direct`!
        val directPolicy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "managed", "sourceId" to "m1", "target" to obj("kind" to "direct")),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))
        cat.reconcilePolicy(PolicyRouting.collectTrackedBindings(cat)) { op, req ->
            if (op == "reconcileRoutingPolicy") obj("policyVersion" to 1, "revision" to req.getLong("revision"),
                "profiles" to JSONArray(listOf(obj("id" to "r1", "policy" to directPolicy))),
                "policyGroups" to JSONArray(), "bindings" to JSONArray())
            else strictPolicyDomain(op, req)
        }
        assertEquals("direct", cat.route("r1").getJSONObject("routeModel").objects("rules").single().getString("action"))
    }

    @Test fun explicitlyRemovedGroupMembersArePrunedAndNeverResurrectedOnNextReconcile() {
        val cat = sampleCatalog(version = 2, revision = 1L)
        cat.upsertPolicyGroup(selectGroup("g1", listOf(Triple("m1", "sub-a", "n1"), Triple("m2", "sub-b", "b1")), "m1"), domain = ::strictPolicyDomain)
        cat.updateRoutingPolicy("r1", groupPolicy("g1"), domain = ::strictPolicyDomain)
        assertEquals(setOf("m1", "m2"), cat.policyBindings.map { it.getJSONObject("locator").getString("memberId") }.toSet())

        // User intentionally removes m1 -> m1's tracked binding MUST be pruned!
        cat.upsertPolicyGroup(selectGroup("g1", listOf(Triple("m2", "sub-b", "b1")), "m2"), domain = ::strictPolicyDomain)
        assertEquals(listOf("m2"), cat.policyBindings.map { it.getJSONObject("locator").getString("memberId") })

        // Next reconciliation receives ONLY m2 (never m1), so Rust cannot resurrect m1.
        var sentMemberBindings: List<String>? = null
        cat.reconcilePolicy(PolicyRouting.collectTrackedBindings(cat)) { op, req ->
            if (op != "reconcileRoutingPolicy") return@reconcilePolicy strictPolicyDomain(op, req)
            sentMemberBindings = req.objects("bindings").map { it.getJSONObject("locator").getString("memberId") }
            obj("policyVersion" to 1, "revision" to req.getLong("revision"),
                "profiles" to JSONArray(listOf(obj("id" to "r1", "policy" to groupPolicy("g1")))),
                "policyGroups" to JSONArray(cat.policyGroups), "bindings" to req.getJSONArray("bindings"))
        }
        assertEquals(listOf("m2"), sentMemberBindings)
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
            bigCat.updateRoutingPolicy("r1", obj("version" to 1, "rules" to over25Rules), domain = ::strictPolicyDomain)
        }.code)
        assertEquals("Rejected over-budget policy write leaves catalog untouched", beforeBig, Catalog.canonical(bigCat.data))

        // 2) upsertPolicyGroup growing a referenced group to 13 members (>12 Android cap) -> refused with zero mutation!
        val g12 = selectGroup("g12", (1..12).map { Triple("m$it", "sub-big", "n$it") }, "m1")
        bigCat.upsertPolicyGroup(g12, domain = ::strictPolicyDomain)
        bigCat.updateRoutingPolicy("r1", groupPolicy("g12"), domain = ::strictPolicyDomain)
        val beforeGrow = Catalog.canonical(bigCat.data)
        val g13 = selectGroup("g12", (1..13).map { Triple("m$it", "sub-big", "n$it") }, "m1")
        assertEquals(PolicyRouting.ERR_BUDGET_EXCEEDED, assertThrows(AppFailure::class.java) {
            bigCat.upsertPolicyGroup(g13, domain = ::strictPolicyDomain)
        }.code)
        assertEquals(beforeGrow, Catalog.canonical(bigCat.data))

        // 3) restoreBackupV2 refuses over-budget restored route BEFORE publication, and preview=true reports oversized + repair!
        val overBudgetRemapped = obj(
            "version" to 2,
            "subscriptions" to JSONArray(listOf(obj("id" to "sub-big", "name" to "Big", "nodes" to JSONArray(nodes25)))),
            "routes" to JSONArray(listOf(obj("id" to "r1", "profile" to obj("Name" to "Big", "RouteOrder" to "block-proxy-direct"),
                "enabled" to true, "edited" to true, "policy" to obj("version" to 1, "rules" to over25Rules)))),
            "assignments" to obj("sub-big" to "r1"),
            "selectedNodeId" to "n1",
            "policyGroups" to JSONArray(),
        )
        val restoreTarget = sampleCatalog(version = 1)
        assertEquals(PolicyRouting.ERR_BUDGET_EXCEEDED, assertThrows(AppFailure::class.java) {
            restoreTarget.copy().restoreBackupV2(overBudgetRemapped, preview = false, domain = ::strictPolicyDomain)
        }.code)
        val preview = restoreTarget.copy().restoreBackupV2(
            overBudgetRemapped,
            repair = obj("unavailableTargets" to 2, "blockedManualGroups" to 1, "emptyGroups" to 0),
            preview = true,
            domain = ::strictPolicyDomain,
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

    @Test fun identityDigestRetainsFakeDnsAndLabelTruncationEnforces256Utf8Bytes() {
        val cfgNoFakeDns = obj("outbounds" to JSONArray(listOf(obj("protocol" to "vless", "settings" to obj("address" to "a.example")))))
        val cfgFakeDnsCamel = cfgNoFakeDns.copy().put("fakeDns", obj("ipPool" to "198.18.0.0/15"))
        val cfgFakeDnsLower = cfgNoFakeDns.copy().put("fakedns", obj("ipPool" to "198.18.0.0/15"))
        assertNotEquals("fakeDns must be retained in identityDigest",
            PolicyRouting.nodeIdentityDigest(cfgNoFakeDns), PolicyRouting.nodeIdentityDigest(cfgFakeDnsCamel))
        assertNotEquals("fakedns must be retained in stableNodeIdentityDigest",
            PolicyRouting.stableNodeIdentityDigest(cfgNoFakeDns), PolicyRouting.stableNodeIdentityDigest(cfgFakeDnsLower))

        // 129 × 'ñ' is 129 UTF-16 chars but 258 UTF-8 bytes -> must truncate to 128 × 'ñ' (256 UTF-8 bytes)!
        val n129 = "ñ".repeat(129)
        val truncN = PolicyRouting.truncateUtf8Label(n129)
        assertEquals(256, truncN.toByteArray(Charsets.UTF_8).size)
        assertEquals("ñ".repeat(128), truncN)
        // 65 × 4-byte emoji (260 UTF-8 bytes) -> must truncate cleanly to 64 emojis (256 bytes) without splitting surrogates!
        val emoji65 = "\uD83D\uDE00".repeat(65)
        val truncEmoji = PolicyRouting.truncateUtf8Label(emoji65)
        assertEquals(256, truncEmoji.toByteArray(Charsets.UTF_8).size)
        assertEquals("\uD83D\uDE00".repeat(64), truncEmoji)

        val longNameNode = xrayNode("n1").put("name", n129)
        val cat = sampleCatalog(
            version = 2, revision = 1L,
            sources = listOf(obj("id" to "sub-a", "name" to "A", "status" to "ready", "metadata" to obj("hideURL" to false),
                "nodes" to JSONArray(listOf(longNameNode)))),
            routes = listOf(sampleRoute("r1", policy = serverPolicy("sub-a", "n1"))),
        )
        val bindings = PolicyRouting.collectTrackedBindings(cat)
        assertTrue(bindings.single().getJSONObject("evidence").getString("label").toByteArray(Charsets.UTF_8).size <= 256)
        val req = PolicyRouting.buildReconcileRequest(cat, 1L, bindings)
        assertTrue(req.objects("catalogNodes").single().getString("label").toByteArray(Charsets.UTF_8).size <= 256)
    }

    @Test fun unreferencedEmptyGroupDroppedCleanlyOnReconcileAndResetWithoutStorageCorrupt() {
        val unusedGroup = selectGroup("g-unused", listOf(Triple("m1", "sub-a", "n1")), "m1")
        val cat = sampleCatalog(version = 2, revision = 1L, policyGroups = listOf(unusedGroup))
        cat.data.put("policyBindings", JSONArray(PolicyRouting.collectTrackedBindings(cat)))

        // Reconcile returns g-unused now empty & blocked -> Android drops it cleanly instead of failing validateCatalogV2!
        val emptyUnused = obj("id" to "g-unused", "name" to "Group g-unused", "strategy" to "select",
            "members" to JSONArray(), "blockedReason" to "missing")
        cat.reconcilePolicy(PolicyRouting.collectTrackedBindings(cat)) { op, req ->
            if (op != "reconcileRoutingPolicy") return@reconcilePolicy strictPolicyDomain(op, req)
            obj("policyVersion" to 1, "revision" to req.getLong("revision"),
                "profiles" to JSONArray(), "policyGroups" to JSONArray(listOf(emptyUnused)),
                "bindings" to req.getJSONArray("bindings"))
        }
        assertTrue("Unreferenced empty group must be pruned", cat.policyGroups.isEmpty())
        assertTrue("Dropped group's bindings must be pruned", cat.policyBindings.isEmpty())
        PolicyRouting.validateCatalogV2(cat)

        // Resetting the sole route referencing an empty blocked group also prunes the group cleanly!
        val cat2 = sampleCatalog(version = 2, revision = 1L,
            routes = listOf(sampleRoute("r1", policy = groupPolicy("g-empty-ref"))),
            policyGroups = listOf(obj("id" to "g-empty-ref", "name" to "Empty", "strategy" to "select",
                "members" to JSONArray(), "blockedReason" to "missing")))
        PolicyRouting.validateCatalogV2(cat2)
        cat2.resetRouting("r1", preview = false, domain = ::strictPolicyDomain)
        assertTrue(cat2.policyGroups.isEmpty())
        PolicyRouting.validateCatalogV2(cat2)

        // Updating the sole route policy to remove the last reference to an empty blocked group ALSO prunes it cleanly!
        val cat3 = sampleCatalog(version = 2, revision = 1L,
            routes = listOf(sampleRoute("r1", policy = groupPolicy("g-empty-ref"))),
            policyGroups = listOf(obj("id" to "g-empty-ref", "name" to "Empty", "strategy" to "select",
                "members" to JSONArray(), "blockedReason" to "missing")))
        PolicyRouting.validateCatalogV2(cat3)
        val noGroupPolicy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "custom", "id" to "c1", "domains" to JSONArray(listOf("geosite:youtube")), "target" to obj("kind" to "block")),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))
        cat3.updateRoutingPolicy("r1", noGroupPolicy, domain = ::strictPolicyDomain)
        assertTrue("updateRoutingPolicy must prune newly unreferenced empty group", cat3.policyGroups.isEmpty())
        PolicyRouting.validateCatalogV2(cat3)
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
        val m1 = obj("id" to "m1", "url" to "https://lists.example/a.txt", "destination" to "direct", "matchMode" to "full")
        val lists = obj("m1" to JSONArray(listOf("full:a.example")))
        val rev = obj("m1" to obj("digest" to PolicyRouting.managedListDigest(JSONArray(listOf("full:a.example"))),
            "count" to 1, "url" to "https://lists.example/a.txt", "matchMode" to "full", "status" to "ready", "updatedAt" to 100.0))
        val boundPolicy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "managed", "sourceId" to "m1", "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-a", "nodeId" to "n1"))),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))
        val rPolicy = sampleRoute("r-pol", managed = listOf(m1), lists = lists, policy = boundPolicy).apply {
            put("listRevisions", rev.copy())
        }
        val rPlain = sampleRoute("r-plain", managed = listOf(m1.copy()), lists = lists.copy()).apply {
            put("listRevisions", rev.copy())
        }
        val cat = sampleCatalog(version = 2, revision = 1L, routes = listOf(rPolicy, rPlain))

        val dupPolId = cat.duplicateRouting("r-pol", domain = ::strictPolicyDomain)
        val dupPol = cat.route(dupPolId)
        assertEquals(listOf("full:a.example"), dupPol.mapObject("lists").strings("m1"))
        assertEquals("ready", dupPol.mapObject("listRevisions").mapObject("m1").string("status"))
        assertEquals("block", dupPol.getJSONObject("profile").objects("ManagedSources").single().string("destination"))
        assertEquals("block", dupPol.getJSONObject("routeModel").objects("rules").single().string("action"))
        assertEquals(listOf("full:a.example"), dupPol.getJSONObject("routeModel").objects("rules").single().strings("domains"))

        val dupPlainId = cat.duplicateRouting("r-plain", domain = ::strictPolicyDomain)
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
        cat.upsertPolicyGroup(selectGroup("g1", listOf(Triple("m1", "sub-a", "n1"), Triple("m2", "sub-a", "n2"), Triple("m3", "sub-a", "n3")), "m1"), domain = ::strictPolicyDomain)
        cat.updateRoutingPolicy("r1", groupPolicy("g1"), domain = ::strictPolicyDomain)
        val allThreeBindings = cat.policyBindings.map { it.copy() }
        assertEquals(setOf("m1", "m2", "m3"), allThreeBindings.map { it.getJSONObject("locator").getString("memberId") }.toSet())

        // Simulate temporary disappearance of n3 after refresh: g1 has [m1, m2], while m3's repair binding remains stored.
        cat.putPolicyGroup(selectGroup("g1", listOf(Triple("m1", "sub-a", "n1"), Triple("m2", "sub-a", "n2")), "m1"))
        cat.data.put("policyBindings", JSONArray(allThreeBindings))

        // Renaming g1 while n3 is temporarily gone MUST preserve m3's absent repair binding!
        val renamed = selectGroup("g1", listOf(Triple("m1", "sub-a", "n1"), Triple("m2", "sub-a", "n2")), "m1").put("name", "Renamed Group")
        cat.upsertPolicyGroup(renamed, domain = ::strictPolicyDomain)
        assertEquals(setOf("m1", "m2", "m3"), cat.policyBindings.map { it.getJSONObject("locator").getString("memberId") }.toSet())

        // Explicitly removing m2 MUST prune ONLY m2, leaving m3's absent repair binding intact!
        val withoutM2 = selectGroup("g1", listOf(Triple("m1", "sub-a", "n1")), "m1").put("name", "Renamed Group")
        cat.upsertPolicyGroup(withoutM2, domain = ::strictPolicyDomain)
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
            domain = ::strictPolicyDomain,
        )
        catReplace.updateRoutingPolicy("r1", groupPolicy("g1"), domain = ::strictPolicyDomain)
        val fourBindings = catReplace.policyBindings.map { it.copy() }
        // Simulate m4 temporarily missing (absent from members, repair binding kept).
        catReplace.putPolicyGroup(selectGroup("g1", listOf(Triple("m1", "sub-a", "n1"), Triple("m2", "sub-a", "n2"), Triple("m3", "sub-a", "n3")), "m2"))
        catReplace.data.put("policyBindings", JSONArray(fourBindings))

        // Delete n1 and replace with existing member n2 -> m1 adopts n2, duplicate m2 is dropped AND its binding pruned,
        // selectedMemberId migrates cleanly from dropped m2 to m1, and unrelated m4 repair binding stays intact!
        catReplace.applyPolicyRemoval(
            mutations = listOf(obj("kind" to "deleteNode", "server" to obj("subscriptionId" to "sub-a", "nodeId" to "n1"))),
            removedServers = setOf("sub-a" to "n1"),
            resolution = "replace",
            replacement = obj("subscriptionId" to "sub-a", "nodeId" to "n2"),
            domain = { op, req ->
                if (op == "routingPolicyImpact") obj("policyVersion" to 1, "requiresResolution" to true,
                    "affectedGroups" to JSONArray(listOf(obj("groupId" to "g1"))), "affectedProfiles" to JSONArray())
                else strictPolicyDomain(op, req)
            },
        )
        val afterGroup = catReplace.policyGroup("g1")
        assertEquals(listOf("m1", "m3"), afterGroup.objects("members").map { it.getString("id") })
        assertEquals("m1", afterGroup.getString("selectedMemberId"))
        assertEquals(setOf("m1", "m3", "m4"), catReplace.policyBindings.map { it.getJSONObject("locator").getString("memberId") }.toSet())
        PolicyRouting.validateCatalogV2(catReplace)
    }

    @Test fun budgetAdmissionExcludesVerifiedEmptyManagedListAndEmitsValidRouteModelV2() {
        val nodes25 = (1..25).map { xrayNode("n$it") }
        val emptySrc = obj("id" to "m-empty", "url" to "https://lists.example/empty.txt", "destination" to "block", "matchMode" to "full")
        val route = sampleRoute("r1", managed = listOf(emptySrc), lists = obj("m-empty" to JSONArray())).apply {
            getJSONObject("routeModel").put("staticHosts", obj("example.test" to JSONArray(listOf("192.0.2.1"))))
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
        cat.updateRoutingPolicy("r1", policy, domain = ::strictPolicyDomain)
        cat.route("r1").getJSONObject("routeModel").put("staticHosts", obj("example.test" to JSONArray(listOf("192.0.2.1"))))

        val resolved = PolicyRouting.resolveRoutingPolicy(cat, cat.route("r1"))
        assertEquals(24, resolved.serverSlots.size)
        assertTrue(resolved.routeModelV2.has("staticHosts"))
        assertFalse(resolved.routeModelV2.has("dnsHosts"))
        val budgetReq = PolicyRouting.buildPolicyBudgetRequest(cat, cat.route("r1"))
        assertEquals(24, budgetReq.objects("directPolicyServers").size)
        assertEquals(24, budgetReq.objects("policyServers").size)

        // When the same managed source is MISSING (unfetched), it is conservatively counted -> 25 servers -> REJECTED!
        val missingCat = cat.copy()
        missingCat.route("r1").put("lists", JSONObject())
        val missingReq = PolicyRouting.buildPolicyBudgetRequest(missingCat, missingCat.route("r1"))
        assertEquals(25, missingReq.objects("policyServers").size)
        assertEquals(PolicyRouting.ERR_BUDGET_EXCEEDED, assertThrows(AppFailure::class.java) {
            PolicyRouting.evaluateCatalogBudgets(missingCat, setOf("r1"), domain = ::strictPolicyDomain)
        }.code)
    }
}
