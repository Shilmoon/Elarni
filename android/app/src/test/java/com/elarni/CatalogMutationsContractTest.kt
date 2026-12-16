package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File

/** JNI-free JVM contract tests for Rust `catalogMutation` v1 fixture replay, strict `schemaVersion == 1`
 *  decoding, `Catalog` mutation delegation, and cancelled/stale-revision refresh guards. */
class CatalogMutationsContractTest {
    private fun loadFixture(): JSONObject {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (dir != null) {
            val candidate = File(dir, "native/elarni-domain/tests/fixtures/catalog_mutations.json")
            if (candidate.isFile) return JSONObject(candidate.readText())
            dir = dir.parentFile
        }
        fail("Could not locate native/elarni-domain/tests/fixtures/catalog_mutations.json from ${System.getProperty("user.dir")}")
        error("unreachable")
    }

    private fun fixtureDomain(): (String, JSONObject) -> JSONObject {
        val cases = loadFixture().objects("cases")
        val byPayload = HashMap<String, JSONObject>(cases.size)
        cases.forEach { entry ->
            byPayload[Catalog.canonical(entry.getJSONObject("payload"))] = entry.getJSONObject("response")
        }
        return { op, payload ->
            assertEquals("catalogMutation", op)
            val key = Catalog.canonical(payload)
            byPayload[key]?.copy() ?: when {
                payload.string("op") == "refreshPlan" && payload.string("outcome") == "cancelled" ->
                    obj("schemaVersion" to 1, "action" to "discardCancelled", "apply" to false)
                payload.string("op") == "refreshPlan" &&
                    (payload.string("outcome") == "staleRevision" || payload.optLong("expectedRevision") != payload.optLong("currentRevision")) ->
                    obj("schemaVersion" to 1, "action" to "discardStale", "apply" to false)
                else -> fail("Unexpected payload not in golden fixture: $payload").let { error("unreachable") }
            }
        }
    }

    private fun jsonStringMap(obj: JSONObject): Map<String, String> =
        obj.keys().asSequence().associateWith { obj.getString(it) }

    @Test fun allGoldenCatalogMutationsFixtureCasesDecodeStrictlyWithSchemaVersion1() {
        val fixture = loadFixture()
        assertEquals(1, fixture.getInt("schemaVersion"))
        val cases = fixture.objects("cases")
        assertTrue("Expected at least 40 golden cases, got ${cases.size}", cases.size >= 40)

        val opCounts = mutableMapOf<String, Int>()
        cases.forEach { entry ->
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val expected = entry.getJSONObject("response")
            assertEquals(name, 1, expected.getInt("schemaVersion"))
            val op = payload.getString("op")
            opCounts[op] = (opCounts[op] ?: 0) + 1
            val domain: (String, JSONObject) -> JSONObject = { callOp, callPayload ->
                assertEquals(name, "catalogMutation", callOp)
                assertEquals(name, Catalog.canonical(payload), Catalog.canonical(callPayload))
                expected.copy()
            }
            when (op) {
                "refreshPlan" -> {
                    val decoded = CatalogMutation.refreshPlan(payload, domain = domain)
                    assertEquals(name, expected.getString("action"), decoded.action)
                    assertEquals(name, expected.getBoolean("apply"), decoded.apply)
                    assertEquals(name, if (expected.isNull("error")) null else expected.getString("error"), decoded.error)
                    if (decoded.apply) {
                        assertEquals(name, expected.getString("selectedAction"), decoded.selectedAction)
                        assertEquals(name, if (expected.isNull("selectedNodeId")) null else expected.getString("selectedNodeId"), decoded.selectedNodeId)
                        assertEquals(name, expected.strings("replacementCandidates"), decoded.replacementCandidates)
                        assertEquals(name, expected.getBoolean("endedSelection"), decoded.endedSelection)
                        assertEquals(name, expected.getBoolean("hideURL"), decoded.hideURL)
                        assertEquals(name, if (expected.isNull("skippedServers")) null else expected.getLong("skippedServers"), decoded.skippedServers)
                        assertEquals(name, if (expected.isNull("skippedKinds")) null else expected.getString("skippedKinds"), decoded.skippedKinds)
                        assertEquals(name, jsonStringMap(expected.getJSONObject("formatLinks")), decoded.formatLinks)
                        val expectedPlans = expected.objects("nodePlans")
                        assertEquals(name, expectedPlans.size, decoded.nodePlans.size)
                        expectedPlans.zip(decoded.nodePlans).forEach { (expNode, actNode) ->
                            assertEquals(name, expNode.getInt("position"), actNode.position)
                            assertEquals(name, expNode.getString("id"), actNode.id)
                            assertEquals(name, if (expNode.isNull("previousId")) null else expNode.getString("previousId"), actNode.previousId)
                            assertEquals(name, expNode.getInt("feedIndex"), actNode.feedIndex)
                            assertEquals(name, expNode.getBoolean("hidden"), actNode.hidden)
                            assertEquals(name, expNode.getBoolean("keepRevision"), actNode.keepRevision)
                            assertEquals(name, expNode.getBoolean("favorite"), actNode.favorite)
                            assertEquals(name, if (expNode.isNull("manualName")) null else expNode.getString("manualName"), actNode.manualName)
                            assertEquals(name, expNode.getString("providerName"), actNode.providerName)
                            assertEquals(name, if (expNode.isNull("ipPreference")) null else expNode.getString("ipPreference"), actNode.ipPreference)
                            assertEquals(name, if (expNode.isNull("lastSuccessRevision")) null else expNode.getString("lastSuccessRevision"), actNode.lastSuccessRevision)
                            assertEquals(name, if (expNode.isNull("lastSuccessSession")) null else expNode.getString("lastSuccessSession"), actNode.lastSuccessSession)
                        }
                    }
                }
                "deleteNodes" -> {
                    val decoded = CatalogMutation.deleteNodes(payload, domain = domain)
                    assertEquals(name, expected.getBoolean("ok"), decoded.ok)
                    if (!decoded.ok) {
                        assertEquals(name, expected.getString("error"), decoded.error)
                    } else {
                        assertEquals(name, if (expected.isNull("selectedNodeId")) null else expected.getString("selectedNodeId"), decoded.selectedNodeId)
                        assertEquals(name, jsonStringMap(expected.getJSONObject("remappedPerAppTargets")), decoded.remappedPerAppTargets)
                        val expAuto = expected.getJSONObject("automation")
                        assertEquals(name, expAuto.getBoolean("enabled"), decoded.automation.enabled)
                        assertEquals(name, expAuto.strings("nodeIds"), decoded.automation.nodeIds)
                        assertEquals(name, expAuto.strings("russianEntryNodeIds"), decoded.automation.russianEntryNodeIds)
                        val expSubs = expected.objects("subscriptions")
                        assertEquals(name, expSubs.size, decoded.subscriptions.size)
                        expSubs.zip(decoded.subscriptions).forEach { (expSub, actSub) ->
                            assertEquals(name, expSub.getString("id"), actSub.id)
                            assertEquals(name, expSub.strings("hideIds"), actSub.hideIds)
                            assertEquals(name, expSub.strings("removeIds"), actSub.removeIds)
                            assertEquals(name, expSub.strings("nodeIds"), actSub.nodeIds)
                            assertEquals(name, expSub.strings("hiddenNodeIds"), actSub.hiddenNodeIds)
                        }
                    }
                }
                "showNode" -> {
                    val decoded = CatalogMutation.showNode(payload, domain = domain)
                    assertEquals(name, expected.getBoolean("ok"), decoded.ok)
                    if (!decoded.ok) {
                        assertEquals(name, expected.getString("error"), decoded.error)
                    } else {
                        assertEquals(name, expected.getString("subscriptionId"), decoded.subscriptionId)
                        assertEquals(name, expected.strings("nodeIds"), decoded.nodeIds)
                        assertEquals(name, expected.strings("hiddenNodeIds"), decoded.hiddenNodeIds)
                    }
                }
                "reconcileCatalog" -> {
                    val decoded = CatalogMutation.reconcileCatalog(payload, domain = domain)
                    assertEquals(name, expected.strings("knownNodeIds"), decoded.knownNodeIds)
                    assertEquals(name, if (expected.isNull("selectedNodeId")) null else expected.getString("selectedNodeId"), decoded.selectedNodeId)
                    val expAuto = expected.getJSONObject("automation")
                    assertEquals(name, expAuto.getBoolean("enabled"), decoded.automation.enabled)
                    assertEquals(name, expAuto.strings("nodeIds"), decoded.automation.nodeIds)
                    assertEquals(name, expAuto.strings("russianEntryNodeIds"), decoded.automation.russianEntryNodeIds)
                    assertEquals(name, jsonStringMap(expected.getJSONObject("perAppTargets")), decoded.perAppTargets)
                    assertEquals(name, jsonStringMap(expected.getJSONObject("assignments")), decoded.assignments)
                }
                else -> fail("Unexpected op in golden fixture: $op")
            }
        }
        assertEquals(setOf("refreshPlan", "deleteNodes", "showNode", "reconcileCatalog"), opCounts.keys)
    }

    @Test fun decodersRejectMissingOrInvalidSchemaVersion() {
        val badVersions: List<Any?> = listOf(null, JSONObject.NULL, 0, 2, "1", true, 1.0, 1.5)
        val validSamples = listOf(
            "refreshPlan" to obj("action" to "discardCancelled", "apply" to false),
            "deleteNodes" to obj("ok" to false, "error" to "notFound"),
            "showNode" to obj("ok" to false, "error" to "notFound"),
            "reconcileCatalog" to obj(
                "knownNodeIds" to JSONArray(),
                "selectedNodeId" to JSONObject.NULL,
                "automation" to obj("enabled" to false, "nodeIds" to JSONArray(), "russianEntryNodeIds" to JSONArray()),
                "perAppTargets" to JSONObject(),
                "assignments" to JSONObject(),
            ),
        )
        for (bad in badVersions) {
            for ((kind, base) in validSamples) {
                val reply = base.copy()
                if (bad != null) reply.put("schemaVersion", bad)
                val failure = try {
                    when (kind) {
                        "refreshPlan" -> CatalogMutation.decodeRefreshPlan(reply)
                        "deleteNodes" -> CatalogMutation.decodeDeleteNodes(reply)
                        "showNode" -> CatalogMutation.decodeShowNode(reply)
                        "reconcileCatalog" -> CatalogMutation.decodeReconcileCatalog(reply)
                    }
                    null
                } catch (err: AppFailure) {
                    err.code
                }
                assertEquals("Expected invalid_input for $kind with schemaVersion=$bad", "invalid_input", failure)
            }
        }
    }

    @Test fun catalogDelegatesMergeDeleteShowAndReconcileToCatalogMutation() {
        val calls = mutableListOf<String>()
        val catalog = Catalog(
            obj(
                "version" to 1,
                "selectedNodeId" to "n1",
                "settings" to obj("perAppTargets" to obj("com.a" to "node:n2", "com.b" to "node:n1")),
                "automation" to obj("enabled" to true, "nodeIDs" to JSONArray(listOf("n1", "n2")), "russianEntryNodeIDs" to JSONArray(listOf("n2"))),
                "assignments" to obj("remote" to "route-1"),
                "subscriptions" to JSONArray(
                    listOf(
                        obj(
                            "id" to "remote",
                            "url" to "https://provider.example/sub",
                            "name" to "Provider",
                            "nodes" to JSONArray(
                                listOf(
                                    obj("id" to "n1", "name" to "Custom Alpha", "providerName" to "Alpha", "format" to "xrayProfile", "favorite" to true, "configurationRevision" to "rev-1", "config" to obj("outbounds" to JSONArray())),
                                    obj("id" to "n2", "name" to "Beta", "format" to "xrayProfile", "configurationRevision" to "rev-2", "config" to obj("outbounds" to JSONArray())),
                                ),
                            ),
                            "hiddenNodes" to JSONArray(),
                        ),
                    ),
                ),
            ),
            domain = { op, payload ->
                if (op == "subscriptionMerge") {
                    obj(
                        "nodes" to JSONArray(
                            listOf(
                                obj("position" to 0, "previousId" to "n1", "hidden" to false, "unchanged" to true, "config" to obj("outbounds" to JSONArray())),
                            ),
                        ),
                        "selection" to obj("action" to "keep", "candidates" to JSONArray()),
                        "skipped" to obj("count" to 1, "kinds" to JSONArray(listOf("unsupported"))),
                    )
                } else {
                    assertEquals("catalogMutation", op)
                    val subOp = payload.getString("op")
                    calls.add(subOp)
                    when (subOp) {
                        "refreshPlan" -> obj(
                            "schemaVersion" to 1,
                            "action" to "apply",
                            "apply" to true,
                            "nodePlans" to JSONArray(
                                listOf(
                                    obj(
                                        "position" to 0,
                                        "id" to "n1",
                                        "previousId" to "n1",
                                        "feedIndex" to 0,
                                        "hidden" to false,
                                        "keepRevision" to true,
                                        "favorite" to true,
                                        "groupOverrides" to JSONObject.NULL,
                                        "ipPreference" to "ipv4",
                                        "manualName" to "Custom Alpha",
                                        "providerName" to "Alpha Fresh",
                                        "lastSuccessAt" to 1700000000.0,
                                        "lastSuccessRevision" to "rev-1",
                                        "lastSuccessSession" to JSONObject.NULL,
                                    ),
                                ),
                            ),
                            "selectedAction" to "keep",
                            "selectedNodeId" to "n1",
                            "replacementCandidates" to JSONArray(),
                            "endedSelection" to false,
                            "hideURL" to true,
                            "skippedServers" to 1,
                            "skippedKinds" to "unsupported",
                            "formatLinks" to obj("raw" to "https://provider.example/raw"),
                        )
                        "deleteNodes" -> {
                            val targets = payload.strings("targetIds").toSet()
                            val subs = payload.objects("subscriptions")
                            val deletesLast = subs.any { sub ->
                                val ids = sub.strings("nodeIds")
                                ids.isNotEmpty() && ids.all { it in targets }
                            }
                            when {
                                payload.string("selectedNodeId") in targets ->
                                    obj("schemaVersion" to 1, "ok" to false, "error" to "cannotDeleteSelected")
                                deletesLast ->
                                    obj("schemaVersion" to 1, "ok" to false, "error" to "cannotDeleteLastNode")
                                else -> obj(
                                    "schemaVersion" to 1,
                                    "ok" to true,
                                    "selectedNodeId" to "n1",
                                    "subscriptions" to JSONArray(
                                        listOf(
                                            obj(
                                                "id" to "remote",
                                                "hideIds" to JSONArray(listOf("n2")),
                                                "removeIds" to JSONArray(),
                                                "nodeIds" to JSONArray(listOf("n1")),
                                                "hiddenNodeIds" to JSONArray(listOf("n2")),
                                            ),
                                        ),
                                    ),
                                    "remappedPerAppTargets" to obj("com.a" to "routing", "com.b" to "node:n1"),
                                    "automation" to obj("enabled" to true, "nodeIds" to JSONArray(listOf("n1")), "russianEntryNodeIds" to JSONArray()),
                                )
                            }
                        }
                        "showNode" -> obj(
                            "schemaVersion" to 1,
                            "ok" to true,
                            "subscriptionId" to "remote",
                            "nodeIds" to JSONArray(listOf("n1", "n2")),
                            "hiddenNodeIds" to JSONArray(),
                        )
                        "reconcileCatalog" -> obj(
                            "schemaVersion" to 1,
                            "knownNodeIds" to JSONArray(),
                            "selectedNodeId" to JSONObject.NULL,
                            "automation" to obj("enabled" to false, "nodeIds" to JSONArray(), "russianEntryNodeIds" to JSONArray()),
                            "perAppTargets" to obj("com.a" to "routing", "com.b" to "routing"),
                            "assignments" to JSONObject(),
                        )
                        else -> error("unexpected subOp $subOp")
                    }
                }
            },
        )

        // mergeNodes preserves Android manual/provider name split, keepRevision, favorite, metadata, and formatLinks.
        val merged = catalog.mergeNodes(
            imported = obj("profiles" to JSONArray(listOf(obj("name" to "Alpha Fresh", "format" to "xrayProfile", "config" to obj("outbounds" to JSONArray()))))),
            previous = catalog.source("remote").objects("nodes"),
            hidden = emptySet(),
            refused = emptySet(),
            explicitImport = false,
            providerHideURL = false,
            previousHideURL = true,
        )
        assertEquals(1, merged.nodes.size)
        assertEquals("Custom Alpha", merged.nodes.single().string("name"))
        assertEquals("Alpha Fresh", merged.nodes.single().string("providerName"))
        assertEquals("rev-1", merged.nodes.single().string("configurationRevision"))
        assertTrue(merged.nodes.single().optBoolean("favorite"))
        assertEquals("ipv4", merged.nodes.single().string("ipPreference"))
        assertTrue(merged.hideURL)
        assertEquals(1L, merged.skippedServers)
        assertEquals("unsupported", merged.skippedKinds)
        assertEquals(mapOf("raw" to "https://provider.example/raw"), merged.formatLinks)

        // Batch delete containing selected fails atomically without mutating nodes or perAppTargets.
        val refused = try {
            catalog.deleteNodes(listOf("n2", "n1"))
            null
        } catch (err: AppFailure) {
            err.code
        }
        assertEquals("invalid_input", refused)
        assertEquals(2, catalog.source("remote").objects("nodes").size)
        assertEquals("node:n2", catalog.data.mapObject("settings").getJSONObject("perAppTargets").getString("com.a"))

        // Valid delete hides n2, rewrites com.a -> routing, and reconciles automation automatically via production defaults.
        catalog.deleteNodes(listOf("n2"))
        assertEquals(listOf("n1"), catalog.source("remote").objects("nodes").map { it.getString("id") })
        assertEquals(listOf("n2"), catalog.source("remote").objects("hiddenNodes").map { it.getString("id") })
        assertEquals("routing", catalog.data.mapObject("settings").getJSONObject("perAppTargets").getString("com.a"))
        assertEquals(listOf("n1"), catalog.data.getJSONObject("automation").strings("nodeIDs"))
        assertTrue(catalog.data.getJSONObject("automation").strings("russianEntryNodeIDs").isEmpty())

        // Deleting the last remaining node fails atomically (even when unselected).
        catalog.data.put("selectedNodeId", "")
        val refusedLast = try {
            catalog.deleteNodes(listOf("n1"))
            null
        } catch (err: AppFailure) {
            err.code
        }
        assertEquals("invalid_input", refusedLast)
        assertEquals(listOf("n1"), catalog.source("remote").objects("nodes").map { it.getString("id") })
        catalog.data.put("selectedNodeId", "n1")

        // showNode restores n2.
        catalog.showNode("n2")
        assertEquals(listOf("n1", "n2"), catalog.source("remote").objects("nodes").map { it.getString("id") })
        assertTrue(catalog.source("remote").objects("hiddenNodes").isEmpty())

        // reconcileSelection with removedSourceId clears selection, assignment, perAppTargets, and automation via production defaults.
        catalog.reconcileSelection(removedSourceId = "remote", applyPerAppTargets = true)
        assertEquals("", catalog.selected)
        assertEquals(0, catalog.assignments.length())
        assertEquals("routing", catalog.data.mapObject("settings").getJSONObject("perAppTargets").getString("com.b"))
        assertFalse(catalog.data.getJSONObject("automation").optBoolean("enabled"))
        assertEquals(listOf("refreshPlan", "deleteNodes", "deleteNodes", "deleteNodes", "showNode", "reconcileCatalog"), calls)
    }

    @Test fun reconcileSelectionWithRemovedSourcePreservesUnrelatedMissingPerAppTargets() {
        val domain = fixtureDomain()
        val catalog = Catalog(
            obj(
                "version" to 1,
                "selectedNodeId" to "s1-n1",
                "settings" to obj(
                    "perAppTargets" to obj(
                        "app.missing" to "node:gone",
                        "app.removed" to "node:s2-n1",
                        "app.kept" to "node:s1-n1",
                    ),
                ),
                "automation" to obj("enabled" to false, "nodeIDs" to JSONArray(), "russianEntryNodeIDs" to JSONArray()),
                "assignments" to obj("s1" to "r1", "s2" to "r2"),
                "subscriptions" to JSONArray(
                    listOf(
                        obj("id" to "s1", "name" to "A", "nodes" to JSONArray(listOf(obj("id" to "s1-n1", "name" to "A1")))),
                        obj("id" to "s2", "name" to "B", "nodes" to JSONArray(listOf(obj("id" to "s2-n1", "name" to "B1")))),
                    ),
                ),
            ),
            domain = domain,
        )
        catalog.reconcileSelection(removedSourceId = "s2", applyPerAppTargets = true)
        val targets = catalog.data.mapObject("settings").getJSONObject("perAppTargets")
        assertEquals("node:gone", targets.getString("app.missing"))
        assertEquals("routing", targets.getString("app.removed"))
        assertEquals("node:s1-n1", targets.getString("app.kept"))
    }

    @Test fun cancelledOrStaleRevisionRefreshNeverReplacesNewerCatalogOrDiscardsLastUsableServer() {
        val domain = fixtureDomain()
        val catalog = Catalog(
            obj(
                "version" to 1,
                "selectedNodeId" to "last-usable",
                "subscriptions" to JSONArray(
                    listOf(
                        obj(
                            "id" to "feed",
                            "url" to "https://provider.example/sub",
                            "name" to "Provider",
                            "status" to "ready",
                            "nodes" to JSONArray(
                                listOf(
                                    obj(
                                        "id" to "last-usable",
                                        "name" to "Keep Me",
                                        "providerName" to "Last Usable",
                                        "format" to "xrayProfile",
                                        "configurationRevision" to "rev-keep",
                                        "config" to obj("outbounds" to JSONArray()),
                                    ),
                                ),
                            ),
                            "hiddenNodes" to JSONArray(),
                        ),
                    ),
                ),
            ),
            domain = domain,
        )
        val before = Catalog.canonical(catalog.data)

        // Cancelled refresh via Repository.checkRefreshGuard throws cancelled and leaves catalog untouched.
        val cancelGuard = try {
            Repository.checkRefreshGuard(
                expectedGeneration = 1L,
                currentGeneration = 2L,
                expectedRevision = 5L,
                currentRevision = 5L,
                domain = domain,
            )
            null
        } catch (err: AppFailure) {
            err.code
        }
        assertEquals("cancelled", cancelGuard)

        // Stale revision refresh via Repository.checkRefreshGuard throws cancelled and leaves catalog untouched.
        val staleGuard = try {
            Repository.checkRefreshGuard(
                expectedGeneration = 2L,
                currentGeneration = 2L,
                expectedRevision = 5L,
                currentRevision = 6L,
                domain = domain,
            )
            null
        } catch (err: AppFailure) {
            err.code
        }
        assertEquals("cancelled", staleGuard)

        // Cancelled and staleRevision outcomes in Catalog.mergeNodes reject before touching nodes.
        val emptyImport = obj("profiles" to JSONArray())
        for (attempt in listOf(
            { catalog.mergeNodes(emptyImport, catalog.source("feed").objects("nodes"), emptySet(), emptySet(), false, expectedRevision = 5L, currentRevision = 5L, outcome = "cancelled") },
            { catalog.mergeNodes(emptyImport, catalog.source("feed").objects("nodes"), emptySet(), emptySet(), false, expectedRevision = 5L, currentRevision = 6L, outcome = "staleRevision") },
        )) {
            val code = try {
                attempt()
                null
            } catch (err: AppFailure) {
                err.code
            }
            assertEquals("cancelled", code)
            assertEquals(before, Catalog.canonical(catalog.data))
            assertEquals("last-usable", catalog.selected)
            assertEquals(listOf("last-usable"), catalog.source("feed").objects("nodes").map { it.getString("id") })
        }

        // Matching generation and revision passes cleanly without throwing.
        Repository.checkRefreshGuard(
            expectedGeneration = 2L,
            currentGeneration = 2L,
            expectedRevision = 6L,
            currentRevision = 6L,
            domain = domain,
        )
    }
}
