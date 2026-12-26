package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class CatalogBackupContractTest {
    private fun compilableXrayConfig(portA: Int = 1081, portB: Int = 1082, withGroup: Boolean = true): JSONObject {
        val outbounds = mutableListOf(obj("tag" to "one", "protocol" to "socks", "settings" to obj("servers" to JSONArray(listOf(obj("address" to "127.0.0.1", "port" to portA))))))
        if (withGroup) {
            outbounds += obj("tag" to "two", "protocol" to "socks", "settings" to obj("servers" to JSONArray(listOf(obj("address" to "127.0.0.1", "port" to portB)))))
            outbounds += obj("tag" to "PROXY", "protocol" to "blackhole")
        }
        return obj("outbounds" to JSONArray(outbounds)).apply {
            if (withGroup) {
                put("elarniGroups", JSONArray(listOf(obj("name" to "PROXY", "type" to "select", "options" to JSONArray(listOf("one", "two")), "selected" to "one"))))
                put("routing", obj("rules" to JSONArray(listOf(obj("type" to "field", "network" to "tcp,udp", "outboundTag" to "PROXY")))))
            }
        }
    }

    private fun xrayNode(id: String, port: Int, providerName: String? = null, favorite: Boolean = false,
                         groupOverrides: Map<String, String>? = null, ipPreference: String? = null): JSONObject =
        obj("id" to id, "name" to id, "format" to "xrayProfile", "config" to compilableXrayConfig(port, port + 1, groupOverrides != null)).apply {
            providerName?.let { put("providerName", it) }; if (favorite) put("favorite", true)
            groupOverrides?.let { put("groupOverrides", JSONObject().apply { it.forEach { (k, v) -> put(k, v) } }) }
            ipPreference?.let { put("ipPreference", it) }
        }

    private fun jvmCatalog(settings: JSONObject = JSONObject()) = Catalog(obj(
        "version" to 1, "installationID" to "a".repeat(64), "subscriptions" to JSONArray(),
        "profiles" to JSONArray(), "assignments" to JSONObject(), "settings" to settings,
    ))

    private fun fakeDecode(content: String, @Suppress("UNUSED_PARAMETER") keepSystemDns: Boolean) =
        obj("action" to "add", "profile" to JSONObject(content))

    @Test fun goldenFixtureDecodesAndMatchesAllCasesWithoutJni() {
        val fixture = fixture("catalog_backup.json")
        assertEquals(1, fixture.getInt("schemaVersion"))
        val cases = fixture.objects("cases")
        assertTrue("expected 30+ fixture cases", cases.size >= 30)
        cases.forEach { entry ->
            val name = entry.getString("name")
            assertEquals(name, "catalogBackup", entry.getString("operation"))
            val payload = entry.getJSONObject("payload"); val expected = entry.getJSONObject("response")
            assertEquals(name, 1, expected.getInt("schemaVersion"))
            val fixtureBridge = CatalogBackup { op, _ -> assertEquals("catalogBackup", op); expected }
            if (payload.getString("op") == "exportPlan") {
                val decoded = fixtureBridge.exportPlan(payload)
                assertEquals(name, expected.getBoolean("ok"), decoded.ok)
                assertEquals(name, expected.strings("includedSourceIds"), decoded.includedSourceIds)
                assertEquals(name, expected.string("selectedNodeId").ifEmpty { null }, decoded.selectedNodeId)
            } else {
                val decoded = fixtureBridge.restorePlan(payload)
                assertEquals(name, expected.getBoolean("ok"), decoded.ok)
                assertEquals(name, expected.strings("manualRoutingSourceIds"), decoded.manualRoutingSourceIds)
                assertEquals(name, expected.strings("movedApps"), decoded.movedApps)
            }
        }
    }

    @Test fun strictSchemaVersionValidationRejectsMalformedReplies() {
        val cases = fixtureCases("catalog_backup.json")
        val validExport = cases.first { it.getJSONObject("payload").string("op") == "exportPlan" && it.getJSONObject("response").optBoolean("ok") }.getJSONObject("response")
        val validRestore = cases.first { it.getJSONObject("payload").string("op") == "restorePlan" && it.getJSONObject("response").optBoolean("ok") }.getJSONObject("response")
        for (bad in listOf<Any?>(null, JSONObject.NULL, 0, 2, "1", true, 1.5)) {
            val bridge = CatalogBackup { _, p ->
                val base = (if (p.string("op") == "exportPlan") validExport else validRestore).copy()
                if (bad == null) base.remove("schemaVersion") else base.put("schemaVersion", bad)
                base
            }
            assertEquals("export $bad", "invalid_backup", (runCatching { bridge.exportPlan(obj("op" to "exportPlan")) }.exceptionOrNull() as? AppFailure)?.code)
            assertEquals("restore $bad", "invalid_backup", (runCatching { bridge.restorePlan(obj("op" to "restorePlan")) }.exceptionOrNull() as? AppFailure)?.code)
        }
    }

    @Test fun pinnedRegressionHiddenDirectIdFallsBackToShownIdentityMatch() {
        val catalog = jvmCatalog(obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf("com.app", "com.gone")),
            "perAppTargets" to obj("com.app" to "node:dev-h", "com.gone" to "node:missing", "com.direct" to "direct")))
        catalog.putSource(obj("id" to "mine", "name" to "Mine", "nodes" to JSONArray(listOf(xrayNode("dev-h", 1081)))))
        val backup = obj("version" to 1, "selectedNodeId" to "other-shown", "routes" to JSONArray(), "assignments" to JSONObject(),
            "subscriptions" to JSONArray(listOf(
                obj("id" to "s1", "name" to "S1", "nodes" to JSONArray(listOf(xrayNode("other-shown", 1085))),
                    "hiddenNodes" to JSONArray(listOf(xrayNode("dev-h", 1086)))),
                obj("id" to "s2", "name" to "S2", "nodes" to JSONArray(listOf(xrayNode("shown-1", 1081), xrayNode("shown-2", 1081))),
                    "hiddenNodes" to JSONArray()),
            )))
        var n = 0
        val moved = catalog.restoreBackup(backup, CatalogBackup(),
            { if (it.string("format") == "xrayProfile") Catalog.canonical(it.getJSONObject("config")) else null },
            ::fakeDecode, { _, _ -> JSONObject() }, { "id-${++n}" })
        val shown1Id = catalog.sources[1].objects("nodes")[0].getString("id")
        val targets = catalog.data.mapObject("settings").mapObject("perAppTargets")
        assertEquals("node:$shown1Id", targets.getString("com.app"))
        assertEquals("routing", targets.getString("com.gone"))
        assertEquals("direct", targets.getString("com.direct"))
        assertEquals(listOf("com.gone"), moved)
    }

    @Test fun crossWriterRestorePreservesHiddenNodesProviderProfileManualRoutingAndSkipsIdentityOnDirectHits() {
        val writers = fixture("catalog_backup_writers.json").objects("writers")
        assertEquals(3, writers.size)
        for (w in writers) {
            val name = w.getString("name"); val doc = w.getJSONObject("doc")
            val directNodeId = doc.objects("subscriptions")[0].objects("nodes")[0].getString("id")
            var identityCalls = 0
            val catalog = jvmCatalog(obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf("com.directHit")),
                "perAppTargets" to obj("com.directHit" to "node:$directNodeId")))
            val moved = catalog.restoreBackup(doc.copy(), CatalogBackup(), { identityCalls++; Catalog.canonical(it.getJSONObject("config")) },
                ::fakeDecode, { _, _ -> JSONObject() })
            assertEquals(name, 0, identityCalls); assertTrue(name, moved.isEmpty())
            val sub = catalog.sources.single(); val node = sub.objects("nodes")[0]; val route = catalog.routes[0]
            assertTrue(name, sub.optBoolean("manualRouting")); assertEquals(name, if (name == "desktop") "ready" else "needsApproval", sub.string("status"))
            assertEquals(name, w.getInt("wantNodes"), sub.objects("nodes").size); assertEquals(name, 1, sub.objects("hiddenNodes").size)
            assertTrue(name, node.optBoolean("favorite")); assertEquals(name, w.getString("wantName"), node.string("name"))
            assertEquals(name, w.getString("wantProvider"), node.string("providerName"))
            assertEquals(name, w.string("wantIp"), node.string("ipPreference"))
            assertEquals(name, "two", node.getJSONObject("config").objects("elarniGroups").single().string("selected"))
            assertEquals(name, if (w.getBoolean("wantSelected")) node.getString("id") else "", catalog.selected)
            assertEquals(name, "node:${node.getString("id")}", catalog.data.mapObject("settings").mapObject("perAppTargets").getString("com.directHit"))
            assertEquals(name, w.getInt("wantRoutes"), catalog.routes.size)
            assertEquals(name, "provider", route.string("source")); assertEquals(name, sub.getString("id"), route.string("providerSubscriptionId"))
            assertTrue(name, route.has("original"))
            assertEquals(name, route.getString("id"), catalog.assignments.string(sub.getString("id")))
        }

        val desktopDoc = writers[0].getJSONObject("doc")
        val c2 = jvmCatalog()
        c2.restoreBackup(desktopDoc.copy().put("selectedNodeId", "desk-h1"), CatalogBackup(), { null }, ::fakeDecode, { _, _ -> JSONObject() })
        assertTrue(c2.selected.isEmpty())

        val baseline = jvmCatalog()
        baseline.restoreBackup(desktopDoc.copy(), CatalogBackup(), { null }, ::fakeDecode, { _, _ -> JSONObject() })
        val before = Catalog.canonical(baseline.data)
        val err = runCatching { baseline.restoreBackup(desktopDoc.copy().put("assignments", obj("missing" to "desk-r1")), CatalogBackup(), { null }, ::fakeDecode, { _, _ -> JSONObject() }) }.exceptionOrNull() as? AppFailure
        assertEquals("invalid_backup", err?.code); assertEquals(before, Catalog.canonical(baseline.data))
    }
}
