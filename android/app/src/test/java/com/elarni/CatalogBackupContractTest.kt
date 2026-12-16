package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class CatalogBackupContractTest {
    companion object {
        private fun fixtureFile(): File {
            var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
            while (dir != null) {
                val candidate = File(dir, "native/elarni-domain/tests/fixtures/catalog_backup.json")
                if (candidate.isFile) return candidate
                dir = dir.parentFile
            }
            throw IllegalStateException("Missing native/elarni-domain/tests/fixtures/catalog_backup.json")
        }

        /** Pure JVM stand-in for `catalogBackup` verified against every case in `catalog_backup.json`. */
        fun fakeDomain(operation: String, payload: JSONObject): JSONObject {
            assertEquals("catalogBackup", operation)
            return when (val op = payload.string("op")) {
                "exportPlan" -> fakeExport(payload)
                "restorePlan" -> fakeRestore(payload)
                else -> throw IllegalArgumentException("unexpected op: $op")
            }
        }

        fun fakeBackupBridge() = CatalogBackup(::fakeDomain)

        private fun fakeExport(payload: JSONObject): JSONObject {
            val incIds = mutableListOf<String>(); val incSet = HashSet<String>(); val shown = HashSet<String>()
            val excSet = HashSet<String>(); val exc = mutableListOf<JSONObject>()
            payload.objects("subscriptions").forEach { s ->
                val id = s.getString("id"); val hide = s.opt("hideUrl") as? Boolean
                val reason = when {
                    hide == true || s.getBoolean("hasHiddenLocalNode") -> "sharing_disabled"
                    !s.getBoolean("isLocal") && hide == null -> "sharing_refresh_required"
                    else -> null
                }
                if (reason != null) { excSet += id; exc += obj("id" to id, "name" to s.getString("name"), "reason" to reason) }
                else { incSet += id; incIds += id; shown += s.strings("shownNodeIds") }
            }
            val keptRoutes = mutableListOf<String>(); val keptSet = HashSet<String>()
            payload.objects("routes").forEach { r ->
                val p = r.string("providerSubscriptionId")
                if (p.isEmpty() || p !in excSet) { keptSet += r.getString("id"); keptRoutes += r.getString("id") }
            }
            if (incIds.isEmpty() && keptRoutes.isEmpty() && exc.isNotEmpty()) {
                return obj("schemaVersion" to 1, "ok" to false, "error" to exc.first().getString("reason"),
                    "includedSourceIds" to JSONArray(), "excluded" to JSONArray(exc), "keptRouteIds" to JSONArray(),
                    "keptAssignments" to JSONObject(), "selectedNodeId" to JSONObject.NULL)
            }
            val keptAssign = JSONObject().apply {
                val raw = payload.mapObject("assignments")
                raw.keys().asSequence().sorted().forEach { k -> if (k in incSet && raw.getString(k) in keptSet) put(k, raw.getString(k)) }
            }
            val sel = payload.string("selectedNodeId").takeIf { it.isNotEmpty() && it in shown }
            return obj("schemaVersion" to 1, "ok" to true, "error" to JSONObject.NULL,
                "includedSourceIds" to JSONArray(incIds), "excluded" to JSONArray(exc),
                "keptRouteIds" to JSONArray(keptRoutes), "keptAssignments" to keptAssign,
                "selectedNodeId" to (sel ?: JSONObject.NULL))
        }

        private fun invalidReply() = obj("schemaVersion" to 1, "ok" to false, "error" to "invalid_backup",
            "sourceIdMap" to JSONObject(), "shownNodeIdMap" to JSONObject(), "allNodeIdMap" to JSONObject(),
            "routeIdMap" to JSONObject(), "routeProviderMap" to JSONObject(), "assignments" to JSONObject(),
            "manualRoutingSourceIds" to JSONArray(), "selectedNodeId" to JSONObject.NULL,
            "restoredTargetNodeIds" to JSONObject(), "remappedPerAppTargets" to JSONObject(), "movedApps" to JSONArray())

        private fun validIds(ids: List<String>, n: Int) = ids.size == n && ids.all(String::isNotEmpty) && ids.toSet().size == n
        private fun toJsonMap(m: Map<String, String>) = JSONObject().apply { m.forEach { (k, v) -> put(k, v) } }

        private fun fakeRestore(payload: JSONObject): JSONObject {
            val subs = payload.objects("subscriptions"); val routes = payload.objects("routes")
            val host = payload.getJSONObject("hostIds")
            val hSrc = host.strings("sourceIds"); val hNode = host.strings("nodeIds"); val hRoute = host.strings("routeIds")
            val total = subs.sumOf { it.objects("nodes").size + it.objects("hiddenNodes").size }
            if (!validIds(hSrc, subs.size) || !validIds(hNode, total) || !validIds(hRoute, routes.size)) return invalidReply()
            val srcMap = sortedMapOf<String, String>(); val shownMap = sortedMapOf<String, String>(); val allMap = sortedMapOf<String, String>()
            val manual = mutableListOf<String>(); val shownXray = HashMap<String, String>(); val byIdent = HashMap<String, String>()
            var nc = 0
            subs.forEachIndexed { i, s ->
                val oid = s.getString("id"); if (oid.isEmpty() || oid in srcMap) return invalidReply()
                val nid = hSrc[i]; srcMap[oid] = nid; if (s.getBoolean("manualRouting")) manual += nid
                s.objects("nodes").forEach { n ->
                    val id = n.getString("id"); if (id.isEmpty() || id in allMap) return invalidReply()
                    val nn = hNode[nc++]; shownMap[id] = nn; allMap[id] = nn
                    if (n.getString("format") == "xrayProfile") {
                        shownXray[id] = nn
                        n.string("identity").takeIf(String::isNotEmpty)?.let { byIdent.putIfAbsent(it, nn) }
                    }
                }
                s.objects("hiddenNodes").forEach { n ->
                    val id = n.getString("id"); if (id.isEmpty() || id in allMap) return invalidReply()
                    allMap[id] = hNode[nc++]
                }
            }
            val routeMap = sortedMapOf<String, String>(); val provMap = sortedMapOf<String, String>()
            routes.forEachIndexed { i, r ->
                val oid = r.getString("id"); if (oid.isEmpty() || oid in routeMap) return invalidReply()
                val nid = hRoute[i]; routeMap[oid] = nid
                r.string("providerSubscriptionId").takeIf(String::isNotEmpty)?.let { srcMap[it]?.let { ns -> provMap[nid] = ns } }
            }
            val assigns = sortedMapOf<String, String>()
            payload.mapObject("assignments").let { raw ->
                raw.keys().forEach { k ->
                    val ns = srcMap[k] ?: return invalidReply()
                    val nr = routeMap[raw.getString(k)] ?: return invalidReply()
                    assigns[ns] = nr
                }
            }
            val prevById = HashMap<String, JSONObject>()
            payload.objects("previousNodes").forEach { prevById.putIfAbsent(it.getString("id"), it) }
            fun resolve(oldId: String): String? {
                if (oldId.isEmpty()) return null
                shownXray[oldId]?.let { return it }
                val p = prevById[oldId]?.takeIf { it.getString("format") == "xrayProfile" } ?: return null
                return byIdent[p.string("identity").ifEmpty { return null }]
            }
            val targetIds = sortedMapOf<String, String>(); val remapped = sortedMapOf<String, String>(); val moved = mutableListOf<String>()
            payload.strings("perAppServerIds").forEach { id -> resolve(id)?.let { targetIds[id] = it } }
            payload.optJSONObject("perAppTargets")?.let { targets ->
                targets.keys().forEach { app ->
                    val v = targets.getString(app)
                    if (!v.startsWith("node:")) remapped[app] = v
                    else resolve(v.substring(5))?.let { targetIds[v.substring(5)] = it; remapped[app] = "node:$it" }
                        ?: run { remapped[app] = "routing"; moved += app }
                }
            }
            val rank = HashMap<String, Int>()
            payload.strings("perAppProcesses").forEachIndexed { idx, p -> rank.putIfAbsent(p, idx) }
            moved.sortWith(compareBy<String> { rank[it] ?: Int.MAX_VALUE }.thenBy { it })
            val sel = payload.string("selectedNodeId").takeIf(String::isNotEmpty)?.let(shownXray::get)
            return obj("schemaVersion" to 1, "ok" to true, "error" to JSONObject.NULL,
                "sourceIdMap" to toJsonMap(srcMap), "shownNodeIdMap" to toJsonMap(shownMap), "allNodeIdMap" to toJsonMap(allMap),
                "routeIdMap" to toJsonMap(routeMap), "routeProviderMap" to toJsonMap(provMap), "assignments" to toJsonMap(assigns),
                "manualRoutingSourceIds" to JSONArray(manual), "selectedNodeId" to (sel ?: JSONObject.NULL),
                "restoredTargetNodeIds" to toJsonMap(targetIds), "remappedPerAppTargets" to toJsonMap(remapped), "movedApps" to JSONArray(moved))
        }
    }

    private fun xrayNode(id: String, host: String, providerName: String? = null, favorite: Boolean = false,
                         groupOverrides: Map<String, String>? = null, ipPreference: String? = null): JSONObject {
        val cfg = obj("outbounds" to JSONArray(listOf(obj("protocol" to "vless", "settings" to obj("address" to host, "port" to 443)))))
        if (groupOverrides != null) cfg.put("elarniGroups", JSONArray(groupOverrides.entries.map { (g, c) ->
            obj("name" to g, "options" to JSONArray(listOf("one", c)), "selected" to "one")
        }))
        return obj("id" to id, "name" to id, "format" to "xrayProfile", "config" to cfg).apply {
            providerName?.let { put("providerName", it) }; if (favorite) put("favorite", true)
            groupOverrides?.let { put("groupOverrides", JSONObject().apply { it.forEach { (k, v) -> put(k, v) } }) }
            ipPreference?.let { put("ipPreference", it) }
        }
    }

    private fun jvmCatalog(settings: JSONObject = JSONObject()) = Catalog(obj(
        "version" to 1, "installationID" to "a".repeat(64), "subscriptions" to JSONArray(),
        "profiles" to JSONArray(), "assignments" to JSONObject(), "settings" to settings,
    ))

    private fun fakeDecode(content: String, @Suppress("UNUSED_PARAMETER") keepSystemDns: Boolean) =
        obj("action" to "add", "profile" to JSONObject(content))

    @Test fun goldenFixtureDecodesAndMatchesAllCasesWithoutJni() {
        val fixture = JSONObject(fixtureFile().readText())
        assertEquals(1, fixture.getInt("schemaVersion"))
        val cases = fixture.objects("cases")
        assertTrue("expected 30+ fixture cases", cases.size >= 30)
        cases.forEach { entry ->
            val name = entry.getString("name")
            assertEquals(name, "catalogBackup", entry.getString("operation"))
            val payload = entry.getJSONObject("payload"); val expected = entry.getJSONObject("response")
            assertEquals(name, 1, expected.getInt("schemaVersion"))
            assertEquals(name, Catalog.canonical(expected), Catalog.canonical(fakeDomain("catalogBackup", payload)))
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
        for (bad in listOf<Any?>(null, JSONObject.NULL, 0, 2, "1", true, 1.5)) {
            val bridge = CatalogBackup { _, _ -> JSONObject().apply { if (bad != null) put("schemaVersion", bad); put("ok", true) } }
            assertEquals("export $bad", "invalid_backup", (runCatching { bridge.exportPlan(obj("op" to "exportPlan")) }.exceptionOrNull() as? AppFailure)?.code)
            assertEquals("restore $bad", "invalid_backup", (runCatching { bridge.restorePlan(obj("op" to "restorePlan")) }.exceptionOrNull() as? AppFailure)?.code)
        }
    }

    @Test fun pinnedRegressionHiddenDirectIdFallsBackToShownIdentityMatch() {
        val catalog = jvmCatalog(obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf("com.app", "com.gone")),
            "perAppTargets" to obj("com.app" to "node:dev-h", "com.gone" to "node:missing", "com.direct" to "direct")))
        catalog.putSource(obj("id" to "mine", "name" to "Mine", "nodes" to JSONArray(listOf(xrayNode("dev-h", "shared.example")))))
        val backup = obj("version" to 1, "selectedNodeId" to "other-shown", "routes" to JSONArray(), "assignments" to JSONObject(),
            "subscriptions" to JSONArray(listOf(
                obj("id" to "s1", "name" to "S1", "nodes" to JSONArray(listOf(xrayNode("other-shown", "other.example"))),
                    "hiddenNodes" to JSONArray(listOf(xrayNode("dev-h", "different.example")))),
                obj("id" to "s2", "name" to "S2", "nodes" to JSONArray(listOf(xrayNode("shown-1", "shared.example"), xrayNode("shown-2", "shared.example"))),
                    "hiddenNodes" to JSONArray()),
            )))
        var n = 0
        val moved = catalog.restoreBackup(backup, fakeBackupBridge(),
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
        var identityCalls = 0
        val catalog = jvmCatalog(obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf("com.directHit")),
            "perAppTargets" to obj("com.directHit" to "node:shown-1")))
        val backup = obj("version" to 1, "selectedNodeId" to "shown-1",
            "subscriptions" to JSONArray(listOf(obj(
                "id" to "remote-sub", "name" to "Provider Sub", "url" to "https://provider.invalid/feed", "manualRouting" to true,
                "nodes" to JSONArray(listOf(
                    xrayNode("shown-1", "eu.example", providerName = "EU-Provider", favorite = true, groupOverrides = mapOf("PROXY" to "two"), ipPreference = "ipv6"),
                    obj("id" to "tg-1", "name" to "TG", "format" to "telegram",
                        "config" to obj("url" to "tg://proxy?server=proxy.example&port=443&secret=000102030405060708090a0b0c0d0e0f")),
                )),
                "hiddenNodes" to JSONArray(listOf(xrayNode("hidden-1", "hidden.example"))),
            ))),
            "routes" to JSONArray(listOf(obj("id" to "r-prov", "profile" to obj("Name" to "Rules"),
                "providerProfile" to obj("Name" to "Orig"), "providerSubscriptionId" to "remote-sub", "enabled" to true, "edited" to true))),
            "assignments" to obj("remote-sub" to "r-prov"))

        val moved = catalog.restoreBackup(backup, fakeBackupBridge(), { identityCalls++; Catalog.canonical(it.getJSONObject("config")) },
            ::fakeDecode, { _, _ -> JSONObject() })
        assertEquals(0, identityCalls); assertTrue(moved.isEmpty())
        val sub = catalog.sources.single(); val node = sub.objects("nodes")[0]; val route = catalog.routes.single()
        assertTrue(sub.optBoolean("manualRouting")); assertEquals("needsApproval", sub.string("status"))
        assertEquals(2, sub.objects("nodes").size); assertEquals(1, sub.objects("hiddenNodes").size)
        assertTrue(node.optBoolean("favorite")); assertEquals("EU-Provider", node.string("providerName"))
        assertEquals("ipv6", node.string("ipPreference"))
        assertEquals("two", node.getJSONObject("config").objects("elarniGroups").single().string("selected"))
        assertEquals(node.getString("id"), catalog.selected)
        assertEquals("node:${node.getString("id")}", catalog.data.mapObject("settings").mapObject("perAppTargets").getString("com.directHit"))
        assertEquals("provider", route.string("source")); assertEquals(sub.getString("id"), route.string("providerSubscriptionId"))
        assertEquals(route.getString("id"), catalog.assignments.string(sub.getString("id")))

        val c2 = jvmCatalog()
        c2.restoreBackup(backup.copy().put("selectedNodeId", "hidden-1"), fakeBackupBridge(), { null }, ::fakeDecode, { _, _ -> JSONObject() })
        assertTrue(c2.selected.isEmpty())

        val before = Catalog.canonical(catalog.data)
        val err = runCatching { catalog.restoreBackup(backup.copy().put("assignments", obj("missing" to "r-prov")), fakeBackupBridge(), { null }, ::fakeDecode, { _, _ -> JSONObject() }) }.exceptionOrNull() as? AppFailure
        assertEquals("invalid_backup", err?.code); assertEquals(before, Catalog.canonical(catalog.data))
    }
}
