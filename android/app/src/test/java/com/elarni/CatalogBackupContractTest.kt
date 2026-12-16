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

        private fun validIds(ids: List<String>, n: Int, seen: MutableSet<String>) =
            ids.size == n && ids.all { it.isNotEmpty() && seen.add(it) }
        private fun toJsonMap(m: Map<String, String>) = JSONObject().apply { m.forEach { (k, v) -> put(k, v) } }

        private fun fakeRestore(payload: JSONObject): JSONObject {
            val subs = payload.objects("subscriptions"); val routes = payload.objects("routes")
            val host = payload.getJSONObject("hostIds")
            val hSrc = host.strings("sourceIds"); val hNode = host.strings("nodeIds"); val hRoute = host.strings("routeIds")
            val total = subs.sumOf { it.objects("nodes").size + it.objects("hiddenNodes").size }
            val seenHost = HashSet<String>()
            if (!validIds(hSrc, subs.size, seenHost) || !validIds(hNode, total, seenHost) || !validIds(hRoute, routes.size, seenHost)) return invalidReply()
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
        val cases = JSONObject(fixtureFile().readText()).objects("cases")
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
        val xrayCfg = compilableXrayConfig()
        val tgCfg = obj("url" to "tg://proxy?server=proxy.example&port=443&secret=000102030405060708090a0b0c0d0e0f")
        val routeProfile = obj("Name" to "Shared Rules", "GlobalProxy" to true, "BlockSites" to JSONArray(listOf("example.invalid")),
            "RemoteDNSType" to "DoU", "DomesticDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1", "DomesticDNSIP" to "1.1.1.1")
        data class Writer(val name: String, val doc: JSONObject, val directNodeId: String, val wantName: String, val wantProvider: String,
                          val wantSelected: Boolean, val wantIp: String, val wantNodes: Int, val wantRoutes: Int, val wantStatus: String)
        val writers = listOf(
            Writer("desktop", obj("version" to 1, "selectedNodeId" to "desk-n1",
                "subscriptions" to JSONArray(listOf(obj("id" to "desk-local", "name" to "My servers", "manualRouting" to true,
                    "nodes" to JSONArray(listOf(
                        obj("id" to "desk-n1", "name" to "Custom NL", "providerName" to "NL-1", "format" to "xrayProfile", "config" to xrayCfg.copy(), "groupOverrides" to obj("PROXY" to "two"), "ipPreference" to "ipv6", "favorite" to true),
                        obj("id" to "desk-tg", "name" to "TG", "format" to "telegram", "config" to tgCfg.copy()),
                    )),
                    "hiddenNodes" to JSONArray(listOf(obj("id" to "desk-h1", "name" to "Hidden NL", "format" to "xrayProfile", "config" to xrayCfg.copy())))))),
                "routes" to JSONArray(listOf(obj("id" to "desk-r1", "profile" to routeProfile.copy(), "providerProfile" to routeProfile.copy(), "providerSubscriptionId" to "desk-local", "enabled" to true, "edited" to true))),
                "assignments" to obj("desk-local" to "desk-r1")),
                "desk-n1", "Custom NL", "NL-1", true, "ipv6", 2, 1, "ready"),
            Writer("android", obj("version" to 1, "selectedNodeId" to JSONObject.NULL,
                "subscriptions" to JSONArray(listOf(obj("id" to "and-remote", "name" to "Provider", "url" to "https://provider.invalid/sub", "shareLink" to "https://provider.invalid/sub",
                    "fallbackHosts" to JSONArray(listOf("fallback.invalid")), "fetchOptions" to obj("userAgent" to "Elarni/1.0", "refreshHours" to "12"), "manualRouting" to true,
                    "nodes" to JSONArray(listOf(obj("id" to "and-n1", "name" to "Renamed", "providerName" to "Orig", "format" to "xrayProfile", "config" to xrayCfg.copy(), "groupOverrides" to obj("PROXY" to "two"), "ipPreference" to "ipv4", "favorite" to true))),
                    "hiddenNodes" to JSONArray(listOf(obj("id" to "and-h1", "name" to "Hidden", "format" to "xrayProfile", "config" to xrayCfg.copy())))))),
                "routes" to JSONArray(listOf(
                    obj("id" to "and-r1", "profile" to routeProfile.copy(), "providerProfile" to routeProfile.copy(), "providerSubscriptionId" to "and-remote", "enabled" to true, "edited" to false),
                    obj("id" to "and-r2", "profile" to routeProfile.copy(), "enabled" to false, "edited" to true),
                )),
                "assignments" to obj("and-remote" to "and-r1")),
                "and-n1", "Renamed", "Orig", false, "ipv4", 1, 2, "needsApproval"),
            Writer("apple", obj("version" to 1, "selectedNodeId" to "app-n1",
                "subscriptions" to JSONArray(listOf(obj("id" to "app-sub", "name" to "Apple Sub", "url" to "https://provider.invalid/feed",
                    "fallbackHosts" to JSONArray(), "fetchOptions" to JSONObject(), "manualRouting" to true,
                    "nodes" to JSONArray(listOf(
                        obj("id" to "app-n1", "name" to "My Apple Node", "providerName" to "NL-Apple", "format" to "xrayProfile", "config" to xrayCfg.copy(), "groupOverrides" to obj("PROXY" to "two"), "ipPreference" to JSONObject.NULL, "favorite" to true),
                        obj("id" to "app-tg", "name" to "TG", "format" to "telegram", "config" to tgCfg.copy(), "groupOverrides" to JSONObject(), "ipPreference" to JSONObject.NULL),
                    )),
                    "hiddenNodes" to JSONArray(listOf(obj("id" to "app-h1", "name" to "Hidden Apple", "format" to "xrayProfile", "config" to xrayCfg.copy(), "groupOverrides" to JSONObject(), "ipPreference" to JSONObject.NULL)))))),
                "routes" to JSONArray(listOf(obj("id" to "app-r1", "profile" to routeProfile.copy(), "providerProfile" to routeProfile.copy(), "providerSubscriptionId" to "app-sub", "enabled" to true, "edited" to true))),
                "assignments" to obj("app-sub" to "app-r1")),
                "app-n1", "My Apple Node", "NL-Apple", true, "", 2, 1, "needsApproval"),
        )

        for (w in writers) {
            var identityCalls = 0
            val catalog = jvmCatalog(obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf("com.directHit")),
                "perAppTargets" to obj("com.directHit" to "node:${w.directNodeId}")))
            val moved = catalog.restoreBackup(w.doc.copy(), fakeBackupBridge(), { identityCalls++; Catalog.canonical(it.getJSONObject("config")) },
                ::fakeDecode, { _, _ -> JSONObject() })
            assertEquals(w.name, 0, identityCalls); assertTrue(w.name, moved.isEmpty())
            val sub = catalog.sources.single(); val node = sub.objects("nodes")[0]; val route = catalog.routes[0]
            assertTrue(w.name, sub.optBoolean("manualRouting")); assertEquals(w.name, w.wantStatus, sub.string("status"))
            assertEquals(w.name, w.wantNodes, sub.objects("nodes").size); assertEquals(w.name, 1, sub.objects("hiddenNodes").size)
            assertTrue(w.name, node.optBoolean("favorite")); assertEquals(w.name, w.wantName, node.string("name"))
            assertEquals(w.name, w.wantProvider, node.string("providerName"))
            assertEquals(w.name, w.wantIp, node.string("ipPreference"))
            assertEquals(w.name, "two", node.getJSONObject("config").objects("elarniGroups").single().string("selected"))
            assertEquals(w.name, if (w.wantSelected) node.getString("id") else "", catalog.selected)
            assertEquals(w.name, "node:${node.getString("id")}", catalog.data.mapObject("settings").mapObject("perAppTargets").getString("com.directHit"))
            assertEquals(w.name, w.wantRoutes, catalog.routes.size)
            assertEquals(w.name, "provider", route.string("source")); assertEquals(w.name, sub.getString("id"), route.string("providerSubscriptionId"))
            assertTrue(w.name, route.has("original"))
            assertEquals(w.name, route.getString("id"), catalog.assignments.string(sub.getString("id")))
        }

        val desktopDoc = writers[0].doc
        val c2 = jvmCatalog()
        c2.restoreBackup(desktopDoc.copy().put("selectedNodeId", "desk-h1"), fakeBackupBridge(), { null }, ::fakeDecode, { _, _ -> JSONObject() })
        assertTrue(c2.selected.isEmpty())

        val baseline = jvmCatalog()
        baseline.restoreBackup(desktopDoc.copy(), fakeBackupBridge(), { null }, ::fakeDecode, { _, _ -> JSONObject() })
        val before = Catalog.canonical(baseline.data)
        val err = runCatching { baseline.restoreBackup(desktopDoc.copy().put("assignments", obj("missing" to "desk-r1")), fakeBackupBridge(), { null }, ::fakeDecode, { _, _ -> JSONObject() }) }.exceptionOrNull() as? AppFailure
        assertEquals("invalid_backup", err?.code); assertEquals(before, Catalog.canonical(baseline.data))
    }
}
