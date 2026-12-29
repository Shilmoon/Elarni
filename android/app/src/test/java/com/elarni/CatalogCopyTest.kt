package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** A copy of a catalog shares its servers' `config` objects, so an edit that changes one in place would change the running
 *  and the saved catalog too. */
class CatalogCopyTest {
    private val group = obj("name" to "Exit", "type" to "select", "options" to JSONArray(listOf("a", "b")), "selected" to "a")
    private fun groups() = JSONArray(listOf(group.copy()))
    private fun withOutbounds(node: JSONObject) = node.apply {
        val outbounds = getJSONObject("config").getJSONArray("outbounds").apply { getJSONObject(0).put("tag", "Exit") }
        listOf("a", "b").forEach { outbounds.put(obj("tag" to it, "protocol" to "blackhole")) }
    }
    private fun route(id: String, vararg fields: Pair<String, Any?>): JSONObject {
        val profile = storedProfile("Name" to "Route $id", "RouteOrder" to "block-proxy-direct", *fields)
        return obj("id" to id, "name" to "Route $id", "enabled" to true, "edited" to false, "profile" to profile, "original" to profile.copy(),
            "lists" to JSONObject(), "routeModel" to obj("rules" to JSONArray()))
    }
    private fun catalog() = Catalog(obj("version" to 2, "revision" to 3L, "installationID" to "a".repeat(64), "selectedNodeId" to "n1",
        "subscriptions" to JSONArray(listOf(
            obj("id" to "sub-a", "name" to "Sub A", "url" to "https://a.example/sub", "status" to "ready", "metadata" to obj("hideURL" to false),
                "nodes" to JSONArray(listOf(withOutbounds(xrayNode("n1", groups = groups())), xrayNode("n2").put("lastSuccessAt", 1700000000.0))),
                "hiddenNodes" to JSONArray(listOf(withOutbounds(xrayNode("h1", groups = groups())))),
                "moved" to obj("from" to "a", "to" to "b", "hidden" to false), "fetchOptions" to obj("userAgent" to "x")),
            obj("id" to "sub-b", "name" to "Sub B", "status" to "ready", "metadata" to obj("hideURL" to false), "nodes" to JSONArray(listOf(xrayNode("b1"),
                obj("id" to "t1", "name" to "Telegram", "format" to "telegram", "config" to obj("url" to "tg://proxy?server=127.0.0.1"))))))),
        "profiles" to JSONArray(listOf(route("r1").put("policy", serverPolicy("sub-b", "b1")), route("r2"))),
        "assignments" to obj("sub-a" to "r1"), "policyGroups" to JSONArray(),
        "settings" to tunnelSettings("perAppTargets" to obj("com.example.app" to "node:n2"), "perAppProcesses" to JSONArray(listOf("com.example.app"))),
        "automation" to obj("enabled" to false, "nodeIDs" to JSONArray(listOf("n1", "n2"))),
    )).apply { testReleaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS }
    private fun configs(catalog: Catalog) = catalog.sources.flatMap { it.objects("nodes") + it.objects("hiddenNodes") }.associate { it.string("id") to it.getJSONObject("config") }

    @Test fun aCopyReadsAsTheTextDoesAndSharesOnlyTheServersConfigurations() {
        val catalog = catalog()
        // What text turns into another type or value: a whole double, a small long, an empty place and a Kotlin list.
        catalog.data.put("numbers", JSONArray(listOf(60.0, 60.5, 7L, 1L shl 40, true, "s"))).put("config", obj("not" to "a server's")).put("nothing", JSONObject.NULL)
        val text = JSONObject(catalog.data.toString()); val copy = catalog.copy()
        assertEquals(text.toString(), copy.data.toString())
        fun types(value: Any?): Any? = when (value) {
            is JSONObject -> value.keys().asSequence().associateWith { types(value.get(it)) }
            is JSONArray -> (0 until value.length()).map { types(value.get(it)) }
            else -> value?.javaClass
        }
        assertEquals(types(text), types(copy.data))
        val copied = configs(copy)
        configs(catalog).forEach { (id, config) -> assertSame(id, config, copied[id]) }
        // Every other object is the copy's own.
        fun objects(value: Any?): List<Any> = when (value) {
            is JSONObject -> listOf<Any>(value) + value.keys().asSequence().filter { !(value.has("format") && it == "config") }.flatMap { objects(value.get(it)) }
            is JSONArray -> listOf<Any>(value) + (0 until value.length()).flatMap { objects(value.get(it)) }
            else -> emptyList()
        }
        val own = java.util.IdentityHashMap<Any, Unit>().apply { objects(copy.data).forEach { put(it, Unit) } }
        assertTrue(objects(catalog.data).none(own::containsKey))
    }

    // An import compiles its servers, which needs the running app's settings: AndroidE2E checks it with every other command.
    @Test fun noEditOfACopyReachesTheCatalogItWasCopiedFrom() {
        val feedNode = xrayNode("n1", host = "moved.example")
        fun imported(vararg nodes: JSONObject) = obj("profiles" to JSONArray(nodes.map { obj("name" to it.string("name"), "format" to "xrayProfile", "config" to it.getJSONObject("config")) }))
        fun refresh(catalog: Catalog, vararg nodes: JSONObject) = catalog.refresh("sub-a",
            fetchFeed = { obj("url" to "https://a.example/sub", "body" to "vless://x", "headers" to JSONObject()) },
            importProfiles = { _, _, _ -> imported(*nodes) }, validateRefused = { _, _, _ -> })
        val backup1 = catalog().apply { route("r1").remove("policy"); data.put("version", 1) }.backup().document
        val backup2 = PolicyRouting.buildBackupV2Export(catalog()).exportDocument
        val group1 = obj("id" to "g1", "name" to "Group", "strategy" to "select", "selectedMemberId" to "m1",
            "members" to JSONArray(listOf(obj("id" to "m1", "server" to obj("subscriptionId" to "sub-b", "nodeId" to "b1")))))
        val edits = linkedMapOf<String, (Catalog) -> Unit>(
            "group" to { it.selectGroup("n1", "Exit", "b") },
            "updateNodeConfig" to { it.replaceNodeConfig("b1", "{}", importProfiles = { _, _, _ -> imported(feedNode) }) },
            "favorite, renameNode, nodeIP" to { it.node("n1").put("favorite", true).put("name", "Mine").put("ipPreference", "ipv6") },
            "started" to { it.node("n1").put("lastSuccessAt", 1.0).put("lastSuccessRevision", "rev-n1") },
            "deleteNode" to { it.applyPolicyRemoval(setOf("sub-a" to "n2"), "repair"); it.deleteNodes(listOf("n2")) },
            "showNode" to { it.showNode("h1"); it.reconcilePolicy() },
            "refresh, unchanged" to { refresh(it, withOutbounds(xrayNode("n1", groups = groups())), xrayNode("n2"), withOutbounds(xrayNode("h1", groups = groups()))) },
            "refresh, changed" to { refresh(it, feedNode) },
            "refresh after a group choice" to { it.selectGroup("n1", "Exit", "b"); refresh(it, withOutbounds(xrayNode("n1", groups = groups()))) },
            "failed refresh" to { it.refreshFailed("sub-a", "fetch_failed", true) },
            "awaitApproval" to { it.awaitApproval("sub-a", JSONArray(listOf("cleartext_http"))) },
            "hideSubscriptionMove" to { it.hideMove("sub-a") },
            "addSubscription" to { it.addSource("https://new.example/sub") },
            "restore v1" to { it.restoreBackup(backup1.copy()) },
            "restore v2" to { it.restoreBackupV2(backup2.copy()) },
            "upsertPolicyGroup, selectPolicyMember, deletePolicyGroup" to { it.upsertPolicyGroup(group1.copy()); it.selectPolicyMemberOffline("g1", "m1"); it.deletePolicyGroup("g1") },
            "updateRoutingPolicy" to { it.updateRoutingPolicy("r1", serverPolicy("sub-a", "n2")) },
            "duplicateRouting" to { it.duplicateRouting("r1") },
            "resetRouting" to { it.resetRouting("r1") },
            "assignRouting" to { it.assignRouting("sub-b", "r2") },
            "routes" to { it.route("r2").put("enabled", false); it.data.put("profiles", JSONArray(it.routes.filter { route -> route.string("id") != "r1" })); it.reconcilePolicy() },
            "reconcileSelection" to { it.reconcileSelection(removedSourceId = "sub-b", applyPerAppTargets = true) },
            "settings" to { it.data.getJSONObject("settings").put("socksPort", 1).getJSONObject("perAppTargets").put("com.example.app", "direct") },
            "automation" to { it.data.getJSONObject("automation").put("enabled", true).getJSONArray("nodeIDs").put("b1") },
        )
        edits.forEach { (name, edit) ->
            val catalog = catalog(); val before = catalog.data.toString(); val candidate = catalog.copy()
            // The copy starts with every configuration of the first one, so this says something.
            configs(catalog).forEach { (id, config) -> assertSame("$name: $id", config, configs(candidate)[id]) }
            edit(candidate)
            assertNotEquals("$name changed nothing", before, candidate.data.toString())
            assertEquals(name, before, catalog.data.toString())
            // Nor does an edit of a copy made from it, such as the published one, reach it.
            val saved = candidate.data.toString()
            candidate.copy().chooseEveryOption()
            assertEquals(name, saved, candidate.data.toString())
        }
    }
    private fun Catalog.chooseEveryOption() = nodes.forEach { node ->
        node.mapObject("config").objects("elarniGroups").forEach { group -> group.strings("options").forEach { selectGroup(node.string("id"), group.string("name"), it) } }
    }

    // What compiles reads the settings too, which needs the running app: AndroidE2E checks each of its commands so.
    @Test fun whatReadsACatalogChangesNoConfiguration() {
        val catalog = catalog(); val before = catalog.data.toString()
        listOf<(Catalog) -> Any?>(
            { it.coreBackups() }, { it.assetSelectors("r1") }, { PolicyRouting.buildBackupV2Export(it) }, { PolicyRouting.oversizedPolicies(it) }, { PolicyRouting.buildImpactSnapshot(it) },
            { RoutingExplain.buildExplainCatalog(it) }, { PolicyPickerHelper.serverCandidates(it).map { server -> server.ineligibleReason } }, { it.linkableIds(it.nodes) },
            { it.share("n1", false, qr = { text -> obj("text" to text) }) }, { it.shareLinks(listOf("b1"), convert = { "vless://x" }, qr = { text -> obj("text" to text) }) },
            { it.nodes.map(Catalog::probeKeys) }, { it.nodes.map(Catalog::endpoint) }, { it.nodes.map(::protocolParts) },
        ).forEachIndexed { index, read ->
            read(catalog)
            assertEquals("reader $index", before, catalog.data.toString())
        }
    }
}
