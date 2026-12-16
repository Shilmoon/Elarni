package com.elarni

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

class RoutingAssets(context: Context) {
    private val root = File(context.noBackupFilesDir, "routing-assets").apply { mkdirs() }
    companion object {
        private val revisionPattern = Regex("^[a-f0-9]{64}$")
        /**
         * The full geofiles [route]'s lists are read from on the Routing tab, as routingOverview's `files`: {"sites": the
         * geosite path, "networks": the geoip path}, each only when it is on disk. [prepare] keeps each download as
         * `<name>.original.dat` beside the reduced `<name>.dat` in the revision it commits. After a rule edit the route
         * keeps only `originalAssetRevision`, the download it reduces again, until [prepare] commits; reduction off still
         * keeps the original. [root] is the assets directory.
         */
        fun originals(root: File, route: JSONObject): JSONObject {
            val files = JSONObject()
            val revision = route.string("assetRevision").ifEmpty { route.string("originalAssetRevision") }
            if (!revisionPattern.matches(revision)) return files
            listOf("geosite" to "sites", "geoip" to "networks").forEach { (name, key) ->
                File(File(root, revision), "$name.original.dat").takeIf { it.isFile }?.let { files.put(key, it.absolutePath) }
            }
            return files
        }
        /** Stable SHA-256 digest of a managed domain list's parsed entries. */
        fun managedListDigest(domains: JSONArray): String = PolicyRouting.managedListDigest(domains)
        /**
         * Dependency digest for routing profile [routeId] covering geofiles (`assetRevision` and original SHA-256 digests),
         * managed list revisions (`listRevisions`), route-local `policy`, reachable `policyGroups`, and cross-source target
         * servers' configuration revisions and IP preferences.
         */
        fun dependencyDigest(catalog: Catalog, routeId: String): String {
            val route = catalog.route(routeId)
            val policy = route.optJSONObject("policy")
            val referencedGroups = LinkedHashSet<String>()
            policy?.objects("rules")?.forEach { rule ->
                rule.optJSONObject("target")?.takeIf { it.string("kind") == "group" }?.let { referencedGroups.add(it.string("groupId")) }
            }
            val groups = catalog.policyGroups.filter { it.string("id") in referencedGroups }
            val targets = JSONArray(Automation.policyReferencedServers(route, catalog.sources, catalog.policyGroups).map { srv ->
                val nid = srv.string("id")
                obj("id" to nid, "rev" to srv.string("configurationRevision", nid), "ip" to srv.string("ipPreference"))
            })
            val digests = Automation.geofileDigests(route)?.let { JSONObject(it) } ?: JSONObject()
            return PolicyRouting.sha256Hex(Catalog.canonical(obj(
                "assetRevision" to route.string("assetRevision"),
                "geofileDigests" to digests,
                "listRevisions" to route.mapObject("listRevisions"),
                "policy" to (policy ?: JSONObject.NULL),
                "groups" to JSONArray(groups),
                "targets" to targets,
            )).toByteArray(Charsets.UTF_8))
        }
    }
    /** [originals] of [route] in this app's assets. */
    fun originals(route: JSONObject) = originals(root, route)
    fun directory(revision: String): String {
        if (revision.isEmpty()) return ""
        if (!revisionPattern.matches(revision)) throw AppFailure("invalid_assets")
        val file = File(root, revision)
        if (!file.isDirectory) throw AppFailure("assets_unavailable")
        return file.absolutePath
    }
    fun prepare(catalog: Catalog, id: String, refresh: Boolean = false, only: String = "") {
        val route = catalog.route(id)
        val profile = route.getJSONObject("profile")
        val sources = mapOf("geoip" to profile.string("Geoipurl"), "geosite" to profile.string("Geositeurl")).filterValues { it.isNotEmpty() }
        if (sources.isEmpty()) { route.remove("assetRevision"); route.put("geofileStatus", "ready").put("skippedGeodata", JSONArray()); return }
        // After a rule edit the route keeps only the earlier download, to reduce again.
        val previous = route.string("assetRevision").ifEmpty { route.string("originalAssetRevision") }.takeIf { runCatching { directory(it) }.isSuccess }.orEmpty()
        // Direct and Block rules and domestic DNS domains may name codes the geofiles lack, which the core then skips; Proxy
        // rules and servers need their codes. The lists of the other profiles over the same links stay in the files too.
        val lists = catalog.assetSelectors(id); val (selectors, optional) = lists
        val approved = route.mapObject("approvedResources")
        val approvedChains = JSONObject().apply { sources.forEach { (name, url) -> approved.optJSONArray(url)?.let { put(name, it) } } }
        val reply = Native.cancellable("prepareRoutingAssets", obj(
            "root" to root.absolutePath, "resourceKind" to "routingAssets", "previous" to previous,
            "files" to JSONObject(sources), "selectors" to JSONArray(selectors.toList()), "optional" to JSONArray(optional.toList()),
            "reduce" to (profile.string("UseChunkFiles") == "true"), "refresh" to refresh, "file" to only,
            "proxy" to (Engine.fetchProxy ?: JSONObject.NULL), "approvedChains" to approvedChains))
        Native.resourceReview(reply, catalog, id, sources)?.let { throw it }
        val revision = reply.string("assetRevision").takeIf(revisionPattern::matches) ?: throw AppFailure("assets_unavailable")
        route.put("assetRevision", revision)
            .put("geofiles", reply.optJSONArray("geofiles") ?: JSONArray())
            .put("geofileStatus", reply.string("geofileStatus", "ready"))
            .put("geofileError", JSONObject.NULL)
            .put("reductionStatus", reply.string("reductionStatus"))
            .put("skippedGeodata", reply.optJSONArray("skippedGeodata") ?: JSONArray())
            .put("nextGeoRefreshAt", now() + 7 * 86400).put("geoFailures", 0).put("assetLists", Automation.assetLists(lists))
        route.remove("originalAssetRevision")
    }
    fun retire(keep: Set<String>) {
        Native.call("retireRoutingAssets", obj("root" to root.absolutePath, "keep" to JSONArray(keep.filter(revisionPattern::matches)), "legacyUUID" to false))
    }
}
