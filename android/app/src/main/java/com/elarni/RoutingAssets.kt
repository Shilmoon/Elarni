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
    private fun sources(route: JSONObject) = route.getJSONObject("profile").let { profile ->
        mapOf("geoip" to profile.string("Geoipurl"), "geosite" to profile.string("Geositeurl")).filterValues { it.isNotEmpty() } }
    /** What [prepare] asks the core for. */
    fun request(catalog: Catalog, id: String, refresh: Boolean = false, only: String = "", requirements: GeodataRequirements = catalog.assetSelectors(id)): JSONObject {
        val route = catalog.route(id); val sources = sources(route)
        // After a rule edit the route keeps only the earlier download, to reduce again.
        val previous = route.string("assetRevision").ifEmpty { route.string("originalAssetRevision") }.takeIf { runCatching { directory(it) }.isSuccess }.orEmpty()
        val approved = route.mapObject("approvedResources")
        val approvedChains = JSONObject().apply { sources.forEach { (name, url) -> approved.optJSONArray(url)?.let { put(name, it) } } }
        return obj(
            "root" to root.absolutePath, "resourceKind" to "routingAssets", "previous" to previous,
            "files" to JSONObject(sources), "selectors" to JSONArray(requirements.selectors), "optional" to JSONArray(requirements.optional),
            "reduce" to (route.getJSONObject("profile").string("UseChunkFiles") == "true"), "refresh" to refresh, "file" to only,
            "proxy" to (Engine.fetchProxy ?: JSONObject.NULL), "approvedChains" to approvedChains)
    }
    fun prepare(catalog: Catalog, id: String, refresh: Boolean = false, only: String = "",
        ask: (String, JSONObject) -> JSONObject = { method, request -> Native.cancellable(method, request) }) {
        val route = catalog.route(id); val sources = sources(route)
        if (sources.isEmpty()) { route.remove("assetRevision"); route.put("geofileStatus", "ready").put("skippedGeodata", JSONArray()); return }
        // Direct and Block rules and domestic DNS domains may name codes the geofiles lack, which the core then skips; Proxy
        // rules and servers need their codes. The lists of the other profiles over the same links stay in the files too.
        val requirements = catalog.assetSelectors(id)
        val reply = ask("prepareRoutingAssets", request(catalog, id, refresh, only, requirements))
        Native.resourceReview(reply, catalog, id, sources)?.let { throw it }
        val revision = reply.string("assetRevision").takeIf(revisionPattern::matches) ?: throw AppFailure("assets_unavailable")
        route.put("assetRevision", revision)
            .put("geofiles", reply.optJSONArray("geofiles") ?: JSONArray())
            .put("geofileStatus", reply.string("geofileStatus", "ready"))
            .put("geofileError", JSONObject.NULL)
            .put("reductionStatus", reply.string("reductionStatus"))
            .put("skippedGeodata", reply.optJSONArray("skippedGeodata") ?: JSONArray())
            .put("nextGeoRefreshAt", now() + 7 * 86400).put("geoFailures", 0).put("assetLists", requirements.digest)
        route.remove("originalAssetRevision")
    }
    fun retire(keep: Set<String>) {
        Native.call("retireRoutingAssets", obj("root" to root.absolutePath, "keep" to JSONArray(keep.filter(revisionPattern::matches)), "legacyUUID" to false))
    }
}
