package com.elarni

import org.json.JSONObject
import java.util.UUID

/** What a refresh the app began itself downloads, which holds no lock: the [requests] its [command] on [id] makes, as the catalog
 *  was then. The change that applies it asks [reply] instead of the network, and one that asks for anything else, since the
 *  address, the options, the approvals or the rules changed meanwhile, is not this download's. */
internal class ScheduledDownload(
    val command: String,
    val id: String,
    private val requests: List<Pair<String, JSONObject>>,
    private val ask: (String, JSONObject, String, () -> Unit) -> JSONObject = Native::cancellable,
    private val end: (String) -> Unit = Native::cancelOperation,
    private val proxy: () -> String? = { Engine.fetchProxy },
) {
    private val replies = HashMap<String, Result<JSONObject>>()
    @Volatile private var operation = ""
    /** The user's own refresh took its place, or it went [rerouted]. */
    @Volatile var replaced = false
        private set
    /** Something else ended it, such as a Connect, a Stop, a Cancel or a network change, which is no failure. */
    var ended = false
        private set
    val failed get() = replies.values.any { it.isFailure }
    /** It puts geofiles in the folder that no route names yet, so nothing there may be swept meanwhile. */
    val files get() = requests.any { it.first == "prepareRoutingAssets" }

    // The way a request goes does not matter to who applies its answer.
    private fun key(method: String, request: JSONObject) = method + Catalog.canonical(request.copy().apply { remove("proxy") })

    // This app is outside its own VPN: a request made before the tunnel came up goes around it.
    private fun outdated(request: JSONObject) = (request.opt("proxy") as? String) != proxy()

    fun run() {
        for ((method, request) in requests) {
            operation = UUID.randomUUID().toString()
            // Looked at once the operation can be cancelled: whoever ends this later ends it too.
            val reply = try { Result.success(ask(method, request, operation) { if (replaced || outdated(request)) throw AppFailure("fetch_cancelled") }) }
                catch (error: AppFailure) { if (error.code in listOf("cancelled", "fetch_cancelled")) { ended = true; return }; Result.failure(error) }
            replies[key(method, request)] = reply
            // The review comes first; what applies this stops there too.
            if (reply.getOrNull()?.has("warning") == true) return
        }
    }
    fun replace() { replaced = true; end(operation) }
    /** A tunnel came up: what would go around it ends, and is made again through it. */
    fun rerouted() { if (requests.any { outdated(it.second) }) replace() }
    fun reply(method: String, request: JSONObject): JSONObject = (replies[key(method, request)] ?: throw AppFailure("fetch_cancelled")).getOrThrow()

    companion object {
        /** What the scheduled [command] on [id] writes there: another refresh of it since then left another mark. Null once
         *  [id] is gone. */
        fun mark(catalog: Catalog, command: String, id: String): String? {
            val item = (if (command == "refresh") catalog.sources else catalog.routes).firstOrNull { it.string("id") == id } ?: return null
            return Catalog.canonical(obj(*when (command) {
                "refresh" -> arrayOf("status", "nextRefreshAt", "failures", "refreshError", "lastSuccessfulFetch")
                "refreshManaged" -> arrayOf("nextManagedRefreshAt", "managedFailures", "managedError", "listRevisions")
                else -> arrayOf("nextGeoRefreshAt", "geoFailures", "assetRevision")
            }.map { it to item.opt(it) }.toTypedArray()))
        }
    }
}
