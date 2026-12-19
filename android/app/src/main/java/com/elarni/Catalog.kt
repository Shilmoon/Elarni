package com.elarni

import android.content.Context
import android.os.Build
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI

class ResourceReview(val catalog: Catalog, val routeID: String, val url: String, val warning: JSONObject, val kind: String = "") : Exception()

/** A backup to seal, and the subscriptions it left out: each a name and a reason, sharing_disabled or sharing_refresh_required. */
data class Backup(val document: JSONObject, val excluded: List<JSONObject>)
/** Result of a batched `perAppTargetEligibility` v1 domain evaluation. */
data class PerAppTargetEligibility(val chained: List<String>, val missing: List<String>, val chainedServers: List<String>)

/** Subscription download options validated by Rust `subscriptionFetchOptions`. */
data class ValidatedFetchOptions(
    val fallbackHosts: List<String>,
    val fetchOptions: JSONObject,
    val transportValidation: JSONObject,
)

/** Typed bridge to the shared Rust `catalogBackup` v1 FFI operation; injectable for 100% JNI-free JVM tests. */
class CatalogBackup(private val domain: (String, JSONObject) -> JSONObject = Native::domain) {
    data class Excluded(val id: String, val name: String, val reason: String)
    data class ExportPlan(
        val ok: Boolean, val error: String?, val includedSourceIds: List<String>, val excluded: List<Excluded>,
        val keptRouteIds: List<String>, val keptAssignments: Map<String, String>, val selectedNodeId: String?,
    )
    data class RestorePlan(
        val ok: Boolean, val error: String?, val sourceIdMap: Map<String, String>, val shownNodeIdMap: Map<String, String>,
        val allNodeIdMap: Map<String, String>, val routeIdMap: Map<String, String>, val routeProviderMap: Map<String, String>,
        val assignments: Map<String, String>, val manualRoutingSourceIds: List<String>, val selectedNodeId: String?,
        val restoredTargetNodeIds: Map<String, String>, val remappedPerAppTargets: Map<String, String>, val movedApps: List<String>,
    )

    private fun invoke(payload: JSONObject): JSONObject {
        val reply = domain("catalogBackup", payload)
        val version = reply.opt("schemaVersion")
        if ((version !is Int && version !is Long) || (version as Number).toLong() != 1L || reply.opt("ok") !is Boolean) {
            throw AppFailure("invalid_backup")
        }
        return reply
    }
    private fun stringList(obj: JSONObject, key: String): List<String> {
        val array = obj.optJSONArray(key) ?: throw AppFailure("invalid_backup")
        return List(array.length()) { array.opt(it) as? String ?: throw AppFailure("invalid_backup") }
    }
    private fun stringMap(obj: JSONObject, key: String): Map<String, String> {
        val map = obj.optJSONObject(key) ?: throw AppFailure("invalid_backup")
        return LinkedHashMap<String, String>(map.length()).apply {
            map.keys().forEach { k -> put(k, map.opt(k) as? String ?: throw AppFailure("invalid_backup")) }
        }
    }
    private fun optionalString(obj: JSONObject, key: String): String? =
        if (!obj.has(key) || obj.isNull(key)) null else obj.opt(key) as? String ?: throw AppFailure("invalid_backup")

    fun exportPlan(payload: JSONObject): ExportPlan {
        val r = invoke(payload)
        val rawExc = r.optJSONArray("excluded") ?: throw AppFailure("invalid_backup")
        val exc = List(rawExc.length()) { i ->
            val o = rawExc.optJSONObject(i) ?: throw AppFailure("invalid_backup")
            Excluded(o.opt("id") as? String ?: throw AppFailure("invalid_backup"),
                o.opt("name") as? String ?: throw AppFailure("invalid_backup"),
                o.opt("reason") as? String ?: throw AppFailure("invalid_backup"))
        }
        return ExportPlan(r.getBoolean("ok"), optionalString(r, "error"), stringList(r, "includedSourceIds"),
            exc, stringList(r, "keptRouteIds"), stringMap(r, "keptAssignments"), optionalString(r, "selectedNodeId"))
    }

    fun restorePlan(payload: JSONObject): RestorePlan {
        val r = invoke(payload)
        return RestorePlan(r.getBoolean("ok"), optionalString(r, "error"), stringMap(r, "sourceIdMap"),
            stringMap(r, "shownNodeIdMap"), stringMap(r, "allNodeIdMap"), stringMap(r, "routeIdMap"),
            stringMap(r, "routeProviderMap"), stringMap(r, "assignments"), stringList(r, "manualRoutingSourceIds"),
            optionalString(r, "selectedNodeId"), stringMap(r, "restoredTargetNodeIds"),
            stringMap(r, "remappedPerAppTargets"), stringList(r, "movedApps"))
    }
}

/** Value catalog: every editor works on a copy; only Repository publishes it.
 *  A [snapshot] is a published copy that nothing edits, such as the one the screens read many times in a frame:
 *  it reads its lists and settings once. */
class Catalog(
    val data: JSONObject,
    private val snapshot: Boolean = false,
    internal val domain: (String, JSONObject) -> JSONObject = Native::domain,
) {
    /** Test-only release checkpoint override; production callers always leave null and enforce compiled [PolicyRouting.RELEASE_CHECKPOINT]. */
    internal var testReleaseCheckpoint: PolicyRouting.PolicyReleaseCheckpoint? = null
    internal val effectiveReleaseCheckpoint: PolicyRouting.PolicyReleaseCheckpoint
        get() = testReleaseCheckpoint ?: PolicyRouting.RELEASE_CHECKPOINT
    private val read = if (snapshot) java.util.concurrent.ConcurrentHashMap<String, Any>() else null
    @Suppress("UNCHECKED_CAST")
    private fun <T : Any> once(name: String, value: () -> T): T = if (read == null) value() else read.getOrPut(name, value) as T
    val version: Int get() = data.optInt("version", PolicyRouting.CATALOG_VERSION_V1)
    val isV2: Boolean get() = version == PolicyRouting.CATALOG_VERSION_V2
    val revision: Long get() = data.optLong("revision", 0L)
    val sources get() = once("sources") { data.objects("subscriptions") }
    val routes get() = once("routes") { data.objects("profiles") }
    val policyGroups get() = once("policyGroups") { data.objects("policyGroups") }
    val policyBindings get() = once("policyBindings") { data.objects("policyBindings") }
    val hasPolicyState: Boolean get() = policyGroups.isNotEmpty() || routes.any { it.has("policy") && !it.isNull("policy") }
    fun needsBackupV2(): Boolean = hasPolicyState
    val assignments get() = data.mapObject("assignments")
    val settings get() = once("settings") { Settings.defaults().merge(data.mapObject("settings")) }
    val selected get() = data.string("selectedNodeId")
    val nodes get() = once("nodes") { sources.flatMap { it.objects("nodes") } }
    val selectedName get() = nodes.firstOrNull { it.string("id") == selected }?.string("name")
    /** The servers a per-app target can name: the shown ones that a tunnel compiles. */
    val targetServers get() = once("targetServers") { nodes.filter { it.string("format") == "xrayProfile" }.map { it.string("id") }.toSet() }
    /** [targetServers] in catalog order, each with its name, its subscription's name and its [endpoint]: the per-app editor's
     *  target menu and its Recent connections name them so ([PerAppList.serverLabels]). */
    val targetServerList get() = once("targetServerList") {
        sources.flatMap { source -> source.objects("nodes").filter { it.string("format") == "xrayProfile" }
            .map { PerAppList.TargetServer(it.string("id"), it.string("name"), source.string("name"), endpoint(it)) } }
    }
    /** The listed apps whose server target is none of [targetServers]: compiling the tunnel fails for them. With [context],
     *  apps that share a UID take one rule, as compiling does ([Catalog.danglingTargets]). */
    fun danglingTargets(context: Context? = null) = Catalog.danglingTargets(settings, targetServers) { name ->
        context?.let { runCatching { it.packageManager.getApplicationInfo(name, 0).uid }.getOrNull() }
    }
    /** The listed apps whose server target dials through another server: compiling the tunnel fails for them. With [context],
     *  apps that share a UID take one rule, as compiling does ([Catalog.chainedTargets]). */
    fun chainedTargets(
        context: Context? = null,
        domain: (JSONObject) -> JSONObject = { Native.domain("perAppTargetEligibility", it) },
    ) = Catalog.chainedTargets(
        settings,
        nodes,
        uid = { name ->
            context?.let { runCatching { it.packageManager.getApplicationInfo(name, 0).uid }.getOrNull() }
        },
        domain = domain,
    )
    /** Gives the apps routed through [ids], servers that leave the shown ones, the routing rules instead ([Catalog.routeInstead]). */
    fun routeInstead(ids: Collection<String>) {
        val value = data.mapObject("settings")
        val moved = Catalog.routeInstead(value, ids)
        if (moved !== value) data.put("settings", moved)
    }
    fun copy() = Catalog(data.copy(), domain = domain).also { it.testReleaseCheckpoint = testReleaseCheckpoint }
    fun source(id: String) = sources.firstOrNull { it.string("id") == id } ?: throw AppFailure("not_found")
    fun nodeOrNull(id: String): JSONObject? = if (read != null) once("nodeIndex") { nodes.associateBy { it.string("id") } }[id] else nodes.firstOrNull { it.string("id") == id }
    fun node(id: String) = nodeOrNull(id) ?: throw AppFailure("not_found")
    fun route(id: String) = routes.firstOrNull { it.string("id") == id } ?: throw AppFailure("not_found")
    fun sourceFor(id: String) = sources.firstOrNull { it.objects("nodes").any { node -> node.string("id") == id } } ?: throw AppFailure("not_found")
    fun routeFor(id: String): JSONObject? {
        val routeId = assignments.string(sourceFor(id).string("id"))
        return routes.firstOrNull { it.string("id") == routeId && it.optBoolean("enabled", true) }
    }
    private fun put(key: String, value: JSONObject) {
        val items = data.objects(key).toMutableList()
        val at = items.indexOfFirst { it.string("id") == value.string("id") }
        if (at < 0) items.add(value) else items[at] = value
        data.put(key, JSONArray(items))
    }
    fun putSource(value: JSONObject) = put("subscriptions", value)
    fun putRoute(value: JSONObject) = put("profiles", value)
    fun policyGroup(id: String) = policyGroups.firstOrNull { it.string("id") == id } ?: throw AppFailure("not_found")
    fun putPolicyGroup(value: JSONObject) = put("policyGroups", value)
    fun removePolicyGroup(id: String) { data.put("policyGroups", JSONArray(policyGroups.filter { it.string("id") != id })) }
    /** Lazily upgrades a v1 catalog to v2 only when writing a feature v1 cannot express (policy groups or route policy). */
    fun ensureV2() {
        if (version == PolicyRouting.CATALOG_VERSION_V1) {
            data.put("version", PolicyRouting.CATALOG_VERSION_V2)
            if (!data.has("revision")) data.put("revision", 1L)
            if (!data.has("policyGroups")) data.put("policyGroups", JSONArray())
        }
    }
    fun validate() {
        // Edits reach the limits; only an unreadable catalog is corrupt.
        if (sources.size > 1024 || routes.size > 256 || nodes.size > 4096) throw AppFailure("catalog_limit")
        if (data.optInt("version") !in listOf(PolicyRouting.CATALOG_VERSION_V1, PolicyRouting.CATALOG_VERSION_V2) || !installationPattern.matches(data.string("installationID"))) throw AppFailure("storage_corrupt")
        for (items in listOf(sources, routes, nodes)) {
            val ids = items.map { it.string("id") }
            if (ids.toSet().size != ids.size || ids.any { !idPattern.matches(it) }) throw AppFailure("storage_corrupt")
        }
        if ((sources + nodes).any { it.string("name").length > 1024 }) throw AppFailure("catalog_limit")
        sources.forEach { source ->
            if (source.has("url") && safeURL(source.string("url")) == null) throw AppFailure("storage_corrupt")
        }
        nodes.forEach {
            if (it.string("format") !in listOf("xrayProfile", "telegram") || it.optJSONObject("config") == null) throw AppFailure("storage_corrupt")
        }
        routes.forEach { if (it.optJSONObject("profile") == null || it.optJSONObject("routeModel") == null) throw AppFailure("storage_corrupt") }
        if (selected.isNotEmpty() && nodes.none { it.string("id") == selected && it.string("format") == "xrayProfile" }) throw AppFailure("storage_corrupt")
        assignments.keys().forEach { source(it); route(assignments.getString(it)) }
        data.put("settings", Settings.normalize(settings, data.optJSONObject("inboundCredentials")))
        PolicyRouting.validateCatalogV2(this)
    }
    /** Raises the old 256 TCP / 128 UDP defaults once; they refuse new TUN flows under daily load. Later choices are kept. */
    fun migrateSessionLimits(): Boolean {
        if (data.optBoolean("sessionLimitsMigrated")) return false
        val value = settings
        if (value.getInt("tcpMaxConnections") == 256) value.put("tcpMaxConnections", 2048)
        if (value.getInt("udpMaxConnections") == 128) value.put("udpMaxConnections", 1024)
        data.put("settings", value).put("sessionLimitsMigrated", true)
        return true
    }
    /** Resolves a DNS pair saved while "Use profile DNS" was its own switch; see [DnsChoice.migrate]. Before [validate]. */
    fun migrateDNS(): Boolean {
        val value = settings
        if (!DnsChoice.migrate(value)) return false
        data.put("settings", value)
        return true
    }
    /** Clears a previously accepted legacy updateFeedURL (e.g. port 65536 or >2048 UTF-8 bytes within 2048 code units)
     *  before [validate] so upgrades never lock the user out of connecting or editing settings. */
    fun migrateUpdateFeed(): Boolean {
        val value = data.optJSONObject("settings") ?: return false
        val feed = value.string("updateFeedURL")
        if (feed.isEmpty() || UpdateCheck.isHttps(feed) || !UpdateCheck.isLegacyPersistedFeed(feed)) return false
        value.put("updateFeedURL", "")
        data.put("settings", value)
        return true
    }
    /** Allowing other apps makes the key their broadcasts carry, once: turning it off and on keeps the apps working. */
    fun ensureControlKey(): Boolean {
        if (!settings.optBoolean("allowExternalControl") || data.string("externalControlKey").isNotEmpty()) return false
        data.put("externalControlKey", RemoteControl.newKey())
        return true
    }
    /** [imported]'s servers as new ones, in its order: a local import or a restore pairs nothing with stored servers. */
    fun freshNodes(imported: JSONObject): List<JSONObject> {
        val nodes = imported.objects("profiles").mapIndexed { index, item -> item.copy().apply {
            if (string("format") == "telegram" && has("url")) put("config", obj("url" to get("url")))
            put("id", newId()).put("feedIndex", index).put("favorite", false).put("configurationRevision", newId())
        } }
        if (nodes.isEmpty() || nodes.size > 4096 || nodes.any(::unusableFormat)) throw AppFailure("unsupported_profile")
        return nodes
    }
    private fun unusableFormat(node: JSONObject) = node.string("format") !in listOf("xrayProfile", "telegram") || node.optJSONObject("config") == null
    /** A refresh's servers as [mergeNodes] continues the stored ones: the shown and the [hidden] ones, the selection to apply
     *  ([action] keep leaves it; replace or select takes [selected], or none), provider metadata/skips/formatLinks planned
     *  by Rust, and per-node merge evidence keyed by node ID when policy reconciliation is active. */
    class Merged(
        val nodes: List<JSONObject>,
        val hidden: List<JSONObject>,
        val action: String,
        val selected: String?,
        val hideURL: Boolean = false,
        val skippedServers: Long? = null,
        val skippedKinds: String? = null,
        val formatLinks: Map<String, String> = emptyMap(),
        val endedSelection: Boolean = false,
        val reserve: JSONObject? = null,
        val skipped: JSONObject = JSONObject(),
        val evidenceByNodeId: Map<String, JSONObject> = emptyMap(),
    )
    /** The servers of [imported] as the stored [previous] ones continue them. The shared domain code pairs them and picks the
     *  selection (`subscriptionMerge`) and plans user-field/metadata/selection preservation (`catalogMutation` `refreshPlan`).
     *  [refused] are the positions of imported servers the compiler refuses: they take no ID and count as skipped.
     *  Fails with `unsupported_profile` when every server was refused or the feed is empty without notices, and `cancelled` on stale/cancelled revisions. */
    fun mergeNodes(
        imported: JSONObject,
        previous: List<JSONObject>,
        hidden: Set<String>,
        refused: Set<Int>,
        explicitImport: Boolean,
        previousAnchor: String? = null,
        notices: List<String> = emptyList(),
        providerHideURL: Boolean = false,
        previousHideURL: Boolean = false,
        previousFormatLinks: JSONObject = JSONObject(),
        feedFormatLinks: JSONObject = JSONObject(),
        migratedUrl: String? = null,
        expectedRevision: Long = 0,
        currentRevision: Long = 0,
        outcome: String = "feed",
        policyEvidence: Boolean = hasPolicyState,
        policyGroupImportVersion: Int = PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY,
        domain: (String, JSONObject) -> JSONObject = this.domain,
    ): Merged {
        if (outcome != "feed") {
            val plan = CatalogMutation.refreshOutcome(outcome, expectedRevision, currentRevision, domain = domain)
            when (plan.action) {
                "discardCancelled", "discardStale" -> throw AppFailure("cancelled")
                "rejectAllRefused", "rejectEmpty" -> throw AppFailure(plan.error ?: "unsupported_profile")
                else -> throw AppFailure("invalid_input")
            }
        }
        val parsed = imported.objects("profiles").map { it.copy().apply {
            if (string("format") == "telegram" && has("url")) put("config", obj("url" to get("url")))
        } }
        if (parsed.size > 4096 || parsed.any(::unusableFormat)) throw AppFailure("unsupported_profile")
        val automation = data.mapObject("automation")
        val listed = automation.optJSONArray("nodeIDs")?.let { ids -> (0 until ids.length()).mapNotNull { ids.opt(it) as? String } }.orEmpty()
        val own = previous.mapTo(HashSet()) { it.string("id") }
        val elsewhere = nodes.filter { it.string("format") == "xrayProfile" && it.string("id") !in own }.mapTo(HashSet()) { it.string("id") }
        val eligibleElsewhere = listed.filter(elsewhere::contains)
        val mergeRequest = obj(
            "previous" to JSONArray(previous.map { node -> obj("id" to node.string("id"), "format" to node.string("format"), "config" to node.getJSONObject("config"),
                // Android keeps a user's rename in name and the provider's in providerName; pairing goes by the provider's.
                "name" to node.string("providerName", node.string("name")), "hidden" to (node.string("id") in hidden)).apply {
                    (node.opt("feedIndex") as? Number)?.takeIf { it is Int || it is Long }?.let { put("feedIndex", it.toLong()) }
                    (node.opt("lastSuccessAt") as? Number)?.toDouble()?.takeIf { it.isFinite() }?.let { put("lastSuccessAt", it) }
                    put("groupOverrides", stringMapJson(node.optJSONObject("groupOverrides")))
                } }),
            "imported" to JSONArray(parsed.mapIndexed { index, item -> obj("format" to item.string("format"), "config" to item.getJSONObject("config"),
                "name" to item.string("name"), "refused" to (index in refused)) }),
            "importSkipped" to obj("count" to imported.optInt("skippedCount").coerceAtLeast(0),
                "kinds" to JSONArray(imported.objects("skipped").map { it.string("kind") }.filter(String::isNotEmpty))),
            "automation" to obj("enabled" to automation.optBoolean("enabled"), "nodeIDs" to JSONArray(listed), "eligibleElsewhere" to JSONArray(eligibleElsewhere)),
            "explicitImport" to explicitImport, "now" to now(),
        ).apply {
            if (selected.isNotEmpty()) put("selected", selected)
            // The feed's reserve policy, by its positions, and the automatic entry of the last one.
            imported.mapObject("provider").optJSONObject("reserve")?.let { put("reserve", it) }
            previousAnchor?.let { put("previousAnchor", it) }
            if (policyEvidence) {
                put("policyVersion", PolicyRouting.ROUTING_POLICY_VERSION)
                put("policyGroupImportVersion", policyGroupImportVersion)
            }
        }
        val reply = domain("subscriptionMerge", mergeRequest)
        if (policyEvidence && reply.optInt("policyVersion", -1) != PolicyRouting.ROUTING_POLICY_VERSION) {
            throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        }
        // A position indexes the servers not refused, in feed order.
        val accepted = parsed.filterIndexed { index, _ -> index !in refused }
        val mergedList = reply.objects("nodes")
        val newNodeIds = mergedList.filter { it.isNull("previousId") }.map { newId() }
        val skippedReply = reply.mapObject("skipped")
        val plan = CatalogMutation.refreshPlan(obj(
            "op" to "refreshPlan",
            "outcome" to outcome,
            "expectedRevision" to expectedRevision,
            "currentRevision" to currentRevision,
            "feed" to obj(
                "importedCount" to parsed.size,
                "notices" to JSONArray(notices),
                "previousNodes" to JSONArray(previous.map { node ->
                    val renamed = node.has("providerName") && !node.isNull("providerName")
                    obj(
                        "id" to node.string("id"),
                        "format" to node.string("format"),
                        "hidden" to (node.string("id") in hidden),
                        "favorite" to node.optBoolean("favorite"),
                        "groupOverrides" to node.optJSONObject("groupOverrides")?.let(::stringMapJson),
                        "ipPreference" to node.string("ipPreference").ifEmpty { null },
                        "manualName" to if (renamed) node.string("name") else null,
                        "providerName" to node.string("providerName", node.string("name")),
                        "lastSuccessAt" to (node.opt("lastSuccessAt") as? Number)?.toDouble()?.takeIf { it.isFinite() },
                        "lastSuccessRevision" to node.string("lastSuccessRevision").ifEmpty { null },
                        "lastSuccessSession" to node.string("lastSuccessSession").ifEmpty { null },
                    )
                }),
                "mergedNodes" to JSONArray(mergedList.map { merged ->
                    val pos = merged.getInt("position")
                    val item = accepted[pos]
                    obj(
                        "position" to pos,
                        "previousId" to if (merged.isNull("previousId")) null else merged.getString("previousId"),
                        "hidden" to merged.optBoolean("hidden"),
                        "unchanged" to merged.optBoolean("unchanged"),
                        "format" to item.string("format"),
                        "name" to item.string("name"),
                    )
                }),
                "newNodeIds" to JSONArray(newNodeIds),
                "mergeSelection" to reply.mapObject("selection"),
                "selectionAtMerge" to selected.ifEmpty { null },
                "currentSelected" to selected.ifEmpty { null },
                "explicitImport" to explicitImport,
                "recovery" to obj(
                    "enabled" to automation.optBoolean("enabled"),
                    "nodeIds" to JSONArray(listed),
                    "eligibleElsewhere" to JSONArray(eligibleElsewhere),
                ),
                "skipped" to obj(
                    "count" to skippedReply.optLong("count", 0L).coerceAtLeast(0L),
                    "kinds" to JSONArray(skippedReply.strings("kinds")),
                ),
                "providerHideURL" to providerHideURL,
                "previousHideURL" to previousHideURL,
                "previousFormatLinks" to stringMapJson(previousFormatLinks),
                "feedFormatLinks" to stringMapJson(feedFormatLinks),
                "migratedUrl" to migratedUrl?.ifEmpty { null },
            ),
        ), domain = domain)
        when (plan.action) {
            "discardCancelled", "discardStale" -> throw AppFailure("cancelled")
            "rejectAllRefused", "rejectEmpty" -> throw AppFailure(plan.error ?: "unsupported_profile")
            "apply" -> if (!plan.apply) throw AppFailure("invalid_input")
            else -> throw AppFailure("invalid_input")
        }
        val mergedByPos = mergedList.associateBy { it.getInt("position") }
        val byID = previous.associateBy { it.string("id") }
        val shown = mutableListOf<JSONObject>(); val kept = mutableListOf<JSONObject>()
        val evidenceByNodeId = LinkedHashMap<String, JSONObject>()
        plan.nodePlans.forEach { nodePlan ->
            val value = accepted[nodePlan.position]
            val merged = mergedByPos.getValue(nodePlan.position)
            val old = nodePlan.previousId?.let(byID::get)
            // The config differs from the imported one when a group choice or the REALITY values the server last worked with apply.
            value.put("config", merged.optJSONObject("config") ?: value.getJSONObject("config"))
                .put("id", nodePlan.id)
                // Its place in this feed, the order the next refresh pairs in.
                .put("feedIndex", nodePlan.feedIndex)
                .put("favorite", nodePlan.favorite)
                .put("configurationRevision", if (nodePlan.keepRevision && old != null) old.string("configurationRevision", old.string("id")) else newId())
            nodePlan.lastSuccessAt?.let { value.put("lastSuccessAt", it) }
            nodePlan.lastSuccessRevision?.let { value.put("lastSuccessRevision", it) }
            nodePlan.groupOverrides?.let { overrides ->
                value.put("groupOverrides", JSONObject().apply { overrides.forEach { (k, v) -> put(k, v) } })
            }
            nodePlan.ipPreference?.let { value.put("ipPreference", it) }
            if (nodePlan.manualName != null) {
                value.put("providerName", nodePlan.providerName).put("name", nodePlan.manualName)
            } else {
                value.remove("providerName")
                value.put("name", nodePlan.providerName)
            }
            if (policyEvidence || merged.has("matchQuality") || merged.has("identityDigest")) {
                evidenceByNodeId[nodePlan.id] = obj("unchanged" to merged.optBoolean("unchanged"), "ambiguous" to merged.optBoolean("ambiguous")).apply {
                    if (!merged.isNull("previousId") && merged.string("previousId").isNotEmpty()) put("previousNodeId", merged.getString("previousId"))
                    merged.string("matchQuality").takeIf(String::isNotEmpty)?.let { put("matchQuality", it) }
                    merged.string("identityDigest").takeIf(String::isNotEmpty)?.let { put("identityDigest", it) }
                    merged.string("stableIdentityDigest").takeIf(String::isNotEmpty)?.let { put("stableIdentityDigest", it) }
                }
            }
            (if (nodePlan.hidden) kept else shown).add(value)
        }
        val positions = plan.nodePlans.associate { it.position to it.id }
        val group = reply.optJSONObject("reserve")
        fun ids(key: String) = JSONArray(group?.optJSONArray(key)?.let { list -> (0 until list.length()).map { positions[list.getInt(it)] } }.orEmpty())
        return Merged(
            nodes = shown,
            hidden = kept,
            action = plan.selectedAction,
            selected = plan.selectedNodeId,
            hideURL = plan.hideURL,
            skippedServers = plan.skippedServers,
            skippedKinds = plan.skippedKinds,
            formatLinks = plan.formatLinks,
            endedSelection = plan.endedSelection,
            reserve = group?.let { obj("primary" to ids("primary"), "reserve" to ids("reserve")) },
            skipped = reply.mapObject("skipped"),
            evidenceByNodeId = evidenceByNodeId,
        )
    }
    internal fun importText(
        text: String,
        normalize: (String) -> JSONObject = { Native.call("normalizeClientInput", obj("text" to it)) },
        decodeRouting: (String) -> JSONObject? = { runCatching { Native.domain("decodeRouting", obj("content" to it)) }.getOrNull() },
        subscriptionOnly: Boolean = false,
        policyGroupImportVersion: Int = PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY,
        importProfiles: (String, String?, JSONObject?) -> JSONObject = { t, u, h ->
            PolicyRouting.importClientProfiles(t, u, h, policyGroupImportVersion)
        },
        domain: (String, JSONObject) -> JSONObject = Native::domain,
        onSubscription: ((id: String, existing: Boolean) -> JSONObject?)? = null,
    ): JSONObject? {
        if (text.toByteArray().size !in 1..4*1024*1024) throw AppFailure("input_too_large")
        val input = normalize(text)
        // A link entered as a subscription's ([subscriptionOnly]) comes in only as one: a server's link, an HTTP proxy or a
        // routing link the shared reader tells apart adds nothing.
        if (subscriptionOnly && input.string("kind") != "subscription") throw AppFailure("not_subscription_url")
        val content = input.getString("text")
        if (PolicyRouting.isRoutingLink(content)) {
            PolicyRouting.rejectUntrustedRoutingInput(content, policyGroupImportVersion)
        }
        if (!PolicyRouting.looksLikeClientProfileJson(content) && decodeRouting(content) != null) {
            importRouting(content, domain = domain); return null
        }
        // The core tells a subscription from a proxy link, as on every platform: an http(s) URL is an HTTP proxy at
        // a root path unless it is a panel's https://host/#Name.
        // The user's import selects a server when none is selected (D-6).
        if (input.string("kind") == "subscription") {
            val url = content.trim()
            val existing = sources.any { it.string("url") == url }
            val id = addSource(url, input)
            return if (onSubscription != null) onSubscription(id, existing) else refresh(id, explicitImport = true, policyGroupImportVersion = policyGroupImportVersion, importProfiles = importProfiles, domain = domain)
        }
        val imported = importProfiles(content, null, null)
        // Local imports join one group and skip servers it already has. Hidden
        // imports keep their own group so their sharing limit doesn't spread.
        val hidden = imported.optBoolean("hideURL")
        val group = if (hidden) null else sources.firstOrNull { source -> !source.has("url") && source.objects("nodes").none { it.optBoolean("hideURL") } }
        val id = group?.string("id") ?: newId()
        val kept = group?.objects("nodes").orEmpty()
        fun key(node: JSONObject) = node.string("format") + "\n" + domain("catalogIdentity", node.getJSONObject("config")).getString("identity")
        val known = kept.associateByTo(mutableMapOf(), ::key)
        val nodes = freshNodes(imported).filter { known.putIfAbsent(key(it), it) == null }.onEach { it.put("hideURL", hidden) }
        val source = (group ?: obj("id" to id, "name" to input.string("name", "Local profiles"), "format" to "source", "status" to "ready"))
            .put("nodes", JSONArray(kept + nodes))
        putSource(source)
        addressedRouting(imported.strings("directives").filter(::isRoutingLink)).forEach { importsRouting(it, id, domain = domain) }
        // The group's page counts what its latest import left out, as a subscription's does for its latest refresh.
        val metadata = source.mapObject("metadata").apply { remove("skippedServers"); remove("skippedKinds") }
        val added = leaveOutUnusable(source, nodes, imported, metadata)
        if (metadata.length() > 0) source.put("metadata", metadata)
        if (selected.isEmpty()) added.firstOrNull { it.string("format") == "xrayProfile" }?.let { data.put("selectedNodeId", it.string("id")) }
        return null
    }
    /** Counts in [metadata] the lines [imported] could not read, then leaves out of local group [source] the servers of [added], the ones
     *  an import brings, that the compiler refuses, and counts them too. With none of [added] left the import fails; returns the rest.
     *  A refresh leaves refused servers out before it pairs ([refresh]). */
    private fun leaveOutUnusable(source: JSONObject, added: List<JSONObject>, imported: JSONObject, metadata: JSONObject): List<JSONObject> {
        // Lines the importer cannot read are left out; the subscription page says how many and of which kind.
        if (imported.optInt("skippedCount") > 0) metadata.put("skippedServers", imported.optInt("skippedCount").toString())
            .put("skippedKinds", imported.objects("skipped").map { it.string("kind") }.filter(String::isNotEmpty).distinct().take(5).joinToString(", "))
        // A server the compiler refuses is left out like a line the importer cannot read.
        val refused = mutableListOf<JSONObject>()
        try { validateNodes(only = source.string("id"), ids = added.map { it.string("id") }.toSet(), refused = refused) } catch (_: OutOfMemoryError) { throw AppFailure("input_too_large") }
        if (refused.isEmpty()) return added
        val gone = refused.map { it.string("id") }.toSet()
        val kept = added.filter { it.string("id") !in gone }
        if (kept.isEmpty()) throw AppFailure("unsupported_profile")
        val kinds = metadata.string("skippedKinds").split(", ") + refused.map { it.mapObject("config").objects("outbounds").firstOrNull()?.string("protocol").orEmpty() }
        metadata.put("skippedServers", ((metadata.string("skippedServers").toIntOrNull() ?: 0) + refused.size).toString())
            .put("skippedKinds", kinds.filter(String::isNotEmpty).distinct().take(5).joinToString(", "))
        source.put("nodes", JSONArray(source.objects("nodes").filter { it.string("id") !in gone }))
        return kept
    }
    /** Imports a provider's routing link. A link the decoder or F7 gate refuses is left out and reported as false:
     *  it must not cost the user the servers it came with. */
    private fun importsRouting(link: String, provider: String, domain: (String, JSONObject) -> JSONObject = Native::domain): Boolean {
        if (runCatching { PolicyRouting.rejectUntrustedRoutingInput(link); domain("decodeRouting", obj("content" to link)) }.isFailure) return false
        importRouting(link, provider = provider, domain = domain)
        return true
    }
    fun addSource(url: String, input: JSONObject = JSONObject()): String {
        if (safeURL(url) == null) throw AppFailure("invalid_target")
        sources.firstOrNull { it.string("url") == url }?.let { return it.string("id") }
        val id = newId()
        putSource(obj("id" to id, "url" to url, "name" to input.string("name", URI(url).host),
            "importedName" to input.opt("name"), "shareLink" to input.opt("shareLink"),
            "format" to "source", "status" to "pending", "nodes" to JSONArray(), "links" to obj("source" to url)))
        return id
    }
    /** What [added], the subscription an import was adding, keeps when its first download fails: its id, link and names as
     *  [addSource] stored them, and no server or anything else a download or a review brought (a redirect, an approved chain,
     *  a schedule or risks). Null when [addSource] would refuse the link, or the download always would (a port outside
     *  1-65535), or this catalog has the subscription or its link already: a failure neither replaces a stored subscription
     *  nor brings back a deleted one. */
    internal fun failedImport(added: JSONObject): JSONObject? {
        val id = added.string("id"); val url = added.string("url")
        if (id.isEmpty() || safeURL(url) == null || URI(url).port.let { it != -1 && it !in 1..65535 } ||
            sources.any { it.string("id") == id || it.string("url") == url }) return null
        return obj("id" to id, "url" to url, "name" to added.string("name", URI(url).host), "importedName" to added.opt("importedName"),
            "shareLink" to added.opt("shareLink"), "format" to "source", "status" to "pending", "nodes" to JSONArray(), "links" to obj("source" to url))
    }
    /** Stores [added] ([failedImport]) with its failed first download [code], so that Download options and Refresh reach it;
     *  [manual] starts the short retries. Returns whether it was stored. */
    fun keepFailedImport(added: JSONObject, code: String, manual: Boolean = true): Boolean {
        val record = failedImport(added) ?: return false
        putSource(record); refreshFailed(record.getString("id"), code, manual)
        return true
    }
    private fun feedURL(source: JSONObject, format: String) = if (format == "source") source.getString("url") else source.mapObject("links").getString(format)
    /** The X-HWID the next refresh of this subscription sends, named by the same Go code. */
    fun deviceID(id: String): String {
        val source = source(id)
        if (!source.has("url")) throw AppFailure("invalid_input")
        return Native.call("subscriptionDeviceID", obj("url" to feedURL(source, source.string("format", "source")), "installationId" to data.getString("installationID"),
            "httpHost" to source.mapObject("fetchOptions").string("httpHost"), "deviceSalt" to source.string("deviceSalt"))).getString("deviceId")
    }
    /** Fetches [id]'s feed in [format] (its current one by default) and applies it. Returns the approval warning when the answer
     *  needs the user's approval; the source then waits for it ([awaitApproval]). [explicitImport]: the user's import, which
     *  selects a server when none is selected (D-6). */
    fun refresh(
        id: String,
        approval: JSONArray? = null,
        format: String? = null,
        explicitImport: Boolean = false,
        policyGroupImportVersion: Int = PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY,
        fetchFeed: ((JSONObject) -> JSONObject)? = null,
        importProfiles: (String, String?, JSONObject?) -> JSONObject = { t, u, h ->
            PolicyRouting.importClientProfiles(t, u, h, policyGroupImportVersion)
        },
        domain: (String, JSONObject) -> JSONObject = Native::domain,
        validateRefused: ((String, Set<String>, MutableList<JSONObject>) -> Unit)? = null,
    ): JSONObject? {
        val source = source(id)
        val targetFormat = format ?: source.string("format", "source")
        if (targetFormat !in listOf("source", "raw", "json", "clash")) throw AppFailure("invalid_input")
        val url = feedURL(source, targetFormat)
        val request = fetchRequest(source, url,
            approval ?: if (targetFormat == source.string("format")) source.optJSONArray("approvedChain") ?: JSONArray() else JSONArray())
            .put("fallbackHosts", source.optJSONArray("fallbackHosts") ?: JSONArray())
            // A 3x-ui account page leads the core to the feed it names (D-4).
            .put("followAccountPage", true)
            // The provider's backup URL stands in for its main URL, not for other formats.
            .apply { if (targetFormat == "source" && source.has("fallbackURL")) put("fallbackURL", source.getString("fallbackURL")) }
        val feed = if (fetchFeed != null) fetchFeed(request) else Native.cancellable("fetchSubscription", request)
        feed.optJSONObject("warning")?.let {
            val plan = CatalogMutation.refreshOutcome("approvalRequired", domain = domain)
            if (plan.action != "awaitApproval") throw AppFailure("cancelled")
            awaitApproval(id, it.optJSONArray("riskCodes"))
            return it.copy().put("subscriptionId", id).put("format", targetFormat)
        }
        // F7 gate: always supply host-computed policyGroupImportVersion before any catalog mutation.
        val imported = importProfiles(feed.getString("body"), url, feed.mapObject("headers"))
        val provider = imported.mapObject("provider")
        // The core takes a public feed's message lines ("📊 10GB left", "Device limit reached") out of its servers
        // and returns the ones to show. A feed of messages alone leaves the subscription without servers.
        val notices = imported.strings("notices")
        if (imported.objects("profiles").isEmpty() && notices.isEmpty()) {
            val plan = CatalogMutation.refreshOutcome("emptyFeed", domain = domain)
            throw AppFailure(plan.error ?: "unsupported_profile")
        }
        val preBindings = if (hasPolicyState) PolicyRouting.collectTrackedBindings(this) else emptyList()
        // Hidden servers are matched too, so that a refresh keeps them out.
        val previous = source.objects("nodes") + source.objects("hiddenNodes")
        val hiddenIDs = source.objects("hiddenNodes").mapTo(HashSet()) { it.string("id") }
        val anchor = providerGroup()?.takeIf { it.subscription == source.string("id") }?.primary?.firstOrNull()
        val migrated = imported.string("newSourceURL")
        val previousHideURL = source.mapObject("metadata").optBoolean("hideURL")
        val previousLinks = source.mapObject("links")
        val feedFormatLinks = feed.mapObject("formatLinks")
        var merged = mergeNodes(
            imported, previous, hiddenIDs, emptySet(), explicitImport, previousAnchor = anchor,
            notices = notices, providerHideURL = provider.optBoolean("hideURL"), previousHideURL = previousHideURL,
            previousFormatLinks = previousLinks, feedFormatLinks = feedFormatLinks, migratedUrl = migrated.ifEmpty { null },
            policyEvidence = hasPolicyState, policyGroupImportVersion = policyGroupImportVersion, domain = domain,
        )
        val usage = provider.mapObject("usage")
        // A known sharing restriction stays (D-9b): an answer without one, in another format say, does not lift it.
        val metadata = obj("hideURL" to merged.hideURL)
        listOf("upload", "download", "total", "expire").forEach { key -> (usage.opt(key) as? Number)?.takeIf { it is Int || it is Long }?.let { metadata.put(key, it.toLong()) } }
        (provider.opt("updateIntervalHours") as? Int)?.takeIf { it > 0 }?.let { metadata.put("updateIntervalHours", it) }
        listOf("announcement", "bannerText", "bannerButtonText").forEach { key -> provider.string(key).takeIf(String::isNotEmpty)?.let { metadata.put(key, it) } }
        listOf("routingEnabled", "hideSettings", "deviceRegistered").forEach { key -> (provider.opt(key) as? Boolean)?.let { metadata.put(key, it) } }
        val providerNotices = provider.strings("notices")
        if ("unsupported_directives" in providerNotices) metadata.put("directiveNotice", DIRECTIVE_NOTICE)
        if ("system_resolver_dns" in providerNotices) metadata.put("dnsNotice", "The provider's DNS asks this device's resolver, outside the tunnel. Elarni uses its own DNS for these servers.")
        applySkippedSummary(metadata, merged.skippedServers, merged.skippedKinds)
        val links = obj("source" to feed.getString("url"))
        val providerLinks = provider.mapObject("links")
        listOf("support", "account", "banner").forEach { key -> providerLinks.string(key).takeIf(String::isNotEmpty)?.let { links.put(key, it) } }
        merged.formatLinks.forEach { (key, value) -> links.put(key, value) }
        if (migrated.isNotEmpty()) source.put("url", migrated).put("shareLink", migrated)
        if (targetFormat == "source" && imported.string("fallbackURL").isNotEmpty()) source.put("fallbackURL", imported.getString("fallbackURL"))
        val fallbackHost = runCatching { URI(feed.getString("url")).host }.getOrNull()?.takeIf(String::isNotEmpty) ?: feed.getString("url")
        val title = provider.string("title").ifEmpty { null } ?: source.string("importedName", source.string("providerName", fallbackHost))
        source.put("providerName", title).put("name", source.string("manualName", title))
            .put("nodes", JSONArray(merged.nodes)).put("hiddenNodes", JSONArray(merged.hidden)).put("metadata", metadata).put("links", links)
            .put("riskCodes", JSONArray())
            .put("format", if (migrated.isEmpty()) targetFormat else "source")
            .put("approvedChain", if (migrated.isEmpty()) feed.optJSONArray("approvedChain") ?: JSONArray() else JSONArray())
        // The schedule counts this refresh's interval: the provider's, unless the user set one.
        putState(source, schedule("success", source, now(), obj("jitter" to java.security.SecureRandom().nextDouble()), domain = domain))
        // Each refresh replaces the messages; a feed without any leaves none.
        if (notices.isEmpty()) source.remove("notices") else source.put("notices", JSONArray(notices))
        if (metadata.opt("routingEnabled") != false) {
            // The core orders the provider's routing (header first, links addressed to Elarni win). Each one is decoded; one the
            // decoder refuses is left out and noted, and costs none of the servers. The last one decoded applies, once, as on
            // every platform (N-4); a failure to apply it fails the refresh.
            val routing = provider.strings("routing")
            val decoded = routing.filter { link ->
                runCatching { PolicyRouting.rejectUntrustedRoutingInput(link, policyGroupImportVersion); domain("decodeRouting", obj("content" to link)) }.isSuccess
            }
            if (decoded.size < routing.size) metadata.put("directiveNotice", DIRECTIVE_NOTICE)
            decoded.lastOrNull()?.let { importRouting(it, provider = id, domain = domain) }
        }
        // A server the compiler refuses is left out before pairing, like a line the importer cannot read (N-7): it takes no
        // stored server's place. With the provider's routing in place, as the servers will run; with no server left the refresh fails.
        // The servers that stay hidden are validated too: one refused there must not take a hidden server's place either.
        val refused = mutableListOf<JSONObject>()
        val candidateIds = (merged.nodes + merged.hidden).mapTo(HashSet()) { it.string("id") }
        try {
            if (validateRefused != null) validateRefused(id, candidateIds, refused)
            else validateNodes(only = id, ids = candidateIds, refused = refused, hidden = true)
        } catch (_: OutOfMemoryError) { throw AppFailure("input_too_large") }
        if (refused.isNotEmpty()) {
            merged = mergeNodes(
                imported, previous, hiddenIDs, refused.mapTo(HashSet()) { it.getInt("feedIndex") }, explicitImport, previousAnchor = anchor,
                notices = notices, providerHideURL = provider.optBoolean("hideURL"), previousHideURL = previousHideURL,
                previousFormatLinks = previousLinks, feedFormatLinks = feedFormatLinks, migratedUrl = migrated.ifEmpty { null },
                policyEvidence = hasPolicyState, policyGroupImportVersion = policyGroupImportVersion, domain = domain,
            )
            source.put("nodes", JSONArray(merged.nodes)).put("hiddenNodes", JSONArray(merged.hidden))
            applySkippedSummary(metadata, merged.skippedServers, merged.skippedKinds)
        }
        // The provider's reserve policy, by server; each refresh replaces it.
        if (merged.reserve == null) source.remove("reserve") else source.put("reserve", merged.reserve)
        // The shared rule picks the server that follows a removed selection (D-5), the first one of an import (D-6), or the
        // provider's new automatic entry for its last one.
        if (merged.action != "keep") data.put("selectedNodeId", merged.selected ?: JSONObject.NULL)
        reconcileSelection()
        if (hasPolicyState) {
            reconcilePolicy(preBindings, merged.evidenceByNodeId.mapKeys { (nid, _) -> id to nid },
                policyGroupImportVersion = policyGroupImportVersion, domain = domain)
        }
        return null
    }
    /** What a fetch of [source]'s [url] sends: this device, the subscription's own options and device ID salt, and the chain the
     *  user approved. */
    private fun fetchRequest(source: JSONObject, url: String, approvedChain: JSONArray) = obj("url" to url, "installationId" to data.getString("installationID"),
        "approvedChain" to approvedChain, "deviceOS" to "Android", "deviceVersion" to Build.VERSION.RELEASE, "deviceModel" to Build.MODEL)
        .merge(source.mapObject("fetchOptions").copy().apply { remove("refreshHours") })
        .put("proxy", Engine.fetchProxy ?: JSONObject.NULL)
        .apply { if (source.has("deviceSalt")) put("deviceSalt", source.getString("deviceSalt")) }
    /** The request for [id]'s 3x-ui account page (subscriptionAccountInfo), asked at the subscription's own link: the core
     *  replaces its format with the page's (D-4). The approved chain is the link's only while the subscription uses it. */
    fun accountInfoRequest(id: String): JSONObject {
        val source = source(id)
        if (!source.has("url")) throw AppFailure("invalid_input")
        return fetchRequest(source, source.getString("url"),
            if (source.string("format", "source") == "source") source.optJSONArray("approvedChain") ?: JSONArray() else JSONArray())
    }
    /** Stores what [id]'s account page [answer] (subscriptionAccountInfo) says of the subscription, while it still has the [url]
     *  the page was asked at (D-4): the formats the page names replace the stored ones (N-1), and a sharing restriction stays
     *  (D-9b). The link of the format in use stays until a refresh in another one. Whether the account is enabled or online, its
     *  last time online and its usage are not stored. Returns whether the subscription changed. */
    fun learnAccount(id: String, url: String, answer: JSONObject): Boolean {
        val source = sources.firstOrNull { it.string("id") == id && it.string("url") == url } ?: return false
        val before = canonical(source)
        val named = answer.mapObject("formatLinks")
        if (named.length() > 0) {
            val links = source.mapObject("links")
            listOf("raw", "json", "clash").forEach { key ->
                val link = named.string(key)
                if (link.isNotEmpty()) links.put(key, link) else if (key != source.string("format")) links.remove(key)
            }
            source.put("links", links)
        }
        if (answer.optBoolean("hideURL")) source.put("metadata", source.mapObject("metadata").put("hideURL", true))
        return canonical(source) != before
    }
    /** Applies Rust's summarized skipped counts into [metadata]; none leaves no count. */
    private fun applySkippedSummary(metadata: JSONObject, count: Long?, kinds: String?) {
        metadata.remove("skippedServers"); metadata.remove("skippedKinds")
        if (count != null && count > 0L) metadata.put("skippedServers", count.toString()).put("skippedKinds", kinds.orEmpty())
    }
    private fun stringMapJson(raw: JSONObject?): JSONObject = JSONObject().apply {
        raw?.keys()?.forEach { key -> (raw.opt(key) as? String)?.let { put(key, it) } }
    }
    private fun automationInput(): JSONObject {
        val auto = data.mapObject("automation")
        val ids = auto.optJSONArray("nodeIDs")?.let { arr -> (0 until arr.length()).mapNotNull { arr.opt(it) as? String } }.orEmpty()
        val russian = auto.optJSONArray("russianEntryNodeIDs")?.let { arr -> (0 until arr.length()).mapNotNull { arr.opt(it) as? String } }.orEmpty()
        return obj("enabled" to auto.optBoolean("enabled"), "nodeIds" to JSONArray(ids), "russianEntryNodeIds" to JSONArray(russian))
    }
    private fun perAppTargetsInput(): JSONObject = stringMapJson(data.mapObject("settings").optJSONObject("perAppTargets"))
    private fun applyPerAppTargets(remapped: Map<String, String>) {
        val settingsObj = data.optJSONObject("settings") ?: return
        val existing = settingsObj.optJSONObject("perAppTargets") ?: return
        val next = JSONObject().apply { remapped.forEach { (k, v) -> put(k, v) } }
        if (canonical(existing) != canonical(next)) settingsObj.put("perAppTargets", next)
    }
    private fun applyAutomation(reconciled: CatalogMutation.AutomationState) {
        val current = data.optJSONObject("automation") ?: return
        if (!current.has("nodeIDs")) return
        current.put("nodeIDs", JSONArray(reconciled.nodeIds))
        if (current.has("russianEntryNodeIDs")) current.put("russianEntryNodeIDs", JSONArray(reconciled.russianEntryNodeIds))
        if (!reconciled.enabled) current.put("enabled", false)
    }
    /** All-or-none hide/delete of [ids] planned by Rust `catalogMutation`. */
    fun deleteNodes(ids: List<String>) {
        val plan = CatalogMutation.deleteNodes(obj(
            "op" to "deleteNodes",
            "selectedNodeId" to selected.ifEmpty { null },
            "subscriptions" to JSONArray(sources.map { source ->
                obj(
                    "id" to source.string("id"),
                    "isLocal" to !source.has("url"),
                    "nodeIds" to JSONArray(source.objects("nodes").map { it.string("id") }),
                    "hiddenNodeIds" to JSONArray(source.objects("hiddenNodes").map { it.string("id") }),
                )
            }),
            "targetIds" to JSONArray(ids),
            "perAppTargets" to perAppTargetsInput(),
            "automation" to automationInput(),
        ), domain = domain)
        if (!plan.ok) {
            throw AppFailure(if (plan.error == "notFound") "not_found" else "invalid_input")
        }
        plan.subscriptions.forEach { change ->
            val source = source(change.id)
            val byId = source.objects("nodes").associateBy { it.string("id") }
            if (source.has("url")) {
                val allById = (source.objects("hiddenNodes") + source.objects("nodes")).associateBy { it.string("id") }
                source.put("hiddenNodes", JSONArray(change.hiddenNodeIds.mapNotNull(allById::get)))
            }
            source.put("nodes", JSONArray(change.nodeIds.mapNotNull(byId::get)))
        }
        data.put("selectedNodeId", plan.selectedNodeId ?: JSONObject.NULL)
        applyPerAppTargets(plan.remappedPerAppTargets)
        applyAutomation(plan.automation)
    }
    /** Restores a hidden node back into its subscription's shown list via Rust `catalogMutation`. */
    fun showNode(id: String) {
        val plan = CatalogMutation.showNode(obj(
            "op" to "showNode",
            "subscriptions" to JSONArray(sources.map { source ->
                obj(
                    "id" to source.string("id"),
                    "nodeIds" to JSONArray(source.objects("nodes").map { it.string("id") }),
                    "hiddenNodeIds" to JSONArray(source.objects("hiddenNodes").map { it.string("id") }),
                )
            }),
            "nodeId" to id,
        ), domain = domain)
        if (!plan.ok || plan.subscriptionId == null) throw AppFailure("not_found")
        val source = source(plan.subscriptionId)
        val byId = (source.objects("nodes") + source.objects("hiddenNodes")).associateBy { it.string("id") }
        source.put("nodes", JSONArray(plan.nodeIds.mapNotNull(byId::get)))
            .put("hiddenNodes", JSONArray(plan.hiddenNodeIds.mapNotNull(byId::get)))
    }
    /** Records a failed refresh of [id]: a short retry for a network error, the regular interval for an answer that needs the
     *  user or the provider (D-3). A [manual] attempt starts the short retries again. */
    fun refreshFailed(id: String, code: String, manual: Boolean = false) {
        val item = source(id)
        putState(item, schedule("failure", item, now(), obj("code" to code, "manual" to manual)))
    }
    /** [id] waits for the user's approval of its answer: until a retry two hours ahead at most, which survives restarts and holds
     *  back no other subscription (D-2). */
    fun awaitApproval(id: String, riskCodes: JSONArray?) {
        val item = source(id)
        putState(item, schedule("approval", item, now()))
        item.put("riskCodes", riskCodes)
    }
    /** When [item] may refresh next, or null for a subscription without a link, which has no schedule. */
    fun nextRefresh(item: JSONObject, time: Double = now()): Double? =
        if (!item.has("url")) null else schedule("next", item, time).getDouble("at")
    /** Whether [item] is due at [time]: its time has come, or is further ahead than any schedule writes (a clock set back since). */
    fun refreshDue(item: JSONObject, time: Double = now()): Boolean {
        val at = nextRefresh(item, time) ?: return false
        return schedule("due", item, time, obj("at" to at)).getBoolean("due")
    }
    /** One step of the shared refresh schedule (subscriptionSchedule) for the stored source [item]. */
    private fun schedule(op: String, item: JSONObject, time: Double, extra: JSONObject = JSONObject(),
        domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject {
        val state = JSONObject()
        // A status an older version or a backup wrote that the schedule does not know counts as none.
        item.string("status").takeIf { it in listOf("pending", "ready", "failed", "needsApproval") }?.let { state.put("status", it) }
        (item.opt("failures") as? Int)?.takeIf { it >= 0 }?.let { state.put("failures", it) }
        (item.opt("refreshError") as? String)?.let { state.put("refreshError", it) }
        listOf("nextRefreshAt", "lastSuccessfulFetch", "refreshInterval").forEach { key ->
            (item.opt(key) as? Number)?.toDouble()?.takeIf { it.isFinite() }?.let { state.put(key, it) }
        }
        // The user's override, else the provider's Profile-Update-Interval, else the app setting.
        val hours = obj("setting" to data.mapObject("settings").optInt("subscriptionAutoUpdateHours", 4))
        item.mapObject("fetchOptions").opt("refreshHours")?.takeIf { it is String || it is Number }?.let { hours.put("override", it) }
        (item.mapObject("metadata").opt("updateIntervalHours") as? Int)?.takeIf { it > 0 }?.let { hours.put("provider", it) }
        return domain("subscriptionSchedule", obj("op" to op, "state" to state, "hours" to hours, "now" to time).merge(extra))
    }
    /** Writes a schedule reply's state into [item]; a time the state lacks is left out, as before it was known. */
    private fun putState(item: JSONObject, reply: JSONObject) {
        val state = reply.getJSONObject("state")
        state.keys().forEach { key -> if (state.isNull(key)) item.remove(key) else item.put(key, state.get(key)) }
    }
    fun reconcileSelection(removedSourceId: String? = null, applyPerAppTargets: Boolean = false) {
        val plan = CatalogMutation.reconcileCatalog(obj(
            "op" to "reconcileCatalog",
            "selectedNodeId" to selected.ifEmpty { null },
            "subscriptions" to JSONArray(sources.map { source ->
                obj("id" to source.string("id"), "nodeIds" to JSONArray(source.objects("nodes").map { it.string("id") }))
            }),
            "removedSourceId" to removedSourceId,
            "assignments" to stringMapJson(data.optJSONObject("assignments")),
            "perAppTargets" to if (applyPerAppTargets) perAppTargetsInput() else JSONObject(),
            "automation" to automationInput(),
        ), domain = domain)
        data.put("selectedNodeId", plan.selectedNodeId ?: JSONObject.NULL)
        applyAutomation(plan.automation)
        if (removedSourceId != null) {
            data.put("assignments", JSONObject().apply { plan.assignments.forEach { (k, v) -> put(k, v) } })
        }
        if (applyPerAppTargets) applyPerAppTargets(plan.perAppTargets)
    }
    /** Whether the selection moved off [previous] because that server is gone. */
    fun replacedSelection(previous: String) =
        previous.isNotEmpty() && selected.isNotEmpty() && selected != previous && nodeOrNull(previous) == null
    fun selectGroup(nodeId: String, groupName: String, choice: String) {
        val node = node(nodeId)
        val group = node.mapObject("config").objects("elarniGroups").firstOrNull { it.string("name") == groupName } ?: throw AppFailure("invalid_input")
        if (group.string("type", "select") != "select") throw AppFailure(PolicyRouting.ERR_STRATEGY_UNSUPPORTED)
        if (choice !in group.strings("options")) throw AppFailure("invalid_input")
        group.put("selected", choice)
        node.put("groupOverrides", node.mapObject("groupOverrides").put(groupName, choice)).put("configurationRevision", newId())
    }
    /** Once the user assigns a subscription's routing, the provider's directives no longer change it; refreshes still update the provider's own profile. */
    fun assignRouting(sourceId: String, routeId: String?, byUser: Boolean = true) {
        val source = source(sourceId)
        if (!byUser && source.optBoolean("manualRouting")) return
        if (routeId == null) assignments.remove(sourceId) else assignments.put(sourceId, routeId)
        if (byUser) source.put("manualRouting", true)
    }
    /** [own] is the user's own profile (an editor's save, a copy, a backup): its System DNS names stay. An import or a
     *  provider's profile cannot turn System DNS on: the decoder drops them. */
    fun importRouting(content: String, provider: String? = null, update: String? = null, forceNew: Boolean = false, own: Boolean = false,
        domain: (String, JSONObject) -> JSONObject = Native::domain): String? {
        PolicyRouting.rejectUntrustedRoutingInput(content)
        val parsed = domain("decodeRouting", obj("content" to content, "keepSystemDns" to (own && provider == null))).getJSONObject("import")
        val target = provider ?: nodes.firstOrNull { it.string("id") == selected }?.let { sourceFor(selected).string("id") }
        if (parsed.string("action") == "off") {
            if (target == null) throw AppFailure("no_selection")
            assignRouting(target, null, byUser = provider == null); return null
        }
        val profile = parsed.getJSONObject("profile")
        var title = display(profile.string("Name")) ?: "Routing profile"
        // Same-name external import never silently overwrites local policy bindings (Plan §3.1).
        val collidesWithPolicy = !forceNew && update == null && provider == null &&
            routes.any { it.string("providerSubscriptionId").isEmpty() && it.string("name") == title && it.has("policy") && !it.isNull("policy") }
        val createFresh = forceNew || collidesWithPolicy
        if (createFresh) {
            // A new profile takes a name of its own; the same name is how a repeated import finds the profile to replace.
            val base = title; var suffix = 2
            while (routes.any { it.string("name") == title }) title = "$base ${suffix++}"
            profile.put("Name", title)
        }
        val previous = if (createFresh) null else if (update != null) route(update) else routes.firstOrNull {
            if (provider == null) it.string("providerSubscriptionId").isEmpty() && it.string("name") == title else it.string("providerSubscriptionId") == provider
        }
        val id = previous?.string("id") ?: newId()
        if (parsed.optBoolean("activate")) {
            if (target == null) throw AppFailure("no_selection")
            assignRouting(target, id, byUser = provider == null)
        }
        if (provider != null && previous?.optBoolean("edited") == true) { previous.put("original", profile); return id }
        val retained = JSONObject(); val retainedRevs = JSONObject()
        val oldRevs = previous?.mapObject("listRevisions")
        profile.objects("ManagedSources").forEach { source ->
            // Reuse verified managed list content when only destination/target changed; invalidate when url or matchMode changes (Plan §3.1).
            val old = previous?.mapObject("profile")?.objects("ManagedSources")?.firstOrNull { old -> listOf("id", "url", "matchMode").all { old.opt(it) == source.opt(it) } }
            val sid = source.string("id")
            val values = previous?.mapObject("lists")?.opt(sid)
            if (old != null && values != null) {
                retained.put(sid, values)
                oldRevs?.optJSONObject(sid)?.let { retainedRevs.put(sid, it.copy()) }
            }
        }
        val value = previous?.copy() ?: JSONObject()
        value.put("id", id).put("name", title).put("source", if (provider != null) "provider" else previous?.string("source", "local") ?: "local")
            .put("providerSubscriptionId", provider ?: previous?.opt("providerSubscriptionId") ?: JSONObject.NULL)
            .put("edited", update != null).put("enabled", previous?.optBoolean("enabled", true) ?: true)
            .put("profile", profile).put("original", if (provider != null) profile else previous?.optJSONObject("original") ?: profile)
            .put("lists", retained)
        if (retainedRevs.length() > 0) value.put("listRevisions", retainedRevs) else value.remove("listRevisions")
        // When updating a route that carries local policy, align managed rules and sync profile BEFORE building routeModel.
        if (update != null && value.has("policy") && !value.isNull("policy")) {
            val policy = value.getJSONObject("policy").copy()
            val routingManaged = profile.objects("ManagedSources").filter { it.string("destination") != "dns" }.associateBy { it.string("id") }
            val keptRules = JSONArray(); val seen = HashSet<String>()
            policy.objects("rules").forEach { rule ->
                if (rule.string("kind") != "managed") keptRules.put(rule)
                else if (rule.string("sourceId") in routingManaged) { keptRules.put(rule); seen.add(rule.string("sourceId")) }
            }
            routingManaged.forEach { (sid, src) ->
                if (sid !in seen) {
                    val dest = src.string("destination").takeIf { it in PolicyRouting.VALID_BUILTIN_ACTIONS } ?: "block"
                    keptRules.put(obj("kind" to "managed", "sourceId" to sid, "target" to obj("kind" to dest)))
                }
            }
            policy.put("rules", keptRules)
            PolicyRouting.syncProfileWithPolicy(profile, policy)
            value.put("policy", policy)
        }
        value.put("routeModel", domain("mergeManagedRouting", obj("profile" to profile, "lists" to retained)).getJSONObject("routeModel"))
        if (previous == null || canonical(previous.mapObject("profile")) != canonical(profile)) {
            // A rule edit reduces the downloaded geofiles again; only new geofile links download them again.
            val kept = previous?.string("assetRevision").orEmpty().ifEmpty { previous?.string("originalAssetRevision").orEmpty() }
            if (kept.isNotEmpty() && listOf("Geoipurl", "Geositeurl").all { previous!!.mapObject("profile").string(it) == profile.string(it) }) value.put("originalAssetRevision", kept)
            else value.remove("originalAssetRevision")
            value.remove("assetRevision")
        }
        val oldSources = previous?.mapObject("profile")?.objects("ManagedSources").orEmpty()
        val newSources = profile.objects("ManagedSources")
        if (previous != null) reconcileManagedApproval(value, oldSources, newSources)
        value.put("geofileStatus", if (listOf("Geoipurl", "Geositeurl").any { profile.string(it).isNotEmpty() }) "pending" else "ready")
        if (previous == null || previous.isNull("nextManagedRefreshAt") || managedApprovalRequired(value).isEmpty())
            value.put("nextManagedRefreshAt", if (newSources.isEmpty()) JSONObject.NULL else now())
        putRoute(value)
        if (hasPolicyState) {
            pruneUnreferencedEmptyGroups()
            data.put("policyBindings", JSONArray(PolicyRouting.collectTrackedBindings(this)))
        }
        return id
    }
    // A full refresh updates each list on its own: a failed one keeps its last download,
    // and the route records the first error and retries on the subscription schedule.
    fun refreshManaged(id: String, sourceId: String = "", onlyMissing: Boolean = false, time: Double = now(),
        fetch: (String, String) -> String = { r, u -> String(Base64.decode(resource(r, u, "domains").getString("body"), Base64.DEFAULT), Charsets.UTF_8) },
        parse: (String, String) -> JSONArray = { t, m -> Native.domain("parseManagedDomains", obj("text" to t, "matchMode" to m)).getJSONArray("domains") },
        merge: (JSONObject, JSONObject) -> JSONObject = { p, l -> Native.domain("mergeManagedRouting", obj("profile" to p, "lists" to l)).getJSONObject("routeModel") },
        domain: (String, JSONObject) -> JSONObject = Native::domain) {
        val route = route(id); val profile = route.getJSONObject("profile"); val all = profile.objects("ManagedSources")
        val previous = route.mapObject("lists"); val previousRevs = route.mapObject("listRevisions")
        val waiting = managedApprovalRequired(route).filterTo(mutableSetOf()) { url -> all.any { it.string("url") == url } }
        val sources = if (sourceId.isNotEmpty()) all.filter { it.string("id") == sourceId }
            else if (onlyMissing) all.filter { !previous.has(it.string("id")) && it.string("url") !in waiting } else all
        if (sourceId.isNotEmpty() && sources.isEmpty()) throw AppFailure("not_found")
        val lists = if (sourceId.isEmpty() && !onlyMissing) JSONObject() else previous.copy()
        val revisions = if (sourceId.isEmpty() && !onlyMissing) JSONObject() else previousRevs.copy()
        var error: String? = null
        sources.forEach { source ->
            val sid = source.getString("id")
            try {
                val url = source.getString("url"); val matchMode = source.getString("matchMode")
                val domains = parse(fetch(id, url), matchMode)
                lists.put(sid, domains); waiting.remove(url)
                revisions.put(sid, obj("digest" to PolicyRouting.managedListDigest(domains), "count" to domains.length(),
                    "url" to url, "matchMode" to matchMode, "status" to if (domains.length() == 0) "empty" else "ready", "updatedAt" to time))
            } catch (failure: AppFailure) {
                if (sourceId.isNotEmpty() || failure.code in listOf("cancelled", "fetch_cancelled")) throw failure
                error = error ?: failure.code
                previous.optJSONArray(sid)?.let { lists.put(sid, it) }
                previousRevs.optJSONObject(sid)?.let { revisions.put(sid, it) }
            }
        }
        // Merged lists over the routing limits are unusable, so the route keeps its previous ones.
        val model = try { merge(profile, lists) }
            catch (failure: AppFailure) { if (sourceId.isNotEmpty()) throw failure; error = failure.code; null }
        if (model != null) {
            route.put("lists", lists).put("routeModel", model)
            if (revisions.length() > 0) route.put("listRevisions", revisions) else route.remove("listRevisions")
        }
        route.put("managedApprovalRequired", JSONArray(waiting.sorted()))
        if (sourceId.isNotEmpty()) { if (waiting.isEmpty()) route.put("managedError", JSONObject.NULL); return }
        if (onlyMissing && error == null && waiting.isNotEmpty()) { route.put("managedError", "approval_required"); return }
        val existing = if (route.isNull("nextManagedRefreshAt")) null
            else route.optDouble("nextManagedRefreshAt", Double.NaN).takeIf { it.isFinite() }
        val outcome = managedRefreshSchedule(
            obj(
                "op" to "managedOutcome",
                "now" to time,
                "interval" to 86400.0,
                "failed" to (error != null),
                "previousFailures" to route.optInt("managedFailures").coerceAtLeast(0),
                "existingNextAt" to existing,
                "hasApprovalRequired" to waiting.isNotEmpty(),
                "preserveExistingApproval" to onlyMissing,
            ),
            domain,
        )
        route.put("managedError", error ?: JSONObject.NULL)
            .put("managedFailures", outcome.getInt("failures"))
            .put("nextManagedRefreshAt", outcome.getDouble("nextRefreshAt"))
    }
    /** With a stored copy's [validators] (etag, lastModified) the reply may be notModified, with no body.
     *  A geofile goes to [destination] as it arrives, and the reply has its size instead of a body. */
    fun resource(routeID: String, url: String, kind: String, validators: JSONObject = JSONObject(), destination: java.io.File? = null): JSONObject {
        val feed = Native.cancellable("fetchResource", obj("url" to url, "resourceKind" to kind,
            "approvedChain" to (route(routeID).mapObject("approvedResources").optJSONArray(url) ?: JSONArray()),
            "etag" to validators.string("etag"), "lastModified" to validators.string("lastModified"))
            .put("proxy", Engine.fetchProxy ?: JSONObject.NULL).put("destination", destination?.absolutePath))
        feed.optJSONObject("warning")?.let { throw ResourceReview(this, routeID, url, it, kind) }
        return feed
    }
    /** Compiled tunnel output pairing the Android-tuned Xray config + exact UTF-8 bytes with optional failover and PolicyManifest v1. */
    data class CompiledTunnel(
        val config: JSONObject,
        val configUtf8: String,
        val failover: JSONObject?,
        val policyManifest: JSONObject? = null,
        val slotMap: PolicyRouting.PolicySlotMap? = null,
    )

    fun compile(
        id: String,
        context: Context? = null,
        vpn: Boolean = settings.getBoolean("xrayTunEnabled"),
        inboundAuth: JSONObject? = null,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): JSONObject = compileNode(node(id), routeFor(id), settings, context, vpn, inboundAuth, domain)

    private fun compileNode(
        node: JSONObject,
        route: JSONObject?,
        setting: JSONObject,
        context: Context?,
        vpn: Boolean,
        inboundAuth: JSONObject? = null,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): JSONObject {
        if (node.string("format") != "xrayProfile") throw AppFailure("unsupported_profile")
        val (request, policyActive, _) = buildCompileRequest(node, route, setting, context, vpn, inboundAuth, emptyList(), requireManagedLists = false)
        return compiled(request.put("profile", node.getJSONObject("config")), policyActive, domain)
    }
    /** Builds the `compileProfile` request of [node] without its profile: emits `routesV2` + `runtime.policyRouting` + `policyVersion: 1` when policy-active. */
    internal fun buildCompileRequest(
        node: JSONObject,
        route: JSONObject?,
        setting: JSONObject,
        context: Context?,
        vpn: Boolean,
        inboundAuth: JSONObject?,
        backups: List<String>,
        requireManagedLists: Boolean,
        revisionOverride: Long? = null,
        allowPolicy: Boolean = true,
    ): Triple<JSONObject, Boolean, PolicyRouting.PolicySlotMap?> {
        val plan = Settings.runtimePlan(setting, node.string("ipPreference").ifEmpty { null })
        val perApp = context != null && setting.getString("perAppMode") != "off"
        // An uninstalled app has no UID. Its package name never matches one, so the rest of the list still applies.
        fun process(name: String) = context?.takeIf { perApp }?.let { runCatching { it.packageManager.getApplicationInfo(name, 0).uid.toString() }.getOrNull() } ?: name
        val runtime = plan.getJSONObject("compilerRuntime").copy()
            .put("perAppMode", setting.getString("perAppMode"))
            .put("perAppProcesses", JSONArray(setting.strings("perAppProcesses").map(::process)))
        // Validating every server leaves targets out: one deleted server must fail its app's connect, not every catalog change.
        if (perApp) runtime.put("perAppTargets", perAppTargets(setting, ::process))
        if (setting.optString("profileDNSMode") == "custom") setting.optJSONObject("customDNS")?.let {
            PolicyRouting.stripNullFields(it)?.let { clean -> runtime.put("customDns", clean) }
        }
        (if (setting.getBoolean("inboundAuthEnabled")) data.getJSONObject("inboundCredentials") else inboundAuth)?.let {
            PolicyRouting.stripNullFields(it)?.let { clean -> runtime.put("inboundAuth", clean) }
        }
        val runs = if (backups.isNotEmpty()) coreRunnable() else emptyMap()
        val policyActive = allowPolicy && (PolicyRouting.isPolicyActive(route) || backups.any { PolicyRouting.isPolicyActive(runs[it]?.second) })
        val request = obj("socksPort" to setting.getInt("socksPort"), "packetBackend" to if (vpn) "xrayTun" else "nativeTun2Proxy", "tunMtu" to ElarniVpnService.MTU, "runtime" to runtime)
        var slotMap: PolicyRouting.PolicySlotMap? = null
        if (policyActive) {
            val interner = PolicyRouting.PolicySlotInterner(this, revisionOverride ?: revision)
            if (route != null) {
                val resolved = PolicyRouting.resolveRoutingPolicy(this, route, interner)
                if (requireManagedLists && PolicyRouting.isPolicyActive(route) && resolved.missingManagedSources.isNotEmpty()) {
                    throw AppFailure(PolicyRouting.ERR_ASSETS_MISSING)
                }
                request.put("routesV2", resolved.routeModelV2)
            } else {
                // Rust requires `routesV2` whenever `runtime.policyRouting` is present (e.g. legacy/unassigned primary
                // paired with a policy-enabled backup candidate).
                request.put("routesV2", obj("version" to PolicyRouting.ROUTE_MODEL_V2_VERSION, "rules" to JSONArray()))
            }
            if (backups.isNotEmpty()) {
                val candidates = Automation.coreCandidates(sources, routes, assignments, setting, node.getString("id"), backups, policyMode = true,
                    resolvePolicyRoute = { candidateIndex, backupRoute ->
                        val resolved = PolicyRouting.resolveRoutingPolicy(this, backupRoute, interner, backupCandidateIndex = candidateIndex)
                        if (requireManagedLists && resolved.missingManagedSources.isNotEmpty()) throw AppFailure(PolicyRouting.ERR_ASSETS_MISSING)
                        resolved.routeModelV2
                    },
                    policyGroups = policyGroups)
                runtime.put("failoverCandidates", JSONArray(candidates))
            }
            val (policyRouting, builtSlots, _) = interner.buildPolicyRouting()
            slotMap = builtSlots
            runtime.put("policyRouting", policyRouting)
            request.put("policyVersion", PolicyRouting.ROUTING_POLICY_VERSION)
            request.put("policyGroupImportVersion", PolicyRouting.negotiatedGroupImportCapability(effectiveReleaseCheckpoint))
        } else {
            route?.let { request.put("routes", it.getJSONObject("routeModel")) }
            if (backups.isNotEmpty()) {
                runtime.put("failoverCandidates", JSONArray(Automation.coreCandidates(sources, routes, assignments, setting, node.getString("id"), backups, policyGroups = policyGroups)))
            }
        }
        plan.string("profilePreferredIp").takeIf { it.isNotEmpty() }?.let { request.put("preferredIp", it) }
        return Triple(request, policyActive, slotMap)
    }

    /** The servers a core runs, each with the routing profile that is on for it ([Automation.coreRunnable]). */
    private fun coreRunnable() = once("coreRunnable") { Automation.coreRunnable(sources, routes, assignments) }
    /** A provider's reserve group (docs/PROVIDERS.md) for the selected server: its subscription's policy when the selected
     *  server is the group's automatic entry, every member is still one of that subscription's shown Xray servers, and the
     *  user's own recovery is off. Null otherwise: any other server, the entry's group after a member was hidden or deleted,
     *  and every server while the user's recovery is on connect as before. */
    fun providerGroup(): ProviderGroup? {
        if (data.mapObject("automation").optBoolean("enabled") || selected.isEmpty()) return null
        for (source in sources) {
            val policy = source.optJSONObject("reserve") ?: continue
            val primary = policy.strings("primary"); val reserve = policy.strings("reserve")
            if (primary.firstOrNull() != selected || reserve.isEmpty()) continue
            val shown = source.objects("nodes").filter { it.string("format") == "xrayProfile" }.mapTo(HashSet()) { it.string("id") }
            return if ((primary + reserve).all(shown::contains)) ProviderGroup(source.string("id"), primary, reserve) else null
        }
        return null
    }
    /** What the core's failover is built from: the user's recovery when it is on; else a provider's reserve group, checked by
     *  the app's own pages; else the saved recovery, which asks for none. The saved one is never changed. */
    fun coreConfig(): JSONObject? = providerGroup()?.let { group ->
        obj("schemaVersion" to 1, "enabled" to true, "policy" to "orderedFallback", "subscriptionID" to group.subscription,
            "nodeIDs" to JSONArray(group.primary + group.reserve), "targets" to Automation.defaultTargets, "reserveNodeIDs" to JSONArray(group.reserve))
    } ?: data.optJSONObject("automation")
    /** The servers the tunnel's core may move to by itself when the selected one stops answering ([Automation.coreBackups]). */
    fun coreBackups(): List<String> {
        val config = coreConfig() ?: return emptyList()
        val runs = coreRunnable()
        if (!config.optBoolean("enabled") || selected !in runs) return emptyList()
        // A profile is written out once, whichever of the servers run under it.
        val sizes = java.util.IdentityHashMap<Any, Long>()
        fun size(value: Any?) = if (value == null) 0L else sizes.getOrPut(value) { value.toString().length.toLong() }
        return Automation.coreBackups(config, selected, runs::containsKey, { id -> runs.getValue(id).let { (node, route) -> size(node.opt("config")) + size(route?.opt("routeModel")) } })
    }
    /** Whether a tunnel whose core changes between the servers [running] starts again under this catalog
     *  ([Automation.coreServersChanged]); [revised] says which of them the change gave another config. */
    fun coreServersChanged(running: Collection<String>, revised: (String) -> Boolean): Boolean =
        Automation.coreServersChanged(running, coreConfig() ?: Automation.defaults(), selected, coreRunnable()::containsKey, revised)
    /** What a core that the server [started] started holds of its servers [running] besides their configs ([Automation.coreRules]). */
    fun coreRules(started: String, running: Collection<String>) = Automation.coreRules(sources, routes, assignments, settings, started, running, policyGroups)
    /** What the geofiles of routing profile [id] are reduced to ([Automation.assetSelectors]). */
    fun assetSelectors(id: String, domain: (JSONObject) -> JSONObject = { Native.domain("geodataRequirements", it) }) =
        Automation.assetSelectors(sources, routes, assignments, id, domain = domain, policyGroups = policyGroups)
    /** Whether the reduced files of routing profile [id] were made for other lists ([Automation.assetsStale]). */
    fun assetsStale(id: String, domain: (JSONObject) -> JSONObject = { Native.domain("geodataRequirements", it) }) =
        Automation.assetsStale(sources, routes, assignments, id, domain = domain, policyGroups = policyGroups)
    /** [compile] for the tunnel of server [id] whose core may move to [backups], returning the full [CompiledTunnel]
     *  including exact `configUtf8`, validated `policyManifest` (with recomputed digest over final Android-tuned bytes),
     *  and [PolicyRouting.PolicySlotMap] when policy-active. */
    fun compileTunnelWithPolicy(
        id: String,
        backups: List<String>,
        context: Context?,
        inboundAuth: JSONObject? = null,
        revisionOverride: Long? = null,
        allowPolicy: Boolean = true,
        settingsOverride: JSONObject? = null,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): CompiledTunnel {
        val node = node(id)
        if (node.string("format") != "xrayProfile") throw AppFailure("unsupported_profile")
        val setting = settingsOverride ?: settings
        val (request, policyActive, slotMap) = buildCompileRequest(
            node, routeFor(id), setting, context, setting.getBoolean("xrayTunEnabled"),
            inboundAuth, backups, requireManagedLists = true, revisionOverride = revisionOverride, allowPolicy = allowPolicy,
        )
        request.put("profile", node.getJSONObject("config"))
        val reply = domain("compileProfile", request)
        val manifest = if (policyActive) requirePolicyCompileManifest(reply) else null
        val config = tunnelConfig(reply)
        val configUtf8 = config.toString()
        if (manifest != null) {
            enforceFinalAndroidBudget(config, configUtf8)
            manifest.put("configDigest", PolicyRouting.sha256Hex(configUtf8.toByteArray(Charsets.UTF_8)))
        }
        return CompiledTunnel(config, configUtf8, reply.optJSONObject("failover"), manifest, slotMap)
    }

    /** [compile] for the tunnel of server [id] whose core may move to [backups], each given as the tunnel its own start would
     *  compile ([Automation.coreCandidates]): its config, and the compiler's "failover", which names the outbounds of the
     *  ones it kept ([Automation.corePlan]); null without any. */
    fun compileTunnel(id: String, backups: List<String>, context: Context?, inboundAuth: JSONObject? = null): Pair<JSONObject, JSONObject?> =
        compileTunnelWithPolicy(id, backups, context, inboundAuth).let { it.config to it.failover }

    private fun requirePolicyCompileManifest(reply: JSONObject): JSONObject {
        if (reply.optInt("policyVersion", -1) != PolicyRouting.ROUTING_POLICY_VERSION) {
            throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        }
        val manifest = reply.optJSONObject("policyManifest")?.copy() ?: throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
        if (manifest.optInt("version", -1) != PolicyRouting.ROUTING_POLICY_VERSION) {
            throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        }
        return manifest
    }

    private fun enforceFinalAndroidBudget(config: JSONObject, configUtf8: String) =
        PolicyRouting.enforceFinalAndroidBudget(configUtf8, config)

    private fun compiled(request: JSONObject, policyActive: Boolean = false, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject {
        val reply = domain("compileProfile", request)
        if (policyActive) requirePolicyCompileManifest(reply)
        val config = tunnelConfig(reply)
        if (policyActive) enforceFinalAndroidBudget(config, config.toString())
        return config
    }
    private fun tunnelConfig(reply: JSONObject): JSONObject {
        val config = JSONObject(reply.getString("configUtf8"))
        config.put("log", obj("loglevel" to "none"))
        config.put("stats", JSONObject())
        config.put("policy", config.mapObject("policy").put("system", obj("statsInboundUplink" to true, "statsInboundDownlink" to true)))
        // Android owns routes and upstream selection; core owns the userspace stack.
        config.objects("inbounds").filter { it.string("protocol") == "tun" }.forEach { inbound ->
            val options = inbound.mapObject("settings")
            options.remove("autoSystemRoutingTable"); options.remove("autoOutboundsInterface")
            options.put("name", "elarni").put("mtu", ElarniVpnService.MTU)
            inbound.put("settings", options)
        }
        return config
    }
    // Apps sharing a UID share one rule, so the first listed app's target wins. The failure names every app whose server is
    // gone or dials through another server, as [danglingTargets] and [chainedTargets] find them.
    internal fun perAppTargets(
        setting: JSONObject,
        process: (String) -> String,
        domain: (JSONObject) -> JSONObject = { Native.domain("perAppTargetEligibility", it) },
    ): JSONArray {
        val targets = setting.mapObject("perAppTargets"); val seen = mutableSetOf<String>()
        val missing = mutableListOf<String>()
        val servers = LinkedHashMap<String, JSONObject>()
        val serverRules = mutableListOf<Pair<String, String>>()
        val rules = JSONArray(setting.strings("perAppProcesses").filter(targets::has).mapNotNull { name ->
            val id = process(name).takeIf(seen::add) ?: return@mapNotNull null
            val target = targets.getString(name)
            when {
                target.startsWith("node:") -> {
                    val serverId = target.substring(5)
                    nodes.firstOrNull { it.string("id") == serverId && it.string("format") == "xrayProfile" }
                        ?.let { node ->
                            val config = node.getJSONObject("config")
                            servers.putIfAbsent(serverId, config)
                            serverRules += name to serverId
                            obj("process" to id, "target" to "server", "server" to config)
                        } ?: null.also { missing += name }
                }
                target.startsWith("proxy:") -> obj("process" to id, "target" to "proxy", "proxy" to target.substring(6))
                else -> obj("process" to id, "target" to target)
            }
        })
        if (missing.isNotEmpty()) throw AppFailure("per_app_target_missing", apps = missing)
        val chained = Catalog.perAppTargetEligibility(servers, serverRules, domain).chained
        if (chained.isNotEmpty()) throw AppFailure("per_app_target_chained", apps = chained)
        return rules
    }
    /** Compiles each server in turn, which validates it: 4,096 compiled trees at once outgrew the API 30 heap.
     *  A request that compiled before is not compiled again, so an edit costs the servers it changes.
     *  With [refused], only the subscription [only] is compiled, or of it only the servers [ids], and a server the compiler refuses is collected, not thrown.
     *  [hidden]: its hidden servers too, as a refresh pairs them. */
    fun validateNodes(only: String? = null, ids: Set<String>? = null, refused: MutableList<JSONObject>? = null, hidden: Boolean = false, valid: () -> Unit = {}) {
        // Resolve settings and each source's route once; per-node lookups were quadratic.
        val setting = settings
        val vpn = setting.getBoolean("xrayTunEnabled")
        val assigned = assignments
        val allRoutes = routes
        // Servers with one route and one IP preference differ only in their profile.
        val shared = HashMap<String, Triple<JSONObject, Boolean, String>>()
        sources.forEach { source ->
            if (only != null && source.string("id") != only) return@forEach
            valid()
            val routeId = assigned.string(source.string("id"))
            val route = allRoutes.firstOrNull { it.string("id") == routeId && it.optBoolean("enabled", true) }
            (source.objects("nodes") + if (hidden) source.objects("hiddenNodes") else emptyList()).forEach { node ->
                if (node.getString("format") != "xrayProfile" || ids != null && node.string("id") !in ids) return@forEach
                val (request, policyActive, context) = shared.getOrPut(route?.string("id").orEmpty() + "\n" + node.string("ipPreference")) {
                    val (req, active, _) = buildCompileRequest(node, route, setting, null, vpn, null, emptyList(), requireManagedLists = false)
                    Triple(req, active, sha256(req.toString()))
                }
                val profile = node.getJSONObject("config")
                val key = sha256(context + profile.toString())
                if (synchronized(validated) { validated[key] } != null) return@forEach
                try { compiled(request.put("profile", profile), policyActive) }
                catch (error: AppFailure) { if (refused == null || error.code != "unsupported_profile") throw error; refused.add(node); return@forEach }
                synchronized(validated) { validated[key] = true }
            }
        }
    }
    fun share(
        id: String,
        subscription: Boolean,
        domain: (String, JSONObject) -> JSONObject = this.domain,
        qr: (String) -> JSONObject = { Native.call("clientQR", obj("text" to it)).put("text", it) },
    ): JSONObject {
        val source = if (subscription) source(id) else sourceFor(id)
        val text = if (subscription) {
            val reply = sharingEligibility(obj("action" to "shareSubscription", "source" to sharingSourceSummary(source)), domain)
            if (!reply.optBoolean("allowed")) {
                val reason = reply.string("reason")
                throw AppFailure(if (reason == "invalid_profile") "unsupported_profile" else reason)
            }
            source.string("shareLink", source.string("url"))
        } else {
            val node = node(id)
            val reply = sharingEligibility(obj("action" to "shareNode", "source" to sharingSourceSummary(source), "node" to sharingNodeSummary(node)), domain)
            if (!reply.optBoolean("allowed")) throw AppFailure(reply.string("reason"))
            if (node.string("format") == "telegram") node.mapObject("config").getString("url") else node.getJSONObject("config").copy().put("remarks", node.getString("name")).toString(2)
        }
        if (text.isEmpty()) throw AppFailure("unsupported_profile")
        return qr(text)
    }
    /** Why a server's stored configuration may not be shown, as sharing it may not; null when it may. */
    fun configRefusal(id: String, domain: (String, JSONObject) -> JSONObject = this.domain): String? {
        val node = node(id); val source = sourceFor(id)
        val reply = sharingEligibility(
            obj("action" to "nodeConfig", "source" to sharingSourceSummary(source), "node" to sharingNodeSummary(node), "formatFirst" to true),
            domain,
        )
        return if (reply.optBoolean("allowed")) null else reply.string("reason")
    }
    /** As on the desktop, a hand edit must still read as one Xray server; the provider's next refresh replaces it like any other change.
     *  Applying it compiles it, and a changed configuration is a new revision, whose tests and last success are not yet known. */
    fun replaceNodeConfig(
        id: String,
        text: String,
        policyGroupImportVersion: Int = PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY,
        importProfiles: (String, String?, JSONObject?) -> JSONObject = { t, u, h ->
            PolicyRouting.importClientProfiles(t, u, h, policyGroupImportVersion)
        },
    ) {
        val node = node(id)
        configRefusal(id)?.let { throw AppFailure(it) }
        if (text.toByteArray().size !in 1..4*1024*1024) throw AppFailure("input_too_large")
        val profile = importProfiles(text, null, null).objects("profiles").singleOrNull()
        val config = profile?.takeIf { it.string("format") == "xrayProfile" }?.optJSONObject("config") ?: throw AppFailure("unsupported_profile")
        PolicyRouting.validateElarniGroupsGate(config, policyGroupImportVersion)
        if (canonical(config) != canonical(node.getJSONObject("config"))) node.put("config", config).put("configurationRevision", newId())
    }
    /** IDs among [nodes] that have a share link, evaluated in one batched domain call. */
    fun linkableIds(nodes: List<JSONObject>, domain: (String, JSONObject) -> JSONObject = this.domain): Set<String> {
        if (nodes.isEmpty()) return emptySet()
        val reply = sharingEligibility(
            obj("action" to "linkableNodes", "nodes" to JSONArray(nodes.map(::sharingNodeSummary))),
            domain,
        )
        return reply.strings("linkableIds").toSet()
    }
    /** A profile with several outbounds has no share link; it is shared from its own page. */
    fun linkable(node: JSONObject): Boolean = node.string("id") in linkableIds(listOf(node))
    /** Servers of a local group, which has no subscription link, as share links in group order. */
    fun shareLinks(
        ids: List<String>,
        domain: (String, JSONObject) -> JSONObject = this.domain,
        convert: (JSONObject) -> String = { outbound ->
            Native.call("convertXrayJsonToShareLinks", obj("xrayJson" to obj("outbounds" to JSONArray(listOf(outbound))).toString())).getString("links")
        },
        qr: (String) -> JSONObject = { Native.call("clientQR", obj("text" to it)).put("text", it) },
    ): JSONObject {
        if (ids.isEmpty()) throw AppFailure("invalid_input")
        val nodes = ids.map(::node)
        val source = sourceFor(ids.first())
        if (ids.drop(1).any { sourceFor(it).string("id") != source.string("id") }) throw AppFailure("invalid_input")
        val reply = sharingEligibility(
            obj("action" to "shareLinks", "source" to sharingSourceSummary(source), "nodes" to JSONArray(nodes.map(::sharingNodeSummary)), "checkLinkable" to true),
            domain,
        )
        if (!reply.optBoolean("allowed")) {
            val reason = reply.string("reason")
            throw AppFailure(if (reason == "invalid_profile") "invalid_input" else reason)
        }
        val text = nodes.joinToString("\n") { node ->
            if (node.string("format") == "telegram") node.mapObject("config").getString("url")
            else {
                // The link takes its name from the outbound tag.
                val outbound = node.mapObject("config").objects("outbounds").single().copy().put("tag", node.getString("name"))
                convert(outbound).also { if (it.startsWith("{")) throw AppFailure("no_share_link") }
            }
        }
        return qr(text)
    }
    /** The backup [Backup.document], without the subscriptions a backup may not hold, which [Backup.excluded] names with the reason:
     *  uses the unified source eligibility and route provenance rules shared with backup v2 (hideURL on subscription/visible/hidden
     *  nodes, sharing_refresh_required, unconfirmed/needsApproval, and derivedFromSubscriptionIds). */
    fun backup(backupBridge: CatalogBackup = CatalogBackup(this.domain)): Backup {
        val eligibleRoutes = routes.filter { !PolicyRouting.isRouteRestricted(this, it) }
        val unconfirmedIndices = sources.withIndex()
            .filter { PolicyRouting.sourceSharingStatus(it.value) == "unconfirmed" }
            .mapTo(HashSet()) { it.index }
        val planSources = sources.filterIndexed { index, _ -> index !in unconfirmedIndices }
        val plan = backupBridge.exportPlan(obj(
            "op" to "exportPlan",
            "subscriptions" to JSONArray(planSources.map { s ->
                val shown = s.objects("nodes"); val hidden = s.objects("hiddenNodes")
                val status = PolicyRouting.sourceSharingStatus(s)
                val hideUrlVal: Boolean? = when (status) {
                    "sharing_disabled" -> true
                    "sharing_refresh_required" -> null
                    else -> s.mapObject("metadata").opt("hideURL") as? Boolean
                }
                obj("id" to s.string("id"), "name" to s.string("name"), "isLocal" to s.string("url").isEmpty(),
                    "hideUrl" to hideUrlVal,
                    "hasHiddenLocalNode" to (shown.any { it.optBoolean("hideURL") } || hidden.any { it.optBoolean("hideURL") }),
                    "shownNodeIds" to JSONArray(shown.map { it.string("id") }))
            }),
            "routes" to JSONArray(eligibleRoutes.map { r -> obj("id" to r.string("id"), "providerSubscriptionId" to r.string("providerSubscriptionId").ifEmpty { null }) }),
            "assignments" to JSONObject().apply { assignments.let { all -> all.keys().forEach { k -> (all.opt(k) as? String)?.let { put(k, it) } } } },
            "selectedNodeId" to selected.ifEmpty { null },
        ))
        val planExcludedById = plan.excluded.associateBy { it.id }
        val excluded = sources.mapIndexedNotNull { index, s ->
            if (index in unconfirmedIndices) {
                obj("name" to s.string("name"), "reason" to "unconfirmed")
            } else {
                planExcludedById[s.string("id")]?.let { obj("name" to it.name, "reason" to it.reason) }
            }
        }
        if (!plan.ok) {
            val reason = if (plan.includedSourceIds.isEmpty() && plan.keptRouteIds.isEmpty() && excluded.isNotEmpty()) {
                excluded.first().getString("reason")
            } else {
                plan.error?.takeIf(String::isNotEmpty) ?: "invalid_backup"
            }
            throw AppFailure(reason)
        }
        val sourcesById = planSources.associateBy { it.string("id") }; val routesById = eligibleRoutes.associateBy { it.string("id") }
        val included = plan.includedSourceIds.mapNotNull(sourcesById::get); val kept = plan.keptRouteIds.mapNotNull(routesById::get)
        if (included.isEmpty() && kept.isEmpty() && excluded.isNotEmpty()) {
            throw AppFailure(excluded.first().getString("reason"))
        }
        fun pick(source: JSONObject, keys: List<String>) = JSONObject().apply { keys.forEach { if (source.has(it) && !source.isNull(it)) put(it, source.get(it)) } }
        val nodeKeys = listOf("id", "name", "providerName", "format", "config", "groupOverrides", "ipPreference", "favorite")
        val document = obj(
            "version" to 1, "selectedNodeId" to plan.selectedNodeId,
            "assignments" to JSONObject().apply { plan.keptAssignments.forEach { (s, r) -> put(s, r) } },
            "subscriptions" to JSONArray(included.map { source ->
                pick(source, listOf("id", "name", "url", "shareLink", "fallbackHosts", "fetchOptions", "manualRouting"))
                    .put("nodes", JSONArray(source.objects("nodes").map { pick(it, nodeKeys) }))
                    .apply { if (source.objects("hiddenNodes").isNotEmpty()) put("hiddenNodes", JSONArray(source.objects("hiddenNodes").map { pick(it, nodeKeys) })) }
            }),
            "routes" to JSONArray(kept.map { route ->
                pick(route, listOf("id", "profile", "providerSubscriptionId", "enabled", "edited")).apply {
                    if (route.string("providerSubscriptionId").isNotEmpty()) put("providerProfile", route.getJSONObject("original"))
                }
            }),
        )
        return Backup(document, excluded)
    }

    /** Rebuilds legacy `routeModel` from synchronized `profile` and retained verified managed `lists`. */
    private fun rebuildRouteModel(route: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain) {
        route.put("routeModel", domain("mergeManagedRouting", obj("profile" to route.getJSONObject("profile"), "lists" to route.mapObject("lists"))).getJSONObject("routeModel"))
    }

    /** Drops empty policy groups that no route references (and their tracked member bindings) so reconciliation/deletion never produces `storage_corrupt`. */
    fun pruneUnreferencedEmptyGroups() {
        if (!data.has("policyGroups")) return
        val referenced = HashSet<String>()
        routes.forEach { r ->
            r.optJSONObject("policy")?.objects("rules")?.forEach { rule ->
                rule.optJSONObject("target")?.takeIf { it.string("kind") == "group" }?.let { referenced.add(it.string("groupId")) }
            }
        }
        val dropped = HashSet<String>()
        val keptGroups = policyGroups.filter { g ->
            val keep = g.objects("members").isNotEmpty() || g.getString("id") in referenced
            if (!keep) dropped.add(g.getString("id"))
            keep
        }
        if (dropped.isEmpty()) return
        data.put("policyGroups", JSONArray(keptGroups))
        if (data.has("policyBindings")) {
            val keptBindings = policyBindings.filter { b ->
                val loc = b.optJSONObject("locator")
                !(loc?.string("kind") == "groupMember" && loc.string("groupId") in dropped)
            }
            data.put("policyBindings", JSONArray(keptBindings))
        }
    }

    /** Reconciles catalog v2 policy targets & groups after refresh, unhide, or confirmation via Rust `reconcileRoutingPolicy`. */
    fun reconcilePolicy(
        preBindings: List<JSONObject>,
        mergeEvidenceByServer: Map<Pair<String, String>, JSONObject> = emptyMap(),
        confirmations: List<JSONObject> = emptyList(),
        restoreRemaps: List<JSONObject> = emptyList(),
        policyGroupImportVersion: Int = PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): JSONObject {
        // Send exact current catalog revision so confirmation.expectedRevision == request.revision matches Rust policy_references.rs:2433.
        val request = PolicyRouting.buildReconcileRequest(this, revision, preBindings,
            mergeEvidenceByServer, confirmations, restoreRemaps, policyGroupImportVersion)
        val reply = PolicyRouting.reconcileRoutingPolicy(request, domain)
        val byRoute = routes.associateBy { it.getString("id") }
        reply.objects("profiles").forEach { item ->
            val route = byRoute[item.getString("id")] ?: return@forEach
            val policy = item.getJSONObject("policy").copy()
            PolicyRouting.syncProfileWithPolicy(route.getJSONObject("profile"), policy)
            route.put("policy", policy)
            rebuildRouteModel(route, domain)
        }
        data.put("policyGroups", reply.optJSONArray("policyGroups")?.let { JSONArray(it.toString()) } ?: JSONArray())
        data.put("policyBindings", reply.optJSONArray("bindings")?.let { JSONArray(it.toString()) } ?: JSONArray())
        pruneUnreferencedEmptyGroups()
        return reply
    }

    /** Creates or updates a catalog-level [PolicyGroup], enforcing Android activation budgets and lazily migrating catalog v1 -> v2. */
    fun upsertPolicyGroup(
        group: JSONObject,
        policyGroupImportVersion: Int = PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY,
        releaseCheckpoint: PolicyRouting.PolicyReleaseCheckpoint? = null,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ) {
        val cp = releaseCheckpoint ?: effectiveReleaseCheckpoint
        PolicyRouting.enforceCheckpointForMutation(cp, requiresPolicyGroups = true)
        val effectiveGroupImport = minOf(policyGroupImportVersion.coerceIn(0, 1), cp.groupImportCapability)
        val clean = group.copy()
        val gid = clean.string("id")
        val next = policyGroups.filter { it.string("id") != gid } + clean
        PolicyRouting.validatePolicyGroups(next, PolicyRouting.ValidationMode.USER_EDIT, this, effectiveGroupImport, userEditedGroupIds = setOf(gid))
        val referencingRoutes = routes.filter { r ->
            r.optJSONObject("policy")?.objects("rules")?.any {
                it.optJSONObject("target")?.let { t -> t.string("kind") == "group" && t.string("groupId") == gid } == true
            } == true
        }.mapTo(LinkedHashSet()) { it.getString("id") }
        if (referencingRoutes.isNotEmpty()) {
            val staged = copy()
            staged.ensureV2()
            staged.putPolicyGroup(clean.copy())
            PolicyRouting.evaluateCatalogBudgets(staged, referencingRoutes, domain = domain)
        }
        val oldGroup = policyGroups.firstOrNull { it.string("id") == gid }
        val oldMemberIds = oldGroup?.objects("members")?.mapTo(HashSet()) { it.string("id") }.orEmpty()
        val newMemberIds = clean.objects("members").mapTo(HashSet()) { it.string("id") }
        val removedMemberKeys = (oldMemberIds - newMemberIds).mapTo(HashSet()) { "g:$gid:$it" }
        ensureV2()
        putPolicyGroup(clean)
        // Prune ONLY members explicitly removed in this edit; preserve absent repair bindings for untouched missing members.
        data.put("policyBindings", JSONArray(PolicyRouting.collectTrackedBindings(this, pruneMemberKeys = removedMemberKeys)))
    }

    /** Deletes a catalog-level [PolicyGroup], refusing if referenced by any route policy (enabled or disabled). */
    fun deletePolicyGroup(
        groupId: String,
        releaseCheckpoint: PolicyRouting.PolicyReleaseCheckpoint? = null,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ) {
        val cp = releaseCheckpoint ?: effectiveReleaseCheckpoint
        PolicyRouting.enforceCheckpointForMutation(cp, requiresPolicyGroups = true)
        policyGroup(groupId)
        val impact = PolicyRouting.routingPolicyImpact(this, obj("kind" to "deleteGroup", "groupId" to groupId), domain = domain)
        val referenced = impact.optBoolean("requiresResolution") || impact.objects("affectedProfiles").isNotEmpty() ||
            routes.any { r -> r.optJSONObject("policy")?.objects("rules")?.any {
                it.optJSONObject("target")?.let { t -> t.string("kind") == "group" && t.string("groupId") == groupId } == true
            } == true }
        if (referenced) throw AppFailure(PolicyRouting.ERR_GROUP_IN_USE)
        removePolicyGroup(groupId)
        data.put("policyBindings", JSONArray(PolicyRouting.collectTrackedBindings(this, pruneAbsentGroupIds = setOf(groupId))))
    }

    /** Persists a manual group selection while disconnected, enforcing the active release checkpoint before writing. */
    fun selectPolicyMemberOffline(
        groupId: String,
        memberId: String,
        releaseCheckpoint: PolicyRouting.PolicyReleaseCheckpoint? = null,
    ) {
        val cp = releaseCheckpoint ?: effectiveReleaseCheckpoint
        PolicyRouting.enforceCheckpointForGroupSelection(cp)
        val group = policyGroup(groupId)
        if (group.string("strategy") != "select") throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
        if (group.objects("members").none { it.string("id") == memberId }) throw AppFailure("not_found")
        ensureV2()
        group.put("selectedMemberId", memberId).remove("blockedReason")
    }

    /** Updates a route's local policy (v1), syncing `RouteOrder`/managed destinations, rebuilding `routeModel`, enforcing Android budget, and lazily upgrading to v2. */
    fun updateRoutingPolicy(
        routeId: String,
        policy: JSONObject,
        policyGroupImportVersion: Int = PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY,
        releaseCheckpoint: PolicyRouting.PolicyReleaseCheckpoint? = null,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ) {
        val cp = releaseCheckpoint ?: effectiveReleaseCheckpoint
        PolicyRouting.enforceCheckpointForMutation(
            checkpoint = cp,
            requiresFixedTargets = true,
            requiresPolicyGroups = PolicyRouting.policyDocumentUsesGroups(policy),
        )
        val effectiveGroupImport = minOf(policyGroupImportVersion.coerceIn(0, 1), cp.groupImportCapability)
        route(routeId)
        val staged = copy()
        val stagedRoute = staged.route(routeId)
        val profile = stagedRoute.getJSONObject("profile").copy()
        val clean = policy.copy()
        PolicyRouting.syncProfileWithPolicy(profile, clean)
        PolicyRouting.validateRoutingPolicy(staged, profile, clean, PolicyRouting.ValidationMode.USER_EDIT, policyGroupImportVersion = effectiveGroupImport, previousPolicy = stagedRoute.optJSONObject("policy"))
        staged.ensureV2()
        stagedRoute.put("profile", profile).put("policy", clean).put("edited", true)
        staged.rebuildRouteModel(stagedRoute, domain)
        staged.pruneUnreferencedEmptyGroups()
        PolicyRouting.evaluateCatalogBudgets(staged, setOf(routeId), domain = domain)
        ensureV2()
        val route = route(routeId)
        route.put("profile", stagedRoute.getJSONObject("profile").copy())
            .put("policy", stagedRoute.getJSONObject("policy").copy())
            .put("routeModel", stagedRoute.getJSONObject("routeModel").copy())
            .put("edited", true)
        pruneUnreferencedEmptyGroups()
        data.put("policyBindings", JSONArray(PolicyRouting.collectTrackedBindings(this)))
    }

    /** Applies a revision-bound user decision for a pending identity change (`acceptCandidate`, `replaceWith`, `block`). */
    fun confirmPolicyTarget(
        confirmation: JSONObject,
        policyGroupImportVersion: Int = PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): JSONObject {
        val expected = confirmation.optLong("expectedRevision", -1L)
        if (expected != revision) throw AppFailure(PolicyRouting.ERR_REVISION_CONFLICT)
        return reconcilePolicy(PolicyRouting.collectTrackedBindings(this), confirmations = listOf(confirmation),
            policyGroupImportVersion = policyGroupImportVersion, domain = domain)
    }

    /**
     * Evaluates cross-source policy impact for removing/hiding [removedServers] (or [removedSourceId]) and applies
     * explicit [resolution] (`block`, `replace`, `repair`) atomically across all routes and groups.
     * Throws `policy_reference_missing` when resolution is required and none was supplied.
     */
    fun applyPolicyRemoval(
        mutations: List<JSONObject>,
        removedServers: Set<Pair<String, String>>,
        resolution: String? = null,
        replacement: JSONObject? = null,
        uid: (String) -> Int? = { null },
        policyGroupImportVersion: Int = PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): Boolean {
        if (!hasPolicyState || removedServers.isEmpty()) return false
        val impact = PolicyRouting.routingPolicyImpactBatch(this, mutations, uid = uid, domain = domain)
        val requires = impact.optBoolean("requiresResolution")
        val touchedGroups = impact.objects("affectedGroups").isNotEmpty()
        val touchedProfiles = impact.objects("affectedProfiles").isNotEmpty()
        if (!requires && !touchedGroups && !touchedProfiles) return false
        if (requires && resolution.isNullOrEmpty()) throw AppFailure(PolicyRouting.ERR_REFERENCE_MISSING)
        val mode = resolution ?: "prune"
        if (mode !in setOf("prune", "block", "replace", "repair")) throw AppFailure("invalid_input")
        val replacementRef = if (mode == "replace") {
            val srv = replacement ?: throw AppFailure("invalid_input")
            val ref = srv.string("subscriptionId") to srv.string("nodeId")
            if (ref.first.isEmpty() || ref.second.isEmpty() || ref in removedServers) throw AppFailure(PolicyRouting.ERR_REFERENCE_MISSING)
            val nodesIdx = PolicyRouting.catalogNodeIndex(this)
            val (node, hidden) = nodesIdx[ref] ?: throw AppFailure(PolicyRouting.ERR_REFERENCE_MISSING)
            if (hidden || node.string("format") != "xrayProfile") throw AppFailure(PolicyRouting.ERR_REFERENCE_MISSING)
            PolicyRouting.validateElarniGroupsGate(node.getJSONObject("config"), policyGroupImportVersion)
            when (PolicyPickerHelper.nodeIneligibilityReason(node, false, policyGroupImportVersion)) {
                null -> Unit
                "chained" -> throw AppFailure(PolicyRouting.ERR_TARGET_CHAINED)
                "cycle" -> throw AppFailure(PolicyRouting.ERR_GROUP_CYCLE)
                "ambiguous" -> throw AppFailure(PolicyRouting.ERR_TARGET_AMBIGUOUS)
                else -> throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
            }
            ref
        } else null
        fun matchesRemoved(srv: JSONObject?): Boolean =
            srv != null && (srv.string("subscriptionId") to srv.string("nodeId")) in removedServers

        // 1. Update policyGroups first.
        val blockedGroups = HashSet<String>()
        val touchedGroupIds = HashSet<String>()
        val removedMemberKeys = HashSet<String>()
        val updatedGroups = mutableListOf<JSONObject>()
        policyGroups.forEach { rawGroup ->
            val group = rawGroup.copy()
            val gid = group.getString("id")
            val oldSelected = group.string("selectedMemberId")
            val oldMemberIds = group.objects("members").mapTo(HashSet()) { it.getString("id") }
            val newMembers = mutableListOf<JSONObject>()
            val seenServers = HashSet<Pair<String, String>>()
            var memberChanged = false
            var replacementMemberId: String? = null
            group.objects("members").forEach { member ->
                val mid = member.getString("id")
                val srv = member.getJSONObject("server")
                val ref = srv.getString("subscriptionId") to srv.getString("nodeId")
                if (ref !in removedServers) {
                    if (seenServers.add(ref)) {
                        newMembers.add(member.copy())
                        if (ref == replacementRef) replacementMemberId = mid
                    } else {
                        memberChanged = true
                    }
                } else {
                    memberChanged = true
                    if (replacementRef != null && seenServers.add(replacementRef)) {
                        newMembers.add(obj("id" to mid, "server" to obj("subscriptionId" to replacementRef.first, "nodeId" to replacementRef.second)))
                        replacementMemberId = mid
                    }
                }
            }
            val finalMemberIds = newMembers.mapTo(HashSet()) { it.getString("id") }
            val selectedLost = oldSelected.isNotEmpty() && oldSelected !in finalMemberIds
            (oldMemberIds - finalMemberIds).forEach { removedMemberKeys.add("g:$gid:$it") }
            if (memberChanged) touchedGroupIds.add(gid)
            group.put("members", JSONArray(newMembers))
            if (selectedLost) {
                if (mode == "replace" && replacementMemberId != null) {
                    group.put("selectedMemberId", replacementMemberId).remove("blockedReason")
                } else {
                    group.remove("selectedMemberId")
                    group.put("blockedReason", "missing")
                    blockedGroups.add(gid)
                }
            } else if (newMembers.isEmpty()) {
                group.remove("selectedMemberId")
                group.put("blockedReason", "missing")
                blockedGroups.add(gid)
            }
            updatedGroups.add(group)
        }

        // 2. Update all routes (enabled and disabled) referencing removed servers or blocked groups.
        val referencedGroups = HashSet<String>()
        val touchedRouteIds = LinkedHashSet<String>()
        routes.forEach { route ->
            val policy = route.optJSONObject("policy") ?: return@forEach
            val nextPolicy = policy.copy()
            var changed = false
            nextPolicy.objects("rules").forEach { rule ->
                val target = rule.optJSONObject("target") ?: return@forEach
                when (target.string("kind")) {
                    "server" -> if (matchesRemoved(target.optJSONObject("server"))) {
                        val nextTarget = when (mode) {
                            "block" -> obj("kind" to "block")
                            "replace" -> obj("kind" to "server", "server" to obj("subscriptionId" to replacementRef!!.first, "nodeId" to replacementRef.second))
                            else -> obj("kind" to "unavailable", "reason" to "missing")
                        }
                        rule.put("target", nextTarget)
                        changed = true
                    }
                    "group" -> {
                        val gid = target.string("groupId")
                        if (mode == "block" && gid in blockedGroups) { rule.put("target", obj("kind" to "block")); changed = true }
                        else {
                            referencedGroups.add(gid)
                            if (gid in touchedGroupIds) changed = true
                        }
                    }
                }
            }
            PolicyRouting.syncProfileWithPolicy(route.getJSONObject("profile"), nextPolicy)
            route.put("policy", nextPolicy)
            if (changed) {
                touchedRouteIds.add(route.getString("id"))
                rebuildRouteModel(route, domain)
            }
        }
        // Drop empty groups that are no longer referenced by any route.
        val finalGroups = updatedGroups.filter { it.getJSONArray("members").length() > 0 || it.getString("id") in referencedGroups }
        data.put("policyGroups", JSONArray(finalGroups))
        if (mode == "replace" && touchedRouteIds.isNotEmpty()) {
            PolicyRouting.evaluateCatalogBudgets(this, touchedRouteIds, domain = domain)
        }
        val pruneMembers = if (mode == "repair") emptySet() else removedMemberKeys
        data.put("policyBindings", JSONArray(PolicyRouting.collectTrackedBindings(this, pruneMemberKeys = pruneMembers)))
        pruneUnreferencedEmptyGroups()
        return true
    }

    /** Safe portable export of route [id] via Rust `exportRoutingProfile` (never leaks local IDs, labels, secrets, or unknown fields). */
    fun exportRouting(
        id: String,
        mode: String = "export",
        format: String = "json",
        acceptLoss: Boolean = false,
        allowManagedSnapshot: Boolean = false,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): JSONObject = PolicyRouting.exportRoutingProfile(this, id, mode, format, acceptLoss, allowManagedSnapshot, domain)

    /** Duplicates route [id], preserving provider provenance (`derivedFromSubscriptionIds` / `hideURL`) and giving custom policy rules fresh IDs. */
    fun duplicateRouting(id: String, domain: (String, JSONObject) -> JSONObject = Native::domain): String {
        val original = route(id)
        val provenance = PolicyRouting.routeProvenanceIds(original)
        val restricted = PolicyRouting.isRouteRestricted(this, original)
        val profile = original.getJSONObject("profile").copy()
        val copyId = importRouting(profile.put("Name", profile.string("Name", "Routing profile") + " copy").toString(), forceNew = true, own = true, domain = domain)
            ?: throw AppFailure("invalid_input")
        val copiedRoute = route(copyId)
        if (provenance.isNotEmpty()) copiedRoute.put("derivedFromSubscriptionIds", JSONArray(provenance))
        if (restricted) copiedRoute.put("hideURL", true)
        val retainedLists = JSONObject()
        val retainedRevs = JSONObject()
        val origLists = original.mapObject("lists")
        val origRevs = original.mapObject("listRevisions")
        copiedRoute.getJSONObject("profile").objects("ManagedSources").forEach { src ->
            val sid = src.string("id")
            if (origLists.has(sid)) {
                origLists.optJSONArray(sid)?.let { arr -> retainedLists.put(sid, JSONArray(arr.toString())) }
                origRevs.optJSONObject(sid)?.let { rev -> retainedRevs.put(sid, rev.copy()) }
            }
        }
        copiedRoute.put("lists", retainedLists)
        if (retainedRevs.length() > 0) copiedRoute.put("listRevisions", retainedRevs) else copiedRoute.remove("listRevisions")
        original.optJSONObject("policy")?.let { srcPolicy ->
            val copiedPolicy = srcPolicy.copy()
            copiedPolicy.objects("rules").forEach { rule ->
                if (rule.string("kind") == "custom") rule.put("id", newId())
            }
            PolicyRouting.syncProfileWithPolicy(copiedRoute.getJSONObject("profile"), copiedPolicy)
            copiedRoute.put("policy", copiedPolicy)
            ensureV2()
            data.put("policyBindings", JSONArray(PolicyRouting.collectTrackedBindings(this)))
        }
        rebuildRouteModel(copiedRoute, domain)
        return copyId
    }

    /** Resets route [id] to its original profile, dropping local policy bindings; [preview] reports how many bindings would be removed. */
    fun resetRouting(id: String, preview: Boolean = false, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject {
        val target = route(id)
        val removedBindings = target.optJSONObject("policy")?.objects("rules")?.count {
            it.optJSONObject("target")?.string("kind") in setOf("server", "group", "unavailable")
        } ?: 0
        if (preview) return obj("preview" to true, "removedPolicyBindings" to removedBindings)
        val original = target.getJSONObject("original").toString()
        target.remove("policy")
        importRouting(original, update = id, domain = domain)
        route(id).put("edited", false)
        pruneUnreferencedEmptyGroups()
        if (isV2) data.put("policyBindings", JSONArray(PolicyRouting.collectTrackedBindings(this)))
        return obj("removedPolicyBindings" to removedBindings)
    }

    private fun defaultNodeIdentity(node: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): String? =
        if (node.string("format") != "xrayProfile") null
        else try { domain("catalogIdentity", node.getJSONObject("config")).getString("identity") } catch (_: Exception) { null }

    /** Returns the apps, listed ones in list order first, whose server target the backup does not have or hides: they follow the routing rules now. */
    fun restoreBackup(
        backup: JSONObject,
        backupBridge: CatalogBackup? = null,
        nodeIdentity: ((JSONObject) -> String?)? = null,
        decodeRouting: ((String, Boolean) -> JSONObject)? = null,
        mergeManagedRouting: ((JSONObject, JSONObject) -> JSONObject)? = null,
        generateId: () -> String = ::newId,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): List<String> {
        val effectiveBridge = backupBridge ?: CatalogBackup(domain)
        val effectiveNodeIdentity = nodeIdentity ?: { defaultNodeIdentity(it, domain) }
        val effectiveDecode = decodeRouting ?: { content, keepSystemDns ->
            domain("decodeRouting", obj("content" to content, "keepSystemDns" to keepSystemDns)).getJSONObject("import")
        }
        val effectiveMerge = mergeManagedRouting ?: { profile, lists ->
            domain("mergeManagedRouting", obj("profile" to profile, "lists" to lists)).getJSONObject("routeModel")
        }
        val previous = sources.flatMap { it.objects("nodes") + it.objects("hiddenNodes") }
        val rawSources = backup.objects("subscriptions"); val rawRoutes = backup.objects("routes")
        val assignmentMap = JSONObject().apply {
            val raw = backup.mapObject("assignments")
            raw.keys().forEach { k -> put(k, raw.opt(k) as? String ?: throw AppFailure("invalid_backup")) }
        }
        val settingsObj = data.optJSONObject("settings"); val targets = settingsObj?.optJSONObject("perAppTargets")
        val listed = data.mapObject("settings").strings("perAppProcesses")
        val referenced = mutableSetOf<String>()
        val targetsPayload = targets?.let { m ->
            JSONObject().apply { m.keys().forEach { app -> val t = m.string(app); put(app, t); if (t.startsWith("node:") && t.length > 5) referenced += t.substring(5) } }
        }
        val shownBackupXray = rawSources.flatMap { it.objects("nodes") }.filter { it.string("format") == "xrayProfile" }.mapTo(HashSet()) { it.string("id") }
        val unresolved = referenced - shownBackupXray
        val prevIdentities = HashMap<String, String?>()
        if (unresolved.isNotEmpty()) {
            previous.forEach { n -> val id = n.string("id"); if (id in unresolved && id !in prevIdentities) prevIdentities[id] = effectiveNodeIdentity(n) }
        }
        val needBackupIdentities = prevIdentities.values.any { !it.isNullOrEmpty() }
        val plan = effectiveBridge.restorePlan(obj(
            "op" to "restorePlan",
            "subscriptions" to JSONArray(rawSources.map { raw ->
                obj("id" to raw.string("id"), "isLocal" to raw.string("url").isEmpty(), "manualRouting" to raw.optBoolean("manualRouting"),
                    "nodes" to JSONArray(raw.objects("nodes").map { n -> obj("id" to n.string("id"), "format" to n.string("format"), "identity" to if (needBackupIdentities) effectiveNodeIdentity(n) else null) }),
                    "hiddenNodes" to JSONArray(raw.objects("hiddenNodes").map { n -> obj("id" to n.string("id"), "format" to n.string("format"), "identity" to null) }))
            }),
            "routes" to JSONArray(rawRoutes.map { r -> obj("id" to r.string("id"), "providerSubscriptionId" to r.string("providerSubscriptionId").ifEmpty { null }) }),
            "assignments" to assignmentMap,
            "selectedNodeId" to backup.string("selectedNodeId").ifEmpty { null },
            "hostIds" to obj("sourceIds" to JSONArray(rawSources.map { generateId() }),
                "nodeIds" to JSONArray(rawSources.flatMap { it.objects("nodes") + it.objects("hiddenNodes") }.map { generateId() }),
                "routeIds" to JSONArray(rawRoutes.map { generateId() })),
            "previousNodes" to JSONArray(previous.filter {
                val id = it.string("id")
                id in unresolved && it.string("format") in listOf("xrayProfile", "telegram")
            }.map { n ->
                val id = n.string("id"); obj("id" to id, "format" to n.string("format"), "identity" to prevIdentities[id])
            }),
        ).apply {
            if (targetsPayload != null) put("perAppTargets", targetsPayload)
            if (listed.isNotEmpty()) put("perAppProcesses", JSONArray(listed))
        })
        if (!plan.ok) throw AppFailure(plan.error?.takeIf(String::isNotEmpty) ?: "invalid_backup")

        val decodedRoutes = rawRoutes.map { raw ->
            val id = plan.routeIdMap[raw.getString("id")] ?: throw AppFailure("invalid_backup")
            val parsed = effectiveDecode(raw.getJSONObject("profile").toString(), true)
            if (parsed.string("action") == "off") throw AppFailure("invalid_backup")
            val original = if (raw.has("providerProfile") && !raw.isNull("providerProfile"))
                effectiveDecode(raw.getJSONObject("providerProfile").toString(), false).getJSONObject("profile") else null
            Triple(raw, id, parsed.getJSONObject("profile").copy() to original)
        }
        val manualSources = plan.manualRoutingSourceIds.toSet()
        data.put("version", PolicyRouting.CATALOG_VERSION_V1).remove("revision")
        data.remove("policyGroups"); data.remove("policyBindings")
        data.put("subscriptions", JSONArray()).put("profiles", JSONArray()).put("assignments", JSONObject()).put("selectedNodeId", JSONObject.NULL)
        rawSources.forEach { raw ->
            val id = plan.sourceIdMap[raw.getString("id")] ?: throw AppFailure("invalid_backup")
            val rawNodes = raw.objects("nodes") + raw.objects("hiddenNodes")
            val values = if (rawNodes.isEmpty()) emptyList() else freshNodes(obj("profiles" to JSONArray(rawNodes)))
            values.forEachIndexed { i, node ->
                node.put("id", plan.allNodeIdMap[rawNodes[i].getString("id")] ?: throw AppFailure("invalid_backup"))
                    .put("configurationRevision", generateId()).put("favorite", rawNodes[i].optBoolean("favorite"))
            }
            val value = raw.copy().put("id", id).put("nodes", JSONArray(values)).put("hiddenNodes", JSONArray()).put("manualName", raw.getString("name"))
                .put("format", "source").put("status", if (raw.string("url").isEmpty()) "ready" else "needsApproval")
                .put("metadata", if (raw.string("url").isEmpty()) obj("hideURL" to false) else JSONObject()).put("approvedChain", JSONArray())
                .put("links", obj("source" to raw.opt("url")))
            if (id in manualSources) value.put("manualRouting", true) else value.remove("manualRouting")
            if (raw.string("url").isEmpty()) value.remove("url")
            putSource(value)
            // Overrides outlive provider group edits; as on desktop, a stale one must not make the whole backup unrestorable.
            values.forEachIndexed { index, node -> rawNodes[index].mapObject("groupOverrides").let { overrides -> overrides.keys().forEach {
                try { selectGroup(node.getString("id"), it, overrides.getString(it)) } catch (error: AppFailure) { if (error.code !in setOf("invalid_input", PolicyRouting.ERR_STRATEGY_UNSUPPORTED)) throw error }
            } } }
            val shown = values.size - raw.objects("hiddenNodes").size
            value.put("nodes", JSONArray(values.take(shown))).put("hiddenNodes", JSONArray(values.drop(shown)))
        }
        decodedRoutes.forEach { (raw, id, profiles) ->
            val (profile, original) = profiles
            var title = display(profile.string("Name")) ?: "Routing profile"; val base = title; var suffix = 2
            while (routes.any { it.string("name") == title }) title = "$base ${suffix++}"
            profile.put("Name", title)
            putRoute(obj("id" to id, "name" to title, "source" to if (original != null) "provider" else "local",
                "providerSubscriptionId" to (plan.routeProviderMap[id] ?: JSONObject.NULL),
                "edited" to raw.optBoolean("edited"), "enabled" to raw.optBoolean("enabled"),
                "profile" to profile, "original" to (original ?: profile), "lists" to JSONObject(),
                "routeModel" to effectiveMerge(profile, JSONObject()),
                "geofileStatus" to if (listOf("Geoipurl", "Geositeurl").any { profile.string(it).isNotEmpty() }) "pending" else "ready",
                "nextManagedRefreshAt" to if (profile.objects("ManagedSources").isEmpty()) JSONObject.NULL else now()))
        }
        data.put("assignments", JSONObject().apply { plan.assignments.forEach { (s, r) -> put(s, r) } })
            .put("selectedNodeId", plan.selectedNodeId ?: JSONObject.NULL).put("connectionIntent", false).remove("automation")
        if (targets == null) return emptyList()
        settingsObj.put("perAppTargets", JSONObject().apply { plan.remappedPerAppTargets.forEach { (a, t) -> put(a, t) } })
        return plan.movedApps
    }

    /**
     * Restores a validated, fresh-ID-remapped normalized `BackupCatalogV2` DTO from Rust `validateCatalogBackupV2(remapIds=true)`.
     * Never re-reads raw backup JSON or recovers lost policy rules by name; preserves hidden nodes and Android's separate Per-App
     * remapping contract + shared-UID ordering; enforces Android `routingPolicyBudget` before publication (or reports preview when [preview]=true).
     */
    fun restoreBackupV2(
        remappedCatalog: JSONObject,
        remap: JSONObject? = null,
        repair: JSONObject? = null,
        preview: Boolean = false,
        releaseCheckpoint: PolicyRouting.PolicyReleaseCheckpoint? = null,
        policyGroupImportVersion: Int = PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): JSONObject {
        val cp = releaseCheckpoint ?: effectiveReleaseCheckpoint
        val effectiveGroupImport = minOf(policyGroupImportVersion.coerceIn(0, 1), cp.groupImportCapability)
        PolicyRouting.enforceCheckpointForBackupActivation(
            backupCatalog = remappedCatalog,
            checkpoint = cp,
            policyGroupImportVersion = effectiveGroupImport,
        )
        val previous = sources.flatMap { it.objects("nodes") + it.objects("hiddenNodes") }
        val nextRev = maxOf(revision + 1L, 1L)
        data.put("version", PolicyRouting.CATALOG_VERSION_V2).put("revision", nextRev)
            .put("subscriptions", JSONArray()).put("profiles", JSONArray())
            .put("policyGroups", JSONArray()).put("policyBindings", JSONArray())
            .put("assignments", JSONObject()).put("selectedNodeId", JSONObject.NULL)

        remappedCatalog.objects("subscriptions").forEach { raw ->
            val sid = raw.getString("id")
            fun toCatalogNode(n: JSONObject, index: Int): JSONObject = n.copy().apply {
                if (string("format") == "telegram" && has("url")) put("config", obj("url" to get("url")))
                put("feedIndex", index).put("favorite", n.optBoolean("favorite")).put("configurationRevision", newId())
            }
            val rawShown = raw.objects("nodes")
            val rawHidden = raw.objects("hiddenNodes")
            val shown = rawShown.mapIndexed { i, n -> toCatalogNode(n, i) }
            val hidden = rawHidden.mapIndexed { i, n -> toCatalogNode(n, shown.size + i) }
            val value = raw.copy().put("id", sid).put("nodes", JSONArray(shown + hidden)).put("hiddenNodes", JSONArray())
                .put("manualName", raw.getString("name")).put("format", "source")
                .put("status", if (raw.string("url").isEmpty()) "ready" else "needsApproval")
                .put("metadata", if (raw.string("url").isEmpty()) obj("hideURL" to false) else JSONObject())
                .put("approvedChain", JSONArray()).put("links", obj("source" to raw.opt("url")))
            if (raw.string("url").isEmpty()) value.remove("url")
            putSource(value)
            (shown + hidden).forEachIndexed { i, node ->
                val rawNode = if (i < rawShown.size) rawShown[i] else rawHidden[i - rawShown.size]
                rawNode.mapObject("groupOverrides").let { overrides ->
                    overrides.keys().forEach { g ->
                        try { selectGroup(node.getString("id"), g, overrides.getString(g)) }
                        catch (e: AppFailure) { if (e.code !in setOf("invalid_input", PolicyRouting.ERR_STRATEGY_UNSUPPORTED)) throw e }
                    }
                }
            }
            value.put("nodes", JSONArray(shown)).put("hiddenNodes", JSONArray(hidden))
        }

        remappedCatalog.objects("routes").forEach { raw ->
            val rid = raw.getString("id")
            val profile = domain("decodeRouting", obj("content" to raw.getJSONObject("profile").toString(), "keepSystemDns" to true))
                .getJSONObject("import").getJSONObject("profile")
            val policy = raw.optJSONObject("policy")?.copy()
            if (policy != null) PolicyRouting.syncProfileWithPolicy(profile, policy)
            val title = display(profile.string("Name")) ?: "Routing profile"
            val psub = raw.string("providerSubscriptionId")
            val originalProfile = if (raw.has("providerProfile") && !raw.isNull("providerProfile")) {
                domain("decodeRouting", obj("content" to raw.getJSONObject("providerProfile").toString(), "keepSystemDns" to false))
                    .getJSONObject("import").getJSONObject("profile")
            } else profile
            val model = domain("mergeManagedRouting", obj("profile" to profile, "lists" to JSONObject())).getJSONObject("routeModel")
            val route = obj(
                "id" to rid, "name" to title,
                "source" to if (psub.isNotEmpty()) "provider" else "local",
                "providerSubscriptionId" to if (psub.isNotEmpty()) psub else JSONObject.NULL,
                "enabled" to raw.optBoolean("enabled", true), "edited" to raw.optBoolean("edited", false),
                "profile" to profile, "original" to originalProfile,
                "lists" to JSONObject(), "routeModel" to model,
                "geofileStatus" to if (listOf("Geoipurl", "Geositeurl").any { profile.string(it).isNotEmpty() }) "pending" else "ready",
                "nextManagedRefreshAt" to if (profile.objects("ManagedSources").isEmpty()) JSONObject.NULL else now(),
            ).apply {
                if (policy != null) put("policy", policy)
                if (raw.optBoolean("hideURL")) put("hideURL", true)
                raw.optJSONArray("derivedFromSubscriptionIds")?.takeIf { it.length() > 0 }?.let { put("derivedFromSubscriptionIds", JSONArray(it.strings())) }
            }
            putRoute(route)
        }

        data.put("policyGroups", remappedCatalog.optJSONArray("policyGroups")?.let { JSONArray(it.toString()) } ?: JSONArray())
        remappedCatalog.mapObject("assignments").let { map -> map.keys().forEach { k -> assignments.put(k, map.getString(k)) } }
        val sel = remappedCatalog.string("selectedNodeId")
        data.put("selectedNodeId", sel.ifEmpty { JSONObject.NULL }).put("connectionIntent", false).remove("automation")
        pruneUnreferencedEmptyGroups()
        data.put("policyBindings", JSONArray(PolicyRouting.collectTrackedBindings(this)))

        // Enforce Android activation budgets before publication (throws policy_budget_exceeded unless preview=true).
        val budget = PolicyRouting.evaluateCatalogBudgets(this, routeIds = null, throwOnExceed = !preview, domain = domain)

        val nodeIDs = HashMap<String, String>()
        remap?.optJSONObject("nodes")?.let { map -> map.keys().forEach { k -> nodeIDs[k] = map.getString(k) } }
        val targets = data.mapObject("settings").optJSONObject("perAppTargets")
        val moved = if (targets == null) emptyList() else {
            fun identity(node: JSONObject) = try { node.string("format") + "\n" + domain("catalogIdentity", node.getJSONObject("config")).getString("identity") }
                catch (_: Exception) { null }
            val visibleRestored = sources.flatMap { it.objects("nodes") }.filter { it.string("format") == "xrayProfile" }
            val listed = data.mapObject("settings").strings("perAppProcesses")
            restoreTargets(targets, nodeIDs, previous, visibleRestored, ::identity)
                .sortedBy { app -> listed.indexOf(app).let { if (it < 0) Int.MAX_VALUE else it } }
        }
        return obj(
            "perAppTargetsRouted" to JSONArray(moved),
            "repair" to (repair?.copy() ?: PolicyRouting.summarizePolicyHealth(this).toJson()),
            "budget" to budget,
        )
    }
    companion object {
        private val installationPattern = Regex("^[a-f0-9]{64}$")
        private val idPattern = Regex("^[A-Za-z0-9-]{1,128}$")
        // Compile requests that passed validateNodes, by digest; twice the server limit, least recently used first out.
        private val validated = object : LinkedHashMap<String, Boolean>(256, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Boolean>) = size > 8192
        }
        private fun sha256(text: String) = java.security.MessageDigest.getInstance("SHA-256").digest(text.toByteArray())
            .joinToString("") { "%02x".format(it.toInt() and 255) }
        internal fun sharingSourceSummary(source: JSONObject): JSONObject {
            val metadata = source.mapObject("metadata")
            val hideUrl = if (metadata.has("hideURL") && !metadata.isNull("hideURL")) metadata.optBoolean("hideURL") else null
            return obj(
                "id" to source.string("id"),
                "name" to source.string("name"),
                "isLocal" to (!source.has("url") || source.isNull("url")),
                "metadataHideUrl" to hideUrl,
                "hasHiddenNode" to source.objects("nodes").any { it.optBoolean("hideURL") },
            )
        }
        internal fun sharingNodeSummary(node: JSONObject): JSONObject {
            val format = node.string("format")
            var outboundCount: Int? = null
            var protocol: String? = null
            if (format != "telegram") {
                val config = node.optJSONObject("config")
                if (config != null) {
                    val outbounds = config.objects("outbounds")
                    outboundCount = outbounds.size
                    if (outboundCount == 1) {
                        protocol = outbounds.single().string("protocol").ifEmpty { null }
                    }
                }
            }
            return obj(
                "id" to node.string("id"),
                "name" to node.string("name"),
                "format" to format,
                "hideUrl" to node.optBoolean("hideURL"),
                "outboundCount" to outboundCount,
                "protocol" to protocol,
            )
        }
        fun sharingEligibility(
            payload: JSONObject,
            domain: (String, JSONObject) -> JSONObject = Native::domain,
        ): JSONObject = domain("sharingEligibility", payload)
        /**
         * The lanes a probe of [node] uses: the hosts the device dials (the physical endpoints profileEndpoints names: a
         * chain's first hop, each WireGuard peer, any static dns.hosts IP, never an interface address) and the SNI each
         * endpoint's stream sends. TSPU counts handshakes per SNI and per server, so tests that share a lane start at
         * least 500 ms apart, two at a time.
         */
        fun probeKeys(node: JSONObject, lanes: (JSONObject) -> List<String> = { config ->
            Native.domain("profileEndpoints", obj("config" to config)).strings("probeLanes")
        }): Set<String> {
            val config = node.optJSONObject("config") ?: return emptySet()
            // A profile the domain rejects is not probed either.
            return runCatching { lanes(config) }.getOrNull()?.filterTo(LinkedHashSet()) { it.isNotEmpty() } ?: emptySet()
        }
        /** Without lockdown, which blocks the apps a VPN leaves out, apps that need no tunnel stay out of the userspace stack:
         *  the VPN Builder's allowed (true) or disallowed (false) apps besides [self], or null when every app enters. Only
         *  listed apps with none of its apps installed, or none listed, allows none: no app enters, rather than every one
         *  going direct. */
        fun tunnelApps(settings: JSONObject, self: String, uid: (String) -> Int?): Pair<Boolean, List<String>>? {
            // An uninstalled app has no UID; Android would keep its name in a list and match no app.
            val installed = settings.strings("perAppProcesses").filter { it != self }.mapNotNull { name -> uid(name)?.let { name to it } }
            val targets = settings.mapObject("perAppTargets")
            return when (settings.string("perAppMode")) {
                // The core still routes each listed app, whatever its target.
                "proxyOnly" -> true to installed.map { it.first }
                "bypass" -> {
                    // Apps sharing a UID share one rule, set by the first listed app with a target, as in perAppTargets.
                    val shared = mutableMapOf<Int, String>()
                    installed.forEach { (name, id) -> if (targets.has(name)) shared.putIfAbsent(id, targets.getString(name)) }
                    false to installed.filter { (_, id) -> (shared[id] ?: "direct") == "direct" }.map { it.first }
                }
                else -> null
            }
        }
        /** Whether Only listed apps has no app installed besides [self] to let in, an empty list included: no app would then
         *  enter the tunnel ([tunnelApps]), and Connect says so. */
        fun noListedAppInstalled(settings: JSONObject, self: String, uid: (String) -> Int?) =
            settings.string("perAppMode") == "proxyOnly" && settings.strings("perAppProcesses").none { it != self && uid(it) != null }
        /** Whether [tunnelApps]' lists [apps] keep an app out of the tunnel: an allowed list always does, a disallowed one when
         *  it names an app. A disallowed list of none builds the tunnel every app enters; this app is left out either way. */
        fun keepsAppsOut(apps: Pair<Boolean, List<String>>?) = apps != null && (apps.first || apps.second.isNotEmpty())
        /**
         * Each listed app's UID, or null for one not installed. Android works out the tunnel's apps by UID when the VPN
         * starts, and so do the per-app rules, so an app installed, removed or reinstalled later needs a new start.
         */
        fun listedUids(settings: JSONObject, uid: (String) -> Int?): Map<String, Int?>? =
            if (settings.string("perAppMode") == "off") null else settings.strings("perAppProcesses").associateWith(uid)
        /** The listed apps, each once and in list order, whose target is one of the servers [ids]. With per-app routing off
         *  too: the targets wait for a mode that sends them. */
        fun appsRoutedThrough(settings: JSONObject, ids: Collection<String>): List<String> {
            val targets = settings.optJSONObject("perAppTargets") ?: return emptyList()
            val servers = ids.mapTo(HashSet()) { "node:$it" }
            return settings.strings("perAppProcesses").distinct().filter { targets.string(it) in servers }
        }
        /** [settings] with every target that names one of the servers [ids] following the routing rules, or [settings]
         *  itself when none names one. The entry stays: without one, Bypass would send its app around the VPN. */
        fun routeInstead(settings: JSONObject, ids: Collection<String>, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject {
            val targets = settings.optJSONObject("perAppTargets") ?: return settings
            if (ids.isEmpty() || targets.length() == 0) return settings
            val payload = obj(
                "op" to "deleteTargets",
                "targets" to targets,
                "deletedNodeIds" to JSONArray(ids.toList()),
            )
            settings.optJSONArray("perAppProcesses")?.let { payload.put("processes", it) }
            val reply = domain("perAppRouting", payload)
            if (reply.opt("schemaVersion") != 1) throw AppFailure("invalid_per_app")
            if (!reply.optBoolean("changed")) return settings
            val updated = reply.optJSONObject("targets") ?: throw AppFailure("invalid_per_app")
            return settings.copy().apply { put("perAppTargets", updated) }
        }
        /** The listed apps, in list order, whose server target is none of [servers]: compiling the tunnel fails for them.
         *  Per-app routing off sends no target. Apps that share a UID ([uid], null for one not installed) share one rule, the
         *  first of them listed with a target gives it, as compiling does: a later one's target is not sent and fails nothing. */
        fun danglingTargets(settings: JSONObject, servers: Set<String>, uid: (String) -> Int? = { null }): List<String> {
            if (settings.string("perAppMode", "off") == "off") return emptyList()
            val targets = settings.optJSONObject("perAppTargets") ?: return emptyList()
            val seen = HashSet<String>()
            return settings.strings("perAppProcesses").filter { targets.has(it) && seen.add(uid(it)?.toString() ?: it) }
                .filter { app -> targets.string(app).let { it.startsWith("node:") && it.substring(5) !in servers } }
        }
        fun perAppTargetEligibilityPayload(
            servers: Map<String, Any?>,
            rules: List<Pair<String, String>>,
        ): JSONObject = obj(
            "servers" to JSONObject().apply {
                servers.forEach { (id, config) -> put(id, config ?: JSONObject.NULL) }
            },
            "rules" to JSONArray(rules.map { (id, serverId) -> obj("id" to id, "serverId" to serverId) }),
        )

        fun decodePerAppTargetEligibility(reply: JSONObject): PerAppTargetEligibility {
            if (reply.opt("schemaVersion") != 1) throw AppFailure("invalid_input")
            fun stringList(key: String): List<String> {
                val array = reply.optJSONArray(key) ?: throw AppFailure("invalid_input")
                return (0 until array.length()).map { index ->
                    array.opt(index) as? String ?: throw AppFailure("invalid_input")
                }
            }
            return PerAppTargetEligibility(
                chained = stringList("chained"),
                missing = stringList("missing"),
                chainedServers = stringList("chainedServers"),
            )
        }

        fun perAppTargetEligibility(
            servers: Map<String, Any?>,
            rules: List<Pair<String, String>>,
            domain: (JSONObject) -> JSONObject = { Native.domain("perAppTargetEligibility", it) },
        ): PerAppTargetEligibility {
            if (rules.isEmpty()) return PerAppTargetEligibility(emptyList(), emptyList(), emptyList())
            return decodePerAppTargetEligibility(domain(perAppTargetEligibilityPayload(servers, rules)))
        }

        /** The listed apps, in list order, whose server target dials through another server: compiling the tunnel fails for them.
         *  Per-app routing off sends no target. Apps that share a UID ([uid], null for one not installed) share one rule, as compiling does. */
        fun chainedTargets(
            settings: JSONObject,
            nodes: List<JSONObject>,
            uid: (String) -> Int? = { null },
            domain: (JSONObject) -> JSONObject = { Native.domain("perAppTargetEligibility", it) },
        ): List<String> {
            if (settings.string("perAppMode", "off") == "off") return emptyList()
            val targets = settings.optJSONObject("perAppTargets") ?: return emptyList()
            val byId = nodes.filter { it.string("format") == "xrayProfile" }.associateBy { it.string("id") }
            val seen = HashSet<String>()
            val servers = LinkedHashMap<String, JSONObject>()
            val rules = mutableListOf<Pair<String, String>>()
            settings.strings("perAppProcesses")
                .filter { targets.has(it) && seen.add(uid(it)?.toString() ?: it) }
                .forEach { app ->
                    val target = targets.string(app)
                    if (!target.startsWith("node:")) return@forEach
                    val serverId = target.substring(5)
                    val config = byId[serverId]?.optJSONObject("config") ?: return@forEach
                    servers.putIfAbsent(serverId, config)
                    rules += app to serverId
                }
            if (rules.isEmpty()) return emptyList()
            return perAppTargetEligibility(servers, rules, domain).chained
        }

        /** The listed apps whose effective chained server assignment in [next] is new or changed from [saved]. */
        fun newChainedTargets(
            saved: JSONObject,
            next: JSONObject,
            nodes: List<JSONObject>,
            uid: (String) -> Int? = { null },
            domain: (JSONObject) -> JSONObject = { Native.domain("perAppTargetEligibility", it) },
        ): List<String> {
            val savedTargets = saved.optJSONObject("perAppTargets")
            val nextTargets = next.optJSONObject("perAppTargets") ?: return emptyList()
            val after = chainedTargets(next, nodes, uid, domain)
            if (after.isEmpty()) return emptyList()
            val before = chainedTargets(saved, nodes, uid, domain).associateWith { savedTargets?.string(it) }
            return after.filter { before[it] != nextTargets.string(it) }
        }
        /** A server's protocol and address, such as "VLESS 203.0.113.1:443", from its first proxy outbound; "" without either.
         *  It tells apart servers whose names and subscriptions are the same ([PerAppList.serverLabels]). */
        fun endpoint(node: JSONObject): String {
            val outbound = node.mapObject("config").objects("outbounds").firstOrNull { it.string("protocol") !in listOf("freedom", "blackhole", "dns") } ?: return ""
            val settings = outbound.mapObject("settings")
            val server = (settings.optJSONArray("vnext") ?: settings.optJSONArray("servers"))?.optJSONObject(0)
            val host = settings.string("address").ifEmpty { server?.string("address").orEmpty() }
            val port = settings.optInt("port").takeIf { it > 0 } ?: server?.optInt("port")?.takeIf { it > 0 }
            val address = when {
                host.isEmpty() -> settings.optJSONArray("peers")?.optJSONObject(0)?.string("endpoint").orEmpty()
                port == null -> host
                ':' in host -> "[$host]:$port"
                else -> "$host:$port"
            }
            return listOf(outbound.string("protocol").uppercase(), address).filter(String::isNotEmpty).joinToString(" ")
        }
        /** The apps whose server target in [next] is new or changed from [saved] and is none of [servers]. One already saved
         *  stays: a refresh can take its server, which must not block a save of anything else. */
        fun newDanglingTargets(saved: JSONObject, next: JSONObject, servers: Set<String>): List<String> {
            val before = saved.optJSONObject("perAppTargets")
            val targets = next.optJSONObject("perAppTargets") ?: return emptyList()
            return targets.keys().asSequence().filter { app ->
                val target = targets.string(app)
                target.startsWith("node:") && target != before?.string(app) && target.substring(5) !in servers
            }.toList()
        }
        fun dialsThrough(config: JSONObject): Boolean {
            val outbound = if (config.has("outbounds")) config.optJSONArray("outbounds")?.optJSONObject(0) else config
            val stream = outbound?.optJSONObject("streamSettings") ?: return false
            fun dialer(sockopt: JSONObject?): Any? = sockopt?.opt("dialerProxy")
            fun invalid(value: Any?) = value != null && value !== JSONObject.NULL && value !is String
            fun chained(value: Any?) = value is String && value.isNotEmpty()
            val sockopt = stream.optJSONObject("sockopt")
            val mainDialer = dialer(sockopt)
            val echDialer = dialer(stream.optJSONObject("tlsSettings")?.optJSONObject("echSockopt"))
            val download = downloadSettings(stream)
            val downloadDialer = dialer(download?.optJSONObject("sockopt"))
            val downloadEchDialer = dialer(download?.optJSONObject("tlsSettings")?.optJSONObject("echSockopt"))
            if (invalid(mainDialer) || invalid(echDialer) || invalid(downloadDialer) || invalid(downloadEchDialer)) return false
            if (chained(mainDialer) || chained(echDialer)) return true
            val penetrate = sockopt?.opt("penetrate") == true
            return (!penetrate && chained(downloadDialer)) || chained(downloadEchDialer)
        }
        private fun downloadSettings(stream: JSONObject): JSONObject? {
            val rawMethod = stream.opt("method").takeIf { it != null && it !== JSONObject.NULL }
            val rawNetwork = rawMethod ?: stream.opt("network")
            val network = (rawNetwork as? String)?.lowercase() ?: "raw"
            if (network != "xhttp" && network != "splithttp") return null
            val key = if (stream.optJSONObject("xhttpSettings") != null) "xhttpSettings" else "splithttpSettings"
            val transport = stream.optJSONObject(key) ?: return null
            val rawExtra = transport.opt("extra").takeIf { it != null && it !== JSONObject.NULL }
            val container = if (rawExtra != null) rawExtra as? JSONObject else transport
            return container?.optJSONObject("downloadSettings")
        }
        fun restoreTargets(targets: JSONObject, nodeIDs: Map<String, String>, previous: List<JSONObject>, shown: List<JSONObject>,
            identity: (JSONObject) -> String?): List<String> {
            val shownIDs = shown.mapTo(HashSet()) { it.string("id") }
            // Built only when a target needs it.
            val restored by lazy { HashMap<String, String>().also { found -> shown.forEach { node -> identity(node)?.let { found.putIfAbsent(it, node.string("id")) } } } }
            val moved = mutableListOf<String>()
            targets.keys().asSequence().toList().forEach { app ->
                val target = targets.string(app)
                if (!target.startsWith("node:")) return@forEach
                val id = target.substring(5)
                val found = nodeIDs[id]?.takeIf { it in shownIDs } ?: previous.firstOrNull { it.string("id") == id }?.let(identity)?.let { restored[it] }
                if (found != null) targets.put(app, "node:$found") else { targets.put(app, "routing"); moved += app }
            }
            return moved
        }
        /** Managed-list and geodata scheduling via Rust `managedRefreshSchedule` (kept separate from `subscriptionSchedule`). */
        fun managedRefreshSchedule(payload: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject {
            val reply = domain("managedRefreshSchedule", payload)
            if (reply.opt("schemaVersion") != 1) throw AppFailure("native_unavailable")
            return reply
        }
        fun retryDelay(failures: Int, domain: (String, JSONObject) -> JSONObject = Native::domain): Int =
            managedRefreshSchedule(obj("op" to "retryDelay", "failures" to failures.coerceAtLeast(0), "mode" to "cap"), domain)
                .getDouble("delay").toInt()
        fun approvalWait(time: Double, interval: Double = 86400.0, existingAt: Double? = null,
            domain: (String, JSONObject) -> JSONObject = Native::domain): Double =
            managedRefreshSchedule(obj("op" to "approvalWait", "now" to time, "interval" to interval,
                "existingAt" to existingAt?.takeIf { it.isFinite() }), domain).getDouble("retryAt")
        fun managedApprovalRequired(route: JSONObject): Set<String> = route.strings("managedApprovalRequired").filter(String::isNotEmpty).toSet()
        fun missingManagedSourcesOnStart(route: JSONObject): List<String> = route.mapObject("profile").objects("ManagedSources")
            .filter { !route.mapObject("lists").has(it.string("id")) && it.string("url") !in managedApprovalRequired(route) }.map { it.string("id") }
        fun needsManagedFetchOnStart(route: JSONObject): Boolean = missingManagedSourcesOnStart(route).isNotEmpty()
        /** Records that a managed list on [route] needs user approval, preserving at least a two-hour retry backoff. */
        fun markManagedApprovalRequired(route: JSONObject, url: String, time: Double = now(),
            domain: (String, JSONObject) -> JSONObject = Native::domain) {
            val waiting = managedApprovalRequired(route).toMutableSet().apply { if (url.isNotEmpty()) add(url) }
            route.put("managedApprovalRequired", JSONArray(waiting.sorted())).put("managedError", "approval_required")
            val existing = if (route.isNull("nextManagedRefreshAt")) null
                else route.optDouble("nextManagedRefreshAt", Double.NaN).takeIf { it.isFinite() }
            route.put("nextManagedRefreshAt", approvalWait(time, existingAt = existing, domain = domain))
        }
        fun clearManagedApprovalRequired(route: JSONObject, url: String) {
            val waiting = managedApprovalRequired(route).toMutableSet().apply { remove(url) }
            route.put("managedApprovalRequired", JSONArray(waiting.sorted()))
            if (waiting.isEmpty() && route.string("managedError") == "approval_required") route.put("managedError", JSONObject.NULL)
        }
        /** Clears a route's managed-list error state when its managed sources are removed or edited. */
        fun reconcileManagedApproval(route: JSONObject, oldSources: List<JSONObject>, newSources: List<JSONObject>) {
            val kept = managedApprovalRequired(route).filter { url -> newSources.any { it.string("url") == url } }.sorted()
            route.put("managedApprovalRequired", JSONArray(kept))
            if (newSources.isEmpty() || canonical(JSONArray(oldSources)) != canonical(JSONArray(newSources))) {
                if (kept.isEmpty()) route.put("managedError", JSONObject.NULL).put("managedFailures", 0) else route.put("managedError", "approval_required")
            }
        }
        /** Whether a refresh stored for [at] is due at [time] via Rust `managedRefreshSchedule` `clockCheck`. */
        fun refreshDue(at: Double, time: Double, longest: Double, domain: (String, JSONObject) -> JSONObject = Native::domain): Boolean =
            managedRefreshSchedule(obj("op" to "clockCheck", "at" to at.takeIf { it.isFinite() }, "now" to time, "longest" to longest), domain)
                .getBoolean("due")
        /** Validates subscription fetch options and fallback hosts via Rust `subscriptionFetchOptions`. */
        fun validateFetchOptions(
            options: JSONObject,
            fallbackHosts: List<String>,
            domain: (String, JSONObject) -> JSONObject = Native::domain,
        ): ValidatedFetchOptions {
            val reply = try {
                domain(
                    "subscriptionFetchOptions",
                    obj(
                        "options" to options,
                        "fallbackHosts" to JSONArray(fallbackHosts),
                        "requireFallbackHosts" to false,
                        "deduplicateFallbackHosts" to false,
                    ),
                )
            } catch (_: AppFailure) {
                throw AppFailure("invalid_settings")
            }
            if (reply.opt("schemaVersion") != 1) throw AppFailure("invalid_settings")
            if (reply.opt("ok") != true) {
                val issue = reply.string("issue")
                throw AppFailure(
                    if (issue == "tooManyFallbackHosts" || issue == "invalidFallbackHost") "invalid_target"
                    else "invalid_settings",
                )
            }
            val rawHosts = reply.optJSONArray("fallbackHosts") ?: throw AppFailure("invalid_settings")
            val hosts = (0 until rawHosts.length()).map { index ->
                rawHosts.opt(index) as? String ?: throw AppFailure("invalid_settings")
            }
            val rawFetch = reply.optJSONObject("fetchOptions") ?: throw AppFailure("invalid_settings")
            val fetchOptions = JSONObject()
            for (key in rawFetch.keys()) {
                val value = rawFetch.opt(key) as? String ?: throw AppFailure("invalid_settings")
                fetchOptions.put(key, value)
            }
            val transportValidation = reply.optJSONObject("transportValidation")?.copy()
                ?: throw AppFailure("invalid_settings")
            return ValidatedFetchOptions(hosts, fetchOptions, transportValidation)
        }
        // Other local apps must not reach a fresh install's listeners without a login (v2rayNG #5457).
        fun generatedLogin() = obj("username" to newId().take(32), "password" to newId().take(32))
        fun empty() = Catalog(obj("version" to 1, "installationID" to newId(), "settings" to Settings.defaults().put("inboundAuthEnabled", true),
            "inboundCredentials" to generatedLogin(),
            "sessionLimitsMigrated" to true, "subscriptions" to JSONArray(), "profiles" to JSONArray(), "assignments" to JSONObject()))
        /** [text] when it is a link Elarni may fetch or open, else null. A feed's link has no fragment; a provider's support,
         *  account or banner link, which only opens, may have one ([fragment]), as the core's display links may (D-9c). */
        fun safeURL(text: String, fragment: Boolean = false): String? = try {
            val value = URI(text)
            if (text.isEmpty() || text.length > 16384 || text.any { it.code < 32 } || value.scheme?.lowercase() !in listOf("http", "https") || value.host.isNullOrEmpty() || value.userInfo != null || value.fragment != null && !fragment) null else text
        } catch (_: Exception) { null }
        /** Whether [node]'s last success was with its current configuration, as desktop and iPhone tell. */
        fun successCurrent(node: JSONObject) = !node.isNull("lastSuccessAt") && node.string("lastSuccessRevision").isNotEmpty() &&
            node.string("lastSuccessRevision") == node.string("configurationRevision", node.string("id"))
        /** As on the iPhone: the server that last worked with its current configuration, offered unless it is [selected] already. */
        fun lastSuccessful(nodes: List<JSONObject>, selected: String) = nodes.filter { it.string("format") == "xrayProfile" && successCurrent(it) }
            .maxByOrNull { it.optDouble("lastSuccessAt", 0.0) }?.takeIf { it.string("id") != selected }
        /** Home's update line for the subscriptions with a link: when those whose last update worked were fetched, the oldest
         *  deciding (null while one still waits for its first download), and how many the last update left as they were. */
        fun freshness(remote: List<JSONObject>): Pair<Double?, Int> {
            val (stale, current) = remote.partition { it.string("status") in listOf("failed", "needsApproval") }
            // With nothing updated, the line says how old the lists in use are.
            val counted = current.ifEmpty { stale }
            return (if (counted.all { it.has("lastSuccessfulFetch") }) counted.minOfOrNull { it.optDouble("lastSuccessfulFetch") } else null) to stale.size
        }
        /** The closed server groups after [group] is opened or closed; what a removed subscription left is dropped. */
        fun toggledGroup(group: String, closed: Set<String>, sources: Collection<String>): Set<String> {
            val kept = closed.filter { it.startsWith(":") || it.substringBefore(":") in sources }.toSet()
            return (if (group in kept) kept - group else kept + group).sorted().take(256).toSet()
        }
        private const val DIRECTIVE_NOTICE = "Unsupported provider directives"
        fun isRoutingLink(text: String) = listOf("happ://routing/", "elarni://routing/", "incy://routing/").any { text.startsWith(it) }
        // Panels such as 3x-ui send their Happ routing to every client (3x-ui #5999), so links addressed to Elarni win when a feed has any.
        fun addressedRouting(links: List<String>) = links.filter { it.startsWith("elarni://routing/") }.ifEmpty { links }
        fun display(text: String): String? {
            if (text.isBlank() || text.toByteArray().size > 16384) return null
            val decoded = if (text.startsWith("base64:", ignoreCase = true)) runCatching { Native.domain("decodeBase64Text", obj("text" to text.substring(7))).getString("text") }.getOrNull() ?: return null else text
            return decoded.filter { !it.isISOControl() }.trim().takeIf { it.isNotEmpty() }
        }
        fun canonical(value: Any?): String = when(value) {
            is JSONObject -> value.keys().asSequence().toList().sorted().joinToString(",", "{", "}") { JSONObject.quote(it) + ":" + canonical(value.get(it)) }
            is JSONArray -> (0 until value.length()).joinToString(",", "[", "]") { canonical(value.get(it)) }
            is String -> JSONObject.quote(value)
            else -> value.toString()
        }
    }
}

/** A provider's reserve group ([Catalog.providerGroup]): its subscription, its ordinary servers (the first is its automatic entry)
 *  and its metered reserve servers, in the provider's order. */
class ProviderGroup(val subscription: String, val primary: List<String>, val reserve: List<String>)

/** Shared Rust `catalogMutation` v1 client and strict response decoder (`schemaVersion == 1`). */
object CatalogMutation {
    data class NodePlan(
        val position: Int,
        val id: String,
        val previousId: String?,
        val feedIndex: Int,
        val hidden: Boolean,
        val keepRevision: Boolean,
        val favorite: Boolean,
        val groupOverrides: Map<String, String>?,
        val ipPreference: String?,
        val manualName: String?,
        val providerName: String,
        val lastSuccessAt: Double?,
        val lastSuccessRevision: String?,
        val lastSuccessSession: String?,
    )

    data class RefreshPlanResult(
        val action: String,
        val apply: Boolean,
        val error: String? = null,
        val nodePlans: List<NodePlan> = emptyList(),
        val selectedAction: String = "keep",
        val selectedNodeId: String? = null,
        val replacementCandidates: List<String> = emptyList(),
        val endedSelection: Boolean = false,
        val hideURL: Boolean = false,
        val skippedServers: Long? = null,
        val skippedKinds: String? = null,
        val formatLinks: Map<String, String> = emptyMap(),
    )

    data class DeleteSubscriptionPlan(
        val id: String,
        val hideIds: List<String>,
        val removeIds: List<String>,
        val nodeIds: List<String>,
        val hiddenNodeIds: List<String>,
    )

    data class AutomationState(
        val enabled: Boolean,
        val nodeIds: List<String>,
        val russianEntryNodeIds: List<String>,
    )

    data class DeleteNodesResult(
        val ok: Boolean,
        val error: String? = null,
        val selectedNodeId: String? = null,
        val subscriptions: List<DeleteSubscriptionPlan> = emptyList(),
        val remappedPerAppTargets: Map<String, String> = emptyMap(),
        val automation: AutomationState = AutomationState(false, emptyList(), emptyList()),
    )

    data class ShowNodeResult(
        val ok: Boolean,
        val error: String? = null,
        val subscriptionId: String? = null,
        val nodeIds: List<String> = emptyList(),
        val hiddenNodeIds: List<String> = emptyList(),
    )

    data class ReconcileCatalogResult(
        val knownNodeIds: List<String>,
        val selectedNodeId: String?,
        val automation: AutomationState,
        val perAppTargets: Map<String, String>,
        val assignments: Map<String, String>,
    )

    internal fun validateSchemaVersion(reply: JSONObject) {
        val raw = reply.opt("schemaVersion")
        if ((raw !is Int && raw !is Long) || (raw as Number).toLong() != 1L) {
            throw AppFailure("invalid_input")
        }
    }

    private fun requiredString(obj: JSONObject, key: String): String {
        val raw = obj.opt(key)
        if (raw !is String) throw AppFailure("invalid_input")
        return raw
    }

    private fun optionalString(obj: JSONObject, key: String): String? {
        if (!obj.has(key) || obj.isNull(key)) return null
        val raw = obj.opt(key)
        if (raw !is String) throw AppFailure("invalid_input")
        return raw
    }

    private fun requiredBool(obj: JSONObject, key: String): Boolean {
        val raw = obj.opt(key)
        if (raw !is Boolean) throw AppFailure("invalid_input")
        return raw
    }

    private fun requiredInt(obj: JSONObject, key: String): Int {
        val raw = obj.opt(key)
        if (raw !is Int && raw !is Long) throw AppFailure("invalid_input")
        return (raw as Number).toInt()
    }

    private fun optionalLong(obj: JSONObject, key: String): Long? {
        if (!obj.has(key) || obj.isNull(key)) return null
        val raw = obj.opt(key)
        if (raw !is Int && raw !is Long) throw AppFailure("invalid_input")
        return (raw as Number).toLong()
    }

    private fun optionalDouble(obj: JSONObject, key: String): Double? {
        if (!obj.has(key) || obj.isNull(key)) return null
        val raw = obj.opt(key)
        if (raw !is Number) throw AppFailure("invalid_input")
        val value = raw.toDouble()
        if (!value.isFinite()) throw AppFailure("invalid_input")
        return value
    }

    private fun requiredStringList(obj: JSONObject, key: String): List<String> {
        val arr = obj.optJSONArray(key) ?: throw AppFailure("invalid_input")
        return (0 until arr.length()).map { idx ->
            val raw = arr.opt(idx)
            if (raw !is String) throw AppFailure("invalid_input")
            raw
        }
    }

    private fun requiredStringMap(obj: JSONObject, key: String): Map<String, String> {
        val map = obj.optJSONObject(key) ?: throw AppFailure("invalid_input")
        val out = LinkedHashMap<String, String>()
        map.keys().forEach { k ->
            val raw = map.opt(k)
            if (raw !is String) throw AppFailure("invalid_input")
            out[k] = raw
        }
        return out
    }

    private fun optionalStringMap(obj: JSONObject, key: String): Map<String, String>? {
        if (!obj.has(key) || obj.isNull(key)) return null
        return requiredStringMap(obj, key)
    }

    private fun decodeAutomation(obj: JSONObject, key: String): AutomationState {
        val raw = obj.optJSONObject(key) ?: throw AppFailure("invalid_input")
        return AutomationState(
            enabled = requiredBool(raw, "enabled"),
            nodeIds = requiredStringList(raw, "nodeIds"),
            russianEntryNodeIds = requiredStringList(raw, "russianEntryNodeIds"),
        )
    }

    fun call(payload: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject {
        val reply = domain("catalogMutation", payload)
        validateSchemaVersion(reply)
        return reply
    }

    fun refreshOutcome(
        outcome: String,
        expectedRevision: Long = 0L,
        currentRevision: Long = 0L,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): RefreshPlanResult = refreshPlan(
        obj(
            "op" to "refreshPlan",
            "outcome" to outcome,
            "expectedRevision" to expectedRevision,
            "currentRevision" to currentRevision,
        ),
        domain = domain,
    )

    fun refreshPlan(payload: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): RefreshPlanResult =
        decodeRefreshPlan(call(payload, domain))

    fun decodeRefreshPlan(reply: JSONObject): RefreshPlanResult {
        validateSchemaVersion(reply)
        val action = requiredString(reply, "action")
        val apply = requiredBool(reply, "apply")
        val error = optionalString(reply, "error")
        if (!apply) {
            return RefreshPlanResult(action = action, apply = false, error = error)
        }
        val plansArr = reply.optJSONArray("nodePlans") ?: throw AppFailure("invalid_input")
        val nodePlans = (0 until plansArr.length()).map { idx ->
            val item = plansArr.optJSONObject(idx) ?: throw AppFailure("invalid_input")
            NodePlan(
                position = requiredInt(item, "position"),
                id = requiredString(item, "id"),
                previousId = optionalString(item, "previousId"),
                feedIndex = requiredInt(item, "feedIndex"),
                hidden = requiredBool(item, "hidden"),
                keepRevision = requiredBool(item, "keepRevision"),
                favorite = requiredBool(item, "favorite"),
                groupOverrides = optionalStringMap(item, "groupOverrides"),
                ipPreference = optionalString(item, "ipPreference"),
                manualName = optionalString(item, "manualName"),
                providerName = requiredString(item, "providerName"),
                lastSuccessAt = optionalDouble(item, "lastSuccessAt"),
                lastSuccessRevision = optionalString(item, "lastSuccessRevision"),
                lastSuccessSession = optionalString(item, "lastSuccessSession"),
            )
        }
        return RefreshPlanResult(
            action = action,
            apply = true,
            error = error,
            nodePlans = nodePlans,
            selectedAction = requiredString(reply, "selectedAction"),
            selectedNodeId = optionalString(reply, "selectedNodeId"),
            replacementCandidates = requiredStringList(reply, "replacementCandidates"),
            endedSelection = requiredBool(reply, "endedSelection"),
            hideURL = requiredBool(reply, "hideURL"),
            skippedServers = optionalLong(reply, "skippedServers"),
            skippedKinds = optionalString(reply, "skippedKinds"),
            formatLinks = requiredStringMap(reply, "formatLinks"),
        )
    }

    fun deleteNodes(payload: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): DeleteNodesResult =
        decodeDeleteNodes(call(payload, domain))

    fun decodeDeleteNodes(reply: JSONObject): DeleteNodesResult {
        validateSchemaVersion(reply)
        val ok = requiredBool(reply, "ok")
        if (!ok) {
            return DeleteNodesResult(ok = false, error = optionalString(reply, "error"))
        }
        val subsArr = reply.optJSONArray("subscriptions") ?: throw AppFailure("invalid_input")
        val subscriptions = (0 until subsArr.length()).map { idx ->
            val item = subsArr.optJSONObject(idx) ?: throw AppFailure("invalid_input")
            DeleteSubscriptionPlan(
                id = requiredString(item, "id"),
                hideIds = requiredStringList(item, "hideIds"),
                removeIds = requiredStringList(item, "removeIds"),
                nodeIds = requiredStringList(item, "nodeIds"),
                hiddenNodeIds = requiredStringList(item, "hiddenNodeIds"),
            )
        }
        return DeleteNodesResult(
            ok = true,
            selectedNodeId = optionalString(reply, "selectedNodeId"),
            subscriptions = subscriptions,
            remappedPerAppTargets = requiredStringMap(reply, "remappedPerAppTargets"),
            automation = decodeAutomation(reply, "automation"),
        )
    }

    fun showNode(payload: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): ShowNodeResult =
        decodeShowNode(call(payload, domain))

    fun decodeShowNode(reply: JSONObject): ShowNodeResult {
        validateSchemaVersion(reply)
        val ok = requiredBool(reply, "ok")
        if (!ok) {
            return ShowNodeResult(ok = false, error = optionalString(reply, "error"))
        }
        return ShowNodeResult(
            ok = true,
            subscriptionId = requiredString(reply, "subscriptionId"),
            nodeIds = requiredStringList(reply, "nodeIds"),
            hiddenNodeIds = requiredStringList(reply, "hiddenNodeIds"),
        )
    }

    fun reconcileCatalog(payload: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): ReconcileCatalogResult =
        decodeReconcileCatalog(call(payload, domain))

    fun decodeReconcileCatalog(reply: JSONObject): ReconcileCatalogResult {
        validateSchemaVersion(reply)
        return ReconcileCatalogResult(
            knownNodeIds = requiredStringList(reply, "knownNodeIds"),
            selectedNodeId = optionalString(reply, "selectedNodeId"),
            automation = decodeAutomation(reply, "automation"),
            perAppTargets = requiredStringMap(reply, "perAppTargets"),
            assignments = requiredStringMap(reply, "assignments"),
        )
    }
}
