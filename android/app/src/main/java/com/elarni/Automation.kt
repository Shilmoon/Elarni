package com.elarni

import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI

/** Canonical geodata requirements computed by `elarni-domain`'s v1 `geodataRequirements` operation. */
data class GeodataRequirements(val selectors: List<String>, val optional: List<String>, val lists: List<String>, val hasExternal: Boolean, val digest: String)

/** Monotonic recovery episodes match the desktop policy, independent of Activity lifetime. */
class Automation(
    saved: JSONObject,
    private val domain: (String, JSONObject) -> JSONObject = defaultDomain,
) {
    var epoch = 0L
    var intent = false
    var online = false
    var sleeping = false
    // Validate saved attempts against the mobile 0..6 range before deriving episode state.
    private val validSaved = saved.opt("attempts").let {
        it == null || it === JSONObject.NULL || (it is Number && it !is Double && it !is Float && it.toLong() in 0L..6L)
    }
    var attempts = if (validSaved) saved.optInt("attempts") else 0
    var exhausted = validSaved && (saved.optBoolean("exhausted") || saved.optBoolean("interrupted") || attempts > 0)
    private var interrupted = validSaved && (saved.optBoolean("interrupted") || attempts > 0)
    var failures = 0
    var status = "disabled"
    var path = ""
    private var pathKnown = false
    var episodeStarted: Double? = null
    var retryAt: Double? = null
    var healthAt: Double? = null
    var lastSwitch = -1000.0
    var lastOptimization = -1000.0
    /** When the next unattended episode starts ([unattended]); null while none waits. */
    var rearmAt: Double? = null
        private set
    // Exhausted episodes since the last passing check or user action.
    private var exhaustions = 0
    private var rotation = 0
    val cooldown = mutableMapOf<String, Double>()
    // Mobile whitelists pass Russian addresses only: set when a Russian-entry
    // server passes after two foreign-entry ones failed, cleared by a foreign pass.
    var whitelist = false
    private val foreignFailures = mutableSetOf<String>()
    fun observe(id: String, passed: Boolean, russianEntry: Boolean) {
        val reply = recoveryDecision(
            obj(
                "op" to "observe",
                "nodeId" to id,
                "passed" to passed,
                "russianEntry" to russianEntry,
                "whitelist" to whitelist,
                "foreignFailures" to JSONArray(foreignFailures.sorted()),
            ),
            domain,
        )
        whitelist = reply.getBoolean("whitelist")
        foreignFailures.clear()
        foreignFailures.addAll(reply.strings("foreignFailures"))
    }
    /** Russian entries first in whitelist mode, then TCP 443 servers when the failing one is not; otherwise the user's order. */
    fun recoveryOrder(order: List<String>, current: String, tcp443: Set<String>, russianEntry: Set<String>): List<String> =
        recoveryDecision(
            obj(
                "op" to "recoveryOrder",
                "order" to JSONArray(order),
                "current" to current,
                "whitelist" to whitelist,
                "tcp443" to JSONArray(tcp443.sorted()),
                "russianEntry" to JSONArray(russianEntry.sorted()),
            ),
            domain,
        ).strings("ordered")
    fun recoveryCandidates(policy: String, order: List<String>, current: String, time: Double, invalid: Set<String> = emptySet()): List<String> =
        recoveryDecision(
            obj(
                "op" to "recoveryCandidates",
                "policy" to policy,
                "order" to JSONArray(order),
                "current" to current,
                "now" to time,
                "cooldown" to JSONObject().apply { cooldown.forEach { (k, v) -> put(k, v) } },
                "invalid" to JSONArray(invalid.sorted()),
            ),
            domain,
        ).strings("candidates")
    private fun lifecycleState(): JSONObject = obj(
        "epoch" to epoch,
        "intent" to intent,
        "online" to online,
        "sleeping" to sleeping,
        "attempts" to attempts,
        "failures" to failures,
        "exhausted" to exhausted,
        "exhaustions" to exhaustions,
        "interrupted" to interrupted,
        "episodeStarted" to (episodeStarted ?: JSONObject.NULL),
        "retryAt" to (retryAt ?: JSONObject.NULL),
        "healthAt" to (healthAt ?: JSONObject.NULL),
        "status" to status,
    )

    private fun applyLifecycleState(state: JSONObject) {
        epoch = state.getLong("epoch")
        intent = state.getBoolean("intent")
        online = state.getBoolean("online")
        sleeping = state.getBoolean("sleeping")
        attempts = state.getInt("attempts")
        failures = state.getInt("failures")
        exhausted = state.getBoolean("exhausted")
        exhaustions = state.getInt("exhaustions")
        interrupted = state.getBoolean("interrupted")
        episodeStarted = if (state.isNull("episodeStarted")) null else state.getDouble("episodeStarted")
        retryAt = if (state.isNull("retryAt")) null else state.getDouble("retryAt")
        healthAt = if (state.isNull("healthAt")) null else state.getDouble("healthAt")
        status = state.getString("status")
    }

    private fun transition(
        event: String,
        time: Double,
        completionEpoch: Long? = null,
        switchCountInEvent: Int = 0,
        initial: Boolean = false,
        clearRetry: Boolean = false,
        preservePendingRetry: Boolean = false,
    ): JSONObject {
        val payload = obj(
            "op" to "transition",
            "state" to lifecycleState(),
            "event" to event,
            "completionEpoch" to (completionEpoch ?: JSONObject.NULL),
            "now" to time,
            "switchCountInEvent" to switchCountInEvent,
        )
        if (initial) payload.put("initial", true)
        if (clearRetry) payload.put("clearRetry", true)
        if (preservePendingRetry) payload.put("preservePendingRetry", true)
        val reply = recoveryLifecycle(payload, domain)
        applyLifecycleState(reply.getJSONObject("state"))
        return reply
    }

    fun episode() = obj("attempts" to attempts, "exhausted" to exhausted, "interrupted" to (retryAt != null || attempts > 0))
    fun rearm(time: Double) {
        val hadIntent = intent
        rearmAt = null; lastOptimization = -1000.0
        transition("manualConnect", time)
        intent = hadIntent
    }
    fun connect(time: Double) {
        rearmAt = null; lastOptimization = -1000.0
        transition("manualConnect", time)
    }
    fun stop() {
        rearmAt = null; lastOptimization = -1000.0
        try {
            transition("manualStop", 0.0)
        } catch (error: Exception) {
            // Stop is mandatory even if the lifecycle bridge rejects or returns a malformed reply.
            intent = false
            epoch++
            attempts = 0; failures = 0; exhaustions = 0
            exhausted = false; interrupted = false
            episodeStarted = null; retryAt = null; healthAt = null
            status = "stopped"
            throw error
        }
    }
    fun path(signature: String, available: Boolean, time: Double) {
        if (signature == path && available == online) return
        val initial = !pathKnown; val returned = available && !online
        pathKnown = true; path = signature; lastOptimization = -1000.0
        when {
            !available -> transition("offline", time)
            initial || returned -> {
                if (!initial) rearmAt = null
                transition("online", time, initial = initial)
            }
            else -> {
                val resetUnspent = attempts == 0 && !exhausted
                if (resetUnspent) rearmAt = null
                transition("networkChange", time, clearRetry = resetUnspent)
            }
        }
    }
    /** The path the running core's sockets take moved ([NetworkWatch.generation]): health failures seen on the old path, and
     *  the retry they scheduled, which would restart a core that may work on the new one, say nothing about it. A running
     *  episode keeps its budget ([attempts] and [episodeStarted]), as for [path]; an unspent episode starts over and the new
     *  path's health is checked at [time]. An exhausted one stays. */
    fun pathMoved(time: Double) {
        transition("networkChange", time, clearRetry = true)
    }
    fun sleepChanged(value: Boolean, time: Double) {
        if (sleeping == value) return
        lastOptimization = -1000.0
        transition(if (value) "sleep" else "wake", time)
    }
    fun coreSwitch(time: Double, switchCountInEvent: Int = 0): Boolean {
        lastSwitch = time; rearmAt = null; lastOptimization = -1000.0
        return transition("coreSwitch", time, switchCountInEvent = switchCountInEvent).getBoolean("allowSwitch")
    }
    fun acceptCompletion(completionEpoch: Long, time: Double, switchCountInEvent: Int = 0): Pair<Boolean, Boolean> {
        val reply = transition("staleCompletion", time, completionEpoch = completionEpoch, switchCountInEvent = switchCountInEvent)
        return reply.getBoolean("accepted") to reply.getBoolean("allowSwitch")
    }
    fun unattended(time: Double) {
        if (!intent || !exhausted || !online || sleeping) { rearmAt = null; return }
        // TSPU freezes an SNI for about 120 s after a burst of handshakes, so
        // each unattended episode starts past that, and later ones wait longer.
        if (rearmAt == null) rearmAt = time + listOf(150, 300, 600)[minOf(exhaustions, 2)]
        if (time >= rearmAt!!) { val count = exhaustions + 1; rearm(time); exhaustions = count }
    }
    fun healthy(time: Double) {
        classifyHealth("none", time, healthInterval = healthInterval)
    }
    fun failedHealth(time: Double, failureKind: String = "endpointFailure", failureThreshold: Int = 3): Boolean =
        classifyHealth(failureKind, time, healthInterval = healthInterval, failureThreshold = failureThreshold)
    fun classifyHealth(
        failureKind: String,
        time: Double,
        healthInterval: Double = Companion.healthInterval,
        jitter: Double = 0.0,
        failureThreshold: Int = 3,
    ): Boolean {
        val reply = recoveryLifecycle(
            obj(
                "op" to "classifyHealth",
                "state" to lifecycleState(),
                "failureKind" to failureKind,
                "now" to time,
                "healthInterval" to healthInterval,
                "jitter" to jitter,
                "failureThreshold" to failureThreshold,
            ),
            domain,
        )
        applyLifecycleState(reply.getJSONObject("state"))
        return reply.getBoolean("triggerRecovery")
    }
    /** Whether the health check runs at [time]. A server that [passed] its last check and has carried no [traffic]
     *  since needs none: each check wakes the radio, and after any sleep the first tick is due. */
    fun healthDue(time: Double, passed: Boolean, traffic: () -> Boolean): Boolean {
        if (time < (healthAt ?: time)) return false
        if (failures > 0 || !passed || traffic()) return true
        healthAt = time + healthInterval; return false
    }
    fun schedule(time: Double, jitter: Double = 0.0, applyJitter: Boolean = false, allowOffline: Boolean = false) {
        val reply = recoveryLifecycle(
            obj(
                "op" to "scheduleRetry",
                "state" to lifecycleState(),
                "now" to time,
                "jitter" to jitter,
                "exhaustionMode" to "stopAtExhaustion",
                "applyJitter" to applyJitter,
                "allowOffline" to allowOffline,
            ),
            domain,
        )
        applyLifecycleState(reply.getJSONObject("state"))
    }
    fun begin(time: Double, allowOffline: Boolean = false): Boolean {
        val reply = recoveryLifecycle(
            obj(
                "op" to "beginRetry",
                "state" to lifecycleState(),
                "now" to time,
                "exhaustionMode" to "stopAtExhaustion",
                "allowOffline" to allowOffline,
            ),
            domain,
        )
        applyLifecycleState(reply.getJSONObject("state"))
        return reply.getBoolean("proceed")
    }
    fun round(order: List<String>, current: String, time: Double): List<String> {
        val payload = obj(
            "op" to "round",
            "nodes" to JSONArray(order),
            "current" to current,
            "now" to time,
            "cooldown" to JSONObject().apply { cooldown.forEach { (k, v) -> put(k, v) } },
            "rotation" to rotation,
        )
        resumeAt?.let { payload.put("resumeAt", it) }
        val reply = recoveryDecision(payload, domain)
        rotation = reply.getInt("nextRotation")
        resumeAt = if (reply.isNull("nextResumeAt")) null else reply.optString("nextResumeAt").takeIf(String::isNotEmpty)
        return reply.strings("selected")
    }
    private var resumeAt: String? = null
    /** The last round ended before measuring [id]: the next starts with it, so servers after a deadline's cut are not
     *  left out round after round. */
    fun roundStopped(id: String) { resumeAt = id }
    fun choose(policy: String, order: List<String>, current: String, scores: Map<String, Double>, healthy: Boolean, time: Double): String? {
        val reply = recoveryDecision(
            obj(
                "op" to "choose",
                "policy" to policy,
                "order" to JSONArray(order),
                "current" to current,
                "scores" to JSONObject().apply { scores.forEach { (k, v) -> put(k, v) } },
                "healthy" to healthy,
                "now" to time,
                "lastSwitch" to lastSwitch,
                "requireHealthyCurrentScore" to true,
                "excludeUnhealthyCurrent" to true,
            ),
            domain,
        )
        return if (reply.isNull("chosen")) null else reply.optString("chosen").takeIf(String::isNotEmpty)
    }
    companion object {
        @Volatile internal var defaultDomain: (String, JSONObject) -> JSONObject = Native::domain
        private val keptSecondPlaceholder = obj(
            "id" to "",
            "url" to "https://saved.invalid/",
            "expectedStatus" to 204,
            "expectedBody" to "",
        )
        internal fun recoveryDecision(
            payload: JSONObject,
            domain: (String, JSONObject) -> JSONObject = defaultDomain,
        ): JSONObject {
            val reply = domain("recoveryDecision", payload)
            val version = reply.opt("schemaVersion")
            if (version !is Int || version != 1) throw AppFailure("invalid_automation")
            return reply
        }
        internal fun recoveryLifecycle(
            payload: JSONObject,
            domain: (String, JSONObject) -> JSONObject = defaultDomain,
        ): JSONObject {
            val reply = domain("recoveryLifecycle", payload)
            val version = reply.opt("schemaVersion")
            if (version !is Int || version != 1) throw AppFailure("invalid_automation")
            return reply
        }
        private fun editorTarget(target: JSONObject) = obj(
            "id" to target.string("id"),
            "url" to target.string("url"),
            "expectedStatus" to ((target.opt("expectedStatus") as? Number)?.toInt() ?: -1),
            "expectedBody" to target.string("expectedBody"),
        )
        /** Seconds between health probes; instrumentation shortens it instead of waiting out production timing. */
        @Volatile var healthInterval = 30.0
        /** Timeout in seconds for each candidate probe in a recovery/optimization round; instrumentation shortens it. */
        @Volatile var roundProbeTimeout = 5
        /** Seconds between liveness checks while traffic stalls or the last one failed; instrumentation shortens it. */
        @Volatile var livenessInterval = 60.0
        val defaultTargets: JSONArray get() = JSONArray(listOf(
            obj("id" to "gstatic", "url" to "https://www.gstatic.com/generate_204", "expectedStatus" to 204, "expectedBody" to ""),
            obj("id" to "cloudflare", "url" to "https://cp.cloudflare.com/generate_204", "expectedStatus" to 204, "expectedBody" to "")))
        /** Normalized host of a check target [url], matching [validate]; null when [url] has no host. */
        fun targetHost(url: String): String? = runCatching {
            URI(url).host?.lowercase()?.trimEnd('.')?.takeIf(String::isNotEmpty)
        }.getOrNull()
        /** Whether saved [targets] open in Automatic mode: empty, or default primary alone or with default second. */
        fun targetsAreAutomatic(
            targets: List<JSONObject>,
            domain: (String, JSONObject) -> JSONObject = defaultDomain,
        ): Boolean = recoveryDecision(
            obj(
                "op" to "planEditor",
                "defaultPrimaryId" to "gstatic",
                "defaultSecondaryId" to "cloudflare",
                "saved" to obj("enabled" to false, "policy" to "fixed", "nodeIds" to JSONArray(), "targets" to JSONArray()),
                "enabled" to false,
                "planEdited" to false,
                "fastest" to false,
                "ownAddress" to false,
                "draftNodes" to JSONArray(),
                "selectedId" to JSONObject.NULL,
                "availableIds" to JSONArray(),
                "typedTarget" to JSONObject.NULL,
                "savedTargets" to JSONArray(targets.map(::editorTarget)),
                "preserveTargetIds" to true,
            ),
            domain,
        ).getBoolean("targetsAreAutomatic")
        /** Resolved check targets for the recovery plan editor, plus the second check's host when one will be sent. */
        fun planTargets(
            automatic: Boolean,
            hasBackups: Boolean,
            primary: JSONObject? = null,
            keptSecond: JSONObject? = null,
            nextId: () -> String = ::newId,
            domain: (String, JSONObject) -> JSONObject = defaultDomain,
        ): PlannedTargets {
            val savedTargets = if (keptSecond != null) listOf(keptSecondPlaceholder, editorTarget(keptSecond)) else emptyList()
            val typed = if (automatic) JSONObject.NULL else editorTarget(primary ?: obj("id" to "", "url" to "", "expectedStatus" to 204, "expectedBody" to ""))
            val payload = obj(
                "op" to "planEditor",
                "defaultPrimaryId" to "gstatic",
                "defaultSecondaryId" to "cloudflare",
                "saved" to obj("enabled" to false, "policy" to "fixed", "nodeIds" to JSONArray(), "targets" to JSONArray()),
                "enabled" to true,
                "planEdited" to true,
                "fastest" to false,
                "ownAddress" to !automatic,
                "draftNodes" to JSONArray(if (hasBackups) listOf("_backup") else emptyList()),
                "selectedId" to "_selected",
                "availableIds" to JSONArray(listOf("_selected", "_backup")),
                "typedTarget" to typed,
                "savedTargets" to JSONArray(savedTargets),
                "preserveTargetIds" to true,
            )
            if (!automatic) payload.put("fallbackPrimaryId", nextId())
            val reply = recoveryDecision(payload, domain)
            val secondHost = if (reply.isNull("secondHost")) null else reply.optString("secondHost").takeIf(String::isNotEmpty)
            return PlannedTargets(reply.objects("targets"), secondHost, reply.getBoolean("secondAutomatic"))
        }
        /** Initial draft server list loaded from [saved] for the recovery plan editor; a fixed plan has no backups. */
        fun planDraftNodes(saved: JSONObject, available: Set<String>): List<String> =
            if (saved.string("policy", "fixed") == "fixed") emptyList()
            else saved.strings("nodeIDs").filter { it in available }
        /** Visible backup servers from the editor's draft server list [draftNodes] for the current [selected] server. */
        fun planBackups(draftNodes: List<String>, selected: String, available: Set<String>): List<String> =
            draftNodes.filter { it in available && it != selected }
        /** Server IDs, policy and check targets written when the recovery plan editor saves. When recovery is off and
         *  nothing besides the switch changed ([planEdited] is false), the saved plan stays intact (minus removed
         *  servers); otherwise the values are derived from the draft just as an enabled save does, keeping the saved
         *  targets when recovery is off and [plannedTargets] is not valid. */
        fun planSave(
            saved: JSONObject,
            enabled: Boolean,
            fastest: Boolean,
            draftNodes: List<String>,
            selected: String,
            available: Set<String>,
            plannedTargets: List<JSONObject>,
            planEdited: Boolean,
            domain: (String, JSONObject) -> JSONObject = defaultDomain,
        ): PlannedSave {
            val savedPlan = obj(
                "enabled" to saved.optBoolean("enabled"),
                "policy" to saved.string("policy", "fixed"),
                "nodeIds" to JSONArray(saved.strings("nodeIDs")),
                "targets" to JSONArray(saved.objects("targets").map(::editorTarget)),
            )
            val typed = plannedTargets.firstOrNull()?.let(::editorTarget) ?: JSONObject.NULL
            val savedTargets = if (plannedTargets.size >= 2) listOf(keptSecondPlaceholder, editorTarget(plannedTargets[1])) else emptyList()
            val selectedId: Any = if (selected in available) selected else JSONObject.NULL
            val reply = recoveryDecision(
                obj(
                    "op" to "planEditor",
                    "defaultPrimaryId" to "gstatic",
                    "defaultSecondaryId" to "cloudflare",
                    "saved" to savedPlan,
                    "enabled" to enabled,
                    "planEdited" to planEdited,
                    "fastest" to fastest,
                    "ownAddress" to true,
                    "draftNodes" to JSONArray(draftNodes),
                    "selectedId" to selectedId,
                    "availableIds" to JSONArray(available.toList()),
                    "typedTarget" to typed,
                    "savedTargets" to JSONArray(savedTargets),
                    "preserveTargetIds" to true,
                ),
                domain,
            )
            val candidateTargets = reply.objects("targets")
            val finalTargets = if (!enabled && planEdited && runCatching { validateTargets(candidateTargets) }.isFailure) {
                saved.objects("targets")
            } else {
                candidateTargets
            }
            return PlannedSave(
                nodeIDs = reply.strings("nodeIds"),
                policy = reply.getString("policy"),
                targets = finalTargets,
            )
        }
        /** Liveness targets when failover names none; instrumentation points them at its fixture. */
        @Volatile var livenessTargets: JSONArray = defaultTargets
        fun clock() = SystemClock.elapsedRealtime() / 1000.0
        /** DPI cuts UDP transports and unusual ports first; TCP 443 looks like HTTPS. */
        fun tcp443(
            config: JSONObject,
            domain: (String, JSONObject) -> JSONObject = defaultDomain,
        ): Boolean = recoveryDecision(obj("op" to "tcp443", "config" to config), domain).getBoolean("tcp443")
        fun defaults() = obj("schemaVersion" to 1, "enabled" to false, "policy" to "fixed", "subscriptionID" to "", "nodeIDs" to JSONArray(), "targets" to JSONArray())

        // The core changes servers by itself, without a restart, among the servers it was started with
        // (Vendor/libXray/xray/failover.go). These say which ones, what it is told about them, and what its state tells the app.

        /** The most servers a core is given besides the selected one; the compiler keeps the first eight whose tunnel can share a
         *  core with the selected server's. */
        const val CORE_SERVERS = 16
        /** The servers a core runs, each with the routing profile that is on for it; null for a server without one. */
        fun coreRunnable(sources: List<JSONObject>, routes: List<JSONObject>, assignments: JSONObject): Map<String, Pair<JSONObject, JSONObject?>> {
            val enabled = routes.filter { it.optBoolean("enabled", true) }.associateBy { it.string("id") }
            // Read in one pass: recovery's list may name every server.
            val servers = HashMap<String, Pair<JSONObject, JSONObject?>>()
            sources.forEach { source ->
                val route = enabled[assignments.string(source.string("id"))]
                source.objects("nodes").forEach { if (it.string("format") == "xrayProfile") servers[it.string("id")] = it to route }
            }
            return servers
        }
        /** The links a routing profile takes its geofiles from; a server without a profile that is on has none. */
        fun geofileLinks(route: JSONObject?) = listOf("Geoipurl", "Geositeurl").map { route?.mapObject("profile")?.string(it).orEmpty() }
        /** Visible `xrayProfile` servers referenced directly by [route]'s local policy or via reachable [policyGroups] across all subscriptions. */
        fun policyReferencedServers(route: JSONObject, sources: List<JSONObject>, policyGroups: List<JSONObject>): List<JSONObject> {
            val policy = route.optJSONObject("policy") ?: return emptyList()
            val groupsById = policyGroups.associateBy { it.string("id") }
            val refs = LinkedHashSet<Pair<String, String>>()
            policy.objects("rules").forEach { rule ->
                val target = rule.optJSONObject("target") ?: return@forEach
                when (target.string("kind")) {
                    "server" -> target.optJSONObject("server")?.let { s ->
                        val sid = s.string("subscriptionId"); val nid = s.string("nodeId")
                        if (sid.isNotEmpty() && nid.isNotEmpty()) refs.add(sid to nid)
                    }
                    "group" -> groupsById[target.string("groupId")]?.objects("members")?.forEach { m ->
                        m.optJSONObject("server")?.let { s ->
                            val sid = s.string("subscriptionId"); val nid = s.string("nodeId")
                            if (sid.isNotEmpty() && nid.isNotEmpty()) refs.add(sid to nid)
                        }
                    }
                }
            }
            if (refs.isEmpty()) return emptyList()
            val byRef = HashMap<Pair<String, String>, JSONObject>()
            sources.forEach { source ->
                val sid = source.string("id")
                source.objects("nodes").forEach { node ->
                    if (node.string("format") == "xrayProfile") byRef[sid to node.string("id")] = node
                }
            }
            return refs.mapNotNull(byRef::get)
        }
        private fun routeModelWithPolicy(route: JSONObject): JSONObject {
            val base = route.mapObject("routeModel")
            val policy = route.optJSONObject("policy") ?: return base
            val customRules = policy.objects("rules").filter { it.string("kind") == "custom" }
            if (customRules.isEmpty()) return base
            val merged = JSONObject(base.toString())
            val rules = JSONArray()
            merged.objects("rules").forEach(rules::put)
            customRules.forEach { rule ->
                val targetKind = rule.optJSONObject("target")?.string("kind").orEmpty()
                val action = when (targetKind) {
                    "direct" -> "direct"
                    "block" -> "block"
                    else -> "proxy"
                }
                rules.put(obj("action" to action, "domains" to (rule.optJSONArray("domains") ?: JSONArray()), "ips" to (rule.optJSONArray("ips") ?: JSONArray())))
            }
            merged.put("rules", rules)
            return merged
        }
        private fun serversUnder(sources: List<JSONObject>, assignments: JSONObject, route: String) =
            sources.filter { assignments.string(it.string("id")) == route }.flatMap { it.objects("nodes") }.filter { it.string("format") == "xrayProfile" }
        /** Builds the v1 `geodataRequirements` domain payload for routing profile [id]. */
        fun geodataRequirementsPayload(sources: List<JSONObject>, routes: List<JSONObject>, assignments: JSONObject, id: String, includeRelated: Boolean = false,
            policyGroups: List<JSONObject> = emptyList()): JSONObject {
            val route = routes.first { it.string("id") == id }
            val enabled = route.optBoolean("enabled", true)
            val withRelated = includeRelated && enabled
            fun serverConfigs(profile: JSONObject) = JSONArray().apply {
                serversUnder(sources, assignments, profile.string("id")).forEach { it.opt("config")?.takeIf { cfg -> cfg != JSONObject.NULL }?.let(::put) }
                policyReferencedServers(profile, sources, policyGroups).forEach { it.opt("config")?.takeIf { cfg -> cfg != JSONObject.NULL }?.let(::put) }
            }
            val related = JSONArray().apply {
                if (withRelated) {
                    val links = geofileLinks(route)
                    routes.forEach { other ->
                        if (!other.optBoolean("enabled", true) || other.string("id") == id || geofileLinks(other) != links) return@forEach
                        put(obj("routeModel" to routeModelWithPolicy(other), "servers" to serverConfigs(other)))
                    }
                }
            }
            return obj("routeModel" to routeModelWithPolicy(route), "servers" to if (enabled) serverConfigs(route) else JSONArray(),
                "relatedProfiles" to related, "includeRelated" to withRelated, "includeRelatedExternal" to true, "preserveExternalCase" to true)
        }
        /** Decodes and validates a v1 `geodataRequirements` domain response. */
        fun decodeGeodataRequirements(reply: JSONObject): GeodataRequirements {
            if (reply.optInt("schemaVersion", -1) != 1) throw AppFailure("invalid_input")
            fun list(key: String): List<String> {
                val array = reply.optJSONArray(key) ?: throw AppFailure("invalid_input")
                return (0 until array.length()).map { (array.opt(it) as? String) ?: throw AppFailure("invalid_input") }
            }
            val hasExternal = reply.opt("hasExternal") as? Boolean ?: throw AppFailure("invalid_input")
            val digest = reply.string("digest").takeIf(String::isNotEmpty) ?: throw AppFailure("invalid_input")
            return GeodataRequirements(list("selectors"), list("optional"), list("lists"), hasExternal, digest)
        }
        /** Computes canonical geodata requirements for routing profile [id] via `elarni-domain`. */
        fun geodataRequirements(sources: List<JSONObject>, routes: List<JSONObject>, assignments: JSONObject, id: String, includeRelated: Boolean = false,
            policyGroups: List<JSONObject> = emptyList(),
            domain: (JSONObject) -> JSONObject = { Native.domain("geodataRequirements", it) }): GeodataRequirements =
            decodeGeodataRequirements(domain(geodataRequirementsPayload(sources, routes, assignments, id, includeRelated, policyGroups)))
        /** What the geofiles of routing profile [id] are reduced to: required selectors and optional lists (including enabled
         *  profiles over the same links so this profile's preparation never fails for another's rule). */
        fun assetSelectors(sources: List<JSONObject>, routes: List<JSONObject>, assignments: JSONObject, id: String,
            policyGroups: List<JSONObject> = emptyList(),
            domain: (JSONObject) -> JSONObject = { Native.domain("geodataRequirements", it) }): GeodataRequirements =
            geodataRequirements(sources, routes, assignments, id, includeRelated = routes.first { it.string("id") == id }.optBoolean("enabled", true), policyGroups = policyGroups, domain = domain)
        fun assetSelectors(sources: List<JSONObject>, routes: List<JSONObject>, assignments: JSONObject, id: String,
            domain: (JSONObject) -> JSONObject): GeodataRequirements =
            assetSelectors(sources, routes, assignments, id, emptyList(), domain)
        /** Whether the reduced files routing profile [id] has were made for other lists than it is reduced to now
         *  ([assetSelectors]): another profile over the same links came, went or names other lists. A start reduces them
         *  again, from the download it has. Files from before the lists were kept with them were made for the profile's own. */
        fun assetsStale(sources: List<JSONObject>, routes: List<JSONObject>, assignments: JSONObject, id: String,
            policyGroups: List<JSONObject> = emptyList(),
            domain: (JSONObject) -> JSONObject = { Native.domain("geodataRequirements", it) }): Boolean {
            val route = routes.first { it.string("id") == id }
            if (geofileLinks(route).all(String::isEmpty)) return false
            val enabled = route.optBoolean("enabled", true)
            val current = assetSelectors(sources, routes, assignments, id, policyGroups, domain)
            val made = route.string("assetLists").ifEmpty {
                if (!enabled) current.digest else geodataRequirements(sources, routes, assignments, id, includeRelated = false, policyGroups = policyGroups, domain = domain).digest
            }
            return made != current.digest
        }
        fun assetsStale(sources: List<JSONObject>, routes: List<JSONObject>, assignments: JSONObject, id: String,
            domain: (JSONObject) -> JSONObject): Boolean =
            assetsStale(sources, routes, assignments, id, emptyList(), domain)
        /** The most those servers may weigh together, as the compiler's request writes them ([coreCandidates]). A routing
         *  profile with managed lists is megabytes, and the request writes it again for each server under it; the compiler
         *  reads 64 MiB at most, and the app's heap holds the request several times over. */
        const val CORE_SERVERS_BYTES = 8L * 1024 * 1024
        /** The servers the tunnel's core may move to when the [selected] one stops answering: the ones recovery may use, in the
         *  user's order, that a core [runs]. Each is compiled as its own tunnel ([coreCandidates]). One whose config and routing
         *  profile ([weight]) do not fit [budget] beside the ones before it is passed over: recovery reaches it by a restart.
         *  None while recovery is off, keeps one server or does not cover the selected. */
        fun coreBackups(config: JSONObject, selected: String, runs: (String) -> Boolean, weight: (String) -> Long = { 0 }, budget: Long = CORE_SERVERS_BYTES): List<String> {
            val ids = config.strings("nodeIDs")
            if (!config.optBoolean("enabled") || config.string("policy") == "fixed" || selected !in ids) return emptyList()
            val backups = mutableListOf<String>(); var left = budget
            for (id in ids) {
                if (id == selected || !runs(id)) continue
                val its = weight(id)
                if (its > left) continue
                left -= its; backups.add(id)
                if (backups.size == CORE_SERVERS) break
            }
            return backups
        }
        /** What the compiler is given of each of [backups], its request's "failoverCandidates": the server, and what its own
         *  start would compile it under, the routing profile that is on for it and its IP preference. A backup whose tunnel has
         *  other rules or another DNS than the [selected] server's brings them as a rule set, which the core changes to with
         *  the server (native/elarni-domain/src/rule_sets.rs). The core holds the geofiles of the selected server's profile:
         *  "sameGeofiles" says that the backup's own tunnel reads the same lists there. Those are the lists of its own profile
         *  when both take them from the same links, its own preparation found the ones it needs, and each list its rules name
         *  is in both profiles' files or in neither: the held files keep its lists ([assetSelectors]), with an empty one for a
         *  list the link's file lacked, where a rule matches nothing and a negated one everything. */
        fun coreCandidates(
            sources: List<JSONObject>,
            routes: List<JSONObject>,
            assignments: JSONObject,
            settings: JSONObject,
            selected: String,
            backups: List<String>,
            domain: (JSONObject) -> JSONObject = { Native.domain("geodataRequirements", it) },
            policyMode: Boolean = false,
            resolvePolicyRoute: ((Int, JSONObject) -> JSONObject)? = null,
            policyGroups: List<JSONObject> = emptyList(),
        ): List<JSONObject> {
            val ownRouteId = coreRunnable(sources, routes, assignments)[selected]?.second?.string("id")
            return coreMembers(sources, routes, assignments, settings, selected, backups, policyGroups = policyGroups, domain = domain).mapIndexed { candidateIndex, (node, route, preference, same) ->
                obj("server" to node.opt("config"), "sameGeofiles" to same).apply {
                    if (policyMode) {
                        val routeId = route?.string("id")
                        when {
                            routeId == ownRouteId -> put("sameRoutes", true)
                            route != null && PolicyRouting.isPolicyActive(route) -> {
                                val resolved = resolvePolicyRoute?.invoke(candidateIndex, route)
                                    ?: throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
                                put("routesV2", resolved)
                            }
                            route != null -> PolicyRouting.stripNullFields(route.opt("routeModel"))?.let { put("routes", it) }
                        }
                    } else {
                        route?.let { put("routes", it.opt("routeModel")) }
                    }
                    preference?.let { put("preferredIp", it) }
                }
            }
        }
        private data class CoreMember(val node: JSONObject, val route: JSONObject?, val preference: String?, val sameGeofiles: Boolean)
        /** The SHA-256 digests of the original downloaded geofiles for each link configured on [route] (`geoip`, `geosite`);
         *  null when any configured link has no recorded digest. */
        fun geofileDigests(route: JSONObject?): Map<String, String>? {
            val links = geofileLinks(route)
            val wanted = listOf("geoip", "geosite").filterIndexed { index, _ -> links[index].isNotEmpty() }
            if (wanted.isEmpty()) return emptyMap()
            val byName = route?.objects("geofiles").orEmpty().mapNotNull { file ->
                val name = file.string("name"); val digest = file.string("originalSha256")
                if (name.isNotEmpty() && digest.isNotEmpty()) name to digest else null
            }.toMap()
            val result = LinkedHashMap<String, String>()
            for (name in wanted) {
                val digest = byName[name] ?: return null
                result[name] = digest
            }
            return result
        }
        /** Each of [ids] as its own start compiles it, and whether its rules read the lists of the files of the tunnel that the
         *  server [started] starts ([coreCandidates]). */
        private fun coreMembers(sources: List<JSONObject>, routes: List<JSONObject>, assignments: JSONObject, settings: JSONObject, started: String, ids: Collection<String>,
            policyGroups: List<JSONObject> = emptyList(),
            domain: (JSONObject) -> JSONObject = { Native.domain("geodataRequirements", it) }): List<CoreMember> {
            val runs = coreRunnable(sources, routes, assignments)
            val own = runs[started]?.second
            val ownDigests = geofileDigests(own)
            val inherited = settings.string("profilePreferredIP", "inherit")
            fun empty(route: JSONObject?) = route?.strings("skippedGeodata").orEmpty().toSet()
            val same = HashMap<String, Boolean>()
            fun sameLists(route: JSONObject?): Boolean {
                if (route?.string("id") == own?.string("id")) return true
                if (geofileLinks(route) != geofileLinks(own)) return false
                if (route == null) return true
                return same.getOrPut(route.string("id")) {
                    if (route.string("geofileStatus") != "ready") return@getOrPut false
                    val ownRev = own?.string("assetRevision").orEmpty()
                    val sameRevision = ownRev.isNotEmpty() && ownRev == route.string("assetRevision")
                    if (!sameRevision) {
                        val itsDigests = geofileDigests(route)
                        if (ownDigests == null || itsDigests == null || ownDigests != itsDigests) return@getOrPut false
                    }
                    // The lists only one of the two profiles' files have; without any, its rules are not read, which a
                    // profile may have megabytes of.
                    val apart = (empty(own) - empty(route)) + (empty(route) - empty(own))
                    if (apart.isEmpty()) return@getOrPut true
                    val req = geodataRequirements(sources, routes, assignments, route.string("id"), includeRelated = false, policyGroups = policyGroups, domain = domain)
                    req.lists.none { it in apart }
                }
            }
            return ids.map { id ->
                val (node, route) = runs[id] ?: throw AppFailure("invalid_automation")
                CoreMember(node, route, node.string("ipPreference").ifEmpty { inherited }.takeIf { it != "inherit" }, sameLists(route))
            }
        }
        /** What the core of a tunnel that the server [started] started holds of each of its servers ([running], [CorePlan.nodes])
         *  besides the server's config: the routing profile and the IP preference its tunnel was compiled under, and whether
         *  its rules read the lists of the files the core holds. A tunnel whose catalog gives another value starts again. A
         *  config a refresh brought does not change it ([coreServersChanged] says when one does); empty for a server that is
         *  gone, which that also says. */
        fun coreRules(sources: List<JSONObject>, routes: List<JSONObject>, assignments: JSONObject, settings: JSONObject, started: String, running: Collection<String>,
            policyGroups: List<JSONObject> = emptyList(),
            domain: (JSONObject) -> JSONObject = { Native.domain("geodataRequirements", it) }): String {
            val members = try { coreMembers(sources, routes, assignments, settings, started, running, policyGroups = policyGroups, domain = domain) } catch (_: AppFailure) { return "" }
            // A route model may be megabytes: each is written once, whichever of the servers run under it.
            val models = JSONObject()
            val policies = JSONObject(); val listRevs = JSONObject(); val policyTargets = JSONObject()
            val referencedGroupIds = LinkedHashSet<String>()
            members.forEach { member ->
                member.route?.let { route ->
                    val rid = route.string("id")
                    models.put(rid, route.opt("routeModel"))
                    route.optJSONObject("listRevisions")?.takeIf { it.length() > 0 }?.let { listRevs.put(rid, it) }
                    route.optJSONObject("policy")?.let { pol ->
                        policies.put(rid, pol)
                        pol.objects("rules").forEach { r ->
                            r.optJSONObject("target")?.takeIf { it.string("kind") == "group" }?.let { referencedGroupIds.add(it.string("groupId")) }
                        }
                        policyReferencedServers(route, sources, policyGroups).forEach { srv ->
                            val sid = srv.string("id")
                            policyTargets.put(sid, obj("rev" to srv.string("configurationRevision", sid), "ip" to srv.string("ipPreference")))
                        }
                    }
                }
            }
            val payload = obj("routes" to models, "servers" to JSONArray(running.zip(members).map { (id, member) ->
                obj("id" to id, "route" to member.route?.string("id").orEmpty(), "preferredIp" to member.preference.orEmpty(), "sameGeofiles" to member.sameGeofiles) }))
            if (policies.length() > 0) payload.put("policies", policies)
            if (listRevs.length() > 0) payload.put("listRevisions", listRevs)
            if (referencedGroupIds.isNotEmpty()) payload.put("policyGroups", JSONArray(policyGroups.filter { it.string("id") in referencedGroupIds }))
            if (policyTargets.length() > 0) payload.put("policyTargets", policyTargets)
            return Catalog.canonical(payload)
        }
        /** Whether a tunnel whose core changes between the servers [running] ([CorePlan.nodes]) starts again under [config]
         *  with [selected] in use: the core keeps the servers it was started with, so one that recovery may no longer use, that
         *  no core [runs] any more, or that was [revised] since, stays its server as it was until a new start. [selected] is
         *  one of them once the selection followed the core, and what a new start would take need not name them all. */
        fun coreServersChanged(running: Collection<String>, config: JSONObject, selected: String, runs: (String) -> Boolean, revised: (String) -> Boolean): Boolean {
            val others = running.filter { it != selected }
            if (others.isEmpty()) return false
            val ids = config.strings("nodeIDs").toSet()
            if (!config.optBoolean("enabled") || config.string("policy") == "fixed" || selected !in ids) return true
            return others.any { it !in ids || !runs(it) || revised(it) }
        }
        /** What a tunnel's core is started with besides the selected server: its [backups] and the pages it tells a server that
         *  answers by. A tunnel whose catalog gives another value starts again. */
        fun coreInputs(config: JSONObject, backups: List<String>): String =
            if (backups.isEmpty()) "" else Catalog.canonical(obj("servers" to JSONArray(backups), "targets" to JSONArray(config.objects("targets").map { it.string("url") }),
                // Which servers are a provider's reserve: a refresh that only moves one between the tiers changes the core's request.
                "reserve" to JSONArray(config.strings("reserveNodeIDs"))))
        /** The outbounds of the servers that stand behind the selected one, of compileProfile's "failover" ([compiled]). */
        fun standInTags(compiled: JSONObject?): Set<String> = compiled?.objects("members").orEmpty().drop(1).map { it.string("tag") }.toSet()
        /** The backup each of those outbounds is of, for the [backups] the compiler was given as candidates. */
        fun coreServers(compiled: JSONObject?, backups: List<String>): Map<String, String> = compiled?.objects("members").orEmpty().drop(1).mapNotNull { member ->
            (member.opt("candidate") as? Int)?.takeIf { it in backups.indices && member.string("tag").isNotEmpty() }?.let { member.string("tag") to backups[it] } }.toMap()
        /** The tag of the outbound an [endpoint] of [config] is of ("addressPath": "/outbounds/<index>/…"); null for another's. */
        fun endpointOutbound(config: JSONObject, endpoint: JSONObject): String? {
            val parts = endpoint.string("addressPath").split('/')
            if (parts.getOrNull(1) != "outbounds") return null
            return parts.getOrNull(2)?.toIntOrNull()?.let { config.optJSONArray("outbounds")?.optJSONObject(it) }?.string("tag")?.takeIf(String::isNotEmpty)
        }
        /** A tunnel's [endpoints] under the DNS each is found by, as the config a host mapping is asked of ({"dns": …}). A
         *  server that stands in under a rule set (the "elarniRuleSets" of [config]) is found as its own tunnel finds it: by
         *  that rule set's DNS, whose hosts may give its name another address than the tunnel's own give the same name. */
        fun endpointSections(config: JSONObject, endpoints: List<JSONObject>): Map<String, List<JSONObject>> {
            val sets = config.mapObject("elarniRuleSets").objects("sets")
            val sections = LinkedHashMap<String, MutableList<JSONObject>>()
            endpoints.forEach { endpoint ->
                val tag = endpointOutbound(config, endpoint)
                val dns = sets.lastOrNull { tag != null && tag in it.strings("members") }?.opt("dns") ?: config.opt("dns")
                sections.getOrPut(JSONObject().put("dns", dns ?: JSONObject.NULL).toString()) { mutableListOf() }.add(endpoint)
            }
            return sections
        }
        /** Extends [owners] with every outbound tag listed as a member of a backup's rule set. */
        fun ruleSetOwners(config: JSONObject, owners: Map<String, String>): Map<String, String> {
            val result = HashMap(owners)
            config.mapObject("elarniRuleSets").objects("sets").forEach { set ->
                val members = set.strings("members")
                val owner = members.firstNotNullOfOrNull { owners[it] } ?: return@forEach
                members.forEach { result.putIfAbsent(it, owner) }
            }
            return result
        }
        /** Resolves DNS host mappings per section via [lookup]. If every endpoint in a section is [optional] (belongs only
         *  to backups), a matcher error marks those endpoints failed instead of aborting primary startup. */
        fun resolveEndpointMappings(
            config: JSONObject,
            endpoints: List<JSONObject>,
            optional: (JSONObject) -> Boolean,
            lookup: (section: String, hosts: List<String>) -> JSONObject,
        ): Pair<Map<String, JSONObject>, Set<String>> {
            val found = HashMap<String, JSONObject>()
            val failed = HashSet<String>()
            endpointSections(config, endpoints).forEach { (section, its) ->
                val allOptional = its.all(optional)
                try {
                    val mappings = lookup(section, its.map { it.getString("host") }.distinct())
                    its.forEach { endpoint -> mappings.optJSONObject(endpoint.getString("host"))?.let { found[endpoint.getString("addressPath")] = it } }
                } catch (error: Exception) {
                    if (!allOptional) throw error
                    its.forEach { failed.add(it.getString("addressPath")) }
                }
            }
            return found to failed
        }
        /** [compiled] is compileProfile's "failover" for the [backups] it was given, and [prepared] that config once its addresses
         *  are resolved, where a server that has none is a closed outbound. Null when there is nothing to move to, or no page
         *  to tell a server that answers by. [reserve] are a provider group's reserve servers and [group] its other members: the
         *  core is told the reserve's outbounds, and checks the pages strictly, only while the compiler took every member; else
         *  the reserve is left out. A whole group keeps the members whose names had no address, the selected one too, as
         *  "missing": the core starts on another and asks for them again (docs/PROVIDERS.md). */
        fun corePlan(prepared: JSONObject, compiled: JSONObject?, selected: String, backups: List<String>, targets: List<JSONObject>, transfers: List<JSONObject>,
                     reserve: Set<String> = emptySet(), group: List<String> = emptyList(), excluded: Set<String> = emptySet()): CorePlan? {
            val balancer = compiled?.string("balancer").orEmpty(); val members = compiled?.optJSONArray("members") ?: return null
            if (balancer.isEmpty() || prepared.mapObject("routing").objects("balancers").none { it.string("tag") == balancer }) return null
            val open = prepared.objects("outbounds").filter { it.string("protocol") != "blackhole" }.map { it.string("tag") }.toSet()
            // Every server the compiler took, resolved or not, by its outbound; the first is the selected server's own.
            val taken = LinkedHashMap<String, String>()
            for (index in 0 until members.length()) {
                val member = members.optJSONObject(index) ?: return null
                val tag = member.string("tag").ifEmpty { return null }
                if (index == 0) taken[tag] = selected
                else if (member.opt("candidate") is Int && member.getInt("candidate") in backups.indices) taken.putIfAbsent(tag, backups[member.getInt("candidate")])
            }
            val strict = reserve.isNotEmpty() && taken.keys.none(excluded::contains) &&
                (listOf(selected) + group + reserve).all(taken.values::contains) && taken.keys.any(open::contains)
            val nodes = if (strict) taken else {
                // Without a whole group the tunnel does not start without the selected server's own outbound, and no metered
                // server takes the traffic.
                if (taken.keys.firstOrNull() !in open) return null
                taken.filter { (tag, server) -> tag in open && server !in reserve }
            }
            val reserveTags = if (strict) nodes.filterValues { it in reserve }.keys.toList() else emptyList()
            val missing = nodes.keys.filter { it !in open }
            fun pages(from: List<JSONObject>, expected: Boolean = false) = JSONArray(from.take(8).mapNotNull { page -> page.string("url").takeIf(String::isNotEmpty)?.let {
                obj("url" to it).apply { if (expected && page.opt("expectedStatus") is Int) put("expectedStatus", page.getInt("expectedStatus")) } } })
            val asked = pages(targets, strict); val fetched = pages(transfers)
            if (nodes.size < 2 || asked.length() == 0) return null
            val spec = obj("balancer" to balancer, "members" to JSONArray(nodes.keys.toList()), "targets" to asked)
            if (fetched.length() > 0) spec.put("transfers", fetched)
            if (strict) spec.put("reserve", JSONArray(reserveTags))
            if (missing.isNotEmpty()) spec.put("missing", JSONArray(missing))
            return CorePlan(spec, nodes)
        }
        /** What prepareConfig is told of a provider group's tunnel: the balancer the core's selector moves among and its members by
         *  their outbounds, so the balancer stays while the selected server's name has no address. Null without a group. */
        fun preparedFailover(compiled: JSONObject?, reserve: Set<String>): JSONObject? {
            if (reserve.isEmpty()) return null
            val balancer = compiled?.string("balancer").orEmpty().ifEmpty { return null }
            return obj("balancer" to balancer, "members" to JSONArray(compiled!!.objects("members").map { it.string("tag") }.filter(String::isNotEmpty)))
        }
        /** The outbounds of [next], a config prepared again for the running tunnel, that [running] has closed and [next] opens,
         *  of the [missing] servers the core asks for. */
        fun restoredOutbounds(running: JSONObject, next: JSONObject, missing: Set<String>): List<JSONObject> {
            val closed = running.objects("outbounds").filter { it.string("protocol") == "blackhole" }.map { it.string("tag") }.toSet()
            return next.objects("outbounds").filter { val tag = it.string("tag"); tag in missing && tag in closed && it.string("protocol") != "blackhole" }
        }
        /** [reply] is the core's readFailover; null without a selector, or for one that names none of [nodes], the servers of
         *  the running tunnel ([CorePlan.nodes]). */
        fun coreState(reply: JSONObject, nodes: Map<String, String>): CoreState? {
            val status = reply.optJSONObject("status")?.takeIf { reply.optBoolean("running") } ?: return null
            return nodes[status.string("active")]?.let { CoreState(it, selects = !status.optBoolean("exhausted"), switches = status.optLong("switches"), resolve = status.optLong("resolve"),
                restoreToken = status.string("restoreToken"),
                missing = status.objects("members").filter { member -> member.string("state") == "missing" }.map { member -> member.string("tag") }.toSet()) }
        }
        private fun validateTargets(targets: List<JSONObject>) {
            require(targets.size <= 2 && targets.map { it.getString("id") }.distinct().size == targets.size)
            val hosts = mutableSetOf<String>()
            targets.forEach {
                val url = it.getString("url"); val uri = URI(url)
                require(Regex("^[A-Za-z0-9._-]{1,64}$").matches(it.getString("id")))
                require(Catalog.safeURL(url) != null && url.toByteArray().size <= 4096 && url.none { c -> c.code <= 32 || c.code == 127 })
                require(uri.port == -1 || uri.port in 1..65535)
                require(it.getInt("expectedStatus") in 200..299 && it.getString("expectedBody").toByteArray().size <= 4096)
                require(hosts.add(uri.host.lowercase().trimEnd('.')))
            }
        }
        fun validate(value: JSONObject, catalog: Catalog) {
            try {
                val ids = value.strings("nodeIDs"); val targets = value.objects("targets"); val enabled = value.getBoolean("enabled")
                require(value.getInt("schemaVersion") == 1 && value.get("enabled") is Boolean)
                require(value.getString("policy") in listOf("fixed", "lowestLatency", "orderedFallback"))
                require(value.getString("subscriptionID").length <= 128 && ids.size <= 1000 && ids.distinct().size == ids.size && ids.all { it.length in 1..128 })
                validateTargets(targets)
                // Backups may come from any subscription; subscriptionID names the selected server's.
                require(value.opt("russianEntryNodeIDs").let { it == null || it is JSONArray } && value.strings("russianEntryNodeIDs").all(ids::contains))
                if (enabled) {
                    require(ids.isNotEmpty() && targets.isNotEmpty() && catalog.selected in ids)
                    require(ids.all { id -> catalog.nodes.any { it.string("id") == id && it.string("format") == "xrayProfile" } })
                }
            } catch (_: Exception) { throw AppFailure("invalid_automation") }
        }
    }
}

/** What a core is asked to change servers by ([Automation.corePlan]): [spec], its request's "failover", and the server each
 *  outbound it names is, in its order. */
class CorePlan(val spec: JSONObject, val nodes: Map<String, String>)

/** The server a core that changes servers by itself uses ([Automation.coreState]), and whether it [selects]: with no server
 *  left that answers it stays where it is, and recovery is this app's again. */
/** The running core's selector: the server it uses, whether it has one that answers, how many times it asked to look up the
 *  names of its [missing] servers again ([resolve]), and their outbounds. */
data class CoreState(val active: String, val selects: Boolean, val resolve: Long = 0, val missing: Set<String> = emptySet(),
                     val restoreToken: String = "", val switches: Long = 0)

/** Resolved recovery check targets ([Automation.planTargets]), with the second check's host when one will be sent. */
data class PlannedTargets(val targets: List<JSONObject>, val secondHost: String? = null, val secondAutomatic: Boolean = false)

/** Server IDs, policy and check targets written when the recovery plan editor saves ([Automation.planSave]). */
data class PlannedSave(val nodeIDs: List<String>, val policy: String, val targets: List<JSONObject>)

/** Restarts of a core that stopped by itself while recovery is off: two in ten minutes at most, so one that keeps
 *  stopping cannot loop. Times are [Automation.clock] seconds. */
class CrashRestarts {
    private val times = ArrayDeque<Double>()
    /** Whether a restart may run at [time]; one that may is counted. */
    fun allow(time: Double): Boolean {
        while (times.isNotEmpty() && time - times.first() >= 600) times.removeFirst()
        return (times.size < 2).also { if (it) times.addLast(time) }
    }
}

/** A start by boot or always-on that failed because the network could not look its server up yet: both come as the device
 *  starts, often before Wi-Fi or mobile data works, and with recovery off nothing else tries again. The next try comes
 *  2, 4, 8 and 16 s after a failure and then every 30 s, at once when a network comes, until 2 minutes after the first
 *  failure. Times are [Automation.clock] seconds. */
class StartRetry {
    private var since: Double? = null
    private var attempts = 0
    /** When the next try is due, or null while none waits. */
    var retryAt: Double? = null
        private set
    /** Counts a start that failed at [time]; true when another try waits, due at [retryAt]. */
    fun failed(time: Double): Boolean {
        val first = since ?: time.also { since = it }
        val next = time + delays[minOf(attempts, delays.lastIndex)]
        if (next > first + WINDOW) { reset(); return false }
        attempts++; retryAt = next
        return true
    }
    fun due(time: Double) = retryAt.let { it != null && time >= it }
    /** A network came: the waiting try runs now, within the same 2 minutes. */
    fun networkAvailable(time: Double) { retryAt = retryAt?.let { minOf(it, time) } }
    fun reset() { since = null; attempts = 0; retryAt = null }
    companion object {
        const val WINDOW = 120.0
        private val delays = listOf(2.0, 4.0, 8.0, 16.0, 30.0)
        /** Without a network, a download for the start or the core's own start fails as well. */
        private val offlineFailures = setOf("connection_failed", "fetch_failed")
        /** Whether a start that failed with [error] may work once the network is up: the server's name had no answer
         *  (Engine marks it), a download's lookup failed or a network change cancelled it, or no network is there at all
         *  ([offline]). A refused setting, a missing VPN consent or a damaged catalog fails the same way again. */
        fun retryable(error: Exception, offline: Boolean): Boolean {
            val code = (error as? AppFailure)?.code ?: return false
            return error.cause is java.net.UnknownHostException || code == "dns_failed" || code == "fetch_cancelled" || offline && code in offlineFailures
        }
    }
}

/** Some hosting networks' paths freeze each connection after about 16 KB (11 KB on mobile), so a small probe passes while
 *  pages hang. The transfer check fetches a body of at least 128 KB over one connection and passes at 96 KB received. As on
 *  desktop, the running core is checked 5 s after it came up and again 10 s later when that one stalled, then every 15 min
 *  while its uplink grew or a stall was seen (pages that hang send nothing, and only a passing check clears the stall), and
 *  at once when liveness finds no traffic. Two stalls in a row are [confirmed]; an inconclusive
 *  check neither counts as one nor ends a run of them. A check takes up to about 20 s, so it runs beside the tick, one at a
 *  time: the tick [begin]s it and reads its verdict with [takeVerdict] on a later pass, and never waits for it.
 *  Recovery restarts a server once per stall episode ([mayRestart]). Times are [Automation.clock] seconds. */
class TransferCheck {
    /** When the next check is due; null while no core runs. */
    var dueAt: Double? = null
        private set
    /** A check runs, or one is due at the next tick ([noTraffic], [pathChanged]): the tick comes soon for its verdict. */
    val busy get() = inFlight != null || now
    private var uplink: Long? = null
    private var now = false
    var stalls = 0
        private set
    val confirmed get() = stalls >= 2
    /** The check in flight, and whether its verdict belongs to a core that stopped since it began. */
    private var inFlight: Pending? = null
    private var stale = false
    /** The server recovery restarted for a confirmed stall; null once a check passes, another server runs or the network
     *  path changes. */
    private var restarted: String? = null
    /** Counts the network path's changes ([pathChanged]); a check carries the one it began on. */
    private var path = 0L
    /** A core of [server] (its id and revision) came up at [time]. */
    fun started(time: Double, server: String) {
        dueAt = time + delay; uplink = null; stalls = 0; now = false; stale = inFlight != null
        if (server != restarted) restarted = null
    }
    /** The core stopped: nothing is checked until the next one. */
    fun stopped() { dueAt = null; uplink = null; stalls = 0; now = false; stale = inFlight != null }
    /** Liveness found no traffic: the next tick checks. */
    fun noTraffic() { if (dueAt != null) now = true }
    /** Whether a check runs at [time]. A 15 min check with no stall seen reads [uplink] and, finding no new traffic, waits
     *  another interval. None runs while one is in flight. */
    fun due(time: Double, uplink: () -> Long): Boolean {
        val at = dueAt ?: return false
        if (inFlight != null) return false
        if (now) return true
        if (time < at) return false
        val last = this.uplink
        if (stalls == 0 && last != null) {
            val value = uplink()
            if (value <= last) { dueAt = time + interval; this.uplink = value; return false }
        }
        return true
    }
    /** Records the [verdict] of a check that ended at [time], with the uplink counter after it; true when it confirmed a stall. */
    fun record(verdict: String, time: Double, uplink: Long): Boolean {
        now = false
        if (verdict == OK) { stalls = 0; restarted = null }
        if (verdict == STALLED) stalls++
        dueAt = time + if (verdict == STALLED && stalls == 1) recheck else interval
        this.uplink = uplink
        return verdict == STALLED && stalls == 2
    }
    /** Starts a check at path [generation], the one the network callback published ([NetworkWatch.generation]): whatever
     *  runs it hands its verdict over through the returned [Pending]. */
    fun begin(generation: Long): Pending = Pending(path, generation).also { inFlight = it; stale = false }
    /** The verdict of the check in flight once it ended, for [record]: null while it runs, with none, or when the core it
     *  checked has stopped or the network path changed since: one the repository processed, or one published since
     *  ([generation], now), which the repository has yet to process. Taking it ends the check; one dropped for a path change
     *  makes the new path's check due at once, even when [pathChanged] has yet to run. */
    fun takeVerdict(generation: Long): String? {
        val pending = inFlight ?: return null
        val verdict = pending.take() ?: return null
        inFlight = null
        if (stale) return null
        if (pending.path != path || pending.generation != generation) {
            if (dueAt != null) now = true
            return null
        }
        return verdict
    }
    /** Whether recovery may restart [server] for its confirmed stall: once per episode. A frozen network still carries small
     *  exchanges, and a restart in a loop would cut those too; moving to another server is not held back. */
    fun mayRestart(server: String) = server != restarted
    /** Recovery restarts [server] for its confirmed stall. */
    fun restarting(server: String) { restarted = server }
    /** The network path changed: a stall seen on the last one says nothing about it, nor does a check still running on it.
     *  When either was there, the new path is checked at the next tick. */
    fun pathChanged() {
        if (dueAt != null && (stalls > 0 || inFlight != null)) now = true
        restarted = null; stalls = 0; path++
    }
    /** The path generation the network callback told the core of ([NetworkWatch.generation]) that this check last saw. */
    private var generation = 0L
    /** The path the core's sockets take is at [generation]: a newer one is a [pathChanged]. Only the selected network and its
     *  link count (a gateway change too), as the core is told of them; a standby network that came leaves the evidence. */
    fun path(generation: Long) { if (generation != this.generation) { this.generation = generation; pathChanged() } }
    /** A check in flight, begun on network [path] generation, the published path being at [generation]; the thread that
     *  runs it calls [finish] once. */
    class Pending(val path: Long = 0, val generation: Long = 0) {
        private val verdict = java.util.concurrent.atomic.AtomicReference<String?>()
        fun finish(value: String) = verdict.set(value)
        internal fun take(): String? = verdict.getAndSet(null)
    }
    companion object {
        const val OK = "ok"
        const val STALLED = "stalled"
        const val INCONCLUSIVE = "inconclusive"
        /** Seconds from a core's start to its first check, from a first stall to the next, and between later checks;
         *  tests shorten them. */
        @Volatile var delay = 5.0
        @Volatile var recheck = 10.0
        @Volatile var interval = 900.0
        /** The core's 4 s limit without a byte unless a test shortens it. */
        @Volatile var idleMs: Int? = null
        val defaultTargets: JSONArray get() = JSONArray(listOf(
            obj("id" to "googleapis", "url" to "https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.js"),
            obj("id" to "cdnjs", "url" to "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.js")))
        /** Bodies the check fetches, next to [Automation.livenessTargets]; instrumentation points them at its fixture. */
        @Volatile var targets: JSONArray = defaultTargets
        /** One check over its targets' [verdicts]: one ok wins, and it stalled only when each target that answered stalled. */
        fun combine(verdicts: List<String>) = when { OK in verdicts -> OK; STALLED in verdicts -> STALLED; else -> INCONCLUSIVE }
        /** Checks [targets] in turn with [check] until one passes, and [combine]s the verdicts. A target the check could not
         *  reach says nothing about a freeze; a cancelled check ends them all. */
        fun over(targets: List<JSONObject>, check: (JSONObject) -> String): String {
            val verdicts = mutableListOf<String>()
            for (target in targets) {
                val verdict = try { check(target) } catch (error: Exception) {
                    if ((error as? AppFailure)?.code == "cancelled") throw error
                    INCONCLUSIVE
                }
                // One ok decides; another target is fetched only when this one did not pass.
                if (verdict == OK) return verdict
                verdicts += verdict
            }
            return combine(verdicts)
        }
    }
}

/** The running core's checks of the network path its sockets take, which a change of that path ([NetworkWatch.generation])
 *  the repository processes ([follow]) starts over: liveness failures, transfer stalls and a check still running on the old
 *  path, and the health failures and retry of recovery ([Automation.pathMoved]), say nothing about the new one, which is
 *  checked afresh. Not thread-safe: the repository's lock serializes. */
class PathChecks(val liveness: LivenessCheck, val transfer: TransferCheck) {
    /** The path generation last processed. */
    var seen = 0L
        private set
    /** Processes path [generation] at [time]; true when it is a newer one. Recovery's state counts only while the core is
     *  [running]: otherwise its retry is a start, which no path holds back. */
    fun follow(generation: Long, automation: Automation, running: Boolean, time: Double): Boolean {
        if (generation == seen) return false
        seen = generation
        liveness.path(generation); transfer.path(generation)
        if (running) automation.pathMoved(time)
        return true
    }
}

/** The running core's liveness checks against the network path they ran on. The network callback advances the path
 *  generation ([NetworkWatch.generation]) as it tells the core, before it waits for the repository's lock; a check the tick
 *  holds that lock for can end after the core's sockets moved, and its result, measured on the old path, says nothing about
 *  the new one. It is dropped ([counts]), and the new path is checked at the next tick. A move the repository processed
 *  ([path]) drops the failures seen on the old path too, so one there and one on the new path are no run of two. Times are
 *  [Automation.clock] seconds. Not thread-safe: the repository's lock serializes. */
class LivenessCheck {
    /** When the last check that counted ended; null before the first of this core or of this path, which runs at once. */
    var at: Double? = null
    private val core = DeadCore()
    private var path = 0L
    /** The path generation is [generation] now; a newer one drops the old path's failures, and its first check is due. */
    fun path(generation: Long) {
        if (generation == path) return
        path = generation; at = null; core.moved()
    }
    /** Whether a check that began on path generation [begun] counts, the repository having processed the path since ([path]). */
    fun counts(begun: Long) = begun == path
    /** Records a check of [server] that counts, ended at [time]; true when its core should restart now ([DeadCore.checked]). */
    fun checked(server: String, ok: Boolean, time: Double): Boolean { at = time; return core.checked(server, ok) }
    /** A start, a stop or a change of state: the next core is checked at once. */
    fun reset() { at = null; core.reset() }
}

/** As on desktop, a server that passed a liveness check since its core started and then failed two in a row gets a new
 *  core. One that never passed (its exit may refuse the check targets) is only reported, so it cannot restart forever;
 *  the restart [reset]s the pass, so only a new one allows the next. */
class DeadCore {
    private var failures = 0
    private var passed: String? = null
    /** A start, a stop or a change of state. */
    fun reset() { failures = 0; passed = null }
    /** The network path moved: failures seen on the old one say nothing about the new one. The pass stays: it showed that
     *  the server's exit answers the checks. */
    fun moved() { failures = 0 }
    /** Records a check of [server], its id and configuration revision; true when its core should restart now. */
    fun checked(server: String, ok: Boolean): Boolean {
        if (ok) { failures = 0; passed = server; return false }
        return ++failures >= 2 && passed == server
    }
}

/**
 * F3 background retry backoff for failed non-primary endpoint preparation (Plan §2.4 F3).
 *
 * Runs independently of network loss (`checkMove`) so policy group members, fixed policy servers,
 * and backup endpoints whose DNS lookup failed at startup recover automatically on a stable network
 * using exponential backoff (30 s doubling to 5 min), with coalesced host lookups and strict
 * cancellation/invalidation on network move, Doze, session stop/restart, or membership removal.
 */
class EndpointRecoveryBackoff(
    private val initialDelaySeconds: Double = INITIAL_DELAY_SECONDS,
    private val maxDelaySeconds: Double = MAX_DELAY_SECONDS,
) {
    data class Target(
        val path: String,
        val host: String,
        val ownerTag: String,
        val memberKey: String,
        val retryable: Boolean = true,
    )

    data class Attempt(
        val token: Long,
        val sessionId: String,
        val networkGeneration: Long,
        val hosts: List<String>,
        val targets: List<Target>,
    )

    private var epoch: Long = 0L
    private var sessionId: String = ""
    private var networkGeneration: Long = -1L
    private var inDoze: Boolean = false
    private var online: Boolean = true
    private var attempts: Int = 0
    private var inFlightToken: Long? = null
    private val pendingTargets = LinkedHashMap<String, Target>()

    /** Next scheduled retry in [Automation.clock] seconds; null while idle, offline, or in Doze. */
    var nextRetryAt: Double? = null
        private set

    val activeSessionId: String get() = sessionId
    val pendingPaths: Set<String> get() = pendingTargets.keys.toSet()
    val hasPending: Boolean get() = pendingTargets.isNotEmpty()
    val inFlight: Boolean get() = inFlightToken != null

    private fun delayFor(attemptIndex: Int): Double {
        val factor = 1L shl attemptIndex.coerceIn(0, 10)
        return minOf(initialDelaySeconds * factor.toDouble(), maxDelaySeconds)
    }

    /** Arms recovery for a started policy/tunnel session with its initially failed retryable endpoints. */
    fun arm(
        sessionId: String,
        networkGeneration: Long,
        failedTargets: List<Target>,
        now: Double,
        online: Boolean = true,
        doze: Boolean = false,
    ) {
        epoch++
        this.sessionId = sessionId
        this.networkGeneration = networkGeneration
        this.online = online
        this.inDoze = doze
        this.inFlightToken = null
        pendingTargets.clear()
        failedTargets.filter { it.retryable && it.host.isNotEmpty() }.forEach { pendingTargets[it.path] = it }
        if (pendingTargets.isEmpty()) {
            attempts = 0
            nextRetryAt = null
        } else {
            attempts = 1
            nextRetryAt = if (online && !doze) now + delayFor(0) else null
        }
    }

    /** Updates membership after a live reload; removes obsolete members and invalidates stale in-flight lookups. */
    fun updateMembership(
        sessionId: String,
        activeMemberKeys: Set<String>,
        failedTargets: List<Target>,
        now: Double,
        online: Boolean = this.online,
    ) {
        if (sessionId != this.sessionId || sessionId.isEmpty()) {
            clear()
            return
        }
        val removed = pendingTargets.values.any { it.memberKey !in activeMemberKeys }
        val nextMap = LinkedHashMap<String, Target>()
        failedTargets.filter { it.retryable && it.host.isNotEmpty() && it.memberKey in activeMemberKeys }
            .forEach { nextMap[it.path] = it }
        val changed = removed || nextMap.keys != pendingTargets.keys || nextMap != pendingTargets
        if (!changed) return
        epoch++
        inFlightToken = null
        pendingTargets.clear()
        pendingTargets.putAll(nextMap)
        this.online = online
        if (pendingTargets.isEmpty()) {
            attempts = 0
            nextRetryAt = null
        } else {
            attempts = 1
            nextRetryAt = if (online && !inDoze) now + delayFor(0) else null
        }
    }

    /** Cancels in-flight retries on network change and schedules an immediate retry when online. */
    fun onNetworkChanged(newNetworkGeneration: Long, now: Double, online: Boolean) {
        val moved = newNetworkGeneration != networkGeneration
        val onlineChanged = online != this.online
        if (!moved && !onlineChanged) return
        networkGeneration = newNetworkGeneration
        this.online = online
        if (moved || !online) {
            epoch++
            inFlightToken = null
        }
        if (pendingTargets.isEmpty() || !online || inDoze) {
            nextRetryAt = null
        } else {
            attempts = 0
            nextRetryAt = now
        }
    }

    /** Cancels in-flight retries on Doze entry and schedules an immediate retry when leaving Doze. */
    fun onDozeChanged(idle: Boolean, now: Double, online: Boolean = this.online) {
        this.online = online
        if (idle == inDoze) return
        inDoze = idle
        if (idle) {
            epoch++
            inFlightToken = null
            nextRetryAt = null
        } else if (pendingTargets.isNotEmpty() && online) {
            attempts = 0
            nextRetryAt = now
        }
    }

    /** Clears all pending state and invalidates any in-flight work on session stop or restart. */
    fun clear() {
        epoch++
        sessionId = ""
        networkGeneration = -1L
        inFlightToken = null
        attempts = 0
        nextRetryAt = null
        pendingTargets.clear()
    }

    /** Whether a background retry wave should start now. */
    fun due(now: Double, online: Boolean = this.online): Boolean =
        sessionId.isNotEmpty() && online && !inDoze && inFlightToken == null &&
            pendingTargets.isNotEmpty() && nextRetryAt != null && now >= nextRetryAt!!

    /** Starts one coalesced background retry wave; null when not due. */
    fun begin(now: Double, online: Boolean = this.online): Attempt? {
        if (!due(now, online)) return null
        val token = epoch
        inFlightToken = token
        val snapshot = pendingTargets.values.toList()
        val coalescedHosts = snapshot.map { it.host }.distinct()
        return Attempt(token, sessionId, networkGeneration, coalescedHosts, snapshot)
    }

    /** Whether [attempt] is still valid (not superseded by stop, network move, Doze, or membership edit). */
    fun isCurrent(attempt: Attempt): Boolean =
        inFlightToken == attempt.token &&
            epoch == attempt.token &&
            sessionId == attempt.sessionId &&
            networkGeneration == attempt.networkGeneration &&
            !inDoze

    /**
     * Releases an in-flight [attempt] without advancing backoff or mutating pending targets when
     * cancelled or invalidated (e.g. command epoch change or network generation advance).
     */
    fun abort(attempt: Attempt): Boolean {
        if (!isCurrent(attempt)) return false
        inFlightToken = null
        return true
    }

    /**
     * Completes [attempt]. Returns false without mutating state when [attempt] was invalidated by
     * session stop/restart, network move, Doze, or membership removal. Never resurrects removed targets.
     */
    fun complete(
        attempt: Attempt,
        stillFailed: List<Target>,
        now: Double,
        online: Boolean = this.online,
    ): Boolean {
        if (!isCurrent(attempt)) return false
        inFlightToken = null
        this.online = online
        val allowedPaths = pendingTargets.keys
        val remaining = LinkedHashMap<String, Target>()
        stillFailed.filter { it.retryable && it.path in allowedPaths && it.host.isNotEmpty() }
            .forEach { remaining[it.path] = it }
        pendingTargets.clear()
        pendingTargets.putAll(remaining)
        if (pendingTargets.isEmpty()) {
            attempts = 0
            nextRetryAt = null
        } else {
            val delay = delayFor(attempts)
            attempts++
            nextRetryAt = if (online && !inDoze) now + delay else null
        }
        return true
    }

    companion object {
        const val INITIAL_DELAY_SECONDS = 30.0
        const val MAX_DELAY_SECONDS = 300.0
    }
}
