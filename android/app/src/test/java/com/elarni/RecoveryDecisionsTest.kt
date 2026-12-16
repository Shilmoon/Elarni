package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.net.URI

/** Pure-JVM stand-in for `recoveryDecision` and `recoveryLifecycle`, pinned 100% against golden fixtures. */
internal object RecoveryTestDomain {
    private const val DEFAULT_PRIMARY_URL = "https://www.gstatic.com/generate_204"
    private const val DEFAULT_SECONDARY_URL = "https://cp.cloudflare.com/generate_204"
    private val RETRY_DELAYS = doubleArrayOf(1.0, 2.0, 4.0, 8.0, 16.0, 30.0)

    operator fun invoke(operation: String, payload: JSONObject): JSONObject {
        if (operation == "recoveryLifecycle") {
            return when (val op = payload.getString("op")) {
                "scheduleRetry" -> scheduleRetry(payload)
                "beginRetry" -> beginRetry(payload)
                "classifyHealth" -> classifyHealth(payload)
                "transition" -> transition(payload)
                else -> throw IllegalArgumentException("Unknown recoveryLifecycle op: $op")
            }
        }
        require(operation == "recoveryDecision") { "Unexpected operation: $operation" }
        return when (val op = payload.getString("op")) {
            "round" -> round(payload)
            "observe" -> observe(payload)
            "recoveryOrder" -> recoveryOrder(payload)
            "recoveryCandidates" -> recoveryCandidates(payload)
            "choose" -> choose(payload)
            "tcp443" -> tcp443(payload)
            "planEditor" -> planEditor(payload)
            else -> throw IllegalArgumentException("Unknown recoveryDecision op: $op")
        }
    }

    private fun doubleMap(obj: JSONObject): Map<String, Double> {
        val out = LinkedHashMap<String, Double>()
        obj.keys().forEach { key -> out[key] = obj.getDouble(key) }
        return out
    }

    private fun round(req: JSONObject): JSONObject {
        val nodes = req.strings("nodes")
        val current = if (req.isNull("current")) null else req.optString("current").takeIf(String::isNotEmpty)
        val now = req.getDouble("now")
        val cooldown = doubleMap(req.getJSONObject("cooldown"))
        val invalid = req.strings("invalid").toSet()
        val rotation = req.getInt("rotation")
        val resumeAt = if (req.isNull("resumeAt")) null else req.optString("resumeAt").takeIf(String::isNotEmpty)
        val eligible = nodes.filter { it !in invalid && (cooldown[it] ?: 0.0) <= now }
        val rest = eligible.filter { it != current }
        val resume = resumeAt?.let(rest::indexOf) ?: -1
        val offset = if (rest.isEmpty()) 0 else if (resume >= 0) resume else rotation % rest.size
        val hasCurrent = current != null && current in eligible
        val selected = ((if (hasCurrent) listOf(current) else emptyList()) + rest.drop(offset) + rest.take(offset)).take(10)
        val nextRotation = if (rest.isEmpty()) rotation else (offset + selected.size - (if (hasCurrent) 1 else 0)) % rest.size
        return obj(
            "schemaVersion" to 1,
            "selected" to JSONArray(selected),
            "nextRotation" to nextRotation,
            "nextResumeAt" to JSONObject.NULL,
        )
    }

    private fun observe(req: JSONObject): JSONObject {
        val nodeId = req.getString("nodeId")
        val passed = req.getBoolean("passed")
        val russianEntry = req.getBoolean("russianEntry")
        var whitelist = req.getBoolean("whitelist")
        val failures = req.strings("foreignFailures").toMutableSet()
        if (!russianEntry) {
            if (passed) {
                whitelist = false
                failures.clear()
            } else {
                failures.add(nodeId)
            }
        } else if (passed && failures.size >= 2) {
            whitelist = true
        }
        return obj(
            "schemaVersion" to 1,
            "whitelist" to whitelist,
            "foreignFailures" to JSONArray(failures.sorted()),
        )
    }

    private fun recoveryOrder(req: JSONObject): JSONObject {
        val order = req.strings("order")
        val current = req.getString("current")
        val whitelist = req.getBoolean("whitelist")
        val tcp443 = req.strings("tcp443").toSet()
        val russianEntry = req.strings("russianEntry").toSet()
        fun rank(id: String) = (if (whitelist && id !in russianEntry) 2 else 0) + (if (current !in tcp443 && id !in tcp443) 1 else 0)
        val ordered = (0..3).flatMap { bucket -> order.filter { rank(it) == bucket } }
        return obj("schemaVersion" to 1, "ordered" to JSONArray(ordered))
    }

    private fun recoveryCandidates(req: JSONObject): JSONObject {
        if (req.getString("policy") == "fixed") {
            return obj("schemaVersion" to 1, "candidates" to JSONArray())
        }
        val order = req.strings("order")
        val current = req.getString("current")
        val now = req.getDouble("now")
        val cooldown = doubleMap(req.getJSONObject("cooldown"))
        val invalid = req.strings("invalid").toSet()
        val candidates = order.filter { it != current && it !in invalid && (cooldown[it] ?: 0.0) <= now }.take(10)
        return obj("schemaVersion" to 1, "candidates" to JSONArray(candidates))
    }

    private fun choose(req: JSONObject): JSONObject {
        val policy = req.getString("policy")
        val order = req.strings("order")
        val current = if (req.isNull("current")) null else req.optString("current").takeIf(String::isNotEmpty)
        val scores = doubleMap(req.getJSONObject("scores"))
        val healthy = req.getBoolean("healthy")
        val now = req.getDouble("now")
        val lastSwitch = if (req.isNull("lastSwitch") || !req.has("lastSwitch")) null else req.getDouble("lastSwitch")
        val requireHealthyCurrentScore = req.optBoolean("requireHealthyCurrentScore", false)
        val excludeUnhealthyCurrent = req.optBoolean("excludeUnhealthyCurrent", false)
        fun validScore(id: String): Double? = scores[id]?.takeIf { it.isFinite() && it >= 0.0 }
        val eligible = order.filter { validScore(it) != null && (!excludeUnhealthyCurrent || healthy || it != current) }
        fun reply(chosen: String?, reason: String) = obj("schemaVersion" to 1, "chosen" to (chosen ?: JSONObject.NULL), "reason" to reason)
        if (policy == "fixed") {
            return if (current != null && current in eligible) reply(current, "fixed") else reply(null, "none")
        }
        if (policy == "orderedFallback") {
            if (healthy && current != null && (!requireHealthyCurrentScore || current in eligible)) {
                return reply(current, "orderedKeepHealthy")
            }
            return eligible.firstOrNull()?.let { reply(it, "orderedFallback") } ?: reply(null, "none")
        }
        var best: String? = null
        var bestScore = Double.POSITIVE_INFINITY
        for (id in eligible) {
            val score = scores.getValue(id)
            if (best == null || score < bestScore || (score == bestScore && id == current && best != current)) {
                best = id
                bestScore = score
            }
        }
        if (best == null) return reply(null, "none")
        if (healthy && current != null && best != current) {
            val old = validScore(current)
            if (old == null) {
                return if (current in order) reply(current, "lowestLatencyKeepMissingBaseline") else reply(best, "lowestLatencySwitch")
            }
            if (lastSwitch != null && now - lastSwitch < 60.0) {
                return reply(current, "lowestLatencyKeepCooldown")
            }
            val improvement = old - bestScore
            if (improvement < 20.0 || improvement < old * 0.2) {
                return reply(current, "lowestLatencyKeepThreshold")
            }
        }
        return reply(best, "lowestLatencySwitch")
    }

    private fun tcp443(req: JSONObject): JSONObject {
        val root = req.getJSONObject("config")
        val outbound = if (root.has("outbounds")) {
            root.optJSONArray("outbounds")?.optJSONObject(0)
        } else {
            root
        } ?: return obj("schemaVersion" to 1, "tcp443" to false)
        val proto = outbound.opt("protocol") as? String ?: return obj("schemaVersion" to 1, "tcp443" to false)
        if (proto.isEmpty() || proto in setOf("hysteria", "tuic", "shadowquic", "wireguard", "amneziawg")) {
            return obj("schemaVersion" to 1, "tcp443" to false)
        }
        val stream = outbound.optJSONObject("streamSettings") ?: JSONObject()
        if (stream.optString("network") in setOf("kcp", "mkcp", "quic", "hysteria")) {
            return obj("schemaVersion" to 1, "tcp443" to false)
        }
        val alpn = stream.optJSONObject("tlsSettings")?.optJSONArray("alpn")
        if (alpn != null && alpn.length() == 1 && alpn.optString(0) == "h3") {
            return obj("schemaVersion" to 1, "tcp443" to false)
        }
        val settings = outbound.optJSONObject("settings") ?: return obj("schemaVersion" to 1, "tcp443" to false)
        val servers = settings.optJSONArray("vnext") ?: settings.optJSONArray("servers")
        val port = if (servers != null) servers.optJSONObject(0)?.opt("port") else settings.opt("port")
        val ok = port?.toString() == "443"
        return obj("schemaVersion" to 1, "tcp443" to ok)
    }

    private fun hostOf(url: String): String? = runCatching {
        URI(url).host?.lowercase()?.trimEnd('.')?.takeIf(String::isNotEmpty)
    }.getOrNull()

    private fun sameProbe(a: JSONObject, url: String, status: Int, body: String): Boolean =
        a.string("url") == url && a.optInt("expectedStatus", -1) == status && a.string("expectedBody") == body

    private fun areAutomatic(saved: List<JSONObject>): Boolean {
        if (saved.isEmpty()) return true
        if (saved.size > 2) return false
        return sameProbe(saved[0], DEFAULT_PRIMARY_URL, 204, "") &&
            (saved.size == 1 || sameProbe(saved[1], DEFAULT_SECONDARY_URL, 204, ""))
    }

    private fun validTargets(targets: List<JSONObject>): Boolean {
        if (targets.size > 2) return false
        val ids = HashSet<String>()
        val hosts = HashSet<String>()
        for (t in targets) {
            val id = t.string("id")
            val url = t.string("url")
            val status = t.optInt("expectedStatus", -1)
            val body = t.string("expectedBody")
            if (!Regex("^[A-Za-z0-9._-]{1,64}$").matches(id) || !ids.add(id)) return false
            if (url.toByteArray().size > 4096 || body.toByteArray().size > 4096) return false
            if (status !in 200..299 || url.any { it.code <= 32 || it.code == 127 }) return false
            val uri = runCatching { URI(url) }.getOrNull() ?: return false
            if (uri.scheme?.lowercase() !in setOf("http", "https")) return false
            if (uri.userInfo != null || uri.fragment != null) return false
            if (uri.port != -1 && uri.port !in 1..65535) return false
            val host = hostOf(url) ?: return false
            if (!hosts.add(host)) return false
        }
        return true
    }

    private fun planEditor(req: JSONObject): JSONObject {
        val defP1Id = req.getString("defaultPrimaryId")
        val defP2Id = req.getString("defaultSecondaryId")
        val saved = req.getJSONObject("saved")
        val enabled = req.getBoolean("enabled")
        val planEdited = req.getBoolean("planEdited")
        val fastest = req.getBoolean("fastest")
        val ownAddress = req.getBoolean("ownAddress")
        val draftNodes = req.strings("draftNodes")
        val selectedId = if (req.isNull("selectedId")) null else req.optString("selectedId").takeIf(String::isNotEmpty)
        val available = req.strings("availableIds").toSet()
        val typedTarget = if (req.isNull("typedTarget")) null else req.optJSONObject("typedTarget")
        val savedTargets = req.objects("savedTargets")
        val preserveTargetIds = req.optBoolean("preserveTargetIds", false)
        val fallbackPrimaryId = if (req.isNull("fallbackPrimaryId")) null else req.optString("fallbackPrimaryId").takeIf(String::isNotEmpty)
        val keepUnavailable = req.optBoolean("keepUnavailableSavedNodes", false)

        val targetsAuto = areAutomatic(savedTargets)
        val seenBackups = HashSet<String>().apply { selectedId?.let(::add) }
        val backups = draftNodes.filter { it in available && seenBackups.add(it) }
        val hasBackups = backups.isNotEmpty()
        fun mk(id: String, url: String, status: Int, body: String) =
            obj("id" to id, "url" to url, "expectedStatus" to status, "expectedBody" to body)
        val defP1 = mk(defP1Id, DEFAULT_PRIMARY_URL, 204, "")
        val defP2 = mk(defP2Id, DEFAULT_SECONDARY_URL, 204, "")

        val resolvedTargets: List<JSONObject>
        var secondHost: String? = null
        var secondAuto = false
        if (!ownAddress) {
            resolvedTargets = if (hasBackups) listOf(defP1, defP2) else listOf(defP1)
        } else {
            val rawPrimary = typedTarget ?: defP1
            val primaryHost = hostOf(rawPrimary.string("url"))
            val keptCandidate = if (!targetsAuto && savedTargets.size >= 2) savedTargets[1] else null
            val keptHost = keptCandidate?.let { hostOf(it.string("url")) }
            val second: JSONObject? = when {
                keptCandidate != null && keptHost != null && keptHost != primaryHost -> {
                    secondHost = keptHost
                    secondAuto = false
                    mk(
                        if (preserveTargetIds) keptCandidate.string("id") else defP2Id,
                        keptCandidate.string("url"),
                        keptCandidate.getInt("expectedStatus"),
                        keptCandidate.string("expectedBody"),
                    )
                }
                hasBackups -> {
                    val usesGstatic = primaryHost == "cp.cloudflare.com"
                    val base = if (usesGstatic) defP1 else defP2
                    secondHost = if (usesGstatic) "www.gstatic.com" else "cp.cloudflare.com"
                    secondAuto = true
                    mk(
                        if (preserveTargetIds) base.string("id") else defP2Id,
                        base.string("url"),
                        base.getInt("expectedStatus"),
                        base.string("expectedBody"),
                    )
                }
                else -> null
            }
            val rawId = rawPrimary.string("id")
            val primaryId = if (preserveTargetIds) {
                rawId.takeIf { it.isNotEmpty() && it != second?.string("id") } ?: (fallbackPrimaryId ?: defP1Id)
            } else {
                defP1Id
            }
            resolvedTargets = listOfNotNull(
                mk(primaryId, rawPrimary.string("url"), rawPrimary.getInt("expectedStatus"), rawPrimary.string("expectedBody")),
                second,
            )
        }

        val preserve = !enabled && !planEdited
        val nodeIds: List<String>
        val policy: String
        val targets: List<JSONObject>
        if (preserve) {
            nodeIds = if (keepUnavailable) {
                saved.strings("nodeIds")
            } else {
                val seen = HashSet<String>()
                saved.strings("nodeIds").filter { it in available && seen.add(it) }
            }
            policy = saved.getString("policy")
            targets = saved.objects("targets")
        } else {
            nodeIds = listOfNotNull(selectedId) + backups
            policy = when {
                !hasBackups -> "fixed"
                fastest -> "lowestLatency"
                else -> "orderedFallback"
            }
            targets = if (!enabled && ((ownAddress && typedTarget == null) || !validTargets(resolvedTargets))) {
                saved.objects("targets")
            } else {
                resolvedTargets
            }
        }
        return obj(
            "schemaVersion" to 1,
            "targetsAreAutomatic" to targetsAuto,
            "backups" to JSONArray(backups),
            "nodeIds" to JSONArray(nodeIds),
            "policy" to policy,
            "targets" to JSONArray(targets),
            "secondHost" to (secondHost ?: JSONObject.NULL),
            "secondAutomatic" to secondAuto,
        )
    }

    private fun copyState(req: JSONObject): JSONObject {
        val raw = req.getJSONObject("state")
        return obj(
            "epoch" to raw.getLong("epoch"),
            "intent" to raw.getBoolean("intent"),
            "online" to raw.getBoolean("online"),
            "sleeping" to raw.getBoolean("sleeping"),
            "attempts" to raw.getInt("attempts"),
            "failures" to raw.getInt("failures"),
            "exhausted" to raw.getBoolean("exhausted"),
            "exhaustions" to raw.getInt("exhaustions"),
            "interrupted" to raw.getBoolean("interrupted"),
            "episodeStarted" to if (raw.isNull("episodeStarted")) JSONObject.NULL else raw.getDouble("episodeStarted"),
            "retryAt" to if (raw.isNull("retryAt")) JSONObject.NULL else raw.getDouble("retryAt"),
            "healthAt" to if (raw.isNull("healthAt")) JSONObject.NULL else raw.getDouble("healthAt"),
            "status" to raw.getString("status"),
        )
    }

    private fun optDouble(o: JSONObject, key: String): Double? = if (o.isNull(key)) null else o.getDouble(key)
    private fun clampJitter(jitter: Double): Double = jitter.coerceIn(-1.0, 1.0)
    private fun clearEpisode(state: JSONObject) {
        state.put("attempts", 0).put("failures", 0).put("exhausted", false)
            .put("exhaustions", 0).put("interrupted", false)
            .put("episodeStarted", JSONObject.NULL).put("retryAt", JSONObject.NULL)
    }

    private fun scheduleRetry(req: JSONObject): JSONObject {
        val state = copyState(req)
        val now = req.getDouble("now")
        val jitter = req.getDouble("jitter")
        val mode = req.getString("exhaustionMode")
        val applyJitter = req.getBoolean("applyJitter")
        val allowOffline = req.getBoolean("allowOffline")
        if (!state.getBoolean("intent") || !(state.getBoolean("online") || allowOffline) || state.getBoolean("sleeping") ||
            (mode == "stopAtExhaustion" && state.getBoolean("exhausted"))
        ) {
            return obj("schemaVersion" to 1, "state" to state, "scheduled" to false, "retryAt" to JSONObject.NULL)
        }
        optDouble(state, "retryAt")?.let { existing ->
            return obj("schemaVersion" to 1, "state" to state, "scheduled" to false, "retryAt" to existing)
        }
        val started = optDouble(state, "episodeStarted") ?: now.also { state.put("episodeStarted", it) }
        val attempts = state.getInt("attempts")
        val withinBudget = attempts < RETRY_DELAYS.size
        val shortDelay = if (withinBudget) {
            val base = RETRY_DELAYS[attempts]
            if (applyJitter) minOf(30.0, base * (1.0 + clampJitter(jitter) * 0.2)) else base
        } else 60.0
        val windowExceeded = now - started >= 120.0 || now + shortDelay >= started + 120.0
        val budgetExhausted = state.getBoolean("exhausted") || !withinBudget || windowExceeded
        if (mode == "continueSelected") {
            val delay = if (budgetExhausted) 60.0 else shortDelay
            if (budgetExhausted) state.put("exhausted", true).put("status", "exhausted")
            val due = now + delay
            state.put("retryAt", due).put("healthAt", JSONObject.NULL).put("interrupted", true)
            return obj("schemaVersion" to 1, "state" to state, "scheduled" to true, "retryAt" to due)
        }
        if (budgetExhausted) {
            state.put("exhausted", true).put("retryAt", JSONObject.NULL).put("healthAt", JSONObject.NULL).put("status", "exhausted")
            return obj("schemaVersion" to 1, "state" to state, "scheduled" to false, "retryAt" to JSONObject.NULL)
        }
        val due = now + shortDelay
        state.put("retryAt", due).put("healthAt", JSONObject.NULL).put("interrupted", true).put("status", "retrying")
        return obj("schemaVersion" to 1, "state" to state, "scheduled" to true, "retryAt" to due)
    }

    private fun beginRetry(req: JSONObject): JSONObject {
        val state = copyState(req)
        val now = req.getDouble("now")
        val mode = req.getString("exhaustionMode")
        val allowOffline = req.getBoolean("allowOffline")
        fun reply(proceed: Boolean) = obj(
            "schemaVersion" to 1,
            "state" to state,
            "proceed" to proceed,
            "backupBudgetAvailable" to !state.getBoolean("exhausted"),
        )
        if (!state.getBoolean("intent") || !(state.getBoolean("online") || allowOffline) || state.getBoolean("sleeping") ||
            (mode == "stopAtExhaustion" && state.getBoolean("exhausted"))
        ) return reply(false)
        val due = optDouble(state, "retryAt")
        if (due == null || now < due) return reply(false)
        state.put("retryAt", JSONObject.NULL)
        val attempts = state.getInt("attempts")
        val started = optDouble(state, "episodeStarted")
        val budgetExpired = attempts >= RETRY_DELAYS.size || (started != null && now >= started + 120.0)
        if (budgetExpired) {
            state.put("exhausted", true).put("status", "exhausted")
                .put("retryAt", JSONObject.NULL).put("healthAt", JSONObject.NULL)
            if (mode == "stopAtExhaustion") return reply(false)
        }
        state.put("attempts", attempts + 1).put("interrupted", true)
        return reply(true)
    }

    private fun classifyHealth(req: JSONObject): JSONObject {
        val state = copyState(req)
        val kind = req.getString("failureKind")
        val now = req.getDouble("now")
        val interval = req.getDouble("healthInterval")
        val jitter = req.getDouble("jitter")
        val threshold = req.getInt("failureThreshold")
        val factor = 1.0 + clampJitter(jitter) * 0.1
        val awakeOnline = state.getBoolean("online") && !state.getBoolean("sleeping")
        var trigger = false
        when (kind) {
            "none" -> {
                clearEpisode(state)
                state.put("status", "healthy")
                state.put("healthAt", if (awakeOnline) now + interval * factor else JSONObject.NULL)
            }
            "endpointFailure", "stall" -> if (awakeOnline) {
                val next = state.getInt("failures") + 1
                state.put("failures", next).put("status", "healthFailure")
                if (interval > 0.0) state.put("healthAt", now + interval * factor)
                trigger = next >= threshold
            }
            "otherFailure" -> if (awakeOnline) state.put("failures", 0)
        }
        return obj("schemaVersion" to 1, "state" to state, "triggerRecovery" to trigger)
    }

    private fun transition(req: JSONObject): JSONObject {
        val state = copyState(req)
        val event = req.getString("event")
        val completionEpoch = if (req.isNull("completionEpoch") || !req.has("completionEpoch")) null else req.getLong("completionEpoch")
        val now = req.getDouble("now")
        val canSwitch = req.getInt("switchCountInEvent") == 0
        val initial = req.optBoolean("initial", false)
        val clearRetry = req.optBoolean("clearRetry", false)
        val preservePendingRetry = req.optBoolean("preservePendingRetry", false)
        var accepted = true
        var allowSwitch = false
        when (event) {
            "manualStop" -> {
                state.put("intent", false).put("epoch", state.getLong("epoch") + 1L)
                clearEpisode(state)
                state.put("healthAt", JSONObject.NULL).put("status", "stopped")
            }
            "manualConnect" -> {
                state.put("intent", true).put("epoch", state.getLong("epoch") + 1L)
                clearEpisode(state)
                state.put("healthAt", now)
            }
            "staleCompletion" -> {
                accepted = state.getBoolean("intent") && completionEpoch == state.getLong("epoch")
                allowSwitch = accepted && canSwitch
            }
            "offline" -> {
                state.put("online", false).put("epoch", state.getLong("epoch") + 1L)
                    .put("failures", 0).put("healthAt", JSONObject.NULL)
                if (!preservePendingRetry) state.put("retryAt", JSONObject.NULL)
            }
            "online" -> {
                state.put("online", true).put("epoch", state.getLong("epoch") + 1L).put("failures", 0)
                if (!initial) clearEpisode(state)
                state.put("healthAt", if (!state.getBoolean("exhausted") && !state.getBoolean("sleeping")) now else JSONObject.NULL)
                allowSwitch = state.getBoolean("intent") && !state.getBoolean("sleeping") && canSwitch
            }
            "networkChange" -> {
                state.put("epoch", state.getLong("epoch") + 1L).put("failures", 0)
                if (!state.getBoolean("online") || state.getBoolean("exhausted")) {
                    state.put("healthAt", JSONObject.NULL)
                } else {
                    if (clearRetry) {
                        state.put("retryAt", JSONObject.NULL)
                        if (state.getInt("attempts") == 0) clearEpisode(state)
                    } else if (state.getInt("attempts") == 0 && !state.getBoolean("interrupted")) {
                        clearEpisode(state)
                    }
                    state.put("healthAt", if (!state.getBoolean("sleeping")) now else JSONObject.NULL)
                }
                allowSwitch = state.getBoolean("intent") && state.getBoolean("online") && !state.getBoolean("sleeping") && canSwitch
            }
            "sleep" -> {
                state.put("sleeping", true).put("epoch", state.getLong("epoch") + 1L)
                    .put("failures", 0).put("healthAt", JSONObject.NULL)
                if (!preservePendingRetry) state.put("retryAt", JSONObject.NULL)
            }
            "wake" -> {
                state.put("sleeping", false).put("epoch", state.getLong("epoch") + 1L)
                    .put("failures", 0).put("healthAt", JSONObject.NULL)
                if (!state.getBoolean("exhausted")) {
                    if (state.getInt("attempts") == 0 &&
                        (!state.getBoolean("interrupted") || !preservePendingRetry)
                    ) {
                        clearEpisode(state)
                        state.put("healthAt", now)
                    } else if (optDouble(state, "retryAt") == null) {
                        state.put("healthAt", now)
                    }
                }
                allowSwitch = state.getBoolean("intent") && state.getBoolean("online") && canSwitch
            }
            "coreSwitch" -> {
                state.put("epoch", state.getLong("epoch") + 1L)
                clearEpisode(state)
                state.put("healthAt", if (state.getBoolean("online") && !state.getBoolean("sleeping")) now else JSONObject.NULL)
                allowSwitch = state.getBoolean("intent") && state.getBoolean("online") && !state.getBoolean("sleeping") && canSwitch
            }
            "expireEpisode" -> {
                state.put("exhausted", true).put("retryAt", JSONObject.NULL)
                    .put("healthAt", JSONObject.NULL).put("status", "exhausted")
            }
            else -> throw IllegalArgumentException("Unknown lifecycle event: $event")
        }
        return obj("schemaVersion" to 1, "state" to state, "accepted" to accepted, "allowSwitch" to allowSwitch)
    }
}

class RecoveryDecisionsTest {
    private fun fixtureFile(): File {
        var dir = File(".").canonicalFile
        repeat(5) {
            val candidate = File(dir, "native/elarni-domain/tests/fixtures/recovery_decisions.json")
            if (candidate.isFile) return candidate
            dir = dir.parentFile ?: return@repeat
        }
        throw IllegalStateException("Could not locate native/elarni-domain/tests/fixtures/recovery_decisions.json")
    }

    private fun canonicalNumber(value: Any?): Any? = when (value) {
        is JSONObject -> JSONObject().apply {
            value.keys().asSequence().sorted().forEach { k -> put(k, canonicalNumber(value.get(k))) }
        }
        is JSONArray -> JSONArray().apply {
            for (i in 0 until value.length()) put(canonicalNumber(value.get(i)))
        }
        is Int -> value.toDouble()
        is Long -> value.toDouble()
        else -> value
    }

    private fun canonicalKey(op: String, payload: JSONObject): String =
        op + ":" + Catalog.canonical(canonicalNumber(payload) as JSONObject)

    private fun loadFixture(): Pair<List<JSONObject>, Map<String, JSONObject>> {
        val root = JSONObject(fixtureFile().readText())
        assertEquals(1, root.getInt("schemaVersion"))
        val cases = root.objects("cases")
        assertTrue("Expected at least 60 golden cases", cases.size >= 60)
        val byKey = HashMap<String, JSONObject>()
        for (case in cases) {
            val key = canonicalKey(case.getString("operation"), case.getJSONObject("payload"))
            assertFalse("Duplicate fixture key: ${case.getString("name")}", byKey.containsKey(key))
            byKey[key] = case.getJSONObject("response")
        }
        return cases to byKey
    }

    @Test fun allGoldenFixtureCasesReplayWithoutJniAndPinTestStandIn() {
        val (cases, byKey) = loadFixture()
        val exactFixture: (String, JSONObject) -> JSONObject = { op, payload ->
            byKey[canonicalKey(op, payload)]
                ?: throw AssertionError("Unexpected recoveryDecision request: $op $payload")
        }
        val opCounts = HashMap<String, Int>()
        var chooseReplayed = 0

        for (case in cases) {
            val name = case.getString("name")
            val payload = case.getJSONObject("payload")
            val expected = case.getJSONObject("response")
            val op = payload.getString("op")
            opCounts[op] = (opCounts[op] ?: 0) + 1

            // 1. Exact replay via Automation.recoveryDecision (enforcing schemaVersion == 1).
            val replayed = Automation.recoveryDecision(payload, exactFixture)
            assertEquals(name, Catalog.canonical(expected), Catalog.canonical(replayed))

            // 2. Pure-JVM stand-in must match Rust golden output 100%.
            val standIn = RecoveryTestDomain("recoveryDecision", payload)
            assertEquals("stand-in drift on $name", Catalog.canonical(expected), Catalog.canonical(standIn))

            // 3. Verify Automation public methods wire payloads & decode replies cleanly.
            when (op) {
                "tcp443" -> assertEquals(
                    name,
                    expected.getBoolean("tcp443"),
                    Automation.tcp443(payload.getJSONObject("config"), exactFixture),
                )
                "recoveryOrder" -> {
                    val automation = Automation(JSONObject(), exactFixture).apply {
                        whitelist = payload.getBoolean("whitelist")
                    }
                    assertEquals(
                        name,
                        expected.strings("ordered"),
                        automation.recoveryOrder(
                            payload.strings("order"),
                            payload.getString("current"),
                            payload.strings("tcp443").toSet(),
                            payload.strings("russianEntry").toSet(),
                        ),
                    )
                }
                "observe" -> if (payload.strings("foreignFailures").isEmpty()) {
                    val automation = Automation(JSONObject(), exactFixture).apply {
                        whitelist = payload.getBoolean("whitelist")
                    }
                    automation.observe(
                        payload.getString("nodeId"),
                        payload.getBoolean("passed"),
                        payload.getBoolean("russianEntry"),
                    )
                    assertEquals(name, expected.getBoolean("whitelist"), automation.whitelist)
                }
                "choose" -> if (payload.optBoolean("requireHealthyCurrentScore") &&
                    payload.optBoolean("excludeUnhealthyCurrent") &&
                    !payload.isNull("current") &&
                    payload.has("lastSwitch")
                ) {
                    chooseReplayed++
                    val automation = Automation(JSONObject(), exactFixture).apply {
                        lastSwitch = payload.getDouble("lastSwitch")
                    }
                    val scores = HashMap<String, Double>()
                    val rawScores = payload.getJSONObject("scores")
                    rawScores.keys().forEach { k -> scores[k] = rawScores.getDouble(k) }
                    val expectedChosen = if (expected.isNull("chosen")) null else expected.getString("chosen")
                    assertEquals(
                        name,
                        expectedChosen,
                        automation.choose(
                            payload.getString("policy"),
                            payload.strings("order"),
                            payload.getString("current"),
                            scores,
                            payload.getBoolean("healthy"),
                            payload.getDouble("now"),
                        ),
                    )
                }
            }
        }

        for (op in listOf("round", "observe", "recoveryOrder", "recoveryCandidates", "choose", "tcp443", "planEditor")) {
            assertTrue("Expected >= 3 cases for $op", (opCounts[op] ?: 0) >= 3)
        }
        assertTrue("Expected at least one Android Automation.choose replay case", chooseReplayed > 0)
    }

    @Test fun hostDecoderRejectsUnsupportedSchemaVersion() {
        for (bad in listOf(
            obj("schemaVersion" to 2, "tcp443" to true),
            obj("schemaVersion" to 0, "tcp443" to true),
            obj("schemaVersion" to 1.5, "tcp443" to true),
            obj("schemaVersion" to "1", "tcp443" to true),
            obj("schemaVersion" to true, "tcp443" to true),
            obj("tcp443" to true),
        )) {
            val error = runCatching { Automation.tcp443(JSONObject()) { _, _ -> bad } }.exceptionOrNull()
            assertEquals("invalid_automation", (error as? AppFailure)?.code)
        }
    }

    @Test fun addressPreferenceSelectionMatchesAppleEndpointAddressesParity() {
        val v4a = InetAddress.getByName("192.0.2.1")
        val v4b = InetAddress.getByName("192.0.2.2")
        val v6a = InetAddress.getByName("2001:db8::1")
        val mixed = listOf(v6a, v4a, v4b)
        val v6Only = listOf(v6a)
        val v4Only = listOf(v4a)

        assertEquals(listOf(v4a, v4b), Engine.select(mixed, "ipv4", "AsIs"))
        assertEquals(listOf(v6a), Engine.select(mixed, "ipv6", "ForceIPv4"))
        assertEquals(listOf(v4a, v4b), Engine.select(mixed, "automatic", "ForceIPv4"))
        assertEquals(emptyList<InetAddress>(), Engine.select(v6Only, "automatic", "ForceIPv4"))
        assertEquals(listOf(v6a), Engine.select(mixed, "automatic", "ForceIPv6"))
        assertEquals(emptyList<InetAddress>(), Engine.select(v4Only, "automatic", "ForceIPv6"))
        assertEquals(listOf(v4a, v4b), Engine.select(mixed, "automatic", "UseIPv4"))
        assertEquals(listOf(v6a), Engine.select(v6Only, "automatic", "UseIPv4"))
        assertEquals(listOf(v6a), Engine.select(mixed, "automatic", "UseIPv6"))
        assertEquals(listOf(v4a), Engine.select(v4Only, "automatic", "UseIPv6"))
        assertEquals(listOf(v4a, v4b, v6a), Engine.select(mixed, "automatic", "UseIPv4v6"))
        assertEquals(listOf(v6a, v4a, v4b), Engine.select(mixed, "automatic", "UseIPv6v4"))
        assertEquals(mixed, Engine.select(mixed, "automatic", "AsIs"))
    }
}
