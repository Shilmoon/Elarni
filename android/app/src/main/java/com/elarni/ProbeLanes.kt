package com.elarni

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import org.json.JSONArray
import org.json.JSONObject

private const val PROBE_GAP_MS = 500L

/** Probe scheduler admission/cancellation errors that MUST NEVER count as proxy failure evidence (Plan §2.3). */
internal val PROBE_NON_FAILURE_CODES = setOf(
    "probe_queue_timeout",
    "probe_rate_limited",
    "probe_busy",
    "probe_budget_exhausted",
    "probe_cancelled",
    "probe_network_changed",
    "probe_scheduler_closed",
    "queue_timeout",
    "busy",
    "budget_exhausted",
)

internal fun isProbeNonFailure(code: String): Boolean = code in PROBE_NON_FAILURE_CODES

/** Expiring internal-only reservation issued by Go's shared `ProbeScheduler` (`reserveProbeStart`). */
internal data class ProbePermit(
    val permitId: String,
    val session: String,
    val expiresAtMs: Long,
    val ttlMs: Long,
)

/**
 * Coordinates external Android probe starts with the running core's shared `ProbeScheduler` using
 * internal-only expiring permits (`reserveProbeStart` / `releaseProbeStart`). Permits are always
 * released in `finally` so cancellations or failures never leak concurrency slots.
 */
internal class ProbePermitCoordinator(
    private val sessionProvider: () -> String = { runCatching { Native.activeCoreSessionId() }.getOrDefault("") },
    private val reserveCall: (JSONObject) -> JSONObject = Native::reserveProbeStart,
    private val releaseCall: (JSONObject) -> JSONObject = Native::releaseProbeStart,
) {
    fun <T> withPermit(
        outboundTag: String? = null,
        groupSlot: Int? = null,
        memberSlot: Int? = null,
        keys: Set<String> = emptySet(),
        priority: String = "normal",
        ttlMs: Long = 10_000L,
        maxQueueWaitMs: Long = 2_000L,
        block: (ProbePermit?) -> T,
    ): T {
        val session = sessionProvider()
        if (session.isEmpty()) return block(null)
        val target = when {
            groupSlot != null && memberSlot != null -> obj("group" to groupSlot, "member" to memberSlot)
            !outboundTag.isNullOrEmpty() -> obj("outboundTag" to outboundTag)
            else -> return block(null)
        }
        val req = obj(
            "session" to session,
            "target" to target,
            "priority" to priority,
            "ttlMs" to ttlMs.coerceIn(1_000L, 60_000L),
            "maxQueueWaitMs" to maxQueueWaitMs.coerceIn(0L, 30_000L),
        ).apply {
            val cleaned = keys.filter(String::isNotBlank)
            if (cleaned.isNotEmpty()) put("keys", JSONArray(cleaned))
        }
        val reply = reserveCall(req)
        val permit = ProbePermit(
            permitId = reply.getString("permitId"),
            session = reply.string("session", session),
            expiresAtMs = reply.optLong("expiresAtMs", 0L),
            ttlMs = reply.optLong("ttlMs", ttlMs),
        )
        return try {
            block(permit)
        } finally {
            runCatching {
                releaseCall(obj("session" to permit.session, "permitId" to permit.permitId))
            }
        }
    }
}

internal class ProbeStarts {
    private val starts = mutableMapOf<String, Long>()

    fun delay(keys: Set<String>, now: Long): Long =
        keys.maxOfOrNull { key -> (starts[key]?.plus(PROBE_GAP_MS)?.minus(now) ?: 0L).coerceAtLeast(0L) } ?: 0L

    fun started(keys: Set<String>, now: Long) {
        starts.entries.removeAll { now - it.value >= PROBE_GAP_MS }
        keys.forEach { starts[it] = now }
    }
}

internal data class ProbeAttempt<T>(val value: T?, val cut: Boolean, val refused: Boolean = false)

/**
 * Runs [probe] across [targets] until one yields a non-null result, spacing starts on [keys] via [starts].
 * With [deadline] (in [clock] seconds), a target whose [budget] seconds do not fit after spacing (or whose [probe]
 * throws `AppFailure("deadline")` after preparation) stops the attempt with `cut = true` rather than failing.
 * A probe that refuses the server (`AppFailure("unsupported_ping_method")`, [Engine.probeable]) stops it with
 * `refused = true`: no check of that server is possible, which is no failure.
 */
internal suspend fun <T> spacedProbeAttempt(
    targets: List<JSONObject>,
    keys: Set<String>,
    starts: ProbeStarts,
    nowMs: () -> Long,
    deadline: Double? = null,
    budget: Int = 5,
    clock: () -> Double = Automation::clock,
    wait: suspend (Long) -> Unit = { delay(it) },
    checkActive: () -> Unit = {},
    probe: (JSONObject) -> T,
): ProbeAttempt<T> {
    var cut = false
    for (target in targets) {
        checkActive()
        val gap = starts.delay(keys, nowMs())
        if (deadline != null && clock() + gap / 1000.0 + budget > deadline) {
            cut = true
            break
        }
        if (gap > 0) wait(gap)
        checkActive()
        if (deadline != null && clock() + budget > deadline) {
            cut = true
            break
        }
        starts.started(keys, nowMs())
        val value = try {
            probe(target)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: AppFailure) {
            if (failure.code == "deadline" || isProbeNonFailure(failure.code)) {
                cut = true
                break
            }
            if (failure.code == "unsupported_ping_method") return ProbeAttempt(null, cut = false, refused = true)
            null
        } catch (_: Throwable) {
            null
        }
        if (value != null) return ProbeAttempt(value, cut = false)
    }
    return ProbeAttempt(null, cut = cut)
}

internal class ProbeLanes(private val queue: MutableMap<String, Set<String>>, private val starts: ProbeStarts) {
    private val busy = mutableMapOf<String, Int>()

    fun next(now: Long): Pair<String, Set<String>>? {
        val entry = queue.entries.firstOrNull { canRun(it.value) && starts.delay(it.value, now) == 0L } ?: return null
        val id = entry.key
        val keys = queue.remove(id) ?: return null
        keys.forEach { busy[it] = busy.getOrDefault(it, 0) + 1 }
        starts.started(keys, now)
        return id to keys
    }

    fun nextDelay(now: Long): Long? = queue.values.asSequence().filter(::canRun).minOfOrNull { starts.delay(it, now) }

    fun finish(keys: Set<String>) {
        keys.forEach { busy[it] = busy.getValue(it) - 1 }
    }

    private fun canRun(keys: Set<String>): Boolean = keys.all { busy.getOrDefault(it, 0) < 2 }
}
