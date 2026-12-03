package com.elarni

private const val PROBE_GAP_MS = 500L

internal class ProbeStarts {
    private val starts = mutableMapOf<String, Long>()

    fun delay(keys: Set<String>, now: Long): Long =
        keys.maxOfOrNull { key -> (starts[key]?.plus(PROBE_GAP_MS)?.minus(now) ?: 0L).coerceAtLeast(0L) } ?: 0L

    fun started(keys: Set<String>, now: Long) {
        starts.entries.removeAll { now - it.value >= PROBE_GAP_MS }
        keys.forEach { starts[it] = now }
    }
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
