package com.elarni

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class ProbeLanesTest {
    @Test fun limitsSharedAddressWithDistinctSni() {
        val lanes = ProbeLanes(linkedMapOf(
            "first" to setOf("shared", "sni1"),
            "second" to setOf("shared", "sni2"),
            "third" to setOf("shared", "sni3"),
            "unrelated" to setOf("other"),
        ), ProbeStarts())
        val first = requireNotNull(lanes.next(0))
        assertEquals("first", first.first)
        assertEquals("unrelated", lanes.next(0)?.first)
        assertNull(lanes.next(499))
        assertEquals(1L, lanes.nextDelay(499))
        assertEquals("second", lanes.next(500)?.first)
        assertNull(lanes.next(1000))
        lanes.finish(first.second)
        assertEquals("third", lanes.next(1000)?.first)
    }

    @Test fun activeHealthCheckSpacesImmediatelyFollowingRoundProbe() = runBlocking {
        val starts = ProbeStarts()
        var nowMs = 1000L
        val waited = mutableListOf<Long>()
        val targets = listOf(JSONObject().put("id", "t1"))
        val health = spacedProbeAttempt(
            targets, setOf("selected.example"), starts,
            nowMs = { nowMs },
            wait = { gap -> waited += gap; nowMs += gap },
        ) { 10.0 }
        assertEquals(10.0, health.value)
        assertFalse(health.cut)
        // Health finished in 10 ms; the optimization round immediately probes the same selected server.
        nowMs += 10L
        val round = spacedProbeAttempt(
            targets, setOf("selected.example", "sni.example"), starts,
            nowMs = { nowMs },
            deadline = 100.0,
            clock = { nowMs / 1000.0 },
            wait = { gap -> waited += gap; nowMs += gap },
        ) { 12.0 }
        assertEquals(12.0, round.value)
        assertFalse(round.cut)
        assertEquals("Round probe must wait out the remaining 490 ms after the active health check", listOf(490L), waited)
    }

    @Test fun deadlineCutAfterPreparationPropagatesWithoutTryingNextTarget() = runBlocking {
        val starts = ProbeStarts()
        var nowMs = 1000L
        val tried = mutableListOf<String>()
        val targets = listOf(JSONObject().put("id", "t1"), JSONObject().put("id", "t2"))
        val attempt = spacedProbeAttempt(
            targets, setOf("slow-dns.example"), starts,
            nowMs = { nowMs },
            deadline = 10.0,
            budget = 5,
            clock = { nowMs / 1000.0 },
        ) { target ->
            tried += target.getString("id")
            // Preparation consumed the remaining budget before native dispatch.
            throw AppFailure("deadline")
        }
        assertNull(attempt.value)
        assertTrue("Post-prepare deadline cut must be reported as cut, not a probe failure", attempt.cut)
        assertEquals("No second target should start after a deadline cut", listOf("t1"), tried)
    }

    // A server no probe can attribute (an XDNS one, Engine.probeable) was counted as a failed candidate: a cooldown, and a
    // foreign failure toward Automation's whitelist mode. The refusal ends the attempt as refused, before the next target.
    @Test fun aRefusedProbeIsNoFailureAndTriesNoOtherTarget() = runBlocking {
        val tried = mutableListOf<String>()
        val targets = listOf(JSONObject().put("id", "t1"), JSONObject().put("id", "t2"))
        val attempt = spacedProbeAttempt(targets, setOf("xdns.example"), ProbeStarts(), nowMs = { 1000L }) { target ->
            tried += target.getString("id")
            throw AppFailure("unsupported_ping_method")
        }
        assertNull(attempt.value)
        assertTrue(attempt.refused)
        assertFalse(attempt.cut)
        assertEquals(listOf("t1"), tried)
        val failed = spacedProbeAttempt(targets, setOf("plain.example"), ProbeStarts(), nowMs = { 1000L }) { throw AppFailure("ping_failed") }
        assertNull(failed.value)
        assertFalse(failed.refused)
    }

    private fun loadFixture() = fixture("probe_schedule.json").also { assertEquals(1, it.getInt("schemaVersion")) }

    private fun JSONArray.strings(): List<String> = (0 until length()).map { getString(it) }

    @Test fun replaysSharedScheduleContractFixture() = runBlocking {
        val cases = loadFixture().getJSONArray("scheduleCases")
        var spacingCount = 0; var lanesCount = 0; var attemptCount = 0
        for (i in 0 until cases.length()) {
            val testCase = cases.getJSONObject(i); val name = testCase.getString("name")
            when (testCase.getString("kind")) {
                "spacing" -> {
                    spacingCount++; val starts = ProbeStarts(); val steps = testCase.getJSONArray("steps")
                    for (s in 0 until steps.length()) {
                        val step = steps.getJSONObject(s); val now = step.getLong("nowMs"); val keys = step.getJSONArray("keys").strings().toSet()
                        when (val op = step.getString("op")) {
                            "check" -> assertEquals("$name#$s", step.getLong("expectDelayMs"), starts.delay(keys, now))
                            "start" -> starts.started(keys, now)
                            else -> fail("Unexpected op $op in $name")
                        }
                    }
                }
                "lanes" -> {
                    lanesCount++; val starts = ProbeStarts(); val queue = linkedMapOf<String, Set<String>>()
                    val items = testCase.getJSONArray("items")
                    for (j in 0 until items.length()) items.getJSONObject(j).let { queue[it.getString("id")] = it.getJSONArray("keys").strings().toSet() }
                    val lanes = ProbeLanes(queue, starts); val steps = testCase.getJSONArray("steps")
                    for (s in 0 until steps.length()) {
                        val step = steps.getJSONObject(s)
                        when (val op = step.getString("op")) {
                            "externalStart" -> starts.started(step.getJSONArray("keys").strings().toSet(), step.getLong("nowMs"))
                            "next" -> assertEquals("$name#$s", if (step.isNull("expectId")) null else step.getString("expectId"), lanes.next(step.getLong("nowMs"))?.first)
                            "nextDelay" -> assertEquals("$name#$s", if (step.isNull("expectDelayMs")) null else step.getLong("expectDelayMs"), lanes.nextDelay(step.getLong("nowMs")))
                            "finish" -> lanes.finish(step.getJSONArray("keys").strings().toSet())
                            else -> fail("Unexpected op $op in $name")
                        }
                    }
                }
                "spacedAttempt" -> {
                    val subcases = testCase.getJSONArray("cases")
                    for (j in 0 until subcases.length()) {
                        attemptCount++; val sub = subcases.getJSONObject(j); val subName = sub.getString("name")
                        val starts = ProbeStarts(); val keys = sub.getJSONArray("keys").strings().toSet()
                        starts.started(keys, sub.getLong("preStartMs"))
                        var nowMs = sub.getLong("startNowMs"); val waited = mutableListOf<Long>(); var probes = 0; var cancelled = false
                        val result = try {
                            spacedProbeAttempt(
                                targets = listOf(JSONObject().put("id", "t1")), keys = keys, starts = starts, nowMs = { nowMs },
                                deadline = if (sub.isNull("deadlineSec")) null else sub.getDouble("deadlineSec"),
                                budget = sub.getInt("budgetSec"), clock = { nowMs / 1000.0 },
                                wait = { gap -> waited += gap; nowMs += gap + sub.getLong("waitExtraMs"); if (sub.getBoolean("cancelDuringWait")) throw CancellationException("cancelled") },
                            ) { probes++; 10.0 }
                        } catch (_: CancellationException) { cancelled = true; null }
                        val expectWaits = (0 until sub.getJSONArray("expectWaitsMs").length()).map { sub.getJSONArray("expectWaitsMs").getLong(it) }
                        assertEquals("$subName waits", expectWaits, waited)
                        assertEquals("$subName probes", sub.getInt("expectProbes"), probes)
                        assertEquals("$subName cancelled", sub.getBoolean("expectCancelled"), cancelled)
                        if (!cancelled) assertEquals("$subName cut", sub.getBoolean("expectCut"), result?.cut)
                    }
                }
            }
        }
        assertTrue(spacingCount > 0 && lanesCount > 0 && attemptCount > 0)
    }

    private fun probeDefaults(): JSONObject = obj(
        "probeMode" to "proxy",
        "probeTimeout" to 5,
        "probeMethod" to "GET",
        "probeVariant" to "default",
        "probeURL" to ProbeSettings.DEFAULT_URL,
        "probeExpectedStatus" to 204,
        "probeExpectedBody" to "",
    )

    @Test fun replaysSharedAndroidRequestLimitCases() {
        val cases = loadFixture().getJSONArray("requestLimitCases")
        var checked = 0
        for (i in 0 until cases.length()) {
            val testCase = cases.getJSONObject(i)
            if (testCase.getString("caller") != "android") continue
            checked++; val name = testCase.getString("name"); val raw = testCase.getJSONObject("request"); val payload = JSONObject()
            raw.keys().forEach { key -> payload.put(if (key == "probeExpectedBodyRepeat") "probeExpectedBody" else key, if (key == "probeExpectedBodyRepeat") "a".repeat(raw.getInt(key)) else raw.get(key)) }
            val candidate = probeDefaults().merge(payload)
            if (testCase.getBoolean("accepted")) {
                ProbeSettings.validate(candidate)
                if (testCase.has("normalizedMode")) assertEquals(name, testCase.getString("normalizedMode"), candidate.getString("probeMode"))
            } else {
                val error = runCatching { ProbeSettings.validate(candidate) }.exceptionOrNull()
                assertEquals(name, testCase.getString("error"), (error as? AppFailure)?.code)
            }
        }
        assertTrue(checked > 0)
    }
}
