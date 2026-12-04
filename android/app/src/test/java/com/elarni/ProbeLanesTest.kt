package com.elarni

import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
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
}
