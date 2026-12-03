package com.elarni

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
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
}
