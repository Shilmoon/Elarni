package com.elarni

import org.junit.Assert.*
import org.junit.Test

class TrafficRateTest {
    @Test fun bytesPerSecondBetweenTwoReadings() {
        assertEquals(TrafficRate(down = 1500, up = 250), TrafficRate.between(longArrayOf(10_000, 1_000, 500), longArrayOf(12_000, 4_000, 1_000)))
        assertEquals("Under a second still counts per second", TrafficRate(2048, 0), TrafficRate.between(longArrayOf(0, 0, 7), longArrayOf(500, 1024, 7)))
    }

    @Test fun aLowerCounterIsANewStartNotNegativeTraffic() {
        assertEquals(TrafficRate(down = 0, up = 100), TrafficRate.between(longArrayOf(1_000, 9_000, 100), longArrayOf(3_000, 200, 300)))
        assertEquals(TrafficRate(0, 0), TrafficRate.between(longArrayOf(1_000, 9_000, 9_000), longArrayOf(3_000, 0, 0)))
    }

    @Test fun noTimeBetweenReadingsGivesNoRate() {
        assertNull(TrafficRate.between(longArrayOf(5_000, 0, 0), longArrayOf(5_000, 1_000, 1_000)))
        assertNull("A clock that went back", TrafficRate.between(longArrayOf(5_000, 0, 0), longArrayOf(4_000, 1_000, 1_000)))
    }

    @Test fun samplerDropsInFlightReadingAcrossReset() {
        val sampler = TrafficSampler()
        val first = sampler.begin()
        assertEquals(true to null, sampler.commit(first, longArrayOf(10_000, 1_000, 500)))
        // A second tick starts before a disconnect/switch resets the session.
        val stale = sampler.begin()
        sampler.reset()
        assertEquals("A reading started before reset must be dropped", false to null, sampler.commit(stale, longArrayOf(12_000, 9_000_000, 9_000_000)))
        // The first reading of the new session starts a clean baseline with no stale rate spike.
        val fresh1 = sampler.begin()
        assertEquals(true to null, sampler.commit(fresh1, longArrayOf(14_000, 2_000, 1_000)))
        val fresh2 = sampler.begin()
        assertEquals(true to TrafficRate(down = 500, up = 250), sampler.commit(fresh2, longArrayOf(16_000, 3_000, 1_500)))
    }

    @Test fun samplerDropsOutOfOrderTimestamp() {
        val sampler = TrafficSampler()
        val earlier = sampler.begin()
        val later = sampler.begin()
        assertEquals(true to null, sampler.commit(later, longArrayOf(20_000, 5_000, 2_000)))
        assertEquals("An older reading arriving late must not move the baseline back", false to null, sampler.commit(earlier, longArrayOf(19_500, 4_000, 1_500)))
        assertEquals("A duplicate timestamp must be ignored", false to null, sampler.commit(later, longArrayOf(20_000, 5_500, 2_500)))
        val next = sampler.begin()
        assertEquals(true to TrafficRate(down = 1000, up = 500), sampler.commit(next, longArrayOf(22_000, 7_000, 3_000)))
    }
}
