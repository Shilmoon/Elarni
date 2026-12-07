package com.elarni

import org.junit.Assert.*
import org.junit.Test

class SourceOptionsTest {
    @Test fun scheduleChoiceOmitsRefreshHoursEvenWhenFieldHasText() {
        val payload = sourceOptionsPayload(false, mapOf(
            "refreshHours" to "6", "customRefresh" to "false", "userAgent" to "Custom/1.0",
            "connectAddress" to "", "httpHost" to "mirror.example", "fragmentLength" to "", "fragmentInterval" to "",
        ))
        assertFalse(payload.has("refreshHours"))
        assertFalse(payload.has("customRefresh"))
        assertEquals("Custom/1.0", payload.getString("userAgent"))
        assertEquals("mirror.example", payload.getString("httpHost"))
        assertFalse(payload.has("connectAddress"))
        assertFalse(payload.has("fragmentLength"))
        assertFalse(payload.has("fragmentInterval"))
        assertEquals(2, payload.length())
    }

    @Test fun customChoiceAlwaysSendsRefreshHoursIncludingEmpty() {
        val set = sourceOptionsPayload(true, mapOf("refreshHours" to "2"))
        assertTrue(set.has("refreshHours"))
        assertEquals("2", set.getString("refreshHours"))
        assertEquals(1, set.length())

        for (values in listOf(mapOf("refreshHours" to ""), emptyMap())) {
            val empty = sourceOptionsPayload(true, values)
            assertTrue(empty.has("refreshHours"))
            assertEquals("", empty.getString("refreshHours"))
            assertEquals(1, empty.length())
        }
    }

    @Test fun emptyAdvancedValuesAreLeftOutAndNonEmptyKept() {
        val allEmpty = sourceOptionsPayload(false, mapOf(
            "userAgent" to "", "connectAddress" to "", "httpHost" to "", "fragmentLength" to "", "fragmentInterval" to "",
        ))
        assertEquals(0, allEmpty.length())

        val allSet = sourceOptionsPayload(false, mapOf(
            "userAgent" to "Agent", "connectAddress" to "192.0.2.1", "httpHost" to "host.example",
            "fragmentLength" to "10-20", "fragmentInterval" to "5-10",
        ))
        assertEquals(5, allSet.length())
        assertEquals("Agent", allSet.getString("userAgent"))
        assertEquals("192.0.2.1", allSet.getString("connectAddress"))
        assertEquals("host.example", allSet.getString("httpHost"))
        assertEquals("10-20", allSet.getString("fragmentLength"))
        assertEquals("5-10", allSet.getString("fragmentInterval"))
    }

    @Test fun advancedCountCountsOnlyNonEmptyAdvancedFields() {
        assertEquals(0, sourceAdvancedCount(emptyMap()))
        assertEquals(0, sourceAdvancedCount(mapOf("refreshHours" to "12", "customRefresh" to "true")))
        assertEquals(0, sourceAdvancedCount(mapOf(
            "userAgent" to "", "connectAddress" to "", "httpHost" to "", "fragmentLength" to "", "fragmentInterval" to "",
        )))
        assertEquals(1, sourceAdvancedCount(mapOf("userAgent" to "Agent", "refreshHours" to "4")))
        assertEquals(3, sourceAdvancedCount(mapOf(
            "userAgent" to "Agent", "connectAddress" to "", "httpHost" to "host.example", "fragmentLength" to "10-20", "fragmentInterval" to "",
        )))
        assertEquals(5, sourceAdvancedCount(mapOf(
            "userAgent" to "a", "connectAddress" to "b", "httpHost" to "c", "fragmentLength" to "d", "fragmentInterval" to "e",
        )))
    }
}
