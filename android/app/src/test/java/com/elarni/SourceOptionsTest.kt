package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File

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

    private fun loadFetchOptionsFixture(): JSONObject {
        val relative = "native/elarni-domain/tests/fixtures/subscription_fetch_options.json"
        val file = listOf(File(relative), File("..", relative), File("../..", relative))
            .firstOrNull(File::isFile)
            ?: error("Could not locate $relative from ${File(".").absolutePath}")
        return JSONObject(file.readText(Charsets.UTF_8))
    }

    @Test fun validateFetchOptionsReplaysSharedFixtureWithoutJNI() {
        val cases = loadFetchOptionsFixture().getJSONArray("cases")
        var checked = 0
        for (index in 0 until cases.length()) {
            val item = cases.getJSONObject(index)
            val name = item.getString("name")
            val payload = item.getJSONObject("payload")
            if (!payload.has("fallbackHosts")) continue
            checked++
            val response = item.getJSONObject("response")
            val options = payload.getJSONObject("options")
            val fallbackHosts = payload.getJSONArray("fallbackHosts").strings()
            var seenOp = ""
            var seenPayload: JSONObject? = null
            val domain: (String, JSONObject) -> JSONObject = { op, request ->
                seenOp = op
                seenPayload = request
                JSONObject(response.toString())
            }
            if (response.getBoolean("ok")) {
                val validated = Catalog.validateFetchOptions(options, fallbackHosts, domain)
                assertEquals(name, "subscriptionFetchOptions", seenOp)
                assertEquals(name, Catalog.canonical(payload), Catalog.canonical(seenPayload))
                assertEquals(name, response.getJSONArray("fallbackHosts").strings(), validated.fallbackHosts)
                assertEquals(name, Catalog.canonical(response.getJSONObject("fetchOptions")), Catalog.canonical(validated.fetchOptions))
                assertEquals(name, Catalog.canonical(response.getJSONObject("transportValidation")), Catalog.canonical(validated.transportValidation))
            } else {
                val issue = response.string("issue")
                val expectedCode = if (issue == "tooManyFallbackHosts" || issue == "invalidFallbackHost") "invalid_target" else "invalid_settings"
                val failure = try {
                    Catalog.validateFetchOptions(options, fallbackHosts, domain)
                    fail("$name: expected AppFailure($expectedCode)")
                    return
                } catch (error: AppFailure) {
                    error
                }
                assertEquals(name, "subscriptionFetchOptions", seenOp)
                assertEquals(name, Catalog.canonical(payload), Catalog.canonical(seenPayload))
                assertEquals(name, expectedCode, failure.code)
            }
        }
        assertTrue("expected Android fixture cases", checked >= 7)
    }

    @Test fun validateFetchOptionsHandlesDomainFailuresAndMalformedReplies() {
        fun expectCode(expected: String, domain: (String, JSONObject) -> JSONObject) {
            val error = try {
                Catalog.validateFetchOptions(JSONObject(), emptyList(), domain)
                fail("expected AppFailure($expected)")
                return
            } catch (failure: AppFailure) {
                failure
            }
            assertEquals(expected, error.code)
        }
        expectCode("invalid_settings") { _, _ -> throw AppFailure("invalid_input") }
        expectCode("invalid_settings") { _, _ -> obj("schemaVersion" to 2, "ok" to true, "fallbackHosts" to JSONArray(), "fetchOptions" to JSONObject(), "transportValidation" to JSONObject()) }
        expectCode("invalid_settings") { _, _ -> obj("schemaVersion" to 1, "ok" to true, "fallbackHosts" to JSONArray(listOf(42)), "fetchOptions" to JSONObject(), "transportValidation" to JSONObject()) }
        expectCode("invalid_settings") { _, _ -> obj("schemaVersion" to 1, "ok" to true, "fallbackHosts" to JSONArray(), "fetchOptions" to obj("userAgent" to 1), "transportValidation" to JSONObject()) }
        expectCode("invalid_settings") { _, _ -> obj("schemaVersion" to 1, "ok" to false, "issue" to "missingFallbackHosts") }
        expectCode("invalid_target") { _, _ -> obj("schemaVersion" to 1, "ok" to false, "issue" to "tooManyFallbackHosts") }
        expectCode("invalid_target") { _, _ -> obj("schemaVersion" to 1, "ok" to false, "issue" to "invalidFallbackHost") }
    }
}
