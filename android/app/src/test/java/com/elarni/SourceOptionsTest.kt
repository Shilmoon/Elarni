package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class SourceOptionsTest {
    @Test fun scheduleChoiceOmitsRefreshHoursEvenWhenFieldHasText() {
        val payload = sourceOptionsPayload(JSONObject(), false, mapOf(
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
        val set = sourceOptionsPayload(JSONObject(), true, mapOf("refreshHours" to "2"))
        assertTrue(set.has("refreshHours"))
        assertEquals("2", set.getString("refreshHours"))
        assertEquals(1, set.length())

        for (values in listOf(mapOf("refreshHours" to ""), emptyMap())) {
            val empty = sourceOptionsPayload(JSONObject(), true, values)
            assertTrue(empty.has("refreshHours"))
            assertEquals("", empty.getString("refreshHours"))
            assertEquals(1, empty.length())
        }
    }

    @Test fun emptyAdvancedValuesAreLeftOutAndNonEmptyKept() {
        val allEmpty = sourceOptionsPayload(JSONObject(), false, mapOf(
            "userAgent" to "", "connectAddress" to "", "httpHost" to "", "fragmentLength" to "", "fragmentInterval" to "",
        ))
        assertEquals(0, allEmpty.length())

        val allSet = sourceOptionsPayload(JSONObject(), false, mapOf(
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

    @Test fun theDeviceDataSwitchChangesOnlyItsOwnOption() {
        val source = obj("id" to "s", "fallbackHosts" to JSONArray(listOf("mirror.example")), "fetchOptions" to obj("refreshHours" to "6", "userAgent" to "Agent"))
        assertTrue(sendsDeviceData(source.getJSONObject("fetchOptions")))
        val off = deviceDataChange(source, false)
        assertEquals(Catalog.canonical(obj("id" to "s", "fallbackHosts" to JSONArray(listOf("mirror.example")),
            "options" to obj("refreshHours" to "6", "userAgent" to "Agent", "deviceData" to "off"))), Catalog.canonical(off))
        assertFalse(sendsDeviceData(off.getJSONObject("options")))
        assertFalse("the shown subscription was changed before the save", source.getJSONObject("fetchOptions").has("deviceData"))
        val on = deviceDataChange(source.copy().put("fetchOptions", off.getJSONObject("options")), true)
        assertEquals(Catalog.canonical(obj("refreshHours" to "6", "userAgent" to "Agent")), Catalog.canonical(on.getJSONObject("options")))
    }

    @Test fun theEditorKeepsTheDeviceDataSwitchAndADownloadFollowsIt() {
        val saved = sourceOptionsPayload(obj("deviceData" to "off", "userAgent" to "Old"), false, mapOf("userAgent" to "New"))
        assertEquals(Catalog.canonical(obj("deviceData" to "off", "userAgent" to "New")), Catalog.canonical(saved))
        fun catalog(options: JSONObject) = Catalog(obj("installationID" to "device", "subscriptions" to JSONArray(listOf(
            obj("id" to "s", "url" to "https://a.example", "fetchOptions" to options)))))
        for (request in listOf(catalog(saved).feedRequest("s"), catalog(saved).accountInfoRequest("s"))) assertEquals("off", request.string("deviceData"))
        assertFalse(catalog(JSONObject()).feedRequest("s").has("deviceData"))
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

    @Test fun validateFetchOptionsReplaysSharedFixtureWithoutJNI() {
        val cases = fixture("subscription_fetch_options.json").getJSONArray("cases")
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
                val failure = assertThrows(name, AppFailure::class.java) { Catalog.validateFetchOptions(options, fallbackHosts, domain) }
                assertEquals(name, "subscriptionFetchOptions", seenOp)
                assertEquals(name, Catalog.canonical(payload), Catalog.canonical(seenPayload))
                assertEquals(name, expectedCode, failure.code)
            }
        }
        assertTrue("expected Android fixture cases", checked >= 7)
    }

    @Test fun validateFetchOptionsHandlesDomainFailuresAndMalformedReplies() {
        fun expectCode(expected: String, domain: (String, JSONObject) -> JSONObject) {
            val error = assertThrows(AppFailure::class.java) { Catalog.validateFetchOptions(JSONObject(), emptyList(), domain) }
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
