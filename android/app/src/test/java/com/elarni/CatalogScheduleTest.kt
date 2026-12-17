package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CatalogScheduleTest {
    companion object {
        private val fixtureCases: List<JSONObject> by lazy {
            fixtureCases("managed_refresh_schedule.json")
        }
    }

    @Test fun replaysSharedFixtureThroughCatalogHelpers() {
        val requests = FixtureRequests("managedRefreshSchedule", fixtureCases)
        val domain = requests.domain
        fun source(id: String, url: String) = obj("id" to id, "url" to url, "destination" to "proxy", "matchMode" to "exact")
        for (entry in fixtureCases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val response = entry.getJSONObject("response")
            when (payload.getString("op")) {
                "retryDelay" -> when (payload.optString("mode")) {
                    "cap" -> assertEquals(name, response.getDouble("delay").toInt(), Catalog.retryDelay(payload.getInt("failures"), domain))
                    "reset" -> {
                        val failures = payload.getInt("failures")
                        assertEquals(name, failures >= 4, response.isNull("delay"))
                        assertEquals(name, if (failures >= 4) 0 else failures, response.getInt("nextRetryIndex"))
                    }
                }
                "clockCheck" -> {
                    val at = if (payload.isNull("at")) Double.NaN else payload.getDouble("at")
                    assertEquals(name, response.getBoolean("due"), Catalog.refreshDue(at, payload.getDouble("now"), payload.getDouble("longest"), domain))
                }
                "approvalWait" -> if (payload.has("interval")) {
                    val expected = response.getDouble("retryAt")
                    val existing = if (payload.isNull("existingAt")) null else payload.getDouble("existingAt")
                    val now = payload.getDouble("now"); val interval = payload.getDouble("interval")
                    assertEquals(name, expected, Catalog.approvalWait(now, interval, existing, domain), 0.0)
                    if (interval == 86400.0) {
                        val route = obj("id" to "r1", "nextManagedRefreshAt" to existing)
                        Catalog.markManagedApprovalRequired(route, "https://a.example/list", time = now, domain = domain)
                        assertEquals(name, expected, route.getDouble("nextManagedRefreshAt"), 0.0)
                        assertEquals("approval_required", route.string("managedError"))
                    }
                }
                "managedOutcome" -> {
                    val failed = payload.getBoolean("failed")
                    val hasApproval = payload.getBoolean("hasApprovalRequired")
                    val preserve = payload.getBoolean("preserveExistingApproval")
                    if (hasApproval && !failed) {
                        // Rust-only contract case: host full refresh with outstanding approval records failure.
                        continue
                    }
                    val route = obj(
                        "id" to "r1",
                        "profile" to obj("ManagedSources" to JSONArray(listOf(source("a", "https://a.example/list"), source("b", "https://b.example/list")))),
                        "lists" to JSONObject(),
                        "managedFailures" to payload.getInt("previousFailures"),
                        "nextManagedRefreshAt" to if (payload.isNull("existingNextAt")) null else payload.getDouble("existingNextAt"),
                        "managedApprovalRequired" to JSONArray(if (hasApproval) listOf("https://a.example/list") else emptyList()),
                    )
                    Catalog(obj("profiles" to JSONArray(listOf(route)))).refreshManaged(
                        "r1", onlyMissing = preserve, time = payload.getDouble("now"),
                        fetch = { _, url -> if (failed || (hasApproval && url == "https://a.example/list")) throw AppFailure("fetch_failed"); url },
                        parse = { text, _ -> JSONArray(listOf("full:$text")) },
                        merge = { _, lists -> obj("lists" to lists) },
                        domain = domain,
                    )
                    assertEquals(name, response.getInt("failures"), route.getInt("managedFailures"))
                    assertEquals(name, response.getDouble("nextRefreshAt"), route.getDouble("nextManagedRefreshAt"), 0.0)
                }
            }
        }
        for (entry in fixtureCases) {
            val p = entry.getJSONObject("payload"); val op = p.getString("op")
            val hostManagedOutcome = op == "managedOutcome" && !(p.getBoolean("hasApprovalRequired") && !p.getBoolean("failed"))
            val covered = op == "clockCheck" || hostManagedOutcome || (op == "retryDelay" && p.optString("mode") == "cap") || (op == "approvalWait" && p.has("interval"))
            if (covered) assertTrue("Missed fixture case: ${entry.getString("name")}", requestKey(p) in requests.sent)
        }
        assertFalse("Fixture must not be empty", requests.sent.isEmpty())
    }
}
