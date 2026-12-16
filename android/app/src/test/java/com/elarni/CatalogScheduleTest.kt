package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class CatalogScheduleTest {
    companion object {
        private val fixtureCases: List<JSONObject> by lazy {
            val file = listOf(
                File("../../native/elarni-domain/tests/fixtures/managed_refresh_schedule.json"),
                File("native/elarni-domain/tests/fixtures/managed_refresh_schedule.json"),
            ).firstOrNull(File::isFile) ?: error("managed_refresh_schedule.json not found")
            JSONObject(file.readText()).objects("cases")
        }

        private val fixtureByKey: Map<String, JSONObject> by lazy {
            fixtureCases.associate { entry ->
                canonicalKey(entry.getJSONObject("payload")) to entry.getJSONObject("response")
            }
        }

        private fun canonicalKey(value: Any?): String = when (value) {
            null, JSONObject.NULL -> "null"
            is JSONObject -> value.keys().asSequence().sorted().joinToString(",", "{", "}") {
                "${JSONObject.quote(it)}:${canonicalKey(value.get(it))}"
            }
            is JSONArray -> (0 until value.length()).joinToString(",", "[", "]") { canonicalKey(value.get(it)) }
            is Number -> value.toDouble().toString()
            is String -> JSONObject.quote(value)
            else -> value.toString()
        }

        internal fun fixtureDomain(hits: MutableSet<String>? = null): (String, JSONObject) -> JSONObject = { op, payload ->
            assertEquals("managedRefreshSchedule", op)
            val key = canonicalKey(payload)
            hits?.add(key)
            fixtureByKey[key]?.copy() ?: error("Unexpected managedRefreshSchedule payload: $payload")
        }

        /** Stand-in for CatalogTest cases using arbitrary test timestamps; scheduling rules are pinned in the fixture test below. */
        internal fun standInDomain(): (String, JSONObject) -> JSONObject = { op, payload ->
            assertEquals("managedRefreshSchedule", op)
            when (val step = payload.getString("op")) {
                "retryDelay" -> fixtureDomain()(op, payload)
                "clockCheck" -> {
                    val at = if (payload.isNull("at")) null else payload.getDouble("at")
                    val now = payload.getDouble("now"); val longest = payload.getDouble("longest")
                    val clamped = at != null && at > now + longest + 3600.0
                    obj("schemaVersion" to 1, "due" to (at != null && (at <= now || clamped)), "effectiveAt" to if (clamped) now else at)
                }
                "approvalWait" -> {
                    val now = payload.getDouble("now"); val base = now + minOf(7200.0, payload.optDouble("interval", 86400.0))
                    val existing = if (payload.isNull("existingAt")) null else payload.getDouble("existingAt")
                    obj("schemaVersion" to 1, "retryAt" to if (existing != null && existing > base) existing else base)
                }
                "managedOutcome" -> {
                    val now = payload.getDouble("now"); val interval = payload.optDouble("interval", 86400.0)
                    val failed = payload.getBoolean("failed"); val failures = if (failed) payload.optInt("previousFailures") + 1 else 0
                    val delay = if (failed) fixtureDomain()(op, obj("op" to "retryDelay", "failures" to failures, "mode" to "cap")).getDouble("delay") else interval
                    val computed = now + delay; val existing = if (payload.isNull("existingNextAt")) null else payload.getDouble("existingNextAt")
                    val keep = payload.optBoolean("hasApprovalRequired") && existing != null && existing <= now + interval &&
                        (payload.optBoolean("preserveExistingApproval") || existing > computed)
                    obj("schemaVersion" to 1, "failures" to failures, "nextRefreshAt" to if (keep) existing else computed)
                }
                else -> error("Unexpected op: $step")
            }
        }
    }

    @Test fun replaysSharedFixtureThroughCatalogHelpersWithoutJni() {
        val hits = mutableSetOf<String>()
        val domain = fixtureDomain(hits)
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
            if (covered) assertTrue("Missed fixture case: ${entry.getString("name")}", canonicalKey(p) in hits)
        }
        assertFalse("Fixture must not be empty", hits.isEmpty())
    }
}
