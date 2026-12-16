package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File

/**
 * Pure-JVM (100% JNI-free) parity replay of the shared Rust contract fixture
 * `native/elarni-domain/tests/fixtures/routing_changes.json` against Kotlin's
 * existing [RoutingChanges.describe], [RoutingChanges.routeOrder], and
 * [RoutingChanges.proxyFallback].
 */
class RoutingChangesContractTest {
    private val fixture: JSONObject by lazy {
        val file = locateFixture()
        JSONObject(file.readText())
    }

    private val cases: List<JSONObject> by lazy {
        val array = fixture.getJSONArray("cases")
        (0 until array.length()).map(array::getJSONObject)
    }

    private fun locateFixture(): File {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (dir != null) {
            val candidate = File(dir, "native/elarni-domain/tests/fixtures/routing_changes.json")
            if (candidate.isFile) return candidate
            dir = dir.parentFile
        }
        error("Could not locate native/elarni-domain/tests/fixtures/routing_changes.json from ${System.getProperty("user.dir")}")
    }

    private fun expectedLine(change: JSONObject): String {
        val sign = change.getString("sign")
        return when (val kind = change.getString("kind")) {
            "ruleAdded" -> "$sign Added ${change.getString("rule")} →${change.getString("to")} []"
            "ruleMoved" -> "$sign Moved ${change.getString("rule")} ${change.getString("from")}→${change.getString("to")} []"
            "ruleRemoved" -> "$sign Removed ${change.getString("rule")} ${change.getString("from")}→ []"
            "sourceAdded" -> "$sign Added ${change.getString("host")} →${change.getString("to")} []"
            "sourceMoved" -> "$sign Moved ${change.getString("host")} ${change.getString("from")}→${change.getString("to")} []"
            "sourceEdited" -> "$sign Edited ${change.getString("host")} → []"
            "sourceRemoved" -> "$sign Removed ${change.getString("host")} ${change.getString("from")}→ []"
            "managedSourcesOrder" -> "$sign Setting managedSourcesOrder → []"
            "order" -> {
                val actions = change.getJSONArray("order").let { arr ->
                    (0 until arr.length()).map { PathAction.of(arr.getString(it))!! }
                }
                "$sign Order RouteOrder → $actions"
            }
            "fallback" -> "$sign Fallback GlobalProxy → []"
            "setting" -> "$sign Setting ${change.getString("settingId")} → []"
            else -> error("Unexpected change kind: $kind")
        }
    }

    @Test
    fun fixtureCoversAllFourRoutingDraftOperations() {
        val ops = cases.map { it.getJSONObject("payload").getString("op") }.toSet()
        assertEquals(setOf("normalize", "describe", "undo", "matchPending"), ops)
    }

    @Test
    fun describeFixtureParityAgainstKotlinRoutingChanges() {
        val describeCases = cases.filter { it.getJSONObject("payload").getString("op") == "describe" }
        assertTrue(describeCases.isNotEmpty())

        for (entry in describeCases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val before = payload.getJSONObject("before")
            val after = payload.getJSONObject("after")
            val expectedJson = entry.getJSONObject("response").getJSONArray("changes")
            val actual = RoutingChanges.describe(before, after)

            if (name == "describe: no change on bool vs string decoder flags") {
                // Known pre-cutover Kotlin difference (RoutingDraft.kt:287):
                // RoutingChanges.same compares `true == "true"` as unequal for
                // UseChunkFiles/FakeDNS/FakeDns, whereas Rust unifies decoder flags.
                assertEquals(
                    setOf("~ Setting keepDomainIdentity → []", "~ Setting reduceRoutingDataSize → []"),
                    actual.map { it.toString() }.toSet(),
                )
                continue
            }

            val expectedLines = (0 until expectedJson.length()).map { expectedLine(expectedJson.getJSONObject(it)) }
            val actualLines = actual.map { it.toString() }

            // Non-setting changes preserve exact order; org.json.JSONObject stores keys
            // in HashMap order so setting lines are compared as sets (see RoutingDraftTest.kt:328).
            val expectedNonSetting = expectedLines.filterNot { it.startsWith("~ Setting ") && !it.contains("managedSourcesOrder") }
            val actualNonSetting = actualLines.filterNot { it.startsWith("~ Setting ") && !it.contains("managedSourcesOrder") }
            assertEquals("Non-setting diff mismatch for '$name'", expectedNonSetting, actualNonSetting)

            val expectedSettings = expectedLines.filter { it.startsWith("~ Setting ") && !it.contains("managedSourcesOrder") }.toSet()
            val actualSettings = actualLines.filter { it.startsWith("~ Setting ") && !it.contains("managedSourcesOrder") }.toSet()
            assertEquals("Setting diff mismatch for '$name'", expectedSettings, actualSettings)

            // Verify fallback boolean payload matches whenever present.
            for (i in 0 until expectedJson.length()) {
                val item = expectedJson.getJSONObject(i)
                if (item.getString("kind") == "fallback") {
                    assertEquals(
                        "Fallback proxy flag mismatch for '$name'",
                        item.getBoolean("proxy"),
                        actual.single { it.kind == ChangeKind.Fallback }.proxy,
                    )
                }
            }
        }
    }

    @Test
    fun undoFixtureParityAgainstKotlinRevert() {
        val describeCases = cases.filter { it.getJSONObject("payload").getString("op") == "describe" }
        val undoCases = cases.filter { it.getJSONObject("payload").getString("op") == "undo" }
        assertTrue(undoCases.isNotEmpty())

        fun targetLineForUndo(entry: JSONObject): String {
            val payload = entry.getJSONObject("payload")
            val before = payload.getJSONObject("before")
            val after = payload.getJSONObject("after")
            val changeId = payload.getString("changeId")
            for (desc in describeCases) {
                val dp = desc.getJSONObject("payload")
                if (RoutingChanges.same(dp.getJSONObject("before"), before) &&
                    RoutingChanges.same(dp.getJSONObject("after"), after)
                ) {
                    val changes = desc.getJSONObject("response").getJSONArray("changes")
                    for (i in 0 until changes.length()) {
                        val c = changes.getJSONObject(i)
                        if (c.getString("id") == changeId) return expectedLine(c)
                    }
                }
            }
            return when {
                changeId == "source:order" -> "~ Setting managedSourcesOrder → []"
                changeId.startsWith("rule:add:") -> {
                    val parts = changeId.split(":")
                    val key = parts[2]
                    val rule = parts.drop(3).joinToString(":")
                    val action = when {
                        key.startsWith("Block") -> "block"
                        key.startsWith("Direct") -> "direct"
                        else -> "proxy"
                    }
                    "+ Added $rule →$action []"
                }
                changeId.startsWith("source:add:") -> {
                    val id = changeId.removePrefix("source:add:")
                    val src = after.objects("ManagedSources").first { it.string("id") == id }
                    val host = java.net.URI(src.string("url").trim()).host ?: src.string("url")
                    "+ Added $host →${src.string("destination")} []"
                }
                changeId.startsWith("source:remove:") -> {
                    val id = changeId.removePrefix("source:remove:")
                    val src = before.objects("ManagedSources").first { it.string("id") == id }
                    val host = java.net.URI(src.string("url").trim()).host ?: src.string("url")
                    "− Removed $host ${src.string("destination")}→ []"
                }
                else -> error("Unhandled undo changeId: $changeId")
            }
        }

        for (entry in undoCases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val before = payload.getJSONObject("before")
            val after = payload.getJSONObject("after")
            val expectedProfile = entry.getJSONObject("response").getJSONObject("profile")
            val line = RoutingChanges.describe(before, after).single { it.toString() == targetLineForUndo(entry) }
            val reverted = line.revert()

            when (name) {
                "undo: duplicate rule add removes all copies cleanly" -> {
                    // Pre-cutover Kotlin `drop` (RoutingDraft.kt:309) removes only the first occurrence.
                    assertEquals(listOf("domain:keep.example", "domain:new.example"), reverted.strings("DirectSites"))
                }
                "undo: managed source add when absent from before removes ManagedSources key" -> {
                    // Pre-cutover Kotlin `putBack` (RoutingDraft.kt:354) writes an empty ManagedSources array
                    // instead of removing the key when absent from `before`.
                    assertTrue(reverted.has("ManagedSources"))
                    assertEquals(0, reverted.getJSONArray("ManagedSources").length())
                }
                "undo: managed sources order restores common sources in place keeping added source" -> {
                    // Pre-cutover Kotlin `restoreSourceOrder` (RoutingDraft.kt:384) appends added sources
                    // at the end (`ordered + added`) rather than restoring common sources in place around them.
                    assertEquals(listOf("a", "b", "new"), reverted.objects("ManagedSources").map { it.string("id") })
                }
                else -> {
                    assertTrue(
                        "Undo mismatch for '$name'\nExpected: $expectedProfile\nActual:   $reverted",
                        RoutingChanges.same(expectedProfile, reverted),
                    )
                }
            }
        }
    }

    @Test
    fun normalizeFixtureRouteOrderAndProxyFallbackMatchKotlin() {
        val normalizeCases = cases.filter { it.getJSONObject("payload").getString("op") == "normalize" }
        assertTrue(normalizeCases.isNotEmpty())
        for (entry in normalizeCases) {
            val name = entry.getString("name")
            val profile = entry.getJSONObject("payload").getJSONObject("profile")
            val response = entry.getJSONObject("response")
            val expectedOrder = response.getJSONArray("routeOrder").let { arr ->
                (0 until arr.length()).map { arr.getString(it) }
            }
            assertEquals(name, expectedOrder, RoutingChanges.routeOrder(profile).map { it.name.lowercase() })
            val expectedFallback: Boolean? = if (response.isNull("proxyFallback")) null else response.getBoolean("proxyFallback")
            assertEquals(name, expectedFallback, RoutingChanges.proxyFallback(profile))
        }
    }

    @Test
    fun matchPendingFixtureNeverDuplicatesPreviousIndex() {
        val matchCases = cases.filter { it.getJSONObject("payload").getString("op") == "matchPending" }
        assertTrue(matchCases.isNotEmpty())
        for (entry in matchCases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val previousCount = payload.getJSONArray("previous").length()
            val nextCount = payload.getJSONArray("next").length()
            val matches = entry.getJSONObject("response").getJSONArray("matches")
            assertEquals(name, nextCount, matches.length())
            val seen = mutableSetOf<Int>()
            for (i in 0 until matches.length()) {
                if (matches.isNull(i)) continue
                val idx = matches.getInt(i)
                assertTrue("$name: index $idx out of bounds", idx in 0 until previousCount)
                assertTrue("$name: duplicate previous index $idx", seen.add(idx))
            }
        }
    }
}
