package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/**
 * Pure-JVM (100% JNI-free) contract test replaying all 34 cases of the shared Rust fixture
 * `native/elarni-domain/tests/fixtures/routing_changes.json` through [RoutingDraftDomain],
 * [RoutingChanges], and [RoutingDraft] with zero divergences.
 */
class RoutingChangesContractTest {
    private val fixture: JSONObject by lazy { fixture("routing_changes.json") }

    private val cases: List<JSONObject> by lazy {
        val array = fixture.getJSONArray("cases")
        (0 until array.length()).map(array::getJSONObject)
    }

    private val responsesByKey: Map<String, JSONObject> by lazy {
        val map = LinkedHashMap<String, JSONObject>(cases.size)
        for (entry in cases) {
            val key = canonicalKey(entry.getString("operation"), entry.getJSONObject("payload"))
            assertFalse("Duplicate fixture key: ${entry.getString("name")}", key in map)
            map[key] = entry.getJSONObject("response")
        }
        map
    }

    private val fixtureDomain: (String, JSONObject) -> JSONObject = { operation, payload ->
        val key = canonicalKey(operation, payload)
        val hit = responsesByKey[key]
            ?: error("Unexpected routingDraft request: $operation ${Catalog.canonical(payload)}")
        hit.copy()
    }

    private fun canonicalKey(operation: String, payload: JSONObject): String =
        "$operation:${Catalog.canonical(payload)}"

    private fun state(payload: JSONObject, side: String) =
        RoutingDraftState(payload.getJSONObject(side), payload.optJSONObject("${side}Policy"))

    private fun label(target: PolicyDestination) = "target:${Catalog.canonical(target.toJson())}"

    private fun expectedLine(change: JSONObject): String {
        val sign = change.getString("sign")
        fun end(side: String) = change.optJSONObject("${side}Target")?.let { "target:${Catalog.canonical(it)}" } ?: change.getString(side)
        val custom = change.strings("matchers").let { it.firstOrNull().orEmpty() + if (it.size > 1) " (+${it.size - 1})" else "" }
        return when (val kind = change.getString("kind")) {
            "ruleAdded" -> "$sign Added ${change.getString("rule")} →${change.getString("to")} []"
            "ruleMoved" -> "$sign Moved ${change.getString("rule")} ${change.getString("from")}→${change.getString("to")} []"
            "ruleRemoved" -> "$sign Removed ${change.getString("rule")} ${change.getString("from")}→ []"
            "sourceAdded" -> "$sign Added ${change.getString("host")} →${end("to")} []"
            "sourceMoved" -> "$sign Moved ${change.getString("host")} ${end("from")}→${end("to")} []"
            "sourceEdited" -> "$sign Edited ${change.getString("host")} → []"
            "sourceRemoved" -> "$sign Removed ${change.getString("host")} ${end("from")}→ []"
            "managedSourcesOrder" -> "$sign Setting managedSourcesOrder → []"
            "customAdded" -> "$sign Added $custom →${end("to")} []"
            "customMoved" -> "$sign Moved $custom ${end("from")}→${end("to")} []"
            "customEdited" -> "$sign Edited $custom → []"
            "customRemoved" -> "$sign Removed $custom ${end("from")}→ []"
            "ruleOrder" -> "$sign Setting policyRuleOrder → []"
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
    fun fixtureCoversAll38CasesAcrossAllFourOperations() {
        assertEquals(40, cases.size)
        val ops = cases.map { it.getJSONObject("payload").getString("op") }.toSet()
        assertEquals(setOf("normalize", "describe", "undo", "matchPending"), ops)
    }

    @Test
    fun normalizeFixtureParityAcrossAllCases() {
        val normalizeCases = cases.filter { it.getJSONObject("payload").getString("op") == "normalize" }
        assertTrue(normalizeCases.isNotEmpty())
        for (entry in normalizeCases) {
            val name = entry.getString("name")
            val profile = entry.getJSONObject("payload").getJSONObject("profile")
            val response = entry.getJSONObject("response")
            val result = RoutingDraftDomain.normalize(profile, fixtureDomain)

            assertEquals(
                name,
                Catalog.canonical(response.getJSONObject("profile")),
                Catalog.canonical(result.profile),
            )
            val expectedOrder = response.getJSONArray("routeOrder").let { arr ->
                (0 until arr.length()).map { arr.getString(it) }
            }
            assertEquals(name, expectedOrder, result.routeOrder.map { it.name.lowercase() })
            assertEquals(name, expectedOrder, RoutingChanges.routeOrder(profile, fixtureDomain).map { it.name.lowercase() })

            val expectedFallback: Boolean? = if (response.isNull("proxyFallback")) null else response.getBoolean("proxyFallback")
            assertEquals(name, expectedFallback, result.proxyFallback)
            assertEquals(name, expectedFallback, RoutingChanges.proxyFallback(profile, fixtureDomain))
        }
    }

    @Test
    fun describeFixtureParityWithZeroDivergences() {
        val describeCases = cases.filter { it.getJSONObject("payload").getString("op") == "describe" }
        assertTrue(describeCases.isNotEmpty())

        for (entry in describeCases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val before = state(payload, "before")
            val after = state(payload, "after")
            val expectedJson = entry.getJSONObject("response").getJSONArray("changes")

            val actual = RoutingChanges.describe(before.profile, after.profile, before.policy, after.policy, fixtureDomain, ::label)
            val expectedLines = (0 until expectedJson.length()).map { expectedLine(expectedJson.getJSONObject(it)) }
            assertEquals("Exact ordered diff mismatch for '$name'", expectedLines, actual.map { it.toString() })

            val expectedIds = (0 until expectedJson.length()).map { expectedJson.getJSONObject(it).getString("id") }
            assertEquals("Change IDs mismatch for '$name'", expectedIds, actual.map { it.id })

            for (i in 0 until expectedJson.length()) {
                val item = expectedJson.getJSONObject(i)
                val change = actual[i]
                when (item.getString("kind")) {
                    "fallback" -> assertEquals(name, item.getBoolean("proxy"), change.proxy)
                    "setting" -> assertEquals(name, item.optBoolean("rawKey", false), change.rawKey)
                    "ruleAdded", "ruleMoved", "ruleRemoved" -> assertEquals(name, item.getBoolean("network"), change.network)
                }
            }
        }
    }

    @Test
    fun undoFixtureParityWithZeroDivergences() {
        val undoCases = cases.filter { it.getJSONObject("payload").getString("op") == "undo" }
        assertTrue(undoCases.isNotEmpty())

        for (entry in undoCases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val before = state(payload, "before")
            val after = state(payload, "after")
            val changeId = payload.getString("changeId")
            val response = entry.getJSONObject("response")
            val expected = state(JSONObject().put("undone", response.getJSONObject("profile")).put("undonePolicy", response.opt("policy")), "undone")

            fun check(message: String, actual: RoutingDraftState) {
                assertEquals("$message for '$name'", Catalog.canonical(expected.profile), Catalog.canonical(actual.profile))
                assertEquals("$message for '$name'", expected.policy?.let(Catalog::canonical), actual.policy?.let(Catalog::canonical))
            }
            check("Undo mismatch", RoutingDraftDomain.undo(before, after, changeId, fixtureDomain))

            // Whenever a matching describe fixture exists for (before, after), verify RoutingChange.revert() too.
            val describeKey = canonicalKey("routingDraft", payload.copy().apply { put("op", "describe"); remove("changeId") })
            if (describeKey in responsesByKey) {
                val change = RoutingChanges.describe(before.profile, after.profile, before.policy, after.policy, fixtureDomain)
                    .single { it.id == changeId }
                check("RoutingChange.revert() mismatch", change.revert())
            }
        }
    }

    @Test
    fun matchPendingFixtureParityAndZeroDuplicateAssignments() {
        val matchCases = cases.filter { it.getJSONObject("payload").getString("op") == "matchPending" }
        assertTrue(matchCases.isNotEmpty())

        fun parseRows(array: JSONArray): List<PendingResolverRow> = (0 until array.length()).map { i ->
            val row = array.getJSONObject(i)
            PendingResolverRow(
                type = if (row.isNull("type")) null else row.getString("type"),
                ip = row.optString("ip", ""),
                url = row.optString("url", ""),
                domains = if (row.isNull("domains")) null else row.strings("domains"),
                lists = row.strings("lists"),
            )
        }

        for (entry in matchCases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val previous = parseRows(payload.getJSONArray("previous"))
            val next = parseRows(payload.getJSONArray("next"))
            val expectedArr = entry.getJSONObject("response").getJSONArray("matches")
            val expected = (0 until expectedArr.length()).map { if (expectedArr.isNull(it)) null else expectedArr.getInt(it) }

            val actual = RoutingDraftDomain.matchPending(previous, next, fixtureDomain)
            assertEquals(name, expected, actual)

            val seen = mutableSetOf<Int>()
            for (idx in actual) {
                if (idx == null) continue
                assertTrue("$name: index $idx out of bounds", idx in previous.indices)
                assertTrue("$name: duplicate previous index $idx", seen.add(idx))
            }
        }
    }

    @Test
    fun decodersStrictlyValidateSchemaVersion1AndShapes() {
        val badVersions = listOf<Any?>(null, 0, 2, "1", true, 1.5)
        for (version in badVersions) {
            val versionObj: (JSONObject) -> JSONObject = { base ->
                base.copy().apply {
                    if (version == null) remove("schemaVersion") else put("schemaVersion", version)
                }
            }
            assertThrows(AppFailure::class.java) {
                RoutingDraftDomain.decodeNormalize(versionObj(obj("profile" to obj(), "routeOrder" to JSONArray(listOf("block", "proxy", "direct")), "proxyFallback" to true)))
            }
            assertThrows(AppFailure::class.java) {
                RoutingDraftDomain.decodeDescribe(versionObj(obj("changes" to JSONArray())))
            }
            assertThrows(AppFailure::class.java) {
                RoutingDraftDomain.decodeUndo(versionObj(obj("profile" to obj())))
            }
            assertThrows(AppFailure::class.java) {
                RoutingDraftDomain.decodeMatchPending(versionObj(obj("matches" to JSONArray())), 1)
            }
        }
        // Invalid routeOrder, unknown change kind, and out-of-bounds match index fail loudly.
        assertThrows(AppFailure::class.java) {
            RoutingDraftDomain.decodeNormalize(obj("schemaVersion" to 1, "profile" to obj(), "routeOrder" to JSONArray(listOf("block", "block", "direct")), "proxyFallback" to true))
        }
        assertThrows(AppFailure::class.java) {
            RoutingDraftDomain.decodeDescribe(obj("schemaVersion" to 1, "changes" to JSONArray(listOf(obj("id" to "x", "sign" to "~", "kind" to "futureKind")))))
        }
        assertThrows(AppFailure::class.java) {
            RoutingDraftDomain.decodeMatchPending(obj("schemaVersion" to 1, "matches" to JSONArray(listOf(3))), 2)
        }
    }

    @Test
    fun rawKeyFlagDistinguishesCollidingProviderKeysFromBuiltInSettings() {
        val rawDomain: (String, JSONObject) -> JSONObject = { op, _ ->
            assertEquals("routingDraft", op)
            obj(
                "schemaVersion" to 1,
                "changes" to JSONArray(
                    listOf(
                        obj("id" to "setting:raw:dnsLookups", "sign" to "~", "kind" to "setting", "settingId" to "dnsLookups", "rawKey" to true),
                        obj("id" to "setting:dnsLookups", "sign" to "~", "kind" to "setting", "settingId" to "dnsLookups"),
                        obj("id" to "setting:raw:profileName", "sign" to "~", "kind" to "setting", "settingId" to "profileName", "rawKey" to true),
                    ),
                ),
            )
        }
        val changes = RoutingChanges.describe(obj(), obj(), domain = rawDomain)
        assertEquals(3, changes.size)
        assertTrue(changes[0].rawKey)
        assertEquals("dnsLookups", changes[0].subject)
        assertFalse(changes[1].rawKey)
        assertEquals("dnsLookups", changes[1].subject)
        assertTrue(changes[2].rawKey)
        assertEquals("profileName", changes[2].subject)
    }

    @Test
    fun describeFallsBackToPagedRequestsOnResponseTooLargeAndPropagatesFailures() {
        val all = listOf(
            obj("id" to "rule:add:direct:site:a.example", "sign" to "+", "kind" to "ruleAdded", "rule" to "a.example", "to" to "direct", "network" to false),
            obj("id" to "rule:add:direct:site:b.example", "sign" to "+", "kind" to "ruleAdded", "rule" to "b.example", "to" to "direct", "network" to false),
            obj("id" to "rule:add:direct:site:c.example", "sign" to "+", "kind" to "ruleAdded", "rule" to "c.example", "to" to "direct", "network" to false),
        )
        val seenLimits = mutableListOf<Int?>()
        val pagedDomain: (String, JSONObject) -> JSONObject = { op, payload ->
            assertEquals("routingDraft", op)
            val limit = if (payload.has("limit")) payload.getInt("limit") else null
            seenLimits += limit
            if (limit == null || limit > 2) throw AppFailure("response_too_large")
            val offset = payload.optInt("offset", 0)
            val end = minOf(offset + limit, all.size)
            obj(
                "schemaVersion" to 1,
                "changes" to JSONArray(all.subList(offset, end)),
                "total" to all.size,
                "hasMore" to (end < all.size),
            )
        }
        val changes = RoutingChanges.describe(obj(), obj(), domain = pagedDomain)
        assertEquals(listOf("a.example", "b.example", "c.example"), changes.map { it.subject })
        assertNull(seenLimits.first())

        // Non-size failures remain failures instead of silently becoming an empty change list.
        val failure = assertThrows(AppFailure::class.java) {
            RoutingChanges.describe(obj(), obj(), domain = { _, _ -> throw AppFailure("invalid_input") })
        }
        assertEquals("invalid_input", failure.code)

        // Malformed paged responses fail strictly.
        assertThrows(AppFailure::class.java) {
            RoutingDraftDomain.decodeDescribePage(obj("schemaVersion" to 1, "changes" to JSONArray(), "total" to -1, "hasMore" to false))
        }
        assertThrows(AppFailure::class.java) {
            RoutingDraftDomain.decodeDescribePage(obj("schemaVersion" to 1, "changes" to JSONArray(), "total" to 1.0, "hasMore" to false))
        }
    }
}
