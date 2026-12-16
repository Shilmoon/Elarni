package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

/** Replays native/elarni-domain/tests/fixtures/dns_editor.json against Rust-backed DnsDomain and RoutingDraft (JVM only, zero JNI). */
class DnsEditorContractTest {
    private val replay = DnsReplayFixture.routingDomain

    @Before fun installPresets() {
        RoutingPresets.setLoaderForTest(::loadRoutingPresetsFixture)
    }

    @After fun resetPresets() {
        RoutingPresets.resetForTest()
    }

    private fun loadFixture(): JSONObject =
        JSONObject(DnsReplayFixture.locateFixture("native/elarni-domain/tests/fixtures/dns_editor.json").readText())

    private fun draftJson(rows: List<DnsRow>, system: List<String>?, absent: Boolean) = JSONObject().apply {
        put("rows", JSONArray(rows.map { row ->
            JSONObject().put("type", row.type ?: JSONObject.NULL).put("url", row.url).put("ip", row.ip)
                .put("domains", row.domains?.let { JSONArray(it) } ?: JSONObject.NULL).put("lists", JSONArray(row.lists))
        }))
        put("system", system?.let { JSONArray(it) } ?: JSONObject.NULL)
        put("domesticDomainsAbsent", absent)
    }

    private fun assertSameJson(context: String, expected: JSONObject, actual: JSONObject) {
        assertEquals("$context\nExpected: $expected\nActual:   $actual", Catalog.canonical(expected), Catalog.canonical(actual))
    }

    private fun applyHelperEdit(draft: DnsLookupsDraft, edit: JSONObject): DnsLookupsDraft = when (val op = edit.string("op")) {
        "removeRow" -> draft.copy(rows = draft.rows.toMutableList().apply { removeAt(edit.getInt("index")) })
        "moveRow" -> draft.copy(rows = draft.rows.toMutableList().apply {
            val i = edit.getInt("index"); add(i + edit.getInt("step"), removeAt(i))
        })
        else -> error("Unsupported helper op: $op")
    }

    private fun applyEditorEdit(initial: JSONObject, draft: RoutingDraft, checkpoint: JSONObject?, edit: JSONObject): Pair<RoutingDraft, JSONObject?> =
        when (val op = edit.string("op")) {
            "addRow" -> {
                var next = draft.addDnsRow()!!
                val idx = next.dns.rows.lastIndex
                next = next.dnsRow(idx) { row ->
                    row.copy(
                        type = if (!edit.has("type")) row.type else if (edit.isNull("type")) null else edit.string("type"),
                        url = if (edit.has("url")) edit.string("url") else row.url,
                        ip = if (edit.has("ip")) edit.string("ip") else row.ip,
                    )
                }
                if (edit.has("domains") && !edit.isNull("domains")) {
                    next = next.dnsScope(idx, true).dnsSites(idx, edit.strings("domains"))
                }
                next to checkpoint
            }
            "removeRow" -> draft.removeDnsRow(edit.getInt("index")) to checkpoint
            "moveRow" -> draft.moveDnsRow(edit.getInt("index"), edit.getInt("step")) to checkpoint
            "setRow" -> draft.dnsRow(edit.getInt("index")) { row ->
                row.copy(
                    type = if (!edit.has("type")) row.type else if (edit.isNull("type")) null else edit.string("type"),
                    url = if (edit.has("url")) edit.string("url") else row.url,
                    ip = if (edit.has("ip")) edit.string("ip") else row.ip,
                )
            } to checkpoint
            "setScope" -> draft.dnsScope(edit.getInt("index"), edit.getBoolean("scoped")) to checkpoint
            "setSites" -> draft.dnsSites(edit.getInt("index"), edit.strings("domains")) to checkpoint
            "moveList" -> draft.moveDnsList(edit.string("id"), edit.getInt("to")) to checkpoint
            "setSystem" -> draft.system(if (edit.isNull("names")) null else edit.strings("names")) to checkpoint
            "setSources" -> draft.sources(edit.objects("sources").map(JSONObject::copy)) to checkpoint
            "addDnsSource" -> draft.sources(draft.sources + obj(
                "id" to edit.string("id"), "url" to edit.string("url"), "destination" to "dns", "matchMode" to "subdomains"
            )) to checkpoint
            "setHosts" -> {
                val arr = edit.getJSONArray("hosts")
                val rows = (0 until arr.length()).map { arr.getJSONArray(it).let { p -> p.getString(0) to p.getString(1) } }
                draft.hosts(rows) to checkpoint
            }
            "checkpoint" -> draft to draft.compose()
            "undoRemovedSource" -> {
                val before = checkpoint ?: RoutingDraft.open(initial, domain = replay).compose()
                val after = draft.compose()
                val host = edit.string("host")
                val beforeSources = before.objects("ManagedSources")
                val removed = beforeSources.single { it.string("url").contains(host) }
                val id = removed.string("id")
                val undoDomain: (String, JSONObject) -> JSONObject = { op, payload ->
                    if (op == "routingDraft" && payload.getString("op") == "describe") {
                        obj(
                            "schemaVersion" to 1,
                            "changes" to JSONArray(listOf(
                                obj("id" to "source:remove:$id", "sign" to "−", "kind" to "sourceRemoved", "sourceId" to id, "host" to host, "from" to removed.string("destination")),
                            )),
                        )
                    } else if (op == "routingDraft" && payload.getString("op") == "undo") {
                        val reverted = after.copy().put("ManagedSources", JSONArray(beforeSources.map(JSONObject::copy)))
                        val prevRows = before.optJSONObject("DnsLookups")?.optJSONArray("Resolvers")
                        val curRows = reverted.optJSONObject("DnsLookups")?.optJSONArray("Resolvers")
                        if (prevRows != null && curRows != null) {
                            for (i in 0 until minOf(prevRows.length(), curRows.length())) {
                                val prevLists = prevRows.getJSONObject(i).strings("Lists")
                                if (id in prevLists) curRows.getJSONObject(i).put("Lists", JSONArray(prevLists))
                            }
                        }
                        obj("schemaVersion" to 1, "profile" to reverted)
                    } else {
                        replay(op, payload)
                    }
                }
                val change = RoutingChanges.describe(before, after, domain = undoDomain).single { it.kind == ChangeKind.Removed && it.subject.contains(host) }
                RoutingDraft.load(change.revert(), draft, domain = replay) to checkpoint
            }
            "reload" -> RoutingDraft.load(draft.compose(), draft, domain = replay) to checkpoint
            else -> error("Unsupported editor op: $op")
        }

    @Test fun customDnsFieldsMatchSharedFixture() {
        assertEquals(loadFixture().strings("customDnsFields"), RoutingPresets.current().customDnsFields)
    }

    @Test fun nameChecksMatchSharedFixture() {
        val checks = loadFixture().objects("nameChecks")
        assertTrue(checks.isNotEmpty())
        val baseDraft = RoutingDraft.open(null, domain = replay)
        for (entry in checks) {
            val input = entry.getString("input")
            val expectedRust = if (entry.isNull("rust")) null else entry.getString("rust")
            if (expectedRust == null) {
                assertEquals("nameCheck '$input' rejected", DnsProblem.BadName(input.trim()), baseDraft.system(listOf(input)).dnsProblem())
            } else {
                assertNull("nameCheck '$input' accepted", baseDraft.system(listOf(input)).dnsProblem())
                assertEquals(
                    "nameCheck '$input' canonical key matches '$expectedRust'",
                    DnsProblem.BadName(expectedRust),
                    baseDraft.system(listOf(input, expectedRust)).dnsProblem(),
                )
            }
        }
    }

    @Test fun editorCasesReplayAgainstDnsDomainAndRoutingDraft() {
        val cases = loadFixture().objects("cases")
        assertTrue(cases.isNotEmpty())
        for (entry in cases) {
            val name = entry.getString("name")
            val mode = entry.getString("mode")
            val initial = entry.getJSONObject("initial").copy()
            val initialBefore = initial.toString()
            val edits = entry.objects("edits")
            val divergence = entry.optJSONObject("divergences")?.optJSONObject("kotlin")
            if (divergence != null) assertTrue("$name: empty divergence reason", divergence.string("reason").isNotBlank())
            val expectedDraft = divergence?.optJSONObject("expectedDraft") ?: entry.optJSONObject("expectedDraft")
            val expectedOutcome = divergence?.optJSONObject("outcome") ?: entry.getJSONObject("outcome")

            if (mode == "helper") {
                val working = initial.copy()
                var draft = DnsDomain.dnsDraft(working, domain = replay).toDraft()
                for (edit in edits) draft = applyHelperEdit(draft, edit)
                val composed = DnsDomain.dnsCompose(
                    original = working,
                    rows = draft.rows,
                    system = draft.system,
                    domesticDomainsAbsent = draft.domesticDomainsAbsent,
                    implicitOwnerId = draft.implicitOwnerId,
                    unsupported = draft.unsupported,
                    managedListIds = DnsDomain.listIds(working),
                    domain = replay,
                )
                if (expectedDraft != null) {
                    assertSameJson("$name (draft)", expectedDraft, draftJson(composed.placedRows, draft.system, draft.domesticDomainsAbsent))
                }
                if (expectedOutcome.getBoolean("ok")) {
                    assertTrue("$name: expected ok=true, got ${composed.issues}", composed.ok)
                    DnsDomain.applyDnsPatch(working, composed.set, composed.remove)
                    assertSameJson("$name (saved)", expectedOutcome.getJSONObject("saved"), working)
                } else {
                    assertFalse("$name: expected ok=false", composed.ok)
                    assertEquals("$name: empty set on failure", 0, composed.set.length())
                    assertTrue("$name: empty remove on failure", composed.remove.isEmpty())
                    val expectedCode = when (val issue = expectedOutcome.getString("issue")) {
                        "missingListOwner" -> "missingListOwner"
                        "unsupportedVersion" -> "unsupportedDnsLookups"
                        else -> issue
                    }
                    assertTrue("$name: expected $expectedCode in ${composed.issues}", composed.issues.any { it.code == expectedCode })
                    assertEquals("$name: original mutated on rejected Save", initialBefore, initial.toString())
                }
                continue
            }

            var draft = RoutingDraft.open(initial, domain = replay)
            var checkpoint: JSONObject? = null
            for (edit in edits) {
                val (next, nextCheckpoint) = applyEditorEdit(initial, draft, checkpoint, edit)
                draft = next; checkpoint = nextCheckpoint
            }
            if (expectedDraft != null) {
                assertSameJson("$name (draft)", expectedDraft, draftJson(draft.dnsRows, draft.dns.system, draft.dns.domesticDomainsAbsent))
            }
            if (expectedOutcome.getBoolean("ok")) {
                assertNull("$name: unexpected dnsProblem", draft.dnsProblem())
                val saved = draft.compose(strict = true)
                assertSameJson("$name (saved)", expectedOutcome.getJSONObject("saved"), saved)
                if (entry.optBoolean("projectCustomDns")) {
                    assertSameJson("$name (customDns)", entry.getJSONObject("expectedCustomDns"), DnsChoice.customFields(saved))
                    var customDraft = RoutingDraft.open(initial, customDns = true, domain = replay)
                    var customCheckpoint: JSONObject? = null
                    for (edit in edits) {
                        val (next, nextCheckpoint) = applyEditorEdit(initial, customDraft, customCheckpoint, edit)
                        customDraft = next; customCheckpoint = nextCheckpoint
                    }
                    assertSameJson("$name (customDns compose)", entry.getJSONObject("expectedCustomDns"), customDraft.compose(strict = true))
                }
            } else {
                when (val issue = expectedOutcome.getString("issue")) {
                    "noGeneral" -> assertEquals(name, DnsProblem.NoGeneral, draft.dnsProblem())
                    "emptySystem" -> assertEquals(name, DnsProblem.NoSystemName, draft.dnsProblem())
                    "invalidSystemName", "duplicateSystemName" -> assertTrue("$name: expected BadName", draft.dnsProblem() is DnsProblem.BadName)
                    "unsupportedVersion" -> assertEquals(name, DnsProblem.Unsupported, draft.dnsProblem())
                    "invalidHost", "duplicateHost", "emptyHostAddress", "invalidHostAddress" ->
                        assertTrue("$name: expected InvalidHost, got ${draft.dnsProblem()}", draft.dnsProblem() is DnsProblem.InvalidHost)
                    "blankDohUrl", "blankDouIp", "invalidResolver" ->
                        assertTrue("$name: expected InvalidResolver, got ${draft.dnsProblem()}", draft.dnsProblem() is DnsProblem.InvalidResolver)
                    "missingListOwner" -> assertEquals(name, DnsProblem.MissingListOwner, draft.dnsProblem())
                    else -> fail("$name: unexpected expectedOutcome.issue '$issue'")
                }
                val failure = assertThrows(name, AppFailure::class.java) { draft.compose(strict = true) }
                assertEquals(name, "invalid_input", failure.code)
                assertEquals("$name: original mutated on rejected Save", initialBefore, initial.toString())
            }
        }
    }
}
