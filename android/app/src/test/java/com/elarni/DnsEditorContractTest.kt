package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File

/** Replays native/elarni-domain/tests/fixtures/dns_editor.json against DnsLookups and RoutingDraft (JVM only, no JNI). */
class DnsEditorContractTest {
    private fun loadFixture(): JSONObject = generateSequence(File(System.getProperty("user.dir") ?: ".").absoluteFile) { it.parentFile }
        .map { File(it, "native/elarni-domain/tests/fixtures/dns_editor.json") }.first { it.isFile }.let { JSONObject(it.readText()) }

    private fun draftJson(rows: List<DnsRow>, system: List<String>?, absent: Boolean) = JSONObject().apply {
        put("rows", JSONArray(rows.map { row ->
            JSONObject().put("type", row.type ?: JSONObject.NULL).put("url", row.url).put("ip", row.ip)
                .put("domains", row.domains?.let { JSONArray(it) } ?: JSONObject.NULL).put("lists", JSONArray(row.lists))
        }))
        put("system", system?.let { JSONArray(it) } ?: JSONObject.NULL)
        put("domesticDomainsAbsent", absent)
    }

    private fun assertSameJson(context: String, expected: JSONObject, actual: JSONObject) {
        assertTrue("$context\nExpected: $expected\nActual:   $actual", RoutingChanges.same(expected, actual))
    }

    private fun applyHelperEdit(profile: JSONObject, draft: DnsLookupsDraft, edit: JSONObject): DnsLookupsDraft = when (val op = edit.string("op")) {
        "addRow" -> draft.copy(rows = draft.rows + DnsRow(
            type = if (edit.isNull("type")) null else edit.optString("type", "DoU"),
            url = edit.optString("url", ""),
            ip = edit.optString("ip", ""),
            domains = if (edit.isNull("domains")) null else edit.strings("domains"),
        ))
        "removeRow" -> draft.copy(rows = draft.rows.toMutableList().apply { removeAt(edit.getInt("index")) })
        "moveRow" -> draft.copy(rows = draft.rows.toMutableList().apply {
            val i = edit.getInt("index"); add(i + edit.getInt("step"), removeAt(i))
        })
        "setRow" -> draft.copy(rows = draft.rows.mapIndexed { idx, row ->
            if (idx != edit.getInt("index")) row else row.copy(
                type = if (!edit.has("type")) row.type else if (edit.isNull("type")) null else edit.string("type"),
                url = if (edit.has("url")) edit.string("url") else row.url,
                ip = if (edit.has("ip")) edit.string("ip") else row.ip,
            )
        })
        "setSystem" -> draft.copy(system = if (edit.isNull("names")) null else edit.strings("names"))
        "setSources" -> { profile.put("ManagedSources", JSONArray(edit.objects("sources").map(JSONObject::copy))); draft }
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
                val before = checkpoint ?: RoutingDraft.open(initial).compose()
                val host = edit.string("host")
                val change = RoutingChanges.describe(before, draft.compose()).single { it.kind == ChangeKind.Removed && it.subject.contains(host) }
                RoutingDraft.load(change.revert(), draft) to checkpoint
            }
            "reload" -> RoutingDraft.load(draft.compose(), draft) to checkpoint
            else -> error("Unsupported editor op: $op")
        }

    @Test fun customDnsFieldsMatchSharedFixture() {
        assertEquals(loadFixture().strings("customDnsFields"), DnsChoice.CUSTOM_FIELDS)
    }

    @Test fun nameChecksMatchSharedFixture() {
        val checks = loadFixture().objects("nameChecks")
        assertTrue(checks.isNotEmpty())
        for (entry in checks) {
            val input = entry.getString("input")
            val expected = if (entry.isNull("key")) null else entry.getString("key")
            assertEquals("nameCheck '$input'", expected, DnsLookups.nameKey(input))
        }
    }

    @Test fun editorCasesReplayAgainstDnsLookupsAndRoutingDraft() {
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
                var draft = DnsLookups.read(working)
                for (edit in edits) draft = applyHelperEdit(working, draft, edit)
                if (expectedDraft != null) {
                    val placed = DnsLookups.place(draft, DnsLookups.listIds(working))
                    assertSameJson("$name (draft)", expectedDraft, draftJson(placed, draft.system, draft.domesticDomainsAbsent))
                }
                assertTrue("$name: helper expected ok=true on Kotlin", expectedOutcome.getBoolean("ok"))
                DnsLookups.write(working, draft)
                assertSameJson("$name (saved)", expectedOutcome.getJSONObject("saved"), working)
                continue
            }

            var draft = RoutingDraft.open(initial)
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
                }
            } else {
                when (expectedOutcome.getString("issue")) {
                    "noGeneral" -> assertEquals(name, DnsProblem.NoGeneral, draft.dnsProblem())
                    "emptySystem" -> assertEquals(name, DnsProblem.NoSystemName, draft.dnsProblem())
                    "invalidSystemName", "duplicateSystemName" -> assertTrue("$name: expected BadName", draft.dnsProblem() is DnsProblem.BadName)
                }
                val failure = assertThrows(name, AppFailure::class.java) { draft.compose(strict = true) }
                assertEquals(name, "invalid_input", failure.code)
                assertEquals("$name: original mutated on rejected Save", initialBefore, initial.toString())
            }
        }
    }
}
