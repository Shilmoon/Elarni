package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/**
 * Replay of the `encodeProfile` cases of `native/elarni-domain/tests/fixtures/per_app_routing.json`
 * through [PerAppList], plus strict `schemaVersion == 1` enforcement checks of its wrappers and [Catalog.routeInstead].
 */
class PerAppRoutingTest {
    @Test fun replaysEncodeProfileFixtureCasesThroughPerAppList() {
        val encodeCases = fixtureCases("per_app_routing.json").filter { it.getJSONObject("payload").getString("op") == "encodeProfile" }
        assertTrue(encodeCases.isNotEmpty())
        for (entry in encodeCases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val response = entry.getJSONObject("response")
            val mode = payload.getString("mode")
            val processes = payload.strings("processes")
            val targets = payload.getJSONObject("targets")
            if (response.getBoolean("ok")) {
                val text = PerAppList.encodeProfile(mode, processes, targets) { op, req ->
                    assertEquals(name, "perAppRouting", op)
                    assertEquals(name, "encodeProfile", req.getString("op"))
                    response
                }
                assertEquals(name, response.getString("text"), text)
                val exported = PerAppList.encodeProfile(mode, processes, targets, allowEmpty = true) { _, req ->
                    assertEquals(name, true, req.getBoolean("allowEmpty"))
                    response
                }
                assertEquals(name, response.getString("text"), exported)
            } else {
                val err = runCatching {
                    PerAppList.encodeProfile(mode, processes, targets) { _, _ -> response }
                }.exceptionOrNull() as? AppFailure
                assertEquals(name, "invalid_per_app", err?.code)
            }
        }
    }

    @Test fun rejectsUnsupportedSchemaVersionAcrossAllKotlinWrappers() {
        val baseSettings = obj(
            "perAppMode" to "bypass",
            "perAppProcesses" to JSONArray(listOf("com.a.app")),
            "perAppTargets" to obj("com.a.app" to "node:s1"),
            "xrayTunEnabled" to true,
            "socksPort" to 10890,
            "httpPort" to 10891,
            "httpInboundEnabled" to false,
        )
        for (bad in listOf<Any?>(null, 0, 2, "1", true, 1.0, 1.5)) {
            val badDomain: (String, JSONObject) -> JSONObject = { _, _ ->
                JSONObject().apply {
                    if (bad != null) put("schemaVersion", bad)
                    put("ok", true)
                    put("changed", true)
                    put("targets", obj("com.a.app" to "routing"))
                    put("moved", JSONArray(listOf("com.a.app")))
                    put("text", "{}")
                    put("version", 1)
                    put("platform", "android")
                    put("mode", "bypass")
                    put("processes", JSONArray(listOf("com.a.app")))
                    put("cleanedMode", "bypass")
                    put("cleanedProcesses", JSONArray(listOf("com.a.app")))
                    put("cleanedTargets", obj("com.a.app" to "node:s1"))
                }
            }
            fun expectRejected(label: String, block: () -> Unit) {
                val err = runCatching(block).exceptionOrNull() as? AppFailure
                assertEquals("$label (schemaVersion=$bad)", "invalid_per_app", err?.code)
            }
            expectRejected("proxyProblem") { PerAppList.proxyProblem("socks5://127.0.0.1:1080", baseSettings, badDomain) }
            expectRejected("problem") { PerAppList.problem(listOf("com.a.app"), "com.elarni.debug", badDomain) }
            expectRejected("refusal") { PerAppList.refusal(JSONObject(baseSettings.toString()), "com.elarni.debug", badDomain) }
            expectRejected("profile") { PerAppList.profile("{}", baseSettings, "com.elarni.debug", badDomain) }
            expectRejected("encodeProfile") { PerAppList.encodeProfile("bypass", listOf("com.a.app"), JSONObject(), domain = badDomain) }
            expectRejected("routeInstead") { Catalog.routeInstead(JSONObject(baseSettings.toString()), listOf("s1"), badDomain) }
        }
    }

    @Test fun exportDraftRejects257PackagesWithoutThrowingOrOpeningPicker() {
        val packages256 = (1..256).map { "com.example.app$it" }
        val ok256 = PerAppList.exportDraft("bypass", packages256, emptyMap(), "com.elarni.debug")
        assertTrue("256 packages should export cleanly", ok256 is PerAppList.DraftExport.Ready)

        // Adding a 257th package via installed apps or recent connections must refuse cleanly without throwing.
        val packages257 = packages256 + "com.example.app257"
        val refused257 = PerAppList.exportDraft("bypass", packages257, emptyMap(), "com.elarni.debug")
        assertEquals(PerAppList.DraftExport.Refused(PerAppList.TooMany, null), refused257)

        // Encoder-level refusal (e.g. invalid target) is also caught without throwing.
        val refusedTarget = PerAppList.exportDraft(
            "bypass",
            listOf("com.example.app1"),
            mapOf("com.example.app1" to "proxy:https://127.0.0.1:1080"),
            "com.elarni.debug",
        )
        assertEquals(PerAppList.DraftExport.Refused(null, "invalid_per_app"), refusedTarget)

        // Domain failure during problem() validation is also caught inside exportDraft.
        val refusedDomain = PerAppList.exportDraft(
            "bypass",
            listOf("com.example.app1"),
            emptyMap(),
            "com.elarni.debug",
        ) { _, _ -> throw AppFailure("invalid_per_app") }
        assertEquals(PerAppList.DraftExport.Refused(null, "invalid_per_app"), refusedDomain)
    }
}
