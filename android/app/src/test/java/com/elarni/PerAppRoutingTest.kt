package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/**
 * Replay of `native/elarni-domain/tests/fixtures/per_app_routing.json`
 * through Android's [PerAppList], [Settings.perAppExport], [Catalog.routeInstead], and
 * [Catalog.restoreTargets] wrappers, plus strict `schemaVersion == 1` enforcement checks.
 */
class PerAppRoutingTest {
    private fun loadCases() = fixtureCases("per_app_routing.json")

    private fun settingsFor(payload: JSONObject) = JSONObject()
        .put("perAppMode", payload.optString("mode", "bypass"))
        .put("perAppProcesses", payload.optJSONArray("processes") ?: JSONArray())
        .put("perAppTargets", payload.optJSONObject("targets") ?: JSONObject())
        .put("xrayTunEnabled", payload.optBoolean("xrayTunEnabled", true))
        .put("socksPort", payload.optInt("socksPort", 10890))
        .put("httpPort", payload.optInt("httpPort", 10891))
        .put("httpInboundEnabled", payload.optBoolean("httpInboundEnabled", false))

    @Test fun fixtureCoversAllSixPerAppRoutingOperations() {
        val ops = loadCases().map { it.getJSONObject("payload").getString("op") }.toSet()
        assertEquals(
            setOf("validateProxy", "validateSettings", "encodeProfile", "decodeProfile", "deleteTargets", "remapTargets"),
            ops,
        )
    }

    @Test fun replaysValidateProxyFixtureCasesThroughPerAppList() {
        val cases = loadCases().filter { it.getJSONObject("payload").getString("op") == "validateProxy" }
        assertTrue(cases.isNotEmpty())
        for (entry in cases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val response = entry.getJSONObject("response")
            var sent: JSONObject? = null
            val actual = PerAppList.proxyProblem(payload.getString("text"), settingsFor(payload)) { op, req ->
                assertEquals(name, "perAppRouting", op)
                sent = req
                response
            }
            assertEquals(name, "validateProxy", sent?.getString("op"))
            assertEquals(name, payload.getString("text"), sent?.getString("text"))
            val expected = if (response.getBoolean("ok")) null else when (response.getString("problem")) {
                "scheme" -> PerAppList.ProxyProblem.Scheme
                "notLocal" -> PerAppList.ProxyProblem.NotOnDevice
                "noPort" -> PerAppList.ProxyProblem.NoPort
                "extra" -> PerAppList.ProxyProblem.NotOnlyAddress
                "ownPort" -> PerAppList.ProxyProblem.OwnPort
                else -> fail("unexpected problem in $name")
            }
            assertEquals(name, expected, actual)
        }
    }

    @Test fun replaysValidateSettingsFixtureCasesThroughPerAppList() {
        val cases = loadCases().filter {
            val p = it.getJSONObject("payload")
            p.getString("op") == "validateSettings" && p.getString("platform") == "android"
        }
        assertTrue(cases.isNotEmpty())
        for (entry in cases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val response = entry.getJSONObject("response")
            val self = payload.optString("selfPackage", "com.elarni.debug")
            if (payload.optBoolean("clean", false) || !payload.has("selfPackage")) {
                val settings = settingsFor(payload)
                val refusal = PerAppList.refusal(settings, self) { op, req ->
                    assertEquals(name, "perAppRouting", op)
                    assertEquals(name, "validateSettings", req.getString("op"))
                    response
                }
                val expected = if (response.getBoolean("ok")) null else when (response.getString("cause")) {
                    "count" -> "per_app_too_many"
                    "needsVpn" -> "per_app_needs_vpn"
                    "empty", "needsApp" -> "per_app_needs_app"
                    "ownPort" -> "per_app_proxy_own_port"
                    else -> "invalid_per_app"
                }
                assertEquals(name, expected, refusal)
                assertEquals(name, response.getString("cleanedMode"), settings.getString("perAppMode"))
                assertEquals(name, response.getJSONArray("cleanedProcesses").toString(), settings.getJSONArray("perAppProcesses").toString())
            } else {
                val problem = PerAppList.problem(payload.strings("processes"), self) { op, req ->
                    assertEquals(name, "perAppRouting", op)
                    assertEquals(name, "validateSettings", req.getString("op"))
                    response
                }
                val expected = if (response.getBoolean("ok")) null else when (response.getString("cause")) {
                    "ownApp" -> PerAppList.OwnApp
                    "count" -> PerAppList.TooMany
                    else -> PerAppList.NotAPackage(response.optString("rule"))
                }
                assertEquals(name, expected, problem)
            }
        }
    }

    @Test fun replaysDecodeAndEncodeProfileFixtureCasesThroughPerAppList() {
        val decodeCases = loadCases().filter { it.getJSONObject("payload").getString("op") == "decodeProfile" }
        assertTrue(decodeCases.isNotEmpty())
        for (entry in decodeCases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val response = entry.getJSONObject("response")
            val self = payload.optString("selfPackage", "com.elarni.debug")
            val settings = settingsFor(payload)
            if (response.getBoolean("ok")) {
                val decoded = PerAppList.profile(payload.getString("text"), settings, self) { op, req ->
                    assertEquals(name, "perAppRouting", op)
                    assertEquals(name, "decodeProfile", req.getString("op"))
                    response
                }
                assertEquals(name, response.getString("platform"), decoded.getString("platform"))
                assertEquals(name, response.getString("mode"), decoded.getString("mode"))
                assertEquals(name, response.getJSONArray("processes").toString(), decoded.getJSONArray("processes").toString())
            } else {
                val err = runCatching {
                    PerAppList.profile(payload.getString("text"), settings, self) { _, _ -> response }
                }.exceptionOrNull() as? AppFailure
                val expectedCode = when (response.getString("cause")) {
                    "tooLarge" -> "input_too_large"
                    "ownPort" -> "per_app_proxy_own_port"
                    else -> "invalid_per_app"
                }
                assertEquals(name, expectedCode, err?.code)
            }
        }

        val encodeCases = loadCases().filter { it.getJSONObject("payload").getString("op") == "encodeProfile" }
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

    @Test fun replaysDeleteAndRemapTargetsFixtureCasesThroughCatalogWithoutDroppingKeys() {
        for (entry in loadCases()) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val response = entry.getJSONObject("response")
            when (payload.getString("op")) {
                "deleteTargets" -> {
                    val originalTargets = JSONObject(payload.getJSONObject("targets").toString())
                    val settings = obj(
                        "perAppMode" to "bypass",
                        "perAppTargets" to originalTargets,
                    )
                    payload.optJSONArray("processes")?.let { settings.put("perAppProcesses", it) }
                    val deleted = payload.strings("deletedNodeIds")
                    val moved = Catalog.routeInstead(settings, deleted) { op, req ->
                        assertEquals(name, "perAppRouting", op)
                        assertEquals(name, "deleteTargets", req.getString("op"))
                        response
                    }
                    if (!response.getBoolean("changed")) {
                        assertSame(name, settings, moved)
                    } else {
                        val expectedTargets = response.getJSONObject("targets")
                        assertEquals(name, expectedTargets.keySet(), moved.getJSONObject("perAppTargets").keySet())
                        for (key in expectedTargets.keySet()) {
                            assertEquals("$name:$key", expectedTargets.getString(key), moved.getJSONObject("perAppTargets").getString(key))
                        }
                        assertEquals("$name never drops keys", originalTargets.keySet(), moved.getJSONObject("perAppTargets").keySet())
                    }
                }
                // remapTargets moved to catalogBackup (restorePlan), covered by CatalogBackupContractTest.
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
        var pickerOpened = false
        val ok256 = PerAppList.exportDraft("bypass", packages256, emptyMap(), "com.elarni.debug")
        assertTrue("256 packages should export cleanly", ok256 is PerAppList.DraftExport.Ready)

        // Adding a 257th package via installed apps or recent connections must refuse cleanly without throwing.
        val packages257 = packages256 + "com.example.app257"
        val refused257 = PerAppList.exportDraft("bypass", packages257, emptyMap(), "com.elarni.debug")
        if (refused257 is PerAppList.DraftExport.Ready) pickerOpened = true
        assertFalse("Oversized 257-package draft must not open file picker", pickerOpened)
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

    private fun JSONObject.keySet(): Set<String> = keys().asSequence().toSet()
}
