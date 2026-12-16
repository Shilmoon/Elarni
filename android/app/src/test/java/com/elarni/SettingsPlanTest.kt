package com.elarni

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class SettingsPlanTest {
    private data class FixtureCase(val name: String, val payload: JSONObject, val response: JSONObject)

    private fun loadFixture(): List<FixtureCase> {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").canonicalFile
        var file: File? = null
        while (dir != null) {
            val candidate = File(dir, "native/elarni-domain/tests/fixtures/settings_plan.json")
            if (candidate.isFile) { file = candidate; break }
            dir = dir.parentFile
        }
        val fixture = JSONObject(requireNotNull(file) { "settings_plan.json fixture not found" }.readText())
        assertEquals(1, fixture.getInt("schemaVersion"))
        val cases = fixture.getJSONArray("cases")
        return (0 until cases.length()).map { index ->
            val item = cases.getJSONObject(index)
            FixtureCase(item.getString("name"), item.getJSONObject("payload"), item.getJSONObject("response"))
        }
    }

    @Test fun replaysEveryGoldenFixtureCaseWithoutJni() {
        val cases = loadFixture()
        assertTrue("expected at least 50 golden cases", cases.size >= 50)
        val counts = mutableMapOf<String, Int>()
        for (entry in cases) {
            val op = entry.payload.getString("op")
            counts[op] = (counts[op] ?: 0) + 1
            var sentOp: String? = null
            var sentPayload: JSONObject? = null
            val reply = Settings.plan(entry.payload) { operation, payload ->
                sentOp = operation
                sentPayload = payload
                entry.response
            }
            assertEquals(entry.name, "settingsPlan", sentOp)
            assertEquals(entry.name, Catalog.canonical(entry.payload), Catalog.canonical(sentPayload!!))
            assertEquals(entry.name, Catalog.canonical(entry.response), Catalog.canonical(reply))
        }
        assertEquals(1, counts["defaults"])
        assertTrue((counts["validate"] ?: 0) >= 40)
        assertTrue((counts["runtime"] ?: 0) >= 8)
    }

    @Test fun planRejectsMissingOrNonV1SchemaVersion() {
        val badReplies = listOf(
            obj("ok" to true),
            obj("schemaVersion" to 0, "ok" to true),
            obj("schemaVersion" to 2, "ok" to true),
            obj("schemaVersion" to "1", "ok" to true),
            obj("schemaVersion" to true, "ok" to true),
            obj("schemaVersion" to 1.0, "ok" to true),
        )
        for (bad in badReplies) {
            val failure = assertThrows(AppFailure::class.java) {
                Settings.plan(obj("op" to "defaults")) { _, _ -> bad }
            }
            assertEquals("invalid_settings", failure.code)
        }
    }

    @Test fun validatePortableMapsAndroidErrorCodesAndReturnsNormalizedFields() {
        val cases = loadFixture().associateBy { it.name }

        val validCase = cases.getValue("validate: explicit valid settings on android")
        val normalized = Settings.validatePortable(
            validCase.payload.getJSONObject("settings"),
            hasCredentials = true,
        ) { operation, payload ->
            assertEquals("settingsPlan", operation)
            assertEquals("validate", payload.getString("op"))
            assertEquals("android", payload.getString("platform"))
            assertTrue(payload.getBoolean("hasCredentials"))
            assertFalse(payload.getJSONObject("settings").has("inboundCredentialRef"))
            assertFalse(payload.getJSONObject("settings").has("inboundCredentials"))
            validCase.response
        }
        assertEquals(20890, normalized.getInt("socksPort"))
        assertEquals("firefox", normalized.getString("tlsFingerprint"))
        assertTrue(normalized.getBoolean("useDNSFromJSON"))

        val legacyProbe = cases.getValue("validate: legacy probeMode activeProxy migrates to proxy")
        val migrated = Settings.validatePortable(
            legacyProbe.payload.getJSONObject("settings"),
            hasCredentials = false,
        ) { _, _ -> legacyProbe.response }
        assertEquals("proxy", migrated.getString("probeMode"))

        val credsCase = cases.getValue("validate: allowLAN without inboundAuthEnabled requires credentials")
        val credsError = assertThrows(AppFailure::class.java) {
            Settings.validatePortable(credsCase.payload.getJSONObject("settings"), hasCredentials = true) { _, _ -> credsCase.response }
        }
        assertEquals("inbound_credentials_required", credsError.code)

        val wifiCase = cases.getValue("validate: trustedWiFiNetworks control character returns invalid_trusted_wifi")
        val wifiError = assertThrows(AppFailure::class.java) {
            Settings.validatePortable(wifiCase.payload.getJSONObject("settings"), hasCredentials = false) { _, _ -> wifiCase.response }
        }
        assertEquals("invalid_trusted_wifi", wifiError.code)

        val equalPortsCase = cases.getValue("validate: equal ports rejected on android even when httpInboundEnabled is false")
        val portError = assertThrows(AppFailure::class.java) {
            Settings.validatePortable(equalPortsCase.payload.getJSONObject("settings"), hasCredentials = false) { _, _ -> equalPortsCase.response }
        }
        assertEquals("invalid_settings", portError.code)
    }

    @Test fun runtimeAndRuntimePlanStripPreferencesKeepOsFieldsAndFollowPrecedence() {
        val cases = loadFixture().associateBy { it.name }

        val stripCase = cases.getValue("runtime: strips portable non-runtime preference and probe keys on android")
        val fullSettings = stripCase.payload.getJSONObject("settings").copy()
            .put("theme", "dark")
            .put("accent", "teal")
            .put("sort", "latency")
            .put("favoritesFirst", false)
            .put("expiryReminders", true)
            .put("onDemandEnabled", true)
            .put("disconnectOnSleep", true)
            .put("monitoringEnabled", true)
            .put("launchAtBoot", true)
            .put("updateFeedURL", "https://example.test/releases.json")
            .put("autoUpdate", false)
            .put("allowExternalControl", true)
            .put("connectOnUntrustedWiFi", true)
            .put("probeTimeout", 7)
            .put("probeMethod", "HEAD")
            .put("probeVariant", "double")
            .put("probeURL", "https://example.test/204")
            .put("probeExpectedStatus", 204)
            .put("probeExpectedBody", "")
            .put("xrayTunEnabled", true)
            .put("bootstrapDNS", "1.1.1.1")
            .put("perAppMode", "bypass")
            .put("perAppProcesses", org.json.JSONArray(listOf("com.example.app")))
            .put("perAppTargets", obj("com.example.app" to "direct"))
        val projected = Settings.runtime(fullSettings) { operation, payload ->
            assertEquals("settingsPlan", operation)
            assertEquals("runtime", payload.getString("op"))
            assertEquals("android", payload.getString("platform"))
            val sent = payload.getJSONObject("settings")
            for (osKey in listOf("theme", "accent", "bootstrapDNS", "xrayTunEnabled", "perAppMode", "perAppTargets", "onDemandEnabled", "updateFeedURL")) {
                assertFalse("OS-only key $osKey must not cross into settingsPlan", sent.has(osKey))
            }
            stripCase.response
        }
        for (key in listOf("theme", "accent", "sort", "favoritesFirst", "expiryReminders", "subscriptionAutoUpdateHours",
            "onDemandEnabled", "disconnectOnSleep", "monitoringEnabled", "launchAtBoot", "logLevel", "updateFeedURL",
            "autoUpdate", "allowExternalControl", "connectOnUntrustedWiFi", "trustedWiFiNetworks", "probeMode",
            "probeTimeout", "probeMethod", "probeVariant", "probeURL", "probeExpectedStatus", "probeExpectedBody")) {
            assertFalse("preference key $key must be stripped", projected.has(key))
        }
        assertEquals(10895, projected.getInt("socksPort"))
        assertTrue(projected.getBoolean("xrayTunEnabled"))
        assertEquals("1.1.1.1", projected.getString("bootstrapDNS"))
        assertEquals("bypass", projected.getString("perAppMode"))

        // buildDefaults consumes injected portable defaults from Rust while preserving Android-only defaults.
        val defaultsCase = cases.getValue("defaults: shared portable defaults")
        val changedDefaults = defaultsCase.response.copy().put("socksPort", 10999).put("idleTimeoutSeconds", 900)
        val built = Settings.buildDefaults(obj("theme" to "system", "xrayTunEnabled" to true, "bootstrapDNS" to "1.1.1.1")) { operation, payload ->
            assertEquals("settingsPlan", operation)
            assertEquals("defaults", payload.getString("op"))
            changedDefaults
        }
        assertEquals(10999, built.getInt("socksPort"))
        assertEquals(900, built.getInt("idleTimeoutSeconds"))
        assertEquals("system", built.getString("theme"))
        assertEquals("1.1.1.1", built.getString("bootstrapDNS"))

        val nodeCase = cases.getValue("runtime: nodeIpPreference overrides both profilePreferredIP and preferredIP")
        val plan = Settings.runtimePlan(
            nodeCase.payload.getJSONObject("settings"),
            nodeIpPreference = "automatic",
        ) { operation, payload ->
            assertEquals("settingsPlan", operation)
            assertEquals("automatic", payload.getString("nodeIpPreference"))
            nodeCase.response
        }
        assertEquals("automatic", plan.getString("effectivePreferredIp"))
        assertEquals("automatic", plan.getString("profilePreferredIp"))
        assertEquals("automatic", plan.getJSONObject("compilerRuntime").getString("preferredIp"))

        val draftCase = cases.getValue("runtime: inactive customDNS draft stripped from runtimeSettings and compilerRuntime")
        val draftPlan = Settings.runtimePlan(draftCase.payload.getJSONObject("settings")) { _, _ -> draftCase.response }
        assertFalse(draftPlan.getJSONObject("runtimeSettings").has("customDNS"))
        assertFalse(draftPlan.getJSONObject("compilerRuntime").has("customDns"))

        val activeCase = cases.getValue("runtime: active customDNS included in runtimeSettings and compilerRuntime")
        val activePlan = Settings.runtimePlan(activeCase.payload.getJSONObject("settings")) { _, _ -> activeCase.response }
        assertEquals("9.9.9.9", activePlan.getJSONObject("runtimeSettings").getJSONObject("customDNS").getString("RemoteDNSIP"))
        assertEquals("9.9.9.9", activePlan.getJSONObject("compilerRuntime").getJSONObject("customDns").getString("RemoteDNSIP"))

        // Explicit JSON nulls on portable keys are preserved so Rust retains its strict type checks.
        val nullPayload = Settings.portablePayload(obj("inboundAuthEnabled" to JSONObject.NULL, "theme" to "dark"))
        assertTrue(nullPayload.has("inboundAuthEnabled"))
        assertTrue(nullPayload.isNull("inboundAuthEnabled"))
        assertFalse(nullPayload.has("theme"))
    }
}
