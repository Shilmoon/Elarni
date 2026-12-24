package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.time.Instant

// What stays of saved settings when this version refuses one, checked by the rules that open a catalog.
class AcceptedSettingsTest {
    private val valid = obj("socksPort" to 10891, "httpPort" to 10890, "httpInboundEnabled" to true, "inboundAuthEnabled" to true, "allowLAN" to true,
        "xrayTunEnabled" to true, "includeAllNetworks" to true, "excludedRoutes" to JSONArray(listOf("10.0.0.0/8")),
        "perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf("com.example.first")), "perAppTargets" to JSONObject())
    private fun accepts(part: JSONObject): Boolean {
        val value = Settings.portableDefaults().merge(obj("xrayTunEnabled" to true, "includeAllNetworks" to false, "perAppMode" to "off",
            "perAppProcesses" to JSONArray(), "perAppTargets" to JSONObject())).merge(part)
        return value.opt("includeAllNetworks") is Boolean &&
            runCatching { Settings.validatePortable(value, hasCredentials = true); PerAppList.refusal(value, "com.elarni") }.let { it.isSuccess && it.getOrNull() == null }
    }
    private fun kept(change: JSONObject): JSONObject {
        val saved = valid.copy().merge(change)
        assertTrue(accepts(valid))
        assertFalse("The fixture is not refused", accepts(saved))
        return acceptedPart(saved, ::accepts)
    }
    private fun JSONObject.without(vararg keys: String) = copy().apply { keys.forEach(::remove) }
    private fun assertSame(expected: JSONObject, actual: JSONObject) = assertEquals(Catalog.canonical(expected), Catalog.canonical(actual))

    // The two ports trade the defaults' places, so each is refused without the other.
    @Test fun aRefusedSettingCostsOnlyItself() {
        assertSame(valid, kept(obj("tcpMaxConnections" to "many")))
        assertSame(valid, kept(obj("tcpMaxConnections" to -1, "preferredIP" to 7)))
    }
    @Test fun thePerAppFieldsStayTogether() =
        assertSame(valid.without("perAppMode", "perAppProcesses", "perAppTargets"), kept(obj("perAppProcesses" to JSONArray(listOf("not a package")))))
    @Test fun aRefusedLoginClosesTheLocalNetwork() =
        assertSame(valid.without("inboundAuthEnabled", "allowLAN"), kept(obj("inboundAuthEnabled" to "on")))
    @Test fun routeListsGoWithTheSwitchThatOverrodeThem() =
        assertSame(valid.without("includeAllNetworks", "excludedRoutes"), kept(obj("includeAllNetworks" to "strict", "includedRoutes" to JSONArray(listOf("10.0.0.0/8")))))

    @Test fun aFilePutAsideTakesAFreeName() {
        val directory = Files.createTempDirectory("aside").toFile()
        try {
            val file = File(directory, "catalog.v1.enc"); val now = Instant.parse("2026-12-23T04:05:06Z")
            assertEquals(File(directory, "catalog.v1.unreadable-20261223T040506Z.enc"), EncryptedStore.aside(file, now))
            for (attempt in 2..101) {
                EncryptedStore.aside(file, now).createNewFile()
                if (attempt <= 100) assertEquals(File(directory, "catalog.v1.unreadable-20261223T040506Z-$attempt.enc"), EncryptedStore.aside(file, now))
            }
            assertEquals("storage_unavailable", assertThrows(AppFailure::class.java) { EncryptedStore.aside(file, now) }.code)
        } finally { directory.deleteRecursively() }
    }
}
