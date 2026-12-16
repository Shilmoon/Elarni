package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Replays the shared cross-platform Wi-Fi trust and selection contract fixture
 * (`native/elarni-domain/tests/fixtures/protection_and_wifi.json`) purely on the JVM (zero JNI).
 */
class ProtectionAndWifiContractTest {
    private fun loadFixture(): JSONObject {
        val file = generateSequence(File(System.getProperty("user.dir") ?: ".").absoluteFile) { it.parentFile }
            .map { File(it, "native/elarni-domain/tests/fixtures/protection_and_wifi.json") }
            .firstOrNull { it.isFile } ?: error("protection_and_wifi.json not found")
        return JSONObject(file.readText()).also { assertEquals(1, it.getInt("schemaVersion")) }
    }

    private fun JSONArray.strings(): List<String> = (0 until length()).map { getString(it) }

    private fun JSONObject.optionalString(key: String): String? =
        if (isNull(key)) null else getString(key)

    @Test fun replaysSharedWifiTrustCases() {
        val cases = loadFixture().getJSONArray("wifiTrustCases")
        assertTrue("expected wifiTrustCases in fixture", cases.length() >= 10)
        var onWifiCount = 0
        var offWifiCount = 0
        for (i in 0 until cases.length()) {
            val testCase = cases.getJSONObject(i)
            val name = testCase.getString("name")
            val trusted = testCase.getJSONArray("trusted").strings()
            val onWiFi = testCase.getBoolean("onWiFi")
            val ssid = testCase.optionalString("ssid")
            val expectConnect = testCase.getBoolean("expectConnect")
            if (onWiFi) {
                onWifiCount++
                assertEquals(name, expectConnect, WiFiRule.connects(ssid, trusted))
            } else {
                offWifiCount++
                assertFalse("$name: lost/absent Wi-Fi must not connect", expectConnect)
                assertNull(
                    "$name: absent Wi-Fi yields no candidate to join",
                    WiFiRule.selectWiFi<String>(
                        candidates = emptyList(),
                        active = "cellular-net",
                        underlying = "cellular-net",
                        callback = "lost-wifi",
                    ),
                )
            }
        }
        assertTrue("expected on-Wi-Fi trust cases", onWifiCount >= 8)
        assertTrue("expected lost/off-Wi-Fi cases", offWifiCount >= 2)
    }

    @Test fun replaysSharedWifiSelectionCases() {
        val cases = loadFixture().getJSONArray("wifiSelectionCases")
        assertTrue("expected wifiSelectionCases in fixture", cases.length() >= 5)
        for (i in 0 until cases.length()) {
            val testCase = cases.getJSONObject(i)
            val name = testCase.getString("name")
            val candidates = testCase.getJSONArray("candidates").strings()
            val active = testCase.optionalString("active")
            val underlying = testCase.optionalString("underlying")
            val callback = testCase.optionalString("callback")
            val expected = testCase.optionalString("expect")
            assertEquals(
                name,
                expected,
                WiFiRule.selectWiFi(
                    candidates = candidates,
                    active = active,
                    underlying = underlying,
                    callback = callback,
                ),
            )
        }
    }
}
