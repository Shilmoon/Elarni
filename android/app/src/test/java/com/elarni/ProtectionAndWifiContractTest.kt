package com.elarni

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Replays the shared cross-platform Wi-Fi trust and selection contract fixture
 * (`native/elarni-domain/tests/fixtures/protection_and_wifi.json`) purely on the JVM (zero JNI).
 */
class ProtectionAndWifiContractTest {
    private fun loadFixture() = fixture("protection_and_wifi.json").also { assertEquals(1, it.getInt("schemaVersion")) }

    private fun JSONObject.optionalString(key: String): String? =
        if (isNull(key)) null else getString(key)

    @Test fun replaysSharedWifiTrustCases() {
        val cases = loadFixture().getJSONArray("wifiTrustCases")
        assertTrue("expected wifiTrustCases in fixture", cases.length() >= 10)
        for (i in 0 until cases.length()) {
            val testCase = cases.getJSONObject(i)
            if (!testCase.getBoolean("onWiFi")) continue
            val name = testCase.getString("name")
            val trusted = testCase.getJSONArray("trusted").strings()
            val ssid = testCase.optionalString("ssid")
            val expectConnect = testCase.getBoolean("expectConnect")
            assertEquals(name, expectConnect, WiFiRule.connects(ssid, trusted))
        }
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
