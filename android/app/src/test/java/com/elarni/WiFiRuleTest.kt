package com.elarni

import org.junit.Assert.*
import org.junit.Test

class WiFiRuleTest {
    @Test fun aNameOnTheTrustedListStays() {
        assertFalse(WiFiRule.connects("Home", listOf("Home", "Office 5G")))
        assertTrue(WiFiRule.connects("Cafe", listOf("Home", "Office 5G")))
        assertTrue("Names match exactly", WiFiRule.connects("home", listOf("Home")))
    }

    @Test fun aNameAndroidHidesCountsAsUntrusted() {
        assertTrue(WiFiRule.connects(null, listOf("Home")))
    }

    @Test fun anEmptyTrustedListConnectsWithoutAName() {
        assertTrue(WiFiRule.connects(null, emptyList()))
        assertTrue(WiFiRule.connects("Home", emptyList()))
    }

    @Test fun selectWiFiPrefersCallbackThenActiveThenUnderlying() {
        assertEquals("new-wifi", WiFiRule.selectWiFi(listOf("old-wifi", "new-wifi"), preferred = "new-wifi", active = "old-wifi"))
        assertEquals("active-wifi", WiFiRule.selectWiFi(listOf("old-wifi", "active-wifi"), preferred = "gone-wifi", active = "active-wifi"))
        // While VPN is active, activeNetwork is the VPN (not in Wi-Fi candidates), so underlying physical Wi-Fi wins.
        assertEquals("underlying-wifi", WiFiRule.selectWiFi(listOf("stale-wifi", "underlying-wifi"), preferred = null, active = "vpn-net", underlying = "underlying-wifi"))
        assertEquals("first-wifi", WiFiRule.selectWiFi(listOf("first-wifi", "second-wifi"), preferred = null, active = null, underlying = null))
        assertNull(WiFiRule.selectWiFi<String>(emptyList(), preferred = "new-wifi"))
    }
}
