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

    @Test fun selectWiFiPrefersActiveAndUnderlyingOverSecondaryCallback() {
        // Dual-STA: secondary Wi-Fi callback must NOT override the active primary Wi-Fi network.
        assertEquals("primary-wifi", WiFiRule.selectWiFi(listOf("primary-wifi", "secondary-wifi"), active = "primary-wifi", underlying = null, callback = "secondary-wifi"))
        // While VPN is active, activeNetwork is the VPN (not in Wi-Fi candidates); the VPN's physical underlay Wi-Fi beats a secondary callback.
        assertEquals("underlay-wifi", WiFiRule.selectWiFi(listOf("secondary-wifi", "underlay-wifi"), active = "vpn-net", underlying = "underlay-wifi", callback = "secondary-wifi"))
        // When neither active nor underlay is a candidate Wi-Fi (e.g. cellular active while Wi-Fi just joined), callback wins.
        assertEquals("new-wifi", WiFiRule.selectWiFi(listOf("old-wifi", "new-wifi"), active = "cellular-net", underlying = "cellular-net", callback = "new-wifi"))
        // Fallback when none of active/underlay/callback match candidates.
        assertEquals("first-wifi", WiFiRule.selectWiFi(listOf("first-wifi", "second-wifi"), active = null, underlying = null, callback = "gone-wifi"))
        assertNull(WiFiRule.selectWiFi<String>(emptyList(), active = "primary-wifi", callback = "new-wifi"))
    }

    @Test fun broadcastJobRestoresCallbackNetworkHandleGracefully() {
        var invoked = false
        assertNull(BroadcastWorkJobService.restoreNetwork(null) { invoked = true; throw AssertionError("unexpected call") })
        assertFalse("Null handle must not invoke Network.fromNetworkHandle", invoked)

        var seenHandle: Long? = null
        assertNull(BroadcastWorkJobService.restoreNetwork(123456789L) { handle ->
            seenHandle = handle
            throw IllegalArgumentException("stale handle")
        })
        assertEquals(123456789L, seenHandle)
    }
}
