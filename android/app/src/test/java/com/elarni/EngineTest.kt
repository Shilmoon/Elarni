package com.elarni

import com.elarni.Engine.Companion.Transport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class EngineTest {
    private data class Path(val name: String, val validated: Boolean, val transport: Transport)
    private fun pick(vararg paths: Path) = Engine.preferredPhysical(paths.toList(), Path::validated, Path::transport)?.name

    // Inside its own VPN (Only listed apps with none of its apps installed) the app's default network is the VPN, and the
    // physical networks come in no defined order: lookups and connect checks could take mobile data while the core used Wi-Fi.
    @Test fun physicalNetworkIsTheOneTheSystemWouldMakeTheDefault() {
        val wifi = Path("wifi", validated = true, Transport.WiFi)
        val mobile = Path("mobile", validated = true, Transport.Cellular)
        assertEquals("Validated Wi-Fi before validated mobile data", "wifi", pick(mobile, wifi))
        assertEquals("Validated Wi-Fi before validated mobile data, whatever the order", "wifi", pick(wifi, mobile))
        val unvalidated = Path("unvalidated wifi", validated = false, Transport.WiFi)
        assertEquals("Validated mobile data before Wi-Fi that is not validated", "mobile", pick(unvalidated, mobile))
        assertEquals("Validated mobile data before Wi-Fi that is not validated, whatever the order", "mobile", pick(mobile, unvalidated))
        assertEquals("Not validated: Wi-Fi before mobile data", "unvalidated wifi", pick(mobile.copy(validated = false), unvalidated))
        assertEquals("A single network is taken", "unvalidated wifi", pick(unvalidated))
        assertEquals("A single network is taken", "mobile", pick(mobile))
        assertNull("No physical network", pick())
    }

    // Wi-Fi listed first was taken over Ethernet, which the system's default prefers.
    @Test fun ethernetComesBeforeWiFiAndOtherNetworksLast() {
        val wifi = Path("wifi", validated = true, Transport.WiFi)
        val ethernet = Path("ethernet", validated = true, Transport.Ethernet)
        assertEquals("Validated Ethernet before validated Wi-Fi", "ethernet", pick(wifi, ethernet))
        assertEquals("Validated Ethernet before validated Wi-Fi, whatever the order", "ethernet", pick(ethernet, wifi))
        val unvalidated = ethernet.copy(name = "unvalidated ethernet", validated = false)
        assertEquals("Validated Wi-Fi before Ethernet that is not validated", "wifi", pick(unvalidated, wifi))
        assertEquals("Validated Wi-Fi before Ethernet that is not validated, whatever the order", "wifi", pick(wifi, unvalidated))
        val mobile = Path("mobile", validated = true, Transport.Cellular)
        val other = Path("other", validated = true, Transport.Other)
        assertEquals("Mobile data before another kind of network", "mobile", pick(other, mobile))
        assertEquals("Ethernet before every other kind", "ethernet", pick(other, mobile, wifi, ethernet))
        assertEquals("A validated network of another kind before mobile data that is not validated", "other", pick(mobile.copy(validated = false), other))
        val second = wifi.copy(name = "second wifi")
        assertEquals("Equal ones keep the list order", "wifi", pick(wifi, second))
        assertEquals("Equal ones keep the list order", "second wifi", pick(second, wifi))
    }
}
