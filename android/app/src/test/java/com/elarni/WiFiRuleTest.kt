package com.elarni

import org.junit.Assert.*
import org.junit.Test

class WiFiRuleTest {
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
