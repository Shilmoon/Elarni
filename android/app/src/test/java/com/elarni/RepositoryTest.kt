package com.elarni

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class RepositoryTest {
    // Android's Block connections without VPN blocks every app a split tunnel leaves out, so with it on the tunnel takes
    // every app and the core routes each by its rule. A switch while connected rebuilds the tunnel at the next 2 s tick.
    @Test fun lockdownSwitchWhileConnectedRebuildsTheTunnelBothWays() {
        fun switch(running: Boolean = true, splitsApps: Boolean = false, splitDropped: Boolean = false, lockdown: Boolean) =
            Repository.lockdownSwitch(running, splitsApps, splitDropped, lockdown)
        assertEquals("Lockdown on blocks the apps the split leaves out", true, switch(splitsApps = true, lockdown = true))
        assertEquals("Lockdown off brings back the split it dropped", false, switch(splitDropped = true, lockdown = false))
        assertNull("A split without lockdown fits", switch(splitsApps = true, lockdown = false))
        assertNull("A tunnel that dropped its split for lockdown fits while lockdown is on", switch(splitDropped = true, lockdown = true))
        assertNull("No lists at all: lockdown on changes nothing", switch(lockdown = true))
        assertNull("No lists at all: lockdown off changes nothing", switch(lockdown = false))
        for (lockdown in listOf(true, false)) for (splitsApps in listOf(true, false)) for (splitDropped in listOf(true, false))
            assertNull("Not running ($splitsApps, $splitDropped, $lockdown)", switch(running = false, splitsApps, splitDropped, lockdown))
        // Not built by the service, but the answer still follows the reading.
        assertEquals("Both flags, lockdown on", true, switch(splitsApps = true, splitDropped = true, lockdown = true))
        assertEquals("Both flags, lockdown off", false, switch(splitsApps = true, splitDropped = true, lockdown = false))
    }
    // The rebuilt tunnel's state says what changed. Turned off under Only listed apps with none of its apps installed, the
    // split lets no other app in, and the state says so, as for the app removed while connected.
    @Test fun lockdownSwitchSaysWhatChanged() {
        assertEquals("per_app_lockdown_on", Repository.lockdownNotice(on = true, noListedAppInstalled = false))
        assertEquals("Lockdown lets every app in, installed or not", "per_app_lockdown_on", Repository.lockdownNotice(on = true, noListedAppInstalled = true))
        assertEquals("per_app_lockdown_off", Repository.lockdownNotice(on = false, noListedAppInstalled = false))
        assertEquals("Off with none of the listed apps installed", "per_app_none_installed", Repository.lockdownNotice(on = false, noListedAppInstalled = true))
    }
}
