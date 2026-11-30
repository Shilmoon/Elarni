package com.elarni

import org.json.JSONObject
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
    // A refused command left its code as the state's error after later commands worked, and Troubleshooting showed it beside
    // Connected. A command's failure marks its code when the connection is as it was; a later command that works clears it.
    @Test fun anErrorARefusedCommandLeftGoesWithTheNextCommandThatWorks() {
        assertEquals("per_app_needs_vpn", Repository.refusedMark("per_app_needs_vpn", before = "connected", after = "connected"))
        assertEquals("A new target that names no shown server", "per_app_target_missing", Repository.refusedMark("per_app_target_missing", "connected", "connected"))
        assertEquals("invalid_settings", Repository.refusedMark("invalid_settings", "disconnected", "disconnected"))
        assertNull("A command that moved the connection did more than refuse", Repository.refusedMark("connection_failed", "connected", "failed"))
        assertNull(Repository.refusedMark("per_app_none_installed", "connecting", "failed"))
        assertNull("A failed refresh's reconnect", Repository.refusedMark("fetch_failed", "connected", "connecting"))
        // The next command that works.
        assertNull(Repository.errorAfterSuccess("per_app_needs_vpn", refused = "per_app_needs_vpn"))
        assertNull(Repository.errorAfterSuccess("per_app_target_missing", refused = "per_app_target_missing"))
        assertEquals("A failed Connect was no refusal", "connection_failed", Repository.errorAfterSuccess("connection_failed", refused = null))
        assertEquals("Reported by the package watcher", "per_app_none_installed", Repository.errorAfterSuccess("per_app_none_installed", refused = null))
        // Any other report clears the mark, so the code it reports stays; a notice stays until the app has shown it.
        assertEquals("per_app_lockdown_off", Repository.errorAfterSuccess("per_app_lockdown_off", refused = null))
        assertEquals("per_app_lockdown_on", Repository.errorAfterSuccess("per_app_lockdown_on", refused = null))
        assertEquals("Another error replaced the refusal's", "per_app_target_missing", Repository.errorAfterSuccess("per_app_target_missing", refused = "invalid_settings"))
        assertNull("Already cleared", Repository.errorAfterSuccess(null, refused = "invalid_settings"))
        assertNull(Repository.errorAfterSuccess(null, refused = null))
    }
    // The snackbar read the state's error when it came to show it, so a command that worked right after a refusal cleared that
    // error first and the refusal's message never showed. Each event keeps the code and source it was reported with.
    @Test fun anEventKeepsItsMessageWhenALaterCommandClearsTheError() {
        val start = AppState(catalog = JSONObject())
        val refused = Repository.reported(start, "per_app_needs_vpn", source = null, refused = Repository.refusedMark("per_app_needs_vpn", "connected", "connected"))
        assertEquals(start.event + 1, refused.event)
        assertEquals("per_app_needs_vpn", refused.error)
        assertEquals("per_app_needs_vpn", refused.eventError)
        val worked = Repository.succeeded(refused)
        assertNull("Troubleshooting no longer lists it", worked.error)
        assertNull(worked.refused)
        assertEquals("The snackbar still shows it", "per_app_needs_vpn", worked.eventError)
        assertEquals("A command that works makes no event", refused.event, worked.event)
        // A failed refresh names its subscription with its event; the next event without one carries none.
        val fetched = Repository.succeeded(Repository.reported(worked, "fetch_failed", source = "subscription-1", refused = "fetch_failed"))
        assertNull(fetched.error)
        assertEquals("fetch_failed", fetched.eventError)
        assertEquals("subscription-1", fetched.eventSource)
        val next = Repository.reported(fetched, "invalid_settings", source = null, refused = null)
        assertEquals("invalid_settings", next.eventError)
        assertNull("An event without a source carries none", next.eventSource)
        assertNull(next.errorSource)
        // An error that was no refusal stays, as does its event's code.
        val connect = Repository.succeeded(Repository.reported(start, "connection_failed", source = null, refused = null))
        assertEquals("connection_failed", connect.error)
        assertEquals("connection_failed", connect.eventError)
        // Recent issues: the newest first, at most 40; a report without one, as when storage cannot open, adds none.
        val issues = (1..41).fold(start) { state, at -> Repository.reported(state, "code_$at", null, null, JSONObject().put("code", "code_$at")) }
        assertEquals(40, issues.issues.size)
        assertEquals("code_41", issues.issues.first().getString("code"))
        assertEquals(issues.issues, Repository.reported(issues, "storage_unavailable", null, null).issues)
    }
    // An event keeps its code after its error is cleared, so a screen opened later (Elarni closed with Back and opened again)
    // would show the last event once more: a notice already shown, or a refusal a later command cleared.
    @Test fun aScreenOpenedLaterShowsAnEarlierEventOnlyWhileItsErrorStands() {
        val start = AppState(catalog = JSONObject())
        assertNull("No event yet", Repository.eventMessage(start, opened = start.event))
        val refused = Repository.reported(start, "per_app_needs_vpn", null, "per_app_needs_vpn")
        val worked = Repository.succeeded(refused)
        assertEquals("An event after the screen opened shows, cleared or not", "per_app_needs_vpn", Repository.eventMessage(worked, opened = start.event))
        assertNull("Opened after a command cleared it", Repository.eventMessage(worked, opened = worked.event))
        assertEquals("Opened while it still stands", "per_app_needs_vpn", Repository.eventMessage(refused, opened = refused.event))
        val notice = Repository.reported(start, "per_app_lockdown_off", null, null)
        assertEquals("per_app_lockdown_off", Repository.eventMessage(notice, opened = notice.event))
        assertNull("A notice shown once, and so cleared, does not come back", Repository.eventMessage(notice.copy(error = null), opened = notice.event))
        val connect = Repository.reported(start, "connection_failed", null, null)
        assertEquals("A standing error shows on a screen opened later, as before", "connection_failed", Repository.eventMessage(connect, opened = connect.event))
        assertNull("A newer error replaced it", Repository.eventMessage(connect.copy(error = "invalid_settings"), opened = connect.event))
    }
}
