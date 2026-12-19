package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

class AutomationTest {
    @Before fun setUpDomain() { Automation.defaultDomain = RecoveryTestDomain::invoke }
    @After fun tearDownDomain() { Automation.defaultDomain = Native::domain }

    private fun ready() = Automation(JSONObject()).apply { intent = true; online = true }

    @Test fun lowestLatencySwitchesOnlyForAClearGain() {
        val automation = ready()
        val order = listOf("current", "other")
        fun choose(current: Double, other: Double, time: Double = 1000.0) =
            automation.choose("lowestLatency", order, "current", mapOf("current" to current, "other" to other), healthy = true, time = time)
        assertEquals("other", choose(200.0, 100.0))
        assertEquals("Under 20 ms is noise", "current", choose(100.0, 85.0))
        assertEquals("Under 20 % is noise", "current", choose(1000.0, 850.0))
        assertEquals("A tie keeps the server", "current", choose(100.0, 100.0))
        automation.lastSwitch = 950.0
        assertEquals("No switch within 60 s of the last one", "current", choose(200.0, 100.0))
        assertEquals("other", choose(200.0, 100.0, time = 1010.0))
    }

    @Test fun lowestLatencyLeavesAFailingServerAndKeepsAnUnscoredHealthyOne() {
        val automation = ready()
        val order = listOf("current", "slow")
        assertEquals("slow", automation.choose("lowestLatency", order, "current", mapOf("current" to 10.0, "slow" to 900.0), healthy = false, time = 0.0))
        assertEquals("current", automation.choose("lowestLatency", order, "current", mapOf("slow" to 5.0), healthy = true, time = 1000.0))
        assertNull(automation.choose("lowestLatency", order, "current", emptyMap(), healthy = false, time = 0.0))
    }

    @Test fun orderedFallbackTakesTheFirstPassingBackup() {
        val automation = ready()
        val order = listOf("a", "b", "c")
        assertEquals("a", automation.choose("orderedFallback", order, "a", mapOf("a" to 50.0, "b" to 10.0), healthy = true, time = 0.0))
        assertEquals("b", automation.choose("orderedFallback", order, "a", mapOf("a" to 50.0, "b" to 10.0, "c" to 5.0), healthy = false, time = 0.0))
        assertEquals("A backup that failed its probe has no score", "c", automation.choose("orderedFallback", order, "a", mapOf("c" to 5.0), healthy = false, time = 0.0))
        assertEquals("a", automation.choose("fixed", order, "a", mapOf("a" to 50.0), healthy = true, time = 0.0))
        assertNull(automation.choose("fixed", order, "a", mapOf("a" to 50.0, "b" to 1.0), healthy = false, time = 0.0))
    }

    @Test fun roundsSkipCoolingServersAndRotateThroughTheRest() {
        val automation = ready()
        val others = (1..12).map { "s$it" }
        val first = automation.round(listOf("current") + others, "current", 0.0)
        assertEquals(10, first.size)
        assertEquals("current", first.first())
        val second = automation.round(listOf("current") + others, "current", 0.0)
        assertEquals("current", second.first())
        assertEquals("Two rounds probe every backup", others.toSet(), (first + second).toSet() - "current")

        automation.cooldown["s1"] = 60.0
        automation.cooldown["s2"] = 90.0
        assertFalse(automation.round(listOf("current", "s1", "s2", "s3"), "current", 59.0).any { it in listOf("s1", "s2") })
        assertTrue("A cooldown ends at its time", "s1" in automation.round(listOf("current", "s1", "s2", "s3"), "current", 60.0))
    }

    @Test fun aRoundCutShortStartsTheNextAtItsFirstUnmeasuredServer() {
        val automation = ready()
        val order = (0..11).map { "n$it" }
        assertEquals(order.take(10), automation.round(order, "n0", 0.0))
        // The deadline left n4 and the servers after it unmeasured.
        automation.roundStopped("n4")
        assertEquals(listOf("n0") + (4..11).map { "n$it" } + "n1", automation.round(order, "n0", 0.0))
        assertEquals("A round that measured everything moves past it", "n2", automation.round(order, "n0", 0.0)[1])
    }

    @Test fun retriesBackOffThenExhaustTheEpisode() {
        val automation = ready()
        val retries = mutableListOf<Double>()
        var time = 0.0
        while (true) {
            automation.schedule(time)
            if (automation.exhausted) break
            assertEquals("retrying", automation.status)
            assertFalse("A retry waits for its time", automation.begin(automation.retryAt!! - 0.5))
            time = automation.retryAt!!
            retries.add(time)
            assertTrue(automation.begin(time))
        }
        assertEquals(listOf(1.0, 3.0, 7.0, 15.0, 31.0, 61.0), retries)
        assertEquals(6, automation.attempts)
        assertEquals("exhausted", automation.status)
        assertNull(automation.healthAt)
    }

    @Test fun anEpisodeEndsAfterTwoMinutes() {
        val automation = ready()
        automation.schedule(0.0)
        assertTrue(automation.begin(100.0))
        automation.schedule(100.0)
        assertTrue(automation.begin(automation.retryAt!!))
        automation.schedule(118.0)
        assertTrue("A retry past 120 s ends the episode", automation.exhausted)
    }

    @Test fun nothingRetriesOfflineAsleepOrWithoutIntent() {
        for (setup in listOf<Automation.() -> Unit>({ online = false }, { sleeping = true }, { intent = false })) {
            val automation = ready().apply(setup)
            automation.schedule(0.0)
            assertNull(automation.retryAt)
            assertFalse(automation.begin(10.0))
        }
        val healthy = ready()
        healthy.schedule(0.0); healthy.begin(1.0); healthy.healthy(5.0)
        assertEquals(0, healthy.attempts)
        assertEquals(5.0 + Automation.healthInterval, healthy.healthAt!!, 0.0)
    }

    @Test fun healthCheckWaitsForTrafficAfterAPass() {
        val automation = ready().apply { healthy(0.0) }
        var reads = 0
        assertFalse("Not due yet", automation.healthDue(Automation.healthInterval - 1, passed = true) { reads++; true })
        assertEquals("The counter is read only when a check is due", 0, reads)
        val due = Automation.healthInterval + 1
        assertFalse("A passing server that carried nothing since is not probed", automation.healthDue(due, passed = true) { reads++; false })
        assertEquals(1, reads)
        assertEquals("The next look is one interval later", due + Automation.healthInterval, automation.healthAt!!, 0.0)
        assertTrue("Traffic left since the pass", automation.healthDue(due + Automation.healthInterval, passed = true) { true })
        assertTrue("The last check failed", automation.healthDue(due + Automation.healthInterval, passed = false) { reads++; false })
        assertEquals("A failed check is repeated without reading the counter", 1, reads)
        automation.failures = 1
        assertTrue("A health failure is checked again", automation.healthDue(due + Automation.healthInterval, passed = true) { false })
    }

    @Test fun unattendedRecoveryWaitsLongerEachTime() {
        val automation = Automation(obj("exhausted" to true)).apply { intent = true; online = true }
        var time = 0.0
        val waits = mutableListOf<Double>()
        repeat(4) {
            val start = time
            automation.unattended(time)
            while (automation.exhausted) { time += 1.0; automation.unattended(time) }
            waits.add(time - start)
            automation.exhausted = true
        }
        assertEquals("Past TSPU's ~120 s SNI freeze, then longer", listOf(150.0, 300.0, 600.0, 600.0), waits)

        val offline = Automation(obj("exhausted" to true)).apply { intent = true; online = true }
        offline.unattended(0.0)
        offline.online = false; offline.unattended(100.0)
        offline.online = true; offline.unattended(149.0); offline.unattended(160.0)
        assertTrue("Going offline restarts the wait", offline.exhausted)
        offline.unattended(299.0)
        assertFalse(offline.exhausted)
    }

    @Test fun anInterruptedEpisodeStaysExhaustedAfterARestart() {
        assertFalse(Automation(JSONObject()).exhausted)
        assertTrue(Automation(obj("attempts" to 2)).exhausted)
        assertTrue(Automation(obj("interrupted" to true)).exhausted)
        val running = ready()
        running.schedule(0.0)
        assertTrue(Automation(running.episode()).exhausted)
    }

    // N9-01: the transfer check's schedule, with injected short timings instead of 5 s, 10 s and 15 min.
    private fun <T> shortTransferTimings(body: () -> T): T {
        TransferCheck.delay = 1.0; TransferCheck.recheck = 2.0; TransferCheck.interval = 30.0
        try { return body() } finally { TransferCheck.delay = 5.0; TransferCheck.recheck = 10.0; TransferCheck.interval = 900.0 }
    }

    @Test fun twoStallsInARowConfirmAndTheFirstIsCheckedAgainSoon() = shortTransferTimings {
        val check = TransferCheck()
        var reads = 0
        assertFalse("Nothing runs before a core is up", check.due(100.0) { reads++; 0L })
        check.started(100.0, "a:1")
        assertFalse("Not before the first delay", check.due(100.5) { reads++; 0L })
        assertTrue("The first check needs no traffic", check.due(101.0) { reads++; 0L })
        assertEquals(0, reads)
        assertFalse(check.record(TransferCheck.STALLED, 102.0, 10L))
        assertFalse("One stall is not confirmed", check.confirmed)
        assertFalse(check.due(103.0) { 10L })
        assertTrue("The recheck comes soon, traffic or not", check.due(104.0) { reads++; 10L })
        assertEquals("A recheck reads no counter", 0, reads)
        assertTrue("The second stall in a row confirms", check.record(TransferCheck.STALLED, 105.0, 10L))
        assertTrue(check.confirmed)
        assertFalse("It confirms once", check.record(TransferCheck.STALLED, 140.0, 20L))
        assertTrue(check.confirmed)
        assertFalse(check.record(TransferCheck.OK, 180.0, 30L))
        assertFalse("A passing check ends the stall", check.confirmed)
    }

    @Test fun anInconclusiveCheckNeitherCountsNorEndsARunOfStalls() = shortTransferTimings {
        val check = TransferCheck()
        check.started(0.0, "a:1")
        repeat(3) { check.record(TransferCheck.INCONCLUSIVE, 10.0 + it, 0L) }
        assertEquals(0, check.stalls)
        check.record(TransferCheck.STALLED, 20.0, 0L)
        check.record(TransferCheck.INCONCLUSIVE, 22.0, 0L)
        assertEquals("Inconclusive is no stall and no pass", 1, check.stalls)
        assertFalse("After it the next check waits the long interval", check.due(30.0) { 0L })
        assertTrue("A pending stall's next check needs no traffic", check.due(52.0) { 0L })
        assertTrue(check.record(TransferCheck.STALLED, 53.0, 0L))
    }

    @Test fun laterChecksRunWhileTheUplinkGrowsOrAStallWasSeen() = shortTransferTimings {
        val check = TransferCheck()
        check.started(0.0, "a:1")
        check.record(TransferCheck.OK, 1.0, 500L)
        assertFalse(check.due(30.0) { 900L })
        assertFalse("No traffic since the last check", check.due(31.0) { 500L })
        assertFalse("It looks again an interval later", check.due(60.0) { 900L })
        assertTrue("Traffic left since", check.due(61.0) { 900L })
        check.record(TransferCheck.STALLED, 62.0, 900L)
        assertTrue(check.record(TransferCheck.STALLED, 64.0, 900L))
        // Pages that hang send nothing, and only a passing check clears the stall.
        assertFalse(check.due(93.0) { 900L })
        assertTrue("A confirmed stall is checked on schedule without traffic", check.due(94.0) { 900L })
        check.record(TransferCheck.OK, 95.0, 900L)
        assertFalse(check.confirmed)
        assertFalse("After a pass, an idle interval is not checked", check.due(125.0) { 900L })
    }

    @Test fun noTrafficChecksAtOnceAndAStopEndsTheSchedule() = shortTransferTimings {
        val check = TransferCheck()
        check.noTraffic()
        assertFalse("Without a core nothing runs", check.due(0.0) { 0L })
        check.started(0.0, "a:1")
        check.record(TransferCheck.OK, 1.0, 0L)
        assertFalse(check.due(2.0) { 0L })
        check.noTraffic()
        assertTrue("Liveness found no traffic: at once", check.due(2.0) { 0L })
        check.record(TransferCheck.INCONCLUSIVE, 3.0, 0L)
        assertFalse("Once", check.due(4.0) { 0L })
        check.record(TransferCheck.STALLED, 5.0, 0L); check.record(TransferCheck.STALLED, 7.0, 0L)
        check.stopped()
        assertFalse(check.confirmed)
        assertFalse(check.due(1000.0) { 1L })
        check.started(1000.0, "a:1")
        assertEquals("A new core starts over", 0, check.stalls)
        assertTrue(check.due(1001.0) { 0L })
    }

    // A check takes up to about 20 s; the tick goes on every 2 s meanwhile and reads the verdict on a later pass.
    @Test fun aCheckRunsBesideTheTickWhichKeepsItsPace() = shortTransferTimings {
        val check = TransferCheck()
        check.started(0.0, "a:1")
        assertTrue(check.due(1.0) { 0L })
        val pending = check.begin(0L)
        val release = java.util.concurrent.CountDownLatch(1)
        val runner = Thread { release.await(); pending.finish(TransferCheck.STALLED) }.apply { start() }
        var ticks = 0
        for (time in generateSequence(3.0) { it + 2.0 }.takeWhile { it <= 41.0 }) {
            assertNull("No verdict while the check runs", check.takeVerdict(0L))
            assertFalse("No second check while one runs", check.due(time) { ticks.toLong() })
            if (time == 21.0) check.noTraffic()
            ticks++
        }
        assertEquals("Twenty ticks went by while the check ran", 20, ticks)
        release.countDown(); runner.join(5000)
        assertEquals("The next tick reads the verdict", TransferCheck.STALLED, check.takeVerdict(0L))
        assertNull("Once", check.takeVerdict(0L))
        assertFalse(check.record(TransferCheck.STALLED, 43.0, 0L))
        assertTrue("Its recheck follows as usual", check.due(45.0) { 0L })
        // A check that outlives its core says nothing about the next one, and the next waits for it to end.
        val old = check.begin(0L)
        check.stopped(); check.started(50.0, "a:1")
        assertFalse(check.due(52.0) { 0L })
        old.finish(TransferCheck.STALLED)
        assertNull("Its verdict is dropped", check.takeVerdict(0L))
        assertEquals(0, check.stalls)
        assertTrue("The new core's check starts", check.due(52.0) { 0L })
    }

    @Test fun recoveryRestartsAServerOncePerStallEpisode() = shortTransferTimings {
        val check = TransferCheck()
        fun confirm(time: Double) { check.record(TransferCheck.STALLED, time, 0L); check.record(TransferCheck.STALLED, time + 2, 0L) }
        check.started(0.0, "a:1"); confirm(1.0)
        assertTrue("The first restart for a stall is allowed", check.mayRestart("a:1"))
        check.restarting("a:1"); check.stopped(); check.started(10.0, "a:1"); confirm(11.0)
        assertTrue(check.confirmed)
        assertFalse("Stalled again after it: no second restart", check.mayRestart("a:1"))
        assertTrue("Another server may restart", check.mayRestart("b:1"))
        check.record(TransferCheck.INCONCLUSIVE, 40.0, 0L)
        assertFalse("An inconclusive check ends nothing", check.mayRestart("a:1"))
        check.record(TransferCheck.OK, 80.0, 0L)
        assertTrue("A passing check ends the episode", check.mayRestart("a:1"))
        check.restarting("a:1"); check.stopped(); check.started(90.0, "b:1")
        assertTrue("Another server ran", check.mayRestart("a:1"))
        check.restarting("a:1"); check.stopped(); check.started(100.0, "a:2")
        assertTrue("A changed server is another server", check.mayRestart("a:1"))
        check.restarting("a:1"); check.pathChanged()
        assertTrue("The network path changed", check.mayRestart("a:1"))
    }

    // A stall seen on the old network path says nothing about the new one: Wi-Fi to mobile data must not leave a server
    // marked as stalled, or failing its health check, for what Wi-Fi did.
    @Test fun aNetworkPathChangeClearsTheStallsSeenOnTheOldPath() = shortTransferTimings {
        val check = TransferCheck()
        check.started(0.0, "a:1")
        check.record(TransferCheck.STALLED, 1.0, 0L); check.record(TransferCheck.STALLED, 3.0, 0L)
        assertTrue(check.confirmed)
        check.pathChanged()
        assertFalse("A stall confirmed on the old path is none on the new one", check.confirmed)
        assertEquals(0, check.stalls)
        check.record(TransferCheck.STALLED, 40.0, 0L)
        check.pathChanged()
        check.record(TransferCheck.STALLED, 50.0, 0L)
        assertFalse("One stall on each path is no run of two", check.confirmed)
        assertEquals(1, check.stalls)
    }

    // A check that began on the old path ends after the change: its verdict belongs to that path's generation and is dropped,
    // so it neither confirms a stall on the new path nor stands in for a check of it.
    @Test fun aCheckThatBeganBeforeAPathChangeIsDropped() = shortTransferTimings {
        val check = TransferCheck()
        check.started(0.0, "a:1")
        check.record(TransferCheck.STALLED, 1.0, 0L)
        assertTrue(check.due(3.0) { 0L })
        val old = check.begin(0L)
        check.pathChanged()
        old.finish(TransferCheck.STALLED)
        assertNull("The old path's verdict is dropped", check.takeVerdict(0L))
        assertEquals(0, check.stalls)
        assertTrue("A check of the new path starts", check.due(4.0) { 0L })
        val fresh = check.begin(0L)
        fresh.finish(TransferCheck.STALLED)
        assertEquals("The new path's verdict counts", TransferCheck.STALLED, check.takeVerdict(0L))
        assertFalse(check.record(TransferCheck.STALLED, 5.0, 0L))
        // A change while no check runs drops nothing the next check says.
        check.pathChanged()
        assertTrue(check.due(6.0) { 0L })
        check.begin(0L).finish(TransferCheck.OK)
        assertEquals(TransferCheck.OK, check.takeVerdict(0L))
    }

    // Review-2 finding 14: the transfer check's path is the one the network callback tells the core about, the selected
    // network and its link. A gateway that changed on it is a new route, where a stall seen before counts for nothing; a
    // standby network that came changes nothing the core's sockets take, and the stall evidence stays.
    @Test fun theTransferCheckFollowsTheSelectedPathTheCoreIsToldAbout() = shortTransferTimings {
        fun stallPending(): Triple<NetworkWatch, TransferCheck, TransferCheck.Pending> {
            val watch = NetworkWatch()
            watch.available(1); watch.capabilities(1, "wifi:true"); watch.link(1, "wlan0 10.0.0.5/24 0.0.0.0/0>10.0.0.1@wlan0:1")
            assertFalse("The first reading tells the core nothing", watch.changed(used = 1, selected = 1))
            val check = TransferCheck(); check.path(watch.generation)
            check.started(0.0, "a:1"); check.record(TransferCheck.STALLED, 1.0, 0L)
            assertTrue(check.due(3.0) { 0L })
            return Triple(watch, check, check.begin(watch.generation))
        }
        val (watch, check, pending) = stallPending()
        assertTrue(watch.link(1, "wlan0 10.0.0.5/24 0.0.0.0/0>10.0.0.254@wlan0:1"))
        assertTrue("A gateway-only change on the selected network tells the core", watch.changed(link = 1, used = 1, selected = 1))
        check.path(watch.generation)
        pending.finish(TransferCheck.STALLED)
        assertNull("The stall measured on the old route is dropped", check.takeVerdict(watch.generation))
        assertFalse(check.confirmed)
        assertEquals("The old route's stall counts for nothing on the new one", 0, check.stalls)

        val (standby, kept, running) = stallPending()
        assertTrue(standby.available(2)); standby.capabilities(2, "cellular:true"); standby.link(2, "rmnet0 100.64.0.9/30 0.0.0.0/0>100.64.0.10@rmnet0:1")
        assertFalse("A standby network tells the core nothing", standby.changed(used = 1, selected = 1))
        kept.path(standby.generation)
        running.finish(TransferCheck.STALLED)
        assertEquals("The stall on the unchanged path counts", TransferCheck.STALLED, kept.takeVerdict(standby.generation))
        assertTrue("The second stall in a row confirms", kept.record(TransferCheck.STALLED, 5.0, 0L))
        assertTrue(kept.confirmed)
    }

    @Test fun oneTargetThatPassesWinsAndOnlyAnsweringTargetsCount() {
        val ok = TransferCheck.OK; val stalled = TransferCheck.STALLED; val inconclusive = TransferCheck.INCONCLUSIVE
        assertEquals(ok, TransferCheck.combine(listOf(stalled, ok)))
        assertEquals(stalled, TransferCheck.combine(listOf(stalled, stalled)))
        assertEquals("A target that did not answer says nothing", stalled, TransferCheck.combine(listOf(inconclusive, stalled)))
        assertEquals(inconclusive, TransferCheck.combine(listOf(inconclusive, inconclusive)))
        assertEquals(inconclusive, TransferCheck.combine(emptyList()))
    }

    @Test fun aCoreThatStopsByItselfRestartsTwiceInTenMinutesAtMost() {
        val restarts = CrashRestarts()
        assertTrue(restarts.allow(0.0))
        assertTrue(restarts.allow(30.0))
        assertFalse("A third within ten minutes of the first", restarts.allow(599.0))
        assertTrue("Ten minutes after the first, the refused one counted for nothing", restarts.allow(600.0))
        assertFalse("Two in the last ten minutes again", restarts.allow(629.0))
        assertTrue(restarts.allow(630.0))
        val quiet = CrashRestarts()
        assertTrue(quiet.allow(0.0))
        assertTrue("One stop an hour always restarts", quiet.allow(3600.0) && quiet.allow(7200.0) && quiet.allow(10800.0))
    }

    @Test fun aStartAtBootTriesAgainAfterGrowingDelaysForTwoMinutes() {
        val retry = StartRetry()
        assertNull(retry.retryAt)
        val tries = mutableListOf<Double>()
        var time = 0.0
        while (retry.failed(time)) { tries.add(retry.retryAt!!); time = retry.retryAt!! }
        assertEquals("2, 4, 8, 16, then 30 s; the last try may come at the end of the window", listOf(2.0, 6.0, 14.0, 30.0, 60.0, 90.0, 120.0), tries)
        assertNull("Given up", retry.retryAt)
        assertFalse(retry.due(1000.0))
        // A failure that took its lookup's 5 s counts from when it ended, and the window from the first failure.
        val slow = StartRetry()
        assertTrue(slow.failed(5.0)); assertEquals(7.0, slow.retryAt!!, 0.0)
        assertTrue(slow.failed(12.0)); assertEquals(16.0, slow.retryAt!!, 0.0)
        assertFalse(slow.due(15.9)); assertTrue(slow.due(16.0)); assertTrue(slow.due(17.0))
    }

    @Test fun aNetworkThatComesBringsTheWaitingTryForwardWithinTheWindow() {
        val retry = StartRetry()
        retry.networkAvailable(1.0)
        assertNull("Nothing waits, so nothing is due", retry.retryAt)
        retry.failed(0.0); retry.failed(2.0)
        assertEquals(6.0, retry.retryAt!!, 0.0)
        retry.networkAvailable(3.0)
        assertTrue(retry.due(3.0))
        retry.networkAvailable(5.0)
        assertEquals("Never later than it was", 3.0, retry.retryAt!!, 0.0)
        // A network that keeps coming and going cannot stretch the attempts past the window.
        var time = 3.0
        while (retry.failed(time)) { retry.networkAvailable(time + 0.5); time = retry.retryAt!! }
        assertTrue("Last try at $time", time <= StartRetry.WINDOW)
        // A later start counts its own window.
        assertTrue(retry.failed(500.0))
        assertEquals(502.0, retry.retryAt!!, 0.0)
        retry.reset()
        assertNull(retry.retryAt)
        assertTrue(retry.failed(600.0)); assertEquals("A reset starts the delays over", 602.0, retry.retryAt!!, 0.0)
    }

    @Test fun onlyAStartTheNetworkCouldFixWaits() {
        val unanswered = AppFailure("connection_failed", java.net.UnknownHostException("server.example"))
        assertTrue("The server's name had no answer", StartRetry.retryable(unanswered, offline = false))
        assertTrue("A download's lookup failed", StartRetry.retryable(AppFailure("dns_failed"), offline = false))
        assertTrue("A network change cancelled a download", StartRetry.retryable(AppFailure("fetch_cancelled"), offline = false))
        assertFalse("Online, a refused start is the server's", StartRetry.retryable(AppFailure("connection_failed"), offline = false))
        assertFalse(StartRetry.retryable(AppFailure("fetch_failed"), offline = false))
        assertTrue("Without a network, the start could not get anywhere", StartRetry.retryable(AppFailure("connection_failed"), offline = true))
        assertTrue(StartRetry.retryable(AppFailure("fetch_failed"), offline = true))
        for (code in listOf("invalid_settings", "per_app_none_installed", "vpn_consent_required", "no_selection", "storage_unavailable", "vpn_network_unavailable", "unsupported_profile"))
            assertFalse("$code fails the same way again", StartRetry.retryable(AppFailure(code), offline = true))
        assertFalse(StartRetry.retryable(IllegalStateException("unexpected"), offline = true))
    }

    @Test fun onlyAStartAtBootOrByAlwaysOnWaitsForTheNetwork() {
        fun waits(action: String?, restarted: Boolean = false, boot: Boolean = false, alwaysOn: Boolean = false) =
            ElarniVpnService.waitsForNetwork(action, restarted, boot, alwaysOn)
        // With Elarni as the always-on VPN, a server name with a typo must not show Connecting for 2 minutes.
        assertFalse("A Connect from the app, tile or widget", waits(ElarniVpnService.CONNECT, alwaysOn = true))
        assertFalse("A VPN the system ended along with its process, brought back", waits(null, alwaysOn = true))
        assertTrue("Android's own always-on start", waits(android.net.VpnService.SERVICE_INTERFACE))
        assertTrue("The always-on service's sticky restart", waits(null, restarted = true, alwaysOn = true))
        assertFalse("A sticky restart without always-on", waits(null, restarted = true))
        assertTrue("Connect after device restart", waits(ElarniVpnService.CONNECT, boot = true))
        assertFalse(waits(ElarniVpnService.CONNECT))
    }

    @Test fun aWaitingStartsLookupsShareOneDeadlineAndKeepTheFailureItRetriesOn() {
        val pool = java.util.concurrent.Executors.newCachedThreadPool()
        val never = java.util.concurrent.CountDownLatch(1)
        try {
            val loopback = java.net.InetAddress.getByAddress("answered.example", byteArrayOf(127, 0, 0, 1))
            fun query(answer: () -> List<java.net.InetAddress>) = pool.submit<List<java.net.InetAddress>> { answer() }
            val silent = (1..3).map { index -> "silent$index.example" to query { never.await(); emptyList() } }
            val lookups = Lookups(mapOf("answered.example" to query { listOf(loopback) },
                "nxdomain.example" to query { throw java.net.UnknownHostException("nxdomain.example") }) + silent)
            val started = System.nanoTime()
            val answers = lookups.await(timeoutMs = 300)
            val elapsed = (System.nanoTime() - started) / 1_000_000
            assertEquals(listOf(loopback), answers.getValue("answered.example").getOrThrow())
            // The start reads these as names without an answer, which the network coming up may give.
            for (name in listOf("nxdomain.example") + silent.map { it.first }) {
                val failure = answers.getValue(name).exceptionOrNull()
                assertTrue("$name: $failure", failure is Exception && Engine.lookupFailed(failure))
            }
            assertTrue("Three silent names wait 300 ms together, not one after another: $elapsed ms", elapsed in 300L until 800L)
            assertTrue("A query past the deadline is cancelled", silent.all { it.second.isCancelled })
        } finally { never.countDown(); pool.shutdownNow() }
    }

    @Test fun aServerNameWithoutAnAnswerIsALookupFailure() {
        assertTrue("No answer in 5 s", Engine.lookupFailed(java.util.concurrent.TimeoutException()))
        assertTrue("No answer at all", Engine.lookupFailed(java.util.concurrent.ExecutionException(java.net.UnknownHostException("server.example"))))
        assertFalse(Engine.lookupFailed(java.util.concurrent.ExecutionException(SecurityException("no INTERNET"))))
        assertFalse("A blocked host mapping", Engine.lookupFailed(AppFailure("connection_failed")))
    }

    // Review-2 finding 11: the tick holds the repository's lock while it probes. A move to working network B reaches the core
    // at once, as the callback advances the path generation before it waits for that lock, but reaches the repository only
    // after the probe. The probe's failure, measured on A, must not be the second one in a row that restarts the core.
    @Test fun aLivenessFailureMeasuredOnTheOldNetworkDoesNotRestartTheCore() {
        val server = "a:1"
        var path = 0L
        val check = LivenessCheck()
        check.path(path)
        assertFalse(check.checked(server, true, 0.0))
        assertFalse("One failure on A", check.checked(server, false, 60.0))
        assertEquals(60.0, check.at)
        val begun = path
        path++
        check.path(path)
        assertFalse("The second failure, measured on A while the core moved to B, is dropped", check.counts(begun))
        assertNull("B is checked afresh at the next tick", check.at)
        assertTrue(check.counts(path))
        assertFalse("B works: no restart", check.checked(server, true, 62.0))

        // A move the repository processed drops the old path's failures: one on A and one on B are no run of two.
        val moved = LivenessCheck()
        moved.path(0)
        moved.checked(server, true, 0.0)
        assertFalse(moved.checked(server, false, 60.0))
        moved.path(1)
        assertFalse("One failure on B after one on A", moved.checked(server, false, 62.0))
        assertTrue("A second on B restarts", moved.checked(server, false, 122.0))
        moved.path(1)
        moved.reset()
        assertNull("A new core is checked at once", moved.at)
    }

    /** Wi-Fi (network 1), which the core uses and the system selects, with mobile data (2) standing by. */
    private fun wifiWithMobileStandby() = NetworkWatch().apply {
        available(1); capabilities(1, "wifi:true"); link(1, "wlan0 10.0.0.5/24 0.0.0.0/0>10.0.0.1@wlan0:1")
        available(2); capabilities(2, "cellular:true"); link(2, "rmnet0 100.64.0.9/30 0.0.0.0/0>100.64.0.10@rmnet0:1")
        assertFalse(changed(used = 1, selected = 1))
        defaultAvailable(1)
    }

    // Review-3 finding 35 (a): the default network's move is published as the callback accepts it, not by a coroutine it
    // launches, so a check that the repository runs meanwhile knows its result came from the old path.
    @Test fun theDefaultNetworkMovingPublishesThePathChangeAsTheCallbackAcceptsIt() {
        val watch = wifiWithMobileStandby()
        val before = watch.generation
        assertTrue(watch.defaultAvailable(2))
        assertEquals("Published by the callback itself", before + 1, watch.generation)
        assertFalse(watch.defaultAvailable(2))
        assertFalse(watch.defaultLost(1))
        assertEquals("A repeat, or the old default's loss after the move, changes nothing", before + 1, watch.generation)
        assertTrue(watch.defaultLost(2))
        assertEquals("No default network", before + 2, watch.generation)
    }

    // Review-3 finding 35 (b): liveness decides a restart on Wi-Fi (A); the path moves to mobile data (B), where the core
    // works, while the restart's preparation looks the server up. The decision goes with the start to its first change of
    // the runtime, the stop of the running core (Engine.start), and is dropped there: zero stops, the core runs on. The same
    // for a failover round, which probes candidates for up to 60 s before it switches.
    @Test fun aRestartOrSwitchDecidedOnTheOldPathIsDroppedBeforeItStopsTheCore() {
        val watch = wifiWithMobileStandby()
        val server = "a:1"
        val liveness = LivenessCheck(); liveness.path(watch.generation)
        assertFalse(liveness.checked(server, true, 0.0))
        assertFalse(liveness.checked(server, false, 60.0))
        val begun = watch.generation
        assertTrue(liveness.counts(begun))
        assertTrue("The second failure on A decides a restart", liveness.checked(server, false, 120.0))
        val restart = PathDecision(watch, begun)
        val stops = java.util.concurrent.atomic.AtomicInteger()
        val dropped = java.util.concurrent.atomic.AtomicReference<Exception?>()
        val preparing = java.util.concurrent.CountDownLatch(1); val release = java.util.concurrent.CountDownLatch(1)
        // A start in Engine.start's order: the decision holds as it begins; its preparation (DNS) waits here; then the
        // decision is checked once more, and only then is the running core stopped.
        val start = Thread {
            try {
                restart.check()
                preparing.countDown(); release.await()
                restart.check(); stops.incrementAndGet()
            } catch (error: Exception) { dropped.set(error) }
        }.apply { start() }
        assertTrue(preparing.await(5, java.util.concurrent.TimeUnit.SECONDS))
        // B: the default moves, and A leaves; each callback publishes its change while the restart holds the lock.
        assertTrue(watch.defaultAvailable(2))
        assertTrue(watch.changed(left = 1, used = 1, selected = 2))
        release.countDown(); start.join(5000)
        assertEquals("Zero stops: the core still runs", 0, stops.get())
        assertEquals(PathDecision.MOVED, (dropped.get() as? AppFailure)?.code)

        // On B, failover's health check fails three times and its candidate round begins; B's gateway changes meanwhile.
        val automation = ready()
        val decided = PathDecision(watch, watch.generation)
        assertEquals(listOf("a", "b"), automation.round(listOf("a", "b"), "a", 200.0))
        assertTrue(watch.link(2, "rmnet0 100.64.0.9/30 0.0.0.0/0>100.64.0.11@rmnet0:1"))
        assertTrue(watch.changed(link = 2, used = 2, selected = 2))
        assertEquals("b", automation.choose("orderedFallback", listOf("a", "b"), "a", mapOf("b" to 40.0), healthy = false, time = 260.0))
        assertFalse("The round's winner does not replace the server", decided.current)
        assertEquals(PathDecision.MOVED, runCatching { decided.check() }.exceptionOrNull().let { (it as? AppFailure)?.code })
        // A decision on the path as it still is holds.
        val held = PathDecision(watch, watch.generation)
        held.check()
        assertTrue(held.current)
    }

    // Review-3 finding 36: three failed health checks on A left a retry due. Only the gateway changes (the same network
    // handle, so the automation's path signature stays), and B passes liveness. The retry, scheduled on A's evidence, must
    // not restart the core that works on B.
    @Test fun aRetryScheduledOnTheOldPathDoesNotRestartTheCoreThatWorksOnTheNewOne() {
        val watch = wifiWithMobileStandby()
        val automation = ready()
        automation.path("1:1,2", true, 0.0)
        automation.healthy(0.0)
        val checks = PathChecks(LivenessCheck(), TransferCheck())
        checks.follow(watch.generation, automation, running = true, time = 0.0)
        assertFalse(checks.liveness.checked("a:1", true, 1.0))
        repeat(3) { automation.failures++ }
        automation.schedule(90.0)
        assertEquals("A's failures left a retry due", 91.0, automation.retryAt!!, 0.0)
        assertTrue(watch.link(1, "wlan0 10.0.0.5/24 0.0.0.0/0>10.0.0.254@wlan0:1"))
        assertTrue("A gateway-only change on the selected network moves the path", watch.changed(link = 1, used = 1, selected = 1))
        automation.path("1:1,2", true, 90.5)
        assertTrue("The repository processes the move", checks.follow(watch.generation, automation, running = true, time = 90.5))
        assertFalse("B passes liveness", checks.liveness.checked("a:1", true, 90.6))
        assertFalse("No restart of the working core", automation.begin(91.0))
        assertNull(automation.retryAt)
        assertEquals("A's failures say nothing about B", 0, automation.failures)
        assertEquals("B's health is checked at once", 90.5, automation.healthAt!!, 0.0)
        assertFalse("Processed once", checks.follow(watch.generation, automation, running = true, time = 92.0))

        // A core that is not running keeps its retry: there is no working core to keep, and only a start brings one back.
        val failed = ready()
        failed.path("1:1,2", true, 0.0)
        failed.schedule(10.0)
        assertTrue(watch.link(1, "wlan0 10.0.0.5/24 0.0.0.0/0>10.0.0.1@wlan0:1"))
        assertTrue(watch.changed(link = 1, used = 1, selected = 1))
        assertTrue(checks.follow(watch.generation, failed, running = false, time = 10.5))
        assertTrue("The start is retried", failed.begin(11.0))
    }

    @Test fun pathMovedKeepsARunningEpisodesBudgetWhileClearingFailuresAndRetry() {
        // Unspent episode (attempts == 0): pathMoved resets episodeStarted and retryAt as path() does.
        val unspent = ready()
        unspent.path("1:1", true, 0.0)
        unspent.schedule(10.0)
        assertEquals(10.0, unspent.episodeStarted!!, 0.0)
        assertNotNull(unspent.retryAt)
        unspent.pathMoved(10.5)
        assertNull(unspent.episodeStarted)
        assertNull(unspent.retryAt)
        assertEquals(0, unspent.failures)
        assertEquals(10.5, unspent.healthAt!!, 0.0)

        // Running episode (attempts > 0): flapping path moves keep attempts and episodeStarted so recovery still exhausts.
        val running = ready()
        running.path("1:1", true, 0.0)
        running.schedule(0.0)
        assertTrue(running.begin(1.0))
        assertEquals(1, running.attempts)
        assertEquals(0.0, running.episodeStarted!!, 0.0)
        repeat(3) { running.failures++ }
        running.schedule(10.0)
        assertEquals(12.0, running.retryAt!!, 0.0)
        running.pathMoved(11.0)
        assertEquals("Old-path failures cleared", 0, running.failures)
        assertNull("Old-path retry cleared so working new path is checked first", running.retryAt)
        assertEquals("New path checked at once", 11.0, running.healthAt!!, 0.0)
        assertEquals("Attempt count preserved across path moves", 1, running.attempts)
        assertEquals("Episode start preserved across path moves", 0.0, running.episodeStarted!!, 0.0)
        // Even with another move at 100 s, scheduling at 119 s exceeds the 120 s window (119 + 2 >= 120) and exhausts.
        running.pathMoved(100.0)
        running.schedule(119.0)
        assertTrue("Episode still exhausts within its original 120 s budget", running.exhausted)
    }

    @Test fun aTransferCheckDroppedByGenerationMakesTheNewPathsCheckDueAtOnce() = shortTransferTimings {
        val watch = wifiWithMobileStandby()
        val checks = PathChecks(LivenessCheck(), TransferCheck())
        val transfer = checks.transfer
        val automation = ready()
        checks.follow(watch.generation, automation, running = true, time = 0.0)
        transfer.started(0.0, "a:1")
        // After a passing check (stalls == 0, uplink == 100L), start a scheduled check once the interval elapses.
        assertFalse(transfer.record(TransferCheck.OK, 2.0, 100L))
        assertTrue(transfer.due(32.0) { 200L })
        val onOld = transfer.begin(checks.seen)
        onOld.finish(TransferCheck.STALLED)
        // Path moves to 2 and takeVerdict runs BEFORE followPath processes generation 2.
        assertTrue(watch.defaultAvailable(2))
        assertTrue(watch.changed(left = 1, used = 1, selected = 2))
        assertNull("Old-path verdict is dropped", transfer.takeVerdict(watch.generation))
        // Now followPath processes generation 2 with inFlight already null and stalls == 0:
        // with unchanged uplink (100L), due(32.5) is true ONLY because takeVerdict armed now = true.
        assertTrue(checks.follow(watch.generation, automation, running = true, time = 32.5))
        assertTrue("New path check is due at once after a generation drop", transfer.due(32.5) { 100L })
        // Beginning with the processed generation (checks.seen) keeps a check that runs entirely on path 2.
        val onNew = transfer.begin(checks.seen)
        onNew.finish(TransferCheck.STALLED)
        assertFalse(checks.follow(watch.generation, automation, running = true, time = 33.0))
        assertEquals("Check begun on processed path 2 counts", TransferCheck.STALLED, transfer.takeVerdict(watch.generation))
    }

    // Review-3 finding 37: a tick processed A's path, then paused in its metrics while A's second stalled transfer check had
    // ended and B was published. Resumed, it must not take A's stall as one of B: B gets a fresh probe, no cooldown, and no
    // recovery for a stall it never showed.
    @Test fun aStallMeasuredOnTheOldPathIsNotRecordedOnceTheNewPathIsPublished() = shortTransferTimings {
        val watch = wifiWithMobileStandby()
        val checks = PathChecks(LivenessCheck(), TransferCheck())
        val transfer = checks.transfer
        val automation = ready()
        checks.follow(watch.generation, automation, running = true, time = 0.0)
        transfer.started(0.0, "a:1")
        assertFalse(transfer.record(TransferCheck.STALLED, 1.0, 0L))
        assertTrue(transfer.due(3.0) { 0L })
        val pending = transfer.begin(watch.generation)
        pending.finish(TransferCheck.STALLED)
        // The tick's own follow of A's path is done; it pauses in metrics, and B is published.
        assertTrue(watch.defaultAvailable(2))
        assertTrue(watch.changed(left = 1, used = 1, selected = 2))
        assertNull("A's stall is dropped before it is recorded", transfer.takeVerdict(watch.generation))
        assertFalse("No stall confirmed: the health check probes B afresh", transfer.confirmed)
        assertEquals(1, transfer.stalls)
        // The health check processes the published path before it reads the stall evidence, and B starts from nothing.
        assertTrue(checks.follow(watch.generation, automation, running = true, time = 4.0))
        assertFalse(transfer.confirmed)
        assertEquals(0, transfer.stalls)
        assertTrue("B's own transfer check comes at once", transfer.due(4.0) { 0L })
        // A check that began on B counts on B.
        transfer.begin(watch.generation).finish(TransferCheck.STALLED)
        assertEquals(TransferCheck.STALLED, transfer.takeVerdict(watch.generation))
    }

    @Test fun aServerThatPassedTrafficRestartsItsCoreAfterTwoFailedChecksInARow() {
        val server = "a:1"
        fun checks(vararg results: Boolean) = DeadCore().let { core -> results.map { core.checked(server, it) } }
        assertEquals("Two failures after a pass", listOf(false, false, true), checks(true, false, false))
        assertEquals("A server that never passed is only reported", listOf(false, false, false, false), checks(false, false, false, false))
        assertEquals("One failure", listOf(false, false), checks(true, false))
        assertEquals("A pass between failures", listOf(false, false, false), checks(false, true, false))
        assertEquals("The failures must follow each other", listOf(false, false, false, false), checks(true, false, true, false))

        val core = DeadCore()
        core.checked(server, true); core.checked(server, false)
        assertTrue(core.checked(server, false))
        // The restart starts a new core, which clears the pass.
        core.reset()
        assertFalse(core.checked(server, false))
        assertFalse("No second restart until a pass", core.checked(server, false))
        assertFalse(core.checked(server, false))
        assertFalse(core.checked(server, true))
        assertFalse(core.checked(server, false))
        assertTrue("A new pass allows the next restart", core.checked(server, false))

        val changed = DeadCore()
        changed.checked(server, true); changed.checked("a:2", false)
        assertFalse("A pass counts only for the server and revision that passed", changed.checked("a:2", false))
    }

    @Test fun recoveryPrefersRussianEntriesInWhitelistModeThenTcp443() {
        val automation = ready()
        val order = listOf("a", "b", "c", "d")
        assertEquals(listOf("c", "a", "b", "d"), automation.recoveryOrder(order, "a", tcp443 = setOf("c"), russianEntry = setOf("d")))
        assertEquals("A failing TCP 443 server keeps the user's order", order, automation.recoveryOrder(order, "c", tcp443 = setOf("c"), russianEntry = setOf("d")))
        automation.observe("a", passed = false, russianEntry = false)
        assertFalse(automation.whitelist)
        automation.observe("b", passed = false, russianEntry = false)
        automation.observe("d", passed = true, russianEntry = true)
        assertTrue(automation.whitelist)
        assertEquals(listOf("d", "c", "a", "b"), automation.recoveryOrder(order, "a", tcp443 = setOf("c"), russianEntry = setOf("d")))
        automation.observe("b", passed = true, russianEntry = false)
        assertFalse("A foreign pass ends whitelist mode", automation.whitelist)
    }

    @Test fun tcp443RecognizesOnlyTlsLikeTcpOnPort443() {
        fun config(protocol: String, port: Int, network: String = "tcp", alpn: List<String>? = null) = obj("outbounds" to JSONArray(listOf(obj(
            "protocol" to protocol, "settings" to obj("vnext" to JSONArray(listOf(obj("address" to "example.com", "port" to port)))),
            "streamSettings" to obj("network" to network, "tlsSettings" to obj("alpn" to alpn?.let { JSONArray(it) }))))))
        assertTrue(Automation.tcp443(config("vless", 443)))
        assertFalse(Automation.tcp443(config("vless", 8443)))
        assertFalse(Automation.tcp443(config("hysteria", 443)))
        // ShadowQUIC has no stream settings; its port is in its own settings.
        assertFalse(Automation.tcp443(obj("outbounds" to JSONArray(listOf(obj("protocol" to "shadowquic", "settings" to obj("address" to "example.com", "port" to 443)))))))
        assertFalse(Automation.tcp443(config("vless", 443, network = "kcp")))
        assertFalse(Automation.tcp443(config("vless", 443, alpn = listOf("h3"))))
        assertTrue(Automation.tcp443(obj("outbounds" to JSONArray(listOf(obj("protocol" to "shadowsocks", "settings" to obj("servers" to JSONArray(listOf(obj("port" to 443))))))))))
        assertFalse("A malformed config is not TCP 443", Automation.tcp443(JSONObject()))
    }

    @Test fun validateAcceptsAWorkingConfigurationAndRefusesUnsafeOnes() {
        val catalog = Catalog(obj("selectedNodeId" to "a", "subscriptions" to JSONArray(listOf(obj("id" to "s", "nodes" to JSONArray(listOf(
            obj("id" to "a", "format" to "xrayProfile"), obj("id" to "b", "format" to "xrayProfile"), obj("id" to "t", "format" to "telegram"))))))))
        fun target(url: String, id: String = "check", status: Int = 204) = obj("id" to id, "url" to url, "expectedStatus" to status, "expectedBody" to "")
        fun config(vararg changes: Pair<String, Any?>) = obj("schemaVersion" to 1, "enabled" to true, "policy" to "lowestLatency", "subscriptionID" to "s",
            "nodeIDs" to JSONArray(listOf("a", "b")), "targets" to JSONArray(listOf(target("https://www.gstatic.com/generate_204")))).apply { changes.forEach { (key, value) -> put(key, value) } }
        Automation.validate(config(), catalog)
        Automation.validate(Automation.defaults(), catalog)
        // Alone, the second spelling of the host below is valid, so its refusal is about the duplicate.
        Automation.validate(config("targets" to JSONArray(listOf(target("https://WWW.gstatic.com./b")))), catalog)
        val refused = mapOf(
            "unknown policy" to config("policy" to "random"),
            "three targets" to config("targets" to JSONArray((1..3).map { target("https://h$it.example/", "t$it") })),
            "one host twice" to config("targets" to JSONArray(listOf(target("https://www.gstatic.com/a", "one"), target("https://WWW.gstatic.com./b", "two")))),
            "credentials in the URL" to config("targets" to JSONArray(listOf(target("https://user:pass@example.com/")))),
            "a script URL" to config("targets" to JSONArray(listOf(target("javascript:alert(1)")))),
            "a failing status" to config("targets" to JSONArray(listOf(target("https://example.com/", status = 404)))),
            "selected server missing" to config("nodeIDs" to JSONArray(listOf("b"))),
            "a Telegram proxy" to config("nodeIDs" to JSONArray(listOf("a", "t"))),
            "a duplicate server" to config("nodeIDs" to JSONArray(listOf("a", "a"))),
            "a Russian entry outside the list" to config("russianEntryNodeIDs" to JSONArray(listOf("t"))),
            "no targets" to config("targets" to JSONArray()))
        for ((reason, value) in refused) {
            val error = runCatching { Automation.validate(value, catalog) }.exceptionOrNull()
            assertEquals(reason, "invalid_automation", (error as? AppFailure)?.code)
        }
    }

    // The core changes servers by itself among the ones it was started with (Vendor/libXray/xray/failover.go).

    @Test fun theCoreMayMoveToTheAllowedServersInTheUsersOrder() {
        fun config(vararg pairs: Pair<String, Any?>) = obj("enabled" to true, "policy" to "orderedFallback", "nodeIDs" to JSONArray(listOf("a", "b", "c", "d")),
            "targets" to JSONArray(listOf(obj("id" to "one", "url" to "https://one.example/")))).apply { pairs.forEach { (key, value) -> put(key, value) } }
        val stands = setOf("a", "b", "d")
        assertEquals("Not the selected one, nor one no core runs", listOf("a", "d"), Automation.coreBackups(config(), "b", stands::contains))
        assertEquals(listOf("a", "d"), Automation.coreBackups(config("policy" to "lowestLatency"), "b", stands::contains))
        assertEquals("A fixed server is not left", emptyList<String>(), Automation.coreBackups(config("policy" to "fixed"), "b", stands::contains))
        assertEquals(emptyList<String>(), Automation.coreBackups(config("enabled" to false), "b", stands::contains))
        assertEquals("Recovery does not cover the selected server", emptyList<String>(), Automation.coreBackups(config(), "z", stands::contains))
        val many = (1..40).map { "n$it" }
        var asked = 0
        val taken = Automation.coreBackups(config("nodeIDs" to JSONArray(listOf("b") + many)), "b", { asked++; true })
        assertEquals(many.take(Automation.CORE_SERVERS), taken)
        assertEquals("The servers past the ones a core takes are not looked at", Automation.CORE_SERVERS, asked)

        // A tunnel starts again for another set of them, another order, or other pages to tell a server that answers by.
        fun inputs(value: JSONObject, selected: String = "b") = Automation.coreInputs(value, Automation.coreBackups(value, selected, stands::contains))
        assertEquals(inputs(config()), inputs(config("nodeIDs" to JSONArray(listOf("a", "c", "b", "d")), "policy" to "lowestLatency", "russianEntryNodeIDs" to JSONArray(listOf("a")))))
        assertNotEquals(inputs(config()), inputs(config("nodeIDs" to JSONArray(listOf("d", "b", "a")))))
        assertNotEquals(inputs(config()), inputs(config("nodeIDs" to JSONArray(listOf("b", "a")))))
        assertNotEquals(inputs(config()), inputs(config("targets" to JSONArray(listOf(obj("id" to "one", "url" to "https://two.example/"))))))
        assertNotEquals(inputs(config()), inputs(config("enabled" to false)))
        assertEquals("Without a server to move to, the pages are nobody's", inputs(config("enabled" to false)), inputs(config("policy" to "fixed", "targets" to JSONArray())))
        // A provider's refresh that only moves a server between its tiers, with the same servers in the same order.
        val tiers = config("reserveNodeIDs" to JSONArray(listOf("d")))
        assertEquals(Automation.coreBackups(tiers, "b", stands::contains), Automation.coreBackups(config("reserveNodeIDs" to JSONArray(listOf("a", "d"))), "b", stands::contains))
        assertNotEquals(inputs(tiers), inputs(config("reserveNodeIDs" to JSONArray(listOf("a", "d")))))
        assertNotEquals(inputs(config()), inputs(tiers))
    }

    // The core keeps the servers it was started with, whatever the selection has followed it to since. A tunnel starts again
    // for one of them that recovery may no longer use, or that the user changed: the core would still move to it as it was.
    @Test fun aRunningCoreStartsAgainForAServerItMayNoLongerMoveTo() {
        val ids = (1..18).map { "s$it" }
        fun config(vararg pairs: Pair<String, Any?>) = obj("enabled" to true, "policy" to "orderedFallback", "nodeIDs" to JSONArray(ids)).apply { pairs.forEach { (key, value) -> put(key, value) } }
        // Started on the last of eighteen with the first sixteen behind it; the core moved to the first, and the selection followed.
        val running = listOf("s18") + ids.take(Automation.CORE_SERVERS)
        fun changed(value: JSONObject, selected: String = "s1", stands: (String) -> Boolean = { true }, revised: (String) -> Boolean = { false }) =
            Automation.coreServersChanged(running, value, selected, stands, revised)
        assertFalse("The selection that followed the core is no change", changed(config()))
        assertEquals("The servers a new start would take leave out the one this core started on", ids.drop(1).take(Automation.CORE_SERVERS), Automation.coreBackups(config(), "s1", { true }))
        assertTrue("The server the core started on is no longer allowed", changed(config("nodeIDs" to JSONArray(ids - "s18"))))
        assertTrue(changed(config("nodeIDs" to JSONArray(ids - "s7"))))
        assertTrue("It is no longer a server a core runs", changed(config(), stands = { it != "s18" }))
        assertTrue("The user changed it", changed(config(), revised = { it == "s5" }))
        assertFalse("The selected server's own change is the tunnel's, compared as such", changed(config(), revised = { it == "s1" }))
        assertTrue(changed(config("enabled" to false)))
        assertTrue(changed(config("policy" to "fixed")))
        assertTrue("Recovery no longer covers the selected server", changed(config("nodeIDs" to JSONArray(ids - "s1"))))
        assertFalse("A core with its own server alone has none to leave", Automation.coreServersChanged(listOf("s1"), config("enabled" to false), "s1", { true }, { false }))
    }

    // Each of them is written into the compiler's request with its config and its routing profile, which managed lists make
    // megabytes: the ones that fit the request together are given.
    @Test fun theCoreIsGivenTheServersThatFitItsRequestTogether() {
        val config = obj("enabled" to true, "policy" to "orderedFallback", "nodeIDs" to JSONArray(listOf("s", "a", "b", "c", "d")))
        val weights = mapOf("a" to 5L, "b" to 10L, "c" to 4L, "d" to 2L)
        fun backups(budget: Long) = Automation.coreBackups(config, "s", { true }, weights::getValue, budget)
        assertEquals(listOf("a", "b", "c", "d"), backups(21))
        assertEquals("One that does not fit is passed over, not the ones after it", listOf("a", "c"), backups(10))
        assertEquals(listOf("a", "d"), backups(7))
        assertEquals(emptyList<String>(), backups(1))
        assertEquals(8L * 1024 * 1024, Automation.CORE_SERVERS_BYTES)
    }

    // A backup is given to the compiler as the tunnel its own start would compile: its server, the routing profile that is
    // on for it and its IP preference. One whose tunnel has other rules brings them as a rule set, which the core changes to
    // with the server (native/elarni-domain/src/rule_sets.rs).
    @Test fun aServerUnderOtherRulesStandsBehindTheSelectedOneAsItsOwnTunnel() {
        val lists = "https://fixture.invalid/geosite.dat"
        fun model(site: String) = obj("rules" to JSONArray(listOf(obj("action" to "direct", "domains" to JSONArray(listOf(site))))), "dnsServers" to JSONArray(listOf("1.1.1.1")))
        fun node(id: String, preference: String? = null, format: String = "xrayProfile") =
            obj("id" to id, "format" to format, "config" to obj("outbounds" to JSONArray(listOf(obj("tag" to id))))).apply { preference?.let { put("ipPreference", it) } }
        fun source(id: String, vararg nodes: JSONObject) = obj("id" to id, "nodes" to JSONArray(nodes.toList()))
        val sources = listOf(source("one", node("a"), node("v4", "ipv4"), node("link", format = "telegram")), source("three", node("c")), source("four", node("d")),
            source("five", node("e")), source("six", node("f")), source("none", node("g")))
        val assignments = obj("one" to "r1", "three" to "r3", "four" to "r4", "five" to "r5", "six" to "off")
        val sites = mapOf("r1" to "full:example.com", "r3" to "full:example.org", "r4" to "full:example.com", "r5" to "full:example.net", "off" to "full:example.com")
        // [unready] are the profiles whose geofiles are not there, each with the status it has.
        fun routes(unready: Map<String, String> = emptyMap()) = sites.map { (id, site) -> obj("id" to id, "enabled" to (id != "off"),
            "profile" to obj("Geositeurl" to if (id in setOf("r4", "r5")) lists else ""), "geofileStatus" to (unready[id] ?: "ready"),
            "geofiles" to JSONArray(if (id in setOf("r4", "r5")) listOf(obj("name" to "geosite", "originalSha256" to "digest-v1")) else emptyList<Any>()),
            "routeModel" to model(site)) }
        val ids = listOf("a", "v4", "link", "c", "d", "e", "f", "g")
        val config = obj("enabled" to true, "policy" to "orderedFallback", "nodeIDs" to JSONArray(ids))
        fun candidates(selected: String, settings: JSONObject = JSONObject(), unready: Map<String, String> = emptyMap()): Map<String, JSONObject> {
            val runs = Automation.coreRunnable(sources, routes(unready), assignments)
            val backups = Automation.coreBackups(config, selected, runs::containsKey)
            assertEquals("Every allowed server a core runs but the selected one, in the user's order", ids - selected - "link", backups)
            val given = Automation.coreCandidates(sources, routes(unready), assignments, settings, selected, backups)
            assertEquals(backups.size, given.size)
            return backups.zip(given).toMap()
        }
        fun same(expected: JSONObject, value: JSONObject) = assertEquals(Catalog.canonical(expected), Catalog.canonical(value))
        val behind = candidates("a")
        // Its own server, the routing profile that is on for it, the IP preference it has by itself.
        same(obj("server" to node("v4").get("config"), "routes" to model(sites.getValue("r1")), "preferredIp" to "ipv4", "sameGeofiles" to true), behind.getValue("v4"))
        same(obj("server" to node("c").get("config"), "routes" to model(sites.getValue("r3")), "sameGeofiles" to true), behind.getValue("c"))
        // A routing profile that is off is none, as for a subscription without one.
        listOf("f", "g").forEach { same(obj("server" to node(it).get("config"), "sameGeofiles" to true), behind.getValue(it)) }
        // The core reads the geofiles of the selected server's profile. Rules that name lists of other links would read other lists there.
        same(model(sites.getValue("r4")), behind.getValue("d").getJSONObject("routes"))
        assertFalse(behind.getValue("d").getBoolean("sameGeofiles"))
        assertFalse(candidates("d").getValue("a").getBoolean("sameGeofiles"))
        assertFalse(candidates("d").getValue("g").getBoolean("sameGeofiles"))
        // Another profile over the same links reads the same lists.
        same(obj("server" to node("e").get("config"), "routes" to model(sites.getValue("r5")), "sameGeofiles" to true), candidates("d").getValue("e"))
        // The files the core holds keep that profile's lists once its own preparation found them all
        // (Automation.assetSelectors). Until then its rules would read lists that may be empty there.
        listOf("failed", "pending").forEach { assertFalse(it, candidates("d", unready = mapOf("r5" to it)).getValue("e").getBoolean("sameGeofiles")) }
        // The selected server's own profile is the one whose files the core has, as they are: for the servers under it, and for
        // another whose own preparation was complete.
        assertTrue(candidates("a", unready = mapOf("r1" to "failed")).getValue("v4").getBoolean("sameGeofiles"))
        assertTrue(candidates("d", unready = mapOf("r4" to "failed")).getValue("e").getBoolean("sameGeofiles"))
        // The preference the settings give the servers that have none of their own.
        val settled = candidates("a", settings = obj("profilePreferredIP" to "ipv6", "preferredIP" to "ipv4"))
        assertEquals("ipv6", settled.getValue("c").getString("preferredIp"))
        assertEquals("ipv4", settled.getValue("v4").getString("preferredIp"))
        assertFalse("Left to each profile", candidates("a", settings = obj("profilePreferredIP" to "inherit")).getValue("c").has("preferredIp"))
        assertFalse("No core runs it, so none has servers behind it", "link" in Automation.coreRunnable(sources, routes(), assignments))
    }

    // The core reads the selected server's files for a backup's rules too. A list those files lack is an empty one in them, where
    // a rule matches nothing and a negated one everything; the preparation of each profile's files says which ("skippedGeodata").
    @Test fun aBackupWhoseRulesNameAListOnlyOneProfilesFilesHaveDoesNotReadTheSameLists() {
        fun same(held: List<String> = emptyList(), own: List<String> = emptyList(), ips: List<String> = emptyList(), domains: List<String> = emptyList(),
            config: JSONObject = JSONObject(), lists: List<String> = emptyList(), heldDigest: String? = "geoip-v1", ownDigest: String? = "geoip-v1", expectDomainCall: Boolean = true): Boolean {
            fun route(id: String, rule: JSONObject, empty: List<String>, digest: String?) = obj("id" to id, "enabled" to true, "profile" to obj("Geoipurl" to "https://fixture.invalid/geoip.dat"),
                "geofileStatus" to "ready", "skippedGeodata" to JSONArray(empty),
                "geofiles" to JSONArray(if (digest != null) listOf(obj("name" to "geoip", "originalSha256" to digest)) else emptyList<Any>()),
                "routeModel" to obj("rules" to JSONArray(listOf(rule))))
            val r2 = route("r2", obj("action" to "direct", "domains" to JSONArray(domains), "ips" to JSONArray(ips)), own, ownDigest)
            val routes = listOf(route("r1", obj("action" to "direct", "domains" to JSONArray(), "ips" to JSONArray(listOf("geoip:us"))), held, heldDigest), r2)
            val sources = listOf(obj("id" to "one", "nodes" to JSONArray(listOf(obj("id" to "a", "format" to "xrayProfile", "config" to JSONObject())))),
                obj("id" to "two", "nodes" to JSONArray(listOf(obj("id" to "b", "format" to "xrayProfile", "config" to config)))))
            var calls = 0
            val domain: (JSONObject) -> JSONObject = { req ->
                calls++
                assertFalse(req.getBoolean("includeRelated"))
                assertEquals(Catalog.canonical(r2.getJSONObject("routeModel")), Catalog.canonical(req.getJSONObject("routeModel")))
                assertEquals(Catalog.canonical(JSONArray(listOf(config))), Catalog.canonical(req.getJSONArray("servers")))
                obj("schemaVersion" to 1, "selectors" to JSONArray(lists), "optional" to JSONArray(), "lists" to JSONArray(lists), "hasExternal" to false, "digest" to "stub")
            }
            val result = Automation.coreCandidates(sources, routes, obj("one" to "r1", "two" to "r2"), JSONObject(), "a", listOf("b"), domain).single().getBoolean("sameGeofiles")
            assertEquals(if (expectDomainCall) 1 else 0, calls)
            return result
        }
        assertTrue(same(ips = listOf("geoip:ru"), expectDomainCall = false))
        // Independently refreshed files from the same link with different contents (or missing digests across revisions) must not be shared.
        assertFalse(same(ips = listOf("geoip:ru"), heldDigest = "geoip-v1", ownDigest = "geoip-v2", expectDomainCall = false))
        assertFalse(same(ips = listOf("geoip:ru"), heldDigest = "geoip-v1", ownDigest = null, expectDomainCall = false))
        assertFalse(same(ips = listOf("geoip:ru"), heldDigest = null, ownDigest = "geoip-v1", expectDomainCall = false))
        // Empty in the files the core holds, the list itself in its own: however its rule writes the name.
        listOf("geoip:ru", "!geoip:RU", "geoip:!ru").forEach { assertFalse(it, same(held = listOf("geoip:ru"), ips = listOf(it), lists = listOf("geoip:ru"))) }
        assertFalse(same(held = listOf("geosite:test"), domains = listOf("geosite:TEST@ads"), lists = listOf("geosite:test")))
        // And a list its own server's profile names, in a rule or a DNS hosts key.
        assertFalse(same(held = listOf("geoip:ru"), config = obj("routing" to obj("rules" to JSONArray(listOf(obj("ip" to JSONArray(listOf("geoip:ru")), "outboundTag" to "proxy"))))), lists = listOf("geoip:ru")))
        assertFalse(same(held = listOf("geosite:ads"), config = obj("dns" to obj("hosts" to obj("GeoSite:ads" to "127.0.0.1"))), lists = listOf("geosite:ads")))
        // The list itself in the files the core holds, empty in its own.
        assertFalse(same(own = listOf("geoip:ru"), ips = listOf("geoip:ru"), lists = listOf("geoip:ru")))
        // Empty in both, as its own tunnel reads it (fast-path skips domain call).
        assertTrue(same(held = listOf("geoip:ru"), own = listOf("geoip:ru"), ips = listOf("geoip:ru"), expectDomainCall = false))
        // A list its rules do not name, and a file they name whole.
        assertTrue(same(held = listOf("geoip:ru"), ips = listOf("geoip:us"), lists = listOf("geoip:us")))
        assertTrue(same(held = listOf("geoip:ru"), ips = listOf("ext:geoip.dat:ru"), lists = emptyList()))
    }

    // The core of a server under a profile may hold servers of other profiles behind it, and reads this profile's reduced files
    // for their rules when theirs come from the same links: only enabled profiles over the same links and xrayProfile server
    // configs are forwarded to Rust geodataRequirements.
    @Test fun aProfilesReducedFilesKeepTheListsOfTheOtherProfilesOverTheSameLinks() {
        val links = obj("Geoipurl" to "https://fixture.invalid/geoip.dat", "Geositeurl" to "https://fixture.invalid/geosite.dat")
        fun route(id: String, rules: List<JSONObject>, profile: JSONObject = links, enabled: Boolean = true, domestic: List<String> = emptyList()) = obj("id" to id, "enabled" to enabled,
            "profile" to profile, "routeModel" to obj("rules" to JSONArray(rules), "dnsPolicy" to obj("domesticDomains" to JSONArray(domestic))))
        fun rule(action: String, vararg names: String) = obj("action" to action, "ips" to JSONArray(names.toList()))
        fun node(id: String, vararg names: String, format: String = "xrayProfile") = obj("id" to id, "format" to format,
            "config" to obj("routing" to obj("rules" to JSONArray(listOf(obj("ip" to JSONArray(names.toList())))))))
        val nodeA = node("a", "geoip:private")
        val nodeB = node("b", "geoip:cn")
        val nodeC = node("c", "geoip:other")
        val sources = listOf(obj("id" to "one", "nodes" to JSONArray(listOf(nodeA, node("link", "geoip:link", format = "telegram")))),
            obj("id" to "two", "nodes" to JSONArray(listOf(nodeB))), obj("id" to "three", "nodes" to JSONArray(listOf(nodeC))))
        val assignments = obj("one" to "r1", "two" to "r2", "three" to "r3")
        fun ask(id: String, second: Boolean = true, first: Boolean = true, reply: JSONObject): Pair<JSONObject, GeodataRequirements> {
            var captured: JSONObject? = null
            val routes = listOf(
                route("r1", listOf(rule("proxy", "geoip:work"), rule("direct", "geoip:us")), enabled = first, domestic = listOf("geosite:home")),
                route("r2", listOf(rule("proxy", "!geoip:RU", "ext:geoip.dat:xx"), rule("block", "geosite:TEST@ads")), enabled = second),
                route("r3", listOf(rule("proxy", "geoip:far")), profile = obj("Geoipurl" to "https://other.invalid/geoip.dat")),
                route("r4", listOf(rule("proxy", "geoip:off")), enabled = false),
            )
            val got = Automation.assetSelectors(sources, routes, assignments, id) { req -> captured = req; reply }
            return captured!! to got
        }
        val stubReply = obj("schemaVersion" to 1, "selectors" to JSONArray(listOf("geoip:private", "geoip:work")),
            "optional" to JSONArray(listOf("ext:geoip.dat:xx", "geoip:cn", "geoip:ru", "geoip:us", "geosite:home", "geosite:test")),
            "lists" to JSONArray(listOf("geoip:private", "geoip:us", "geoip:work", "geosite:home")), "hasExternal" to false, "digest" to "d1")
        val (p1, r1) = ask("r1", reply = stubReply)
        assertTrue(p1.getBoolean("includeRelated"))
        assertTrue(p1.getBoolean("includeRelatedExternal"))
        assertTrue(p1.getBoolean("preserveExternalCase"))
        assertEquals("Only xrayProfile servers are forwarded", Catalog.canonical(JSONArray(listOf(nodeA.get("config")))), Catalog.canonical(p1.getJSONArray("servers")))
        assertEquals("Only enabled related profile over same links is included", 1, p1.getJSONArray("relatedProfiles").length())
        assertEquals(Catalog.canonical(JSONArray(listOf(nodeB.get("config")))), Catalog.canonical(p1.getJSONArray("relatedProfiles").getJSONObject(0).getJSONArray("servers")))
        assertEquals(listOf("geoip:private", "geoip:work"), r1.selectors)
        assertEquals(listOf("ext:geoip.dat:xx", "geoip:cn", "geoip:ru", "geoip:us", "geosite:home", "geosite:test"), r1.optional)
        val (p3, _) = ask("r3", reply = stubReply)
        assertEquals("Lists of other links are excluded", 0, p3.getJSONArray("relatedProfiles").length())
        assertEquals(Catalog.canonical(JSONArray(listOf(nodeC.get("config")))), Catalog.canonical(p3.getJSONArray("servers")))
        val (pSecondOff, _) = ask("r1", second = false, reply = stubReply)
        assertEquals("A profile that is off stands behind nobody", 0, pSecondOff.getJSONArray("relatedProfiles").length())
        val (pFirstOff, _) = ask("r1", first = false, reply = stubReply)
        assertFalse("Disabled profile disables includeRelated", pFirstOff.getBoolean("includeRelated"))
        assertEquals("Disabled profile sends no servers", 0, pFirstOff.getJSONArray("servers").length())
        assertEquals("Disabled profile holds no related profiles", 0, pFirstOff.getJSONArray("relatedProfiles").length())
    }

    // A resolver's own sites only choose who answers a name, as the domestic resolver's do: the routeModel is sent verbatim to Rust.
    @Test fun aResolversOwnSitesMayBeMissingFromTheFiles() {
        val routeModel = obj(
            "rules" to JSONArray(listOf(obj("action" to "proxy", "domains" to JSONArray(listOf("geosite:youtube"))))),
            "dnsPolicy" to obj("lookups" to JSONArray(listOf(obj("address" to "1.1.1.1"),
                obj("address" to "8.8.8.8", "domains" to JSONArray(listOf("geosite:category-ru")))))))
        val route = obj("id" to "r1", "enabled" to true, "profile" to JSONObject(), "routeModel" to routeModel)
        var captured: JSONObject? = null
        val got = Automation.geodataRequirements(emptyList(), listOf(route), JSONObject(), "r1", includeRelated = false) { req ->
            captured = req
            obj("schemaVersion" to 1, "selectors" to JSONArray(listOf("geosite:youtube")), "optional" to JSONArray(listOf("geosite:category-ru")),
                "lists" to JSONArray(listOf("geosite:category-ru", "geosite:youtube")), "hasExternal" to false, "digest" to "lookups-digest")
        }
        assertEquals(Catalog.canonical(routeModel), Catalog.canonical(captured!!.getJSONObject("routeModel")))
        assertEquals(listOf("geosite:youtube"), got.selectors)
        assertEquals(listOf("geosite:category-ru"), got.optional)
    }

    // A profile's files are reduced when a tunnel under it starts. Another profile over the same links that came since is not
    // in them, so the core could not take that profile's rules: the next start reduces them again.
    @Test fun filesReducedForOtherListsAreReducedAgain() {
        val links = obj("Geoipurl" to "https://fixture.invalid/geoip.dat")
        fun route(id: String, name: String, profile: JSONObject = links) = obj("id" to id, "enabled" to true, "profile" to profile,
            "routeModel" to obj("rules" to JSONArray(listOf(obj("action" to "proxy", "ips" to JSONArray(listOf(name)))))))
        var calls = 0
        val stubDomain: (JSONObject) -> JSONObject = { req ->
            calls++
            val rels = req.getJSONArray("relatedProfiles")
            val digest = "d:" + Catalog.canonical(req.getJSONObject("routeModel")) + "|" + if (req.getBoolean("includeRelated")) Catalog.canonical(rels) else "[]"
            obj("schemaVersion" to 1, "selectors" to JSONArray(), "optional" to JSONArray(), "lists" to JSONArray(), "hasExternal" to false, "digest" to digest)
        }
        fun stale(routes: List<JSONObject>) = Automation.assetsStale(emptyList(), routes, JSONObject(), "r1", stubDomain)
        val own = route("r1", "geoip:us")
        val alone = listOf(own); val both = listOf(own, route("r2", "geoip:ru"))
        assertFalse("Files from before the lists were kept with them were made for its own", stale(alone))
        assertTrue(stale(both))
        own.put("assetLists", Automation.assetSelectors(emptyList(), both, JSONObject(), "r1", stubDomain).digest)
        assertFalse(stale(both))
        assertTrue("The other profile went", stale(alone))
        assertTrue("It names another list", stale(listOf(own, route("r2", "geoip:cn"))))
        assertFalse("A profile over other links", stale(both + route("r3", "geoip:far", obj("Geoipurl" to "https://other.invalid/geoip.dat"))))
        val before = calls
        assertFalse("Without links there are no files", stale(listOf(route("r1", "geoip:us", JSONObject()).put("assetLists", "other"))))
        assertEquals("Without links geodataRequirements is not called", before, calls)
    }

    // The core holds each of its servers as the tunnel its own start compiled then: a change of the routing profile or the IP
    // preference of one of them, or of which files its rules read, is a change of the running tunnel.
    @Test fun aRunningCoreStartsAgainWhenTheRulesOfAServerItHoldsChange() {
        fun model(site: String) = obj("rules" to JSONArray(listOf(obj("action" to "direct", "domains" to JSONArray(listOf(site))))))
        fun rules(edit: (sources: MutableMap<String, MutableList<JSONObject>>, routes: MutableMap<String, JSONObject>, assignments: JSONObject, settings: JSONObject) -> Unit = { _, _, _, _ -> }): String {
            fun node(id: String) = obj("id" to id, "format" to "xrayProfile", "config" to obj("outbounds" to JSONArray(listOf(obj("tag" to id)))))
            val sources = mutableMapOf("one" to mutableListOf(node("a")), "two" to mutableListOf(node("b"), node("c")), "three" to mutableListOf(node("d")))
            val routes = listOf("r1" to "full:example.com", "r2" to "full:example.org", "r3" to "full:example.net").associate { (id, site) ->
                id to obj("id" to id, "enabled" to true, "profile" to JSONObject(), "geofileStatus" to "ready", "routeModel" to model(site)) }.toMutableMap()
            val assignments = obj("one" to "r1", "two" to "r2", "three" to "r3"); val settings = obj("profilePreferredIP" to "inherit", "preferredIP" to "ipv4")
            edit(sources, routes, assignments, settings)
            return Automation.coreRules(sources.map { (id, nodes) -> obj("id" to id, "nodes" to JSONArray(nodes)) }, routes.values.toList(), assignments, settings, "a", listOf("a", "b", "c"))
        }
        val held = rules()
        assertNotEquals("", held)
        assertNotEquals("A backup's routing profile", held, rules { _, routes, _, _ -> routes.getValue("r2").put("routeModel", model("full:other.example")) })
        assertNotEquals("The profile of the server it started with, which the selection may have left", held, rules { _, routes, _, _ -> routes.getValue("r1").put("routeModel", model("full:other.example")) })
        assertNotEquals("Another profile is on for it", held, rules { _, _, assignments, _ -> assignments.put("two", "r3") })
        assertNotEquals(held, rules { _, routes, _, _ -> routes.getValue("r2").put("enabled", false) })
        assertNotEquals("Its own IP preference", held, rules { sources, _, _, _ -> sources.getValue("two")[1].put("ipPreference", "ipv6") })
        assertNotEquals("The one the settings give it", held, rules { _, _, _, settings -> settings.put("profilePreferredIP", "ipv6") })
        assertNotEquals("The geofiles its rules read", held, rules { _, routes, _, _ -> routes.getValue("r2").put("profile", obj("Geoipurl" to "https://fixture.invalid/geoip.dat")) })
        // What the core does not hold, and what it keeps as it was started (Automation.coreServersChanged says when that restarts).
        assertEquals("A server it does not hold", held, rules { _, routes, _, _ -> routes.getValue("r3").put("routeModel", model("full:other.example")) })
        assertEquals("A config a refresh brought waits for the next start", held, rules { sources, _, _, _ -> sources.getValue("two")[0].put("config", obj("outbounds" to JSONArray())) })
        assertEquals(held, rules { sources, _, _, _ -> sources.getValue("three").add(obj("id" to "e", "format" to "xrayProfile", "config" to JSONObject())) })
    }

    // Each of a tunnel's servers is found as its own tunnel finds it: an endpoint of a server that stands in under a rule set
    // ("elarniRuleSets") by that rule set's DNS, whose hosts may give its name another address than the tunnel's own give it.
    @Test fun anEndpointIsLookedUpUnderTheDnsOfItsServersRuleSet() {
        val own = obj("hosts" to obj("node.example" to "192.0.2.1")); val other = obj("hosts" to obj("node.example" to "192.0.2.2"))
        val config = obj("dns" to own, "outbounds" to JSONArray(listOf("proxy", "f-1", "f-2", "direct").map { obj("tag" to it) }),
            "elarniRuleSets" to obj("sets" to JSONArray(listOf(obj("name" to "s1", "members" to JSONArray(listOf("f-1")), "dns" to other)))))
        fun endpoint(path: String) = obj("host" to "node.example", "addressPath" to path)
        val endpoints = listOf(endpoint("/outbounds/0/settings/vnext/0/address"), endpoint("/outbounds/1/settings/vnext/0/address"),
            endpoint("/outbounds/2/settings/vnext/0/address"), endpoint("/outbounds/9/settings/address"), endpoint("/inbounds/0/listen"))
        val sections = Automation.endpointSections(config, endpoints)
        assertEquals(mapOf(Catalog.canonical(obj("dns" to own)) to listOf(0, 2, 3, 4), Catalog.canonical(obj("dns" to other)) to listOf(1)),
            sections.entries.associate { (section, its) -> Catalog.canonical(JSONObject(section)) to its.map(endpoints::indexOf) })
        assertEquals("A tunnel without rule sets has one DNS", 1, Automation.endpointSections(obj("dns" to own, "outbounds" to config.getJSONArray("outbounds")), endpoints).size)
        // The backup an endpoint is of, by its outbound: its own IP preference chooses among its addresses.
        val compiled = obj("balancer" to "elarni-failover", "members" to JSONArray(listOf(obj("tag" to "proxy"), obj("tag" to "f-1", "candidate" to 1), obj("tag" to "f-2", "candidate" to 7))))
        assertEquals(mapOf("f-1" to "y"), Automation.coreServers(compiled, listOf("x", "y")))
        assertEquals(listOf("proxy", "f-1", "f-2", null, null), endpoints.map { Automation.endpointOutbound(config, it) })
    }

    @Test fun theCoreIsToldTheServersTheCompilerKeptAndThatHaveAnAddress() {
        val compiled = obj("balancer" to "elarni-failover", "members" to JSONArray(listOf(obj("tag" to "proxy"),
            obj("tag" to "f-1", "candidate" to 0), obj("tag" to "f-2", "candidate" to 2), obj("tag" to "f-3", "candidate" to 9))))
        fun prepared(vararg closed: String, balancer: String = "elarni-failover") = obj(
            "routing" to obj("balancers" to JSONArray(listOf(obj("tag" to balancer)))),
            "outbounds" to JSONArray(listOf("proxy", "f-1", "f-2", "f-3", "direct").map { obj("tag" to it, "protocol" to if (it in closed) "blackhole" else "vless") }))
        val targets = listOf(obj("id" to "one", "url" to "https://one.example/", "expectedStatus" to 204))
        val transfers = listOf(obj("id" to "big", "url" to "https://big.example/file"))
        fun plan(config: JSONObject, reply: JSONObject? = compiled, pages: List<JSONObject> = targets) =
            Automation.corePlan(config, reply, "own", listOf("x", "y", "z"), pages, transfers)
        val plan = plan(prepared("f-1"))!!
        // The third backup is the second the compiler kept; the first has no address, and nothing is the tenth.
        assertEquals(mapOf("proxy" to "own", "f-2" to "z"), plan.nodes)
        assertEquals(listOf("proxy", "f-2"), plan.nodes.keys.toList())
        assertEquals("""{"balancer":"elarni-failover","members":["proxy","f-2"],"targets":[{"url":"https://one.example/"}],"transfers":[{"url":"https://big.example/file"}]}""",
            Catalog.canonical(plan.spec))
        assertEquals(setOf("f-1", "f-2", "f-3"), Automation.standInTags(compiled))
        assertEquals(emptySet<String>(), Automation.standInTags(null))
        assertNull("The tunnel does not start without its own server", plan(prepared("proxy")))
        assertNull("Nothing to move to", plan(prepared("f-1", "f-2")))
        assertNull("Nothing to tell a server that answers by", plan(prepared(), pages = emptyList()))
        assertNull(plan(prepared(), reply = null))
        assertNull("The rules do not go through the balancer", plan(prepared(balancer = "other")))
        assertFalse(Automation.corePlan(prepared(), compiled, "own", listOf("x", "y", "z"), targets, emptyList())!!.spec.has("transfers"))
    }

    // A provider's reserve group (docs/PROVIDERS.md) runs the core's selector on its automatic entry only, with the app's own
    // pages; the saved recovery stays off, and the user's own recovery, or a member that is gone, ends the group.
    @Test fun aProviderReserveGroupRunsOnlyOnItsEntry() {
        fun catalog(selected: String, automation: JSONObject? = null, shown: List<String> = listOf("a", "b", "c", "d")) = obj(
            "selectedNodeId" to selected, "subscriptions" to JSONArray(listOf(obj("id" to "s",
                "nodes" to JSONArray(shown.map { obj("id" to it, "format" to "xrayProfile") }),
                "reserve" to obj("primary" to JSONArray(listOf("a", "b")), "reserve" to JSONArray(listOf("d"))))))).apply {
            if (automation != null) put("automation", automation) }.let(::Catalog)
        val group = catalog("a").providerGroup()!!
        assertEquals(listOf("a", "b"), group.primary); assertEquals(listOf("d"), group.reserve)
        val config = catalog("a").coreConfig()!!
        assertEquals(listOf("a", "b", "d"), config.strings("nodeIDs")); assertEquals(listOf("d"), config.strings("reserveNodeIDs"))
        assertEquals(Catalog.canonical(Automation.defaultTargets), Catalog.canonical(config.getJSONArray("targets")))
        assertEquals(listOf("b", "d"), Automation.coreBackups(config, "a", { true }))
        assertFalse(catalog("a").data.has("automation"))
        assertNull("A server picked by hand connects as it is", catalog("b").providerGroup())
        assertNull("A hidden member ends the group", catalog("a", shown = listOf("a", "b", "c")).providerGroup())
        val own = obj("enabled" to true, "policy" to "fixed", "nodeIDs" to JSONArray(listOf("a")))
        assertNull("The user's own recovery wins", catalog("a", own).providerGroup())
        assertEquals(Catalog.canonical(own), Catalog.canonical(catalog("a", own).coreConfig()!!))
    }

    @Test fun theCoreIsToldAReserveGroupOnlyWhenTheCompilerTookEveryMember() {
        val compiled = obj("balancer" to "elarni-failover", "members" to JSONArray(listOf(obj("tag" to "proxy"),
            obj("tag" to "f-1", "candidate" to 0), obj("tag" to "f-2", "candidate" to 2))))
        val prepared = obj("routing" to obj("balancers" to JSONArray(listOf(obj("tag" to "elarni-failover")))),
            "outbounds" to JSONArray(listOf("proxy", "f-1", "f-2").map { obj("tag" to it, "protocol" to "vless") }))
        val targets = listOf(obj("id" to "one", "url" to "https://one.example/", "expectedStatus" to 204))
        val transfers = listOf(obj("id" to "big", "url" to "https://big.example/file"))
        val plan = Automation.corePlan(prepared, compiled, "own", listOf("x", "y", "z"), targets, transfers, setOf("z"), listOf("x", "z"))!!
        assertEquals("""{"balancer":"elarni-failover","members":["proxy","f-1","f-2"],"reserve":["f-2"],"targets":[{"expectedStatus":204,"url":"https://one.example/"}],"transfers":[{"url":"https://big.example/file"}]}""",
            Catalog.canonical(plan.spec))
        // y, a member, was not compiled: the ordinary servers carry on without the reserve.
        val left = Automation.corePlan(prepared, compiled, "own", listOf("x", "y", "z"), targets, transfers, setOf("z"), listOf("x", "y", "z"))!!
        assertEquals("""{"balancer":"elarni-failover","members":["proxy","f-1"],"targets":[{"url":"https://one.example/"}],"transfers":[{"url":"https://big.example/file"}]}""",
            Catalog.canonical(left.spec))
    }

    // A name that has no address now is not a member the group lost: the core keeps it as missing (the entry too), starts on
    // another member and asks for it again; the app then hands it the outbounds that resolved.
    @Test fun aReserveGroupKeepsMembersWithoutAnAddress() {
        val compiled = obj("balancer" to "elarni-failover", "members" to JSONArray(listOf(obj("tag" to "proxy"),
            obj("tag" to "f-1", "candidate" to 0), obj("tag" to "f-2", "candidate" to 1))))
        fun prepared(vararg closed: String) = obj("routing" to obj("balancers" to JSONArray(listOf(obj("tag" to "elarni-failover")))),
            "outbounds" to JSONArray(listOf("proxy", "f-1", "f-2").map { obj("tag" to it, "protocol" to if (it in closed) "blackhole" else "vless") }))
        val targets = listOf(obj("id" to "one", "url" to "https://one.example/", "expectedStatus" to 204))
        val transfers = listOf(obj("id" to "big", "url" to "https://big.example/file"))
        fun plan(vararg closed: String) = Automation.corePlan(prepared(*closed), compiled, "own", listOf("x", "z"), targets, transfers,
            setOf("z"), listOf("x", "z"))
        assertEquals("""{"balancer":"elarni-failover","members":["proxy","f-1","f-2"],"missing":["proxy"],"reserve":["f-2"],"targets":[{"expectedStatus":204,"url":"https://one.example/"}],"transfers":[{"url":"https://big.example/file"}]}""",
            Catalog.canonical(plan("proxy")!!.spec))
        assertEquals(mapOf("proxy" to "own", "f-1" to "x", "f-2" to "z"), plan("proxy")!!.nodes)
        assertEquals(listOf("proxy", "f-1"), plan("proxy", "f-1")!!.spec.strings("missing"))
        assertNull(plan("proxy", "f-1", "f-2"))
        assertNull(Automation.corePlan(prepared("f-1"), compiled, "own", listOf("x", "z"), targets, transfers,
            setOf("z"), listOf("x", "z"), excluded = setOf("f-1")))
        // Without a group the selected server's own outbound is still needed.
        assertNull(Automation.corePlan(prepared("proxy"), compiled, "own", listOf("x", "z"), targets, transfers))
        assertEquals("""{"balancer":"elarni-failover","members":["proxy","f-1","f-2"]}""",
            Catalog.canonical(Automation.preparedFailover(compiled, setOf("z"))!!))
        assertNull(Automation.preparedFailover(compiled, emptySet()))
        // The core's ask, and the outbounds that have an address now.
        val reply = obj("running" to true, "status" to obj("active" to "f-2", "resolve" to 3, "restoreToken" to "path-3", "members" to JSONArray(listOf(
            obj("tag" to "proxy", "state" to "missing"), obj("tag" to "f-1", "state" to "standby"), obj("tag" to "f-2", "state" to "active")))))
        val state = Automation.coreState(reply, plan("proxy")!!.nodes)!!
        assertEquals("path-3", state.restoreToken)
        assertEquals(3L, state.resolve); assertEquals(setOf("proxy"), state.missing)
        val running = prepared("proxy", "f-1")
        val restored = Automation.restoredOutbounds(running, prepared(), setOf("proxy", "f-1", "f-2"))
        assertEquals(listOf("proxy", "f-1"), restored.map { it.string("tag") })
        assertEquals(emptyList<String>(), Automation.restoredOutbounds(running, prepared("proxy", "f-1"), setOf("proxy")).map { it.string("tag") })
    }

    @Test fun theSelectionFollowsTheServerTheCoreUses() {
        val nodes = mapOf("proxy" to "own", "f-2" to "z")
        fun reply(active: String, exhausted: Boolean = false, running: Boolean = true) =
            obj("running" to running, "status" to obj("seq" to 4, "active" to active, "switches" to 1, "exhausted" to exhausted))
        assertEquals(CoreState("z", selects = true, switches = 1), Automation.coreState(reply("f-2"), nodes))
        assertEquals(CoreState("own", selects = true, switches = 1), Automation.coreState(reply("proxy"), nodes))
        // With no server left that answers the core stays where it is, and recovery is this app's again.
        assertEquals(CoreState("z", selects = false, switches = 1), Automation.coreState(reply("f-2", exhausted = true), nodes))
        assertNull("Another tunnel's outbound", Automation.coreState(reply("f-9"), nodes))
        assertNull(Automation.coreState(reply("f-2", running = false), nodes))
        assertNull(Automation.coreState(obj("running" to true), nodes))
    }

    @Test fun backupDnsMatcherFailureDoesNotAbortPrimaryStartup() {
        val ownDns = obj("hosts" to obj("primary.example" to "192.0.2.1"))
        val badBackupDns = obj("hosts" to obj("geosite:missing" to "192.0.2.9"))
        val goodBackupDns = obj("hosts" to obj("good.example" to "192.0.2.2"))
        val config = obj(
            "dns" to ownDns,
            "outbounds" to JSONArray(listOf("proxy", "f-bad", "f-bad-helper", "f-good").map { obj("tag" to it) }),
            "elarniRuleSets" to obj("sets" to JSONArray(listOf(
                obj("name" to "s-bad", "members" to JSONArray(listOf("f-bad", "f-bad-helper")), "dns" to badBackupDns),
                obj("name" to "s-good", "members" to JSONArray(listOf("f-good")), "dns" to goodBackupDns),
            ))),
        )
        val compiled = obj("balancer" to "elarni-failover", "members" to JSONArray(listOf(
            obj("tag" to "proxy"),
            obj("tag" to "f-bad", "candidate" to 0),
            obj("tag" to "f-good", "candidate" to 1),
        )))
        val owners = Automation.ruleSetOwners(config, Automation.coreServers(compiled, listOf("b-bad", "b-good")))
        assertEquals("b-bad", owners["f-bad-helper"])
        // Two backups sharing one rule set must each retain their own server owner (and IP preference).
        val sharedConfig = obj(
            "elarniRuleSets" to obj("sets" to JSONArray(listOf(
                obj("name" to "s-shared", "members" to JSONArray(listOf("f-v4", "f-v6", "f-helper"))),
            ))),
        )
        val sharedOwners = Automation.ruleSetOwners(sharedConfig, mapOf("f-v4" to "b-v4", "f-v6" to "b-v6"))
        assertEquals("b-v4", sharedOwners["f-v4"])
        assertEquals("b-v6", sharedOwners["f-v6"])
        assertEquals("b-v4", sharedOwners["f-helper"])
        val endpoints = listOf(
            obj("host" to "primary.example", "addressPath" to "/outbounds/0/settings/vnext/0/address"),
            obj("host" to "bad.example", "addressPath" to "/outbounds/1/settings/vnext/0/address"),
            obj("host" to "helper.example", "addressPath" to "/outbounds/2/settings/address"),
            obj("host" to "good.example", "addressPath" to "/outbounds/3/settings/vnext/0/address"),
        )
        val (mappings, failed) = Automation.resolveEndpointMappings(
            config,
            endpoints,
            optional = { Automation.endpointOutbound(config, it) in owners },
        ) { section, _ ->
            if (section.contains("geosite:missing")) throw AppFailure("invalid_profile")
            if (section.contains("primary.example")) obj("primary.example" to obj("addresses" to JSONArray(listOf("192.0.2.1"))))
            else obj("good.example" to obj("addresses" to JSONArray(listOf("192.0.2.2"))))
        }
        assertEquals(setOf("/outbounds/1/settings/vnext/0/address", "/outbounds/2/settings/address"), failed)
        assertEquals(listOf("192.0.2.1"), mappings.getValue("/outbounds/0/settings/vnext/0/address").strings("addresses"))
        assertEquals(listOf("192.0.2.2"), mappings.getValue("/outbounds/3/settings/vnext/0/address").strings("addresses"))
        // A matcher failure on the primary's own section must still fail startup.
        var threw = false
        try {
            Automation.resolveEndpointMappings(config, endpoints, optional = { Automation.endpointOutbound(config, it) in owners }) { section, _ ->
                if (section.contains("primary.example")) throw AppFailure("invalid_profile")
                JSONObject()
            }
        } catch (_: AppFailure) {
            threw = true
        }
        assertTrue("Primary DNS matcher failure must propagate", threw)
    }

    @Test fun endpointRecoveryBackoffScheduleCoalescingDozeNetworkMoveAndMembershipInvalidation() {
        val backoff = EndpointRecoveryBackoff()
        val m1 = EndpointRecoveryBackoff.Target("/outbounds/2/address", "shared.example", "elarni-policy-m1", "g:g1:m1", retryable = true)
        val m2 = EndpointRecoveryBackoff.Target("/outbounds/3/address", "shared.example", "elarni-policy-m2", "g:g1:m2", retryable = true)
        val blocked = EndpointRecoveryBackoff.Target("/outbounds/4/address", "blocked.example", "elarni-policy-m3", "g:g1:m3", retryable = false)

        // Arm at t = 100 on a stable network: blocked target ignored; first retry due at +30 s.
        backoff.arm("sess-1", networkGeneration = 7L, failedTargets = listOf(m1, m2, blocked), now = 100.0, online = true, doze = false)
        assertEquals(setOf(m1.path, m2.path), backoff.pendingPaths)
        assertEquals(130.0, backoff.nextRetryAt!!, 0.0)
        assertFalse(backoff.due(129.9, online = true))
        assertTrue(backoff.due(130.0, online = true))

        // Quiet background tickWait wakes up specifically at nextRetryAt on a stable network (independent of network loss).
        val quietWait = Repository.tickWait(
            Repository.TickView(inFront = false, running = true, connection = "connected", due = listOf(backoff.nextRetryAt)),
            time = 120.0,
            start = 120.0,
        )
        assertEquals(10.0, quietWait, 0.01)

        // Coalesces identical hostnames across multiple failed members into one host lookup and doubles delay to 300 s cap.
        var t = 130.0
        for (expectedNextDelay in listOf(60.0, 120.0, 240.0, 300.0, 300.0)) {
            val attempt = backoff.begin(t, online = true)!!
            assertEquals("Identical hosts must coalesce", listOf("shared.example"), attempt.hosts)
            assertTrue(backoff.complete(attempt, listOf(m1, m2), now = t, online = true))
            assertEquals(t + expectedNextDelay, backoff.nextRetryAt!!, 0.0)
            t += expectedNextDelay
        }

        // Entering Doze cancels in-flight attempt and pauses timer; leaving Doze schedules immediate retry.
        val preDoze = backoff.begin(t, online = true)!!
        backoff.onDozeChanged(idle = true, now = t + 1.0, online = true)
        assertNull("Doze pauses F3 retries", backoff.nextRetryAt)
        assertFalse("Stale pre-Doze completion must be rejected", backoff.complete(preDoze, emptyList(), now = t + 2.0, online = true))
        backoff.onDozeChanged(idle = false, now = t + 10.0, online = true)
        assertEquals("Leaving Doze triggers immediate retry", t + 10.0, backoff.nextRetryAt!!, 0.0)

        // Network move invalidates in-flight attempt and triggers immediate retry on the new path.
        val oldPathAttempt = backoff.begin(t + 10.0, online = true)!!
        backoff.onNetworkChanged(newNetworkGeneration = 8L, now = t + 11.0, online = true)
        assertFalse("Obsolete network completion must be rejected", backoff.complete(oldPathAttempt, emptyList(), now = t + 12.0, online = true))
        assertEquals(t + 11.0, backoff.nextRetryAt!!, 0.0)

        // Membership removal drops removed member and rejects stale completions attempting resurrection.
        val beforeEdit = backoff.begin(t + 11.0, online = true)!!
        backoff.updateMembership("sess-1", activeMemberKeys = setOf("g:g1:m1"), failedTargets = listOf(m1), now = t + 12.0, online = true)
        assertEquals(setOf(m1.path), backoff.pendingPaths)
        assertFalse("Stale completion before membership edit must not apply", backoff.complete(beforeEdit, listOf(m1, m2), now = t + 13.0, online = true))
        val afterEdit = backoff.begin(t + 42.0, online = true)!!
        assertTrue(backoff.complete(afterEdit, listOf(m1, m2), now = t + 42.0, online = true))
        assertEquals("Removed member m2 must never be resurrected", setOf(m1.path), backoff.pendingPaths)

        // Full recovery clears pending state; session stop clears and invalidates in-flight work.
        val finalAttempt = backoff.begin(t + 102.0, online = true)!!
        assertTrue(backoff.complete(finalAttempt, emptyList(), now = t + 102.0, online = true))
        assertFalse(backoff.hasPending)
        assertNull(backoff.nextRetryAt)
        backoff.arm("sess-2", 9L, listOf(m1), now = 500.0)
        val stoppedAttempt = backoff.begin(530.0, online = true)!!
        backoff.clear()
        assertFalse("Completion after session stop must be rejected", backoff.complete(stoppedAttempt, emptyList(), now = 531.0, online = true))
    }

    @Test fun coreCandidatesPolicyModeUsesSameRoutesOrRoutesV2WithoutExplicitNulls() {
        val nodeA = obj("id" to "a", "format" to "xrayProfile", "config" to obj("outbounds" to JSONArray(listOf(obj("protocol" to "vless")))))
        val nodeB = obj("id" to "b", "format" to "xrayProfile", "config" to obj("outbounds" to JSONArray(listOf(obj("protocol" to "vless")))))
        val nodeC = obj("id" to "c", "format" to "xrayProfile", "config" to obj("outbounds" to JSONArray(listOf(obj("protocol" to "vless")))))
        val route1 = obj("id" to "r1", "enabled" to true, "geofileStatus" to "ready",
            "profile" to obj("RouteOrder" to "block-proxy-direct"),
            "policy" to obj("version" to 1, "rules" to JSONArray()),
            "routeModel" to obj("rules" to JSONArray()))
        val route2 = obj("id" to "r2", "enabled" to true, "geofileStatus" to "ready",
            "profile" to obj("RouteOrder" to "block-proxy-direct"),
            "policy" to obj("version" to 1, "rules" to JSONArray()),
            "routeModel" to obj("rules" to JSONArray()))
        val sources = listOf(
            obj("id" to "s1", "nodes" to JSONArray(listOf(nodeA, nodeB))),
            obj("id" to "s2", "nodes" to JSONArray(listOf(nodeC))),
        )
        val candidates = Automation.coreCandidates(
            sources = sources,
            routes = listOf(route1, route2),
            assignments = obj("s1" to "r1", "s2" to "r2"),
            settings = obj("profilePreferredIP" to "inherit"),
            selected = "a",
            backups = listOf("b", "c"),
            policyMode = true,
            resolvePolicyRoute = { _, r -> obj("version" to 2, "rules" to JSONArray(), "fallbackAction" to "proxy", "domainStrategy" to "AsIs", "tagMarker" to r.getString("id")) },
        )
        assertEquals(2, candidates.size)
        // Backup b shares primary's route r1 -> sameRoutes: true, neither routes nor routesV2.
        assertTrue(candidates[0].optBoolean("sameRoutes"))
        assertFalse(candidates[0].has("routes"))
        assertFalse(candidates[0].has("routesV2"))
        // Backup c has distinct policy route r2 -> routesV2, not routes or sameRoutes.
        assertFalse(candidates[1].optBoolean("sameRoutes"))
        assertFalse(candidates[1].has("routes"))
        assertEquals("r2", candidates[1].getJSONObject("routesV2").getString("tagMarker"))
    }

    @Test fun coreMembersForwardsPolicyGroupsToGeodataRequirementsAndDetectsDifferingGeofiles() {
        val primaryNode = obj("id" to "a", "format" to "xrayProfile", "config" to obj("outbounds" to JSONArray(listOf(obj("protocol" to "vless")))))
        val backupNode = obj("id" to "b", "format" to "xrayProfile", "config" to obj("outbounds" to JSONArray(listOf(obj("protocol" to "vless")))))
        val groupMemberConfig = obj(
            "outbounds" to JSONArray(listOf(obj("protocol" to "vless"))),
            "routing" to obj("rules" to JSONArray(listOf(obj("ip" to JSONArray(listOf("geoip:ru")), "outboundTag" to "proxy")))),
        )
        val groupMemberNode = obj("id" to "m1", "format" to "xrayProfile", "config" to groupMemberConfig)

        val r1 = obj(
            "id" to "r1",
            "enabled" to true,
            "profile" to obj("Geoipurl" to "https://fixture.invalid/geoip.dat"),
            "geofileStatus" to "ready",
            "skippedGeodata" to JSONArray(listOf("geoip:ru")),
            "geofiles" to JSONArray(listOf(obj("name" to "geoip", "originalSha256" to "geoip-v1"))),
            "routeModel" to obj("rules" to JSONArray()),
        )
        val r2 = obj(
            "id" to "r2",
            "enabled" to true,
            "profile" to obj("Geoipurl" to "https://fixture.invalid/geoip.dat"),
            "geofileStatus" to "ready",
            "skippedGeodata" to JSONArray(),
            "geofiles" to JSONArray(listOf(obj("name" to "geoip", "originalSha256" to "geoip-v1"))),
            "routeModel" to obj("rules" to JSONArray()),
            "policy" to obj(
                "version" to 1,
                "rules" to JSONArray(listOf(
                    obj("kind" to "builtin", "action" to "block"),
                    obj(
                        "kind" to "custom",
                        "id" to "c-group",
                        "domains" to JSONArray(listOf("domain:media.example")),
                        "ips" to JSONArray(),
                        "target" to obj("kind" to "group", "groupId" to "g-media"),
                    ),
                    obj("kind" to "builtin", "action" to "proxy"),
                    obj("kind" to "builtin", "action" to "direct"),
                )),
            ),
        )
        val policyGroup = obj(
            "id" to "g-media",
            "name" to "Media",
            "strategy" to "select",
            "members" to JSONArray(listOf(
                obj("id" to "mem-1", "server" to obj("subscriptionId" to "three", "nodeId" to "m1")),
            )),
        )
        val sources = listOf(
            obj("id" to "one", "nodes" to JSONArray(listOf(primaryNode))),
            obj("id" to "two", "nodes" to JSONArray(listOf(backupNode))),
            obj("id" to "three", "nodes" to JSONArray(listOf(groupMemberNode))),
        )
        val routes = listOf(r1, r2)
        val assignments = obj("one" to "r1", "two" to "r2")

        var seenServersCount = -1
        val domain: (JSONObject) -> JSONObject = { req ->
            val servers = req.objects("servers")
            seenServersCount = servers.size
            val usesGeoipRu = servers.any { it.toString().contains("geoip:ru") }
            val lists = if (usesGeoipRu) listOf("geoip:ru") else emptyList()
            obj(
                "schemaVersion" to 1,
                "selectors" to JSONArray(lists),
                "optional" to JSONArray(),
                "lists" to JSONArray(lists),
                "hasExternal" to false,
                "digest" to if (usesGeoipRu) "with-ru" else "empty",
            )
        }

        // With policyGroups forwarded, geodataRequirements sees m1's config (backupNode + groupMemberNode = 2 servers)
        // and detects that r2's group member depends on geoip:ru (skipped in r1), so sameGeofiles is false.
        val withGroups = Automation.coreCandidates(
            sources = sources,
            routes = routes,
            assignments = assignments,
            settings = JSONObject(),
            selected = "a",
            backups = listOf("b"),
            domain = domain,
            policyGroups = listOf(policyGroup),
        ).single()
        assertEquals("Policy group member server config must be forwarded to geodataRequirements", 2, seenServersCount)
        assertFalse("Backup route referencing policy-group member with geoip:ru must not report sameGeofiles=true", withGroups.getBoolean("sameGeofiles"))

        // coreRules must also forward policyGroups to coreMembers so sameGeofiles is false there too.
        val rulesWithGroups = Automation.coreRules(sources, routes, assignments, JSONObject(), "a", listOf("a", "b"), listOf(policyGroup), domain)
        val backupRuleState = JSONObject(rulesWithGroups).objects("servers").single { it.string("id") == "b" }
        assertFalse("coreRules must record sameGeofiles=false for backup b", backupRuleState.getBoolean("sameGeofiles"))

        // Contrast: without policyGroups, m1 is invisible and sameGeofiles would report true.
        val withoutGroups = Automation.coreCandidates(
            sources = sources,
            routes = routes,
            assignments = assignments,
            settings = JSONObject(),
            selected = "a",
            backups = listOf("b"),
            domain = domain,
        ).single()
        assertEquals(1, seenServersCount)
        assertTrue(withoutGroups.getBoolean("sameGeofiles"))
    }
}
