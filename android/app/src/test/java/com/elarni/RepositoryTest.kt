package com.elarni

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class RepositoryTest {
    // A tap during a recovery round changed nothing on the screen until the round ended, up to a minute later.
    @Test fun aChangeSaysThatItWaitsUntilItHasTheLock() = runBlocking {
        val lock = Mutex(); val waits = mutableListOf<Boolean>(); val done = mutableListOf<String>()
        fun CoroutineScope.change(name: String) = launch(start = CoroutineStart.UNDISPATCHED) { lock.inTurn({ waits += it }) { done += name } }
        change("at once").join()
        assertEquals("A free lock is no wait", emptyList<Boolean>(), waits)
        lock.lock()
        val first = change("first"); val cancelled = change("cancelled")
        assertEquals("Each waits", listOf(true, true), waits)
        cancelled.cancelAndJoin()
        assertEquals("A cancelled change waits no more", listOf(true, true, false), waits)
        assertEquals(listOf("at once"), done)
        lock.unlock(); first.join()
        assertEquals(listOf(true, true, false, false), waits)
        assertEquals(listOf("at once", "first"), done)
        // The wait is over once the change runs, not once it is done, and a failed change gives the lock back.
        lock.lock()
        val runs = CompletableDeferred<Unit>()
        val long = launch(start = CoroutineStart.UNDISPATCHED) { runCatching { lock.inTurn({ waits += it }) { runs.complete(Unit); delay(20); error("refused") } } }
        lock.unlock(); runs.await()
        assertFalse(waits.last())
        long.join()
        assertFalse(lock.isLocked)
    }
    @Test fun onlyAChangeIsSaidToWait() {
        for (command in listOf("select", "favorite", "renameNode", "deleteSource", "settings", "import", "approveSource", "assignRouting", "restore"))
            assertTrue(command, Repository.saysItWaits(command))
        // What reads or tests, and an update of a subscription, which shows from the tap on with its own Cancel.
        for (command in listOf("read", "share", "backup", "diagnostics", "readConnections", "routingPolicyImpact", "ping", "refresh"))
            assertFalse(command, Repository.saysItWaits(command))
    }
    /** What the strip showed, and when. */
    private class Shown { val all = MutableStateFlow(emptyList<WaitStrip>()); val times = mutableListOf<Long>() }
    private fun CoroutineScope.shows(waiting: Flow<Boolean>, runs: Flow<Boolean>, after: Long, hold: Long) = Shown().let { shown ->
        shown to launch { waitStrip(waiting, runs, after, hold).collect { shown.times += System.nanoTime(); shown.all.value += it } }
    }
    private suspend fun Shown.reach(vararg strips: WaitStrip) { withTimeout(5000) { all.first { it == strips.toList() } } }
    @Test fun aWaitShowsAfterAWhileAndThenLongEnoughToRead() = runBlocking {
        val runs = MutableStateFlow(false)
        // Shorter than the while: nothing shows, however often it happens.
        val short = MutableStateFlow(false)
        val (nothing, quiet) = shows(short, runs, after = 200, hold = 1)
        repeat(3) { yield(); short.value = true; yield(); yield(); short.value = false; yield(); yield() }
        delay(300)
        nothing.reach()
        quiet.cancelAndJoin()
        // Shown, it stays for the hold although the wait ends at once, and through a wait that starts meanwhile.
        val waiting = MutableStateFlow(true)
        val (seen, strip) = shows(waiting, runs, after = 1, hold = 100)
        seen.reach(WaitStrip.WORDS)
        waiting.value = false; yield()
        waiting.value = true
        delay(200)
        assertEquals("It does not blink", listOf(WaitStrip.WORDS), seen.all.value)
        waiting.value = false
        seen.reach(WaitStrip.WORDS, WaitStrip.NONE)
        waiting.value = true
        seen.reach(WaitStrip.WORDS, WaitStrip.NONE, WaitStrip.WORDS)
        waiting.value = false
        seen.reach(WaitStrip.WORDS, WaitStrip.NONE, WaitStrip.WORDS, WaitStrip.NONE)
        assertTrue("It left before its time", seen.times[3] - seen.times[2] >= 95_000_000)
        strip.cancelAndJoin()
    }
    // A change that got its turn just after the words came up ran for a moment, and then the words were back.
    @Test fun theWordsDoNotComeBackAfterTheChangeRan() = runBlocking {
        val waiting = MutableStateFlow(true); val runs = MutableStateFlow(false)
        val (seen, strip) = shows(waiting, runs, after = 1, hold = 100)
        seen.reach(WaitStrip.WORDS)
        waiting.value = false; runs.value = true
        seen.reach(WaitStrip.WORDS, WaitStrip.LINE)
        runs.value = false
        seen.reach(WaitStrip.WORDS, WaitStrip.LINE, WaitStrip.NONE)
        assertTrue("The strip left before its time", seen.times[2] - seen.times[0] >= 95_000_000)
        // Another change that waits still then has its words again.
        waiting.value = true
        seen.reach(WaitStrip.WORDS, WaitStrip.LINE, WaitStrip.NONE, WaitStrip.WORDS)
        waiting.value = false; runs.value = true; yield(); yield()
        runs.value = false; waiting.value = true
        seen.reach(WaitStrip.WORDS, WaitStrip.LINE, WaitStrip.NONE, WaitStrip.WORDS, WaitStrip.LINE, WaitStrip.WORDS)
        assertTrue(seen.times[5] - seen.times[3] >= 95_000_000)
        strip.cancelAndJoin()
    }
    @Test fun aRunningCommandShowsItselfAndNoWait() {
        val state = AppState(catalog = JSONObject(), waitingChanges = 1)
        assertTrue(state.waiting)
        assertFalse(state.copy(working = true).waiting)
        assertFalse(state.copy(waitingChanges = 0).waiting)
    }
    // The monitor ticked every 2 s for as long as the VPN service existed, which was about half of the app's idle processor
    // time with the screen off. It waits 30 s while nothing is in progress, and whatever must be seen sooner wakes it.
    @Test fun tickWaitsLongOnlyWhileNothingIsInProgress() {
        fun wait(view: Repository.TickView, time: Double = 100.0) = Repository.tickWait(view, time)
        val quiet = Repository.TickView()
        assertEquals("Connected, healthy, in the background", Repository.calmTick, wait(quiet), 0.0)
        assertEquals("The app shows", Repository.TICK, wait(quiet.copy(inFront = true)), 0.0)
        assertEquals("A start waits for the network, a move is checked or a wake resumes", Repository.TICK, wait(quiet.copy(pending = true)), 0.0)
        assertEquals("No traffic, a stall, a check in flight or a retry", Repository.TICK, wait(quiet.copy(troubled = true)), 0.0)
        for (connection in listOf("connecting", "disconnecting", "failed", "paused", "disconnected"))
            assertEquals("A core that runs while $connection", Repository.TICK, wait(quiet.copy(connection = connection)), 0.0)
        // A check that is due sooner is not late for the long wait, and one that is overdue does not spin faster than 2 s.
        assertEquals("The first transfer check, 5 s after the start", 5.0, wait(quiet.copy(due = listOf(null, 105.0, 160.0))), 0.0)
        assertEquals("A check that is due now", Repository.TICK, wait(quiet.copy(due = listOf(99.0))), 0.0)
        assertEquals("A check far away", Repository.calmTick, wait(quiet.copy(due = listOf(1000.0))), 0.0)
        // Without a core, only what an event ends is quiet: the screen turns on, a network comes, the next episode is due.
        val stopped = quiet.copy(running = false, connection = "failed")
        assertEquals("Recovery retries", Repository.TICK, wait(stopped), 0.0)
        assertEquals("Recovery gave up", Repository.calmTick, wait(stopped.copy(exhausted = true)), 0.0)
        assertEquals("Recovery's next episode is due in 10 s", 10.0, wait(stopped.copy(exhausted = true, due = listOf(110.0))), 0.0)
        assertEquals("No network", Repository.calmTick, wait(stopped.copy(online = false)), 0.0)
        assertEquals("Paused for sleep", Repository.calmTick, wait(stopped.copy(connection = "paused", sleeping = true)), 0.0)
        assertEquals("Paused, the screen on again", Repository.TICK, wait(stopped.copy(connection = "paused")), 0.0)
        assertEquals("Connecting without a core", Repository.TICK, wait(stopped.copy(connection = "connecting", online = false)), 0.0)
        assertEquals("A wake resume without a core", Repository.TICK, wait(stopped.copy(exhausted = true, pending = true)), 0.0)
    }
    // A server the running core carries over XDNS is never checked through it: liveness, recovery's health check and the
    // transfer check stay overdue, and a tick that counted them kept the monitor at 2 s for as long as the core ran.
    @Test fun checksThatNeverRunForAnXdnsServerAreNotDue() {
        val quiet = Repository.TickView()
        fun wait(attributable: Boolean, health: Double?, liveness: Double?, transfer: Double?) =
            Repository.tickWait(quiet.copy(due = Repository.coreChecksDue(attributable, health, liveness, transfer)), 100.0)
        assertEquals("Never run: none is due", Repository.calmTick, wait(false, 100.0, 100.0, 40.0), 0.0)
        assertEquals("Overdue checks of a server they can check", Repository.TICK, wait(true, 100.0, null, null), 0.0)
        assertEquals(Repository.TICK, wait(true, null, 100.0, null), 0.0)
        assertEquals(Repository.TICK, wait(true, null, null, 40.0), 0.0)
        assertEquals("The first transfer check, 5 s away", 5.0, wait(true, null, null, 105.0), 0.0)
    }
    private fun refreshed(b: String, selected: String) = Catalog(JSONObject().put("selectedNodeId", selected).put("subscriptions", JSONArray().put(
        JSONObject().put("id", "s").put("nodes", JSONArray().put(JSONObject().put("id", "a").put("configurationRevision", "a1"))
            .put(JSONObject().put("id", "b").put("configurationRevision", b))))))
    // The core started on a with backup b1; a refresh brought b2 (XDNS) and kept the core, which then moved to b by itself. Its
    // checks measure b1, and the restarts they lead to count against b1: b2, which a restart brings, is a server of its own.
    @Test fun aRunningCoresChecksCountTheRevisionItCarriesAfterARefreshAndFailover() {
        val carried = mapOf("a" to "a1", "b" to "b1")
        val followed = refreshed("b2", selected = "b")
        assertFalse("A retained b1 cannot verify b2", Engine.matchesRevision(followed, "b", carried))
        assertFalse("A proposed member left out of the running plan cannot answer", Engine.matchesRevision(followed, "b", mapOf("a" to "a1")))
        assertTrue("The running revision can answer", Engine.matchesRevision(refreshed("b1", "b"), "b", carried))
        assertEquals("b:b1", Repository.runningServer(followed, carried))
        assertEquals("Without a core, the catalog's", "b:b2", Repository.runningServer(followed, null))
        // b1's transfers stall and recovery restarts it once; the restart starts b2, whose own stall may restart it once too.
        val transfer = TransferCheck()
        fun confirm(time: Double) { transfer.record(TransferCheck.STALLED, time, 0L); transfer.record(TransferCheck.STALLED, time + 2, 0L) }
        transfer.started(0.0, Repository.runningServer(followed, carried)); confirm(1.0)
        assertTrue(transfer.mayRestart(Repository.runningServer(followed, carried)))
        transfer.restarting(Repository.runningServer(followed, carried)); transfer.stopped()
        val restarted = mapOf("b" to "b2")
        transfer.started(10.0, Repository.runningServer(followed, restarted)); confirm(11.0)
        assertTrue("b1's restart is not b2's", transfer.mayRestart(Repository.runningServer(followed, restarted)))
        // A refresh that kept the core while b ran: b1 passed, then failed twice, so its core restarts.
        val liveness = LivenessCheck()
        assertFalse(liveness.checked(Repository.runningServer(refreshed("b1", selected = "b"), carried), true, 0.0))
        assertFalse(liveness.checked(Repository.runningServer(followed, carried), false, 60.0))
        assertTrue("b1 failed twice after it passed", liveness.checked(Repository.runningServer(followed, carried), false, 120.0))
    }
    @Test fun selectingTheCurrentGroupOptionAgainRetiresRetainedChecks() {
        val before = refreshed("b1", "b")
        val group = JSONObject().put("name", "region").put("options", JSONArray().put("se")).put("selected", "se")
        before.node("b").put("config", JSONObject().put("elarniGroups", JSONArray().put(group)))
        val after = before.copy()
        after.selectGroup("b", "region", "se")
        assertEquals(before.node("b").getJSONObject("config").toString(), after.node("b").getJSONObject("config").toString())
        assertNotEquals("b1", after.node("b").getString("configurationRevision"))
        assertTrue("A group edit does not go through refresh", Repository.retainedSelectionChanged(true, before, after))
        assertFalse(Repository.retainedSelectionChanged(false, before, after))
        assertFalse(Repository.retainedSelectionChanged(true, before, before.copy()))
        assertTrue(Repository.retainedSelectionChanged(true, before, refreshed("b1", "a")))
    }

    @Test fun retainedCoreDropsASecondStallWhenTheSelectionIsReplaced() {
        val transfer = TransferCheck()
        val checks = PathChecks(LivenessCheck(), transfer)
        val recovery = Automation(JSONObject())
        val carried = mapOf("b" to "b1")
        val original = refreshed("b1", "b")
        val replacement = refreshed("b2", "b")
        transfer.started(0.0, "b:b1")
        transfer.record(TransferCheck.STALLED, 1.0, 0)
        val pending = transfer.begin(0)
        checks.liveness.checked("b:b1", false, 1.0)
        recovery.failures = 1
        val warned = AppState(catalog = original.data, connection = "connected", liveness = "noTraffic", noTrafficSince = 1L)
        val current = Engine.matchesRevision(replacement, "b", carried)
        assertFalse(current)
        Repository.resetRetainedChecks(checks, recovery, 2.0, Repository.runningServer(replacement, carried))
        assertNull(checks.liveness.at)
        assertEquals(0, recovery.failures)
        fun wait() = Repository.tickWait(Repository.TickView(troubled =
            Repository.coreTroubled(current, warned, transfer, recovery)), 2.0)
        assertEquals(Repository.calmTick, wait(), 0.0)
        pending.finish(TransferCheck.STALLED)
        assertNull("The retained core's late verdict is obsolete", transfer.takeVerdict(0))
        assertFalse(transfer.confirmed)
        assertEquals(Repository.calmTick, wait(), 0.0)
        assertTrue("A real warning on a matching member still needs a tick",
            Repository.coreTroubled(true, warned, transfer, recovery))
    }

    @Test fun ambiguousNativeSwitchesLeaveLivenessRecoveryAndTransferUnverified() = runBlocking {
        val targets = listOf(obj("id" to "one", "url" to "https://one.example/"), obj("id" to "two", "url" to "https://two.example/"))
        val a0 = CoreState("a", true, 0); val b1 = CoreState("b", true, 1); val a2 = CoreState("a", true, 2)
        suspend fun runProbe(strict: Boolean, states: ArrayDeque<CoreState?>, passes: Boolean) =
            spacedProbeAttempt(targets, emptySet(), ProbeStarts(), { 0L }, wait = {}) {
                Engine.runAttributedListenerProbe("a", strict, readNative = states::removeFirst) { if (passes) 12L else throw AppFailure("ping_failed") }
            }

        // Liveness: A passed and failed once; ambiguous transitions refuse without triggering restart; ordinary control restarts.
        val liveness = LivenessCheck()
        assertFalse(liveness.checked("a:a1", true, 1.0)); assertFalse(liveness.checked("a:a1", false, 2.0))
        for ((before, after, passes) in listOf(Triple(b1, b1, true), Triple(a0, b1, true), Triple(a0, b1, false), Triple(a0, a2, true), Triple(a0, a2, false))) {
            val attempt = runProbe(true, ArrayDeque(listOf(before, after)), passes)
            assertTrue(attempt.refused); assertFalse(Repository.countsLivenessAttempt(liveness, 0L, attempt))
        }
        val ordinaryLiveness = runProbe(false, ArrayDeque(listOf(b1)), false)
        assertFalse(ordinaryLiveness.refused); assertTrue(Repository.countsLivenessAttempt(liveness, 0L, ordinaryLiveness))
        assertTrue(liveness.checked("a:a1", false, 3.0))

        // Recovery health & failover round: ambiguous completion does not increment failures or switch; ordinary control counts.
        val recovery = Automation(JSONObject()).apply { failures = 2 }; val healthLiveness = LivenessCheck()
        for (after in listOf(b1, a2)) {
            val attempt = runProbe(true, ArrayDeque(listOf(a0, after)), false)
            assertTrue(attempt.refused); assertFalse(Repository.countsHealthAttempt(healthLiveness, 0L, false, attempt))
        }
        assertEquals(2, recovery.failures)
        assertEquals("a", recovery.choose("lowestLatency", listOf("a", "b"), "a", mapOf("b" to 10.0), healthy = true, time = 100.0))
        assertTrue(Repository.countsHealthAttempt(healthLiveness, 0L, false, runProbe(false, ArrayDeque(listOf(b1)), false)))

        // Transfer check: 1 stall recorded; ambiguous transitions downgrade to inconclusive; ordinary control confirms 2nd stall.
        val transfer = TransferCheck(); transfer.started(0.0, "a:a1")
        assertFalse(transfer.record(TransferCheck.STALLED, 1.0, 0L))
        for ((current, raw) in listOf(b1 to TransferCheck.STALLED, b1 to TransferCheck.OK, a2 to TransferCheck.STALLED, a2 to TransferCheck.OK, null to TransferCheck.STALLED)) {
            val filtered = Repository.attributedTransferVerdict(raw, "a", true, a0, current)
            assertEquals(TransferCheck.INCONCLUSIVE, filtered)
            assertFalse(transfer.record(filtered, 2.0, 0L)); assertEquals(1, transfer.stalls); assertFalse(transfer.confirmed)
        }
        assertEquals(TransferCheck.STALLED, Repository.attributedTransferVerdict(TransferCheck.STALLED, "a", true, a0, a0))
        val ordinaryVerdict = Repository.attributedTransferVerdict(TransferCheck.STALLED, "a", false, a0, b1)
        assertEquals(TransferCheck.STALLED, ordinaryVerdict); assertTrue(transfer.record(ordinaryVerdict, 3.0, 0L)); assertTrue(transfer.confirmed)

        // Tick eligibility: strict before-follow mismatch keeps monitor calm; ordinary control stays attributable.
        assertFalse(Repository.canCheckSelected(false, true, true, "a", b1))
        assertFalse(Repository.canCheckSelected(false, true, true, "a", null))
        assertTrue(Repository.canCheckSelected(false, true, true, "a", a0))
        assertTrue(Repository.canCheckSelected(false, false, true, "a", b1))
        assertEquals(Repository.calmTick, Repository.tickWait(Repository.TickView(due = Repository.coreChecksDue(false, 10.0, 10.0, 10.0)), 100.0), 0.0)
    }

    @Test fun calmTickWaitCountsFromTickStartAndRespectsFloor() {
        val quiet = Repository.TickView()
        assertEquals("A 4 s tick leaves 26 s so the next tick is at start + calmTick", 26.0, Repository.tickWait(quiet, time = 104.0, start = 100.0), 0.0)
        assertEquals("A far due check is still bounded by start + calmTick", 26.0, Repository.tickWait(quiet.copy(due = listOf(1000.0)), time = 104.0, start = 100.0), 0.0)
        assertEquals("An earlier due check still runs on time", 5.0, Repository.tickWait(quiet.copy(due = listOf(109.0)), time = 104.0, start = 100.0), 0.0)
        assertEquals("A tick ending near start + calmTick still waits at least TICK", Repository.TICK, Repository.tickWait(quiet, time = 129.0, start = 100.0), 0.0)
        assertEquals("A tick longer than calmTick still waits at least TICK", Repository.TICK, Repository.tickWait(quiet, time = 140.0, start = 100.0), 0.0)
    }
    @Test fun monitorTickWaitIsCappedByNextMaintenance() {
        val remaining = ElarniVpnService.maintenanceWaitMs(maintained = 0L, now = 29_000L)
        assertEquals("Woken 1 s before maintenance leaves 1 s", 1_000L, remaining)
        assertEquals("Calm 30 s wait is capped to 1 s so maintenance is not delayed to 59 s", 1_000L, Repository.tickWaitMs(Repository.calmTick, remaining))
        assertEquals("Right after maintenance a full calm wait fits", 30_000L, Repository.tickWaitMs(Repository.calmTick, ElarniVpnService.maintenanceWaitMs(maintained = 30_000L, now = 30_000L)))
        assertEquals("A shorter tick wait is not lengthened by the maintenance cap", 5_000L, Repository.tickWaitMs(5.0, ElarniVpnService.maintenanceWaitMs(maintained = 0L, now = 10_000L)))
        assertEquals("Overdue maintenance caps at 0 ms", 0L, Repository.tickWaitMs(Repository.calmTick, ElarniVpnService.maintenanceWaitMs(maintained = 0L, now = 35_000L)))
        assertEquals("Without a cap the full pause is used", 30_000L, Repository.tickWaitMs(Repository.calmTick))
    }
    // Android's Block connections without VPN blocks every app a split tunnel leaves out, so with it on the tunnel takes
    // every app and the core routes each by its rule. A switch while connected rebuilds the tunnel at the next tick.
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
    @Test fun lockdownSwitchAndColdRebuildFollowKeepDiscoveryWhenPerAppIsOff() {
        // Under perAppMode == "off" (no app lists), keepDiscovery mismatch still requires a tunnel rebuild.
        assertEquals(true, Repository.lockdownSwitch(running = true, splitsApps = false, splitDropped = false, lockdown = true, keepDiscovery = false))
        assertEquals(false, Repository.lockdownSwitch(running = true, splitsApps = false, splitDropped = false, lockdown = false, keepDiscovery = true))
        assertNull(Repository.lockdownSwitch(running = true, splitsApps = false, splitDropped = false, lockdown = true, keepDiscovery = true))
        assertNull(Repository.lockdownSwitch(running = true, splitsApps = false, splitDropped = false, lockdown = false, keepDiscovery = false))
        // Local-Proxy mode passes running = engine.running && service.tunnelOpen (false), so it never triggers a rebuild.
        assertNull(Repository.lockdownSwitch(running = false, splitsApps = false, splitDropped = false, lockdown = true, keepDiscovery = false))
        // Post-establish rebuild triggers even when apps == null if keepDiscovery was false before establish().
        assertTrue(ElarniVpnService.needsLockdownRebuild(apps = null, keepDiscovery = false, lockdown = true))
        assertTrue(ElarniVpnService.needsLockdownRebuild(apps = false to listOf("com.a"), keepDiscovery = true, lockdown = true))
        assertFalse(ElarniVpnService.needsLockdownRebuild(apps = null, keepDiscovery = true, lockdown = true))
        assertFalse(ElarniVpnService.needsLockdownRebuild(apps = null, keepDiscovery = false, lockdown = false))
        // Per-app lockdown notice reports only when the split state actually changed (not for keepDiscovery-only rebuilds).
        assertFalse("perAppMode off lockdown on must not show per-app notice",
            Repository.shouldReportLockdownNotice(on = true, hadSplitsApps = false, hadSplitDropped = false, nowSplitsApps = false, nowSplitDropped = false))
        assertFalse("perAppMode off lockdown off must not show per-app notice",
            Repository.shouldReportLockdownNotice(on = false, hadSplitsApps = false, hadSplitDropped = false, nowSplitsApps = false, nowSplitDropped = false))
        assertFalse("keepDiscovery-only rebuild while already splitDropped must not repeat per-app notice",
            Repository.shouldReportLockdownNotice(on = true, hadSplitsApps = false, hadSplitDropped = true, nowSplitsApps = false, nowSplitDropped = true))
        assertTrue("Split tunnel entering lockdown reports per-app notice",
            Repository.shouldReportLockdownNotice(on = true, hadSplitsApps = true, hadSplitDropped = false, nowSplitsApps = false, nowSplitDropped = true))
        assertTrue("Dropped-split tunnel leaving lockdown reports per-app notice",
            Repository.shouldReportLockdownNotice(on = false, hadSplitsApps = false, hadSplitDropped = true, nowSplitsApps = true, nowSplitDropped = false))
    }
    @Test fun serviceFinishStateNeverStripsForegroundFromANewerStart() {
        val state = ServiceFinishState()
        state.onStart(1)
        state.onForeground()
        assertTrue(state.canNotify())
        // Capture startId=1 before startId=2 arrives on the main thread.
        val captured = state.captureStartId(null)
        assertEquals(1, captured)
        state.onStart(2)
        state.onForeground()
        var stopCalled = false
        assertFalse("Stale finish(1) must not stop startId=2", state.finishOnMain(captured) { stopCalled = true; true })
        assertFalse("stopSelfResult must not even run for a superseded startId", stopCalled)
        assertTrue("startId=2 keeps foreground notification status", state.foregroundStarted)
        assertFalse(state.finishing)
        assertTrue(state.canNotify())
        // If stopSelfResult returns false, foreground status stays intact.
        assertFalse(state.finishOnMain(2) { false })
        assertTrue(state.foregroundStarted)
        assertTrue(state.canNotify())
        // Matching startId=2 with stopSelfResult=true transitions cleanly.
        assertTrue(state.finishOnMain(2) { it == 2 })
        assertTrue(state.finishing)
        assertFalse(state.foregroundStarted)
        assertFalse(state.canNotify())
    }
    @Test fun coldStartForeignVpnOnlyRevokesSystemVpnMode() {
        val localProxy = JSONObject().put("xrayTunEnabled", false)
        val systemVpn = JSONObject().put("xrayTunEnabled", true)
        assertFalse("Local-Proxy survives beside another VPN", Repository.vpnTaken(foreignVpn = true, settings = localProxy))
        assertFalse(Repository.vpnTaken(foreignVpn = false, settings = localProxy))
        assertTrue("System VPN yields to foreign VPN on non-explicit start", Repository.vpnTaken(foreignVpn = true, settings = systemVpn))
        assertFalse(Repository.vpnTaken(foreignVpn = false, settings = systemVpn))
    }
    @Test fun wakeResumeRetriesAfterFailedFirstAttemptWithoutRecoveryAndFinishesWhenExhausted() {
        // After a failed post-wake attempt (connection == "failed") with auto-reconnect/failover off, wakeResuming keeps tick entering.
        assertTrue(Repository.shouldTickRecovery(intent = true, sleeping = false, wantsRecovery = false, connection = "failed", wakeResuming = true))
        // Once wake resume exhausts (wakeResuming cleared), tick stops entering.
        assertFalse(Repository.shouldTickRecovery(intent = true, sleeping = false, wantsRecovery = false, connection = "failed", wakeResuming = false))
        // Sleeping or stopped never enters.
        assertFalse(Repository.shouldTickRecovery(intent = true, sleeping = true, wantsRecovery = false, connection = "failed", wakeResuming = true))
        assertFalse(Repository.shouldTickRecovery(intent = false, sleeping = false, wantsRecovery = false, connection = "paused", wakeResuming = true))
        // Service finishes on terminal failure only when recovery is off, no core is running, and not paused for sleep.
        assertTrue(Repository.shouldFinishAfterFailure(wantsRecovery = false, engineRunning = false, sleeping = false))
        assertFalse(Repository.shouldFinishAfterFailure(wantsRecovery = true, engineRunning = false, sleeping = false))
        assertFalse("Running core (e.g. failed lockdown rebuild before stop) keeps its service", Repository.shouldFinishAfterFailure(wantsRecovery = false, engineRunning = true, sleeping = false))
        assertFalse(Repository.shouldFinishAfterFailure(wantsRecovery = false, engineRunning = false, sleeping = true))
    }
    @Test fun aRestartCancelledByNeitherStopNorConnectSettlesTheConnection() {
        fun after(superseded: Boolean = false, running: Boolean = false, recovery: Boolean = false) = Repository.afterCancelledRestart(superseded, running, recovery)
        assertEquals("The old core runs on", "connected", after(running = true))
        assertEquals("connected", after(running = true, recovery = true))
        assertEquals("Recovery starts it again", "failed", after(recovery = true))
        assertEquals("No tunnel stays without a core", "disconnected", after())
        for (running in listOf(false, true)) for (recovery in listOf(false, true)) assertNull(after(superseded = true, running, recovery))
    }
    @Test fun requestConnectClearsOnlyResourceApprovalsAndKeepsSubscriptionApprovals() {
        assertTrue("Connect clears resource approvals whose pre-Connect catalog snapshot depends on revision",
            Repository.clearsApprovalOnConnect(isResourceApproval = true))
        assertFalse("Connect preserves subscription approvals (approveSource rebases onto catalog.copy())",
            Repository.clearsApprovalOnConnect(isResourceApproval = false))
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
    // Connected. A command's failure marks its code when it failed before it saved anything; a later command that works clears it.
    @Test fun anErrorARefusedCommandLeftGoesWithTheNextCommandThatWorks() {
        assertEquals("per_app_needs_vpn", Repository.refusedMark("per_app_needs_vpn", committed = false))
        assertEquals("A new target that names no shown server", "per_app_target_missing", Repository.refusedMark("per_app_target_missing", committed = false))
        assertEquals("invalid_settings", Repository.refusedMark("invalid_settings", committed = false))
        assertNull("A command that saved first did more than refuse", Repository.refusedMark("connection_failed", committed = true))
        assertNull("A restart that found no listed app", Repository.refusedMark("per_app_none_installed", committed = true))
        assertNull("A failed refresh records its failure", Repository.refusedMark("fetch_failed", committed = true))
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
    // "Refused" followed the connection state, so two real failures counted as refusals and the next command that worked
    // cleared them. 1: while the connection was Failed, a settings save whose restart failed again left it Failed; the
    // editor's next read of the installed apps cleared the error, and Home and Troubleshooting showed Failed with no reason.
    // 2: during Update all while connected, A's refresh failed and B's worked, and A's error went. Both commands had saved
    // first (the change's journal, the failed refresh's record), so neither was a refusal.
    @Test fun aRealFailureStaysTheErrorAfterTheNextCommandWorks() {
        val failed = AppState(catalog = JSONObject(), connection = "failed")
        val restart = Repository.reported(failed, "connection_failed", null, Repository.refusedMark("connection_failed", committed = true))
        val appsRead = Repository.succeeded(restart)
        assertEquals("The restart's failure stays", "connection_failed", appsRead.error)
        assertEquals("connection_failed", Repository.eventMessage(appsRead, opened = appsRead.event))
        val connected = AppState(catalog = JSONObject(), connection = "connected")
        val refreshA = Repository.reported(connected, "fetch_failed", "subscription-a", Repository.refusedMark("fetch_failed", committed = true))
        val refreshB = Repository.succeeded(refreshA)
        assertEquals("A's failure stays after B's refresh", "fetch_failed", refreshB.error)
        assertEquals("subscription-a", refreshB.eventSource)
        // A refusal in the same places still goes.
        assertNull(Repository.succeeded(Repository.reported(failed, "per_app_needs_vpn", null, Repository.refusedMark("per_app_needs_vpn", committed = false))).error)
    }
    // The snackbar read the state's error when it came to show it, so a command that worked right after a refusal cleared that
    // error first and the refusal's message never showed. Each event keeps the code and source it was reported with.
    @Test fun anEventKeepsItsMessageWhenALaterCommandClearsTheError() {
        val start = AppState(catalog = JSONObject())
        val refused = Repository.reported(start, "per_app_needs_vpn", source = null, refused = Repository.refusedMark("per_app_needs_vpn", committed = false))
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
        // The apps a failure names go with its event and its issue, as they were when it failed; the next event names its own.
        val named = Repository.reported(start, "per_app_target_missing", null, null, JSONObject().put("code", "per_app_target_missing"), apps = listOf("com.a", "com.b"))
        assertEquals(listOf("com.a", "com.b"), named.eventApps)
        val chained = Repository.reported(start, "per_app_target_chained", null, null, JSONObject().put("code", "per_app_target_chained"), apps = listOf("com.c"))
        assertEquals(listOf("com.c"), chained.eventApps)
        assertEquals(emptyList<String>(), Repository.reported(named, "invalid_settings", null, null).eventApps)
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
        // The package watcher reported that no chosen app is installed while Elarni was in the background, then cleared it when
        // one was installed. Back on the screen, which opened before the event, the snackbar said none is installed.
        val watcher = Repository.reported(start, "per_app_none_installed", null, null)
        assertEquals("per_app_none_installed", Repository.eventMessage(watcher, opened = start.event))
        assertNull("Cleared, an event that was no refusal does not show", Repository.eventMessage(watcher.copy(error = null), opened = start.event))
    }
    @Test fun backgroundApprovalDoesNotReplaceActiveChallenge() {
        assertTrue("Background warning keeps an active approval intact", Repository.preservesActiveApproval(manual = false, hasActiveApproval = true))
        assertFalse("Background warning shows when no approval is active", Repository.preservesActiveApproval(manual = false, hasActiveApproval = false))
        assertFalse("Manual action replaces an existing approval", Repository.preservesActiveApproval(manual = true, hasActiveApproval = true))
        assertFalse("Manual action shows when no approval is active", Repository.preservesActiveApproval(manual = true, hasActiveApproval = false))
    }
    @Test fun accountUsageFillsMissingTrafficCountersWithoutMutatingStoredMetadata() {
        val stored = JSONObject().put("expire", 1900000000L)
        val account = JSONObject().put("usage", JSONObject()
            .put("upload", 1024L).put("download", 2048L).put("total", 8192L).put("expire", 0L))
        val merged = metadataWithAccountUsage(stored, account)
        assertEquals(1024L, merged.getLong("upload"))
        assertEquals(2048L, merged.getLong("download"))
        assertEquals(8192L, merged.getLong("total"))
        assertEquals("Stored expire takes precedence over live account fallback", 1900000000L, merged.getLong("expire"))
        assertFalse("Stored metadata is never mutated", stored.has("upload") || stored.has("total"))
        // Stored traffic counters win when already present.
        val withStoredTraffic = JSONObject().put("upload", 10L).put("download", 20L).put("total", 100L)
        val kept = metadataWithAccountUsage(withStoredTraffic, account)
        assertEquals(10L, kept.getLong("upload"))
        assertEquals(20L, kept.getLong("download"))
        assertEquals(100L, kept.getLong("total"))
        assertEquals(0L, kept.getLong("expire"))
    }

    private fun approvalFixture(): Pair<List<JSONObject>, Map<String, JSONObject>> {
        val root = fixture("approval_eligibility.json")
        assertEquals("approvalEligibility", root.getString("operation"))
        val cases = root.objects("cases")
        return cases to cases.associate { approvalKey(it.getJSONObject("payload")) to it.getJSONObject("response") }
    }

    private fun approvalKey(payload: JSONObject): String = payload.keys().asSequence().toList().sorted().joinToString("|") { k ->
        "$k=" + if (payload.isNull(k)) "null" else (payload.get(k) as? Number)?.toDouble()?.toString() ?: payload.get(k).toString()
    }

    @Test fun takeApprovalClearsExpiredStaleAndMismatchedApprovalsAndPublishesClearedState() {
        val (cases, index) = approvalFixture()
        assertTrue("Expected comprehensive fixture", cases.size >= 20)
        val allowed = setOf("hasEntry", "tokenMatches", "subjectMatches", "formatMatches", "revisionMatches", "now", "expiresAt", "strictExpiry", "clearOnMismatch")
        val secretChain = JSONArray(listOf("secret-fp-chain"))
        val secretUrl = "http://127.0.0.1/secret-feed"
        val fixtureDomain: (String, JSONObject) -> JSONObject = { op, payload ->
            assertEquals("approvalEligibility", op)
            val raw = payload.toString()
            assertTrue("Non-secret fields only: $raw", payload.keys().asSequence().all { it in allowed })
            assertFalse("Secret leaked: $raw", "tok-" in raw || "secret-fp-chain" in raw || secretUrl in raw)
            index[approvalKey(payload)] ?: error("Unpinned approvalEligibility payload: $payload")
        }
        val candidate = Catalog(JSONObject())
        val warning = obj("token" to "tok-1", "routeId" to "r1", "chain" to secretChain, "resourceURL" to secretUrl)
        val resource = Repository.Approval("tok-1", base = 5L, expires = 1300.0, candidate = candidate, warning = warning, command = "refreshRouting", args = obj("id" to "r1"))
        val source = Repository.Approval("tok-2", base = 5L, expires = 1300.0, candidate = candidate, warning = obj("token" to "tok-2", "subscriptionId" to "s1"))

        fun expectExpired(current: Repository.Approval?, isResource: Boolean, token: String, revision: Long, time: Double, expectClear: Boolean) {
            var cleared = false; var retired = false
            assertEquals("approval_expired", assertThrows(AppFailure::class.java) {
                Repository.takeApproval(current, isResource, token, revision, time, { cleared = true }, { retired = true }, fixtureDomain)
            }.code)
            assertEquals("Approval cleared", expectClear, cleared)
            assertEquals("Assets retired on expiry", expectClear, retired)
        }

        // Absent approval, expiry, stale revision (edit during confirmation), token mismatch, and wrong mode.
        expectExpired(null, true, "tok-1", 5L, 1000.0, expectClear = false)
        expectExpired(resource, true, "tok-1", 5L, 1301.0, expectClear = true)
        expectExpired(resource, true, "tok-1", 6L, 1000.0, expectClear = true)
        expectExpired(resource, true, "wrong", 5L, 1000.0, expectClear = true)
        expectExpired(source, true, "tok-2", 5L, 1000.0, expectClear = true)
        expectExpired(source, false, "tok-2", 5L, 1301.0, expectClear = true)
        expectExpired(source, false, "wrong", 5L, 1000.0, expectClear = true)
        expectExpired(resource, false, "tok-1", 5L, 1000.0, expectClear = true)

        // Subscription approvals survive revision increments (D-2); resource approvals succeed at exact expiry boundary (strictExpiry = false).
        var cleared = false; var retired = false
        assertEquals("tok-2", Repository.takeApproval(source, false, "tok-2", 99L, 1000.0, { cleared = true }, { retired = true }, fixtureDomain).token)
        assertTrue(cleared && !retired)
        cleared = false; retired = false
        assertEquals("tok-1", Repository.takeApproval(resource, true, "tok-1", 5L, 1300.0, { cleared = true }, { retired = true }, fixtureDomain).token)
        assertTrue(cleared && !retired)

        // Replay every Android-shaped case from approval_eligibility.json without JNI.
        var replayed = 0
        for (entry in cases) {
            val name = entry.getString("name"); val p = entry.getJSONObject("payload"); val want = entry.getJSONObject("response")
            if (p.optBoolean("strictExpiry", false) || !p.optBoolean("clearOnMismatch", false) || !p.optBoolean("formatMatches", true)) continue
            replayed++
            val hasEntry = p.getBoolean("hasEntry")
            val current = if (!hasEntry) null else Repository.Approval(
                "tok-replay", 10L, p.getDouble("expiresAt"), candidate, warning, if (p.getBoolean("subjectMatches")) "refreshRouting" else "",
            )
            var c = false; var r = false
            val tok = if (p.optBoolean("tokenMatches", true)) "tok-replay" else "wrong"
            val rev = if (p.optBoolean("revisionMatches", true)) 10L else 11L
            if (want.getBoolean("allowed")) {
                assertEquals(name, "tok-replay", Repository.takeApproval(current, true, tok, rev, p.getDouble("now"), { c = true }, { r = true }, fixtureDomain).token)
                assertEquals(name, want.getBoolean("consume"), c); assertFalse(name, r)
            } else {
                assertEquals(name, "approval_expired", assertThrows(name, AppFailure::class.java) {
                    Repository.takeApproval(current, true, tok, rev, p.getDouble("now"), { c = true }, { r = true }, fixtureDomain)
                }.code)
                assertEquals(name, want.getBoolean("consume"), c); assertEquals(name, hasEntry, r)
            }
        }
        assertTrue("Expected at least 8 Android fixture cases, got $replayed", replayed >= 8)

        // Sequential one-time consumption then replay leaves clear/onExpired untouched.
        var slot: Repository.Approval? = resource
        assertEquals("tok-1", Repository.takeApproval(slot, true, "tok-1", 5L, 1000.0, { slot = null }, { error("unexpected") }, fixtureDomain).token)
        assertNull(slot)
        expectExpired(slot, true, "tok-1", 5L, 1000.0, expectClear = false)

        val openSig = Repository.publishSignature(false, 1L, warning, "disabled", false, "disconnected", null, null)
        val clearedSig = Repository.publishSignature(false, 1L, null, "disabled", false, "disconnected", null, null)
        assertNotEquals(openSig, clearedSig)
    }

    @Test fun routingRefreshRefreshesBothManagedListsAndGeofilesAndResumesAcrossApprovals() {
        val catalog = Catalog(JSONObject())
        val events = mutableListOf<String>()

        // Both managed lists and geofiles refresh when managed sources are present.
        assertNull(Repository.runRoutingRefresh(
            hasManaged = true,
            args = obj("id" to "r1"),
            refreshManaged = { events += "managed" },
            refreshGeofiles = { events += "geofiles" },
        ))
        assertEquals(listOf("managed", "geofiles"), events)

        // Without managed sources, only geofiles refresh.
        events.clear()
        assertNull(Repository.runRoutingRefresh(
            hasManaged = false,
            args = obj("id" to "r1"),
            refreshManaged = { events += "managed" },
            refreshGeofiles = { events += "geofiles" },
        ))
        assertEquals(listOf("geofiles"), events)

        // Multi-hop approval: managed list requires approval, then geoip requires approval, then geosite requires approval.
        events.clear()
        var managedApprovalsLeft = 1
        var geoApprovalsLeft = 2
        var args = obj("id" to "r1")
        var hops = 0
        while (true) {
            val pause = Repository.runRoutingRefresh(
                hasManaged = true,
                args = args,
                refreshManaged = {
                    events += "managed"
                    if (managedApprovalsLeft-- > 0) throw ResourceReview(catalog, "r1", "https://lists.example/a.txt", obj("destinations" to org.json.JSONArray()))
                },
                refreshGeofiles = {
                    events += "geofiles"
                    if (geoApprovalsLeft-- > 0) throw ResourceReview(catalog, "r1", "https://geo.example/$geoApprovalsLeft.dat", obj("destinations" to org.json.JSONArray()))
                },
            ) ?: break
            hops++
            if (hops == 1) {
                assertFalse("Managed approval pause must retry managed on resume", pause.resumeArgs.optBoolean("managedDone"))
            } else {
                assertTrue("Geofile approval pause must skip already-completed managed refresh on resume", pause.resumeArgs.optBoolean("managedDone"))
            }
            args = pause.resumeArgs
        }
        assertEquals(3, hops)
        // Managed runs twice (initial challenge + approved completion), then is skipped while geoip and geosite approvals finish.
        assertEquals(listOf("managed", "managed", "geofiles", "geofiles", "geofiles"), events)
    }

    @Test fun nameValidationSanitizesNewlinesAndRejectsBlankControlAndOversizedValues() {
        assertEquals("Line one Line two Line three Line four", Repository.singleLineName("Line one\nLine two\r\nLine three\rLine four"))
        assertEquals("empty", Repository.nameProblem(""))
        assertEquals("empty", Repository.nameProblem("   "))
        assertEquals("control", Repository.nameProblem("Bad\tName"))
        assertEquals("control", Repository.nameProblem("Bad\nName"))
        assertEquals("control", Repository.nameProblem("Bad\u0000Name"))
        assertNull(Repository.nameProblem("x".repeat(1024)))
        assertEquals("too_long", Repository.nameProblem("x".repeat(1025)))
        assertNull(Repository.nameProblem("  Frankfurt #1  "))
    }

    @Test fun keepsRunningAfterPerAppTargetMissingOrChainedUnlessLockdownChanged() {
        for (code in listOf("per_app_target_missing", "per_app_target_chained")) {
            assertTrue(code, Repository.keepsRunningAfter(code, running = true, lockdownChange = null))
            assertFalse(code, Repository.keepsRunningAfter(code, running = false, lockdownChange = null))
            assertFalse(code, Repository.keepsRunningAfter(code, running = true, lockdownChange = true))
            assertFalse(code, Repository.keepsRunningAfter(code, running = true, lockdownChange = false))
        }
        assertFalse(Repository.keepsRunningAfter("connection_failed", running = true, lockdownChange = null))
        assertTrue("per_app_target_chained" in Repository.perAppTargetErrors)
    }

    @Test fun reimportingExistingSubscriptionAndScheduledRefreshSurfaceChainedTargetsOnce() {
        val fixture = PerAppEligibilityFixture
        val path1Case = "path 1: streamSettings.sockopt.dialerProxy wrapped and bare"
        val plainConfig = fixture.server(path1Case, "wrapped-plain")
        val chainedConfig = fixture.server(path1Case, "wrapped-chained")
        fun cat(chained: Boolean) = Catalog(obj(
            "selectedNodeId" to "sel",
            "settings" to obj("perAppMode" to "bypass", "perAppProcesses" to org.json.JSONArray(listOf("com.a")), "perAppTargets" to obj("com.a" to "node:t")),
            "subscriptions" to org.json.JSONArray(listOf(obj("id" to "sub", "url" to "https://example.com/sub", "nodes" to org.json.JSONArray(listOf(
                obj("id" to "sel", "format" to "xrayProfile", "config" to plainConfig.copy()),
                obj("id" to "t", "format" to "xrayProfile", "config" to (if (chained) chainedConfig else plainConfig).copy()),
            ))))),
        ))
        val before = cat(false); val after = cat(true)
        // Deleting the active subscription clears selection and must NOT evaluate compileBlocked (next).
        assertFalse(Repository.keepsTunnelOnRefresh(wasRunning = true, refresh = false, hasSelection = false) { error("must short-circuit") })
        assertFalse(Repository.keepsTunnelOnRefresh(wasRunning = true, refresh = true, hasSelection = false) { error("must short-circuit") })
        // Exercise Repository.importSubscription in both connected and disconnected states.
        for (connected in listOf(true, false)) {
            var restarted = false; var publishedExisting = false
            val (published, warning) = Repository.importSubscription(
                before.copy(), "https://example.com/sub",
                normalize = { obj("kind" to "subscription", "text" to it) },
                decodeRouting = { null },
                publishExisting = { subId ->
                    assertEquals("sub", subId); publishedExisting = true
                    if (connected && !Repository.keepsTunnelOnRefresh(wasRunning = true, refresh = true, hasSelection = true) { true }) restarted = true
                    Repository.annotateRefresh(obj("saved" to true), before, after)
                },
                refreshNew = { error("existing URL must route through publishExisting") },
            )
            assertTrue(publishedExisting); assertFalse(restarted); assertNull(warning)
            assertEquals(listOf("com.a"), published!!.strings("perAppTargetsChained"))
        }
        assertFalse(Repository.annotateRefresh(obj("saved" to true), after, after).has("perAppTargetsChained"))
        var state = AppState(catalog = before.data); var current = before
        Repository.runScheduledRefreshes(before.sources, isDue = { false }, refresh = { error("not due") }) { error("unexpected") }
        assertEquals(0L, state.event)
        fun runDue() = Repository.runScheduledRefreshes(before.sources, isDue = { true }, refresh = { val p = current; current = after; Repository.annotateRefresh(obj("saved" to true), p, current) }) { n ->
            state = Repository.reported(state, n.code, null, null, apps = n.apps)
        }
        runDue()
        assertEquals(1L, state.event); assertEquals("per_app_target_server_chained", state.error); assertEquals(listOf("com.a"), state.eventApps)
        assertTrue("per_app_target_server_chained" in Repository.notices)
        assertEquals("per_app_target_server_chained", Repository.eventMessage(state, opened = state.event))
        assertNull(Repository.eventMessage(state.copy(error = null), opened = state.event))
        runDue(); assertEquals(1L, state.event)
    }
    // A typed or pasted subscription link: a new one goes to its first download as the import stored it, the same link again
    // refreshes the stored one, and a link addSource refuses adds nothing.
    @Test fun importOfASubscriptionLinkAddsOneRecordOrRefreshesTheStoredOne() {
        val url = "https://provider.example/sub/new"
        fun normalize(text: String) = obj("kind" to "subscription", "text" to text.trim())
        val candidate = Catalog(obj("subscriptions" to JSONArray()))
        var first: JSONObject? = null
        val (published, warning) = Repository.importSubscription(candidate, "  $url\n", normalize = ::normalize, decodeRouting = { null },
            publishExisting = { error("a new link has no stored subscription") }, refreshNew = { id -> first = candidate.source(id).copy(); null })
        assertNull(published); assertNull(warning)
        assertEquals(url, first!!.string("url"))
        assertEquals(listOf("pending", "0"), listOf(first!!.string("status"), first!!.getJSONArray("nodes").length().toString()))
        // The same link again refreshes the stored subscription and adds no second one.
        val stored = Catalog(candidate.data.copy())
        var refreshed = ""
        Repository.importSubscription(stored, url, normalize = ::normalize, decodeRouting = { null },
            publishExisting = { id -> refreshed = id; obj("saved" to true) }, refreshNew = { error("the link is stored") })
        assertEquals(first!!.string("id"), refreshed)
        assertEquals(1, stored.sources.size)
        // A link addSource refuses adds nothing and downloads nothing.
        val refused = Catalog(obj("subscriptions" to JSONArray()))
        assertEquals("invalid_target", assertThrows(AppFailure::class.java) {
            Repository.importSubscription(refused, "https://user@provider.example/sub", normalize = ::normalize, decodeRouting = { null },
                publishExisting = { error("not stored") }, refreshNew = { error("refused links download nothing") })
        }.code)
        assertTrue(refused.sources.isEmpty())
        // Entered as a subscription's, a link the shared reader takes for a server, an HTTP proxy or a routing link adds nothing.
        for ((text, kind) in listOf("http://203.0.113.5:8080" to "link", "vless://fixture" to "link", "happ://routing/add/e30=" to "link")) {
            val typed = Catalog(obj("subscriptions" to JSONArray(), "profiles" to JSONArray()))
            assertEquals(text, "not_subscription_url", assertThrows(AppFailure::class.java) {
                Repository.importSubscription(typed, text, normalize = { obj("kind" to kind, "text" to it) }, decodeRouting = { error("not decoded") },
                    publishExisting = { error("not stored") }, refreshNew = { error("nothing downloads") }, subscriptionOnly = true)
            }.code)
            assertTrue(typed.sources.isEmpty() && typed.routes.isEmpty())
        }
    }
    @Test fun perAppTargetUnresolvedIsAOneShotNoticeWithLocalizedResource() {
        assertTrue("Localized string resource must exist", R.string.per_app_target_unresolved != 0)
        val start = AppState(catalog = JSONObject(), connection = "connected")
        val reported = Repository.reportedPerAppTargetUnresolved(start, JSONObject().put("code", "per_app_target_unresolved"))
        assertTrue(reported.perAppTargetUnresolvedPending && reported.perAppTargetUnresolvedEvent == 1L)
        assertEquals("per_app_target_unresolved", reported.issues.first().getString("code"))
        assertTrue("A succeeding command keeps the pending notice", Repository.succeeded(reported).perAppTargetUnresolvedPending)
        assertEquals("per_app_target_unresolved", Repository.perAppTargetUnresolvedMessage(reported, lastShown = 0L))
        assertNull("Rotation after display started does not re-show it", Repository.perAppTargetUnresolvedMessage(reported, lastShown = reported.perAppTargetUnresolvedEvent))
        val consumed = Repository.clearedPerAppTargetUnresolved(reported, reported.perAppTargetUnresolvedEvent)
        assertFalse(consumed.perAppTargetUnresolvedPending)
        assertNull("Cleared once shown so reopening Elarni does not show it again", Repository.perAppTargetUnresolvedMessage(consumed, lastShown = 0L))
        val newer = Repository.reportedPerAppTargetUnresolved(reported, JSONObject().put("code", "per_app_target_unresolved"))
        assertTrue("Stale consume must not clear a newer notice", Repository.clearedPerAppTargetUnresolved(newer, reported.perAppTargetUnresolvedEvent).perAppTargetUnresolvedPending)
        assertFalse("Unconditional clear drops the pending notice", Repository.clearedPerAppTargetUnresolved(newer).perAppTargetUnresolvedPending)
        assertTrue(Repository.keepsUnresolvedNotice("connected") && Repository.keepsUnresolvedNotice("connecting"))
        for (ended in listOf("disconnecting", "disconnected", "paused", "failed")) assertFalse(ended, Repository.keepsUnresolvedNotice(ended))
    }
    @Test fun perAppTargetUnresolvedSurvivesLockdownRebuildEventAndNeitherOverwritesTheOther() {
        val start = AppState(catalog = JSONObject(), connection = "connected")
        for (lockdownCode in listOf("per_app_lockdown_on", "per_app_lockdown_off", "per_app_none_installed")) {
            val afterStart = Repository.reportedPerAppTargetUnresolved(start, JSONObject().put("code", "per_app_target_unresolved"))
            val afterLockdown = Repository.reported(afterStart, lockdownCode, null, null, JSONObject().put("code", lockdownCode))
            assertEquals(lockdownCode, Repository.eventMessage(afterLockdown, opened = start.event))
            assertEquals("per_app_target_unresolved", Repository.perAppTargetUnresolvedMessage(afterLockdown, lastShown = 0L))
            assertEquals(listOf(lockdownCode, "per_app_target_unresolved"), afterLockdown.issues.take(2).map { it.getString("code") })
            val afterUnresolvedShown = Repository.clearedPerAppTargetUnresolved(afterLockdown, afterLockdown.perAppTargetUnresolvedEvent)
            assertEquals(lockdownCode, afterUnresolvedShown.error)
            assertNull(Repository.perAppTargetUnresolvedMessage(afterUnresolvedShown, lastShown = 0L))
            assertEquals("per_app_target_unresolved", Repository.perAppTargetUnresolvedMessage(afterLockdown.copy(error = null), lastShown = 0L))
            if (lockdownCode == "per_app_lockdown_on") {
                val repeated = Repository.reportedPerAppTargetUnresolved(afterUnresolvedShown, JSONObject().put("code", "per_app_target_unresolved"))
                assertEquals("per_app_lockdown_on", repeated.error)
                assertEquals("per_app_target_unresolved", Repository.perAppTargetUnresolvedMessage(repeated, lastShown = afterLockdown.perAppTargetUnresolvedEvent))
            }
        }
    }

    // A test refused because no check can name an XDNS server's outbound is marked so, and nothing else is: the server row
    // and the test screen then say it cannot be checked, not that it failed. The code stays as the lanes and failover read it.
    @Test fun aTestRefusedForXdnsIsMarkedUncheckable() {
        val xdns = Repository.pingFailure("a", AppFailure("unsupported_ping_method", Engine.XdnsCheckRefused()), 7.0)
        assertEquals("a", xdns.string("nodeId")); assertEquals("failed", xdns.string("status")); assertEquals(7.0, xdns.getDouble("timestamp"), 0.0)
        assertEquals("unsupported_ping_method", xdns.string("error"))
        assertTrue(xdns.optBoolean("uncheckable"))
        val ordinary = Repository.pingFailure("b", AppFailure("unsupported_ping_method"), 7.0)
        assertEquals("unsupported_ping_method", ordinary.string("error"))
        assertFalse(ordinary.has("uncheckable"))
        val named = Repository.pingFailure("c", AppFailure("per_app_target_missing", apps = listOf("com.example")), 7.0)
        assertEquals(listOf("com.example"), named.strings("apps"))
        assertFalse(named.has("uncheckable"))
        assertEquals("operation_failed", Repository.pingFailure("d", IllegalStateException(), 7.0).string("error"))
        assertFalse(Repository.pingFailure("d", IllegalStateException(), 7.0).has("apps"))
    }

    // Home republishes when whether the selected server can be checked changes. The DNS tunnel labels are read with the
    // catalog they describe, whose edits the signature counts.
    @Test fun publishFollowsTheSessionsXdnsFacts() {
        fun signature(edits: Long, uncheckable: Boolean) =
            Repository.publishSignature(false, edits, null, "disabled", false, "connected", null, null, uncheckable = uncheckable)
        val ordinary = signature(1L, false)
        assertEquals(ordinary, Repository.publishSignature(false, 1L, null, "disabled", false, "connected", null, null))
        assertNotEquals(ordinary, signature(1L, true))
        assertNotEquals(signature(1L, true), signature(2L, true))
    }

    // A refresh kept a core whose checks had warned of no traffic or cut-off transfers and selected a server no check through
    // it can verify; a transfer check that began before then ended late and stalled again. Home, the notification, the widget
    // and the tile read the traffic state, which says nothing for that selection, and the state does not change for the late
    // stall. The checks' own evidence stays, so the monitor's pace and recovery go on as before, and a checkable session
    // still warns.
    @Test fun anUncheckableSelectionShowsNoWarningOfTheCoreItReplaced() {
        val warned = AppState(catalog = JSONObject(), connection = "connected", liveness = "noTraffic", noTrafficSince = 1_000L, stalled = true)
        assertEquals("noTraffic", warned.trafficState)
        assertEquals("stalled", warned.copy(liveness = "ok").trafficState)
        val replaced = warned.copy(uncheckable = true)
        assertNull("existing no traffic", replaced.trafficState)
        assertNull("existing stall", replaced.copy(liveness = "ok").trafficState)
        assertEquals("noTraffic", replaced.liveness); assertEquals(1_000L, replaced.noTrafficSince); assertTrue(replaced.stalled)
        fun signature(state: AppState) = Repository.publishSignature(false, 1L, null, "healthy", false, state.connection, state.trafficState, null, uncheckable = state.uncheckable)
        val quiet = AppState(catalog = JSONObject(), connection = "connected", liveness = "ok", uncheckable = true)
        val late = quiet.copy(stalled = true)
        assertNull("late stall", late.trafficState)
        assertEquals(signature(quiet), signature(late))
        assertEquals("stalled", late.copy(uncheckable = false).trafficState)
    }

    // A provider's reserve group (docs/PROVIDERS.md): its Connect waits out a lookup that failed for every member as boot
    // does; its core owns the retries, and the state says when it has no server that answers.
    @Test fun aProviderGroupStartWaitsForItsNamesAndShowsTheCoresVerdict() {
        assertTrue("Connect of a group", Repository.startWaits(untilOnline = false, providerGroup = true, recovery = false, retryable = true))
        assertTrue("Boot, as before", Repository.startWaits(untilOnline = true, providerGroup = false, recovery = false, retryable = true))
        assertFalse("Connect of any other server, as before", Repository.startWaits(untilOnline = false, providerGroup = false, recovery = false, retryable = true))
        assertFalse("A failure that comes again", Repository.startWaits(untilOnline = false, providerGroup = true, recovery = false, retryable = false))
        assertFalse("Recovery retries instead", Repository.startWaits(untilOnline = false, providerGroup = true, recovery = true, retryable = true))
        assertEquals("failed", Repository.coreConnection("connected", selects = false))
        assertEquals("connected", Repository.coreConnection("failed", selects = true))
        assertNull(Repository.coreConnection("connected", selects = true))
        assertNull(Repository.coreConnection("failed", selects = false))
        assertNull("Only the core's own states", Repository.coreConnection("connecting", selects = false))
    }

    @Test fun anExhaustedLiveGroupCanStillBeStoppedWithoutMaskingFailure() {
        val failed = AppState(catalog = JSONObject(), connection = "failed")
        val retrying = failed.copy(retryingGroup = true)
        assertEquals("failed", retrying.connection)
        assertEquals(ACTION_DISCONNECT, resolveControlAction(ACTION_TOGGLE, retrying.controlConnection))
        assertEquals(
            ViewLinkAction.DISCONNECT,
            classifyViewLink("elarni://toggle", retrying.controlConnection) {
                obj("schemaVersion" to 1, "kind" to "action", "action" to "toggle")
            },
        )
        assertFalse(resetConnectionAllowed(retrying.controlConnection, busy = false))
        assertEquals(ACTION_CONNECT, resolveControlAction(ACTION_TOGGLE, failed.controlConnection))
        assertTrue(resetConnectionAllowed(failed.controlConnection, busy = false))
    }

    // The group's liveness asks the app's built-in pages: a page the user saved with recovery off is not one of them.
    @Test fun aProviderGroupChecksOnlyTheBuiltInPages() {
        val own = obj("id" to "own", "url" to "https://own.example/")
        fun catalog(selected: String) = Catalog(obj("selectedNodeId" to selected,
            "automation" to obj("enabled" to false, "targets" to JSONArray(listOf(own))),
            "subscriptions" to JSONArray(listOf(obj("id" to "s", "nodes" to JSONArray(listOf("a", "b", "d").map { obj("id" to it, "format" to "xrayProfile") }),
                "reserve" to obj("primary" to JSONArray(listOf("a", "b")), "reserve" to JSONArray(listOf("d"))))))))
        val builtIn = Automation.livenessTargets.let { all -> (0 until all.length()).map { all.getJSONObject(it).string("url") } }
        assertEquals(builtIn, Repository.livenessTargets(catalog("a")).map { it.string("url") })
        assertEquals("A server picked by hand keeps the saved page", listOf("https://own.example/"), Repository.livenessTargets(catalog("b")).map { it.string("url") })
    }

    // A move of the group's core forgets what was checked through it: the server it left and the one it uses now.
    @Test fun aMoveOfTheGroupsCoreForgetsTheChecksThroughIt() {
        val results = mapOf("a" to obj("protocol" to "proxy"), "b" to obj("protocol" to "proxy"), "c" to obj("protocol" to "proxy"),
            "e" to obj("protocol" to "activeProxy"))
        assertEquals(setOf("c"), Repository.forgetServers(results, setOf("a", "b")).keys)
        assertEquals("Without a group, only the running core's own checks", setOf("a", "b", "c"), Repository.forgetServers(results, emptySet()).keys)
    }

    @Test fun refreshPolicyLossesPreserveLiveTunnelAndF7RefusalsWriteZeroFailureRecords() {
        // Live VPN tunnel stays intact when a refresh introduces policy losses, without even probing compileBlocked.
        assertTrue(Repository.keepsTunnelOnRefresh(wasRunning = true, refresh = true, hasSelection = false, policyLosses = true) {
            error("policyLosses must preserve live tunnel immediately")
        })
        assertFalse(Repository.keepsTunnelOnRefresh(wasRunning = true, refresh = false, hasSelection = true, policyLosses = true) { false })
        assertFalse(Repository.keepsTunnelOnRefresh(wasRunning = false, refresh = true, hasSelection = true, policyLosses = true) { false })

        // annotateRefresh reports policyLosses and policyRepair counts when a refresh introduces unavailable/pending targets.
        val healthyPolicy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "custom", "id" to "c1", "domains" to JSONArray(listOf("example.com")),
                "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "s1", "nodeId" to "n1"))),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))
        val degradedPolicy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "custom", "id" to "c1", "domains" to JSONArray(listOf("example.com")),
                "target" to obj("kind" to "unavailable", "reason" to "missing")),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))
        val before = Catalog(obj("version" to 2, "revision" to 1L, "profiles" to JSONArray(listOf(obj("id" to "r1", "policy" to healthyPolicy)))))
        val after = Catalog(obj("version" to 2, "revision" to 2L, "profiles" to JSONArray(listOf(obj("id" to "r1", "policy" to degradedPolicy)))))
        val annotated = Repository.annotateRefresh(obj("saved" to true), before, after)
        assertTrue(annotated.optBoolean("policyLosses"))
        assertEquals(1, annotated.getJSONObject("policyRepair").getInt("unavailableRules"))
        // Subsequent refresh with no NEW losses does not flag policyLosses again.
        assertFalse(Repository.annotateRefresh(obj("saved" to true), after, after).optBoolean("policyLosses"))

        // F7 refusals must NOT trigger recordingFailure writes; ordinary network failures still record retries.
        val f7Error = AppFailure(PolicyRouting.ERR_GROUP_IMPORT_DISABLED)
        assertFalse(Repository.shouldRecordRefreshFailure(f7Error, f7Error.code))
        assertFalse(Repository.shouldRecordRefreshFailure(AppFailure(PolicyRouting.ERR_STRATEGY_UNSUPPORTED), PolicyRouting.ERR_STRATEGY_UNSUPPORTED))
        assertFalse(Repository.shouldRecordRefreshFailure(AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED), PolicyRouting.ERR_RUNTIME_UNSUPPORTED))
        assertFalse(Repository.shouldRecordRefreshFailure(AppFailure("fetch_cancelled"), "fetch_cancelled"))
        assertTrue(Repository.shouldRecordRefreshFailure(AppFailure("fetch_failed"), "fetch_failed"))
    }

    @Test fun subsequentRefreshPreservesDivergedLiveTunnelUntilAllDependenciesAreHealthy() {
        fun policyWith(c1Kind: String, c2Kind: String) = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "custom", "id" to "c1", "domains" to JSONArray(listOf("a.example")),
                "target" to if (c1Kind == "server") obj("kind" to "server", "server" to obj("subscriptionId" to "s1", "nodeId" to "n1"))
                else obj("kind" to "unavailable", "reason" to "missing")),
            obj("kind" to "custom", "id" to "c2", "domains" to JSONArray(listOf("b.example")),
                "target" to if (c2Kind == "server") obj("kind" to "server", "server" to obj("subscriptionId" to "s1", "nodeId" to "n2"))
                else obj("kind" to "unavailable", "reason" to "missing")),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))
        fun catOf(rev: Long, c1: String, c2: String, selected: String? = "n1") = Catalog(obj(
            "version" to 2, "revision" to rev,
            "profiles" to JSONArray(listOf(obj("id" to "r1", "policy" to policyWith(c1, c2)))),
        ).apply { if (selected != null) put("selectedNodeId", selected) })

        val healthy = catOf(1L, "server", "server")
        val lostA = catOf(2L, "unavailable", "server")
        val lostAAgain = catOf(3L, "unavailable", "server")
        val swappedLostB = catOf(4L, "server", "unavailable")
        val lostANoSelection = catOf(5L, "unavailable", "server", selected = null)
        val recovered = catOf(6L, "server", "server")

        // Refresh 1: loses target A -> preserves live tunnel (usingPreviousConfig becomes true).
        assertTrue(PolicyRouting.shouldPreserveLiveTunnelOnRefresh(true, true, alreadyUsingPreviousConfig = false, healthy, lostA) { false })

        // Refresh 2a: target A STILL lost (1 -> 1, zero count delta!) -> MUST stay preserved!
        assertTrue("Subsequent refresh with unchanged missing target must keep live tunnel intact",
            PolicyRouting.shouldPreserveLiveTunnelOnRefresh(true, true, alreadyUsingPreviousConfig = true, lostA, lostAAgain) { false })
        assertTrue(Repository.keepsTunnelOnRefresh(true, true, hasSelection = true, policyLosses = false,
            alreadyUsingPreviousConfig = true, unresolvedPolicy = true) { false })

        // Refresh 2b: recovers target A while losing target B (1 -> 1 swapped!) -> detected BOTH as new loss AND via state!
        assertTrue("Swapping lost target A for lost target B must be detected as a new loss",
            PolicyRouting.hasNewPolicyLosses(lostA, swappedLostB))
        assertTrue(PolicyRouting.shouldPreserveLiveTunnelOnRefresh(true, true, alreadyUsingPreviousConfig = false, lostA, swappedLostB) { false })
        assertTrue(PolicyRouting.shouldPreserveLiveTunnelOnRefresh(true, true, alreadyUsingPreviousConfig = true, lostA, swappedLostB) { false })

        // Refresh 2c: selection becomes empty while already diverged -> MUST NOT tear down live tunnel!
        assertTrue("Empty selection while already preserved must not tear down live tunnel",
            PolicyRouting.shouldPreserveLiveTunnelOnRefresh(true, true, alreadyUsingPreviousConfig = true, lostA, lostANoSelection) { false })
        assertTrue(Repository.keepsTunnelOnRefresh(true, true, hasSelection = false, policyLosses = false,
            alreadyUsingPreviousConfig = true, unresolvedPolicy = false) { false })

        // Refresh 3: selection non-empty, all targets healthy, compile unblocked -> cleanly exits preservation!
        assertFalse("Healthy refresh exits preservation so tunnel can reconcile",
            PolicyRouting.shouldPreserveLiveTunnelOnRefresh(true, true, alreadyUsingPreviousConfig = true, lostA, recovered) { false })
        // Still preserved if per-app compilation remains blocked even after policy recovers.
        assertTrue(PolicyRouting.shouldPreserveLiveTunnelOnRefresh(true, true, alreadyUsingPreviousConfig = true, lostA, recovered) { true })

        // Recording a subsequent failed refresh MUST apply with refresh = true so an already-preserved
        // live tunnel with empty selection never bypasses preservation and reaches engine.stop()!
        val divergedNoSelection = Catalog(lostANoSelection.data.copy().put("subscriptions",
            JSONArray(listOf(obj("id" to "sub-1", "name" to "S1", "url" to "https://s1.example/sub", "nodes" to JSONArray())))))
        var recordedRefreshFlag: Boolean? = null
        var preservedOnFailedRefresh: Boolean? = null
        Repository.recordRefreshFailureToCatalog(
            catalog = divergedNoSelection,
            id = "sub-1",
            code = "fetch_failed",
            manual = false,
            added = null,
            markExistingFailed = { it.source("sub-1").put("status", "failed").put("refreshError", "fetch_failed") },
            applyCatalog = { failed, refresh ->
                recordedRefreshFlag = refresh
                preservedOnFailedRefresh = PolicyRouting.shouldPreserveLiveTunnelOnRefresh(
                    wasRunning = true, refresh = refresh, alreadyUsingPreviousConfig = true,
                    before = divergedNoSelection, candidate = failed) { false }
            },
        )
        assertEquals(true, recordedRefreshFlag)
        assertEquals(true, preservedOnFailedRefresh)

        // Same invariant when recording a failed new-import while an existing live tunnel is preserved.
        var addedRefreshFlag: Boolean? = null
        val keptAdded = Repository.recordRefreshFailureToCatalog(
            catalog = divergedNoSelection,
            id = "sub-new",
            code = "fetch_failed",
            manual = true,
            added = obj("id" to "sub-new", "name" to "New", "url" to "https://new.example/sub", "nodes" to JSONArray()),
            markAddedFailed = { true },
            applyCatalog = { _, refresh -> addedRefreshFlag = refresh },
        )
        assertTrue(keptAdded)
        assertEquals(true, addedRefreshFlag)
    }

    @Test fun productionRepositorySiblingStagingHandlesFull7MiBCatalogCrashRecoveryAndRollback() {
        val capBytes = 12 * 1024 * 1024 // EncryptedStore.MAX_BYTES
        var committedBytes: ByteArray? = null
        var pendingBytes: ByteArray? = null
        fun enforceCap(data: JSONObject): ByteArray {
            val raw = data.toString().toByteArray(Charsets.UTF_8)
            if (raw.size > capBytes) throw AppFailure("input_too_large")
            return raw
        }
        val saveCommitted: (JSONObject) -> Unit = { committedBytes = enforceCap(it) }
        val savePending: (JSONObject) -> Unit = { pendingBytes = enforceCap(it) }
        val loadCommitted: () -> JSONObject? = { committedBytes?.let { JSONObject(String(it, Charsets.UTF_8)) } }
        val hasPending: () -> Boolean = { pendingBytes != null }
        val clearPending: () -> Unit = { pendingBytes = null }

        // Build 7 MiB committed catalog + 7 MiB candidate catalog (combined ~14 MiB > 12 MiB cap!).
        val payload7MiB = "x".repeat(7 * 1024 * 1024)
        val committedCat = Catalog(obj("version" to 2, "revision" to 10L, "installationID" to "a".repeat(64),
            "subscriptions" to JSONArray(), "profiles" to JSONArray(), "assignments" to JSONObject(),
            "largeMarker" to payload7MiB))
        val candidateCat = Catalog(obj("version" to 2, "revision" to 11L, "installationID" to "a".repeat(64),
            "subscriptions" to JSONArray(), "profiles" to JSONArray(), "assignments" to JSONObject(),
            "largeMarker" to payload7MiB.replaceFirst('x', 'y')))

        // Persist initial 7 MiB committed catalog.
        Repository.persistCatalog(saveCommitted, savePending, clearPending, committedCat)
        assertNotNull(committedBytes)
        assertNull(pendingBytes)
        val committedSize = committedBytes!!.size
        assertTrue(committedSize in (7 * 1024 * 1024)..capBytes)

        // Stage 7 MiB candidate into sibling pending file — succeeds under 12 MiB cap & leaves committed untouched!
        Repository.persistCatalog(saveCommitted, savePending, clearPending, committedCat, candidateCat,
            kind = PolicyRouting.TransactionKind.MANUAL_REFRESH, liveTunnel = true, sourceId = "sub-1")
        assertNotNull(pendingBytes)
        val pendingSize = pendingBytes!!.size
        assertTrue("Sibling pending fits under 12 MiB cap", pendingSize in (7 * 1024 * 1024)..capBytes)
        assertTrue("Combined single-file envelope would have exceeded 12 MiB cap",
            committedSize + pendingSize > capBytes)
        assertEquals(10L, loadCommitted()!!.getJSONObject("committed").getLong("revision"))

        // Crash recovery via production Repository.openCatalogFromStore recovers committed rev 10 & clears sibling pending!
        val (recovered, hadInlinePending) = Repository.openCatalogFromStore(loadCommitted, hasPending, clearPending)!!
        assertEquals(10L, recovered.revision)
        assertFalse(hadInlinePending)
        assertFalse("Crash recovery clears stale sibling pending file", hasPending())

        // Rollback on runtime failure via production Repository.commitStagedTransaction clears pending & rolls back runtime!
        var rolledBack = false
        assertEquals("start_failed", assertThrows(AppFailure::class.java) {
            Repository.commitStagedTransaction(
                stageJournal = true, runtimeChanged = true,
                stage = { Repository.persistCatalog(saveCommitted, savePending, clearPending, committedCat, candidateCat) },
                applyRuntime = { throw AppFailure("start_failed") },
                commit = { error("must not commit after runtime failure") },
                rollbackRuntime = { rolledBack = true },
                clearPending = clearPending,
            )
        }.code)
        assertTrue(rolledBack)
        assertFalse("Rollback clears sibling pending file", hasPending())
        assertEquals(10L, loadCommitted()!!.getJSONObject("committed").getLong("revision"))

        // Successful production commit atomically updates committed to rev 11 & clears sibling pending!
        Repository.commitStagedTransaction(
            stageJournal = true, runtimeChanged = true,
            stage = { Repository.persistCatalog(saveCommitted, savePending, clearPending, committedCat, candidateCat) },
            applyRuntime = { assertTrue(hasPending()) },
            commit = { Repository.persistCatalog(saveCommitted, savePending, clearPending, candidateCat) },
            rollbackRuntime = { error("must not roll back on success") },
            clearPending = clearPending,
        )
        assertFalse(hasPending())
        assertEquals(11L, loadCommitted()!!.getJSONObject("committed").getLong("revision"))
    }

    @Test fun failedStateWhileProviderReserveCoreRetriesPreservesLivePolicyStateAndClearsOnTrueDisconnect() {
        val snap = obj("session" to "sess-1", "revision" to 7L, "groups" to JSONArray())
        val connected = AppState(
            catalog = JSONObject(),
            connection = "connected",
            liveness = "ok",
            noTrafficSince = 1234L,
            rate = TrafficRate(100L, 50L),
            stalled = true,
            activeNode = "reserve-1",
            usingPreviousConfig = true,
            isPolicySession = true,
            installedPolicyRevision = 7L,
            policyGroupsSnapshot = snap.copy(),
            policySnapshotError = "policy_invalid",
        )
        val labels = LinkedHashMap<Long, PolicyRevisionLabels>()
        labels[7L] = PolicyRevisionLabels(
            revision = 7L,
            groups = mapOf("g1" to "Media"),
            servers = emptyMap(),
            members = emptyMap(),
        )

        // Exhausted provider-reserve group still running -> connection becomes "failed", retryingGroup = true,
        // and live policy state + usingPreviousConfig + revisionLabels stay intact.
        val retryingLive = Repository.isSessionLive("failed", engineRunning = true, providerSelector = true)
        assertTrue("Provider-reserve core retrying in place keeps session live", retryingLive)
        if (!retryingLive) labels.clear()
        val retryingState = Repository.transitionConnectionState(
            current = connected,
            value = "failed",
            engineRunning = true,
            providerSelector = true,
            activeNode = "reserve-1",
            isPolicySession = true,
            policyGroupsSnapshot = snap,
        )
        assertEquals("failed", retryingState.connection)
        assertTrue(retryingState.retryingGroup)
        assertEquals("connecting", retryingState.controlConnection)
        assertTrue("revisionLabels must remain intact while retryingGroup is active", labels.containsKey(7L))
        assertTrue(retryingState.usingPreviousConfig)
        assertTrue(retryingState.isPolicySession)
        assertEquals(7L, retryingState.installedPolicyRevision)
        assertNotNull(retryingState.policyGroupsSnapshot)
        assertNotSame(snap, retryingState.policyGroupsSnapshot)
        assertEquals(7L, retryingState.policyGroupsSnapshot!!.getLong("revision"))
        assertEquals("policy_invalid", retryingState.policySnapshotError)
        assertEquals("reserve-1", retryingState.activeNode)
        // Transient traffic/liveness indicators reset when leaving connected.
        assertNull(retryingState.liveness)
        assertNull(retryingState.noTrafficSince)
        assertNull(retryingState.rate)
        assertFalse(retryingState.stalled)

        // Failed without providerSelector does NOT keep session live.
        assertFalse(Repository.isSessionLive("failed", engineRunning = true, providerSelector = false))

        // True disconnect (!engine.running) clears revisionLabels and every live policy field.
        val deadLive = Repository.isSessionLive("failed", engineRunning = false, providerSelector = true)
        assertFalse("Stopped engine must end live session", deadLive)
        if (!deadLive) labels.clear()
        val disconnectedState = Repository.transitionConnectionState(
            current = retryingState,
            value = "failed",
            engineRunning = false,
            providerSelector = true,
            activeNode = "reserve-1",
            isPolicySession = true,
            policyGroupsSnapshot = snap,
        )
        assertTrue("revisionLabels must clear on true disconnect", labels.isEmpty())
        assertFalse(disconnectedState.retryingGroup)
        assertFalse(disconnectedState.usingPreviousConfig)
        assertFalse(disconnectedState.isPolicySession)
        assertEquals(0L, disconnectedState.installedPolicyRevision)
        assertNull(disconnectedState.policyGroupsSnapshot)
        assertNull(disconnectedState.policySnapshotError)
        assertNull(disconnectedState.activeNode)
    }

    @Test fun restoreRequiresDisconnectWhileProviderReserveGroupIsRetrying() {
        val retrying = AppState(catalog = JSONObject(), connection = "failed", retryingGroup = true)
        assertEquals("failed", retrying.connection)
        assertEquals("connecting", retrying.controlConnection)

        // Non-preview restore during retryingGroup fails closed with disconnect_first.
        assertEquals("disconnect_first", assertThrows(AppFailure::class.java) {
            Repository.requireDisconnectedForRestore(preview = false, state = retrying, engineRunning = true)
        }.code)
        // Non-preview restore also fails closed whenever engine.running is true even if connection says failed.
        assertEquals("disconnect_first", assertThrows(AppFailure::class.java) {
            Repository.requireDisconnectedForRestore(preview = false, state = AppState(catalog = JSONObject(), connection = "failed"), engineRunning = true)
        }.code)
        // Preview remains allowed during retryingGroup.
        Repository.requireDisconnectedForRestore(preview = true, state = retrying, engineRunning = true)
        // Truly failed/disconnected state with stopped engine permits restore.
        Repository.requireDisconnectedForRestore(preview = false, state = AppState(catalog = JSONObject(), connection = "failed"), engineRunning = false)
        Repository.requireDisconnectedForRestore(preview = false, state = AppState(catalog = JSONObject(), connection = "disconnected"), engineRunning = false)
    }
}
