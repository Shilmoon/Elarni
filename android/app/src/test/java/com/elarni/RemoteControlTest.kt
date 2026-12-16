package com.elarni

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class RemoteControlTest {
    @Test fun onlyTheStoredKeyIsAuthorized() {
        val key = RemoteControl.newKey()
        assertTrue(RemoteControl.authorized(key, key))
        assertTrue("A copy, not the same object", RemoteControl.authorized(key, String(key.toCharArray())))
        assertFalse(RemoteControl.authorized(key, RemoteControl.newKey()))
        assertFalse("A prefix", RemoteControl.authorized(key, key.dropLast(1)))
        assertFalse("A longer key", RemoteControl.authorized(key, key + "A"))
        assertFalse("Case matters", RemoteControl.authorized("Ab-Cd_09", "ab-cd_09"))
        assertFalse("A missing extra", RemoteControl.authorized(key, null))
        assertFalse("An empty extra", RemoteControl.authorized(key, ""))
    }

    @Test fun noStoredKeyAdmitsNothing() {
        for (given in listOf(null, "", "anything")) assertFalse("$given", RemoteControl.authorized("", given))
    }

    @Test fun keysAreRandom128BitUrlSafeText() {
        val keys = List(64) { RemoteControl.newKey() }
        assertEquals("Each key is new", keys.size, keys.toSet().size)
        for (key in keys) {
            assertTrue(key, Regex("[A-Za-z0-9_-]{22}").matches(key))
            assertEquals(16, java.util.Base64.getUrlDecoder().decode(key).size)
        }
    }

    @Test fun openConnectRequiresInternalTokenAndFallsBackToConfirm() {
        val expected = RemoteControl.newKey()
        assertTrue(isInternalConnect(expected, ACTION_OPEN_CONNECT, expected))
        assertEquals(OpenConnectOutcome.CONNECT, openConnectOutcome(expected, ACTION_OPEN_CONNECT, expected))
        assertFalse("Missing token from external app or pre-upgrade widget", isInternalConnect(expected, ACTION_OPEN_CONNECT, null))
        assertEquals(OpenConnectOutcome.CONFIRM, openConnectOutcome(expected, ACTION_OPEN_CONNECT, null))
        assertFalse("Empty token", isInternalConnect(expected, ACTION_OPEN_CONNECT, ""))
        assertEquals(OpenConnectOutcome.CONFIRM, openConnectOutcome(expected, ACTION_OPEN_CONNECT, ""))
        assertFalse("Wrong token", isInternalConnect(expected, ACTION_OPEN_CONNECT, RemoteControl.newKey()))
        assertEquals(OpenConnectOutcome.CONFIRM, openConnectOutcome(expected, ACTION_OPEN_CONNECT, RemoteControl.newKey()))
        assertFalse("Wrong action", isInternalConnect(expected, "android.intent.action.VIEW", expected))
        assertEquals(OpenConnectOutcome.IGNORE, openConnectOutcome(expected, "android.intent.action.VIEW", expected))
        assertFalse("Empty expected token", isInternalConnect("", ACTION_OPEN_CONNECT, expected))
        assertEquals(OpenConnectOutcome.CONFIRM, openConnectOutcome("", ACTION_OPEN_CONNECT, expected))
    }

    @Test fun exportedViewLinksRequireExplicitClassification() {
        val fixtureFile = generateSequence(File(System.getProperty("user.dir") ?: ".").absoluteFile) { it.parentFile }
            .map { File(it, "native/elarni-domain/tests/fixtures/link_actions.json") }.first { it.isFile }
        val cases = JSONObject(fixtureFile.readText()).getJSONArray("cases")
        assertTrue("expected golden link action cases", cases.length() >= 40)
        val responses = mutableMapOf<String, JSONObject>()
        for (i in 0 until cases.length()) {
            val item = cases.getJSONObject(i)
            assertEquals("classifyLinkAction", item.getString("operation"))
            assertNull(responses.put(item.getJSONObject("payload").getString("link"), item.getJSONObject("response")))
        }
        val classify: (String) -> JSONObject = { responses.getValue(it) }
        val seenActions = mutableSetOf<String>()
        var nonCommands = 0
        for (i in 0 until cases.length()) {
            val item = cases.getJSONObject(i)
            val name = item.getString("name")
            val link = item.getJSONObject("payload").getString("link")
            val response = item.getJSONObject("response")
            when (response.getString("kind")) {
                "action" -> when (val action = response.getString("action")) {
                    "connect" -> { seenActions.add(action); assertEquals(name, ViewLinkAction.CONNECT, classifyViewLink(link, "disconnected", classify)) }
                    "disconnect" -> { seenActions.add(action); assertEquals(name, ViewLinkAction.DISCONNECT, classifyViewLink(link, "connected", classify)) }
                    "toggle" -> {
                        seenActions.add(action)
                        for (s in listOf("disconnected", "failed")) assertEquals("$name ($s)", ViewLinkAction.CONNECT, classifyViewLink(link, s, classify))
                        for (s in listOf("connected", "connecting", "paused")) assertEquals("$name ($s)", ViewLinkAction.DISCONNECT, classifyViewLink(link, s, classify))
                    }
                    "status" -> { seenActions.add(action); assertEquals(name, ViewLinkAction.STATUS, classifyViewLink(link, "disconnected", classify)) }
                    else -> fail("unexpected fixture action $action for $name")
                }
                "nonCommand" -> { nonCommands++; assertEquals(name, ViewLinkAction.IMPORT, classifyViewLink(link, "disconnected", classify)) }
                else -> fail("unexpected fixture kind for $name")
            }
        }
        assertEquals(setOf("connect", "disconnect", "toggle", "status"), seenActions)
        assertTrue(nonCommands >= 15)
        for (bad in listOf(
            JSONObject(), obj("schemaVersion" to 2, "kind" to "action", "action" to "connect"),
            obj("schemaVersion" to "1", "kind" to "action", "action" to "connect"),
            obj("schemaVersion" to 1.0, "kind" to "action", "action" to "connect"),
            obj("schemaVersion" to true, "kind" to "action", "action" to "connect"),
            obj("schemaVersion" to 1, "kind" to "other", "action" to null),
            obj("schemaVersion" to 1, "kind" to "action", "action" to null),
            obj("schemaVersion" to 1, "kind" to "action", "action" to "open"),
            obj("schemaVersion" to 1, "kind" to "action", "action" to "unknown"),
            obj("schemaVersion" to 1, "kind" to "nonCommand", "action" to "connect"),
        )) {
            assertEquals("invalid_input", runCatching { decodeLinkAction(bad) }.exceptionOrNull()?.let { (it as? AppFailure)?.code })
            assertEquals(ViewLinkAction.IMPORT, classifyViewLink("elarni://connect", "disconnected") { bad })
        }
        assertEquals(ViewLinkAction.IMPORT, classifyViewLink("elarni://connect", "disconnected") { throw AppFailure("invalid_input") })
    }

    @Test fun connectPreflightValidatesStorageAndSelectionBeforeVpnPrepare() {
        val empty = Catalog(JSONObject().put("subscriptions", JSONArray()))
        assertEquals("storage_locked", connectPreflightError("storage_locked", empty))
        assertEquals("no_selection", connectPreflightError(null, empty))

        val missingSelected = Catalog(JSONObject()
            .put("selectedNodeId", "missing")
            .put("subscriptions", JSONArray()))
        assertEquals("no_selection", connectPreflightError(null, missingSelected))

        val unsupported = Catalog(JSONObject()
            .put("selectedNodeId", "n1")
            .put("subscriptions", JSONArray().put(JSONObject().put("id", "s1").put("nodes", JSONArray()
                .put(JSONObject().put("id", "n1").put("format", "unsupported"))))))
        assertEquals("unsupported_profile", connectPreflightError(null, unsupported))

        val valid = Catalog(JSONObject()
            .put("selectedNodeId", "n1")
            .put("subscriptions", JSONArray().put(JSONObject().put("id", "s1").put("nodes", JSONArray()
                .put(JSONObject().put("id", "n1").put("format", "xrayProfile"))))))
        assertNull(connectPreflightError(null, valid))
    }

    @Test fun notificationDisconnectActionOmittedOnApi30AndServiceRefusesDisconnectWhileLocked() {
        assertFalse("API 30 lacks setAuthenticationRequired and must omit direct Disconnect action",
            ElarniVpnService.allowNotificationDisconnectAction(30))
        assertTrue("API 31+ uses setAuthenticationRequired(true)",
            ElarniVpnService.allowNotificationDisconnectAction(31))
        assertTrue(ElarniVpnService.allowNotificationDisconnectAction(35))
        assertFalse("Locked secure keyguard must refuse direct DISCONNECT intent",
            ElarniVpnService.allowServiceDisconnect(deviceLocked = true))
        assertTrue("Unlocked device permits DISCONNECT intent",
            ElarniVpnService.allowServiceDisconnect(deviceLocked = false))
    }

    @Test fun tileLabelRedactsServerNameWhenLocked() {
        assertEquals("Elarni", ElarniTileService.tileLabel(running = true, locked = true, server = "DE Berlin"))
        assertEquals("DE Berlin", ElarniTileService.tileLabel(running = true, locked = false, server = "DE Berlin"))
        assertEquals("Elarni", ElarniTileService.tileLabel(running = false, locked = false, server = "DE Berlin"))
        assertEquals("Elarni", ElarniTileService.tileLabel(running = true, locked = false, server = null))
    }

    @Test fun tileDisplayFlowRedactsLabelWhenDeviceLocksWithUnchangedConnectionAndServer() = runBlocking {
        val inputs = MutableStateFlow(ElarniTileService.TileInput("connected", null, "DE Berlin"))
        val locked = MutableStateFlow(false)
        val observed = CopyOnWriteArrayList<String>()
        val unlockedReady = CountDownLatch(1)
        val lockedRedacted = CountDownLatch(1)
        val unlockedAgain = CountDownLatch(1)
        val collector = launch(Dispatchers.Default) {
            ElarniTileService.tileDisplayFlow(inputs, locked).collect { display ->
                observed.add(display.label)
                when (observed.size) {
                    1 -> unlockedReady.countDown()
                    2 -> lockedRedacted.countDown()
                    3 -> unlockedAgain.countDown()
                }
            }
        }
        try {
            assertTrue(unlockedReady.await(2, TimeUnit.SECONDS))
            assertEquals(listOf("DE Berlin"), observed)
            // Lock the device without changing connection, liveness, or selected server.
            locked.value = true
            assertTrue("Tile must redact server name immediately upon lock", lockedRedacted.await(2, TimeUnit.SECONDS))
            assertEquals(listOf("DE Berlin", "Elarni"), observed)
            // Unlocking restores the server name.
            locked.value = false
            assertTrue(unlockedAgain.await(2, TimeUnit.SECONDS))
            assertEquals(listOf("DE Berlin", "Elarni", "DE Berlin"), observed)
        } finally {
            collector.cancel()
        }
    }

    @Test fun resolveControlActionTurnsToggleIntoIdempotentTarget() {
        assertEquals(ACTION_DISCONNECT, resolveControlAction(ACTION_TOGGLE, "connected"))
        assertEquals(ACTION_DISCONNECT, resolveControlAction(ACTION_TOGGLE, "connecting"))
        assertEquals(ACTION_CONNECT, resolveControlAction(ACTION_TOGGLE, "disconnected"))
        assertEquals(ACTION_CONNECT, resolveControlAction(ACTION_CONNECT, "connected"))
        assertEquals(ACTION_DISCONNECT, resolveControlAction(ACTION_DISCONNECT, "disconnected"))
    }

    @Test fun connectsWithoutAppAllowsLocalProxyWithoutVpnConsent() {
        assertTrue(connectsWithoutApp(selected = "node-1", xrayTunEnabled = false, vpnConsented = false))
        assertFalse(connectsWithoutApp(selected = "node-1", xrayTunEnabled = true, vpnConsented = false))
        assertTrue(connectsWithoutApp(selected = "node-1", xrayTunEnabled = true, vpnConsented = true))
        assertFalse(connectsWithoutApp(selected = "", xrayTunEnabled = false, vpnConsented = true))
    }

    @Test fun externalSendRequiresConfirmationWhileInAppReadsStayDirect() {
        assertEquals(MainActivity.ImportDestination.CONFIRM, MainActivity.importDestination("import", confirm = true))
        assertEquals(MainActivity.ImportDestination.CONFIRM, MainActivity.importDestination("qr", confirm = true))
        assertEquals(MainActivity.ImportDestination.DIRECT, MainActivity.importDestination("import", confirm = false))
        assertEquals(MainActivity.ImportDestination.DIRECT, MainActivity.importDestination("qr", confirm = false))
        assertEquals(MainActivity.ImportDestination.RESTORE, MainActivity.importDestination("restore", confirm = false))
        assertEquals(MainActivity.ImportDestination.PER_APP, MainActivity.importDestination("perApp", confirm = false))
    }

    @Test fun postImportTabStaysHomeOnDuplicateServerAndJumpsToRoutingOnlyOnRoutingChange() {
        fun catalogWith(
            nodeIds: List<String> = listOf("n1"),
            routes: List<JSONObject> = listOf(obj("id" to "r1", "name" to "Rules", "enabled" to true, "edited" to false, "profile" to obj("Name" to "Rules", "GlobalProxy" to "true"))),
            assignments: JSONObject = obj("s1" to "r1"),
        ): Catalog = Catalog(obj(
            "subscriptions" to JSONArray(listOf(obj(
                "id" to "s1",
                "name" to "Local profiles",
                "nodes" to JSONArray(nodeIds.map { id -> obj("id" to id, "configurationRevision" to "rev-$id") }),
            ))),
            "profiles" to JSONArray(routes),
            "assignments" to assignments,
        ))

        val base = catalogWith()
        val beforeSources = MainActivity.sourcesSnapshot(base)
        val beforeRouting = MainActivity.routingSnapshot(base)

        // Re-importing a duplicate local server leaves both sources and routing unchanged -> stays on Home.
        val duplicateServer = catalogWith()
        assertEquals("home", MainActivity.postImportTab(beforeSources, MainActivity.sourcesSnapshot(duplicateServer), beforeRouting, MainActivity.routingSnapshot(duplicateServer)))

        // Importing a new server changes sources -> goes to Home.
        val addedServer = catalogWith(nodeIds = listOf("n1", "n2"))
        assertEquals("home", MainActivity.postImportTab(beforeSources, MainActivity.sourcesSnapshot(addedServer), beforeRouting, MainActivity.routingSnapshot(addedServer)))

        // Importing a subscription with a bundled routing profile changes both -> goes to Home.
        val subWithRouting = catalogWith(
            nodeIds = listOf("n1", "n2"),
            routes = listOf(
                obj("id" to "r1", "name" to "Rules", "enabled" to true, "edited" to false, "profile" to obj("Name" to "Rules", "GlobalProxy" to "true")),
                obj("id" to "r2", "name" to "Provider", "enabled" to true, "edited" to false, "profile" to obj("Name" to "Provider", "GlobalProxy" to "true")),
            ),
        )
        assertEquals("home", MainActivity.postImportTab(beforeSources, MainActivity.sourcesSnapshot(subWithRouting), beforeRouting, MainActivity.routingSnapshot(subWithRouting)))

        // Importing a new standalone routing profile changes only routing -> goes to Routing.
        val addedRouting = catalogWith(
            routes = listOf(
                obj("id" to "r1", "name" to "Rules", "enabled" to true, "edited" to false, "profile" to obj("Name" to "Rules", "GlobalProxy" to "true")),
                obj("id" to "r2", "name" to "Work", "enabled" to true, "edited" to false, "profile" to obj("Name" to "Work", "GlobalProxy" to "false")),
            ),
        )
        assertEquals("routing", MainActivity.postImportTab(beforeSources, MainActivity.sourcesSnapshot(addedRouting), beforeRouting, MainActivity.routingSnapshot(addedRouting)))

        // Updating an existing routing profile's rules changes only routing -> goes to Routing.
        val updatedRouting = catalogWith(
            routes = listOf(obj("id" to "r1", "name" to "Rules", "enabled" to true, "edited" to false, "profile" to obj("Name" to "Rules", "GlobalProxy" to "false"))),
        )
        assertEquals("routing", MainActivity.postImportTab(beforeSources, MainActivity.sourcesSnapshot(updatedRouting), beforeRouting, MainActivity.routingSnapshot(updatedRouting)))

        // Importing elarni://routing/off changes only assignments -> goes to Routing.
        val routingOff = catalogWith(assignments = JSONObject())
        assertEquals("routing", MainActivity.postImportTab(beforeSources, MainActivity.sourcesSnapshot(routingOff), beforeRouting, MainActivity.routingSnapshot(routingOff)))
    }

    @Test fun broadcastDispatchHandsOffDurablyBeforeFinishingWhenContended() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val mutex = Mutex()
        val fastHandoffs = AtomicInteger(0)
        val finishedFast = CountDownLatch(1)
        val fastRan = AtomicBoolean(false)
        val fastJob = dispatchBounded(scope, maxWaitMs = 5_000L, finish = { finishedFast.countDown() }, handoff = { fastHandoffs.incrementAndGet(); true }) {
            fastRan.set(true)
        }
        assertTrue("Fast work must finish PendingResult promptly", finishedFast.await(2, TimeUnit.SECONDS))
        fastJob.join()
        assertTrue(fastRan.get())
        assertEquals("Fast work must not schedule unnecessary durable handoff", 0, fastHandoffs.get())

        // Contended work with durable handoff: handoff executes BEFORE finish(), and inline job is cancelled.
        val events = CopyOnWriteArrayList<String>()
        val finishedHandedOff = CountDownLatch(1)
        val inlineCompleted = AtomicBoolean(false)
        mutex.lock()
        val handedOffJob = dispatchBounded(
            scope,
            maxWaitMs = 150L,
            finish = { events.add("finish"); finishedHandedOff.countDown() },
            handoff = { events.add("handoff"); true }
        ) {
            mutex.withLock { inlineCompleted.set(true) }
        }
        assertTrue("Contended work must finish PendingResult within maxWaitMs", finishedHandedOff.await(2, TimeUnit.SECONDS))
        assertEquals(listOf("handoff", "finish"), events)
        handedOffJob.join()
        assertTrue("Inline attempt must be cancelled once durable handoff succeeded", handedOffJob.isCancelled)
        mutex.unlock()
        assertFalse("Cancelled inline attempt must not duplicate durable work", inlineCompleted.get())

        // Fallback when durable handoff fails: finish() still runs (no ANR) and inline work completes.
        val finishedFallback = CountDownLatch(1)
        val workCompleted = CompletableDeferred<Boolean>()
        mutex.lock()
        val fallbackJob = dispatchBounded(
            scope,
            maxWaitMs = 150L,
            finish = { finishedFallback.countDown() },
            handoff = { false }
        ) {
            mutex.withLock { workCompleted.complete(true) }
        }
        assertTrue("Fallback must still finish PendingResult within maxWaitMs", finishedFallback.await(2, TimeUnit.SECONDS))
        assertFalse("Work must still be waiting on mutex after PendingResult finishes", workCompleted.isCompleted)
        mutex.unlock()
        assertTrue("Work must still complete when durable handoff failed", workCompleted.await())
        fallbackJob.join()
    }

    @Test fun broadcastDispatchHoldsPendingResultAcrossSlowColdStartPrepare() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val prepareRelease = CompletableDeferred<Boolean>()
        val finished = CountDownLatch(1)
        val handoffs = AtomicInteger(0)
        val workRan = AtomicBoolean(false)

        // Cold-start prepare takes longer than maxWaitMs: PendingResult must stay open until prepare resolves.
        val job = dispatchBounded(
            scope,
            maxWaitMs = 80L,
            finish = { finished.countDown() },
            handoff = { handoffs.incrementAndGet(); true },
            prepare = { prepareRelease.await() }
        ) {
            workRan.set(true)
        }
        assertFalse("PendingResult must NOT finish while slow cold-start authorization is pending", finished.await(200, TimeUnit.MILLISECONDS))
        assertEquals(0, handoffs.get())
        prepareRelease.complete(true)
        assertTrue("PendingResult must finish once authorized work completes", finished.await(2, TimeUnit.SECONDS))
        job.join()
        assertTrue(workRan.get())
        assertEquals(0, handoffs.get())

        // Unauthorized prepare returns false: neither work nor handoff runs, and PendingResult finishes immediately.
        val deniedFinished = CountDownLatch(1)
        val deniedWork = AtomicBoolean(false)
        val deniedHandoffs = AtomicInteger(0)
        val deniedJob = dispatchBounded(
            scope,
            maxWaitMs = 80L,
            finish = { deniedFinished.countDown() },
            handoff = { deniedHandoffs.incrementAndGet(); true },
            prepare = { false }
        ) {
            deniedWork.set(true)
        }
        assertTrue(deniedFinished.await(2, TimeUnit.SECONDS))
        deniedJob.join()
        assertFalse(deniedWork.get())
        assertEquals(0, deniedHandoffs.get())

        // After a slow prepare resolves true, mutex contention in work() hands off cleanly.
        val mutex = Mutex()
        mutex.lock()
        val slowPrepare2 = CompletableDeferred<Boolean>()
        val contendedFinished = CountDownLatch(1)
        val contendedHandoffs = AtomicInteger(0)
        val contendedWork = AtomicBoolean(false)
        val contendedJob = dispatchBounded(
            scope,
            maxWaitMs = 80L,
            finish = { contendedFinished.countDown() },
            handoff = { contendedHandoffs.incrementAndGet(); true },
            prepare = { slowPrepare2.await() }
        ) {
            mutex.withLock { contendedWork.set(true) }
        }
        assertFalse(contendedFinished.await(150, TimeUnit.MILLISECONDS))
        slowPrepare2.complete(true)
        assertTrue(contendedFinished.await(2, TimeUnit.SECONDS))
        contendedJob.join()
        mutex.unlock()
        assertEquals(1, contendedHandoffs.get())
        assertTrue(contendedJob.isCancelled)
        assertFalse(contendedWork.get())
    }

    @Test fun connectHandoffPreservesBroadcastExemptionInLocalProxyMode() {
        assertEquals(
            "Local Proxy connect must start ElarniVpnService directly while broadcast exemption is active",
            ConnectHandoffMode.FOREGROUND_SERVICE,
            connectHandoffMode(ACTION_CONNECT, xrayTunEnabled = false, hasSelection = true, serviceRunning = false)
        )
        assertEquals(
            "System VPN connect can hand off to JobScheduler via VpnService exemption",
            ConnectHandoffMode.JOB_SCHEDULER,
            connectHandoffMode(ACTION_CONNECT, xrayTunEnabled = true, hasSelection = true, serviceRunning = false)
        )
        assertEquals(
            "Disconnect never starts a foreground service and always uses JobScheduler",
            ConnectHandoffMode.JOB_SCHEDULER,
            connectHandoffMode(ACTION_DISCONNECT, xrayTunEnabled = false, hasSelection = true, serviceRunning = false)
        )
        assertEquals(
            "Already-running foreground service can hand off to JobScheduler",
            ConnectHandoffMode.JOB_SCHEDULER,
            connectHandoffMode(ACTION_CONNECT, xrayTunEnabled = false, hasSelection = true, serviceRunning = true)
        )
        assertEquals(
            "Missing server selection never starts a foreground service",
            ConnectHandoffMode.JOB_SCHEDULER,
            connectHandoffMode(ACTION_CONNECT, xrayTunEnabled = false, hasSelection = false, serviceRunning = false)
        )
    }

    @Test fun deferredWidgetToggleNotifiesActionAndRefreshesWhenAppNeeded() = runBlocking {
        val reasons = mutableListOf<String>()
        var refreshes = 0
        assertFalse(
            handleDeferredWidgetToggle(
                target = ACTION_CONNECT,
                control = { false },
                selected = { "" },
                notifyNeedsApp = { reasons.add(it) },
                refreshWidget = { refreshes++ }
            )
        )
        assertEquals(listOf("no_selection"), reasons)
        assertEquals(1, refreshes)

        assertFalse(
            handleDeferredWidgetToggle(
                target = ACTION_CONNECT,
                control = { false },
                selected = { "node-1" },
                notifyNeedsApp = { reasons.add(it) },
                refreshWidget = { refreshes++ }
            )
        )
        assertEquals(listOf("no_selection", "vpn_consent_required"), reasons)
        assertEquals(2, refreshes)

        assertTrue(
            handleDeferredWidgetToggle(
                target = ACTION_CONNECT,
                control = { true },
                selected = { "node-1" },
                notifyNeedsApp = { reasons.add(it) },
                refreshWidget = { refreshes++ }
            )
        )
        assertEquals(2, reasons.size)
        assertEquals(2, refreshes)
    }

    @Test fun handoffCancellationDoesNotReportOperationFailed() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val mutex = Mutex()
        val reported = CopyOnWriteArrayList<Exception>()
        val finished = CountDownLatch(1)

        mutex.lock()
        val job = dispatchBounded(
            scope,
            maxWaitMs = 80L,
            finish = { finished.countDown() },
            handoff = { true }
        ) {
            runConnectReporting(
                connect = { mutex.withLock {} },
                report = { reported.add(it) },
                ignoreCancelledFailure = false
            )
        }
        assertTrue(finished.await(2, TimeUnit.SECONDS))
        job.join()
        mutex.unlock()
        assertTrue("Inline connect must be cancelled after handoff", job.isCancelled)
        assertTrue("CancellationException from handoff must never be reported as operation_failed: $reported", reported.isEmpty())

        // Genuine errors are still reported, while AppFailure("cancelled") obeys ignoreCancelledFailure.
        val boom = IllegalStateException("boom")
        runConnectReporting(connect = { throw boom }, report = { reported.add(it) }, ignoreCancelledFailure = true)
        assertEquals(listOf(boom), reported)
        reported.clear()
        runConnectReporting(connect = { throw AppFailure("cancelled") }, report = { reported.add(it) }, ignoreCancelledFailure = true)
        assertTrue(reported.isEmpty())
        runConnectReporting(connect = { throw AppFailure("cancelled") }, report = { reported.add(it) }, ignoreCancelledFailure = false)
        assertEquals(1, reported.size)
    }

    @Test fun jobRunTrackerPreservesRestartedHandleAndSkipsFinishAfterStop() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val tracker = JobRunTracker()
        val finishedEvents = CopyOnWriteArrayList<String>()
        val run1Entered = CountDownLatch(1)
        val run2Entered = CountDownLatch(1)
        val releaseRun1 = CompletableDeferred<Unit>()
        val releaseRun2 = CompletableDeferred<Unit>()

        val run1 = tracker.start(
            scope = scope,
            jobId = BroadcastWorkJobService.JOB_WIDGET_TOGGLE,
            onFinished = { reschedule -> finishedEvents.add("run1:$reschedule") }
        ) {
            run1Entered.countDown()
            releaseRun1.await()
        }
        assertTrue(run1Entered.await(2, TimeUnit.SECONDS))

        // Restarting the same jobId cancels run1; run1's finally must NOT evict run2 or call jobFinished.
        val run2 = tracker.start(
            scope = scope,
            jobId = BroadcastWorkJobService.JOB_WIDGET_TOGGLE,
            onFinished = { reschedule -> finishedEvents.add("run2:$reschedule") }
        ) {
            run2Entered.countDown()
            releaseRun2.await()
        }
        assertTrue(run2Entered.await(2, TimeUnit.SECONDS))
        run1.join()
        assertTrue("Superseded run1 must be cancelled", run1.isCancelled)
        assertTrue("Restarted run2 must remain tracked after run1's finally ran", tracker.isTracked(BroadcastWorkJobService.JOB_WIDGET_TOGGLE))
        assertTrue("Superseded run1 must not call jobFinished", finishedEvents.isEmpty())

        // onStopJob cancels run2 and suppresses jobFinished.
        assertTrue(tracker.stop(BroadcastWorkJobService.JOB_WIDGET_TOGGLE))
        run2.join()
        assertTrue("onStopJob must cancel active run2", run2.isCancelled)
        assertFalse(tracker.isTracked(BroadcastWorkJobService.JOB_WIDGET_TOGGLE))
        assertTrue("onStopJob must suppress jobFinished", finishedEvents.isEmpty())

        // Normal completion reports jobFinished(false) once and untrack cleans up.
        val run3Done = CountDownLatch(1)
        val run3 = tracker.start(
            scope = scope,
            jobId = BroadcastWorkJobService.JOB_WIDGET_TOGGLE,
            onFinished = { reschedule -> finishedEvents.add("run3:$reschedule"); run3Done.countDown() }
        ) {}
        assertTrue(run3Done.await(2, TimeUnit.SECONDS))
        run3.join()
        assertEquals(listOf("run3:false"), finishedEvents)
        assertFalse(tracker.isTracked(BroadcastWorkJobService.JOB_WIDGET_TOGGLE))
    }
}
