package com.elarni

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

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
        for (link in listOf("elarni://connect", "elarni://open", "happ://connect/", "incy://open/")) {
            assertEquals(link, ViewLinkAction.CONNECT, classifyViewLink(link, "disconnected"))
        }
        for (link in listOf("elarni://disconnect", "happ://close/", "incy://disconnect")) {
            assertEquals(link, ViewLinkAction.DISCONNECT, classifyViewLink(link, "connected"))
        }
        assertEquals(ViewLinkAction.CONNECT, classifyViewLink("elarni://toggle", "disconnected"))
        assertEquals(ViewLinkAction.CONNECT, classifyViewLink("elarni://toggle", "failed"))
        for (activeState in listOf("connected", "connecting", "paused")) {
            assertEquals(activeState, ViewLinkAction.DISCONNECT, classifyViewLink("elarni://toggle", activeState))
        }
        assertEquals(ViewLinkAction.STATUS, classifyViewLink("elarni://status", "disconnected"))
        for (link in listOf("elarni://connect?unexpected=1", "elarni://connect#frag", "vless://uuid@example.com:443", "elarni://routing/off")) {
            assertEquals(link, ViewLinkAction.IMPORT, classifyViewLink(link, "disconnected"))
        }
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

    @Test fun tileLabelRedactsServerNameWhenLocked() {
        assertEquals("Elarni", ElarniTileService.tileLabel(running = true, locked = true, server = "DE Berlin"))
        assertEquals("DE Berlin", ElarniTileService.tileLabel(running = true, locked = false, server = "DE Berlin"))
        assertEquals("Elarni", ElarniTileService.tileLabel(running = false, locked = false, server = "DE Berlin"))
        assertEquals("Elarni", ElarniTileService.tileLabel(running = true, locked = false, server = null))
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
    }

    @Test fun broadcastDispatchFinishesPromptlyWhenMutexIsContendedWithoutCancellingWork() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val mutex = Mutex()
        val finishedFast = CountDownLatch(1)
        val fastRan = AtomicBoolean(false)
        val fastJob = dispatchBounded(scope, maxWaitMs = 5_000L, finish = { finishedFast.countDown() }) {
            fastRan.set(true)
        }
        assertTrue("Fast work must finish PendingResult promptly", finishedFast.await(2, TimeUnit.SECONDS))
        fastJob.join()
        assertTrue(fastRan.get())

        val finishedContended = CountDownLatch(1)
        val workCompleted = CompletableDeferred<Boolean>()
        mutex.lock()
        val contendedJob = dispatchBounded(scope, maxWaitMs = 150L, finish = { finishedContended.countDown() }) {
            mutex.withLock { workCompleted.complete(true) }
        }
        assertTrue("Contended work must finish PendingResult within maxWaitMs", finishedContended.await(2, TimeUnit.SECONDS))
        assertFalse("Work must still be waiting on mutex after PendingResult finishes", workCompleted.isCompleted)
        mutex.unlock()
        assertTrue("Work must still complete after PendingResult finished", workCompleted.await())
        contendedJob.join()
    }
}
