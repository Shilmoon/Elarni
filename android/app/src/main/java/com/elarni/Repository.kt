package com.elarni

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import libXray.LibXray
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.Executors
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.TimeUnit

data class AppState(
    val catalog: JSONObject = Catalog.empty().data,
    val loading: Boolean = true,
    /** A command is running. */
    val working: Boolean = false,
    /** Subscription updates the user started that have not ended; one runs a command for each subscription. */
    val updates: Int = 0,
    /** Changes of the user that wait for work which was there first, such as a recovery round. */
    val waitingChanges: Int = 0,
    val connection: String = "disconnected",
    /** The strict Private DNS provider apps ask instead of the tunnel's DNS while the core runs ([Engine.privateDnsHost]). */
    val privateDnsHost: String? = null,
    /** Only [Repository.reported] sets it, to [eventError]; everything else only clears it. So while it is set it is the
     *  latest event's code, and [eventApps] are its apps. */
    val error: String? = null,
    /** The [error] a refused command reported ([Repository.refusedMark]), which the next command that works clears. */
    val refused: String? = null,
    val event: Long = 0,
    /** The code [event] was reported with, and its subscription, which the event's snackbar shows: a command that worked
     *  since may have cleared [error], and the clears of [error] leave these. Only [Repository.reported] sets them. */
    val eventError: String? = null,
    val eventSource: String? = null,
    /** The apps the event's failure named when it failed ([AppFailure.apps]), such as those whose server is gone. */
    val eventApps: List<String> = emptyList(),
    /** The event was a refused command's ([Repository.refusedMark]): its snackbar shows although a command cleared it since. */
    val eventRefused: Boolean = false,
    /** Monotonic ID of the latest unresolved per-app target notice, kept separate from [event]/[error] so a
     *  concurrent tunnel event (such as a lockdown rebuild) neither overwrites it nor gets overwritten by it. */
    val perAppTargetUnresolvedEvent: Long = 0,
    /** Whether [perAppTargetUnresolvedEvent] is still waiting for the UI to show it (cleared once shown,
     *  when a start resolves every per-app target, or when the tunnel ends). */
    val perAppTargetUnresolvedPending: Boolean = false,
    val issues: List<JSONObject> = emptyList(),
    val approval: JSONObject? = null,
    val metrics: JSONObject = JSONObject(),
    val pings: Map<String, JSONObject> = emptyMap(),
    /** Check exit results, kept apart from latency: they follow Cloudflare's trace, not the configured test. */
    val exits: Map<String, JSONObject> = emptyMap(),
    val automationStatus: String = "disabled",
    /** Recovery saw only Russian-entry servers get through and tries them first. */
    val whitelistMode: Boolean = false,
    /** Whether the connected server passes traffic: "ok", "noTraffic", or null before the first check. */
    val liveness: String? = null,
    /** Wall-clock milliseconds when the server started failing that check. */
    val noTrafficSince: Long? = null,
    /** The server a provider group's running core uses while it is not the selected one ([Engine.activeNode]). */
    val activeNode: String? = null,
    val retryingGroup: Boolean = false,
    /** Two transfer checks in a row stalled: small probes pass, but the server's network cuts transfers off. */
    val stalled: Boolean = false,
    /** The speed while connected, from the last two readings of the counters; null before the second. */
    val rate: TrafficRate? = null,
    /** Whether a VPN tunnel interface is currently established. */
    val tunnelOpen: Boolean = false,
    /** Whether the established VPN tunnel kept local discovery multicast inside the VPN. */
    val keepDiscovery: Boolean = false,
    /** Last observed Android "Block connections without VPN" (lockdown) setting. */
    val lockdown: Boolean = false,
    /** Live VPN tunnel stayed on the previous config after a refresh introduced policy or per-app repair state. */
    val usingPreviousConfig: Boolean = false,
    /** Current catalog v2 policy repair counts (pending identity changes, unavailable rules, blocked/empty groups). */
    val policyRepairSummary: JSONObject? = null,
    /** Catalog v2 revision active in the running tunnel (may lag [pendingCatalogRevision] when [usingPreviousConfig] is true). */
    val runningCatalogRevision: Long = 0L,
    /** Latest committed catalog v2 revision waiting for the next connect/repair. */
    val pendingCatalogRevision: Long = 0L,
    /** Installed Go `PolicyManifest` revision for the running policy session (0 when inactive). */
    val installedPolicyRevision: Long = 0L,
    /** Whether the running core session is policy-managed (`Engine.isPolicySession`). */
    val isPolicySession: Boolean = false,
    /** Tag- and secret-free runtime status of installed policy groups for the active core session. */
    val policyGroupsSnapshot: JSONObject? = null,
    /** Explicit failure code when reading/decoding live policy group state failed on a running policy session. */
    val policySnapshotError: String? = null,
    /** The servers whose own profile their transport summary calls a DNS tunnel ([DnsTunnels]), whether or not a core runs them. */
    val dnsTunnels: Set<String> = emptySet(),
    /** No check through the running core says anything of the selected server ([Engine.uncheckable]): none can verify that it works. */
    val uncheckable: Boolean = false,
    /** The running tunnel uses no server, and not by the user's choice ([Engine.serverUnused]). */
    val serverUnused: Boolean = false,
) {
    /** What Home, the tile, the widget and the notification show: "serverUnused" first, whatever the checks say of a server no
     *  app's traffic reaches; then "noTraffic", then "stalled", else [liveness]; nothing
     *  while no check can verify the server the core uses ([uncheckable]): the running core's checks, also one that ends late,
     *  say nothing of it. The checks' own evidence stays for the monitor and recovery. */
    val trafficState get() = if (serverUnused) "serverUnused" else if (uncheckable) null else if (liveness != "noTraffic" && stalled) "stalled" else liveness
    /** An exhausted selector still holds the session. Toggles must stop it while the displayed verdict stays failed. */
    val controlConnection get() = if (retryingGroup) "connecting" else connection
    val currentServerName get() = Catalog(catalog).let { source ->
        activeNode?.let { source.nodeOrNull(it)?.string("name") } ?: source.selectedName
    }
    /** The server in use, when nothing passes through it and it is Trojan with Mux on ([Catalog.trojanMux]); null while the
     *  tunnel runs an older configuration than [source] has. A provider group's core may use another of its servers than the
     *  selected entry. */
    fun trojanMux(source: Catalog) = (activeNode ?: source.selected).takeIf {
        connection == "connected" && trafficState == "noTraffic" && !usingPreviousConfig && source.trojanMux(it) != null }
    /** A subscription update is running, between its commands too. */
    val refreshing get() = updates > 0
    val busy get() = working || refreshing
    /** A change waits, and no command runs, whose own strip shows then. */
    val waiting get() = waitingChanges > 0 && !working
}

/** Runs [block] with the lock, and tells [waits] when it has to wait for it and when that wait ended. */
internal suspend inline fun <T> Mutex.inTurn(waits: (Boolean) -> Unit, block: () -> T): T {
    if (!tryLock()) { waits(true); try { lock() } finally { waits(false) } }
    try { return block() } finally { unlock() }
}

/** What a change that waits brings to the strip: nothing, its words, or the line alone. */
internal enum class WaitStrip { NONE, WORDS, LINE }

/** The strip comes up after [after] milliseconds of [waiting] and stays for [hold] at least. A command that [runs] meanwhile
 *  shows itself there, and the words do not come back after it for the rest of that time. */
internal fun waitStrip(waiting: Flow<Boolean>, runs: Flow<Boolean>, after: Long = 1000, hold: Long = 1000): Flow<WaitStrip> = flow {
    while (true) {
        waiting.first { it }
        if (withTimeoutOrNull(after) { waiting.first { !it } } != null) continue
        emit(WaitStrip.WORDS)
        withTimeoutOrNull(hold) { runs.first { it }; emit(WaitStrip.LINE); awaitCancellation() }
        if (waiting.first()) { emit(WaitStrip.WORDS); waiting.first { !it } }
        emit(WaitStrip.NONE)
    }
}.distinctUntilChanged()

// Up to two probes share an SNI, so a part takes at most four probe timeouts.
private const val CONNECTED_TEST_BATCH = 8
private const val CRASH_RESTORE_MS = 10 * 60_000L

class Repository(private val app: ElarniApplication) {
    // An error a task leaves uncaught must not end the process and its VPN; an Error still does, and a crash is restored.
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + CoroutineExceptionHandler { _, error ->
        if (error !is Exception) throw error
        if (code(error) != "cancelled") report(error)
    })
    private val mutex = Mutex()
    /** What ends the waits of the monitor's two loops ([wake]). Made before the first coroutine starts, which publishes. */
    private val tickWakes = Channel<Unit>(Channel.CONFLATED)
    private val trafficWakes = Channel<Unit>(Channel.CONFLATED)
    private val epoch = AtomicLong()
    private val stopRequested = AtomicBoolean(false)
    private val store = EncryptedStore(app)
    private val assets = RoutingAssets(app)
    val engine = Engine(app, assets)
    private var catalog = Catalog.empty()
    private var revision = 0L
    /** Read outside the lock too ([installedApps], [MainActivity.connect]). */
    @Volatile private var storageFailure: String? = null
    /** Current catalog storage error code, or null when loaded cleanly. */
    val catalogError: String? get() = storageFailure
    /** The stored data failed to load, so the catalog in memory is a placeholder that must never replace it. */
    private var loadFailed = false
    /** The saved catalog cannot be read, which only a reset gets past: it is damaged, or its key is gone for good.
     *  A refused change reports the same code and needs none. */
    val catalogUnreadable get() = loadFailed && storageFailure in unreadable
    /** What a tick found, for [tickWait]. [pending]: a start waits for the network, a network move is checked or a wake
     *  resumes. [troubled]: the server carries no traffic or stalls, a transfer check runs or is due now, or recovery
     *  counts failures or waits to retry. [due]: when the checks of a quiet connection, or recovery's next unattended
     *  episode, are due ([Automation.clock] seconds); a null is none. */
    data class TickView(val inFront: Boolean = false, val running: Boolean = true, val connection: String = "connected", val pending: Boolean = false,
        val troubled: Boolean = false, val online: Boolean = true, val sleeping: Boolean = false, val exhausted: Boolean = false, val due: List<Double?> = emptyList())
    /** A subscription's review ([command] empty) records whether its subscription was being [added], absent from the applied
     *  catalog when it was asked, and whether the user's import asked it ([explicitImport], D-6). */
    internal data class Approval(val token: String, val base: Long, val expires: Double, val candidate: Catalog, val warning: JSONObject,
        val command: String = "", val args: JSONObject = JSONObject(), val added: Boolean = false, val explicitImport: Boolean = false)
    /** Paused state when a combined routing refresh hits a [ResourceReview]; [resumeArgs] carries progress across approval. */
    internal data class RoutingRefreshPause(val review: ResourceReview, val resumeArgs: JSONObject)
    /** What a live command to a server group was made for: the core refuses it once any of it has changed. */
    internal data class LivePolicyGuards(
        val session: String,
        val expectedRevision: Long,
        val expectedGroupGeneration: Long,
    )
    companion object {
        /** The commands of [execute] that change nothing, and the subscription update, which shows its line and Cancel from the tap on. */
        private val silentWaits = setOf("read", "reject", "share", "deviceID", "shareLinks", "policyCapabilities", "readPolicyGroups", "checkPolicyGroup",
            "readConnections", "directSources", "routingPolicyImpact", "exportRouting", "exportRoutingProfile", "decodeRouting", "exportPerApp",
            "backup", "diagnostics", "ping", "refresh")
        /** Whether the strip says that [command] waits for its turn: it changes something. */
        fun saysItWaits(command: String) = command !in silentWaits
        /** Refuses a change made on another revision than the [saved] one. */
        fun checkRevision(saved: Catalog, expected: Long?) {
            if (expected != null && saved.revision != expected) throw AppFailure(PolicyRouting.ERR_REVISION_CONFLICT)
        }
        /** Gives [candidate] the revision after [before]'s, or refuses a change made on another revision than the saved one. */
        fun advanceRevision(before: Catalog, candidate: Catalog, expected: Long?) {
            checkRevision(before, expected)
            if (candidate.isV2) candidate.data.put("revision", maxOf(before.revision + 1L, candidate.revision))
        }
        /** The saved revision and the one the tunnel runs, once [candidate] is saved: a refresh that kept the tunnel leaves it on
         *  the catalog it runs, and a change that needed no restart changes neither. */
        fun withRevisions(state: AppState, before: Catalog, candidate: Catalog, preserveLive: Boolean, runsCandidate: Boolean) = state.copy(
            usingPreviousConfig = preserveLive || !runsCandidate && state.usingPreviousConfig,
            runningCatalogRevision = if (preserveLive) state.runningCatalogRevision.takeIf { it > 0L } ?: before.revision
                else if (runsCandidate) candidate.revision else state.runningCatalogRevision,
            pendingCatalogRevision = candidate.revision,
        )
        /** Whether a start that failed waits for the network and tries again ([StartRetry]): boot and always-on, and a
         *  provider group's Connect, whose members' names may all have had no answer yet; not with recovery, which retries. */
        fun startWaits(untilOnline: Boolean, providerGroup: Boolean, recovery: Boolean, retryable: Boolean) =
            (untilOnline || providerGroup) && !recovery && retryable
        /** What a provider group's [connection] becomes once its core [selects] a server that answers, or has none: null to keep it. */
        fun coreConnection(connection: String, selects: Boolean) = when {
            connection == "connected" && !selects -> "failed"
            connection == "failed" && selects -> "connected"
            else -> null
        }
        /** The pages liveness asks: a provider group's the app's built-in ones, else those recovery saved, else the built-in ones. */
        fun livenessTargets(catalog: Catalog): List<JSONObject> =
            catalog.data.optJSONObject("automation")?.objects("targets").orEmpty().takeIf { catalog.providerGroup() == null }.orEmpty()
                .ifEmpty { Automation.livenessTargets.let { all -> (0 until all.length()).map(all::getJSONObject) } }
        /** [results] without the running core's own checks and those of [servers], checked through it before it moved. */
        fun forgetServers(results: Map<String, JSONObject>, servers: Set<String>) =
            results.filter { (id, result) -> result.string("protocol") != "activeProxy" && id !in servers }
        /** The codes a saved catalog that cannot be read fails with. */
        val unreadable = setOf("storage_corrupt", "storage_locked")
        /** Per-app target errors that keep the running tunnel untouched during a refresh or failed restart ([keptAfter]). */
        val perAppTargetErrors = setOf("per_app_target_missing", "per_app_target_chained")
        /** Whether a restart that failed with [code] keeps the running core ([running]) untouched while lockdown matches ([lockdownChange] == null). */
        fun keepsRunningAfter(code: String, running: Boolean, lockdownChange: Boolean?): Boolean =
            code in perAppTargetErrors && running && lockdownChange == null
        /** Whether a [running] VPN tunnel is built again for Android's Block connections without VPN ([lockdown]), which
         *  blocks every app a VPN leaves out and requires local discovery routes inside the tunnel: true when lockdown came
         *  on over a tunnel that [splitsApps] or omitted local discovery (![keepDiscovery]), false when lockdown went off
         *  under one whose app lists were dropped ([splitDropped]) or that kept local discovery ([keepDiscovery]); null when
         *  the tunnel already matches. */
        fun lockdownSwitch(running: Boolean, splitsApps: Boolean, splitDropped: Boolean, lockdown: Boolean, keepDiscovery: Boolean = lockdown): Boolean? = when {
            !running -> null
            lockdown && (splitsApps || !keepDiscovery) -> true
            !lockdown && (splitDropped || keepDiscovery) -> false
            else -> null
        }
        /** Whether a foreign VPN observed during a non-explicit service start counts as `vpn_revoked` for the loaded
         *  [settings]: Local-Proxy mode (`xrayTunEnabled == false`) never claims Android's VPN slot and survives beside
         *  another VPN. */
        fun vpnTaken(foreignVpn: Boolean, settings: JSONObject): Boolean = foreignVpn && settings.optBoolean("xrayTunEnabled")
        /** Whether [tick] enters the recovery/resume branch: automatic recovery, initial resume from `paused`, or an
         *  in-progress wake-from-sleep resume episode whose first attempt failed while auto-reconnect/failover are off. */
        fun shouldTickRecovery(intent: Boolean, sleeping: Boolean, wantsRecovery: Boolean, connection: String, wakeResuming: Boolean): Boolean =
            intent && !sleeping && (wantsRecovery || connection == "paused" || wakeResuming)
        /** Whether a terminal failure should finish [ElarniVpnService] so no foreground service and 2 s tick loop stay
         *  running without a tunnel or recovery policy. */
        fun shouldFinishAfterFailure(wantsRecovery: Boolean, engineRunning: Boolean, sleeping: Boolean = false): Boolean =
            !wantsRecovery && !engineRunning && !sleeping
        /** The state a cancelled restart leaves the connection in; null when a Stop or a newer Connect ([superseded])
         *  cancelled it, which sets the state itself. */
        fun afterCancelledRestart(superseded: Boolean, engineRunning: Boolean, wantsRecovery: Boolean): String? = when {
            superseded -> null
            engineRunning -> "connected"
            wantsRecovery -> "failed"
            else -> "disconnected"
        }
        /** What the state says once the tunnel was built again for lockdown turned [on] or off. Off, Only listed apps with none
         *  of its apps installed ([noListedAppInstalled]) says that, as [packagesChanged] does for that tunnel. */
        fun lockdownNotice(on: Boolean, noListedAppInstalled: Boolean) = when {
            on -> "per_app_lockdown_on"
            noListedAppInstalled -> "per_app_none_installed"
            else -> "per_app_lockdown_off"
        }
        /** The codes [report] passes on that say something is back to normal: once the app has shown one, it is no longer the
         *  state's error ([clearError]); its recent issue stays. */
        val notices = setOf("per_app_lockdown_off", "per_app_target_server_chained")
        internal fun keepsTunnelOnRefresh(
            wasRunning: Boolean,
            refresh: Boolean,
            hasSelection: Boolean,
            policyLosses: Boolean = false,
            alreadyUsingPreviousConfig: Boolean = false,
            unresolvedPolicy: Boolean = policyLosses,
            compileBlocked: () -> Boolean,
        ): Boolean = when {
            !wasRunning || !refresh -> false
            alreadyUsingPreviousConfig -> !hasSelection || unresolvedPolicy || compileBlocked()
            policyLosses -> true
            else -> hasSelection && compileBlocked()
        }
        /** Whether a failed refresh should persist failure state on disk; F7 capability refusals write nothing. */
        internal fun shouldRecordRefreshFailure(error: Throwable, code: String): Boolean =
            error !is ResourceReview && code != "fetch_cancelled" && !PolicyRouting.isCapabilityRefusal(error)
        /** Production refresh-failure recorder used directly by [Repository.recordingFailure]: always applies with `refresh = true` so a preserved live tunnel is never torn down. */
        internal fun recordRefreshFailureToCatalog(
            catalog: Catalog,
            id: String,
            code: String,
            manual: Boolean,
            added: JSONObject?,
            markExistingFailed: (Catalog) -> Unit = { it.refreshFailed(id, code, manual) },
            markAddedFailed: (Catalog) -> Boolean = { added != null && it.keepFailedImport(added, code, manual) },
            applyCatalog: (candidate: Catalog, refresh: Boolean) -> Unit,
        ): Boolean {
            val failed = catalog.copy()
            if (failed.sources.any { it.string("id") == id }) {
                markExistingFailed(failed)
                applyCatalog(failed, true)
                return false
            }
            if (added != null && markAddedFailed(failed)) {
                applyCatalog(failed, true)
                return true
            }
            return false
        }
        /** Production catalog-open recovery helper used directly by [Repository.open]: always loads committed, clears sibling pending. */
        internal fun openCatalogFromStore(
            loadCommitted: () -> JSONObject?,
            hasPending: () -> Boolean,
            clearPending: () -> Unit,
        ): Pair<Catalog, Boolean>? {
            val saved = loadCommitted()
            val hadSeparatePending = hasPending()
            if (saved == null) {
                if (hadSeparatePending) runCatching { clearPending() }
                return null
            }
            val (recovered, hadInlinePending) = PolicyRouting.recoverJournal(saved, hasSeparatePending = false)
            if (hadSeparatePending) runCatching { clearPending() }
            return recovered to hadInlinePending
        }
        /** Home's notice of reset settings goes from [catalog], and nothing else changes: [save] gets the copy without it. */
        internal fun hideResetSettings(catalog: Catalog, save: (Catalog) -> Unit) =
            save(catalog.copy().apply { ResetSettings.hide(data) })
        /** Production catalog persistence helper used directly by [Repository.persist]: stages candidates into sibling encrypted file. */
        internal fun persistCatalog(
            saveCommitted: (JSONObject) -> Unit,
            savePending: (JSONObject) -> Unit,
            clearPending: () -> Unit,
            value: Catalog,
            candidate: Catalog? = null,
            kind: PolicyRouting.TransactionKind = PolicyRouting.TransactionKind.MUTATION,
            liveTunnel: Boolean = false,
            sourceId: String? = null,
        ) {
            if (candidate != null) {
                savePending(PolicyRouting.stagedPendingEnvelope(
                    pending = candidate.data,
                    kind = kind,
                    baseRevision = value.revision,
                    targetRevision = candidate.revision,
                    liveTunnel = liveTunnel,
                    sourceId = sourceId,
                ))
            } else {
                saveCommitted(PolicyRouting.journalEnvelope(committed = value.data))
                runCatching { clearPending() }
            }
        }
        /** Production provenance cleanup helper used directly by [Repository] `"deleteSource"`. */
        internal fun cleanDeletedSourceProvenance(routes: List<JSONObject>, deletedSourceId: String, sourceRestricted: Boolean) {
            routes.forEach { route ->
                val derived = route.strings("derivedFromSubscriptionIds")
                if (deletedSourceId in derived) {
                    if (sourceRestricted) route.put("hideURL", true)
                    val remaining = derived.filter { it != deletedSourceId }
                    if (remaining.isEmpty()) route.remove("derivedFromSubscriptionIds")
                    else route.put("derivedFromSubscriptionIds", JSONArray(remaining))
                }
            }
        }
        /** Production staged-commit/rollback transaction driver used directly by [Repository.apply]. */
        internal fun commitStagedTransaction(
            stageJournal: Boolean,
            runtimeChanged: Boolean,
            stage: () -> Unit,
            applyRuntime: () -> Unit,
            commit: () -> Unit,
            rollbackRuntime: (Exception) -> Unit,
            clearPending: () -> Unit,
        ) {
            var journal = false
            try {
                if (stageJournal) { stage(); journal = true }
                if (runtimeChanged) applyRuntime()
                commit()
            } catch (error: Exception) {
                if (journal) {
                    if (runtimeChanged) rollbackRuntime(error)
                    clearPending()
                }
                throw error
            }
        }
        /**
         * Production rollback driver used by [Repository.apply]. Restores the previous runtime
         * whenever either a full core restart (`started`) OR an in-place live routing reload
         * (`liveReloaded`) already mutated the running core before a subsequent `commit`/`persist`
         * failure or cancellation.
         */
        internal fun rollbackAppliedRuntime(
            error: Exception,
            started: Boolean,
            liveReloaded: Boolean,
            wasRunning: Boolean,
            engineRunning: () -> Boolean,
            isDropped: (Exception) -> Boolean,
            stopRequested: () -> Boolean,
            isCurrentGeneration: () -> Boolean,
            reloadBefore: () -> Unit,
            stopEngine: () -> Unit,
            startBefore: () -> Unit,
            onConnected: () -> Unit,
            onFailed: () -> Unit,
        ) {
            if (!started && !liveReloaded && wasRunning && engineRunning()) {
                if (!isDropped(error)) onConnected()
                return
            }
            if (liveReloaded && !started && wasRunning && engineRunning()) {
                if (!stopRequested()) {
                    if (runCatching { reloadBefore() }.isSuccess) {
                        onConnected()
                        return
                    }
                }
                runCatching { stopEngine() }
                if (!stopRequested() && isCurrentGeneration()) {
                    try {
                        startBefore()
                        onConnected()
                    } catch (_: Exception) {
                        onFailed()
                    }
                } else if (!stopRequested()) {
                    onFailed()
                }
                return
            }
            runCatching { stopEngine() }
            if (isCurrentGeneration() && wasRunning) {
                try {
                    startBefore()
                    onConnected()
                } catch (_: Exception) {
                    onFailed()
                }
            } else if (!stopRequested()) {
                onFailed()
            }
        }
        internal data class LivePolicySelectionOutcome(
            val response: JSONObject,
            val nextCatalog: Catalog,
            val publishedSnapshot: JSONObject,
        )
        /**
         * Production live `selectPolicyMember` driver used by [Repository.command].
         * The core refuses a repeated `requestId` once anything changed the group since, so an older one never
         * overwrites a newer choice; a choice that could not be saved is taken back in the core.
         */
        internal fun applyLivePolicySelection(
            currentCatalog: Catalog,
            groupId: String,
            memberId: String,
            requestId: String,
            expectedSession: String,
            expectedRevision: Long,
            expectedGroupGeneration: Long,
            previousSnapshot: JSONObject?,
            selectLive: (
                groupId: String,
                memberId: String,
                requestId: String,
                expectedSession: String,
                expectedRevision: Long,
                expectedGroupGeneration: Long,
            ) -> JSONObject,
            persistCatalog: (Catalog) -> Unit,
            validateCatalog: (Catalog) -> Unit = { it.validate() },
            newCompensationRequestId: () -> String = ::newId,
        ): LivePolicySelectionOutcome {
            val existingGroup = currentCatalog.policyGroup(groupId)
            val previousMemberId = existingGroup.string("selectedMemberId").ifEmpty {
                previousSnapshot?.objects("groups")?.firstOrNull { it.string("groupId") == groupId }?.string("activeMemberId").orEmpty()
            }
            val snap = selectLive(groupId, memberId, requestId, expectedSession, expectedRevision, expectedGroupGeneration)
            val nextCatalog = currentCatalog.copy()
            nextCatalog.ensureV2()
            nextCatalog.policyGroup(groupId).put("selectedMemberId", memberId).remove("blockedReason")
            nextCatalog.data.put("revision", maxOf(currentCatalog.revision + 1L, nextCatalog.revision))
            validateCatalog(nextCatalog)
            try {
                persistCatalog(nextCatalog)
            } catch (persistErr: Exception) {
                val generation = snap.objects("groups").firstOrNull { it.string("groupId") == groupId }?.getLong("generation")
                if (previousMemberId.isNotEmpty() && previousMemberId != memberId && generation != null) runCatching {
                    selectLive(groupId, previousMemberId, newCompensationRequestId(), snap.getString("session"), snap.getLong("revision"), generation)
                }
                throw persistErr
            }
            return LivePolicySelectionOutcome(
                response = obj("snapshot" to snap, "persisted" to true),
                nextCatalog = nextCatalog,
                publishedSnapshot = snap.copy(),
            )
        }
        /**
         * Production F3 endpoint recovery completion driver used by [Repository.triggerEndpointRecovery].
         * Ensures stale/cancelled/moved attempts always release `inFlight`, checks `networkCurrent`
         * against `attempt.networkGeneration`, and handles failed `restart_needed` replacements
         * truthfully (attempting rollback or publishing failed state + recovery retry) instead of
         * swallowing the error while leaving a dead engine reported as connected.
         */
        internal fun handleEndpointRecoveryCompletion(
            attempt: EndpointRecoveryBackoff.Attempt,
            isGenerationCurrent: () -> Boolean,
            stopRequested: () -> Boolean,
            engineRunning: () -> Boolean,
            networkCurrent: () -> Boolean,
            abortAttempt: () -> Unit,
            finishAttempt: () -> Engine.RecoveryOutcome,
            onRecovered: () -> Unit,
            rollbackCore: () -> Boolean,
            onCoreStoppedFailure: (Exception) -> Unit,
        ): Engine.RecoveryOutcome {
            if (!isGenerationCurrent() || stopRequested() || !engineRunning() || !networkCurrent()) {
                abortAttempt()
                return Engine.RecoveryOutcome.STALE
            }
            val outcome = try {
                finishAttempt()
            } catch (error: Exception) {
                if (!engineRunning()) {
                    val rolledBack = runCatching { rollbackCore() }.getOrDefault(false)
                    if (!rolledBack) onCoreStoppedFailure(error)
                } else if (!networkCurrent() || (error is AppFailure && (error.code == PathDecision.MOVED || error.code == "cancelled"))) {
                    abortAttempt()
                }
                return Engine.RecoveryOutcome.STALE
            }
            if (outcome == Engine.RecoveryOutcome.RECOVERED) {
                onRecovered()
            }
            return outcome
        }
        /**
         * Applies one liveness probe [attempt]. Scheduler refusals (`attempt.cut && attempt.value == null`)
         * are never proxy failure evidence and never trigger a core restart.
         */
        internal fun <T> applyLivenessProbeOutcome(
            attempt: ProbeAttempt<T>,
            online: Boolean,
            connectionWanted: Boolean,
            failoverEnabled: Boolean,
            onCut: () -> Unit = {},
            onMeasured: (ok: Boolean) -> Boolean,
        ): Boolean {
            if (attempt.cut && attempt.value == null) {
                onCut()
                return false
            }
            val ok = attempt.value != null
            return onMeasured(ok) && online && connectionWanted && !failoverEnabled
        }
        internal data class HealthProbeOutcome(val healthy: Boolean, val skipped: Boolean, val triggerRecovery: Boolean = false)
        /**
         * Applies one Recovery health probe [attempt]. When `!stalled` and `attempt.cut && attempt.value == null`,
         * excludes scheduler refusals from proxy failure counters (`checked`, `automation.observe`,
         * `automation.failures`) and schedules the next check without triggering Recovery.
         */
        internal fun <T> applyHealthProbeOutcome(
            stalled: Boolean,
            attempt: ProbeAttempt<T>,
            engineRunning: Boolean,
            automation: Automation,
            selectedId: String,
            isRussian: Boolean,
            time: Double,
            onMeasured: (ok: Boolean) -> Unit,
        ): HealthProbeOutcome {
            if (!stalled && attempt.cut && attempt.value == null) {
                automation.healthAt = time + Automation.healthInterval
                return HealthProbeOutcome(healthy = engineRunning, skipped = true, triggerRecovery = false)
            }
            val healthy = !stalled && attempt.value != null
            if (!stalled) onMeasured(healthy)
            automation.observe(selectedId, healthy, isRussian)
            val triggerRecovery = if (healthy) {
                automation.healthy(time)
                false
            } else {
                automation.failedHealth(time, failureKind = if (stalled) "stall" else "endpointFailure")
            }
            if (stalled) automation.cooldown[selectedId] = time + 60
            return HealthProbeOutcome(healthy = healthy, skipped = false, triggerRecovery = triggerRecovery)
        }
        internal fun importSubscription(
            candidate: Catalog,
            text: String,
            normalize: (String) -> JSONObject = { Native.call("normalizeClientInput", obj("text" to it)) },
            decodeRouting: (String) -> JSONObject? = { runCatching { Native.domain("decodeRouting", obj("content" to it)) }.getOrNull() },
            publishExisting: (String) -> JSONObject,
            refreshNew: (String) -> JSONObject?,
            subscriptionOnly: Boolean = false,
            policyGroupImportVersion: Int = PolicyRouting.negotiatedGroupImportCapability(),
            importProfiles: (String, String?, JSONObject?) -> JSONObject = { t, u, h ->
                PolicyRouting.importClientProfiles(t, u, h, policyGroupImportVersion)
            },
        ): Pair<JSONObject?, JSONObject?> {
            var published: JSONObject? = null
            val warning = candidate.importText(
                text, normalize = normalize, decodeRouting = decodeRouting, subscriptionOnly = subscriptionOnly,
                onSubscription = { subId, existing ->
                    if (existing) { published = publishExisting(subId); null } else refreshNew(subId)
                },
                policyGroupImportVersion = policyGroupImportVersion, importProfiles = importProfiles,
            )
            return published to warning
        }
        internal fun annotateRefresh(
            result: JSONObject,
            before: Catalog,
            after: Catalog,
            uid: (String) -> Int? = { null },
            domain: (JSONObject) -> JSONObject = { Native.domain("perAppTargetEligibility", it) },
        ): JSONObject = result.apply {
            if (after.replacedSelection(before.selected)) put("selectedServerReplaced", true)
            val beforeSettings = before.data.mapObject("settings"); val afterSettings = after.data.mapObject("settings")
            val dangling = Catalog.danglingTargets(beforeSettings, before.targetServers, uid)
            val afterChained = Catalog.chainedTargets(afterSettings, after.nodes, uid, domain)
            Catalog.danglingTargets(afterSettings, after.targetServers, uid).filter { it !in dangling }.takeIf { it.isNotEmpty() }?.let { put("perAppTargetsLeft", JSONArray(it)) }
            if (afterChained.isNotEmpty()) {
                val beforeChained = Catalog.chainedTargets(beforeSettings, before.nodes, uid, domain)
                afterChained.filter { it !in beforeChained }.takeIf { it.isNotEmpty() }?.let { put("perAppTargetsChained", JSONArray(it)) }
            }
            if (after.hasPolicyState || before.hasPolicyState) {
                val health = PolicyRouting.summarizePolicyHealth(after)
                if (health.hasIssues) put("policyRepair", health.toJson())
                if (PolicyRouting.hasNewPolicyLosses(before, after)) put("policyLosses", true)
            }
        }
        /** Safe portable routing export helper shared by `"exportRouting"` and `"exportRoutingProfile"`. */
        internal fun exportRoutingResult(
            catalog: Catalog,
            id: String,
            args: JSONObject,
            legacyTextOnly: Boolean,
            domain: (String, JSONObject) -> JSONObject = Native::domain,
            qr: (String) -> String = { text -> runCatching { Native.call("clientQR", obj("text" to text)).string("png") }.getOrDefault("") },
        ): JSONObject {
            val mode = if (legacyTextOnly) "export" else args.string("mode", "export")
            val format = args.string("format", "json")
            val reply = catalog.exportRouting(
                id = id, mode = mode, format = format,
                acceptLoss = args.optBoolean("acceptLoss", false),
                allowManagedSnapshot = args.optBoolean("allowManagedSnapshot", false),
                domain = domain,
            )
            if (!legacyTextOnly) {
                if (args.optBoolean("includeQR") && reply.string("status") == "exported") {
                    val content = reply.optJSONObject("exported")?.string("content").orEmpty()
                    if (content.isNotEmpty()) {
                        val png = qr(content)
                        if (png.isNotEmpty()) return reply.copy().put("png", png)
                    }
                }
                return reply
            }
            val status = reply.string("status")
            val content = reply.optJSONObject("exported")?.string("content").orEmpty()
            if (status != "exported" || content.isEmpty()) {
                throw AppFailure(reply.string("refusalCode").ifEmpty { PolicyRouting.ERR_EXPORT_NOT_REPRESENTABLE })
            }
            return obj("text" to content, "status" to status, "loss" to reply.mapObject("loss"))
        }

        private fun profileWithoutPolicySyncedFields(profile: JSONObject): JSONObject = profile.copy().apply {
            remove("RouteOrder")
            optJSONArray("ManagedSources")?.let { arr ->
                val normalized = JSONArray()
                for (i in 0 until arr.length()) {
                    val src = arr.optJSONObject(i)?.copy() ?: continue
                    if (src.string("destination") != "dns") src.put("destination", "block")
                    normalized.put(src)
                }
                put("ManagedSources", normalized)
            }
        }

        private fun managedSourceIdentityKey(profile: JSONObject): List<Triple<String, String, String>> =
            profile.objects("ManagedSources").map { Triple(it.string("id"), it.string("url"), it.string("matchMode")) }

        internal fun applySaveResult(revision: Long, preserveLive: Boolean): JSONObject =
            obj("saved" to true, "revision" to revision).apply { if (preserveLive) put("usingPreviousConfig", true) }

        /** Atomically saves portable Happ routing [text] and optional local [policy] v1 onto [candidate].
         *  Pure policy/target-only edits reuse verified managed list contents, revisions, and schedule untouched. */
        internal fun saveRoutingWithPolicy(
            candidate: Catalog,
            id: String,
            text: String,
            policy: JSONObject?,
            domain: (String, JSONObject) -> JSONObject = Native::domain,
        ): String? {
            if (policy == null) {
                return candidate.importRouting(text, update = id.takeIf(String::isNotEmpty), forceNew = id.isEmpty(), own = true, domain = domain)
            }
            PolicyRouting.enforceCheckpointForMutation(
                checkpoint = candidate.effectiveReleaseCheckpoint,
                requiresFixedTargets = true,
                requiresPolicyGroups = PolicyRouting.policyDocumentUsesGroups(policy),
            )
            if (id.isNotEmpty()) {
                val existing = candidate.route(id)
                val existingProfile = existing.getJSONObject("profile")
                val decoded = domain("decodeRouting", obj("content" to text, "keepSystemDns" to (existing.string("providerSubscriptionId").isEmpty())))
                    .getJSONObject("import").optJSONObject("profile")
                if (decoded != null && RoutingChanges.same(profileWithoutPolicySyncedFields(existingProfile), profileWithoutPolicySyncedFields(decoded))) {
                    candidate.updateRoutingPolicy(id, policy, domain = domain)
                    return id
                }
                val prevKeys = managedSourceIdentityKey(existingProfile)
                val prevRefreshAt = existing.opt("nextManagedRefreshAt")
                val savedId = candidate.importRouting(text, update = id, forceNew = false, own = true, policy = policy, domain = domain)
                    ?: throw AppFailure("invalid_input")
                val updated = candidate.route(savedId)
                if (prevKeys.isNotEmpty() && prevKeys == managedSourceIdentityKey(updated.getJSONObject("profile")) && prevRefreshAt != null) {
                    updated.put("nextManagedRefreshAt", prevRefreshAt)
                }
                PolicyRouting.enforcePolicyBudget(candidate, setOf(savedId), domain = domain)
                return savedId
            }
            val savedId = candidate.importRouting(text, update = null, forceNew = true, own = true, domain = domain)
                ?: throw AppFailure("invalid_input")
            candidate.updateRoutingPolicy(savedId, policy, domain = domain)
            return savedId
        }

        internal fun runScheduledRefreshes(sources: List<JSONObject>, isDue: (JSONObject) -> Boolean, refresh: (String) -> JSONObject?, onNotice: (AppFailure) -> Unit) {
            val chained = LinkedHashSet<String>()
            try { for (source in sources) if (isDue(source)) refresh(source.getString("id"))?.let { chained.addAll(it.strings("perAppTargetsChained")) } }
            finally { if (chained.isNotEmpty()) onNotice(AppFailure("per_app_target_server_chained", apps = chained.toList())) }
        }
        /** Whether a completed lockdown tunnel rebuild should report a per-app lockdown notice: only when the
         *  tunnel's per-app split state actually changed (not when only local-discovery routing toggled). */
        fun shouldReportLockdownNotice(
            on: Boolean,
            hadSplitsApps: Boolean,
            hadSplitDropped: Boolean,
            nowSplitsApps: Boolean,
            nowSplitDropped: Boolean,
        ): Boolean = if (on) hadSplitsApps && nowSplitDropped else hadSplitDropped && nowSplitsApps
        /** Whether [requestConnect] should clear an open approval: resource reviews ([isResourceApproval])
         *  snapshot the pre-Connect catalog and check [revision], so Connect clears them cleanly; subscription
         *  reviews rebase onto the current catalog in `approveSource` and stay open across Connect. */
        fun clearsApprovalOnConnect(isResourceApproval: Boolean): Boolean = isResourceApproval
        /** Whether a subscription warning must keep an already displayed approval intact rather than replacing it:
         *  background refreshes record their own retry wait without evicting a pending import or active review. */
        fun preservesActiveApproval(manual: Boolean, hasActiveApproval: Boolean): Boolean = !manual && hasActiveApproval
        /** The mark a command's failure leaves with the [code] it reports: the code when the command failed before it
         *  [committed] anything, so refusing was all it did. A command that saved the catalog, its journal or a failure record
         *  first, as a restart that fails, a failed refresh or a Connect does, failed for real: its error stays the state's.
         *  Every other report leaves no mark. */
        fun refusedMark(code: String, committed: Boolean): String? = code.takeUnless { committed }
        /** The state's error once a command worked: the one a refused command left ([refused], its mark) goes; any other stays,
         *  such as a failed Connect's, the package watcher's or a notice the app has not shown yet. */
        fun errorAfterSuccess(error: String?, refused: String?): String? = error.takeUnless { refused != null && it == refused }
        /** The state once [code] is reported: the state's error, and a new event that carries the code, its [source] and the
         *  [apps] it names. [refused] is the code's mark ([refusedMark]), null for any other report; an [issue] goes first in
         *  the recent issues. */
        fun reported(state: AppState, code: String, source: String?, refused: String?, issue: JSONObject? = null, apps: List<String> = emptyList()) = state.copy(
            error = code, refused = refused, event = state.event + 1, eventError = code, eventSource = source, eventApps = apps, eventRefused = refused != null,
            issues = if (issue == null) state.issues else (listOf(issue) + state.issues).take(40))
        /** The state once a command worked: the error a refused command left goes ([errorAfterSuccess]); its event keeps its code. */
        fun succeeded(state: AppState) = state.copy(error = errorAfterSuccess(state.error, state.refused), refused = null)
        /** The code the snackbar shows for the state's event: the event's code while it is still the state's error. A refusal's
         *  shows after a command cleared it too, unless the screen [opened] after it, so a refusal cleared since does not come
         *  back when Elarni is opened again. Any other event, cleared, does not show: a notice shown already, or a condition
         *  that ended, such as the package watcher's once a listed app is installed. */
        fun eventMessage(state: AppState, opened: Long): String? =
            state.eventError?.takeIf { it == state.error || state.eventRefused && state.event != opened }
        /** Records a pending one-shot notice for a per-app target whose hostname failed DNS resolution without overwriting
         *  [AppState.error]/[AppState.eventError]. An [issue] goes first in the recent issues. */
        fun reportedPerAppTargetUnresolved(state: AppState, issue: JSONObject? = null) = state.copy(
            perAppTargetUnresolvedEvent = state.perAppTargetUnresolvedEvent + 1,
            perAppTargetUnresolvedPending = true,
            issues = if (issue == null) state.issues else (listOf(issue) + state.issues).take(40))
        /** Clears the pending unresolved-target notice: unconditionally when [event] is null (the condition cleared or the
         *  tunnel ended), or only while [event] is still the latest notice (once the UI has shown it). */
        fun clearedPerAppTargetUnresolved(state: AppState, event: Long? = null) =
            if (!state.perAppTargetUnresolvedPending || event != null && state.perAppTargetUnresolvedEvent != event) state
            else state.copy(perAppTargetUnresolvedPending = false)
        /** The code the snackbar shows for a pending unresolved-target notice when it has not already been shown ([lastShown]). */
        fun perAppTargetUnresolvedMessage(state: AppState, lastShown: Long): String? =
            "per_app_target_unresolved".takeIf { state.perAppTargetUnresolvedPending && state.perAppTargetUnresolvedEvent != lastShown }
        /** Whether a connection state [connection] keeps a pending tunnel-scoped unresolved-target notice. */
        fun keepsUnresolvedNotice(connection: String): Boolean = connection == "connected" || connection == "connecting"
        /** Whether [connection] keeps the running core's live policy session alive (connected, or a provider-reserve core retrying in place). */
        internal fun isSessionLive(connection: String, engineRunning: Boolean, providerSelector: Boolean): Boolean =
            connection == "connected" || (connection == "failed" && engineRunning && providerSelector)
        /** Computes the next [AppState] for [Repository.state], keeping policy session state alive while a provider-reserve core retries. */
        internal fun transitionConnectionState(
            current: AppState,
            value: String,
            engineRunning: Boolean,
            providerSelector: Boolean,
            activeNode: String?,
            isPolicySession: Boolean,
            policyGroupsSnapshot: JSONObject?,
        ): AppState {
            val connected = value == "connected"
            val retrying = value == "failed" && engineRunning && providerSelector
            val sessionLive = connected || retrying
            val kept = connected && current.connection == "connected"
            val liveSnap = if (sessionLive) policyGroupsSnapshot?.copy() else null
            val base = if (keepsUnresolvedNotice(value)) current else clearedPerAppTargetUnresolved(current)
            return base.copy(
                connection = value,
                liveness = base.liveness.takeIf { kept },
                noTrafficSince = base.noTrafficSince.takeIf { kept },
                rate = base.rate.takeIf { kept },
                stalled = base.stalled && kept,
                activeNode = activeNode.takeIf { engineRunning && (value == "connected" || value == "failed") },
                retryingGroup = retrying,
                usingPreviousConfig = base.usingPreviousConfig && sessionLive,
                isPolicySession = sessionLive && isPolicySession,
                installedPolicyRevision = if (sessionLive && isPolicySession) liveSnap?.optLong("revision", base.installedPolicyRevision) ?: base.installedPolicyRevision else 0L,
                policyGroupsSnapshot = liveSnap,
                policySnapshotError = if (sessionLive) base.policySnapshotError else null,
            )
        }
        /** Refuses non-preview backup restores with `disconnect_first` whenever a VPN session or core is active, including provider-group retries. */
        internal fun requireDisconnectedForRestore(preview: Boolean, state: AppState, engineRunning: Boolean) {
            if (!preview && (state.controlConnection in listOf("connected", "connecting", "paused", "disconnecting") || engineRunning)) {
                throw AppFailure("disconnect_first")
            }
        }
        /** Seconds between ticks while anything is in progress or the app shows. */
        const val TICK = 2.0
        /** The longest wait for a tick while nothing is in progress; instrumentation shortens it. */
        @Volatile var calmTick = 30.0
        /** Seconds the monitor waits for the next tick after one that started at [start] and found [view] at [time]. A tick
         *  every 2 s for as long as the service existed was about half of the app's idle processor time. While nothing is in
         *  progress the next tick is due at [start] + [calmTick], or at the first check that is [TickView.due] (still never
         *  sooner than [TICK] after [time]): a connection that works in the background, or no core and nothing to do before an
         *  event (paused for sleep, no network, recovery that gave up until its next episode). What must be seen sooner ends
         *  the wait ([wake]). Anything else, and the app on screen, keeps [TICK]. */
        fun tickWait(view: TickView, time: Double, start: Double = time): Double {
            val quiet = !view.inFront && !view.pending && if (view.running) view.connection == "connected" && !view.troubled
                else view.connection in setOf("paused", "failed") && (view.sleeping || view.exhausted || !view.online)
            if (!quiet) return TICK
            val next = minOf(view.due.filterNotNull().minOrNull() ?: Double.MAX_VALUE, start + calmTick)
            return (next - time).coerceIn(TICK, calmTick)
        }
        /** Milliseconds [awaitTick] waits for [pauseSeconds], capped at [maxWaitMs]. */
        fun tickWaitMs(pauseSeconds: Double, maxWaitMs: Long = Long.MAX_VALUE): Long =
            minOf((pauseSeconds * 1000).toLong(), maxWaitMs).coerceAtLeast(0L)
        /** When the running core's checks are due for [tickWait]: recovery's [health] check, [liveness] and the [transfer]
         *  check, none when a check through the core says nothing of the selected server ([attributable]): those never run,
         *  and overdue they kept the monitor at [TICK] for as long as the core ran. */
        internal fun coreChecksDue(attributable: Boolean, health: Double?, liveness: Double?, transfer: Double?) =
            if (attributable) listOf(health, liveness, transfer) else emptyList()
        internal fun coreTroubled(attributable: Boolean, state: AppState, transfer: TransferCheck, recovery: Automation) =
            recovery.retryAt != null || recovery.failures > 0 ||
                (attributable && (state.liveness == "noTraffic" || state.stalled || transfer.busy))
        internal fun canCheckSelected(uncheckable: Boolean, strict: Boolean, nativeRead: Boolean, id: String, nativeState: CoreState?): Boolean =
            !uncheckable && (!nativeRead || !strict || Engine.nativeMatches(id, nativeState))
        internal fun <T> countsLivenessAttempt(liveness: LivenessCheck, begun: Long, attempt: ProbeAttempt<T>): Boolean =
            liveness.counts(begun) && !attempt.refused
        internal fun <T> countsHealthAttempt(liveness: LivenessCheck, begun: Long, stalled: Boolean, attempt: ProbeAttempt<T>?): Boolean =
            liveness.counts(begun) && (stalled || attempt?.refused != true)
        internal fun attributedTransferVerdict(verdict: String, id: String, strict: Boolean, started: CoreState?, current: CoreState?): String =
            if (!strict || Engine.nativeStayed(id, started, current)) verdict else TransferCheck.INCONCLUSIVE
        private fun revision(catalog: Catalog, id: String) = catalog.nodeOrNull(id)?.string("configurationRevision", id)
        // Re-selecting a group option also changes the revision, even when the compiled tunnel is identical.
        internal fun retainedSelectionChanged(wasRunning: Boolean, before: Catalog, after: Catalog) =
            wasRunning && (before.selected != after.selected ||
                revision(before, before.selected) != revision(after, after.selected))
        /** The core stayed up, but the catalog no longer describes the server just checked.
         *  As on a path change, keep the recovery budget and discard any pending verdict. */
        internal fun resetRetainedChecks(checks: PathChecks, recovery: Automation, time: Double, server: String) {
            checks.liveness.reset()
            checks.transfer.started(time, server)
            recovery.pathMoved(time)
        }
        /** The running core's server as the checks that restart it count it ([LivenessCheck], [TransferCheck]): the server it
         *  uses ([inUse]: the selected one, or a provider group's active member, [Engine.coreServer]) and the revision the core's
         *  start [carried] for it ([Engine.checkedRevision]), else the [catalog]'s. A refresh that kept the core, which the
         *  selection then followed to the refreshed server, leaves the core on the old revision: what its checks found counts
         *  for that one, and a restart, which brings the new one, starts that afresh. */
        internal fun runningServer(catalog: Catalog, carried: Map<String, String>?, inUse: String = catalog.selected) =
            inUse + ":" + Engine.checkedRevision(catalog, inUse, "activeProxy", carried, inUse)

        /** Consumes [current] for an approval command. Clears it (via [clear]) whether valid or expired/mismatched so an
         *  expired approval dialog never stays stuck; calls [onExpired] before throwing `approval_expired`. */
        internal fun takeApproval(
            current: Approval?,
            isResource: Boolean,
            token: String,
            revision: Long,
            time: Double,
            clear: () -> Unit,
            onExpired: () -> Unit = {},
            domain: (String, JSONObject) -> JSONObject = Native::domain,
        ): Approval {
            val value = current ?: throw AppFailure("approval_expired")
            val verdict = domain(
                "approvalEligibility",
                obj(
                    "hasEntry" to true,
                    "tokenMatches" to (value.token == token),
                    "subjectMatches" to (isResource == value.command.isNotEmpty()),
                    "formatMatches" to true,
                    "revisionMatches" to (!isResource || value.base == revision),
                    "now" to time,
                    "expiresAt" to value.expires,
                    "strictExpiry" to false,
                    "clearOnMismatch" to true,
                ),
            )
            if (verdict.optBoolean("consume")) clear()
            if (!verdict.optBoolean("allowed")) {
                onExpired()
                throw AppFailure("approval_expired")
            }
            return value
        }

        /** Signature used by [publish] to decide whether [AppState] changed and must be republished. */
        internal fun publishSignature(
            loading: Boolean,
            edits: Long,
            approvalWarning: JSONObject?,
            automationStatus: String,
            whitelist: Boolean,
            connection: String,
            trafficState: String?,
            privateDnsHost: String?,
            policySequence: Long = -1L,
            usingPreviousConfig: Boolean = false,
            runningCatalogRevision: Long = 0L,
            pendingCatalogRevision: Long = 0L,
            installedPolicyRevision: Long = 0L,
            isPolicySession: Boolean = false,
            policySnapshotError: String? = null,
            uncheckable: Boolean = false,
            activeNode: String? = null,
            retryingGroup: Boolean = false,
            serverUnused: Boolean = false,
        ): String = listOf(
            loading, edits, approvalWarning, automationStatus, whitelist, connection, trafficState, privateDnsHost,
            uncheckable, activeNode, retryingGroup, serverUnused,
            policySequence, usingPreviousConfig, runningCatalogRevision, pendingCatalogRevision,
            installedPolicyRevision, isPolicySession, policySnapshotError,
        ).joinToString("\u0000")

        /** Requires ALL concurrency guard identifiers for a live VPN `selectPolicyMember` or `checkPolicyGroup` command. */
        internal fun requireLivePolicyGuards(args: JSONObject): LivePolicyGuards {
            val session = (args.opt("session") as? String)?.takeIf { it.isNotEmpty() && it.none(Char::isISOControl) }
                ?: throw AppFailure(PolicyRouting.ERR_REVISION_CONFLICT)
            val expectedRev = RoutingExplain.strictNonNegativeLong(args, "expectedRevision")
                ?: throw AppFailure(PolicyRouting.ERR_REVISION_CONFLICT)
            val expectedGen = RoutingExplain.strictNonNegativeLong(args, "expectedGroupGeneration")
                ?: throw AppFailure(PolicyRouting.ERR_REVISION_CONFLICT)
            return LivePolicyGuards(session, expectedRev, expectedGen)
        }

        /**
         * Executes the `checkPolicyGroup` repository command against [policy]: rejects caller URLs and
         * requires the complete live concurrency guards, which the core compares.
         */
        internal fun executeCheckPolicyGroup(
            args: JSONObject,
            fallbackId: String,
            policy: Engine.PolicySessionController,
        ): JSONObject {
            if (args.has("url") || args.has("target")) throw AppFailure("invalid_input")
            val groupId = args.string("groupId").ifEmpty { fallbackId }
            if (groupId.isEmpty()) throw AppFailure("invalid_input")
            val guards = requireLivePolicyGuards(args)
            return policy.checkPolicyGroup(groupId, guards.session, guards.expectedRevision, guards.expectedGroupGeneration)
        }

        /**
         * Captures revision labels into [target] without EVER overwriting an existing revision or binding
         * a newer pending [source] catalog to an older installed [manifestRevision].
         */
        internal fun recordRevisionLabels(
            target: MutableMap<Long, PolicyRevisionLabels>,
            source: Catalog,
            manifestRevision: Long = 0L,
            exactInstall: Boolean = false,
        ) {
            if (!source.hasPolicyState && source.policyGroups.isEmpty() && manifestRevision <= 0L) return
            if (exactInstall) {
                if (source.revision > 0L && !target.containsKey(source.revision)) {
                    target[source.revision] = PolicyRevisionLabels.capture(source, source.revision)
                }
                if (manifestRevision > 0L && (source.revision == 0L || manifestRevision == source.revision) && !target.containsKey(manifestRevision)) {
                    target[manifestRevision] = PolicyRevisionLabels.capture(source, manifestRevision)
                }
                return
            }
            // Reconciliation / read paths: only capture when source revision matches manifestRevision (or no manifestRevision given),
            // and never overwrite an already-captured historical revision.
            if (source.revision > 0L && (manifestRevision <= 0L || manifestRevision == source.revision) && !target.containsKey(source.revision)) {
                target[source.revision] = PolicyRevisionLabels.capture(source, source.revision)
            }
        }

        /**
         * Builds the redacted diagnostics export document (Plan §2.5).
         * Carries ONLY allowlisted counters, strategies, states, and bounded reason codes;
         * excludes server/group labels, IDs, endpoints, domains, IPs, URLs, credentials, and historical connection labels.
         */
        internal fun buildDiagnostics(
            catalog: Catalog,
            state: AppState,
            coreVersion: String,
            automationStatus: String,
            settings: JSONObject = catalog.data.mapObject("settings"),
            appVersion: String = BuildConfig.VERSION_NAME,
            sdk: Int = Build.VERSION.SDK_INT,
        ): JSONObject {
            val live = PolicyLiveSnapshot.parse(
                raw = state.policyGroupsSnapshot,
                connected = state.connection == "connected",
                expectPolicySession = state.isPolicySession,
                catalogRevision = catalog.revision,
                runningCatalogRevision = state.runningCatalogRevision,
                installedPolicyRevision = state.installedPolicyRevision,
                usingPreviousConfig = state.usingPreviousConfig,
                snapshotError = state.policySnapshotError,
            )
            return obj(
                "version" to 1,
                "appVersion" to appVersion,
                "platform" to "android",
                "sdk" to sdk,
                "core" to coreVersion,
                "connection" to state.connection,
                "error" to state.error,
                "sourceCount" to catalog.sources.size,
                "nodeCount" to catalog.nodes.size,
                "routingCount" to catalog.routes.size,
                "systemVPN" to settings.optBoolean("xrayTunEnabled", true),
                "perAppMode" to settings.string("perAppMode", "off"),
                "metrics" to state.metrics,
                "automation" to automationStatus,
                "recentIssues" to JSONArray(state.issues.map { it.copy().apply { remove("apps") } }),
                "policy" to PolicyDiagnosticsSummary.build(
                    catalog = catalog,
                    liveSnapshot = live,
                    usingPreviousConfig = state.usingPreviousConfig,
                    runningCatalogRevision = state.runningCatalogRevision,
                    pendingCatalogRevision = state.pendingCatalogRevision,
                ),
            )
        }
        /** A test of [nodeID] that ended with [error], as the server row and the test screen read it: one refused because no
         *  check names the server's XDNS outbound ([Engine.uncheckable]) is marked "uncheckable", as it is unknown, not failed. */
        internal fun pingFailure(nodeID: String, error: Exception, timestamp: Double): JSONObject =
            obj("nodeId" to nodeID, "status" to "failed", "error" to ((error as? AppFailure)?.code ?: "operation_failed"), "timestamp" to timestamp).apply {
                (error as? AppFailure)?.apps?.takeIf { it.isNotEmpty() }?.let { put("apps", JSONArray(it)) }
                if (Engine.uncheckable(error)) put("uncheckable", true)
            }

        /** Runs a routing profile's managed domain list refresh (when [hasManaged] and not yet completed) followed by geofile
         *  refresh. Returns a [RoutingRefreshPause] if either step requires approval so resuming continues cleanly. */
        internal fun runRoutingRefresh(
            hasManaged: Boolean,
            args: JSONObject,
            refreshManaged: () -> Unit,
            refreshGeofiles: () -> Unit,
        ): RoutingRefreshPause? {
            var nextArgs = args
            if (hasManaged && !nextArgs.optBoolean("managedDone")) {
                try { refreshManaged() }
                catch (review: ResourceReview) { return RoutingRefreshPause(review, nextArgs) }
                nextArgs = nextArgs.copy().put("managedDone", true)
            }
            return try { refreshGeofiles(); null }
            catch (review: ResourceReview) { RoutingRefreshPause(review, nextArgs) }
        }

        /** Strips line breaks from single-line name inputs (such as pasted multiline text). */
        internal fun singleLineName(text: String): String = text.replace("\r\n", " ").replace('\r', ' ').replace('\n', ' ')

        /** Delegates cancelled/stale-revision refresh guards to Rust `catalogMutation` (`refreshPlan`) so a cancelled
         *  or stale refresh never replaces a newer catalog or discards the last usable server. */
        internal fun checkRefreshGuard(
            expectedGeneration: Long,
            currentGeneration: Long,
            expectedRevision: Long,
            currentRevision: Long,
            domain: (String, JSONObject) -> JSONObject = Native::domain,
        ) {
            if (expectedGeneration != currentGeneration) {
                val plan = CatalogMutation.refreshOutcome("cancelled", expectedRevision, currentRevision, domain = domain)
                if (!plan.apply) throw AppFailure("cancelled")
            }
            if (expectedRevision != currentRevision) {
                val plan = CatalogMutation.refreshOutcome("staleRevision", expectedRevision, currentRevision, domain = domain)
                if (!plan.apply) throw AppFailure("cancelled")
            }
        }

        /** Validation problem code for a server or subscription name, or null when valid (matching [name]). */
        internal fun nameProblem(text: String): String? {
            val trimmed = text.trim()
            return when {
                trimmed.isEmpty() -> "empty"
                trimmed.length > 1024 -> "too_long"
                trimmed.any(Char::isISOControl) -> "control"
                else -> null
            }
        }
    }
    private var automation = Automation(JSONObject())
    private val probeStarts = ProbeStarts()
    /** Only listed apps lost its last installed app while connected, and the connection the user has stays up with no app in
     *  it ([packagesChanged]). Recovery and failover restart that connection as it is, where a Connect refuses it; a Connect,
     *  a Disconnect, the VPN's end or a listed app installed again ends it. */
    private var withoutListedApp = false
    /** The app paused the connection for sleep and is now retrying wake-from-sleep reconnect until it succeeds or exhausts. */
    private var wakeResuming = false
    private var approval: Approval? = null
    /** Routes whose background refresh raised an approval, until when the other routes go first. A subscription's wait is stored
     *  with it ([Catalog.awaitApproval]). */
    private val approvalBackoff = mutableMapOf<String, Double>()
    /** Counts changes to [catalog], so that publishing copies it only when it changed. */
    private var edits = 0L
    private var copied = -1L
    private val mutable = MutableStateFlow(AppState())
    val state = mutable.asStateFlow()
    private val ready = CompletableDeferred<Unit>()
    init {
        scope.launch {
            var refresh = false
            mutex.withLock {
                open()
                try {
                    publish(loading = false)
                    // Android restarts a killed sticky service as a background start and stops it again, so the
                    // next process start brings back a VPN the system ended along with its process, before anyone awaits it.
                    runCatching { if (endedWhileConnected()) app.startForegroundService(Intent(app, ElarniVpnService::class.java)) }
                        .onFailure { report(AppFailure("foreground_start_denied")) }
                    refresh = backgroundWork()
                } finally { ready.complete(Unit) }
            }
            // Outside the lock: a refresh job this start serves is waiting for it.
            app.scheduleRefresh(refresh)
        }
    }
    /** Opens the saved catalog, under the lock. A failure leaves the placeholder in memory and says why. */
    private fun open() {
        try {
            openCatalogFromStore(store::load, store::hasPending, store::clearPending)?.let { (recovered, hadInlinePending) ->
                // Recovery publishes only the last committed configuration, never an interrupted candidate.
                catalog = recovered
                // Before validation, which derives the DNS flag from the mode and so hides the old pair.
                val dnsMigrated = catalog.migrateDNS()
                val feedMigrated = catalog.migrateUpdateFeed()
                if (catalog.dropRefusedSettings()) store.keepOriginal()
                catalog.validate()
                // A catalog that allowed external control before keys existed gets one, which Settings shows.
                if (dnsMigrated or feedMigrated or catalog.migrateSessionLimits() or catalog.ensureControlKey() or hadInlinePending) persist(catalog)
            }
            automation = Automation(catalog.data.mapObject("automationEpisode"))
            automation.intent = catalog.data.optBoolean("connectionIntent")
            val health = PolicyRouting.summarizePolicyHealth(catalog)
            mutable.update { it.copy(
                usingPreviousConfig = false,
                policyRepairSummary = health.takeIf { h -> h.hasIssues }?.toJson(),
                runningCatalogRevision = catalog.revision,
                pendingCatalogRevision = catalog.revision,
            ) }
            retireAssets()
        } catch (error: Exception) {
            val failure = code(error)
            // An event like a report's, without a recent issue.
            loadFailed = true; storageFailure = failure; mutable.update { reported(it, failure, null, null) }
        }
    }
    /** The saved catalog failed to open only because storage was unavailable, which can pass: [retryOpen] tries again. */
    val catalogUnavailable get() = loadFailed && storageFailure == "storage_unavailable"
    /** A start at boot ("boot") or by Always-on ("alwaysOn") that storage that could not open ended; a [retryOpen] that
     *  opens it starts again. */
    private var blockedStart: String? = null
    /** The Retry of a saved catalog that storage could not open: a Keystore that failed for a moment opens it now. The start
     *  the failure ended then runs: a VPN the system ended along with its process comes back, as at a process start, and
     *  one at boot or by Always-on connects, unless a Stop came since. The user is there to see it, so that start shows its
     *  failure at once, as a Connect does. */
    suspend fun retryOpen() = openAgain(reset = false)
    /** The Reset of a saved catalog that does not open: an empty one takes its place ([EncryptedStore.startOver]). Storage
     *  that failed for a moment may open it by now, as Retry does; then it stays. */
    suspend fun reset() = openAgain(reset = true)
    private suspend fun openAgain(reset: Boolean) {
        ready.await()
        var refresh = false
        var resume = false
        mutex.withLock {
            if (if (reset) !loadFailed else !catalogUnavailable) return
            if (!reopen() && !(reset && startOver())) return
            // A Stop meanwhile holds, although the placeholder could not save it.
            if (!stopRequested.get()) {
                var restored = false
                runCatching { if (endedWhileConnected()) { restored = true; app.startForegroundService(Intent(app, ElarniVpnService::class.java)) } }
                    .onFailure { report(AppFailure("foreground_start_denied")) }
                // The boot's start follows the setting the catalog holds, as boot() does.
                resume = !restored && when (blockedStart) {
                    "boot" -> catalog.settings.optBoolean("launchAtBoot") && catalog.selected.isNotEmpty()
                    else -> blockedStart == "alwaysOn"
                }
            }
            blockedStart = null
            refresh = backgroundWork()
        }
        app.scheduleRefresh(refresh)
        // Outside the lock, which it takes.
        if (resume) runConnectReporting({ requestConnect(false) }, ::report, ignoreCancelledFailure = false)
    }
    /** Opens the stored catalog in place of the one that failed to open, under the lock; false when it fails again. */
    private fun reopen(): Boolean {
        val failure = storageFailure
        // The placeholder is gone once the saved catalog opens; a migration it needs saves again.
        loadFailed = false; storageFailure = null; catalog = Catalog.empty()
        open()
        if (loadFailed) return false
        // Publishing copies the catalog only when the edits counter moved.
        edits++
        mutable.update { it.copy(error = it.error.takeUnless { error -> error == failure }) }
        // The opened catalog's automation is new and knows no network; no callback comes until the network changes.
        observeNetwork()
        publish()
        return true
    }
    private fun startOver(): Boolean {
        try { store.startOver(PolicyRouting.journalEnvelope(committed = Catalog.empty().data)) } catch (error: AppFailure) { report(error); return false }
        blockedStart = null
        return reopen()
    }
    private fun endedWhileConnected(): Boolean {
        // Without its service the VPN was already down: a failed Connect, a reboot or an earlier start that stayed down.
        if (!automation.intent || storageFailure != null || !app.serviceHeld) return false
        val exit = app.getSystemService(ActivityManager::class.java).getHistoricalProcessExitReasons(app.packageName, 0, 1).firstOrNull() ?: return false
        // Only an exit in this boot: a reboot follows launchAtBoot, and a force stop or an update stays down.
        val booted = System.currentTimeMillis() - android.os.SystemClock.elapsedRealtime()
        if (exit.timestamp <= booted) return false
        if (exit.reason in listOf(ApplicationExitInfo.REASON_SIGNALED, ApplicationExitInfo.REASON_LOW_MEMORY,
            ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE, ApplicationExitInfo.REASON_DEPENDENCY_DIED, ApplicationExitInfo.REASON_OTHER)) return true
        if (exit.reason !in listOf(ApplicationExitInfo.REASON_CRASH, ApplicationExitInfo.REASON_CRASH_NATIVE, ApplicationExitInfo.REASON_EXIT_SELF, ApplicationExitInfo.REASON_ANR)) return false
        // A crash (a Go panic exits the process itself) comes back at most once in 10 minutes, so one that recurs cannot loop.
        val restores = app.getSharedPreferences("watch", android.content.Context.MODE_PRIVATE)
        val time = System.currentTimeMillis()
        if (time - restores.getLong("crashRestoredAt", 0) in 0 until CRASH_RESTORE_MS) return false
        return restores.edit().putLong("crashRestoredAt", time).commit()
    }
    /** Whether the background job has anything to do: a subscription or route list to refresh, or an expiry to remind of. */
    private fun backgroundWork() = catalog.sources.any { it.has("url") || catalog.settings.optBoolean("expiryReminders") && it.mapObject("metadata").has("expire") } ||
        catalog.routes.any { !it.isNull("nextManagedRefreshAt") || !it.isNull("nextGeoRefreshAt") } ||
        // The job also looks for a release to install by itself.
        !BuildConfig.ELARNI_RECORDING && catalog.settings.optBoolean("autoUpdate") && catalog.settings.string("updateFeedURL").isNotEmpty()
    // Retiring superseded asset directories is best-effort: a busy or locked directory stays for the next sweep
    // rather than failing startup (open) or rolling back a committed save (apply).
    private fun retireAssets() {
        runCatching { assets.retire(catalog.routes.flatMap { listOf(it.string("assetRevision"), it.string("originalAssetRevision")) }.toSet()) }
    }
    suspend fun awaitReady() = ready.await()
    private fun check(generation: Long, ended: () -> Boolean = { false }) { if (generation != epoch.get() || ended()) throw AppFailure("cancelled") }
    private fun code(error: Exception): String = when {
        error is AppFailure -> error.code
        else -> "operation_failed"
    }
    /** Makes [error] the state's error; [refused] marks it as a refused command's ([execute]), and any other report clears the mark. */
    fun report(error: Exception, source: String? = null, refused: String? = null) {
        val code = code(error)
        // The apps it names stay with it: a recent issue names those it named when it failed, not those of the catalog now.
        val apps = (error as? AppFailure)?.apps.orEmpty()
        val issue = obj("code" to code, "timestamp" to now()).apply { if (apps.isNotEmpty()) put("apps", JSONArray(apps)) }
        mutable.update { reported(it, code, source, refused, issue, apps) }
    }
    /** Updates observable tunnel and lockdown state for Compose screens (such as RoutingPathScreen). */
    fun syncTunnelState(tunnelOpen: Boolean, keepDiscovery: Boolean, lockdown: Boolean? = null) {
        mutable.update { current ->
            val nextLockdown = lockdown ?: current.lockdown
            if (current.tunnelOpen == tunnelOpen && current.keepDiscovery == keepDiscovery && current.lockdown == nextLockdown) current
            else current.copy(tunnelOpen = tunnelOpen, keepDiscovery = keepDiscovery, lockdown = nextLockdown)
        }
    }
    /** The state's error is no longer [code], if it still is: the app showed that notice ([notices]). A newer error stays. */
    fun clearError(code: String) = mutable.update { it.copy(error = it.error.takeUnless { error -> error == code }) }
    /** Records a pending one-shot notice for a per-app target whose hostname failed DNS resolution. */
    private fun reportPerAppTargetUnresolved() {
        val issue = obj("code" to "per_app_target_unresolved", "timestamp" to now())
        mutable.update { reportedPerAppTargetUnresolved(it, issue) }
    }
    /** Clears the pending unresolved-target notice once the UI showed [event], or unconditionally when [event] is null. */
    fun clearPerAppTargetUnresolved(event: Long? = null) = mutable.update { clearedPerAppTargetUnresolved(it, event) }
    private var published: String? = null
    /** Bounded private in-memory map of policy revision -> server/group display labels for immutable historical connection exits. */
    private val revisionLabels = object : LinkedHashMap<Long, PolicyRevisionLabels>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Long, PolicyRevisionLabels>) = size > 16
    }
    private val directSourcesCache = object : LinkedHashMap<String, RoutingExplainResult<List<DirectSourceView>>>(8, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, RoutingExplainResult<List<DirectSourceView>>>) = size > 8
    }
    private fun captureRevisionLabels(source: Catalog, manifestRevision: Long = 0L, exactInstall: Boolean = false) {
        synchronized(revisionLabels) {
            recordRevisionLabels(revisionLabels, source, manifestRevision, exactInstall)
        }
    }
    internal fun revisionLabelsSnapshot(): Map<Long, PolicyRevisionLabels> = synchronized(revisionLabels) { LinkedHashMap(revisionLabels) }
    /** Reads private connection history off the repository mutex and attaches immutable dispatch-time historical exit labels. */
    fun readConnectionsSnapshot(epoch: Long = 0L, after: Long = 0L): JSONObject {
        val raw = engine.readConnections(epoch, after)
        return ConnectionHistoryResolver.annotateConnections(raw, revisionLabelsSnapshot(), Catalog(mutable.value.catalog))
    }
    private fun publish(loading: Boolean = mutable.value.loading) {
        // The 2 s tick publishes too; an unchanged state must not re-parse the
        // catalog, recompose the UI or repost the tile and notification.
        val snap = mutable.value
        val uncheckable = engine.uncheckable(catalog, engine.coreServer(catalog))
        val signature = publishSignature(loading, edits, approval?.warning, automation.status, automation.whitelist,
            snap.connection, snap.trafficState, engine.privateDnsHost,
            snap.policyGroupsSnapshot?.optLong("policySequence", -1L) ?: -1L,
            snap.usingPreviousConfig, snap.runningCatalogRevision, snap.pendingCatalogRevision,
            snap.installedPolicyRevision, snap.isPolicySession, snap.policySnapshotError,
            uncheckable = uncheckable, activeNode = snap.activeNode, retryingGroup = snap.retryingGroup, serverUnused = engine.serverUnused)
        if (signature == published) return
        published = signature
        // The core reads its log level as it records, so the saved one applies without a reconnect.
        runCatching { Native.call("setLogLevel", obj("level" to catalog.settings.string("logLevel", "warning"))) }
        // The DNS tunnel labels go with the catalog they describe, read once per change and server revision ([DnsTunnels]).
        val changed = copied != edits
        val copy = if (!changed) mutable.value.catalog else catalog.data.copy().also { copied = edits }
        val dnsTunnels = if (!changed) mutable.value.dnsTunnels else engine.dnsTunnels.of(catalog)
        mutable.update { it.copy(catalog = copy, loading = loading, privateDnsHost = engine.privateDnsHost,
            approval = approval?.warning?.copy(), automationStatus = automation.status, whitelistMode = automation.whitelist,
            dnsTunnels = dnsTunnels, uncheckable = uncheckable, serverUnused = engine.serverUnused) }
        // Whatever changed what the state shows may have work for the monitor that its long wait would hold back.
        wake()
        app.refreshTile()
        Widgets.refresh(app, mutable.value)
        WiFiRule.sync(app, catalog)
        engine.service?.updateNotification(mutable.value.connection)
    }
    private fun persist(
        value: Catalog,
        candidate: Catalog? = null,
        kind: PolicyRouting.TransactionKind = PolicyRouting.TransactionKind.MUTATION,
        sourceId: String? = null,
    ) {
        // Saving marks the catalog changed for publish(), even when the save fails.
        edits++
        if (loadFailed) return
        persistCatalog(store::save, store::savePending, store::clearPending, value, candidate, kind, engine.running, sourceId)
    }
    private fun state(value: String) {
        if (value != mutable.value.connection) {
            livenessCheck.reset()
            resetSleepClock(running = value == "connected")
            if (value == "connected") transfer.started(Automation.clock(), runningServer()) else transfer.stopped()
        }
        // A new start counts from zero again; keep clearing the sampler and changing the connection atomic with [sampleTraffic].
        val connected = value == "connected"
        val sessionLive = isSessionLive(value, engine.running, engine.providerSelector)
        if (!sessionLive) synchronized(revisionLabels) { revisionLabels.clear() }
        synchronized(sampling) {
            val kept = connected && mutable.value.connection == "connected"
            if (!kept) trafficSampler.reset()
            mutable.update {
                transitionConnectionState(
                    current = it,
                    value = value,
                    engineRunning = engine.running,
                    providerSelector = engine.providerSelector,
                    activeNode = engine.activeNode,
                    isPolicySession = engine.isPolicySession,
                    policyGroupsSnapshot = engine.policyGroupsSnapshot,
                )
            }
        }
        publish()
    }
    /** Whether the app's screen is in front (MainActivity sets it), where Home shows the speed. */
    @Volatile var inFront = false
        set(value) { field = value; if (value) { wake(); reconcilePolicyGroups() } }
    /** Seconds the monitor's loops wait now ([tickWait]); a pass that could not look comes again after [TICK]. */
    @Volatile private var tickPause = TICK
    @Volatile private var trafficPause = TICK
    /** Ends the monitor's wait: the next [tick] and [trafficTick] run now. For whatever a long wait must not hold back: the
     *  core stopped or changed servers by itself (the core's listener), the network changed, the state the app publishes
     *  changed, the app or the screen came on. It decides nothing itself: the tick reads everything again. Safe from any
     *  thread. */
    fun wake() { tickWakes.trySend(Unit); trafficWakes.trySend(Unit) }
    /** Notified by Go's independent `PolicyListener` or foreground resume: refreshes `policyGroupsSnapshot` off the UI thread
     *  without touching global Recovery (`followCore` / `selectedNodeId` / `livenessCheck`). */
    fun policyChanged() = reconcilePolicyGroups()
    fun reconcilePolicyGroups() {
        scope.launch {
            ready.await()
            mutex.withLock {
                if (!engine.running || !engine.isPolicySession) {
                    if (mutable.value.isPolicySession || mutable.value.policyGroupsSnapshot != null || mutable.value.policySnapshotError != null) {
                        mutable.update { it.copy(isPolicySession = false, installedPolicyRevision = 0L, policyGroupsSnapshot = null, policySnapshotError = null) }
                        publish()
                    }
                    return@withLock
                }
                val read = runCatching { engine.readPolicyGroups() }
                read.onSuccess { snap ->
                    val rev = snap.optLong("revision", 0L)
                    captureRevisionLabels(catalog, rev)
                    mutable.update { it.copy(
                        isPolicySession = true,
                        installedPolicyRevision = if (rev > 0L) rev else it.installedPolicyRevision,
                        policyGroupsSnapshot = snap.copy(),
                        policySnapshotError = null,
                    ) }
                }.onFailure { err ->
                    mutable.update { it.copy(
                        isPolicySession = true,
                        policySnapshotError = (err as? AppFailure)?.code ?: PolicyRouting.ERR_POLICY_INVALID,
                    ) }
                }
                publish()
            }
        }
    }
    /** Waits until the next [tick] is due (at most [maxWaitMs] ms) or [wake] ends the wait. */
    suspend fun awaitTick(maxWaitMs: Long = Long.MAX_VALUE) {
        val wait = tickWaitMs(tickPause, maxWaitMs)
        if (wait > 0L) withTimeoutOrNull(wait) { tickWakes.receive() } else tickWakes.tryReceive()
    }
    /** Waits until the next [trafficTick] is due or [wake] ends the wait. */
    suspend fun awaitTrafficTick() { withTimeoutOrNull((trafficPause * 1000).toLong()) { trafficWakes.receive() } }
    /** The wait after the tick that started at [start] and ends now, under the lock ([tickWait]). The checks named as
     *  due are those the next tick would run, each under the tick's own condition for it: one left out here is at most
     *  [calmTick] late. [coreSelects]: the core runs its own transfer checks. */
    private fun tickWait(coreSelects: Boolean, start: Double, nativeRead: Boolean = false, nativeState: CoreState? = null): Double {
        val state = mutable.value; val time = Automation.clock()
        val failover = (catalog.data.optJSONObject("automation") ?: Automation.defaults()).optBoolean("enabled")
        val canCheck = attributable(nativeRead, nativeState)
        val due = when {
            !engine.running -> listOf(automation.rearmAt)
            !automation.online -> emptyList()
            else -> coreChecksDue(canCheck,
                if (failover && wantsRecovery() && !automation.sleeping) automation.healthAt ?: time else null,
                if (livenessCheck.at == null || !failover) livenessCheck.at?.plus(Automation.livenessInterval) ?: time else null,
                if (TransferCheck.targets.length() > 0 && !coreSelects) transfer.dueAt else null) +
                engine.nextEndpointRecoveryAt()
        }
        return tickWait(TickView(inFront, engine.running, state.connection, pending = waiting != null || moveCheck != null || wakeResuming,
            troubled = coreTroubled(canCheck, state, transfer, automation),
            online = automation.online, sleeping = automation.sleeping, exhausted = automation.exhausted, due = due), time, start)
    }
    /** Guards [trafficSampler] and its ordering with [state] transitions: the tick reads the counters without the lock too ([sampleTraffic]). */
    private val sampling = Any()
    private val trafficSampler = TrafficSampler()
    private var livenessUplink = 0L
    /** The liveness checks of the running core that restart it, against the network path they ran on. */
    private val livenessCheck = LivenessCheck()
    /** The network callbacks' state ([ElarniApplication]); its path generation advances, outside this lock, as the callback
     *  accepts a change of the core's sockets' path. */
    val watch = NetworkWatch()
    private val sleepClock = SleepClock()
    private fun resetSleepClock(running: Boolean = false) {
        val nowMs = SystemClock.elapsedRealtime()
        val power = if (running) app.getSystemService(PowerManager::class.java) else null
        val asleep = power?.isInteractive == false
        val idle = power?.isDeviceIdleMode == true
        synchronized(sleepClock) { sleepClock.seed(nowMs, asleep = asleep, idle = idle) }
    }
    /** Resets accumulated sleep after a real network change already called [LibXray.socketPathChanged]. */
    fun noteSocketPathNotified() {
        val nowMs = SystemClock.elapsedRealtime()
        synchronized(sleepClock) { sleepClock.noteReset(nowMs) }
    }
    /** Processes a change of the path the core's sockets take that the network callback reported ([NetworkWatch.generation]):
     *  liveness failures, stalls and a transfer check still running on the old path, and recovery's health failures and
     *  retry, say nothing about the new one, which is checked afresh ([PathChecks]). Under the lock, at each tick, network
     *  pass and check result, as the callback does not wait for it. */
    private fun followPath() {
        if (!pathChecks.follow(watch.generation, automation, engine.running, Automation.clock())) return
        if (engine.running) engine.onEndpointRecoveryNetworkChanged(watch.generation, Automation.clock(), automation.online)
        if (mutable.value.stalled != transfer.confirmed) { mutable.update { it.copy(stalled = transfer.confirmed) }; publish() }
    }
    /** The running core's transfer checks; two stalls in a row show and fail its health check. */
    private val transfer = TransferCheck()
    /** The checks [followPath] starts over on a newer path. */
    private val pathChecks = PathChecks(livenessCheck, transfer)
    private val crashRestarts = CrashRestarts()
    // The downlink proves nothing: listener replies and direct routes move it while the server is gone.
    private fun uplink() = Native.call("getRuntimeMetrics").optLong("uplinkBytes")
    // The counter restarts with the core, so each reading is the next baseline.
    private fun uplinkGrew(): Boolean { val now = uplink(); return (now > livenessUplink).also { livenessUplink = now } }
    // "connected" means only that the core runs. Checks the server once after Connect, then each
    // interval while traffic leaves or the last check failed, and says whether it probed. A server that
    // passed traffic and then failed two checks in a row gets a new core, as on desktop; failover has its own path.
    // A check that ended after the core's sockets moved to another path is dropped, and the next tick checks that path.
    // A server no check through the core says anything of is not checked ([Engine.uncheckable]): an XDNS one, whose outbound
    // none names, or one the core did not start with; a refused check is no failed one, which would restart the core over and over.
    private suspend fun liveness(catalog: Catalog, generation: Long, nativeRead: Boolean = false, nativeState: CoreState? = null): Boolean {
        if (!attributable(nativeRead, nativeState)) return false
        val last = livenessCheck.at
        if (last != null) {
            if (Automation.clock() - last < Automation.livenessInterval) return false
            if (mutable.value.liveness == "ok" && !uplinkGrew()) { livenessCheck.at = Automation.clock(); return false }
        }
        val targets = livenessTargets(catalog)
        val begun = watch.generation
        // The server the core uses: a provider group's core may use another than the selected one.
        val server = engine.coreServer(catalog)
        val keys = catalog.nodeOrNull(server)?.let { Catalog.probeKeys(it) }.orEmpty()
        var reused = nativeRead
        val attempt = spacedProbeAttempt(targets, keys, probeStarts, { android.os.SystemClock.elapsedRealtime() }, checkActive = { check(generation) }) { target ->
            val useBefore = reused; reused = false
            engine.probe(catalog, server, target.copy().put("protocol", "activeProxy").put("method", "GET").put("timeout", 5),
                hasNative = useBefore, nativeBefore = nativeState)
        }
        check(generation)
        followPath()
        if (!countsLivenessAttempt(livenessCheck, begun, attempt)) return true
        // A group's core that moved meanwhile: the check was of the server it left, which the next tick forgets.
        if (engine.providerSelector && coreRead()?.active.let { it != null && it != coreActive?.second }) return true
        // The restart goes with the path it was decided on, and a newer one drops it before the core stops.
        val shouldRestart = applyLivenessProbeOutcome(
            attempt = attempt,
            online = automation.online,
            connectionWanted = connectionWanted(),
            failoverEnabled = catalog.data.mapObject("automation").optBoolean("enabled"),
            onCut = { if (livenessCheck.at != null) livenessCheck.at = Automation.clock() },
            onMeasured = ::checked,
        )
        if (shouldRestart && !engine.providerSelector) restartInTunnel(generation, PathDecision(watch, begun))
        return true
    }
    /** A check that cannot identify the revision of the server the core uses ([Engine.coreServer]: the selected one, or a
     *  provider group's active member) neither runs nor falls due in [tickWait]. */
    private fun attributable(nativeRead: Boolean = false, nativeState: CoreState? = null) = engine.coreServer(catalog).let { server ->
        canCheckSelected(engine.uncheckable(catalog, server), engine.requiresNativeIdentity(catalog), nativeRead, server, nativeState) }
    /** Shows a check of the connected server and says whether its core should restart; the traffic baseline starts after the check's own requests. */
    private fun checked(ok: Boolean): Boolean {
        if (!engine.running || mutable.value.connection != "connected") return false
        livenessUplink = uplink()
        val dead = livenessCheck.checked(runningServer(), ok, Automation.clock())
        mutable.update { it.copy(liveness = if (ok) "ok" else "noTraffic", noTrafficSince = if (ok) null else it.noTrafficSince ?: System.currentTimeMillis()) }
        if (!ok) transfer.noTraffic()
        publish()
        return dead
    }
    /** The server a provider group's core used at the last tick ([forgetChecks] when it moves). */
    private var coreActive: Triple<Map<String, String>, String, Int?>? = null
    /** The core's last ask to look up its missing servers' names again, and whether a restore runs ([Engine.restore]). */
    private var coreResolve: Pair<String, Long>? = null
    private val restoring = java.util.concurrent.atomic.AtomicBoolean(false)
    /** The running core moved to another of the servers it was started with ([Engine.coreNodes]): the selection follows it
     *  without a start, as recovery's own move does with one, so the next start begins from the server that works. A review
     *  that waits was built on the server that was left, and lapses as it does when recovery moves. */
    private fun followCore(id: String, time: Double) {
        if (catalog.nodeOrNull(id)?.string("format") != "xrayProfile") return
        val candidate = catalog.copy(); candidate.data.put("selectedNodeId", id)
        // The tunnel runs on that server either way; a failed save leaves the next start to the server that was left.
        runCatching { persist(candidate) }.onFailure { if (it is Exception) report(it) }
        catalog = candidate; revision++; approval = null
        forgetChecks(time)
    }
    /** The server that was left: its checks say nothing of the one the core uses now. A provider group's [servers], those the
     *  core left and took, lose every check, which may have gone through it while it moved (a command's, before this tick). */
    private fun forgetChecks(time: Double, servers: Set<String> = emptySet()) {
        automation.coreSwitch(time); automation.healthy(time)
        livenessCheck.reset(); transfer.started(Automation.clock(), runningServer())
        mutable.update { value -> value.copy(liveness = null, noTrafficSince = null, stalled = false,
            pings = forgetServers(value.pings, servers), exits = forgetServers(value.exits, servers)) }
        publish()
    }
    /** The server the running core uses and its revision: a restart for a stall counts per server. */
    private fun runningServer() = runningServer(catalog, engine.carriedRevisions, engine.coreServer(catalog))
    /** The running provider group's core as it reports itself now; null without one. */
    private fun coreRead() = engine.coreNodes?.takeIf { engine.providerSelector }?.let { runCatching { Automation.coreState(Native.call("readFailover"), it) }.getOrNull() }
    /** Records the verdict of the running core's transfer check that ended since the last tick and shows a confirmed stall,
     *  which makes the next health check due now; with [start], begins the next check when it is due. A check takes up to
     *  about 20 s, so it runs on its own coroutine, one at a time, and the tick never waits for it. A check carries the path
     *  generation it began at, and one that ended on an older path than the one published now is dropped before it is
     *  recorded: the new path would take the old one's stall. */
    private var transferNative: CoreState? = null
    private fun transferCheck(time: Double, start: Boolean, nativeRead: Boolean = false, nativeState: CoreState? = null) {
        transfer.takeVerdict(watch.generation)?.let { raw ->
            val started = transferNative.also { transferNative = null }
            val verdict = attributedTransferVerdict(raw, engine.coreServer(catalog), engine.requiresNativeIdentity(catalog), started, nativeState)
            if (transfer.record(verdict, Automation.clock(), uplink())) automation.healthAt = automation.healthAt?.let { minOf(it, Automation.clock()) }
            if (mutable.value.stalled != transfer.confirmed) { mutable.update { it.copy(stalled = transfer.confirmed) }; publish() }
        }
        if (!start || !transfer.due(time) { uplink() }) return
        // Process any published path change first so the new check's generation matches transfer's path.
        followPath()
        val pending = transfer.begin(pathChecks.seen)
        transferNative = nativeState
        // The engine is read here, under the actor's lock; the check itself calls only the core.
        val measure = try { engine.runningTransfer(catalog, hasNative = nativeRead, nativeBefore = nativeState) } catch (_: Exception) { pending.finish(TransferCheck.INCONCLUSIVE); return }
        scope.launch {
            // A cancelled or failed check says nothing about a freeze; it ends either way, or no other would start.
            var verdict = TransferCheck.INCONCLUSIVE
            try { verdict = measure() } catch (_: Exception) { } finally { pending.finish(verdict) }
        }
    }
    fun cancel(): Long { val generation = epoch.incrementAndGet(); Native.cancelOperations(); return generation }
    private val updateEnds = AtomicLong()
    /** The Cancel of a subscription update: it ends the update and the subscription it downloads, but not a start or
     *  restart of the connection, nor the routing files that waits for. */
    fun cancelUpdate() { updateEnds.incrementAndGet(); Native.cancelOperations(method = "fetchSubscription") }
    /** Runs [work] as one subscription update, which the state shows from this call until [work] ends. [work] gets a
     *  check that says whether its Cancel has ended the update since. A Connect or a Stop from elsewhere (the tile,
     *  an automation) interrupts only the download in progress, as [cancel] does for any command. */
    fun subscriptionUpdate(work: suspend (ended: () -> Boolean) -> Unit): Job {
        val generation = updateEnds.get()
        mutable.update { it.copy(updates = it.updates + 1) }
        return scope.launch { work { generation != updateEnds.get() } }.also { job -> job.invokeOnCompletion { mutable.update { it.copy(updates = it.updates - 1) } } }
    }
    private val connectRequests = AtomicLong()
    // Counted first: a restart this cancels must see the newer Connect ([settleCancelled]).
    fun beginConnectionRequest(): Long { connectRequests.incrementAndGet(); stopRequested.set(false); return cancel() }
    fun isCurrentRequest(generation: Long) = generation == epoch.get() && !stopRequested.get()
    fun requestStop(owner: ElarniVpnService? = null, startId: Int? = null) {
        stopRequested.set(true)
        cancel()
        scope.launch {
            ready.await(); mutex.withLock {
                // Only a newer Connect clears the request; the busy bar's Cancel must not drop it.
                if (!stopRequested.get()) return@withLock
                try {
                    runCatching { automation.stop() }
                    catalog.data.put("connectionIntent", false).put("automationEpisode", automation.episode())
                    withoutListedApp = false; wakeResuming = false
                    // Stop remains effective even when persistence becomes unavailable.
                    runCatching { persist(catalog) }.onFailure { if (it is Exception) report(it) }
                    state("disconnecting"); engine.stop(); approval = null
                    // Tunnel-scoped notices speak of the tunnel, which is gone; cleared before Disconnected is shown.
                    clearError("per_app_lockdown_on")
                    clearPerAppTargetUnresolved()
                    state("disconnected")
                    (engine.service ?: owner)?.finish(startId)
                } catch (error: Exception) { state("failed"); report(error) }
            }
        }
    }
    /** [boot]: the start after the device started, which may come before its network can look the server up. */
    suspend fun requestConnect(manual: Boolean = true, generation: Long = beginConnectionRequest(), boot: Boolean = false) = withContext(Dispatchers.IO) {
        ready.await(); mutex.withLock {
            check(generation)
            storageFailure?.let { throw AppFailure(it) }
            if (catalog.selected.isEmpty()) throw AppFailure("no_selection")
            if (catalog.settings.optBoolean("xrayTunEnabled") && VpnService.prepare(app) != null) throw AppFailure("vpn_consent_required")
            if (manual) automation.rearm(Automation.clock())
            stopRequested.set(false)
            if (clearsApprovalOnConnect(isResourceApproval = approval?.command?.isNotEmpty() == true)) approval = null
            automation.intent = true
            withoutListedApp = false; wakeResuming = false
            catalog.data.put("connectionIntent", true).put("automationEpisode", automation.episode())
            // Resource approvals snapshot the pre-Connect catalog and check revision; subscription approvals
            // rebase onto catalog.copy() in approveSource so they stay open across Connect.
            // Connect works without the save, as Stop does.
            runCatching { persist(catalog) }.onFailure { if (it is Exception) report(it) }; revision++; state("connecting")
            try { app.startForegroundService(Intent(app, ElarniVpnService::class.java).setAction(ElarniVpnService.CONNECT).putExtra(ElarniVpnService.GENERATION, generation)
                .apply { if (boot) putExtra(ElarniVpnService.BOOT, true) }) }
            catch (_: Exception) { state("failed"); throw AppFailure("foreground_start_denied") }
        }
    }
    /** [untilOnline]: a start by boot or always-on, which waits for the network when its server cannot be looked up yet. */
    suspend fun serviceStart(owner: ElarniVpnService, restart: Boolean, requestedGeneration: Long?, startId: Int, taken: Boolean, alwaysOn: Boolean, untilOnline: Boolean = false) {
        ready.await(); mutex.withLock {
            // Enabling always-on is a newer system request than an earlier in-app Stop or revoke.
            if (requestedGeneration == null && alwaysOn) stopRequested.set(false)
            val generation = epoch.get()
            // Stop is the newest request; pass this start's ID so a newer Connect cannot be stopped by a stale start.
            if (stopRequested.get()) { owner.finish(startId); return }
            if (requestedGeneration != null && requestedGeneration != generation) { owner.finish(startId); return }
            if (engine.service === owner && engine.running) { state(if (coreRead()?.selects == false) "failed" else "connected"); return }
            engine.attach(owner)
            syncTunnelState(tunnelOpen = owner.tunnelOpen, keepDiscovery = owner.keepDiscovery, lockdown = Build.VERSION.SDK_INT >= 29 && owner.readLockdown())
            try {
                storageFailure?.let { if (alwaysOn && catalogUnavailable) blockedStart = "alwaysOn"; throw AppFailure(it) }
                if (restart && !automation.intent && !alwaysOn) { owner.finish(startId); return }
                // Another app took the VPN while this process was gone: as after a revoke, this app no longer wants it.
                // Re-evaluated after ready.await() so Local-Proxy mode survives beside another VPN on cold START_STICKY restarts.
                if (vpnTaken(taken, catalog.settings)) {
                    wakeResuming = false
                    runCatching { automation.stop() }
                    catalog.data.put("connectionIntent", false)
                    runCatching { persist(catalog) }; revision++; report(AppFailure("vpn_revoked")); state("disconnected"); owner.finish(startId); return
                }
                if (catalog.selected.isEmpty()) throw AppFailure("no_selection")
                if (alwaysOn) { automation.intent = true; catalog.data.put("connectionIntent", true); edits++ }
                if (!automation.intent) { owner.finish(startId); return }
                // A process the system killed while paused for sleep stays paused until the screen turns on.
                if (restart && catalog.settings.optBoolean("disconnectOnSleep") && !app.getSystemService(android.os.PowerManager::class.java).isInteractive) {
                    automation.sleepChanged(true, Automation.clock()); wakeResuming = false; state("paused"); return
                }
                // This start replaces one that waited for the network.
                waiting = null; startRetry.reset(); wakeResuming = false
                start(catalog, generation, requireListedApp = true)
                started()
            } catch (error: Exception) { startFailed(owner, error, generation, startId, untilOnline) }
        }
    }
    /** The selected server's start worked. */
    private fun started() {
        wakeResuming = false
        catalog.node(catalog.selected).put("lastSuccessAt", now()).put("lastSuccessRevision", catalog.node(catalog.selected).string("configurationRevision"))
        // Start wrote intent, assets and the success time; an approval built before them would undo them.
        // A save that fails must not undo a start that worked.
        automation.healthy(Automation.clock()); runCatching { persist(catalog) }.onFailure { if (it is Exception) report(it) }; revision++; runCatching { retireAssets() }
        mutable.update { it.copy(usingPreviousConfig = false, runningCatalogRevision = catalog.revision, pendingCatalogRevision = catalog.revision) }
        state("connected")
    }
    /** A start by boot or always-on that waits for the network, in [owner]'s service, which stays in the foreground meanwhile.
     *  Stop finishes that service and a newer Connect starts in it; a Cancel elsewhere, such as a server test's, leaves it waiting. */
    private class WaitingStart(val owner: ElarniVpnService, val startId: Int) {
        /** Its next try is looking the server's names up, outside the lock. */
        var lookingUp = false
    }
    private var waiting: WaitingStart? = null
    private val startRetry = StartRetry()
    /** The start [startId] of [owner]'s service failed with [error]. Without recovery the service ends, unless [untilOnline]
     *  and the network could not look the server up yet: boot and always-on start as the device starts, often before
     *  Wi-Fi or mobile data works, and nothing else would try again. */
    private fun startFailed(owner: ElarniVpnService, error: Exception, generation: Long, startId: Int, untilOnline: Boolean) {
        runCatching { engine.stop(releaseTunnel = !wantsRecovery()) }
        if (generation != epoch.get()) {
            waiting = null; startRetry.reset(); state("disconnected")
            if (!wantsRecovery()) owner.finish(startId)
            return
        }
        if (startWaits(untilOnline, catalog.providerGroup() != null, wantsRecovery(), StartRetry.retryable(error, offline = engine.physical() == null)) &&
            startRetry.failed(Automation.clock())) {
            waiting = WaitingStart(owner, startId); state("connecting"); return
        }
        waiting = null; startRetry.reset()
        state("failed")
        if (error is ResourceReview) challengeResource(error, "prepareConnection", JSONObject())
        else { report(error); automation.schedule(Automation.clock()) }
        if (!wantsRecovery()) owner.finish(startId)
    }
    /** The next try of a start that waits for the network, from the 2 s tick, as request [generation]. The server's names are
     *  looked up first, outside the lock: one without an answer takes 5 s, which a Disconnect or a command must not wait
     *  behind on every try. The start then takes those answers. */
    private fun retryStart(pending: WaitingStart, generation: Long) {
        // Paused for sleep meanwhile, as a process the system killed then: the screen turning on starts it.
        if (automation.sleeping) { waiting = null; startRetry.reset(); state("paused"); return }
        // A server that does not compile fails its start below, as it would without the lookups.
        val lookups = engine.lookUp(runCatching { engine.names(catalog, catalog.selected) }.getOrDefault(emptyList()))
        pending.lookingUp = true
        scope.launch {
            val answers = lookups.await()
            mutex.withLock {
                pending.lookingUp = false
                // A Stop, a newer start or the service's end came meanwhile; the tick's own checks follow.
                if (waiting !== pending || storageFailure != null || stopRequested.get()) return@withLock
                if (engine.running || engine.service !== pending.owner || wantsRecovery()) { waiting = null; startRetry.reset(); return@withLock }
                if (automation.sleeping) { waiting = null; startRetry.reset(); state("paused"); return@withLock }
                try {
                    start(catalog, generation, requireListedApp = true, answers = answers)
                    waiting = null; startRetry.reset()
                    started()
                } catch (error: Exception) {
                    // A Cancel elsewhere interrupted this try, which comes again at the next tick; Stop ends the wait instead.
                    if (generation != epoch.get() && !stopRequested.get()) { runCatching { engine.stop() }; return@withLock }
                    startFailed(pending.owner, error, generation, pending.startId, untilOnline = true)
                }
            }
        }
    }
    suspend fun serviceGone(owner: ElarniVpnService, revoked: Boolean) {
        if (revoked) { stopRequested.set(true); cancel() }
        ready.await(); mutex.withLock {
            if (engine.service !== owner) { owner.closeTunnel(); return }
            runCatching { engine.stop() }
            if (BuildConfig.ELARNI_RECORDING) runCatching { engine.record(false) }
            val lockdown = Build.VERSION.SDK_INT >= 29 && owner.readLockdown()
            engine.detach(owner); waiting = null; startRetry.reset(); withoutListedApp = false; wakeResuming = false
            syncTunnelState(tunnelOpen = false, keepDiscovery = false, lockdown = lockdown)
            clearPerAppTargetUnresolved()
            if (revoked) {
                automation.stop(); catalog.data.put("connectionIntent", false)
                runCatching { persist(catalog) }; revision++; report(AppFailure("vpn_revoked"))
            }
            state("disconnected")
        }
    }
    /** [requireListedApp] refuses a tunnel none of the listed apps can enter, which no app would use. Connect, its retry
     *  and a settings change ask for it, as do recovery and failover unless the connection runs without a listed app
     *  ([withoutListedApp]); a refresh must not fail for a per-app setting, and a running tunnel's own restart (a listed app
     *  removed, another network) starts as before; with no listed app left, no app enters it ([packagesChanged]).
     *  [answers]: the server's names, looked up before ([Engine.lookUp]). A tunnel built with its app lists ends lockdown's
     *  notice, which no longer holds. [decision]: the network path a restart or switch of the running core was decided on,
     *  which must still hold when the start begins and right before it stops that core ([dropped]). */
    private fun start(value: Catalog, generation: Long, keepTunnel: Boolean = wantsRecovery(), requireListedApp: Boolean = false,
        answers: Map<String, Result<List<java.net.InetAddress>>> = emptyMap(), decision: PathDecision? = null, beforeStop: () -> Unit = {}) {
        check(generation)
        decision?.check()
        // Before the running tunnel stops.
        if (requireListedApp && engine.noListedAppInstalled(value.settings)) throw AppFailure("per_app_none_installed")
        val route = value.routeFor(value.selected)
        if (route != null) {
            if (Catalog.needsManagedFetchOnStart(route)) { value.refreshManaged(route.getString("id"), onlyMissing = true); edits++ }
            // The files also keep the lists of the other profiles over the same links, whose servers the core may move to with
            // their own rules; files made for other lists are reduced again, from the download they came with.
            if (route.string("assetRevision").isEmpty() || value.assetsStale(route.getString("id"))) { assets.prepare(value, route.getString("id")); edits++ }
        }
        check(generation)
        engine.start(value, keepTunnel, answers, decided = { decision?.check(); beforeStop() }, networkGeneration = watch.generation) { check(generation) }
        captureRevisionLabels(value, engine.policyGroupsSnapshot?.optLong("revision", 0L) ?: 0L, exactInstall = true)
        resetSleepClock(running = true)
        if (engine.service?.splitsApps == true) clearError("per_app_lockdown_on")
        if (engine.perAppTargetUnresolved) reportPerAppTargetUnresolved()
        else clearPerAppTargetUnresolved()
    }
    private fun appUid(name: String): Int? = runCatching { app.packageManager.getApplicationInfo(name, 0).uid }.getOrNull()

    /** [requireListedApp]: as for [start], which a change that restarts the tunnel asks for; a refresh does not, nor a delete
     *  or hide that only gave the apps routed through its servers the routing rules ([targetsMoved]). Such a change restarts
     *  the tunnel only when the compiled tunnel changes: not for a target of an app not listed, or with Per-app routing off.
     *  [decision]: as for [start], for failover's switch. [ended]: whether the Cancel of the update this refresh belongs to
     *  came, which holds until the change is stored or restarts the tunnel. */
    private fun apply(candidate: Catalog, generation: Long, refresh: Boolean = false, targetsMoved: Boolean = false,
        requireListedApp: Boolean = !refresh && !targetsMoved, decision: PathDecision? = null,
        kind: PolicyRouting.TransactionKind = if (refresh) PolicyRouting.TransactionKind.MANUAL_REFRESH else PolicyRouting.TransactionKind.MUTATION,
        expectedRevision: Long? = null, sourceId: String? = null, ended: () -> Boolean = { false }): JSONObject {
        check(generation, ended)
        val before = catalog
        advanceRevision(before, candidate, expectedRevision)
        candidate.reconcileSelection()
        candidate.validate()
        if (candidate.data.mapObject("automation").optBoolean("enabled")) {
            runCatching { Automation.validate(candidate.data.getJSONObject("automation"), candidate) }.onFailure { candidate.data.getJSONObject("automation").put("enabled", false) }
        }
        // Compiling validates every server; Stop cancels the epoch and interrupts a large catalog.
        // OutOfMemoryError is no Exception; the process must outlive a catalog too large for the heap.
        try { candidate.validateNodes { check(generation, ended) } } catch (_: OutOfMemoryError) { throw AppFailure("input_too_large") }
        val wasRunning = engine.running
        // A delete or hide gives the apps routed through its servers the routing rules in the same change, and a restore
        // those whose server the backup lacks, so only a refresh leaves an app's target without its server. The refresh
        // says so, naming the app, and must not fail: the running tunnel then stays as it is, even when the refresh also
        // took the selected server. The next Connect fails, and its message names the app. Another change that would
        // restart the tunnel without that server fails instead.
        fun runtime(catalog: Catalog) = try { Catalog.canonical(catalog.compile(catalog.selected, app)) }
            catch (error: AppFailure) { if (error.code !in perAppTargetErrors) throw error; null }
        val next by lazy { runtime(candidate) }
        // The targets a delete or hide moved count only as the compiled tunnel above holds them.
        fun runtimeSettings(catalog: Catalog) = Catalog.canonical(Settings.runtime(catalog.settings).apply { if (targetsMoved) remove("perAppTargets") })
        // The servers the tunnel's core moves to by itself are part of the tunnel: one that was deleted, or that recovery may
        // no longer use, leaves it only with a new start, and one that was added enters it so.
        fun coreInputs(catalog: Catalog) = Automation.coreInputs(catalog.coreConfig() ?: JSONObject(), catalog.coreBackups())
        // The running core keeps the servers it was started with, whatever the selection has followed it to: what a start from
        // either catalog would take says nothing of those. A provider group takes new configurations at refresh,
        // including changes to members that did not have an address at startup.
        fun coreLeft() = engine.coreNodes?.values?.let { running ->
            candidate.coreServersChanged(running) { (!refresh || engine.providerSelector) && revision(before, it) != revision(candidate, it) } } == true
        // The core holds each of its servers as the tunnel its own start compiled: its routing profile and IP preference too.
        fun coreRules(catalog: Catalog) = engine.coreNodes?.values?.let { catalog.coreRules(it.first(), it) }
        // And reads the geofiles of the server it was started with, wherever the selection has followed it since.
        fun heldAssets(catalog: Catalog) = (engine.coreNodes?.values?.firstOrNull()?.takeIf { catalog.nodeOrNull(it) != null } ?: catalog.selected)
            .takeIf(String::isNotEmpty)?.let { catalog.routeFor(it)?.string("assetRevision") }
        val alreadyDiverged = mutable.value.usingPreviousConfig
        val preserveLive = PolicyRouting.shouldPreserveLiveTunnelOnRefresh(wasRunning, refresh, alreadyDiverged, before, candidate) { next == null }
        val divergedNowHealthy = alreadyDiverged && !preserveLive && candidate.selected.isNotEmpty() &&
            !PolicyRouting.summarizePolicyHealth(candidate).hasIssues && next != null
        val runtimeChanged = wasRunning && !preserveLive &&
            (divergedNowHealthy || before.selected != candidate.selected || candidate.selected.isEmpty() || next != runtime(before) ||
            runtimeSettings(before) != runtimeSettings(candidate) || coreInputs(before) != coreInputs(candidate) || coreLeft() ||
            coreRules(before) != coreRules(candidate) || heldAssets(before) != heldAssets(candidate))
        // A failed start keeps its interface only for recovery to retry; without a server or recovery it just drops traffic.
        val release = !wasRunning && engine.service?.holdsTunnel == true && (candidate.selected.isEmpty() || !wantsRecovery(candidate))
        if (release && candidate.selected.isEmpty()) candidate.data.put("connectionIntent", false)
        // A refresh that took the selected server and left none to follow it (D-5) ends the connection the user wanted, also
        // with the core already down: paused for sleep, or failed and waiting for recovery. A later selection connects nothing.
        val intentEnds = refresh && !preserveLive && before.selected.isNotEmpty() && candidate.selected.isEmpty()
        if (intentEnds) candidate.data.put("connectionIntent", false)
        val canTryLiveReload = runtimeChanged && candidate.selected.isNotEmpty() && decision == null &&
            before.selected == candidate.selected && runtimeSettings(before) == runtimeSettings(candidate) &&
            coreInputs(before) == coreInputs(candidate) && !coreLeft() && heldAssets(before) == heldAssets(candidate)
        val stageJournal = runtimeChanged || kind != PolicyRouting.TransactionKind.MUTATION || candidate.isV2 || before.isV2
        var started = false
        var liveReloaded = false
        check(generation, ended)
        commitStagedTransaction(
            stageJournal = stageJournal,
            runtimeChanged = runtimeChanged,
            stage = { persist(before, candidate, kind, sourceId) },
            applyRuntime = {
                if (candidate.selected.isEmpty()) { state("connecting"); engine.stop(); candidate.data.put("connectionIntent", false) }
                else if (canTryLiveReload) {
                    val reloaded = try {
                        engine.reloadRouting(candidate) { check(generation) }
                        liveReloaded = true
                        true
                    } catch (error: AppFailure) {
                        if (error.code == "restart_needed") false else throw error
                    }
                    if (!reloaded) { state("connecting"); start(candidate, generation, requireListedApp = requireListedApp); started = true }
                }
                else if (decision != null) { start(candidate, generation, requireListedApp = requireListedApp, decision = decision, beforeStop = { state("connecting") }); started = true }
                else { state("connecting"); start(candidate, generation, requireListedApp = requireListedApp); started = true }
            },
            commit = {
                check(generation)
                persist(candidate)
            },
            rollbackRuntime = { error ->
                // Lists, geofiles and the config are prepared before the engine stops the old core, which then still serves.
                // When live reload already mutated the running core, restore `before` before surfacing the commit error.
                rollbackAppliedRuntime(
                    error = error,
                    started = started,
                    liveReloaded = liveReloaded,
                    wasRunning = wasRunning,
                    engineRunning = { engine.running },
                    isDropped = ::dropped,
                    stopRequested = { stopRequested.get() },
                    isCurrentGeneration = { epoch.get() == generation },
                    reloadBefore = { engine.reloadRouting(before) },
                    stopEngine = { engine.stop(releaseTunnel = !wantsRecovery()) },
                    startBefore = { start(before, generation) },
                    onConnected = { state("connected") },
                    onFailed = {
                        state("failed")
                        if (shouldFinishAfterFailure(wantsRecovery(), engine.running, automation.sleeping)) engine.service?.finish()
                    },
                )
            },
            clearPending = {
                runCatching { store.clearPending() }.onFailure { storageFailure = "storage_unavailable" }
                runCatching { retireAssets() }
            },
        )
        // A subscription's review refreshes the catalog as it is when approved, so a change does not expire it (D-2).
        catalog = candidate; revision++; if (approval?.command?.isEmpty() != true) approval = null
        val routingChanged = canonicalRouting(before) != canonicalRouting(candidate)
        if (before.providerGroup() != null && candidate.providerGroup() == null) {
            val obsolete = setOfNotNull(before.selected, coreActive?.second)
            mutable.update { value -> value.copy(
                pings = forgetServers(value.pings, obsolete), exits = forgetServers(value.exits, obsolete)) }
            coreActive = null
        }
        val oldNodes = before.nodes.associateBy { it.string("id") }
        val newNodes = candidate.nodes.associateBy { it.string("id") }
        fun current(id: String, result: JSONObject): Boolean {
            val old = oldNodes[id]; val node = newNodes[id]
            return !routingChanged && old != null && node != null && old.string("configurationRevision") == node.string("configurationRevision") &&
                old.string("ipPreference") == node.string("ipPreference") && (result.string("protocol") != "activeProxy" || before.selected == candidate.selected)
        }
        val health = PolicyRouting.summarizePolicyHealth(candidate)
        if (wasRunning) {
            captureRevisionLabels(before, mutable.value.installedPolicyRevision, exactInstall = false)
            if (runtimeChanged) captureRevisionLabels(candidate, engine.policyGroupsSnapshot?.optLong("revision", 0L) ?: 0L, exactInstall = true)
        }
        val liveSnapAfter = if (engine.running) engine.policyGroupsSnapshot?.copy() else null
        mutable.update { value ->
            withRevisions(value, before, candidate, preserveLive, runsCandidate = runtimeChanged || !wasRunning).copy(
                pings = value.pings.filter { (id, result) -> current(id, result) },
                exits = value.exits.filter { (id, result) -> current(id, result) },
                policyRepairSummary = health.takeIf { it.hasIssues }?.toJson(),
                isPolicySession = engine.running && engine.isPolicySession,
                installedPolicyRevision = if (engine.running) liveSnapAfter?.optLong("revision", value.installedPolicyRevision) ?: 0L else 0L,
                policyGroupsSnapshot = liveSnapAfter,
                policySnapshotError = if (runtimeChanged || !engine.running) null else value.policySnapshotError,
            )
        }
        if (runtimeChanged) state(if (engine.running) "connected" else "disconnected")
        else if (retainedSelectionChanged(wasRunning, before, candidate)) {
            resetRetainedChecks(pathChecks, automation, Automation.clock(), runningServer())
            mutable.update { it.copy(liveness = null, noTrafficSince = null, stalled = false) }
        }
        // Removing the selected server stopped the engine; end automation intent and its service only after persist succeeds.
        if (runtimeChanged && candidate.selected.isEmpty()) { automation.stop(); wakeResuming = false; engine.service?.finish() }
        if (release) {
            engine.stop()
            if (candidate.selected.isEmpty()) { automation.stop(); wakeResuming = false; state("disconnected") }
            engine.service?.finish()
        }
        if (intentEnds && automation.intent) {
            automation.stop(); wakeResuming = false; catalog.data.put("automationEpisode", automation.episode())
            if (!engine.running) { state("disconnected"); engine.service?.finish() }
        }
        publish()
        retireAssets()
        app.scheduleRefresh(backgroundWork())
        return applySaveResult(candidate.revision, preserveLive)
    }
    /** The result of a refresh that applied, which says when it replaced the selected server [before], one now gone, and
     *  names the apps whose server it took ("perAppTargetsLeft") or chained ("perAppTargetsChained"); one whose server was
     *  already gone or chained before is not named again. */
    private fun replacing(refresh: () -> JSONObject): JSONObject {
        val before = catalog
        return annotateRefresh(refresh(), before, catalog, ::appUid)
    }
    private fun canonicalRouting(value: Catalog): String {
        val routes = JSONArray(value.routes.map { route ->
            obj("id" to route.string("id"), "enabled" to route.optBoolean("enabled", true),
                "model" to route.mapObject("routeModel"), "assets" to route.string("assetRevision")).apply {
                route.optJSONObject("policy")?.let { put("policy", it) }
                route.optJSONObject("listRevisions")?.takeIf { it.length() > 0 }?.let { put("listRevisions", it) }
                if (route.has("policy")) {
                    put("policyTargets", JSONArray(Automation.policyReferencedServers(route, value.sources, value.policyGroups).map { srv ->
                        obj("id" to srv.string("id"), "rev" to srv.string("configurationRevision", srv.string("id")), "ip" to srv.string("ipPreference"))
                    }))
                }
            }
        })
        return Catalog.canonical(obj("settings" to Settings.runtime(value.settings), "routes" to routes,
            "assignments" to value.assignments, "policyGroups" to JSONArray(value.policyGroups)))
    }
    /** [unless] is asked once the command has the lock: a command that waited for it does not start after its Cancel.
     *  A refused command's error stays the state's until a later command works ([refusedMark], [errorAfterSuccess]). */
    suspend fun execute(command: String, args: JSONObject = JSONObject(), unless: () -> Boolean = { false }): JSONObject = withContext(Dispatchers.IO) {
        // The installed apps are read as the editor reads them ([installedApps]), so a test of this command tests its path.
        if (command == "apps") { ready.await(); return@withContext installedApps(mutable.value.catalog.mapObject("settings").strings("perAppProcesses")) }
        if (command == "systemInfo" || command == "routeTable") return@withContext systemPage(command)
        ready.await()
        mutex.inTurn({ waits -> if (saysItWaits(command)) mutable.update { it.copy(waitingChanges = it.waitingChanges + if (waits) 1 else -1) } }) {
            storageFailure?.let { throw AppFailure(it) }
            if (unless()) throw AppFailure("cancelled")
            val generation = epoch.get()
            mutable.update { it.copy(working = true) }
            // Every save counts here, a failed one too: a command that failed with it unchanged committed nothing.
            val saves = edits
            try { dispatch(command, args, generation, ended = unless).also { mutable.update { succeeded(it) } } }
            catch (error: Exception) {
                val code = code(error)
                val source = (error as? AppFailure)?.source
                report(error, source ?: args.string("id").takeIf { command == "refresh" && it.isNotEmpty() }, refusedMark(code, committed = edits != saves))
                throw AppFailure(code, source = source)
            }
            finally { mutable.update { it.copy(working = false) }; publish() }
        }
    }
    /** A test batch holds the lock until it ends, so while connected it runs [CONNECTED_TEST_BATCH] servers
     *  at a time with a health check between parts: a long batch can't hold failover back. */
    suspend fun ping(args: JSONObject): JSONObject {
        val ids = args.strings("ids")
        if (!engine.running || ids.size <= CONNECTED_TEST_BATCH) return execute("ping", args)
        val results = JSONArray()
        for (part in ids.chunked(CONNECTED_TEST_BATCH)) {
            val done = execute("ping", args.copy().put("ids", JSONArray(part))).getJSONArray("results")
            for (i in 0 until done.length()) results.put(done.get(i))
            tick()
        }
        return obj("results" to results)
    }
    /** [manual]: the user started [command], not the background pass; a manual refresh that fails starts the short retries again.
     *  [ended]: as for [apply]. */
    private fun dispatch(command: String, args: JSONObject, generation: Long, manual: Boolean = true, ended: () -> Boolean = { false }): JSONObject = try {
        dispatchUnchecked(command, args, generation, manual, ended)
    } catch (review: ResourceReview) {
        check(generation); challengeResource(review, command, args)
    }
    private fun dispatchUnchecked(command: String, args: JSONObject, generation: Long, manual: Boolean, ended: () -> Boolean): JSONObject {
        val id = args.string("id")
        when (command) {
            "read" -> return catalog.data.copy()
            "reject" -> { approval = null; retireAssets(); return JSONObject() }
            "approveResource" -> {
                val value = takeApproval(approval, isResource = true, token = args.string("token"), revision = revision, time = now(),
                    clear = { approval = null }, onExpired = ::retireAssets)
                val candidate = value.candidate.copy()
                val route = candidate.route(value.warning.getString("routeId"))
                val resourceURL = value.warning.getString("resourceURL")
                route.put("approvedResources", route.mapObject("approvedResources").put(resourceURL, value.warning.getJSONArray("chain")))
                Catalog.clearManagedApprovalRequired(route, resourceURL)
                try {
                    when (value.command) {
                        "refreshManaged" -> candidate.refreshManaged(value.args.getString("id"), value.args.string("sourceId"))
                        "refreshGeofiles" -> assets.prepare(candidate, value.args.getString("id"), true, value.args.string("kind"))
                        "refreshRouting" -> {
                            val routeId = value.args.getString("id")
                            val hasManaged = candidate.route(routeId).mapObject("profile").objects("ManagedSources").isNotEmpty()
                            runRoutingRefresh(hasManaged, value.args, { candidate.refreshManaged(routeId) }, { assets.prepare(candidate, routeId, refresh = true) })?.let { pause ->
                                check(generation)
                                return challengeResource(pause.review, value.command, pause.resumeArgs)
                            }
                        }
                        "prepareConnection" -> {
                            val target = candidate.routeFor(candidate.selected) ?: throw AppFailure("not_found")
                            if (Catalog.needsManagedFetchOnStart(target)) candidate.refreshManaged(target.getString("id"), onlyMissing = true)
                            assets.prepare(candidate, target.getString("id"))
                        }
                        else -> {
                            val target = candidate.route(value.warning.getString("routeId"))
                            if (target.mapObject("profile").objects("ManagedSources").isNotEmpty()) candidate.refreshManaged(target.getString("id"))
                            assets.prepare(candidate, target.getString("id"))
                        }
                    }
                } catch (review: ResourceReview) { check(generation); return challengeResource(review, value.command, value.args) }
                val result = apply(candidate, generation)
                if (value.command == "prepareConnection") result.put("reconnectAfterReview", true)
                return result
            }
            "hideResetSettings" -> { hideResetSettings(catalog, ::note); return obj("saved" to true) }
            "share" -> return catalog.share(id, args.optBoolean("subscription"))
            "deviceID" -> return obj("deviceId" to catalog.deviceID(id))
            "shareLinks" -> return catalog.shareLinks(args.strings("ids"))
            "policyCapabilities" -> return PolicyRouting.queryCapabilities().toJson()
            "readPolicyGroups" -> {
                val snap = try {
                    engine.readPolicyGroups()
                } catch (err: Exception) {
                    if (engine.running && engine.isPolicySession) {
                        mutable.update { it.copy(isPolicySession = true, policySnapshotError = (err as? AppFailure)?.code ?: PolicyRouting.ERR_POLICY_INVALID) }
                        publish()
                    }
                    throw err
                }
                val rev = snap.optLong("revision", 0L)
                captureRevisionLabels(catalog, rev)
                mutable.update { it.copy(
                    isPolicySession = engine.isPolicySession,
                    installedPolicyRevision = if (rev > 0L) rev else it.installedPolicyRevision,
                    policyGroupsSnapshot = snap.copy(),
                    policySnapshotError = null,
                ) }
                publish()
                return snap
            }
            "checkPolicyGroup" -> {
                val snap = executeCheckPolicyGroup(args, id, engine.policy)
                val rev = snap.optLong("revision", 0L)
                mutable.update { it.copy(
                    isPolicySession = engine.isPolicySession,
                    installedPolicyRevision = if (rev > 0L) rev else it.installedPolicyRevision,
                    policyGroupsSnapshot = snap.copy(),
                    policySnapshotError = null,
                ) }
                publish()
                return snap
            }
            "readConnections" -> return readConnectionsSnapshot(args.optLong("epoch", 0L), args.optLong("after", 0L))
            "directSources" -> return directSourcesJson(args.optBoolean("strictKillSwitch", false))
            "selectPolicyMember" -> {
                val groupId = args.string("groupId").ifEmpty { id }
                val memberId = args.string("memberId")
                if (groupId.isEmpty() || memberId.isEmpty()) throw AppFailure("invalid_input")
                val existingGroup = catalog.policyGroup(groupId)
                if (existingGroup.string("strategy") != "select") throw AppFailure(PolicyRouting.ERR_STRATEGY_UNSUPPORTED)
                if (existingGroup.objects("members").none { it.string("id") == memberId }) throw AppFailure(PolicyRouting.ERR_REFERENCE_MISSING)
                if (engine.running && engine.isPolicySession) {
                    val requestId = args.string("requestId").ifEmpty { newId() }
                    val guards = requireLivePolicyGuards(args)
                    captureRevisionLabels(catalog, engine.policyGroupsSnapshot?.optLong("revision", 0L) ?: 0L, exactInstall = false)
                    // Live selection switches the core's balancer directly without recreating VPN TUN or restarting Xray.
                    val outcome = try {
                        applyLivePolicySelection(
                            currentCatalog = catalog,
                            groupId = groupId,
                            memberId = memberId,
                            requestId = requestId,
                            expectedSession = guards.session,
                            expectedRevision = guards.expectedRevision,
                            expectedGroupGeneration = guards.expectedGroupGeneration,
                            previousSnapshot = engine.policyGroupsSnapshot,
                            selectLive = engine::selectPolicyMember,
                            persistCatalog = ::persist,
                        )
                    } catch (persistErr: Exception) {
                        mutable.update { it.copy(policyGroupsSnapshot = engine.policyGroupsSnapshot?.copy()) }
                        publish()
                        throw persistErr
                    }
                    val nextCatalog = outcome.nextCatalog
                    catalog = nextCatalog; revision++
                    val snapRev = outcome.publishedSnapshot.optLong("revision", 0L)
                    captureRevisionLabels(nextCatalog, manifestRevision = 0L, exactInstall = false)
                    val health = PolicyRouting.summarizePolicyHealth(nextCatalog)
                    mutable.update { it.copy(
                        isPolicySession = engine.isPolicySession,
                        installedPolicyRevision = if (snapRev > 0L) snapRev else it.installedPolicyRevision,
                        policyGroupsSnapshot = outcome.publishedSnapshot,
                        policySnapshotError = null,
                        policyRepairSummary = health.takeIf { h -> h.hasIssues }?.toJson(),
                        runningCatalogRevision = if (it.usingPreviousConfig) it.runningCatalogRevision else nextCatalog.revision,
                        pendingCatalogRevision = nextCatalog.revision,
                    ) }
                    publish()
                    return outcome.response
                }
                val candidate = catalog.copy()
                candidate.selectPolicyMemberOffline(groupId, memberId)
                return apply(candidate, generation)
            }
            "routingPolicyImpact" -> {
                val mutations = args.optJSONArray("mutations")?.objects()?.takeIf { it.isNotEmpty() }
                    ?: listOf(args.getJSONObject("mutation"))
                return PolicyRouting.routingPolicyImpact(catalog, mutations, uid = ::appUid)
            }
            "exportRouting" -> return exportRoutingResult(catalog, id, args, legacyTextOnly = true)
            "exportRoutingProfile" -> return exportRoutingResult(catalog, id, args, legacyTextOnly = false)
            "decodeRouting" -> {
                val text = args.getString("text")
                return Native.domain("decodeRouting", obj("content" to text)).getJSONObject("import")
            }
            "exportPerApp" -> return obj("text" to Settings.perAppExport(catalog.settings.getString("perAppMode"), catalog.settings.strings("perAppProcesses"), catalog.settings.mapObject("perAppTargets")))
            // Subscriptions a backup may not hold are left out; v2 consumes Rust/Go's normalized validated DTO.
            "backup" -> return try { PolicyRouting.sealBackup(catalog, args.getString("password"), PolicyRouting.negotiatedGroupImportCapability()) }
                // Sealing validates the catalog as a restore would; a refusal names the limits, not a bad password.
                catch (error: AppFailure) { throw if (error.code == "invalid_backup") AppFailure("backup_unsupported") else error }
            "diagnostics" -> return obj("text" to diagnostics().toString(2))
            "repair" -> {
                stopRequested.set(true); cancel(); runCatching { automation.stop() }; wakeResuming = false
                catalog.data.put("connectionIntent", false).put("automationEpisode", automation.episode())
                engine.stop(); engine.service?.finish(); approval = null; state("disconnected"); persist(catalog)
                return obj("repaired" to true)
            }
            "ping" -> {
                val sourceId = args.string("sourceId")
                val scope = if (sourceId.isEmpty()) catalog.nodes else catalog.source(sourceId).objects("nodes")
                if (id.isNotEmpty() && scope.none { it.string("id") == id }) throw AppFailure("not_found")
                val eligible = scope.filter { it.string("format") == "xrayProfile" }.map { it.getString("id") }
                val ids = if (args.has("ids")) {
                    val requested = args.optJSONArray("ids") ?: throw AppFailure("invalid_input")
                    if ((0 until requested.length()).any { requested.get(it) !is String }) throw AppFailure("invalid_input")
                    val values = args.strings("ids")
                    if (values.size != values.distinct().size || values.any { it !in eligible }) throw AppFailure("not_found")
                    values
                } else if (id.isNotEmpty()) listOf(id) else eligible
                val results = mutableListOf<JSONObject>()
                if (ids.isEmpty()) return obj("results" to JSONArray())
                val trace = args.optBoolean("trace")
                // Ping runs as this app, so inside a tunnel this app alone enters its echo would measure the tunnel; the TCP
                // check, bound to the physical network, stands in for it and the result says so.
                val probing = if (args.string("protocol") == "icmp" && engine.service?.selfOnly == true) args.copy().put("protocol", "tcp") else args
                if (trace) mutable.update { it.copy(exits = it.exits + ids.associateWith { nodeID -> obj("nodeId" to nodeID, "status" to "pending") }) }
                val workers = Executors.newFixedThreadPool(minOf(32, ids.size))
                val completed = ExecutorCompletionService<JSONObject>(workers)
                // The actor holds the catalog read-only until all workers join;
                // Engine copies disposable proxy configurations. Submit one round
                // at a time so large subscriptions cannot queue catalog copies.
                // TSPU freezes an SNI after more than 3 near-simultaneous handshakes: at most two probes share an SNI or a
                // server address at a time, and starts on either are at least 500 ms apart.
                val scoped = scope.associateBy { it.getString("id") }
                val epoch = edits
                val lanes = ProbeLanes(ids.associateWith { Catalog.probeKeys(scoped.getValue(it)) }.toMutableMap(), probeStarts)
                val keys = mutableMapOf<String, Set<String>>()
                var running = 0
                try {
                    fun submitNext(): Boolean {
                        val (nodeID, used) = lanes.next(android.os.SystemClock.elapsedRealtime()) ?: return false
                        val options = probing.copy()
                        keys[nodeID] = used; running++
                        completed.submit(java.util.concurrent.Callable {
                            check(generation)
                            val result = try { engine.probe(catalog, nodeID, options, epoch) }
                                catch (error: Exception) { pingFailure(nodeID, error, now()) }
                            // The revision the check measured: through the running core, the one it started with ([Engine.checkedRevision]).
                            result.put("protocol", options.string("protocol", "proxy"))
                                .put("configurationRevision", engine.checkedRevision(catalog, nodeID, options.string("protocol", "proxy")) ?: throw AppFailure("not_found"))
                        })
                        return true
                    }
                    // A cancel misses a test still being set up, so the wait checks for it; the finally block below stops what
                    // started since. The wait also ends when a held start may go.
                    while (results.size < ids.size) {
                        check(generation)
                        while (running < 32 && submitNext()) { }
                        val untilReady = if (running < 32) lanes.nextDelay(android.os.SystemClock.elapsedRealtime()) else null
                        val completion = completed.poll(untilReady?.coerceIn(1, 250) ?: 250, TimeUnit.MILLISECONDS) ?: continue
                        val result = completion.get()
                        check(generation); results.add(result)
                        val nodeID = result.getString("nodeId")
                        mutable.update { if (trace) it.copy(exits = it.exits + (nodeID to result)) else it.copy(pings = it.pings + (nodeID to result)) }
                        lanes.finish(keys.remove(nodeID).orEmpty()); running--
                    }
                } finally {
                    workers.shutdownNow()
                    while (!workers.awaitTermination(1, TimeUnit.SECONDS)) { Native.cancelOperations() }
                    // A cancelled check leaves no server waiting on it.
                    if (trace) mutable.update { value -> value.copy(exits = value.exits.filterValues { it.string("status") != "pending" }) }
                }
                val byID = results.associateBy { it.getString("nodeId") }
                return obj("results" to JSONArray(ids.map { byID.getValue(it) }))
            }
        }
        // Before the edit: a stale one can name what is gone since, and would be refused for that instead.
        val expectedRev = if (args.has("expectedRevision") && !args.isNull("expectedRevision")) args.getLong("expectedRevision") else null
        checkRevision(catalog, expectedRev)
        val candidate = catalog.copy()
        var warning: JSONObject? = null
        // The routing profile a "saveRouting" without an id made, for the caller to show.
        var createdRoute: String? = null
        // A delete or hide gave the apps routed through its servers the routing rules ([apply]).
        var targetsMoved = false
        when (command) {
            // "addSubscription" is a link entered as a subscription's, which comes in only as one.
            "import", "addSubscription" -> {
                val negotiatedGroupImport = PolicyRouting.negotiatedGroupImportCapability()
                val (published, importWarning) = importSubscription(
                    candidate, args.getString(if (command == "import") "text" else "url"), subscriptionOnly = command == "addSubscription",
                    policyGroupImportVersion = negotiatedGroupImport,
                    publishExisting = { subId -> publishRefresh(subId, candidate, generation, manual = true, explicitImport = true) { candidate.refresh(subId, explicitImport = true, policyGroupImportVersion = negotiatedGroupImport) } },
                    // A new subscription whose first download fails stays, with its link alone ([recordingFailure]).
                    refreshNew = { subId ->
                        val added = candidate.source(subId).copy()
                        recordingFailure(subId, generation, manual = true, added) { candidate.refresh(subId, explicitImport = true, policyGroupImportVersion = negotiatedGroupImport) }
                    },
                )
                published?.let { return it }
                warning = importWarning
                // The import of a stored subscription that needs a review waits for it as its refresh would (D-2); approving it
                // finishes the user's import (D-6).
                if (warning != null) { awaitApproval(warning.getString("subscriptionId"), warning, generation); check(generation); return challenge(candidate, warning, explicitImport = true) }
            }
            "refresh" -> {
                val negotiatedGroupImport = PolicyRouting.negotiatedGroupImportCapability()
                return publishRefresh(id, candidate, generation, manual, ended = ended) { candidate.refresh(id, format = args.string("format").takeIf(String::isNotEmpty), policyGroupImportVersion = negotiatedGroupImport) }
            }
            "approveSource" -> {
                // A subscription's review runs its refresh again on the catalog as it is now, so the refreshes of other
                // subscriptions meanwhile do not expire it (D-2).
                val value = takeApproval(approval, isResource = false, token = args.string("token"), revision = revision, time = now(),
                    clear = { approval = null }, onExpired = ::retireAssets)
                val sourceId = value.warning.getString("subscriptionId")
                val approved = catalog.copy()
                // A subscription an import is adding is in the review's candidate only. One that was stored when the review was
                // asked and is gone since, deleted or replaced by a restore, stays gone.
                if (approved.sources.none { it.string("id") == sourceId }) {
                    if (!value.added) { retireAssets(); throw AppFailure("approval_expired") }
                    approved.putSource(value.candidate.source(sourceId).copy())
                }
                // The approved answer continues what asked for it: the user's import selects a server when none is (D-6); a
                // failure is recorded as the refresh's own, a manual one. One an import is adding stays with that failure.
                val negotiatedGroupImport = PolicyRouting.negotiatedGroupImportCapability()
                return publishRefresh(sourceId, approved, generation, manual = true, explicitImport = value.explicitImport,
                    added = if (value.added) value.candidate.source(sourceId).copy() else null) {
                    approved.refresh(sourceId, value.warning.getJSONArray("chain"), value.warning.string("format"), explicitImport = value.explicitImport, policyGroupImportVersion = negotiatedGroupImport)
                }
            }
            "select" -> {
                if (candidate.node(id).string("format") != "xrayProfile") throw AppFailure("unsupported_profile")
                candidate.data.put("selectedNodeId", id); automation.rearm(Automation.clock())
                // The picked server becomes the primary; the allowed backups stay.
                candidate.data.optJSONObject("automation")?.takeIf { it.optBoolean("enabled") }?.let {
                    val ids = listOf(id) + if (it.string("policy") == "fixed") emptyList() else it.strings("nodeIDs").filter { other -> other != id }.take(999)
                    it.put("subscriptionID", candidate.sourceFor(id).string("id")).put("nodeIDs", JSONArray(ids))
                    if (it.has("russianEntryNodeIDs")) it.put("russianEntryNodeIDs", JSONArray(it.strings("russianEntryNodeIDs").filter(ids::contains)))
                }
            }
            "favorite" -> candidate.node(id).put("favorite", args.getBoolean("value"))
            // Refresh matches on the provider's name, so keep it beside the user's.
            "renameNode" -> candidate.node(id).let { it.put("providerName", it.string("providerName", it.string("name"))).put("name", name(args.getString("name"))) }
            "renameSource" -> {
                val source = candidate.source(id)
                val requested = args.string("name").trim()
                if (requested.isEmpty() && source.has("url")) {
                    source.remove("manualName")
                    source.put("name", source.string("providerName", source.string("importedName", Catalog.host(source.getString("url")).orEmpty())))
                } else source.put("manualName", name(requested)).put("name", name(requested))
            }
            "pinSource" -> candidate.source(id).put("pinned", args.getBoolean("value"))
            "hideSubscriptionMove" -> candidate.hideMove(id)
            // A new random key changes this subscription's device ID only. The next background refresh sends it at once:
            // after a device reply the provider may take it.
            "resetDeviceID" -> candidate.source(id).also { if (!it.has("url")) throw AppFailure("invalid_input") }.put("deviceSalt", newId())
                .put("nextRefreshAt", now())
            "deleteNode", "deleteNodes" -> {
                val ids = if (command == "deleteNode") listOf(id) else {
                    val requested = args.optJSONArray("ids") ?: throw AppFailure("invalid_input")
                    if ((0 until requested.length()).any { requested.get(it) !is String }) throw AppFailure("invalid_input")
                    // As on the desktop: all or none, and the selected server stays.
                    args.strings("ids").also { if (it.isEmpty() || it.size != it.distinct().size || candidate.selected in it) throw AppFailure("invalid_input") }
                }
                candidate.applyPolicyRemoval(ids.mapTo(LinkedHashSet()) { candidate.sourceFor(it).getString("id") to it },
                    args.string("policyResolution").takeIf(String::isNotEmpty), args.optJSONObject("replacementServer"))
                candidate.deleteNodes(ids)
                targetsMoved = true
            }
            "showNode" -> {
                candidate.showNode(id)
                candidate.reconcilePolicy()
            }
            "deleteSource" -> {
                val source = candidate.source(id)
                val sourceRestricted = PolicyRouting.sourceSharingStatus(source) != "eligible"
                candidate.applyPolicyRemoval(emptySet(), args.string("policyResolution").takeIf(String::isNotEmpty), args.optJSONObject("replacementServer"), removedSource = id)
                candidate.reconcileSelection(removedSourceId = id, applyPerAppTargets = true)
                targetsMoved = true
                candidate.data.put("subscriptions", JSONArray(candidate.sources.filter { it.string("id") != id }))
                val removed = candidate.routes.filter { it.string("providerSubscriptionId") == id }.map { it.string("id") }.toSet()
                val keptRoutes = candidate.routes.filter { it.string("id") !in removed }
                cleanDeletedSourceProvenance(keptRoutes, id, sourceRestricted)
                candidate.data.put("profiles", JSONArray(keptRoutes))
                candidate.assignments.keys().asSequence().toList().filter { candidate.assignments.string(it) in removed }.forEach(candidate.assignments::remove)
                candidate.reconcilePolicy()
            }
            "sourceOptions" -> {
                val options = args.getJSONObject("options")
                val source = candidate.source(id)
                val fallback = args.strings("fallbackHosts")
                val validated = Catalog.validateFetchOptions(options, fallback)
                Native.call("validateSubscriptionFetchOptions", obj("url" to source.getString("url")).merge(validated.transportValidation))
                source.put("fetchOptions", validated.fetchOptions)
                source.put("fallbackHosts", JSONArray(validated.fallbackHosts))
            }
            "updateNodeConfig" -> candidate.replaceNodeConfig(id, args.getString("text"), policyGroupImportVersion = PolicyRouting.negotiatedGroupImportCapability())
            "turnTrojanMuxOff" -> candidate.turnTrojanMuxOff(id) { text ->
                candidate.replaceNodeConfig(id, text, policyGroupImportVersion = PolicyRouting.negotiatedGroupImportCapability())
            }
            "group" -> candidate.selectGroup(id, args.getString("group"), args.getString("choice"))
            "nodeIP" -> {
                if (args.getString("value") !in listOf("inherit", "automatic", "ipv4", "ipv6")) throw AppFailure("invalid_settings")
                if (args.getString("value") == "inherit") candidate.node(id).remove("ipPreference") else candidate.node(id).put("ipPreference", args.getString("value"))
            }
            "settings" -> {
                // Requiring a login without a saved one generates it, as on a fresh install.
                if (args.getJSONObject("settings").optBoolean("inboundAuthEnabled") && candidate.data.optJSONObject("inboundCredentials") == null)
                    candidate.data.put("inboundCredentials", Catalog.generatedLogin())
                val saved = candidate.settings
                candidate.data.put("settings", Settings.normalize(saved.copy().merge(args.getJSONObject("settings")), candidate.data.optJSONObject("inboundCredentials")))
                // A server target chosen now names a shown, unchained server. One a refresh took or chained meanwhile blocks no other save.
                Catalog.newDanglingTargets(saved, candidate.settings, candidate.targetServers).takeIf { it.isNotEmpty() }?.let { throw AppFailure("per_app_target_missing", apps = it) }
                Catalog.newChainedTargets(saved, candidate.settings, candidate.nodes, uid = { name -> runCatching { app.packageManager.getApplicationInfo(name, 0).uid }.getOrNull() })
                    .takeIf { it.isNotEmpty() }?.let { throw AppFailure("per_app_target_chained", apps = it) }
                ResetSettings.userSet(candidate.data, args.getJSONObject("settings").keys().asSequence().asIterable())
                candidate.ensureControlKey()
            }
            // Apps that hold the old key stop working until they get this one.
            "newControlKey" -> candidate.data.put("externalControlKey", RemoteControl.newKey())
            "credentials" -> {
                val user = args.getString("username"); val password = args.getString("password")
                if (user.toByteArray().size !in 1..255 || password.toByteArray().size !in 1..255 || (user + password).any(Char::isISOControl) || ':' in user) throw AppFailure("invalid_settings")
                candidate.data.put("inboundCredentials", obj("username" to user, "password" to password))
            }
            "automation" -> {
                val config = args.getJSONObject("configuration")
                Automation.validate(config, candidate); candidate.data.put("automation", config); automation.rearm(Automation.clock())
            }
            "importPerApp" -> {
                val value = Settings.perAppProfile(args.getString("text"), candidate.settings)
                // As the editor's save: an active mode with System VPN off is refused (per_app_needs_vpn), not turned on.
                candidate.data.put("settings", Settings.normalize(candidate.settings.put("perAppMode", value.getString("mode")).put("perAppProcesses", value.getJSONArray("processes")).put("perAppTargets", value.optJSONObject("targets") ?: JSONObject()), candidate.data.optJSONObject("inboundCredentials")))
                ResetSettings.userSet(candidate.data, listOf("perAppMode"))
            }
            // The editor's "New profile" starts every draft under one name, so a new profile never replaces another.
            "saveRouting" -> { createdRoute = saveRoutingWithPolicy(candidate, id, args.getString("text"), args.optJSONObject("policy")).takeIf { id.isEmpty() } }
            "duplicateRouting" -> { candidate.duplicateRouting(id) }
            "assignRouting" -> {
                val route = args.string("routeId")
                if (route.isNotEmpty()) {
                    val item = candidate.route(route)
                    if (args.optBoolean("enable")) item.put("enabled", true)
                }
                candidate.assignRouting(id, route.ifEmpty { null })
            }
            "enableRouting" -> candidate.route(id).put("enabled", args.getBoolean("value"))
            "resetRouting" -> {
                if (args.optBoolean("preview")) return catalog.resetRouting(id, preview = true)
                candidate.resetRouting(id, preview = false)
            }
            "upsertPolicyGroup" -> candidate.upsertPolicyGroup(args.getJSONObject("group"))
            "deletePolicyGroup" -> candidate.deletePolicyGroup(id.ifEmpty { args.string("groupId") })
            "updateRoutingPolicy" -> candidate.updateRoutingPolicy(id, args.getJSONObject("policy"))
            "confirmPolicyTarget" -> candidate.confirmPolicyTarget(args.getJSONObject("confirmation"))
            "deleteRouting" -> {
                candidate.route(id); candidate.data.put("profiles", JSONArray(candidate.routes.filter { it.string("id") != id }))
                candidate.assignments.keys().asSequence().toList().filter { candidate.assignments.string(it) == id }.forEach(candidate.assignments::remove)
                candidate.reconcilePolicy()
            }
            "refreshManaged" -> candidate.refreshManaged(id, args.string("sourceId"))
            "refreshGeofiles" -> assets.prepare(candidate, id, refresh = true, only = args.string("kind"))
            "refreshRouting" -> {
                val hasManaged = candidate.route(id).mapObject("profile").objects("ManagedSources").isNotEmpty()
                runRoutingRefresh(hasManaged, args, { candidate.refreshManaged(id) }, { assets.prepare(candidate, id, refresh = true) })?.let { pause ->
                    check(generation)
                    return challengeResource(pause.review, "refreshRouting", pause.resumeArgs)
                }
            }
            "restore" -> {
                val preview = args.optBoolean("preview")
                // A restore clears the connection intent, which a running VPN would then outlive; as on desktop, disconnect first.
                requireDisconnectedForRestore(preview, mutable.value, engine.running)
                // Always consume the normalized validated DTO returned by Go/Rust (never raw backup JSON).
                val negotiatedGroupImport = PolicyRouting.negotiatedGroupImportCapability()
                val opened = PolicyRouting.openBackupForRestore(args.getString("text"), args.getString("password"), negotiatedGroupImport)
                if (opened.version == PolicyRouting.BACKUP_VERSION_V1) {
                    val routed = candidate.restoreBackup(opened.normalizedCatalog)
                    check(generation)
                    if (preview) {
                        return obj("preview" to true, "version" to PolicyRouting.BACKUP_VERSION_V1).apply {
                            if (routed.isNotEmpty()) put("perAppTargetsRouted", JSONArray(routed))
                        }
                    }
                    return apply(candidate, generation, kind = PolicyRouting.TransactionKind.RESTORE).also {
                        if (routed.isNotEmpty()) it.put("perAppTargetsRouted", JSONArray(routed))
                    }
                }
                val summary = candidate.restoreBackupV2(opened.normalizedCatalog, opened.remap, opened.repair, preview = preview, policyGroupImportVersion = negotiatedGroupImport)
                check(generation)
                if (preview) return summary.copy().put("preview", true).put("version", PolicyRouting.BACKUP_VERSION_V2)
                return apply(candidate, generation, kind = PolicyRouting.TransactionKind.RESTORE).also { res ->
                    summary.optJSONArray("perAppTargetsRouted")?.takeIf { it.length() > 0 }?.let { res.put("perAppTargetsRouted", it) }
                    summary.optJSONObject("repair")?.let { res.put("repair", it) }
                    summary.optJSONObject("budget")?.let { res.put("budget", it) }
                }
            }
            else -> throw AppFailure("unsupported_operation")
        }
        check(generation)
        if (warning != null) return challenge(candidate, warning)
        return apply(candidate, generation, targetsMoved = targetsMoved, expectedRevision = expectedRev).also { result ->
            createdRoute?.let { result.put("routeId", it) }
            // What this save stored, for an editor that stays open: a refresh can change it before the editor reads it.
            if (command == "saveRouting" && id.isNotEmpty()) result.put("stored", PolicyEditingSupport.storedProfile(candidate.route(id)))
        }
    }
    /** Publishes the refresh of [id] that [refresh] makes in [candidate]: it applies, or the warning it returns waits for the
     *  user's approval ([awaitApproval], [challenge]); [explicitImport] goes with that review. A failure, applying included,
     *  is recorded ([recordingFailure]); [added] is the subscription an import is adding, as it added it. Nothing is
     *  published or recorded once the refresh's update [ended]. */
    private fun publishRefresh(id: String, candidate: Catalog, generation: Long, manual: Boolean, explicitImport: Boolean = false, added: JSONObject? = null,
        ended: () -> Boolean = { false }, refresh: () -> JSONObject?): JSONObject {
        val baseRevision = revision
        val kind = if (manual) PolicyRouting.TransactionKind.MANUAL_REFRESH else PolicyRouting.TransactionKind.SCHEDULED_REFRESH
        val warning = recordingFailure(id, generation, manual, added, ended) {
            refresh() ?: run {
                checkRefreshGuard(generation, epoch.get(), baseRevision, revision, domain = candidate.domain)
                return replacing { apply(candidate, generation, refresh = true, kind = kind, sourceId = id, ended = ended) }
            }
        }
        check(generation, ended)
        awaitApproval(id, warning, generation, ended)
        check(generation, ended)
        // A background refresh records its own wait above without replacing an active challenge already shown
        // to the user (for example a pending new import whose only copy lives in approval).
        if (preservesActiveApproval(manual, approval != null)) return obj("warning" to warning)
        return challenge(candidate, warning, explicitImport)
    }
    /** Runs [refresh] of [id]; a failure is recorded on the applied catalog, so the retry delays apply (D-3), and [manual]
     *  starts the short retries again. The candidate may hold half the update, so nothing of it is kept. A subscription an
     *  import is adding has no stored state: [added], as the import added it, stays with its failed first download and its
     *  link alone ([Catalog.keepFailedImport]), so Download options and Refresh reach it, and the failure names it. A cancelled
     *  download or command, or an F7 disabled-capability refusal, writes nothing to the catalog. */
    private inline fun <T> recordingFailure(id: String, generation: Long, manual: Boolean, added: JSONObject?, noinline ended: () -> Boolean = { false }, refresh: () -> T): T = try { refresh() } catch (error: Exception) {
        if (error is ResourceReview) throw error
        // A download that a network change cancelled did not fail; F7 disabled-capability refusals write nothing.
        check(generation, ended); if (!shouldRecordRefreshFailure(error, code(error))) throw error
        if (recordRefreshFailureToCatalog(catalog, id, code(error), manual, added) { failed, refresh -> apply(failed, generation, refresh = refresh, ended = ended) }) {
            throw AppFailure(code(error), error, source = id)
        }
        throw error
    }
    /** A subscription whose refresh needs the user's approval waits for it in the applied catalog too, a restart included: its
     *  next attempt is at most two hours ahead, and it holds back no other subscription (D-2). One an import is adding is not
     *  stored yet. */
    private fun awaitApproval(id: String, warning: JSONObject?, generation: Long, ended: () -> Boolean = { false }) {
        if (warning == null || catalog.sources.none { it.string("id") == id }) return
        check(generation, ended)
        val waiting = catalog.copy(); waiting.awaitApproval(id, warning.optJSONArray("riskCodes"))
        apply(waiting, generation, refresh = true, ended = ended)
    }
    private fun challenge(candidate: Catalog, warning: JSONObject, explicitImport: Boolean = false): JSONObject {
        val token = newId(); warning.put("token", token)
        val added = catalog.sources.none { it.string("id") == warning.string("subscriptionId") }
        approval = Approval(token, revision, now() + 300, candidate, warning, added = added, explicitImport = explicitImport)
        publish(); return obj("warning" to warning)
    }
    private fun challengeResource(review: ResourceReview, command: String, args: JSONObject): JSONObject {
        if (review.kind == "domains") {
            catalog.routes.firstOrNull { route ->
                route.string("id") == review.routeID &&
                    route.mapObject("profile").objects("ManagedSources").any { it.string("url") == review.url }
            }?.let {
                Catalog.markManagedApprovalRequired(it, review.url)
                runCatching { persist(catalog) }
                revision++
            }
        }
        val token = newId()
        val warning = review.warning.copy().put("token", token).put("mode", "resource").put("routeId", review.routeID).put("resourceURL", review.url)
        approval = Approval(token, revision, now() + 300, review.catalog.copy(), warning, command, args.copy())
        publish(); return obj("warning" to warning)
    }
    private fun name(text: String) = text.trim().takeIf { nameProblem(it) == null } ?: throw AppFailure("invalid_input")
    /** The installed apps the per-app editor lists, read without the lock: a refresh or a Connect that holds it kept the
     *  editor on "Loading app list…", and a Connect or Stop waited behind this scan of every app's label. [listed] are the
     *  packages of the catalog the editor shows, as nothing of [catalog] is read outside the lock. The "apps" command reads
     *  them here too ([execute]); the repository is not busy meanwhile. */
    suspend fun installedApps(listed: List<String>): JSONObject = withContext(Dispatchers.IO) {
        ready.await()
        storageFailure?.let { throw AppFailure(it) }
        // A read saves nothing, so its failure is marked as refused ([refusedMark]).
        try { appList(listed).also { mutable.update { succeeded(it) } } }
        catch (error: Exception) { val code = code(error); report(error, null, refusedMark(code, committed = false)); throw AppFailure(code) }
    }
    /** The apps allowed the network, and those of [listed] that are not, without Elarni; reads only the package manager. */
    private fun appList(listed: List<String>): JSONObject {
        val networkApps = app.packageManager.getInstalledApplications(0).filter {
            app.packageManager.checkPermission(android.Manifest.permission.INTERNET, it.packageName) == PackageManager.PERMISSION_GRANTED
        }
        val selected = listed.mapNotNull { runCatching { app.packageManager.getApplicationInfo(it, 0) }.getOrNull() }
        return obj("apps" to JSONArray((networkApps + selected).distinctBy { it.packageName }.filter { it.packageName != app.packageName }.map {
            obj("package" to it.packageName, "name" to app.packageManager.getApplicationLabel(it).toString(), "uid" to it.uid)
        }.sortedBy { it.string("name").lowercase() }))
    }
    // The export names no app, server/group label, ID, endpoint, domain, URL, credential, or historical connection label.
    private fun diagnostics(): JSONObject = buildDiagnostics(
        catalog = catalog,
        state = mutable.value,
        coreVersion = Native.call("xrayVersion").string("version"),
        automationStatus = automation.status,
        settings = catalog.settings,
    )

    /** Queries Rust `directSources` for the selected server's assigned routing off the repository mutex; returns null without a selected Xray server. */
    suspend fun directSources(strictKillSwitch: Boolean = false): RoutingExplainResult<List<DirectSourceView>>? = withContext(Dispatchers.IO) {
        ready.await()
        if (storageFailure != null) return@withContext null
        val snapshot = mutable.value
        val publishedCatalog = Catalog(snapshot.catalog)
        val node = publishedCatalog.nodeOrNull(publishedCatalog.selected)?.takeIf { it.string("format") == "xrayProfile" } ?: return@withContext null
        val route = publishedCatalog.routeFor(publishedCatalog.selected)
        val live = PolicyLiveSnapshot.parse(
            raw = snapshot.policyGroupsSnapshot,
            connected = snapshot.connection == "connected",
            expectPolicySession = snapshot.isPolicySession,
            catalogRevision = publishedCatalog.revision,
            runningCatalogRevision = snapshot.runningCatalogRevision,
            installedPolicyRevision = snapshot.installedPolicyRevision,
            usingPreviousConfig = snapshot.usingPreviousConfig,
            snapshotError = snapshot.policySnapshotError,
        )
        val built = runCatching {
            publishedCatalog.buildCompileRequest(
                node = node,
                route = route,
                setting = publishedCatalog.settings,
                context = app,
                vpn = publishedCatalog.settings.optBoolean("xrayTunEnabled", true),
                inboundAuth = null,
                backups = publishedCatalog.coreBackups(),
                requireManagedLists = false,
            )
        }.getOrElse { err ->
            return@withContext RoutingExplainResult.Error((err as? AppFailure)?.code ?: PolicyRouting.ERR_POLICY_INVALID)
        }
        val (request, policyActive, slotMap) = built
        request.put("profile", node.getJSONObject("config"))
        route?.let { assets.originals(it) }?.takeIf { it.length() > 0 }?.let { request.put("files", it) }
        if (policyActive) {
            if (strictKillSwitch) request.put("strictKillSwitch", true)
            RoutingExplain.directSourcesLiveState(live, slotMap)?.let { request.put("liveState", it) }
        }
        val cacheKey = RoutingExplain.directSourcesCacheKey(
            catalog = publishedCatalog,
            node = node,
            route = route,
            settings = publishedCatalog.settings,
            liveSnapshot = live,
            strictKillSwitch = strictKillSwitch,
        )
        synchronized(directSourcesCache) { directSourcesCache[cacheKey]?.let { return@withContext it } }
        val result = try {
            RoutingExplainResult.Ok(RoutingExplain.directSources(Native.domain("directSources", request), expectPolicyVersion = policyActive))
        } catch (err: AppFailure) {
            RoutingExplainResult.Error(err.code)
        } catch (_: Exception) {
            RoutingExplainResult.Error(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        }
        if (result is RoutingExplainResult.Ok) synchronized(directSourcesCache) { directSourcesCache[cacheKey] = result }
        result
    }

    private fun directSourcesJson(strictKillSwitch: Boolean): JSONObject {
        val node = catalog.nodeOrNull(catalog.selected)?.takeIf { it.string("format") == "xrayProfile" } ?: return obj("schemaVersion" to 1, "sources" to JSONArray())
        val route = catalog.routeFor(catalog.selected)
        val snap = mutable.value
        val live = PolicyLiveSnapshot.parse(
            raw = snap.policyGroupsSnapshot,
            connected = snap.connection == "connected",
            expectPolicySession = snap.isPolicySession,
            catalogRevision = catalog.revision,
            runningCatalogRevision = snap.runningCatalogRevision,
            installedPolicyRevision = snap.installedPolicyRevision,
            usingPreviousConfig = snap.usingPreviousConfig,
            snapshotError = snap.policySnapshotError,
        )
        val (request, policyActive, slotMap) = catalog.buildCompileRequest(
            node = node, route = route, setting = catalog.settings, context = app,
            vpn = catalog.settings.optBoolean("xrayTunEnabled", true), inboundAuth = null,
            backups = catalog.coreBackups(), requireManagedLists = false,
        )
        request.put("profile", node.getJSONObject("config"))
        route?.let { assets.originals(it) }?.takeIf { it.length() > 0 }?.let { request.put("files", it) }
        if (policyActive) {
            if (strictKillSwitch) request.put("strictKillSwitch", true)
            RoutingExplain.directSourcesLiveState(live, slotMap)?.let { request.put("liveState", it) }
        }
        val reply = Native.domain("directSources", request)
        // Strict validation before returning to caller.
        RoutingExplain.directSources(reply, expectPolicyVersion = policyActive)
        return reply
    }
    /** What the System info and Route table pages show, read without the lock like the installed apps ([installedApps]):
     *  neither reads the catalog, and a recovery round, a refresh or a Connect that holds the lock kept the page on
     *  "Loading…" until it ended, up to a minute. */
    private suspend fun systemPage(page: String): JSONObject {
        ready.await()
        storageFailure?.let { throw AppFailure(it) }
        try { return (if (page == "systemInfo") systemInfo() else routeTable()).also { mutable.update { succeeded(it) } } }
        catch (error: Exception) { val code = code(error); report(error, null, refusedMark(code, committed = false)); throw AppFailure(code) }
    }
    private fun systemInfo(): JSONObject {
        val service = engine.service
        return obj("platform" to "Android ${Build.VERSION.RELEASE}", "sdk" to Build.VERSION.SDK_INT, "device" to "${Build.MANUFACTURER} ${Build.MODEL}",
            "abis" to JSONArray(Build.SUPPORTED_ABIS.toList()), "cores" to Runtime.getRuntime().availableProcessors(), "app" to BuildConfig.VERSION_NAME,
            "core" to Native.call("xrayVersion").string("version"), "vpnConsent" to vpnConsented(app),
            "alwaysOn" to (service?.isAlwaysOn == true), "lockdown" to (service?.readLockdown?.invoke() == true), "networkAvailable" to (engine.physical() != null),
            "batteryExempt" to app.getSystemService(android.os.PowerManager::class.java).isIgnoringBatteryOptimizations(app.packageName))
    }
    private fun routeTable(): JSONObject {
        val connectivity = app.getSystemService(android.net.ConnectivityManager::class.java)
        return obj("networks" to JSONArray(connectivity.allNetworks.mapNotNull { network ->
            val links = connectivity.getLinkProperties(network) ?: return@mapNotNull null
            obj("interface" to links.interfaceName, "vpn" to (connectivity.getNetworkCapabilities(network)?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) == true),
                "routes" to JSONArray(links.routes.map { obj("destination" to it.destination.toString(), "gateway" to (it.gateway?.hostAddress ?: "")) }), "dns" to JSONArray(links.dnsServers.map { it.hostAddress }))
        }))
    }
    private fun wantsRecovery(value: Catalog = catalog) = automation.intent && (value.settings.optBoolean("onDemandEnabled") || value.data.mapObject("automation").optBoolean("enabled"))
    suspend fun networkChanged() {
        ready.await(); mutex.withLock {
            observeNetwork()
            // The per-app rules name the Private DNS provider: another one is reached once the tunnel is built again. When the
            // saved catalog builds none and the old core runs on, whatever the state says of it, the catalog that core runs is
            // built: its rules would keep the way to a provider that Android no longer uses open for any socket without an owner.
            if (!stopRequested.get() && engine.privateDnsRouteChanged(catalog.settings)) {
                if (restart(epoch.get()) == RestartOutcome.FAILED && engine.running)
                    engine.runningCatalog()?.let { restart(epoch.get(), value = it) }
                publish()
            }
        }
    }
    /** Reads the network path now, under the lock: for a network callback, and for a catalog that opened later, whose
     *  automation knows no network yet. */
    private fun observeNetwork() {
        val observed = watch.generation
        // Callbacks can wait behind a connection transaction and arrive out
        // of order. Read the current physical path under the same owner;
        // an old snapshot must not restart a newly connected tunnel.
        val connectivity = app.getSystemService(android.net.ConnectivityManager::class.java)
        val networks = connectivity.allNetworks.filter {
            connectivity.getNetworkCapabilities(it)?.let { capabilities ->
                capabilities.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    capabilities.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            } == true
        }
        val physical = engine.physical()
        // The core's own lookups follow the identified default physical network (bootstrap alone inside a self-only VPN),
        // keeping the bootstrap server the running core started with.
        engine.updateResolver()
        val signature = "${physical?.networkHandle ?: 0}:" + networks.map { it.networkHandle }.sorted().joinToString(",")
        val available = networks.isNotEmpty()
        val path = automation.path
        automation.path(signature, available, Automation.clock())
        if (automation.path != path) pathGeneration++
        // Stalls, liveness failures and checks still running on the old path of the core's sockets say nothing about this
        // one; a standby network that came or went leaves them.
        followPath()
        engine.onEndpointRecoveryNetworkChanged(watch.generation, Automation.clock(), available)
        moveCheck?.let { moved(it, physical) }
        // A start waiting for the network tries now rather than after its delay.
        if (waiting != null && available) startRetry.networkAvailable(Automation.clock())
        // The VPN's underlying network is the default one, which Android tracks itself: the core binds no socket.
        // New sockets follow the default network, and the network callbacks tell the core when its sockets' path changed.
        // A restart resets every tunneled connection, so the network the core uses leaving restarts it only when one of its
        // endpoints cannot work on the next one ([checkMove]), whether recovery is on or not. The new default often comes
        // before the old network leaves the list; that later loss calls here again.
        // An open approval does not hold this back; it gates only its own candidate.
        val used = engine.network
        if (engine.running && used != null && used !in networks && physical != null && connectionWanted()) checkMove(physical)
        else if (used != null) relink(used, physical, networks, observed)
        publish()
        // The new path is checked, and a start that waited for the network tried, now and not at the end of a long wait.
        wake()
    }
    /** Counts the network path's changes ([observeNetwork]); a move check carries the one it began on. */
    private var pathGeneration = 0L
    /** Tracks the last XDNS resolver link check while the start network stays listed ([ResolverRelink]). */
    private val resolverRelink = ResolverRelink<android.net.Network>()
    /** While [used] stays listed, judges XDNS resolvers on [selected]'s link (new sockets follow the default), without
     *  lookups and preserving generation protection and ordinary endpoint policy. */
    private fun relink(used: android.net.Network, selected: android.net.Network?, networks: List<android.net.Network>, observed: Long) {
        if (!engine.running || moveCheck != null || !connectionWanted()) return
        val table = engine.endpoints ?: return
        if (resolverRelink.reason(table, used, selected, networks, observed, watch.generation) { runCatching { engine.link(it) }.getOrNull() } != null)
            restart(epoch.get(), PathDecision(watch, observed))
    }
    /** The move check in flight ([checkMove]), until it decides, a newer one replaces it or another network is selected. */
    private var moveCheck: MoveCheck<android.net.Network>? = null
    /** Whether [check] is still the running core's: the same core runs, on the network the check followed, and is wanted. */
    private fun owns(check: MoveCheck<android.net.Network>) =
        engine.endpoints === check.table && engine.running && connectionWanted() && (!check.followed || engine.network == check.network)
    /** The repository processed a newer path while [check] was open, [selected] being the physical network now. Another
     *  network selected (one that came, such as Wi-Fi coming back while the core went on over mobile data) ends the check:
     *  an answer on its network would restart sessions that already use the other one, whose own check takes the names when
     *  the followed network leaves. Its own network still selected, its link changed: the answers it holds are judged again
     *  on the new link ([MoveLookups.relinked]), so a route that came after the answer restarts the core for it. */
    private fun moved(check: MoveCheck<android.net.Network>, selected: android.net.Network?) {
        if (check.generation == watch.generation) return
        val retry = check.restartDropped
        if (!check.moved(selected, watch.generation) || !owns(check)) {
            moveCheck = null
            if (retry && selected != null && engine.running && engine.endpoints === check.table && connectionWanted()) checkMove(selected)
            return
        }
        if (!check.followed) return
        check.restartDropped = false
        val reason = check.lookups.relinked(runCatching { engine.link(check.network) }.getOrNull())
        if (reason != null) {
            if (restart(epoch.get(), PathDecision(watch, check.generation)) == RestartOutcome.DROPPED) check.restartDropped = true
            else moveCheck = null
        } else if (check.lookups.complete) moveCheck = null
    }
    /** The network the running core uses left, and [next] is the physical network now. The core was told at once, by the
     *  network callback (ElarniApplication), and runs on: its connections go on over [next] where their transport can. Its
     *  endpoints' names are looked up again on [next] and its link read, outside this lock; then the core goes on over [next]
     *  ([Engine.follow]), and restarts only when that showed an endpoint that cannot work there ([NetworkMove.restartReason]).
     *  A round's answers act only on the path it began on ([MoveCheck.holds]): a newer path meanwhile drops them, and the
     *  pass that processes it decides whether the check goes on ([moved]). A newer automation path or another core drops the
     *  first round's result too: the pass that saw it decides for itself. Names whose lookup failed on [next] are looked up
     *  again, outside this lock, with a growing delay ([MoveLookups]) while the connection is wanted, the same core runs and
     *  [next] is still the network it uses. An answer whose address has no route on [next] yet waits, without another
     *  lookup, for a change of [next]'s link that brings the route. The check ends, and the move is complete, only once
     *  nothing is pending. */
    private fun checkMove(next: android.net.Network) {
        val table = engine.endpoints ?: return
        if (moveCheck?.let { it.network == next && it.path == pathGeneration && it.table === table } == true) return
        val check = MoveCheck(next, pathGeneration, table, watch.generation).also { moveCheck = it }
        scope.launch {
            val lookups = check.lookups
            var dropped = false
            while (true) {
                if (check.followed || dropped) delay((lookups.delay() * 1000).toLong())
                val begun = check.generation
                val answers = engine.lookUp(lookups.pending, next).await()
                val link = runCatching { engine.link(next) }.getOrNull()
                val again = mutex.withLock {
                    if (moveCheck !== check) return@withLock false
                    val current = if (check.followed) engine.network == next else check.path == pathGeneration
                    if (!current || !owns(check)) { moveCheck = null; return@withLock false }
                    dropped = !check.holds(begun, watch.generation)
                    if (dropped) return@withLock true
                    val reason = lookups.answered(answers, link)
                    if (reason != null) {
                        val droppedRestart = restart(epoch.get(), PathDecision(watch, begun)) == RestartOutcome.DROPPED
                        if (droppedRestart && check.followed) check.restartDropped = true
                        else moveCheck = null
                    } else {
                        if (!check.followed) { engine.follow(next); check.followed = true }
                        if (lookups.complete) moveCheck = null
                    }
                    publish()
                    // Only answers that wait for their route left: the changes of the link bring them ([moved]). A link Android
                    // did not have yet is read again ([MoveLookups.again]): its first reading changes no path.
                    moveCheck === check && lookups.again
                }
                if (!again) return@launch
            }
        }
    }
    /** A listed app installed, removed or reinstalled while connected takes its route once the tunnel is built again.
     *  When Only listed apps has none of its apps left installed, the connection stays up with no other app in the tunnel,
     *  also through recovery and failover ([withoutListedApp]), and the state says why until one is installed again.
     *  Lockdown, which blocks the apps a VPN leaves out, takes every app. */
    suspend fun packagesChanged() {
        ready.await(); mutex.withLock {
            if (stopRequested.get() || !engine.listedAppsChanged()) return@withLock
            restart(epoch.get())
            // Also when this restart failed: recovery retries the connection as it now is.
            withoutListedApp = engine.noListedAppInstalled(catalog.settings)
            if (mutable.value.connection == "connected") {
                if (!engine.noListedAppInstalled(catalog.settings)) mutable.update { it.copy(error = it.error.takeUnless { error -> error == "per_app_none_installed" }) }
                else if (engine.service?.readLockdown?.invoke() == false) report(AppFailure("per_app_none_installed"))
            }
            publish()
        }
    }
    /** Persists managed lists or asset revisions [start] wrote to [catalog] and retires superseded asset directories. */
    private fun commitStartCatalog(editsBefore: Long) {
        if (edits == editsBefore) return
        runCatching { persist(catalog) }.onFailure { if (it is Exception) report(it) }
        revision++
        runCatching { retireAssets() }
    }
    private enum class RestartOutcome { RESTARTED, DROPPED, CANCELLED, FAILED }
    /** Ends a cancelled restart that began at [connects] Connect requests: the Cancel of another command leaves nothing
     *  else to set the state, retry the start or release a tunnel without a core. */
    private fun settleCancelled(connects: Long) {
        val superseded = stopRequested.get() || connectRequests.get() != connects
        val settled = afterCancelledRestart(superseded, engine.running, wantsRecovery()) ?: return
        if (settled == "disconnected") runCatching { engine.stop() }
        state(settled)
        if (settled == "failed") automation.schedule(Automation.clock())
        if (settled == "disconnected") engine.service?.finish()
    }
    /** Restarts the core on the current network; a Disconnect or Cancel meanwhile is no failure. Returns the outcome;
     *  failures are reported. A per-app server target that a refresh took fails the start before it stops the old core,
     *  which then carries traffic as before: the state stays Connected and says why, as after a change that fails so
     *  ([apply]), and no retry can succeed until the target changes ([keptAfter]). [decision]: as for [start]; a restart it
     *  drops is no failure either and leaves the running core's state and checks intact. [value]: the catalog to build from. */
    private fun restart(generation: Long, decision: PathDecision? = null, value: Catalog = catalog): RestartOutcome {
        val editsBefore = edits
        val connects = connectRequests.get()
        try {
            if (decision == null) state("connecting")
            start(value, generation, decision = decision, beforeStop = { if (decision != null) state("connecting") })
            wakeResuming = false
            commitStartCatalog(editsBefore)
            automation.healthy(Automation.clock()); state("connected"); return RestartOutcome.RESTARTED
        } catch (error: Exception) {
            if (dropped(error)) return RestartOutcome.DROPPED
            if (code(error) == "cancelled") { settleCancelled(connects); return RestartOutcome.CANCELLED }
            if (keptAfter(error)) state("connected")
            else {
                state("failed")
                val recovery = wantsRecovery()
                if (recovery) automation.schedule(Automation.clock())
                else if (shouldFinishAfterFailure(recovery, engine.running, automation.sleeping)) engine.service?.finish()
            }
            report(error)
            return RestartOutcome.FAILED
        }
    }
    /** Whether a start ended with [error] because the network path its restart or switch was decided on moved, before it
     *  stopped the running core ([PathDecision]), which runs on and is checked afresh on the new path. */
    private fun dropped(error: Exception) = (error as? AppFailure)?.code == PathDecision.MOVED && engine.running
    /** Whether the old core still carries traffic as before after a restart failed with [error]: a per-app target's server
     *  gone fails the start before the old core stops. A tunnel that no longer fits Block connections without VPN
     *  ([lockdownSwitch]) does not: lockdown blocks the apps it leaves out. */
    private fun keptAfter(error: Exception) = keepsRunningAfter(code(error), engine.running,
        engine.service?.let { lockdownSwitch(engine.running && it.tunnelOpen, it.splitsApps, it.splitDropped, it.readLockdown(), it.keepDiscovery) })
    /** The lockdown reading and the catalog [revision] a tunnel rebuild for lockdown failed with ([lockdownSwitched]). */
    private var lockdownFailure: String? = null
    /** Follows Android's Block connections without VPN switched while connected, at the tick (Android tells a connected
     *  VPN nothing of the switch, so within [calmTick] while the app is in the background): on, it blocks every app the
     *  split tunnel leaves out, so the tunnel is built again with every app in it and the core routes each one by its rule;
     *  off, the split comes back. The rebuilt tunnel, which read the switch again, says once what changed ([lockdownNotice]).
     *  A rebuild that fails leaves the state Failed, as the old tunnel no longer fits ([keptAfter]), and is reported once:
     *  it is tried again only after the catalog changes or lockdown reads otherwise, not at every tick. */
    private fun lockdownSwitched(generation: Long) {
        val service = engine.service ?: return
        val lockdown = service.readLockdown()
        syncTunnelState(tunnelOpen = service.tunnelOpen, keepDiscovery = service.keepDiscovery, lockdown = Build.VERSION.SDK_INT >= 29 && lockdown)
        val hadSplitsApps = service.splitsApps
        val hadSplitDropped = service.splitDropped
        val on = lockdownSwitch(engine.running && service.tunnelOpen, hadSplitsApps, hadSplitDropped, lockdown, service.keepDiscovery) ?: run { lockdownFailure = null; return }
        val attempt = "$lockdown:$revision"
        if (lockdownFailure == attempt) return
        lockdownFailure = attempt.takeIf { restart(generation) == RestartOutcome.FAILED }
        if (lockdownFailure == null && engine.running && mutable.value.connection == "connected" &&
            engine.service?.let { shouldReportLockdownNotice(on, hadSplitsApps, hadSplitDropped, it.splitsApps, it.splitDropped) } == true)
            report(AppFailure(lockdownNotice(on, engine.noListedAppInstalled(catalog.settings))))
    }
    /** The user still wants the connection, and neither the screen pause nor a Disconnect holds it. */
    private fun connectionWanted() = automation.intent && !automation.sleeping && !stopRequested.get()
    /** Restarts the core inside the interface it has, so nothing leaves outside the VPN meanwhile. Without recovery to
     *  retry it, a start that fails releases the interface: Android has no kill switch of the app's own to keep it for.
     *  A Disconnect or Cancel meanwhile is no failure, and the old core that still runs after a per-app target's server
     *  went stays Connected, as for [restart], as does the core a [decision] that a newer path dropped did not stop. */
    private fun restartInTunnel(generation: Long, decision: PathDecision? = null) {
        val editsBefore = edits
        val connects = connectRequests.get()
        try {
            if (decision == null) state("connecting")
            start(catalog, generation, keepTunnel = true, decision = decision, beforeStop = { if (decision != null) state("connecting") })
            wakeResuming = false
            commitStartCatalog(editsBefore)
            automation.healthy(Automation.clock()); state("connected")
        } catch (error: Exception) {
            if (dropped(error)) return
            if (code(error) == "cancelled") { settleCancelled(connects); return }
            if (keptAfter(error)) { state("connected"); report(error); return }
            val recovery = wantsRecovery()
            if (!recovery) runCatching { engine.stop() }
            state("failed")
            if (recovery) automation.schedule(Automation.clock())
            else if (shouldFinishAfterFailure(recovery, engine.running, automation.sleeping)) engine.service?.finish()
            report(error)
        }
    }
    suspend fun screenChanged(sleeping: Boolean, atMs: Long = SystemClock.elapsedRealtime()) {
        ready.await()
        var notifyPath = false
        mutex.withLock {
            if (!catalog.settings.optBoolean("disconnectOnSleep")) {
                if (engine.running) {
                    notifyPath = synchronized(sleepClock) {
                        if (sleeping) { sleepClock.noteSleep(atMs); false } else sleepClock.noteWake(atMs)
                    }
                }
                return@withLock
            }
            automation.sleepChanged(sleeping, Automation.clock())
            if (sleeping) {
                val hadWake = wakeResuming
                wakeResuming = false
                if (engine.running) { try { engine.stop() } finally { state("paused") } }
                else if (hadWake) state("paused")
            }
            // A tunnel that a tile, boot or an external request started while the screen was off is already up.
            if (!sleeping && automation.intent && !engine.running) {
                if (mutable.value.connection == "paused") wakeResuming = true
                automation.rearm(Automation.clock()); automation.schedule(Automation.clock())
            }
        }
        if (notifyPath) LibXray.socketPathChanged()
    }
    suspend fun deviceIdleChanged(idle: Boolean, atMs: Long = SystemClock.elapsedRealtime()) {
        ready.await()
        var notifyPath = false
        mutex.withLock {
            if (engine.running) {
                engine.onEndpointRecoveryDozeChanged(idle, Automation.clock(), automation.online)
            }
            if (catalog.settings.optBoolean("disconnectOnSleep") || !engine.running) return@withLock
            notifyPath = synchronized(sleepClock) {
                if (idle) { sleepClock.noteDozeEnter(atMs); false } else sleepClock.noteDozeExit(atMs)
            }
        }
        if (notifyPath) LibXray.socketPathChanged()
    }
    /** Runs one non-blocking F3 background endpoint recovery lookup wave on a stable network (independent of network loss). */
    private fun triggerEndpointRecovery(time: Double, generation: Long) {
        engine.onEndpointRecoveryNetworkChanged(watch.generation, time, automation.online)
        val attempt = engine.beginEndpointRecovery(time, automation.online) ?: return
        val lookups = engine.lookUp(attempt.hosts)
        scope.launch {
            var handedOff = false
            try {
                val answers = lookups.await()
                mutex.withLock {
                    handedOff = true
                    handleEndpointRecoveryCompletion(
                        attempt = attempt,
                        isGenerationCurrent = { generation == epoch.get() },
                        stopRequested = { stopRequested.get() },
                        engineRunning = { engine.running },
                        networkCurrent = { watch.generation == attempt.networkGeneration },
                        abortAttempt = { engine.abortEndpointRecovery(attempt) },
                        finishAttempt = {
                            engine.finishEndpointRecovery(
                                attempt = attempt,
                                answers = answers,
                                now = Automation.clock(),
                                online = automation.online,
                                networkCurrent = { watch.generation == attempt.networkGeneration },
                                valid = { check(generation) },
                            )
                        },
                        onRecovered = {
                            val snap = engine.policyGroupsSnapshot?.copy()
                            val rev = snap?.optLong("revision", 0L) ?: 0L
                            captureRevisionLabels(catalog, rev)
                            mutable.update { it.copy(
                                isPolicySession = engine.isPolicySession,
                                installedPolicyRevision = if (rev > 0L) rev else it.installedPolicyRevision,
                                policyGroupsSnapshot = snap,
                                policySnapshotError = null,
                            ) }
                            publish()
                        },
                        rollbackCore = {
                            if (generation == epoch.get() && !stopRequested.get()) {
                                start(catalog, generation, keepTunnel = wantsRecovery())
                                state("connected")
                                true
                            } else false
                        },
                        onCoreStoppedFailure = { error ->
                            if (!stopRequested.get()) {
                                if (!wantsRecovery() && !engine.running) runCatching { engine.stop(releaseTunnel = true) }
                                state("failed")
                                if (code(error) != "cancelled" && !dropped(error)) report(error)
                                if (wantsRecovery()) automation.schedule(Automation.clock())
                                if (shouldFinishAfterFailure(wantsRecovery(), engine.running, automation.sleeping)) {
                                    engine.service?.finish()
                                }
                            }
                        },
                    )
                }
            } finally {
                if (!handedOff) runCatching { engine.abortEndpointRecovery(attempt) }
            }
        }
    }
    suspend fun boot() {
        ready.await()
        // The placeholder of a catalog storage could not open holds no setting; a Retry that opens it follows the saved one.
        if (mutex.withLock { catalogUnavailable.also { if (it) blockedStart = blockedStart ?: "boot" } }) return
        if (catalog.settings.optBoolean("launchAtBoot") && catalog.selected.isNotEmpty()) {
            runConnectReporting({ requestConnect(false, boot = true) }, ::report, ignoreCancelledFailure = false)
        }
    }
    /** Reads the running core's counters into the speed, and into the other counters with [monitoring] on. [unlocked]: the
     *  tick found the lock taken, so a speed for a connection that ended or switched meanwhile is dropped. */
    private fun sampleTraffic(monitoring: Boolean, unlocked: Boolean = false): Boolean {
        // A widget alone reads the counters for its speed line; the app reads them only on screen: for Home's speed
        // while it is in front, and for the other counters with monitoring on.
        val watched = (monitoring || inFront) && app.getSystemService(android.os.PowerManager::class.java).isInteractive || Widgets.shown(app)
        if (watched) {
            val token = synchronized(sampling) {
                if (unlocked && mutable.value.connection != "connected") return true
                trafficSampler.begin()
            }
            val metrics = Native.call("getRuntimeMetrics")
            val sample = TrafficRate.sample(metrics)
            synchronized(sampling) {
                if (unlocked && mutable.value.connection != "connected") return true
                val (accepted, rate) = trafficSampler.commit(token, sample)
                if (!accepted) return true
                mutable.update { it.copy(metrics = if (monitoring) metrics else it.metrics, rate = rate ?: it.rate) }
                Widgets.traffic(app, metrics, mutable.value)
            }
        } else {
            // Back in front, a speed from before would be stale, and the first reading would average the time away.
            synchronized(sampling) {
                trafficSampler.reset()
                if (mutable.value.rate != null) mutable.update { it.copy(rate = null) }
            }
        }
        return watched
    }
    /** Reads the running core's traffic counters without taking the repository lock, guided by the published
     *  state. Runs on its own loop in [ElarniVpnService] so speed on Home and the widget keeps updating
     *  even while [tick] itself holds the lock for a recovery round (up to a minute) or a command runs: every 2 s while
     *  someone watches the speed, and otherwise when [wake] says that someone may (connected, the app or the screen on). */
    suspend fun trafficTick() {
        ready.await()
        val state = mutable.value
        // The core may be stopping under the lock; a failed reading is no failure of anything the user did, and is read again soon.
        val watched = state.connection == "connected" && storageFailure == null && !stopRequested.get() &&
            try { sampleTraffic(state.catalog.mapObject("settings").optBoolean("monitoringEnabled"), unlocked = true) } catch (_: Exception) { true }
        trafficPause = if (watched) TICK else calmTick
    }
    suspend fun tick() {
        ready.await()
        // A tick that finds the lock taken, ends early or fails says nothing of what waits: the next comes soon.
        tickPause = TICK
        if (!mutex.tryLock()) return
        try {
            // An approval gates only applying its candidate; recovery keeps running on the applied catalog.
            if (storageFailure != null || stopRequested.get()) return
            val time = Automation.clock(); val generation = epoch.get()
            // A move the callback reported while a command held the lock: before any check reads or records a result.
            followPath()
            lockdownSwitched(generation)
            // A start that waits for the network tries again when it is due. Recovery, once turned on, retries instead.
            waiting?.let { pending ->
                if (engine.running || engine.service !== pending.owner || wantsRecovery()) { waiting = null; startRetry.reset() }
                else if (startRetry.due(time) && !pending.lookingUp) retryStart(pending, generation)
            }
            val config = catalog.data.optJSONObject("automation") ?: Automation.defaults()
            var probed = false
            // The core leaves a server that stops answering by itself while it has one to move to. Then it runs its own
            // transfer checks of the server in use, and this app's would only repeat them.
            var coreSelects = false
            var nativeRead = false
            var nativeState: CoreState? = null
            var sampledCore: EndpointTable? = null
            if (engine.running) {
                if (!Native.call("getXrayState").optBoolean("running")) {
                    // Without recovery, a core that stopped by itself starts again at once inside its interface, so nothing
                    // leaves outside the VPN meanwhile; twice in ten minutes at most, so one that keeps stopping cannot loop.
                    if (!wantsRecovery() && connectionWanted() && crashRestarts.allow(time)) {
                        runCatching { engine.stop(releaseTunnel = false) }
                        restartInTunnel(generation)
                    } else {
                        val recovery = wantsRecovery()
                        try { engine.stop(releaseTunnel = !recovery) } finally { state("failed") }
                        if (shouldFinishAfterFailure(recovery, engine.running, automation.sleeping)) engine.service?.finish()
                    }
                }
                // A provider group's core owns its retries: while it has no server that answers the connection shows failed,
                // and the core is still read until it selects one again.
                val group = engine.providerSelector
                if (engine.running && (mutable.value.connection == "connected" || group && mutable.value.connection == "failed")) engine.coreNodes?.let { nodes ->
                    nativeRead = true
                    sampledCore = engine.endpoints
                    val core = engine.readNativeState(nodes) ?: return@let
                    nativeState = core
                    coreSelects = core.selects || group
                    // A provider's reserve group keeps its automatic entry selected: the core owns the choice among the group,
                    // and this app shows the server it uses and forgets what it checked through it of the one it left.
                    if (group && coreActive?.let { (running, active, switches) -> running === nodes && active == core.active && switches == core.switches } != true) {
                        val left = coreActive?.second ?: catalog.selected
                        coreActive = Triple(nodes, core.active, core.switches)
                        engine.activeNode = core.active.takeIf { it != catalog.selected }
                        mutable.update { it.copy(activeNode = engine.activeNode) }
                        forgetChecks(time, setOf(left, core.active, catalog.selected))
                    }
                    // The core asks again for the names of the group's servers that had no address: those that have one now take
                    // their outbounds back, off this tick, one restore at a time.
                    val request = core.restoreToken to core.resolve
                    if (group && core.resolve > 0 && core.restoreToken.isNotEmpty() && core.missing.isNotEmpty() &&
                        request != coreResolve && restoring.compareAndSet(false, true)) {
                        coreResolve = request
                        val snapshot = catalog
                        scope.launch {
                            try { runCatching { engine.restore(snapshot, core.missing, core.restoreToken) } }
                            finally { restoring.set(false) }
                        }
                    }
                    if (group) {
                        coreConnection(mutable.value.connection, core.selects)?.let(::state)
                        if (!core.selects) probed = true
                    }
                    if (!group && core.active != catalog.selected) followCore(core.active, time)
                    // What this app's transfer checks said while the core had no server to move to lapses once it selects
                    // again, with a check in flight: none of this app's runs meanwhile to take a stall back.
                    else if (coreSelects) {
                        transfer.started(Automation.clock(), runningServer())
                        if (mutable.value.stalled) { mutable.update { it.copy(stalled = false) }; publish() }
                    }
                }
                // With failover on, its health check stands in for liveness after the first check: one probe a tick, none offline.
                if (!probed && engine.running && mutable.value.connection == "connected" && automation.online && (livenessCheck.at == null || !config.optBoolean("enabled")))
                    probed = liveness(catalog, generation, nativeRead, nativeState)
                // About 100 KB, so none starts in a tick that probed.
                if (engine.running && mutable.value.connection == "connected" && TransferCheck.targets.length() > 0) {
                    val freshNative = nativeRead && engine.endpoints === sampledCore
                    transferCheck(time, start = !probed && automation.online && !coreSelects && attributable(freshNative, nativeState),
                        nativeRead = freshNative, nativeState = nativeState)
                }
                // F3 stable-network recovery for failed policy/backup endpoints (runs independently of network loss).
                if (engine.running && mutable.value.connection == "connected" && automation.online && !automation.sleeping)
                    triggerEndpointRecovery(time, generation)
            }
            val recovery = wantsRecovery()
            if (shouldTickRecovery(automation.intent, automation.sleeping, recovery, mutable.value.connection, wakeResuming)) {
                if (recovery) automation.unattended(time)
                val targets = config.objects("targets")
                var healthy = engine.running
                var triggerRecovery = false
                val healthNative = nativeRead && engine.endpoints === sampledCore
                // A server no check can verify is neither healthy nor failed by a check ([liveness]).
                if (config.optBoolean("enabled") && engine.running && automation.online && !probed && attributable(healthNative, nativeState) &&
                    automation.healthDue(time, mutable.value.liveness == "ok") { uplinkGrew() }) run health@{
                    val tickEpoch = automation.epoch
                    var switchesInEvent = 0
                    val begun = watch.generation
                    // A path the callback published since this tick began is processed first: the stall evidence read next
                    // must be the path's that the check begins on, not the old one's.
                    followPath()
                    // A server whose transfers stalled twice in a row fails the check whatever its small probes do. A core that
                    // changes servers by itself does not hold this check back: it leaves a server within seconds, and the
                    // selection follows, which starts the count of failed checks over. Three in a row with the core where it was
                    // mean it finds alive a server this check, which comes in through the tunnel, cannot use.
                    val stalled = transfer.confirmed
                    // As on desktop and macOS, one passing target keeps the server; route through probeStarts so an
                    // immediately following round probe waits out the 500 ms gap on the selected server's lanes.
                    val selectedKeys = catalog.nodeOrNull(catalog.selected)?.let { Catalog.probeKeys(it) }.orEmpty()
                    var reused = healthNative
                    val attempt = if (stalled) null else spacedProbeAttempt(targets, selectedKeys, probeStarts, { android.os.SystemClock.elapsedRealtime() }, checkActive = { check(generation) }) { target ->
                        val useBefore = reused; reused = false
                        engine.probe(catalog, catalog.selected, target.copy().put("protocol", "activeProxy").put("method", "GET").put("timeout", 5),
                            hasNative = useBefore, nativeBefore = nativeState)
                    }
                    check(generation)
                    // The core's sockets moved to another path meanwhile: this check of the old one counts for nothing, and the
                    // next tick checks the new one.
                    followPath()
                    if (!countsHealthAttempt(livenessCheck, begun, stalled, attempt)) { healthy = engine.running; automation.healthAt = time; return@health }
                    // A switch this check leads to goes with its path through the candidate round, which can take 60 s.
                    val decision = PathDecision(watch, begun)
                    val russian = config.strings("russianEntryNodeIDs").toSet()
                    val healthOutcome = applyHealthProbeOutcome(
                        stalled = stalled,
                        attempt = attempt ?: ProbeAttempt(null, cut = false),
                        engineRunning = engine.running,
                        automation = automation,
                        selectedId = catalog.selected,
                        isRussian = catalog.selected in russian,
                        time = time,
                        onMeasured = { ok -> checked(ok) },
                    )
                    healthy = healthOutcome.healthy
                    triggerRecovery = healthOutcome.triggerRecovery
                    if (healthOutcome.skipped) return@health
                    val optimize = healthy && config.string("policy") == "lowestLatency" && time - automation.lastOptimization >= 300
                    if (optimize || (!healthy && triggerRecovery)) {
                        val scores = mutableMapOf<String, Double>()
                        val order = config.strings("nodeIDs").let { ids -> if (healthy) ids else automation.recoveryOrder(ids, catalog.selected,
                            ids.filter { id -> runCatching { Automation.tcp443(catalog.node(id).mapObject("config")) }.getOrDefault(false) }.toSet(), russian) }
                        // As on the other platforms the round ends 60 s after it began: it runs inside the tick, which holds the lock.
                        val probeTimeout = Automation.roundProbeTimeout.coerceIn(1, 15)
                        val deadline = Automation.clock() + 60
                        // The first server the deadline left unmeasured opens the next round.
                        var unmeasured: String? = null
                        for (id in automation.round(order, catalog.selected, time)) {
                            check(generation)
                            if (Automation.clock() + probeTimeout > deadline) { unmeasured = unmeasured ?: id; break }
                            // Like the health check, a candidate qualifies on a target that answers; the second target is
                            // tried only when the first fails, as each costs a handshake. Starts toward one SNI or server
                            // address are at least 500 ms apart, and a probe starts only when its timeout fits the round.
                            val keys = catalog.nodeOrNull(id)?.let { Catalog.probeKeys(it) }.orEmpty()
                            val attempt = spacedProbeAttempt(targets, keys, probeStarts, { android.os.SystemClock.elapsedRealtime() },
                                deadline = deadline, budget = probeTimeout, checkActive = { check(generation) }) { target ->
                                engine.probe(catalog, id, target.copy().put("protocol", "proxy").put("method", "GET").put("timeout", probeTimeout), deadline = deadline).getDouble("latencyMs")
                            }
                            // One the deadline left unmeasured is no failure: the next round starts with it.
                            if (attempt.cut && attempt.value == null) { unmeasured = unmeasured ?: id; continue }
                            // Nor is one no check can attribute (an XDNS server): it is no candidate either.
                            if (attempt.refused) continue
                            val score = attempt.value
                            automation.observe(id, score != null, id in russian)
                            if (score == null) automation.cooldown[id] = time + 60 else scores[id] = score
                        }
                        unmeasured?.let(automation::roundStopped)
                        var chosen = automation.choose(config.string("policy"), order, catalog.selected, scores, healthy, time)
                        // The server about to replace this one must pass transfers too; one that stalls is skipped. The next
                        // winner, unchecked past the deadline, does not replace the selected server.
                        var skipped = false
                        while (chosen != null && chosen != catalog.selected && TransferCheck.targets.length() > 0) {
                            if (skipped && Automation.clock() >= deadline) { chosen = catalog.selected; break }
                            check(generation)
                            if (engine.transfer(catalog, chosen) != TransferCheck.STALLED) break
                            automation.observe(chosen, false, chosen in russian)
                            automation.cooldown[chosen] = Automation.clock() + 60
                            scores.remove(chosen)
                            skipped = true
                            chosen = automation.choose(config.string("policy"), order, catalog.selected, scores, healthy, time)
                        }
                        if (chosen != null && chosen != catalog.selected) {
                            // The path moved during the round or epoch/switch budget lapsed: let the next tick re-check.
                            val (accepted, allowSwitch) = automation.acceptCompletion(tickEpoch, Automation.clock(), switchCountInEvent = switchesInEvent)
                            if (!decision.current || !accepted || !allowSwitch) { healthy = engine.running; automation.healthAt = time; return@health }
                            val candidate = catalog.copy(); candidate.data.put("selectedNodeId", chosen)
                            try { apply(candidate, generation, requireListedApp = !withoutListedApp, decision = decision) }
                            catch (error: Exception) { if (!dropped(error)) throw error; healthy = engine.running; automation.healthAt = time; return@health }
                            automation.coreSwitch(time, switchCountInEvent = switchesInEvent); switchesInEvent++; automation.healthy(time); healthy = true
                        }
                        automation.lastOptimization = time
                    }
                }
                if (!healthy && (!engine.running || triggerRecovery)) automation.schedule(time)
                // Nor with a provider group's running core, which owns the retries.
                if (!(engine.running && engine.providerSelector) && automation.begin(time)) {
                    // A failed save must not hold the retry back.
                    catalog.data.put("automationEpisode", automation.episode()); runCatching { persist(catalog) }.onFailure { if (it is Exception) report(it) }
                    // One restart per stall episode: a server restarted once for its confirmed stall keeps running, still
                    // stalled, until a transfer check passes, another server runs or the network changes. The retry budget
                    // runs on meanwhile, and a move to another server is not held back.
                    val stall = engine.running && transfer.confirmed
                    if (!stall || transfer.mayRestart(runningServer())) {
                        if (stall) transfer.restarting(runningServer())
                        // A running core's restart was decided on the path processed last ([followPath] clears a retry from an
                        // older one); a newer path meanwhile drops it before the core stops. A core that is not running has
                        // nothing to keep.
                        val decision = PathDecision(watch, pathChecks.seen).takeIf { engine.running }
                        val editsBefore = edits
                        try {
                            if (decision == null) state("connecting")
                            start(catalog, generation, requireListedApp = !withoutListedApp, decision = decision, beforeStop = { if (decision != null) state("connecting") })
                            wakeResuming = false
                            commitStartCatalog(editsBefore)
                            automation.healthy(Automation.clock()); state("connected")
                        } catch (error: Exception) {
                            currentCoroutineContext().ensureActive()
                            if (!dropped(error)) {
                                check(generation)
                                if (keptAfter(error)) {
                                    wakeResuming = false
                                    state("connected")
                                    report(error)
                                } else if (error is ResourceReview) {
                                    wakeResuming = false
                                    if (!engine.running) state("failed")
                                    challengeResource(error, "prepareConnection", JSONObject())
                                    if (shouldFinishAfterFailure(wantsRecovery(), engine.running, automation.sleeping)) engine.service?.finish()
                                } else {
                                    state("failed")
                                    automation.schedule(Automation.clock())
                                    if (automation.exhausted) report(error)
                                }
                            }
                        }
                    }
                }
                if (wakeResuming && !wantsRecovery() && automation.exhausted) {
                    wakeResuming = false
                    if (shouldFinishAfterFailure(wantsRecovery = false, engine.running, automation.sleeping)) engine.service?.finish()
                }
            }
            // Publishing compares the whole catalog; the tick has only automation news to publish.
            val episode = automation.episode()
            if (Catalog.canonical(episode) != Catalog.canonical(catalog.data.opt("automationEpisode")) || automation.status != mutable.value.automationStatus ||
                automation.whitelist != mutable.value.whitelistMode) {
                catalog.data.put("automationEpisode", episode); edits++; publish()
            }
            tickPause = tickWait(coreSelects, time, nativeRead && engine.endpoints === sampledCore, nativeState)
        } catch (error: Exception) {
            currentCoroutineContext().ensureActive()
            if (code(error) != "cancelled") report(error)
        }
        finally { mutex.unlock() }
    }
    /** [id]'s 3x-ui account page (whether the account is enabled and online), asked live (D-4). Null when the provider has none
     *  (invalid_feed), the answer needs a review, which the next refresh asks for, or the ask fails: the details then show
     *  nothing. The ask reads the published catalog, without the lock; the format links and the sharing restriction the page
     *  names are then stored in a short locked update ([Catalog.learnAccount]), the account's state never. */
    suspend fun accountInfo(id: String): JSONObject? = withContext(Dispatchers.IO) {
        ready.await()
        val request = runCatching { Catalog(mutable.value.catalog).accountInfoRequest(id) }.getOrNull() ?: return@withContext null
        val answer = runCatching { Native.cancellable("subscriptionAccountInfo", request) }.getOrNull()?.takeIf { !it.has("warning") }
            ?: return@withContext null
        mutex.withLock {
            if (storageFailure != null) return@withLock
            val learned = catalog.copy()
            if (!learned.learnAccount(id, request.getString("url"), answer)) return@withLock
            try { note(learned) } catch (error: Exception) { report(error) }
        }
        answer
    }
    /** Saves [changed], a copy of the catalog with a change that no server, setting or tunnel depends on: unlike [apply] it
     *  checks, compiles and restarts nothing. */
    private fun note(changed: Catalog) {
        persist(changed)
        // As [apply] does: a route's review built on the catalog before would undo this.
        catalog = changed; revision++; if (approval?.command?.isEmpty() != true) approval = null
        publish()
    }
    /** The refresh job [wait]s for the lock; a pass the 2 s tick or an action holds back would be its only run. */
    suspend fun maintenance(time: Double = now(), wait: Boolean = false) {
        ready.await()
        if (wait) mutex.lock() else if (!mutex.tryLock()) return
        val generation = epoch.get()
        try {
            // An unanswered approval lapses like a rejection, so background refresh resumes.
            if (approval?.let { it.expires < time } == true) approval = null
            if (storageFailure != null) return
            // A subscription's review holds back only its own subscription, which waits for it on the shared schedule (D-2);
            // a route's review holds back the pass, as it did.
            if (approval?.command.isNullOrEmpty()) runScheduledRefreshes(
                catalog.sources,
                isDue = { source -> check(generation); catalog.refreshDue(source, time) },
                refresh = { id -> try { dispatch("refresh", obj("id" to id), generation, manual = false) } catch (_: Exception) { check(generation); null } },
                onNotice = ::report,
            )
            if (approval == null) for (id in catalog.routes.map { it.getString("id") }) {
                check(generation)
                // An earlier refresh may have replaced the catalog; read and record on the current one.
                fun route() = catalog.routes.firstOrNull { it.string("id") == id }
                for ((command, next, error, count) in listOf(listOf("refreshManaged", "nextManagedRefreshAt", "managedError", "managedFailures"),
                    listOf("refreshGeofiles", "nextGeoRefreshAt", "geofileError", "geoFailures"))) {
                    // Managed lists refresh daily, geofiles weekly.
                    val longest = if (command == "refreshManaged") 86400.0 else 7 * 86400.0
                    if (route()?.let { !it.isNull(next) && Catalog.refreshDue(it.optDouble(next), time, longest) } != true || (approvalBackoff["$command $id"] ?: 0.0) > time) continue
                    try { dispatch(command, obj("id" to id), generation) }
                    catch (failure: Exception) {
                        // A Cancel or Stop ends the pass, and a network change only its download; neither failed.
                        check(generation)
                        if (code(failure) == "fetch_cancelled") continue
                        route()?.let {
                            val failures = it.optInt(count) + 1
                            it.put(error, code(failure)).put(count, failures).put(next, now() + Catalog.retryDelay(failures)); persist(catalog)
                        }
                    }
                    // An approval waits for the user; even once it lapses, the other routes go first for two hours.
                    if (approval != null) approvalBackoff["$command $id"] = Catalog.approvalWait(time, longest)
                    // Another refresh that applies would clear the approval before the user sees it.
                    if (approval != null) break
                }
                if (approval != null) break
            }
            if (catalog.settings.optBoolean("expiryReminders")) app.expiryNotification(catalog.sources)
            if (approval != null) app.approvalNotification()
        } catch (error: Exception) {
            currentCoroutineContext().ensureActive()
            if (code(error) != "cancelled") report(error)
        }
        finally { publish(); mutex.unlock() }
    }
}
