package com.elarni

import android.app.Activity
import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ShortcutInfo
import android.content.pm.ShortcutManager
import android.graphics.drawable.Icon
import android.os.Bundle
import android.os.PowerManager
import android.os.SystemClock
import android.view.View
import android.widget.RemoteViews
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject

// The widget, launcher shortcuts and automation apps connect without the app's screens.
const val ACTION_CONNECT = "com.elarni.action.CONNECT"
const val ACTION_DISCONNECT = "com.elarni.action.DISCONNECT"
const val ACTION_TOGGLE = "com.elarni.action.TOGGLE"
const val ACTION_OPEN_CONNECT = "com.elarni.OPEN_CONNECT"
const val EXTRA_CONNECT_TOKEN = "com.elarni.CONNECT_TOKEN"
/** The string extra on those broadcasts: the control key from Settings › General. */
const val EXTRA_KEY = "key"
private val active = listOf("connected", "connecting", "paused")
private const val PENDING = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
private val internalTokenLock = Any()
@Volatile private var cachedInternalToken: String? = null

/** Private per-install token shared only with this app's own components (widget, tile, shortcut)
 *  so external apps cannot trigger [ACTION_OPEN_CONNECT] on the exported [MainActivity]. */
fun internalConnectToken(context: Context): String {
    cachedInternalToken?.let { return it }
    return synchronized(internalTokenLock) {
        cachedInternalToken?.let { return@synchronized it }
        val prefs = context.applicationContext.getSharedPreferences("internal", Context.MODE_PRIVATE)
        val token = prefs.getString("openConnectToken", null)?.takeIf { it.isNotEmpty() }
            ?: RemoteControl.newKey().also { prefs.edit().putString("openConnectToken", it).apply() }
        cachedInternalToken = token
        token
    }
}

/** Whether an [ACTION_OPEN_CONNECT] intent carries this app's private [expected] token. */
fun isInternalConnect(expected: String, action: String?, token: String?): Boolean =
    action == ACTION_OPEN_CONNECT && RemoteControl.authorized(expected, token)

enum class OpenConnectOutcome { CONNECT, CONFIRM, IGNORE }

/** How [MainActivity] handles an [ACTION_OPEN_CONNECT] intent: internal callers carrying this install's
 *  token connect directly; intents missing or mismatching the token (including pre-upgrade widget
 *  PendingIntents or external callers) fall back to the confirmation dialog rather than dropping silently. */
fun openConnectOutcome(expected: String, action: String?, token: String?): OpenConnectOutcome = when {
    action != ACTION_OPEN_CONNECT -> OpenConnectOutcome.IGNORE
    isInternalConnect(expected, action, token) -> OpenConnectOutcome.CONNECT
    else -> OpenConnectOutcome.CONFIRM
}

enum class ViewLinkAction { CONNECT, DISCONNECT, STATUS, IMPORT }

/** Classifies an exported `ACTION_VIEW` URI for confirmation or status display in [MainActivity]. */
fun classifyViewLink(link: String, connection: String): ViewLinkAction {
    val uri = runCatching { java.net.URI(link) }.getOrNull()
    val action = if (link == link.trim() && uri != null && uri.scheme?.lowercase() in listOf("elarni", "incy", "happ") &&
        uri.rawUserInfo == null && uri.port == -1 && uri.rawQuery == null && uri.rawFragment == null && uri.rawPath in listOf("", "/")) uri.host?.lowercase() else null
    return when (action) {
        "connect", "open" -> ViewLinkAction.CONNECT
        "disconnect", "close" -> ViewLinkAction.DISCONNECT
        "toggle" -> if (connection in active) ViewLinkAction.DISCONNECT else ViewLinkAction.CONNECT
        "status" -> ViewLinkAction.STATUS
        else -> ViewLinkAction.IMPORT
    }
}

/** Validates storage and server selection before [VpnService.prepare], so an invalid or empty
 *  selection never displaces another active VPN. Returns the error code or null when ready. */
fun connectPreflightError(storageFailure: String?, catalog: Catalog): String? {
    if (storageFailure != null) return storageFailure
    val selected = catalog.selected
    if (selected.isEmpty()) return "no_selection"
    val node = catalog.nodeOrNull(selected) ?: return "no_selection"
    if (node.string("format") != "xrayProfile") return "unsupported_profile"
    return null
}

// VpnService.prepare would take the VPN from another app whenever this one holds consent; read the consent itself.
fun vpnConsented(context: Context) = runCatching { context.getSystemService(android.app.AppOpsManager::class.java)
    .unsafeCheckOpNoThrow("android:activate_vpn", android.os.Process.myUid(), context.packageName) == android.app.AppOpsManager.MODE_ALLOWED }.getOrDefault(false)
/** Connecting outside the app needs a server and, for System VPN, the consent the app already holds. */
internal fun connectsWithoutApp(selected: String, xrayTunEnabled: Boolean, vpnConsented: Boolean) =
    selected.isNotEmpty() && (!xrayTunEnabled || vpnConsented)

fun connectsWithoutApp(context: Context, catalog: Catalog) =
    connectsWithoutApp(catalog.selected, catalog.settings.optBoolean("xrayTunEnabled", true), vpnConsented(context))

/**
 * Runs broadcast [work] on [scope] while holding `PendingResult` for at most [maxWaitMs].
 * Fast operations complete and finish immediately. If [work] is still running at [maxWaitMs]
 * (e.g., waiting on a 60 s recovery round holding `Repository.mutex`), [handoff] transfers the
 * operation to durable execution (`BroadcastWorkJobService` via `JobScheduler`) BEFORE [finish]
 * runs, cancelling the timed-out inline attempt once handed off so work is neither lost nor
 * duplicated. If [handoff] returns false, the inline coroutine remains running as best-effort
 * fallback while [finish] still runs to prevent a broadcast ANR.
 */
internal fun dispatchBounded(
    scope: CoroutineScope,
    maxWaitMs: Long,
    finish: () -> Unit,
    handoff: () -> Boolean = { false },
    work: suspend () -> Unit
): Job {
    val completed = java.util.concurrent.atomic.AtomicBoolean(false)
    val job = scope.launch {
        try {
            work()
        } finally {
            completed.set(true)
        }
    }
    scope.launch {
        try {
            withTimeoutOrNull(maxWaitMs) { job.join() }
            if (!completed.get() && job.isActive) {
                val handedOff = runCatching { handoff() }.getOrDefault(false)
                if (handedOff) job.cancel()
            }
        } finally {
            finish()
        }
    }
    return job
}

internal fun BroadcastReceiver.dispatchAsync(
    scope: CoroutineScope,
    maxWaitMs: Long = 5_000L,
    handoff: () -> Boolean = { false },
    work: suspend () -> Unit
) {
    val result = goAsync()
    dispatchBounded(scope, maxWaitMs, result::finish, handoff, work)
}

/** Resolves ACTION_TOGGLE into an idempotent CONNECT or DISCONNECT target for durable handoff. */
internal fun resolveControlAction(action: String, connection: String): String =
    if (action != ACTION_TOGGLE) action else if (connection in active) ACTION_DISCONNECT else ACTION_CONNECT
fun statusLabel(connection: String, liveness: String?) = when (connection) {
    "connected" -> when (liveness) { "noTraffic" -> tr(R.string.no_traffic); "stalled" -> tr(R.string.transfers_cut_off); else -> tr(R.string.connected) }
    "connecting" -> tr(R.string.connecting_2); "paused" -> tr(R.string.paused)
    "disconnecting" -> tr(R.string.disconnecting_2); "failed" -> tr(R.string.failed); else -> tr(R.string.disconnected)
}
fun openConnect(context: Context): Intent = Intent(context, MainActivity::class.java)
    .setAction(ACTION_OPEN_CONNECT)
    .putExtra(EXTRA_CONNECT_TOKEN, internalConnectToken(context))
    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

/** Connects, disconnects or toggles; false when connecting needs the app: a server to choose or VPN consent. */
suspend fun ElarniApplication.control(action: String): Boolean {
    repository.awaitReady()
    val state = repository.state.value
    val catalog = Catalog(state.catalog)
    val running = state.connection in active
    if (action == ACTION_DISCONNECT || action == ACTION_TOGGLE && running) {
        if (state.connection != "disconnected" || catalog.data.optBoolean("connectionIntent")) repository.requestStop()
        return true
    }
    if (running) return true
    if (!connectsWithoutApp(this, catalog)) return false
    // VPN consent exempts this foreground-service start from Android 12+ background limits.
    try { repository.requestConnect() } catch (error: Exception) { if (error !is AppFailure || error.code != "cancelled") repository.report(error) }
    return true
}

/** Connect and Disconnect on a long press of the launcher icon. */
fun ElarniApplication.publishShortcuts() {
    val manager = getSystemService(ShortcutManager::class.java) ?: return
    val wanted = listOf("connect" to tr(R.string.connect), "disconnect" to tr(R.string.disconnect))
    // They persist, and setting them again from the background counts toward Android's rate limit; a new language relabels them.
    if (manager.dynamicShortcuts.map { it.id to it.shortLabel.toString() }.toSet() == wanted.toSet()) return
    // A convenience: it must never stop the app from starting.
    runCatching { manager.setDynamicShortcuts(wanted.mapIndexed { rank, (id, label) ->
        ShortcutInfo.Builder(this, id).setShortLabel(label).setRank(rank).setIcon(Icon.createWithResource(this, R.mipmap.ic_launcher))
            .setIntent(Intent(this, ShortcutActivity::class.java).setAction(if (id == "connect") ACTION_CONNECT else ACTION_DISCONNECT)).build()
    }) }
}

/** Launcher shortcuts start this as Elarni; it shows nothing, acts and finishes. */
class ShortcutActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) { finish(); return }
        val app = application as ElarniApplication
        val action = intent.action
        // It finishes after the action: while it shows, Android allows the connection's foreground service.
        app.repository.scope.launch {
            val done = action !in listOf(ACTION_CONNECT, ACTION_DISCONNECT) || app.control(action!!)
            withContext(Dispatchers.Main) { if (!done) startActivity(openConnect(this@ShortcutActivity)); finish() }
        }
    }
}

/** Explicit broadcasts from automation apps such as Tasker, honored only while the user allows them in Settings and they carry the key. */
class RemoteControl : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action?.takeIf { it in listOf(ACTION_CONNECT, ACTION_DISCONNECT, ACTION_TOGGLE) } ?: return
        // Any app may send this; extras of a class this app lacks throw while they unparcel.
        val key = runCatching { intent.getStringExtra(EXTRA_KEY) }.getOrNull()
        val app = context.applicationContext as ElarniApplication
        val authorized = java.util.concurrent.atomic.AtomicBoolean(false)
        val resolvedAction = java.util.concurrent.atomic.AtomicReference(action)
        dispatchAsync(app.repository.scope, handoff = {
            // Only hand off after key authorization succeeded; never persist the control key in JobScheduler extras.
            authorized.get() && BroadcastWorkJobService.scheduleControl(app, resolvedAction.get())
        }) {
            app.repository.awaitReady()
            val catalog = Catalog(app.repository.state.value.catalog)
            if (!catalog.settings.optBoolean("allowExternalControl")) return@dispatchAsync
            // Not the user's failure: another app guessed or kept an old key.
            if (!authorized(catalog.data.string("externalControlKey"), key)) { refused(); return@dispatchAsync }
            val target = resolveControlAction(action, app.repository.state.value.connection)
            resolvedAction.set(target)
            authorized.set(true)
            if (!app.control(target)) app.repository.report(AppFailure(if (catalog.selected.isEmpty()) "no_selection" else "vpn_consent_required"))
        }
    }
    companion object {
        @Volatile private var refusedAt = -60_000L
        /** 128 random bits, URL-safe so automation apps take it as plain text. */
        fun newKey(): String = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(16).also(java.security.SecureRandom()::nextBytes))
        /** Constant time; no key, stored or sent, ever matches. */
        fun authorized(expected: String, given: String?) = expected.isNotEmpty() && !given.isNullOrEmpty() &&
            java.security.MessageDigest.isEqual(expected.toByteArray(Charsets.UTF_8), given.toByteArray(Charsets.UTF_8))
        // An app may send these in a loop; a line a minute shows that it does.
        private fun refused() {
            val now = SystemClock.elapsedRealtime()
            if (now - refusedAt >= 60_000) { refusedAt = now; android.util.Log.i("Elarni", "Ignored a control broadcast without the current key") }
        }
    }
}

/** The home screen widget: state, server, speed while connected, and one button. */
class ConnectionWidget : AppWidgetProvider() {
    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        val app = context.applicationContext as ElarniApplication
        Widgets.present = true
        dispatchAsync(app.repository.scope, handoff = {
            BroadcastWorkJobService.schedule(app, BroadcastWorkJobService.JOB_WIDGET_UPDATE, BroadcastWorkJobService.WORK_WIDGET_UPDATE)
        }) { app.repository.awaitReady(); Widgets.refresh(app, app.repository.state.value) }
    }
    override fun onDeleted(context: Context, ids: IntArray) { Widgets.present = null }
    override fun onDisabled(context: Context) { Widgets.present = false }
}

/** The widget's button; the widget opens the app itself when it knows connecting needs it. */
class WidgetToggle : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val app = context.applicationContext as ElarniApplication
        val resolvedAction = java.util.concurrent.atomic.AtomicReference(ACTION_TOGGLE)
        dispatchAsync(app.repository.scope, handoff = {
            BroadcastWorkJobService.scheduleWidgetToggle(app, resolvedAction.get())
        }) {
            app.repository.awaitReady()
            val target = resolveControlAction(ACTION_TOGGLE, app.repository.state.value.connection)
            resolvedAction.set(target)
            // Consent can be lost after the widget drew its button.
            if (!app.control(target)) { app.startActivity(openConnect(app)); Widgets.refresh(app, app.repository.state.value) }
        }
    }
}

/** Download and upload speed in bytes per second, which the widget and Home show while connected. */
data class TrafficRate(val down: Long, val up: Long) {
    companion object {
        /** A reading of the core's counters: elapsed milliseconds, downlink bytes, uplink bytes. */
        fun sample(metrics: JSONObject) = longArrayOf(SystemClock.elapsedRealtime(), metrics.optLong("downlinkBytes"), metrics.optLong("uplinkBytes"))
        /** The speed between two [sample]s; null with no time between them.
         *  The core counts from its start, so a lower count is a new start, not negative traffic. */
        fun between(previous: LongArray, current: LongArray): TrafficRate? {
            val elapsed = current[0] - previous[0]
            if (elapsed <= 0) return null
            fun rate(index: Int) = (current[index] - previous[index]).coerceAtLeast(0) * 1000 / elapsed
            return TrafficRate(rate(1), rate(2))
        }
    }
}

/** Tracks the last traffic counter sample across lock-free 2 s ticks and connection transitions.
 *  A [reset] advances the session generation so an in-flight reading taken before a stop, restart
 *  or server switch is dropped instead of poisoning the baseline or publishing a stale speed.
 *  Not thread-safe: callers serialize. */
internal class TrafficSampler {
    private var previous: LongArray? = null
    private var generation = 0L

    fun begin(): Long = generation

    fun reset() {
        previous = null
        generation++
    }

    /** Records [sample] if [token] is still the current session and [sample] is strictly newer than
     *  the previous baseline. Returns whether [sample] was accepted and the computed rate (null on
     *  the first sample of a session). */
    fun commit(token: Long, sample: LongArray): Pair<Boolean, TrafficRate?> {
        if (token != generation) return false to null
        val prior = previous
        if (prior != null && sample[0] <= prior[0]) return false to null
        val rate = prior?.let { TrafficRate.between(it, sample) }
        previous = sample
        return true to rate
    }
}

object Widgets {
    private var sample: LongArray? = null
    private var speed: String? = null
    private fun ids(context: Context) = AppWidgetManager.getInstance(context).getAppWidgetIds(ComponentName(context, ConnectionWidget::class.java))
    /** Whether a widget exists; the ids are a system call, so the provider's callbacks keep this instead (null: read again). */
    @Volatile var present: Boolean? = null
    /** Whether a widget may be in view, so reading the traffic counters is worth it (the 2 s tick asks). */
    fun shown(context: Context) = (present ?: ids(context).isNotEmpty().also { present = it }) &&
        context.getSystemService(PowerManager::class.java).isInteractive
    @Synchronized fun traffic(app: ElarniApplication, metrics: JSONObject, state: AppState) {
        if (state.connection != "connected") { refresh(app, state); return }
        val now = TrafficRate.sample(metrics)
        sample?.let { last -> TrafficRate.between(last, now)?.let { speed = tr(R.string.traffic_rates, bytes(it.down), bytes(it.up)) } }
        sample = now
        // The 2 s tick also reads the counters for the app, with monitoring on or the app in front; with the screen off no widget is in view.
        if (app.getSystemService(PowerManager::class.java).isInteractive) refresh(app, state)
    }
    @Synchronized fun refresh(app: ElarniApplication, state: AppState) {
        if (state.connection != "connected") { sample = null; speed = null }
        // Connection transactions publish through here; a widget failure must not fail them.
        runCatching { ids(app).takeIf { it.isNotEmpty() }?.let { AppWidgetManager.getInstance(app).updateAppWidget(it, views(app, state)) } }
    }
    private fun views(app: ElarniApplication, state: AppState) = RemoteViews(app.packageName, R.layout.widget_connection).apply {
        val catalog = Catalog(state.catalog)
        val server = catalog.selectedName
        val running = state.connection in active
        setTextViewText(R.id.widget_status, if (server == null && !running) tr(R.string.choose_a_server_in_elarni) else statusLabel(state.connection, state.trafficState))
        setTextViewText(R.id.widget_server, server.orEmpty())
        setViewVisibility(R.id.widget_server, if (server == null) View.GONE else View.VISIBLE)
        val shown = speed.takeIf { state.connection == "connected" }
        setTextViewText(R.id.widget_speed, shown.orEmpty())
        setViewVisibility(R.id.widget_speed, if (shown == null) View.GONE else View.VISIBLE)
        setTextViewText(R.id.widget_button, when { running -> if (state.connection == "connected") tr(R.string.disconnect) else tr(R.string.stop); server == null -> tr(R.string.open); else -> tr(R.string.connect) })
        setOnClickPendingIntent(R.id.widget_button, if (running || connectsWithoutApp(app, catalog)) PendingIntent.getBroadcast(app, 5, Intent(app, WidgetToggle::class.java), PENDING)
            else PendingIntent.getActivity(app, 6, openConnect(app), PENDING))
        setOnClickPendingIntent(R.id.widget_root, app.openApp())
    }
}
