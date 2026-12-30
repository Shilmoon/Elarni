package com.elarni

import android.app.AlarmManager
import android.app.Application
import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PersistableBundle
import android.os.PowerManager
import android.os.SystemClock
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.system.OsConstants
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap
import libXray.CoreListener
import libXray.DialerController
import libXray.LibXray
import libXray.PolicyListener
import libXray.ProcessFinder
import org.json.JSONObject
import java.net.InetSocketAddress

class ElarniApplication : Application() {
    lateinit var repository: Repository
        private set
    @Volatile var vpnOwner: ElarniVpnService? = null
    @Volatile var requiresProtection = false
    /** Whether the process before this one died while its VPN service existed. */
    var serviceHeld = false
        private set
    /** While the VPN service runs, this process hears of Wi-Fi changes itself; WiFiWatchService does otherwise. */
    @Volatile var vpnServiceRuns = false
        private set
    private val serviceMarker get() = java.io.File(noBackupFilesDir, "service-running")
    @Volatile internal var protectSocketHook: ((java.net.Socket) -> Boolean)? = null
    /** Protects a raw socket descriptor via `VpnService.protect` whenever VPN protection is required; denial fails closed. */
    fun protectFd(fd: Int): Boolean {
        if (!requiresProtection) return true
        if (fd < 0) return false
        return vpnOwner?.protect(fd) == true
    }
    /** Protects a JVM TCP socket via `VpnService.protect` whenever VPN protection is required; denial fails closed. */
    fun protectSocket(socket: java.net.Socket): Boolean {
        if (!requiresProtection) return true
        protectSocketHook?.let { return it(socket) }
        return vpnOwner?.protect(socket) == true
    }
    val socketController = DialerController { fd ->
        fd in 0..Int.MAX_VALUE.toLong() && protectFd(fd.toInt())
    }
    override fun onCreate() {
        super.onCreate()
        instance = this
        // WiFiWatchService's process holds that service alone: no core, no catalog, and none of what follows.
        if (getProcessName() != packageName) return
        // Before any component starts: a marker the service did not remove outlived its process, and so did its alarm.
        serviceHeld = serviceMarker.exists()
        watchService(false)
        val notifications = getSystemService(NotificationManager::class.java)
        notifications.createNotificationChannel(NotificationChannel(CONNECTION_CHANNEL, tr(R.string.vpn_connection), NotificationManager.IMPORTANCE_LOW))
        notifications.createNotificationChannel(NotificationChannel(REVIEW_CHANNEL, tr(R.string.subscription_updates), NotificationManager.IMPORTANCE_DEFAULT))
        NativeBindings.startCore { LibXray.setAndroidSocketController(socketController) }  // the first Go call
        // The ShadowQUIC client's own socket to its server is protected through a socket of the core here: with
        // the app itself in the VPN (an allowed-apps list none of whose apps is installed) it would loop otherwise.
        LibXray.setAndroidProtectDirectory(java.io.File(noBackupFilesDir, "shadowquic").path)
        // A single callback delegates to the current owner. Shared-UID apps necessarily share a rule. The core gets the
        // UID the rules name, so an app's second copy and its SDK sandbox follow the app's rule and carry its name.
        LibXray.registerProcessFinder(ProcessFinder { network, source, sourcePort, destination, destinationPort ->
            if (vpnOwner == null || sourcePort !in 1..65535 || destinationPort !in 1..65535) -1L else try {
                val protocol = when (network) { "tcp" -> OsConstants.IPPROTO_TCP; "udp" -> OsConstants.IPPROTO_UDP; else -> -1 }
                if (protocol == -1) -1L else PerAppList.ruleUid(getSystemService(ConnectivityManager::class.java).getConnectionOwnerUid(protocol,
                    InetSocketAddress(Settings.numericAddress(source), sourcePort.toInt()), InetSocketAddress(Settings.numericAddress(destination), destinationPort.toInt())),
                    android.os.Process.myUid())
            } catch (_: Exception) { -1L }
        }, Build.VERSION.SDK_INT.toLong())
        repository = Repository(this)
        // The core says when it stopped or changed servers by itself; the monitor then reads it at once instead of asking every 2 s.
        LibXray.setCoreListener(CoreListener { repository.wake() })
        // Policy group state transitions notify independently of CoreListener / global Recovery.
        LibXray.setPolicyListener(PolicyListener { repository.policyChanged() })
        repository.scope.launch { UpdateCheck.cleanupLegacyCache(this@ElarniApplication) }
        publishShortcuts()
        val connectivity = getSystemService(ConnectivityManager::class.java)
        // The callbacks' state without its repeats; they come on one thread, and the passes they start read it on others.
        val watch = repository.watch
        /** A physical network came, went or changed ([left] the one that went, [link] the one whose addresses or routes
         *  changed). Whether the core's sockets' path changed ([NetworkWatch.changed]) is decided here, as the callback accepts
         *  the change, which advances the path generation before anything waits: a check or a restart the repository runs
         *  meanwhile then knows it was measured or decided on the old path. The core is told, outside the repository's lock,
         *  and then the repository reads the path. */
        fun changed(left: Network? = null, link: Network? = null) {
            val engine = repository.engine
            val physical = engine.physical()
            val change = synchronized(watch) { watch.changedDetails(left?.networkHandle, link?.networkHandle, engine.network?.networkHandle, physical?.networkHandle, engine.service?.selfOnly == true) }
            repository.scope.launch {
                if (change.moved) repository.engine.resolverNetworkChanged()
                if (change.activePathChanged) Native.cancelOperations("Fetch")
                if (change.moved) { LibXray.socketPathChanged(); repository.noteSocketPathNotified() }
                repository.networkChanged()
            }
        }
        // The default network moved or went, which its callback published already ([NetworkWatch.defaultAvailable]): new
        // sockets already leave through the new one. The core's resolver switches to the new network at once (outside the
        // repository's and runtime locks), its pooled connections move as well, and downloads still on the old path stop,
        // rather than hold the repository lock until they time out; server checks keep running, as a cancelled one would
        // count as a failure.
        fun moved() {
            repository.scope.launch {
                repository.engine.resolverNetworkChanged()
                Native.cancelOperations("Fetch")
                LibXray.socketPathChanged()
                repository.noteSocketPathNotified()
                repository.networkChanged()
                WiFiRule.defaultChanged(this@ElarniApplication)
            }
        }
        // Registering replays each network's state, and capability updates such as signal strength change nothing read here:
        // the watch passes on only what changed. The physical network the app would choose ranks networks by validation and
        // transport ([Engine.physical]); the core's sockets follow the default network's addresses and routes.
        fun capabilitySignature(capabilities: NetworkCapabilities) = listOf(NetworkCapabilities.TRANSPORT_ETHERNET, NetworkCapabilities.TRANSPORT_WIFI, NetworkCapabilities.TRANSPORT_CELLULAR)
            .filter(capabilities::hasTransport).joinToString(",") + ":" + capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        // The interface, 464XLAT state, routable address families and routes (with gateways). Individual addresses are left
        // out so IPv6 temporary (privacy) address rotations do not trigger spurious path moves while existing sockets work.
        fun linkSignature(properties: LinkProperties) = NetworkMove.linkSignature(
            properties.interfaceName,
            NetworkMove.translates(properties.nat64Prefix != null, NetworkMove.clat(properties.interfaceName)),
            properties.linkAddresses.map { it.address },
            properties.routes.map { "${it.destination}>${it.gateway?.hostAddress}@${it.`interface`}:${it.type}" })
        val physicalRequest = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
        val networkHandler = android.os.Handler(android.os.HandlerThread("elarni-network").apply { start() }.looper)
        connectivity.registerNetworkCallback(physicalRequest, object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) { if (synchronized(watch) { watch.available(network.networkHandle) }) changed() }
            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                if (synchronized(watch) { watch.capabilities(network.networkHandle, capabilitySignature(capabilities)) }) changed()
            }
            override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
                val dns = dnsSignature(properties.dnsServers, properties.isPrivateDnsActive, properties.privateDnsServerName)
                val (path, resolver, firstLink) = synchronized(watch) {
                    val had = watch.hasLink(network.networkHandle)
                    val p = watch.link(network.networkHandle, linkSignature(properties))
                    Triple(p, watch.dns(network.networkHandle, dns), !had && watch.hasLink(network.networkHandle))
                }
                val firstXdnsLink = !path && firstLink && repository.engine.endpoints?.resolvers()?.isNotEmpty() == true
                // DNS changed (or the followed network delivered its first link properties after a move): the core's
                // resolver takes the network's new servers, or the bootstrap server alone once Private DNS is on, right
                // away, outside the repository's and runtime locks ([Engine.resolverLinkChanged]). Only DNS changed:
                // the path stays, and the repository's pass updates Home's Private DNS notice.
                if (resolver || repository.engine.followsResolver(network)) repository.scope.launch {
                    val updated = repository.engine.resolverLinkChanged(network)
                    if (!path && (resolver || updated || firstXdnsLink)) repository.networkChanged()
                } else if (firstXdnsLink) repository.scope.launch { repository.networkChanged() }
                if (path) changed(link = network)
            }
            override fun onLost(network: Network) { if (synchronized(watch) { watch.lost(network.networkHandle) }) changed(left = network) }
        }, networkHandler)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            // Tracks Android's own best-matching non-VPN internet network (respecting explicit user choices
            // such as staying on an unvalidated Wi-Fi) while our VPN shadows registerDefaultNetworkCallback.
            connectivity.registerBestMatchingNetworkCallback(physicalRequest, object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) { repository.engine.updateBestPhysical(network); changed(); WiFiRule.defaultChanged(this@ElarniApplication) }
                override fun onLost(network: Network) { repository.engine.clearBestPhysical(network); changed(); WiFiRule.defaultChanged(this@ElarniApplication) }
            }, networkHandler)
        }
        connectivity.registerDefaultNetworkCallback(object : ConnectivityManager.NetworkCallback() {
            // Each onAvailable is followed at once by the network's capabilities, which tell this app's own VPN apart.
            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                val ownVpn = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && capabilities.ownerUid == android.os.Process.myUid()
                if (synchronized(watch) { watch.defaultAvailable(network.networkHandle, ownVpn) }) moved()
            }
            override fun onLost(network: Network) { if (synchronized(watch) { watch.defaultLost(network.networkHandle) }) moved() }
        }, networkHandler)
        changed()
    }
    fun openApp(): PendingIntent = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    /** Refresh intervals are an hour or more, and while the VPN service runs its 30 s maintenance pass refreshes what is due. */
    fun scheduleRefresh(needed: Boolean) {
        val scheduler = getSystemService(JobScheduler::class.java)
        val pending = scheduler.getPendingJob(REFRESH_JOB)
        // Without work the job would only start the app; scheduling the same job again stops it while it runs.
        if (!needed) { if (pending != null) scheduler.cancel(REFRESH_JOB); return }
        if (pending?.intervalMillis == REFRESH_INTERVAL) return
        scheduler.schedule(JobInfo.Builder(REFRESH_JOB, ComponentName(this, RefreshJobService::class.java))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPeriodic(REFRESH_INTERVAL).setPersisted(true).build())
    }
    fun refreshTile() = TileService.requestListeningState(this, ComponentName(this, ElarniTileService::class.java))
    // Android does not bring back a VPN service whose process it killed. While the service exists, a
    // non-wakeup alarm starts a killed process at the next wake, and that start reconnects.
    private val watchAlarm get() = PendingIntent.getBroadcast(this, 4, Intent(this, BootReceiver::class.java), PendingIntent.FLAG_IMMUTABLE)
    // Its own request code: an alarm set with the same PendingIntent would replace the repeating one.
    private val idleAlarm get() = PendingIntent.getBroadcast(this, 5, Intent(this, BootReceiver::class.java), PendingIntent.FLAG_IMMUTABLE)
    fun watchService(on: Boolean) {
        val alarms = getSystemService(AlarmManager::class.java)
        if (on) { runCatching { serviceMarker.createNewFile() }; alarms.setInexactRepeating(AlarmManager.ELAPSED_REALTIME, SystemClock.elapsedRealtime() + 60_000, 60_000, watchAlarm); watchIdle() }
        else { alarms.cancel(watchAlarm); alarms.cancel(idleAlarm); serviceMarker.delete() }
        vpnServiceRuns = on; WiFiRule.hold(this)
    }
    /** Doze holds the repeating alarm for hours. While the VPN service runs and is not paused for sleep, an inexact
     *  allow-while-idle alarm (no exact-alarm permission) wakes about every 15 minutes; each alarm sets the next. */
    fun watchIdle() {
        if (!serviceMarker.exists() || repository.state.value.connection == "paused") return
        getSystemService(AlarmManager::class.java).setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + AlarmManager.INTERVAL_FIFTEEN_MINUTES, idleAlarm)
    }
    fun approvalNotification() {
        runCatching { getSystemService(NotificationManager::class.java).notify(3, Notification.Builder(this, REVIEW_CHANNEL).setSmallIcon(R.drawable.ic_elarni)
            .setContentTitle(tr(R.string.approve_download_destination)).setContentText(tr(R.string.open_elarni_to_approve_where_a)).setAutoCancel(true).setContentIntent(openApp()).build()) }
    }
    /** Tells the user why a deferred widget connect needs the app and opens `openConnect` when tapped. */
    fun connectActionNotification(reason: String) {
        val text = tr(if (reason == "no_selection") R.string.select_a_server_before_connecting else R.string.allow_elarni_to_create_a_vpn)
        val open = PendingIntent.getActivity(this, 8, openConnect(this), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        runCatching { getSystemService(NotificationManager::class.java).notify(6, Notification.Builder(this, REVIEW_CHANNEL).setSmallIcon(R.drawable.ic_elarni)
            .setContentTitle(tr(R.string.connect)).setContentText(text).setAutoCancel(true).setOnlyAlertOnce(true).setContentIntent(open).build()) }
    }
    internal suspend fun runDeferredWidgetToggle(target: String): Boolean = handleDeferredWidgetToggle(
        target = target,
        control = { control(it) },
        selected = { Catalog(repository.state.value.catalog).selected },
        notifyNeedsApp = { reason ->
            repository.report(AppFailure(reason))
            connectActionNotification(reason)
        },
        refreshWidget = { Widgets.refresh(this, repository.state.value) }
    )
    /** Whether Android shows an expiry reminder: the app's notifications (on Android 13 and later, its permission) and their channel are on. */
    fun canShowReminders(): Boolean {
        val manager = getSystemService(NotificationManager::class.java)
        return manager.areNotificationsEnabled() && manager.getNotificationChannel(REVIEW_CHANNEL).let { it != null && it.importance != NotificationManager.IMPORTANCE_NONE }
    }
    fun expiryNotification(sources: List<JSONObject>) {
        val expiring = sources.filter { it.mapObject("metadata").optDouble("expire", 0.0).let { time -> time > 0 && time < now() + 3 * 86400 } }.map { it.string("id") }.sorted()
        val manager = getSystemService(NotificationManager::class.java)
        val reminders = getSharedPreferences("reminders", MODE_PRIVATE)
        if (expiring.isEmpty()) { manager.cancel(4); reminders.edit().remove("expiry").apply(); return }
        // Maintenance runs every 30 s; a dismissed reminder returns when the set changes, or the next day.
        val key = "${(now() / 86400).toLong()}:${expiring.joinToString(",")}"
        if (reminders.getString("expiry", null) == key) return
        // Android drops a notification it may not show, without an error; the reminder waits until notifications are allowed.
        if (!canShowReminders()) return
        val posted = runCatching { manager.notify(4, Notification.Builder(this, REVIEW_CHANNEL).setSmallIcon(R.drawable.ic_elarni).setOnlyAlertOnce(true)
            .setContentTitle(tr(R.string.subscription_expiry)).setContentText(trPlural(R.plurals.expiring_subscriptions, expiring.size)).setContentIntent(openApp()).setAutoCancel(true).build()) }.isSuccess
        if (posted) reminders.edit().putString("expiry", key).apply()
    }
    companion object {
        const val CONNECTION_CHANNEL = "connection"; const val REVIEW_CHANNEL = "updates"; const val REFRESH_JOB = 101
        const val REFRESH_INTERVAL = 60 * 60 * 1000L
        /** Set first in [onCreate], before anything asks [tr] for a string. */
        lateinit var instance: ElarniApplication
            private set
    }
}

class ElarniVpnService : VpnService() {
    private val app get() = application as ElarniApplication
    private var descriptor: ParcelFileDescriptor? = null
    private var previousDescriptor: ParcelFileDescriptor? = null
    /** The interface of [previousDescriptor]. Until Android reports the new interface, the tunnel's network is known by it. */
    private var previousInterface: String? = null
    @Volatile private var tunnelInterface: String? = null
    /** Whether a TUN interface is currently established. */
    val tunnelOpen: Boolean get() = tunnelInterface != null
    val holdsTunnel get() = descriptor != null
    private val connectivity get() = getSystemService(ConnectivityManager::class.java)
    private val tunnelNetworks = mutableMapOf<Network, String?>()
    private val tunnelCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) { synchronized(tunnelNetworks) { tunnelNetworks[network] = null } }
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            synchronized(tunnelNetworks) { if (tunnelNetworks.containsKey(network)) tunnelNetworks[network] = properties.interfaceName }
        }
        override fun onLost(network: Network) { synchronized(tunnelNetworks) { tunnelNetworks.remove(network) } }
    }
    private var monitor: Job? = null
    private var trafficMonitor: Job? = null
    private val mainHandler by lazy { Handler(Looper.getMainLooper()) }
    private val lifecycle = ServiceFinishState()
    private val screen = object : BroadcastReceiver() {
        // The monitor looks again either way: a widget's speed is watched only with the screen on, and a pause for sleep ends.
        // Wake before [screenChanged] too so the lock-free traffic loop does not wait behind the repository lock.
        override fun onReceive(context: Context, intent: Intent) {
            val nowMs = SystemClock.elapsedRealtime()
            app.repository.wake()
            when (intent.action) {
                PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED -> {
                    val idle = context.getSystemService(PowerManager::class.java)?.isDeviceIdleMode == true
                    app.repository.scope.launch { app.repository.deviceIdleChanged(idle, nowMs); app.repository.wake() }
                }
                else -> app.repository.scope.launch { app.repository.screenChanged(intent.action == Intent.ACTION_SCREEN_OFF, nowMs); app.repository.wake() }
            }
        }
    }
    private val packageEvents = java.util.concurrent.atomic.AtomicLong()
    // A reinstall sends removed and then added, and a store may install several apps at once: check once they settle.
    private val packages = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val event = packageEvents.incrementAndGet()
            app.repository.scope.launch { delay(PACKAGES_SETTLE_MS); if (packageEvents.get() == event) app.repository.packagesChanged() }
        }
    }
    override fun onCreate() {
        super.onCreate()
        // The owner can observe its VPN even though its own UID is excluded.
        // Ordered callbacks arrive after Android processes the network's routes;
        // allNetworks can expose the same agent while it is still CONNECTING.
        connectivity.registerNetworkCallback(NetworkRequest.Builder()
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .addTransportType(NetworkCapabilities.TRANSPORT_VPN).build(), tunnelCallback)
        val filter = IntentFilter(Intent.ACTION_SCREEN_OFF).apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        }
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(screen, filter, Context.RECEIVER_NOT_EXPORTED) else registerReceiver(screen, filter)
        val installs = IntentFilter(Intent.ACTION_PACKAGE_ADDED).apply { addAction(Intent.ACTION_PACKAGE_REMOVED); addDataScheme("package") }
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(packages, installs, Context.RECEIVER_NOT_EXPORTED) else registerReceiver(packages, installs)
        app.watchService(true)
    }
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lifecycle.onStart(startId)
        if (intent?.action == DISCONNECT) {
            val locked = getSystemService(KeyguardManager::class.java)?.isDeviceLocked == true
            if (allowServiceDisconnect(locked)) app.repository.requestStop(this@ElarniVpnService, startId)
            return START_NOT_STICKY
        }
        if (intent?.action == PENDING_CONNECT) {
            val vpn = app.repository.state.value.catalog.mapObject("settings").optBoolean("xrayTunEnabled", true)
            try { foreground(vpn && prepare(this) == null, state = "connecting") }
            catch (_: Exception) { app.repository.report(AppFailure("foreground_start_denied")); finish(startId); return START_NOT_STICKY }
            val workKind = intent.getStringExtra(EXTRA_PENDING_WORK)
            val action = intent.getStringExtra(EXTRA_PENDING_ACTION) ?: ACTION_CONNECT
            app.repository.scope.launch {
                try {
                    when (workKind) {
                        BroadcastWorkJobService.WORK_BOOT -> app.repository.boot()
                        BroadcastWorkJobService.WORK_UPDATE_RECONNECT -> UpdateCheck.reconnectAfterUpdate(app)
                        BroadcastWorkJobService.WORK_CONTROL -> {
                            if (!app.control(action)) {
                                val selected = Catalog(app.repository.state.value.catalog).selected
                                app.repository.report(AppFailure(widgetConnectActionReason(selected)))
                            }
                        }
                        BroadcastWorkJobService.WORK_WIDGET_TOGGLE -> {
                            app.runDeferredWidgetToggle(action)
                        }
                    }
                } finally {
                    // Only tear down if the pending work did not establish or hand off to an active connect start.
                    val state = app.repository.state.value.connection
                    if (!app.repository.engine.running && state !in setOf("connected", "connecting", "paused")) {
                        finish(startId)
                    }
                }
            }
            return START_NOT_STICKY
        }
        val vpn = app.repository.state.value.catalog.mapObject("settings").optBoolean("xrayTunEnabled", true)
        // Android starts an always-on VPN with this action, before establish(), while isAlwaysOn() still reads false.
        val alwaysOn = isAlwaysOn || intent?.action == VpnService.SERVICE_INTERFACE
        // prepare() silently moves a consented VPN to this app, so a start the user did not ask for, such as
        // the one after the system killed this process, must leave a VPN another app started meanwhile.
        // Repository.serviceStart re-evaluates xrayTunEnabled after the saved catalog finishes loading so
        // Local-Proxy mode survives a cold START_STICKY restart beside another VPN.
        val asked = intent?.action == CONNECT && intent.getBooleanExtra(ASKED, true)
        val foreignVpn = !asked && !alwaysOn && foreignVpn(this)
        try { foreground(vpn && !foreignVpn && prepare(this) == null) }
        catch (_: Exception) { app.repository.report(AppFailure("foreground_start_denied")); stopSelf(); return START_NOT_STICKY }
        val generation = intent?.takeIf { it.hasExtra(GENERATION) }?.getLongExtra(GENERATION, -1)
        val untilOnline = waitsForNetwork(intent?.action, restarted = intent == null, boot = intent?.getBooleanExtra(BOOT, false) == true, isAlwaysOn = isAlwaysOn)
        app.repository.scope.launch { app.repository.serviceStart(this@ElarniVpnService, intent?.action != CONNECT, generation, startId, foreignVpn, alwaysOn, asked, untilOnline) }
        // Every 2 s while anything is in progress, up to 30 s while nothing is ([Repository.tickWait]).
        if (monitor == null) monitor = app.repository.scope.launch {
            var maintained = SystemClock.elapsedRealtime()
            while (isActive) {
                app.repository.awaitTick(maintenanceWaitMs(maintained, SystemClock.elapsedRealtime())); app.repository.tick()
                if (SystemClock.elapsedRealtime() - maintained >= MAINTENANCE_MS) { maintained = SystemClock.elapsedRealtime(); app.repository.maintenance() }
            }
        }
        // Runs independently of [monitor]: when [tick] itself holds the repository lock for a recovery
        // round (up to a minute), [monitor] awaits [tick] and cannot reach a lock-free fallback.
        if (trafficMonitor == null) trafficMonitor = app.repository.scope.launch {
            while (isActive) {
                app.repository.awaitTrafficTick(); app.repository.trafficTick()
            }
        }
        return START_STICKY
    }
    fun foreground(vpn: Boolean, state: String = app.repository.state.value.connection) {
        val notification = notification(state)
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, notification, if (vpn) ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED else ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(1, notification)
        lifecycle.onForeground()
    }
    /** Whether the tunnel keeps an app out that per-app routing lists (or lets only the listed ones in); lockdown turned on
     *  meanwhile blocks the apps it leaves out until the tunnel is built again ([Repository.lockdownSwitch]). A list that
     *  keeps no app out builds the tunnel lockdown needs anyway ([Catalog.keepsAppsOut]). */
    var splitsApps = false
        private set
    /** Whether the settings have app lists that keep an app out, which this tunnel was built without because lockdown was on. */
    var splitDropped = false
        private set
    /** Whether this app alone enters the tunnel: Only listed apps with none of its apps installed. Its own traffic is then
     *  inside its own VPN, so the tunnel is not kept without a core ([Engine.stop]) and ping does not measure it. */
    @Volatile var selfOnly = false
        private set
    /** Whether the currently established tunnel kept discovery multicast inside the VPN. */
    @Volatile var keepDiscovery = false
        private set
    /** Android's Block connections without VPN, read wherever the app needs it. A test replaces the reading: it cannot
     *  switch the setting. Written by the test's thread and read on the repository's. */
    @Volatile var readLockdown: () -> Boolean = { isLockdownEnabled }
    private data class BuiltTunnel(val descriptor: ParcelFileDescriptor, val selfOnly: Boolean, val keepDiscovery: Boolean)
    fun establishTunnel(settings: JSONObject, yields: Boolean = false): Int {
        // prepare() would take the VPN back from an app that got it since this start prepared it; establish() refuses then.
        if (!yields && prepare(this) != null) throw AppFailure("vpn_consent_required")
        fun interfaceNames() = java.net.NetworkInterface.getNetworkInterfaces().asSequence().map { it.name }.toSet()
        var interfaces = interfaceNames()
        val lists = Catalog.tunnelApps(settings, packageName) { runCatching { packageManager.getApplicationInfo(it, 0).uid }.getOrNull() }
        var apps = lists.takeUnless { readLockdown() }
        var replacement = tunnel(settings, apps, yields)
        // Lockdown reads false until this app's VPN exists, and it blocks every app the lists leave out. Also built again when
        // per-app lists are off or leave none out: the tunnel lockdown takes keeps the local discovery route.
        if (needsLockdownRebuild(apps, replacement.keepDiscovery, readLockdown())) {
            apps = null; interfaces = interfaceNames()
            val split = replacement.descriptor
            replacement = try { tunnel(settings, null, yields) } finally { runCatching { split.close() } }
        }
        // A failed start can keep its interface; only the newest predecessor is still needed.
        previousDescriptor?.let { runCatching { it.close() } }
        previousDescriptor = descriptor; previousInterface = tunnelInterface
        descriptor = replacement.descriptor; selfOnly = replacement.selfOnly; keepDiscovery = replacement.keepDiscovery
        splitsApps = Catalog.keepsAppsOut(apps); splitDropped = Catalog.keepsAppsOut(lists) && apps == null
        tunnelInterface = java.net.NetworkInterface.getNetworkInterfaces().asSequence().firstOrNull {
            it.name !in interfaces && it.inetAddresses.asSequence().any { address -> address.hostAddress == TUNNEL_ADDRESS }
        }?.name ?: throw AppFailure("vpn_network_unavailable")
        app.repository.syncTunnelState(tunnelOpen = true, keepDiscovery = keepDiscovery, lockdown = Build.VERSION.SDK_INT >= 29 && readLockdown())
        return descriptor!!.fd
    }
    /** The tunnel for [apps] ([Catalog.tunnelApps]), whether this app alone enters it ([selfOnly]), and whether it kept discovery ([keepDiscovery]). */
    private fun tunnel(settings: JSONObject, apps: Pair<Boolean, List<String>>?, yields: Boolean): BuiltTunnel {
        val builder = Builder().setSession("Elarni").setMtu(MTU).setMetered(false)
            .addAddress(TUNNEL_ADDRESS, 30).addAddress("fdfe:dcba:9876::1", 126)
            // Not a public resolver: automatic Private DNS would upgrade it to DNS-over-TLS, which skips the port-53 DNS route.
            .addDnsServer("198.51.100.254").addDnsServer("fdfe:dcba:9876::2")
            .setConfigureIntent(app.openApp())
        val (allowed, names) = apps ?: (false to emptyList<String>())
        // Android takes allowed or disallowed apps, never both, and skips an app removed meanwhile. A disallowed list leaves
        // this app out too. An allowed list needs one app to keep the others out: with none of its apps installed this app
        // alone is allowed. Its own traffic stays safe inside its VPN while the core runs: the core's sockets are protected,
        // its own lookups and connect checks are bound to the physical network, and ping, which neither can be, gives way to
        // the TCP check. Without a core the tunnel is not kept.
        var alone = false
        if (allowed) {
            if (names.count { runCatching { builder.addAllowedApplication(it) }.isSuccess } == 0) { builder.addAllowedApplication(packageName); alone = true }
        } else {
            builder.addDisallowedApplication(packageName)
            names.forEach { runCatching { builder.addDisallowedApplication(it) } }
        }
        val discovery = Build.VERSION.SDK_INT >= 29 && readLockdown()
        RoutePlan.installedRoutes(settings, keepDiscovery = discovery).forEach { builder.addRoute(it.address, it.bits) }
        val descriptor = builder.establish() ?: if (yields && vpnConsented(this)) {
            if (otherVpnComes()) throw AppFailure("vpn_revoked")
            if (prepare(this) == null) builder.establish() else null
        } else null
        return BuiltTunnel(descriptor ?: throw AppFailure("vpn_consent_required"), alone, discovery)
    }
    /** Whether the app that took the VPN from this start brings one up now or in a moment. An app that merely asked whether it
     *  has the consent took it too, and nothing comes. */
    private fun otherVpnComes(): Boolean {
        val deadline = android.os.SystemClock.elapsedRealtime() + 1000
        while (!foreignVpn(this)) { if (android.os.SystemClock.elapsedRealtime() >= deadline) return false; Thread.sleep(20) }
        return true
    }
    fun awaitTunnelReady(valid: () -> Unit) {
        val deadline = android.os.SystemClock.elapsedRealtime() + 5000
        while (android.os.SystemClock.elapsedRealtime() < deadline) {
            valid()
            // A replacement descriptor may keep the existing Network. Wait for
            // its new interface's link-properties callback, not just onAvailable.
            if (synchronized(tunnelNetworks) { tunnelInterface != null && tunnelNetworks.containsValue(tunnelInterface) }) {
                previousDescriptor?.close(); previousDescriptor = null; previousInterface = null
                return
            }
            Thread.sleep(20)
        }
        throw AppFailure("vpn_network_unavailable")
    }
    fun closeTunnel() {
        // A start that failed before Android reported its interface leaves the network known by the one it replaced.
        // Android gives a closed interface's name again: a network left under it would pass for the next tunnel's, ready
        // before its apps are routed into it ([awaitTunnelReady]).
        val closed = setOfNotNull(tunnelInterface, previousInterface)
        runCatching { previousDescriptor?.close() }; previousDescriptor = null; previousInterface = null
        runCatching { descriptor?.close() }; descriptor = null; tunnelInterface = null; splitsApps = false; splitDropped = false; selfOnly = false; keepDiscovery = false
        app.repository.syncTunnelState(tunnelOpen = false, keepDiscovery = false, lockdown = Build.VERSION.SDK_INT >= 29 && readLockdown())
        if (closed.isNotEmpty()) {
            // Do not publish disconnected while Android is still removing this
            // network's UID routes. A following Connect can otherwise race it.
            val deadline = android.os.SystemClock.elapsedRealtime() + 5000
            while (android.os.SystemClock.elapsedRealtime() < deadline && synchronized(tunnelNetworks) {
                tunnelNetworks.values.any { it in closed }
            }) Thread.sleep(20)
        }
    }
    private fun notification(state: String): Notification {
        val vpn = app.repository.state.value.catalog.mapObject("settings").optBoolean("xrayTunEnabled", true)
        val passes = when (app.repository.state.value.trafficState) {
            "serverUnused" -> tr(R.string.server_is_not_used); "noTraffic" -> tr(R.string.server_passes_no_traffic); "stalled" -> tr(R.string.server_cuts_transfers_off); else -> "" }
        val text = when (state) { "connected" -> (if (vpn) tr(R.string.vpn_connected) else tr(R.string.local_proxy_running)) + passes; "paused" -> tr(R.string.paused_while_screen_is_off); "failed" -> tr(R.string.connection_failed_open_to_review); "disconnecting" -> tr(R.string.disconnecting_2); "disconnected" -> tr(R.string.disconnected); else -> tr(R.string.connecting_2) }
        val publicNotification = Notification.Builder(this, ElarniApplication.CONNECTION_CHANNEL)
            .setSmallIcon(R.drawable.ic_elarni).setContentTitle("Elarni").setContentText(text)
            .setOngoing(true).setOnlyAlertOnce(true).setCategory(Notification.CATEGORY_SERVICE).build()
        val builder = Notification.Builder(this, ElarniApplication.CONNECTION_CHANNEL).setSmallIcon(R.drawable.ic_elarni).setContentTitle("Elarni").setContentText(text)
            .setOngoing(true).setOnlyAlertOnce(true).setCategory(Notification.CATEGORY_SERVICE).setContentIntent(app.openApp())
            .setVisibility(Notification.VISIBILITY_PRIVATE).setPublicVersion(publicNotification)
        // Only attach the direct Disconnect action on API 31+, where setAuthenticationRequired(true) blocks lock-screen use
        // even when the user enables private notification content on the lock screen. On API 30, tapping the notification
        // opens MainActivity behind the keyguard.
        if (allowNotificationDisconnectAction()) {
            val disconnect = PendingIntent.getService(this, 1, Intent(this, ElarniVpnService::class.java).setAction(DISCONNECT), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            val disconnectAction = Notification.Action.Builder(null, tr(R.string.disconnect), disconnect)
                .setAuthenticationRequired(true)
                .build()
            builder.addAction(disconnectAction)
        }
        return builder.build()
    }
    /** Built here, posted on the main thread, where [finish] stops the service: posted from another thread, a notification
     *  checked before a finish and posted after its stopForeground would stay, ongoing, with no service behind it. */
    fun updateNotification(state: String) {
        if (!lifecycle.canNotify()) return
        val notification = runCatching { notification(state) }.getOrNull() ?: return
        val post = Runnable { if (lifecycle.canNotify()) runCatching { getSystemService(NotificationManager::class.java).notify(1, notification) } }
        if (Looper.myLooper() == Looper.getMainLooper()) post.run() else mainHandler.post(post)
    }
    fun finish(startId: Int? = null) {
        val targetId = lifecycle.captureStartId(startId)
        val stop = Runnable {
            if (lifecycle.finishOnMain(targetId, ::stopSelfResult)) stopForeground(STOP_FOREGROUND_REMOVE)
        }
        if (Looper.myLooper() == Looper.getMainLooper()) stop.run() else mainHandler.post(stop)
    }
    override fun onRevoke() {
        val revokedStartId = lifecycle.captureStartId(null)
        app.repository.scope.launch { app.repository.serviceGone(this@ElarniVpnService, true); finish(revokedStartId) }
    }
    override fun onDestroy() {
        monitor?.cancel(); monitor = null
        trafficMonitor?.cancel(); trafficMonitor = null
        unregisterReceiver(screen); unregisterReceiver(packages)
        app.watchService(false)
        app.repository.scope.launch {
            try { app.repository.serviceGone(this@ElarniVpnService, false) }
            finally { connectivity.unregisterNetworkCallback(tunnelCallback) }
        }
        super.onDestroy()
    }
    companion object {
        const val CONNECT = "com.elarni.CONNECT"; const val DISCONNECT = "com.elarni.DISCONNECT"
        const val PENDING_CONNECT = "com.elarni.PENDING_CONNECT"
        const val EXTRA_PENDING_WORK = "pending_work"; const val EXTRA_PENDING_ACTION = "pending_action"
        const val GENERATION = "generation"; const val BOOT = "boot"; const val ASKED = "asked"
        /** Whether another app holds the VPN of this Android user. Android lists the network of a VPN a moment after its
         *  interface is up, which this waits for; an interface that never gets one, such as a root tool's, is no VPN here. */
        fun foreignVpn(context: Context): Boolean {
            val connectivity = context.getSystemService(ConnectivityManager::class.java)
            val deadline = android.os.SystemClock.elapsedRealtime() + 500
            while (unlistedTunnel(connectivity) && android.os.SystemClock.elapsedRealtime() < deadline) Thread.sleep(20)
            fun foreign(network: android.net.Network?) = connectivity.getNetworkCapabilities(network)
                ?.let { it.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && it.ownerUid != android.os.Process.myUid() } == true
            @Suppress("DEPRECATION") return holdsVpn(carriesThisApp = foreign(connectivity.activeNetwork), anyUp = connectivity.allNetworks.any(::foreign),
                profiles = context.getSystemService(android.os.UserManager::class.java).userProfiles.size)
        }
        private fun unlistedTunnel(connectivity: ConnectivityManager): Boolean = runCatching {
            // The interfaces first: a network listed meanwhile is then found.
            val tunnels = java.net.NetworkInterface.getNetworkInterfaces().asSequence().filter { tunnel -> TUNNEL_NAME.matches(tunnel.name) &&
                tunnel.isUp && tunnel.inetAddresses.asSequence().none { it.hostAddress == TUNNEL_ADDRESS } }.map { it.name }.toSet()
            @Suppress("DEPRECATION") tunnels.isNotEmpty() && !connectivity.allNetworks.mapNotNull { connectivity.getLinkProperties(it)?.interfaceName }.containsAll(tunnels)
        }.getOrDefault(false)
        private val TUNNEL_NAME = Regex("tun\\d+") // as Android names the interface of every VpnService
        private const val TUNNEL_ADDRESS = "198.51.100.253"
        /** Each profile, such as a work profile, has a VPN of its own, and Android does not say whose a VPN is. With several
         *  [profiles] only one that [carriesThisApp] counts, so a work VPN never keeps this app from protecting its own profile;
         *  with one, a VPN for chosen apps counts too. */
        fun holdsVpn(carriesThisApp: Boolean, anyUp: Boolean, profiles: Int) = carriesThisApp || anyUp && profiles <= 1
        /** Starts this foreground service directly while a broadcast FGS exemption is still active (for Local Proxy connects). */
        internal fun startPendingConnect(context: Context, workKind: String, action: String = ACTION_CONNECT): Boolean =
            runCatching {
                context.startForegroundService(
                    Intent(context, ElarniVpnService::class.java)
                        .setAction(PENDING_CONNECT)
                        .putExtra(EXTRA_PENDING_WORK, workKind)
                        .putExtra(EXTRA_PENDING_ACTION, action)
                )
            }.isSuccess
        /** Whether a start waits for the network when its server cannot be looked up yet: boot and Always-on start as the
         *  device starts, perhaps before its network can. That is a start at [boot], or one Android makes for Always-on VPN:
         *  with its own [action], or as the restart of a sticky service, which comes without an intent ([restarted]), while
         *  this app [isAlwaysOn]. A Connect from the app, its tile or a widget shows its failure at once, Always-on or not. */
        fun waitsForNetwork(action: String?, restarted: Boolean, boot: Boolean, isAlwaysOn: Boolean) =
            boot || action == VpnService.SERVICE_INTERFACE || restarted && isAlwaysOn
        /** Whether a freshly established tunnel must be rebuilt immediately because Android's lockdown became visible
         *  after `establish()`: either app lists were attached or local discovery was excluded. */
        fun needsLockdownRebuild(apps: Any?, keepDiscovery: Boolean, lockdown: Boolean): Boolean =
            (apps != null || !keepDiscovery) && lockdown
        /** Whether a direct notification Disconnect action is safe on this Android API level (requires API 31+ setAuthenticationRequired). */
        internal fun allowNotificationDisconnectAction(sdkInt: Int = Build.VERSION.SDK_INT): Boolean =
            sdkInt >= Build.VERSION_CODES.S
        /** Direct DISCONNECT service intents must never stop the tunnel while a secure keyguard is locked. */
        internal fun allowServiceDisconnect(deviceLocked: Boolean): Boolean = !deviceLocked
        // Each TUN packet costs the userspace stack one syscall; 9000 moves bulk TCP in about 6x fewer.
        const val MTU = 9000
        const val PACKAGES_SETTLE_MS = 2000L
        const val MAINTENANCE_MS = 30_000L
        /** Milliseconds left until the next maintenance pass after [maintained] at [now], to cap [Repository.awaitTick]. */
        fun maintenanceWaitMs(maintained: Long, now: Long): Long = (MAINTENANCE_MS - (now - maintained)).coerceAtLeast(0L)
    }
}

/** Tracks [ElarniVpnService] start IDs and foreground state across IO callers and Main-Thread lifecycle callbacks.
 *  Mutations [onStart] and [finishOnMain] run strictly on the Main Thread so a stale IO finish can never strip
 *  foreground status from a newly started `startId + 1`. */
internal class ServiceFinishState {
    @Volatile var finishing = false
        private set
    @Volatile var latestStartId = 0
        private set
    @Volatile var foregroundStarted = false
        private set

    fun onStart(startId: Int) {
        latestStartId = startId
        finishing = false
    }

    fun onForeground() {
        foregroundStarted = true
    }

    fun captureStartId(explicit: Int?): Int = explicit ?: latestStartId

    fun canNotify(): Boolean = foregroundStarted && !finishing

    /** Main-thread finish transition. Returns true only when [targetId] is still the latest start and [stopSelfResult]
     *  stopped the service, so the caller should remove foreground notification state. */
    fun finishOnMain(targetId: Int, stopSelfResult: (Int) -> Boolean): Boolean {
        if (targetId == 0 || targetId != latestStartId || !stopSelfResult(targetId)) return false
        finishing = true
        foregroundStarted = false
        return true
    }
}

class ElarniTileService : TileService() {
    private val app get() = application as ElarniApplication
    private var watch: Job? = null
    private val lockedFlow = MutableStateFlow(true)
    private var lockReceiver: BroadcastReceiver? = null
    private fun registerLockReceiver() {
        if (lockReceiver != null) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                // Fail closed on screen-off before keyguard state settles; re-read actual lock state on wake/unlock.
                lockedFlow.value = if (intent.action == Intent.ACTION_SCREEN_OFF) true else isLocked
            }
        }
        val filter = IntentFilter(Intent.ACTION_SCREEN_OFF).apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
        }
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        else registerReceiver(receiver, filter)
        lockReceiver = receiver
    }
    private fun unregisterLockReceiver() {
        val receiver = lockReceiver ?: return
        lockReceiver = null
        runCatching { unregisterReceiver(receiver) }
    }
    // A listening tile ignores requestListeningState, so follow state and lock transitions until listening stops.
    override fun onStartListening() {
        watch?.cancel()
        val lockedNow = isLocked
        lockedFlow.value = lockedNow
        if (lockedNow) {
            qsTile?.let { tile ->
                if (tile.label != GENERIC_LABEL) {
                    tile.label = GENERIC_LABEL
                    tile.updateTile()
                }
            }
        }
        registerLockReceiver()
        watch = app.repository.scope.launch {
            app.repository.awaitReady()
            val inputs = app.repository.state.map { TileInput(it.connection, it.trafficState, it.currentServerName, it.retryingGroup) }
            tileDisplayFlow(inputs, lockedFlow).collect { display ->
                qsTile?.let {
                    it.state = if (display.active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
                    it.label = display.label
                    it.subtitle = statusLabel(display.connection, display.liveness)
                    it.updateTile()
                }
            }
        }
    }
    override fun onStopListening() {
        watch?.cancel(); watch = null
        unregisterLockReceiver()
        // Scrub the cached label to the generic app name so locking the device can never display a retained server name.
        qsTile?.let { tile ->
            if (tile.label != GENERIC_LABEL) {
                tile.label = GENERIC_LABEL
                tile.updateTile()
            }
        }
    }
    override fun onDestroy() {
        watch?.cancel(); watch = null
        unregisterLockReceiver()
        super.onDestroy()
    }
    override fun onClick() {
        super.onClick()
        val action = Runnable { handleClick() }
        if (isLocked) unlockAndRun(action) else action.run()
    }
    // The PendingIntent overload was added in API 34. Lint does not account for
    // this guarded compatibility path; API 30–33 require the Intent overload.
    @android.annotation.SuppressLint("StartActivityAndCollapseDeprecated")
    private fun handleClick() {
        val repository = app.repository
        repository.scope.launch {
            // A tap can start a cold process before the catalog has loaded.
            repository.awaitReady()
            val state = repository.state.value
            if (state.controlConnection in activeStates) { repository.requestStop(); return@launch }
            // System VPN needs VPN consent; Local-Proxy mode connects in-place without VPN consent.
            if (connectsWithoutApp(this@ElarniTileService, Catalog(state.catalog))) {
                runConnectReporting({ repository.requestConnect() }, repository::report)
                return@launch
            }
            // Consent and choosing a server still need the app.
            withContext(Dispatchers.Main) {
                val intent = openConnect(this@ElarniTileService)
                if (Build.VERSION.SDK_INT >= 34) startActivityAndCollapse(PendingIntent.getActivity(this@ElarniTileService, 2, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
                else @Suppress("DEPRECATION") startActivityAndCollapse(intent)
            }
        }
    }
    internal data class TileInput(val connection: String, val liveness: String?, val server: String?, val retryingGroup: Boolean = false)
    internal data class TileDisplay(val active: Boolean, val label: String, val connection: String, val liveness: String?)
    companion object {
        internal const val GENERIC_LABEL = "Elarni"
        // Paused for sleep, the tunnel is down: the tile shows off with a Paused subtitle, and a tap connects.
        internal val activeStates = setOf("connected", "connecting")
        internal fun tileLabel(running: Boolean, locked: Boolean, server: String?): String =
            if (running && !locked && !server.isNullOrEmpty()) server else GENERIC_LABEL
        internal fun tileDisplayFlow(states: Flow<TileInput>, locked: Flow<Boolean>): Flow<TileDisplay> =
            combine(states.distinctUntilChanged(), locked.distinctUntilChanged()) { input, isLocked ->
                val running = input.retryingGroup || input.connection in activeStates
                TileDisplay(
                    active = running,
                    label = tileLabel(running = running, locked = isLocked, server = input.server),
                    connection = input.connection,
                    liveness = input.liveness
                )
            }.distinctUntilChanged()
    }
}

class RefreshJobService : JobService() {
    private var work: Job? = null
    override fun onStartJob(params: JobParameters): Boolean {
        work = (application as ElarniApplication).repository.scope.launch {
            // The update comes last: installing it ends this process.
            try { (application as ElarniApplication).let { it.repository.maintenance(wait = true); UpdateCheck.unattended(it) } } finally { jobFinished(params, false) }
        }
        return true
    }
    override fun onStopJob(params: JobParameters): Boolean { work?.cancel(); return true }
}

/**
 * Tracks active [BroadcastWorkJobService] runs per `jobId` so restarting a job ID never lets an
 * older run's `finally` remove the newer handle or call `jobFinished` after `onStopJob` / superseding.
 */
internal class JobRunTracker {
    internal class Run {
        lateinit var job: Job
        val skipFinish = java.util.concurrent.atomic.AtomicBoolean(false)
    }

    private val runs = ConcurrentHashMap<Int, Run>()

    fun start(
        scope: CoroutineScope,
        jobId: Int,
        onFinished: (reschedule: Boolean) -> Unit,
        block: suspend () -> Unit
    ): Job {
        val run = Run()
        val job = scope.launch(start = CoroutineStart.LAZY) {
            var reschedule = false
            try {
                block()
            } catch (cancelled: CancellationException) {
                reschedule = true
                throw cancelled
            } finally {
                runs.remove(jobId, run)
                if (!run.skipFinish.get()) onFinished(reschedule)
            }
        }
        run.job = job
        runs.put(jobId, run)?.let { previous ->
            previous.skipFinish.set(true)
            previous.job.cancel()
        }
        job.start()
        return job
    }

    fun stop(jobId: Int): Boolean {
        val active = runs.remove(jobId) ?: return false
        active.skipFinish.set(true)
        active.job.cancel()
        return true
    }
}

/**
 * Durable JobScheduler continuation for BroadcastReceiver work that cannot complete within a receiver's
 * bounded `goAsync()` window (e.g. while `Repository.mutex` is held by an in-progress recovery round).
 */
class BroadcastWorkJobService : JobService() {
    private val tracker = JobRunTracker()
    override fun onStartJob(params: JobParameters): Boolean {
        val app = application as ElarniApplication
        val workKind = params.extras.getString(EXTRA_WORK) ?: run { jobFinished(params, false); return false }
        val action = params.extras.getString(EXTRA_ACTION)
        val check = params.extras.getInt(EXTRA_CHECK, 0) != 0
        val networkHandle = if (params.extras.containsKey(EXTRA_NETWORK_HANDLE)) params.extras.getLong(EXTRA_NETWORK_HANDLE) else null
        tracker.start(
            scope = app.repository.scope,
            jobId = params.jobId,
            onFinished = { reschedule -> jobFinished(params, reschedule) }
        ) {
            when (workKind) {
                WORK_UPDATE_RECONNECT -> UpdateCheck.reconnectAfterUpdate(app)
                WORK_BOOT -> app.repository.boot()
                WORK_WATCH_IDLE -> { app.repository.awaitReady(); app.watchIdle() }
                WORK_WIFI_ARM -> WiFiRule.arm(app, check = check, callbackNetwork = restoreNetwork(networkHandle))
                WORK_CONTROL -> if (action != null) {
                    if (!app.control(action)) {
                        val selected = Catalog(app.repository.state.value.catalog).selected
                        app.repository.report(AppFailure(widgetConnectActionReason(selected)))
                    }
                }
                WORK_WIDGET_TOGGLE -> {
                    app.runDeferredWidgetToggle(action ?: ACTION_TOGGLE)
                }
                WORK_WIDGET_UPDATE -> { app.repository.awaitReady(); Widgets.refresh(app, app.repository.state.value) }
            }
        }
        return true
    }
    override fun onStopJob(params: JobParameters): Boolean {
        tracker.stop(params.jobId)
        return true
    }
    companion object {
        const val JOB_UPDATE_RECONNECT = 102
        const val JOB_BOOT = 103
        const val JOB_WATCH_IDLE = 104
        const val JOB_WIFI_ARM = 105
        const val JOB_CONTROL = 106
        const val JOB_WIDGET_TOGGLE = 107
        const val JOB_WIDGET_UPDATE = 108
        const val WORK_UPDATE_RECONNECT = "update_reconnect"
        const val WORK_BOOT = "boot"
        const val WORK_WATCH_IDLE = "watch_idle"
        const val WORK_WIFI_ARM = "wifi_arm"
        const val WORK_CONTROL = "control"
        const val WORK_WIDGET_TOGGLE = "widget_toggle"
        const val WORK_WIDGET_UPDATE = "widget_update"
        private const val EXTRA_WORK = "work"
        private const val EXTRA_ACTION = "action"
        private const val EXTRA_CHECK = "check"
        private const val EXTRA_NETWORK_HANDLE = "network_handle"

        internal fun restoreNetwork(handle: Long?, fromHandle: (Long) -> Network = Network::fromNetworkHandle): Network? =
            handle?.let { runCatching { fromHandle(it) }.getOrNull() }

        fun schedule(context: Context, jobId: Int, work: String, extras: PersistableBundle.() -> Unit = {}): Boolean {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return false
            val component = ComponentName(context, BroadcastWorkJobService::class.java)
            val bundle = PersistableBundle().apply { putString(EXTRA_WORK, work); extras() }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val expedited = runCatching {
                    scheduler.schedule(JobInfo.Builder(jobId, component).setExpedited(true).setExtras(bundle).build())
                }.getOrDefault(JobScheduler.RESULT_FAILURE)
                if (expedited == JobScheduler.RESULT_SUCCESS) return true
            }
            return runCatching {
                scheduler.schedule(JobInfo.Builder(jobId, component).setOverrideDeadline(0L).setExtras(bundle).build()) == JobScheduler.RESULT_SUCCESS
            }.getOrDefault(false)
        }
        fun scheduleControl(context: Context, action: String) =
            schedule(context, JOB_CONTROL, WORK_CONTROL) { putString(EXTRA_ACTION, action) }
        fun scheduleWidgetToggle(context: Context, action: String) =
            schedule(context, JOB_WIDGET_TOGGLE, WORK_WIDGET_TOGGLE) { putString(EXTRA_ACTION, action) }
        fun scheduleWiFiArm(context: Context, check: Boolean, callbackNetworkHandle: Long? = null) =
            schedule(context, JOB_WIFI_ARM, WORK_WIFI_ARM) {
                putInt(EXTRA_CHECK, if (check) 1 else 0)
                if (callbackNetworkHandle != null) putLong(EXTRA_NETWORK_HANDLE, callbackNetworkHandle)
            }
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val app = context.applicationContext as ElarniApplication
        val isBoot = intent.action == Intent.ACTION_BOOT_COMPLETED
        if (!isBoot) {
            // The service watch alarms carry no action: starting the process is what they do, and a live one sets the next idle alarm.
            // The repository schedules the refresh job as the process starts.
            dispatchAsync(app.repository.scope, handoff = {
                BroadcastWorkJobService.schedule(app, BroadcastWorkJobService.JOB_WATCH_IDLE, BroadcastWorkJobService.WORK_WATCH_IDLE)
            }) {
                app.repository.awaitReady(); app.watchIdle()
            }
            return
        }
        val xrayTunEnabled = java.util.concurrent.atomic.AtomicBoolean(true)
        val hasSelection = java.util.concurrent.atomic.AtomicBoolean(false)
        dispatchAsync(
            app.repository.scope,
            handoff = {
                handoffConnectWork(
                    app = app,
                    action = ACTION_CONNECT,
                    xrayTunEnabled = xrayTunEnabled.get(),
                    hasSelection = hasSelection.get(),
                    jobId = BroadcastWorkJobService.JOB_BOOT,
                    workKind = BroadcastWorkJobService.WORK_BOOT
                )
            },
            prepare = {
                app.repository.awaitReady()
                val catalog = Catalog(app.repository.state.value.catalog)
                val unavailable = app.repository.catalogUnavailable
                if (!unavailable && (!catalog.settings.optBoolean("launchAtBoot") || catalog.selected.isEmpty())) {
                    false
                } else {
                    xrayTunEnabled.set(catalog.settings.optBoolean("xrayTunEnabled", true))
                    hasSelection.set(!unavailable && catalog.selected.isNotEmpty())
                    true
                }
            }
        ) {
            app.repository.boot()
        }
    }
}
