package com.elarni

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import libXray.LibXray
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.io.File

/** Called only by the repository actor. Native asset readers and the core share one owner. */
class Engine(private val app: ElarniApplication, private val assets: RoutingAssets) {
    companion object {
        // Android excludes this app from its own VPN (unless Only listed apps has none installed, when the tunnel goes with
        // its core); while the core runs, the app's subscription and resource fetches use its SOCKS inbound to stay in the tunnel.
        @Volatile var fetchProxy: String? = null
            private set
        // VPN mode always authenticates its listeners: other apps, including ones
        // excluded from the VPN, must not proxy through them to learn the exit address.
        @Volatile private var sessionAuth: JSONObject? = null
        // Ports handed to probe cores that are still running; parallel picks repeat one. The cores listen with
        // SO_REUSEPORT, so two probes on one port would get some of each other's connections and fail the login.
        private val probePorts = HashSet<Int>()
        private fun reserveProbePort(): Int {
            while (true) {
                val port = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
                synchronized(probePorts) { if (probePorts.add(port)) return port }
            }
        }
        fun socksProxy(catalog: Catalog): String {
            val auth = if (catalog.settings.optBoolean("inboundAuthEnabled")) catalog.data.mapObject("inboundCredentials") else sessionAuth
            val user = auth?.let { it.getString("username") + ":" + it.getString("password") }
            return URI("socks5", user, "127.0.0.1", catalog.settings.getInt("socksPort"), null, null, null).toASCIIString()
        }
        /** Whether looking a server's name up failed with [error]: no answer in 5 s, or none at all, as before the network is up. */
        fun lookupFailed(error: Exception) = error is java.util.concurrent.TimeoutException ||
            error is java.util.concurrent.ExecutionException && error.cause is java.net.UnknownHostException
        /** A physical network's kind, in the order [preferredPhysical] takes them. */
        enum class Transport { Ethernet, WiFi, Cellular, Other }
        /** Of [networks] in list order, the one the system would make the default in the common case: validated before not
         *  validated, then by [transport] (Ethernet, Wi-Fi, mobile data, other); equal ones keep their order. Null for none. */
        fun <T> preferredPhysical(networks: List<T>, validated: (T) -> Boolean, transport: (T) -> Transport): T? =
            networks.minWithOrNull(compareBy<T>({ !validated(it) }, { transport(it) }))
        private fun sessionCredentials(): JSONObject {
            val random = java.security.SecureRandom()
            fun token() = ByteArray(16).also(random::nextBytes).joinToString("") { "%02x".format(it) }
            return obj("username" to token(), "password" to token())
        }
    }
    @Volatile var service: ElarniVpnService? = null
        private set
    var running = false
        private set
    /** The physical network the running core was started on. */
    var network: Network? = null
        private set
    /** The servers the running core moves between by itself, by outbound in its order ([CorePlan.nodes]); null
     *  for a core that has only its own. */
    var coreNodes: Map<String, String>? = null
        private set
    private var activeAssets = ""
    /** The listed apps' UIDs the running tunnel and per-app rules took, or null when per-app routing does not apply. */
    private var listedUids: Map<String, Int?>? = null
    private fun uid(name: String) = runCatching { app.packageManager.getApplicationInfo(name, 0).uid }.getOrNull()
    fun noListedAppInstalled(settings: JSONObject) = Catalog.noListedAppInstalled(settings, app.packageName, ::uid)
    /** Whether a listed app was installed, removed or reinstalled since the running tunnel started. */
    fun listedAppsChanged() = running && listedUids?.let { it != it.keys.associateWith(::uid) } == true
    private val dns = Executors.newFixedThreadPool(32)
    private val connectivity get() = app.getSystemService(ConnectivityManager::class.java)
    private fun isPhysical(capabilities: NetworkCapabilities?) =
        capabilities?.let { it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) && it.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) } == true
    /** The default network when it is physical. Inside this app's own VPN (Only listed apps with none of its apps installed)
     *  the default is the VPN, and the physical networks come in no defined order: the one the system would choose is taken,
     *  as the core's protected sockets use it. The VPN's underlying networks would say which that is, but this app cannot read
     *  them (a system-only API), so it is guessed as the system ranks networks in the common case ([preferredPhysical]).
     *  Android's avoidance of a bad Wi-Fi network is not followed. */
    fun physical(): Network? {
        val connectivity = connectivity
        connectivity.activeNetwork?.takeIf { isPhysical(connectivity.getNetworkCapabilities(it)) }?.let { return it }
        val networks = connectivity.allNetworks.mapNotNull { network -> connectivity.getNetworkCapabilities(network)?.takeIf(::isPhysical)?.let { network to it } }
        return preferredPhysical(networks, { it.second.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) }) { (_, capabilities) ->
            when {
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Transport.Ethernet
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Transport.WiFi
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Transport.Cellular
                else -> Transport.Other
            }
        }?.first
    }
    fun attach(owner: ElarniVpnService) { service = owner }
    fun detach(owner: ElarniVpnService) { if (service === owner) service = null }
    /** [answers]: names looked up before, by [lookUp]; another name is looked up now. */
    fun addresses(endpoint: JSONObject, settings: JSONObject, mapping: JSONObject, answers: Map<String, Result<List<InetAddress>>> = emptyMap()): List<InetAddress> {
        if (mapping.optBoolean("blocked")) throw AppFailure("connection_failed")
        val host = mapping.string("alias", endpoint.getString("host"))
        val hints = if (mapping.has("addresses")) mapping.strings("addresses") else endpoint.strings("addresses")
        var values = if (hints.isNotEmpty()) hints.map(Settings::numericAddress) else {
            runCatching { Settings.numericAddress(host) }.getOrNull()?.let(::listOf) ?: (answers[host] ?: lookUp(listOf(host)).await().getValue(host)).getOrThrow()
        }
        val preference = settings.string("profilePreferredIP").takeUnless { it == "inherit" } ?: settings.getString("preferredIP")
        val v4 = values.filterIsInstance<Inet4Address>(); val v6 = values.filterIsInstance<Inet6Address>()
        values = when (preference) {
            "ipv4" -> v4; "ipv6" -> v6
            else -> when (endpoint.string("domainStrategy").lowercase()) {
                "forceipv4" -> v4; "forceipv6" -> v6
                "useipv4" -> v4.ifEmpty { values }; "useipv6" -> v6.ifEmpty { values }
                "useipv4v6", "forceipv4v6" -> v4 + v6
                "useipv6v4", "forceipv6v4" -> v6 + v4
                else -> values
            }
        }
        if (values.isEmpty()) throw AppFailure("connection_failed")
        return values
    }
    /** Sends a DNS query for each of [names] on the physical network now; the answers come with [Lookups.await], which
     *  needs no lock. */
    fun lookUp(names: Collection<String>): Lookups {
        val network = physical()
        return Lookups(names.distinct().associateWith { host -> dns.submit<List<InetAddress>> { (network?.getAllByName(host) ?: InetAddress.getAllByName(host)).toList() } })
    }
    /** The names a start of server [id] looks up in DNS: not one its host mapping blocks or gives addresses, nor an address. */
    fun names(catalog: Catalog, id: String): List<String> {
        // A start of the selected server takes the servers its core may move to as well.
        val backups = if (id == catalog.selected) catalog.coreBackups() else emptyList()
        val (config, failover) = catalog.compileTunnel(id, backups, app)
        val endpoints = physicalEndpoints(config)
        val owners = Automation.ruleSetOwners(config, Automation.coreServers(failover, backups))
        val assetDirectory = assets.directory(catalog.routeFor(id)?.string("assetRevision") ?: "")
        val (mappings, failed) = mappings(config, endpoints, assetDirectory) { Automation.endpointOutbound(config, it) in owners }
        return lookupNames(endpoints.filter { it.getString("addressPath") !in failed }, mappings)
    }
    private fun lookupNames(endpoints: List<JSONObject>, mappings: Map<String, JSONObject>): List<String> {
        return endpoints.mapNotNull { endpoint ->
            val mapping = mappings[endpoint.getString("addressPath")] ?: JSONObject()
            val host = mapping.string("alias", endpoint.getString("host"))
            val hints = if (mapping.has("addresses")) mapping.strings("addresses") else endpoint.strings("addresses")
            host.takeIf { !mapping.optBoolean("blocked") && hints.isEmpty() && runCatching { Settings.numericAddress(host) }.isFailure }
        }.distinct()
    }
    private fun physicalEndpoints(config: JSONObject) = Native.domain("profileEndpoints", obj("config" to config)).objects("endpoints").filter { it.optBoolean("physical") }
    /** What the hosts of the DNS each of a tunnel's [endpoints] is found under say of its name, by the endpoint's address
     *  path: a backup under a rule set has that rule set's ([Automation.endpointSections]). Sections belonging solely to
     *  backups isolate matcher errors into the returned failed-paths set instead of aborting primary startup. */
    private fun mappings(
        config: JSONObject,
        endpoints: List<JSONObject>,
        assetDirectory: String,
        optional: (JSONObject) -> Boolean,
    ): Pair<Map<String, JSONObject>, Set<String>> =
        Automation.resolveEndpointMappings(config, endpoints, optional) { section, hosts ->
            Native.call("profileHostMappings", obj("configJSON" to section, "hosts" to JSONArray(hosts), "androidAssetDirectory" to assetDirectory))
        }
    /** The settings server [id] is reached under: its own IP preference before the one the settings give every server. */
    private fun nodeSettings(catalog: Catalog, id: String): JSONObject {
        val preference = catalog.node(id).string("ipPreference")
        // A copy: a snapshot's settings are read once for all its readers.
        return if (preference.isEmpty()) catalog.settings else catalog.settings.copy().put("profilePreferredIP", preference)
    }
    /** [answers]: as for [addresses]. */
    fun prepare(catalog: Catalog, id: String, inboundAuth: JSONObject? = null, answers: Map<String, Result<List<InetAddress>>> = emptyMap()): JSONObject =
        prepareTunnel(catalog, id, inboundAuth, answers, emptyList()).config
    /** A config with its addresses, and what its core is asked to change servers by; null with no server to move to. */
    private class Prepared(val config: JSONObject, val core: CorePlan?)
    /** [backups]: the servers the core may move to by itself ([Catalog.coreBackups]). The tunnel starts without one whose
     *  name has no address, as a closed outbound, and not without its own server. */
    private fun prepareTunnel(catalog: Catalog, id: String, inboundAuth: JSONObject?, answers: Map<String, Result<List<InetAddress>>>, backups: List<String>): Prepared {
        val (config, failover) = catalog.compileTunnel(id, backups, app, inboundAuth)
        val endpoints = physicalEndpoints(config)
        val resolved = JSONObject(); val unavailable = JSONArray()
        val settings = catalog.settings
        // A backup's endpoint is reached as that server's own settings say: the address family the user chose for the server
        // in front of it says nothing of this one.
        val owners = Automation.ruleSetOwners(config, Automation.coreServers(failover, backups))
        val assetDirectory = assets.directory(catalog.routeFor(id)?.string("assetRevision") ?: "")
        val (mappings, failedMappings) = mappings(config, endpoints, assetDirectory) { Automation.endpointOutbound(config, it) in owners }
        val reached = HashMap<String, JSONObject>()
        fun reachedAs(endpoint: JSONObject) = (owners[Automation.endpointOutbound(config, endpoint)] ?: id).let { owner -> reached.getOrPut(owner) { nodeSettings(catalog, owner) } }
        // The names nobody looked up are asked together: one after another, each would wait 5 s for a DNS that does not answer.
        val resolvable = endpoints.filter { it.getString("addressPath") !in failedMappings }
        val known = lookupNames(resolvable, mappings).filter { it !in answers }.let { if (it.isEmpty()) answers else answers + lookUp(it).await() }
        // Where the backups' outbounds are in the config ("/outbounds/<index>/…"): a name of theirs without an answer does not
        // make a failed start one the network coming up may mend.
        val standIns = owners.keys.let { tags ->
            if (tags.isEmpty()) emptyList() else config.objects("outbounds").withIndex().filter { it.value.string("tag") in tags }.map { "/outbounds/${it.index}/" } }
        var unanswered: java.net.UnknownHostException? = null
        endpoints.forEach { endpoint ->
            val path = endpoint.getString("addressPath")
            if (path in failedMappings) { unavailable.put(path); return@forEach }
            try { resolved.put(path, addresses(endpoint, reachedAs(endpoint), mappings[path] ?: JSONObject(), known).first().hostAddress) }
            catch (error: Exception) {
                unavailable.put(path)
                if (unanswered == null && lookupFailed(error) && standIns.none(path::startsWith)) unanswered = java.net.UnknownHostException(endpoint.getString("host"))
            }
        }
        val prepared = try {
            Native.domain("prepareConfig", obj("config" to config, "resolved" to resolved, "unavailable" to unavailable,
                "pin" to settings.getBoolean("resolveServer"),
                "pinHosts" to JSONArray(endpoints.filter { it.getString("addressPath") in mappings }.map { it.getString("host") }.distinct()))).getJSONObject("config")
        } catch (error: AppFailure) {
            // The profile compiled above; with servers left out, a failure means none could be reached. The cause tells a
            // start at boot that a name had no answer, which the network coming up may give.
            throw if (unavailable.length() > 0) AppFailure("connection_failed", unanswered) else error
        }
        return Prepared(prepared, Automation.corePlan(prepared, failover, id, backups, catalog.data.optJSONObject("automation")?.objects("targets").orEmpty(), transferTargets()))
    }
    // keepTunnel leaves a failed start's interface up, so traffic is dropped
    // instead of leaving the device while automatic recovery retries; not one this app alone enters ([stop]). answers: as for addresses().
    fun start(catalog: Catalog, keepTunnel: Boolean = false, answers: Map<String, Result<List<InetAddress>>> = emptyMap(), valid: () -> Unit) = synchronized(Native.runtimeLock) {
        val owner = service ?: throw AppFailure("service_unavailable")
        // Read before the tunnel and rules resolve them, so an install meanwhile shows up as a change.
        val uids = if (catalog.settings.getBoolean("xrayTunEnabled")) Catalog.listedUids(catalog.settings, ::uid) else null
        // A recording that cannot start must not block the connection.
        if (BuildConfig.ELARNI_RECORDING) runCatching { record(catalog.settings.optBoolean("recordDiagnostics")) }
        val network = physical()
        val auth = catalog.settings.takeIf { it.getBoolean("xrayTunEnabled") && !it.optBoolean("inboundAuthEnabled") }?.let { sessionCredentials() }
        val prepared = prepareTunnel(catalog, catalog.selected, auth, answers, catalog.coreBackups())
        val config = prepared.config
        val directory = assets.directory(catalog.routeFor(catalog.selected)?.string("assetRevision") ?: "")
        valid()
        val setting = catalog.settings
        val vpn = setting.getBoolean("xrayTunEnabled")
        // Keep the service's old descriptor until Android hands over to the new
        // interface. Closing it first temporarily removes the app's VPN routes.
        halt(releaseTunnel = !vpn)
        try {
            owner.foreground(vpn)
            app.vpnOwner = if (vpn) owner else null
            app.requiresProtection = vpn
            LibXray.useAndroidAssets(directory)
            val dnsAddress = Settings.numericAddress(setting.getString("bootstrapDNS")).hostAddress!!
            LibXray.setDNS(app.socketController, if (dnsAddress.contains(':')) "[$dnsAddress]:53" else "$dnsAddress:53")
            LibXray.setAndroidSessionLimits(setting.getInt("tcpMaxConnections").toLong(), setting.getInt("udpMaxConnections").toLong())
            val limit = setting.getInt("memoryLimitMB").let { if (it == 0) 192 else it }
            Native.call("setMemoryLimit", obj("bytes" to limit.toLong() * 1024 * 1024))
            if (vpn) LibXray.setTunFD(owner.establishTunnel(setting).toLong())
            valid()
            // A selector the core refuses costs the tunnel only its failover: readFailover then reports none.
            Native.call("runXrayFromJson", obj("configJSON" to config.toString()).apply { prepared.core?.let { put("failover", it.spec) } })
            LibXray.setTunFD(-1)
            valid()
            if (!Native.call("getXrayState").optBoolean("running")) throw AppFailure("connection_failed")
            Socket().use { it.connect(InetSocketAddress("127.0.0.1", setting.getInt("socksPort")), 1500) }
            // establish() returns a descriptor before ConnectivityService finishes
            // installing the new VPN network and UID routes after reconfiguration.
            if (vpn) owner.awaitTunnelReady(valid)
            valid()
            activeAssets = directory; running = true; sessionAuth = auth; fetchProxy = socksProxy(catalog); this.network = network; listedUids = uids
            coreNodes = prepared.core?.nodes
        } catch (error: Exception) { stop(releaseTunnel = !keepTunnel); throw error }
    }
    /** Stops the core; [releaseTunnel] false keeps its interface for recovery to retry in, so the apps in it are not sent
     *  around the VPN meanwhile. A tunnel this app alone enters ([ElarniVpnService.selfOnly]) holds no other app's traffic
     *  and is released anyway: without a core, the app's own refreshes and server checks would go into it and fail. */
    fun stop(releaseTunnel: Boolean = true) = halt(releaseTunnel || service?.selfOnly == true)
    private fun halt(releaseTunnel: Boolean) = synchronized(Native.runtimeLock) {
        try { Native.call("stopXray") }
        finally {
            running = false; activeAssets = ""; fetchProxy = null; sessionAuth = null; listedUids = null; coreNodes = null
            runCatching { LibXray.setTunFD(-1) }
            if (releaseTunnel) service?.closeTunnel()
            LibXray.resetDNS()
            app.requiresProtection = false; app.vpnOwner = null
            runCatching { LibXray.useAndroidAssets("") }
        }
    }
    // The connection recording runs from a start until the VPN service goes, outside backups.
    private val recording get() = File(app.noBackupFilesDir, "diagnostics")
    fun record(enabled: Boolean) {
        Native.call("diagnostics", if (enabled) obj("action" to "start", "directory" to recording.path, "role" to "provider") else obj("action" to "stop"))
    }
    fun markRecording() {
        // A session's recording lists its open connections with the mark, even while a start is still running.
        if (runCatching { Native.call("diagnostics", obj("action" to "mark")) }.isSuccess) return
        // With none, a short recording still dates a failed connect; the lock keeps a start from adopting it.
        synchronized(Native.runtimeLock) {
            record(true)
            try { Native.call("diagnostics", obj("action" to "mark")) } finally { runCatching { record(false) } }
        }
    }
    fun exportRecording(): ByteArray {
        val file = File(app.cacheDir, "recording-${System.nanoTime()}.zip")
        try {
            Native.call("diagnostics", obj("action" to "export", "directory" to recording.path, "destination" to file.path))
            return file.readBytes()
        } finally { file.delete() }
    }
    // Where a direct test finds a server: its endpoint and the host mapping, kept until the catalog changes.
    private val probeTargets = HashMap<String, Pair<JSONObject, JSONObject>>()
    private var probeEpoch = -1L
    private fun probeTarget(catalog: Catalog, id: String, epoch: Long?): Pair<JSONObject, JSONObject> {
        // A per-app rule compiles to the UIDs of installed apps, which change without the catalog.
        val keep = epoch != null && catalog.settings.getString("perAppMode") == "off"
        if (keep) synchronized(probeTargets) {
            if (probeEpoch != epoch) { probeTargets.clear(); probeEpoch = epoch!! }
            probeTargets[id]
        }?.let { return it }
        val config = catalog.compile(id, app)
        val endpoint = Native.domain("profileEndpoints", obj("config" to config)).objects("endpoints").firstOrNull { it.optBoolean("physical") } ?: throw AppFailure("unsupported_ping_method")
        val assetDirectory = assets.directory(catalog.routeFor(id)?.string("assetRevision") ?: "")
        val target = endpoint to (mappings(config, listOf(endpoint), assetDirectory) { false }.first[endpoint.getString("addressPath")] ?: JSONObject())
        if (keep) synchronized(probeTargets) { if (probeEpoch == epoch) probeTargets[id] = target }
        return target
    }
    /** [epoch] counts the catalog's changes; with it a direct test reuses what the last one learned about the server.
     *  With [deadline] (in [clock] seconds), a probe whose timeout no longer fits after preparation throws `deadline`
     *  before dispatching to the native core. */
    fun probe(catalog: Catalog, id: String, args: JSONObject, epoch: Long? = null, deadline: Double? = null, clock: () -> Double = Automation::clock): JSONObject {
        val method = args.string("protocol", "proxy")
        if (method !in listOf("tcp", "icmp", "proxy", "activeProxy")) throw AppFailure("unsupported_ping_method")
        val timeout = args.optInt("timeout", 5)
        // libXray admits probes of 1–15 s.
        if (timeout !in 1..15) throw AppFailure("invalid_input")
        val delay: Long
        var exit: JSONObject? = null
        // A transfer check instead of a latency probe: it answers with a verdict, whatever the bytes did.
        val transfer = args.optBoolean("transfer")
        var verdict: String? = null
        var transferBytes = 0L
        if (transfer && method != "proxy" && method != "activeProxy") throw AppFailure("unsupported_ping_method")
        if (method == "tcp" || method == "icmp") {
            val (endpoint, mapping) = probeTarget(catalog, id, epoch)
            if (method == "tcp" && !endpoint.optBoolean("supportsTcpProbe")) throw AppFailure("unsupported_ping_method")
            val address = addresses(endpoint, nodeSettings(catalog, id), mapping).first()
            if (method == "tcp") {
                val start = System.nanoTime()
                Socket().use { socket -> physical()?.bindSocket(socket); socket.connect(InetSocketAddress(address, endpoint.getInt("port")), timeout * 1000) }
                delay = (System.nanoTime() - start) / 1_000_000
            } else {
                // Numeric address and fixed arguments only; the application UID bypasses its own TUN.
                val process = ProcessBuilder("/system/bin/ping", if (address is Inet6Address) "-6" else "-4", "-n", "-c", "1", "-W", timeout.toString(), address.hostAddress!!).redirectErrorStream(true).start()
                try {
                    if (!process.waitFor((timeout + 2).toLong(), TimeUnit.SECONDS) || process.exitValue() != 0) throw AppFailure("ping_failed")
                    val output = String(process.inputStream.readBounded(16384), Charsets.UTF_8)
                    delay = Regex("time[=<]([0-9.]+)").find(output)?.groupValues?.get(1)?.toDouble()?.toLong() ?: throw AppFailure("ping_failed")
                } finally { process.destroyForcibly() }
            }
        } else {
            val active = running && catalog.selected == id
            if (method == "activeProxy" && !active) throw AppFailure("not_connected")
            val request = if (transfer) obj("timeout" to timeout, "url" to args.getString("url"), "method" to "GET", "transfer" to true)
                .apply { if (args.has("transferIdleMs")) put("transferIdleMs", args.getInt("transferIdleMs")) }
            else obj("timeout" to timeout, "url" to args.string("url", "https://www.gstatic.com/generate_204"), "method" to args.string("method", "HEAD"), "mode" to args.string("mode", "default"))
            if (!transfer) for (key in listOf("expectedStatus", "expectedBody")) if (args.has(key)) request.put(key, args.get(key))
            if (!transfer && args.optBoolean("trace")) request.put("trace", true)
            var reserved = 0
            try {
                if (active) {
                    throughRunningCore(request, fetchProxy ?: throw AppFailure("not_connected"))
                } else {
                    val port = reserveProbePort().also { reserved = it }
                    // Only settings change; 32 workers each copying a 4,096-server catalog ran out of memory.
                    val probe = Catalog(JSONObject().merge(catalog.data))
                    probe.data.put("settings", probe.settings.put("socksPort", port).put("httpInboundEnabled", false).put("xrayTunEnabled", false).put("perAppMode", "off").put("allowLAN", false).put("inboundAuthEnabled", false))
                    // Other apps, including ones the VPN excludes, must not borrow this listener.
                    val auth = sessionCredentials()
                    request.put("configJSON", prepare(probe, id, auth).toString()).put("proxy", "socks5://${auth.getString("username")}:${auth.getString("password")}@127.0.0.1:$port")
                        .put("androidAssetDirectory", assets.directory(catalog.routeFor(id)?.string("assetRevision") ?: ""))
                }
                if (deadline != null && clock() + timeout > deadline) throw AppFailure("deadline")
                val reply = Native.cancellable("ping", request)
                delay = reply.getLong("delay")
                if (delay < 0) throw AppFailure("ping_failed")
                exit = reply.optJSONObject("exit")
                if (transfer) {
                    verdict = reply.optString("verdict").takeIf { it.isNotEmpty() } ?: throw AppFailure("ping_failed")
                    transferBytes = reply.optLong("transferBytes")
                }
            } finally {
                if (reserved != 0) synchronized(probePorts) { probePorts.remove(reserved) }
            }
        }
        return obj("nodeId" to id, "configurationRevision" to catalog.node(id).string("configurationRevision", id), "protocol" to method, "status" to "success", "latencyMs" to delay, "timestamp" to now())
            .apply { exit?.let { put("exit", it) }; verdict?.let { put("verdict", it).put("transferBytes", transferBytes) } }
    }
    /** One transfer check of server [id] over the transfer targets ([TransferCheck.combine]): through the running core when it
     *  is the selected one, else through a probe core. A target the check could not reach says nothing about a freeze. */
    fun transfer(catalog: Catalog, id: String): String = TransferCheck.over(transferTargets()) { target ->
        val args = target.copy().put("protocol", if (running && catalog.selected == id) "activeProxy" else "proxy").put("timeout", 8).put("transfer", true)
        TransferCheck.idleMs?.let { args.put("transferIdleMs", it) }
        probe(catalog, id, args).getString("verdict")
    }
    /** The running core's transfer check as [transfer] runs it, for the repository actor to start. What it needs from the
     *  engine is read here; the check it returns calls only the core, so it runs beside the actor, which may restart or
     *  stop the core meanwhile. */
    fun runningTransfer(): () -> String {
        val proxy = fetchProxy?.takeIf { running } ?: throw AppFailure("not_connected")
        val requests = transferTargets().map { target ->
            throughRunningCore(obj("timeout" to 8, "url" to target.getString("url"), "method" to "GET", "transfer" to true)
                .apply { TransferCheck.idleMs?.let { put("transferIdleMs", it) } }, proxy)
        }
        return {
            TransferCheck.over(requests) { request ->
                val reply = Native.cancellable("ping", request)
                if (reply.getLong("delay") < 0) throw AppFailure("ping_failed")
                reply.optString("verdict").takeIf { it.isNotEmpty() } ?: throw AppFailure("ping_failed")
            }
        }
    }
    private fun transferTargets() = TransferCheck.targets.let { all -> (0 until all.length()).map(all::getJSONObject) }
    /** [request] through the running core's listener at [proxy]. */
    private fun throughRunningCore(request: JSONObject, proxy: String) = request.put("proxy", proxy)
        .put("configJSON", obj("inbounds" to JSONArray(), "outbounds" to JSONArray(listOf(obj("protocol" to "freedom")))).toString())
}

/** DNS queries a start sent for its server's names ([Engine.lookUp]). Waiting for them needs no lock, so a start that waits
 *  for the network looks its names up outside the repository's, which a name without an answer would hold for 5 s. */
class Lookups(private val queries: Map<String, Future<List<InetAddress>>>) {
    /** Each name's addresses, or the failure [Engine.lookupFailed] reads: no answer at all, or none within [timeoutMs] of this
     *  call for all of them together, after which the query is cancelled. */
    fun await(timeoutMs: Long = 5000): Map<String, Result<List<InetAddress>>> {
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        return queries.mapValues { (_, query) ->
            try { runCatching { query.get(maxOf(0L, deadline - System.nanoTime()), TimeUnit.NANOSECONDS) } } finally { query.cancel(true) }
        }
    }
}
