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
import java.util.concurrent.ExecutorService
import java.util.concurrent.Future
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.io.File

/** Called only by the repository actor. Native asset readers and the core share one owner. */
class Engine(private val app: ElarniApplication, private val assets: RoutingAssets) {
    /** The cause of a check refused because no check names a server's XDNS outbound ([probeable], [uncheckable]): the server
     *  cannot be checked, which says nothing of whether it works. */
    class XdnsCheckRefused : Exception("xdns_check_refused")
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
        /** Picks the physical network: [active] when the default network is physical; else Android's
         *  best-matching non-VPN internet network ([best]) while it is still present and physical; else [fallback]
         *  (ranked with [preferredPhysical]), which covers API 30, pre-callback startup, and the LOST-before-AVAILABLE
         *  handover gap before returning null when no physical network remains. */
        fun <T> choosePhysical(active: T?, best: T?, fallback: () -> T?): T? =
            active ?: best ?: fallback()
        /** The family preference the settings give a start: the profile's override, else the app's. */
        fun preference(settings: JSONObject) = settings.string("profilePreferredIP").takeUnless { it == "inherit" } ?: settings.getString("preferredIP")
        /** Of a server's [values], those its family [preference] and its outbound's domain [strategy] allow, in the order a
         *  start takes them; the first is the one it uses. */
        fun select(values: List<InetAddress>, preference: String, strategy: String): List<InetAddress> {
            val v4 = values.filterIsInstance<Inet4Address>(); val v6 = values.filterIsInstance<Inet6Address>()
            return when (preference) {
                "ipv4" -> v4; "ipv6" -> v6
                else -> when (strategy.lowercase()) {
                    "forceipv4" -> v4; "forceipv6" -> v6
                    "useipv4" -> v4.ifEmpty { values }; "useipv6" -> v6.ifEmpty { values }
                    "useipv4v6", "forceipv4v6" -> v4 + v6
                    "useipv6v4", "forceipv6v4" -> v6 + v4
                    else -> values
                }
            }
        }
        /** The value at JSON pointer [path] of [root], or null. */
        private fun pointer(root: JSONObject, path: String): Any? = path.split('/').drop(1).fold<String, Any?>(root) { node, key ->
            when (node) { is JSONObject -> node.opt(key); is JSONArray -> key.toIntOrNull()?.let(node::opt); else -> null }
        }
        /** The outbound of [prepared] an endpoint at [path] ("/outbounds/<index>/…") belongs to: preparation keeps each in its place. */
        private fun preparedOutbound(prepared: JSONObject, path: String): JSONObject? {
            val parts = path.split('/')
            val index = if (parts.size > 2 && parts[0].isEmpty() && parts[1] == "outbounds") parts[2].toIntOrNull() else null
            return index?.let { prepared.optJSONArray("outbounds")?.optJSONObject(it) }
        }
        /** Whether a server or proxy that only per-app routing uses ("ownerKind") lost its address: one of its [unavailable]
         *  endpoints closes it only if preparation left it no alternative. */
        fun perAppClosed(endpoints: List<JSONObject>, prepared: JSONObject, unavailable: Collection<String>): Boolean = endpoints.any {
            val path = it.getString("addressPath")
            it.string("ownerKind") == "perApp" && path in unavailable && preparedOutbound(prepared, path)?.opt("protocol") == "blackhole"
        }
        /** The outbounds a start lost for good ([Automation.corePlan]'s excluded): a blocked or fixed endpoint
         *  without an address, or one in [failedMappings], cannot recover through another DNS lookup. An XDNS resolver is one of
         *  its outbound's alternatives ([leftOut]): that outbound is lost only where [prepared] closed it, with none left. */
        fun excludedOutbounds(prepared: JSONObject, entries: List<Pair<JSONObject, EndpointTable.Entry>>,
            failedMappings: Set<String>): Set<String> = entries.mapNotNull { (endpoint, entry) ->
            val lost = entry.selected == null && (entry.fixed || entry.path in failedMappings) &&
                (!xdnsResolver(endpoint) || preparedOutbound(prepared, entry.path)?.opt("protocol") == "blackhole")
            if (lost) entry.tag else null
        }.toSet()
        /** The role profileEndpoints gives an XDNS resolver (`native/elarni-domain/src/profile.rs`): an IP literal the provider
         *  wrote, one of its outbound's alternatives. That outbound's own server address is logical and no endpoint. */
        const val XDNS_RESOLVER = "xdnsResolver"
        fun xdnsResolver(endpoint: JSONObject) = endpoint.string("role") == XDNS_RESOLVER
        private fun xdnsRefusal() = AppFailure("unsupported_ping_method", XdnsCheckRefused())
        /** Whether [error] refused a check of a server no check can name ([XdnsCheckRefused]). */
        fun uncheckable(error: Throwable) = (error as? AppFailure)?.cause is XdnsCheckRefused
        /** A server's physical [endpoints] for a probe, which refuses ("unsupported_ping_method") an XDNS server's before anything
         *  is sent: a direct test reaches a resolver, not the server, and a probe core's routing, as the running core's, may be
         *  answered by Direct or another outbound. No check here names the XDNS outbound, so the server stays unchecked. */
        fun probeable(endpoints: List<JSONObject>): List<JSONObject> =
            if (endpoints.any(::xdnsResolver)) throw xdnsRefusal() else endpoints
        /** Whether a start on the network whose [link] it knows leaves [endpoint] at [address] out: an XDNS resolver whose family
         *  has no route there, as an IPv4 literal on IPv6-only mobile data without 464XLAT, which a NAT64 prefix alone does not
         *  carry ([NetworkMove.translates]). It is one of its outbound's alternatives, which keeps the others and closes only
         *  with none left; no lookup or NAT64 prefix makes up another address. Any other endpoint, or any with no link known,
         *  keeps its address. */
        fun leftOut(endpoint: JSONObject, address: InetAddress, link: NetworkMove.Link?) = xdnsResolver(endpoint) && link != null && !link.routes(address)
        /** The configuration revision of server [id] a check by [method] measures. One of the server the running core uses
         *  ([inUse]: the selected one, or a provider group's active member, [coreServer]) through that core ("proxy" or
         *  "activeProxy"), whose start [carried] these revisions (null while none runs), measures the one it started with: a
         *  refresh changes a backup the core carries without a restart ([Repository.apply]), and the selection follows the core
         *  to it ([Repository.followCore]). Such a success never stands for the configuration the refresh brought. Any other
         *  check compiles the [catalog]'s; null for a server it lacks. */
        fun checkedRevision(catalog: Catalog, id: String, method: String, carried: Map<String, String>?, inUse: String = catalog.selected): String? =
            carried?.get(id)?.takeIf { inUse == id && method in setOf("proxy", "activeProxy") }
                ?: catalog.nodeOrNull(id)?.string("configurationRevision", id)
        /** The servers a tunnel with these [endpoints] carries over XDNS: the server of each resolver's outbound, a backup's by
         *  its outbound tag in [owners], else [selected]. */
        fun xdnsServers(endpoints: List<JSONObject>, owners: Map<String, String>, selected: String): Set<String> =
            endpoints.filter(::xdnsResolver).mapTo(LinkedHashSet()) { owners[it.string("outboundTag")] ?: selected }
        /** The compiler can omit a backup and preparation can close one without a route. */
        fun carriedRevisions(catalog: Catalog, core: CorePlan?): Map<String, String> =
            (core?.nodes?.values ?: listOf(catalog.selected)).associateWith { id ->
                catalog.nodeOrNull(id)?.string("configurationRevision", id) ?: id
            }
        fun matchesRevision(catalog: Catalog, id: String, revisions: Map<String, String>): Boolean {
            val node = catalog.nodeOrNull(id) ?: return false
            return revisions[id] == node.string("configurationRevision", id)
        }
        /** Whether a check through a running core says nothing of server [id] of [catalog]. The core's start carried [revisions]
         *  (each server's configuration revision, by id) and [carried] over XDNS ([xdnsServers]). [id] is none it started with at
         *  the revision the catalog holds now (a refresh that kept the core running selected a replacement or changed [id]), the
         *  core carries [id] over XDNS, or [id]'s own profile is a DNS tunnel ([tunnels]). */
        fun uncheckable(carried: Set<String>, revisions: Map<String, String>, id: String, catalog: Catalog, tunnels: DnsTunnels): Boolean {
            val node = catalog.nodeOrNull(id) ?: return true
            return id in carried || !matchesRevision(catalog, id, revisions) || tunnels.of(node)
        }
        /** Strict native member+switch verification applies only when a native selector carries XDNS or a revised member. */
        fun requiresNativeIdentity(running: Boolean, coreNodes: Map<String, String>?, xdnsServers: Set<String>,
            coreRevisions: Map<String, String>, catalog: Catalog): Boolean =
            running && coreNodes != null && (xdnsServers.isNotEmpty() || coreRevisions.keys.any { !matchesRevision(catalog, it, coreRevisions) })
        fun nativeMatches(id: String, state: CoreState?): Boolean = state != null && state.active == id && state.switches != null
        fun nativeStayed(id: String, before: CoreState?, after: CoreState?): Boolean =
            nativeMatches(id, before) && nativeMatches(id, after) && after!!.switches == before!!.switches
        internal fun <T> runAttributedListenerProbe(id: String, strict: Boolean, hasBefore: Boolean = false, before: CoreState? = null,
            readNative: () -> CoreState?, run: () -> T): T {
            if (!strict) return run()
            val start = if (hasBefore) before else readNative()
            if (!nativeMatches(id, start)) throw xdnsRefusal()
            val outcome = try { Result.success(run()) } catch (error: Exception) {
                if ((error as? AppFailure)?.code in setOf("cancelled", "probe_cancelled", "deadline")) throw error
                Result.failure(error)
            }
            if (!nativeStayed(id, start, readNative())) throw xdnsRefusal()
            return outcome.getOrThrow()
        }
        internal fun attributedRunningTransfer(id: String, strict: Boolean, hasBefore: Boolean = false, before: CoreState? = null,
            readNative: () -> CoreState?, measure: () -> String): () -> String {
            if (!strict) return measure
            val start = if (hasBefore) before else readNative()
            if (!nativeMatches(id, start)) throw xdnsRefusal()
            return { val verdict = measure(); if (nativeStayed(id, start, readNative())) verdict else TransferCheck.INCONCLUSIVE }
        }
        /** The address the [prepared] config holds at [endpoint]'s path, without a port; null for an XDNS resolver: its URL is the
         *  provider's literal, which a start never writes, and once an unavailable alternative left the runtime copy, its path
         *  can hold another resolver. */
        fun readBack(prepared: JSONObject, endpoint: JSONObject): String? = if (xdnsResolver(endpoint)) null else
            (pointer(prepared, endpoint.getString("addressPath")) as? String)?.let { if (endpoint.optBoolean("endpointString")) it.substringBeforeLast(':').removeSurrounding("[", "]") else it }
        /** The names a start of [endpoints] looks up in DNS: not one its host mapping blocks or gives addresses, nor an address. */
        fun lookupNames(endpoints: List<JSONObject>, mappings: Map<String, JSONObject>): List<String> {
            return endpoints.mapNotNull { endpoint ->
                val mapping = mappings[endpoint.getString("addressPath")] ?: JSONObject()
                val host = mapping.string("alias", endpoint.getString("host"))
                val hints = if (mapping.has("addresses")) mapping.strings("addresses") else endpoint.strings("addresses")
                host.takeIf { !mapping.optBoolean("blocked") && hints.isEmpty() && runCatching { Settings.numericAddress(host) }.isFailure }
            }.distinct()
        }
        private fun sessionCredentials(): JSONObject {
            val random = java.security.SecureRandom()
            fun token() = ByteArray(16).also(random::nextBytes).joinToString("") { "%02x".format(it) }
            return obj("username" to token(), "password" to token())
        }

        /** Opens a TCP probe socket bound to the physical network and protected via [protect] BEFORE connect.
         *  A denied protection call fails immediately with `socket_protection_denied` (zero unprotected dials/retries). */
        internal fun connectProtectedTcp(
            address: InetAddress,
            port: Int,
            timeoutMs: Int,
            bind: (Socket) -> Unit = {},
            protect: (Socket) -> Boolean,
            socketFactory: () -> Socket = ::Socket,
            connect: (Socket, InetSocketAddress, Int) -> Unit = { s, a, t -> s.connect(a, t) },
        ): Long {
            val start = System.nanoTime()
            socketFactory().use { socket ->
                bind(socket)
                if (!protect(socket)) throw AppFailure("socket_protection_denied")
                connect(socket, InetSocketAddress(address, port), timeoutMs)
            }
            return (System.nanoTime() - start) / 1_000_000
        }

        private val explicitIpStrategies = setOf(
            "forceipv4", "forceipv6", "useipv4", "useipv6",
            "forceipv4v6", "forceipv6v4", "useipv4v6", "useipv6v4",
        )

        /** The settings an [endpoint] of server [id]'s tunnel is reached by: those of the backup whose outbound it is of
         *  ([standby]). The address family of a policy's server stands in its config; an app's server takes the app's setting
         *  unless its own config names one. */
        internal fun endpointSettings(catalog: Catalog, id: String, endpoint: JSONObject, standby: Map<String, String>,
            settings: JSONObject = catalog.settings): JSONObject {
            fun preferring(preference: String) = settings.copy().put("profilePreferredIP", preference)
            return when (endpoint.string("ownerKind")) {
                "policyFixed", "policyGroup" -> preferring("automatic")
                "perApp" -> if (endpoint.string("domainStrategy").lowercase() in explicitIpStrategies) preferring("automatic") else settings
                // A copy: a snapshot's settings are read once for all its readers.
                else -> catalog.node(standby[endpoint.string("outboundTag")] ?: id).string("ipPreference").let { if (it.isEmpty()) settings else preferring(it) }
            }
        }

        internal fun replacementValidityCheck(
            valid: () -> Unit,
            networkCurrent: () -> Boolean,
        ): () -> Unit = {
            valid()
            if (!networkCurrent()) throw AppFailure(PathDecision.MOVED)
        }

        /** Excludes provider-reserve `missing` outbounds (handled in-place by `RestoreFailover`) from F3
         *  `EndpointRecoveryBackoff` targets and active member keys, while preserving every policy-owned target. */
        internal fun filterProviderManagedRecovery(
            failedTargets: List<EndpointRecoveryBackoff.Target>,
            optionalEndpointMembers: List<Pair<String, String>>,
            missingTags: Set<String>,
        ): Pair<List<EndpointRecoveryBackoff.Target>, Set<String>> {
            if (missingTags.isEmpty()) {
                return failedTargets to optionalEndpointMembers.mapTo(LinkedHashSet()) { it.second }
            }
            val retryableFailedTargets = failedTargets.filterNot { it.ownerTag in missingTags }
            val activeMemberKeys = optionalEndpointMembers
                .filterNot { it.first in missingTags }
                .mapTo(LinkedHashSet()) { it.second }
            return retryableFailedTargets to activeMemberKeys
        }

        /** Builds the `prepareConfig` domain request; policy-active starts keep `allowRecoveryFallback = false`
         *  to match v1 fail-closed startup (valid reserve groups continue to use `preserveFailoverMembers = true`). */
        internal fun buildPrepareConfigRequest(
            compiled: Catalog.CompiledTunnel,
            resolved: JSONObject,
            unavailable: List<String>,
            pin: Boolean,
            pinHosts: JSONArray,
            reserveFailover: JSONObject?,
        ): JSONObject {
            val manifest = compiled.policyManifest
            return if (manifest != null) {
                obj(
                    "configUtf8" to compiled.configUtf8,
                    "policyManifest" to manifest,
                    "resolved" to resolved,
                    "unavailable" to JSONArray(unavailable),
                    "pin" to pin,
                    "pinHosts" to pinHosts,
                    "allowRecoveryFallback" to false,
                ).apply {
                    compiled.failover?.let { put("failover", it) }
                    if (reserveFailover != null) put("preserveFailoverMembers", true)
                }
            } else {
                obj(
                    "config" to compiled.config,
                    "resolved" to resolved,
                    "unavailable" to JSONArray(unavailable),
                    "pin" to pin,
                    "pinHosts" to pinHosts,
                ).apply {
                    // A provider group's balancer stays while its first server's name has no address: the core starts on another member.
                    reserveFailover?.let { put("failover", it) }
                }
            }
        }

        internal data class LiveReloadState(
            val endpoints: EndpointTable,
            val coreNodes: Map<String, String>?,
            val coreStart: CoreStart?,
            val perAppTargetUnresolved: Boolean,
            val activePrimaryOutboundTag: String?,
        )

        /** Computes post-live-reload engine state: refreshes `coreStart` to the new outbound indices and keeps
         *  `coreNodes` reference identity whenever its contents are unchanged so `Repository` does not spuriously forget checks. */
        internal fun applyLiveReloadState(
            currentNodes: Map<String, String>?,
            currentStart: CoreStart?,
            config: JSONObject,
            core: CorePlan?,
            endpoints: EndpointTable,
            perAppTargetUnresolved: Boolean,
        ): LiveReloadState {
            val nextNodes = if (core?.nodes != currentNodes) core?.nodes else currentNodes
            val nextStart = currentStart?.let { CoreStart(config, it.selected, it.backups, it.revisions) }
            val primaryTag = config.objects("outbounds").firstOrNull()?.string("tag")?.takeIf(String::isNotEmpty)
            return LiveReloadState(endpoints, nextNodes, nextStart, perAppTargetUnresolved, primaryTag)
        }

        /** Updates running endpoint entries and `CoreStart` config after `restoreFailover` accepts [outbounds]. */
        internal fun applyRestoredOutbounds(
            start: CoreStart,
            nextEndpoints: EndpointTable,
            runningEndpoints: EndpointTable?,
            outbounds: List<JSONObject>,
        ): CoreStart {
            val byTag = outbounds.associateBy { it.string("tag") }
            // What the core took now for those endpoints, which a network move judges as a start's.
            runningEndpoints?.restored(nextEndpoints.entries.filter { it.tag in byTag })
            val config = JSONObject(start.config.toString())
            config.put("outbounds", JSONArray(config.objects("outbounds").map { byTag[it.string("tag")] ?: it }))
            return CoreStart(config, start.selected, start.backups, start.revisions)
        }
    }

    /** Policy runtime bridge allowing deterministic JVM tests alongside production `Native`/`LibXray` calls. */
    internal interface PolicyRuntimeBridge {
        fun policyCapabilities(): JSONObject
        fun runXrayFromJson(payload: JSONObject)
        fun stopXray()
        fun xrayRunning(): Boolean
        fun reloadRouting(configUtf8: String)
        fun reloadRoutingWithPolicy(configUtf8: String, manifest: JSONObject, session: String, expectedRevision: Long): JSONObject
        fun readPolicyGroups(): JSONObject
        fun selectPolicyMember(request: JSONObject): JSONObject
        fun checkPolicyGroup(request: JSONObject): JSONObject
        fun readConnections(epoch: Long, after: Long): JSONObject
        fun readFailover(): JSONObject
        fun activeCoreSessionId(): String
        fun reserveProbeStart(request: JSONObject): JSONObject
        fun releaseProbeStart(request: JSONObject): JSONObject
    }

    internal object NativePolicyRuntimeBridge : PolicyRuntimeBridge {
        override fun policyCapabilities(): JSONObject = Native.policyCapabilities()
        override fun runXrayFromJson(payload: JSONObject) { Native.call("runXrayFromJson", payload) }
        override fun stopXray() { Native.call("stopXray") }
        override fun xrayRunning(): Boolean = Native.call("getXrayState").optBoolean("running")
        override fun reloadRouting(configUtf8: String) = Native.reloadRouting(configUtf8)
        override fun reloadRoutingWithPolicy(configUtf8: String, manifest: JSONObject, session: String, expectedRevision: Long): JSONObject =
            Native.reloadRoutingWithPolicy(configUtf8, manifest, session, expectedRevision)
        override fun readPolicyGroups(): JSONObject = Native.readPolicyGroups()
        override fun selectPolicyMember(request: JSONObject): JSONObject = Native.selectPolicyMember(request)
        override fun checkPolicyGroup(request: JSONObject): JSONObject = Native.checkPolicyGroup(request)
        override fun readConnections(epoch: Long, after: Long): JSONObject =
            Native.call("readConnections", obj("epoch" to epoch, "after" to after))
        override fun readFailover(): JSONObject = Native.call("readFailover")
        override fun activeCoreSessionId(): String = Native.activeCoreSessionId()
        override fun reserveProbeStart(request: JSONObject): JSONObject = Native.reserveProbeStart(request)
        override fun releaseProbeStart(request: JSONObject): JSONObject = Native.releaseProbeStart(request)
    }

    internal enum class RecoveryOutcome { STALE, STILL_FAILED, RECOVERED }

    /**
     * Owns live policy session state, capability intersection, revision slot-map history (for immutable dispatch-time
     * `readConnections`), atomic `ReloadRouting`, probe permits, and F3 background endpoint recovery under [runtimeLock].
     */
    internal class PolicySessionController(
        private val bridge: PolicyRuntimeBridge = NativePolicyRuntimeBridge,
        private val runtimeLock: Any = Native.runtimeLock,
        val endpointRecovery: EndpointRecoveryBackoff = EndpointRecoveryBackoff(),
        private val releaseCheckpoint: PolicyRouting.PolicyReleaseCheckpoint? = null,
    ) {
        private val effectiveCheckpoint: PolicyRouting.PolicyReleaseCheckpoint
            get() = releaseCheckpoint ?: PolicyRouting.RELEASE_CHECKPOINT
        companion object {
            const val MAX_REVISION_HISTORY = 64
        }

        val probeCoordinator = ProbePermitCoordinator(
            sessionProvider = { bridge.activeCoreSessionId() },
            reserveCall = bridge::reserveProbeStart,
            releaseCall = bridge::releaseProbeStart,
        )

        @Volatile var activeSessionId: String = ""
            private set
        @Volatile var activeRevision: Long = 0L
            private set
        @Volatile var policyManaged: Boolean = false
            private set
        @Volatile var latestSnapshot: JSONObject? = null
            private set

        private var activeManifest: JSONObject? = null
        private val revisionSlotMaps = object : LinkedHashMap<Long, PolicyRouting.PolicySlotMap>(16, 0.75f, false) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Long, PolicyRouting.PolicySlotMap>) = size > MAX_REVISION_HISTORY
        }
        private val liveManualSelections = LinkedHashMap<String, String>()

        /** Fail-closed capability intersection check on startup and reload (Plan §§3.6, 5.1). */
        fun verifyCapabilities(requireReload: Boolean = false, requireSelection: Boolean = true): PolicyRouting.PolicyCapabilities {
            val raw = try { bridge.policyCapabilities() }
            catch (_: Exception) { throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED) }
            val cp = effectiveCheckpoint
            val caps = PolicyRouting.intersectCapabilities(raw, checkpoint = cp)
            val maxClashCap = cp.groupImportCapability
            if (!caps.supportsActivation(requireReload, requireSelection) || caps.clashGroupImport > maxClashCap) {
                throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
            }
            return caps
        }

        /** Builds the closed `runXrayFromJson` payload for either policy-active or legacy startups. */
        fun buildStartPayload(
            configUtf8: String,
            policyManifest: JSONObject?,
            failoverSpec: JSONObject?,
            probeTargets: List<JSONObject>,
            transferTargets: List<JSONObject>,
        ): JSONObject {
            val payload = obj("configJSON" to configUtf8)
            failoverSpec?.let { payload.put("failover", it) }
            if (policyManifest != null) {
                payload.put("policyManifest", policyManifest)
                val groups = policyManifest.objects("groups")
                val hasFallback = groups.any { it.string("strategy") == "fallback" }
                val hasLatency = groups.any { it.string("strategy") == "url-test" }
                if (hasFallback || hasLatency) {
                    val spec = buildPolicyProbeSpec(probeTargets, transferTargets)
                    if (hasFallback) payload.put("policyFallback", spec.copy())
                    if (hasLatency) payload.put("policyLatency", spec.copy())
                }
            }
            return payload
        }

        private fun buildPolicyProbeSpec(targets: List<JSONObject>, transfers: List<JSONObject>): JSONObject {
            val cleanTargets = (targets.ifEmpty { Automation.defaultTargets.objects() })
                .take(8).mapNotNull { it.string("url").takeIf(String::isNotEmpty)?.let { u -> obj("url" to u) } }
            val cleanTransfers = transfers.take(8)
                .mapNotNull { it.string("url").takeIf(String::isNotEmpty)?.let { u -> obj("url" to u) } }
            return obj("targets" to JSONArray(cleanTargets)).apply {
                if (cleanTransfers.isNotEmpty()) put("transfers", JSONArray(cleanTransfers))
            }
        }

        /**
         * Outer startup preflight capability verification called by `Engine.start` BEFORE tearing down
         * any running tunnel or establishing a new TUN interface. Requires `selection` only when the
         * compiled policy manifest actually contains groups so `FIXED` builds (`selection == 0`) start cleanly.
         */
        fun verifyStartPreflight(policyManifest: JSONObject?) = synchronized(runtimeLock) {
            if (policyManifest != null) {
                verifyCapabilities(requireReload = false, requireSelection = policyManifest.objects("groups").isNotEmpty())
            }
        }

        /** Starts core with fail-closed capability verification, post-preparation budget check, and pre-listener manifest installation. */
        fun startCore(
            configUtf8: String,
            policyManifest: JSONObject?,
            slotMap: PolicyRouting.PolicySlotMap?,
            failoverSpec: JSONObject?,
            probeTargets: List<JSONObject>,
            transferTargets: List<JSONObject>,
            failedTargets: List<EndpointRecoveryBackoff.Target>,
            networkGeneration: Long,
            now: Double,
            online: Boolean,
            doze: Boolean,
        ): JSONObject? = synchronized(runtimeLock) {
            if (policyManifest != null) {
                PolicyRouting.enforceFinalAndroidBudget(configUtf8)
                verifyCapabilities(requireReload = false, requireSelection = policyManifest.objects("groups").isNotEmpty())
            }
            val payload = buildStartPayload(configUtf8, policyManifest, failoverSpec, probeTargets, transferTargets)
            bridge.runXrayFromJson(payload)
            if (!bridge.xrayRunning()) throw AppFailure("connection_failed")
            if (policyManifest == null) {
                clearLocked()
                activeSessionId = runCatching { bridge.activeCoreSessionId() }.getOrDefault("")
                if (failedTargets.isNotEmpty() && activeSessionId.isNotEmpty()) {
                    endpointRecovery.arm(activeSessionId, networkGeneration, failedTargets, now, online, doze)
                }
                return@synchronized null
            }
            val rawSnap = bridge.readPolicyGroups()
            val session = rawSnap.string("session").ifEmpty { throw AppFailure(PolicyRouting.ERR_SESSION_CHANGED) }
            val rev = rawSnap.optLong("revision", policyManifest.optLong("revision", 0L))
            clearLocked()
            policyManaged = true
            activeSessionId = session
            activeRevision = rev
            activeManifest = policyManifest.copy()
            slotMap?.let { revisionSlotMaps[rev] = it.copy(revision = rev) }
            val status = takeStatusLocked(rawSnap)
            endpointRecovery.arm(session, networkGeneration, failedTargets, now, online, doze)
            status
        }

        /**
         * Atomically reloads routing rules, outbounds, and matching manifest under [runtimeLock].
         * Legacy non-policy sessions remain valid with config-only `ReloadRouting`; policy sessions
         * require a matching manifest + capabilities and roll back with zero state mutation on failure.
         */
        fun reloadRouting(
            configUtf8: String,
            policyManifest: JSONObject?,
            slotMap: PolicyRouting.PolicySlotMap?,
            failedTargets: List<EndpointRecoveryBackoff.Target>,
            activeMemberKeys: Set<String>,
            now: Double,
            online: Boolean,
        ): JSONObject? = synchronized(runtimeLock) {
            if (!policyManaged) {
                if (policyManifest != null) throw AppFailure("restart_needed")
                bridge.reloadRouting(configUtf8)
                return@synchronized null
            }
            if (policyManifest == null) throw AppFailure("restart_needed")
            PolicyRouting.enforceFinalAndroidBudget(configUtf8)
            verifyCapabilities(requireReload = true, requireSelection = policyManifest.objects("groups").isNotEmpty())
            val session = activeSessionId.ifEmpty { throw AppFailure(PolicyRouting.ERR_SESSION_CHANGED) }
            val expectedRev = activeRevision
            val rawSnap = bridge.reloadRoutingWithPolicy(configUtf8, policyManifest, session, expectedRev)
            val nextRev = rawSnap.optLong("revision", policyManifest.optLong("revision", expectedRev))
            activeRevision = nextRev
            activeManifest = policyManifest.copy()
            slotMap?.let { revisionSlotMaps[nextRev] = it.copy(revision = nextRev) }
            val status = takeStatusLocked(rawSnap)
            endpointRecovery.updateMembership(session, activeMemberKeys, failedTargets, now, online)
            status
        }

        fun readPolicyGroups(): JSONObject = synchronized(runtimeLock) {
            if (!policyManaged) throw AppFailure(PolicyRouting.ERR_SESSION_CHANGED)
            takeStatusLocked(bridge.readPolicyGroups())
        }

        /**
         * Live manual policy group member selection without recreating VPN TUN interface or restarting Xray.
         * The core compares the caller's session, revision and generation and answers a repeated [requestId].
         */
        fun selectPolicyMember(
            groupId: String,
            memberId: String,
            requestId: String,
            expectedSession: String,
            expectedRevision: Long,
            expectedGroupGeneration: Long,
        ): JSONObject = synchronized(runtimeLock) {
            val (slots, request) = groupRequestLocked(groupId, expectedSession, expectedRevision, expectedGroupGeneration)
            val memberSlot = slots.memberSlot(request.getInt("group"), memberId)
            if (memberSlot < 0) throw AppFailure(PolicyRouting.ERR_REFERENCE_MISSING)
            takeStatusLocked(bridge.selectPolicyMember(request.put("requestId", requestId).put("member", memberSlot)))
        }

        /** Triggers a coalesced live probe check for an installed fallback or url-test group (no caller URL). */
        fun checkPolicyGroup(
            groupId: String,
            expectedSession: String,
            expectedRevision: Long,
            expectedGroupGeneration: Long,
        ): JSONObject = synchronized(runtimeLock) {
            val (_, request) = groupRequestLocked(groupId, expectedSession, expectedRevision, expectedGroupGeneration)
            takeStatusLocked(bridge.checkPolicyGroup(request))
        }

        /** The slots of [revision], and a command to its group [groupId] with the caller's own guards. */
        private fun groupRequestLocked(groupId: String, session: String, revision: Long, generation: Long): Pair<PolicyRouting.PolicySlotMap, JSONObject> {
            PolicyRouting.enforceCheckpointForGroupSelection(effectiveCheckpoint)
            if (!policyManaged) throw AppFailure(PolicyRouting.ERR_SESSION_CHANGED)
            val slots = revisionSlotMaps[revision] ?: throw AppFailure(PolicyRouting.ERR_REVISION_CONFLICT)
            val groupSlot = slots.groupSlot(groupId)
            if (groupSlot < 0) throw AppFailure(PolicyRouting.ERR_REFERENCE_MISSING)
            return slots to obj("session" to session, "revision" to revision, "expectedGroupGeneration" to generation, "group" to groupSlot)
        }

        /** Reads connections and resolves immutable dispatch-time policy slots from bounded revision history. */
        fun readConnections(epoch: Long = 0L, after: Long = 0L): JSONObject = synchronized(runtimeLock) {
            val raw = bridge.readConnections(epoch, after)
            val items = raw.optJSONArray("connections") ?: return@synchronized raw
            for (i in 0 until items.length()) {
                val conn = items.optJSONObject(i) ?: continue
                if (!conn.has("policyRevision") || !conn.has("policyGroupSlot")) continue
                val rev = conn.optLong("policyRevision", -1L)
                val gSlot = conn.optInt("policyGroupSlot", -1)
                val mSlot = conn.optInt("policyMemberSlot", -1)
                val slots = revisionSlotMaps[rev] ?: continue
                slots.groupIds.getOrNull(gSlot)?.let { conn.put("policyGroupId", it) }
                slots.memberId(gSlot, mSlot)?.let { conn.put("policyMemberId", it) }
                slots.serverFor(gSlot, mSlot)?.let { (sub, node) ->
                    conn.put("policyServer", obj("subscriptionId" to sub, "nodeId" to node))
                }
            }
            raw
        }

        /** Reads global Recovery failover state independently of policy group selections. */
        fun readFailover(): JSONObject = bridge.readFailover()

        /** Returns the installed `(groupSlot, memberSlot)` for [serverRef] when active, or null. */
        fun installedPolicyTargetFor(serverRef: Pair<String, String>): Pair<Int, Int>? = synchronized(runtimeLock) {
            val slots = revisionSlotMaps[activeRevision] ?: return@synchronized null
            val snap = latestSnapshot
            val groups = snap?.objects("groups").orEmpty()
            slots.groups.forEachIndexed { gSlot, group ->
                val mSlot = group.objects("members").indices.firstOrNull { slots.serverFor(gSlot, it) == serverRef }
                if (mSlot != null) {
                    val state = groups.getOrNull(gSlot)?.objects("members")?.getOrNull(mSlot)?.string("state")
                    if (state != "unavailable") return@synchronized gSlot to mSlot
                }
            }
            null
        }

        fun manualSelectionsSnapshot(): Map<String, String> = synchronized(runtimeLock) {
            LinkedHashMap(liveManualSelections)
        }

        /** Applies one completed F3 background recovery lookup wave under [runtimeLock]. */
        fun applyEndpointRecovery(
            attempt: EndpointRecoveryBackoff.Attempt,
            newlyResolvedByHost: Map<String, Result<List<InetAddress>>>,
            reprepare: (nextRevision: Long, liveSelections: Map<String, String>) -> RepreparedRecovery,
            onRestartNeeded: (RepreparedRecovery, Map<String, String>) -> Unit,
            now: Double,
            online: Boolean,
            networkCurrent: () -> Boolean = { true },
        ): RecoveryOutcome = synchronized(runtimeLock) {
            if (!endpointRecovery.isCurrent(attempt)) return@synchronized RecoveryOutcome.STALE
            if (!networkCurrent()) {
                endpointRecovery.abort(attempt)
                return@synchronized RecoveryOutcome.STALE
            }
            var settled = false
            try {
                val anyResolved = attempt.targets.any { target ->
                    newlyResolvedByHost[target.host]?.getOrNull()?.isNotEmpty() == true
                }
                if (!anyResolved) {
                    endpointRecovery.complete(attempt, attempt.targets, now, online)
                    settled = true
                    return@synchronized RecoveryOutcome.STILL_FAILED
                }
                val liveChoices = LinkedHashMap(liveManualSelections)
                val nextRev = maxOf(activeRevision + 1L, 1L)
                if (!endpointRecovery.isCurrent(attempt) || !networkCurrent()) {
                    endpointRecovery.abort(attempt)
                    settled = true
                    return@synchronized RecoveryOutcome.STALE
                }
                val reprepared = reprepare(nextRev, liveChoices)
                if (!endpointRecovery.isCurrent(attempt) || !networkCurrent()) {
                    endpointRecovery.abort(attempt)
                    settled = true
                    return@synchronized RecoveryOutcome.STALE
                }
                try {
                    if (policyManaged && reprepared.policyManifest != null) {
                        PolicyRouting.enforceFinalAndroidBudget(reprepared.configUtf8, reprepared.config)
                        verifyCapabilities(requireReload = true, requireSelection = reprepared.policyManifest.objects("groups").isNotEmpty())
                        if (!endpointRecovery.isCurrent(attempt) || !networkCurrent()) {
                            endpointRecovery.abort(attempt)
                            settled = true
                            return@synchronized RecoveryOutcome.STALE
                        }
                        val rawSnap = bridge.reloadRoutingWithPolicy(
                            reprepared.configUtf8, reprepared.policyManifest, activeSessionId, activeRevision,
                        )
                        val committedRev = rawSnap.optLong("revision", nextRev)
                        activeRevision = committedRev
                        activeManifest = reprepared.policyManifest.copy()
                        reprepared.slotMap?.let { revisionSlotMaps[committedRev] = it.copy(revision = committedRev) }
                        takeStatusLocked(rawSnap)
                    } else {
                        if (!endpointRecovery.isCurrent(attempt) || !networkCurrent()) {
                            endpointRecovery.abort(attempt)
                            settled = true
                            return@synchronized RecoveryOutcome.STALE
                        }
                        bridge.reloadRouting(reprepared.configUtf8)
                    }
                } catch (error: AppFailure) {
                    if (error.code != "restart_needed") throw error
                    if (!endpointRecovery.isCurrent(attempt) || !networkCurrent()) {
                        endpointRecovery.abort(attempt)
                        settled = true
                        return@synchronized RecoveryOutcome.STALE
                    }
                    onRestartNeeded(reprepared, liveChoices)
                    settled = true
                    return@synchronized RecoveryOutcome.RECOVERED
                }
                endpointRecovery.complete(attempt, reprepared.failedTargets, now, online)
                settled = true
                RecoveryOutcome.RECOVERED
            } catch (error: Throwable) {
                if (!settled && endpointRecovery.isCurrent(attempt)) {
                    val droppedOrCancelled = !networkCurrent() ||
                        error is java.util.concurrent.CancellationException ||
                        (error is AppFailure && (error.code == PathDecision.MOVED || error.code == "cancelled"))
                    if (droppedOrCancelled) endpointRecovery.abort(attempt)
                    else endpointRecovery.complete(attempt, attempt.targets, now, online)
                    settled = true
                }
                throw error
            } finally {
                if (!settled && endpointRecovery.isCurrent(attempt)) {
                    endpointRecovery.complete(attempt, attempt.targets, now, online)
                }
            }
        }

        fun onStopped() = synchronized(runtimeLock) { clearLocked() }

        private fun clearLocked() {
            policyManaged = false
            activeSessionId = ""
            activeRevision = 0L
            activeManifest = null
            latestSnapshot = null
            revisionSlotMaps.clear()
            liveManualSelections.clear()
            endpointRecovery.clear()
        }

        /**
         * Keeps and returns the core's status [raw] with the names of its groups. A status that does not fit them is kept as
         * unknown, with the code: the core runs on, and its manual selections stay as they were last known.
         */
        private fun takeStatusLocked(raw: JSONObject): JSONObject {
            val status = try {
                val slots = revisionSlotMaps[raw.optLong("revision", -1L)] ?: throw AppFailure(PolicyRouting.ERR_REVISION_CONFLICT)
                Native.domain("policyLiveStatus", obj(
                    "policyVersion" to PolicyRouting.ROUTING_POLICY_VERSION, "status" to raw, "groups" to JSONArray(slots.groups),
                )).also(::syncManualSelectionsLocked)
            } catch (error: AppFailure) {
                obj("session" to raw.opt("session"), "revision" to raw.opt("revision"), "policySequence" to raw.opt("policySequence"),
                    "unknown" to true, "error" to error.code)
            }
            latestSnapshot = status
            return status
        }

        private fun syncManualSelectionsLocked(snapshot: JSONObject) {
            liveManualSelections.clear()
            snapshot.objects("groups").forEach { g ->
                if (g.string("strategy") == "select") {
                    val gid = g.string("groupId")
                    val mid = g.string("activeMemberId")
                    if (gid.isNotEmpty() && mid.isNotEmpty()) liveManualSelections[gid] = mid
                }
            }
        }
    }

    internal data class RepreparedRecovery(
        val config: JSONObject,
        val configUtf8: String,
        val policyManifest: JSONObject?,
        val slotMap: PolicyRouting.PolicySlotMap?,
        val core: CorePlan?,
        val endpoints: EndpointTable,
        val failedTargets: List<EndpointRecoveryBackoff.Target>,
        val perAppTargetUnresolved: Boolean = false,
        val privateDns: String = "",
        val serverUnused: Boolean = false,
    )
    internal val policy = PolicySessionController()
    val isPolicySession: Boolean get() = policy.policyManaged
    val policyGroupsSnapshot: JSONObject? get() = policy.latestSnapshot
    private var activePrimaryOutboundTag: String? = null
    private data class RecoveryContext(
        val catalog: Catalog,
        val selectedId: String,
        val auth: JSONObject?,
        val backups: List<String>,
        val assetDirectory: String,
    )
    private var recoveryContext: RecoveryContext? = null

    @Volatile var service: ElarniVpnService? = null
        private set
    var running = false
        private set
    /** The physical network the running core uses: the one it started on, until that one left and the core went on over the
     *  next ([follow]). Read by the network callbacks too. */
    @Volatile var network: Network? = null
        private set
    /** The servers the running core moves between by itself, by outbound in its order ([CorePlan.nodes]); null
     *  for a core that has only its own. */
    @Volatile var coreNodes: Map<String, String>? = null
        private set
    /** What the running core was started with, for a provider group's missing servers to be restored into ([restore]): its
     *  config, its selected server and backups, and the revision of each server's config. Null while none runs. */
    @Volatile var providerSelector = false
        private set
    @Volatile private var coreStart: CoreStart? = null
    /** The server a provider group's core uses when it is not the selected one ([Repository] reads the core); null otherwise. */
    @Volatile var activeNode: String? = null
    /** The server the running core uses: a provider group's active member ([activeNode]), else the selected one. */
    fun coreServer(catalog: Catalog) = activeNode ?: catalog.selected
    /** Whether a check of [id] goes through the running core: it is the server that core uses. */
    fun usesRunningCore(catalog: Catalog, id: String) = running && coreServer(catalog) == id
    internal class CoreStart(val config: JSONObject, val selected: String, val backups: List<String>, val revisions: Map<String, String>)
    /** What the running core's start applied for its server endpoints; a restart replaces it, so it also tells one running
     *  core from the next. Null while none runs. */
    @Volatile var endpoints: EndpointTable? = null
        private set
    /** Whether a per-app target server's hostname failed resolution when the running core started. */
    @Volatile var perAppTargetUnresolved = false
        private set
    /** The servers the running core's start carries over XDNS ([xdnsServers]); empty while none runs. */
    @Volatile private var xdnsServers: Set<String> = emptySet()
    /** Which servers' own profiles are DNS tunnels, read once per configuration revision. */
    val dnsTunnels = DnsTunnels { config -> Native.domain("profileEndpoints", obj("config" to config)).objects("endpoints") }
    /** Whether no check through the running core says anything of server [id] of [catalog] ([Companion.uncheckable]). Such a
     *  check does not name the outbound it takes, so Direct or another outbound may answer it: [id]'s health stays unchecked. */
    fun uncheckable(catalog: Catalog, id: String) = running && uncheckable(xdnsServers, coreRevisions, id, catalog, dnsTunnels)
    fun requiresNativeIdentity(catalog: Catalog) = requiresNativeIdentity(running, coreNodes, xdnsServers, coreRevisions, catalog)
    fun readNativeState(nodes: Map<String, String>? = coreNodes): CoreState? =
        nodes?.let { runCatching { Automation.coreState(Native.call("readFailover"), it) }.getOrNull() }
    /** The configuration revision of each server the running core's start carried, by id; empty while none runs. */
    @Volatile private var coreRevisions: Map<String, String> = emptyMap()
    /** [coreRevisions] while a core runs, else null. */
    val carriedRevisions get() = coreRevisions.takeIf { running }
    /** [Engine.checkedRevision] for the running core. */
    fun checkedRevision(catalog: Catalog, id: String, method: String) = checkedRevision(catalog, id, method, carriedRevisions, coreServer(catalog))
    /** The network the core started on left, and the running core goes on over [next] without a restart. */
    fun follow(next: Network) { if (running) network = next }
    /** What [network]'s link offers for [NetworkMove]: its addresses and unicast routes, and whether 464XLAT carries IPv4 over
     *  it ([NetworkMove.translates]), read now; null once it is gone. */
    fun link(network: Network): NetworkMove.Link? {
        val properties = connectivity.getLinkProperties(network) ?: return null
        return NetworkMove.Link(properties.linkAddresses.map { it.address },
            properties.routes.filter { it.type == android.net.RouteInfo.RTN_UNICAST }.map { NetworkMove.Route(it.destination.address, it.destination.prefixLength) },
            NetworkMove.translates(properties.nat64Prefix != null, NetworkMove.clat(properties.interfaceName)))
    }
    private var activeAssets = ""
    /** The listed apps' UIDs the running tunnel and per-app rules took, or null when per-app routing does not apply. */
    private var listedUids: Map<String, Int?>? = null
    private fun uid(name: String) = runCatching { app.packageManager.getApplicationInfo(name, 0).uid }.getOrNull()
    fun noListedAppInstalled(settings: JSONObject) = Catalog.noListedAppInstalled(settings, app.packageName, ::uid)
    /** Whether a listed app was installed, removed or reinstalled since the running tunnel started. */
    fun listedAppsChanged() = running && listedUids?.let { it != it.keys.associateWith(::uid) } == true
    /** The Private DNS provider the running tunnel's per-app rules let Android's resolver reach ([privateDnsRoute]). */
    private var routedPrivateDns = ""
    /** The running tunnel sends every app's traffic Direct, and not by the user's choice ([Catalog.CompiledTunnel.serverUnused]). */
    @Volatile var serverUnused = false; private set
    /** Whether another provider was set in Android, or none any more, since the running tunnel started. */
    fun privateDnsRouteChanged(settings: JSONObject) = running && privateDnsRoute(settings) { defaultLink(app) }?.let { it != routedPrivateDns } == true
    private val dnsPools = DnsPools()
    private val connectivity get() = app.getSystemService(ConnectivityManager::class.java)
    @Volatile private var bestPhysical: Network? = null
    /** Records Android's best-matching non-VPN internet network (API 31+ registerBestMatchingNetworkCallback). */
    fun updateBestPhysical(network: Network) { bestPhysical = network }
    /** Clears Android's best-matching non-VPN internet network when it leaves. */
    fun clearBestPhysical(network: Network) { if (bestPhysical == network) bestPhysical = null }
    private fun isPhysical(capabilities: NetworkCapabilities?) =
        capabilities?.let { it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) && it.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) } == true
    /** The default network when it is physical. When the default network is a VPN, prefers Android's own
     *  best-matching non-VPN internet network (API 31+, which follows user choice such as staying on an
     *  unvalidated Wi-Fi), falling back to [preferredPhysical] on API 30, before the first callback, or
     *  during the LOST-before-AVAILABLE handover gap while another physical network is still up. */
    fun physical(): Network? {
        val connectivity = connectivity
        val active = connectivity.activeNetwork?.takeIf { isPhysical(connectivity.getNetworkCapabilities(it)) }
        val best = bestPhysical?.takeIf { isPhysical(connectivity.getNetworkCapabilities(it)) }
        return choosePhysical(active, best) {
            val networks = connectivity.allNetworks.mapNotNull { network -> connectivity.getNetworkCapabilities(network)?.takeIf(::isPhysical)?.let { network to it } }
            preferredPhysical(networks, { it.second.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) }) { (_, capabilities) ->
                when {
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Transport.Ethernet
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Transport.WiFi
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Transport.Cellular
                    else -> Transport.Other
                }
            }?.first
        }
    }
    /** The default network when it is physical and this app is outside its own VPN; null when offline or inside a VPN,
     *  where Android hides the underlying network and [physical] can only guess it. */
    private fun defaultPhysical(): Network? {
        if (service?.selfOnly == true) return null
        val connectivity = connectivity
        return connectivity.activeNetwork?.takeIf { isPhysical(connectivity.getNetworkCapabilities(it)) }
    }
    /** Serializes the core's resolver under its own short lock (outside [Native.runtimeLock] and the repository's mutex). */
    private val resolver = ResolverState(
        currentNetwork = ::defaultPhysical,
        readLink = { network -> connectivity.getLinkProperties(network)?.resolverLink() },
        apply = { servers -> LibXray.setDNS(app.socketController, servers) },
        clear = { LibXray.resetDNS() },
        applySystem = ::bindSystemDns,
    )
    private val systemDnsLock = Any()
    private var systemDns: SystemDnsAsker<Network>? = null
    /** Binds System DNS to [network]'s own resolver, or none; the last network's open questions are cancelled. Called by
     *  [resolver] under its lock. */
    private fun bindSystemDns(network: Network?) = synchronized(systemDnsLock) {
        val next = network?.let { SystemDnsAsker(it, ::systemQuery, LibXray::systemDNSAnswer, LibXray::systemDNSFailed) }
        try {
            LibXray.setSystemDNSNetwork(next?.let { asker ->
                object : libXray.SystemDNSNetwork {
                    override fun ask(id: Long, query: ByteArray) = asker.ask(id, query)
                    override fun cancel(id: Long) = asker.cancel(id)
                }
            })
        } finally {
            systemDns?.close()
            systemDns = next
        }
    }
    /** One System DNS question on [network], through Android's own resolver for it: the network's DNS servers, over TLS
     *  with Private DNS (strict never falls back to plain text). This app is outside its own VPN whenever [network] is set
     *  ([defaultPhysical]), so the network it names is the one asked. */
    private fun systemQuery(network: Network, query: ByteArray, answer: (ByteArray) -> Unit, failed: () -> Unit): () -> Unit {
        val signal = android.os.CancellationSignal()
        // DnsResolver(Context, Looper) needs SDK extension S 22; getInstance() is there from API 29 (minSdk 30).
        @Suppress("DEPRECATION")
        android.net.DnsResolver.getInstance().rawQuery(network, query, android.net.DnsResolver.FLAG_EMPTY, Runnable::run, signal,
            object : android.net.DnsResolver.Callback<ByteArray> {
                override fun onAnswer(reply: ByteArray, rcode: Int) = answer(reply)
                override fun onError(error: android.net.DnsResolver.DnsException) = failed()
            })
        return signal::cancel
    }
    /** The strict Private DNS provider of the identified physical network the running core's resolver follows, which apps
     *  ask instead of the tunnel's DNS; null otherwise. Read by the repository's publish. */
    val privateDnsHost: String? get() = resolver.privateDnsHost
    /** The configured bootstrap DNS address and whether it is the default ([Settings.DEFAULT_BOOTSTRAP_DNS], 1.1.1.1),
     *  which is always asked after the network's DNS servers; any other address is asked before them. */
    private fun bootstrap(settings: JSONObject): Pair<InetAddress, Boolean> {
        val address = Settings.numericAddress(settings.getString("bootstrapDNS"))
        return address to (address.hostAddress == Settings.DEFAULT_BOOTSTRAP_DNS)
    }
    /** Whether the installed resolver currently follows [network]. */
    fun followsResolver(network: Network) = resolver.follows(network)
    /** The physical network or its DNS servers changed: the running core's lookups follow the current identified physical
     *  network with the bootstrap settings it started with, without a restart. A core that does not run takes the network
     *  as it starts. A list the core refuses keeps the one it has. */
    fun updateResolver() = resolver.update()
    /** The default network moved or went: re-apply the installed resolver now, outside the repository's and runtime locks,
     *  so lookups do not keep asking or reading the cache of the old network while another task holds those locks. */
    fun resolverNetworkChanged() = resolver.networkChanged()
    /** [network]'s DNS servers or Private DNS changed. When the installed resolver follows it, re-apply it now, outside the
     *  repository's and runtime locks, with the bootstrap server it was applied with. Returns whether the resolver or
     *  Private DNS host changed. */
    fun resolverLinkChanged(network: Network): Boolean = resolver.linkChanged(network)
    fun attach(owner: ElarniVpnService) { service = owner }
    fun detach(owner: ElarniVpnService) { if (service === owner) service = null }
    /** [answers]: names looked up before, by [lookUp]; another name is looked up now. [bulk] routes probe lookups
     *  onto the separate bulk pool so a slow server-test batch cannot starve tunnel startup or handover DNS. */
    fun addresses(endpoint: JSONObject, settings: JSONObject, mapping: JSONObject, answers: Map<String, Result<List<InetAddress>>> = emptyMap(), bulk: Boolean = false): List<InetAddress> {
        if (mapping.optBoolean("blocked")) throw AppFailure("connection_failed")
        val host = mapping.string("alias", endpoint.getString("host"))
        val hints = if (mapping.has("addresses")) mapping.strings("addresses") else endpoint.strings("addresses")
        val values = if (hints.isNotEmpty()) hints.map(Settings::numericAddress) else {
            runCatching { Settings.numericAddress(host) }.getOrNull()?.let(::listOf) ?: (answers[host] ?: lookUp(listOf(host), bulk = bulk).await().getValue(host)).getOrThrow()
        }
        return select(values, preference(settings), endpoint.string("domainStrategy")).ifEmpty { throw AppFailure("connection_failed") }
    }
    /** Host lookup implementation used by [lookUp]; instrumentation tests may swap it to simulate DNS failures. */
    @Volatile var lookupHost: (Network?, String) -> List<InetAddress> = { network, host ->
        (network?.getAllByName(host) ?: InetAddress.getAllByName(host)).toList()
    }
    /** Sends a DNS query for each of [names] on [network], by default the physical network now; the answers come with
     *  [Lookups.await], which needs no lock. Connection-critical callers keep [bulk] false so bulk probes cannot
     *  starve startup, handover, or start-retry lookups on dead Wi-Fi. */
    fun lookUp(names: Collection<String>, network: Network? = physical(), bulk: Boolean = false): Lookups =
        dnsPools.lookUp(names, bulk) { host -> lookupHost(network, host) }
    /** The names a start of server [id] looks up in DNS: not one its host mapping blocks or gives addresses, nor an address. */
    fun names(catalog: Catalog, id: String): List<String> {
        // A start of the selected server takes the servers its core may move to as well.
        val backups = if (id == catalog.selected) catalog.coreBackups() else emptyList()
        val compiled = catalog.compileTunnelWithPolicy(id, backups, app)
        val reply = profileEndpoints(compiled); val endpoints = Automation.physicalEndpoints(reply)
        val (mappings, failed) = mappings(catalog, id, reply, endpoints)
        return lookupNames(endpoints.filter { it.getString("addressPath") !in failed }, mappings)
    }
    private fun profileEndpoints(compiled: Catalog.CompiledTunnel): JSONObject = Native.domain("profileEndpoints",
        (if (compiled.policyManifest != null) obj("configUtf8" to compiled.configUtf8, "policyManifest" to compiled.policyManifest)
        else obj("config" to compiled.config)).apply { compiled.failover?.let { put("failover", it) } })
    /** What the hosts server [id]'s [endpoints] are found by say of their names ([Automation.resolveEndpointMappings]). */
    private fun mappings(catalog: Catalog, id: String, reply: JSONObject, endpoints: List<JSONObject>): Pair<Map<String, JSONObject>, Set<String>> {
        val assetDirectory = assets.directory(catalog.routeFor(id)?.string("assetRevision") ?: "")
        return Automation.resolveEndpointMappings(reply, endpoints) { section, hosts ->
            Native.call("profileHostMappings", obj("configJSON" to section, "hosts" to JSONArray(hosts), "androidAssetDirectory" to assetDirectory))
        }
    }
    /** A probe core's config for server [id] ([probeable]). [answers]: as for [addresses]. */
    fun prepare(
        catalog: Catalog,
        id: String,
        inboundAuth: JSONObject? = null,
        answers: Map<String, Result<List<InetAddress>>> = emptyMap(),
        bulk: Boolean = false,
        allowPolicy: Boolean = true,
    ): JSONObject = prepareTunnel(catalog, id, inboundAuth, answers, emptyList(), bulk, allowPolicy = allowPolicy, probe = true).config
    /** A config with its addresses, exact UTF-8 bytes, optional re-prepared manifest/slotMap, failover plan,
     *  endpoint table, F3 failed retryable endpoint targets, and the servers it carries over XDNS. */
    private class Prepared(
        val config: JSONObject,
        val configUtf8: String,
        val policyManifest: JSONObject?,
        val slotMap: PolicyRouting.PolicySlotMap?,
        val core: CorePlan?,
        val endpoints: EndpointTable,
        val failedTargets: List<EndpointRecoveryBackoff.Target>,
        val activeMemberKeys: Set<String>,
        val perAppTargetUnresolved: Boolean,
        val privateDns: String,
        val serverUnused: Boolean,
        val xdns: Set<String>,
    )
    private fun endpointMemberKey(endpoint: JSONObject, compiled: Catalog.CompiledTunnel, fallbackTag: String): String {
        val slots = compiled.slotMap
        val memberSlots = endpoint.objects("memberSlots")
        if (slots != null && memberSlots.isNotEmpty()) {
            val first = memberSlots.first()
            val gSlot = first.optInt("group", -1); val mSlot = first.optInt("member", -1)
            val gid = slots.groupIds.getOrNull(gSlot); val mid = slots.memberId(gSlot, mSlot)
            if (gid != null && mid != null) return "g:$gid:$mid"
        }
        return "tag:$fallbackTag:${endpoint.getString("addressPath")}"
    }
    /** [backups]: the servers the core may move to by itself ([Catalog.coreBackups]). The tunnel starts without one whose
     *  name has no address, as a closed outbound, and not without its own server. A [probe] core's is refused ([probeable]).
     *  [link]: the start network's, when known, on which an XDNS resolver without a route is left out ([leftOut]). */
    private fun prepareTunnel(
        catalog: Catalog,
        id: String,
        inboundAuth: JSONObject?,
        answers: Map<String, Result<List<InetAddress>>>,
        backups: List<String>,
        bulk: Boolean = false,
        revisionOverride: Long? = null,
        allowPolicy: Boolean = true,
        probe: Boolean = false,
        link: NetworkMove.Link? = null,
    ): Prepared {
        val compiled = catalog.compileTunnelWithPolicy(id, backups, app, inboundAuth, revisionOverride = revisionOverride, allowPolicy = allowPolicy)
        val failover = compiled.failover
        val manifest = compiled.policyManifest
        val reply = profileEndpoints(compiled); val endpoints = Automation.physicalEndpoints(reply).let { if (probe) probeable(it) else it }
        val resolved = JSONObject(); val unavailable = ArrayList<String>()
        val (mappings, failedMappings) = mappings(catalog, id, reply, endpoints)
        val standby = Automation.coreServers(failover, backups)
        // The names nobody looked up are asked together: one after another, each would wait 5 s for a DNS that does not answer.
        val resolvable = endpoints.filter { it.getString("addressPath") !in failedMappings }
        val known = lookupNames(resolvable, mappings).filter { it !in answers }.let { if (it.isEmpty()) answers else answers + lookUp(it, bulk = bulk).await() }
        val pin = catalog.settings.getBoolean("resolveServer")
        var unanswered: java.net.UnknownHostException? = null
        val failedTargets = mutableListOf<EndpointRecoveryBackoff.Target>()
        val optionalEndpointMembers = mutableListOf<Pair<String, String>>()
        val entries = endpoints.map { endpoint ->
            val path = endpoint.getString("addressPath")
            val settings = endpointSettings(catalog, id, endpoint, standby)
            val mapping = mappings[path] ?: JSONObject()
            val host = mapping.string("alias", endpoint.getString("host"))
            val hints = if (mapping.has("addresses")) mapping.strings("addresses") else endpoint.strings("addresses")
            val blocked = mapping.optBoolean("blocked")
            val fixed = blocked || hints.isNotEmpty() || runCatching { Settings.numericAddress(host) }.isSuccess
            val ownerTag = endpoint.string("outboundTag")
            val memberKey = endpointMemberKey(endpoint, compiled, ownerTag)
            // The tunnel starts without it: that its name has no answer does not mark the start as unanswered.
            val isOptional = endpoint.optBoolean("optional")
            if (isOptional) optionalEndpointMembers.add(ownerTag to memberKey)
            val resolver = if (xdnsResolver(endpoint)) runCatching { Settings.numericAddress(endpoint.getString("host")) }.getOrNull() else null
            var selected: InetAddress? = null; var closed: String? = null
            if (path in failedMappings) {
                unavailable.add(path)
                closed = "noAddress"
                if (isOptional && !fixed) failedTargets.add(EndpointRecoveryBackoff.Target(path, host, ownerTag, memberKey, retryable = true))
            } else {
                try {
                    val address = addresses(endpoint, settings, mapping, known, bulk = bulk).first()
                    if (leftOut(endpoint, address, link)) { unavailable.add(path); closed = "noRoute" }
                    else { selected = address; resolved.put(path, address.hostAddress) }
                } catch (error: Exception) {
                    unavailable.add(path)
                    closed = when { blocked -> "blocked"; lookupFailed(error) -> "lookup"; else -> "noAddress" }
                    if (isOptional && !blocked && !fixed) {
                        failedTargets.add(EndpointRecoveryBackoff.Target(path, host, ownerTag, memberKey, retryable = true))
                    }
                    if (unanswered == null && lookupFailed(error) && !isOptional) unanswered = java.net.UnknownHostException(endpoint.getString("host"))
                }
            }
            endpoint to EndpointTable.Entry(path, ownerTag, host, selected, preference(settings), endpoint.string("domainStrategy"), pin, fixed, false, closed, resolver)
        }
        val pinHosts = JSONArray(mappings.keys.sorted())
        val reserveFailover = Automation.preparedFailover(failover, catalog.coreConfig()?.strings("reserveNodeIDs").orEmpty().toSet())
        val prepareReply = try {
            val req = buildPrepareConfigRequest(compiled, resolved, unavailable, pin, pinHosts, reserveFailover)
            Native.domain("prepareConfig", req)
        } catch (error: AppFailure) {
            // The profile compiled above; with servers left out, a failure means none could be reached. The cause tells a
            // start at boot that a name had no answer, which the network coming up may give.
            throw if (unavailable.isNotEmpty()) AppFailure("connection_failed", unanswered) else error
        }
        val preparedUtf8: String
        val prepared: JSONObject
        val preparedManifest: JSONObject?
        if (manifest != null) {
            val readiness = prepareReply.mapObject("readiness")
            if (!readiness.optBoolean("defaultReady", false)) {
                throw AppFailure("connection_failed", unanswered)
            }
            preparedUtf8 = prepareReply.getString("configUtf8")
            prepared = JSONObject(preparedUtf8)
            PolicyRouting.enforceFinalAndroidBudget(preparedUtf8, prepared)
            preparedManifest = prepareReply.getJSONObject("policyManifest")
        } else {
            prepared = prepareReply.getJSONObject("config")
            preparedUtf8 = prepared.toString()
            preparedManifest = null
        }
        // The config holds the address where the domain engine pinned it (an explicit pin, a host mapping, WireGuard, a
        // domain strategy); elsewhere it keeps the name, which the core looks up itself. An XDNS resolver keeps its URL.
        val table = EndpointTable(entries.map { (endpoint, entry) ->
            val value = readBack(prepared, endpoint)
            entry.copy(written = entry.selected != null && value != null && runCatching { Settings.numericAddress(value) }.isSuccess)
        })
        // A provider's reserve group is checked by the app's own pages, and its reserve servers are named to the core.
        val core = catalog.coreConfig()
        val reserve = core?.strings("reserveNodeIDs").orEmpty().toSet()
        val selector = Automation.corePlan(prepared, failover, id, backups, core?.objects("targets").orEmpty(), transferTargets(),
            reserve, core?.strings("nodeIDs").orEmpty().filter { it != id }, excludedOutbounds(prepared, entries, failedMappings))
        // Only a whole group can start without its entry. Never start a closed balancer without a selector.
        if (selector == null && reserve.isNotEmpty() && failover != null) {
            val entry = failover.objects("members").firstOrNull()?.string("tag")
            if (prepared.objects("outbounds").none { it.string("tag") == entry && it.string("protocol") != "blackhole" })
                throw AppFailure("connection_failed", unanswered)
        }
        // The members the selector holds as missing it asks for again itself: a network move does not restart the core for them.
        val missing = selector?.spec?.strings("missing").orEmpty().toSet()
        val endpointTable = if (missing.isEmpty()) table else EndpointTable(table.entries.map { entry ->
            if (entry.selected == null && entry.tag in missing) entry.copy(managed = true) else entry })
        val (retryableFailedTargets, activeMemberKeys) = filterProviderManagedRecovery(failedTargets, optionalEndpointMembers, missing)
        return Prepared(
            config = prepared,
            configUtf8 = preparedUtf8,
            policyManifest = preparedManifest,
            slotMap = compiled.slotMap,
            core = selector,
            endpoints = endpointTable,
            failedTargets = retryableFailedTargets,
            activeMemberKeys = activeMemberKeys,
            perAppTargetUnresolved = perAppClosed(endpoints, prepared, unavailable),
            privateDns = compiled.privateDnsHost,
            serverUnused = compiled.serverUnused,
            xdns = xdnsServers(endpoints, standby, id),
        )
    }
    // keepTunnel leaves a failed start's interface up, so traffic is dropped
    // instead of leaving the device while automatic recovery retries; not one this app alone enters ([stop]). answers: as for addresses().
    // decided: called after the preparation, right before the running core stops, the start's first change of the runtime; it
    // throws to drop a restart or switch decided on a network path that moved meanwhile ([PathDecision]), and the core runs on.
    fun start(catalog: Catalog, keepTunnel: Boolean = false, answers: Map<String, Result<List<InetAddress>>> = emptyMap(), decided: () -> Unit = {},
        networkGeneration: Long = 0L, valid: () -> Unit) = synchronized(Native.runtimeLock) {
        val owner = service ?: throw AppFailure("service_unavailable")
        // Read before the tunnel and rules resolve them, so an install meanwhile shows up as a change.
        val uids = if (catalog.settings.getBoolean("xrayTunEnabled")) Catalog.listedUids(catalog.settings, ::uid) else null
        // A recording that cannot start must not block the connection.
        if (BuildConfig.ELARNI_RECORDING) runCatching { record(catalog.settings.optBoolean("recordDiagnostics")) }
        val network = physical()
        val auth = catalog.settings.takeIf { it.getBoolean("xrayTunEnabled") && !it.optBoolean("inboundAuthEnabled") }?.let { sessionCredentials() }
        val backups = catalog.coreBackups()
        val prepared = prepareTunnel(catalog, catalog.selected, auth, answers, backups,
            link = network?.let { runCatching { link(it) }.getOrNull() })
        val revisions = carriedRevisions(catalog, prepared.core)
        // Fail-closed capability check BEFORE tearing down any running tunnel or establishing a new TUN interface.
        policy.verifyStartPreflight(prepared.policyManifest)
        val directory = assets.directory(catalog.routeFor(catalog.selected)?.string("assetRevision") ?: "")
        valid()
        decided()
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
            LibXray.setAndroidSessionLimits(setting.getInt("tcpMaxConnections").toLong(), setting.getInt("udpMaxConnections").toLong())
            val limit = setting.getInt("memoryLimitMB").let { if (it == 0) 192 else it }
            Native.call("setMemoryLimit", obj("bytes" to limit.toLong() * 1024 * 1024))
            if (vpn) LibXray.setTunFD(owner.establishTunnel(setting).toLong())
            // After establishTunnel, so service.selfOnly is known before deciding whether a physical network's DNS may be used.
            bootstrap(setting).let { (server, useDefault) -> resolver.install(server, useDefault) }
            valid()
            val doze = app.getSystemService(android.os.PowerManager::class.java)?.isDeviceIdleMode == true
            val probeTargets = catalog.data.optJSONObject("automation")?.objects("targets").orEmpty()
            policy.startCore(
                configUtf8 = prepared.configUtf8,
                policyManifest = prepared.policyManifest,
                slotMap = prepared.slotMap,
                failoverSpec = prepared.core?.spec,
                probeTargets = probeTargets,
                transferTargets = transferTargets(),
                failedTargets = prepared.failedTargets,
                networkGeneration = networkGeneration,
                now = Automation.clock(),
                online = network != null,
                doze = doze,
            )
            LibXray.setTunFD(-1)
            valid()
            Socket().use { it.connect(InetSocketAddress("127.0.0.1", setting.getInt("socksPort")), 1500) }
            // establish() returns a descriptor before ConnectivityService finishes
            // installing the new VPN network and UID routes after reconfiguration.
            if (vpn) owner.awaitTunnelReady(valid)
            valid()
            activeAssets = directory; running = true; sessionAuth = auth; fetchProxy = socksProxy(catalog); this.network = network; this.endpoints = prepared.endpoints; listedUids = uids; routedPrivateDns = prepared.privateDns; serverUnused = prepared.serverUnused; perAppTargetUnresolved = prepared.perAppTargetUnresolved
            providerSelector = prepared.core != null && catalog.providerGroup() != null
            coreNodes = prepared.core?.nodes; xdnsServers = prepared.xdns; coreRevisions = revisions
            coreStart = prepared.core?.let { core -> CoreStart(prepared.config, catalog.selected, backups,
                core.nodes.values.associateWith { id -> catalog.node(id).string("configurationRevision", id) }) }
            activePrimaryOutboundTag = prepared.config.objects("outbounds").firstOrNull()?.string("tag")?.takeIf(String::isNotEmpty)
            recoveryContext = RecoveryContext(catalog.copy(), catalog.selected, auth?.copy(), backups, directory)
        } catch (error: Exception) { stop(releaseTunnel = !keepTunnel); throw error }
    }
    /** Looks up the names of the running core's [missing] servers again, as its start did, and hands the core the outbounds of
     *  those that have an address now, pinned as at a start: the core takes them without a restart and the tunnel stays on
     *  its server. Only servers whose config is the one the core runs. What fails leaves them missing; the core asks again. */
    fun restore(catalog: Catalog, missing: Set<String>, token: String) {
        val start = coreStart ?: return; val nodes = coreNodes ?: return
        val wanted = missing.filter { tag -> nodes[tag]?.let { id -> start.revisions[id] == catalog.nodeOrNull(id)?.string("configurationRevision", id) } == true }.toSet()
        if (wanted.isEmpty() || catalog.selected != start.selected) return
        // On the physical network now, as a start: an XDNS resolver without a route there stays out ([leftOut]).
        val prepared = prepareTunnel(catalog, start.selected, sessionAuth, emptyMap(), start.backups,
            link = physical()?.let { runCatching { link(it) }.getOrNull() }); val next = prepared.config
        val outbounds = Automation.restoredOutbounds(start.config, next, wanted)
        if (outbounds.isEmpty()) return
        synchronized(Native.runtimeLock) {
            if (!running || coreStart !== start) return
            Native.call("restoreFailover", obj("outbounds" to JSONArray(outbounds), "restoreToken" to token))
            coreStart = applyRestoredOutbounds(start, prepared.endpoints, endpoints, outbounds)
        }
    }
    /** Atomically reloads routing rules/policy manifest under [Native.runtimeLock] without recreating VPN TUN interface. */
    fun reloadRouting(catalog: Catalog, valid: () -> Unit = {}): JSONObject? = synchronized(Native.runtimeLock) {
        if (!running) throw AppFailure("restart_needed")
        val nextRev = if (policy.policyManaged) maxOf(catalog.revision, policy.activeRevision + 1L) else null
        val backups = catalog.coreBackups()
        val prepared = prepareTunnel(catalog, catalog.selected, sessionAuth, emptyMap(), backups, revisionOverride = nextRev,
            link = physical()?.let { runCatching { link(it) }.getOrNull() })
        valid()
        val snap = policy.reloadRouting(
            configUtf8 = prepared.configUtf8,
            policyManifest = prepared.policyManifest,
            slotMap = prepared.slotMap,
            failedTargets = prepared.failedTargets,
            activeMemberKeys = prepared.activeMemberKeys,
            now = Automation.clock(),
            online = physical() != null,
        )
        val updated = applyLiveReloadState(coreNodes, coreStart, prepared.config, prepared.core, prepared.endpoints, prepared.perAppTargetUnresolved)
        endpoints = updated.endpoints
        coreNodes = updated.coreNodes
        coreStart = updated.coreStart
        perAppTargetUnresolved = updated.perAppTargetUnresolved
        routedPrivateDns = prepared.privateDns
        serverUnused = prepared.serverUnused
        activePrimaryOutboundTag = updated.activePrimaryOutboundTag
        recoveryContext = RecoveryContext(catalog.copy(), catalog.selected, sessionAuth?.copy(), backups, activeAssets)
        snap
    }
    fun readPolicyGroups(): JSONObject = policy.readPolicyGroups()
    fun selectPolicyMember(
        groupId: String,
        memberId: String,
        requestId: String,
        expectedSession: String,
        expectedRevision: Long,
        expectedGroupGeneration: Long,
    ): JSONObject = policy.selectPolicyMember(groupId, memberId, requestId, expectedSession, expectedRevision, expectedGroupGeneration)
    fun checkPolicyGroup(groupId: String, expectedSession: String, expectedRevision: Long, expectedGroupGeneration: Long): JSONObject =
        policy.checkPolicyGroup(groupId, expectedSession, expectedRevision, expectedGroupGeneration)
    fun readConnections(epoch: Long = 0L, after: Long = 0L): JSONObject = policy.readConnections(epoch, after)
    fun nextEndpointRecoveryAt(): Double? = if (running) policy.endpointRecovery.nextRetryAt else null
    fun onEndpointRecoveryNetworkChanged(networkGen: Long, now: Double, online: Boolean) = synchronized(Native.runtimeLock) {
        if (running) policy.endpointRecovery.onNetworkChanged(networkGen, now, online)
    }
    fun onEndpointRecoveryDozeChanged(idle: Boolean, now: Double, online: Boolean) = synchronized(Native.runtimeLock) {
        if (running) policy.endpointRecovery.onDozeChanged(idle, now, online)
    }
    fun beginEndpointRecovery(now: Double, online: Boolean): EndpointRecoveryBackoff.Attempt? = synchronized(Native.runtimeLock) {
        if (!running) null else policy.endpointRecovery.begin(now, online)
    }
    internal fun abortEndpointRecovery(attempt: EndpointRecoveryBackoff.Attempt) = synchronized(Native.runtimeLock) {
        policy.endpointRecovery.abort(attempt)
    }
    internal fun finishEndpointRecovery(
        attempt: EndpointRecoveryBackoff.Attempt,
        answers: Map<String, Result<List<InetAddress>>>,
        now: Double,
        online: Boolean,
        networkCurrent: () -> Boolean = { true },
        valid: () -> Unit,
    ): RecoveryOutcome = synchronized(Native.runtimeLock) {
        if (!running) {
            policy.endpointRecovery.abort(attempt)
            return@synchronized RecoveryOutcome.STALE
        }
        val ctx = recoveryContext ?: run {
            policy.endpointRecovery.abort(attempt)
            return@synchronized RecoveryOutcome.STALE
        }
        if (!networkCurrent()) {
            policy.endpointRecovery.abort(attempt)
            return@synchronized RecoveryOutcome.STALE
        }
        var reloaded: RepreparedRecovery? = null
        var restarted = false
        policy.applyEndpointRecovery(
            attempt = attempt,
            newlyResolvedByHost = answers,
            reprepare = { nextRevision, liveSelections ->
                val liveCatalog = ctx.catalog.copy()
                if (liveSelections.isNotEmpty()) {
                    liveCatalog.policyGroups.forEach { g ->
                        liveSelections[g.string("id")]?.let { mid ->
                            if (g.objects("members").any { it.string("id") == mid }) g.put("selectedMemberId", mid)
                        }
                    }
                }
                val prepared = prepareTunnel(liveCatalog, ctx.selectedId, ctx.auth, answers, ctx.backups, revisionOverride = nextRevision,
                    link = physical()?.let { runCatching { link(it) }.getOrNull() })
                RepreparedRecovery(
                    config = prepared.config,
                    configUtf8 = prepared.configUtf8,
                    policyManifest = prepared.policyManifest,
                    slotMap = prepared.slotMap,
                    core = prepared.core,
                    endpoints = prepared.endpoints,
                    failedTargets = prepared.failedTargets,
                    perAppTargetUnresolved = prepared.perAppTargetUnresolved,
                    privateDns = prepared.privateDns,
                    serverUnused = prepared.serverUnused,
                ).also { reloaded = it }
            },
            onRestartNeeded = { _, liveSelections ->
                // Replacing a blackhole stub with a live client under a retained tag requires a protected in-tunnel core switch.
                restarted = true
                val liveCatalog = ctx.catalog.copy()
                if (liveSelections.isNotEmpty()) {
                    liveCatalog.policyGroups.forEach { g ->
                        liveSelections[g.string("id")]?.let { mid ->
                            if (g.objects("members").any { it.string("id") == mid }) g.put("selectedMemberId", mid)
                        }
                    }
                }
                start(
                    liveCatalog,
                    keepTunnel = true,
                    answers = answers,
                    decided = { if (!networkCurrent()) throw AppFailure(PathDecision.MOVED) },
                    networkGeneration = attempt.networkGeneration,
                    valid = replacementValidityCheck(valid, networkCurrent),
                )
            },
            now = now,
            online = online,
            networkCurrent = networkCurrent,
        ).also { outcome ->
            if (outcome == RecoveryOutcome.RECOVERED && !restarted) {
                reloaded?.let { rep ->
                    val updated = applyLiveReloadState(coreNodes, coreStart, rep.config, rep.core, rep.endpoints, rep.perAppTargetUnresolved)
                    endpoints = updated.endpoints
                    coreNodes = updated.coreNodes
                    coreStart = updated.coreStart
                    perAppTargetUnresolved = updated.perAppTargetUnresolved
                    routedPrivateDns = rep.privateDns
                    serverUnused = rep.serverUnused
                    activePrimaryOutboundTag = updated.activePrimaryOutboundTag
                }
                runningCatalog()?.let { recoveryContext = recoveryContext?.copy(catalog = it) }
            }
        }
    }
    /** The catalog the running core was built from, with the policy members chosen since; null while none runs. */
    fun runningCatalog(): Catalog? = synchronized(Native.runtimeLock) {
        recoveryContext?.catalog?.copy()?.also { running ->
            policy.manualSelectionsSnapshot().forEach { (gid, mid) ->
                running.policyGroups.firstOrNull { it.string("id") == gid }?.put("selectedMemberId", mid)
            }
        }
    }
    /** Stops the core; [releaseTunnel] false keeps its interface for recovery to retry in, so the apps in it are not sent
     *  around the VPN meanwhile. A tunnel this app alone enters ([ElarniVpnService.selfOnly]) holds no other app's traffic
     *  and is released anyway: without a core, the app's own refreshes and server checks would go into it and fail. */
    fun stop(releaseTunnel: Boolean = true) = halt(releaseTunnel || service?.selfOnly == true)
    private fun halt(releaseTunnel: Boolean) = synchronized(Native.runtimeLock) {
        try { Native.call("stopXray") }
        finally {
            policy.onStopped()
            running = false; activeAssets = ""; fetchProxy = null; sessionAuth = null; listedUids = null; endpoints = null; coreNodes = null; serverUnused = false; perAppTargetUnresolved = false; xdnsServers = emptySet(); coreRevisions = emptyMap()
            coreStart = null; activeNode = null
            providerSelector = false
            activePrimaryOutboundTag = null; recoveryContext = null
            runCatching { LibXray.setTunFD(-1) }
            resolver.reset()
            if (releaseTunnel) service?.closeTunnel()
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
            if (probeEpoch != epoch) { probeTargets.clear(); probeEpoch = epoch }
            probeTargets[id]
        }?.let { return it }
        val reply = Native.domain("profileEndpoints", obj("config" to catalog.compile(id, app)))
        val endpoint = probeable(Automation.physicalEndpoints(reply)).firstOrNull() ?: throw AppFailure("unsupported_ping_method")
        val target = endpoint to (mappings(catalog, id, reply, listOf(endpoint)).first[endpoint.getString("addressPath")] ?: JSONObject())
        if (keep) synchronized(probeTargets) { if (probeEpoch == epoch) probeTargets[id] = target }
        return target
    }
    /** [epoch] counts the catalog's changes; with it a direct test reuses what the last one learned about the server.
     *  With [deadline] (in [clock] seconds), a probe whose timeout no longer fits after preparation throws `deadline`
     *  before dispatching to the native core. */
    fun probe(catalog: Catalog, id: String, args: JSONObject, epoch: Long? = null, deadline: Double? = null, clock: () -> Double = Automation::clock,
        hasNative: Boolean = false, nativeBefore: CoreState? = null): JSONObject {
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
            val address = addresses(endpoint, endpointSettings(catalog, id, endpoint, emptyMap()), mapping, bulk = true).first()
            if (method == "tcp") {
                delay = connectProtectedTcp(
                    address = address,
                    port = endpoint.getInt("port"),
                    timeoutMs = timeout * 1000,
                    bind = { physical()?.bindSocket(it) },
                    protect = app::protectSocket,
                )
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
            val active = usesRunningCore(catalog, id)
            if (method == "activeProxy" && !active) throw AppFailure("not_connected")
            if (active && uncheckable(catalog, id)) throw xdnsRefusal()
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
                    request.put("configJSON", prepare(probe, id, auth, bulk = true, allowPolicy = false).toString()).put("proxy", "socks5://${auth.getString("username")}:${auth.getString("password")}@127.0.0.1:$port")
                        .put("androidAssetDirectory", assets.directory(catalog.routeFor(id)?.string("assetRevision") ?: ""))
                }
                if (deadline != null && clock() + timeout > deadline) throw AppFailure("deadline")
                fun send(): JSONObject {
                    val permitTag = when {
                        active -> activePrimaryOutboundTag
                        running -> coreNodes?.entries?.firstOrNull { it.value == id }?.key
                        else -> null
                    }
                    val permitGroupMember = if (running && permitTag == null && policy.policyManaged) {
                        runCatching { catalog.sourceFor(id).string("id") to id }.getOrNull()?.let { policy.installedPolicyTargetFor(it) }
                    } else null
                    val reply = if (running && (permitTag != null || permitGroupMember != null)) {
                        policy.probeCoordinator.withPermit(
                            outboundTag = permitTag,
                            groupSlot = permitGroupMember?.first,
                            memberSlot = permitGroupMember?.second,
                            priority = if (transfer) "normal" else "background",
                            ttlMs = (timeout + 5) * 1000L,
                            maxQueueWaitMs = 2_000L,
                        ) { Native.cancellable("ping", request) }
                    } else {
                        Native.cancellable("ping", request)
                    }
                    if (reply.getLong("delay") < 0) throw AppFailure("ping_failed")
                    if (transfer && reply.optString("verdict").isEmpty()) throw AppFailure("ping_failed")
                    return reply
                }
                val reply = if (active) runAttributedListenerProbe(id, requiresNativeIdentity(catalog), hasNative, nativeBefore, { readNativeState(coreNodes) }, ::send) else send()
                delay = reply.getLong("delay"); exit = reply.optJSONObject("exit")
                if (transfer) { verdict = reply.getString("verdict"); transferBytes = reply.optLong("transferBytes") }
            } finally {
                if (reserved != 0) synchronized(probePorts) { probePorts.remove(reserved) }
            }
        }
        return obj("nodeId" to id, "configurationRevision" to (checkedRevision(catalog, id, method) ?: throw AppFailure("not_found")), "protocol" to method, "status" to "success", "latencyMs" to delay, "timestamp" to now())
            .apply { exit?.let { put("exit", it) }; verdict?.let { put("verdict", it).put("transferBytes", transferBytes) } }
    }
    /** One transfer check of server [id] over the transfer targets ([TransferCheck.combine]): through the running core when it
     *  is the selected one, else through a probe core. A target the check could not reach says nothing about a freeze. */
    fun transfer(catalog: Catalog, id: String): String =
        if (usesRunningCore(catalog, id)) try { runningTransfer(catalog)() } catch (error: Exception) {
            if ((error as? AppFailure)?.code == "cancelled") throw error else TransferCheck.INCONCLUSIVE
        } else TransferCheck.over(transferTargets()) { target ->
            val args = target.copy().put("protocol", "proxy").put("timeout", 8).put("transfer", true)
            TransferCheck.idleMs?.let { args.put("transferIdleMs", it) }
            probe(catalog, id, args).getString("verdict")
        }
    /** The running core's transfer check of the server it uses ([coreServer]) as [transfer] runs it, for the repository actor
     *  to start. What it needs from the engine is read here; the check it returns calls only the core, so it runs beside the
     *  actor, which may restart or stop the core meanwhile. */
    fun runningTransfer(catalog: Catalog, hasNative: Boolean = false, nativeBefore: CoreState? = null): () -> String {
        val proxy = fetchProxy?.takeIf { running } ?: throw AppFailure("not_connected")
        val id = coreServer(catalog)
        if (uncheckable(catalog, id)) throw xdnsRefusal()
        val nodes = coreNodes
        val requests = transferTargets().map { target ->
            throughRunningCore(obj("timeout" to 8, "url" to target.getString("url"), "method" to "GET", "transfer" to true)
                .apply { TransferCheck.idleMs?.let { put("transferIdleMs", it) } }, proxy)
        }
        return attributedRunningTransfer(id, requiresNativeIdentity(catalog), hasNative, nativeBefore, { readNativeState(nodes) }) {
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

/** Separates connection-critical DNS lookups (startup, handover, start-retry) from bulk probe lookups so
 *  uninterruptible native `getAllByName()` calls on a dead network during a 32-worker server-test batch
 *  cannot starve tunnel startup or path moves, while keeping full 32-worker concurrency for failover batches. */
internal class DnsPools(
    private val critical: ExecutorService = boundedPool(CRITICAL_THREADS, "elarni-dns-critical"),
    private val probe: ExecutorService = boundedPool(PROBE_THREADS, "elarni-dns-probe"),
) {
    fun lookUp(names: Collection<String>, bulk: Boolean, resolve: (String) -> List<InetAddress>): Lookups {
        val pool = if (bulk) probe else critical
        return Lookups(names.distinct().associateWith { host -> pool.submit<List<InetAddress>> { resolve(host) } })
    }
    fun shutdownNow() { critical.shutdownNow(); probe.shutdownNow() }
    companion object {
        const val CRITICAL_THREADS = 32
        const val PROBE_THREADS = 32
        private fun boundedPool(threads: Int, prefix: String): ExecutorService =
            ThreadPoolExecutor(threads, threads, 60L, TimeUnit.SECONDS, LinkedBlockingQueue(), namedDaemon(prefix))
                .apply { allowCoreThreadTimeOut(true) }
        private fun namedDaemon(prefix: String): ThreadFactory {
            val count = AtomicInteger()
            return ThreadFactory { task -> Thread(task, "$prefix-${count.incrementAndGet()}").apply { isDaemon = true } }
        }
    }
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

/** Which servers' transport summaries say "DNS tunnel": those whose own profile has an XDNS resolver, as profileEndpoints
 *  ([endpoints]) reports it, on the outbound the summary describes ([Catalog.summaryOutbound]). A server is read once per
 *  configuration revision, never in Compose or at each publication, and nothing the catalog says of it counts. */
class DnsTunnels(private val endpoints: (JSONObject) -> List<JSONObject>) {
    private var known = HashMap<String, Boolean>()
    private fun key(node: JSONObject) = node.string("id") + "\n" + node.string("configurationRevision", node.string("id"))
    /** Whether [node], at its current revision, is one; an unreadable profile is none. */
    @Synchronized fun of(node: JSONObject?): Boolean = node != null && known.getOrPut(key(node)) {
        val config = node.mapObject("config")
        val summarized = Catalog.summaryOutbound(config) ?: return@getOrPut false
        runCatching { endpoints(config) }.getOrDefault(emptyList()).any { endpoint ->
            Engine.xdnsResolver(endpoint) && endpoint.string("addressPath").split('/').let { it.getOrNull(1) == "outbounds" && it.getOrNull(2)?.toIntOrNull() == summarized }
        }
    }
    /** The servers of [catalog] that are; the revisions it no longer holds are forgotten. */
    @Synchronized fun of(catalog: Catalog): Set<String> {
        val nodes = catalog.nodes
        known.keys.retainAll(nodes.mapTo(HashSet(), ::key))
        return nodes.filter(::of).mapTo(LinkedHashSet()) { it.string("id") }
    }
}
