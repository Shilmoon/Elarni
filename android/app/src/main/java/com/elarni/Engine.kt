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
        private val perAppOutboundTag = Regex("^elarni[0-9]*-app-[0-9a-f]+(-[0-9]+)?$")
        /** Outbound tags of servers or proxies that only per-app routing uses (`lib/desktop_catalog.dart`). */
        fun perAppOnlyOutboundTags(config: JSONObject): Set<String> {
            val rules = config.optJSONObject("routing")?.optJSONArray("rules") ?: return emptySet()
            val tags = HashSet<String>()
            for (index in 0 until rules.length()) {
                val rule = rules.optJSONObject(index) ?: continue
                val ruleTag = rule.opt("ruleTag") as? String ?: continue
                val tag = rule.opt("outboundTag") as? String ?: continue
                if (ruleTag.startsWith("elarni-per-app-listed-") && perAppOutboundTag.matches(tag)) tags.add(tag)
            }
            return tags
        }
        /** Whether one of [unavailable] ("/outbounds/<index>/…") of a compiled [config] belongs to a server or
         *  proxy that only per-app routing uses (`lib/desktop_catalog.dart`). */
        fun perAppOnlyEndpoint(config: JSONObject, unavailable: Iterable<String>): Boolean {
            val outbounds = config.optJSONArray("outbounds") ?: return false
            val tags = perAppOnlyOutboundTags(config)
            if (tags.isEmpty()) return false
            return unavailable.any { path ->
                val parts = path.split('/')
                val index = if (parts.size > 2 && parts[0].isEmpty() && parts[1] == "outbounds") parts[2].toIntOrNull() else null
                index != null && index in 0 until outbounds.length() && (outbounds.optJSONObject(index)?.opt("tag") as? String) in tags
            }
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

        /** Updates `elarniPolicy.revision` inside [compiled]'s config and recomputes `policyManifest.configDigest`. */
        internal fun bumpCompiledPolicyRevision(compiled: Catalog.CompiledTunnel, nextRevision: Long): Catalog.CompiledTunnel {
            val manifest = compiled.policyManifest?.copy() ?: return compiled
            val config = compiled.config.copy()
            config.optJSONObject("elarniPolicy")?.put("revision", nextRevision)
            val utf8 = config.toString()
            manifest.put("revision", nextRevision)
            manifest.put("configDigest", PolicyRouting.sha256Hex(utf8.toByteArray(Charsets.UTF_8)))
            return compiled.copy(
                config = config,
                configUtf8 = utf8,
                policyManifest = manifest,
                slotMap = compiled.slotMap?.copy(revision = nextRevision),
            )
        }

        private val explicitIpStrategies = setOf(
            "forceipv4", "forceipv6", "useipv4", "useipv6",
            "forceipv4v6", "forceipv6v4", "useipv4v6", "useipv6v4",
        )

        internal fun policyGroupOwnerNodeId(endpoint: JSONObject, compiled: Catalog.CompiledTunnel): String? {
            val slots = compiled.slotMap ?: return null
            val memberSlots = endpoint.objects("memberSlots")
            if (memberSlots.isNotEmpty()) {
                val first = memberSlots.first()
                slots.serverFor(first.optInt("group", -1), first.optInt("member", -1))?.let { return it.second }
            }
            val tag = endpoint.string("outboundTag")
            val owners = compiled.policyManifest?.objects("owners").orEmpty()
            owners.firstOrNull { it.string("tag") == tag }?.let { own ->
                slots.serverFor(own.optInt("group", -1), own.optInt("member", -1))?.let { return it.second }
            }
            return null
        }

        internal fun policyFixedOwnerNodeId(endpoint: JSONObject, compiled: Catalog.CompiledTunnel): String? {
            val slots = compiled.slotMap ?: return null
            if (slots.fixedRuleServersByIndex.isEmpty() && slots.backupFixedRuleServers.isEmpty()) return null
            val tag = endpoint.string("outboundTag").ifEmpty { Automation.endpointOutbound(compiled.config, endpoint).orEmpty() }
            if (tag.isEmpty()) return null
            val prefix = "elarni-policy-fixed-rule-"
            fun findOwnerInRules(rules: JSONArray?, byIndex: Map<Int, Pair<String, String>>): String? {
                if (rules == null || byIndex.isEmpty()) return null
                for (i in 0 until rules.length()) {
                    val rule = rules.optJSONObject(i) ?: continue
                    if (rule.string("outboundTag") != tag) continue
                    val ruleTag = rule.string("ruleTag")
                    if (!ruleTag.startsWith(prefix)) continue
                    val idx = ruleTag.removePrefix(prefix).substringBefore('-').toIntOrNull() ?: continue
                    byIndex[idx]?.second?.let { return it }
                }
                return null
            }
            findOwnerInRules(
                compiled.config.optJSONObject("routing")?.optJSONArray("rules"),
                slots.fixedRuleServersByIndex,
            )?.let { return it }
            if (slots.backupFixedRuleServers.isNotEmpty()) {
                val setNameToCandidate = LinkedHashMap<String, Int>()
                val memberTagToCandidate = LinkedHashMap<String, Int>()
                compiled.failover?.objects("members").orEmpty().forEach { member ->
                    if (!member.has("candidate") || member.isNull("candidate")) return@forEach
                    val candIdx = member.optInt("candidate", -1)
                    if (candIdx < 0) return@forEach
                    val setName = member.string("set")
                    if (setName.isNotEmpty()) setNameToCandidate.putIfAbsent(setName, candIdx)
                    val mTag = member.string("tag")
                    if (mTag.isNotEmpty()) memberTagToCandidate.putIfAbsent(mTag, candIdx)
                }
                val ruleSets = compiled.config.optJSONObject("elarniRuleSets")?.optJSONArray("sets")
                if (ruleSets != null) {
                    for (i in 0 until ruleSets.length()) {
                        val setObj = ruleSets.optJSONObject(i) ?: continue
                        val setName = setObj.string("name")
                        var candIdx = if (setName.isNotEmpty()) setNameToCandidate[setName] else null
                        if (candIdx == null) {
                            val members = setObj.optJSONArray("members")
                            if (members != null) {
                                for (j in 0 until members.length()) {
                                    val mTag = members.optString(j, "")
                                    memberTagToCandidate[mTag]?.let { candIdx = it; return@let }
                                    if (candIdx != null) break
                                }
                            }
                        }
                        val backupMap = candIdx?.let { slots.backupFixedRuleServers[it] } ?: continue
                        findOwnerInRules(setObj.optJSONObject("routing")?.optJSONArray("rules"), backupMap)?.let { return it }
                    }
                }
            }
            return null
        }

        private fun policyFallbackSettings(endpoint: JSONObject, baseSettings: JSONObject): JSONObject {
            val strategy = endpoint.string("domainStrategy").lowercase()
            return if (strategy in explicitIpStrategies) {
                baseSettings.copy().put("profilePreferredIP", "automatic")
            } else {
                baseSettings
            }
        }

        /**
         * Resolves effective IP-family settings for [endpoint] during tunnel preparation.
         * Admitted backups, policy group members, and fixed policy servers (`ownerKind == "policyFixed"`)
         * use their own server preference / `domainStrategy` instead of inheriting the primary server's
         * `ipPreference`.
         */
        internal fun reachedSettingsForEndpoint(
            endpoint: JSONObject,
            catalog: Catalog,
            compiled: Catalog.CompiledTunnel,
            backupOwners: Map<String, String>,
            primaryId: String,
            baseSettings: JSONObject = catalog.settings,
        ): JSONObject {
            fun settingsForNode(nodeId: String, obeyExplicitStrategyWhenUnset: Boolean): JSONObject {
                val node = catalog.nodeOrNull(nodeId) ?: return if (obeyExplicitStrategyWhenUnset) {
                    policyFallbackSettings(endpoint, baseSettings)
                } else baseSettings
                val pref = node.string("ipPreference")
                if (pref.isNotEmpty()) return baseSettings.copy().put("profilePreferredIP", pref)
                return if (obeyExplicitStrategyWhenUnset) policyFallbackSettings(endpoint, baseSettings) else baseSettings
            }
            val outboundTag = endpoint.string("outboundTag").ifEmpty { Automation.endpointOutbound(compiled.config, endpoint).orEmpty() }
            backupOwners[outboundTag]?.let { return settingsForNode(it, obeyExplicitStrategyWhenUnset = false) }
            when (endpoint.string("ownerKind", "defaultPrimary")) {
                "policyGroup" -> {
                    policyGroupOwnerNodeId(endpoint, compiled)?.let {
                        return settingsForNode(it, obeyExplicitStrategyWhenUnset = true)
                    }
                    return policyFallbackSettings(endpoint, baseSettings)
                }
                "policyFixed" -> {
                    policyFixedOwnerNodeId(endpoint, compiled)?.let {
                        return settingsForNode(it, obeyExplicitStrategyWhenUnset = true)
                    }
                    return policyFallbackSettings(endpoint, baseSettings)
                }
                "perApp" -> return policyFallbackSettings(endpoint, baseSettings)
            }
            policyGroupOwnerNodeId(endpoint, compiled)?.let {
                return settingsForNode(it, obeyExplicitStrategyWhenUnset = true)
            }
            return settingsForNode(primaryId, obeyExplicitStrategyWhenUnset = false)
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
            next: JSONObject,
            nextEndpoints: EndpointTable,
            runningEndpoints: EndpointTable?,
            outbounds: List<JSONObject>,
        ): CoreStart {
            val byTag = outbounds.associateBy { it.string("tag") }
            // What the core took now for those endpoints, which a network move judges as a start's.
            fun tag(config: JSONObject, path: String) = Automation.endpointOutbound(config, obj("addressPath" to path))
            runningEndpoints?.restored(nextEndpoints.entries.filter { entry -> tag(next, entry.path).let { it in byTag && it == tag(start.config, entry.path) } })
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
        fun checkPolicyGroup(session: String, expectedRevision: Long, groupSlot: Int): JSONObject
        fun readConnections(epoch: Long, after: Long): JSONObject
        fun readFailover(): JSONObject
        fun activeCoreSessionId(): String
        fun socketPathGeneration(): Long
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
        override fun checkPolicyGroup(session: String, expectedRevision: Long, groupSlot: Int): JSONObject =
            Native.checkPolicyGroup(session, expectedRevision, groupSlot)
        override fun readConnections(epoch: Long, after: Long): JSONObject =
            Native.call("readConnections", obj("epoch" to epoch, "after" to after))
        override fun readFailover(): JSONObject = Native.call("readFailover")
        override fun activeCoreSessionId(): String = Native.activeCoreSessionId()
        override fun socketPathGeneration(): Long = Native.socketPathGeneration()
        override fun reserveProbeStart(request: JSONObject): JSONObject = Native.reserveProbeStart(request)
        override fun releaseProbeStart(request: JSONObject): JSONObject = Native.releaseProbeStart(request)
    }

    internal enum class RecoveryOutcome { STALE, STILL_FAILED, RECOVERED }

    internal data class PolicySelectionResult(
        val snapshot: JSONObject,
        val replayed: Boolean,
    )

    /**
     * Owns live policy session state, capability intersection, bounded `requestId` deduplication,
     * revision slot-map history (for immutable dispatch-time `readConnections`), atomic `ReloadRouting`,
     * probe permits, and F3 background endpoint recovery under [runtimeLock].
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
            const val MAX_REPLAY_ENTRIES = 256
            const val MAX_REVISION_HISTORY = 64
        }

        val probeCoordinator = ProbePermitCoordinator(
            sessionProvider = { bridge.activeCoreSessionId() },
            networkGenerationProvider = { bridge.socketPathGeneration() },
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

        private data class ReplayRequestKey(
            val expectedSession: String?,
            val expectedRevision: Long?,
            val expectedGroupGeneration: Long?,
            val groupId: String,
            val memberId: String,
        )

        private data class ReplayEntry(
            val payloadKey: ReplayRequestKey,
            val ack: JSONObject,
            val compensated: Boolean = false,
            val failureCode: String? = null,
        )

        private var activeManifest: JSONObject? = null
        private val revisionSlotMaps = object : LinkedHashMap<Long, PolicyRouting.PolicySlotMap>(16, 0.75f, false) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Long, PolicyRouting.PolicySlotMap>) = size > MAX_REVISION_HISTORY
        }
        private val replayCache = object : LinkedHashMap<String, ReplayEntry>(32, 0.75f, false) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, ReplayEntry>) = size > MAX_REPLAY_ENTRIES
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
            val annotated = annotateSnapshotLocked(rawSnap)
            latestSnapshot = annotated
            syncManualSelectionsLocked(annotated)
            endpointRecovery.arm(session, networkGeneration, failedTargets, now, online, doze)
            annotated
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
            val annotated = annotateSnapshotLocked(rawSnap)
            latestSnapshot = annotated
            syncManualSelectionsLocked(annotated)
            endpointRecovery.updateMembership(session, activeMemberKeys, failedTargets, now, online)
            annotated
        }

        fun readPolicyGroups(): JSONObject = synchronized(runtimeLock) {
            if (!policyManaged) throw AppFailure(PolicyRouting.ERR_SESSION_CHANGED)
            val rawSnap = bridge.readPolicyGroups()
            val annotated = annotateSnapshotLocked(rawSnap)
            latestSnapshot = annotated
            syncManualSelectionsLocked(annotated)
            annotated
        }

        /**
         * Live manual policy group member selection without recreating VPN TUN interface or restarting Xray.
         * Enforces bounded per-session `requestId` deduplication BEFORE stale-generation rejection,
         * distinguishes fresh execution from idempotent replay, and fails closed on mismatched payload reuse.
         */
        fun selectPolicyMemberWithReplay(
            groupId: String,
            memberId: String,
            requestId: String,
            expectedSession: String? = null,
            expectedRevision: Long? = null,
            expectedGroupGeneration: Long? = null,
        ): PolicySelectionResult = synchronized(runtimeLock) {
            PolicyRouting.enforceCheckpointForGroupSelection(effectiveCheckpoint)
            if (!policyManaged || activeSessionId.isEmpty()) throw AppFailure(PolicyRouting.ERR_SESSION_CHANGED)
            if (requestId.isEmpty() || requestId.toByteArray(Charsets.UTF_8).size > 128 || requestId.any(Char::isISOControl)) {
                throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
            }
            if (expectedSession != null && expectedSession != activeSessionId) {
                throw AppFailure(PolicyRouting.ERR_SESSION_CHANGED)
            }
            // Key replay identity strictly on stable logical caller inputs BEFORE resolving current
            // revision slot indices or defaulting omitted expectedRevision/expectedGroupGeneration,
            // so replays survive later selections and same-session member reorderings safely.
            val payloadKey = ReplayRequestKey(
                expectedSession = expectedSession,
                expectedRevision = expectedRevision,
                expectedGroupGeneration = expectedGroupGeneration,
                groupId = groupId,
                memberId = memberId,
            )
            replayCache[requestId]?.let { entry ->
                if (entry.payloadKey != payloadKey) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
                if (entry.compensated) throw AppFailure(entry.failureCode ?: "storage_unavailable")
                return@synchronized PolicySelectionResult(entry.ack.copy(), replayed = true)
            }
            val slots = revisionSlotMaps[activeRevision] ?: throw AppFailure(PolicyRouting.ERR_SESSION_CHANGED)
            val groupSlot = slots.groupSlot(groupId)
            if (groupSlot < 0) throw AppFailure(PolicyRouting.ERR_REFERENCE_MISSING)
            val memberSlot = slots.memberSlot(groupSlot, memberId)
            if (memberSlot < 0) throw AppFailure(PolicyRouting.ERR_REFERENCE_MISSING)
            val reqRev = expectedRevision ?: activeRevision
            val currentGen = currentGroupGenerationLocked(groupSlot)
            val reqGen = expectedGroupGeneration ?: currentGen
            if (reqRev != activeRevision) throw AppFailure(PolicyRouting.ERR_REVISION_CONFLICT)
            if (expectedGroupGeneration != null && currentGen >= 0L && expectedGroupGeneration != currentGen) {
                throw AppFailure(PolicyRouting.ERR_REVISION_CONFLICT)
            }

            val rawSnap = bridge.selectPolicyMember(obj(
                "session" to activeSessionId,
                "revision" to reqRev,
                "expectedGroupGeneration" to reqGen,
                "requestId" to requestId,
                "group" to groupSlot,
                "member" to memberSlot,
            ))
            val annotated = annotateSnapshotLocked(rawSnap)
            latestSnapshot = annotated
            syncManualSelectionsLocked(annotated)
            replayCache[requestId] = ReplayEntry(payloadKey, annotated.copy())
            PolicySelectionResult(annotated, replayed = false)
        }

        fun selectPolicyMember(
            groupId: String,
            memberId: String,
            requestId: String,
            expectedSession: String? = null,
            expectedRevision: Long? = null,
            expectedGroupGeneration: Long? = null,
        ): JSONObject = selectPolicyMemberWithReplay(
            groupId, memberId, requestId, expectedSession, expectedRevision, expectedGroupGeneration,
        ).snapshot

        /** Marks a rolled-back / compensated [requestId] so replaying it never returns an applied ack. */
        fun invalidatePolicySelectionReplay(requestId: String, failureCode: String = "storage_unavailable") = synchronized(runtimeLock) {
            replayCache[requestId]?.let { existing ->
                replayCache[requestId] = existing.copy(compensated = true, failureCode = failureCode)
            }
        }

        /** Triggers a coalesced live probe check for an installed fallback or url-test group (no caller URL). */
        fun checkPolicyGroup(
            groupId: String,
            expectedSession: String? = null,
            expectedRevision: Long? = null,
        ): JSONObject = synchronized(runtimeLock) {
            PolicyRouting.enforceCheckpointForGroupSelection(effectiveCheckpoint)
            if (!policyManaged || activeSessionId.isEmpty()) throw AppFailure(PolicyRouting.ERR_SESSION_CHANGED)
            if (expectedSession != null && expectedSession != activeSessionId) {
                throw AppFailure(PolicyRouting.ERR_SESSION_CHANGED)
            }
            val slots = revisionSlotMaps[activeRevision] ?: throw AppFailure(PolicyRouting.ERR_SESSION_CHANGED)
            val groupSlot = slots.groupSlot(groupId)
            if (groupSlot < 0) throw AppFailure(PolicyRouting.ERR_REFERENCE_MISSING)
            val reqRev = expectedRevision ?: activeRevision
            val rawSnap = bridge.checkPolicyGroup(activeSessionId, reqRev, groupSlot)
            val annotated = annotateSnapshotLocked(rawSnap)
            latestSnapshot = annotated
            syncManualSelectionsLocked(annotated)
            annotated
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
            slots.groupMemberServers.forEachIndexed { gSlot, members ->
                val mSlot = members.indexOf(serverRef)
                if (mSlot >= 0) {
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
                        val annotated = annotateSnapshotLocked(rawSnap)
                        latestSnapshot = annotated
                        syncManualSelectionsLocked(annotated)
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
            replayCache.clear()
            liveManualSelections.clear()
            endpointRecovery.clear()
        }

        private fun currentGroupGenerationLocked(groupSlot: Int): Long =
            latestSnapshot?.objects("groups")?.firstOrNull { it.optInt("slot", -1) == groupSlot }?.optLong("generation", -1L) ?: -1L

        private fun annotateSnapshotLocked(raw: JSONObject): JSONObject {
            val out = raw.copy()
            val rev = out.optLong("revision", activeRevision)
            val slots = revisionSlotMaps[rev] ?: revisionSlotMaps[activeRevision]
            val groups = out.optJSONArray("groups") ?: return out
            for (i in 0 until groups.length()) {
                val g = groups.optJSONObject(i) ?: continue
                val gSlot = g.optInt("slot", i)
                slots?.groupIds?.getOrNull(gSlot)?.let { g.put("groupId", it) }
                val activeSlot = if (g.has("active") && !g.isNull("active")) g.optInt("active", -1) else -1
                if (activeSlot >= 0) {
                    slots?.memberId(gSlot, activeSlot)?.let { g.put("activeMemberId", it) }
                }
                val members = g.optJSONArray("members") ?: continue
                for (j in 0 until members.length()) {
                    val m = members.optJSONObject(j) ?: continue
                    val mSlot = m.optInt("slot", j)
                    slots?.memberId(gSlot, mSlot)?.let { m.put("memberId", it) }
                    slots?.serverFor(gSlot, mSlot)?.let { (sub, node) ->
                        m.put("server", obj("subscriptionId" to sub, "nodeId" to node))
                    }
                }
            }
            return out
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
    var coreNodes: Map<String, String>? = null
        private set
    /** What the running core was started with, for a provider group's missing servers to be restored into ([restore]): its
     *  config, its selected server and backups, and the revision of each server's config. Null while none runs. */
    @Volatile var providerSelector = false
        private set
    @Volatile private var coreStart: CoreStart? = null
    /** The server a provider group's core uses when it is not the selected one ([Repository] reads the core); null otherwise. */
    @Volatile var activeNode: String? = null
    /** Whether a check of [id] goes through the running core: it is the server that core uses. */
    fun usesRunningCore(catalog: Catalog, id: String) = running && (activeNode ?: catalog.selected) == id
    internal class CoreStart(val config: JSONObject, val selected: String, val backups: List<String>, val revisions: Map<String, String>)
    /** What the running core's start applied for its server endpoints; a restart replaces it, so it also tells one running
     *  core from the next. Null while none runs. */
    @Volatile var endpoints: EndpointTable? = null
        private set
    /** Whether a per-app target server's hostname failed resolution when the running core started. */
    @Volatile var perAppTargetUnresolved = false
        private set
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
        readLink = { network -> connectivity.getLinkProperties(network)?.let { ResolverLink(it.dnsServers, it.isPrivateDnsActive, it.privateDnsServerName) } },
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
        val config = compiled.config
        val endpoints = physicalEndpoints(compiled)
        val owners = Automation.ruleSetOwners(config, Automation.coreServers(compiled.failover, backups))
        val assetDirectory = assets.directory(catalog.routeFor(id)?.string("assetRevision") ?: "")
        val (mappings, failed) = mappings(config, endpoints, assetDirectory) { endpoint ->
            if (compiled.policyManifest != null) endpoint.string("ownerKind", "defaultPrimary") != "defaultPrimary"
            else Automation.endpointOutbound(config, endpoint) in owners
        }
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
    private fun physicalEndpoints(compiled: Catalog.CompiledTunnel): List<JSONObject> {
        val request = if (compiled.policyManifest != null) {
            obj("configUtf8" to compiled.configUtf8, "policyManifest" to compiled.policyManifest).apply {
                compiled.failover?.let { put("failover", it) }
            }
        } else {
            obj("config" to compiled.config)
        }
        return Native.domain("profileEndpoints", request).objects("endpoints").filter { it.optBoolean("physical") }
    }
    /** What the hosts of the DNS each of a tunnel's [endpoints] is found under say of its name, by the endpoint's address
     *  path: a backup under a rule set has that rule set's ([Automation.endpointSections]). Sections belonging solely to
     *  backups/policy members isolate matcher errors into the returned failed-paths set instead of aborting primary startup. */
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
    fun prepare(
        catalog: Catalog,
        id: String,
        inboundAuth: JSONObject? = null,
        answers: Map<String, Result<List<InetAddress>>> = emptyMap(),
        bulk: Boolean = false,
        allowPolicy: Boolean = true,
    ): JSONObject = prepareTunnel(catalog, id, inboundAuth, answers, emptyList(), bulk, allowPolicy = allowPolicy).config
    /** A config with its addresses, exact UTF-8 bytes, optional re-prepared manifest/slotMap, failover plan,
     *  endpoint table, and F3 failed retryable endpoint targets. */
    private class Prepared(
        val config: JSONObject,
        val configUtf8: String,
        val policyManifest: JSONObject?,
        val slotMap: PolicyRouting.PolicySlotMap?,
        val core: CorePlan?,
        val endpoints: EndpointTable,
        val failedTargets: List<EndpointRecoveryBackoff.Target>,
        val activeMemberKeys: Set<String>,
        val perAppTargetUnresolved: Boolean = false,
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
     *  name has no address, as a closed outbound, and not without its own server. */
    private fun prepareTunnel(
        catalog: Catalog,
        id: String,
        inboundAuth: JSONObject?,
        answers: Map<String, Result<List<InetAddress>>>,
        backups: List<String>,
        bulk: Boolean = false,
        revisionOverride: Long? = null,
        allowPolicy: Boolean = true,
    ): Prepared {
        val compiled = catalog.compileTunnelWithPolicy(id, backups, app, inboundAuth, revisionOverride = revisionOverride, allowPolicy = allowPolicy)
        val config = compiled.config
        val failover = compiled.failover
        val manifest = compiled.policyManifest
        val endpoints = physicalEndpoints(compiled)
        val resolved = JSONObject(); val unavailable = ArrayList<String>()
        val settings = catalog.settings
        // A backup's, policy group member's, or fixed policy server's endpoint is reached as its own settings/strategy say.
        val owners = Automation.ruleSetOwners(config, Automation.coreServers(failover, backups))
        val assetDirectory = assets.directory(catalog.routeFor(id)?.string("assetRevision") ?: "")
        val (mappings, failedMappings) = mappings(config, endpoints, assetDirectory) { endpoint ->
            if (manifest != null) endpoint.string("ownerKind", "defaultPrimary") != "defaultPrimary"
            else Automation.endpointOutbound(config, endpoint) in owners
        }
        fun reachedAs(endpoint: JSONObject): JSONObject =
            reachedSettingsForEndpoint(endpoint, catalog, compiled, owners, id, settings)
        // The names nobody looked up are asked together: one after another, each would wait 5 s for a DNS that does not answer.
        val resolvable = endpoints.filter { it.getString("addressPath") !in failedMappings }
        val known = lookupNames(resolvable, mappings).filter { it !in answers }.let { if (it.isEmpty()) answers else answers + lookUp(it, bulk = bulk).await() }
        // Where optional outbounds are in the config ("/outbounds/<index>/…"): their lookup failure does not mark primary startup as unanswered.
        val optionalPaths = (owners.keys + perAppOnlyOutboundTags(config)).let { tags ->
            if (tags.isEmpty()) emptyList() else config.objects("outbounds").withIndex().filter { it.value.string("tag") in tags }.map { "/outbounds/${it.index}/" } }
        val pin = settings.getBoolean("resolveServer")
        var unanswered: java.net.UnknownHostException? = null
        val failedTargets = mutableListOf<EndpointRecoveryBackoff.Target>()
        val optionalEndpointMembers = mutableListOf<Pair<String, String>>()
        val entries = endpoints.map { endpoint ->
            val path = endpoint.getString("addressPath")
            val reachedSetting = reachedAs(endpoint)
            val mapping = mappings[path] ?: JSONObject()
            val host = mapping.string("alias", endpoint.getString("host"))
            val hints = if (mapping.has("addresses")) mapping.strings("addresses") else endpoint.strings("addresses")
            val blocked = mapping.optBoolean("blocked")
            val fixed = blocked || hints.isNotEmpty() || runCatching { Settings.numericAddress(host) }.isSuccess
            val ownerTag = endpoint.string("outboundTag").ifEmpty { Automation.endpointOutbound(config, endpoint).orEmpty() }
            val memberKey = endpointMemberKey(endpoint, compiled, ownerTag)
            val isOptional = if (manifest != null) endpoint.string("ownerKind", "defaultPrimary") != "defaultPrimary" else optionalPaths.any(path::startsWith)
            if (isOptional) optionalEndpointMembers.add(ownerTag to memberKey)
            var selected: InetAddress? = null; var closed: String? = null
            if (path in failedMappings) {
                unavailable.add(path)
                closed = "noAddress"
                if (isOptional && !fixed) failedTargets.add(EndpointRecoveryBackoff.Target(path, host, ownerTag, memberKey, retryable = true))
            } else {
                try {
                    selected = addresses(endpoint, reachedSetting, mapping, known, bulk = bulk).first()
                    resolved.put(path, selected.hostAddress)
                } catch (error: Exception) {
                    unavailable.add(path)
                    closed = when { blocked -> "blocked"; lookupFailed(error) -> "lookup"; else -> "noAddress" }
                    if (isOptional && !blocked && !fixed) {
                        failedTargets.add(EndpointRecoveryBackoff.Target(path, host, ownerTag, memberKey, retryable = true))
                    }
                    if (unanswered == null && lookupFailed(error) && !isOptional) unanswered = java.net.UnknownHostException(endpoint.getString("host"))
                }
            }
            endpoint to EndpointTable.Entry(path, host, selected, preference(reachedSetting), endpoint.string("domainStrategy"), pin, fixed, false, closed)
        }
        // A blocked or fixed endpoint cannot recover through another DNS lookup.
        val excluded = entries.mapNotNull { (endpoint, entry) ->
            if (entry.selected == null && (entry.fixed || entry.path in failedMappings)) Automation.endpointOutbound(config, endpoint) else null
        }.toSet()
        val pinHosts = JSONArray(endpoints.filter { it.getString("addressPath") in mappings }.map { it.getString("host") }.distinct())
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
        // domain strategy); elsewhere it keeps the name, which the core looks up itself.
        val table = EndpointTable(entries.map { (endpoint, entry) ->
            val value = (pointer(prepared, entry.path) as? String)?.let { if (endpoint.optBoolean("endpointString")) it.substringBeforeLast(':').removeSurrounding("[", "]") else it }
            entry.copy(written = entry.selected != null && value != null && runCatching { Settings.numericAddress(value) }.isSuccess)
        })
        // A provider's reserve group is checked by the app's own pages, and its reserve servers are named to the core.
        val core = catalog.coreConfig()
        val reserve = core?.strings("reserveNodeIDs").orEmpty().toSet()
        val selector = Automation.corePlan(prepared, failover, id, backups, core?.objects("targets").orEmpty(), transferTargets(),
            reserve, core?.strings("nodeIDs").orEmpty().filter { it != id }, excluded)
        // Only a whole group can start without its entry. Never start a closed balancer without a selector.
        if (selector == null && reserve.isNotEmpty() && failover != null) {
            val entry = failover.objects("members").firstOrNull()?.string("tag")
            if (prepared.objects("outbounds").none { it.string("tag") == entry && it.string("protocol") != "blackhole" })
                throw AppFailure("connection_failed", unanswered)
        }
        // The members the selector holds as missing it asks for again itself: a network move does not restart the core for them.
        val missing = selector?.spec?.strings("missing").orEmpty().toSet()
        val endpointTable = if (missing.isEmpty()) table else EndpointTable(table.entries.map { entry ->
            if (entry.selected == null && Automation.endpointOutbound(config, obj("addressPath" to entry.path)) in missing) entry.copy(managed = true) else entry })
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
            perAppTargetUnresolved = perAppOnlyEndpoint(config, unavailable),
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
        val prepared = prepareTunnel(catalog, catalog.selected, auth, answers, backups)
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
            activeAssets = directory; running = true; sessionAuth = auth; fetchProxy = socksProxy(catalog); this.network = network; this.endpoints = prepared.endpoints; listedUids = uids; perAppTargetUnresolved = prepared.perAppTargetUnresolved
            providerSelector = prepared.core != null && catalog.providerGroup() != null
            coreNodes = prepared.core?.nodes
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
        val prepared = prepareTunnel(catalog, start.selected, sessionAuth, emptyMap(), start.backups); val next = prepared.config
        val outbounds = Automation.restoredOutbounds(start.config, next, wanted)
        if (outbounds.isEmpty()) return
        synchronized(Native.runtimeLock) {
            if (!running || coreStart !== start) return
            Native.call("restoreFailover", obj("outbounds" to JSONArray(outbounds), "restoreToken" to token))
            coreStart = applyRestoredOutbounds(start, next, prepared.endpoints, endpoints, outbounds)
        }
    }
    /** Atomically reloads routing rules/policy manifest under [Native.runtimeLock] without recreating VPN TUN interface. */
    fun reloadRouting(catalog: Catalog, valid: () -> Unit = {}): JSONObject? = synchronized(Native.runtimeLock) {
        if (!running) throw AppFailure("restart_needed")
        val nextRev = if (policy.policyManaged) maxOf(catalog.revision, policy.activeRevision + 1L) else null
        val backups = catalog.coreBackups()
        val prepared = prepareTunnel(catalog, catalog.selected, sessionAuth, emptyMap(), backups, revisionOverride = nextRev)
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
        activePrimaryOutboundTag = updated.activePrimaryOutboundTag
        recoveryContext = RecoveryContext(catalog.copy(), catalog.selected, sessionAuth?.copy(), backups, activeAssets)
        snap
    }
    fun readPolicyGroups(): JSONObject = policy.readPolicyGroups()
    internal fun selectPolicyMemberWithReplay(
        groupId: String,
        memberId: String,
        requestId: String,
        expectedSession: String? = null,
        expectedRevision: Long? = null,
        expectedGroupGeneration: Long? = null,
    ): PolicySelectionResult = policy.selectPolicyMemberWithReplay(groupId, memberId, requestId, expectedSession, expectedRevision, expectedGroupGeneration)
    fun selectPolicyMember(
        groupId: String,
        memberId: String,
        requestId: String,
        expectedSession: String? = null,
        expectedRevision: Long? = null,
        expectedGroupGeneration: Long? = null,
    ): JSONObject = policy.selectPolicyMember(groupId, memberId, requestId, expectedSession, expectedRevision, expectedGroupGeneration)
    internal fun invalidatePolicySelectionReplay(requestId: String, failureCode: String = "storage_unavailable") =
        policy.invalidatePolicySelectionReplay(requestId, failureCode)
    fun checkPolicyGroup(groupId: String, expectedSession: String? = null, expectedRevision: Long? = null): JSONObject =
        policy.checkPolicyGroup(groupId, expectedSession, expectedRevision)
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
                val prepared = prepareTunnel(liveCatalog, ctx.selectedId, ctx.auth, answers, ctx.backups, revisionOverride = nextRevision)
                RepreparedRecovery(
                    config = prepared.config,
                    configUtf8 = prepared.configUtf8,
                    policyManifest = prepared.policyManifest,
                    slotMap = prepared.slotMap,
                    core = prepared.core,
                    endpoints = prepared.endpoints,
                    failedTargets = prepared.failedTargets,
                    perAppTargetUnresolved = prepared.perAppTargetUnresolved,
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
                    activePrimaryOutboundTag = updated.activePrimaryOutboundTag
                }
                recoveryContext?.let { cur ->
                    val liveCatalog = cur.catalog.copy()
                    policy.manualSelectionsSnapshot().forEach { (gid, mid) ->
                        liveCatalog.policyGroups.firstOrNull { it.string("id") == gid }?.put("selectedMemberId", mid)
                    }
                    recoveryContext = cur.copy(catalog = liveCatalog)
                }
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
            running = false; activeAssets = ""; fetchProxy = null; sessionAuth = null; listedUids = null; endpoints = null; coreNodes = null; perAppTargetUnresolved = false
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
            val address = addresses(endpoint, nodeSettings(catalog, id), mapping, bulk = true).first()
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
        val args = target.copy().put("protocol", if (usesRunningCore(catalog, id)) "activeProxy" else "proxy").put("timeout", 8).put("transfer", true)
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
