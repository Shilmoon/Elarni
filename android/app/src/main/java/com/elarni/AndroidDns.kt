package com.elarni

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import org.json.JSONObject
import java.net.Inet6Address
import java.net.InetAddress

/** The DNS servers the core's own lookups ask, in order, as the core's SetDNS takes them: up to three of the physical
 *  network's servers ([network]) and the bootstrap server, the network's first with the default bootstrap server
 *  ([useDefault]), the bootstrap server first when the user set one. The core falls back from one to the next. With Private
 *  DNS on ([privateDns]), strict or opportunistic, or when the underlying physical network is not reliably identified
 *  ([identified], e.g. inside the app's own VPN), the bootstrap server alone: the network's servers would get the core's
 *  lookups in plain text when Android sends them over TLS (or protected sockets leave over another network). */
internal fun androidResolverServers(bootstrap: InetAddress, useDefault: Boolean, network: List<InetAddress>,
    privateDns: Boolean = false, identified: Boolean = true): String {
    val networkServers = networkServers(network, privateDns, identified)
    val fallback = requireNotNull(numericHost(bootstrap))
    val ordered = if (useDefault) networkServers + fallback else listOf(fallback) + networkServers
    return ordered.distinct().joinToString(",", transform = ::endpoint)
}

/** Up to three of the physical network's usable [network] servers, in numeric text; none with Private DNS or unidentified. */
private fun networkServers(network: List<InetAddress>, privateDns: Boolean, identified: Boolean): List<String> =
    network.asSequence().filter { identified && !privateDns }
        .filterNot { it.isAnyLocalAddress || it.isLoopbackAddress || it.isMulticastAddress }
        .filterNot { it is Inet6Address && it.isLinkLocalAddress && it.scopeId == 0 }
        .mapNotNull(::numericHost)
        .distinct()
        .take(3)
        .toList()

private fun endpoint(host: String) = if (':' in host) "[$host]:53" else "$host:53"

/** [address] in text the core parses: a scoped IPv6 address names its interface by number ("fe80::1%3"), as Go may not
 *  find an interface by the name Android writes. */
private fun numericHost(address: InetAddress): String? =
    if (address is Inet6Address && address.scopeId != 0) InetAddress.getByAddress(address.address).hostAddress?.let { "$it%${address.scopeId}" }
    else address.hostAddress

/** What a network's link says about DNS: its [servers], in the order they are asked, and its Private DNS ([privateDnsActive],
 *  the strict mode's [privateDnsServer]). A change reaches the app ([NetworkWatch.dns]) but is no change of the core's path. */
internal fun dnsSignature(servers: List<InetAddress>, privateDnsActive: Boolean, privateDnsServer: String?) =
    servers.joinToString(",") { it.hostAddress.orEmpty() } + " private:$privateDnsActive:${privateDnsServer.orEmpty()}"

/** Whether a change of the DNS servers or Private DNS of network [changed] re-applies the core's resolver at once
 *  ([Engine.resolverLinkChanged]): a resolver is installed ([installed]) and follows that network ([followed]). */
internal fun <N> resolverFollows(installed: Boolean, followed: N?, changed: N) = installed && followed != null && followed == changed

/** What a physical network's link tells the core's resolver: its [dnsServers], whether [privateDnsActive] (strict or
 *  opportunistic), and the strict [privateDnsServer] provider name, if any. */
internal data class ResolverLink(val dnsServers: List<InetAddress>, val privateDnsActive: Boolean, val privateDnsServer: String?)

/** The Private DNS provider the per-app rules of [settings] let Android's resolver reach, empty for none. "Only listed apps"
 *  leaves the resolver out of the VPN, and with a provider set it is the resolver that connects to it for every app. Null
 *  when nothing tells the provider: [link] reads the default network's, and there is none without a network. */
internal fun privateDnsRoute(settings: JSONObject, link: () -> ResolverLink?): String? {
    if (!settings.optBoolean("xrayTunEnabled") || settings.optString("perAppMode") != "proxyOnly") return ""
    return link()?.let { link -> link.privateDnsServer?.takeIf { link.privateDnsActive }.orEmpty() }
}

/** The DNS settings of this app's default network, null without one. */
internal fun defaultLink(context: Context): ResolverLink? {
    val connectivity = context.getSystemService(ConnectivityManager::class.java)
    return connectivity.activeNetwork?.let(connectivity::getLinkProperties)?.resolverLink()
}
internal fun LinkProperties.resolverLink() = ResolverLink(dnsServers, isPrivateDnsActive, privateDnsServerName)

/** Serializes the core's resolver installation, fast-path updates on network and link changes, and removal ([reset]),
 *  generic over the network [N] so JVM tests need no Android. Guarded by its own short-lived lock — never
 *  [Native.runtimeLock] or the repository's mutex — so a Private DNS change or default-network move takes effect at once
 *  even while a start prepares or server checks hold the repository lock. */
internal class ResolverState<N>(
    private val currentNetwork: () -> N?,
    private val readLink: (N) -> ResolverLink?,
    private val apply: (String) -> Unit,
    private val clear: () -> Unit,
    /** Binds System DNS to the identified physical network's own resolver ([SystemDnsAsker]), null for none. */
    private val applySystem: (N?) -> Unit = {},
) {
    private val resolverLock = Any()
    private var installed = false
    private var network: N? = null
    private var servers: String? = null
    /** Whether System DNS was bound since [install], to [systemNetwork] with the DNS of [systemDns]. */
    private var systemBound = false
    private var systemNetwork: N? = null
    private var systemDns: String? = null
    private var bootstrap: InetAddress? = null
    private var useDefault = true
    /** The strict Private DNS provider of the identified physical network the installed resolver follows, which apps ask
     *  instead of the tunnel's DNS; null otherwise. Read by the repository's publish. */
    @Volatile var privateDnsHost: String? = null
        private set

    /** Installs the resolver for the current identified physical network ([Engine.start]). */
    fun install(bootstrap: InetAddress, useDefault: Boolean) = synchronized(resolverLock) {
        reapply(currentNetwork(), bootstrap, useDefault)
        installed = true
    }

    /** Removes the resolver ([Engine.halt]): later callbacks see it is not installed and do nothing. */
    fun reset() = synchronized(resolverLock) {
        try { clear() }
        finally {
            if (systemNetwork != null) runCatching { applySystem(null) }
            installed = false
            network = null
            servers = null
            systemBound = false
            systemNetwork = null
            systemDns = null
            bootstrap = null
            useDefault = true
            privateDnsHost = null
        }
    }

    /** Whether the installed resolver currently follows [candidate]. */
    fun follows(candidate: N): Boolean = synchronized(resolverLock) {
        resolverFollows(installed, network, candidate)
    }

    /** Re-applies the installed resolver for the current identified physical network (repository pass), keeping the
     *  bootstrap server and order installed at start. A list the core refuses keeps the one it has. */
    fun update() = networkChanged()

    /** The default network moved or went: re-applies the installed resolver immediately with its last bootstrap server,
     *  outside the repository's and runtime locks. */
    fun networkChanged() = synchronized(resolverLock) {
        val server = bootstrap
        if (installed && server != null) runCatching { reapply(currentNetwork(), server, useDefault) }
    }

    /** [changed]'s DNS servers or Private DNS changed: when the installed resolver follows it, re-applies immediately
     *  for the current identified physical network. Returns whether the resolver or Private DNS host changed. */
    fun linkChanged(changed: N): Boolean = synchronized(resolverLock) {
        val server = bootstrap
        if (server != null && resolverFollows(installed, network, changed))
            runCatching { reapply(currentNetwork(), server, useDefault) }.getOrDefault(false)
        else false
    }

    private fun reapply(target: N?, bootstrap: InetAddress, useDefault: Boolean): Boolean {
        val identified = target != null
        val link = target?.let(readLink)
        val previousHost = privateDnsHost
        val nextHost = link?.takeIf { it.privateDnsActive }?.privateDnsServer
        val nextServers = androidResolverServers(bootstrap, useDefault,
            link?.dnsServers.orEmpty(), privateDns = link?.privateDnsActive == true, identified = identified)
        // First, and apart: System DNS never keeps asking a network that was left, whatever the core says to the list below.
        reapplySystem(target?.takeIf { link != null }, link)
        if (target == network && nextServers == servers) {
            privateDnsHost = nextHost
            this.bootstrap = bootstrap
            this.useDefault = useDefault
            return nextHost != previousHost
        }
        apply(nextServers)
        privateDnsHost = nextHost
        this.bootstrap = bootstrap
        this.useDefault = useDefault
        network = target
        servers = nextServers
        return true
    }

    /** Binds System DNS to [next], the identified physical network, or none, when the network or its DNS ([link]: servers,
     *  Private DNS mode or host) changed: a new binding ends the questions of the last one, so no answer of a network left or
     *  of its earlier DNS is taken. A network that cannot be bound leaves System DNS without one. */
    private fun reapplySystem(next: N?, link: ResolverLink?) {
        val dns = link?.let { dnsSignature(it.dnsServers, it.privateDnsActive, it.privateDnsServer) }
        if (systemBound && next == systemNetwork && (next == null || dns == systemDns)) return
        systemBound = true
        systemDns = dns
        systemNetwork = runCatching { applySystem(next); next }.getOrElse { runCatching { applySystem(null) }; null }
    }
}

/** The resolver of one physical [network] as System DNS asks it (the core's SystemDNSNetwork): each question goes to
 *  [query] (Android's DnsResolver.rawQuery on that Network, which applies the network's Private DNS) and is answered,
 *  failed or cancelled once. [close] (another network, a DNS change of this one, the core's stop) cancels every open
 *  question and fails any asked later without asking the network. Generic over [N] so JVM tests need no Android. */
internal class SystemDnsAsker<N>(
    private val network: N,
    /** Sends a whole DNS message on the network; calls one of its callbacks once, and returns what cancels it. */
    private val query: (N, ByteArray, (ByteArray) -> Unit, () -> Unit) -> (() -> Unit),
    private val answer: (Long, ByteArray) -> Unit,
    private val failed: (Long) -> Unit,
) {
    private val lock = Any()
    /** The open questions and what cancels each; null until the network's query call returned it. */
    private val open = HashMap<Long, (() -> Unit)?>()
    /** Questions cancelled before their query call returned: cancelled on the network once it has. */
    private val cancelledEarly = HashSet<Long>()
    private var closed = false

    fun ask(id: Long, question: ByteArray) {
        val accepted = synchronized(lock) { if (!closed) open[id] = null; !closed }
        if (!accepted) return failed(id)
        val cancel = try {
            query(network, question, { reply -> if (finish(id)) answer(id, reply) }, { if (finish(id)) failed(id) })
        } catch (_: Exception) {
            synchronized(lock) { cancelledEarly.remove(id) }
            if (finish(id)) failed(id)
            return
        }
        val cancelNow = synchronized(lock) {
            when {
                open.containsKey(id) -> { open[id] = cancel; false }
                else -> cancelledEarly.remove(id)
            }
        }
        if (cancelNow) cancel()
    }

    fun cancel(id: Long) {
        val cancel = synchronized(lock) {
            if (!open.containsKey(id)) return
            open.remove(id).also { if (it == null) cancelledEarly += id }
        }
        cancel?.invoke()
    }

    fun close() {
        val cancels = synchronized(lock) {
            closed = true
            open.forEach { (id, cancel) -> if (cancel == null) cancelledEarly += id }
            open.values.filterNotNull().also { open.clear() }
        }
        cancels.forEach { it() }
    }

    /** Ends the open question [id]; false when it ended already (answered, failed or cancelled). */
    private fun finish(id: Long): Boolean = synchronized(lock) { open.containsKey(id).also { if (it) open.remove(id) } }
}

/** The strict Private DNS provider Home names, which apps ask instead of the tunnel's DNS: only while connected in VPN mode,
 *  and not once the user hid the notice for that provider ([hidden]). */
internal fun privateDnsNotice(connection: String, vpn: Boolean, host: String?, hidden: Set<String>): String? =
    host?.takeIf { connection == "connected" && vpn && it.isNotBlank() && it !in hidden }
