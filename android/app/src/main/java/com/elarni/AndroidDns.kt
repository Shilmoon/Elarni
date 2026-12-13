package com.elarni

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

/** The servers System DNS asks (the core's SetSystemDNS): the physical network's own, up to three, and never the bootstrap
 *  server, which knows none of the names only the network knows. None with Private DNS on ([privateDns]): Android sends the
 *  network's lookups over TLS, and these would go in plain text. None when the physical network is not reliably identified
 *  ([identified]): its servers may be another network's. Without servers the names listed for System DNS go to the profile's
 *  resolvers, as every other name does. */
internal fun androidSystemServers(network: List<InetAddress>, privateDns: Boolean = false, identified: Boolean = true): String =
    networkServers(network, privateDns, identified).joinToString(",", transform = ::endpoint)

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

/** Serializes the core's resolver installation, fast-path updates on network and link changes, and removal ([reset]),
 *  generic over the network [N] so JVM tests need no Android. Guarded by its own short-lived lock — never
 *  [Native.runtimeLock] or the repository's mutex — so a Private DNS change or default-network move takes effect at once
 *  even while a start prepares or server checks hold the repository lock. */
internal class ResolverState<N>(
    private val currentNetwork: () -> N?,
    private val readLink: (N) -> ResolverLink?,
    private val apply: (String) -> Unit,
    private val clear: () -> Unit,
    /** Gives System DNS the network's own servers ([androidSystemServers]), "" for none; [clear] removes them too. */
    private val applySystem: (String) -> Unit = {},
) {
    private val resolverLock = Any()
    private var installed = false
    private var network: N? = null
    private var servers: String? = null
    private var systemServers: String? = null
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
            installed = false
            network = null
            servers = null
            systemServers = null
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
        reapplySystem(target != network, androidSystemServers(link?.dnsServers.orEmpty(), privateDns = link?.privateDnsActive == true, identified = identified))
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

    /** Gives System DNS [next] when it changed; a list the core refuses leaves System DNS without servers. */
    private fun reapplySystem(moved: Boolean, next: String) {
        if (next == systemServers && (!moved || next.isEmpty())) return
        systemServers = runCatching { applySystem(next); next }.getOrElse { runCatching { applySystem("") }; "" }
    }
}

/** The strict Private DNS provider Home names, which apps ask instead of the tunnel's DNS: only while connected in VPN mode,
 *  and not once the user hid the notice for that provider ([hidden]). */
internal fun privateDnsNotice(connection: String, vpn: Boolean, host: String?, hidden: Set<String>): String? =
    host?.takeIf { connection == "connected" && vpn && it.isNotBlank() && it !in hidden }
