package com.elarni

import java.net.Inet6Address
import java.net.InetAddress

/** The DNS servers the core's own lookups ask, in order, as the core's SetDNS takes them: up to three of the physical
 *  network's servers ([network]) and the bootstrap server, the network's first with the default bootstrap server
 *  ([useDefault]), the bootstrap server first when the user set one. The core falls back from one to the next. With Private
 *  DNS on ([privateDns]), strict or opportunistic, the bootstrap server alone: the network's servers would get the core's
 *  lookups in plain text, which Android sends them over TLS. */
internal fun androidResolverServers(bootstrap: InetAddress, useDefault: Boolean, network: List<InetAddress>, privateDns: Boolean = false): String {
    val networkServers = network.asSequence().filter { !privateDns }
        .filterNot { it.isAnyLocalAddress || it.isLoopbackAddress || it.isMulticastAddress }
        .filterNot { it is Inet6Address && it.isLinkLocalAddress && it.scopeId == 0 }
        .mapNotNull(::numericHost)
        .distinct()
        .take(3)
        .toList()
    val fallback = requireNotNull(numericHost(bootstrap))
    val ordered = if (useDefault) networkServers + fallback else listOf(fallback) + networkServers
    return ordered.distinct().joinToString(",") { if (':' in it) "[$it]:53" else "$it:53" }
}

/** [address] in text the core parses: a scoped IPv6 address names its interface by number ("fe80::1%3"), as Go may not
 *  find an interface by the name Android writes. */
private fun numericHost(address: InetAddress): String? =
    if (address is Inet6Address && address.scopeId != 0) InetAddress.getByAddress(address.address).hostAddress?.let { "$it%${address.scopeId}" }
    else address.hostAddress

/** What a network's link says about DNS: its [servers], in the order they are asked, and its Private DNS ([privateDnsActive],
 *  the strict mode's [privateDnsServer]). A change reaches the app ([NetworkWatch.dns]) but is no change of the core's path. */
internal fun dnsSignature(servers: List<InetAddress>, privateDnsActive: Boolean, privateDnsServer: String?) =
    servers.joinToString(",") { it.hostAddress.orEmpty() } + " private:$privateDnsActive:${privateDnsServer.orEmpty()}"

/** Whether a change of the DNS servers or Private DNS of network [changed] re-applies the running core's resolver at once
 *  ([Engine.resolverLinkChanged]): a core runs ([running]) and its resolver follows that network ([followed]). */
internal fun resolverFollows(running: Boolean, followed: Long?, changed: Long) = running && followed == changed

/** The strict Private DNS provider Home names, which apps ask instead of the tunnel's DNS: only while connected in VPN mode,
 *  and not once the user hid the notice for that provider ([hidden]). */
internal fun privateDnsNotice(connection: String, vpn: Boolean, host: String?, hidden: Set<String>): String? =
    host?.takeIf { connection == "connected" && vpn && it.isNotBlank() && it !in hidden }
