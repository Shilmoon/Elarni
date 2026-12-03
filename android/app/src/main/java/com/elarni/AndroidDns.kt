package com.elarni

import java.net.Inet6Address
import java.net.InetAddress

/** The DNS servers the core's own lookups ask, in order, as the core's SetDNS takes them: up to three of the physical
 *  network's servers ([network]) and the bootstrap server, the network's first with the default bootstrap server
 *  ([useDefault]), the bootstrap server first when the user set one. The core falls back from one to the next. */
internal fun androidResolverServers(bootstrap: InetAddress, useDefault: Boolean, network: List<InetAddress>): String {
    val networkServers = network.asSequence()
        .filterNot { it.isAnyLocalAddress || it.isLoopbackAddress || it.isMulticastAddress }
        .filterNot { it is Inet6Address && it.isLinkLocalAddress && it.scopeId == 0 }
        .mapNotNull(InetAddress::getHostAddress)
        .distinct()
        .take(3)
        .toList()
    val fallback = requireNotNull(bootstrap.hostAddress)
    val ordered = if (useDefault) networkServers + fallback else listOf(fallback) + networkServers
    return ordered.distinct().joinToString(",") { if (':' in it) "[$it]:53" else "$it:53" }
}

/** What a network's link says about DNS: its [servers], in the order they are asked, and its Private DNS ([privateDnsActive],
 *  the strict mode's [privateDnsServer]). A change reaches the app ([NetworkWatch.dns]) but is no change of the core's path. */
internal fun dnsSignature(servers: List<InetAddress>, privateDnsActive: Boolean, privateDnsServer: String?) =
    servers.joinToString(",") { it.hostAddress.orEmpty() } + " private:$privateDnsActive:${privateDnsServer.orEmpty()}"

/** The strict Private DNS provider Home names, which apps ask instead of the tunnel's DNS: only while connected in VPN mode,
 *  and not once the user hid the notice for that provider ([hidden]). */
internal fun privateDnsNotice(connection: String, vpn: Boolean, host: String?, hidden: Set<String>): String? =
    host?.takeIf { connection == "connected" && vpn && it.isNotBlank() && it !in hidden }
