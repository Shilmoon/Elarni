package com.elarni

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/** What a start of the running core applied for each of its server endpoints ([Engine.prepare]): kept so that the network
 *  it started on leaving can be checked against the next one ([NetworkMove]) instead of restarting the core. */
class EndpointTable(val entries: List<Entry>) {
    /** One endpoint at [path] in the config: [host], the name looked up (a host mapping's alias or the server's own name);
     *  [selected], the address the start chose, null when it closed the outbound for the reason in [closed] ("blocked" by a
     *  host mapping, "lookup" without an answer, "noAddress" without one the policy allows). The policy: the family
     *  [preference] and the outbound's [strategy]; [pinned], "Resolve server until reconnect"; [fixed], addresses that are the
     *  same on every network (a host mapping's or the profile's own, a numeric server address, or a blocked name); [written],
     *  whether the config the core runs holds [selected] instead of the name, which the core otherwise looks up itself. */
    data class Entry(val path: String, val host: String, val selected: InetAddress?, val preference: String, val strategy: String,
        val pinned: Boolean, val fixed: Boolean, val written: Boolean, val closed: String?)
    /** The names to look up on the next network: those whose answer can change the decision. */
    fun names() = entries.filter { !it.fixed && (it.selected == null || it.written && !it.pinned) }.map { it.host }.distinct()
}

/** Whether the core restarts after the network it started on left. A restart resets every connection the core carries, so
 *  only an endpoint that cannot work on the new network takes one, and only when a restart would give it another address. */
object NetworkMove {
    /** A route of the new network to [prefix]/[bits]. */
    data class Route(val prefix: InetAddress, val bits: Int)
    /** What the new network's link offers: its [addresses], unicast [routes], and whether [nat64] (464XLAT) carries IPv4
     *  over an IPv6-only link, whose IPv4 route is on a link Android does not list. */
    class Link(val addresses: List<InetAddress>, val routes: List<Route>, val nat64: Boolean) {
        fun routes(address: InetAddress): Boolean {
            val routed = routes.any { it.prefix.javaClass == address.javaClass && contains(it, address) }
            return when (address) {
                is Inet4Address -> routed && addresses.any { it is Inet4Address } || nat64
                else -> routed && addresses.any { it is Inet6Address && (!it.isLinkLocalAddress || address.isLinkLocalAddress) }
            }
        }
        private fun contains(route: Route, address: InetAddress): Boolean {
            val prefix = route.prefix.address; val bytes = address.address
            for (bit in 0 until route.bits.coerceAtMost(bytes.size * 8)) {
                val mask = 0x80 ushr (bit % 8)
                if ((prefix[bit / 8].toInt() and mask) != (bytes[bit / 8].toInt() and mask)) return false
            }
            return true
        }
    }

    /** Why the core restarts on the network [link] describes, given the [answers] its resolver gave for [EndpointTable.names],
     *  or null to keep it running. It restarts when (i) an address the config holds cannot work there: its family has no route
     *  there, or it is private, link-local, ULA or shared (CGNAT) and the new network answers otherwise; or (ii) an outbound the
     *  start closed now resolves. Either only when the address a start would take, the first the policy allows, routes on the
     *  new link: an IPv4-only answer on IPv6-only mobile data without 464XLAT would restart every flow for an endpoint that
     *  still cannot work. An unchanged address, an answer that still holds it, a public address that changed (geo DNS),
     *  "Resolve server until reconnect" and static mappings keep it, as does a failed lookup. Recovery settings play no part. */
    fun restartReason(table: EndpointTable, answers: Map<String, Result<List<InetAddress>>>, link: Link): String? {
        for (entry in table.entries) {
            if (entry.fixed) continue
            val answer = answers[entry.host]?.getOrNull() ?: continue
            val usable = Engine.select(answer, entry.preference, entry.strategy)
            // A restart takes the first address, as the start did.
            val next = usable.firstOrNull()?.takeIf(link::routes) ?: continue
            val selected = entry.selected ?: return "closed outbound ${entry.path} resolves"
            if (entry.pinned || !entry.written) continue
            // The same address again would change nothing.
            if (next == selected) continue
            if (!link.routes(selected)) return "no route for ${entry.path}"
            if (local(selected) && selected !in usable) return "local address of ${entry.path} not on this network"
        }
        return null
    }

    /** Private (RFC 1918), link-local, shared (RFC 6598, CGNAT) or unique local (ULA): reachable only inside some networks. */
    fun local(address: InetAddress): Boolean {
        val bytes = address.address
        return when (address) {
            is Inet4Address -> address.isSiteLocalAddress || address.isLinkLocalAddress ||
                (bytes[0].toInt() and 0xff) == 100 && (bytes[1].toInt() and 0xc0) == 64
            else -> address.isLinkLocalAddress || (bytes[0].toInt() and 0xfe) == 0xfc
        }
    }
}

/** The lookups of a move check ([Repository.checkMove]) of [table]'s endpoints on the network the core moved to. A name whose
 *  lookup failed there, as one often does while mobile data comes up, stays [pending] and is looked up again, 1 s after that
 *  round and then doubling to 30 s ([delay]); the move is [complete] only once every name answered. Without that, the core
 *  would go on over the new network and an obsolete endpoint would stay until the network left again. Not thread-safe. */
class MoveLookups(val table: EndpointTable) {
    /** The names still to look up on the new network: at first those whose answer can change the decision. */
    var pending: List<String> = table.names()
        private set
    private var retries = 0
    val complete get() = pending.isEmpty()
    /** Takes the [answers] a round of lookups of [pending] gave on the network [link] describes: the reason to restart the
     *  core ([NetworkMove.restartReason]), or null. Names without an answer stay pending. Without the link, which the
     *  network leaving takes, nothing is decided and every name stays pending. */
    fun answered(answers: Map<String, Result<List<InetAddress>>>, link: NetworkMove.Link?): String? {
        link ?: return null
        pending = pending.filter { answers[it]?.isSuccess != true }
        return NetworkMove.restartReason(table, answers, link)
    }
    /** Seconds until the next round of the pending names: 1, 2, 4, 8, 16, then 30. */
    fun delay(): Double = minOf(30.0, (1 shl minOf(retries++, 5)).toDouble())
}

/** What the network callbacks report, without their repeats: registering replays each network's state, and Android sends
 *  capability updates such as signal strength that change nothing the app reads. Networks are their handles. Not
 *  thread-safe: callers serialize. */
class NetworkWatch {
    private class Seen(var capabilities: String? = null, var link: String? = null)
    private val networks = HashMap<Long, Seen>()
    private var default: Long? = null
    private var selectedKnown = false
    private var selected: Long? = null
    /** A network that meets the request arrived; true when it is new. */
    fun available(network: Long) = networks.putIfAbsent(network, Seen()) == null
    /** Its capabilities read [signature]; true when they changed since its first reading. */
    fun capabilities(network: Long, signature: String) = networks[network]?.let { seen ->
        (seen.capabilities != null && seen.capabilities != signature).also { seen.capabilities = signature }
    } == true
    /** Its addresses and routes read [signature]; true when they changed since its first reading. */
    fun link(network: Long, signature: String) = networks[network]?.let { seen ->
        (seen.link != null && seen.link != signature).also { seen.link = signature }
    } == true
    /** The network left; true when it was there. */
    fun lost(network: Long) = networks.remove(network) != null
    /** The default network is [network]; true when it moved. */
    fun defaultAvailable(network: Long) = (default != network).also { default = network }
    /** The default network [network] went; true when it was the default. */
    fun defaultLost(network: Long) = (default == network).also { if (it) default = null }
    /** The physical network the core would use is [network], null offline; true when another one was before. */
    fun selected(network: Long?): Boolean {
        val moved = selectedKnown && selected != network
        selectedKnown = true; selected = network
        return moved
    }
    private val count = java.util.concurrent.atomic.AtomicLong()
    /** Counts the changes of the path the core's sockets take, each of which the core is told of ([changed], [defaultMoved]).
     *  It advances before the repository's lock is waited for, so a check the repository ran meanwhile can tell that its
     *  result was measured on an older path. Read from any thread. */
    val generation get() = count.get()
    /** A physical network came, went or changed: [left] the one that went, [link] the one whose addresses or routes changed;
     *  [used] is the network the running core uses ([Engine.network]), [selected] the physical one its sockets take now
     *  ([Engine.physical]), [selfOnly] inside this app's own VPN, where the default network is the VPN. True when the core's
     *  sockets' path changed, which the caller tells the core: the network it uses left, the selected network's addresses or
     *  routes changed (a gateway too), or inside its own VPN another network is selected. A standby network that came or
     *  changed is no change of the path. */
    fun changed(left: Long? = null, link: Long? = null, used: Long?, selected: Long?, selfOnly: Boolean = false): Boolean {
        val selectedMoved = selected(selected)
        val moved = left != null && left == used || link != null && link == selected || selectedMoved && selfOnly
        if (moved) count.incrementAndGet()
        return moved
    }
    /** The default network moved or went: new sockets leave through the next one, and the caller tells the core. */
    fun defaultMoved() { count.incrementAndGet() }
}
