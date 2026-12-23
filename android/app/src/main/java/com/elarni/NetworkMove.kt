package com.elarni

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/** What a start of the running core applied for each of its server endpoints ([Engine.prepare]): kept so that the network
 *  it started on leaving can be checked against the next one ([NetworkMove]) instead of restarting the core. */
class EndpointTable(entries: List<Entry>) {
    /** A provider group's restore ([restored]) replaces some; the table stays the running core's. */
    @Volatile var entries = entries
        private set
    /** One endpoint at [path] in the config, of the outbound [tag]: [host], the name looked up (a host mapping's alias or the server's own name);
     *  [selected], the address the start chose, null when it closed the outbound for the reason in [closed] ("blocked" by a
     *  host mapping, "lookup" without an answer, "noAddress" without one the policy allows). The policy: the family
     *  [preference] and the outbound's [strategy]; [pinned], "Resolve server until reconnect"; [fixed], addresses that are the
     *  same on every network (a host mapping's or the profile's own, a numeric server address, or a blocked name); [written],
     *  whether the config the core runs holds [selected] instead of the name, which the core otherwise looks up itself;
     *  [resolver], the address of an XDNS outbound's resolver, the provider's literal and one of that outbound's alternatives,
     *  which a start leaves out ("noRoute") while the network's link has no route for it ([Engine.prepareTunnel]);
     *  [managed], a closed outbound a provider group's running selector asks for again itself ([Engine.restore]). */
    data class Entry(val path: String, val tag: String, val host: String, val selected: InetAddress?, val preference: String, val strategy: String,
        val pinned: Boolean, val fixed: Boolean, val written: Boolean, val closed: String?, val resolver: InetAddress? = null,
        val managed: Boolean = false)
    /** Whether the answer for [entry]'s name can change the decision: it is not fixed, and the start closed its outbound or
     *  wrote its address into the config without a pin. */
    fun open(entry: Entry) = !entry.fixed && (entry.selected == null && !entry.managed || entry.written && !entry.pinned)
    /** The running core took the outbounds of [updates], entries it started closed, without a restart. */
    fun restored(updates: List<Entry>) { val byPlace = updates.associateBy { it.path to it.tag }; entries = entries.map { byPlace[it.path to it.tag] ?: it } }
    /** The names to look up on the next network: those whose answer can change the decision. */
    fun names() = entries.filter(::open).map { it.host }.distinct()
    /** The XDNS outbounds' resolvers, by outbound ("/outbounds/<index>"). */
    fun resolvers() = entries.filter { it.resolver != null }.groupBy { it.path.split('/').take(3).joinToString("/") }
}

/** Whether the core restarts after the network it started on left. A restart resets every connection the core carries, so
 *  only an endpoint that cannot work on the new network takes one, and only when a restart would give it another address. */
object NetworkMove {
    /** A route of the new network to [prefix]/[bits]. */
    data class Route(val prefix: InetAddress, val bits: Int)
    /** What the new network's link offers: its [addresses], unicast [routes], and whether [nat64] (464XLAT) carries IPv4
     *  over an IPv6-only link ([translates]), whose IPv4 route is on a link Android does not list. */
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
     *  "Resolve server until reconnect" and static mappings keep it, as does a failed lookup. Recovery settings play no part.
     *  An XDNS outbound's resolvers, which no lookup changes, follow [resolverReason]. */
    fun restartReason(table: EndpointTable, answers: Map<String, Result<List<InetAddress>>>, link: Link): String? {
        for (entry in table.entries) {
            // The running selector restores a member it holds as missing itself.
            if (entry.fixed || entry.selected == null && entry.managed) continue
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
        return resolverReason(table, link)
    }
    /** Why the core restarts for an XDNS outbound's resolvers ([EndpointTable.resolvers]) on [link]: none it uses has a route
     *  there, and one the start left out for its route has. One the family preference left out stays out, and with no other
     *  to take, the outbound keeps those it uses, whose route may come. */
    fun resolverReason(table: EndpointTable, link: Link): String? = table.resolvers().entries.firstOrNull { (_, resolvers) ->
        unrouted(resolvers, link) && resolvers.any { it.closed == "noRoute" && link.routes(it.resolver!!) }
    }?.let { "no resolver of ${it.key} routes" }
    /** Whether an XDNS outbound of [table] waits for a route on [link]: none of the resolvers it uses has one, and one the
     *  start left out for its route may get one, which restarts the core ([resolverReason]). */
    fun resolversWait(table: EndpointTable, link: Link) = table.resolvers().values.any { resolvers ->
        unrouted(resolvers, link) && resolvers.any { it.closed == "noRoute" }
    }
    private fun unrouted(resolvers: List<EndpointTable.Entry>, link: Link) = resolvers.none { it.selected?.let(link::routes) == true }
    /** Why the core restarts for an XDNS outbound's resolvers while [used] stayed in [networks] and [selected] is the
     *  physical network new sockets use now: [resolverReason] on [selected]'s link, which only a table with XDNS
     *  resolvers reads. No lookup: resolvers are literals, and ordinary endpoints wait for [used] to leave ([MoveCheck]).
     *  Null once [used] left, without a [selected] network, or without a link. */
    fun <N> relinkReason(table: EndpointTable, used: N, selected: N?, networks: Collection<N>, link: (N) -> Link?): String? =
        if (selected == null || used !in networks || table.resolvers().isEmpty()) null else link(selected)?.let { resolverReason(table, it) }

    /** The interface 464XLAT's CLAT stacks on the link interface [base]: "v4-" and its name, as AOSP's Nat464Xlat names it. */
    fun clatInterface(base: String) = "v4-$base"
    /** Whether 464XLAT carries IPv4 over a link: it has a NAT64 [prefix], and its CLAT interface is up with an IPv4 address
     *  ([clat], that interface's addresses, null without it). Android publishes the prefix before CLAT runs and keeps it when
     *  CLAT failed: the prefix alone would let an IPv4 endpoint restart every working IPv6 flow and still not work. */
    fun translates(prefix: Boolean, clat: List<InetAddress>?) = prefix && clat.orEmpty().any { it is Inet4Address }
    /** The addresses of the CLAT interface on the link interface [base], read now; null when it does not exist or is down. */
    fun clat(base: String?): List<InetAddress>? = base?.let { name ->
        runCatching { java.net.NetworkInterface.getByName(clatInterface(name))?.takeIf { it.isUp }?.inetAddresses?.toList() }.getOrNull()
    }

    /** Path signature for [NetworkWatch.link]: interface, 464XLAT state, routable address families and routes (with
     *  gateways). Individual addresses are left out so IPv6 temporary (privacy) address rotations and RA prefix renewals do
     *  not look like path moves while existing sockets stay valid. */
    fun linkSignature(interfaceName: String?, nat64: Boolean, addresses: List<InetAddress>, routes: List<String>): String =
        (listOf("$interfaceName", "464xlat:$nat64",
            "v4:" + addresses.any { it is Inet4Address },
            "v6:" + addresses.any { it is Inet6Address && !it.isLinkLocalAddress }) +
            routes.sorted()).joinToString(" ")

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

/** The lookups of a move check ([MoveCheck]) of [table]'s endpoints on the network the core moved to. A name whose lookup
 *  failed there, as one often does while mobile data comes up, stays [pending] and is looked up again, 1 s after that round
 *  and then doubling to 30 s ([delay]). A name that answered with an address a start would take that has no route on that
 *  network's link yet (DNS can answer before the route is installed or 464XLAT runs) waits for its route ([routePending])
 *  without another lookup: the answers are judged again on each change of the link ([relinked]). The move is [complete] only
 *  once nothing is pending or waits. Without that, the core would go on over the new network and an obsolete endpoint would
 *  stay until the network left again. Not thread-safe. */
class MoveLookups(val table: EndpointTable) {
    /** The names still to look up on the new network: at first those whose answer can change the decision. */
    var pending: List<String> = table.names()
        private set
    /** The names whose answer has no route on the link yet. */
    var routePending: List<String> = emptyList()
        private set
    /** Each name's answer, which a change of the link judges again. */
    private val answers = LinkedHashMap<String, Result<List<InetAddress>>>()
    private var retries = 0
    /** Whether an XDNS outbound waits for a route on the link ([NetworkMove.resolversWait]). */
    private var resolversWait = false
    /** Whether the decision waits for the network's link, which Android may not have yet: none was judged, and an XDNS
     *  outbound has a resolver the start left out for its route, which that link may route ([NetworkMove.resolverReason]).
     *  Names need no such wait: without the link they stay [pending]. */
    private var linkPending = table.resolvers().values.any { resolvers -> resolvers.any { it.closed == "noRoute" } }
    val complete get() = pending.isEmpty() && routePending.isEmpty() && !resolversWait && !linkPending
    /** Whether another round runs: names to look up, or the link to read. */
    val again get() = pending.isNotEmpty() || linkPending
    /** Takes the [answers] a round of lookups of [pending] gave on the network [link] describes: the reason to restart the
     *  core ([NetworkMove.restartReason]) for these and the earlier answers, or null. Names without an answer stay pending.
     *  Without the link, which the network leaving takes, nothing is decided and every name stays pending. */
    fun answered(answers: Map<String, Result<List<InetAddress>>>, link: NetworkMove.Link?): String? {
        link ?: return null
        for (name in pending) answers[name]?.takeIf { it.isSuccess }?.let { this.answers[name] = it }
        pending = pending.filter { answers[it]?.isSuccess != true }
        return judge(link)
    }
    /** The link of the network changed to [link]: the answers are judged again on it, and those whose route came no longer
     *  wait. Null without the link, which changes nothing. */
    fun relinked(link: NetworkMove.Link?): String? = link?.let(::judge)
    private fun judge(link: NetworkMove.Link): String? {
        routePending = answers.keys.filter { name ->
            val answer = answers.getValue(name).getOrThrow()
            // Wait for the route to the address a start would take only when that route arriving could produce a restart reason:
            // a closed outbound, an unroutable selected address, or a local selected address absent from this network's answer.
            table.entries.any { entry ->
                if (entry.host != name || !table.open(entry)) return@any false
                val usable = Engine.select(answer, entry.preference, entry.strategy)
                val next = usable.firstOrNull() ?: return@any false
                if (link.routes(next)) return@any false
                val selected = entry.selected ?: return@any true
                next != selected && (!link.routes(selected) || NetworkMove.local(selected) && selected !in usable)
            }
        }
        resolversWait = NetworkMove.resolversWait(table, link); linkPending = false
        return NetworkMove.restartReason(table, answers, link)
    }
    /** Seconds until the next round of the pending names: 1, 2, 4, 8, 16, then 30. */
    fun delay(): Double = minOf(30.0, (1 shl minOf(retries++, 5)).toDouble())
}

/** A move check ([Repository.checkMove]): the network the running core used left, and [table]'s endpoints are looked up
 *  ([lookups]) on [network], the physical network then, at the automation's path [path]. It holds for one path generation
 *  ([NetworkWatch.generation]), at first the one it began under: a round of lookups acts only while the path is still at the
 *  generation the round began under ([holds]), and a newer one counts only once the repository saw [network] still selected
 *  ([moved]), when its link may have changed. Generic over the network, so that tests need no Android. Not thread-safe: the
 *  repository's lock serializes, and [generation] is read outside it as a round begins. */
class MoveCheck<N>(val network: N, val path: Long, val table: EndpointTable, generation: Long) {
    val lookups = MoveLookups(table)
    /** The path generation the check holds for. */
    @Volatile var generation = generation
        private set
    /** The core went on over [network] ([Engine.follow]) after the first round that acted. */
    var followed = false
    /** A restart this check decided was dropped by a newer path before the core stopped. */
    var restartDropped = false
    /** Whether a round of lookups begun at generation [begun] acts now, with the path at [now]: only at the generation the
     *  check holds for, unchanged since the round began. Otherwise its answers are dropped and its names stay pending: the
     *  repository's pass for the newer generation ends the check or carries it on ([moved]). */
    fun holds(begun: Long, now: Long) = begun == generation && now == generation
    /** The repository processed path generation [now], with [selected] the physical network: false when that is another
     *  network or none, whose own check takes the names; true when [network] still is, and the check holds for [now]. */
    fun moved(selected: N?, now: Long): Boolean {
        if (selected != network) return false
        generation = now
        return true
    }
}

/** Judges XDNS resolvers on [selected]'s link while [used] stays listed ([NetworkMove.relinkReason]), at most once per
 *  `(table, selected, observed)` once readable; ignores stale snapshots and leaves null links unjudged. */
class ResolverRelink<N> {
    private var table: EndpointTable? = null; private var selected: N? = null; private var generation = -1L
    fun reason(table: EndpointTable, used: N, selected: N?, networks: Collection<N>, observed: Long, current: Long = observed,
        link: (N) -> NetworkMove.Link?): String? {
        if (observed != current || selected == null || used !in networks || table.resolvers().isEmpty()) return null
        if (this.table === table && this.selected == selected && this.generation == observed) return null
        var read = false
        val reason = NetworkMove.relinkReason(table, used, selected, networks) { link(it)?.also { read = true } }
        if (read) { this.table = table; this.selected = selected; this.generation = observed }
        return reason
    }
}

/** A restart or a switch of server decided on the network path at [generation] ([NetworkWatch.generation]) of [watch]. It
 *  goes with the start through its preparation (lookups, downloads) and failover's candidate round to the start's first
 *  change of the runtime, the stop of the running core ([Engine.start]). Once the path moved it says nothing about that core,
 *  which may work on the new path, and is dropped there ([check]) before anything stops. */
class PathDecision(private val watch: NetworkWatch, val generation: Long) {
    /** Whether the path is still the one the decision was made on. */
    val current get() = watch.generation == generation
    /** Throws [AppFailure] [MOVED] once the path moved. */
    fun check() { if (!current) throw AppFailure(MOVED) }
    companion object { const val MOVED = "path_moved" }
}

/** What the network callbacks report, without their repeats: registering replays each network's state, and Android sends
 *  capability updates such as signal strength that change nothing the app reads. Networks are their handles. Not
 *  thread-safe: callers serialize. */
class NetworkWatch {
    private class Seen(var capabilities: String? = null, var link: String? = null, var dns: String? = null)
    private val networks = HashMap<Long, Seen>()
    private var default: Long? = null
    private var ownVpnDefault: Long? = null
    private var selectedKnown = false
    private var selected: Long? = null
    /** A network that meets the request arrived; true when it is new. */
    fun available(network: Long) = networks.putIfAbsent(network, Seen()) == null
    /** Its capabilities read [signature]; true when they changed since its first reading. */
    fun capabilities(network: Long, signature: String) = networks[network]?.let { seen ->
        (seen.capabilities != null && seen.capabilities != signature).also { seen.capabilities = signature }
    } == true
    /** Whether [network] has already reported link properties since it became available. */
    fun hasLink(network: Long) = networks[network]?.link != null
    /** Its addresses and routes read [signature]; true when they changed since its first reading. */
    fun link(network: Long, signature: String) = networks[network]?.let { seen ->
        (seen.link != null && seen.link != signature).also { seen.link = signature }
    } == true
    /** Its DNS servers and Private DNS read [signature] ([dnsSignature]); true when they changed since its first reading. No
     *  change of the path: the core's sockets keep it, and only its resolver and the Private DNS notice follow. */
    fun dns(network: Long, signature: String) = networks[network]?.let { seen ->
        (seen.dns != null && seen.dns != signature).also { seen.dns = signature }
    } == true
    /** The network left; true when it was there. */
    fun lost(network: Long) = networks.remove(network) != null
    /** What [changedDetails] found for the core and for in-flight fetches. */
    data class Change(
        /** True when the core's sockets' path changed (tell the core and advance [generation]). */
        val moved: Boolean,
        /** True when the active path used by new sockets itself changed (also cancel in-flight fetches),
         *  as opposed to only a previously used network leaving after the active path already moved on. */
        val activePathChanged: Boolean,
    )
    /** The default network is [network]; true when it moved, which is a change of the path: new sockets leave through the
     *  new one, and the caller tells the core. This app's own VPN ([ownVpn]) moves nothing by itself: Android may report it as
     *  this app's default although the VPN leaves the app out, and the core's sockets keep the physical network. On entry to
     *  shadowing, any physical handover already observed in [selected] while unshadowed is reconciled and reported once; while
     *  shadowed, [changedDetails] watches the selected physical network instead. */
    fun defaultAvailable(network: Long, ownVpn: Boolean = false): Boolean {
        if (ownVpn) {
            val entering = ownVpnDefault == null
            ownVpnDefault = network
            if (entering && selectedKnown) {
                val pending = default != null && default != selected
                default = selected
                if (pending) { count.incrementAndGet(); return true }
            }
            return false
        }
        ownVpnDefault = null
        return (default != network).also { if (it) { default = network; count.incrementAndGet() } }
    }
    /** The default network [network] went; true when it was the default, which is a change of the path as well. */
    fun defaultLost(network: Long): Boolean {
        if (ownVpnDefault == network) { ownVpnDefault = null; return false }
        return (default == network).also { if (it) { default = null; count.incrementAndGet() } }
    }
    /** The physical network the core would use is [network], null offline; true when another one was before. */
    fun selected(network: Long?): Boolean {
        val moved = selectedKnown && selected != network
        selectedKnown = true; selected = network
        return moved
    }
    private val count = java.util.concurrent.atomic.AtomicLong()
    /** Counts the changes of the path the core's sockets take, each of which the core is told of ([changed],
     *  [defaultAvailable], [defaultLost]). It advances as the network callback accepts the change, before the callback hands
     *  anything on, so a check or a restart the repository runs meanwhile can tell that it was measured or decided on an
     *  older path. Read from any thread. */
    val generation get() = count.get()
    /** A physical network came, went or changed: [left] the one that went, [link] the one whose addresses or routes changed;
     *  [used] is the network the running core uses ([Engine.network]), [selected] the physical one its sockets take now
     *  ([Engine.physical]), [selfOnly] inside this app's own VPN, where the default network is the VPN. Reports both whether
     *  the core's sockets' path changed ([Change.moved]) and whether the active network for new sockets itself moved while
     *  shadowed ([Change.activePathChanged]): link-property updates and a late loss of a previously used network tell the core
     *  without cancelling fetches already running on the current network. */
    fun changedDetails(left: Long? = null, link: Long? = null, used: Long?, selected: Long?, selfOnly: Boolean = false): Change {
        val shadowed = selfOnly || ownVpnDefault != null
        val selectedMoved = selected(selected)
        if (shadowed && (selectedMoved || default == null)) default = selected
        val activePathChanged = selectedMoved && shadowed
        val moved = left != null && left == used || link != null && link == selected || activePathChanged
        if (moved) count.incrementAndGet()
        return Change(moved = moved, activePathChanged = activePathChanged)
    }
    /** Boolean shorthand for [changedDetails]'s [Change.moved]. */
    fun changed(left: Long? = null, link: Long? = null, used: Long?, selected: Long?, selfOnly: Boolean = false): Boolean =
        changedDetails(left, link, used, selected, selfOnly).moved
}

/** Tracks screen-off sleep and Doze intervals while the core stays running (`disconnectOnSleep` off) so waking after a
 *  long sleep or Doze on an unchanged network tells the core to recycle stale pooled sockets. Not thread-safe. */
class SleepClock {
    private var sleepStarted: Long? = null
    private var lastWake: Long? = null
    private var accumulated = 0L
    private var inDoze = false

    fun noteSleep(nowMs: Long) {
        if (sleepStarted != null) return
        if (lastWake != null && nowMs - lastWake!! >= BRIEF_WAKE_MS) accumulated = 0L
        sleepStarted = nowMs
    }
    fun noteWake(nowMs: Long): Boolean {
        val begin = sleepStarted ?: return if (inDoze) { noteReset(); true } else false
        if (nowMs < begin) return false
        sleepStarted = null; lastWake = nowMs
        accumulated += nowMs - begin
        if (inDoze || accumulated >= LONG_SLEEP_MS) { noteReset(); return true }
        return false
    }
    fun noteDozeEnter(nowMs: Long) { inDoze = true; noteSleep(nowMs) }
    fun noteDozeExit(nowMs: Long): Boolean {
        val elapsed = sleepStarted?.let { (nowMs - it).coerceAtLeast(0L) } ?: 0L
        if (!inDoze && accumulated + elapsed < LONG_SLEEP_MS) return false
        noteReset(nowMs); return true
    }
    /** Initializes clock state from current running device state (screen off / Doze active). */
    fun seed(nowMs: Long, asleep: Boolean, idle: Boolean) {
        noteReset()
        if (asleep) noteSleep(nowMs)
        if (idle) noteDozeEnter(nowMs)
    }
    /** Clears accumulated sleep/Doze; with [nowMs], rebases an active sleep after a network-change notify. */
    fun noteReset(nowMs: Long? = null) {
        sleepStarted = if (sleepStarted != null && nowMs != null) nowMs else null
        lastWake = null; accumulated = 0L; inDoze = false
    }
    companion object {
        const val LONG_SLEEP_MS = 600_000L
        const val BRIEF_WAKE_MS = 60_000L
    }
}
