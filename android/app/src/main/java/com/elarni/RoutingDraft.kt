package com.elarni

import org.json.JSONArray
import org.json.JSONObject

/*
 * The routing editor's draft and what saving it would change, ported from the desktop editor (lib/routing_editor.dart
 * _compose, lib/routing_rules_editor.dart's lanes, routeOrder and describeChanges). The profile is saved as the earlier
 * Android editor saved it: every key it kept and every key a provider added stays, each rule group's lists are written
 * trimmed and once each, and the DNS hosts are checked before they are sent. No Android classes, so JVM tests can call it.
 */

/** The draft: the profile as edited, its DNS host rows (which may be empty or repeat a name until saved), and the direct-DNS
 *  sites kept while "only some sites" is off, so turning it on again brings them back. Each edit returns a new draft. */
class RoutingDraft private constructor(private val profile: JSONObject, val hosts: List<Pair<String, String>>, private val dnsStash: List<String>) {
    companion object {
        /** What a new profile starts with, as the earlier editor opened it. */
        val DEFAULTS: JSONObject get() = obj("Name" to "My routing", "GlobalProxy" to "true", "RouteOrder" to "block-direct-proxy", "DomainStrategy" to "AsIs",
            "RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1", "DomesticDNSType" to "DoU", "DomesticDNSIP" to "1.1.1.1", "UseChunkFiles" to "true")
        /** The rule lists and the direct-DNS sites, written one rule per entry, trimmed and once each. */
        val LIST_KEYS = listOf("DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp", "DomesticDNSDomains")
        /** The most downloaded lists the decoder accepts. */
        const val MAX_SOURCES = 125
        /** The flags the decoder reads as true or false, and what it takes when one is missing. */
        private val FLAGS = mapOf("GlobalProxy" to true, "UseChunkFiles" to true, "FakeDNS" to false)

        /** The draft of [original], or of a new profile. The compiler falls back to a legacy RemoteDns/DomesticDns IP, which
         *  would bring back one cleared here; the draft keeps only the current key, as the earlier editor did. */
        fun open(original: JSONObject?): RoutingDraft {
            val profile = (original ?: DEFAULTS).copy()
            for (prefix in listOf("Remote", "Domestic")) {
                val legacy = profile.string("${prefix}Dns"); profile.remove("${prefix}Dns")
                if (profile.string("${prefix}DNSIP").isEmpty() && legacy.isNotEmpty()) profile.put("${prefix}DNSIP", legacy)
            }
            return RoutingDraft(profile, hostRows(profile, sorted = true), profile.strings("DomesticDNSDomains"))
        }
        /** [composed] (a profile as [compose] writes it, such as an undo gives) in the editor; [stash] as it was. */
        fun load(composed: JSONObject, stash: List<String> = emptyList()) =
            RoutingDraft(composed.copy(), hostRows(composed, sorted = false), if (composed.has("DomesticDNSDomains")) composed.strings("DomesticDNSDomains") else stash)
        fun decode(text: String): RoutingDraft {
            val value = JSONObject(text)
            val hosts = value.optJSONArray("hosts")?.let { rows -> (0 until rows.length()).map { rows.getJSONArray(it).let { row -> row.optString(0) to row.optString(1) } } } ?: emptyList()
            return RoutingDraft(value.getJSONObject("profile"), hosts, value.strings("dnsStash"))
        }
        private fun hostRows(profile: JSONObject, sorted: Boolean): List<Pair<String, String>> = profile.mapObject("DnsHosts").let { map ->
            map.keys().asSequence().toList().let { if (sorted) it.sorted() else it }.map { it to map.optString(it) }
        }
        /** The key of [action]'s site ([network] false) or network rules. */
        fun key(action: PathAction, network: Boolean) = action.name + if (network) "Ip" else "Sites"
        /** [lines] trimmed, without empty ones. */
        fun lines(text: String) = text.lines().map(String::trim).filter(String::isNotEmpty)
    }

    fun encode(): String = obj("profile" to profile, "hosts" to JSONArray(hosts.map { JSONArray(listOf(it.first, it.second)) }), "dnsStash" to JSONArray(dnsStash)).toString()
    private fun edit(change: JSONObject.() -> Unit) = RoutingDraft(profile.copy().apply(change), hosts, dnsStash)

    fun string(key: String, fallback: String = "") = profile.string(key, fallback)
    /** A flag as the decoder reads it: true, "true", false or "false" (Fake DNS also under its legacy key); else its default. */
    fun flag(key: String): Boolean = when (profile.opt(key) ?: if (key == "FakeDNS") profile.opt("FakeDns") else null) {
        true, "true" -> true
        false, "false" -> false
        else -> FLAGS[key] ?: false
    }
    fun set(key: String, value: String) = edit { put(key, value) }
    /** Sets flag [key]; Fake DNS drops its legacy key, which the decoder would read beside it. */
    fun flag(key: String, on: Boolean) = edit { put(key, on.toString()); if (key == "FakeDNS") remove("FakeDns") }
    /** The keys [keys] as [from] has them. */
    fun carry(keys: List<String>, from: JSONObject) = edit { keys.forEach { key -> if (from.has(key)) put(key, from.get(key)) else remove(key) } }

    // Rule groups: a group's rules are its site rules then its network rules, each once.
    fun list(key: String) = profile.strings(key)
    fun rules(action: PathAction) = (list(key(action, false)) + list(key(action, true))).distinct()
    /** [action]'s site rules as a set: read once per group, it tells which stored field ("sites" or "ips") holds a rule. */
    fun sites(action: PathAction) = list(key(action, false)).toSet()
    val order: List<PathAction> get() = RoutingChanges.routeOrder(profile)
    /** Moves [action] by [step] in the order: up is -1. */
    fun shift(action: PathAction, step: Int): RoutingDraft {
        val order = order.toMutableList(); val to = order.indexOf(action) + step
        if (to !in order.indices) return this
        order.add(to, order.removeAt(order.indexOf(action)))
        return edit { put("RouteOrder", order.joinToString("-") { it.name.lowercase() }) }
    }
    // A chip's rule is wherever the group holds it, site or network rules, whatever its text looks like: an ext: list can be either.
    fun remove(action: PathAction, rule: String) = edit {
        for (network in listOf(false, true)) { val key = key(action, network); val lines = strings(key); if (rule in lines) put(key, JSONArray(lines.filter { it != rule })) }
    }
    fun move(from: PathAction, to: PathAction, rule: String) = if (from == to) this else edit {
        for (network in listOf(false, true)) {
            val source = key(from, network); val lines = strings(source)
            if (rule !in lines) continue
            put(source, JSONArray(lines.filter { it != rule }))
            val target = key(to, network); val into = strings(target)
            if (rule !in into) put(target, JSONArray(into + rule))
        }
    }
    /** [rule] in [action]'s site rules becomes [next], or goes when the group has [next] already. */
    fun replace(action: PathAction, rule: String, next: String) = edit {
        val key = key(action, false); val lines = strings(key).toMutableList(); val at = lines.indexOf(rule)
        if (at >= 0) { if (next in lines) lines.removeAt(at) else lines[at] = next; put(key, JSONArray(lines)) }
    }
    fun add(action: PathAction, rule: String, network: Boolean) = edit {
        val key = key(action, network); val lines = strings(key)
        if (rule !in lines) put(key, JSONArray(lines + rule))
    }
    fun text(action: PathAction, network: Boolean) = list(key(action, network)).joinToString("\n")
    /** The group's rules as typed, one per line. */
    fun text(action: PathAction, sites: String, networks: String) = edit { put(key(action, false), JSONArray(lines(sites))); put(key(action, true), JSONArray(lines(networks))) }
    /** Adds the Russian sites preset to Direct: the user's lines stay first and each site is added once. */
    fun addRussianSites() = edit { put("DirectSites", JSONArray(lines(withSites(strings("DirectSites").joinToString("\n"), RUSSIAN_SITES)))) }

    val proxyFallback get() = flag("GlobalProxy")

    // The second resolver's own sites; the key is there only while it answers just those.
    val explicitDns get() = profile.has("DomesticDNSDomains")
    val dnsSites get() = list("DomesticDNSDomains")
    fun explicitDns(on: Boolean) = when {
        on == explicitDns -> this
        on -> edit { put("DomesticDNSDomains", JSONArray(dnsStash)) }
        else -> RoutingDraft(profile.copy().apply { remove("DomesticDNSDomains") }, hosts, dnsSites)
    }
    fun dnsSites(sites: List<String>) = edit { put("DomesticDNSDomains", JSONArray(sites)) }

    fun hosts(rows: List<Pair<String, String>>) = RoutingDraft(profile, rows, dnsStash)

    val sources: List<JSONObject> get() = profile.objects("ManagedSources")
    fun sources(items: List<JSONObject>) = edit { put("ManagedSources", JSONArray(items)) }
    /** Moves downloaded list at [index] by [step]: up is -1. */
    fun shiftSource(index: Int, step: Int): RoutingDraft {
        val items = sources.toMutableList()
        val to = index + step
        if (index !in items.indices || to !in items.indices || step == 0) return this
        items.add(to, items.removeAt(index))
        return sources(items)
    }
    /** A downloaded list of [url] whose sites go to [destination]; null when no more fit. */
    fun addSource(url: String, destination: String): RoutingDraft? = if (sources.size >= MAX_SOURCES) null
        else sources(sources + obj("id" to newId(), "url" to url, "destination" to destination, "matchMode" to "subdomains"))

    /** The profile as Save writes it: each rule list trimmed and once each, the DNS hosts as a map. [strict] refuses hosts
     *  without a name or an address, or a name twice, ignoring case (AppFailure "invalid_input"), as Save does. */
    fun compose(strict: Boolean = false): JSONObject {
        val value = profile.copy()
        LIST_KEYS.filter { it != "DomesticDNSDomains" || value.has(it) }.forEach { value.put(it, JSONArray(value.strings(it).map(String::trim).filter(String::isNotEmpty).distinct())) }
        val map = JSONObject(); val seen = mutableSetOf<String>()
        hosts.forEach { (host, address) ->
            if (strict && (host.isBlank() || address.isBlank() || !seen.add(host.trim().lowercase()))) throw AppFailure("invalid_input")
            map.put(host.trim(), address.trim())
        }
        return value.put("DnsHosts", map)
    }
    /** The stash, for an undo that loads another composed profile. */
    val stash get() = dnsStash
}

/** What a change Save makes is. */
enum class ChangeKind { Added, Removed, Moved, Order, Fallback, Setting, Edited }

/**
 * A change Save makes, as the desktop's ChangeLine: [sign] '+' added, '−' removed, '→' moved, '~' changed. [subject] is the
 * rule ([rule] true), a downloaded list's host, or for [ChangeKind.Setting] the setting's name ([RoutingChanges.settingLabel]).
 * [from] and [to] are groups ("block", "direct", "proxy") or "dns" for a list that gives direct DNS its sites. [revert] gives
 * the profile with this change alone undone.
 */
class RoutingChange(val sign: Char, val kind: ChangeKind, val subject: String, val rule: Boolean = false, val from: String? = null, val to: String? = null,
    val order: List<PathAction> = emptyList(), val proxy: Boolean = false, val revert: () -> JSONObject) {
    override fun toString() = "$sign $kind $subject ${from.orEmpty()}→${to.orEmpty()} $order"
}

object RoutingChanges {
    private val ruleKeys = setOf("BlockSites", "BlockIp", "DirectSites", "DirectIp", "ProxySites", "ProxyIp", "RouteOrder", "GlobalProxy", "ManagedSources")

    /** The groups in the order [profile] checks them, as its RouteOrder names them, else the decoder's default. */
    fun routeOrder(profile: JSONObject): List<PathAction> {
        val names = profile.string("RouteOrder").lowercase().split('-')
        val actions = names.mapNotNull { PathAction.of(it) }
        return if (names.size == 3 && actions.toSet().size == 3) actions else listOf(PathAction.Block, PathAction.Proxy, PathAction.Direct)
    }
    /** Where what no rule takes goes: true to the server; null when the decoder would refuse the value. */
    fun proxyFallback(profile: JSONObject): Boolean? = when (val value = profile.opt("GlobalProxy")) { null, JSONObject.NULL, true, "true" -> true; false, "false" -> false; else -> null }

    /** The name the change list gives a setting key: one name may cover several keys. */
    fun settingLabel(key: String) = when (key) {
        "Name" -> "profileName"
        "RemoteDNSType", "RemoteDNSIP", "RemoteDNSDomain" -> "remoteDns"
        "DomesticDNSType", "DomesticDNSIP", "DomesticDNSDomain" -> "directDns"
        "DomesticDNSDomains" -> "domainsUsingDirectDns"
        "FakeDNS", "FakeDns" -> "keepDomainIdentity"
        "DnsHosts" -> "staticDnsHosts"
        "DomainStrategy" -> "resolveDomainsForRouting"
        "UseChunkFiles" -> "reduceRoutingDataSize"
        "Geoipurl", "GeoipUrl" -> "geoipUrl"
        "Geositeurl", "GeositeUrl" -> "geositeUrl"
        else -> key
    }

    /** Whether [a] and [b] hold the same JSON values, whatever the order of their keys; a JSON null is no value. */
    fun same(a: Any?, b: Any?): Boolean {
        val x = a.takeUnless { it == JSONObject.NULL }; val y = b.takeUnless { it == JSONObject.NULL }
        return when {
            x is JSONObject && y is JSONObject -> x.keys().asSequence().toSet() == y.keys().asSequence().toSet() && x.keys().asSequence().all { same(x.opt(it), y.opt(it)) }
            x is JSONArray && y is JSONArray -> x.length() == y.length() && (0 until x.length()).all { same(x.opt(it), y.opt(it)) }
            x is Number && y is Number -> x.toDouble() == y.toDouble()
            else -> x == y
        }
    }

    private fun host(url: String) = runCatching { java.net.URI(url.trim()).host }.getOrNull()?.takeIf(String::isNotEmpty) ?: url
    private fun destination(value: Any?) = when (value) { "block", "direct", "proxy" -> value as String; else -> "dns" }
    private fun sources(profile: JSONObject) = profile.optJSONArray("ManagedSources")?.let { items -> (0 until items.length()).mapNotNull { items.opt(it) as? JSONObject } } ?: emptyList()
    private fun JSONObject.textList(key: String) = optJSONArray(key)?.let { items -> (0 until items.length()).mapNotNull { items.opt(it) as? String } } ?: emptyList()

    private data class Placed(val rule: String, val key: String, val action: PathAction)

    /** What saving [after] changes in [before], both as [RoutingDraft.compose] writes a profile, each with how to undo it. */
    fun describe(before: JSONObject, after: JSONObject): List<RoutingChange> {
        val lines = mutableListOf<RoutingChange>()
        // [after] with [edit] made to a copy of it.
        fun undo(edit: JSONObject.() -> Unit): () -> JSONObject = { after.copy().apply(edit) }
        // Puts [rule] back into [key] where [before] had it.
        fun JSONObject.restore(key: String, rule: String) {
            val rules = textList(key).toMutableList()
            rules.add(before.textList(key).indexOf(rule).coerceIn(0, rules.size), rule)
            put(key, JSONArray(rules))
        }
        fun JSONObject.drop(key: String, rule: String) { optJSONArray(key)?.let { put(key, JSONArray(textList(key).toMutableList().apply { remove(rule) })) } }
        // Each rule in each list that holds it: one rule may be in several groups.
        fun placed(profile: JSONObject) = PathAction.entries.flatMap { action ->
            listOf(false, true).flatMap { network -> RoutingDraft.key(action, network).let { key -> profile.textList(key).distinct().map { Placed(it, key, action) } } }
        }
        val was = placed(before); val now = placed(after)
        val wasSet = was.toHashSet(); val nowSet = now.toHashSet()
        val added = now.filter { it !in wasSet }
        val removed = was.filter { it !in nowSet }
        // Index removed rules by text so move detection stays O(N) on large drafts.
        val removedByRule = hashMapOf<String, MutableList<Int>>()
        removed.forEachIndexed { index, item -> removedByRule.getOrPut(item.rule) { mutableListOf() } += index }
        val matched = BooleanArray(removed.size)
        for (to in added) {
            // Taken out of one group and put into another: a move.
            val at = removedByRule[to.rule]?.firstOrNull { !matched[it] && removed[it].action != to.action }
            if (at == null) {
                lines += RoutingChange('+', ChangeKind.Added, to.rule, rule = true, to = to.action.name.lowercase(), revert = undo { drop(to.key, to.rule) })
                continue
            }
            matched[at] = true
            val from = removed[at]
            lines += RoutingChange('→', ChangeKind.Moved, to.rule, rule = true, from = from.action.name.lowercase(), to = to.action.name.lowercase(),
                revert = undo { drop(to.key, to.rule); restore(from.key, from.rule) })
        }
        removed.forEachIndexed { index, from ->
            if (!matched[index]) lines += RoutingChange('−', ChangeKind.Removed, from.rule, rule = true, from = from.action.name.lowercase(), revert = undo { restore(from.key, from.rule) })
        }

        fun sourceId(source: JSONObject) = source.opt("id")?.toString() ?: "null"
        val oldSources = sources(before).associateBy(::sourceId)
        val newSources = sources(after).associateBy(::sourceId)
        val oldOrder = sources(before).map(::sourceId).filter { it in newSources }
        val newOrder = sources(after).map(::sourceId).filter { it in oldSources }
        // The downloaded lists of a profile with [id]'s as [before] had it (in place when still present so a reorder
        // stays intact), or without it when [before] had none.
        fun JSONObject.putBack(id: String) {
            val current = sources(this).map { it.copy() }.toMutableList()
            val existing = current.indexOfFirst { sourceId(it) == id }
            val at = sources(before).indexOfFirst { sourceId(it) == id }
            when {
                at < 0 -> if (existing >= 0) current.removeAt(existing)
                existing >= 0 -> current[existing] = sources(before)[at].copy()
                else -> current.add(at.coerceIn(0, current.size), sources(before)[at].copy())
            }
            put("ManagedSources", JSONArray(current))
        }
        fun JSONObject.restoreSourceOrder() {
            val current = sources(this)
            val byId = current.associateBy(::sourceId)
            val ordered = oldOrder.mapNotNull { byId[it]?.copy() }
            val added = current.filter { sourceId(it) !in oldSources }.map { it.copy() }
            put("ManagedSources", JSONArray(ordered + added))
        }
        for ((id, source) in newSources) {
            val old = oldSources[id]
            val name = host(source.string("url"))
            val revert = undo { putBack(id) }
            when {
                old == null -> lines += RoutingChange('+', ChangeKind.Added, name, to = destination(source.opt("destination")), revert = revert)
                old.opt("destination") != source.opt("destination") ->
                    lines += RoutingChange('→', ChangeKind.Moved, name, from = destination(old.opt("destination")), to = destination(source.opt("destination")), revert = revert)
                !same(old, source) -> lines += RoutingChange('~', ChangeKind.Edited, name, revert = revert)
            }
        }
        for ((id, source) in oldSources) if (id !in newSources)
            lines += RoutingChange('−', ChangeKind.Removed, host(source.string("url")), from = destination(source.opt("destination")), revert = undo { putBack(id) })
        if (oldOrder != newOrder)
            lines += RoutingChange('~', ChangeKind.Setting, "managedSourcesOrder", revert = undo { restoreSourceOrder() })

        // Sets [keys] of a copy of [after] as [before] has them.
        fun reset(keys: Collection<String>) = undo { keys.forEach { key -> if (before.has(key)) put(key, before.get(key).let { if (it is JSONObject || it is JSONArray) JSONObject(obj("v" to it).toString()).get("v") else it }) else remove(key) } }
        // All three groups, empty or not: the order is saved as it is shown.
        val order = routeOrder(after)
        if (routeOrder(before) != order) lines += RoutingChange('~', ChangeKind.Order, "RouteOrder", order = order, revert = reset(listOf("RouteOrder")))
        val wasProxy = proxyFallback(before); val proxy = proxyFallback(after)
        if (wasProxy != null && proxy != null && wasProxy != proxy) lines += RoutingChange('~', ChangeKind.Fallback, "GlobalProxy", proxy = proxy, revert = reset(listOf("GlobalProxy")))
        // Settings changed, by their name.
        val settings = linkedMapOf<String, MutableList<String>>()
        (before.keys().asSequence() + after.keys().asSequence()).distinct().filter { it !in ruleKeys }.forEach { key ->
            if (!same(before.opt(key), after.opt(key))) settings.getOrPut(settingLabel(key)) { mutableListOf() } += key
        }
        settings.forEach { (label, keys) -> lines += RoutingChange('~', ChangeKind.Setting, label, revert = reset(keys)) }
        return lines
    }
}
