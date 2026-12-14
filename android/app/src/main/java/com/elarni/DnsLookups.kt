package com.elarni

import org.json.JSONArray
import org.json.JSONObject

/*
 * The DNS tab's resolvers: a profile's DnsLookups, else its Remote and Domestic pair, as one ordered list, and how Save writes
 * them back (lib/routing_dns_lookups.dart on the desktop, RoutingDraft.swift on Apple). No Android classes, so JVM tests can call it.
 */

/** One resolver, in the order the core asks them. [type] "DoH", "DoU" or null when the profile names neither; [url] a DoH URL
 *  (kept while the row is DoU); [ip] a DoU address or a DoH bootstrap address; [domains] null while it answers every name no
 *  resolver has as its own, else only these sites and its [lists]' (ManagedSources ids). [stash] holds its sites while it
 *  answers every name, back when it answers only some. */
data class DnsRow(val type: String?, val url: String = "", val ip: String = "", val domains: List<String>? = null,
    val lists: List<String> = emptyList(), val stash: List<String> = emptyList(), val pending: String = "") {
    val general get() = domains == null

    fun toJson(): JSONObject = JSONObject().apply {
        put("Type", type ?: JSONObject.NULL)
        if (type == "DoH" && url.isNotEmpty()) put("Url", url)
        if (ip.isNotEmpty()) put("IP", ip)
        domains?.let { put("Domains", JSONArray(it)) }
        if (lists.isNotEmpty()) put("Lists", JSONArray(lists))
    }
}

/** A profile's resolvers and the names its network is asked for first ([system], null when System DNS is off).
 *  [domesticDomainsAbsent]: the profile named a Remote and a Domestic resolver without DomesticDNSDomains, so while they are
 *  the only two, both answer every name and DNS lists exist, the second answers only the lists' sites ([DnsLookups.place]). */
data class DnsLookupsDraft(val rows: List<DnsRow>, val system: List<String>? = null, val domesticDomainsAbsent: Boolean = false)

object DnsLookups {
    /** The most resolvers a profile lists (MAX_DNS_LOOKUPS in native/elarni-domain/src/routing.rs). */
    const val MAX_ROWS = 4
    /** The most names the network's own resolver is asked for first (MAX_SYSTEM_DNS_NAMES). */
    const val MAX_SYSTEM_NAMES = 1024

    /** The ids of [profile]'s downloaded lists whose sites a resolver answers. */
    fun listIds(profile: JSONObject): List<String> = profile.optJSONArray("ManagedSources")?.let { sources ->
        (0 until sources.length()).mapNotNull { sources.opt(it) as? JSONObject }.filter { it.opt("destination") == "dns" }.mapNotNull { it.opt("id") as? String }
    } ?: emptyList()

    private fun JSONObject.text(key: String) = if (isNull(key)) "" else opt(key)?.toString().orEmpty()
    private fun JSONArray.texts() = (0 until length()).map { opt(it).toString() }

    /** [profile]'s resolvers as stored: a Remote and Domestic pair without DomesticDNSDomains reads as two resolvers for every
     *  name, [place] giving the second the DNS lists. */
    fun read(profile: JSONObject): DnsLookupsDraft {
        val ids = listIds(profile)
        val lookups = profile.optJSONObject("DnsLookups")
        val resolvers = lookups?.optJSONArray("Resolvers")
        if (lookups != null && resolvers != null && resolvers.length() > 0 && (lookups.opt("Version") as? Number)?.toDouble() == 1.0) {
            val rows = (0 until resolvers.length()).mapNotNull { resolvers.opt(it) as? JSONObject }.map { row ->
                DnsRow(row.opt("Type") as? String, row.text("Url"), row.text("IP"), row.optJSONArray("Domains")?.texts(), row.optJSONArray("Lists")?.texts() ?: emptyList())
            }
            return DnsLookupsDraft(settle(rows, ids), lookups.optJSONArray("SystemDomains")?.texts())
        }
        fun ip(role: String) = profile.text("${role}DNSIP").ifEmpty { profile.text(if (profile.isNull("${role}DNSIp")) "${role}Dns" else "${role}DNSIp") }
        val explicit = profile.optJSONArray("DomesticDNSDomains")?.texts()
        return DnsLookupsDraft(settle(listOf(
            DnsRow(profile.opt("RemoteDNSType") as? String, profile.text("RemoteDNSDomain"), ip("Remote")),
            DnsRow(profile.opt("DomesticDNSType") as? String, profile.text("DomesticDNSDomain"), ip("Domestic"), explicit),
        ), ids), domesticDomainsAbsent = explicit == null)
    }

    /** [draft]'s resolvers as the decoder reads them (`to_route_model`), with [ids]' DNS lists placed ([settle]): a Remote
     *  and Domestic pair without DomesticDNSDomains, both for every name, gives the second the lists' sites alone. */
    fun place(draft: DnsLookupsDraft, ids: List<String>): List<DnsRow> {
        val rows = draft.rows
        val implicit = draft.domesticDomainsAbsent && rows.size == 2 && rows.all(DnsRow::general) && ids.isNotEmpty()
        return settle(if (implicit) listOf(rows[0], rows[1].copy(domains = emptyList())) else rows, ids)
    }

    /** Each of [ids] once, on the row that names it, else on the first row with sites of its own, as the compiler places it; a
     *  list no longer there, or on a row without sites, is dropped. */
    fun settle(rows: List<DnsRow>, ids: List<String>): List<DnsRow> {
        val placed = mutableSetOf<String>()
        val kept = rows.map { row -> row.copy(lists = row.lists.filter { !row.general && it in ids && placed.add(it) }) }
        val owner = kept.indexOfFirst { !it.general }
        if (owner < 0) return kept
        val rest = ids.filter { placed.add(it) }
        return kept.mapIndexed { index, row -> if (index == owner) row.copy(lists = row.lists + rest) else row }
    }

    /** Writes [draft] into [profile] (whose ManagedSources are as Save writes them): as Remote and Domestic while they say all
     *  of it, so a profile the user did not change this way saves as it came; else as DnsLookups, with a Remote and Domestic
     *  pair older readers can use. */
    fun write(profile: JSONObject, draft: DnsLookupsDraft) {
        val ids = listIds(profile)
        val rows = place(draft, ids)
        val system = draft.system
        val legacy = system == null && rows.size == 2 && rows[0].general && if (rows[1].general) ids.isEmpty() else rows[1].lists.size == ids.size
        // An empty value the profile did not name stays unnamed, so a profile saves as it came.
        fun role(name: String, row: DnsRow) {
            if (row.type != null) profile.put("${name}DNSType", row.type) else profile.remove("${name}DNSType")
            if (row.url.isNotEmpty() || profile.has("${name}DNSDomain")) profile.put("${name}DNSDomain", row.url)
            if (row.ip.isNotEmpty() || profile.has("${name}DNSIP")) profile.put("${name}DNSIP", row.ip)
        }
        if (legacy) {
            profile.remove("DnsLookups")
            role("Remote", rows[0]); role("Domestic", rows[1])
            val second = rows[1]
            if (second.general || second.domains!!.isEmpty() && ids.isNotEmpty() && draft.domesticDomainsAbsent) profile.remove("DomesticDNSDomains")
            else profile.put("DomesticDNSDomains", JSONArray(second.domains))
            return
        }
        profile.put("DnsLookups", JSONObject().apply {
            put("Version", 1)
            put("Resolvers", JSONArray(rows.map(DnsRow::toJson)))
            if (system != null) put("SystemDomains", JSONArray(system))
        })
        // An older reader asks the first general resolver for everything, and the second for no site of its own.
        role("Remote", rows.firstOrNull(DnsRow::general) ?: rows.first())
        role("Domestic", rows.getOrElse(1) { rows.first() })
        profile.put("DomesticDNSDomains", JSONArray())
    }

    private val label = Regex("^[a-z0-9_-]+$")
    private val digits = Regex("^[0-9]+$")

    /** [text] as a name an editor accepts for System DNS or a fixed address: a name, or "*." and a suffix (any depth below
     *  it, not the suffix itself); lower case, without a trailing dot. Null when it is not one (parse_dns_name in
     *  native/elarni-domain/src/dns_names.rs, which also checks international names on Save). */
    fun nameKey(text: String): String? {
        var name = text.trim().removeSuffix(".")
        val wildcard = name.startsWith("*.")
        if (wildcard) name = name.substring(2)
        val prefix = if (wildcard) "*." else ""
        if (name.isEmpty() || '*' in name || ':' in name || '/' in name || name.length > 253) return null
        if (name.any { it.code <= 0x20 || it.code == 0x7f }) return null
        val lower = name.lowercase()
        // An international name: the native parser checks it on Save.
        if (name.any { it.code > 0x7f }) return if (lower.split('.').any(String::isEmpty)) null else prefix + lower
        // All digits is an IPv4 address; an IPv6 one has a colon, refused above.
        val labels = lower.split('.')
        if (labels.any { it.isEmpty() || it.length > 63 || it.startsWith('-') || it.endsWith('-') || !label.matches(it) }) return null
        if (labels.all { digits.matches(it) }) return null
        return prefix + lower
    }

    /** A fixed address's [host] as Save compares names: a rule ("domain:…") or a plain name as older profiles hold it, in
     *  lower case; else (a "*." name, a final dot, an international name) [nameKey]. Null when it is no name. */
    fun hostKey(host: String): String? {
        val text = host.trim()
        if (text.isEmpty()) return null
        if (':' in text) return text.lowercase()
        val parsed = '*' in text || text.endsWith('.') || text.any { it.code > 0x7f }
        return nameKey(text) ?: if (parsed) null else text.lowercase()
    }
}
