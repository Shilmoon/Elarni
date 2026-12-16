package com.elarni

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/*
 * The routing editor's draft and what saving it would change. Profile normalization, change diffing, independent
 * per-change undo, and pending-text resolver matching delegate directly to Rust `elarni-domain`'s `"routingDraft"` v1
 * operation (`native/elarni-domain/src/routing_draft.rs`) via an injectable domain transport so JVM tests remain 100%
 * JNI-free. No Android classes, so JVM tests can call it.
 */

/** Resolver row descriptor passed to Rust `routingDraft` `op: "matchPending"`. */
data class PendingResolverRow(
    val type: String?,
    val ip: String = "",
    val url: String = "",
    val domains: List<String>? = null,
    val lists: List<String> = emptyList(),
) {
    internal fun toWireJson(): JSONObject = JSONObject().apply {
        put("type", type ?: JSONObject.NULL)
        put("ip", ip)
        put("url", url)
        put("domains", domains?.let(::JSONArray) ?: JSONObject.NULL)
        put("lists", JSONArray(lists))
    }

    companion object {
        fun from(row: DnsRow) = PendingResolverRow(row.type, row.ip, row.url, row.domains, row.lists)
    }
}

/** Decoded response of Rust `routingDraft` `op: "normalize"`. */
data class RoutingDraftNormalizeResult(
    val profile: JSONObject,
    val routeOrder: List<PathAction>,
    val proxyFallback: Boolean?,
)

/** One decoded change item from Rust `routingDraft` `op: "describe"`. */
data class RoutingDraftChange(
    val id: String,
    val sign: Char,
    val kind: String,
    val rule: String? = null,
    val network: Boolean = false,
    val sourceId: String? = null,
    val host: String? = null,
    val from: String? = null,
    val to: String? = null,
    val orderHosts: List<String> = emptyList(),
    val order: List<PathAction> = emptyList(),
    val proxy: Boolean = false,
    val settingId: String? = null,
    val rawKey: Boolean = false,
)

/** Typed bridge to Rust `elarni-domain` `"routingDraft"` v1 with strict `schemaVersion == 1` validation. */
object RoutingDraftDomain {
    private val actions = setOf("block", "direct", "proxy")
    private val destinations = setOf("block", "direct", "proxy", "dns")

    fun normalize(
        profile: JSONObject,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): RoutingDraftNormalizeResult {
        val response = domain("routingDraft", obj("op" to "normalize", "profile" to profile))
        return decodeNormalize(response)
    }

    internal data class DescribePage(
        val changes: List<RoutingDraftChange>,
        val total: Int,
        val hasMore: Boolean,
    )

    fun describe(
        before: JSONObject,
        after: JSONObject,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): List<RoutingDraftChange> = try {
        val response = domain("routingDraft", obj("op" to "describe", "before" to before, "after" to after))
        decodeDescribe(response)
    } catch (error: AppFailure) {
        if (error.code != "response_too_large") throw error
        describePaged(before, after, domain)
    }

    private fun describePaged(
        before: JSONObject,
        after: JSONObject,
        domain: (String, JSONObject) -> JSONObject,
    ): List<RoutingDraftChange> {
        val changes = mutableListOf<RoutingDraftChange>()
        var offset = 0
        var limit = 10_000
        while (true) {
            val page = try {
                decodeDescribePage(
                    domain(
                        "routingDraft",
                        obj(
                            "op" to "describe",
                            "before" to before,
                            "after" to after,
                            "offset" to offset,
                            "limit" to limit,
                        ),
                    ),
                )
            } catch (error: AppFailure) {
                if (error.code == "response_too_large" && limit > 1) {
                    limit /= 2
                    continue
                }
                throw error
            }
            if (page.changes.isEmpty() && page.hasMore) throw AppFailure("invalid_input")
            changes.addAll(page.changes)
            offset += page.changes.size
            if (!page.hasMore) break
        }
        return changes
    }

    fun undo(
        before: JSONObject,
        after: JSONObject,
        changeId: String,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): JSONObject {
        val response = domain(
            "routingDraft",
            obj("op" to "undo", "before" to before, "after" to after, "changeId" to changeId),
        )
        return decodeUndo(response)
    }

    fun matchPending(
        previous: List<PendingResolverRow>,
        next: List<PendingResolverRow>,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): List<Int?> {
        val response = domain(
            "routingDraft",
            obj(
                "op" to "matchPending",
                "previous" to JSONArray(previous.map(PendingResolverRow::toWireJson)),
                "next" to JSONArray(next.map(PendingResolverRow::toWireJson)),
            ),
        )
        return decodeMatchPending(response, previous.size)
    }

    internal fun decodeNormalize(response: JSONObject): RoutingDraftNormalizeResult = try {
        requireSchemaV1(response)
        val profile = response.strictObject("profile").copy()
        val routeOrder = strictRouteOrder(response.strictArray("routeOrder"))
        val fallback = if (!response.has("proxyFallback") || response.isNull("proxyFallback")) {
            null
        } else {
            response.strictBoolean("proxyFallback")
        }
        RoutingDraftNormalizeResult(profile, routeOrder, fallback)
    } catch (error: AppFailure) {
        throw error
    } catch (error: JSONException) {
        throw AppFailure("invalid_input", error)
    }

    internal fun decodeDescribe(response: JSONObject): List<RoutingDraftChange> = try {
        requireSchemaV1(response)
        response.strictArray("changes").strictObjects().map(::decodeChange)
    } catch (error: AppFailure) {
        throw error
    } catch (error: JSONException) {
        throw AppFailure("invalid_input", error)
    }

    internal fun decodeDescribePage(response: JSONObject): DescribePage = try {
        requireSchemaV1(response)
        val total = response.strictNonNegativeInt("total")
        val hasMore = response.strictBoolean("hasMore")
        val changes = response.strictArray("changes").strictObjects().map(::decodeChange)
        DescribePage(changes, total, hasMore)
    } catch (error: AppFailure) {
        throw error
    } catch (error: JSONException) {
        throw AppFailure("invalid_input", error)
    }

    internal fun decodeUndo(response: JSONObject): JSONObject = try {
        requireSchemaV1(response)
        response.strictObject("profile").copy()
    } catch (error: AppFailure) {
        throw error
    } catch (error: JSONException) {
        throw AppFailure("invalid_input", error)
    }

    internal fun decodeMatchPending(response: JSONObject, previousSize: Int): List<Int?> = try {
        requireSchemaV1(response)
        val raw = response.strictArray("matches")
        (0 until raw.length()).map { index ->
            val item = raw.opt(index)
            if (item == null || item == JSONObject.NULL) {
                null
            } else if (item is Int || item is Long) {
                val value = (item as Number).toInt()
                if (value !in 0 until previousSize) throw AppFailure("invalid_input")
                value
            } else {
                throw AppFailure("invalid_input")
            }
        }
    } catch (error: AppFailure) {
        throw error
    } catch (error: JSONException) {
        throw AppFailure("invalid_input", error)
    }

    private fun decodeChange(item: JSONObject): RoutingDraftChange {
        val id = item.strictString("id")
        val signText = item.strictString("sign")
        if (signText.length != 1) throw AppFailure("invalid_input")
        val sign = signText[0]
        return when (val kind = item.strictString("kind")) {
            "ruleAdded" -> RoutingDraftChange(
                id = id, sign = sign, kind = kind,
                rule = item.strictString("rule"),
                to = strictIn(item.strictString("to"), actions),
                network = item.strictBoolean("network"),
            )
            "ruleMoved" -> RoutingDraftChange(
                id = id, sign = sign, kind = kind,
                rule = item.strictString("rule"),
                from = strictIn(item.strictString("from"), actions),
                to = strictIn(item.strictString("to"), actions),
                network = item.strictBoolean("network"),
            )
            "ruleRemoved" -> RoutingDraftChange(
                id = id, sign = sign, kind = kind,
                rule = item.strictString("rule"),
                from = strictIn(item.strictString("from"), actions),
                network = item.strictBoolean("network"),
            )
            "sourceAdded" -> RoutingDraftChange(
                id = id, sign = sign, kind = kind,
                sourceId = item.strictString("sourceId"),
                host = item.strictString("host"),
                to = strictIn(item.strictString("to"), destinations),
            )
            "sourceMoved" -> RoutingDraftChange(
                id = id, sign = sign, kind = kind,
                sourceId = item.strictString("sourceId"),
                host = item.strictString("host"),
                from = strictIn(item.strictString("from"), destinations),
                to = strictIn(item.strictString("to"), destinations),
            )
            "sourceEdited" -> RoutingDraftChange(
                id = id, sign = sign, kind = kind,
                sourceId = item.strictString("sourceId"),
                host = item.strictString("host"),
            )
            "sourceRemoved" -> RoutingDraftChange(
                id = id, sign = sign, kind = kind,
                sourceId = item.strictString("sourceId"),
                host = item.strictString("host"),
                from = strictIn(item.strictString("from"), destinations),
            )
            "managedSourcesOrder" -> RoutingDraftChange(
                id = id, sign = sign, kind = kind,
                orderHosts = item.strictArray("orderHosts").strictStrings(),
            )
            "order" -> RoutingDraftChange(
                id = id, sign = sign, kind = kind,
                order = strictRouteOrder(item.strictArray("order")),
            )
            "fallback" -> RoutingDraftChange(
                id = id, sign = sign, kind = kind,
                proxy = item.strictBoolean("proxy"),
            )
            "setting" -> RoutingDraftChange(
                id = id, sign = sign, kind = kind,
                settingId = item.strictString("settingId"),
                rawKey = if (!item.has("rawKey") || item.isNull("rawKey")) false else item.strictBoolean("rawKey"),
            )
            else -> throw AppFailure("invalid_input")
        }
    }

    private fun requireSchemaV1(response: JSONObject) {
        val version = response.opt("schemaVersion")
        if ((version !is Int && version !is Long) || (version as Number).toLong() != 1L) {
            throw AppFailure("invalid_input")
        }
    }

    private fun strictRouteOrder(array: JSONArray): List<PathAction> {
        val names = array.strictStrings()
        val parsed = names.mapNotNull(PathAction::of)
        if (names.size != 3 || parsed.size != 3 || parsed.toSet().size != 3) {
            throw AppFailure("invalid_input")
        }
        return parsed
    }

    private fun strictIn(value: String, allowed: Set<String>): String =
        if (value in allowed) value else throw AppFailure("invalid_input")

    private fun JSONObject.strictString(key: String): String =
        opt(key) as? String ?: throw AppFailure("invalid_input")

    private fun JSONObject.strictBoolean(key: String): Boolean =
        opt(key) as? Boolean ?: throw AppFailure("invalid_input")

    private fun JSONObject.strictNonNegativeInt(key: String): Int {
        val raw = opt(key)
        if (raw !is Int && raw !is Long) throw AppFailure("invalid_input")
        val value = (raw as Number).toLong()
        if (value < 0L || value > Int.MAX_VALUE.toLong()) throw AppFailure("invalid_input")
        return value.toInt()
    }

    private fun JSONObject.strictObject(key: String): JSONObject =
        opt(key) as? JSONObject ?: throw AppFailure("invalid_input")

    private fun JSONObject.strictArray(key: String): JSONArray =
        opt(key) as? JSONArray ?: throw AppFailure("invalid_input")

    private fun JSONArray.strictStrings(): List<String> =
        (0 until length()).map { opt(it) as? String ?: throw AppFailure("invalid_input") }

    private fun JSONArray.strictObjects(): List<JSONObject> =
        (0 until length()).map { opt(it) as? JSONObject ?: throw AppFailure("invalid_input") }
}

/** The draft: the profile as edited, its DNS host rows (which may be empty or repeat a name until saved), and its resolvers
 *  and System DNS names ([DnsLookups], written into the profile on [compose]). Each edit returns a new draft. */
class RoutingDraft private constructor(
    private val profile: JSONObject,
    val hosts: List<Pair<String, String>>,
    val dns: DnsLookupsDraft,
    internal val domain: (String, JSONObject) -> JSONObject,
    private val cachedOrder: List<PathAction>? = null,
    private val cachedFallback: Boolean? = null,
) {
    companion object {
        /** What a new profile starts with, as the earlier editor opened it. */
        val DEFAULTS: JSONObject get() = obj("Name" to "My routing", "GlobalProxy" to "true", "RouteOrder" to "block-direct-proxy", "DomainStrategy" to "AsIs",
            "RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1", "DomesticDNSType" to "DoU", "DomesticDNSIP" to "1.1.1.1", "UseChunkFiles" to "true")
        /** The rule lists, written one rule per entry, trimmed and once each. */
        val LIST_KEYS = listOf("DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp")
        /** The most downloaded lists the decoder accepts. */
        const val MAX_SOURCES = 125
        /** The flags the decoder reads as true or false, and what it takes when one is missing. */
        private val FLAGS = mapOf("GlobalProxy" to true, "UseChunkFiles" to true, "FakeDNS" to false)

        /** The draft of [original], or of a new profile, normalized via Rust `routingDraft` `op: "normalize"`. */
        fun open(
            original: JSONObject?,
            domain: (String, JSONObject) -> JSONObject = Native::domain,
        ): RoutingDraft {
            val normalized = RoutingDraftDomain.normalize((original ?: DEFAULTS).copy(), domain)
            val profile = normalized.profile
            return RoutingDraft(
                profile,
                hostRows(profile, sorted = true),
                stashed(DnsLookups.read(profile), null, domain),
                domain,
                normalized.routeOrder,
                normalized.proxyFallback,
            )
        }

        /** [composed] (a profile as [compose] writes it, such as an undo gives) in the editor; the sites [previous]'s
         *  resolvers kept while they answered every name stay kept via Rust `routingDraft` `op: "matchPending"`. */
        fun load(
            composed: JSONObject,
            previous: RoutingDraft? = null,
            domain: (String, JSONObject) -> JSONObject = previous?.domain ?: Native::domain,
        ): RoutingDraft {
            val profile = composed.copy().apply {
                // Undo changes editable rows, never which keys came from the imported profile.
                if (previous != null) put("DnsHosts", previous.profile.mapObject("DnsHosts"))
            }
            return RoutingDraft(
                profile,
                hostRows(composed, sorted = false),
                stashed(DnsLookups.read(composed), previous?.dns, domain),
                domain,
            )
        }

        /** Only carry unsaved sites to the same resolver via Rust `matchPending`, even when Undo changes row order. */
        private fun stashed(
            dns: DnsLookupsDraft,
            previous: DnsLookupsDraft?,
            domain: (String, JSONObject) -> JSONObject,
        ): DnsLookupsDraft {
            if (previous == null || previous.rows.isEmpty() || dns.rows.isEmpty()) {
                return dns.copy(rows = dns.rows.map { it.copy(stash = it.domains.orEmpty()) })
            }
            val matches = RoutingDraftDomain.matchPending(
                previous = previous.rows.map(PendingResolverRow::from),
                next = dns.rows.map(PendingResolverRow::from),
                domain = domain,
            )
            return dns.copy(rows = dns.rows.mapIndexed { index, row ->
                val old = matches.getOrNull(index)?.let(previous.rows::getOrNull)
                row.copy(stash = row.domains ?: old?.stash.orEmpty(), pending = old?.pending.orEmpty())
            })
        }

        fun decode(
            text: String,
            domain: (String, JSONObject) -> JSONObject = Native::domain,
        ): RoutingDraft {
            val value = JSONObject(text)
            val hosts = value.optJSONArray("hosts")?.let { rows -> (0 until rows.length()).map { rows.getJSONArray(it).let { row -> row.optString(0) to row.optString(1) } } } ?: emptyList()
            val profile = value.getJSONObject("profile")
            val dns = value.optJSONObject("dns")?.let { saved ->
                DnsLookupsDraft(saved.objects("rows").map { row ->
                    DnsRow(row.opt("type") as? String, row.string("url"), row.string("ip"), row.optJSONArray("domains")?.let { row.strings("domains") }, row.strings("lists"), row.strings("stash"), row.string("pending"))
                }, saved.optJSONArray("system")?.let { saved.strings("system") }, saved.optBoolean("domesticDomainsAbsent"))
            } ?: stashed(DnsLookups.read(profile), null, domain)
            return RoutingDraft(profile, hosts, dns, domain)
        }

        private fun hostRows(profile: JSONObject, sorted: Boolean): List<Pair<String, String>> = profile.mapObject("DnsHosts").let { map ->
            map.keys().asSequence().toList().let { if (sorted) it.sorted() else it }.map { it to map.optString(it) }
        }
        /** The key of [action]'s site ([network] false) or network rules. */
        fun key(action: PathAction, network: Boolean) = action.name + if (network) "Ip" else "Sites"
        /** [lines] trimmed, without empty ones. */
        fun lines(text: String) = text.lines().map(String::trim).filter(String::isNotEmpty)
    }

    private val normalizedLazy: RoutingDraftNormalizeResult by lazy {
        RoutingDraftDomain.normalize(profile, domain)
    }

    fun encode(): String = obj("profile" to profile, "hosts" to JSONArray(hosts.map { JSONArray(listOf(it.first, it.second)) }), "dns" to JSONObject().apply {
        put("rows", JSONArray(dns.rows.map { row ->
            JSONObject().put("type", row.type).put("url", row.url).put("ip", row.ip).put("domains", row.domains?.let { JSONArray(it) })
                .put("lists", JSONArray(row.lists)).put("stash", JSONArray(row.stash)).put("pending", row.pending)
        }))
        put("system", dns.system?.let { JSONArray(it) }); put("domesticDomainsAbsent", dns.domesticDomainsAbsent)
    }).toString()

    private fun edit(change: JSONObject.() -> Unit) = RoutingDraft(profile.copy().apply(change), hosts, dns, domain)
    private fun dns(next: DnsLookupsDraft) = RoutingDraft(profile, hosts, next, domain, cachedOrder, cachedFallback)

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
    val order: List<PathAction> get() = cachedOrder ?: normalizedLazy.routeOrder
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

    val proxyFallback: Boolean get() = cachedFallback ?: normalizedLazy.proxyFallback ?: true

    // The resolvers, in the order the core asks them, with their DNS lists placed as Save writes them.
    val dnsRows: List<DnsRow> get() = DnsLookups.place(dns, DnsLookups.listIds(profile))
    /** [change] made to the resolvers as shown: a second resolver that answers the DNS lists' sites because the profile
     *  names none for it keeps them once the resolvers change around it. */
    private fun rows(change: MutableList<DnsRow>.() -> Unit) = dns(dns.copy(rows = dnsRows.toMutableList().apply(change)))
    /** [change] made to resolver [index]'s type or addresses, its sites as stored. */
    fun dnsRow(index: Int, change: (DnsRow) -> DnsRow) =
        if (index !in dns.rows.indices) this else dns(dns.copy(rows = dns.rows.mapIndexed { at, row -> if (at == index) change(row) else row }))
    /** One more resolver (DoU, no address yet), asked after the others; null when no more fit. */
    fun addDnsRow(): RoutingDraft? = if (dns.rows.size >= DnsLookups.MAX_ROWS) null else rows { add(DnsRow("DoU")) }
    /** Removes resolver [index]; its DNS lists go to the first resolver left with sites of its own. */
    fun removeDnsRow(index: Int) = if (index !in dns.rows.indices || dns.rows.size == 1) this else rows { removeAt(index) }
    /** Moves resolver [index] by [step]: up is -1. */
    fun moveDnsRow(index: Int, step: Int): RoutingDraft {
        val to = index + step
        if (index !in dns.rows.indices || to !in dns.rows.indices || step == 0) return this
        return rows { add(to, removeAt(index)) }
    }
    /** Resolver [index] answers only its sites ([on]) or every name no resolver has as its own; its sites stay kept while off. */
    fun dnsScope(index: Int, on: Boolean): RoutingDraft {
        val row = dnsRows.getOrNull(index) ?: return this
        if (on == !row.general) return this
        val next = rows { set(index, if (on) row.copy(domains = row.stash) else row.copy(domains = null, stash = row.domains.orEmpty(), lists = emptyList())) }
        return dns(next.dns.copy(domesticDomainsAbsent = false))
    }
    fun dnsSites(index: Int, sites: List<String>): RoutingDraft {
        val row = dnsRows.getOrNull(index)?.takeUnless { it.general } ?: return this
        val distinct = sites.distinct()
        return rows { set(index, row.copy(domains = distinct, stash = distinct)) }
    }
    /** DNS list [id] is answered by resolver [to], which has sites of its own. */
    fun moveDnsList(id: String, to: Int): RoutingDraft {
        if (dnsRows.getOrNull(to)?.general != false) return this
        return rows { replaceAll { row -> row.copy(lists = row.lists - id) }; set(to, this[to].copy(lists = this[to].lists + id)) }
    }
    /** The names the network's own resolver is asked for first; null turns System DNS off. */
    fun system(names: List<String>?) = dns(dns.copy(system = names))

    fun hosts(rows: List<Pair<String, String>>) = RoutingDraft(profile, rows, dns, domain, cachedOrder, cachedFallback)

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

    /** Why Save cannot write the resolvers and System DNS as they are; null when it can. The decoder checks each resolver's
     *  type and addresses. */
    fun dnsProblem(): DnsProblem? {
        if (dns.rows.none(DnsRow::general)) return DnsProblem.NoGeneral
        val names = dns.system ?: return null
        if (names.isEmpty()) return DnsProblem.NoSystemName
        if (names.size > DnsLookups.MAX_SYSTEM_NAMES) return DnsProblem.TooManySystemNames
        val seen = mutableSetOf<String>()
        return names.firstOrNull { name -> DnsLookups.nameKey(name)?.let(seen::add) != true }?.let(DnsProblem::BadName)
    }

    /** The profile as Save writes it: each rule list and resolver's sites trimmed and once each, the DNS hosts as a map,
     *  the resolvers as [DnsLookups.write] puts them. [strict] refuses a [dnsProblem], and hosts without a name or an
     *  address, a name twice (ignoring case and a final dot) or a "*." name that is none (AppFailure "invalid_input"). */
    fun compose(strict: Boolean = false): JSONObject {
        if (strict && dns.rows.any { if (it.type == "DoH") it.url.isBlank() else it.type == "DoU" && it.ip.isBlank() }) {
            throw AppFailure("invalid_input")
        }
        if (strict && dnsProblem() != null) throw AppFailure("invalid_input")
        val value = profile.copy()
        LIST_KEYS.forEach { value.put(it, JSONArray(value.strings(it).map(String::trim).filter(String::isNotEmpty).distinct())) }
        val map = JSONObject(); val seen = mutableSetOf<String>()
        hosts.forEach { (host, address) ->
            val key = if (profile.mapObject("DnsHosts").has(host.trim())) DnsLookups.hostKey(host) else DnsLookups.nameKey(host)
            if (strict && (address.isBlank() || key?.let(seen::add) != true)) throw AppFailure("invalid_input")
            map.put(host.trim(), address.trim())
        }
        value.put("DnsHosts", map)
        val rows = dns.rows.map { row -> row.copy(url = row.url.trim(), ip = row.ip.trim(), domains = row.domains?.map(String::trim)?.filter(String::isNotEmpty)?.distinct()) }
        DnsLookups.write(value, dns.copy(rows = rows, system = dns.system?.map(String::trim)))
        return value
    }
}

/** Why Save cannot write the DNS tab: no resolver for every other name, System DNS without names or with too many, or
 *  a System DNS name that is none. */
sealed interface DnsProblem {
    data object NoGeneral : DnsProblem
    data object NoSystemName : DnsProblem
    data object TooManySystemNames : DnsProblem
    data class BadName(val name: String) : DnsProblem
}

/** What a change Save makes is. */
enum class ChangeKind { Added, Removed, Moved, Order, Fallback, Setting, Edited }

/**
 * A change Save makes, as the desktop's ChangeLine: [sign] '+' added, '−' removed, '→' moved, '~' changed. [subject] is
 * the rule ([rule] true), a downloaded list's host, or for [ChangeKind.Setting] the Rust setting ID (or literal key when
 * [rawKey] is true). [from] and [to] are groups ("block", "direct", "proxy") or "dns" for a list that gives direct DNS
 * its sites. [revert] delegates to Rust `routingDraft` `op: "undo"` for [id].
 */
class RoutingChange(
    val sign: Char,
    val kind: ChangeKind,
    val subject: String,
    val rule: Boolean = false,
    val from: String? = null,
    val to: String? = null,
    val order: List<PathAction> = emptyList(),
    val proxy: Boolean = false,
    val id: String = "",
    val network: Boolean = false,
    val rawKey: Boolean = false,
    val revert: () -> JSONObject,
) {
    override fun toString() = "$sign $kind $subject ${from.orEmpty()}→${to.orEmpty()} $order"
}

object RoutingChanges {
    /** The groups in the order [profile] checks them, resolved by Rust `routingDraft` `op: "normalize"`. */
    fun routeOrder(
        profile: JSONObject,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): List<PathAction> = RoutingDraftDomain.normalize(profile, domain).routeOrder

    /** Where what no rule takes goes: true to the server; null when the decoder would refuse the value. */
    fun proxyFallback(
        profile: JSONObject,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): Boolean? = RoutingDraftDomain.normalize(profile, domain).proxyFallback

    /** What saving [after] changes in [before], computed by Rust `routingDraft` `op: "describe"`, each with independent
     *  undo via Rust `routingDraft` `op: "undo"`. */
    fun describe(
        before: JSONObject,
        after: JSONObject,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): List<RoutingChange> = RoutingDraftDomain.describe(before, after, domain).map { change ->
        val revert: () -> JSONObject = { RoutingDraftDomain.undo(before, after, change.id, domain) }
        when (change.kind) {
            "ruleAdded" -> RoutingChange(change.sign, ChangeKind.Added, change.rule!!, rule = true, to = change.to, id = change.id, network = change.network, revert = revert)
            "ruleMoved" -> RoutingChange(change.sign, ChangeKind.Moved, change.rule!!, rule = true, from = change.from, to = change.to, id = change.id, network = change.network, revert = revert)
            "ruleRemoved" -> RoutingChange(change.sign, ChangeKind.Removed, change.rule!!, rule = true, from = change.from, id = change.id, network = change.network, revert = revert)
            "sourceAdded" -> RoutingChange(change.sign, ChangeKind.Added, change.host!!, to = change.to, id = change.id, revert = revert)
            "sourceMoved" -> RoutingChange(change.sign, ChangeKind.Moved, change.host!!, from = change.from, to = change.to, id = change.id, revert = revert)
            "sourceEdited" -> RoutingChange(change.sign, ChangeKind.Edited, change.host!!, id = change.id, revert = revert)
            "sourceRemoved" -> RoutingChange(change.sign, ChangeKind.Removed, change.host!!, from = change.from, id = change.id, revert = revert)
            "managedSourcesOrder" -> RoutingChange(change.sign, ChangeKind.Setting, "managedSourcesOrder", id = change.id, revert = revert)
            "order" -> RoutingChange(change.sign, ChangeKind.Order, "RouteOrder", order = change.order, id = change.id, revert = revert)
            "fallback" -> RoutingChange(change.sign, ChangeKind.Fallback, "GlobalProxy", proxy = change.proxy, id = change.id, revert = revert)
            "setting" -> RoutingChange(change.sign, ChangeKind.Setting, change.settingId!!, id = change.id, rawKey = change.rawKey, revert = revert)
            else -> throw AppFailure("invalid_input")
        }
    }
}
