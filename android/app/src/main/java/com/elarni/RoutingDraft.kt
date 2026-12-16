package com.elarni

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/*
 * The routing editor's draft and what saving it would change, ported from the desktop editor (lib/routing_editor.dart,
 * lib/routing_rules_editor.dart's lanes, routeOrder and describeChanges). DNS reading, list placement, validation, and
 * patch composition delegate to Rust elarni-domain ("dnsDraft" and "dnsCompose" in native/elarni-domain/src/dns_editor.rs)
 * through an injectable domain transport so JVM tests replay Rust-pinned responses without Android JNI. No Android
 * classes, so JVM tests can call it.
 */

/** One resolver, in the order the core asks them. [id] tracks row identity across Rust `dnsDraft`/`dnsCompose`
 *  exchanges; [type] "DoH", "DoU" or null when the profile names neither; [url] a DoH URL (kept while the row is DoU);
 *  [ip] a DoU address or a DoH bootstrap address; [domains] null while it answers every name no resolver has as its own,
 *  else only these sites and its [lists]' (ManagedSources ids). [stash] holds its sites while it answers every name,
 *  back when it answers only some; [pending] holds unsubmitted text typed into its site-add field. */
data class DnsRow(val id: String = "", val type: String? = null, val url: String = "", val ip: String = "",
    val domains: List<String>? = null, val lists: List<String> = emptyList(), val stash: List<String> = emptyList(), val pending: String = "") {
    val general get() = domains == null

    internal fun toWireJson(): JSONObject = JSONObject().apply {
        if (id.isNotEmpty()) put("id", id)
        if (type != null) put("type", type)
        if (url.isNotEmpty()) put("url", url)
        if (ip.isNotEmpty()) put("ip", ip)
        domains?.let { put("domains", JSONArray(it)) }
        if (lists.isNotEmpty()) put("lists", JSONArray(lists))
    }
}

/** A profile's resolvers and the names its network is asked for first ([system], null when System DNS is off).
 *  [domesticDomainsAbsent] and [implicitOwnerId] track a legacy Remote/Domestic pair without DomesticDNSDomains so
 *  Rust `dnsCompose` places downloaded DNS lists on the implicit owner; [unsupported] marks an unknown DnsLookups
 *  version so Save refuses to overwrite it. */
data class DnsLookupsDraft(val rows: List<DnsRow>, val system: List<String>? = null, val domesticDomainsAbsent: Boolean = false,
    val implicitOwnerId: String? = null, val unsupported: Boolean = false)

/** One validation issue returned by Rust `dnsCompose` (`DnsIssue` in native/elarni-domain/src/dns_editor.rs). */
data class DnsIssue(val code: String, val rowIndex: Int? = null, val value: String? = null) {
    fun toProblem(): DnsProblem = when (code) {
        "unsupportedDnsLookups" -> DnsProblem.Unsupported
        "noGeneralResolver", "emptyResolvers" -> DnsProblem.NoGeneral
        "missingListOwner" -> DnsProblem.MissingListOwner
        "emptySystemNames" -> DnsProblem.NoSystemName
        "tooManySystemNames" -> DnsProblem.TooManySystemNames
        "invalidSystemName", "duplicateSystemName" -> DnsProblem.BadName(value.orEmpty())
        "invalidResolverType", "invalidResolverUrl", "invalidResolverIp", "invalidResolverDomain",
        "conflictingBootstrapHost", "tooManyResolvers" -> DnsProblem.InvalidResolver(code, rowIndex, value)
        "invalidHostName", "invalidHostAddress", "duplicateHostName", "tooManyHosts" -> DnsProblem.InvalidHost(code, rowIndex, value)
        else -> DnsProblem.Other(code)
    }
}

/** Decoded response of Rust v1 `dnsDraft`. */
data class DnsDraftResult(val rows: List<DnsRow>, val placedRows: List<DnsRow>, val system: List<String>?,
    val hosts: List<Pair<String, String>>, val importedHosts: List<String>, val fakeDns: Boolean,
    val domesticDomainsAbsent: Boolean, val implicitOwnerId: String?, val unsupported: Boolean) {
    fun toDraft(): DnsLookupsDraft = DnsLookupsDraft(rows, system, domesticDomainsAbsent, implicitOwnerId, unsupported)
}

/** Decoded response of Rust v1 `dnsCompose`. */
data class DnsComposeResult(val ok: Boolean, val issues: List<DnsIssue>, val placedRows: List<DnsRow>, val set: JSONObject,
    val remove: List<String>, val previewSet: JSONObject?, val previewRemove: List<String>?, val normalizedSystem: List<String>?)

/** Outcome of adding one or more System DNS names through Rust `dnsCompose(deduplicateSystem = true)`. */
sealed interface AddSystemNamesResult {
    data class Added(val draft: RoutingDraft) : AddSystemNamesResult
    data class Rejected(val problem: DnsProblem) : AddSystemNamesResult
}

/** Typed Kotlin bridge to Rust `elarni-domain`'s v1 `dnsDraft` and `dnsCompose` operations. */
object DnsDomain {
    /** The most resolvers a profile lists (`MAX_DNS_LOOKUPS` in native/elarni-domain/src/routing.rs). */
    const val MAX_ROWS = 4
    /** The most names the network's own resolver is asked for first (`MAX_SYSTEM_DNS_NAMES`). */
    const val MAX_SYSTEM_NAMES = 1024

    /** Every DNS-owned field on a routing profile, including legacy aliases stripped by `dnsCompose`. */
    internal val DNS_OWNED_KEYS = listOf("DnsLookups", "RemoteDNSType", "RemoteDNSDomain", "RemoteDNSIP", "RemoteDNSIp", "RemoteDns",
        "DomesticDNSType", "DomesticDNSDomain", "DomesticDNSIP", "DomesticDNSIp", "DomesticDns", "DomesticDNSDomains", "DnsHosts", "FakeDNS", "FakeDns")

    /** The ids of [profile]'s downloaded lists whose sites a resolver answers. */
    fun listIds(profile: JSONObject): List<String> = profile.optJSONArray("ManagedSources")?.let { sources ->
        (0 until sources.length()).mapNotNull { sources.opt(it) as? JSONObject }.filter { it.opt("destination") == "dns" }.mapNotNull { it.opt("id") as? String }
    } ?: emptyList()

    /** Deep-copies any JSON value so patches and snapshots never alias mutable JSON objects/arrays. */
    internal fun deepCopyJson(value: Any?): Any = when (value) {
        null, JSONObject.NULL -> JSONObject.NULL
        is JSONObject -> JSONObject(value.toString())
        is JSONArray -> JSONArray(value.toString())
        else -> value
    }

    /** Projects only the DNS-owned keys of [profile] (deep-copied) so unrelated profile fields are never copied to Rust. */
    internal fun dnsSnapshot(profile: JSONObject): JSONObject = JSONObject().apply {
        for (key in DNS_OWNED_KEYS) if (profile.has(key)) put(key, deepCopyJson(profile.get(key)))
    }

    private fun requireSchemaV1(response: JSONObject) {
        val version = response.opt("schemaVersion")
        if ((version !is Int && version !is Long) || (version as Number).toLong() != 1L) throw AppFailure("invalid_input")
    }
    private fun JSONObject.strictString(key: String): String = opt(key) as? String ?: throw AppFailure("invalid_input")
    private fun JSONObject.strictOptionalString(key: String): String? = if (!has(key) || isNull(key)) null else opt(key) as? String ?: throw AppFailure("invalid_input")
    private fun JSONObject.strictBoolean(key: String): Boolean = opt(key) as? Boolean ?: throw AppFailure("invalid_input")
    private fun JSONObject.strictArray(key: String): JSONArray = opt(key) as? JSONArray ?: throw AppFailure("invalid_input")
    private fun JSONObject.strictObject(key: String): JSONObject = (opt(key) as? JSONObject)?.copy() ?: throw AppFailure("invalid_input")
    private fun JSONArray.strictStrings(): List<String> = (0 until length()).map { opt(it) as? String ?: throw AppFailure("invalid_input") }
    private fun JSONArray.strictObjects(): List<JSONObject> = (0 until length()).map { opt(it) as? JSONObject ?: throw AppFailure("invalid_input") }

    private fun decodeRow(row: JSONObject) = DnsRow(row.strictString("id"), row.strictOptionalString("type"), row.strictString("url"), row.strictString("ip"),
        if (!row.has("domains") || row.isNull("domains")) null else row.strictArray("domains").strictStrings(), row.strictArray("lists").strictStrings())

    private fun decodeIssue(issue: JSONObject): DnsIssue {
        val rowIndex = if (!issue.has("rowIndex") || issue.isNull("rowIndex")) null
        else (issue.opt("rowIndex") as? Number)?.takeIf { it is Int || it is Long }?.toInt() ?: throw AppFailure("invalid_input")
        return DnsIssue(issue.strictString("code"), rowIndex, issue.strictOptionalString("value"))
    }

    /** Calls Rust v1 `dnsDraft` on [profile] (projecting only DNS-owned keys and [managedListIds]). */
    fun dnsDraft(profile: JSONObject, managedListIds: List<String>? = null, domain: (String, JSONObject) -> JSONObject = Native::domain): DnsDraftResult {
        val payload = JSONObject().put("profile", dnsSnapshot(profile)).put("managedListIds", JSONArray(managedListIds ?: listIds(profile)))
        val response = domain("dnsDraft", payload)
        return try {
            requireSchemaV1(response)
            DnsDraftResult(
                rows = response.strictArray("rows").strictObjects().map(::decodeRow),
                placedRows = response.strictArray("placedRows").strictObjects().map(::decodeRow),
                system = if (!response.has("system") || response.isNull("system")) null else response.strictArray("system").strictStrings(),
                hosts = response.strictArray("hosts").strictObjects().map { it.strictString("host") to it.strictString("address") },
                importedHosts = response.strictArray("importedHosts").strictStrings(),
                fakeDns = response.strictBoolean("fakeDns"),
                domesticDomainsAbsent = response.strictBoolean("domesticDomainsAbsent"),
                implicitOwnerId = response.strictOptionalString("implicitOwnerId"),
                unsupported = response.strictBoolean("unsupported"),
            )
        } catch (error: AppFailure) { throw error } catch (error: JSONException) { throw AppFailure("invalid_input", error) }
    }

    /** Calls Rust v1 `dnsCompose` to validate and compose edited DNS state against [original]. */
    fun dnsCompose(original: JSONObject, rows: List<DnsRow>, system: List<String>? = null, domesticDomainsAbsent: Boolean = false,
        implicitOwnerId: String? = null, unsupported: Boolean = false, managedListIds: List<String>? = null, hosts: List<Pair<String, String>>? = null,
        importedHosts: List<String>? = null, fakeDns: Boolean? = null, customDns: Boolean = false, previewPatch: Boolean = false,
        deduplicateSystem: Boolean = false, domain: (String, JSONObject) -> JSONObject = Native::domain): DnsComposeResult {
        val payload = JSONObject().put("original", dnsSnapshot(original)).put("rows", JSONArray(rows.map(DnsRow::toWireJson)))
        if (system != null) payload.put("system", JSONArray(system))
        if (hosts != null) payload.put("hosts", JSONArray(hosts.map { (host, address) -> obj("host" to host, "address" to address) }))
        if (importedHosts != null) payload.put("importedHosts", JSONArray(importedHosts))
        if (fakeDns != null) payload.put("fakeDns", fakeDns)
        if (managedListIds != null) payload.put("managedListIds", JSONArray(managedListIds))
        if (domesticDomainsAbsent) payload.put("domesticDomainsAbsent", true)
        if (implicitOwnerId != null) payload.put("implicitOwnerId", implicitOwnerId)
        if (unsupported) payload.put("unsupported", true)
        if (customDns) payload.put("customDns", true)
        if (previewPatch) payload.put("previewPatch", true)
        if (deduplicateSystem) payload.put("deduplicateSystem", true)
        val response = domain("dnsCompose", payload)
        return try {
            requireSchemaV1(response)
            DnsComposeResult(
                ok = response.strictBoolean("ok"),
                issues = response.strictArray("issues").strictObjects().map(::decodeIssue),
                placedRows = response.strictArray("placedRows").strictObjects().map(::decodeRow),
                set = response.strictObject("set"),
                remove = response.strictArray("remove").strictStrings(),
                previewSet = if (!response.has("previewSet") || response.isNull("previewSet")) null else response.strictObject("previewSet"),
                previewRemove = if (!response.has("previewRemove") || response.isNull("previewRemove")) null else response.strictArray("previewRemove").strictStrings(),
                normalizedSystem = if (!response.has("normalizedSystem") || response.isNull("normalizedSystem")) null else response.strictArray("normalizedSystem").strictStrings(),
            )
        } catch (error: AppFailure) { throw error } catch (error: JSONException) { throw AppFailure("invalid_input", error) }
    }

    /** Applies a canonical `dnsCompose` patch onto [target], removing keys in [remove] and deep-copying values in [set]
     *  so mutations never alias and unchanged entries keep their existing key order. */
    fun applyDnsPatch(target: JSONObject, set: JSONObject, remove: List<String>) {
        for (key in remove) target.remove(key)
        val keys = set.keys()
        while (keys.hasNext()) {
            val key = keys.next(); val value = set.get(key)
            if (target.has(key) && RoutingChanges.same(target.opt(key), value)) continue
            target.put(key, deepCopyJson(value))

/** Canonical routing presets and default profile/Custom DNS values owned by Rust `elarni-domain`. */
class RoutingPresetsData(
    russianSites: List<String>,
    profileDefaults: JSONObject,
    customDnsDefaults: JSONObject,
    customDnsFields: List<String>,
) {
    val russianSites: List<String> = russianSites.toList()
    val customDnsFields: List<String> = customDnsFields.toList()
    private val profileSnapshot = profileDefaults.copy()
    private val customDnsSnapshot = customDnsDefaults.copy()
    val profileDefaults: JSONObject get() = profileSnapshot.copy()
    val customDnsDefaults: JSONObject get() = customDnsSnapshot.copy()
}

object RoutingPresets {
    private val lock = Any()
    @Volatile private var cached: RoutingPresetsData? = null
    @Volatile private var loader: () -> JSONObject = { Native.domain("routingPresets", JSONObject()) }

    private fun JSONObject.strictStrings(key: String): List<String> {
        val array = opt(key) as? JSONArray ?: throw AppFailure("invalid_input")
        if (array.length() == 0) throw AppFailure("invalid_input")
        return List(array.length()) { index ->
            (array.opt(index) as? String)?.takeIf(String::isNotEmpty) ?: throw AppFailure("invalid_input")
        }
    }

    /** Strictly decodes a v1 `routingPresets` response from `elarni-domain`. */
    fun decode(response: JSONObject): RoutingPresetsData {
        if (response.opt("schemaVersion") != 1) throw AppFailure("invalid_input")
        val presets = response.opt("presets") as? JSONObject ?: throw AppFailure("invalid_input")
        val russianSites = presets.strictStrings("russianSites")
        val defaults = response.opt("defaults") as? JSONObject ?: throw AppFailure("invalid_input")
        val profileDefaults = defaults.opt("profile") as? JSONObject ?: throw AppFailure("invalid_input")
        val customDnsDefaults = defaults.opt("customDns") as? JSONObject ?: throw AppFailure("invalid_input")
        val customDnsFields = defaults.strictStrings("customDnsFields")
        return RoutingPresetsData(russianSites, profileDefaults, customDnsDefaults, customDnsFields)
    }

    /** Returns already-loaded presets without blocking or touching JNI, or null before first load. */
    fun peek(): RoutingPresetsData? = cached

    /** Loads and caches presets from Rust `routingPresets`; never caches failures. */
    fun load(): RoutingPresetsData {
        cached?.let { return it }
        synchronized(lock) {
            cached?.let { return it }
            val decoded = decode(loader())
            cached = decoded
            return decoded
        }
    }

    fun current(): RoutingPresetsData = load()

    internal fun setLoaderForTest(testLoader: () -> JSONObject) {
        synchronized(lock) {
            loader = testLoader
            cached = null
        }
    }

    internal fun resetForTest() {
        synchronized(lock) {
            loader = { Native.domain("routingPresets", JSONObject()) }
            cached = null
        }
    }
}

/** The draft: the profile as edited, its DNS host rows (which may be empty or repeat a name until saved), and its
 *  resolvers and System DNS names (validated and composed by Rust `dnsCompose` on demand, cached per immutable draft
 *  instance so preview and Save at the same revision share one call). Each edit returns a new draft. */
class RoutingDraft private constructor(private val profile: JSONObject, val hosts: List<Pair<String, String>>, val dns: DnsLookupsDraft,
    private val originalDns: JSONObject, val importedHosts: List<String>, val customDns: Boolean, private val nextRowId: Int,
    internal val domain: (String, JSONObject) -> JSONObject, internal val transportFailed: Boolean = false) {
    companion object {
        /** The rule lists, written one rule per entry, trimmed and once each. */
        val LIST_KEYS = listOf("DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp")
        /** The most downloaded lists the decoder accepts. */
        const val MAX_SOURCES = 125
        /** The most resolvers a profile lists (`MAX_DNS_LOOKUPS`). */
        const val MAX_DNS_LOOKUPS = DnsDomain.MAX_ROWS
        /** The most System DNS names a profile lists (`MAX_SYSTEM_DNS_NAMES`). */
        const val MAX_SYSTEM_DNS_NAMES = DnsDomain.MAX_SYSTEM_NAMES
        /** The flags the decoder reads as true or false, and what it takes when one is missing. */
        private val FLAGS = mapOf("GlobalProxy" to true, "UseChunkFiles" to true, "FakeDNS" to false)

        private fun nextRowIdFor(rows: List<DnsRow>): Int =
            maxOf(rows.size, rows.mapNotNull { it.id.removePrefix("r").toIntOrNull()?.plus(1) }.maxOrNull() ?: 0)

        /** The draft of [original], or of a new profile from [defaults] (or Rust `routingPresets`, or Custom DNS defaults
         *  when [customDns] is true). Legacy Remote/Domestic IP and FakeDns aliases are read by Rust `dnsDraft` and stripped cleanly by `dnsCompose`. */
        fun open(original: JSONObject?, defaults: JSONObject? = null, customDns: Boolean = false, domain: (String, JSONObject) -> JSONObject = Native::domain): RoutingDraft {
            val profile = (original ?: defaults ?: if (customDns) RoutingPresets.current().customDnsDefaults else RoutingPresets.current().profileDefaults).copy()
            val originalDns = DnsDomain.dnsSnapshot(profile)
            val drafted = DnsDomain.dnsDraft(profile, domain = domain)
            val dns = stashed(drafted, null)
            return RoutingDraft(profile, drafted.hosts, dns, originalDns, drafted.importedHosts, customDns, nextRowIdFor(dns.rows), domain)
        }
        /** [composed] (a profile as [compose] writes it, such as an undo gives) in the editor; [previous]'s imported
         *  host keys, opening DNS snapshot, and local unsaved sites/pending text stay preserved across Undo/reload. */
        fun load(composed: JSONObject, previous: RoutingDraft? = null, domain: (String, JSONObject) -> JSONObject = previous?.domain ?: Native::domain): RoutingDraft {
            val profile = composed.copy()
            val drafted = DnsDomain.dnsDraft(profile, domain = domain)
            val dns = stashed(drafted, previous?.dnsRows)
            return RoutingDraft(profile, drafted.hosts, dns, previous?.originalDns?.copy() ?: DnsDomain.dnsSnapshot(profile),
                previous?.importedHosts ?: drafted.importedHosts, previous?.customDns ?: false, nextRowIdFor(dns.rows), domain)
        }
        /** Carries unsaved [DnsRow.stash] and [DnsRow.pending] across reload/Undo by matching Rust-placed rows on both
         *  sides (exact `(type, url, ip, domains, lists)` first, then unique `(type, url, ip)` among remaining rows),
         *  while keeping raw [drafted.rows] for composition — never matching by position-regenerated IDs. */
        private fun stashed(drafted: DnsDraftResult, previousPlaced: List<DnsRow>?): DnsLookupsDraft {
            val dns = drafted.toDraft()
            val oldRows = previousPlaced.orEmpty(); val newRows = dns.rows; val newPlaced = drafted.placedRows
            if (oldRows.isEmpty() || newRows.isEmpty() || newPlaced.size != newRows.size) {
                return dns.copy(rows = newRows.map { row -> row.copy(stash = row.domains.orEmpty(), pending = "") })
            }
            val matchedOld = BooleanArray(oldRows.size); val matchedNew = BooleanArray(newPlaced.size)
            val pairOf = arrayOfNulls<DnsRow>(newPlaced.size)
            fun link(oldIdx: Int, newIdx: Int) { matchedOld[oldIdx] = true; matchedNew[newIdx] = true; pairOf[newIdx] = oldRows[oldIdx] }
            data class ExactKey(val type: String?, val url: String, val ip: String, val domains: List<String>?, val lists: List<String>)
            fun exactKey(row: DnsRow) = ExactKey(row.type, row.url, row.ip, row.domains, row.lists)
            val oldExact = linkedMapOf<ExactKey, MutableList<Int>>(); val newExact = linkedMapOf<ExactKey, MutableList<Int>>()
            oldRows.forEachIndexed { i, row -> oldExact.getOrPut(exactKey(row)) { mutableListOf() } += i }
            newPlaced.forEachIndexed { i, row -> newExact.getOrPut(exactKey(row)) { mutableListOf() } += i }
            for ((key, os) in oldExact) newExact[key]?.takeIf { it.size == os.size }?.let { ns -> for (k in os.indices) link(os[k], ns[k]) }
            val oldEp = linkedMapOf<Triple<String?, String, String>, MutableList<Int>>()
            val newEp = linkedMapOf<Triple<String?, String, String>, MutableList<Int>>()
            oldRows.forEachIndexed { i, row -> if (!matchedOld[i]) oldEp.getOrPut(Triple(row.type, row.url, row.ip)) { mutableListOf() } += i }
            newPlaced.forEachIndexed { i, row -> if (!matchedNew[i]) newEp.getOrPut(Triple(row.type, row.url, row.ip)) { mutableListOf() } += i }
            for ((key, os) in oldEp) if (os.size == 1 && newEp[key]?.size == 1) link(os.single(), newEp[key]!!.single())
            return dns.copy(rows = newRows.mapIndexed { i, row ->
                val old = pairOf[i]
                row.copy(stash = row.domains ?: old?.stash.orEmpty(), pending = old?.pending.orEmpty())
            })
        }
        /** Decodes a saved draft from [encode], remaining backward-compatible with older saved drafts that omit
         *  `id`, `implicitOwnerId`, `unsupported`, `originalDns`, `importedHosts`, `customDns`, or `nextRowId`. */
        fun decode(text: String, domain: (String, JSONObject) -> JSONObject = Native::domain): RoutingDraft {
            val value = JSONObject(text)
            val hosts = value.optJSONArray("hosts")?.let { rows -> (0 until rows.length()).map { rows.getJSONArray(it).let { row -> row.optString(0) to row.optString(1) } } } ?: emptyList()
            val profile = value.getJSONObject("profile")
            val originalDns = value.optJSONObject("originalDns")?.copy() ?: DnsDomain.dnsSnapshot(profile)
            val importedHosts = value.optJSONArray("importedHosts")?.strings() ?: originalDns.mapObject("DnsHosts").keys().asSequence().toList().sorted()
            val customDns = value.optBoolean("customDns", false)
            val dns = value.optJSONObject("dns")?.let { saved ->
                DnsLookupsDraft(saved.objects("rows").mapIndexed { index, row ->
                    DnsRow(row.string("id").ifEmpty { "r$index" }, if (row.isNull("type")) null else row.opt("type") as? String, row.string("url"), row.string("ip"),
                        row.optJSONArray("domains")?.let { row.strings("domains") }, row.strings("lists"), row.strings("stash"), row.string("pending"))
                }, saved.optJSONArray("system")?.let { saved.strings("system") }, saved.optBoolean("domesticDomainsAbsent"),
                    if (saved.isNull("implicitOwnerId")) null else saved.opt("implicitOwnerId") as? String, saved.optBoolean("unsupported", false))
            } ?: stashed(DnsDomain.dnsDraft(profile, domain = domain), null)
            return RoutingDraft(profile, hosts, dns, originalDns, importedHosts, customDns, maxOf(value.optInt("nextRowId", 0), nextRowIdFor(dns.rows)), domain,
                transportFailed = value.optBoolean("transportFailed", false))
        }
        /** Fail-closed draft preserving the opening profile when Rust `dnsDraft` fails on open/decode. */
        internal fun transportFailedDraft(original: JSONObject?, customDns: Boolean = false,
            domain: (String, JSONObject) -> JSONObject = Native::domain): RoutingDraft {
            val profile = (original ?: if (customDns) DnsChoice.CUSTOM_DEFAULTS else DEFAULTS).copy()
            val originalDns = DnsDomain.dnsSnapshot(profile)
            val hosts = originalDns.mapObject("DnsHosts").let { map ->
                map.keys().asSequence().toList().sorted().map { key -> key to map.string(key) }
            }
            return RoutingDraft(profile, hosts, DnsLookupsDraft(emptyList()), originalDns, hosts.map(Pair<String, String>::first), customDns, 0, domain, transportFailed = true)
        }
        /** The key of [action]'s site ([network] false) or network rules. */
        fun key(action: PathAction, network: Boolean) = action.name + if (network) "Ip" else "Sites"
        /** [lines] trimmed, without empty ones. */
        fun lines(text: String) = text.lines().map(String::trim).filter(String::isNotEmpty)
    }

    private val composedDns: DnsComposeResult by lazy {
        DnsDomain.dnsCompose(originalDns, dns.rows, dns.system, dns.domesticDomainsAbsent, dns.implicitOwnerId, dns.unsupported,
            DnsDomain.listIds(profile), hosts, importedHosts, if (profile.has("FakeDNS")) flag("FakeDNS") else null,
            customDns, previewPatch = true, deduplicateSystem = false, domain = domain)
    }

    fun encode(): String = obj("profile" to profile, "hosts" to JSONArray(hosts.map { JSONArray(listOf(it.first, it.second)) }), "dns" to JSONObject().apply {
        put("rows", JSONArray(dns.rows.map { row ->
            JSONObject().put("id", row.id).put("type", row.type).put("url", row.url).put("ip", row.ip)
                .put("domains", row.domains?.let { JSONArray(it) }).put("lists", JSONArray(row.lists)).put("stash", JSONArray(row.stash)).put("pending", row.pending)
        }))
        put("system", dns.system?.let { JSONArray(it) }); put("domesticDomainsAbsent", dns.domesticDomainsAbsent)
        put("implicitOwnerId", dns.implicitOwnerId); put("unsupported", dns.unsupported)
    }, "originalDns" to originalDns, "importedHosts" to JSONArray(importedHosts), "customDns" to customDns, "nextRowId" to nextRowId).apply {
        if (transportFailed) put("transportFailed", true)
    }.toString()
    internal fun rawProfileCopy(): JSONObject = if (customDns) DnsChoice.customFields(profile.copy()) else profile.copy()
    private fun edit(change: JSONObject.() -> Unit) = RoutingDraft(profile.copy().apply(change), hosts, dns, originalDns, importedHosts, customDns, nextRowId, domain, transportFailed)
    private fun dns(next: DnsLookupsDraft, nextId: Int = nextRowId) = RoutingDraft(profile, hosts, next, originalDns, importedHosts, customDns, nextId, domain, transportFailed)

    fun string(key: String, fallback: String = "") = profile.string(key, fallback)
    /** A flag as the decoder reads it: true, "true", false or "false" (Fake DNS also under its legacy key); else its default. */
    fun flag(key: String): Boolean {
        fun parse(value: Any?): Boolean? = when (value) { true, "true" -> true; false, "false" -> false; else -> null }
        return parse(profile.opt(key)) ?: (if (key == "FakeDNS") parse(profile.opt("FakeDns")) else null) ?: FLAGS[key] ?: false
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
    fun addRussianSites(sites: List<String> = RoutingPresets.current().russianSites) =
        edit { put("DirectSites", JSONArray(lines(withSites(strings("DirectSites").joinToString("\n"), sites)))) }

    val proxyFallback get() = flag("GlobalProxy")

    // The resolvers, in the order the core asks them, with Rust-placed domains & lists and local typing/stash kept intact.
    val dnsRows: List<DnsRow> get() {
        val byId = dns.rows.associateBy(DnsRow::id)
        return composedDns.placedRows.mapIndexed { index, placed ->
            val local = byId[placed.id] ?: dns.rows.getOrNull(index)
            if (local != null) placed.copy(type = local.type, url = local.url, ip = local.ip, stash = local.stash, pending = local.pending) else placed
        }
    }
    /** [change] made to the resolvers as shown: a second resolver that answers the DNS lists' sites because the profile
     *  names none for it keeps them once the resolvers change around it. */
    private fun rows(nextId: Int = nextRowId, change: MutableList<DnsRow>.() -> Unit) = dns(dns.copy(rows = dnsRows.toMutableList().apply(change)), nextId)
    /** [change] made to resolver [index]'s type, addresses, or local pending text, keeping its ID and stored sites. */
    fun dnsRow(index: Int, change: (DnsRow) -> DnsRow): RoutingDraft =
        if (dns.unsupported || index !in dns.rows.indices) this
        else dns(dns.copy(rows = dns.rows.mapIndexed { at, row ->
            if (at == index) change(row).let { if (it.id.isEmpty()) it.copy(id = row.id) else it } else row
        }))
    /** One more resolver (DoU, no address yet), asked after the others; null when no more fit or unsupported. */
    fun addDnsRow(): RoutingDraft? =
        if (dns.unsupported || dns.rows.size >= MAX_DNS_LOOKUPS) null else rows(nextRowId + 1) { add(DnsRow(id = "r$nextRowId", type = "DoU")) }
    /** Removes resolver [index]; its DNS lists go to the first resolver left with sites of its own. */
    fun removeDnsRow(index: Int) = if (dns.unsupported || index !in dns.rows.indices || dns.rows.size == 1) this else rows { removeAt(index) }
    /** Moves resolver [index] by [step]: up is -1. */
    fun moveDnsRow(index: Int, step: Int): RoutingDraft {
        val to = index + step
        if (dns.unsupported || index !in dns.rows.indices || to !in dns.rows.indices || step == 0) return this
        return rows { add(to, removeAt(index)) }
    }
    /** Resolver [index] answers only its sites ([on]) or every name no resolver has as its own; its sites stay kept while off. */
    fun dnsScope(index: Int, on: Boolean): RoutingDraft {
        if (dns.unsupported) return this
        val row = dnsRows.getOrNull(index) ?: return this
        if (on == !row.general) return this
        val next = rows { set(index, if (on) row.copy(domains = row.stash) else row.copy(domains = null, stash = row.domains.orEmpty(), lists = emptyList())) }
        return next.dns(next.dns.copy(domesticDomainsAbsent = false, implicitOwnerId = null))
    }
    fun dnsSites(index: Int, sites: List<String>): RoutingDraft {
        if (dns.unsupported) return this
        val row = dnsRows.getOrNull(index)?.takeUnless { it.general } ?: return this
        val distinct = sites.distinct()
        return rows { set(index, row.copy(domains = distinct, stash = distinct)) }
    }
    /** DNS list [id] is answered by resolver [to], which has sites of its own. */
    fun moveDnsList(id: String, to: Int): RoutingDraft {
        if (dns.unsupported || dnsRows.getOrNull(to)?.general != false) return this
        return rows { replaceAll { row -> row.copy(lists = row.lists - id) }; set(to, this[to].copy(lists = this[to].lists + id)) }
    }
    /** The names the network's own resolver is asked for first; null turns System DNS off. */
    fun system(names: List<String>?) = if (dns.unsupported) this else dns(dns.copy(system = names))
    /** Tokenizes [rawText] on whitespace/commas and validates/deduplicates against existing System DNS names via Rust
     *  `dnsCompose(deduplicateSystem = true)`, returning [AddSystemNamesResult.Rejected] without mutating on error. */
    fun addSystemNames(rawText: String): AddSystemNamesResult {
        val current = dns.system ?: if (dns.unsupported) emptyList() else return AddSystemNamesResult.Added(this)
        val tokens = rawText.split(Regex("[\\s,]+")).filter(String::isNotEmpty)
        if (tokens.isEmpty()) return AddSystemNamesResult.Added(this)
        val result = DnsDomain.dnsCompose(originalDns, dns.rows, current + tokens, dns.domesticDomainsAbsent, dns.implicitOwnerId, dns.unsupported,
            DnsDomain.listIds(profile), hosts, importedHosts, if (profile.has("FakeDNS")) flag("FakeDNS") else null,
            customDns, previewPatch = false, deduplicateSystem = true, domain = domain)
        val blocking = result.issues.firstOrNull { it.code == "invalidSystemName" || it.code == "tooManySystemNames" || it.code == "unsupportedDnsLookups" }
        if (blocking != null) return AddSystemNamesResult.Rejected(blocking.toProblem())
        val normalized = result.normalizedSystem ?: return AddSystemNamesResult.Rejected(DnsProblem.Other("invalid_input"))
        return AddSystemNamesResult.Added(system(normalized))
    }

    fun hosts(rows: List<Pair<String, String>>) = RoutingDraft(profile, rows, dns, originalDns, importedHosts, customDns, nextRowId, domain, transportFailed)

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

    /** Why Save cannot write the DNS section as it stands; null when Rust `dnsCompose` reports `ok = true`. */
    fun dnsProblem(): DnsProblem? = if (composedDns.ok) null else composedDns.issues.firstOrNull()?.toProblem() ?: DnsProblem.Other("invalid_input")

    /** The profile as Save writes it: each rule list trimmed and once each, and the DNS fields patched from Rust
     *  `dnsCompose`. [strict] refuses any `dnsCompose` issue with `AppFailure("invalid_input")` without mutating the
     *  opening profile; non-strict applies `previewSet`/`previewRemove` when available (leaving unsupported v2 intact). */
    fun compose(strict: Boolean = false): JSONObject {
        val result = composedDns
        if (strict && !result.ok) throw AppFailure("invalid_input")
        val value = profile.copy()
        LIST_KEYS.forEach { value.put(it, JSONArray(value.strings(it).map(String::trim).filter(String::isNotEmpty).distinct())) }
        for (key in DnsDomain.DNS_OWNED_KEYS) {
            if (originalDns.has(key)) value.put(key, DnsDomain.deepCopyJson(originalDns.get(key))) else value.remove(key)
        }
        if (result.ok) DnsDomain.applyDnsPatch(value, result.set, result.remove)
        else if (result.previewSet != null && result.previewRemove != null) DnsDomain.applyDnsPatch(value, result.previewSet, result.previewRemove)
        return if (customDns) DnsChoice.customFields(value) else value
    }
}

/** Why Save cannot write the DNS tab, mapped from Rust `dnsCompose` issues. */
sealed interface DnsProblem {
    data object Unsupported : DnsProblem
    data object NoGeneral : DnsProblem
    data object MissingListOwner : DnsProblem
    data object NoSystemName : DnsProblem
    data object TooManySystemNames : DnsProblem
    data class BadName(val name: String) : DnsProblem
    data class InvalidResolver(val code: String, val rowIndex: Int?, val value: String?) : DnsProblem
    data class InvalidHost(val code: String, val rowIndex: Int?, val value: String?) : DnsProblem
    data class Other(val code: String) : DnsProblem
}

/** Editor-boundary wrapper catching `AppFailure` from Rust DNS transport (e.g. `RESPONSE_TOO_LARGE` on an imported
 *  profile) so opening, preview, row actions, Undo, and Save preserve the draft, report an error, and never crash. */
internal object DnsEditorBoundary {
    data class Preview(val profile: JSONObject, val rows: List<DnsRow>, val transportFailed: Boolean)
    sealed interface SaveResult {
        data class Saved(val profile: JSONObject) : SaveResult
        data class Rejected(val problem: DnsProblem) : SaveResult
    }

    fun open(original: JSONObject?, defaults: JSONObject? = null, customDns: Boolean = false, domain: (String, JSONObject) -> JSONObject = Native::domain): RoutingDraft =
        try { RoutingDraft.open(original, defaults = defaults, customDns = customDns, domain = domain) }
        catch (_: AppFailure) { RoutingDraft.transportFailedDraft(original, defaults = defaults, customDns = customDns, domain = domain) }

    fun decode(encoded: String, original: JSONObject?, customDns: Boolean = false, domain: (String, JSONObject) -> JSONObject = Native::domain): RoutingDraft =
        try { RoutingDraft.decode(encoded, domain) }
        catch (_: AppFailure) { RoutingDraft.transportFailedDraft(original, customDns, domain) }

    fun load(composed: JSONObject, previous: RoutingDraft, domain: (String, JSONObject) -> JSONObject = previous.domain): RoutingDraft? =
        try { RoutingDraft.load(composed, previous, domain) }
        catch (_: AppFailure) { null }

    fun preview(draft: RoutingDraft): Preview {
        if (draft.transportFailed) return Preview(draft.rawProfileCopy(), draft.dns.rows, transportFailed = true)
        return try {
            Preview(draft.compose(strict = false), draft.dnsRows, transportFailed = false)
        } catch (_: AppFailure) {
            Preview(draft.rawProfileCopy(), draft.dns.rows, transportFailed = true)
        }
    }

    /** Whether leaving the editor must ask to discard unsaved edits, accounting for uncomposed DNS/host edits when
     *  preview composition failed (where [Preview.profile] falls back to the raw profile). */
    fun isDirty(draft: RoutingDraft, preview: Preview, baseline: JSONObject, opened: RoutingDraft, hasChanges: Boolean = false): Boolean =
        hasChanges || !RoutingChanges.same(preview.profile, baseline) ||
            (preview.transportFailed && (draft.dns != opened.dns || draft.hosts != opened.hosts))

    fun baseline(original: JSONObject?, defaults: JSONObject? = null, customDns: Boolean = false, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject =
        preview(open(original, defaults = defaults, customDns = customDns, domain = domain)).profile

    fun save(draft: RoutingDraft): SaveResult {
        if (draft.transportFailed) return SaveResult.Rejected(DnsProblem.Other("dns_failed"))
        return try {
            draft.dnsProblem()?.let { return SaveResult.Rejected(it) }
            SaveResult.Saved(draft.compose(strict = true))
        } catch (_: AppFailure) {
            SaveResult.Rejected(DnsProblem.Other("dns_failed"))
        }
    }

    fun mutate(draft: RoutingDraft, edit: (RoutingDraft) -> RoutingDraft?): RoutingDraft? =
        try { edit(draft) } catch (_: AppFailure) { null }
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
    /** The keys a profile's resolvers are written in: with DnsLookups on either side, one change, undone together. */
    private val dnsKeys = listOf("RemoteDNSType", "RemoteDNSIP", "RemoteDNSDomain", "DomesticDNSType", "DomesticDNSIP", "DomesticDNSDomain", "DomesticDNSDomains", "DnsLookups")

    /** The groups in the order [profile] checks them, as its RouteOrder names them, else the decoder's default. */
    fun routeOrder(profile: JSONObject): List<PathAction> {
        val names = profile.string("RouteOrder").lowercase().split('-')
        val actions = names.mapNotNull { PathAction.of(it) }
        return if (names.size == 3 && actions.toSet().size == 3) actions else listOf(PathAction.Block, PathAction.Proxy, PathAction.Direct)
    }
    /** Where what no rule takes goes: true to the server; null when the decoder would refuse the value. */
    fun proxyFallback(profile: JSONObject): Boolean? = when (profile.opt("GlobalProxy").takeUnless { it == JSONObject.NULL }) { null, true, "true" -> true; false, "false" -> false; else -> null }

    /** The name the change list gives a setting key: one name may cover several keys. */
    fun settingLabel(key: String) = when (key) {
        "Name" -> "profileName"
        "RemoteDNSType", "RemoteDNSIP", "RemoteDNSDomain" -> "remoteDns"
        "DomesticDNSType", "DomesticDNSIP", "DomesticDNSDomain" -> "directDns"
        "DomesticDNSDomains" -> "domainsUsingDirectDns"
        "DnsLookups" -> "dnsLookups"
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
    fun describe(before: JSONObject, after: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): List<RoutingChange> {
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
            if (sources(before).none { sourceId(it) == id && it.opt("destination") == "dns" }) return
            val rows = optJSONObject("DnsLookups")?.optJSONArray("Resolvers") ?: return
            val previous = DnsDomain.dnsDraft(before, domain = domain).placedRows
            val index = previous.indexOfFirst { id in it.lists }
            val original = previous.getOrNull(index) ?: return
            fun endpoint(row: JSONObject, old: DnsRow) = row.string("Type") == old.type &&
                row.string("IP") == old.ip && row.string("Url") == old.url
            val available = (0 until rows.length()).map(rows::getJSONObject).filter { it.has("Domains") }.toMutableList()
            // Keep unchanged siblings out of the candidates even when they shared the owner's old endpoint.
            for ((position, old) in previous.withIndex()) {
                if (position == index || old.general) continue
                val unchanged = available.singleOrNull { endpoint(it, old) &&
                    it.strings("Domains") == old.domains && it.strings("Lists") == old.lists }
                if (unchanged != null) available.remove(unchanged)
            }
            val candidates = available.filter { endpoint(it, original) }.ifEmpty { available }
            val related = candidates.filter { it.strings("Lists") == original.lists - id }.ifEmpty { candidates }
            val scoped = related.filter { it.strings("Domains") == original.domains }.ifEmpty { related }
            val owner = rows.optJSONObject(index)?.takeIf { it in scoped } ?: scoped.firstOrNull() ?: return
            if ((0 until rows.length()).none { id in rows.getJSONObject(it).strings("Lists") }) {
                val ids = owner.strings("Lists").toMutableList()
                ids.add(original.lists.indexOf(id).coerceIn(0, ids.size), id)
                owner.put("Lists", JSONArray(ids))
            }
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
        val lookups = before.has("DnsLookups") || after.has("DnsLookups")
        (before.keys().asSequence() + after.keys().asSequence()).distinct().filter { it !in ruleKeys }.forEach { key ->
            val label = if (lookups && key in dnsKeys) "dnsLookups" else settingLabel(key)
            if (!same(before.opt(key), after.opt(key))) settings.getOrPut(label) { mutableListOf() } += key
        }
        settings.forEach { (label, keys) -> lines += RoutingChange('~', ChangeKind.Setting, label, revert = reset(if (label == "dnsLookups") dnsKeys else keys)) }
        return lines
    }
}
