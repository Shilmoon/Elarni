package com.elarni

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/*
 * The routing editor's draft and what saving it would change. DNS reading, list placement, validation, and patch
 * composition delegate to Rust `elarni-domain` (`"dnsDraft"` and `"dnsCompose"` in `native/elarni-domain/src/dns_editor.rs`),
 * canonical presets and defaults delegate to `"routingPresets"`, and profile normalization, change diffing, independent
 * per-change undo, and pending-text resolver matching delegate to `"routingDraft"` (`native/elarni-domain/src/routing_draft.rs`)
 * through an injectable domain transport so JVM tests remain 100% JNI-free. No Android classes, so JVM tests can call it.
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

    /** Structural JSON equality independent of object key order. */
    internal fun sameJson(a: Any?, b: Any?): Boolean = when {
        (a == null || a == JSONObject.NULL) && (b == null || b == JSONObject.NULL) -> true
        a is JSONObject && b is JSONObject -> a.length() == b.length() && a.keys().asSequence().all { key -> b.has(key) && sameJson(a.opt(key), b.opt(key)) }
        a is JSONArray && b is JSONArray -> a.length() == b.length() && (0 until a.length()).all { i -> sameJson(a.opt(i), b.opt(i)) }
        else -> a == b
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
            if (target.has(key) && sameJson(target.opt(key), value)) continue
            target.put(key, deepCopyJson(value))
        }
    }
}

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

/** The draft: the profile as edited, its DNS host rows (which may be empty or repeat a name until saved), its
 *  resolvers and System DNS names (validated and composed by Rust `dnsCompose` on demand, cached per immutable draft
 *  instance so preview and Save at the same revision share one call), and its optional local policy v1 ([policy],
 *  kept null on legacy v1 profiles until the user makes a policy-requiring edit). Each edit returns a new draft. */
class RoutingDraft private constructor(
    private val profile: JSONObject,
    val hosts: List<Pair<String, String>>,
    val dns: DnsLookupsDraft,
    private val originalDns: JSONObject,
    val importedHosts: List<String>,
    val customDns: Boolean,
    private val nextRowId: Int,
    internal val domain: (String, JSONObject) -> JSONObject,
    internal val transportFailed: Boolean = false,
    private val cachedOrder: List<PathAction>? = null,
    private val cachedFallback: Boolean? = null,
    private val policyJson: JSONObject? = null,
) {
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
         *  when [customDns] is true), normalized via Rust `routingDraft` `op: "normalize"` and read via Rust `dnsDraft`,
         *  with optional local [policy] v1. */
        fun open(
            original: JSONObject?,
            policy: JSONObject? = null,
            defaults: JSONObject? = null,
            customDns: Boolean = false,
            domain: (String, JSONObject) -> JSONObject = Native::domain,
        ): RoutingDraft {
            val raw = (original ?: defaults ?: if (customDns) RoutingPresets.current().customDnsDefaults else RoutingPresets.current().profileDefaults).copy()
            val normalized = RoutingDraftDomain.normalize(raw, domain)
            val profile = normalized.profile
            val originalDns = DnsDomain.dnsSnapshot(raw)
            val drafted = DnsDomain.dnsDraft(raw, domain = domain)
            val dns = stashed(drafted, null, domain)
            return RoutingDraft(
                profile,
                drafted.hosts,
                dns,
                originalDns,
                drafted.importedHosts,
                customDns,
                nextRowIdFor(dns.rows),
                domain,
                cachedOrder = normalized.routeOrder,
                cachedFallback = normalized.proxyFallback,
                policyJson = policy?.copy(),
            )
        }

        /** [composed] (a profile as [compose] writes it, such as an undo gives) in the editor; [previous]'s imported
         *  host keys, opening DNS snapshot, and local unsaved sites/pending text stay preserved across Undo/reload via
         *  Rust `routingDraft` `op: "matchPending"`. */
        fun load(
            composed: JSONObject,
            previous: RoutingDraft? = null,
            domain: (String, JSONObject) -> JSONObject = previous?.domain ?: Native::domain,
            policy: JSONObject? = previous?.policy,
        ): RoutingDraft {
            val profile = composed.copy()
            val drafted = DnsDomain.dnsDraft(profile, domain = domain)
            val dns = stashed(drafted, previous?.dnsRows, domain)
            return RoutingDraft(
                profile,
                drafted.hosts,
                dns,
                previous?.originalDns?.copy() ?: DnsDomain.dnsSnapshot(profile),
                previous?.importedHosts ?: drafted.importedHosts,
                previous?.customDns ?: false,
                nextRowIdFor(dns.rows),
                domain,
                policyJson = policy?.copy(),
            )
        }

        /** Carries unsaved [DnsRow.stash] and [DnsRow.pending] across reload/Undo by matching Rust-placed rows via
         *  Rust `routingDraft` `op: "matchPending"`, while keeping raw [drafted.rows] for composition. */
        private fun stashed(
            drafted: DnsDraftResult,
            previousPlaced: List<DnsRow>?,
            domain: (String, JSONObject) -> JSONObject,
        ): DnsLookupsDraft {
            val dns = drafted.toDraft()
            val oldRows = previousPlaced.orEmpty()
            val newRows = dns.rows
            val newPlaced = drafted.placedRows
            if (oldRows.isEmpty() || newRows.isEmpty() || newPlaced.size != newRows.size) {
                return dns.copy(rows = newRows.map { row -> row.copy(stash = row.domains.orEmpty(), pending = "") })
            }
            val matches = RoutingDraftDomain.matchPending(
                previous = oldRows.map(PendingResolverRow::from),
                next = newPlaced.map(PendingResolverRow::from),
                domain = domain,
            )
            return dns.copy(rows = newRows.mapIndexed { index, row ->
                val old = matches.getOrNull(index)?.let(oldRows::getOrNull)
                row.copy(stash = row.domains ?: old?.stash.orEmpty(), pending = old?.pending.orEmpty())
            })
        }

        /** Decodes a saved draft from [encode], remaining backward-compatible with older saved drafts that omit
         *  `id`, `implicitOwnerId`, `unsupported`, `originalDns`, `importedHosts`, `customDns`, or `nextRowId`. */
        fun decode(
            text: String,
            domain: (String, JSONObject) -> JSONObject = Native::domain,
        ): RoutingDraft {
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
            } ?: stashed(DnsDomain.dnsDraft(profile, domain = domain), null, domain)
            val policy = value.optJSONObject("policy")?.copy()
            return RoutingDraft(profile, hosts, dns, originalDns, importedHosts, customDns, maxOf(value.optInt("nextRowId", 0), nextRowIdFor(dns.rows)), domain,
                transportFailed = value.optBoolean("transportFailed", false), policyJson = policy)
        }
        /** Fail-closed draft preserving the opening profile when Rust `dnsDraft` fails on open/decode. */
        internal fun transportFailedDraft(
            original: JSONObject?,
            policy: JSONObject? = null,
            defaults: JSONObject? = null,
            customDns: Boolean = false,
            domain: (String, JSONObject) -> JSONObject = Native::domain,
        ): RoutingDraft {
            val fallbackDefaults = defaults ?: RoutingPresets.peek()?.let { if (customDns) it.customDnsDefaults else it.profileDefaults } ?: JSONObject()
            val profile = (original ?: fallbackDefaults).copy()
            val originalDns = DnsDomain.dnsSnapshot(profile)
            val hosts = originalDns.mapObject("DnsHosts").let { map ->
                map.keys().asSequence().toList().sorted().map { key -> key to map.string(key) }
            }
            return RoutingDraft(profile, hosts, DnsLookupsDraft(emptyList()), originalDns, hosts.map(Pair<String, String>::first), customDns, 0, domain, transportFailed = true, policyJson = policy?.copy())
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

    private val normalizedLazy: RoutingDraftNormalizeResult by lazy {
        RoutingDraftDomain.normalize(profile, domain)
    }

    val hasPolicy: Boolean get() = policyJson != null
    val policy: JSONObject? get() = policyJson?.copy()
    val usesAdvancedTargets: Boolean get() = policyJson?.objects("rules")?.any { rule ->
        when (rule.string("kind")) {
            "custom" -> true
            "managed" -> rule.optJSONObject("target")?.string("kind") !in PolicyRouting.VALID_BUILTIN_ACTIONS
            else -> false
        }
    } == true
    val hasUnavailableTargets: Boolean get() = policyJson?.objects("rules")?.any {
        it.optJSONObject("target")?.string("kind") == "unavailable"
    } == true

    fun encode(): String = obj("profile" to profile, "hosts" to JSONArray(hosts.map { JSONArray(listOf(it.first, it.second)) }), "dns" to JSONObject().apply {
        put("rows", JSONArray(dns.rows.map { row ->
            JSONObject().put("id", row.id).put("type", row.type).put("url", row.url).put("ip", row.ip)
                .put("domains", row.domains?.let { JSONArray(it) }).put("lists", JSONArray(row.lists)).put("stash", JSONArray(row.stash)).put("pending", row.pending)
        }))
        put("system", dns.system?.let { JSONArray(it) }); put("domesticDomainsAbsent", dns.domesticDomainsAbsent)
        put("implicitOwnerId", dns.implicitOwnerId); put("unsupported", dns.unsupported)
    }, "originalDns" to originalDns, "importedHosts" to JSONArray(importedHosts), "customDns" to customDns, "nextRowId" to nextRowId).apply {
        if (transportFailed) put("transportFailed", true)
        if (policyJson != null) put("policy", policyJson)
    }.toString()
    internal fun rawProfileCopy(): JSONObject = if (customDns) DnsChoice.customFields(profile.copy()) else profile.copy()
    private fun edit(change: JSONObject.() -> Unit) = RoutingDraft(profile.copy().apply(change), hosts, dns, originalDns, importedHosts, customDns, nextRowId, domain, transportFailed, policyJson = policyJson)
    private fun dns(next: DnsLookupsDraft, nextId: Int = nextRowId) = RoutingDraft(profile, hosts, next, originalDns, importedHosts, customDns, nextId, domain, transportFailed, cachedOrder, cachedFallback, policyJson)
    private fun withPolicy(nextPolicy: JSONObject, change: JSONObject.() -> Unit = {}): RoutingDraft {
        val nextProfile = profile.copy().apply(change)
        PolicyRouting.syncProfileWithPolicy(nextProfile, nextPolicy)
        return RoutingDraft(nextProfile, hosts, dns, originalDns, importedHosts, customDns, nextRowId, domain, transportFailed, policyJson = nextPolicy)
    }
    private fun materializedPolicy(): JSONObject = policyJson?.copy() ?: PolicyRouting.materializeRoutingPolicy(profile)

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
    val order: List<PathAction> get() = cachedOrder ?: normalizedLazy.routeOrder
    /** Moves [action] by [step] in the order: up is -1. When a local policy is active, shifts the built-in entry
     *  within the ordered policy sequence and keeps RouteOrder synchronized. */
    fun shift(action: PathAction, step: Int): RoutingDraft {
        if (policyJson != null) {
            val rules = policyJson.objects("rules")
            val at = rules.indexOfFirst { it.string("kind") == "builtin" && it.string("action") == action.name.lowercase() }
            if (at < 0) return this
            return shiftPolicyRule(at, step)
        }
        val order = order.toMutableList(); val to = order.indexOf(action) + step
        if (to !in order.indices) return this
        order.add(to, order.removeAt(order.indexOf(action)))
        return edit { put("RouteOrder", order.joinToString("-") { it.name.lowercase() }) }
    }

    /** Ordered rules in the active local policy, or the virtual legacy view when no local policy exists yet. */
    fun policyRules(): List<JSONObject> =
        policyJson?.objects("rules")?.map { it.copy() } ?: PolicyRouting.materializeRoutingPolicy(profile).objects("rules")

    /** Effective destination of a non-DNS managed source (reads local policy target when materialized). */
    fun managedTarget(sourceId: String): PolicyDestination {
        policyJson?.objects("rules")?.firstOrNull { it.string("kind") == "managed" && it.string("sourceId") == sourceId }?.let { rule ->
            return PolicyDestination.fromJson(rule.optJSONObject("target")) ?: PolicyDestination.Block
        }
        val dest = sources.firstOrNull { it.string("id") == sourceId }?.string("destination")
        return PathAction.of(dest)?.let(PolicyDestination::fromAction) ?: PolicyDestination.Block
    }

    private fun validateMatchers(domains: List<String>, ips: List<String>): Pair<List<String>, List<String>> {
        val cleanDomains = domains.map(String::trim).filter(String::isNotEmpty).distinct()
        val cleanIps = ips.map(String::trim).filter(String::isNotEmpty).distinct()
        if (cleanDomains.isEmpty() && cleanIps.isEmpty()) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
        if (cleanDomains.any { !PolicyRouting.validMatcher(it, false) } || cleanIps.any { !PolicyRouting.validMatcher(it, true) }) {
            throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
        }
        return cleanDomains to cleanIps
    }

    /** Adds a custom policy rule with unique [id] and validated domain/IP matchers; materializes local policy on first edit. */
    fun addCustomRule(
        domains: List<String>,
        ips: List<String>,
        target: PolicyDestination,
        id: String = newId(),
        insertAt: Int? = null,
    ): RoutingDraft {
        if (!target.isUserSelectable) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
        val (cleanDomains, cleanIps) = validateMatchers(domains, ips)
        val next = materializedPolicy()
        val rules = next.objects("rules").toMutableList()
        if (rules.size >= PolicyRouting.MAX_POLICY_RULES) throw AppFailure(PolicyRouting.ERR_BUDGET_EXCEEDED)
        if (rules.any { it.string("kind") == "custom" && it.string("id") == id }) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
        val entry = obj(
            "kind" to "custom",
            "id" to id,
            "domains" to JSONArray(cleanDomains),
            "ips" to JSONArray(cleanIps),
            "target" to target.toJson(),
        )
        val defaultPos = rules.indexOfFirst { it.string("kind") == "managed" }.let { if (it < 0) rules.size else it }
        rules.add((insertAt ?: defaultPos).coerceIn(0, rules.size), entry)
        next.put("rules", JSONArray(rules))
        return withPolicy(next)
    }

    /** Updates a custom rule's matchers and destination in place, keeping its ID and sequence position. */
    fun updateCustomRule(ruleId: String, domains: List<String>, ips: List<String>, target: PolicyDestination): RoutingDraft {
        if (!target.isUserSelectable) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
        val (cleanDomains, cleanIps) = validateMatchers(domains, ips)
        val current = policyJson ?: return this
        val rules = current.objects("rules").toMutableList()
        val at = rules.indexOfFirst { it.string("kind") == "custom" && it.string("id") == ruleId }
        if (at < 0) return this
        rules[at] = obj(
            "kind" to "custom",
            "id" to ruleId,
            "domains" to JSONArray(cleanDomains),
            "ips" to JSONArray(cleanIps),
            "target" to target.toJson(),
        )
        return withPolicy(current.copy().put("rules", JSONArray(rules)))
    }

    /** Changes only a custom rule's target (e.g. target-only edit or unavailable-target replacement). */
    fun setCustomRuleTarget(ruleId: String, target: PolicyDestination): RoutingDraft {
        if (!target.isUserSelectable) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
        val current = policyJson ?: return this
        val rules = current.objects("rules").toMutableList()
        val at = rules.indexOfFirst { it.string("kind") == "custom" && it.string("id") == ruleId }
        if (at < 0) return this
        rules[at] = rules[at].copy().put("target", target.toJson())
        return withPolicy(current.copy().put("rules", JSONArray(rules)))
    }

    /** Removes a custom rule from the local policy sequence. */
    fun removeCustomRule(ruleId: String): RoutingDraft {
        val current = policyJson ?: return this
        val rules = current.objects("rules").filterNot { it.string("kind") == "custom" && it.string("id") == ruleId }
        if (rules.size == current.objects("rules").size) return this
        return withPolicy(current.copy().put("rules", JSONArray(rules)))
    }

    /** Moves a built-in chip to any destination: built-in moves stay legacy v1 when no policy exists; Server/Group
     *  materializes local policy and inserts a custom rule immediately after [from]'s built-in section. */
    fun moveChipToTarget(
        from: PathAction,
        rule: String,
        network: Boolean,
        target: PolicyDestination,
        customRuleId: String = newId(),
    ): RoutingDraft {
        if (!target.isUserSelectable) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
        PolicyDestination.toAction(target)?.let { toAction -> return move(from, toAction, rule) }
        val isSite = rule in list(key(from, false))
        val isIp = rule in list(key(from, true))
        val domains = if (isSite || (!isIp && !network)) listOf(rule) else emptyList()
        val ips = if (isIp || (!isSite && network)) listOf(rule) else emptyList()
        val (cleanDomains, cleanIps) = validateMatchers(domains, ips)
        val next = materializedPolicy()
        val rules = next.objects("rules").toMutableList()
        if (rules.size >= PolicyRouting.MAX_POLICY_RULES) throw AppFailure(PolicyRouting.ERR_BUDGET_EXCEEDED)
        val afterBuiltin = rules.indexOfFirst { it.string("kind") == "builtin" && it.string("action") == from.name.lowercase() }
            .let { if (it < 0) rules.size else it + 1 }
        rules.add(afterBuiltin, obj(
            "kind" to "custom",
            "id" to customRuleId,
            "domains" to JSONArray(cleanDomains),
            "ips" to JSONArray(cleanIps),
            "target" to target.toJson(),
        ))
        next.put("rules", JSONArray(rules))
        return withPolicy(next) {
            for (net in listOf(false, true)) {
                val k = key(from, net)
                val existing = strings(k)
                if (rule in existing) put(k, JSONArray(existing.filter { it != rule }))
            }
        }
    }

    /** Changes a non-DNS managed list's destination while preserving its `id`, `url`, and `matchMode` so verified list
     *  contents and digests remain valid without re-downloading. */
    fun setManagedTarget(sourceId: String, target: PolicyDestination): RoutingDraft {
        if (!target.isUserSelectable) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
        val idx = sources.indexOfFirst { it.string("id") == sourceId && it.string("destination") != "dns" }
        if (idx < 0) return this
        val builtIn = PolicyDestination.toAction(target)
        if (policyJson == null && builtIn != null) {
            val nextSources = sources.mapIndexed { at, src ->
                if (at == idx) src.copy().put("destination", builtIn.name.lowercase()) else src.copy()
            }
            return edit { put("ManagedSources", JSONArray(nextSources)) }
        }
        val next = materializedPolicy()
        val rules = next.objects("rules").toMutableList()
        val ruleAt = rules.indexOfFirst { it.string("kind") == "managed" && it.string("sourceId") == sourceId }
        if (ruleAt >= 0) {
            rules[ruleAt] = rules[ruleAt].copy().put("target", target.toJson())
        } else {
            if (rules.size >= PolicyRouting.MAX_POLICY_RULES) throw AppFailure(PolicyRouting.ERR_BUDGET_EXCEEDED)
            rules.add(obj("kind" to "managed", "sourceId" to sourceId, "target" to target.toJson()))
        }
        next.put("rules", JSONArray(rules))
        return withPolicy(next)
    }

    /** Moves an entry at [index] in the unified rule sequence by [step] (-1 up, +1 down), keeping `RouteOrder` synced. */
    fun shiftPolicyRule(index: Int, step: Int): RoutingDraft {
        val currentRules = policyRules()
        val to = index + step
        if (index !in currentRules.indices || to !in currentRules.indices || step == 0) return this
        // Keep a legacy v1 draft pure v1 when simply swapping two built-in sections.
        if (policyJson == null && currentRules[index].string("kind") == "builtin" && currentRules[to].string("kind") == "builtin") {
            val action = PathAction.of(currentRules[index].string("action")) ?: return this
            return shift(action, step)
        }
        val next = materializedPolicy()
        val rules = next.objects("rules").toMutableList()
        if (index !in rules.indices || to !in rules.indices) return this
        rules.add(to, rules.removeAt(index))
        next.put("rules", JSONArray(rules))
        return withPolicy(next)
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

    val proxyFallback: Boolean get() = cachedFallback ?: normalizedLazy.proxyFallback ?: true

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

    fun hosts(rows: List<Pair<String, String>>) = RoutingDraft(profile, rows, dns, originalDns, importedHosts, customDns, nextRowId, domain, transportFailed, cachedOrder, cachedFallback, policyJson)

    val sources: List<JSONObject> get() = profile.objects("ManagedSources")
    fun sources(items: List<JSONObject>): RoutingDraft {
        if (policyJson == null) return edit { put("ManagedSources", JSONArray(items)) }
        val previousById = sources.associateBy { it.string("id") }
        val nonDnsById = items.filter { it.string("destination") != "dns" }.associateBy { it.string("id") }
        val nextRules = mutableListOf<JSONObject>()
        val seenManaged = HashSet<String>()
        for (rule in policyJson.objects("rules")) {
            if (rule.string("kind") != "managed") {
                nextRules += rule.copy()
                continue
            }
            val sid = rule.string("sourceId")
            val updated = nonDnsById[sid] ?: continue
            seenManaged += sid
            val prevDest = previousById[sid]?.string("destination")
            val nextDest = updated.string("destination")
            val nextRule = if (prevDest != null && prevDest != nextDest && nextDest in PolicyRouting.VALID_BUILTIN_ACTIONS) {
                rule.copy().put("target", obj("kind" to nextDest))
            } else {
                rule.copy()
            }
            nextRules += nextRule
        }
        for (src in items) {
            val sid = src.string("id")
            val dest = src.string("destination")
            if (dest != "dns" && sid !in seenManaged) {
                val kind = if (dest in PolicyRouting.VALID_BUILTIN_ACTIONS) dest else "block"
                nextRules += obj("kind" to "managed", "sourceId" to sid, "target" to obj("kind" to kind))
            }
        }
        val nextPolicy = policyJson.copy().put("rules", JSONArray(nextRules))
        return withPolicy(nextPolicy) { put("ManagedSources", JSONArray(items.map { it.copy() })) }
    }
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
        policyJson?.let { PolicyRouting.syncProfileWithPolicy(value, it) }
        return if (customDns) DnsChoice.customFields(value) else value
    }

    /** Normalized local policy v1 for saving, or null for pure legacy v1 profiles. When [strict] is true,
     *  rejects unavailable repair targets (unless explicitly preserved in [allowPreservedUnavailable] as
     *  untouched sibling repair states), invalid custom matchers, missing built-ins, or exceeded rule limits. */
    fun composePolicy(strict: Boolean = false, allowPreservedUnavailable: Map<String, String> = emptyMap()): JSONObject? {
        val current = policyJson ?: return null
        val rules = current.objects("rules")
        if (strict && rules.size > PolicyRouting.MAX_POLICY_RULES) throw AppFailure(PolicyRouting.ERR_BUDGET_EXCEEDED)
        val out = JSONArray()
        val seenBuiltins = HashSet<String>()
        val seenCustom = HashSet<String>()
        val seenManaged = HashSet<String>()
        val nonDnsSources = sources.filter { it.string("destination") != "dns" }.mapTo(HashSet()) { it.string("id") }
        fun targetAllowed(ruleKey: String, target: PolicyDestination?): Boolean = when {
            target == null -> false
            target.isUserSelectable -> true
            target is PolicyDestination.Unavailable -> allowPreservedUnavailable[ruleKey] == target.reason
            else -> false
        }
        for (rule in rules) {
            when (rule.string("kind")) {
                "builtin" -> {
                    val action = rule.string("action")
                    if (strict && (action !in PolicyRouting.VALID_BUILTIN_ACTIONS || !seenBuiltins.add(action))) {
                        throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
                    }
                    out.put(obj("kind" to "builtin", "action" to action))
                }
                "custom" -> {
                    val rid = rule.string("id")
                    val domains = rule.strings("domains").map(String::trim).filter(String::isNotEmpty).distinct()
                    val ips = rule.strings("ips").map(String::trim).filter(String::isNotEmpty).distinct()
                    val target = PolicyDestination.fromJson(rule.optJSONObject("target"))
                    if (strict) {
                        if (rid.isEmpty() || !seenCustom.add(rid)) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
                        validateMatchers(domains, ips)
                        if (!targetAllowed("c:$rid", target)) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
                    }
                    out.put(obj(
                        "kind" to "custom",
                        "id" to rid,
                        "domains" to JSONArray(domains),
                        "ips" to JSONArray(ips),
                        "target" to (target?.toJson() ?: rule.mapObject("target").copy()),
                    ))
                }
                "managed" -> {
                    val sid = rule.string("sourceId")
                    val target = PolicyDestination.fromJson(rule.optJSONObject("target"))
                    if (strict) {
                        if (sid !in nonDnsSources || !seenManaged.add(sid)) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
                        if (!targetAllowed("m:$sid", target)) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
                    }
                    out.put(obj(
                        "kind" to "managed",
                        "sourceId" to sid,
                        "target" to (target?.toJson() ?: rule.mapObject("target").copy()),
                    ))
                }
                else -> if (strict) throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
            }
        }
        if (strict && (seenBuiltins.size != 3 || nonDnsSources.any { it !in seenManaged })) {
            throw AppFailure(PolicyRouting.ERR_POLICY_INVALID)
        }
        return obj("version" to PolicyRouting.ROUTING_POLICY_VERSION, "rules" to out)
    }
}

/** Serializable linear Undo/Redo stack for [RoutingDraft] edits, surviving rotation and Activity recreation. */
data class RoutingDraftHistory(
    val past: List<String> = emptyList(),
    val future: List<String> = emptyList(),
) {
    val canUndo: Boolean get() = past.isNotEmpty()
    val canRedo: Boolean get() = future.isNotEmpty()

    fun push(currentEncoded: String, maxDepth: Int = 64): RoutingDraftHistory =
        RoutingDraftHistory(past = (past + currentEncoded).takeLast(maxDepth), future = emptyList())

    fun undo(currentEncoded: String, maxDepth: Int = 64): Pair<String, RoutingDraftHistory>? {
        val prev = past.lastOrNull() ?: return null
        return prev to RoutingDraftHistory(past = past.dropLast(1), future = (listOf(currentEncoded) + future).take(maxDepth))
    }

    fun redo(currentEncoded: String, maxDepth: Int = 64): Pair<String, RoutingDraftHistory>? {
        val next = future.firstOrNull() ?: return null
        return next to RoutingDraftHistory(past = (past + currentEncoded).takeLast(maxDepth), future = future.drop(1))
    }

    fun encode(): String = obj("past" to JSONArray(past), "future" to JSONArray(future)).toString()

    companion object {
        fun decode(text: String): RoutingDraftHistory = runCatching {
            val value = JSONObject(text)
            RoutingDraftHistory(value.strings("past"), value.strings("future"))
        }.getOrDefault(RoutingDraftHistory())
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

    fun open(original: JSONObject?, policy: JSONObject? = null, defaults: JSONObject? = null, customDns: Boolean = false, domain: (String, JSONObject) -> JSONObject = Native::domain): RoutingDraft =
        try { RoutingDraft.open(original, policy = policy, defaults = defaults, customDns = customDns, domain = domain) }
        catch (_: AppFailure) { RoutingDraft.transportFailedDraft(original, policy = policy, defaults = defaults, customDns = customDns, domain = domain) }

    fun decode(encoded: String, original: JSONObject?, policy: JSONObject? = null, customDns: Boolean = false, domain: (String, JSONObject) -> JSONObject = Native::domain): RoutingDraft =
        try { RoutingDraft.decode(encoded, domain) }
        catch (_: AppFailure) { RoutingDraft.transportFailedDraft(original, policy = policy, customDns = customDns, domain = domain) }

    fun load(composed: JSONObject, previous: RoutingDraft, policy: JSONObject? = previous.policy, domain: (String, JSONObject) -> JSONObject = previous.domain): RoutingDraft? =
        try { RoutingDraft.load(composed, previous, domain = domain, policy = policy) }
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
        hasChanges || !DnsDomain.sameJson(preview.profile, baseline) ||
            (preview.transportFailed && (draft.dns != opened.dns || draft.hosts != opened.hosts))

    fun baseline(original: JSONObject?, policy: JSONObject? = null, defaults: JSONObject? = null, customDns: Boolean = false, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject =
        preview(open(original, policy = policy, defaults = defaults, customDns = customDns, domain = domain)).profile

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
    val revertPolicy: (() -> Pair<JSONObject, JSONObject?>)? = null,
) {
    /** Undoes this change against [current], restoring both profile and optional local policy. */
    fun revertDraft(current: RoutingDraft): RoutingDraft = if (revertPolicy != null) {
        val (p, pol) = revertPolicy.invoke()
        RoutingDraft.load(p, current, policy = pol)
    } else {
        RoutingDraft.load(revert(), current, policy = current.policy)
    }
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
    fun same(a: Any?, b: Any?): Boolean = DnsDomain.sameJson(a, b)
    private fun host(url: String) = runCatching { java.net.URI(url.trim()).host }.getOrNull()?.takeIf(String::isNotEmpty) ?: url
    private fun destination(value: Any?) = when (value) { "block", "direct", "proxy" -> value as String; else -> "dns" }
    private fun sources(profile: JSONObject) = profile.optJSONArray("ManagedSources")?.let { items -> (0 until items.length()).mapNotNull { items.opt(it) as? JSONObject } } ?: emptyList()

    /** Policy-aware diff between `(before, beforePolicy)` and `(after, afterPolicy)`. For legacy v1 drafts where both
     *  policies are null, delegates directly to [describe]. Otherwise lists custom-rule, managed-target, and rule-order
     *  edits with per-change undo that keeps `RouteOrder` and `ManagedSources` synchronized. */
    fun describe(
        before: JSONObject,
        after: JSONObject,
        beforePolicy: JSONObject?,
        afterPolicy: JSONObject?,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
        labelTarget: (PolicyDestination) -> String = { it.kind },
    ): List<RoutingChange> {
        if (beforePolicy == null && afterPolicy == null) return describe(before, after, domain)
        val effBefore = beforePolicy ?: PolicyRouting.materializeRoutingPolicy(before)
        val effAfter = afterPolicy ?: PolicyRouting.materializeRoutingPolicy(after)
        fun normalizePolicy(prof: JSONObject, pol: JSONObject?): JSONObject? {
            if (pol == null) return null
            if (beforePolicy == null && same(pol, PolicyRouting.materializeRoutingPolicy(prof))) return null
            return pol
        }
        fun undoPolicy(edit: (JSONObject, JSONObject) -> Unit): () -> Pair<JSONObject, JSONObject?> = {
            val p = after.copy()
            val pol = effAfter.copy()
            edit(p, pol)
            PolicyRouting.syncProfileWithPolicy(p, pol)
            p to normalizePolicy(p, pol)
        }
        fun ruleKey(rule: JSONObject): String = when (rule.string("kind")) {
            "builtin" -> "b:${rule.string("action")}"
            "custom" -> "c:${rule.string("id")}"
            "managed" -> "m:${rule.string("sourceId")}"
            else -> rule.toString()
        }
        fun customSubject(rule: JSONObject): String {
            val all = rule.strings("domains") + rule.strings("ips")
            return when {
                all.isEmpty() -> rule.string("id")
                all.size == 1 -> all.first()
                else -> "${all.first()} (+${all.size - 1})"
            }
        }
        fun targetLabel(rule: JSONObject): String =
            PolicyDestination.fromJson(rule.optJSONObject("target"))?.let(labelTarget) ?: "block"

        val beforeRules = effBefore.objects("rules")
        val afterRules = effAfter.objects("rules")
        val oldCustom = beforeRules.filter { it.string("kind") == "custom" }.associateBy { it.string("id") }
        val newCustom = afterRules.filter { it.string("kind") == "custom" }.associateBy { it.string("id") }
        val oldManaged = beforeRules.filter { it.string("kind") == "managed" }.associateBy { it.string("sourceId") }
        val newManaged = afterRules.filter { it.string("kind") == "managed" }.associateBy { it.string("sourceId") }
        val changedManagedTargets = newManaged.keys.filter { sid ->
            val o = oldManaged[sid]; val n = newManaged[sid]
            o != null && n != null && !same(o.opt("target"), n.opt("target"))
        }.toSet()
        val afterSourcesById = sources(after).associateBy { it.string("id") }
        val changedManagedHosts = changedManagedTargets.mapNotNull { afterSourcesById[it]?.string("url")?.let(::host) }.toSet()

        val oldOrder = beforeRules.map(::ruleKey)
        val newOrder = afterRules.map(::ruleKey)
        val commonOld = oldOrder.filter { it in newOrder }
        val commonNew = newOrder.filter { it in oldOrder }
        val policyOrderChanged = commonOld != commonNew
        val routeOrderChanged = routeOrder(before, domain) != routeOrder(after, domain)

        fun insertAtOriginalPosition(kept: MutableList<JSONObject>, oldIndex: Int, rule: JSONObject) {
            if (oldIndex < 0) {
                kept += rule
                return
            }
            val keyIndex = kept.withIndex().associate { it.value.let(::ruleKey) to it.index }
            val prevPos = beforeRules.take(oldIndex).asReversed().firstNotNullOfOrNull { keyIndex[ruleKey(it)] }
            val nextPos = beforeRules.drop(oldIndex + 1).firstNotNullOfOrNull { keyIndex[ruleKey(it)] }
            val minPos = (prevPos?.plus(1) ?: 0).coerceIn(0, kept.size)
            val maxPos = (nextPos ?: kept.size).coerceIn(minPos, kept.size)
            kept.add(oldIndex.coerceIn(minPos, maxPos), rule)
        }

        val base = describe(before, after, domain).mapNotNull { change ->
            // Managed destination changes are represented once with the full policy target below.
            if (change.kind == ChangeKind.Moved && !change.rule && change.subject in changedManagedHosts) return@mapNotNull null
            // When policy ordering changed alongside RouteOrder, represent order once below so undo restores both.
            if (change.kind == ChangeKind.Order && policyOrderChanged) return@mapNotNull null
            RoutingChange(
                sign = change.sign, kind = change.kind, subject = change.subject, rule = change.rule,
                from = change.from, to = change.to, order = change.order, proxy = change.proxy,
                id = change.id, network = change.network, rawKey = change.rawKey,
                revert = change.revert,
                revertPolicy = {
                    val revertedProfile = change.revert()
                    val pol = effAfter.copy()
                    // Reconcile managed rules in case a managed source was added/removed by this base undo,
                    // restoring any deleted managed rule to its original precedence position in beforeRules.
                    val nonDns = sources(revertedProfile).filter { it.string("destination") != "dns" }.associateBy { it.string("id") }
                    val kept = mutableListOf<JSONObject>(); val seen = HashSet<String>()
                    pol.objects("rules").forEach { r ->
                        if (r.string("kind") != "managed") kept += r.copy()
                        else if (r.string("sourceId") in nonDns) { kept += r.copy(); seen += r.string("sourceId") }
                    }
                    val missing = nonDns.entries.filter { it.key !in seen }.sortedBy { (sid, _) ->
                        beforeRules.indexOfFirst { it.string("kind") == "managed" && it.string("sourceId") == sid }
                            .let { if (it < 0) Int.MAX_VALUE else it }
                    }
                    missing.forEach { (sid, src) ->
                        val oldIdx = beforeRules.indexOfFirst { it.string("kind") == "managed" && it.string("sourceId") == sid }
                        val prior = oldManaged[sid]?.copy()
                            ?: obj("kind" to "managed", "sourceId" to sid, "target" to obj("kind" to destination(src.opt("destination")).takeIf { it in PolicyRouting.VALID_BUILTIN_ACTIONS }.orEmpty().ifEmpty { "block" }))
                        insertAtOriginalPosition(kept, oldIdx, prior)
                    }
                    pol.put("rules", JSONArray(kept))
                    PolicyRouting.syncProfileWithPolicy(revertedProfile, pol)
                    revertedProfile to normalizePolicy(revertedProfile, pol)
                },
            )
        }.toMutableList()

        for ((rid, rule) in newCustom) {
            val old = oldCustom[rid]
            val subject = customSubject(rule)
            when {
                old == null -> base += RoutingChange('+', ChangeKind.Added, subject, to = targetLabel(rule), revert = { after.copy() },
                    revertPolicy = undoPolicy { _, pol ->
                        pol.put("rules", JSONArray(pol.objects("rules").filterNot { it.string("kind") == "custom" && it.string("id") == rid }))
                    })
                !same(old.opt("target"), rule.opt("target")) -> base += RoutingChange('→', ChangeKind.Moved, subject,
                    from = targetLabel(old), to = targetLabel(rule), revert = { after.copy() },
                    revertPolicy = undoPolicy { _, pol ->
                        val updated = pol.objects("rules").map { r ->
                            if (r.string("kind") == "custom" && r.string("id") == rid) r.copy().put("target", old.getJSONObject("target").copy()) else r.copy()
                        }
                        pol.put("rules", JSONArray(updated))
                    })
                !same(old.opt("domains"), rule.opt("domains")) || !same(old.opt("ips"), rule.opt("ips")) ->
                    base += RoutingChange('~', ChangeKind.Edited, subject, revert = { after.copy() },
                        revertPolicy = undoPolicy { _, pol ->
                            val updated = pol.objects("rules").map { r ->
                                if (r.string("kind") == "custom" && r.string("id") == rid) {
                                    r.copy().put("domains", JSONArray(old.strings("domains"))).put("ips", JSONArray(old.strings("ips")))
                                } else r.copy()
                            }
                            pol.put("rules", JSONArray(updated))
                        })
            }
        }
        for ((rid, old) in oldCustom) {
            if (rid !in newCustom) {
                val at = beforeRules.indexOfFirst { it.string("kind") == "custom" && it.string("id") == rid }
                base += RoutingChange('−', ChangeKind.Removed, customSubject(old), from = targetLabel(old), revert = { after.copy() },
                    revertPolicy = undoPolicy { _, pol ->
                        val list = pol.objects("rules").toMutableList()
                        insertAtOriginalPosition(list, at, old.copy())
                        pol.put("rules", JSONArray(list))
                    })
            }
        }
        for (sid in changedManagedTargets) {
            val old = oldManaged.getValue(sid); val now = newManaged.getValue(sid)
            val name = afterSourcesById[sid]?.string("url")?.let(::host) ?: sid
            base += RoutingChange('→', ChangeKind.Moved, name, from = targetLabel(old), to = targetLabel(now), revert = { after.copy() },
                revertPolicy = undoPolicy { _, pol ->
                    val updated = pol.objects("rules").map { r ->
                        if (r.string("kind") == "managed" && r.string("sourceId") == sid) r.copy().put("target", old.getJSONObject("target").copy()) else r.copy()
                    }
                    pol.put("rules", JSONArray(updated))
                })
        }
        if (policyOrderChanged) {
            val kind = if (routeOrderChanged && commonOld.all { it.startsWith("b:") }) ChangeKind.Order else ChangeKind.Setting
            val subject = if (kind == ChangeKind.Order) "RouteOrder" else "policyRuleOrder"
            base += RoutingChange('~', kind, subject, order = if (kind == ChangeKind.Order) routeOrder(after, domain) else emptyList(), revert = { after.copy() },
                revertPolicy = undoPolicy { _, pol ->
                    val current = pol.objects("rules")
                    val byKey = current.associateBy(::ruleKey)
                    val ordered = commonOld.mapNotNull { byKey[it]?.copy() }
                    val added = current.filter { ruleKey(it) !in commonOld }.map { it.copy() }
                    pol.put("rules", JSONArray(ordered + added))
                })
        }
        return base
    }
}
