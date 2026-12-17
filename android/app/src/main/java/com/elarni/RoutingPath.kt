package com.elarni

import org.json.JSONArray
import org.json.JSONObject

/*
 * The Routing tab's data: what the domain library's routingOverview and routingCheck say about a profile
 * (native/elarni-domain/src/routing_explain.rs documents each field), and the check field's matching of the
 * per-app list, ported from the desktop page (lib/routing_overview.dart _find, _namedApps, _appTarget). Every
 * routing decision is the library's; this file reads its answers and adds only what the library cannot know:
 * which listed app a typed word names. No Android classes, so JVM tests can call it.
 */

/** What a rule group does with the connections it takes. */
enum class PathAction {
    Block, Direct, Proxy;
    companion object {
        fun of(value: Any?) = when (value) { "block" -> Block; "direct" -> Direct; "proxy" -> Proxy; else -> null }
    }
}

/** How the library names a rule ("private", "brand", "country", "list", "tld", "site", "raw") and its value. */
data class PathLabel(val kind: String, val value: String)

/** A rule as a group shows it: [listKind] ("sites" or "networks") and [count] when it names a list, the count only
 *  when its file is read. */
data class PathRule(val text: String, val field: String, val label: PathLabel, val listKind: String?, val count: Int?, val inverted: Boolean, val plain: Boolean = false)
data class PathGroup(val action: PathAction, val rules: List<PathRule>)
/** A downloaded list and where its sites go. */
data class PathList(val action: PathAction, val url: String)
/** A resolver in the order the core asks them: "DoH" or "DoU", the host to show, where its own lookups go, and what it
 *  answers: "all" (every name no resolver has as its own, in turn), "sites" (its [sites] and [lists] only) or "none". */
data class PathResolver(val type: String, val host: String, val route: PathAction?, val answers: String = "all", val sites: List<PathRule> = emptyList(),
    val lists: List<String> = emptyList())
/** A fixed address: [name] exact, or a "*." name for the names below it. */
data class PathHost(val name: String, val address: String, val wildcard: Boolean = false)
/** The profile's DNS: [system] the names its network is asked for first (null when System DNS is off). */
data class PathDns(val resolvers: List<PathResolver>, val system: List<String>?, val hosts: List<PathHost>, val fakeDns: Boolean)
/** How a checked name is looked up: the [fixed] address that answers it without a lookup, else the System DNS name that
 *  takes it first ([system]) and the [resolvers] (indexes into [PathDns.resolvers]) asked in turn; [fake] when apps get a
 *  Fake DNS address first; [uncertain] when a list not read may change it. */
data class PathDnsCheck(val fixed: PathHost?, val system: String?, val fake: Boolean, val resolvers: List<Int>, val uncertain: Boolean)
/** One name or network an earlier group takes, and the rule there that takes it. */
data class PathOverlapExample(val item: String, val action: PathAction, val rule: String)
/** What earlier groups take of a rule: how many of its sites (else networks, [sites] false) or networks, or all of it
 *  ([never]); up to three [examples]. */
data class PathOverlap(val never: Boolean, val taken: Int, val sites: Boolean = true, val examples: List<PathOverlapExample> = emptyList())

/** routingOverview's answer. [networkNote] is the domain strategy, only when the profile has network rules. */
data class PathOverview(val groups: List<PathGroup>, val managed: List<PathList>, val proxyFallback: Boolean, val networkNote: String?,
    val dns: PathDns, val overlaps: Map<Pair<PathAction, String>, PathOverlap>) {
    /** The profile's rules, its downloaded lists counted as one each, as the picker counts them. */
    val ruleCount get() = groups.sumOf { it.rules.size } + managed.size
    /** The rule [text] of the profile, as its groups show it; null for one the groups do not hold (a link). */
    fun rule(text: String): PathRule? = groups.firstNotNullOfOrNull { group -> group.rules.firstOrNull { it.text == text } }
}

/** routingCheck's answer for one typed text: the site [name] or [address] it is (neither when it is no site), whether the
 *  network routes keep it out of the VPN, where it goes and by which rule ([hit]), the rules the check cannot see, and a note. */
data class PathCheck(val name: String?, val address: String?, val outsideVpn: Boolean, val action: PathAction?, val hit: Pair<PathAction, String>?,
    val unchecked: List<String>, val note: String?, val also: List<Pair<PathAction, String>> = emptyList(), val uncertain: Boolean = false, val dns: PathDnsCheck? = null) {
    val valid get() = name != null || address != null
}

/**
 * routingDescribe's answer: what a typed rule matches. [form] names the branch of routing_explain.rs RuleMeaning and [value]
 * its own parameter (the url, list code, file, network, address, pattern, tld, domain, name, keyword or text); a list
 * has [kind] ("sites" or "networks"), [state] ("read", "missing" or "unread") and, read, [count] and [examples]; an
 * address or a network says whether the compiler takes it ([valid]); a plain rule offers its [suggestion].
 */
data class PathMeaning(val form: String, val value: String, val kind: String? = null, val inverted: Boolean = false, val state: String? = null,
    val count: Int? = null, val examples: List<String> = emptyList(), val valid: Boolean? = null, val matchMode: String? = null, val suggestion: String? = null) {
    /** Whether the rule goes into a group's network rules: a network list, an address or a network, or one outside them. */
    val network get() = form in setOf("notNetwork", "network", "address") || form in setOf("list", "extFile") && kind == "networks"
    /** An address or a network the compiler refuses. */
    val invalidAddress get() = valid == false
}
/** A list of the profile's files to add ("geosite:youtube"), with its [count] of entries. */
data class PathListItem(val rule: String, val code: String, val label: PathLabel, val count: Int)
/** routingLists' answer: each file's lists; null for a file not read. */
data class PathLists(val sites: List<PathListItem>?, val networks: List<PathListItem>?)
/** routingEntries' answer: the list's size and its first entries, or [unread] when its file is not read. */
data class PathEntries(val unread: Boolean, val kind: String? = null, val inverted: Boolean = false, val missing: Boolean = false, val count: Int = 0,
    val examples: List<String> = emptyList())

object RoutingExplain {
    private fun JSONObject.text(key: String): String? = if (isNull(key)) null else optString(key)

    /** Parses an exact JSON integer without narrowing or float/string coercion (rejects `4294967297` wraparound). */
    internal fun strictLong(value: Any?): Long? = when (value) {
        is Int -> value.toLong()
        is Long -> value
        else -> null
    }

    internal fun strictNonNegativeLong(obj: JSONObject, key: String): Long? {
        if (!obj.has(key) || obj.isNull(key)) return null
        return strictLong(obj.opt(key))?.takeIf { it >= 0L }
    }

    internal fun strictNonNegativeInt(obj: JSONObject, key: String): Int? {
        val value = strictNonNegativeLong(obj, key) ?: return null
        return if (value <= Int.MAX_VALUE.toLong()) value.toInt() else null
    }

    private fun requireSupportedSchema(response: JSONObject) {
        if (response.has("schemaVersion")) {
            val ver = strictLong(response.opt("schemaVersion"))
            if (ver != 1L) throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        }
    }
    private fun requireAction(value: Any?, field: String): PathAction =
        PathAction.of(value) ?: throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
    private fun rule(value: JSONObject): PathRule {
        val label = value.getJSONObject("label")
        val list = value.optJSONObject("list")
        return PathRule(value.getString("text"), value.getString("field"), PathLabel(label.getString("kind"), label.text("value").orEmpty()),
            list?.getString("kind"), list?.takeUnless { it.isNull("count") }?.getInt("count"), value.optBoolean("inverted"), value.optBoolean("plain"))
    }
    private fun JSONArray?.rules() = this?.objects()?.map(::rule) ?: emptyList()
    private fun host(value: JSONObject) = PathHost(value.getString("name"), value.getString("address"), value.optBoolean("wildcard"))

    /** Reads a v1 routingOverview response. Rejects unknown schemaVersion, unexpected policyVersion, or unknown actions. */
    fun overview(response: JSONObject): PathOverview {
        requireSupportedSchema(response)
        if (response.has("policyVersion")) {
            throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        }
        val dns = response.getJSONObject("dns")
        val overlaps = response.optJSONArray("overlaps")?.objects()?.map { item ->
            val action = requireAction(item.opt("action"), "overlaps.action")
            val examples = item.optJSONArray("examples")?.objects()?.map { ex ->
                PathOverlapExample(ex.getString("item"), requireAction(ex.opt("action"), "overlaps.examples.action"), ex.getString("rule"))
            } ?: emptyList()
            (action to item.getString("rule")) to PathOverlap(item.optBoolean("never"), item.optInt("taken"), item.optBoolean("sites", true), examples)
        }?.toMap() ?: emptyMap()
        return PathOverview(
            groups = response.getJSONArray("groups").objects().map { group ->
                PathGroup(requireAction(group.opt("action"), "groups.action"), group.optJSONArray("rules").rules())
            },
            managed = response.optJSONArray("managed")?.objects()?.map { list ->
                PathList(requireAction(list.opt("action"), "managed.action"), list.getString("url"))
            } ?: emptyList(),
            proxyFallback = response.optBoolean("proxyFallback", true),
            networkNote = response.text("networkNote"),
            dns = PathDns(
                resolvers = dns.optJSONArray("resolvers")?.objects()?.map {
                    val route = if (it.has("route") && !it.isNull("route")) requireAction(it.opt("route"), "dns.resolvers.route") else null
                    PathResolver(it.getString("type"), it.getString("host"), route, it.string("answers", "all"), it.optJSONArray("sites").rules(),
                        it.optJSONArray("lists")?.strings() ?: emptyList())
                } ?: emptyList(),
                system = dns.optJSONObject("system")?.let { it.optJSONArray("names")?.strings() ?: emptyList() },
                hosts = dns.optJSONArray("hosts")?.objects()?.map(::host) ?: emptyList(),
                fakeDns = dns.optBoolean("fakeDns"),
            ),
            overlaps = overlaps,
        )
    }

    /** Reads a v1 routingCheck response. Rejects unknown schemaVersion, unexpected policyVersion, or unknown actions. */
    fun check(response: JSONObject): PathCheck {
        requireSupportedSchema(response)
        if (response.has("policyVersion")) {
            throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        }
        val target = response.optJSONObject("target")
        val hit = response.optJSONObject("hit")
        val dns = response.optJSONObject("dns")
        val action = if (response.has("action") && !response.isNull("action")) requireAction(response.opt("action"), "action") else null
        return PathCheck(target?.text("name"), target?.text("address"), response.optBoolean("outsideVpn"), action,
            hit?.let { value -> requireAction(value.opt("action"), "hit.action") to value.getString("rule") },
            response.optJSONArray("unchecked")?.strings() ?: emptyList(), response.text("note"),
            response.optJSONArray("alsoMatch")?.objects()?.map { value -> requireAction(value.opt("action"), "alsoMatch.action") to value.getString("rule") } ?: emptyList(),
            response.optBoolean("uncertain"),
            dns?.let { PathDnsCheck(it.optJSONObject("fixed")?.let(::host), it.text("system"), it.optBoolean("fake"),
                it.optJSONArray("resolvers")?.let { items -> (0 until items.length()).map(items::getInt) } ?: emptyList(), it.optBoolean("uncertain")) })
    }

    /** Reads a routingDescribe response. */
    fun meaning(response: JSONObject): PathMeaning {
        val form = response.getString("form")
        // Each form's own parameter, as routing_explain.rs RuleMeaning names it.
        val value = when (form) {
            "managedList" -> response.string("url"); "list" -> response.string("code"); "extFile" -> response.string("file")
            "notNetwork", "network" -> response.string("network"); "address" -> response.string("address"); "regexp" -> response.string("pattern")
            "tld" -> response.string("tld"); "domain" -> response.string("domain"); "full" -> response.string("name"); "keyword" -> response.string("keyword")
            "dotless" -> response.string("value"); else -> response.string("text")
        }
        return PathMeaning(form, value, response.text("kind"), response.optBoolean("inverted"), response.text("state"),
            response.takeUnless { it.isNull("count") }?.optInt("count"), response.optJSONArray("examples")?.strings() ?: emptyList(),
            if (response.has("valid")) response.optBoolean("valid") else null, response.text("matchMode"), response.text("suggestion"))
    }
    /** Reads a routingLists response. */
    fun lists(response: JSONObject): PathLists {
        fun items(key: String) = response.optJSONArray(key)?.objects()?.map { item ->
            val label = item.getJSONObject("label")
            PathListItem(item.getString("rule"), item.getString("code"), PathLabel(label.getString("kind"), label.text("value").orEmpty()), item.optInt("count"))
        }
        return PathLists(items("sites"), items("networks"))
    }
    /** Reads a routingEntries response. */
    fun entries(response: JSONObject): PathEntries = if (response.optBoolean("unread")) PathEntries(unread = true) else
        PathEntries(false, response.text("kind"), response.optBoolean("inverted"), response.optBoolean("missing"), response.optInt("count"), response.optJSONArray("examples")?.strings() ?: emptyList())

    fun describeRequest(rule: String, files: JSONObject) = obj("rule" to rule, "files" to files)
    fun listsRequest(files: JSONObject) = obj("files" to files)
    fun entriesRequest(files: JSONObject, rule: String, limit: Int = 4) = obj("files" to files, "rule" to rule, "limit" to limit)

    /** Resolves a draft rule's cached overview view by its stored field ("sites" vs "ips"), so identical text in a
     *  site field and an IP field never overwrite each other. */
    fun editorView(rule: String, sites: Set<String>, labels: Map<Pair<String, String>, PathRule>): PathRule? =
        labels[(if (rule in sites) "sites" else "ips") to rule]

    /** Effective chip-sheet meaning: a plain rule stored in a site field (including IP-shaped text) always describes a
     *  substring site match rather than letting text-only routingDescribe classify it as an IP address. */
    fun chipMeaning(rule: String, view: PathRule?, described: PathMeaning?): PathMeaning? =
        if (view?.plain == true) PathMeaning("plain", rule, suggestion = "domain:$rule") else described

    // The lists of a profile's files, by request: the add sheet reads them each time it opens.
    private val listCache = object : LinkedHashMap<String, PathLists>(4, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, PathLists>) = size > 4
    }
    /** routingLists of [request] from the last ones read, or [read] of it (called off the main thread); null when it fails. */
    fun lists(request: JSONObject, read: (JSONObject) -> JSONObject): PathLists? {
        val key = request.toString()
        synchronized(listCache) { listCache[key]?.let { return it } }
        val value = try { lists(read(request)) } catch (_: AppFailure) { return null }
        synchronized(listCache) { listCache[key] = value }
        return value
    }
    /** routingEntries of [request]; null for a rule that names no list, or when the library refuses it. */
    fun entries(request: JSONObject, read: (JSONObject) -> JSONObject): PathEntries? = try { entries(read(request)) } catch (_: AppFailure) { null }
    /** routingDescribe of [request]; null when the library refuses it. */
    fun meaning(request: JSONObject, read: (JSONObject) -> JSONObject): PathMeaning? = try { meaning(read(request)) } catch (_: AppFailure) { null }

    fun overviewRequest(profile: String, files: JSONObject, serverCarriesUdp: Boolean) =
        obj("profile" to profile, "files" to files, "serverCarriesUdp" to serverCarriesUdp)
    /** [profile] null checks with no profile: no rules, and what no rule takes goes to the server. */
    fun checkRequest(profile: String?, files: JSONObject, target: String, routes: JSONObject?) = JSONObject().apply {
        if (profile != null) put("profile", profile)
        put("files", files); put("target", target)
        if (routes != null) put("routes", routes)
    }
    // Effective tunnel routes mirror Settings.Cidr.routes: discovery multicast stays outside the VPN
    // unless Android lockdown ("Block connections without VPN") is active, loopback stays outside,
    // and custom include lists always carry tunnel DNS and FakeDNS pools.
    private val androidDiscovery = listOf("224.0.0.0/4", "255.255.255.255/32", "ff00::/8")
    private val androidLoopback = listOf("127.0.0.0/8", "::1/128")
    private val androidRequiredV4 = listOf("198.51.100.252/30", "198.18.0.0/15")
    private val androidRequiredV6 = listOf("fdfe:dcba:9876::/126", "fc00::/18")

    /** Whether discovery multicast is routed inside the tunnel: uses the active tunnel's
     *  [tunnelKeepDiscovery] while a tunnel is open ([tunnelOpen]), else [lockdown] for the next connect. */
    fun keepDiscovery(tunnelOpen: Boolean, tunnelKeepDiscovery: Boolean, lockdown: Boolean): Boolean =
        if (tunnelOpen) tunnelKeepDiscovery else lockdown

    /** The effective network routes the check applies: none outside System VPN, where they do not apply. */
    fun routes(
        settings: JSONObject,
        lockdown: Boolean = false,
        resolve: (String) -> java.net.InetAddress = Settings::numericAddress,
    ): JSONObject? {
        if (!settings.optBoolean("xrayTunEnabled", true)) return null
        val includeAll = settings.optBoolean("includeAllNetworks")
        val configured = settings.strings("includedRoutes")
        val baseIncluded = if (includeAll) listOf("0.0.0.0/0", "::/0") else configured
        val userExcluded = settings.strings("excludedRoutes")
        val parsedIncluded = baseIncluded.mapNotNull { runCatching { Cidr.parse(it, resolve) }.getOrNull() }
        val parsedUserExcluded = userExcluded.mapNotNull { runCatching { Cidr.parse(it, resolve) }.getOrNull() }
        // Mirror Cidr.routes: IPv6 required ranges join only when IPv6 traffic remains routed after exclusions.
        val routesIPv6 = parsedIncluded.filter { it.width == 128 }.any { cidr ->
            parsedUserExcluded.fold(listOf(cidr)) { acc, ex -> acc.flatMap { it.subtract(ex) } }.isNotEmpty()
        }
        val required = (androidRequiredV4 + if (routesIPv6) androidRequiredV6 else emptyList())
            .map { Cidr.parse(it, resolve) }
        val included = if (includeAll) listOf("0.0.0.0/0", "::/0")
            else (configured + androidRequiredV4 + if (routesIPv6) androidRequiredV6 else emptyList()).distinct()
        val rawExcluded = (userExcluded + androidLoopback + if (lockdown) emptyList() else androidDiscovery).distinct()
        // Mirror Cidr.routes: exclusions cannot carve out required tunnel DNS or FakeDNS ranges.
        val excluded = rawExcluded.flatMap { entry ->
            val cidr = runCatching { Cidr.parse(entry, resolve) }.getOrNull() ?: return@flatMap listOf(entry)
            val kept = required.fold(listOf(cidr)) { acc, needed -> acc.flatMap { it.subtract(needed) } }
            if (kept.size == 1 && kept.single() == cidr) listOf(entry) else kept.map(Cidr::toString)
        }.distinct()
        return obj("included" to JSONArray(included), "excluded" to JSONArray(excluded), "includeAll" to includeAll)
    }

    // The last overviews, by request: a tab switch or a return from an editor reads the same profile and files again.
    private val overviews = object : LinkedHashMap<String, PathOverview?>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, PathOverview?>) = size > 24
    }
    /** The overview of [request] from the last ones read, or [read] of it (called off the main thread). Null when the library
     *  refuses the profile (invalidRouting): the native bridge reports every refusal as one failure. */
    fun overview(request: JSONObject, read: (JSONObject) -> JSONObject): PathOverview? {
        val key = request.toString()
        synchronized(overviews) { if (overviews.containsKey(key)) return overviews[key] }
        val value = try { overview(read(request)) } catch (e: AppFailure) {
            if (e.code == PolicyRouting.ERR_RUNTIME_UNSUPPORTED) throw e
            null
        }
        synchronized(overviews) { overviews[key] = value }
        return value
    }
    /** The overview already read for [request], if any: the first frame shows it without waiting. */
    fun cached(request: JSONObject): Result<PathOverview?>? = synchronized(overviews) {
        val key = request.toString()
        if (overviews.containsKey(key)) Result.success(overviews[key]) else null
    }
    /** routingCheck of [request]; null when the library refuses it. Rethrows unsupported version/target errors. */
    fun check(request: JSONObject, read: (JSONObject) -> JSONObject): PathCheck? = try { check(read(request)) } catch (e: AppFailure) {
        if (e.code == PolicyRouting.ERR_RUNTIME_UNSUPPORTED) throw e
        null
    }

    // --- Versioned policy-aware routingOverview & routingCheck (policyVersion: 1, Plan §§3.5, 4.7 PR 35D) ---

    private val policyOverviews = object : LinkedHashMap<String, RoutingExplainResult<PolicyPathOverview>>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, RoutingExplainResult<PolicyPathOverview>>) = size > 24
    }

    private val validGroupStates = setOf("inactive", "checking", "ready", "degraded", "blocked")
    private val validMemberStates = setOf("available", "active", "unavailable")
    private val validOverlapKinds = setOf("identicalTextDifferentTarget", "shadowed", "duplicateSameTarget")
    private val validDnsPaths = setOf("fixedHost", "fakeDns", "systemThenResolvers", "pinnedToTarget", "preliminaryPrimaryRemote", "resolvers", "blocked")
    private val validDirectSourceIds = setOf("rules", "defaultRoute", "dns", "perApp", "profileOwn")
    private val validDirectCertainties = setOf("certain", "possible")

    private fun requirePolicyVersion(response: JSONObject): Int {
        requireSupportedSchema(response)
        if (!response.has("policyVersion") || response.isNull("policyVersion")) {
            throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        }
        val ver = strictLong(response.opt("policyVersion"))
        if (ver != PolicyRouting.ROUTING_POLICY_VERSION.toLong()) throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        return PolicyRouting.ROUTING_POLICY_VERSION
    }

    private fun parseServerRef(obj: JSONObject?): Pair<String, String>? {
        if (obj == null) return null
        val sid = obj.string("subscriptionId"); val nid = obj.string("nodeId")
        return if (sid.isNotEmpty() && nid.isNotEmpty()) sid to nid else null
    }

    private fun parseIntOpt(obj: JSONObject, key: String): Int? {
        if (!obj.has(key) || obj.isNull(key)) return null
        val value = strictLong(obj.opt(key)) ?: throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        if (value !in Int.MIN_VALUE.toLong()..Int.MAX_VALUE.toLong()) throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        return value.toInt()
    }

    private fun parseLongOpt(obj: JSONObject, key: String): Long? {
        if (!obj.has(key) || obj.isNull(key)) return null
        return strictLong(obj.opt(key)) ?: throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
    }

    private fun parseRuleOrigin(value: JSONObject, allowFallback: Boolean = false): PolicyRuleOrigin =
        when (value.string("kind")) {
            "builtin" -> PolicyRuleOrigin.Builtin(requireAction(value.opt("action"), "origin.action"), value.optInt("index"))
            "custom" -> PolicyRuleOrigin.Custom(value.optInt("index"))
            "managed" -> PolicyRuleOrigin.Managed(value.getString("sourceId"), value.text("url"), value.optInt("index"))
            "fallback" -> if (allowFallback) PolicyRuleOrigin.Fallback else throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
            else -> throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        }

    private fun parseExplainMember(value: JSONObject): PolicyExplainMember {
        val state = value.text("state")
        if (state != null && state !in validMemberStates) throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        return PolicyExplainMember(
            memberId = value.text("memberId"),
            slot = parseIntOpt(value, "slot"),
            server = parseServerRef(value.optJSONObject("server")),
            serverSlot = parseIntOpt(value, "serverSlot"),
            label = value.text("label"),
            sourceLabel = value.text("sourceLabel"),
            state = state,
            reason = value.text("reason"),
            latencyMs = parseLongOpt(value, "latencyMs"),
            sampleAgeMs = parseLongOpt(value, "sampleAgeMs"),
        )
    }

    private fun parseExplainTarget(value: JSONObject, summary: Boolean = false): PolicyExplainTarget =
        when (value.string("kind")) {
            "block" -> PolicyExplainTarget.Block
            "direct" -> PolicyExplainTarget.Direct
            "proxy" -> {
                val proxyKind = value.string("defaultProxyKind", "node")
                if (proxyKind !in setOf("node", "providerProfile")) throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
                PolicyExplainTarget.Proxy(proxyKind, value.text("label"), value.text("sourceLabel"))
            }
            "server" -> PolicyExplainTarget.Server(
                slot = parseIntOpt(value, "slot"),
                server = parseServerRef(value.optJSONObject("server")),
                label = value.text("label"),
                sourceLabel = value.text("sourceLabel"),
                available = value.optBoolean("available", true),
                blocked = value.optBoolean("blocked", false),
                reason = value.text("reason"),
            )
            "group" -> {
                val state = value.string("state")
                if (state !in validGroupStates) throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
                val strategy = value.text("strategy")
                if (strategy != null && strategy !in PolicyRouting.VALID_STRATEGIES) throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
                val members = if (summary) emptyList() else value.optJSONArray("members")?.objects()?.map(::parseExplainMember) ?: emptyList()
                PolicyExplainTarget.Group(
                    slot = parseIntOpt(value, "slot"),
                    groupId = value.text("groupId"),
                    name = value.text("name"),
                    strategy = strategy,
                    state = state,
                    blocked = value.optBoolean("blocked", false),
                    reason = value.text("reason"),
                    generation = parseLongOpt(value, "generation"),
                    activeMember = if (summary) null else value.optJSONObject("activeMember")?.let(::parseExplainMember),
                    intendedMember = if (summary) null else value.optJSONObject("intendedMember")?.let(::parseExplainMember),
                    members = members,
                    memberCount = if (summary) value.optInt("memberCount", 0) else members.size,
                )
            }
            "unavailable" -> {
                val reason = value.string("reason")
                if (reason !in PolicyRouting.VALID_UNAVAILABLE_REASONS) throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
                PolicyExplainTarget.Unavailable(reason, value.optBoolean("blocked", true))
            }
            else -> throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        }

    private fun parseExplainChoice(value: JSONObject): PolicyExplainChoice =
        when (value.string("kind")) {
            "block" -> PolicyExplainChoice.Block
            "direct" -> PolicyExplainChoice.Direct
            "proxy" -> {
                val proxyKind = value.string("defaultProxyKind", "node")
                if (proxyKind !in setOf("node", "providerProfile")) throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
                PolicyExplainChoice.Proxy(proxyKind, value.text("label"), value.text("sourceLabel"))
            }
            "server" -> PolicyExplainChoice.Server(
                slot = parseIntOpt(value, "slot"),
                server = parseServerRef(value.optJSONObject("server")),
                label = value.text("label"),
                sourceLabel = value.text("sourceLabel"),
            )
            "groupMember" -> PolicyExplainChoice.GroupMember(
                groupSlot = parseIntOpt(value, "groupSlot"),
                groupId = value.text("groupId"),
                groupName = value.text("groupName"),
                member = parseExplainMember(value.getJSONObject("member")),
            )
            "blocked" -> PolicyExplainChoice.Blocked(
                reason = value.text("reason"),
                groupId = value.text("groupId"),
                groupName = value.text("groupName"),
            )
            else -> throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        }

    private fun parsePolicyMatcher(value: JSONObject): PolicyPathMatcher {
        val label = value.getJSONObject("label")
        val list = value.optJSONObject("list")
        return PolicyPathMatcher(
            text = value.getString("text"),
            normalized = value.string("normalized", value.getString("text")),
            field = value.getString("field"),
            label = PathLabel(label.getString("kind"), label.text("value").orEmpty()),
            listKind = list?.text("kind"),
            listState = list?.text("state"),
            count = list?.takeUnless { it.isNull("count") }?.optInt("count"),
            inverted = value.optBoolean("inverted"),
            plain = value.optBoolean("plain"),
        )
    }

    private fun parseWarning(value: JSONObject) = PolicyExplainWarning(
        code = value.getString("code"),
        ruleId = value.text("ruleId"),
        groupId = value.text("groupId"),
        sourceId = value.text("sourceId"),
        domain = value.text("domain"),
    )

    private fun parseRuntimeMeta(value: JSONObject?) = value?.let {
        PolicyRuntimeMeta(
            revision = parseLongOpt(it, "revision"),
            policySequence = parseLongOpt(it, "policySequence"),
            routeGeneration = parseLongOpt(it, "routeGeneration"),
            usingPreviousConfig = it.optBoolean("usingPreviousConfig", false),
        )
    }

    /** Strictly decodes a v2 `routingOverview` response (`policyVersion: 1`). Rejects unknown versions or targets. */
    fun policyOverview(response: JSONObject): PolicyPathOverview {
        val ver = requirePolicyVersion(response)
        val rules = response.getJSONArray("rules").objects().map { row ->
            PolicyPathRuleRow(
                id = row.getString("id"),
                origin = parseRuleOrigin(row.getJSONObject("origin")),
                target = parseExplainTarget(row.getJSONObject("target")),
                matchers = row.optJSONArray("matchers")?.objects()?.map(::parsePolicyMatcher) ?: emptyList(),
                matcherCount = row.optInt("matcherCount"),
                managedStatus = row.text("managedStatus"),
            )
        }
        val fallback = parseExplainTarget(response.getJSONObject("fallback"))
        val dns = response.getJSONObject("dns")
        val resolvers = dns.optJSONArray("resolvers")?.objects()?.map { r ->
            val type = r.getString("type")
            if (type !in setOf("DoH", "DoU", "Tcp")) throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
            PolicyPathResolver(
                type = type,
                address = r.string("address"),
                host = r.getString("host"),
                route = r.optJSONObject("route")?.let { parseExplainTarget(it, summary = true) },
                forced = r.optBoolean("forced"),
                answers = r.string("answers", "all"),
                sites = r.optJSONArray("sites")?.objects()?.map(::parsePolicyMatcher) ?: emptyList(),
                lists = r.optJSONArray("lists")?.strings() ?: emptyList(),
            )
        } ?: emptyList()
        val suppressed = dns.optJSONArray("systemSuppressed")?.objects()?.map { w ->
            PolicyDnsSuppression(w.getString("code"), w.string("ruleId"), w.string("domain"))
        } ?: emptyList()
        val overlaps = response.optJSONArray("overlaps")?.objects()?.map { ov ->
            val kind = ov.getString("kind")
            if (kind !in validOverlapKinds) throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
            PolicyPathOverlap(
                ruleId = ov.getString("ruleId"),
                origin = parseRuleOrigin(ov.getJSONObject("origin")),
                target = parseExplainTarget(ov.getJSONObject("target"), summary = true),
                field = ov.getString("field"),
                matcher = ov.getString("matcher"),
                normalizedMatcher = ov.getString("normalizedMatcher"),
                kind = kind,
                identicalMatcher = ov.optBoolean("identicalMatcher"),
                sites = ov.optBoolean("sites", true),
                taken = ov.optInt("taken"),
                whole = ov.optInt("whole"),
                checked = ov.optInt("checked"),
                complete = ov.optBoolean("complete", true),
                never = ov.optBoolean("never"),
                examples = ov.optJSONArray("examples")?.objects()?.map { ex ->
                    PolicyPathOverlapExample(
                        item = ex.getString("item"),
                        ruleId = ex.getString("ruleId"),
                        origin = parseRuleOrigin(ex.getJSONObject("origin")),
                        target = parseExplainTarget(ex.getJSONObject("target"), summary = true),
                        matcher = ex.getString("matcher"),
                        normalizedMatcher = ex.getString("normalizedMatcher"),
                    )
                } ?: emptyList(),
            )
        } ?: emptyList()
        return PolicyPathOverview(
            policyVersion = ver,
            rules = rules,
            fallback = fallback,
            domainStrategy = response.string("domainStrategy", "IPIfNonMatch"),
            networkNote = response.text("networkNote"),
            dns = PolicyPathDns(
                resolvers = resolvers,
                system = dns.optJSONObject("system")?.let { it.optJSONArray("names")?.strings() ?: emptyList() },
                systemSuppressed = suppressed,
                systemDisabledByStrict = dns.optBoolean("systemDisabledByStrict"),
                hosts = dns.optJSONArray("hosts")?.objects()?.map(::host) ?: emptyList(),
                fakeDns = dns.optBoolean("fakeDns"),
                preliminaryLookupPossible = dns.optBoolean("preliminaryLookupPossible"),
            ),
            overlaps = overlaps,
            overlapsComplete = response.optBoolean("overlapsComplete", true),
            warnings = response.optJSONArray("warnings")?.objects()?.map(::parseWarning) ?: emptyList(),
            runtime = parseRuntimeMeta(response.optJSONObject("runtime")),
            draftRevision = response.text("draftRevision"),
            assetRevision = response.text("assetRevision"),
            cacheKey = response.string("cacheKey"),
        )
    }

    /** Strictly decodes a v2 `routingCheck` response (`policyVersion: 1`). Rejects unknown versions or target/choice kinds. */
    fun policyCheck(response: JSONObject): PolicyPathCheck {
        val ver = requirePolicyVersion(response)
        val target = response.optJSONObject("target")
        val decision = response.optJSONObject("decision")?.let { dec ->
            PolicyCheckDecision(
                target = parseExplainTarget(dec.getJSONObject("target")),
                blocked = dec.optBoolean("blocked"),
                blockedReason = dec.text("blockedReason"),
                origin = parseRuleOrigin(dec.getJSONObject("origin"), allowFallback = true),
                actualChoice = dec.optJSONObject("actualChoice")?.let(::parseExplainChoice),
                intendedChoice = dec.optJSONObject("intendedChoice")?.let(::parseExplainChoice),
                possibleChoices = dec.optJSONArray("possibleChoices")?.objects()?.map(::parseExplainChoice) ?: emptyList(),
            )
        }
        val hit = response.optJSONObject("hit")?.let { h ->
            PolicyRuleHit(
                ruleId = h.getString("ruleId"),
                origin = parseRuleOrigin(h.getJSONObject("origin")),
                target = parseExplainTarget(h.getJSONObject("target")),
                field = h.getString("field"),
                matcher = h.getString("matcher"),
                normalizedMatcher = h.getString("normalizedMatcher"),
            )
        }
        val alsoMatch = response.optJSONArray("alsoMatch")?.objects()?.map { alt ->
            val kind = alt.getString("kind")
            if (kind !in validOverlapKinds) throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
            PolicyAlternateHit(
                ruleId = alt.getString("ruleId"),
                origin = parseRuleOrigin(alt.getJSONObject("origin")),
                target = parseExplainTarget(alt.getJSONObject("target"), summary = true),
                field = alt.getString("field"),
                matcher = alt.getString("matcher"),
                normalizedMatcher = alt.getString("normalizedMatcher"),
                kind = kind,
                identicalMatcher = alt.optBoolean("identicalMatcher"),
            )
        } ?: emptyList()
        val unchecked = response.optJSONArray("unchecked")?.objects()?.map { u ->
            PolicyUncheckedEntry(
                ruleId = u.getString("ruleId"),
                origin = parseRuleOrigin(u.getJSONObject("origin")),
                target = parseExplainTarget(u.getJSONObject("target"), summary = true),
                matcher = u.getString("matcher"),
                reason = u.getString("reason"),
            )
        } ?: emptyList()
        val dns = response.optJSONObject("dns")?.let { d ->
            val path = d.getString("path")
            if (path !in validDnsPaths) throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
            PolicyDnsCheck(
                fixed = d.optJSONObject("fixed")?.let(::host),
                system = d.text("system"),
                systemSuppressed = d.optBoolean("systemSuppressed"),
                systemSuppressedByRuleId = d.text("systemSuppressedByRuleId"),
                systemDisabledByStrict = d.optBoolean("systemDisabledByStrict"),
                fake = d.optBoolean("fake"),
                resolvers = d.optJSONArray("resolvers")?.let { items -> (0 until items.length()).map(items::getInt) } ?: emptyList(),
                path = path,
                preliminaryLookup = d.optBoolean("preliminaryLookup"),
                pinnedTarget = d.optJSONObject("pinnedTarget")?.let { parseExplainTarget(it) },
                uncertain = d.optBoolean("uncertain"),
                warnings = d.optJSONArray("warnings")?.objects()?.map(::parseWarning) ?: emptyList(),
            )
        }
        return PolicyPathCheck(
            policyVersion = ver,
            name = target?.text("name"),
            address = target?.text("address"),
            outsideVpn = response.optBoolean("outsideVpn"),
            decision = decision,
            hit = hit,
            alsoMatch = alsoMatch,
            unchecked = unchecked,
            note = response.text("note"),
            uncertain = response.optBoolean("uncertain"),
            uncertaintyReasons = response.optJSONArray("uncertaintyReasons")?.strings() ?: emptyList(),
            dns = dns,
            runtime = parseRuntimeMeta(response.optJSONObject("runtime")),
            cacheKey = response.string("cacheKey"),
        )
    }

    /** Strictly decodes a v1 or v2 `directSources` response. When [expectPolicyVersion] is true, requires explicit `policyVersion: 1`. */
    fun directSources(response: JSONObject, expectPolicyVersion: Boolean = false): List<DirectSourceView> {
        requireSupportedSchema(response)
        if (expectPolicyVersion || response.has("policyVersion")) {
            requirePolicyVersion(response)
        }
        val items = response.optJSONArray("sources") ?: throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        return items.objects().map { item ->
            val id = item.string("id")
            val certainty = item.string("certainty")
            if (id !in validDirectSourceIds || certainty !in validDirectCertainties) {
                throw AppFailure(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
            }
            DirectSourceView(id, certainty)
        }
    }

    /** Calls and caches a v2 `routingOverview`, preserving explicit errors (such as unsupported versions/targets). */
    fun policyOverviewResult(request: JSONObject, read: (JSONObject) -> JSONObject): RoutingExplainResult<PolicyPathOverview> {
        val key = request.toString()
        synchronized(policyOverviews) { policyOverviews[key]?.let { return it } }
        val outcome = try {
            RoutingExplainResult.Ok(policyOverview(read(request)))
        } catch (error: AppFailure) {
            RoutingExplainResult.Error(error.code)
        } catch (_: Exception) {
            RoutingExplainResult.Error(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
        }
        if (outcome is RoutingExplainResult.Ok) {
            synchronized(policyOverviews) { policyOverviews[key] = outcome }
        }
        return outcome
    }

    /** Calls a v2 `routingCheck`, preserving explicit errors (such as unsupported versions/targets). */
    fun policyCheckResult(request: JSONObject, read: (JSONObject) -> JSONObject): RoutingExplainResult<PolicyPathCheck> = try {
        RoutingExplainResult.Ok(policyCheck(read(request)))
    } catch (error: AppFailure) {
        RoutingExplainResult.Error(error.code)
    } catch (_: Exception) {
        RoutingExplainResult.Error(PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
    }

    private fun safeExplainLabel(raw: String, fallback: String): String {
        val cleaned = raw.filterNot(Char::isISOControl).trim().ifEmpty { fallback.filterNot(Char::isISOControl).trim() }.ifEmpty { "server" }
        val bytes = cleaned.toByteArray(Charsets.UTF_8)
        if (bytes.size <= 240) return cleaned
        var end = cleaned.length
        while (end > 1 && cleaned.substring(0, end).toByteArray(Charsets.UTF_8).size > 240) end--
        return cleaned.substring(0, end).trim().ifEmpty { "server" }
    }

    /** Secret-free catalog metadata for Rust `routingOverview` / `routingCheck` v2 (Plan §3.5). Never carries server configs, endpoints, URLs, or credentials. */
    fun buildExplainCatalog(catalog: Catalog): JSONObject {
        val servers = JSONArray()
        val seen = HashSet<Pair<String, String>>()
        fun addNodes(sourceId: String, sourceName: String, nodes: List<JSONObject>, hidden: Boolean) {
            val cleanSource = sourceName.filterNot(Char::isISOControl).trim().takeIf(String::isNotEmpty)?.let { safeExplainLabel(it, "") }
            nodes.forEach { node ->
                val nodeId = node.string("id")
                if (sourceId.isEmpty() || nodeId.isEmpty() || !seen.add(sourceId to nodeId)) return@forEach
                val inelig = PolicyPickerHelper.nodeIneligibilityReason(node, hidden = false)
                val eligibility = when (inelig) {
                    null -> "eligible"
                    "chained" -> "chained"
                    "ambiguous" -> "ambiguous"
                    "cycle" -> "groupCycle"
                    else -> "ineligible"
                }
                val carriesUdp = node.mapObject("config").objects("outbounds")
                    .firstOrNull { it.string("protocol") !in setOf("freedom", "blackhole", "dns") }?.string("protocol") != "http"
                servers.put(obj(
                    "server" to obj("subscriptionId" to sourceId, "nodeId" to nodeId),
                    "label" to safeExplainLabel(node.string("name"), nodeId),
                    "hidden" to hidden,
                    "eligibility" to eligibility,
                    "carriesUdp" to carriesUdp,
                ).apply { if (cleanSource != null) put("sourceLabel", cleanSource) })
            }
        }
        catalog.sources.forEach { src ->
            val sid = src.string("id"); val sname = src.string("name")
            addNodes(sid, sname, src.objects("nodes"), hidden = false)
            addNodes(sid, sname, src.objects("hiddenNodes"), hidden = true)
        }
        val groups = JSONArray()
        catalog.policyGroups.forEach { group ->
            (PolicyRouting.stripNullFields(group) as? JSONObject)?.let(groups::put)
        }
        return JSONObject().apply {
            if (servers.length() > 0) put("servers", servers)
            if (groups.length() > 0) put("groups", groups)
        }
    }

    /** Builds `managedLists` input for Rust `routingOverview` / `routingCheck` v2 from a route record's persisted list snapshots. */
    fun buildManagedLists(route: JSONObject): JSONObject {
        val out = JSONObject()
        val lists = route.mapObject("lists")
        val revs = route.mapObject("listRevisions")
        route.mapObject("profile").objects("ManagedSources").forEach { src ->
            val sid = src.string("id")
            if (sid.isEmpty()) return@forEach
            val rev = revs.string(sid).filterNot(Char::isISOControl).trim().takeIf { it.isNotEmpty() && it.toByteArray(Charsets.UTF_8).size <= 128 }
            val entry = if (lists.has(sid) && !lists.isNull(sid)) {
                obj("state" to "ready", "domains" to (lists.optJSONArray(sid) ?: JSONArray()))
            } else {
                obj("state" to "missing")
            }
            if (rev != null) entry.put("revision", rev)
            out.put(sid, entry)
        }
        return out
    }

    /** Secret-free metadata for the selected Default Proxy (distinguishing single node vs provider profile routing). */
    fun buildDefaultProxyMeta(catalog: Catalog, node: JSONObject?, serverRouting: Boolean, carriesUdp: Boolean): JSONObject =
        obj("kind" to if (serverRouting) "providerProfile" else "node", "carriesUdp" to carriesUdp).apply {
            node?.let { n ->
                val label = safeExplainLabel(n.string("name"), n.string("id"))
                put("label", label)
                runCatching { catalog.sourceFor(n.string("id")).string("name") }.getOrNull()
                    ?.filterNot(Char::isISOControl)?.trim()?.takeIf(String::isNotEmpty)
                    ?.let { put("sourceLabel", safeExplainLabel(it, "")) }
            }
        }

    /**
     * Converts a parsed live [PolicyLiveSnapshot] into a strict Rust `RuntimeExplainSnapshot` v1, filtering to catalog-known IDs.
     * Refuses to attach live runtime state against a diverged pending [catalog] when server bindings changed or lack installed-revision proof,
     * preventing a newer pending catalog server from masquerading as the running live exit.
     */
    fun buildRuntimeExplainSnapshot(
        snapshot: PolicyLiveSnapshot?,
        catalog: Catalog,
        usingPreviousConfig: Boolean,
        revisionLabels: Map<Long, PolicyRevisionLabels> = emptyMap(),
    ): JSONObject? {
        if (snapshot == null || snapshot.unknown || snapshot.stale || usingPreviousConfig) return null
        val catalogGroups = catalog.policyGroups.associateBy { it.string("id") }
        val installedLabels = revisionLabels[snapshot.revision]
        val revisionDiffers = catalog.revision > 0L && snapshot.revision != catalog.revision
        val groups = JSONArray()
        for (g in snapshot.groups) {
            val gid = g.groupId ?: continue
            val catGroup = catalogGroups[gid] ?: return null
            val catMembersById = LinkedHashMap<String, Pair<String, String>>()
            catGroup.objects("members").forEach { m ->
                val mid = m.string("id")
                val s = m.optJSONObject("server")
                val ref = s?.let { it.string("subscriptionId") to it.string("nodeId") }
                if (mid.isNotEmpty() && ref != null && ref.first.isNotEmpty() && ref.second.isNotEmpty()) {
                    catMembersById[mid] = ref
                }
            }
            val rustState = when (g.state) {
                "probing" -> "checking"
                in validGroupStates -> g.state
                else -> continue
            }
            val members = JSONArray()
            for (m in g.members) {
                val mid = m.memberId ?: continue
                val catServer = catMembersById[mid] ?: return null
                // Verify the running member's server binding matches the catalog before joining runtime IDs to catalog metadata.
                val runningServer = m.server ?: installedLabels?.memberServers?.get(gid to mid)
                if (runningServer != null && runningServer != catServer) return null
                if (revisionDiffers && runningServer == null) return null
                val rustMemberState = when (m.state) {
                    "active", "available", "unavailable" -> m.state
                    "probing" -> "available"
                    "blocked" -> "unavailable"
                    else -> continue
                }
                val entry = obj("memberId" to mid, "state" to rustMemberState)
                m.reason?.filterNot(Char::isISOControl)?.trim()?.takeIf { it.isNotEmpty() && it.toByteArray(Charsets.UTF_8).size <= 128 }?.let { entry.put("reason", it) }
                m.latencyMs?.let { entry.put("latencyMs", it) }
                m.sampleAgeMs?.let { entry.put("sampleAgeMs", it) }
                members.put(entry)
            }
            val entry = obj("groupId" to gid, "generation" to g.generation, "state" to rustState)
            if (rustState in setOf("ready", "degraded") && g.activeMemberId != null && g.activeMemberId in catMembersById) {
                entry.put("activeMemberId", g.activeMemberId)
            }
            g.reason?.filterNot(Char::isISOControl)?.trim()?.takeIf { it.isNotEmpty() && it.toByteArray(Charsets.UTF_8).size <= 128 }?.let { entry.put("reason", it) }
            if (members.length() > 0) entry.put("members", members)
            groups.put(entry)
        }
        return obj(
            "version" to PolicyRouting.ROUTING_POLICY_VERSION,
            "revision" to snapshot.revision,
            "policySequence" to snapshot.policySequence,
            "usingPreviousConfig" to false,
            "groups" to groups,
        )
    }

    /** Builds a v2 `routingOverview` request (`policyVersion: 1`, secret-free). Never carries live runtime state for non-active previews. */
    fun policyOverviewRequest(
        catalog: Catalog,
        route: JSONObject,
        files: JSONObject,
        node: JSONObject?,
        serverRouting: Boolean,
        serverCarriesUdp: Boolean,
        systemDnsUnavailable: Boolean = false,
        liveSnapshot: PolicyLiveSnapshot? = null,
        usingPreviousConfig: Boolean = false,
        includeRuntime: Boolean = true,
        revisionLabels: Map<Long, PolicyRevisionLabels> = emptyMap(),
    ): JSONObject {
        val payload = obj(
            "policyVersion" to PolicyRouting.ROUTING_POLICY_VERSION,
            "profile" to route.mapObject("profile").toString(),
            "files" to files,
            "defaultProxy" to buildDefaultProxyMeta(catalog, node, serverRouting, serverCarriesUdp),
            "serverCarriesUdp" to serverCarriesUdp,
            "systemDnsUnavailable" to systemDnsUnavailable,
            "validationMode" to "trustedRepair",
        )
        route.optJSONObject("policy")?.let { p ->
            (PolicyRouting.stripNullFields(p) as? JSONObject)?.let { payload.put("policy", it) }
        }
        val explainCatalog = buildExplainCatalog(catalog)
        if (explainCatalog.length() > 0) payload.put("catalog", explainCatalog)
        val managed = buildManagedLists(route)
        if (managed.length() > 0) payload.put("managedLists", managed)
        if (includeRuntime) {
            buildRuntimeExplainSnapshot(liveSnapshot, catalog, usingPreviousConfig, revisionLabels)?.let { payload.put("runtimeSnapshot", it) }
        }
        if (catalog.revision > 0L) payload.put("draftRevision", catalog.revision.toString())
        route.string("assetRevision").ifEmpty { route.string("originalAssetRevision") }.takeIf(String::isNotEmpty)?.let {
            payload.put("assetRevision", it)
        }
        return payload
    }

    /** Builds a v2 `routingCheck` request (`policyVersion: 1`, secret-free). Works with `route == null` (fallback-only check). */
    fun policyCheckRequest(
        catalog: Catalog,
        route: JSONObject?,
        files: JSONObject,
        target: String,
        routes: JSONObject?,
        node: JSONObject?,
        serverRouting: Boolean,
        serverCarriesUdp: Boolean,
        systemDnsUnavailable: Boolean = false,
        liveSnapshot: PolicyLiveSnapshot? = null,
        usingPreviousConfig: Boolean = false,
        includeRuntime: Boolean = true,
        revisionLabels: Map<Long, PolicyRevisionLabels> = emptyMap(),
    ): JSONObject {
        val payload = obj(
            "policyVersion" to PolicyRouting.ROUTING_POLICY_VERSION,
            "files" to files,
            "target" to target,
            "defaultProxy" to buildDefaultProxyMeta(catalog, node, serverRouting, serverCarriesUdp),
            "serverCarriesUdp" to serverCarriesUdp,
            "systemDnsUnavailable" to systemDnsUnavailable,
            "validationMode" to "trustedRepair",
        )
        if (route != null) {
            payload.put("profile", route.mapObject("profile").toString())
            route.optJSONObject("policy")?.let { p ->
                (PolicyRouting.stripNullFields(p) as? JSONObject)?.let { payload.put("policy", it) }
            }
            val managed = buildManagedLists(route)
            if (managed.length() > 0) payload.put("managedLists", managed)
            route.string("assetRevision").ifEmpty { route.string("originalAssetRevision") }.takeIf(String::isNotEmpty)?.let {
                payload.put("assetRevision", it)
            }
        }
        if (routes != null) payload.put("routes", routes)
        val explainCatalog = buildExplainCatalog(catalog)
        if (explainCatalog.length() > 0) payload.put("catalog", explainCatalog)
        if (includeRuntime) {
            buildRuntimeExplainSnapshot(liveSnapshot, catalog, usingPreviousConfig, revisionLabels)?.let { payload.put("runtimeSnapshot", it) }
        }
        if (catalog.revision > 0L) payload.put("draftRevision", catalog.revision.toString())
        return payload
    }

    /**
     * Builds `liveState` for v2 `directSources` from [liveSnapshot] and [slotMap], marking unreadable/unknown/stale
     * or server-diverged groups explicitly as `"unknown"`.
     */
    fun directSourcesLiveState(
        liveSnapshot: PolicyLiveSnapshot?,
        slotMap: PolicyRouting.PolicySlotMap?,
        revisionLabels: Map<Long, PolicyRevisionLabels> = emptyMap(),
    ): JSONObject? {
        if (liveSnapshot == null || slotMap == null || slotMap.groupIds.isEmpty()) return null
        val installedLabels = revisionLabels[liveSnapshot.revision]
        val revisionDiffers = slotMap.revision > 0L && slotMap.revision != liveSnapshot.revision
        val groups = JSONArray()
        slotMap.groupIds.forEachIndexed { gSlot, gid ->
            if (liveSnapshot.unknown || liveSnapshot.stale) {
                groups.put(obj("slot" to gSlot, "state" to "unknown"))
            } else {
                val live = liveSnapshot.group(gid)
                when {
                    live == null -> groups.put(obj("slot" to gSlot, "state" to "unknown"))
                    live.state == "blocked" -> groups.put(obj("slot" to gSlot, "state" to "blocked"))
                    live.state in setOf("ready", "degraded") -> {
                        val mSlot = live.activeMemberId?.let { slotMap.memberSlot(gSlot, it) }?.takeIf { it >= 0 } ?: live.activeSlot
                        val slotServer = mSlot?.let { slotMap.serverFor(gSlot, it) }
                        val liveMember = live.members.firstOrNull { (live.activeMemberId != null && it.memberId == live.activeMemberId) || it.slot == live.activeSlot }
                        val runningServer = liveMember?.server ?: live.activeMemberId?.let { installedLabels?.memberServers?.get(gid to it) }
                        val bindingMatches = slotServer != null && (
                            (runningServer != null && runningServer == slotServer) ||
                                (!revisionDiffers && runningServer == null)
                            )
                        if (mSlot != null && mSlot >= 0 && bindingMatches) {
                            groups.put(obj("slot" to gSlot, "state" to "active", "activeMember" to mSlot))
                        } else {
                            groups.put(obj("slot" to gSlot, "state" to "unknown"))
                        }
                    }
                    else -> groups.put(obj("slot" to gSlot, "state" to "unknown"))
                }
            }
        }
        return obj("groups" to groups)
    }

    /**
     * Deterministic cache & effect key for `directSources` covering both legacy v1 (`revision == 0`) and v2 policy catalogs,
     * including effective routing profile/fallback/enabled/lists/policy/groups/node/settings/live state.
     */
    fun directSourcesCacheKey(
        catalog: Catalog,
        node: JSONObject?,
        route: JSONObject?,
        settings: JSONObject,
        liveSnapshot: PolicyLiveSnapshot?,
        strictKillSwitch: Boolean,
    ): String {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        fun feed(part: String?) {
            digest.update((part ?: "<null>").toByteArray(Charsets.UTF_8))
            digest.update(0)
        }
        feed(catalog.selected)
        feed(catalog.revision.toString())
        feed(node?.string("id"))
        feed(node?.string("configurationRevision"))
        feed(node?.optJSONObject("config")?.toString())
        feed(route?.string("id"))
        feed(route?.optBoolean("enabled", true)?.toString())
        feed(route?.string("assetRevision"))
        feed(route?.string("originalAssetRevision"))
        feed(route?.optJSONObject("profile")?.toString())
        feed(route?.optJSONObject("routeModel")?.toString())
        feed(route?.optJSONObject("policy")?.toString())
        feed(route?.optJSONObject("lists")?.toString())
        feed(catalog.data.optJSONArray("policyGroups")?.toString())
        feed(catalog.data.optJSONObject("automation")?.toString())
        feed(liveSnapshot?.revision?.toString())
        feed(liveSnapshot?.policySequence?.toString())
        feed(liveSnapshot?.unknown?.toString())
        feed(liveSnapshot?.stale?.toString())
        feed(strictKillSwitch.toString())
        feed(settings.toString())
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}

/** A lane of the Apps step: the listed [apps] the list sends to [target]; [others] on the lane of the apps outside the list. */
data class PathAppLane(val target: String, val apps: List<String>, val others: Boolean)

/** The per-app settings as the check reads them, resolving shared-UID ownership identically to `Catalog.perAppTargets`. */
data class PathApps(
    val tun: Boolean,
    val mode: String,
    val processes: List<String>,
    val targets: Map<String, String>,
    val uids: Map<String, Int> = emptyMap(),
) {
    /** Whether per-app routing has a list of apps, in use or not. */
    val listed get() = (mode == "bypass" || mode == "proxyOnly") && processes.isNotEmpty()
    private fun processId(app: String): String = uids[app]?.toString() ?: app
    /**
     * Effective target for [app]'s connections: `"direct"`, `"block"`, `"routing"`, `"node:<id>"` or `"proxy:<url>"`.
     * Mirrors `Catalog.perAppTargets`: when multiple listed packages share an Android UID, the first listed package
     * with an explicit entry in `perAppTargets` owns the compiled rule for that UID.
     */
    fun target(app: String): String {
        val ownerId = processId(app)
        val effective = processes.firstOrNull { processId(it) == ownerId && !targets[it].isNullOrEmpty() }
            ?.let { targets[it] }
            ?: targets[app]?.takeIf(String::isNotEmpty)
        return effective ?: if (mode == "bypass") "direct" else "routing"
    }
    /** The listed apps by target, as the desktop's appLanes: the list's default target first, then each other target in the
     *  order of its first app, then the target of the apps outside the list, a lane that is always there. Empty lanes are left out. */
    fun lanes(): List<PathAppLane> {
        val first = if (mode == "bypass") "direct" else "routing"
        val outside = if (mode == "bypass") "routing" else "direct"
        val byTarget = processes.groupBy(::target)
        return (listOf(first) + byTarget.keys.filter { it != first && it != outside }).mapNotNull { target -> byTarget[target]?.let { PathAppLane(target, it, false) } } +
            PathAppLane(outside, byTarget[outside].orEmpty(), true)
    }
    /** The listed apps that go on to the rules, and those whose own target keeps them from the rules. */
    val followers get() = processes.filter { target(it) == "routing" }
    val leavers get() = processes.filter { target(it) != "routing" }
    /** The listed apps [text] names, by the app's name ([label]) or its package. */
    fun named(text: String, label: (String) -> String): List<String> =
        if (!listed) emptyList() else processes.filter { PerAppList.matches(label(it), it, text) }
    companion object {
        fun of(settings: JSONObject, uids: Map<String, Int> = emptyMap()) = PathApps(
            settings.optBoolean("xrayTunEnabled", true),
            settings.string("perAppMode", "off"),
            settings.strings("perAppProcesses"),
            settings.optJSONObject("perAppTargets")?.let { map -> map.keys().asSequence().associateWith { map.optString(it) } } ?: emptyMap(),
            uids = uids,
        )
    }
}

/** A rule named like a typed word, and its group. */
data class PathNamed(val action: PathAction, val rule: String)

/**
 * What the check field found, one answer: the first listed [app] it names; whether it is a [word] (an app or a service, not
 * a site); the first rule [named] like the word; the routingCheck answer for a site or address ([check], with its [siteStep]);
 * and the [step] the path stops at. [pending] while the site's check is still to come.
 */
data class PathFound(val app: String?, val word: Boolean, val named: PathNamed?, val check: PathCheck?, val siteStep: Int?, val step: Int?, val pending: Boolean) {
    /** The rule the path marks: the one a site stops at, or the one named like a word. */
    val marked: PathNamed? get() = named ?: check?.hit?.takeIf { step == 3 }?.let { PathNamed(it.first, it.second) }
}

object RoutingPathCheck {
    private val prefix = Regex("^(geosite|geoip|domain|full|keyword|regexp|ext:[^:]*):", RegexOption.IGNORE_CASE)

    /** A word without . : / \ is an app or a service, never a host: a connection never names a host "telegram". */
    fun isWord(text: String) = !Regex("[.:/\\\\]").containsMatchIn(text)

    /** The first rule of [overview] whose value or [name] holds [word], in the order the groups are checked; then the
     *  downloaded lists by [listName]. Inverted rules name what they leave out. */
    fun namedRule(overview: PathOverview?, word: String, name: (PathRule) -> String, listName: (String) -> String): PathNamed? {
        if (overview == null) return null
        val query = word.lowercase()
        for (group in overview.groups) for (rule in group.rules) {
            if (!rule.inverted && (rule.text.replaceFirst(prefix, "").lowercase().contains(query) || name(rule).lowercase().contains(query)))
                return PathNamed(group.action, rule.text)
        }
        // Downloaded lists come after every rule above.
        return overview.managed.firstOrNull { listName(it.url).lowercase().contains(query) }?.let { PathNamed(it.action, it.url) }
    }

    /**
     * Where the path stops for [input]: at step 2 for the first listed app it names when that app has a route of its own
     * (one with Only listed apps that the list leaves out goes directly); at step 3 for a word a rule is named like; else
     * where routingCheck's [check] of the site or address stops it (1 outside the VPN, 3 at a rule, 4 at no rule). [named]
     * finds a rule named like a word. Null when the field is empty.
     */
    fun find(input: String, apps: PathApps, label: (String) -> String, named: (String) -> PathNamed?, check: PathCheck?): PathFound? {
        val text = input.trim()
        if (text.isEmpty()) return null
        val app = apps.named(text, label).firstOrNull()
        val word = isWord(text)
        // A listed app first, then a rule named like the word, then the word as an app the list leaves out.
        val listed = apps.tun && app != null && apps.target(app) != "routing"
        val rule = if (word && !listed) named(text) else null
        // Only listed apps use the VPN: other apps go directly.
        val own = listed || apps.tun && app == null && rule == null && word && apps.listed && apps.mode == "proxyOnly"
        val needsSite = !word && !own
        val site = check?.takeIf { needsSite && it.valid }
        val siteStep = site?.let { if (it.outsideVpn) 1 else if (it.hit == null) 4 else 3 }
        return PathFound(app, word, rule, site, siteStep, if (own) 2 else if (rule != null) 3 else siteStep, needsSite && check == null)
    }

    /** Finds a non-inverted rule label matching a typed [word] in a v2 [PolicyPathOverview] (for UX navigation only; never site matching). */
    fun namedPolicyRule(
        overview: PolicyPathOverview?,
        word: String,
        matcherName: (PolicyPathMatcher) -> String,
        listName: (String) -> String,
    ): PolicyNamedRule? {
        if (overview == null) return null
        val query = word.lowercase()
        for (rule in overview.rules) {
            for (matcher in rule.matchers) {
                if (!matcher.inverted && (matcher.text.replaceFirst(prefix, "").lowercase().contains(query) || matcherName(matcher).lowercase().contains(query))) {
                    return PolicyNamedRule(rule.id, rule.target, matcher.text, matcher.field, matcher.normalized)
                }
            }
            val managedUrl = (rule.origin as? PolicyRuleOrigin.Managed)?.url
            if (managedUrl != null && listName(managedUrl).lowercase().contains(query)) {
                return PolicyNamedRule(rule.id, rule.target, managedUrl, "sites", managedUrl)
            }
        }
        return null
    }

    /**
     * Effective site-check error when the active profile's Overview failed or is unreadable:
     * never allows Check-a-site to fall back to a profile-less Proxy/Direct answer.
     */
    fun effectiveCheckError(
        overviewError: String?,
        checkError: String?,
        profileUnreadable: Boolean = false,
        step: Int? = null,
    ): String? =
        if (step == 2) null else overviewError ?: (if (profileUnreadable) "invalid_input" else null) ?: checkError

    /**
     * Policy-aware path lookup (Plan §§2.5, 3.5): explicit Per-App targets (resolved with shared-UID precedence)
     * win at step 2 before site rules; apps following routing rules and all site/IP/CIDR queries delegate 100%
     * to Rust `routingCheck` ([check]). Explicit overview or check decoding/version errors are preserved and
     * never coerced to a false Proxy/Direct outcome.
     */
    fun findPolicy(
        input: String,
        apps: PathApps,
        label: (String) -> String,
        named: (String) -> PolicyNamedRule?,
        check: PolicyPathCheck?,
        checkError: String? = null,
        overviewError: String? = null,
    ): PolicyPathFound? {
        val text = input.trim()
        if (text.isEmpty()) return null
        val app = apps.named(text, label).firstOrNull()
        val word = isWord(text)
        val listed = apps.tun && app != null && apps.target(app) != "routing"
        val rule = if (word && !listed) named(text) else null
        val own = listed || apps.tun && app == null && rule == null && word && apps.listed && apps.mode == "proxyOnly"
        val needsSite = !word && !own
        val error = if (needsSite) effectiveCheckError(overviewError, checkError) else null
        val site = if (needsSite && error == null) check?.takeIf { it.valid } else null
        val siteStep = site?.let { if (it.outsideVpn) 1 else if (it.hit == null) 4 else 3 }
        return PolicyPathFound(
            app = app,
            word = word,
            named = rule,
            check = site,
            checkError = error,
            siteStep = siteStep,
            step = if (own) 2 else if (rule != null) 3 else siteStep,
            pending = needsSite && check == null && error == null,
        )
    }
}

/** Typed local routing destination used in drafts, pickers, and shared policy rules (Plan §3.1). */
sealed interface PolicyDestination {
    val kind: String
    /** Users may never construct an [Unavailable] repair state as a new destination choice. */
    val isUserSelectable: Boolean get() = this !is Unavailable
    val isLocalBinding: Boolean get() = this is Server || this is Group || this is Unavailable
    val isAdvanced: Boolean get() = this is Server || this is Group
    fun toJson(): JSONObject

    data object Block : PolicyDestination {
        override val kind = "block"
        override fun toJson() = obj("kind" to "block")
    }

    data object Direct : PolicyDestination {
        override val kind = "direct"
        override fun toJson() = obj("kind" to "direct")
    }

    data object Proxy : PolicyDestination {
        override val kind = "proxy"
        override fun toJson() = obj("kind" to "proxy")
    }

    data class Server(val subscriptionId: String, val nodeId: String) : PolicyDestination {
        override val kind = "server"
        override fun toJson() = obj("kind" to "server", "server" to obj("subscriptionId" to subscriptionId, "nodeId" to nodeId))
    }

    data class Group(val groupId: String) : PolicyDestination {
        override val kind = "group"
        override fun toJson() = obj("kind" to "group", "groupId" to groupId)
    }

    data class Unavailable(val reason: String) : PolicyDestination {
        override val kind = "unavailable"
        override fun toJson() = obj("kind" to "unavailable", "reason" to reason)
    }

    companion object {
        fun fromAction(action: PathAction): PolicyDestination = when (action) {
            PathAction.Block -> Block
            PathAction.Direct -> Direct
            PathAction.Proxy -> Proxy
        }

        fun toAction(target: PolicyDestination): PathAction? = when (target) {
            Block -> PathAction.Block
            Direct -> PathAction.Direct
            Proxy -> PathAction.Proxy
            else -> null
        }

        fun fromJson(target: JSONObject?): PolicyDestination? {
            if (target == null) return null
            return when (target.string("kind")) {
                "block" -> Block
                "direct" -> Direct
                "proxy" -> Proxy
                "server" -> target.optJSONObject("server")?.let { s ->
                    val sid = s.string("subscriptionId"); val nid = s.string("nodeId")
                    if (sid.isNotEmpty() && nid.isNotEmpty()) Server(sid, nid) else null
                }
                "group" -> target.string("groupId").takeIf(String::isNotEmpty)?.let(::Group)
                "unavailable" -> target.string("reason").takeIf { it in PolicyRouting.VALID_UNAVAILABLE_REASONS }?.let(::Unavailable)
                else -> null
            }
        }
    }
}

/** One catalog server entry presented in searchable policy server and group-member pickers. */
data class PolicyServerCandidate(
    val subscriptionId: String,
    val nodeId: String,
    val name: String,
    val subscriptionName: String,
    val endpoint: String,
    val displayLabel: String,
    val disambiguation: String?,
    val eligible: Boolean,
    val ineligibleReason: String?,
) {
    val ref: Pair<String, String> get() = subscriptionId to nodeId
}

/** Pure helper for disambiguating servers across subscriptions and classifying policy-target eligibility. */
object PolicyPickerHelper {
    private val nonClientProtocols = setOf("", "freedom", "blackhole", "dns", "loopback")

    private fun hasGroupCycle(config: JSONObject): Boolean {
        val groups = config.optJSONArray("elarniGroups") ?: return false
        val byName = HashMap<String, List<String>>()
        for (i in 0 until groups.length()) {
            val g = groups.optJSONObject(i) ?: continue
            val name = g.string("name")
            if (name.isNotEmpty()) byName[name] = g.strings("options")
        }
        val state = HashMap<String, Int>()
        fun dfs(node: String): Boolean {
            when (state[node]) { 1 -> return true; 2 -> return false }
            state[node] = 1
            for (next in byName[node].orEmpty()) if (next in byName && dfs(next)) return true
            state[node] = 2
            return false
        }
        return byName.keys.any(::dfs)
    }

    /** Mirrors Rust `compiler.rs:3152–3222` & `profile.rs:4014–4076`: validates and resolves static `select`
     *  `elarniGroups` into effective `outbounds` before chain/ambiguity checks. */
    internal fun resolveStaticGroupSelections(config: JSONObject): Pair<JSONObject?, String?> {
        val rawGroups = config.opt("elarniGroups")
        if (rawGroups == null || rawGroups === JSONObject.NULL) return config to null
        val groups = rawGroups as? JSONArray ?: return null to "unsupported"
        if (groups.length() == 0) return config to null
        if (hasGroupCycle(config)) return null to "cycle"
        val outbounds = config.objects("outbounds")
        if (outbounds.isEmpty()) return null to "ambiguous"
        val originals = LinkedHashMap<String, JSONObject>()
        for (o in outbounds) {
            val tag = o.string("tag")
            if (tag.isEmpty() || originals.put(tag, o) != null) return null to "unsupported"
        }
        val groupNames = HashSet<String>()
        val choices = LinkedHashMap<String, String>()
        var ambiguous = false
        for (i in 0 until groups.length()) {
            val g = groups.optJSONObject(i) ?: return null to "unsupported"
            val name = g.string("name")
            if (name.isEmpty() || name !in originals || !groupNames.add(name)) return null to "unsupported"
            val optsArr = g.optJSONArray("options") ?: return null to "unsupported"
            if (optsArr.length() == 0) return null to "unsupported"
            val opts = mutableListOf<String>()
            for (j in 0 until optsArr.length()) {
                val opt = optsArr.opt(j) as? String ?: return null to "unsupported"
                opts += opt
            }
            val kind = g.string("type")
            if (kind != "select") {
                ambiguous = true
            } else {
                val selected = g.string("selected")
                if (selected.isEmpty() || selected !in opts) ambiguous = true else choices[name] = selected
            }
        }
        if (ambiguous) return null to "ambiguous"
        val resolvedOutbounds = JSONArray()
        for (o in outbounds) {
            val tag = o.string("tag")
            if (tag in choices) {
                var target = tag
                while (target in choices) target = choices.getValue(target)
                val resolved = originals[target]?.copy() ?: return null to "unsupported"
                resolved.put("tag", tag)
                resolvedOutbounds.put(resolved)
            } else {
                resolvedOutbounds.put(o.copy())
            }
        }
        return config.copy().apply {
            remove("elarniGroups")
            put("outbounds", resolvedOutbounds)
        } to null
    }

    /** Mirrors Rust `compiler.rs:3474–3522` (`check_fixed_outbound_unchained`) on a resolved first outbound.
     *  Returns `"chained"`, `"unsupported"` (malformed sockopt/dialer/proxySettings), or `null` if clean. */
    internal fun outboundChainError(outbound: JSONObject): String? {
        fun checkSockopt(sock: Any?): String? {
            if (sock == null || sock === JSONObject.NULL) return null
            val obj = sock as? JSONObject ?: return "unsupported"
            val dp = obj.opt("dialerProxy")
            if (dp != null && dp !== JSONObject.NULL) {
                val tag = dp as? String ?: return "unsupported"
                if (tag.isNotEmpty()) return "chained"
            }
            return null
        }
        val rawStream = outbound.opt("streamSettings")
        if (rawStream != null && rawStream !== JSONObject.NULL) {
            val stream = rawStream as? JSONObject ?: return "unsupported"
            checkSockopt(stream.opt("sockopt"))?.let { return it }
            stream.optJSONObject("tlsSettings")?.let { tls ->
                checkSockopt(tls.opt("echSockopt"))?.let { return it }
            }
            // Check all splithttp / xhttp downloadSettings unconditionally, even when penetrate == true.
            for (transportKey in listOf("xhttpSettings", "splithttpSettings")) {
                val transport = stream.optJSONObject(transportKey) ?: continue
                val candidates = listOf(
                    transport.opt("downloadSettings"),
                    transport.optJSONObject("extra")?.opt("downloadSettings"),
                )
                for (rawDl in candidates) {
                    if (rawDl == null || rawDl === JSONObject.NULL) continue
                    val dl = rawDl as? JSONObject ?: return "unsupported"
                    checkSockopt(dl.opt("sockopt"))?.let { return it }
                    dl.optJSONObject("tlsSettings")?.let { tls ->
                        checkSockopt(tls.opt("echSockopt"))?.let { return it }
                    }
                }
            }
        }
        val rawProxy = outbound.opt("proxySettings")
        if (rawProxy != null && rawProxy !== JSONObject.NULL) {
            val proxy = rawProxy as? JSONObject ?: return "unsupported"
            val tagVal = proxy.opt("tag")
            if (tagVal != null && tagVal !== JSONObject.NULL) {
                val tag = tagVal as? String ?: return "unsupported"
                if (tag.isNotEmpty()) return "chained"
            }
        }
        if (Catalog.dialsThrough(outbound)) return "chained"
        return null
    }

    /** Mirrors Rust `compiler.rs` / `profile.rs` ambiguity check for standalone policy targets. */
    internal fun isAmbiguousTarget(config: JSONObject): Boolean {
        val outbounds = config.objects("outbounds")
        if (outbounds.isEmpty()) return true
        val firstProto = outbounds.first().string("protocol")
        if (firstProto in nonClientProtocols) return true
        val otherClients = outbounds.drop(1)
            .filter { it.string("protocol") !in nonClientProtocols }
            .map { it.string("tag") }.filter(String::isNotEmpty).toSet()
        val routing = config.mapObject("routing")
        if (routing.objects("rules").any { it.string("balancerTag").isNotEmpty() || it.string("outboundTag") in otherClients }) return true
        return false
    }

    /** Why [node] cannot be chosen as a fixed policy target or group member, or null when eligible. */
    fun nodeIneligibilityReason(
        node: JSONObject,
        hidden: Boolean = false,
        policyGroupImportVersion: Int = PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY,
    ): String? {
        if (hidden) return "hidden"
        if (node.string("format") != "xrayProfile") return "unsupported"
        val cfg = node.optJSONObject("config") ?: return "unsupported"
        if (runCatching { PolicyRouting.validateElarniGroupsGate(cfg, policyGroupImportVersion) }.isFailure) return "unsupported"
        if (hasGroupCycle(cfg)) return "cycle"
        val (resolved, groupErr) = resolveStaticGroupSelections(cfg)
        if (groupErr != null || resolved == null) return groupErr ?: "unsupported"
        val outbounds = resolved.objects("outbounds")
        if (outbounds.isEmpty()) return "ambiguous"
        val first = outbounds.first()
        if (first.string("protocol") in nonClientProtocols) return "ambiguous"
        outboundChainError(first)?.let { return it }
        if (isAmbiguousTarget(resolved)) return "ambiguous"
        return null
    }

    /** Builds catalog server candidates in catalog order with cross-subscription disambiguation labels. */
    fun serverCandidates(
        catalog: Catalog,
        includeHidden: Boolean = true,
        policyGroupImportVersion: Int = PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY,
    ): List<PolicyServerCandidate> {
        data class Raw(val subId: String, val subName: String, val node: JSONObject, val hidden: Boolean, val endpoint: String)
        val raw = mutableListOf<Raw>()
        catalog.sources.forEach { source ->
            val sid = source.string("id"); val sname = source.string("name")
            source.objects("nodes").forEach { raw += Raw(sid, sname, it, false, Catalog.endpoint(it)) }
            if (includeHidden) source.objects("hiddenNodes").forEach { raw += Raw(sid, sname, it, true, Catalog.endpoint(it)) }
        }
        val targets = raw.map { PerAppList.TargetServer("${it.subId}\u0000${it.node.string("id")}", it.node.string("name"), it.subName, it.endpoint) }
        val details = HashMap<String, String>()
        val labels = PerAppList.serverLabels(targets, { it }) { name, detail ->
            "$name ($detail)"
        }
        val byName = targets.groupBy { it.name }
        targets.forEach { item ->
            val named = byName.getValue(item.name)
            if (named.size > 1) {
                val inSub = named.filter { it.subscription == item.subscription }
                val sameEp = inSub.filter { it.endpoint == item.endpoint }
                val parts = listOfNotNull(
                    item.subscription.takeIf(String::isNotEmpty),
                    item.endpoint.takeIf { inSub.size > 1 && it.isNotEmpty() },
                    "#${sameEp.indexOfFirst { it.id == item.id } + 1}".takeIf { sameEp.size > 1 },
                )
                if (parts.isNotEmpty()) details[item.id] = parts.joinToString(", ")
            }
        }
        return raw.map { item ->
            val nid = item.node.string("id")
            val key = "${item.subId}\u0000$nid"
            val reason = nodeIneligibilityReason(item.node, item.hidden, policyGroupImportVersion)
            PolicyServerCandidate(
                subscriptionId = item.subId,
                nodeId = nid,
                name = item.node.string("name"),
                subscriptionName = item.subName,
                endpoint = item.endpoint,
                displayLabel = labels[key] ?: item.node.string("name"),
                disambiguation = details[key],
                eligible = reason == null,
                ineligibleReason = reason,
            )
        }
    }

    fun filterCandidates(candidates: List<PolicyServerCandidate>, query: String): List<PolicyServerCandidate> {
        val needle = query.trim().lowercase()
        if (needle.isEmpty()) return candidates
        return candidates.filter {
            needle in it.name.lowercase() || needle in it.subscriptionName.lowercase() ||
                needle in it.endpoint.lowercase() || needle in it.displayLabel.lowercase()
        }
    }

    fun serverLabel(catalog: Catalog, subscriptionId: String, nodeId: String): String? =
        serverCandidates(catalog, includeHidden = true).firstOrNull { it.subscriptionId == subscriptionId && it.nodeId == nodeId }?.displayLabel
}

// --- PR 35D · Versioned v2 explanation, live policy status, historical exit & redaction models ---

sealed interface RoutingExplainResult<out T> {
    data class Ok<T>(val value: T) : RoutingExplainResult<T>
    data class Error(val code: String) : RoutingExplainResult<Nothing>
}

sealed interface PolicyRuleOrigin {
    data class Builtin(val action: PathAction, val index: Int) : PolicyRuleOrigin
    data class Custom(val index: Int) : PolicyRuleOrigin
    data class Managed(val sourceId: String, val url: String?, val index: Int) : PolicyRuleOrigin
    data object Fallback : PolicyRuleOrigin
}

data class PolicyExplainMember(
    val memberId: String?,
    val slot: Int?,
    val server: Pair<String, String>?,
    val serverSlot: Int?,
    val label: String?,
    val sourceLabel: String?,
    val state: String?,
    val reason: String?,
    val latencyMs: Long?,
    val sampleAgeMs: Long?,
)

sealed interface PolicyExplainTarget {
    val isBlocked: Boolean get() = this is Block || this is Unavailable || (this is Server && blocked) || (this is Group && blocked)
    data object Block : PolicyExplainTarget
    data object Direct : PolicyExplainTarget
    data class Proxy(val defaultProxyKind: String, val label: String?, val sourceLabel: String?) : PolicyExplainTarget
    data class Server(
        val slot: Int?,
        val server: Pair<String, String>?,
        val label: String?,
        val sourceLabel: String?,
        val available: Boolean,
        val blocked: Boolean,
        val reason: String?,
    ) : PolicyExplainTarget
    data class Group(
        val slot: Int?,
        val groupId: String?,
        val name: String?,
        val strategy: String?,
        val state: String,
        val blocked: Boolean,
        val reason: String?,
        val generation: Long?,
        val activeMember: PolicyExplainMember?,
        val intendedMember: PolicyExplainMember?,
        val members: List<PolicyExplainMember>,
        val memberCount: Int,
    ) : PolicyExplainTarget
    data class Unavailable(val reason: String, val blocked: Boolean = true) : PolicyExplainTarget
}

sealed interface PolicyExplainChoice {
    data object Block : PolicyExplainChoice
    data object Direct : PolicyExplainChoice
    data class Proxy(val defaultProxyKind: String, val label: String?, val sourceLabel: String?) : PolicyExplainChoice
    data class Server(val slot: Int?, val server: Pair<String, String>?, val label: String?, val sourceLabel: String?) : PolicyExplainChoice
    data class GroupMember(val groupSlot: Int?, val groupId: String?, val groupName: String?, val member: PolicyExplainMember) : PolicyExplainChoice
    data class Blocked(val reason: String?, val groupId: String?, val groupName: String?) : PolicyExplainChoice
}

data class PolicyPathMatcher(
    val text: String,
    val normalized: String,
    val field: String,
    val label: PathLabel,
    val listKind: String?,
    val listState: String?,
    val count: Int?,
    val inverted: Boolean,
    val plain: Boolean = false,
) {
    fun asPathRule() = PathRule(text, field, label, listKind, count, inverted, plain)
}

data class PolicyPathRuleRow(
    val id: String,
    val origin: PolicyRuleOrigin,
    val target: PolicyExplainTarget,
    val matchers: List<PolicyPathMatcher>,
    val matcherCount: Int,
    val managedStatus: String?,
)

data class PolicyPathOverlapExample(
    val item: String,
    val ruleId: String,
    val origin: PolicyRuleOrigin,
    val target: PolicyExplainTarget,
    val matcher: String,
    val normalizedMatcher: String,
)

data class PolicyPathOverlap(
    val ruleId: String,
    val origin: PolicyRuleOrigin,
    val target: PolicyExplainTarget,
    val field: String,
    val matcher: String,
    val normalizedMatcher: String,
    val kind: String,
    val identicalMatcher: Boolean,
    val sites: Boolean,
    val taken: Int,
    val whole: Int,
    val checked: Int,
    val complete: Boolean,
    val never: Boolean,
    val examples: List<PolicyPathOverlapExample>,
)

data class PolicyPathResolver(
    val type: String,
    val address: String,
    val host: String,
    val route: PolicyExplainTarget?,
    val forced: Boolean,
    val answers: String,
    val sites: List<PolicyPathMatcher>,
    val lists: List<String>,
)

data class PolicyDnsSuppression(val code: String, val ruleId: String, val domain: String)

data class PolicyPathDns(
    val resolvers: List<PolicyPathResolver>,
    val system: List<String>?,
    val systemSuppressed: List<PolicyDnsSuppression>,
    val systemDisabledByStrict: Boolean,
    val hosts: List<PathHost>,
    val fakeDns: Boolean,
    val preliminaryLookupPossible: Boolean,
)

data class PolicyExplainWarning(
    val code: String,
    val ruleId: String?,
    val groupId: String?,
    val sourceId: String?,
    val domain: String?,
)

data class PolicyRuntimeMeta(
    val revision: Long?,
    val policySequence: Long?,
    val routeGeneration: Long?,
    val usingPreviousConfig: Boolean,
)

data class PolicyPathOverview(
    val policyVersion: Int,
    val rules: List<PolicyPathRuleRow>,
    val fallback: PolicyExplainTarget,
    val domainStrategy: String,
    val networkNote: String?,
    val dns: PolicyPathDns,
    val overlaps: List<PolicyPathOverlap>,
    val overlapsComplete: Boolean,
    val warnings: List<PolicyExplainWarning>,
    val runtime: PolicyRuntimeMeta?,
    val draftRevision: String?,
    val assetRevision: String?,
    val cacheKey: String,
) {
    val ruleCount: Int get() = rules.sumOf { if (it.origin is PolicyRuleOrigin.Managed) 1 else it.matchers.size }
    fun matcher(text: String): PolicyPathMatcher? = rules.firstNotNullOfOrNull { row -> row.matchers.firstOrNull { it.text == text || it.normalized == text } }
    fun overlapFor(ruleId: String, field: String, normalizedMatcher: String): PolicyPathOverlap? =
        overlaps.firstOrNull { it.ruleId == ruleId && it.field == field && it.normalizedMatcher == normalizedMatcher }
    fun referencedGroups(): List<PolicyExplainTarget.Group> {
        val out = LinkedHashMap<String, PolicyExplainTarget.Group>()
        rules.forEach { row ->
            val g = row.target as? PolicyExplainTarget.Group ?: return@forEach
            val key = g.groupId ?: g.slot?.let { "slot:$it" } ?: return@forEach
            out.putIfAbsent(key, g)
        }
        return out.values.toList()
    }
}

data class PolicyRuleHit(
    val ruleId: String,
    val origin: PolicyRuleOrigin,
    val target: PolicyExplainTarget,
    val field: String,
    val matcher: String,
    val normalizedMatcher: String,
)

data class PolicyAlternateHit(
    val ruleId: String,
    val origin: PolicyRuleOrigin,
    val target: PolicyExplainTarget,
    val field: String,
    val matcher: String,
    val normalizedMatcher: String,
    val kind: String,
    val identicalMatcher: Boolean,
)

data class PolicyUncheckedEntry(
    val ruleId: String,
    val origin: PolicyRuleOrigin,
    val target: PolicyExplainTarget,
    val matcher: String,
    val reason: String,
)

data class PolicyDnsCheck(
    val fixed: PathHost?,
    val system: String?,
    val systemSuppressed: Boolean,
    val systemSuppressedByRuleId: String?,
    val systemDisabledByStrict: Boolean,
    val fake: Boolean,
    val resolvers: List<Int>,
    val path: String,
    val preliminaryLookup: Boolean,
    val pinnedTarget: PolicyExplainTarget?,
    val uncertain: Boolean,
    val warnings: List<PolicyExplainWarning>,
)

data class PolicyCheckDecision(
    val target: PolicyExplainTarget,
    val blocked: Boolean,
    val blockedReason: String?,
    val origin: PolicyRuleOrigin,
    val actualChoice: PolicyExplainChoice?,
    val intendedChoice: PolicyExplainChoice?,
    val possibleChoices: List<PolicyExplainChoice>,
)

data class PolicyPathCheck(
    val policyVersion: Int,
    val name: String?,
    val address: String?,
    val outsideVpn: Boolean,
    val decision: PolicyCheckDecision?,
    val hit: PolicyRuleHit?,
    val alsoMatch: List<PolicyAlternateHit>,
    val unchecked: List<PolicyUncheckedEntry>,
    val note: String?,
    val uncertain: Boolean,
    val uncertaintyReasons: List<String>,
    val dns: PolicyDnsCheck?,
    val runtime: PolicyRuntimeMeta?,
    val cacheKey: String,
) {
    val valid: Boolean get() = name != null || address != null
}

data class DirectSourceView(val id: String, val certainty: String)

data class PolicyNamedRule(
    val ruleId: String,
    val target: PolicyExplainTarget,
    val matcher: String,
    val field: String,
    val normalized: String,
)

data class PolicyPathFound(
    val app: String?,
    val word: Boolean,
    val named: PolicyNamedRule?,
    val check: PolicyPathCheck?,
    val checkError: String?,
    val siteStep: Int?,
    val step: Int?,
    val pending: Boolean,
) {
    val markedRuleId: String? get() = named?.ruleId ?: check?.hit?.takeIf { step == 3 }?.ruleId
    val markedMatcher: String? get() = named?.matcher ?: check?.hit?.takeIf { step == 3 }?.matcher
}

/** Parsed live runtime status of one member in an installed policy group. */
data class PolicyLiveMemberStatus(
    val slot: Int,
    val memberId: String?,
    val server: Pair<String, String>?,
    val state: String,
    val reason: String?,
    val latencyMs: Long?,
    val sampleAgeMs: Long?,
)

/** Parsed live runtime status of one installed policy group. */
data class PolicyLiveGroupStatus(
    val slot: Int,
    val groupId: String?,
    val generation: Long,
    val strategy: String,
    val state: String,
    val activeSlot: Int?,
    val activeMemberId: String?,
    val reason: String?,
    val members: List<PolicyLiveMemberStatus>,
)

/**
 * Strictly parsed live policy group snapshot from Go `readPolicyGroups` / `PolicyListener`.
 * Missing, unreadable, corrupt, or unsupported live payloads produce explicit [unknown] == true
 * and NEVER coerce to Direct/Proxy or crash.
 */
data class PolicyLiveSnapshot(
    val session: String,
    val revision: Long,
    val policySequence: Long,
    val groups: List<PolicyLiveGroupStatus>,
    val stale: Boolean,
    val unknown: Boolean,
    val errorCode: String? = null,
) {
    fun group(groupId: String): PolicyLiveGroupStatus? = groups.firstOrNull { it.groupId == groupId }

    fun selectArgs(groupId: String, memberId: String, requestId: String = newId()): JSONObject? {
        if (unknown) return null
        val g = group(groupId) ?: return null
        return obj(
            "groupId" to groupId,
            "memberId" to memberId,
            "requestId" to requestId,
            "session" to session,
            "expectedRevision" to revision,
            "expectedGroupGeneration" to g.generation,
        )
    }

    fun checkArgs(groupId: String): JSONObject? {
        if (unknown) return null
        val g = group(groupId) ?: return null
        return obj(
            "groupId" to groupId,
            "session" to session,
            "expectedRevision" to revision,
            "expectedGroupGeneration" to g.generation,
        )
    }

    companion object {
        private val validStates = setOf("inactive", "checking", "probing", "ready", "degraded", "blocked")
        private val validMemberStates = setOf("available", "active", "probing", "unavailable", "blocked")

        fun unknown(stale: Boolean = false, errorCode: String? = null) = PolicyLiveSnapshot(
            session = "",
            revision = 0L,
            policySequence = 0L,
            groups = emptyList(),
            stale = stale,
            unknown = true,
            errorCode = errorCode,
        )

        /**
         * Parses [raw] into a [PolicyLiveSnapshot].
         * Returns `null` when disconnected (no live session); returns explicit [unknown] if connected
         * to a policy session with missing/unreadable/corrupt/unsupported data.
         */
        fun parse(
            raw: JSONObject?,
            connected: Boolean,
            expectPolicySession: Boolean,
            catalogRevision: Long = 0L,
            runningCatalogRevision: Long = 0L,
            installedPolicyRevision: Long = 0L,
            usingPreviousConfig: Boolean = false,
            expectedSession: String? = null,
            snapshotError: String? = null,
        ): PolicyLiveSnapshot? {
            if (!connected) return null
            val revisionDiverged = usingPreviousConfig || (runningCatalogRevision > 0L && catalogRevision > 0L && runningCatalogRevision != catalogRevision)
            if (snapshotError != null) return unknown(stale = revisionDiverged, errorCode = snapshotError)
            if (raw == null) return if (expectPolicySession) unknown(stale = revisionDiverged) else null
            if (raw.has("version")) {
                val ver = RoutingExplain.strictLong(raw.opt("version"))
                if (ver != PolicyRouting.ROUTING_POLICY_VERSION.toLong()) {
                    return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
                }
            }
            val session = (raw.opt("session") as? String)?.takeIf { it.isNotEmpty() && it.none(Char::isISOControl) }
                ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
            val groupsArray = raw.optJSONArray("groups")
                ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
            val rev = RoutingExplain.strictNonNegativeLong(raw, "revision")
                ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
            val seq = RoutingExplain.strictNonNegativeLong(raw, "policySequence")
                ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
            val parsedGroups = ArrayList<PolicyLiveGroupStatus>(groupsArray.length())
            val seenGroupSlots = HashSet<Int>()
            val seenGroupIds = HashSet<String>()
            for (i in 0 until groupsArray.length()) {
                val g = groupsArray.optJSONObject(i) ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                val gSlot = RoutingExplain.strictNonNegativeInt(g, "slot")
                    ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                if (gSlot >= groupsArray.length() || !seenGroupSlots.add(gSlot)) {
                    return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                }
                val groupId = if (g.has("groupId") && !g.isNull("groupId")) {
                    (g.opt("groupId") as? String)?.takeIf(String::isNotEmpty)
                        ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                } else null
                if (groupId != null && !seenGroupIds.add(groupId)) {
                    return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                }
                val generation = RoutingExplain.strictNonNegativeLong(g, "generation")
                    ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                val strategy = (g.opt("strategy") as? String).orEmpty()
                val state = (g.opt("state") as? String).orEmpty()
                if (strategy !in PolicyRouting.VALID_STRATEGIES || state !in validStates) {
                    return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
                }
                val mArr = g.optJSONArray("members") ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                val parsedMembers = ArrayList<PolicyLiveMemberStatus>(mArr.length())
                val memberBySlot = HashMap<Int, PolicyLiveMemberStatus>(mArr.length())
                val seenMemberIds = HashSet<String>()
                var activeMemberCount = 0
                var activeStateMember: PolicyLiveMemberStatus? = null
                for (j in 0 until mArr.length()) {
                    val m = mArr.optJSONObject(j) ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                    val mSlot = RoutingExplain.strictNonNegativeInt(m, "slot")
                        ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                    if (mSlot >= mArr.length() || memberBySlot.containsKey(mSlot)) {
                        return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                    }
                    val mId = if (m.has("memberId") && !m.isNull("memberId")) {
                        (m.opt("memberId") as? String)?.takeIf(String::isNotEmpty)
                            ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                    } else null
                    if (mId != null && !seenMemberIds.add(mId)) {
                        return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                    }
                    val mState = (m.opt("state") as? String).orEmpty()
                    if (mState !in validMemberStates) {
                        return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_RUNTIME_UNSUPPORTED)
                    }
                    val latencyMs = if (m.has("latencyMs") && !m.isNull("latencyMs")) {
                        RoutingExplain.strictNonNegativeLong(m, "latencyMs")
                            ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                    } else null
                    val sampleAgeMs = if (m.has("sampleAgeMs") && !m.isNull("sampleAgeMs")) {
                        RoutingExplain.strictNonNegativeLong(m, "sampleAgeMs")
                            ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                    } else null
                    val srv = m.optJSONObject("server")?.let { s ->
                        val sid = s.string("subscriptionId"); val nid = s.string("nodeId")
                        if (sid.isNotEmpty() && nid.isNotEmpty()) sid to nid else null
                    }
                    val parsedMember = PolicyLiveMemberStatus(
                        slot = mSlot,
                        memberId = mId,
                        server = srv,
                        state = mState,
                        reason = m.string("reason").takeIf(String::isNotEmpty),
                        latencyMs = latencyMs,
                        sampleAgeMs = sampleAgeMs,
                    )
                    memberBySlot[mSlot] = parsedMember
                    parsedMembers += parsedMember
                    if (mState == "active") {
                        activeMemberCount++
                        activeStateMember = parsedMember
                    }
                }
                if (activeMemberCount > 1) return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                val activeSlot = if (g.has("active") && !g.isNull("active")) {
                    val slot = RoutingExplain.strictNonNegativeInt(g, "active")
                        ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                    if (!memberBySlot.containsKey(slot)) {
                        return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                    }
                    slot
                } else null
                val activeMemberId = if (g.has("activeMemberId") && !g.isNull("activeMemberId")) {
                    (g.opt("activeMemberId") as? String)?.takeIf(String::isNotEmpty)
                        ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                } else null
                if (state in setOf("ready", "degraded")) {
                    val chosen = when {
                        activeSlot != null -> memberBySlot[activeSlot]
                        activeMemberId != null -> parsedMembers.firstOrNull { it.memberId == activeMemberId }
                        else -> null
                    } ?: return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                    if (chosen.state != "active") {
                        return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                    }
                    if (activeMemberId != null && chosen.memberId != null && chosen.memberId != activeMemberId) {
                        return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                    }
                    if (activeStateMember != null && activeStateMember.slot != chosen.slot) {
                        return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                    }
                } else {
                    if (activeSlot != null || activeMemberId != null || activeMemberCount > 0) {
                        return unknown(stale = revisionDiverged, errorCode = PolicyRouting.ERR_POLICY_INVALID)
                    }
                }
                parsedGroups += PolicyLiveGroupStatus(
                    slot = gSlot,
                    groupId = groupId,
                    generation = generation,
                    strategy = strategy,
                    state = state,
                    activeSlot = activeSlot,
                    activeMemberId = activeMemberId ?: activeSlot?.let { memberBySlot[it]?.memberId },
                    reason = g.string("reason").takeIf(String::isNotEmpty),
                    members = parsedMembers,
                )
            }
            val expectedRev = when {
                installedPolicyRevision > 0L -> installedPolicyRevision
                runningCatalogRevision > 0L -> runningCatalogRevision
                catalogRevision > 0L -> catalogRevision
                else -> 0L
            }
            val sessionChanged = !expectedSession.isNullOrEmpty() && session != expectedSession
            val stale = revisionDiverged || sessionChanged || (expectedRev > 0L && rev != expectedRev)
            return PolicyLiveSnapshot(session, rev, seq, parsedGroups, stale = stale, unknown = false)
        }
    }
}

/** Private, in-memory label snapshot captured at one policy revision so live and historical exits never misidentify pending edits. */
data class PolicyRevisionLabels(
    val revision: Long,
    val groups: Map<String, String>,
    val servers: Map<Pair<String, String>, String>,
    val members: Map<Pair<String, String>, String>,
    val memberServers: Map<Pair<String, String>, Pair<String, String>> = emptyMap(),
) {
    companion object {
        fun capture(catalog: Catalog, revision: Long = catalog.revision): PolicyRevisionLabels {
            val servers = PolicyPickerHelper.serverCandidates(catalog, includeHidden = true).associate { it.ref to it.displayLabel }
            val groups = LinkedHashMap<String, String>()
            val members = LinkedHashMap<Pair<String, String>, String>()
            val memberServers = LinkedHashMap<Pair<String, String>, Pair<String, String>>()
            catalog.policyGroups.forEach { g ->
                val gid = g.string("id"); val gname = g.string("name")
                if (gid.isNotEmpty() && gname.isNotEmpty()) groups[gid] = gname
                g.objects("members").forEach { m ->
                    val mid = m.string("id")
                    val s = m.optJSONObject("server") ?: return@forEach
                    val ref = s.string("subscriptionId") to s.string("nodeId")
                    if (gid.isNotEmpty() && mid.isNotEmpty() && ref.first.isNotEmpty() && ref.second.isNotEmpty()) {
                        memberServers[gid to mid] = ref
                        servers[ref]?.let { members[gid to mid] = it }
                    }
                }
            }
            return PolicyRevisionLabels(revision, groups, servers, members, memberServers)
        }
    }
}

/** Resolved display view for a live group's running active exit, strictly honoring installed revision labels. */
data class PolicyLiveExitDisplay(
    val state: String,
    val serverLabel: String?,
    val unknown: Boolean,
)

/**
 * Resolves live policy group display labels against the captured installed-revision label snapshot first,
 * refusing to substitute a replacement server from a newer pending catalog when the installed revision differs.
 */
object PolicyLiveDisplayResolver {
    fun resolveActiveExit(
        catalog: Catalog,
        group: JSONObject,
        liveSnapshot: PolicyLiveSnapshot?,
        connected: Boolean,
        usingPreviousConfig: Boolean,
        revisionLabels: Map<Long, PolicyRevisionLabels>,
        catalogServerLabels: Map<Pair<String, String>, String>,
    ): PolicyLiveExitDisplay {
        val gid = group.string("id")
        val strategy = group.string("strategy", "select")
        val members = group.objects("members")
        if (!connected) {
            val selMid = group.string("selectedMemberId").takeIf { strategy == "select" && it.isNotEmpty() }
            val label = selMid?.let { mid ->
                members.firstOrNull { it.string("id") == mid }?.optJSONObject("server")?.let { s ->
                    catalogServerLabels[s.string("subscriptionId") to s.string("nodeId")]
                }
            }
            return PolicyLiveExitDisplay("inactive", label, unknown = false)
        }
        if (liveSnapshot == null || liveSnapshot.unknown) {
            return PolicyLiveExitDisplay("unknown", null, unknown = true)
        }
        val live = liveSnapshot.group(gid) ?: return PolicyLiveExitDisplay("unknown", null, unknown = true)
        if (live.state == "blocked") return PolicyLiveExitDisplay("blocked", null, unknown = false)
        if (live.state !in setOf("ready", "degraded")) return PolicyLiveExitDisplay(live.state, null, unknown = false)

        val activeMid = live.activeMemberId
        val activeLiveMember = live.members.firstOrNull { (activeMid != null && it.memberId == activeMid) || it.slot == live.activeSlot }
        val installedLabels = revisionLabels[liveSnapshot.revision]
        // 1. Always prefer labels captured for the exact installed policy revision.
        val fromInstalled = activeLiveMember?.server?.let { installedLabels?.servers?.get(it) }
            ?: activeMid?.let { installedLabels?.members?.get(gid to it) }
        if (fromInstalled != null) {
            return PolicyLiveExitDisplay(live.state, fromInstalled, unknown = false)
        }
        // 2. Only fall back to current catalog when not diverged AND (same revision or exact server ref matches).
        val revisionDiverged = liveSnapshot.stale || usingPreviousConfig || (catalog.revision > 0L && liveSnapshot.revision != catalog.revision)
        val catMemberRef = activeMid?.let { mid ->
            members.firstOrNull { it.string("id") == mid }?.optJSONObject("server")?.let { s ->
                val sid = s.string("subscriptionId"); val nid = s.string("nodeId")
                if (sid.isNotEmpty() && nid.isNotEmpty()) sid to nid else null
            }
        }
        val liveServer = activeLiveMember?.server
        if (!revisionDiverged && (liveServer == null || liveServer == catMemberRef)) {
            val label = (liveServer ?: catMemberRef)?.let(catalogServerLabels::get)
            if (label != null) return PolicyLiveExitDisplay(live.state, label, unknown = false)
        }
        // Installed revision diverged from pending catalog and installed labels are unavailable: fail closed to unknown.
        return PolicyLiveExitDisplay("unknown", null, unknown = true)
    }

    fun resolveMemberLabel(
        groupId: String,
        memberId: String,
        catalogServerRef: Pair<String, String>?,
        liveMember: PolicyLiveMemberStatus?,
        liveSnapshot: PolicyLiveSnapshot?,
        connected: Boolean,
        usingPreviousConfig: Boolean,
        catalogRevision: Long,
        revisionLabels: Map<Long, PolicyRevisionLabels>,
        catalogServerLabels: Map<Pair<String, String>, String>,
    ): String? {
        if (connected && liveSnapshot != null && !liveSnapshot.unknown) {
            val installedLabels = revisionLabels[liveSnapshot.revision]
            installedLabels?.let { labels ->
                liveMember?.server?.let { labels.servers[it] }?.let { return it }
                labels.members[groupId to memberId]?.let { return it }
            }
            val revisionDiverged = liveSnapshot.stale || usingPreviousConfig || (catalogRevision > 0L && liveSnapshot.revision != catalogRevision)
            val liveServer = liveMember?.server
            if (revisionDiverged || (liveServer != null && liveServer != catalogServerRef)) {
                return null
            }
        }
        return catalogServerRef?.let(catalogServerLabels::get)
    }
}

/**
 * Concurrency guard for live policy group selection and manual probe checks.
 * Ensures previewing a non-active profile or viewing a stale/unknown snapshot can NEVER issue
 * an unguarded live switch against the running VPN session.
 */
object PolicyLiveSelectionGuard {
    fun canSelect(
        vpnConnected: Boolean,
        viewingPreview: Boolean,
        liveSnapshot: PolicyLiveSnapshot?,
        groupId: String,
        usingPreviousConfig: Boolean = false,
    ): Boolean {
        if (!vpnConnected) return true
        if (viewingPreview || usingPreviousConfig) return false
        if (liveSnapshot == null || liveSnapshot.unknown || liveSnapshot.stale) return false
        return liveSnapshot.group(groupId) != null
    }

    fun buildSelectCommandArgs(
        vpnConnected: Boolean,
        viewingPreview: Boolean,
        liveSnapshot: PolicyLiveSnapshot?,
        groupId: String,
        memberId: String,
        usingPreviousConfig: Boolean = false,
        requestId: String = newId(),
    ): JSONObject? {
        if (!vpnConnected) return obj("groupId" to groupId, "memberId" to memberId)
        if (!canSelect(true, viewingPreview, liveSnapshot, groupId, usingPreviousConfig)) return null
        return liveSnapshot?.selectArgs(groupId, memberId, requestId)
    }

    fun canCheck(
        vpnConnected: Boolean,
        viewingPreview: Boolean,
        liveSnapshot: PolicyLiveSnapshot?,
        groupId: String,
        usingPreviousConfig: Boolean = false,
    ): Boolean = vpnConnected && canSelect(true, viewingPreview, liveSnapshot, groupId, usingPreviousConfig)

    fun buildCheckCommandArgs(
        vpnConnected: Boolean,
        viewingPreview: Boolean,
        liveSnapshot: PolicyLiveSnapshot?,
        groupId: String,
        usingPreviousConfig: Boolean = false,
    ): JSONObject? {
        if (!canCheck(vpnConnected, viewingPreview, liveSnapshot, groupId, usingPreviousConfig)) return null
        return liveSnapshot?.checkArgs(groupId)
    }
}

/** Resolved private historical exit ownership for one dispatched connection entry (never reconstructed from today's active choice). */
data class HistoricalExitView(
    val groupName: String?,
    val serverLabel: String?,
    val policyRevision: Long?,
    val unavailable: Boolean,
)

object ConnectionHistoryResolver {
    /**
     * Resolves a connection's historical exit strictly from its dispatch-time `policyRevision`,
     * `policyGroupId`/`policyGroupSlot`, `policyMemberId`/`policyMemberSlot`, and `policyServer`.
     * Preserves already-resolved labels in [previous] and NEVER reads a group's current active choice.
     */
    fun resolve(
        entry: JSONObject,
        revisionLabels: Map<Long, PolicyRevisionLabels>,
        catalog: Catalog,
        previous: HistoricalExitView? = null,
    ): HistoricalExitView? {
        if (previous != null && (!previous.unavailable || previous.groupName != null || previous.serverLabel != null)) {
            return previous
        }
        val preGroup = entry.string("policyGroupLabel").takeIf(String::isNotEmpty)
        val preServer = entry.string("policyServerLabel").takeIf(String::isNotEmpty)
        val preUnavail = entry.optBoolean("policyExitUnavailable", false)
        val hasPolicy = entry.has("policyRevision") && entry.optLong("policyRevision", 0L) > 0L ||
            entry.has("policyGroupSlot") || entry.has("policyGroupId") ||
            entry.has("policyMemberSlot") || entry.has("policyMemberId") || entry.has("policyServer") ||
            preGroup != null || preServer != null || preUnavail
        if (!hasPolicy) return null

        val rev = entry.optLong("policyRevision", -1L).takeIf { it > 0L }
        val groupId = entry.string("policyGroupId").takeIf(String::isNotEmpty)
        val memberId = entry.string("policyMemberId").takeIf(String::isNotEmpty)
        val serverRef = entry.optJSONObject("policyServer")?.let { s ->
            val sid = s.string("subscriptionId"); val nid = s.string("nodeId")
            if (sid.isNotEmpty() && nid.isNotEmpty()) sid to nid else null
        }
        val revLabels = rev?.let(revisionLabels::get)
        val catalogMatchesRev = rev == null || (catalog.revision > 0L && catalog.revision == rev)
        val groupName = preGroup
            ?: groupId?.let { gid ->
                revLabels?.groups?.get(gid)
                    ?: if (catalogMatchesRev) catalog.policyGroups.firstOrNull { it.string("id") == gid }?.string("name")?.takeIf(String::isNotEmpty) else null
            }
        val serverLabel = preServer
            ?: serverRef?.let { revLabels?.servers?.get(it) }
            ?: (if (groupId != null && memberId != null) revLabels?.members?.get(groupId to memberId) else null)
            ?: if (catalogMatchesRev) serverRef?.let { PolicyPickerHelper.serverLabel(catalog, it.first, it.second) } else null
        val unavailable = preUnavail || (serverLabel == null)
        return HistoricalExitView(groupName = groupName, serverLabel = serverLabel, policyRevision = rev, unavailable = unavailable)
    }

    /** Attaches private historical exit labels onto a `readConnections` result in-place (never exported). */
    fun annotateConnections(
        result: JSONObject,
        revisionLabels: Map<Long, PolicyRevisionLabels>,
        catalog: Catalog,
    ): JSONObject {
        val items = result.optJSONArray("connections") ?: return result
        for (i in 0 until items.length()) {
            val conn = items.optJSONObject(i) ?: continue
            val resolved = resolve(conn, revisionLabels, catalog) ?: continue
            resolved.groupName?.let { conn.put("policyGroupLabel", it) }
            resolved.serverLabel?.let { conn.put("policyServerLabel", it) }
            if (resolved.unavailable) conn.put("policyExitUnavailable", true)
        }
        return result
    }

    /** Merges paged `readConnections` updates into a bounded 500-entry history while keeping historical exit labels immutable per `(epoch, key)`. */
    fun mergePage(
        currentEpoch: Long,
        currentEntries: Map<Long, JSONObject>,
        currentExits: Map<Long, HistoricalExitView>,
        result: JSONObject,
        revisionLabels: Map<Long, PolicyRevisionLabels>,
        catalog: Catalog,
    ): Triple<Long, Map<Long, JSONObject>, Map<Long, HistoricalExitView>> {
        val nextEpoch = result.optLong("epoch")
        val keptEntries = if (nextEpoch == currentEpoch) currentEntries else emptyMap()
        val keptExits = if (nextEpoch == currentEpoch) currentExits else emptyMap()
        val nextEntries = LinkedHashMap(keptEntries)
        val nextExits = LinkedHashMap(keptExits)
        result.objects("connections").forEach { conn ->
            val key = conn.optLong("key")
            nextEntries[key] = conn
            resolve(conn, revisionLabels, catalog, previous = nextExits[key])?.let { nextExits[key] = it }
        }
        val trimmedEntries = if (nextEntries.size > 500) {
            nextEntries.toSortedMap().entries.drop(nextEntries.size - 500).associate { it.key to it.value }
        } else nextEntries
        val trimmedExits = nextExits.filterKeys { it in trimmedEntries }
        return Triple(nextEpoch, trimmedEntries, trimmedExits)
    }
}

/**
 * Strictly allowlisted policy summary for diagnostics exports (Plan §2.5).
 * Carries ONLY counters, strategy counts, state counts, and bounded ASCII reason codes.
 * NEVER includes server/group labels, node/group/subscription/profile IDs, endpoints, domains, IPs, URLs, credentials, or historical labels.
 */
object PolicyDiagnosticsSummary {
    private val allowedReasonCodes = setOf(
        "missing", "identityChanged", "unsupportedChain", "excluded", "unresolved",
        "not_prepared", "unprepared", "no_members", "no_selected_member", "blocked",
        "unavailable", "stalled", "probe_failed", "probe_timeout", "probe_stalled",
        "probe_cancelled", "probe_busy", "probe_rate_limited", "probe_budget_exhausted",
        "probe_queue_timeout", "probe_network_changed", "checking", "probing",
        "using_previous_config", "unknown", "connection_failed", "socket_protection_denied",
        PolicyRouting.ERR_POLICY_INVALID, PolicyRouting.ERR_REFERENCE_MISSING,
        PolicyRouting.ERR_IDENTITY_CHANGED, PolicyRouting.ERR_TARGET_CHAINED,
        PolicyRouting.ERR_TARGET_AMBIGUOUS, PolicyRouting.ERR_GROUP_CYCLE,
        PolicyRouting.ERR_GROUP_EMPTY, PolicyRouting.ERR_GROUP_IN_USE,
        PolicyRouting.ERR_MEMBER_UNAVAILABLE, PolicyRouting.ERR_STRATEGY_UNSUPPORTED,
        PolicyRouting.ERR_BUDGET_EXCEEDED, PolicyRouting.ERR_ASSETS_MISSING,
        PolicyRouting.ERR_DNS_CONFLICT, PolicyRouting.ERR_RUNTIME_UNSUPPORTED,
        PolicyRouting.ERR_REVISION_CONFLICT, PolicyRouting.ERR_SESSION_CHANGED,
    )

    fun build(
        catalog: Catalog,
        liveSnapshot: PolicyLiveSnapshot?,
        usingPreviousConfig: Boolean,
        runningCatalogRevision: Long,
        pendingCatalogRevision: Long,
    ): JSONObject {
        val policyProfiles = catalog.routes.filter { PolicyRouting.isPolicyActive(it) }
        val customOrManagedRules = policyProfiles.sumOf { route ->
            route.optJSONObject("policy")?.objects("rules")?.count { it.string("kind") in setOf("custom", "managed") } ?: 0
        }
        val strategies = LinkedHashMap<String, Int>()
        catalog.policyGroups.forEach { g ->
            val s = g.string("strategy")
            if (s in PolicyRouting.VALID_STRATEGIES) strategies[s] = (strategies[s] ?: 0) + 1
        }
        val groupStates = LinkedHashMap<String, Int>()
        val reasons = LinkedHashSet<String>()
        liveSnapshot?.groups?.forEach { g ->
            groupStates[g.state] = (groupStates[g.state] ?: 0) + 1
            g.reason?.takeIf { it in allowedReasonCodes }?.let(reasons::add)
            g.members.forEach { m -> m.reason?.takeIf { it in allowedReasonCodes }?.let(reasons::add) }
        }
        liveSnapshot?.errorCode?.takeIf { it in allowedReasonCodes }?.let(reasons::add)
        val health = PolicyRouting.summarizePolicyHealth(catalog)
        val liveState = when {
            liveSnapshot == null -> "inactive"
            liveSnapshot.unknown -> "unknown"
            liveSnapshot.stale -> "stale"
            else -> "connected"
        }
        val stratObj = JSONObject().apply { strategies.forEach { (k, v) -> put(k, v) } }
        val stateObj = JSONObject().apply { groupStates.forEach { (k, v) -> put(k, v) } }
        return obj(
            "policyProfileCount" to policyProfiles.size,
            "policyGroupCount" to catalog.policyGroups.size,
            "policyRuleCount" to customOrManagedRules,
            "usingPreviousConfig" to (usingPreviousConfig || liveSnapshot?.stale == true),
            "revisionDiverged" to (runningCatalogRevision > 0L && pendingCatalogRevision > 0L && runningCatalogRevision != pendingCatalogRevision),
            "repairIssueCount" to health.affectedCount,
            "liveState" to liveState,
            "groupStrategies" to stratObj,
            "groupStates" to stateObj,
            "reasonCodes" to JSONArray(reasons.take(32)),
        )
    }
}

/** Verifies exported/shared/diagnostic text leaks zero private target metadata from [catalog] or historical labels. */
object PolicyRedactionGuard {
    fun forbiddenSentinels(catalog: Catalog, extraSecrets: Collection<String> = emptyList()): List<String> {
        val out = LinkedHashSet<String>()
        catalog.sources.forEach { s ->
            s.string("id").takeIf { it.length >= 6 }?.let(out::add)
            if (PolicyRouting.sourceSharingStatus(s) != "eligible") {
                s.string("url").takeIf(String::isNotEmpty)?.let(out::add)
            }
            (s.objects("nodes") + s.objects("hiddenNodes")).forEach { n ->
                n.string("id").takeIf { it.length >= 6 }?.let(out::add)
                n.string("name").takeIf { it.length >= 4 }?.let(out::add)
                Catalog.endpoint(n).takeIf { it.length >= 4 }?.let(out::add)
            }
        }
        catalog.policyGroups.forEach { g ->
            g.string("id").takeIf { it.length >= 4 }?.let(out::add)
            g.string("name").takeIf { it.length >= 4 }?.let(out::add)
            g.objects("members").forEach { m -> m.string("id").takeIf { it.length >= 4 }?.let(out::add) }
        }
        extraSecrets.filter(String::isNotEmpty).forEach(out::add)
        return out.toList()
    }

    fun leakedSentinels(text: String, catalog: Catalog, extraSecrets: Collection<String> = emptyList()): List<String> =
        forbiddenSentinels(catalog, extraSecrets).filter { it in text }
}
