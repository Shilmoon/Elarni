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
    private fun rule(value: JSONObject): PathRule {
        val label = value.getJSONObject("label")
        val list = value.optJSONObject("list")
        return PathRule(value.getString("text"), value.getString("field"), PathLabel(label.getString("kind"), label.text("value").orEmpty()),
            list?.getString("kind"), list?.takeUnless { it.isNull("count") }?.getInt("count"), value.optBoolean("inverted"), value.optBoolean("plain"))
    }
    private fun JSONArray?.rules() = this?.objects()?.map(::rule) ?: emptyList()
    private fun host(value: JSONObject) = PathHost(value.getString("name"), value.getString("address"), value.optBoolean("wildcard"))

    /** Reads a routingOverview response. */
    fun overview(response: JSONObject): PathOverview {
        val dns = response.getJSONObject("dns")
        val overlaps = response.optJSONArray("overlaps")?.objects()?.mapNotNull { item ->
            PathAction.of(item.opt("action"))?.let { (it to item.getString("rule")) to PathOverlap(item.optBoolean("never"), item.optInt("taken"), item.optBoolean("sites", true),
                item.optJSONArray("examples")?.objects()?.mapNotNull { example -> PathAction.of(example.opt("action"))?.let { PathOverlapExample(example.getString("item"), it, example.getString("rule")) } } ?: emptyList()) }
        }?.toMap() ?: emptyMap()
        return PathOverview(
            groups = response.getJSONArray("groups").objects().mapNotNull { group ->
                PathAction.of(group.opt("action"))?.let { PathGroup(it, group.optJSONArray("rules").rules()) }
            },
            managed = response.optJSONArray("managed")?.objects()?.mapNotNull { list -> PathAction.of(list.opt("action"))?.let { PathList(it, list.getString("url")) } } ?: emptyList(),
            proxyFallback = response.optBoolean("proxyFallback", true),
            networkNote = response.text("networkNote"),
            dns = PathDns(
                resolvers = dns.optJSONArray("resolvers")?.objects()?.map {
                    PathResolver(it.getString("type"), it.getString("host"), PathAction.of(it.opt("route")), it.string("answers", "all"), it.optJSONArray("sites").rules(),
                        it.optJSONArray("lists")?.strings() ?: emptyList())
                } ?: emptyList(),
                system = dns.optJSONObject("system")?.let { it.optJSONArray("names")?.strings() ?: emptyList() },
                hosts = dns.optJSONArray("hosts")?.objects()?.map(::host) ?: emptyList(),
                fakeDns = dns.optBoolean("fakeDns"),
            ),
            overlaps = overlaps,
        )
    }

    /** Reads a routingCheck response. */
    fun check(response: JSONObject): PathCheck {
        val target = response.optJSONObject("target")
        val hit = response.optJSONObject("hit")
        val dns = response.optJSONObject("dns")
        return PathCheck(target?.text("name"), target?.text("address"), response.optBoolean("outsideVpn"), PathAction.of(response.opt("action")),
            hit?.let { value -> PathAction.of(value.opt("action"))?.let { it to value.getString("rule") } },
            response.optJSONArray("unchecked")?.strings() ?: emptyList(), response.text("note"),
            response.optJSONArray("alsoMatch")?.objects()?.mapNotNull { value -> PathAction.of(value.opt("action"))?.let { it to value.getString("rule") } } ?: emptyList(),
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
        val value = try { overview(read(request)) } catch (_: AppFailure) { null }
        synchronized(overviews) { overviews[key] = value }
        return value
    }
    /** The overview already read for [request], if any: the first frame shows it without waiting. */
    fun cached(request: JSONObject): Result<PathOverview?>? = synchronized(overviews) {
        val key = request.toString()
        if (overviews.containsKey(key)) Result.success(overviews[key]) else null
    }
    /** routingCheck of [request]; null when the library refuses it. */
    fun check(request: JSONObject, read: (JSONObject) -> JSONObject): PathCheck? = try { check(read(request)) } catch (_: AppFailure) { null }
}

/** A lane of the Apps step: the listed [apps] the list sends to [target]; [others] on the lane of the apps outside the list. */
data class PathAppLane(val target: String, val apps: List<String>, val others: Boolean)

/** The per-app settings as the check reads them. */
data class PathApps(val tun: Boolean, val mode: String, val processes: List<String>, val targets: Map<String, String>) {
    /** Whether per-app routing has a list of apps, in use or not. */
    val listed get() = (mode == "bypass" || mode == "proxyOnly") && processes.isNotEmpty()
    /** Where the list sends [app]'s connections: "direct", "block", "routing", "node:<id>" or "proxy:<url>". */
    fun target(app: String) = targets[app]?.takeIf(String::isNotEmpty) ?: if (mode == "bypass") "direct" else "routing"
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
        fun of(settings: JSONObject) = PathApps(settings.optBoolean("xrayTunEnabled", true), settings.string("perAppMode", "off"),
            settings.strings("perAppProcesses"), settings.optJSONObject("perAppTargets")?.let { map -> map.keys().asSequence().associateWith { map.optString(it) } } ?: emptyMap())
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
