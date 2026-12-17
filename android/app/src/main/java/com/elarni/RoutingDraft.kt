package com.elarni

import org.json.JSONArray
import org.json.JSONObject

/*
 * The routing editor's draft and what saving it would change, ported from the desktop editor (lib/routing_editor.dart
 * _compose, lib/routing_rules_editor.dart's lanes, routeOrder and describeChanges). The profile is saved as the earlier
 * Android editor saved it: every key it kept and every key a provider added stays, each rule group's lists are written
 * trimmed and once each, and the DNS hosts are checked before they are sent. No Android classes, so JVM tests can call it.
 */

/** The draft: the profile as edited, its DNS host rows (which may be empty or repeat a name until saved), its resolvers
 *  and System DNS names ([DnsLookups], written into the profile on [compose]), and its optional local policy v1 ([policy],
 *  kept null on legacy v1 profiles until the user makes a policy-requiring edit). Each edit returns a new draft. */
class RoutingDraft private constructor(
    private val profile: JSONObject,
    val hosts: List<Pair<String, String>>,
    val dns: DnsLookupsDraft,
    private val policyJson: JSONObject? = null,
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

        /** The draft of [original], or of a new profile, with optional local [policy] v1. Opening a legacy v1 profile
         *  with [policy] null keeps [policy] null until a policy-requiring edit occurs. */
        fun open(original: JSONObject?, policy: JSONObject? = null): RoutingDraft {
            val profile = (original ?: DEFAULTS).copy()
            for (prefix in listOf("Remote", "Domestic")) for (alias in listOf("${prefix}DNSIp", "${prefix}Dns")) {
                val legacy = profile.string(alias); profile.remove(alias)
                if (profile.string("${prefix}DNSIP").isEmpty() && legacy.isNotEmpty()) profile.put("${prefix}DNSIP", legacy)
            }
            return RoutingDraft(profile, hostRows(profile, sorted = true), stashed(DnsLookups.read(profile), null), policy?.copy())
        }
        /** [composed] (a profile as [compose] writes it, such as an undo gives) in the editor; the sites [previous]'s
         *  resolvers kept while they answered every name stay kept. */
        fun load(composed: JSONObject, previous: RoutingDraft? = null, policy: JSONObject? = null) =
            RoutingDraft(composed.copy().apply {
                // Undo changes editable rows, never which keys came from the imported profile.
                if (previous != null) put("DnsHosts", previous.profile.mapObject("DnsHosts"))
            }, hostRows(composed, sorted = false), stashed(DnsLookups.read(composed), previous?.dns), policy?.copy())
        /** Only carry unsaved sites to the same resolver, even when Undo changes row order. */
        private fun stashed(dns: DnsLookupsDraft, previous: DnsLookupsDraft?) =
            dns.copy(rows = dns.rows.mapIndexed { index, row ->
                fun matches(old: DnsRow) = old.type == row.type && old.ip == row.ip && old.url == row.url
                val old = previous?.rows?.getOrNull(index)?.takeIf { matches(it) && it.domains == row.domains }
                    ?: previous?.rows?.singleOrNull(::matches)
                row.copy(stash = row.domains ?: old?.stash.orEmpty(), pending = old?.pending.orEmpty())
            })
        fun decode(text: String): RoutingDraft {
            val value = JSONObject(text)
            val hosts = value.optJSONArray("hosts")?.let { rows -> (0 until rows.length()).map { rows.getJSONArray(it).let { row -> row.optString(0) to row.optString(1) } } } ?: emptyList()
            val profile = value.getJSONObject("profile")
            val dns = value.optJSONObject("dns")?.let { saved ->
                DnsLookupsDraft(saved.objects("rows").map { row ->
                    DnsRow(row.opt("type") as? String, row.string("url"), row.string("ip"), row.optJSONArray("domains")?.let { row.strings("domains") }, row.strings("lists"), row.strings("stash"), row.string("pending"))
                }, saved.optJSONArray("system")?.let { saved.strings("system") }, saved.optBoolean("domesticDomainsAbsent"))
            } ?: stashed(DnsLookups.read(profile), null)
            val policy = value.optJSONObject("policy")?.copy()
            return RoutingDraft(profile, hosts, dns, policy)
        }
        private fun hostRows(profile: JSONObject, sorted: Boolean): List<Pair<String, String>> = profile.mapObject("DnsHosts").let { map ->
            map.keys().asSequence().toList().let { if (sorted) it.sorted() else it }.map { it to map.optString(it) }
        }
        /** The key of [action]'s site ([network] false) or network rules. */
        fun key(action: PathAction, network: Boolean) = action.name + if (network) "Ip" else "Sites"
        /** [lines] trimmed, without empty ones. */
        fun lines(text: String) = text.lines().map(String::trim).filter(String::isNotEmpty)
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
            JSONObject().put("type", row.type).put("url", row.url).put("ip", row.ip).put("domains", row.domains?.let { JSONArray(it) })
                .put("lists", JSONArray(row.lists)).put("stash", JSONArray(row.stash)).put("pending", row.pending)
        }))
        put("system", dns.system?.let { JSONArray(it) }); put("domesticDomainsAbsent", dns.domesticDomainsAbsent)
    }).apply {
        if (policyJson != null) put("policy", policyJson)
    }.toString()
    private fun edit(change: JSONObject.() -> Unit) = RoutingDraft(profile.copy().apply(change), hosts, dns, policyJson)
    private fun dns(next: DnsLookupsDraft) = RoutingDraft(profile, hosts, next, policyJson)
    private fun withPolicy(nextPolicy: JSONObject, change: JSONObject.() -> Unit = {}): RoutingDraft {
        val nextProfile = profile.copy().apply(change)
        PolicyRouting.syncProfileWithPolicy(nextProfile, nextPolicy)
        return RoutingDraft(nextProfile, hosts, dns, nextPolicy)
    }
    private fun materializedPolicy(): JSONObject = policyJson?.copy() ?: PolicyRouting.materializeRoutingPolicy(profile)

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
    fun addRussianSites() = edit { put("DirectSites", JSONArray(lines(withSites(strings("DirectSites").joinToString("\n"), RUSSIAN_SITES)))) }

    val proxyFallback get() = flag("GlobalProxy")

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

    fun hosts(rows: List<Pair<String, String>>) = RoutingDraft(profile, rows, dns, policyJson)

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
        policyJson?.let { PolicyRouting.syncProfileWithPolicy(value, it) }
        return value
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
 * A change Save makes, as the desktop's ChangeLine: [sign] '+' added, '−' removed, '→' moved, '~' changed. [subject] is the
 * rule ([rule] true), a downloaded list's host, or for [ChangeKind.Setting] the setting's name ([RoutingChanges.settingLabel]).
 * [from] and [to] are groups ("block", "direct", "proxy") or "dns" for a list that gives direct DNS its sites. [revert] gives
 * the profile with this change alone undone.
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
    val revert: () -> JSONObject,
    val revertPolicy: (() -> Pair<JSONObject, JSONObject?>)? = null,
) {
    /** Undoes this change against [current], restoring both profile and optional local policy. */
    fun revertDraft(current: RoutingDraft): RoutingDraft = if (revertPolicy != null) {
        val (p, pol) = revertPolicy.invoke()
        RoutingDraft.load(p, current, pol)
    } else {
        RoutingDraft.load(revert(), current, current.policy)
    }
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
    fun proxyFallback(profile: JSONObject): Boolean? = when (val value = profile.opt("GlobalProxy")) { null, JSONObject.NULL, true, "true" -> true; false, "false" -> false; else -> null }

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
            val previous = DnsLookups.read(before).rows
            val index = previous.indexOfFirst { id in it.lists }
            val original = previous.getOrNull(index) ?: return
            val rows = optJSONObject("DnsLookups")?.optJSONArray("Resolvers") ?: return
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
                ids.add(original.lists.indexOf(id).coerceIn(0,ids.size),id)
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

    /** Policy-aware diff between `(before, beforePolicy)` and `(after, afterPolicy)`. For legacy v1 drafts where both
     *  policies are null, delegates directly to [describe]. Otherwise lists custom-rule, managed-target, and rule-order
     *  edits with per-change undo that keeps `RouteOrder` and `ManagedSources` synchronized. */
    fun describe(
        before: JSONObject,
        after: JSONObject,
        beforePolicy: JSONObject?,
        afterPolicy: JSONObject?,
        labelTarget: (PolicyDestination) -> String = { it.kind },
    ): List<RoutingChange> {
        if (beforePolicy == null && afterPolicy == null) return describe(before, after)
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
        val routeOrderChanged = routeOrder(before) != routeOrder(after)

        fun insertAtOriginalPosition(kept: MutableList<JSONObject>, oldIndex: Int, rule: JSONObject) {
            if (oldIndex < 0) {
                kept += rule
                return
            }
            val keyIndex = kept.withIndex().associate { it.value.let(::ruleKey) to it.index }
            val nextPos = beforeRules.drop(oldIndex + 1).firstNotNullOfOrNull { keyIndex[ruleKey(it)] }
            if (nextPos != null) {
                kept.add(nextPos, rule)
                return
            }
            val prevPos = beforeRules.take(oldIndex).asReversed().firstNotNullOfOrNull { keyIndex[ruleKey(it)] }
            if (prevPos != null) {
                kept.add(prevPos + 1, rule)
                return
            }
            kept.add(oldIndex.coerceIn(0, kept.size), rule)
        }

        val base = describe(before, after).mapNotNull { change ->
            // Managed destination changes are represented once with the full policy target below.
            if (change.kind == ChangeKind.Moved && !change.rule && change.subject in changedManagedHosts) return@mapNotNull null
            // When policy ordering changed alongside RouteOrder, represent order once below so undo restores both.
            if (change.kind == ChangeKind.Order && policyOrderChanged) return@mapNotNull null
            RoutingChange(
                sign = change.sign, kind = change.kind, subject = change.subject, rule = change.rule,
                from = change.from, to = change.to, order = change.order, proxy = change.proxy,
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
            base += RoutingChange('~', kind, subject, order = if (kind == ChangeKind.Order) routeOrder(after) else emptyList(), revert = { after.copy() },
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
