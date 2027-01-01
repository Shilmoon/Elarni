package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

/**
 * Typed catalog v2 policy-routing contracts, F7 capability gating, Rust FFI / libXray bridges,
 * safe portable export, safe encrypted backup v2, and journaled catalog transactions
 * (PER_RULE_ROUTING_PLAN §§3.1, 3.3, 3.4, 3.5, 3.7, 4.6 PR 32).
 */
object PolicyRouting {
    const val CATALOG_VERSION_V1 = 1
    const val CATALOG_VERSION_V2 = 2
    const val ROUTING_POLICY_VERSION = 1
    const val BACKUP_VERSION_V1 = 1
    const val BACKUP_VERSION_V2 = 2
    const val DEVICE_CLASS = "android"

    // Catalog storage limits (Plan §3.1) & Android active admission caps (Plan §2.2)
    const val MAX_POLICY_GROUPS = 128
    const val MAX_POLICY_GROUP_MEMBERS = 64
    const val MAX_POLICY_GROUP_NAME_BYTES = 128
    const val MAX_POLICY_RULES = 128
    const val MAX_FINAL_CONFIG_BYTES = 8 * 1024 * 1024
    const val MAX_TOTAL_OUTBOUNDS = 1024

    /** Build-time release checkpoint for per-rule policy routing (Plan §5.1). Never overridden at runtime. */
    enum class PolicyReleaseCheckpoint(val wire: String) {
        LEGACY("legacy"),
        FIXED("fixed"),
        GROUPS("groups");

        val fixedTargetsEnabled: Boolean get() = this != LEGACY
        val policyGroupsEnabled: Boolean get() = this == GROUPS
        val groupImportCapability: Int get() = if (this == GROUPS) 1 else 0

        companion object {
            fun fromBuildFlag(raw: String?): PolicyReleaseCheckpoint = when (raw) {
                "fixed" -> FIXED
                "groups" -> GROUPS
                else -> LEGACY
            }
        }
    }

    /** Immutable build-time release checkpoint selected via `ELARNI_POLICY_RELEASE=legacy|fixed|groups`. */
    val RELEASE_CHECKPOINT: PolicyReleaseCheckpoint =
        PolicyReleaseCheckpoint.fromBuildFlag(BuildConfig.POLICY_RELEASE_CHECKPOINT)

    /** Build-time release checkpoint gate for automatic Clash group import (F7, Plan §5.1). */
    val RELEASE_GROUP_IMPORT_CAPABILITY: Int = RELEASE_CHECKPOINT.groupImportCapability

    val VALID_STRATEGIES = setOf("select", "fallback", "url-test")
    val VALID_UNAVAILABLE_REASONS = setOf("missing", "identityChanged", "unsupportedChain", "excluded")
    val VALID_BUILTIN_ACTIONS = setOf("block", "direct", "proxy")
    val VALID_ROUTE_ORDERS = setOf(
        "block-proxy-direct", "block-direct-proxy",
        "proxy-block-direct", "proxy-direct-block",
        "direct-block-proxy", "direct-proxy-block",
    )

    // Stable Plan §3.8 error codes
    const val ERR_POLICY_INVALID = "policy_invalid"
    const val ERR_REFERENCE_MISSING = "policy_reference_missing"
    const val ERR_IDENTITY_CHANGED = "policy_identity_changed"
    const val ERR_TARGET_CHAINED = "policy_target_chained"
    const val ERR_TARGET_AMBIGUOUS = "policy_target_ambiguous"
    const val ERR_GROUP_CYCLE = "policy_group_cycle"
    const val ERR_GROUP_EMPTY = "policy_group_empty"
    const val ERR_GROUP_IN_USE = "policy_group_in_use"
    const val ERR_MEMBER_UNAVAILABLE = "policy_member_unavailable"
    const val ERR_STRATEGY_UNSUPPORTED = "policy_strategy_unsupported"
    /** The core refuses an import over automatic server groups, or an internal field that would admit them, while the release leaves them out (F7). */
    const val ERR_GROUP_IMPORT_DISABLED = "policy_group_import_disabled"
    const val ERR_BUDGET_EXCEEDED = "policy_budget_exceeded"
    const val ERR_ASSETS_MISSING = "policy_assets_missing"
    const val ERR_DNS_CONFLICT = "policy_dns_conflict"
    const val ERR_RUNTIME_UNSUPPORTED = "policy_runtime_unsupported"
    const val ERR_REVISION_CONFLICT = "policy_revision_conflict"
    const val ERR_SESSION_CHANGED = "policy_session_changed"
    const val ERR_EXPORT_NOT_REPRESENTABLE = "routing_export_not_representable"

    enum class TransactionKind { MUTATION, MANUAL_REFRESH, SCHEDULED_REFRESH, RESTORE }

    /** Intersected host/domain/library/release policy capabilities (Plan §§3.6, 3.7). */
    data class PolicyCapabilities(
        val manifest: Int = 0,
        val selection: Int = 0,
        val reload: Int = 0,
        val dns: Int = 0,
        val clashGroupImport: Int = 0,
    ) {
        fun supportsActivation(requireReload: Boolean = false, requireSelection: Boolean = true): Boolean =
            manifest == ROUTING_POLICY_VERSION && (!requireSelection || selection >= 1) && dns >= 1 && (!requireReload || reload >= 1)

    }

    fun isPolicyActive(route: JSONObject?): Boolean = route != null && route.has("policy") && !route.isNull("policy")

    /** Recursively copies JSON values while omitting explicit `null` object properties for strict Rust `some_non_null` contracts. */
    fun stripNullFields(value: Any?): Any? = when (value) {
        null, JSONObject.NULL -> null
        is JSONObject -> JSONObject().apply {
            value.keys().forEach { k ->
                if (!value.isNull(k)) stripNullFields(value.get(k))?.let { put(k, it) }
            }
        }
        is JSONArray -> JSONArray().apply {
            for (i in 0 until value.length()) put(stripNullFields(value.get(i)) ?: JSONObject.NULL)
        }
        else -> value
    }

    /** Whether [error] refuses what this release leaves out: callers commit zero catalog writes. */
    fun isCapabilityRefusal(error: Throwable): Boolean =
        (error as? AppFailure)?.code in setOf(ERR_GROUP_IMPORT_DISABLED, ERR_STRATEGY_UNSUPPORTED, ERR_RUNTIME_UNSUPPORTED)

    /** What [libXrayCaps] offers of what the [checkpoint] releases; another manifest version offers nothing. */
    fun intersectCapabilities(libXrayCaps: JSONObject?, checkpoint: PolicyReleaseCheckpoint): PolicyCapabilities {
        fun lib(key: String): Int = when (val raw = libXrayCaps?.opt(key)) {
            is Int -> raw
            is Long -> if (raw in 0..Int.MAX_VALUE) raw.toInt() else 0
            else -> 0
        }
        fun cap(key: String): Int = lib(key).coerceIn(0, 1)
        if (checkpoint == PolicyReleaseCheckpoint.LEGACY || lib("manifest") != ROUTING_POLICY_VERSION) return PolicyCapabilities()
        val groups = checkpoint.policyGroupsEnabled
        return PolicyCapabilities(
            manifest = ROUTING_POLICY_VERSION,
            selection = if (groups) cap("selection") else 0,
            reload = cap("reload"),
            dns = cap("dns"),
            clashGroupImport = if (groups) cap("clashGroupImport") else 0,
        )
    }

    /** The objects in the array [key] of an untrusted document; whatever else it holds is skipped. */
    private fun JSONObject.rows(key: String): List<JSONObject> =
        optJSONArray(key)?.let { rows -> (0 until rows.length()).mapNotNull { rows.optJSONObject(it) } }.orEmpty()

    /** Whether a profile policy document references any server group target. */
    fun policyDocumentUsesGroups(policy: JSONObject?): Boolean =
        policy?.rows("rules").orEmpty().any { it.optJSONObject("target")?.optString("kind") == "group" }

    /** Whether a backup catalog v2 DTO carries local policy groups, group rules, or automatic provider groups. */
    fun backupCatalogContainsPolicyGroups(catalog: JSONObject): Boolean =
        (catalog.optJSONArray("policyGroups")?.length() ?: 0) > 0 ||
            catalog.rows("routes").any { policyDocumentUsesGroups(it.optJSONObject("policy")) } ||
            catalog.rows("subscriptions").flatMap { it.rows("nodes") + it.rows("hiddenNodes") }.any { node ->
                // An entry that is no object counts as an automatic group.
                node.optJSONObject("config")?.optJSONArray("elarniGroups")
                    ?.let { groups -> (0 until groups.length()).any { groups.optJSONObject(it)?.optString("type") != "select" } } == true
            }

    /** Whether a backup catalog v2 DTO carries any local routing policy (fixed or group). */
    fun backupCatalogContainsFixedPolicy(catalog: JSONObject): Boolean =
        catalog.rows("routes").any { it.optJSONObject("policy") != null }

    /** Enforces build-time [checkpoint] before writing fixed-target or policy-group mutations. */
    fun enforceCheckpointForMutation(
        checkpoint: PolicyReleaseCheckpoint = RELEASE_CHECKPOINT,
        requiresFixedTargets: Boolean = false,
        requiresPolicyGroups: Boolean = false,
    ) {
        if (requiresPolicyGroups && !checkpoint.policyGroupsEnabled) {
            throw AppFailure(ERR_RUNTIME_UNSUPPORTED)
        }
        if (requiresFixedTargets && !checkpoint.fixedTargetsEnabled) {
            throw AppFailure(ERR_RUNTIME_UNSUPPORTED)
        }
    }

    /** Enforces build-time [checkpoint] before live group selection or live group checks. */
    fun enforceCheckpointForGroupSelection(checkpoint: PolicyReleaseCheckpoint = RELEASE_CHECKPOINT) {
        if (!checkpoint.policyGroupsEnabled) throw AppFailure(ERR_RUNTIME_UNSUPPORTED)
    }

    /** Enforces build-time [checkpoint] before activating a v2 backup catalog, leaving prior state untouched on refusal. */
    fun enforceCheckpointForBackupActivation(
        backupCatalog: JSONObject,
        checkpoint: PolicyReleaseCheckpoint = RELEASE_CHECKPOINT,
    ) {
        if (backupCatalogContainsPolicyGroups(backupCatalog) && !checkpoint.policyGroupsEnabled) {
            throw AppFailure(ERR_RUNTIME_UNSUPPORTED)
        }
        if (backupCatalogContainsFixedPolicy(backupCatalog) && !checkpoint.fixedTargetsEnabled) {
            throw AppFailure(ERR_RUNTIME_UNSUPPORTED)
        }
    }

    fun queryCapabilities(
        invoke: (String, JSONObject) -> JSONObject = Native::call,
        checkpoint: PolicyReleaseCheckpoint = RELEASE_CHECKPOINT,
    ): PolicyCapabilities {
        val raw = runCatching { invoke("policyCapabilities", JSONObject()) }.getOrNull()
        return intersectCapabilities(raw, checkpoint)
    }

    /** Negotiates the trusted F7 group-import capability by intersecting build checkpoint, host, domain, and linked libXray capabilities. */
    fun negotiatedGroupImportCapability(
        checkpoint: PolicyReleaseCheckpoint = RELEASE_CHECKPOINT,
        invoke: (String, JSONObject) -> JSONObject = Native::call,
    ): Int {
        if (checkpoint.groupImportCapability <= 0) return 0
        return queryCapabilities(invoke, checkpoint).clashGroupImport
    }

    /**
     * F7-gated `importClientProfiles` wrapper used on ALL Android input paths (paste, feed, edit).
     * Always sends host-computed [policyGroupImportVersion] (defaulting to 0) and ignores any
     * capability fields inside untrusted text/YAML/JSON/headers.
     */
    fun importClientProfiles(
        text: String,
        sourceURL: String? = null,
        headers: JSONObject? = null,
        policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
        invoke: (String, JSONObject) -> JSONObject = Native::call,
    ): JSONObject {
        if (policyGroupImportVersion !in 0..1) {
            throw AppFailure(ERR_RUNTIME_UNSUPPORTED)
        }
        val payload = obj("text" to text, "policyGroupImportVersion" to policyGroupImportVersion)
        if (!sourceURL.isNullOrEmpty()) payload.put("sourceURL", sourceURL)
        // Go reads the body's directives and notices as the provider's only when it gets headers, empty ones too.
        if (headers != null) payload.put("headers", headers)
        return invoke("importClientProfiles", payload)
    }

    private fun escapeSerdeString(text: String): String = buildString(text.length + 2) {
        append('"')
        for (ch in text) when (ch) {
            '"' -> append("\\\"")
            '\\' -> append("\\\\")
            '\b' -> append("\\b")
            '\u000C' -> append("\\f")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> if (ch.code < 0x20) append("\\u%04x".format(ch.code)) else append(ch)
        }
        append('"')
    }

    internal fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 255) }

    fun managedListDigest(domains: JSONArray): String =
        sha256Hex(domains.strings().joinToString(",", "[", "]", transform = ::escapeSerdeString).toByteArray(Charsets.UTF_8))

    /** The first of [domains], then of [ips], that no custom rule may hold; null when all may. */
    fun refusedMatcher(domains: List<String>, ips: List<String>): String? = requirePolicyVersionMarker(Native.domain("policyMatchers",
        obj("policyVersion" to ROUTING_POLICY_VERSION, "domains" to JSONArray(domains), "ips" to JSONArray(ips)))).opt("refused") as? String

    /** What the shared library says about a server as a policy target: its [eligibility] is what a connect would answer,
     *  and the digests recognize it after a refresh. */
    class NodeFacts(val eligibility: String, val identityDigest: String, val stableIdentityDigest: String)

    /** The [NodeFacts] of [nodes], in their order. */
    internal fun nodeFacts(nodes: List<JSONObject>, domain: (String, JSONObject) -> JSONObject): List<NodeFacts> =
        domain("policyNodeFacts", obj(
            "policyVersion" to ROUTING_POLICY_VERSION,
            "nodes" to JSONArray(nodes.map { obj("format" to it.string("format"), "config" to it.getJSONObject("config")) }),
        )).objects("nodes").map { NodeFacts(it.getString("eligibility"), it.getString("identityDigest"), it.getString("stableIdentityDigest")) }

    internal fun catalogNodeIndex(catalog: Catalog): Map<Pair<String, String>, Pair<JSONObject, Boolean>> =
        LinkedHashMap<Pair<String, String>, Pair<JSONObject, Boolean>>().apply {
            catalog.sources.forEach { source ->
                val sid = source.string("id")
                source.objects("nodes").forEach { put(sid to it.string("id"), it to false) }
                source.objects("hiddenNodes").forEach { put(sid to it.string("id"), it to true) }
            }
        }

    /** Unavailable rule targets keyed by `"c:<ruleId>"` / `"m:<sourceId>"` -> `reason`, used to preserve untouched
     *  sibling repair states while validating an individual user repair edit strictly. */
    internal fun unavailableRuleReasons(policy: JSONObject?): Map<String, String> {
        if (policy == null) return emptyMap()
        val out = LinkedHashMap<String, String>()
        policy.objects("rules").forEach { rule ->
            val target = rule.optJSONObject("target") ?: return@forEach
            if (target.string("kind") != "unavailable") return@forEach
            val reason = target.string("reason")
            if (reason !in VALID_UNAVAILABLE_REASONS) return@forEach
            when (rule.string("kind")) {
                "custom" -> rule.string("id").takeIf(String::isNotEmpty)?.let { out["c:$it"] = reason }
                "managed" -> rule.string("sourceId").takeIf(String::isNotEmpty)?.let { out["m:$it"] = reason }
            }
        }
        return out
    }

    fun deriveRouteOrder(policy: JSONObject): String? {
        val builtins = policy.objects("rules").filter { it.opt("kind") == "builtin" }.mapNotNull { it.opt("action") as? String }
        return if (builtins.size == 3 && builtins.toSet() == VALID_BUILTIN_ACTIONS) builtins.joinToString("-") else null
    }

    fun materializeRoutingPolicy(profile: JSONObject): JSONObject {
        val order = profile.string("RouteOrder", "block-proxy-direct").takeIf { it in VALID_ROUTE_ORDERS } ?: "block-proxy-direct"
        val rules = JSONArray()
        order.split('-').forEach { rules.put(obj("kind" to "builtin", "action" to it)) }
        profile.objects("ManagedSources").forEach { src ->
            val dest = src.string("destination")
            if (dest != "dns") rules.put(obj("kind" to "managed", "sourceId" to src.getString("id"),
                "target" to obj("kind" to if (dest in VALID_BUILTIN_ACTIONS) dest else "block")))
        }
        return obj("version" to ROUTING_POLICY_VERSION, "rules" to rules)
    }

    /** Synchronizes `profile.RouteOrder` and non-DNS `ManagedSources` base destinations (`block` when locally bound). */
    fun syncProfileWithPolicy(profile: JSONObject, policy: JSONObject) {
        profile.put("RouteOrder", deriveRouteOrder(policy) ?: throw AppFailure(ERR_POLICY_INVALID))
        val bySource = HashMap<String, String>()
        policy.objects("rules").filter { it.string("kind") == "managed" }.forEach { rule ->
            val k = rule.mapObject("target").string("kind")
            bySource[rule.string("sourceId")] = if (k == "direct" || k == "proxy") k else "block"
        }
        val sources = profile.optJSONArray("ManagedSources") ?: return
        for (i in 0 until sources.length()) {
            val src = sources.optJSONObject(i) ?: continue
            if (src.string("destination") != "dns") bySource[src.string("id")]?.let { src.put("destination", it) }
        }
    }

    fun validateCatalogV2(catalog: Catalog) {
        val version = catalog.data.opt("version")
        val hasGroups = catalog.data.optJSONArray("policyGroups")?.let { it.length() > 0 } == true
        val hasPolicies = catalog.routes.any { it.has("policy") && !it.isNull("policy") }
        val hasBindings = catalog.data.optJSONArray("policyBindings")?.let { it.length() > 0 } == true
        if (version == CATALOG_VERSION_V1) {
            if (hasGroups || hasPolicies || hasBindings) throw AppFailure("storage_corrupt")
            return
        }
        val revision = catalog.data.opt("revision")
        if (version != CATALOG_VERSION_V2 || revision !is Int && revision !is Long || catalog.revision < 0) throw AppFailure("storage_corrupt")
        val stored = obj("revision" to catalog.revision, "policyGroups" to (catalog.data.opt("policyGroups") ?: JSONArray()),
            "policyBindings" to (catalog.data.opt("policyBindings") ?: JSONArray()),
            "profiles" to JSONArray(catalog.routes.filter { it.has("policy") }.map { route ->
                val profile = route.getJSONObject("profile")
                obj("id" to route.getString("id"), "enabled" to true, "policy" to route.get("policy"), "managedSources" to JSONArray(
                    profile.objects("ManagedSources").map { obj("id" to it.string("id"), "destination" to it.string("destination")) },
                )).apply { profile.string("RouteOrder").takeIf(String::isNotEmpty)?.let { put("routeOrder", it) } }
            }))
        // What removing nothing changes is told only of a sound catalog.
        try { policyImpact(stored, emptyList(), catalog.domain) }
        catch (e: AppFailure) { throw if (e.code == ERR_BUDGET_EXCEEDED) AppFailure("catalog_limit") else AppFailure("storage_corrupt", e) }
    }

    /** Enforces Android's post-compilation / post-preparation byte and outbound ceilings (Plan §2.5). */
    internal fun enforceFinalAndroidBudget(configUtf8: String, config: JSONObject? = null) {
        if (configUtf8.toByteArray(Charsets.UTF_8).size > MAX_FINAL_CONFIG_BYTES) {
            throw AppFailure(ERR_BUDGET_EXCEEDED)
        }
        val parsed = config ?: runCatching { JSONObject(configUtf8) }.getOrNull()
        if (parsed != null && parsed.objects("outbounds").size > MAX_TOTAL_OUTBOUNDS) {
            throw AppFailure(ERR_BUDGET_EXCEEDED)
        }
    }

    /** The [groups] a tunnel of [revision] has, by slot: their catalog rows as they were then. */
    data class PolicySlotMap(val revision: Long, val groups: List<JSONObject>) {
        val groupIds: List<String> = groups.map { it.getString("id") }
        private val members = groups.map { it.objects("members") }
        fun groupSlot(groupId: String): Int = groupIds.indexOf(groupId)
        fun memberSlot(groupSlot: Int, memberId: String): Int =
            members.getOrNull(groupSlot)?.indexOfFirst { it.getString("id") == memberId } ?: -1
        fun memberId(groupSlot: Int, memberSlot: Int): String? =
            members.getOrNull(groupSlot)?.getOrNull(memberSlot)?.getString("id")
        fun serverFor(groupSlot: Int, memberSlot: Int): Pair<String, String>? =
            members.getOrNull(groupSlot)?.getOrNull(memberSlot)?.getJSONObject("server")
                ?.let { it.getString("subscriptionId") to it.getString("nodeId") }
    }

    /** Whether a managed list that the policy of [route] has a rule for was never downloaded: a start under it is refused. */
    fun listsMissing(route: JSONObject?): Boolean = route != null && isPolicyActive(route) && route.mapObject("lists").let { lists ->
        route.getJSONObject("policy").objects("rules").any { it.string("kind") == "managed" && !lists.has(it.getString("sourceId")) }
    }

    /** The rules of the [routes] of one tunnel, the server's own first and null for one without a profile, and the servers and
     *  groups that they name, each by its slot (native/elarni-domain/src/policy_plan.rs). */
    fun policyPlan(catalog: Catalog, routes: List<JSONObject?>): JSONObject =
        requirePolicyVersionMarker(Native.domain("policyPlan", planRequest(catalog, routes)))

    private fun planRequest(catalog: Catalog, routes: List<JSONObject?>) = obj(
        "policyVersion" to ROUTING_POLICY_VERSION,
        "routes" to JSONArray(routes.map { route ->
            if (route == null) JSONObject()
            else obj("profile" to route.getJSONObject("profile"), "policy" to route.optJSONObject("policy"), "lists" to route.mapObject("lists"))
        }),
        "groups" to JSONArray(catalog.policyGroups),
    )

    /** The compiler's `policyRouting` for [plan], and what its slots stand for in the catalog. */
    fun policyRouting(catalog: Catalog, plan: JSONObject, revision: Long): Pair<JSONObject, PolicySlotMap> {
        val nodes = catalogNodeIndex(catalog); val settings = catalog.data.mapObject("settings")
        val servers = plan.objects("servers").map { it.getString("subscriptionId") to it.getString("nodeId") }
        // Each server brings its own IP preference: without one the compiler gives it the tunnel's.
        val runtimeServers = servers.mapIndexed { slot, ref ->
            val node = nodes[ref]?.takeUnless { (_, hidden) -> hidden }?.first ?: throw AppFailure(ERR_REFERENCE_MISSING)
            val preference = listOf(node.string("ipPreference"), settings.string("profilePreferredIP"), settings.string("preferredIP"))
                .firstOrNull { it in setOf("automatic", "ipv4", "ipv6") } ?: "automatic"
            obj("slot" to slot, "server" to node.getJSONObject("config"), "preferredIp" to preference)
        }
        val groups = catalog.policyGroups.associateBy { it.string("id") }
        val slots = PolicySlotMap(revision, plan.strings("groupIds").map { groups.getValue(it).copy() })
        return obj("version" to ROUTING_POLICY_VERSION, "revision" to revision, "budgetClass" to DEVICE_CLASS,
            "servers" to JSONArray(runtimeServers), "groups" to plan.getJSONArray("groups")) to slots
    }

    private fun requirePolicyVersionMarker(reply: JSONObject, expected: Int = ROUTING_POLICY_VERSION): JSONObject {
        val raw = reply.opt("policyVersion")
        val version = if (raw is Int) raw else if (raw is Long) raw.toInt() else -1
        if (version != expected) throw AppFailure(ERR_RUNTIME_UNSUPPORTED)
        return reply
    }

    fun buildImpactSnapshot(catalog: Catalog, uid: (String) -> Int? = { null }): JSONObject {
        val profiles = JSONArray()
        catalog.routes.forEach { route ->
            val psub = route.string("providerSubscriptionId")
            profiles.put(obj("id" to route.getString("id"), "enabled" to route.optBoolean("enabled", true)).apply {
                if (psub.isNotEmpty()) put("subscriptionId", psub)
                route.optJSONObject("policy")?.let { put("policy", it) }
            })
            if (route.optBoolean("edited") && psub.isNotEmpty() && route.optJSONObject("original") != null) {
                profiles.put(obj("id" to route.getString("id"), "enabled" to route.optBoolean("enabled", true),
                    "isProviderOriginal" to true, "subscriptionId" to psub))
            }
        }
        val nodeToSub = HashMap<String, String>()
        catalog.sources.forEach { s -> val sid = s.string("id"); s.objects("nodes").forEach { nodeToSub[it.string("id")] = sid } }
        val perApp = JSONArray()
        PerAppList.effectiveServerTargets(catalog.data.mapObject("settings"), uid).forEach { (appId, nodeId) ->
            nodeToSub[nodeId]?.let { sid -> perApp.put(obj("appId" to appId, "server" to obj("subscriptionId" to sid, "nodeId" to nodeId))) }
        }
        val assignments = JSONArray()
        catalog.assignments.keys().forEach { sid -> assignments.put(obj("subscriptionId" to sid, "profileId" to catalog.assignments.getString(sid))) }
        return obj("revision" to catalog.revision, "policyGroups" to JSONArray(catalog.policyGroups),
            "profiles" to profiles, "perAppTargets" to perApp, "sourceAssignments" to assignments)
    }

    /** What the catalog loses when all [mutations] are applied. */
    fun routingPolicyImpact(catalog: Catalog, mutations: List<JSONObject>, uid: (String) -> Int? = { null },
        domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject =
        policyImpact(buildImpactSnapshot(catalog, uid), mutations, domain)

    private fun policyImpact(catalog: JSONObject, mutations: List<JSONObject>, domain: (String, JSONObject) -> JSONObject): JSONObject =
        requirePolicyVersionMarker(domain("routingPolicyImpact",
            obj("policyVersion" to ROUTING_POLICY_VERSION, "catalog" to catalog, "mutations" to JSONArray(mutations))))

    /** The policies among [routeIds] (null: every one) that are over this device's limits (native/elarni-domain/src/policy_budget.rs). */
    fun oversizedPolicies(catalog: Catalog, routeIds: Set<String>? = null, domain: (String, JSONObject) -> JSONObject = Native::domain): List<JSONObject> {
        val routes = catalog.routes.filter { (routeIds == null || it.getString("id") in routeIds) && it.optJSONObject("policy") != null }
        if (routes.isEmpty()) return emptyList()
        return requirePolicyVersionMarker(domain("routingPolicyBudget", planRequest(catalog, routes).put("deviceClass", DEVICE_CLASS)))
            .objects("exceeded").map { obj("routeId" to routes[it.getInt("route")].getString("id"), "code" to ERR_BUDGET_EXCEEDED,
                "rejected" to obj("dimension" to it.getString("dimension"), "actual" to it.getLong("actual"), "allowed" to it.getLong("allowed"))) }
    }

    fun enforcePolicyBudget(catalog: Catalog, routeIds: Set<String>, domain: (String, JSONObject) -> JSONObject = Native::domain) {
        if (oversizedPolicies(catalog, routeIds, domain).isNotEmpty()) throw AppFailure(ERR_BUDGET_EXCEEDED)
    }

    /** The stored policies after [edit], with what each rule and group is bound to now ([Catalog.reconcilePolicy] stores them). */
    fun reconcileRoutingPolicy(
        catalog: Catalog,
        edit: JSONObject?,
        mergeEvidenceByServer: Map<Pair<String, String>, JSONObject>,
        confirmations: List<JSONObject>,
        domain: (String, JSONObject) -> JSONObject,
    ): JSONObject {
        val index = catalogNodeIndex(catalog)
        val facts = nodeFacts(index.values.map { (node, _) -> node }, catalog.domain)
        val nodes = JSONArray(index.entries.mapIndexed { position, (ref, stored) ->
            val (node, hidden) = stored; val fact = facts[position]
            obj("server" to obj("subscriptionId" to ref.first, "nodeId" to ref.second), "hidden" to hidden,
                "eligibility" to fact.eligibility, "identityDigest" to fact.identityDigest, "stableIdentityDigest" to fact.stableIdentityDigest,
                "label" to node.string("name")).apply {
                mergeEvidenceByServer[ref]?.takeIf { it.has("matchQuality") }?.let { put("mergeEvidence", it) }
            }
        })
        val profiles = JSONArray(catalog.routes.mapNotNull { r -> r.optJSONObject("policy")?.let { obj("id" to r.getString("id"), "policy" to it) } })
        return requirePolicyVersionMarker(domain("reconcileRoutingPolicy", obj("policyVersion" to ROUTING_POLICY_VERSION,
            "revision" to catalog.revision, "catalogNodes" to nodes, "profiles" to profiles, "policyGroups" to JSONArray(catalog.policyGroups),
            "bindings" to JSONArray(catalog.policyBindings), "confirmations" to JSONArray(confirmations)).apply { if (edit != null) put("edit", edit) }))
    }

    /** Unified sharing eligibility used consistently by BOTH v1 and v2 backup and portable export. */
    fun sourceSharingStatus(source: JSONObject): String {
        val meta = source.mapObject("metadata")
        val hasUrl = source.string("url").isNotEmpty()
        val hiddenFlag = meta.optBoolean("hideURL") ||
            (source.objects("nodes") + source.objects("hiddenNodes")).any { it.optBoolean("hideURL") }
        return when {
            hiddenFlag -> "sharing_disabled"
            hasUrl && !meta.has("hideURL") -> "sharing_refresh_required"
            hasUrl && source.string("status") in setOf("needsApproval", "pending") -> "unconfirmed"
            else -> "eligible"
        }
    }

    /** All subscription IDs from which [route] originates (provider subscription + chained duplicate provenance). */
    fun routeProvenanceIds(route: JSONObject): List<String> =
        (listOf(route.string("providerSubscriptionId")) + route.strings("derivedFromSubscriptionIds"))
            .filter(String::isNotEmpty).distinct()

    /** Whether [route] carries restricted provider provenance (`hideURL` or any non-eligible / missing provenance source). */
    fun isRouteRestricted(catalog: Catalog, route: JSONObject): Boolean {
        if (route.optBoolean("hideURL")) return true
        val sourcesById = catalog.sources.associateBy { it.string("id") }
        return routeProvenanceIds(route).any { sid ->
            val src = sourcesById[sid]
            src == null || sourceSharingStatus(src) != "eligible"
        }
    }

    fun exportRoutingProfile(
        catalog: Catalog,
        routeId: String,
        mode: String = "export",
        format: String = "json",
        acceptLoss: Boolean = false,
        allowManagedSnapshot: Boolean = false,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): JSONObject {
        val route = catalog.route(routeId)
        val profile = stripNullFields(route.getJSONObject("profile")) as JSONObject
        val hideUrl = isRouteRestricted(catalog, route)
        val restrictedUrls = catalog.sources.mapNotNull { s ->
            s.string("url").takeIf { it.isNotEmpty() && sourceSharingStatus(s) != "eligible" }
        }.distinct()
        val lists = route.mapObject("lists"); val managedLists = JSONObject()
        profile.objects("ManagedSources").forEach { src ->
            val sid = src.string("id")
            managedLists.put(sid, if (lists.has(sid) && !lists.isNull(sid)) obj("state" to "ready", "domains" to (lists.optJSONArray(sid) ?: JSONArray())) else obj("state" to "missing"))
        }
        return requirePolicyVersionMarker(domain("exportRoutingProfile", obj("policyVersion" to ROUTING_POLICY_VERSION, "profile" to profile, "mode" to mode,
            "format" to format, "acceptLoss" to acceptLoss, "allowManagedSnapshot" to allowManagedSnapshot, "hideUrl" to hideUrl).apply {
            route.optJSONObject("policy")?.let { put("policy", it) }
            if (managedLists.length() > 0) put("managedLists", managedLists)
            if (restrictedUrls.isNotEmpty()) put("restrictedUrls", JSONArray(restrictedUrls))
        }))
    }

    data class BackupV2Prepared(val exportDocument: JSONObject, val excludedUi: List<JSONObject>, val hasEligibleData: Boolean)

    private fun stringMap(source: JSONObject?): JSONObject? {
        if (source == null || source.length() == 0) return null
        val out = JSONObject()
        source.keys().forEach { k -> if (!source.isNull(k)) out.put(k, source.get(k).toString()) }
        return out.takeIf { it.length() > 0 }
    }

    fun buildBackupV2Export(catalog: Catalog): BackupV2Prepared {
        val excludedUi = mutableListOf<JSONObject>(); val excludedSubs = mutableSetOf<String>(); val subscriptions = JSONArray()
        val allSourceIds = catalog.sources.mapTo(HashSet()) { it.getString("id") }
        fun pickNode(node: JSONObject) = obj("id" to node.getString("id"), "name" to node.string("name"),
            "format" to node.getString("format"), "config" to node.getJSONObject("config").copy()).apply {
            stringMap(node.optJSONObject("groupOverrides"))?.let { put("groupOverrides", it) }
            node.string("ipPreference").takeIf(String::isNotEmpty)?.let { put("ipPreference", it) }
            node.string("providerName").takeIf(String::isNotEmpty)?.let { put("providerName", it) }
            if (node.optBoolean("favorite")) put("favorite", true)
            if (node.optBoolean("hideURL")) put("hideURL", true)
        }
        catalog.sources.forEach { source ->
            val sid = source.getString("id")
            val sharingStatus = sourceSharingStatus(source)
            val hiddenFlag = sharingStatus == "sharing_disabled"
            if (sharingStatus != "eligible") { excludedSubs.add(sid); excludedUi.add(obj("name" to source.string("name"), "reason" to sharingStatus)) }
            subscriptions.put(obj("id" to sid, "name" to source.string("name"),
                "nodes" to JSONArray(source.objects("nodes").map(::pickNode)),
                "sharingStatus" to sharingStatus, "confirmed" to (sharingStatus == "eligible")).apply {
                source.string("url").takeIf(String::isNotEmpty)?.let { put("url", it) }
                source.string("shareLink").takeIf(String::isNotEmpty)?.let { put("shareLink", it) }
                source.optJSONArray("fallbackHosts")?.takeIf { it.length() > 0 }?.let { put("fallbackHosts", JSONArray(it.strings())) }
                stringMap(source.optJSONObject("fetchOptions"))?.let { put("fetchOptions", it) }
                if (source.optBoolean("manualRouting")) put("manualRouting", true)
                source.objects("hiddenNodes").takeIf { it.isNotEmpty() }?.let { put("hiddenNodes", JSONArray(it.map(::pickNode))) }
                if (hiddenFlag) put("hideURL", true)
            })
        }
        val routes = JSONArray(); var eligibleRoutes = 0
        catalog.routes.forEach { route ->
            val psub = route.string("providerSubscriptionId")
            val rawDerived = route.strings("derivedFromSubscriptionIds").filter(String::isNotEmpty).distinct()
            val presentDerived = rawDerived.filter { it in allSourceIds }
            val routeHideUrl = route.optBoolean("hideURL") || rawDerived.any { it !in allSourceIds }
            routes.put(obj("id" to route.getString("id"), "profile" to route.getJSONObject("profile").copy(),
                "enabled" to route.optBoolean("enabled", true), "edited" to route.optBoolean("edited", false)).apply {
                if (psub.isNotEmpty()) {
                    put("providerSubscriptionId", psub)
                    put("providerProfile", (route.optJSONObject("original") ?: route.getJSONObject("profile")).copy())
                }
                if (presentDerived.isNotEmpty()) put("derivedFromSubscriptionIds", JSONArray(presentDerived))
                if (routeHideUrl) put("hideURL", true)
                route.optJSONObject("policy")?.let { put("policy", it.copy()) }
            })
            val excludedByProvenance = routeHideUrl || (psub.isNotEmpty() && psub in excludedSubs) || presentDerived.any { it in excludedSubs }
            if (!excludedByProvenance) eligibleRoutes++
        }
        val assignments = JSONObject().apply { catalog.assignments.keys().forEach { k -> put(k, catalog.assignments.getString(k)) } }
        val doc = obj("version" to BACKUP_VERSION_V2, "subscriptions" to subscriptions, "routes" to routes,
            "assignments" to assignments, "policyGroups" to JSONArray(catalog.policyGroups.map { it.copy() })).apply {
            catalog.selected.takeIf(String::isNotEmpty)?.let { put("selectedNodeId", it) }
        }
        return BackupV2Prepared(doc, excludedUi, hasEligibleData = (catalog.sources.size - excludedSubs.size) > 0 || eligibleRoutes > 0)
    }

    fun sanitizeCatalogBackupV2(exportDoc: JSONObject, policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
        domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject {
        val reply = domain("sanitizeCatalogBackupV2", obj("catalog" to exportDoc, "policyGroupImportVersion" to policyGroupImportVersion))
        if (reply.optInt("version") != BACKUP_VERSION_V2 || reply.optJSONObject("catalog") == null) throw AppFailure("invalid_backup")
        return reply
    }

    fun validateCatalogBackupV2(backupDoc: JSONObject, policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
        remapIds: Boolean = false, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject {
        val reply = domain("validateCatalogBackupV2", obj("catalog" to backupDoc, "policyGroupImportVersion" to policyGroupImportVersion, "remapIds" to remapIds))
        if (reply.optInt("version") != BACKUP_VERSION_V2 || reply.optJSONObject("catalog") == null) throw AppFailure("invalid_backup")
        return reply
    }

    /** Seals a v1 backup while the catalog holds nothing v1 cannot carry, else the v2 document the domain library sanitized. */
    fun sealBackup(
        catalog: Catalog,
        password: String,
        policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
        invoke: (String, JSONObject) -> JSONObject = Native::call,
    ): JSONObject {
        fun seal(version: Int, document: JSONObject, excluded: List<JSONObject>) = obj("version" to version,
            "text" to invoke("sealCatalogBackup", obj("catalog" to document, "password" to password)).getString("text"),
            "excluded" to JSONArray(excluded))
        if (!catalog.needsBackupV2()) {
            val (document, excluded) = catalog.backup()
            return seal(BACKUP_VERSION_V1, document, excluded)
        }
        val prepared = buildBackupV2Export(catalog)
        if (!prepared.hasEligibleData) prepared.excludedUi.firstOrNull()?.let { throw AppFailure(it.getString("reason")) }
        val sanitized = sanitizeCatalogBackupV2(prepared.exportDocument, policyGroupImportVersion, domain)
        return seal(BACKUP_VERSION_V2, sanitized.getJSONObject("catalog"), prepared.excludedUi)
    }

    data class OpenedBackup(val version: Int, val normalizedCatalog: JSONObject, val remap: JSONObject? = null, val repair: JSONObject? = null)

    /** Opens & validates v1/v2 backup, ALWAYS returning the normalized validated DTO (remapped fresh for v2). */
    fun openBackupForRestore(
        text: String,
        password: String,
        policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
        invoke: (String, JSONObject) -> JSONObject = Native::call,
        releaseCheckpoint: PolicyReleaseCheckpoint? = null,
    ): OpenedBackup {
        val opened = invoke("openCatalogBackup", obj("text" to text, "password" to password)).getJSONObject("catalog")
        if (opened.optInt("version") != BACKUP_VERSION_V2) {
            val validated = invoke("validateCatalogBackup", obj("catalog" to opened)).optJSONObject("catalog") ?: throw AppFailure("invalid_backup")
            return OpenedBackup(BACKUP_VERSION_V1, validated)
        }
        val enforcedCheckpoint = releaseCheckpoint ?: RELEASE_CHECKPOINT
        val effectiveGroupImport = minOf(policyGroupImportVersion.coerceIn(0, 1), enforcedCheckpoint.groupImportCapability)
        enforceCheckpointForBackupActivation(opened, checkpoint = enforcedCheckpoint)
        val validated = validateCatalogBackupV2(opened, effectiveGroupImport, remapIds = true, domain = domain)
        return OpenedBackup(BACKUP_VERSION_V2, validated.getJSONObject("catalog"), validated.optJSONObject("remap"), validated.optJSONObject("repair"))
    }

    data class PolicyHealthSummary(
        val pendingIdentityChanges: Int = 0,
        val unavailableRules: Int = 0,
        val blockedGroups: Int = 0,
        val emptyGroups: Int = 0,
    ) {
        val hasIssues get() = pendingIdentityChanges > 0 || unavailableRules > 0 || blockedGroups > 0 || emptyGroups > 0
        val affectedCount get() = pendingIdentityChanges + unavailableRules + blockedGroups + emptyGroups
        fun toJson() = obj("pendingIdentityChanges" to pendingIdentityChanges, "unavailableRules" to unavailableRules,
            "blockedGroups" to blockedGroups, "emptyGroups" to emptyGroups)
    }

    fun summarizePolicyHealth(catalog: Catalog): PolicyHealthSummary {
        val pending = catalog.policyBindings.count { it.optJSONObject("pending") != null }
        var unavailable = 0
        catalog.routes.forEach { r -> r.optJSONObject("policy")?.objects("rules")?.forEach { if (it.optJSONObject("target")?.string("kind") == "unavailable") unavailable++ } }
        var blocked = 0; var empty = 0
        catalog.policyGroups.forEach { g ->
            if (g.objects("members").isEmpty()) empty++
            else if (g.string("blockedReason").isNotEmpty() || (g.string("strategy") == "select" && g.string("selectedMemberId").isEmpty())) blocked++
        }
        return PolicyHealthSummary(pending, unavailable, blocked, empty)
    }

    /** Per-locator map of unresolved policy repair states so swapping one lost target for another is always detected. */
    internal fun policyIssueLocators(catalog: Catalog): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        catalog.policyBindings.forEach { b ->
            val p = b.optJSONObject("pending") ?: return@forEach
            val loc = Catalog.canonical(b.getJSONObject("locator"))
            out["pending:$loc"] = p.string("candidateIdentityDigest") + ":" + p.string("reason")
        }
        catalog.routes.forEach { r ->
            val rid = r.string("id")
            r.optJSONObject("policy")?.objects("rules")?.forEach { rule ->
                val t = rule.optJSONObject("target") ?: return@forEach
                if (t.string("kind") == "unavailable") {
                    val key = when (rule.string("kind")) {
                        "custom" -> "rule:$rid:c:${rule.string("id")}"
                        "managed" -> "rule:$rid:m:${rule.string("sourceId")}"
                        else -> "rule:$rid:${Catalog.canonical(rule)}"
                    }
                    out[key] = t.string("reason")
                }
            }
        }
        catalog.policyGroups.forEach { g ->
            val gid = g.string("id")
            if (g.objects("members").isEmpty()) out["groupEmpty:$gid"] = g.string("blockedReason", "empty")
            if (g.string("blockedReason").isNotEmpty() || (g.string("strategy") == "select" && g.string("selectedMemberId").isEmpty())) {
                out["groupBlocked:$gid"] = g.string("blockedReason", "blocked")
            }
        }
        return out
    }

    /** True when [after] has any new or changed per-locator policy loss/pending/blocked state compared to [before]. */
    fun hasNewPolicyLosses(before: Catalog, after: Catalog): Boolean {
        val b = policyIssueLocators(before); val a = policyIssueLocators(after)
        return a.any { (k, v) -> b[k] != v }
    }

    /**
     * State-based live-tunnel preservation rule for refreshes (Finding 7):
     * - If the running tunnel is ALREADY preserved on the previous config ([alreadyUsingPreviousConfig]),
     *   keep it intact across subsequent refreshes until ALL relevant running dependencies are healthy
     *   (non-empty selection, zero unresolved policy issues, and no compile-blocking per-app targets).
     * - Otherwise, preserve the running tunnel if the refresh introduced any new/changed per-locator
     *   policy loss OR blocked per-app compilation on a non-empty selection.
     */
    fun shouldPreserveLiveTunnelOnRefresh(
        wasRunning: Boolean,
        refresh: Boolean,
        alreadyUsingPreviousConfig: Boolean,
        before: Catalog,
        candidate: Catalog,
        compileBlocked: () -> Boolean,
    ): Boolean {
        if (!wasRunning || !refresh) return false
        val unresolvedPolicy = summarizePolicyHealth(candidate).hasIssues
        if (alreadyUsingPreviousConfig) {
            if (candidate.selected.isEmpty() || unresolvedPolicy) return true
            return compileBlocked()
        }
        if (hasNewPolicyLosses(before, candidate)) return true
        return candidate.selected.isNotEmpty() && compileBlocked()
    }

    /** [checked]: the keys the servers passed with ([Catalog.passed]). They stay out of the catalog, so out of its backups too. */
    fun journalEnvelope(committed: JSONObject, checked: String = ""): JSONObject =
        obj("journalVersion" to 1, "committed" to committed).apply { if (checked.isNotEmpty()) put(CHECKED, checked) }
    const val CHECKED = "checked"

    /** Separate sibling staging envelope holding ONLY the candidate catalog (full 12 MiB capacity). */
    fun stagedPendingEnvelope(pending: JSONObject): JSONObject = obj("journalVersion" to 1, "pending" to pending)

    fun recoverJournal(saved: JSONObject, hasSeparatePending: Boolean = false): Pair<Catalog, Boolean> {
        if (saved.optInt("journalVersion") != 1) throw AppFailure("storage_corrupt")
        val committed = saved.optJSONObject("committed") ?: throw AppFailure("storage_corrupt")
        return Catalog(committed) to (hasSeparatePending || saved.has("pending") || saved.has("transaction"))
    }
}
