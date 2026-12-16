package com.elarni

import libXray.LibXray
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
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
    const val ROUTE_MODEL_V2_VERSION = 2
    const val BACKUP_VERSION_V1 = 1
    const val BACKUP_VERSION_V2 = 2
    const val DEVICE_CLASS = "android"

    // Catalog storage limits (Plan §3.1) & Android active admission caps (Plan §2.2)
    const val MAX_POLICY_GROUPS = 128
    const val MAX_POLICY_GROUP_MEMBERS = 64
    const val MAX_POLICY_TOTAL_MEMBERSHIPS = 1_024
    const val MAX_POLICY_GROUP_NAME_BYTES = 128
    const val MAX_POLICY_RULES = 128
    const val MAX_POLICY_MATCHER_BYTES = 512
    const val MAX_ROUTING_TARGETS = 100_000
    const val MAX_MANAGED_SOURCES = 125

    /** Release checkpoint gate for automatic Clash group import (F7). Kept disabled (0) until PR 36. */
    const val RELEASE_GROUP_IMPORT_CAPABILITY = 0

    val VALID_STRATEGIES = setOf("select", "fallback", "url-test")
    val VALID_UNAVAILABLE_REASONS = setOf("missing", "identityChanged", "unsupportedChain", "excluded")
    val VALID_BUILTIN_ACTIONS = setOf("block", "direct", "proxy")
    val VALID_ROUTE_ORDERS = setOf(
        "block-proxy-direct", "block-direct-proxy",
        "proxy-block-direct", "proxy-direct-block",
        "direct-block-proxy", "direct-proxy-block",
    )
    private val backupIdPattern = Regex("^[A-Za-z0-9-]{1,128}$")
    private val policyIdPattern = Regex("^[A-Za-z0-9._-]{1,128}$")
    private val digestPattern = Regex("^[a-f0-9]{64}$")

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
    const val ERR_BUDGET_EXCEEDED = "policy_budget_exceeded"
    const val ERR_ASSETS_MISSING = "policy_assets_missing"
    const val ERR_DNS_CONFLICT = "policy_dns_conflict"
    const val ERR_RUNTIME_UNSUPPORTED = "policy_runtime_unsupported"
    const val ERR_REVISION_CONFLICT = "policy_revision_conflict"
    const val ERR_SESSION_CHANGED = "policy_session_changed"
    const val ERR_EXPORT_NOT_REPRESENTABLE = "routing_export_not_representable"

    enum class ValidationMode { USER_EDIT, TRUSTED_REPAIR }

    enum class TransactionKind(val wire: String) {
        MUTATION("mutation"),
        MANUAL_REFRESH("manualRefresh"),
        SCHEDULED_REFRESH("scheduledRefresh"),
        RESTORE("restore"),
    }

    /** Intersected host/domain/library/release policy capabilities (Plan §§3.6, 3.7). */
    data class PolicyCapabilities(
        val manifest: Int = 0,
        val selection: Int = 0,
        val reload: Int = 0,
        val dns: Int = 0,
        val clashGroupImport: Int = 0,
    ) {
        fun toJson() = obj(
            "manifest" to manifest, "selection" to selection, "reload" to reload,
            "dns" to dns, "clashGroupImport" to clashGroupImport,
        )
    }

    val HOST_CAPABILITIES = PolicyCapabilities(
        manifest = 1, selection = 1, reload = 1, dns = 1, clashGroupImport = RELEASE_GROUP_IMPORT_CAPABILITY,
    )

    /** Marks an F7 disabled-capability group refusal so callers commit zero catalog writes. */
    class PolicyGroupImportRefusedException(detail: String) : Exception(detail)

    fun isCapabilityRefusal(error: Throwable): Boolean =
        error.cause is PolicyGroupImportRefusedException ||
            (error as? AppFailure)?.code in setOf(ERR_STRATEGY_UNSUPPORTED, ERR_RUNTIME_UNSUPPORTED)

    fun intersectCapabilities(
        libXrayCaps: JSONObject?,
        domainPolicyVersion: Int = ROUTING_POLICY_VERSION,
        releaseGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
    ): PolicyCapabilities {
        if (libXrayCaps == null || domainPolicyVersion < ROUTING_POLICY_VERSION) return PolicyCapabilities()
        fun cap(key: String, host: Int): Int {
            val raw = libXrayCaps.opt(key)
            val lib = if (raw is Int) raw else if (raw is Long && raw in 0..Int.MAX_VALUE) raw.toInt() else 0
            return minOf(host.coerceAtLeast(0), lib.coerceAtLeast(0))
        }
        val groupGate = minOf(releaseGroupImportVersion.coerceIn(0, 1), HOST_CAPABILITIES.clashGroupImport)
        return PolicyCapabilities(
            manifest = cap("manifest", HOST_CAPABILITIES.manifest),
            selection = cap("selection", HOST_CAPABILITIES.selection),
            reload = cap("reload", HOST_CAPABILITIES.reload),
            dns = cap("dns", HOST_CAPABILITIES.dns),
            clashGroupImport = minOf(groupGate, cap("clashGroupImport", 1)),
        )
    }

    fun queryCapabilities(
        invoke: (String, JSONObject) -> JSONObject = ::invokeLibXray,
        releaseGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
    ): PolicyCapabilities {
        val raw = runCatching { invoke("policyCapabilities", JSONObject()) }.getOrNull()
        return intersectCapabilities(raw, ROUTING_POLICY_VERSION, releaseGroupImportVersion)
    }

    /** Host-computed trusted F7 capability version. Never read from untrusted input. */
    fun trustedPolicyGroupImportVersion(
        libXrayCaps: JSONObject? = null,
        releaseGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
    ): Int = if (releaseGroupImportVersion <= 0 || HOST_CAPABILITIES.clashGroupImport <= 0) 0
    else intersectCapabilities(libXrayCaps, ROUTING_POLICY_VERSION, releaseGroupImportVersion).clashGroupImport

    private val policyInvokePassThrough = setOf(
        "invalid_backup", "invalid_backup_password", "backup_failed",
        ERR_POLICY_INVALID, ERR_STRATEGY_UNSUPPORTED, ERR_RUNTIME_UNSUPPORTED,
        ERR_REVISION_CONFLICT, ERR_SESSION_CHANGED, ERR_MEMBER_UNAVAILABLE,
        "unsupported_profile", "input_too_large", "fetch_cancelled",
    )

    internal fun isAutomaticClashGroupError(errorText: String): Boolean =
        errorText.contains("unsupported Clash group", ignoreCase = true) ||
            errorText.contains("invalid or unsupported elarniGroups", ignoreCase = true) ||
            errorText.contains("unsupported policyGroupImportVersion", ignoreCase = true) ||
            errorText.contains("automatic group", ignoreCase = true)

    internal fun decodeLibXray(method: String, raw: String): JSONObject {
        val response = JSONObject(raw)
        if (!response.optBoolean("success")) {
            val err = response.string("error")
            if (isAutomaticClashGroupError(err)) throw AppFailure("unsupported_profile", PolicyGroupImportRefusedException(err))
            if (err == "unknown method") throw AppFailure("unknown_method")
            if (err in policyInvokePassThrough) throw AppFailure(err)
            return Native.decode(method, raw)
        }
        return response.optJSONObject("data") ?: JSONObject()
    }

    fun invokeLibXray(method: String, payload: JSONObject = JSONObject()): JSONObject =
        decodeLibXray(method, LibXray.invoke(obj("apiVersion" to 1, "method" to method, "payload" to payload).toString()))

    private val forgedCapabilityKeys = setOf("policyGroupImportVersion", "allowBuiltinProbeSubstitution", "elarniPolicy", "policyManifest")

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
        allowBuiltinProbeSubstitution: Boolean = false,
        invoke: (String, JSONObject) -> JSONObject = ::invokeLibXray,
    ): JSONObject {
        if (policyGroupImportVersion !in 0..1 || (policyGroupImportVersion == 0 && allowBuiltinProbeSubstitution)) {
            throw AppFailure(ERR_RUNTIME_UNSUPPORTED)
        }
        val payload = obj("text" to text, "policyGroupImportVersion" to policyGroupImportVersion)
        if (!sourceURL.isNullOrEmpty()) payload.put("sourceURL", sourceURL)
        if (headers != null && headers.length() > 0) payload.put("headers", headers)
        if (allowBuiltinProbeSubstitution) payload.put("allowBuiltinProbeSubstitution", true)
        val result = invoke("importClientProfiles", payload)
        result.objects("profiles").forEach { item ->
            item.optJSONObject("config")?.let { validateElarniGroupsGate(it, policyGroupImportVersion) }
        }
        return result
    }

    /** Defense-in-depth check ensuring disabled capability (0) never admits automatic `elarniGroups` or forged capability keys. */
    fun validateElarniGroupsGate(config: JSONObject, policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY) {
        if (policyGroupImportVersion !in 0..1) throw AppFailure(ERR_RUNTIME_UNSUPPORTED)
        for (key in config.keys().asSequence()) {
            if (forgedCapabilityKeys.any { it.equals(key, ignoreCase = true) }) {
                throw AppFailure("unsupported_profile", PolicyGroupImportRefusedException("forged_capability_key"))
            }
        }
        val groups = config.optJSONArray("elarniGroups") ?: return
        for (i in 0 until groups.length()) {
            val g = groups.optJSONObject(i) ?: throw AppFailure("unsupported_profile", PolicyGroupImportRefusedException("malformed_group"))
            when (val type = g.string("type")) {
                "select" -> Unit
                "fallback", "url-test" -> if (policyGroupImportVersion == 0) {
                    throw AppFailure("unsupported_profile", PolicyGroupImportRefusedException("automatic_group_disabled:$type"))
                }
                else -> throw AppFailure("unsupported_profile", PolicyGroupImportRefusedException("unsupported_group_type:$type"))
            }
        }
    }

    private fun hasElarniGroupCycle(config: JSONObject): Boolean {
        val groups = config.optJSONArray("elarniGroups") ?: return false
        val byName = HashMap<String, List<String>>()
        for (i in 0 until groups.length()) {
            val g = groups.optJSONObject(i) ?: continue
            val name = g.string("name")
            if (name.isNotEmpty()) byName[name] = g.strings("options")
        }
        val state = HashMap<String, Int>()
        fun dfs(node: String): Boolean {
            when (state[node]) {
                1 -> return true
                2 -> return false
            }
            state[node] = 1
            for (next in byName[node].orEmpty()) if (next in byName && dfs(next)) return true
            state[node] = 2
            return false
        }
        return byName.keys.any(::dfs)
    }

    // -----------------------------------------------------------------------
    // Canonical serde-compatible JSON & secret-free identity/list digests
    // -----------------------------------------------------------------------

    private val supportedProfileKeys = setOf(
        "remarks", "name", "inbounds", "outbounds", "dns", "routing",
        "observatory", "burstobservatory", "policy", "stats",
        "log", "api", "env", "transport", "metrics", "reverse",
    )
    private val rotatedRealityFields = setOf("shortId", "serverName", "spiderX")

    private fun effectiveNodeIdentity(config: JSONObject): JSONObject {
        val root = config.copy().apply { remove("name"); remove("remarks") }
        if (root.has("outbounds")) {
            root.keys().asSequence().toList().forEach { key ->
                if (key != "elarniGroups" && key.lowercase() !in supportedProfileKeys) root.remove(key)
            }
        }
        val normalized = if (root.has("protocol")) obj("outbounds" to JSONArray(listOf(root))) else root
        if (normalized.length() == 1) {
            normalized.optJSONArray("outbounds")?.takeIf { it.length() == 1 }?.optJSONObject(0)?.apply {
                remove("tag"); remove("name"); remove("remarks")
            }
        }
        return normalized
    }

    private fun forgetRotatedReality(value: Any?) {
        when (value) {
            is JSONObject -> {
                value.optJSONObject("realitySettings")?.let { r -> rotatedRealityFields.forEach(r::remove) }
                value.keys().forEach { forgetRotatedReality(value.opt(it)) }
            }
            is JSONArray -> for (i in 0 until value.length()) forgetRotatedReality(value.opt(i))
        }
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

    internal fun canonicalSerdeJson(value: Any?): String = when (value) {
        null, JSONObject.NULL -> "null"
        is JSONObject -> value.keys().asSequence().toList().sorted()
            .joinToString(",", "{", "}") { escapeSerdeString(it) + ":" + canonicalSerdeJson(value.get(it)) }
        is JSONArray -> (0 until value.length()).joinToString(",", "[", "]") { canonicalSerdeJson(value.get(it)) }
        is String -> escapeSerdeString(value)
        is Boolean -> if (value) "true" else "false"
        is Int, is Long, is Short, is Byte -> (value as Number).toLong().toString()
        else -> value.toString()
    }

    internal fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 255) }

    fun nodeIdentityDigest(config: JSONObject): String =
        sha256Hex(canonicalSerdeJson(effectiveNodeIdentity(config)).toByteArray(Charsets.UTF_8))

    fun stableNodeIdentityDigest(config: JSONObject): String =
        sha256Hex(canonicalSerdeJson(effectiveNodeIdentity(config).also(::forgetRotatedReality)).toByteArray(Charsets.UTF_8))

    fun managedListDigest(domains: JSONArray): String =
        sha256Hex(canonicalSerdeJson(domains).toByteArray(Charsets.UTF_8))

    // -----------------------------------------------------------------------
    // Closed typed validation (Plan §3.1)
    // -----------------------------------------------------------------------

    private fun requireKeys(obj: JSONObject, required: Set<String>, allowed: Set<String>, code: String = ERR_POLICY_INVALID) {
        for (k in required) if (!obj.has(k) || obj.isNull(k)) throw AppFailure(code)
        for (k in obj.keys().asSequence()) if (k !in allowed) throw AppFailure(code)
    }

    private fun requireString(obj: JSONObject, key: String, code: String = ERR_POLICY_INVALID): String =
        obj.opt(key) as? String ?: throw AppFailure(code)

    private fun requireWholeNonNegLong(obj: JSONObject, key: String, code: String = ERR_POLICY_INVALID): Long {
        val raw = obj.opt(key)
        return if (raw is Int && raw >= 0) raw.toLong()
        else if (raw is Long && raw >= 0L) raw
        else throw AppFailure(code)
    }

    private fun validPolicyId(value: String): Boolean = value != "." && !value.contains("..") && policyIdPattern.matches(value)

    private fun validServerRef(obj: JSONObject): Pair<String, String> {
        requireKeys(obj, setOf("subscriptionId", "nodeId"), setOf("subscriptionId", "nodeId"))
        val subId = requireString(obj, "subscriptionId"); val nodeId = requireString(obj, "nodeId")
        if (!backupIdPattern.matches(subId) || !backupIdPattern.matches(nodeId)) throw AppFailure(ERR_POLICY_INVALID)
        return subId to nodeId
    }

    private fun validMatcher(text: String, isIp: Boolean): Boolean {
        val bytes = text.toByteArray(Charsets.UTF_8)
        if (bytes.isEmpty() || bytes.size > MAX_POLICY_MATCHER_BYTES || text.any { it.isWhitespace() || it.isISOControl() }) return false
        val bare = text.trimStart('!')
        val geoCode = when {
            bare.startsWith("geoip:") -> bare.removePrefix("geoip:")
            bare.startsWith("geosite:") -> bare.removePrefix("geosite:")
            listOf("ext:", "ext-ip:", "ext-domain:", "ext-site:").any(bare::startsWith) -> {
                val rest = bare.substringAfter(':'); val sep = rest.indexOf(':')
                if (sep <= 0) return false
                val file = rest.substring(0, sep); val code = rest.substring(sep + 1)
                if (file.startsWith("/") || '\\' in file || "://" in file || code.any { it in "/\\:" } ||
                    file.split('/').any { it.isEmpty() || it == "." || it == ".." }) return false
                code
            }
            else -> null
        }
        if (geoCode != null) {
            val c = geoCode.trimStart('!')
            if (c.isEmpty() || c.startsWith("@") || c.endsWith("@") || "@@" in c) return false
        }
        if (!isIp || bare.startsWith("geoip:") || bare.startsWith("ext:") || bare.startsWith("ext-ip:")) return true
        val parts = bare.split('/')
        if (parts.size > 2 || parts[0].isEmpty() || !Regex("^[0-9a-fA-F:.]+$").matches(parts[0])) return false
        val inet = runCatching { InetAddress.getByName(parts[0]) }.getOrNull() ?: return false
        if (parts.size == 1) return true
        val prefix = parts[1].toIntOrNull() ?: return false
        return prefix in 0..(if (inet is Inet4Address) 32 else if (inet is Inet6Address) 128 else return false)
    }

    private fun nodeEligibility(node: JSONObject, hidden: Boolean, policyGroupImportVersion: Int): String {
        if (hidden) return "hidden"
        if (node.string("format") != "xrayProfile") return "ineligible"
        val cfg = node.optJSONObject("config") ?: return "ineligible"
        if (runCatching { validateElarniGroupsGate(cfg, policyGroupImportVersion) }.isFailure) return "ineligible"
        if (hasElarniGroupCycle(cfg)) return "cycle"
        if (Catalog.dialsThrough(cfg)) return "chained"
        return "eligible"
    }

    private fun validateServerTarget(
        ref: Pair<String, String>,
        catalogNodes: Map<Pair<String, String>, Pair<JSONObject, Boolean>>,
        policyGroupImportVersion: Int,
    ) {
        val (node, hidden) = catalogNodes[ref] ?: throw AppFailure(ERR_REFERENCE_MISSING)
        if (hidden) throw AppFailure(ERR_REFERENCE_MISSING)
        when (nodeEligibility(node, false, policyGroupImportVersion)) {
            "eligible" -> Unit
            "chained" -> throw AppFailure(ERR_TARGET_CHAINED)
            "cycle" -> throw AppFailure(ERR_GROUP_CYCLE)
            else -> throw AppFailure(ERR_POLICY_INVALID)
        }
    }

    internal fun catalogNodeIndex(catalog: Catalog): Map<Pair<String, String>, Pair<JSONObject, Boolean>> =
        LinkedHashMap<Pair<String, String>, Pair<JSONObject, Boolean>>().apply {
            catalog.sources.forEach { source ->
                val sid = source.string("id")
                source.objects("nodes").forEach { put(sid to it.string("id"), it to false) }
                source.objects("hiddenNodes").forEach { put(sid to it.string("id"), it to true) }
            }
        }

    fun validatePolicyGroup(
        group: JSONObject,
        mode: ValidationMode,
        catalogNodes: Map<Pair<String, String>, Pair<JSONObject, Boolean>>? = null,
        policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
    ) {
        requireKeys(group, setOf("id", "name", "strategy", "members"), setOf("id", "name", "strategy", "members", "selectedMemberId", "blockedReason"))
        val id = requireString(group, "id")
        if (!validPolicyId(id)) throw AppFailure(ERR_POLICY_INVALID)
        val rawName = requireString(group, "name"); val name = rawName.trim()
        if (name.isEmpty() || name.toByteArray(Charsets.UTF_8).size > MAX_POLICY_GROUP_NAME_BYTES || rawName.any(Char::isISOControl)) throw AppFailure(ERR_POLICY_INVALID)
        val strategy = requireString(group, "strategy")
        if (strategy !in VALID_STRATEGIES) throw AppFailure(ERR_STRATEGY_UNSUPPORTED)
        val membersArr = group.optJSONArray("members") ?: throw AppFailure(ERR_POLICY_INVALID)
        if (membersArr.length() > MAX_POLICY_GROUP_MEMBERS) throw AppFailure(ERR_BUDGET_EXCEEDED)
        if (membersArr.length() == 0 && mode == ValidationMode.USER_EDIT) throw AppFailure(ERR_GROUP_EMPTY)
        val seenMemberIds = HashSet<String>(); val seenServers = HashSet<Pair<String, String>>()
        for (i in 0 until membersArr.length()) {
            val m = membersArr.optJSONObject(i) ?: throw AppFailure(ERR_POLICY_INVALID)
            if (m.has("groupId")) throw AppFailure(ERR_GROUP_CYCLE)
            requireKeys(m, setOf("id", "server"), setOf("id", "server"))
            val mid = requireString(m, "id")
            if (!validPolicyId(mid) || !seenMemberIds.add(mid)) throw AppFailure(ERR_POLICY_INVALID)
            val ref = validServerRef(m.optJSONObject("server") ?: throw AppFailure(ERR_POLICY_INVALID))
            if (!seenServers.add(ref)) throw AppFailure(ERR_POLICY_INVALID)
            if (catalogNodes != null) validateServerTarget(ref, catalogNodes, policyGroupImportVersion)
        }
        val selectedId = if (group.has("selectedMemberId")) requireString(group, "selectedMemberId") else null
        val blockedReason = if (group.has("blockedReason")) requireString(group, "blockedReason") else null
        if (blockedReason != null && (blockedReason !in VALID_UNAVAILABLE_REASONS || mode == ValidationMode.USER_EDIT)) throw AppFailure(ERR_POLICY_INVALID)
        when (strategy) {
            "select" -> {
                if (selectedId != null && blockedReason != null) throw AppFailure(ERR_POLICY_INVALID)
                if (selectedId != null) {
                    if (!validPolicyId(selectedId)) throw AppFailure(ERR_POLICY_INVALID)
                    if (selectedId !in seenMemberIds) throw AppFailure(ERR_MEMBER_UNAVAILABLE)
                } else if (blockedReason == null) throw AppFailure(ERR_POLICY_INVALID)
            }
            "fallback", "url-test" -> {
                if (selectedId != null || (blockedReason != null && membersArr.length() > 0)) throw AppFailure(ERR_POLICY_INVALID)
            }
        }
    }

    fun validatePolicyGroups(
        groups: List<JSONObject>,
        mode: ValidationMode,
        catalog: Catalog? = null,
        policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
    ): Set<String> {
        if (groups.size > MAX_POLICY_GROUPS) throw AppFailure(ERR_BUDGET_EXCEEDED)
        val nodes = catalog?.let(::catalogNodeIndex)
        val ids = LinkedHashSet<String>(); var total = 0
        for (group in groups) {
            validatePolicyGroup(group, mode, nodes, policyGroupImportVersion)
            if (!ids.add(group.getString("id"))) throw AppFailure(ERR_POLICY_INVALID)
            total += group.getJSONArray("members").length()
            if (total > MAX_POLICY_TOTAL_MEMBERSHIPS) throw AppFailure(ERR_BUDGET_EXCEEDED)
        }
        return ids
    }

    private fun validateTarget(
        target: JSONObject,
        mode: ValidationMode,
        groupIds: Set<String>?,
        catalogNodes: Map<Pair<String, String>, Pair<JSONObject, Boolean>>?,
        policyGroupImportVersion: Int,
    ) {
        when (requireString(target, "kind")) {
            "block", "direct", "proxy" -> requireKeys(target, setOf("kind"), setOf("kind"))
            "server" -> {
                requireKeys(target, setOf("kind", "server"), setOf("kind", "server"))
                val ref = validServerRef(target.optJSONObject("server") ?: throw AppFailure(ERR_POLICY_INVALID))
                if (catalogNodes != null) validateServerTarget(ref, catalogNodes, policyGroupImportVersion)
            }
            "group" -> {
                requireKeys(target, setOf("kind", "groupId"), setOf("kind", "groupId"))
                val gid = requireString(target, "groupId")
                if (!validPolicyId(gid)) throw AppFailure(ERR_POLICY_INVALID)
                if (groupIds != null && gid !in groupIds) throw AppFailure(ERR_REFERENCE_MISSING)
            }
            "unavailable" -> {
                requireKeys(target, setOf("kind", "reason"), setOf("kind", "reason"))
                val reason = requireString(target, "reason")
                if (reason !in VALID_UNAVAILABLE_REASONS || mode == ValidationMode.USER_EDIT) throw AppFailure(ERR_POLICY_INVALID)
            }
            else -> throw AppFailure(ERR_POLICY_INVALID)
        }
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

    fun validateRoutingPolicy(
        catalog: Catalog,
        profile: JSONObject,
        policy: JSONObject,
        mode: ValidationMode = ValidationMode.USER_EDIT,
        groupIds: Set<String>? = null,
        policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
    ): String {
        requireKeys(policy, setOf("version", "rules"), setOf("version", "rules"))
        if (requireWholeNonNegLong(policy, "version") != ROUTING_POLICY_VERSION.toLong()) throw AppFailure(ERR_POLICY_INVALID)
        val rules = policy.optJSONArray("rules") ?: throw AppFailure(ERR_POLICY_INVALID)
        if (rules.length() > MAX_POLICY_RULES) throw AppFailure(ERR_BUDGET_EXCEEDED)
        val managedSources = profile.objects("ManagedSources")
        if (managedSources.size > MAX_MANAGED_SOURCES) throw AppFailure(ERR_BUDGET_EXCEEDED)
        val routingManaged = LinkedHashSet<String>(); val dnsManaged = LinkedHashSet<String>()
        for (src in managedSources) {
            val sid = src.string("id")
            if (!validPolicyId(sid)) throw AppFailure(ERR_POLICY_INVALID)
            val ok = if (src.string("destination") == "dns") dnsManaged.add(sid) && sid !in routingManaged
            else routingManaged.add(sid) && sid !in dnsManaged
            if (!ok) throw AppFailure(ERR_POLICY_INVALID)
        }
        val nodes = catalogNodeIndex(catalog)
        val validGroups = groupIds ?: catalog.policyGroups.mapTo(LinkedHashSet()) { it.string("id") }
        val seenBuiltins = LinkedHashSet<String>(); val seenCustom = HashSet<String>(); val seenManaged = HashSet<String>()
        var totalMatchers = 0
        fun stringList(rule: JSONObject, key: String): List<String> = when (val raw = rule.opt(key)) {
            null -> emptyList()
            is JSONArray -> (0 until raw.length()).map { raw.opt(it) as? String ?: throw AppFailure(ERR_POLICY_INVALID) }
            else -> throw AppFailure(ERR_POLICY_INVALID)
        }
        for (i in 0 until rules.length()) {
            val rule = rules.optJSONObject(i) ?: throw AppFailure(ERR_POLICY_INVALID)
            when (requireString(rule, "kind")) {
                "builtin" -> {
                    requireKeys(rule, setOf("kind", "action"), setOf("kind", "action"))
                    val action = requireString(rule, "action")
                    if (action !in VALID_BUILTIN_ACTIONS || !seenBuiltins.add(action)) throw AppFailure(ERR_POLICY_INVALID)
                }
                "custom" -> {
                    requireKeys(rule, setOf("kind", "id", "target"), setOf("kind", "id", "domains", "ips", "target"))
                    val rid = requireString(rule, "id")
                    if (!validPolicyId(rid) || !seenCustom.add(rid)) throw AppFailure(ERR_POLICY_INVALID)
                    val domains = stringList(rule, "domains"); val ips = stringList(rule, "ips")
                    if (domains.isEmpty() && ips.isEmpty()) throw AppFailure(ERR_POLICY_INVALID)
                    if (domains.any { !validMatcher(it, false) } || ips.any { !validMatcher(it, true) }) throw AppFailure(ERR_POLICY_INVALID)
                    totalMatchers += domains.size + ips.size
                    if (totalMatchers > MAX_ROUTING_TARGETS) throw AppFailure(ERR_BUDGET_EXCEEDED)
                    validateTarget(rule.optJSONObject("target") ?: throw AppFailure(ERR_POLICY_INVALID), mode, validGroups, nodes, policyGroupImportVersion)
                }
                "managed" -> {
                    requireKeys(rule, setOf("kind", "sourceId", "target"), setOf("kind", "sourceId", "target"))
                    val sid = requireString(rule, "sourceId")
                    if (!validPolicyId(sid) || !seenManaged.add(sid) || sid in dnsManaged) throw AppFailure(ERR_POLICY_INVALID)
                    if (sid !in routingManaged) throw AppFailure(ERR_REFERENCE_MISSING)
                    validateTarget(rule.optJSONObject("target") ?: throw AppFailure(ERR_POLICY_INVALID), mode, validGroups, nodes, policyGroupImportVersion)
                }
                else -> throw AppFailure(ERR_POLICY_INVALID)
            }
        }
        if (seenBuiltins.size != 3 || routingManaged.any { it !in seenManaged }) throw AppFailure(ERR_POLICY_INVALID)
        val order = seenBuiltins.joinToString("-")
        val profileOrder = profile.string("RouteOrder")
        if (profileOrder.isNotEmpty() && profileOrder != order) throw AppFailure(ERR_POLICY_INVALID)
        return order
    }

    fun validateCatalogV2(catalog: Catalog, policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY) {
        val version = catalog.data.opt("version")
        val hasGroups = catalog.data.optJSONArray("policyGroups")?.let { it.length() > 0 } == true
        val hasPolicies = catalog.routes.any { it.has("policy") && !it.isNull("policy") }
        val hasBindings = catalog.data.optJSONArray("policyBindings")?.let { it.length() > 0 } == true
        if (version == CATALOG_VERSION_V1) {
            if (hasGroups || hasPolicies || hasBindings) throw AppFailure("storage_corrupt")
            return
        }
        if (version == CATALOG_VERSION_V2) requireWholeNonNegLong(catalog.data, "revision", code = "storage_corrupt")
        else throw AppFailure("storage_corrupt")
        val rawGroups = catalog.data.opt("policyGroups")
        val groups = when (rawGroups) {
            null -> emptyList()
            is JSONArray -> (0 until rawGroups.length()).map { rawGroups.optJSONObject(it) ?: throw AppFailure("storage_corrupt") }
            else -> throw AppFailure("storage_corrupt")
        }
        val groupIds = try { validatePolicyGroups(groups, ValidationMode.TRUSTED_REPAIR, catalog, policyGroupImportVersion) }
        catch (e: AppFailure) { throw if (e.code == ERR_BUDGET_EXCEEDED) AppFailure("catalog_limit") else AppFailure("storage_corrupt", e) }
        val referencedGroups = HashSet<String>()
        for (route in catalog.routes) {
            if (!route.has("policy")) continue
            val policy = route.optJSONObject("policy") ?: throw AppFailure("storage_corrupt")
            try { validateRoutingPolicy(catalog, route.getJSONObject("profile"), policy, ValidationMode.TRUSTED_REPAIR, groupIds, policyGroupImportVersion) }
            catch (e: AppFailure) { throw if (e.code == ERR_BUDGET_EXCEEDED) AppFailure("catalog_limit") else AppFailure("storage_corrupt", e) }
            policy.objects("rules").forEach { r ->
                r.optJSONObject("target")?.takeIf { it.string("kind") == "group" }?.let { referencedGroups.add(it.string("groupId")) }
            }
        }
        if (groups.any { it.getJSONArray("members").length() == 0 && it.getString("id") !in referencedGroups }) throw AppFailure("storage_corrupt")
        catalog.data.opt("policyBindings")?.let { raw ->
            if (raw !is JSONArray) throw AppFailure("storage_corrupt")
            for (i in 0 until raw.length()) {
                val entry = raw.optJSONObject(i) ?: throw AppFailure("storage_corrupt")
                val ev = entry.optJSONObject("evidence") ?: throw AppFailure("storage_corrupt")
                if (entry.optJSONObject("locator") == null || !digestPattern.matches(ev.string("identityDigest")) || !digestPattern.matches(ev.string("stableIdentityDigest"))) {
                    throw AppFailure("storage_corrupt")
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Policy resolution (`resolveRoutingPolicy`, Plan §§3.2, 3.5)
    // -----------------------------------------------------------------------

    data class ResolvedPolicyRoute(
        val routeModelV2: JSONObject,
        val policyRouting: JSONObject,
        val serverSlots: List<Pair<String, String>>,
        val groupSlots: List<String>,
        val missingManagedSources: List<String>,
        val dependencyDigest: String,
    )

    fun resolveRoutingPolicy(catalog: Catalog, route: JSONObject): ResolvedPolicyRoute {
        val profile = route.getJSONObject("profile")
        val policy = route.optJSONObject("policy") ?: materializeRoutingPolicy(profile)
        validateRoutingPolicy(catalog, profile, policy, ValidationMode.TRUSTED_REPAIR)
        val lists = route.mapObject("lists"); val legacyModel = route.mapObject("routeModel")
        val groupsById = catalog.policyGroups.associateBy { it.string("id") }
        val nodesByRef = catalogNodeIndex(catalog)
        val serverSlots = mutableListOf<Pair<String, String>>(); val serverIndex = LinkedHashMap<Pair<String, String>, Int>()
        val groupSlots = mutableListOf<String>(); val groupIndex = LinkedHashMap<String, Int>()
        fun internServer(ref: Pair<String, String>): Int = serverIndex.getOrPut(ref) { serverSlots.size.also { serverSlots.add(ref) } }
        fun internGroup(gid: String): Int = groupIndex.getOrPut(gid) {
            groupSlots.size.also {
                groupSlots.add(gid)
                groupsById[gid]?.objects("members")?.forEach { m ->
                    val s = m.getJSONObject("server"); internServer(s.getString("subscriptionId") to s.getString("nodeId"))
                }
            }
        }
        fun resolveTarget(target: JSONObject): JSONObject = when (val kind = target.getString("kind")) {
            "block", "direct", "proxy" -> obj("kind" to kind)
            "server" -> target.getJSONObject("server").let { obj("kind" to "server", "slot" to internServer(it.getString("subscriptionId") to it.getString("nodeId"))) }
            "group" -> obj("kind" to "group", "slot" to internGroup(target.getString("groupId")))
            "unavailable" -> obj("kind" to "unavailable", "reason" to target.getString("reason"))
            else -> throw AppFailure(ERR_POLICY_INVALID)
        }
        val effectiveRules = JSONArray(); val missingManaged = mutableListOf<String>()
        val builtinByAction = legacyModel.objects("rules").groupBy { it.string("action") }
        policy.objects("rules").forEachIndexed { idx, rule ->
            when (rule.getString("kind")) {
                "builtin" -> {
                    val action = rule.getString("action")
                    builtinByAction[action].orEmpty().forEachIndexed { bi, legacy ->
                        val d = legacy.optJSONArray("domains") ?: JSONArray(); val ip = legacy.optJSONArray("ips") ?: JSONArray()
                        if (d.length() > 0 || ip.length() > 0) effectiveRules.put(obj("id" to "builtin-$action-$bi",
                            "target" to obj("kind" to action), "domains" to d, "ips" to ip, "origin" to obj("kind" to "builtin", "action" to action)))
                    }
                }
                "custom" -> effectiveRules.put(obj("id" to rule.getString("id"), "target" to resolveTarget(rule.getJSONObject("target")),
                    "domains" to (rule.optJSONArray("domains") ?: JSONArray()), "ips" to (rule.optJSONArray("ips") ?: JSONArray()),
                    "origin" to obj("kind" to "custom", "index" to idx)))
                "managed" -> {
                    val sid = rule.getString("sourceId"); val t = resolveTarget(rule.getJSONObject("target"))
                    if (!lists.has(sid)) missingManaged.add(sid)
                    else (lists.optJSONArray(sid) ?: JSONArray()).takeIf { it.length() > 0 }?.let { d ->
                        effectiveRules.put(obj("id" to "managed-$sid", "target" to t, "domains" to d, "ips" to JSONArray(),
                            "origin" to obj("kind" to "managed", "sourceId" to sid)))
                    }
                }
            }
        }
        val routeModelV2 = obj("version" to ROUTE_MODEL_V2_VERSION, "rules" to effectiveRules,
            "fallbackAction" to if (profile.string("GlobalProxy", "true") == "false") "direct" else "proxy",
            "domainStrategy" to profile.string("DomainStrategy", "IPIfNonMatch")).apply {
            listOf("dnsServers", "dnsPolicy", "dnsHosts", "fakeDns").forEach { k -> if (legacyModel.has(k) && !legacyModel.isNull(k)) put(k, legacyModel.get(k)) }
        }
        val runtimeServers = JSONArray(); val depEntries = JSONArray()
        serverSlots.forEachIndexed { slot, ref ->
            val (node, _) = nodesByRef[ref] ?: throw AppFailure(ERR_REFERENCE_MISSING)
            val pref = node.string("ipPreference").ifEmpty { catalog.data.mapObject("settings").string("profilePreferredIP", "inherit") }
            runtimeServers.put(obj("slot" to slot, "server" to node.getJSONObject("config")).apply { if (pref in setOf("automatic", "ipv4", "ipv6")) put("preferredIp", pref) })
            depEntries.put(obj("sub" to ref.first, "node" to ref.second, "rev" to node.string("configurationRevision", ref.second), "ip" to pref))
        }
        val runtimeGroups = JSONArray()
        groupSlots.forEachIndexed { slot, gid ->
            val group = groupsById[gid] ?: throw AppFailure(ERR_REFERENCE_MISSING)
            val members = group.objects("members")
            val memberSlots = JSONArray(members.map { m -> m.getJSONObject("server").let { serverIndex.getValue(it.getString("subscriptionId") to it.getString("nodeId")) } })
            val entry = obj("slot" to slot, "strategy" to group.getString("strategy"), "members" to memberSlots)
            group.string("selectedMemberId").takeIf(String::isNotEmpty)?.let { sel -> members.indexOfFirst { it.string("id") == sel }.takeIf { it >= 0 }?.let { entry.put("selected", it) } }
            runtimeGroups.put(entry)
        }
        val policyRouting = obj("version" to ROUTING_POLICY_VERSION, "revision" to catalog.revision, "budgetClass" to DEVICE_CLASS,
            "servers" to runtimeServers, "groups" to runtimeGroups)
        val depDigest = sha256Hex(Catalog.canonical(obj("policy" to policy, "groups" to JSONArray(groupSlots.map { groupsById.getValue(it) }),
            "servers" to depEntries, "listRevisions" to route.mapObject("listRevisions"), "assetRevision" to route.string("assetRevision"))).toByteArray(Charsets.UTF_8))
        return ResolvedPolicyRoute(routeModelV2, policyRouting, serverSlots, groupSlots, missingManaged, depDigest)
    }

    // -----------------------------------------------------------------------
    // Typed Rust FFI wrappers (Plan §3.5)
    // -----------------------------------------------------------------------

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

    fun routingPolicyImpact(catalog: Catalog, mutation: JSONObject, uid: (String) -> Int? = { null },
        domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject =
        requirePolicyVersionMarker(domain("routingPolicyImpact", obj("policyVersion" to ROUTING_POLICY_VERSION,
            "catalog" to buildImpactSnapshot(catalog, uid), "mutation" to mutation)))

    fun reconcileRoutingPolicy(request: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject =
        requirePolicyVersionMarker(domain("reconcileRoutingPolicy", request))

    fun routingPolicyBudget(request: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject =
        requirePolicyVersionMarker(domain("routingPolicyBudget", request.copy().put("policyVersion", ROUTING_POLICY_VERSION).put("deviceClass", DEVICE_CLASS)))

    fun collectTrackedBindings(
        catalog: Catalog,
        existingBindings: List<JSONObject> = catalog.policyBindings,
        digestOf: (JSONObject) -> Pair<String, String> = { cfg -> nodeIdentityDigest(cfg) to stableNodeIdentityDigest(cfg) },
    ): List<JSONObject> {
        fun keyOf(loc: JSONObject) = when (loc.string("kind")) {
            "customRule" -> "c:${loc.string("profileId")}:${loc.string("ruleId")}"
            "managedRule" -> "m:${loc.string("profileId")}:${loc.string("sourceId")}"
            "groupMember" -> "g:${loc.string("groupId")}:${loc.string("memberId")}"
            else -> Catalog.canonical(loc)
        }
        val nodesByRef = catalogNodeIndex(catalog)
        val existing = existingBindings.associateBy { keyOf(it.getJSONObject("locator")) }
        val out = LinkedHashMap<String, JSONObject>()
        fun evidenceFor(ref: Pair<String, String>, prior: JSONObject?): JSONObject? {
            if (prior != null) {
                val ps = prior.getJSONObject("evidence").getJSONObject("server")
                if (ps.string("subscriptionId") == ref.first && ps.string("nodeId") == ref.second) return prior.getJSONObject("evidence").copy()
            }
            val (node, _) = nodesByRef[ref] ?: return null
            val (idD, stD) = digestOf(node.getJSONObject("config"))
            return obj("server" to obj("subscriptionId" to ref.first, "nodeId" to ref.second),
                "identityDigest" to idD, "stableIdentityDigest" to stD).apply {
                node.string("name").filter { !it.isISOControl() }.take(256).takeIf(String::isNotEmpty)?.let { put("label", it) }
            }
        }
        catalog.routes.forEach { route ->
            val pid = route.getString("id")
            route.optJSONObject("policy")?.objects("rules")?.forEach { rule ->
                val loc = when (rule.string("kind")) {
                    "custom" -> obj("kind" to "customRule", "profileId" to pid, "ruleId" to rule.getString("id"))
                    "managed" -> obj("kind" to "managedRule", "profileId" to pid, "sourceId" to rule.getString("sourceId"))
                    else -> return@forEach
                }
                val k = keyOf(loc); val prior = existing[k]; val t = rule.getJSONObject("target")
                when (t.string("kind")) {
                    "server" -> t.getJSONObject("server").let { s ->
                        evidenceFor(s.getString("subscriptionId") to s.getString("nodeId"), prior)?.let { out[k] = obj("locator" to loc, "evidence" to it) }
                    }
                    "unavailable" -> if (prior != null) out[k] = prior.copy()
                }
            }
        }
        val groupIds = catalog.policyGroups.mapTo(HashSet()) { it.string("id") }
        catalog.policyGroups.forEach { group ->
            val gid = group.getString("id"); val sel = group.string("selectedMemberId")
            group.objects("members").forEachIndexed { idx, m ->
                val mid = m.getString("id"); val loc = obj("kind" to "groupMember", "groupId" to gid, "memberId" to mid)
                val k = keyOf(loc); val s = m.getJSONObject("server")
                evidenceFor(s.getString("subscriptionId") to s.getString("nodeId"), existing[k])?.let { ev ->
                    out[k] = obj("locator" to loc, "evidence" to ev, "memberIndex" to idx).apply { if (mid == sel) put("wasSelected", true) }
                }
            }
        }
        existing.forEach { (k, prior) ->
            if (k !in out && prior.getJSONObject("locator").let { it.string("kind") == "groupMember" && it.string("groupId") in groupIds }) out[k] = prior.copy()
        }
        return out.values.toList()
    }

    fun buildReconcileRequest(
        catalog: Catalog,
        targetRevision: Long,
        bindings: List<JSONObject>,
        mergeEvidenceByServer: Map<Pair<String, String>, JSONObject> = emptyMap(),
        confirmations: List<JSONObject> = emptyList(),
        restoreRemaps: List<JSONObject> = emptyList(),
        policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
        digestOf: (JSONObject) -> Pair<String, String> = { cfg -> nodeIdentityDigest(cfg) to stableNodeIdentityDigest(cfg) },
    ): JSONObject {
        val nodes = JSONArray()
        catalog.sources.forEach { source ->
            val sid = source.string("id")
            fun add(node: JSONObject, hidden: Boolean) {
                val nid = node.getString("id"); val merge = mergeEvidenceByServer[sid to nid]; val cfg = node.getJSONObject("config")
                val digests by lazy { digestOf(cfg) }
                val idD = merge?.string("identityDigest").orEmpty().ifEmpty { digests.first }
                val stD = merge?.string("stableIdentityDigest").orEmpty().ifEmpty { digests.second }
                val elig = when (nodeEligibility(node, false, policyGroupImportVersion)) {
                    "chained" -> "chained"; "eligible" -> "eligible"; else -> "ineligible"
                }
                val entry = obj("server" to obj("subscriptionId" to sid, "nodeId" to nid), "hidden" to hidden,
                    "eligibility" to elig, "identityDigest" to idD, "stableIdentityDigest" to stD)
                node.string("name").filter { !it.isISOControl() }.take(256).takeIf(String::isNotEmpty)?.let { entry.put("label", it) }
                if (merge != null && merge.has("matchQuality")) {
                    entry.put("mergeEvidence", obj("matchQuality" to merge.getString("matchQuality"),
                        "ambiguous" to merge.optBoolean("ambiguous"), "unchanged" to merge.optBoolean("unchanged")).apply {
                        merge.string("previousNodeId").takeIf(String::isNotEmpty)?.let { put("previousNodeId", it) }
                    })
                }
                nodes.put(entry)
            }
            source.objects("nodes").forEach { add(it, false) }
            source.objects("hiddenNodes").forEach { add(it, true) }
        }
        val profiles = JSONArray(catalog.routes.mapNotNull { r -> r.optJSONObject("policy")?.let { obj("id" to r.getString("id"), "policy" to it) } })
        return obj("policyVersion" to ROUTING_POLICY_VERSION, "revision" to targetRevision, "catalogNodes" to nodes,
            "profiles" to profiles, "policyGroups" to JSONArray(catalog.policyGroups), "bindings" to JSONArray(bindings),
            "restoreRemaps" to JSONArray(restoreRemaps), "confirmations" to JSONArray(confirmations))
    }

    // -----------------------------------------------------------------------
    // Safe portable export (`exportRoutingProfile`, Plan §3.3)
    // -----------------------------------------------------------------------

    fun exportRoutingProfile(
        catalog: Catalog,
        routeId: String,
        mode: String = "export",
        format: String = "json",
        acceptLoss: Boolean = false,
        allowManagedSnapshot: Boolean = false,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): JSONObject {
        val route = catalog.route(routeId); val profile = route.getJSONObject("profile")
        val provider = route.string("providerSubscriptionId").takeIf(String::isNotEmpty)?.let { sid -> catalog.sources.firstOrNull { it.string("id") == sid } }
        val hideUrl = provider?.let { it.mapObject("metadata").optBoolean("hideURL") || it.objects("nodes").any { n -> n.optBoolean("hideURL") } } == true
        val restrictedUrls = catalog.sources.mapNotNull { s ->
            val r = s.mapObject("metadata").optBoolean("hideURL") || s.objects("nodes").any { it.optBoolean("hideURL") } || (s.has("url") && !s.mapObject("metadata").has("hideURL"))
            s.string("url").takeIf { r && it.isNotEmpty() }
        }.distinct()
        val lists = route.mapObject("lists"); val managedLists = JSONObject()
        profile.objects("ManagedSources").forEach { src ->
            val sid = src.string("id")
            managedLists.put(sid, if (lists.has(sid) && !lists.isNull(sid)) obj("state" to "ready", "domains" to (lists.optJSONArray(sid) ?: JSONArray())) else obj("state" to "missing"))
        }
        fun payload(reqMode: String) = obj("policyVersion" to ROUTING_POLICY_VERSION, "profile" to profile, "mode" to reqMode,
            "format" to format, "acceptLoss" to acceptLoss, "allowManagedSnapshot" to allowManagedSnapshot, "hideUrl" to hideUrl).apply {
            route.optJSONObject("policy")?.let { put("policy", it) }
            if (managedLists.length() > 0) put("managedLists", managedLists)
            if (restrictedUrls.isNotEmpty()) put("restrictedUrls", JSONArray(restrictedUrls))
        }
        if (mode == "preview") return requirePolicyVersionMarker(domain("exportRoutingProfile", payload("preview")))
        val preview = requirePolicyVersionMarker(domain("exportRoutingProfile", payload("preview")))
        if (!preview.optBoolean("representable") || preview.string("status") == "notRepresentable") {
            throw AppFailure(preview.string("refusalCode").ifEmpty { ERR_EXPORT_NOT_REPRESENTABLE })
        }
        return try { requirePolicyVersionMarker(domain("exportRoutingProfile", payload("export"))) }
        catch (e: AppFailure) { throw if (e.code == "invalid_input") AppFailure(ERR_EXPORT_NOT_REPRESENTABLE, e) else e }
    }

    // -----------------------------------------------------------------------
    // Encrypted Backup v2 & Normalized Restore (Plan §3.4)
    // -----------------------------------------------------------------------

    data class BackupV2Prepared(val exportDocument: JSONObject, val excludedUi: List<JSONObject>, val hasEligibleData: Boolean)

    private fun stringMap(source: JSONObject?): JSONObject? {
        if (source == null || source.length() == 0) return null
        val out = JSONObject()
        source.keys().forEach { k -> if (!source.isNull(k)) out.put(k, source.get(k).toString()) }
        return out.takeIf { it.length() > 0 }
    }

    fun buildBackupV2Export(catalog: Catalog): BackupV2Prepared {
        val excludedUi = mutableListOf<JSONObject>(); val excludedSubs = mutableSetOf<String>(); val subscriptions = JSONArray()
        fun pickNode(node: JSONObject) = obj("id" to node.getString("id"), "name" to node.string("name"),
            "format" to node.getString("format"), "config" to node.getJSONObject("config").copy()).apply {
            stringMap(node.optJSONObject("groupOverrides"))?.let { put("groupOverrides", it) }
            node.string("ipPreference").takeIf(String::isNotEmpty)?.let { put("ipPreference", it) }
            node.string("providerName").takeIf(String::isNotEmpty)?.let { put("providerName", it) }
            if (node.optBoolean("favorite")) put("favorite", true)
            if (node.optBoolean("hideURL")) put("hideURL", true)
        }
        catalog.sources.forEach { source ->
            val sid = source.getString("id"); val meta = source.mapObject("metadata"); val hasUrl = source.string("url").isNotEmpty()
            val hiddenFlag = meta.optBoolean("hideURL") || (source.objects("nodes") + source.objects("hiddenNodes")).any { it.optBoolean("hideURL") }
            val sharingStatus = when {
                hiddenFlag -> "sharing_disabled"
                hasUrl && !meta.has("hideURL") -> "sharing_refresh_required"
                hasUrl && source.string("status") in setOf("needsApproval", "pending") -> "unconfirmed"
                else -> "eligible"
            }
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
            routes.put(obj("id" to route.getString("id"), "profile" to route.getJSONObject("profile").copy(),
                "enabled" to route.optBoolean("enabled", true), "edited" to route.optBoolean("edited", false)).apply {
                if (psub.isNotEmpty()) {
                    put("providerSubscriptionId", psub)
                    put("providerProfile", (route.optJSONObject("original") ?: route.getJSONObject("profile")).copy())
                }
                route.optJSONObject("policy")?.let { put("policy", it.copy()) }
            })
            if (psub.isEmpty() || psub !in excludedSubs) eligibleRoutes++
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

    private fun markNormalizedForGoSealV2(normalizedCatalog: JSONObject): JSONObject = normalizedCatalog.copy().apply {
        val subs = optJSONArray("subscriptions") ?: return@apply
        for (i in 0 until subs.length()) subs.optJSONObject(i)?.put("sharingStatus", "eligible")?.put("confirmed", true)
    }

    /** Seals v1 (when no v2 policy state exists) or v2 backup using ONLY the normalized validated DTO (never raw JSON). */
    fun sealBackup(
        catalog: Catalog,
        password: String,
        policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
        invoke: (String, JSONObject) -> JSONObject = ::invokeLibXray,
    ): JSONObject {
        if (!catalog.needsBackupV2()) {
            val (rawDoc, excluded) = catalog.backup()
            val normalizedV1 = invoke("validateCatalogBackup", obj("catalog" to rawDoc)).optJSONObject("catalog") ?: throw AppFailure("invalid_backup")
            return invoke("sealCatalogBackup", obj("catalog" to normalizedV1, "password" to password))
                .put("version", BACKUP_VERSION_V1).put("excluded", JSONArray(excluded))
        }
        val prepared = buildBackupV2Export(catalog)
        if (!prepared.hasEligibleData) prepared.excludedUi.firstOrNull()?.let { throw AppFailure(it.getString("reason")) }
        val sanitized = try { sanitizeCatalogBackupV2(prepared.exportDocument, policyGroupImportVersion, domain) }
        catch (e: AppFailure) { throw if (e.code == "invalid_input") AppFailure("invalid_backup", e) else e }
        val sealed = invoke("sealCatalogBackupV2", obj("catalog" to markNormalizedForGoSealV2(sanitized.getJSONObject("catalog")),
            "password" to password, "policyGroupImportVersion" to policyGroupImportVersion))
        return obj("version" to sealed.optInt("version", BACKUP_VERSION_V2), "text" to sealed.getString("text"),
            "excluded" to JSONArray(prepared.excludedUi),
            "excludedCounts" to (sanitized.optJSONObject("excluded") ?: sealed.optJSONObject("excluded") ?: JSONObject()))
    }

    data class OpenedBackup(val version: Int, val normalizedCatalog: JSONObject, val remap: JSONObject? = null, val repair: JSONObject? = null)

    /** Opens & validates v1/v2 backup, ALWAYS returning the normalized validated DTO (remapped fresh for v2). */
    fun openBackupForRestore(
        text: String,
        password: String,
        policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
        invoke: (String, JSONObject) -> JSONObject = ::invokeLibXray,
    ): OpenedBackup {
        val opened = try {
            invoke("openCatalogBackupV2", obj("text" to text, "password" to password, "policyGroupImportVersion" to policyGroupImportVersion))
        } catch (e: AppFailure) {
            if (e.code != "unknown_method") throw e
            val rawV1 = invoke("openCatalogBackup", obj("text" to text, "password" to password)).getJSONObject("catalog")
            val normalizedV1 = invoke("validateCatalogBackup", obj("catalog" to rawV1)).optJSONObject("catalog") ?: throw AppFailure("invalid_backup")
            return OpenedBackup(BACKUP_VERSION_V1, normalizedV1)
        }
        val version = opened.optInt("version", BACKUP_VERSION_V1)
        val normalized = opened.optJSONObject("catalog") ?: throw AppFailure("invalid_backup")
        if (version == BACKUP_VERSION_V1) return OpenedBackup(BACKUP_VERSION_V1, normalized)
        if (version != BACKUP_VERSION_V2) throw AppFailure("invalid_backup")
        val validated = try { validateCatalogBackupV2(normalized, policyGroupImportVersion, remapIds = true, domain = domain) }
        catch (e: AppFailure) { throw if (e.code == "invalid_input") AppFailure("invalid_backup", e) else e }
        return OpenedBackup(BACKUP_VERSION_V2, validated.getJSONObject("catalog"), validated.optJSONObject("remap"), validated.optJSONObject("repair"))
    }

    // -----------------------------------------------------------------------
    // Repair summaries & journaled live-tunnel-safe transactions
    // -----------------------------------------------------------------------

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
            if (g.string("blockedReason").isNotEmpty() || (g.string("strategy") == "select" && g.string("selectedMemberId").isEmpty())) blocked++
        }
        return PolicyHealthSummary(pending, unavailable, blocked, empty)
    }

    fun hasNewPolicyLosses(before: Catalog, after: Catalog): Boolean {
        val b = summarizePolicyHealth(before); val a = summarizePolicyHealth(after)
        return a.pendingIdentityChanges > b.pendingIdentityChanges || a.unavailableRules > b.unavailableRules ||
            a.blockedGroups > b.blockedGroups || a.emptyGroups > b.emptyGroups
    }

    data class LiveSessionDivergence(
        val runningRevision: Long,
        val pendingRevision: Long,
        val health: PolicyHealthSummary,
        val perAppTargetsLeft: List<String> = emptyList(),
        val perAppTargetsChained: List<String> = emptyList(),
    ) {
        val usingPreviousConfig get() = true
        val affectedCount get() = health.affectedCount + perAppTargetsLeft.size + perAppTargetsChained.size
    }

    fun journalEnvelope(
        committed: JSONObject,
        pending: JSONObject? = null,
        kind: TransactionKind? = null,
        baseRevision: Long = 0L,
        targetRevision: Long = 0L,
        liveTunnel: Boolean = false,
        sourceId: String? = null,
    ): JSONObject = obj("journalVersion" to 1, "committed" to committed).apply {
        if (pending != null) {
            put("pending", pending)
            put("transaction", obj("kind" to (kind ?: TransactionKind.MUTATION).wire, "baseRevision" to baseRevision,
                "targetRevision" to targetRevision, "liveTunnel" to liveTunnel, "startedAt" to now()).apply {
                if (!sourceId.isNullOrEmpty()) put("sourceId", sourceId)
            })
        }
    }

    fun recoverJournal(saved: JSONObject): Pair<Catalog, Boolean> {
        if (saved.optInt("journalVersion") != 1) throw AppFailure("storage_corrupt")
        val committed = saved.optJSONObject("committed") ?: throw AppFailure("storage_corrupt")
        return Catalog(committed) to (saved.has("pending") || saved.has("transaction"))
    }

    data class TransactionResult(
        val committed: Catalog,
        val runtimeApplied: Boolean,
        val preservedLiveTunnel: Boolean,
        val divergence: LiveSessionDivergence?,
    )

    fun runTransaction(
        before: Catalog,
        candidate: Catalog,
        kind: TransactionKind,
        expectedRevision: Long? = null,
        sourceId: String? = null,
        liveTunnel: Boolean = false,
        runtimeChanged: Boolean = false,
        preserveLiveTunnel: Boolean = false,
        perAppLeft: List<String> = emptyList(),
        perAppChained: List<String> = emptyList(),
        validateCandidate: (Catalog) -> Unit = { it.validate() },
        saveJournal: (JSONObject) -> Unit,
        applyRuntime: (Catalog) -> Unit = {},
        rollbackRuntime: (Catalog) -> Unit = {},
    ): TransactionResult {
        if (expectedRevision != null && before.revision != expectedRevision) throw AppFailure(ERR_REVISION_CONFLICT)
        if (candidate.isV2) candidate.data.put("revision", maxOf(before.revision + 1L, candidate.revision))
        validateCandidate(candidate)
        val shouldPreserve = liveTunnel && (preserveLiveTunnel ||
            ((kind == TransactionKind.MANUAL_REFRESH || kind == TransactionKind.SCHEDULED_REFRESH) &&
                (hasNewPolicyLosses(before, candidate) || perAppLeft.isNotEmpty() || perAppChained.isNotEmpty())))
        val applyRuntimeNow = runtimeChanged && !shouldPreserve
        val needsStage = applyRuntimeNow || kind != TransactionKind.MUTATION || candidate.isV2 || before.isV2
        var staged = false; var runtimeStarted = false
        try {
            if (needsStage) {
                saveJournal(journalEnvelope(before.data, candidate.data, kind, before.revision, candidate.revision, liveTunnel, sourceId))
                staged = true
            }
            if (applyRuntimeNow) { applyRuntime(candidate); runtimeStarted = true }
            saveJournal(journalEnvelope(candidate.data))
            val divergence = if (shouldPreserve) LiveSessionDivergence(before.revision, candidate.revision, summarizePolicyHealth(candidate), perAppLeft, perAppChained) else null
            return TransactionResult(candidate, applyRuntimeNow, shouldPreserve, divergence)
        } catch (error: Exception) {
            if (runtimeStarted) runCatching { rollbackRuntime(before) }
            if (staged) runCatching { saveJournal(journalEnvelope(before.data)) }
            throw error
        }
    }
}
