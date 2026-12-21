package com.elarni

import libXray.LibXray
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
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

    /** Build-time release gate for local fixed rules and managed targets (Plan §5.1). */
    val RELEASE_FIXED_TARGETS_ENABLED: Boolean = RELEASE_CHECKPOINT.fixedTargetsEnabled

    /** Build-time release gate for local server groups and live selection (Plan §5.1). */
    val RELEASE_POLICY_GROUPS_ENABLED: Boolean = RELEASE_CHECKPOINT.policyGroupsEnabled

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
        fun supportsActivation(requireReload: Boolean = false, requireSelection: Boolean = true): Boolean =
            manifest == ROUTING_POLICY_VERSION && (!requireSelection || selection >= 1) && dns >= 1 && (!requireReload || reload >= 1)

        fun toJson() = obj(
            "manifest" to manifest, "selection" to selection, "reload" to reload,
            "dns" to dns, "clashGroupImport" to clashGroupImport,
            "releaseCheckpoint" to RELEASE_CHECKPOINT.wire,
            "fixedTargetsEnabled" to RELEASE_FIXED_TARGETS_ENABLED,
            "policyGroupsEnabled" to RELEASE_POLICY_GROUPS_ENABLED,
        )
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

    val HOST_CAPABILITIES = PolicyCapabilities(
        manifest = if (RELEASE_FIXED_TARGETS_ENABLED) ROUTING_POLICY_VERSION else 0,
        selection = if (RELEASE_POLICY_GROUPS_ENABLED) 1 else 0,
        reload = if (RELEASE_FIXED_TARGETS_ENABLED) 1 else 0,
        dns = if (RELEASE_FIXED_TARGETS_ENABLED) 1 else 0,
        clashGroupImport = RELEASE_GROUP_IMPORT_CAPABILITY,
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
        checkpoint: PolicyReleaseCheckpoint? = null,
    ): PolicyCapabilities {
        if (libXrayCaps == null || domainPolicyVersion != ROUTING_POLICY_VERSION) return PolicyCapabilities()
        fun rawCap(key: String): Int {
            val raw = libXrayCaps.opt(key)
            return if (raw is Int) raw else if (raw is Long && raw in 0..Int.MAX_VALUE) raw.toInt() else 0
        }
        fun cap(key: String, host: Int): Int = minOf(host.coerceAtLeast(0), rawCap(key).coerceAtLeast(0))
        fun manifestCap(host: Int): Int {
            val lib = rawCap("manifest")
            return if (host == ROUTING_POLICY_VERSION && lib == ROUTING_POLICY_VERSION) ROUTING_POLICY_VERSION else 0
        }
        val cp = checkpoint ?: RELEASE_CHECKPOINT
        val effectiveGroupGate = if (checkpoint != null) cp.groupImportCapability
        else minOf(releaseGroupImportVersion.coerceIn(0, 1), cp.groupImportCapability)
        val manifest = manifestCap(1)
        if (manifest != ROUTING_POLICY_VERSION) return PolicyCapabilities()
        return when (cp) {
            PolicyReleaseCheckpoint.LEGACY -> PolicyCapabilities()
            PolicyReleaseCheckpoint.FIXED -> PolicyCapabilities(
                manifest = manifest,
                selection = 0,
                reload = cap("reload", 1),
                dns = cap("dns", 1),
                clashGroupImport = 0,
            )
            PolicyReleaseCheckpoint.GROUPS -> PolicyCapabilities(
                manifest = manifest,
                selection = cap("selection", 1),
                reload = cap("reload", 1),
                dns = cap("dns", 1),
                clashGroupImport = minOf(effectiveGroupGate, cap("clashGroupImport", 1)),
            )
        }
    }

    /** Whether a profile policy document references any server group target. */
    fun policyDocumentUsesGroups(policy: JSONObject?): Boolean {
        val rules = policy?.optJSONArray("rules") ?: return false
        for (i in 0 until rules.length()) {
            val target = rules.optJSONObject(i)?.optJSONObject("target") ?: continue
            if (target.optString("kind") == "group") return true
        }
        return false
    }

    /** Whether a backup catalog v2 DTO carries local policy groups, group rules, or automatic provider groups. */
    fun backupCatalogContainsPolicyGroups(catalog: JSONObject): Boolean {
        val groups = catalog.optJSONArray("policyGroups")
        if (groups != null && groups.length() > 0) return true
        val routes = catalog.optJSONArray("routes")
        if (routes != null) {
            for (i in 0 until routes.length()) {
                if (policyDocumentUsesGroups(routes.optJSONObject(i)?.optJSONObject("policy"))) return true
            }
        }
        val subs = catalog.optJSONArray("subscriptions")
        if (subs != null) {
            for (i in 0 until subs.length()) {
                val sub = subs.optJSONObject(i) ?: continue
                for (key in listOf("nodes", "hiddenNodes")) {
                    val nodes = sub.optJSONArray(key) ?: continue
                    for (j in 0 until nodes.length()) {
                        val elarniGroups = nodes.optJSONObject(j)?.optJSONObject("config")?.optJSONArray("elarniGroups") ?: continue
                        for (k in 0 until elarniGroups.length()) {
                            if (elarniGroups.optJSONObject(k)?.optString("type") != "select") return true
                        }
                    }
                }
            }
        }
        return false
    }

    /** Whether a backup catalog v2 DTO carries any local routing policy (fixed or group). */
    fun backupCatalogContainsFixedPolicy(catalog: JSONObject): Boolean {
        val routes = catalog.optJSONArray("routes") ?: return false
        for (i in 0 until routes.length()) {
            if (routes.optJSONObject(i)?.optJSONObject("policy") != null) return true
        }
        return false
    }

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
        policyGroupImportVersion: Int = checkpoint.groupImportCapability,
    ) {
        if (backupCatalogContainsPolicyGroups(backupCatalog) && !checkpoint.policyGroupsEnabled) {
            throw AppFailure(ERR_RUNTIME_UNSUPPORTED)
        }
        if (backupCatalogContainsFixedPolicy(backupCatalog) && !checkpoint.fixedTargetsEnabled) {
            throw AppFailure(ERR_RUNTIME_UNSUPPORTED)
        }
        val subs = backupCatalog.optJSONArray("subscriptions") ?: return
        for (i in 0 until subs.length()) {
            val sub = subs.optJSONObject(i) ?: continue
            for (key in listOf("nodes", "hiddenNodes")) {
                val nodes = sub.optJSONArray(key) ?: continue
                for (j in 0 until nodes.length()) {
                    val cfg = nodes.optJSONObject(j)?.optJSONObject("config") ?: continue
                    validateElarniGroupsGate(cfg, policyGroupImportVersion)
                }
            }
        }
    }

    fun queryCapabilities(
        invoke: (String, JSONObject) -> JSONObject = ::invokeLibXray,
        releaseGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
        checkpoint: PolicyReleaseCheckpoint = RELEASE_CHECKPOINT,
    ): PolicyCapabilities {
        val raw = runCatching { invoke("policyCapabilities", JSONObject()) }.getOrNull()
        return intersectCapabilities(raw, ROUTING_POLICY_VERSION, releaseGroupImportVersion, checkpoint = checkpoint)
    }

    /** Negotiates the trusted F7 group-import capability by intersecting build checkpoint, host, domain, and linked libXray capabilities. */
    fun negotiatedGroupImportCapability(
        checkpoint: PolicyReleaseCheckpoint = RELEASE_CHECKPOINT,
        invoke: (String, JSONObject) -> JSONObject = ::invokeLibXray,
    ): Int {
        if (checkpoint.groupImportCapability <= 0) return 0
        return queryCapabilities(invoke = invoke, releaseGroupImportVersion = checkpoint.groupImportCapability, checkpoint = checkpoint).clashGroupImport
    }

    /** Host-computed trusted F7 capability version. Never read from untrusted input. */
    fun trustedPolicyGroupImportVersion(
        libXrayCaps: JSONObject? = null,
        releaseGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
        checkpoint: PolicyReleaseCheckpoint = RELEASE_CHECKPOINT,
    ): Int = if (releaseGroupImportVersion <= 0 || checkpoint.groupImportCapability <= 0) 0
    else minOf(
        releaseGroupImportVersion.coerceIn(0, 1),
        intersectCapabilities(libXrayCaps, ROUTING_POLICY_VERSION, releaseGroupImportVersion, checkpoint = checkpoint).clashGroupImport,
    )

    private val policyInvokePassThrough = setOf(
        "invalid_backup", "invalid_backup_password", "backup_failed",
        ERR_POLICY_INVALID, ERR_STRATEGY_UNSUPPORTED, ERR_RUNTIME_UNSUPPORTED,
        ERR_REVISION_CONFLICT, ERR_SESSION_CHANGED, ERR_MEMBER_UNAVAILABLE,
        "unsupported_profile", "input_too_large", "fetch_cancelled",
    )

    private val forgedCapabilityKeys = setOf("policyGroupImportVersion", "allowBuiltinProbeSubstitution", "elarniPolicy", "policyManifest")
    private val blockedClashTopLevelFields = setOf(
        "policyGroupImportVersion", "allowBuiltinProbeSubstitution", "elarniPolicy", "policyManifest",
        "proxy-providers", "rule-providers",
    )

    internal fun isAutomaticClashGroupError(errorText: String): Boolean {
        if (errorText.contains("unsupported Clash group", ignoreCase = true) ||
            errorText.contains("Clash automatic group", ignoreCase = true) ||
            errorText.contains("Clash group", ignoreCase = true) ||
            errorText.contains("invalid Clash group", ignoreCase = true) ||
            errorText.contains("clash_probe_url_consent_required", ignoreCase = true) ||
            errorText.contains("invalid or unsupported elarniGroups", ignoreCase = true) ||
            errorText.contains("unsupported policyGroupImportVersion", ignoreCase = true) ||
            errorText.contains("automatic group", ignoreCase = true)
        ) return true
        val topFieldPrefix = "unsupported Clash top-level field "
        val idx = errorText.indexOf(topFieldPrefix, ignoreCase = true)
        if (idx >= 0) {
            val field = errorText.substring(idx + topFieldPrefix.length).trim().substringBefore(' ').substringBefore(':')
            if (blockedClashTopLevelFields.any { it.equals(field, ignoreCase = true) }) return true
        }
        return false
    }

    private fun foldKey(s: String): String = buildString(s.length) {
        for (ch in s) {
            when (ch) {
                '\u017f' -> append('s')
                '\u212a' -> append('k')
                '\u0130', '\u0131' -> append('i')
                else -> append(ch.lowercaseChar())
            }
        }
    }

    private fun keyMatches(actual: String, expected: String): Boolean = foldKey(actual) == foldKey(expected)

    private fun percentDecodeUtf8(value: String): String? {
        val out = java.io.ByteArrayOutputStream(value.length)
        var i = 0; val n = value.length
        while (i < n) {
            val ch = value[i]
            if (ch == '%' && i + 2 < n) {
                val hi = Character.digit(value[i + 1], 16)
                val lo = Character.digit(value[i + 2], 16)
                if (hi >= 0 && lo >= 0) {
                    out.write((hi shl 4) or lo)
                    i += 3
                    continue
                }
            }
            if (ch.code < 0x80) out.write(ch.code)
            else out.write(ch.toString().toByteArray(Charsets.UTF_8))
            i++
        }
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
        return runCatching { decoder.decode(java.nio.ByteBuffer.wrap(out.toByteArray())).toString() }.getOrNull()
    }

    private fun decodeBase64Utf8(raw: String): String? {
        if (raw.isEmpty() || raw.length % 4 == 1) return null
        val pad = if (raw.endsWith("=")) raw else raw + "=".repeat((4 - raw.length % 4) % 4)
        val bytes = runCatching { java.util.Base64.getDecoder().decode(pad) }.getOrNull()
            ?: runCatching { java.util.Base64.getUrlDecoder().decode(pad) }.getOrNull()
            ?: return null
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
        return runCatching { decoder.decode(java.nio.ByteBuffer.wrap(bytes)).toString() }.getOrNull()
    }

    private val routingLinkPrefixes = listOf("elarni://routing/", "happ://routing/", "incy://routing/", "://routing/")

    private fun routingLinkCommand(trimmed: String): String? {
        val prefix = routingLinkPrefixes.firstOrNull { trimmed.startsWith(it, ignoreCase = true) } ?: return null
        return trimmed.substring(prefix.length)
    }

    /** Detects raw text carrying forged capability keys, proxy/rule-providers, or disabled automatic Clash/elarni group types. */
    internal fun rawInputHasDisabledClashOrForgedCap(text: String, policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY): Boolean {
        val payload = decodeRoutingPayloadJson(text)
        val keys = scanJsonKeys(payload)
        if (keys.any { k -> forgedCapabilityKeys.any { keyMatches(k, it) } }) return true
        val trimmed = payload.trimStart()
        if (policyGroupImportVersion == 0 && keys.any { keyMatches(it, "elarniGroups") }) {
            fun hasNonSelect(node: JSONObject): Boolean {
                val iter = node.keys()
                while (iter.hasNext()) {
                    val k = iter.next()
                    if (!keyMatches(k, "elarniGroups")) continue
                    val groups = node.optJSONArray(k) ?: return true
                    for (i in 0 until groups.length()) {
                        val g = groups.optJSONObject(i) ?: return true
                        val typeKey = g.keys().asSequence().firstOrNull { keyMatches(it, "type") }
                        val typeVal = typeKey?.let { g.opt(it) as? String }
                        if (typeVal != "select") return true
                    }
                }
                return false
            }
            val bad = when {
                trimmed.startsWith("{") -> runCatching { hasNonSelect(JSONObject(trimmed)) }.getOrDefault(true)
                trimmed.startsWith("[") -> runCatching {
                    val arr = JSONArray(trimmed)
                    (0 until arr.length()).any { idx -> arr.optJSONObject(idx)?.let(::hasNonSelect) == true }
                }.getOrDefault(true)
                else -> true
            }
            if (bad) return true
        }
        val rawTrimmed = text.trimStart()
        if (!rawTrimmed.startsWith("{") && !rawTrimmed.startsWith("[")) {
            if (Regex("(?mi)^(policyGroupImportVersion|allowBuiltinProbeSubstitution|elarniPolicy|policyManifest|proxy-providers|rule-providers)\\s*:").containsMatchIn(text)) {
                return true
            }
            if (policyGroupImportVersion == 0 &&
                Regex("(?mi)^proxy-groups\\s*:").containsMatchIn(text) &&
                Regex("(?mi)(^|\\{|,)\\s*type\\s*:\\s*['\"]?(url-test|fallback|load-balance|relay)['\"]?\\s*(,|$|\\})").containsMatchIn(text)
            ) {
                return true
            }
        }
        return false
    }

    /** Scans JSON object keys in raw JSON text, decoding standard and `\uXXXX` escapes without collapsing duplicates. */
    internal fun scanJsonKeys(text: String): Set<String> {
        val trimmed = text.trim()
        if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return emptySet()
        val keys = LinkedHashSet<String>()
        var i = 0; val n = trimmed.length
        while (i < n) {
            if (trimmed[i] == '"') {
                val sb = StringBuilder(); i++
                while (i < n) {
                    val c = trimmed[i++]
                    if (c == '\\' && i < n) {
                        when (val esc = trimmed[i++]) {
                            '"', '\\', '/' -> sb.append(esc)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (i + 4 <= n) {
                                    val code = trimmed.substring(i, i + 4).toIntOrNull(16)
                                    if (code != null) { sb.append(code.toChar()); i += 4 } else sb.append('u')
                                } else sb.append('u')
                            }
                            else -> sb.append(esc)
                        }
                        continue
                    }
                    if (c == '"') break
                    sb.append(c)
                }
                var j = i
                while (j < n && trimmed[j].isWhitespace()) j++
                if (j < n && trimmed[j] == ':') keys.add(sb.toString())
            } else i++
        }
        return keys
    }

    internal fun isRoutingLink(text: String): Boolean {
        val cmd = routingLinkCommand(text.trim()) ?: return false
        return listOf("add/", "onadd/", "add?data=", "onadd?data=").any { cmd.startsWith(it, ignoreCase = true) }
    }

    /** Extracts JSON from routing links (`add/`, `onadd/`, `add?data=`, `onadd?data=` across all schemes), raw JSON, or bare Base64 (matching Rust `routing.rs:517–555`). */
    internal fun decodeRoutingPayloadJson(text: String): String {
        val trimmed = text.trim()
        val cmd = routingLinkCommand(trimmed)
        if (cmd != null) {
            val decoded = when {
                cmd.startsWith("add/", ignoreCase = true) -> decodeBase64Utf8(cmd.substring(4))
                cmd.startsWith("onadd/", ignoreCase = true) -> decodeBase64Utf8(cmd.substring(6))
                cmd.startsWith("add?data=", ignoreCase = true) -> percentDecodeUtf8(cmd.substring(9))?.let(::decodeBase64Utf8)
                cmd.startsWith("onadd?data=", ignoreCase = true) -> percentDecodeUtf8(cmd.substring(11))?.let(::decodeBase64Utf8)
                else -> null
            }
            return decoded ?: trimmed
        }
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) return trimmed
        val bare = decodeBase64Utf8(trimmed)?.trim()
        if (bare != null && (bare.startsWith("{") || bare.startsWith("["))) return bare
        return trimmed
    }

    /**
     * Rejects mixed Xray/Happ JSON, bare Base64, or routing links carrying `elarniGroups` or forged capability keys
     * before `decodeRouting` (which ignores unknown fields) can silently accept them.
     */
    fun rejectUntrustedRoutingInput(text: String, policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY) {
        val payload = decodeRoutingPayloadJson(text)
        val keys = scanJsonKeys(payload)
        if (keys.isEmpty()) return
        val hasForged = keys.any { k -> forgedCapabilityKeys.any { keyMatches(k, it) } }
        val hasElarniGroups = keys.any { keyMatches(it, "elarniGroups") }
        val hasClientOutbounds = keys.any { keyMatches(it, "outbounds") }
        if (hasForged || hasElarniGroups) {
            throw AppFailure("unsupported_profile", PolicyGroupImportRefusedException("untrusted_routing_forged_or_groups"))
        }
        if (hasClientOutbounds && policyGroupImportVersion >= 0) {
            throw AppFailure("unsupported_profile", PolicyGroupImportRefusedException("mixed_client_and_routing_json"))
        }
    }

    /** Returns true when raw JSON, bare Base64, or routing link payload looks like a client Xray config or carries forbidden keys rather than a clean Happ routing profile. */
    fun looksLikeClientProfileJson(text: String): Boolean {
        val keys = scanJsonKeys(decodeRoutingPayloadJson(text))
        return keys.any { keyMatches(it, "outbounds") || keyMatches(it, "elarniGroups") ||
            forgedCapabilityKeys.any { f -> keyMatches(it, f) } }
    }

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
        // Go reads the body's directives and notices as the provider's only when it gets headers, empty ones too.
        if (headers != null) payload.put("headers", headers)
        if (allowBuiltinProbeSubstitution) payload.put("allowBuiltinProbeSubstitution", true)
        val result = try {
            invoke("importClientProfiles", payload)
        } catch (error: AppFailure) {
            if (!isCapabilityRefusal(error) &&
                (isAutomaticClashGroupError(error.message.orEmpty()) || isAutomaticClashGroupError(error.cause?.message.orEmpty()) ||
                    rawInputHasDisabledClashOrForgedCap(text, policyGroupImportVersion))
            ) {
                throw AppFailure("unsupported_profile", PolicyGroupImportRefusedException(error.cause?.message ?: error.code))
            }
            throw error
        }
        if (rawInputHasDisabledClashOrForgedCap(text, policyGroupImportVersion)) {
            throw AppFailure("unsupported_profile", PolicyGroupImportRefusedException("forged_or_disabled_clash_input"))
        }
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
        "observatory", "burstobservatory", "policy", "stats", "fakedns",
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

    /** Truncates a display label strictly to [maxBytes] UTF-8 bytes on a valid code-point boundary, stripping control characters. */
    fun truncateUtf8Label(text: String, maxBytes: Int = 256): String {
        val sb = StringBuilder()
        var used = 0; var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            val charCount = Character.charCount(cp)
            i += charCount
            if (Character.isISOControl(cp)) continue
            val utf8Len = when {
                cp <= 0x7F -> 1
                cp <= 0x7FF -> 2
                cp <= 0xFFFF -> 3
                else -> 4
            }
            if (used + utf8Len > maxBytes) break
            sb.appendCodePoint(cp)
            used += utf8Len
        }
        return sb.toString()
    }

    // Go RE2 regexp syntax check matching native/elarni-domain/src/compiler.rs:go_regexp_valid.
    private val posixClasses = setOf(
        "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph",
        "lower", "print", "punct", "space", "upper", "word", "xdigit",
    )

    internal fun goRegexpValid(pattern: String): Boolean {
        val cps = pattern.codePoints().toArray()
        if (cps.any { it in 0xD800..0xDFFF }) return false
        fun slice(from: Int, to: Int): String = String(cps, from, to - from)
        fun isOct(c: Int) = c in '0'.code..'7'.code
        fun isDec(c: Int) = c in '0'.code..'9'.code
        fun isHex(c: Int) = c in '0'.code..'9'.code || c in 'a'.code..'f'.code || c in 'A'.code..'F'.code
        fun isAsciiAlphaNum(c: Int) = c in 'a'.code..'z'.code || c in 'A'.code..'Z'.code || c in '0'.code..'9'.code
        fun escape(i: Int, inClass: Boolean): Pair<Int, Int?>? {
            if (i >= cps.size) return null
            val c = cps[i]
            return when {
                (c == 'A'.code || c == 'z'.code || c == 'b'.code || c == 'B'.code) && !inClass -> (i + 1) to null
                c == 'd'.code || c == 'D'.code || c == 's'.code || c == 'S'.code || c == 'w'.code || c == 'W'.code -> (i + 1) to null
                c == 'p'.code || c == 'P'.code -> {
                    if (i + 1 >= cps.size) return null
                    if (cps[i + 1] == '{'.code) {
                        val end = (i + 2 until cps.size).firstOrNull { cps[it] == '}'.code } ?: return null
                        val name = slice(i + 2, end).removePrefix("^")
                        if (name.isEmpty()) null else (end + 1) to null
                    } else (i + 2) to null
                }
                c in '1'.code..'7'.code && (i + 1 >= cps.size || !isOct(cps[i + 1])) -> null
                isOct(c) -> {
                    var end = i + 1
                    while (end < i + 3 && end < cps.size && isOct(cps[end])) end++
                    val v = slice(i, end).toIntOrNull(8) ?: return null
                    end to v
                }
                c == 'x'.code && i + 1 < cps.size && cps[i + 1] == '{'.code -> {
                    val end = (i + 2 until cps.size).firstOrNull { cps[it] == '}'.code } ?: return null
                    if (end == i + 2 || !(i + 2 until end).all { isHex(cps[it]) }) return null
                    val v = slice(i + 2, end).toIntOrNull(16)?.takeIf { it <= 0x10FFFF } ?: return null
                    (end + 1) to v
                }
                c == 'x'.code -> {
                    if (i + 2 >= cps.size || !isHex(cps[i + 1]) || !isHex(cps[i + 2])) return null
                    (i + 3) to slice(i + 1, i + 3).toInt(16)
                }
                c == 'a'.code -> (i + 1) to 7; c == 'f'.code -> (i + 1) to 12; c == 'n'.code -> (i + 1) to 10
                c == 'r'.code -> (i + 1) to 13; c == 't'.code -> (i + 1) to 9; c == 'v'.code -> (i + 1) to 11
                c < 128 && !isAsciiAlphaNum(c) -> (i + 1) to c
                else -> null
            }
        }
        fun classChar(i: Int): Pair<Int, Int>? {
            if (i >= cps.size) return null
            return if (cps[i] == '\\'.code) {
                val (next, value) = escape(i + 1, true) ?: return null
                value?.let { next to it }
            } else (i + 1) to cps[i]
        }
        fun parseClass(start: Int): Int? {
            var i = start
            if (i < cps.size && cps[i] == '^'.code) i++
            var first = true
            while (i < cps.size) {
                val c = cps[i]
                if (c == ']'.code && !first) return i + 1
                first = false
                if (c == '['.code && i + 1 < cps.size && cps[i + 1] == ':'.code) {
                    val end = (i + 2 until cps.size - 1).firstOrNull { cps[it] == ':'.code && cps[it + 1] == ']'.code }
                    if (end != null) {
                        val name = slice(i + 2, end).removePrefix("^")
                        if (name !in posixClasses) return null
                        i = end + 2; continue
                    }
                }
                if (c == '\\'.code && i + 1 < cps.size && cps[i + 1] in intArrayOf('d'.code, 'D'.code, 's'.code, 'S'.code, 'w'.code, 'W'.code, 'p'.code, 'P'.code)) {
                    i = escape(i + 1, true)?.first ?: return null; continue
                }
                val (next, low) = classChar(i) ?: return null
                i = next
                if (i < cps.size && cps[i] == '-'.code && i + 1 < cps.size && cps[i + 1] != ']'.code) {
                    val (next2, high) = classChar(i + 1) ?: return null
                    if (high < low) return null
                    i = next2
                }
            }
            return null
        }
        fun groupFlags(start: Int): Pair<Int, Boolean>? {
            var i = start
            val named = when {
                i + 1 < cps.size && cps[i] == 'P'.code && cps[i + 1] == '<'.code -> i + 2
                i < cps.size && cps[i] == '<'.code -> i + 1
                else -> -1
            }
            if (named >= 0) {
                val end = (named until cps.size).firstOrNull { cps[it] == '>'.code } ?: return null
                return if (end > named && (named until end).all { cps[it] == '_'.code || isAsciiAlphaNum(cps[it]) }) (end + 1) to true else null
            }
            var negated = false; var flagSinceSign = false
            while (i < cps.size) {
                when (val ch = cps[i]) {
                    'i'.code, 'm'.code, 's'.code, 'U'.code -> flagSinceSign = true
                    '-'.code -> if (!negated) { negated = true; flagSinceSign = false } else return null
                    ':'.code, ')'.code -> return if (!negated || flagSinceSign) (i + 1) to (ch == ':'.code) else null
                    else -> return null
                }
                i++
            }
            return null
        }
        fun counted(start: Int): Pair<Boolean, Int?> {
            var i = start
            fun readNum(): Long? {
                val s = i
                while (i < cps.size && isDec(cps[i])) i++
                return if (i > s) slice(s, i).toLongOrNull() ?: Long.MAX_VALUE else null
            }
            val min = readNum() ?: return true to null
            val max = if (i < cps.size && cps[i] == ','.code) {
                i++
                if (i < cps.size && cps[i] == '}'.code) null else readNum() ?: return true to null
            } else min
            if (i >= cps.size || cps[i] != '}'.code) return true to null
            if (min > 1000L || (max != null && (max > 1000L || max < min))) return false to null
            return true to (i + 1)
        }
        var depth = 0; var last = 0 // 0=Nothing, 1=Operand, 2=Repeat, 3=Lazy
        var i = 0
        while (i < cps.size) {
            when (cps[i]) {
                '\\'.code -> if (i + 1 < cps.size && cps[i + 1] == 'Q'.code) {
                    val restStart = i + 2
                    val end = (restStart until cps.size - 1).firstOrNull { cps[it] == '\\'.code && cps[it + 1] == 'E'.code } ?: cps.size
                    if (end > restStart) last = 1
                    i = if (end < cps.size) end + 2 else cps.size
                    continue
                } else {
                    i = escape(i + 1, false)?.first ?: return false
                    last = 1; continue
                }
                '['.code -> { i = parseClass(i + 1) ?: return false; last = 1; continue }
                '('.code -> if (i + 1 < cps.size && cps[i + 1] == '?'.code) {
                    val (next, opens) = groupFlags(i + 2) ?: return false
                    if (opens) depth++
                    last = 0; i = next; continue
                } else { depth++; last = 0 }
                ')'.code -> { if (depth == 0) return false; depth--; last = 1 }
                '|'.code -> last = 0
                '*'.code, '+'.code, '?'.code -> {
                    last = if (last == 1) 2 else if (last == 2 && cps[i] == '?'.code) 3 else return false
                }
                '{'.code -> {
                    val (ok, next) = counted(i + 1)
                    if (!ok) return false
                    if (next != null) {
                        if (last != 1) return false
                        last = 2; i = next; continue
                    } else last = 1
                }
                else -> last = 1
            }
            i++
        }
        return depth == 0
    }

    private fun validStrictIpv4(host: String): Boolean {
        val parts = host.split('.')
        if (parts.size != 4) return false
        return parts.all { p -> p.length in 1..3 && p.all { it in '0'..'9' } && (p.length == 1 || p[0] != '0') && p.toInt() in 0..255 }
    }

    /** Strict RFC 4291 IPv6 check matching Rust `std::net::Ipv6Addr::from_str` (rejects leading-zero IPv4 tails, >4-digit hex groups, invalid `::`). */
    private fun validStrictIpv6(host: String): Boolean {
        if (':' !in host || !Regex("^[0-9a-fA-F:.]+$").matches(host) || ":::" in host) return false
        fun isHexGroup(g: String) = g.length in 1..4 && g.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
        fun countSlots(groups: List<String>, allowTrailingIpv4: Boolean): Int {
            var slots = 0
            for (idx in groups.indices) {
                val g = groups[idx]
                if (g.isEmpty()) return -1
                if ('.' in g) {
                    if (!allowTrailingIpv4 || idx != groups.lastIndex || !validStrictIpv4(g)) return -1
                    slots += 2
                } else {
                    if (!isHexGroup(g)) return -1
                    slots += 1
                }
            }
            return slots
        }
        val firstDouble = host.indexOf("::")
        if (firstDouble < 0) {
            return countSlots(host.split(':'), allowTrailingIpv4 = true) == 8
        }
        if (host.indexOf("::", firstDouble + 2) >= 0) return false
        val left = host.substring(0, firstDouble)
        val right = host.substring(firstDouble + 2)
        val leftSlots = if (left.isEmpty()) 0 else countSlots(left.split(':'), allowTrailingIpv4 = false)
        if (leftSlots < 0) return false
        val rightSlots = if (right.isEmpty()) 0 else countSlots(right.split(':'), allowTrailingIpv4 = true)
        if (rightSlots < 0) return false
        return leftSlots + rightSlots <= 7
    }

    /** Closed domain/IP matcher check matching native/elarni-domain/src/policy.rs (`validate_domain_matcher` / `validate_ip_matcher`). */
    internal fun validMatcher(text: String, isIp: Boolean): Boolean {
        val bytes = text.toByteArray(Charsets.UTF_8)
        if (bytes.isEmpty() || bytes.size > MAX_POLICY_MATCHER_BYTES || text.any { it.isWhitespace() || it.isISOControl() }) return false
        val bare = text.trimStart('!')
        if (bare.startsWith("dotless:")) {
            val sub = bare.removePrefix("dotless:")
            if ('.' in sub || !goRegexpValid("^[^.]*$sub[^.]*$")) return false
            if (!isIp && text.startsWith("dotless:")) return true
        }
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
        if (!isIp) {
            if (text.startsWith("regexp:")) {
                val pattern = text.removePrefix("regexp:")
                return pattern.isNotEmpty() && goRegexpValid(pattern)
            }
            if (text.startsWith("domain:")) {
                if (text.removePrefix("domain:").trimStart('.').isEmpty()) return false
            } else if (text.startsWith("full:")) {
                if (text.removePrefix("full:").isEmpty()) return false
            } else if (text.startsWith("keyword:")) {
                if (text.removePrefix("keyword:").isEmpty()) return false
            }
            val isExt = bare.startsWith("ext:") || bare.startsWith("ext-domain:") || bare.startsWith("ext-site:")
            if (bare.startsWith("geoip:") || bare.startsWith("ext-ip:") || "://" in text || '\\' in text || (!isExt && '/' in text)) {
                return false
            }
            return true
        }
        if (bare.startsWith("geoip:") || bare.startsWith("ext:") || bare.startsWith("ext-ip:")) return true
        val parts = bare.split('/')
        if (parts.size > 2 || parts[0].isEmpty()) return false
        val host = parts[0]
        val isIpv4 = if (':' !in host) {
            if (!validStrictIpv4(host)) return false
            true
        } else {
            if (!validStrictIpv6(host)) return false
            val inet = runCatching { InetAddress.getByName(host) }.getOrNull() ?: return false
            inet is Inet4Address // Java returns Inet4Address for IPv4-mapped IPv6 ::ffff:a.b.c.d, matching Xray/Rust!
        }
        if (parts.size == 1) return true
        val prefixStr = parts[1]
        if (prefixStr.isEmpty() || !prefixStr.all { it in '0'..'9' }) return false
        val prefix = prefixStr.toIntOrNull() ?: return false
        return prefix in 0..(if (isIpv4) 32 else 128)
    }

    private fun nodeEligibility(node: JSONObject, hidden: Boolean, policyGroupImportVersion: Int): String {
        if (hidden) return "hidden"
        if (node.string("format") != "xrayProfile") return "ineligible"
        val cfg = node.optJSONObject("config") ?: return "ineligible"
        if (runCatching { validateElarniGroupsGate(cfg, policyGroupImportVersion) }.isFailure) return "ineligible"
        if (hasElarniGroupCycle(cfg)) return "cycle"
        val (resolved, groupErr) = PolicyPickerHelper.resolveStaticGroupSelections(cfg)
        if (groupErr != null || resolved == null) return if (groupErr == "cycle") "cycle" else "ineligible"
        val first = resolved.objects("outbounds").firstOrNull()
        if (first != null) {
            when (PolicyPickerHelper.outboundChainError(first)) {
                "chained" -> return "chained"
                "unsupported" -> return "ineligible"
            }
        }
        if (Catalog.dialsThrough(resolved)) return "chained"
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
        userEditedGroupIds: Set<String>? = null,
    ): Set<String> {
        if (groups.size > MAX_POLICY_GROUPS) throw AppFailure(ERR_BUDGET_EXCEEDED)
        val nodes = catalog?.let(::catalogNodeIndex)
        val ids = LinkedHashSet<String>(); var total = 0
        for (group in groups) {
            val gid = group.string("id")
            val effectiveMode = if (userEditedGroupIds != null && gid !in userEditedGroupIds) ValidationMode.TRUSTED_REPAIR else mode
            validatePolicyGroup(group, effectiveMode, nodes, policyGroupImportVersion)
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
        preservedUnavailableReason: String? = null,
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
                val preserved = preservedUnavailableReason != null && preservedUnavailableReason == reason
                if (reason !in VALID_UNAVAILABLE_REASONS || (mode == ValidationMode.USER_EDIT && !preserved)) {
                    throw AppFailure(ERR_POLICY_INVALID)
                }
            }
            else -> throw AppFailure(ERR_POLICY_INVALID)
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

    fun validateRoutingPolicy(
        catalog: Catalog,
        profile: JSONObject,
        policy: JSONObject,
        mode: ValidationMode = ValidationMode.USER_EDIT,
        groupIds: Set<String>? = null,
        policyGroupImportVersion: Int = RELEASE_GROUP_IMPORT_CAPABILITY,
        previousPolicy: JSONObject? = null,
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
        val preservedUnavailable = unavailableRuleReasons(previousPolicy)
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
                    validateTarget(
                        rule.optJSONObject("target") ?: throw AppFailure(ERR_POLICY_INVALID),
                        mode, validGroups, nodes, policyGroupImportVersion,
                        preservedUnavailableReason = preservedUnavailable["c:$rid"],
                    )
                }
                "managed" -> {
                    requireKeys(rule, setOf("kind", "sourceId", "target"), setOf("kind", "sourceId", "target"))
                    val sid = requireString(rule, "sourceId")
                    if (!validPolicyId(sid) || !seenManaged.add(sid) || sid in dnsManaged) throw AppFailure(ERR_POLICY_INVALID)
                    if (sid !in routingManaged) throw AppFailure(ERR_REFERENCE_MISSING)
                    validateTarget(
                        rule.optJSONObject("target") ?: throw AppFailure(ERR_POLICY_INVALID),
                        mode, validGroups, nodes, policyGroupImportVersion,
                        preservedUnavailableReason = preservedUnavailable["m:$sid"],
                    )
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

    data class PolicySlotMap(
        val revision: Long,
        val serverSlots: List<Pair<String, String>>,
        val groupIds: List<String>,
        val groupMemberIds: List<List<String>>,
        val groupMemberServers: List<List<Pair<String, String>>>,
        val fixedRuleServersByIndex: Map<Int, Pair<String, String>> = emptyMap(),
        val backupFixedRuleServers: Map<Int, Map<Int, Pair<String, String>>> = emptyMap(),
    ) {
        fun groupSlot(groupId: String): Int = groupIds.indexOf(groupId)
        fun memberSlot(groupSlot: Int, memberId: String): Int =
            groupMemberIds.getOrNull(groupSlot)?.indexOf(memberId) ?: -1
        fun memberId(groupSlot: Int, memberSlot: Int): String? =
            groupMemberIds.getOrNull(groupSlot)?.getOrNull(memberSlot)
        fun serverFor(groupSlot: Int, memberSlot: Int): Pair<String, String>? =
            groupMemberServers.getOrNull(groupSlot)?.getOrNull(memberSlot)
    }

    /** Shared deterministic slot allocator across primary and backup policy routes compiled into one `compileProfile` closure. */
    class PolicySlotInterner(private val catalog: Catalog, val revision: Long = catalog.revision) {
        private val groupsById = catalog.policyGroups.associateBy { it.string("id") }
        private val nodesByRef = catalogNodeIndex(catalog)
        val serverSlots = mutableListOf<Pair<String, String>>()
        private val serverIndex = LinkedHashMap<Pair<String, String>, Int>()
        val groupSlots = mutableListOf<String>()
        private val groupIndex = LinkedHashMap<String, Int>()
        private val fixedRuleServersByIndex = LinkedHashMap<Int, Pair<String, String>>()
        private val backupFixedRuleServers = LinkedHashMap<Int, LinkedHashMap<Int, Pair<String, String>>>()

        fun internServer(ref: Pair<String, String>): Int = serverIndex.getOrPut(ref) { serverSlots.size.also { serverSlots.add(ref) } }

        fun recordFixedRuleServer(ruleIndex: Int, ref: Pair<String, String>) {
            fixedRuleServersByIndex[ruleIndex] = ref
        }

        fun recordBackupFixedRuleServer(candidateIndex: Int, ruleIndex: Int, ref: Pair<String, String>) {
            backupFixedRuleServers.getOrPut(candidateIndex) { LinkedHashMap() }[ruleIndex] = ref
        }

        fun internGroup(gid: String): Int = groupIndex.getOrPut(gid) {
            groupSlots.size.also {
                groupSlots.add(gid)
                groupsById[gid]?.objects("members")?.forEach { m ->
                    val s = m.getJSONObject("server")
                    internServer(s.getString("subscriptionId") to s.getString("nodeId"))
                }
            }
        }

        fun resolveTarget(target: JSONObject): JSONObject = when (val kind = target.getString("kind")) {
            "block", "direct", "proxy" -> obj("kind" to kind)
            "server" -> target.getJSONObject("server").let {
                obj("kind" to "server", "slot" to internServer(it.getString("subscriptionId") to it.getString("nodeId")))
            }
            "group" -> obj("kind" to "group", "slot" to internGroup(target.getString("groupId")))
            "unavailable" -> obj("kind" to "unavailable", "reason" to target.getString("reason"))
            else -> throw AppFailure(ERR_POLICY_INVALID)
        }

        fun buildPolicyRouting(): Triple<JSONObject, PolicySlotMap, JSONArray> {
            val runtimeServers = JSONArray(); val depEntries = JSONArray()
            val settings = catalog.data.mapObject("settings")
            val validPrefs = setOf("automatic", "ipv4", "ipv6")
            serverSlots.forEachIndexed { slot, ref ->
                val (node, _) = nodesByRef[ref] ?: throw AppFailure(ERR_REFERENCE_MISSING)
                // Resolve each policy server's own effective IP preference (node -> profilePreferredIP ->
                // app preferredIP -> automatic) so Rust never inherits the primary server's per-node override.
                val pref = node.string("ipPreference").takeIf { it in validPrefs }
                    ?: settings.string("profilePreferredIP", "inherit").takeIf { it in validPrefs }
                    ?: settings.string("preferredIP", "automatic").takeIf { it in validPrefs }
                    ?: "automatic"
                runtimeServers.put(obj("slot" to slot, "server" to node.getJSONObject("config"), "preferredIp" to pref))
                depEntries.put(obj("sub" to ref.first, "node" to ref.second, "rev" to node.string("configurationRevision", ref.second), "ip" to pref))
            }
            val runtimeGroups = JSONArray()
            val groupMemberIds = ArrayList<List<String>>(groupSlots.size)
            val groupMemberServers = ArrayList<List<Pair<String, String>>>(groupSlots.size)
            groupSlots.forEachIndexed { slot, gid ->
                val group = groupsById[gid] ?: throw AppFailure(ERR_REFERENCE_MISSING)
                val members = group.objects("members")
                val mIds = members.map { it.string("id") }
                val mServers = members.map { m -> m.getJSONObject("server").let { it.getString("subscriptionId") to it.getString("nodeId") } }
                groupMemberIds.add(mIds)
                groupMemberServers.add(mServers)
                val memberSlots = JSONArray(mServers.map { serverIndex.getValue(it) })
                val entry = obj("slot" to slot, "strategy" to group.getString("strategy"), "members" to memberSlots)
                group.string("selectedMemberId").takeIf(String::isNotEmpty)?.let { sel ->
                    mIds.indexOf(sel).takeIf { it >= 0 }?.let { entry.put("selected", it) }
                }
                runtimeGroups.put(entry)
            }
            val policyRouting = obj(
                "version" to ROUTING_POLICY_VERSION, "revision" to revision, "budgetClass" to DEVICE_CLASS,
                "servers" to runtimeServers, "groups" to runtimeGroups,
            )
            val slotMap = PolicySlotMap(
                revision,
                serverSlots.toList(),
                groupSlots.toList(),
                groupMemberIds,
                groupMemberServers,
                LinkedHashMap(fixedRuleServersByIndex),
                backupFixedRuleServers.mapValues { (_, v) -> LinkedHashMap(v) },
            )
            return Triple(policyRouting, slotMap, depEntries)
        }
    }

    data class ResolvedPolicyRoute(
        val routeModelV2: JSONObject,
        val policyRouting: JSONObject,
        val serverSlots: List<Pair<String, String>>,
        val groupSlots: List<String>,
        val missingManagedSources: List<String>,
        val dependencyDigest: String,
        val slotMap: PolicySlotMap,
    )

    fun resolveRoutingPolicy(
        catalog: Catalog,
        route: JSONObject,
        interner: PolicySlotInterner? = null,
        revisionOverride: Long? = null,
        backupCandidateIndex: Int? = null,
    ): ResolvedPolicyRoute {
        val profile = route.optJSONObject("profile") ?: JSONObject()
        val policy = route.optJSONObject("policy") ?: materializeRoutingPolicy(profile)
        validateRoutingPolicy(catalog, profile, policy, ValidationMode.TRUSTED_REPAIR)
        val lists = route.mapObject("lists"); val legacyModel = route.mapObject("routeModel")
        val groupsById = catalog.policyGroups.associateBy { it.string("id") }
        val slots = interner ?: PolicySlotInterner(catalog, revisionOverride ?: catalog.revision)
        val effectiveRules = JSONArray(); val missingManaged = mutableListOf<String>()
        // `mergeManagedRouting` emits 0..3 base profile builtin rules first, then appends one rule per
        // non-DNS managed source with non-empty `lists[sid]`. Strip those trailing managed rules so builtin
        // rules are never duplicated or assigned colliding `origin.index` values.
        val nonEmptyManagedRoutingCount = profile.objects("ManagedSources").count { src ->
            src.string("destination") != "dns" && (lists.optJSONArray(src.string("id"))?.length() ?: 0) > 0
        }
        val legacyRules = legacyModel.objects("rules")
        val baseLegacyRules = if (nonEmptyManagedRoutingCount > 0 && legacyRules.size >= nonEmptyManagedRoutingCount) {
            legacyRules.dropLast(nonEmptyManagedRoutingCount)
        } else legacyRules
        val builtinByAction = baseLegacyRules.groupBy { it.string("action") }
        policy.objects("rules").forEachIndexed { idx, rule ->
            when (rule.getString("kind")) {
                "builtin" -> {
                    val action = rule.getString("action")
                    val domains = JSONArray(); val ips = JSONArray()
                    builtinByAction[action].orEmpty().forEach { legacy ->
                        legacy.optJSONArray("domains")?.let { arr -> for (i in 0 until arr.length()) domains.put(arr.get(i)) }
                        legacy.optJSONArray("ips")?.let { arr -> for (i in 0 until arr.length()) ips.put(arr.get(i)) }
                    }
                    if (domains.length() > 0 || ips.length() > 0) {
                        effectiveRules.put(obj(
                            "id" to "builtin:$action",
                            "target" to obj("kind" to action),
                            "domains" to domains,
                            "ips" to ips,
                            "origin" to obj("kind" to "builtin", "action" to action, "index" to idx),
                        ))
                    }
                }
                "custom" -> {
                    val rawTarget = rule.getJSONObject("target")
                    if (rawTarget.string("kind") == "server") {
                        rawTarget.optJSONObject("server")?.let { s ->
                            val ref = s.getString("subscriptionId") to s.getString("nodeId")
                            if (backupCandidateIndex == null) slots.recordFixedRuleServer(idx, ref)
                            else slots.recordBackupFixedRuleServer(backupCandidateIndex, idx, ref)
                        }
                    }
                    effectiveRules.put(obj(
                        "id" to rule.getString("id"),
                        "target" to slots.resolveTarget(rawTarget),
                        "domains" to (rule.optJSONArray("domains") ?: JSONArray()),
                        "ips" to (rule.optJSONArray("ips") ?: JSONArray()),
                        "origin" to obj("kind" to "custom", "index" to idx),
                    ))
                }
                "managed" -> {
                    val sid = rule.getString("sourceId")
                    if (!lists.has(sid)) {
                        missingManaged.add(sid)
                    } else (lists.optJSONArray(sid) ?: JSONArray()).takeIf { it.length() > 0 }?.let { d ->
                        val rawTarget = rule.getJSONObject("target")
                        if (rawTarget.string("kind") == "server") {
                            rawTarget.optJSONObject("server")?.let { s ->
                                val ref = s.getString("subscriptionId") to s.getString("nodeId")
                                if (backupCandidateIndex == null) slots.recordFixedRuleServer(idx, ref)
                                else slots.recordBackupFixedRuleServer(backupCandidateIndex, idx, ref)
                            }
                        }
                        val t = slots.resolveTarget(rawTarget)
                        effectiveRules.put(obj(
                            "id" to "managed:$sid",
                            "target" to t,
                            "domains" to d,
                            "ips" to JSONArray(),
                            "origin" to obj("kind" to "managed", "sourceId" to sid, "index" to idx),
                        ))
                    }
                }
            }
        }
        val routeModelV2 = obj(
            "version" to ROUTE_MODEL_V2_VERSION,
            "rules" to effectiveRules,
            "fallbackAction" to legacyModel.string("fallbackAction").ifEmpty {
                if (profile.string("GlobalProxy", "true") == "false") "direct" else "proxy"
            },
            "domainStrategy" to legacyModel.string("domainStrategy").ifEmpty {
                profile.string("DomainStrategy", "IPIfNonMatch")
            },
        ).apply {
            listOf("dnsServers", "dnsPolicy", "staticHosts", "fakeDns").forEach { k ->
                if (legacyModel.has(k) && !legacyModel.isNull(k)) {
                    stripNullFields(legacyModel.get(k))?.let { put(k, it) }
                }
            }
        }
        val (policyRouting, slotMap, depEntries) = slots.buildPolicyRouting()
        val depDigest = sha256Hex(Catalog.canonical(obj(
            "policy" to policy,
            "groups" to JSONArray(slots.groupSlots.map { groupsById.getValue(it) }),
            "servers" to depEntries,
            "listRevisions" to route.mapObject("listRevisions"),
            "assetRevision" to route.string("assetRevision"),
        )).toByteArray(Charsets.UTF_8))
        return ResolvedPolicyRoute(routeModelV2, policyRouting, slots.serverSlots.toList(), slots.groupSlots.toList(), missingManaged, depDigest, slotMap)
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

    /** Evaluates one or more policy mutations together, recomputing combined group member loss and
     *  blocking/resolution status across the full batch so deleting all members of a fallback/url-test
     *  group at once accurately reports `wouldEmptyGroup=true`, `wouldBlockGroup=true`, and `requiresResolution=true`. */
    fun routingPolicyImpactBatch(
        catalog: Catalog,
        mutations: List<JSONObject>,
        uid: (String) -> Int? = { null },
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): JSONObject {
        if (mutations.isEmpty()) {
            return obj(
                "policyVersion" to ROUTING_POLICY_VERSION, "revision" to catalog.revision,
                "hasImpact" to false, "requiresResolution" to false,
                "affectedProfiles" to JSONArray(), "affectedGroups" to JSONArray(),
                "affectedPerApp" to JSONArray(), "affectedAssignments" to JSONArray(),
            )
        }
        if (mutations.size == 1) return routingPolicyImpact(catalog, mutations.single(), uid, domain)
        val reports = mutations.map { routingPolicyImpact(catalog, it, uid, domain) }
        val profiles = LinkedHashMap<String, JSONObject>()
        val groups = LinkedHashMap<String, JSONObject>()
        val perApp = LinkedHashMap<String, JSONObject>()
        val assignments = LinkedHashMap<String, JSONObject>()
        var hasImpact = false; var requiresResolution = false; var blockingError: String? = null
        reports.forEach { r ->
            if (r.optBoolean("hasImpact")) hasImpact = true
            if (r.optBoolean("requiresResolution")) requiresResolution = true
            if (blockingError == null && r.string("blockingError").isNotEmpty()) blockingError = r.string("blockingError")
            r.objects("affectedProfiles").forEach { p ->
                val pid = p.string("profileId") + ":" + p.optBoolean("isProviderOriginal")
                val existing = profiles[pid]
                if (existing == null) profiles[pid] = p.copy()
                else {
                    val mergedRules = (existing.objects("affectedRules") + p.objects("affectedRules"))
                        .distinctBy { "${it.string("ruleKind")}:${it.string("ruleId")}:${it.string("sourceId")}:${it.optInt("position")}" }
                    existing.put("affectedRules", JSONArray(mergedRules))
                }
            }
            r.objects("affectedGroups").forEach { g ->
                val gid = g.string("groupId")
                val existing = groups[gid]
                if (existing == null) groups[gid] = g.copy()
                else {
                    val memberIds = (existing.strings("affectedMemberIds") + g.strings("affectedMemberIds")).distinct()
                    existing.put("affectedMemberIds", JSONArray(memberIds))
                    if (g.optBoolean("selectedMemberAffected")) existing.put("selectedMemberAffected", true)
                    if (g.optBoolean("wouldEmptyGroup")) existing.put("wouldEmptyGroup", true)
                    if (g.optBoolean("wouldBlockGroup")) existing.put("wouldBlockGroup", true)
                }
            }
            r.objects("affectedPerApp").forEach { perApp[it.string("appId")] = it.copy() }
            r.objects("affectedAssignments").forEach { assignments["${it.string("subscriptionId")}:${it.string("profileId")}"] = it.copy() }
        }
        // Recompute combined remaining members & blocking state for each affected group across the full batch.
        val groupsById = catalog.policyGroups.associateBy { it.string("id") }
        val blockedGroupIds = HashSet<String>()
        groups.forEach { (gid, entry) ->
            val orig = groupsById[gid]
            val removedIds = entry.strings("affectedMemberIds").toSet()
            if (orig != null) {
                val total = orig.objects("members").size
                val strategy = orig.string("strategy", entry.string("strategy", "select"))
                val selectedId = orig.string("selectedMemberId")
                val selectedAffected = entry.optBoolean("selectedMemberAffected") || (selectedId.isNotEmpty() && selectedId in removedIds)
                val remaining = (total - removedIds.size).coerceAtLeast(0)
                val wouldEmpty = remaining == 0
                val wouldBlock = wouldEmpty || (strategy == "select" && selectedAffected)
                val consequence = when {
                    wouldEmpty -> "becomesEmptyBlocked"
                    strategy == "select" && selectedAffected -> "selectedMemberLostBlocked"
                    else -> "continuesWithRemainingMembers"
                }
                entry.put("remainingMemberCount", remaining)
                entry.put("wouldEmptyGroup", wouldEmpty)
                entry.put("wouldBlockGroup", wouldBlock)
                entry.put("selectedMemberAffected", selectedAffected)
                entry.put("consequence", consequence)
            }
            if (entry.optBoolean("wouldBlockGroup")) {
                blockedGroupIds.add(gid)
                requiresResolution = true
                hasImpact = true
            }
        }
        if (blockedGroupIds.isNotEmpty()) {
            // Upgrade viaGroup rule consequences on already-collected profiles.
            profiles.values.forEach { p ->
                val updated = JSONArray()
                p.objects("affectedRules").forEach { rule ->
                    val next = rule.copy()
                    if (next.string("referenceKind") == "viaGroup" && next.string("groupId") in blockedGroupIds) {
                        next.put("requiresDecision", true).put("consequence", "groupBecomesBlocked")
                    }
                    updated.put(next)
                }
                p.put("affectedRules", updated)
            }
            // Also ensure every catalog profile referencing a newly blocked group is reported.
            catalog.routes.forEach { route ->
                val pid = route.string("id")
                val policy = route.optJSONObject("policy") ?: return@forEach
                val extraRules = mutableListOf<JSONObject>()
                policy.objects("rules").forEachIndexed { pos, rule ->
                    val target = rule.optJSONObject("target") ?: return@forEach
                    if (target.string("kind") != "group") return@forEach
                    val gid = target.string("groupId")
                    if (gid !in blockedGroupIds) return@forEach
                    val kind = rule.string("kind")
                    extraRules += obj(
                        "ruleKind" to kind, "position" to pos, "referenceKind" to "viaGroup",
                        "groupId" to gid, "requiresDecision" to true, "consequence" to "groupBecomesBlocked",
                    ).apply {
                        if (kind == "custom") put("ruleId", rule.string("id"))
                        if (kind == "managed") put("sourceId", rule.string("sourceId"))
                    }
                }
                if (extraRules.isNotEmpty()) {
                    val key = "$pid:false"
                    val existing = profiles[key]
                    if (existing == null) {
                        profiles[key] = obj(
                            "profileId" to pid, "enabled" to route.optBoolean("enabled", true),
                            "isProviderOriginal" to false, "ownedByRemovedSubscription" to false,
                            "affectedRules" to JSONArray(extraRules),
                        )
                    } else {
                        val merged = (existing.objects("affectedRules") + extraRules)
                            .distinctBy { "${it.string("ruleKind")}:${it.string("ruleId")}:${it.string("sourceId")}:${it.optInt("position")}" }
                        existing.put("affectedRules", JSONArray(merged))
                    }
                }
            }
        }
        return obj(
            "policyVersion" to ROUTING_POLICY_VERSION,
            "revision" to catalog.revision,
            "hasImpact" to hasImpact,
            "requiresResolution" to requiresResolution,
            "affectedProfiles" to JSONArray(profiles.values),
            "affectedGroups" to JSONArray(groups.values),
            "affectedPerApp" to JSONArray(perApp.values),
            "affectedAssignments" to JSONArray(assignments.values),
        ).apply {
            if (blockingError != null) put("blockingError", blockingError)
        }
    }

    fun reconcileRoutingPolicy(request: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject =
        requirePolicyVersionMarker(domain("reconcileRoutingPolicy", request))

    fun routingPolicyBudget(request: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject =
        requirePolicyVersionMarker(domain("routingPolicyBudget", request.copy().put("policyVersion", ROUTING_POLICY_VERSION).put("deviceClass", DEVICE_CLASS)))

    /** Builds a Rust `PolicyBudgetRequest` (`deviceClass = "android"`) for one route's active policy closure. */
    fun buildPolicyBudgetRequest(catalog: Catalog, route: JSONObject): JSONObject {
        val resolved = resolveRoutingPolicy(catalog, route)
        val policy = route.optJSONObject("policy") ?: materializeRoutingPolicy(route.getJSONObject("profile"))
        val groupsById = catalog.policyGroups.associateBy { it.string("id") }
        val nodesByRef = catalogNodeIndex(catalog)
        val lists = route.mapObject("lists")
        val directServers = mutableListOf<Pair<String, String>>()
        val reachableGroupIds = LinkedHashSet<String>()
        policy.objects("rules").forEach { rule ->
            // Match Rust `policy_budget.rs:1563–1570`: verified empty managed lists emit zero effective rules
            // and are NOT counted as reachable; unfetched/missing lists remain conservatively counted.
            if (rule.string("kind") == "managed") {
                val sid = rule.string("sourceId")
                if (lists.has(sid) && (lists.optJSONArray(sid)?.length() ?: -1) == 0) return@forEach
            }
            val t = rule.optJSONObject("target") ?: return@forEach
            when (t.string("kind")) {
                "server" -> t.optJSONObject("server")?.let { s -> directServers.add(s.getString("subscriptionId") to s.getString("nodeId")) }
                "group" -> reachableGroupIds.add(t.getString("groupId"))
            }
        }
        val reachableGroups = JSONArray()
        val allServers = LinkedHashSet<Pair<String, String>>(directServers)
        reachableGroupIds.forEach { gid ->
            val group = groupsById[gid] ?: throw AppFailure(ERR_REFERENCE_MISSING)
            val members = JSONArray()
            group.objects("members").forEach { m ->
                val s = m.getJSONObject("server")
                val ref = s.getString("subscriptionId") to s.getString("nodeId")
                allServers.add(ref)
                members.put(obj("subscriptionId" to ref.first, "nodeId" to ref.second))
            }
            reachableGroups.put(obj("groupId" to gid, "members" to members))
        }
        val policyServers = JSONArray()
        allServers.forEach { ref ->
            val (node, _) = nodesByRef[ref] ?: throw AppFailure(ERR_REFERENCE_MISSING)
            policyServers.put(obj(
                "server" to obj("subscriptionId" to ref.first, "nodeId" to ref.second),
                "config" to obj("payload" to obj("kind" to "json", "value" to node.getJSONObject("config"))),
            ))
        }
        return obj(
            "policyVersion" to ROUTING_POLICY_VERSION,
            "deviceClass" to DEVICE_CLASS,
            "policyActive" to true,
            "effectiveRouteModel" to obj("payload" to obj("kind" to "json", "value" to resolved.routeModelV2)),
            "directPolicyServers" to JSONArray(directServers.map { obj("subscriptionId" to it.first, "nodeId" to it.second) }),
            "reachableGroups" to reachableGroups,
            "policyServers" to policyServers,
        )
    }

    /**
     * Evaluates Rust `routingPolicyBudget` (`deviceClass = "android"`) for policy routes in [catalog]
     * (all routes with `policy`, or filtered by [routeIds]). Throws `policy_budget_exceeded` when
     * [throwOnExceed] is true and any route exceeds Android's admission limits (e.g. 24 unique servers,
     * 12 reachable groups, 12 members/group); otherwise returns the structured preview report.
     */
    fun evaluateCatalogBudgets(
        catalog: Catalog,
        routeIds: Set<String>? = null,
        throwOnExceed: Boolean = true,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): JSONObject {
        val checked = JSONArray()
        val oversized = JSONArray()
        var firstFailureCode: String? = null
        catalog.routes.forEach { route ->
            val rid = route.getString("id")
            if (routeIds != null && rid !in routeIds) return@forEach
            if (!route.has("policy") || route.isNull("policy")) return@forEach
            val reply = routingPolicyBudget(buildPolicyBudgetRequest(catalog, route), domain)
            val admitted = reply.optBoolean("admitted", false)
            if (!admitted) {
                val code = reply.string("code").ifEmpty { ERR_BUDGET_EXCEEDED }
                if (throwOnExceed) throw AppFailure(code)
                if (firstFailureCode == null) firstFailureCode = code
                oversized.put(obj("routeId" to rid, "admitted" to false, "code" to code, "counts" to reply.mapObject("counts")).apply {
                    reply.optJSONObject("rejected")?.let { put("rejected", it) }
                    reply.optJSONObject("limits")?.let { put("limits", it) }
                })
            }
            checked.put(obj("routeId" to rid, "admitted" to admitted, "counts" to reply.mapObject("counts")))
        }
        return obj("admitted" to (oversized.length() == 0), "checkedRoutes" to checked.length(), "routes" to checked).apply {
            if (oversized.length() > 0) {
                put("code", firstFailureCode ?: ERR_BUDGET_EXCEEDED)
                put("oversizedRoutes", oversized)
            }
        }
    }

    fun collectTrackedBindings(
        catalog: Catalog,
        existingBindings: List<JSONObject> = catalog.policyBindings,
        pruneAbsentGroupIds: Set<String> = emptySet(),
        pruneMemberKeys: Set<String> = emptySet(),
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
                truncateUtf8Label(node.string("name")).takeIf(String::isNotEmpty)?.let { put("label", it) }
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
        // Only preserve absent group-member repair bindings for groups/members NOT explicitly pruned by the user.
        existing.forEach { (k, prior) ->
            if (k !in out) {
                val loc = prior.getJSONObject("locator")
                val gid = loc.string("groupId")
                if (loc.string("kind") == "groupMember" && gid in groupIds && gid !in pruneAbsentGroupIds && k !in pruneMemberKeys) {
                    out[k] = prior.copy()
                }
            }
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
                truncateUtf8Label(node.string("name")).takeIf(String::isNotEmpty)?.let { entry.put("label", it) }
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
    // Unified source eligibility, route provenance & safe portable export (Plan §§3.3, 3.4)
    // -----------------------------------------------------------------------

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

    /** Recursively strips explicit `null` fields from a Happ routing profile so Rust `ExportProfileInput` accepts absent `Name`/`LastUpdated`. */
    internal fun sanitizeProfileForExport(profile: JSONObject): JSONObject {
        fun cleanObj(src: JSONObject): JSONObject = JSONObject().apply {
            src.keys().forEach { k ->
                if (src.isNull(k)) return@forEach
                when (val v = src.get(k)) {
                    is JSONObject -> put(k, cleanObj(v))
                    is JSONArray -> put(k, JSONArray().apply {
                        for (i in 0 until v.length()) {
                            if (v.isNull(i)) continue
                            val item = v.get(i)
                            put(if (item is JSONObject) cleanObj(item) else item)
                        }
                    })
                    else -> put(k, v)
                }
            }
        }
        return cleanObj(profile)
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
        val profile = sanitizeProfileForExport(route.getJSONObject("profile"))
        val hideUrl = isRouteRestricted(catalog, route)
        val restrictedUrls = catalog.sources.mapNotNull { s ->
            s.string("url").takeIf { it.isNotEmpty() && sourceSharingStatus(s) != "eligible" }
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
        fun callExport(reqMode: String): JSONObject = try {
            requirePolicyVersionMarker(domain("exportRoutingProfile", payload(reqMode)))
        } catch (e: AppFailure) {
            throw if (e.code == "invalid_input") AppFailure(ERR_EXPORT_NOT_REPRESENTABLE, e) else e
        }
        if (mode == "preview") return callExport("preview")
        val preview = callExport("preview")
        if (!preview.optBoolean("representable") || preview.string("status") == "notRepresentable") {
            throw AppFailure(preview.string("refusalCode").ifEmpty { ERR_EXPORT_NOT_REPRESENTABLE })
        }
        return callExport("export")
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
        // Unified source & provenance eligibility evaluated identically before choosing v1 vs v2.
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
        releaseCheckpoint: PolicyReleaseCheckpoint? = null,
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
        val enforcedCheckpoint = releaseCheckpoint ?: RELEASE_CHECKPOINT
        val effectiveGroupImport = minOf(policyGroupImportVersion.coerceIn(0, 1), enforcedCheckpoint.groupImportCapability)
        enforceCheckpointForBackupActivation(normalized, checkpoint = enforcedCheckpoint, policyGroupImportVersion = effectiveGroupImport)
        val validated = try { validateCatalogBackupV2(normalized, effectiveGroupImport, remapIds = true, domain = domain) }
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

    /** Separate sibling staging envelope holding ONLY the candidate catalog + transaction metadata (full 12 MiB capacity). */
    fun stagedPendingEnvelope(
        pending: JSONObject,
        kind: TransactionKind = TransactionKind.MUTATION,
        baseRevision: Long = 0L,
        targetRevision: Long = 0L,
        liveTunnel: Boolean = false,
        sourceId: String? = null,
    ): JSONObject = obj(
        "journalVersion" to 1,
        "pending" to pending,
        "transaction" to obj("kind" to kind.wire, "baseRevision" to baseRevision,
            "targetRevision" to targetRevision, "liveTunnel" to liveTunnel, "startedAt" to now()).apply {
            if (!sourceId.isNullOrEmpty()) put("sourceId", sourceId)
        },
    )

    fun recoverJournal(saved: JSONObject, hasSeparatePending: Boolean = false): Pair<Catalog, Boolean> {
        if (saved.optInt("journalVersion") != 1) throw AppFailure("storage_corrupt")
        val committed = saved.optJSONObject("committed") ?: throw AppFailure("storage_corrupt")
        return Catalog(committed) to (hasSeparatePending || saved.has("pending") || saved.has("transaction"))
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
        alreadyUsingPreviousConfig: Boolean = false,
        runtimeChanged: Boolean = false,
        preserveLiveTunnel: Boolean = false,
        perAppLeft: List<String> = emptyList(),
        perAppChained: List<String> = emptyList(),
        validateCandidate: (Catalog) -> Unit = { it.validate() },
        saveJournal: (JSONObject) -> Unit,
        stagePending: ((JSONObject) -> Unit)? = null,
        clearPending: (() -> Unit)? = null,
        applyRuntime: (Catalog) -> Unit = {},
        rollbackRuntime: (Catalog) -> Unit = {},
    ): TransactionResult {
        if (expectedRevision != null && before.revision != expectedRevision) throw AppFailure(ERR_REVISION_CONFLICT)
        if (candidate.isV2) candidate.data.put("revision", maxOf(before.revision + 1L, candidate.revision))
        validateCandidate(candidate)
        val isRefresh = kind == TransactionKind.MANUAL_REFRESH || kind == TransactionKind.SCHEDULED_REFRESH
        val shouldPreserve = liveTunnel && (preserveLiveTunnel ||
            shouldPreserveLiveTunnelOnRefresh(liveTunnel, isRefresh, alreadyUsingPreviousConfig, before, candidate) {
                perAppLeft.isNotEmpty() || perAppChained.isNotEmpty()
            })
        val applyRuntimeNow = runtimeChanged && !shouldPreserve
        val needsStage = applyRuntimeNow || kind != TransactionKind.MUTATION || candidate.isV2 || before.isV2
        var staged = false; var runtimeStarted = false
        try {
            if (needsStage) {
                if (stagePending != null) {
                    stagePending(stagedPendingEnvelope(candidate.data, kind, before.revision, candidate.revision, liveTunnel, sourceId))
                } else {
                    saveJournal(journalEnvelope(before.data, candidate.data, kind, before.revision, candidate.revision, liveTunnel, sourceId))
                }
                staged = true
            }
            if (applyRuntimeNow) { applyRuntime(candidate); runtimeStarted = true }
            saveJournal(journalEnvelope(candidate.data))
            if (staged) clearPending?.invoke()
            val divergence = if (shouldPreserve) LiveSessionDivergence(before.revision, candidate.revision, summarizePolicyHealth(candidate), perAppLeft, perAppChained) else null
            return TransactionResult(candidate, applyRuntimeNow, shouldPreserve, divergence)
        } catch (error: Exception) {
            if (runtimeStarted) runCatching { rollbackRuntime(before) }
            if (staged) {
                if (clearPending != null) runCatching { clearPending() }
                else runCatching { saveJournal(journalEnvelope(before.data)) }
            }
            throw error
        }
    }
}
