package com.elarni

import android.net.InetAddresses
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress

data class SettingField(val key: String, val title: String, val initial: Any,
    val section: String, val choices: List<String> = emptyList(), val detail: String = "")

/**
 * DNS is one choice, profileDNSMode, as on the other platforms: the provider profile's DNS ("inherit"), 1.1.1.1
 * ("default"), the routing profile's ("routing") or Settings > DNS's own resolvers ("custom", saved in customDNS and kept
 * as a draft under another choice). The core's useDNSFromJSON flag follows from it. Kept apart from
 * [Settings], whose titles need the application, so unit tests can call it.
 */
object DnsChoice {
    /** Only the Custom DNS keys of [value], using the field list owned by Rust `elarni-domain`. */
    fun customFields(value: JSONObject, fields: List<String> = RoutingPresets.load().customDnsFields) =
        JSONObject().apply { fields.forEach { key -> if (value.has(key)) put(key, value.get(key)) } }
    /** Custom DNS's resolvers in a line ("1.1.1.1 · UDP", or each one when they differ), as the Routing tab's DNS card names them. */
    fun customSummary(custom: JSONObject): String {
        fun resolver(role: String): String {
            val doh = custom.optString("${role}DNSType") == "DoH"
            val host = if (doh) runCatching { java.net.URI(custom.optString("${role}DNSDomain")).host }.getOrNull().orEmpty() else ""
            return "${host.ifEmpty { custom.optString("${role}DNSIP") }} · ${if (doh) "DoH" else "UDP"}"
        }
        return listOf(resolver("Remote"), resolver("Domestic")).distinct().joinToString(", ")
    }

    /** Every save and load: the flag says whether the mode uses a profile's DNS. */
    fun derive(value: JSONObject) {
        (value.opt("profileDNSMode") as? String)?.let { value.put("useDNSFromJSON", it != "default") }
    }

    /**
     * A pair saved while the flag was a setting of its own, read once at load before [derive]. With the flag off the
     * core gave "inherit" 1.1.1.1, so that pair becomes "default"; "routing" was picked on purpose and keeps the
     * routing profile's DNS. Not part of [Settings.normalize]: an edit's patch still carries the old flag.
     * Returns whether the stored pair changed.
     */
    fun migrate(value: JSONObject): Boolean {
        val mode = value.opt("profileDNSMode"); val flag = value.opt("useDNSFromJSON")
        if (flag == false && mode == "inherit") value.put("profileDNSMode", "default")
        derive(value)
        return value.opt("profileDNSMode") != mode || value.opt("useDNSFromJSON") != flag
    }
}

/**
 * The most of the [saved] settings that [accepts] takes over the defaults, so that a refused one takes no other with it. Some
 * settings need each other, such as two ports that trade places: when none is taken alone, two are tried together. The per-app
 * fields stay together: a mode without its apps means another thing. Kept apart from [Settings], whose titles need the
 * application, so unit tests can call it.
 */
internal fun acceptedPart(saved: JSONObject, accepts: (JSONObject) -> Boolean): JSONObject {
    val (perApp, others) = saved.keys().asSequence().toList().sorted().partition { it.startsWith("perApp") }
    var left = listOf(perApp) + others.map(::listOf)
    var kept = JSONObject()
    fun take(vararg parts: List<String>): Boolean {
        val more = JSONObject().merge(kept)
        parts.forEach { keys -> keys.forEach { more.put(it, saved.get(it)) } }
        if (!accepts(more)) return false
        kept = more
        left = left - parts.toSet()
        return true
    }
    while (left.any { take(it) } || left.indices.any { first -> left.drop(first + 1).any { take(left[first], it) } }) Unit
    // The route lists count only without it, and might send less through the VPN than the defaults do.
    if (saved.has("includeAllNetworks") && !kept.has("includeAllNetworks")) {
        kept.remove("includedRoutes"); kept.remove("excludedRoutes")
    }
    return kept
}

/**
 * The settings that this or an earlier version left out of the saved ones, which Home names until the user hides that or sets
 * them again. The catalog holds their names under [KEY], never a value: a DNS address can hold a personal key. Kept apart from
 * [Settings], whose titles need the application, so unit tests can call it.
 */
internal object ResetSettings {
    private const val KEY = "resetSettings"
    fun names(catalog: JSONObject): List<String> = catalog.strings(KEY)
    /** Adds to [catalog] what the settings now in force ([current]) lack of [saved], after [acceptedPart] took [kept] of it. */
    fun leaveOut(catalog: JSONObject, saved: JSONObject, kept: JSONObject, current: JSONObject) {
        val lost = saved.keys().asSequence().filter { !kept.has(it) && Catalog.canonical(saved.get(it)) != Catalog.canonical(current.opt(it)) }
        store(catalog, names(catalog) + lost.mapNotNull(::setting))
    }
    /** Forgets in [catalog] each setting that the user set through one of [keys]. */
    fun userSet(catalog: JSONObject, keys: Iterable<String>) = store(catalog, names(catalog) - keys.mapNotNull(::setting).toSet())
    fun hide(catalog: JSONObject) = store(catalog, emptyList())
    private fun store(catalog: JSONObject, names: List<String>) {
        if (names.isEmpty()) catalog.remove(KEY) else catalog.put(KEY, JSONArray(names.distinct().sorted()))
    }
    /** The setting that [key] is a part of on the screens, by its main key; null for what is no setting. */
    private fun setting(key: String) = when {
        key == "schemaVersion" -> null
        key.startsWith("perApp") -> "perAppMode"
        key.startsWith("fragment") -> "fragmentationEnabled"
        key == "profileDNSMode" || key == "useDNSFromJSON" -> "customDNS"
        else -> key
    }
}

/**
 * The per-app routing a provider suggests for Android, as the core read it (libXray's provider_per_app.go): [mode] `bypass` or
 * `proxyOnly`, its [packages], whether they [replace] the user's list, and whether the user hid or saved it. It applies only
 * once the user saves it in the per-app editor.
 */
data class PerAppOffer(val mode: String, val packages: List<String>, val replace: Boolean, val hidden: Boolean = false) {
    fun json() = obj("mode" to mode, "processes" to JSONArray(packages), "replace" to replace, "hidden" to hidden)
    /** The user's [listed] apps with this offer's. They stay only under the mode they were listed for: an app listed to use
     *  the VPN must not turn into one that bypasses it. Elarni itself, [self], cannot be listed. */
    fun packages(savedMode: String, listed: List<String>, self: String): List<String> =
        ((if (!replace && savedMode == mode) listed else emptyList()) + packages.filter { it != self }).distinct()
    /** Whether the offer would change the saved [settings]; one of Elarni alone offers nothing. */
    fun changes(settings: JSONObject, self: String): Boolean {
        val listed = settings.strings("perAppProcesses")
        val next = packages(settings.string("perAppMode"), listed, self)
        return next.isNotEmpty() && (settings.string("perAppMode") != mode || next.toSet() != listed.toSet())
    }
    companion object {
        fun of(value: JSONObject?): PerAppOffer? = value?.let {
            PerAppOffer(it.string("mode"), it.strings("processes"), it.optBoolean("replace"), it.optBoolean("hidden"))
        }?.takeIf { it.mode in listOf("bypass", "proxyOnly") && it.packages.isNotEmpty() }
    }
}

/**
 * The per-app settings' rules: the package list, the apps' targets and what saving refuses. [Settings.normalize] and the
 * per-app editor's "Use package list" and "Load into draft" share the package names and the limit, so the editor never
 * takes a list that saving would refuse for them. Elarni itself is where they differ: [refusal], which saving, an import
 * and a profile's load go through, drops it without a word ([clean]), while the editor refuses a list that names it
 * ([OwnApp]), so the user sees why. Kept apart from [Settings], whose titles need the application, so unit tests can call
 * it. [self] is this app's own package (the debug build's has a suffix); a `loopback` says whether a numeric host is this device.
 */
object PerAppList {
    const val LIMIT = 256
    /** The longest profile [profile] reads, in UTF-8 bytes, as on desktop. An export of [LIMIT] apps of 1024 bytes, each
     *  with a target, passes 512 KB. */
    const val PROFILE_BYTES = 2 * 1024 * 1024
    sealed interface Problem
    data class NotAPackage(val entry: String) : Problem
    /** Elarni routes none of its own traffic by app: the VPN always leaves it out. */
    data object OwnApp : Problem
    data object TooMany : Problem
    private fun domainCall(domain: (String, JSONObject) -> JSONObject, payload: JSONObject): JSONObject {
        val reply = domain("perAppRouting", payload)
        if (reply.opt("schemaVersion") != 1) throw AppFailure("invalid_per_app")
        return reply
    }
    /** Why [packages] cannot be the list: its first entry that is no package name or is [self], else more than [LIMIT] entries; null when it can. */
    fun problem(packages: List<String>, self: String, domain: (String, JSONObject) -> JSONObject = Native::domain): Problem? {
        val reply = domainCall(domain, obj(
            "op" to "validateSettings",
            "platform" to "android",
            "mode" to "off",
            "processes" to JSONArray(packages),
            "targets" to JSONObject(),
            "xrayTunEnabled" to true,
            "selfPackage" to self,
            "clean" to false,
        ))
        if (reply.optBoolean("ok")) return null
        return when (reply.optString("cause")) {
            "ownApp" -> OwnApp
            "count" -> TooMany
            else -> NotAPackage(reply.optString("rule"))
        }
    }
    /** Outcome of preparing a draft profile for export without throwing from UI handlers. */
    sealed interface DraftExport {
        data class Ready(val json: String) : DraftExport
        data class Refused(val problem: Problem?, val code: String?) : DraftExport
    }
    /** Validates and encodes a draft profile for export; never throws [AppFailure] to callers. */
    fun exportDraft(
        mode: String,
        packages: List<String>,
        targets: Map<String, String>,
        self: String,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): DraftExport = try {
        problem(packages, self, domain)?.let { return DraftExport.Refused(it, null) }
        val filtered = JSONObject(targets.filterKeys { it in packages })
        DraftExport.Ready(encodeProfile(mode, packages, filtered, allowEmpty = true, domain = domain))
    } catch (failure: AppFailure) {
        DraftExport.Refused(null, failure.code)
    }
    /** Whether the app's [name] or [packageName] holds the search [query]; spaces around it do not count. */
    fun matches(name: String, packageName: String, query: String) = query.trim().let { name.contains(it, true) || packageName.contains(it, true) }
    /**
     * The UID the rules name for a connection's [owner], as the process finder gives it to the core. A rule holds the
     * listed app's UID in Elarni's own user, the user of [self] (Process.myUid()): user × 100000 + app ID. A second copy
     * of the app from an app cloner runs in another user (999) and the app's SDK sandbox as app ID + 10000 (20000-29999);
     * both enter the tunnel with the app and take its UID, and so its rule and name. System app IDs (below 10000) keep
     * their ID, and a negative owner, none found, stays as it is.
     */
    fun ruleUid(owner: Int, self: Int): Long {
        if (owner < 0) return owner.toLong()
        val appId = owner % 100_000
        // Long: the last user's base plus an app ID would pass Int.MAX_VALUE.
        return self.toLong() / 100_000 * 100_000 + (if (appId in 20_000..29_999) appId - 10_000 else appId)
    }
    /**
     * For each of the installed [apps] ("package", "name" and "uid", as the editor reads them) whose UID other apps also
     * have, those apps' names in the list's order, each name once. Android runs them as one app, so they share one rule.
     */
    fun sharingUid(apps: List<JSONObject>): Map<String, List<String>> {
        val byUid = apps.groupBy { it.optInt("uid") }
        return apps.mapNotNull { app ->
            val others = byUid.getValue(app.optInt("uid")).filter { it.optString("package") != app.optString("package") }
            if (others.isEmpty()) null else app.optString("package") to others.map { it.optString("name") }.distinct()
        }.toMap()
    }
    /**
     * For each of the [listed] apps whose rule takes another listed app's target, that app: apps that share a UID ([uid],
     * null for one not installed) share one rule, whose target is that of the first of them listed with one in [targets],
     * as compiling takes it. An app whose own target applies, or that no target of a listed app reaches, is not named.
     */
    fun targetFrom(listed: List<String>, targets: Set<String>, uid: (String) -> Int?): Map<String, String> {
        val owners = mutableMapOf<Int, String>()
        listed.forEach { name -> if (name in targets) uid(name)?.let { owners.putIfAbsent(it, name) } }
        return listed.mapNotNull { name -> uid(name)?.let(owners::get)?.takeIf { it != name }?.let { name to it } }.toMap()
    }
    /**
     * Effective `(packageName, nodeId)` server targets from [settings], preserving Android's shared-UID selection rule:
     * when multiple listed apps share a UID ([uid], null for uninstalled), the first listed app with a target owns the rule.
     */
    fun effectiveServerTargets(
        settings: JSONObject,
        uid: (String) -> Int? = { null },
    ): List<Pair<String, String>> {
        val targets = settings.optJSONObject("perAppTargets") ?: return emptyList()
        val seen = HashSet<String>()
        return settings.strings("perAppProcesses").mapNotNull { app ->
            if (!targets.has(app) || !seen.add(uid(app)?.toString() ?: app)) return@mapNotNull null
            val target = targets.string(app)
            if (target.startsWith("node:") && target.length > 5) app to target.substring(5) else null
        }
    }
    /**
     * [items] for a line of text, each once and in order: the first three by [name], joined with commas, then [more] of
     * those three and how many are left. [name] is asked for the three shown only, as an app's label is read from the system.
     */
    fun fewNames(items: List<String>, name: (String) -> String = { it }, more: (String, Int) -> String): String {
        val each = items.distinct()
        val shown = each.take(3).joinToString(", ", transform = name)
        return if (each.size > 3) more(shown, each.size - 3) else shown
    }

    /** Why a local proxy cannot be an app's target; [Settings.perAppProxyError] says each in words. */
    enum class ProxyProblem { Scheme, NotOnDevice, NoPort, NotOnlyAddress, OwnPort }
    /** Why [text] cannot be an app's proxy target beside [settings]' listeners, or null. The core takes SOCKS5 or HTTP on this
     *  device without a login, on a port that is not Elarni's own SOCKS or HTTP listener's. */
    fun proxyProblem(text: String, settings: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): ProxyProblem? {
        val reply = domainCall(domain, obj(
            "op" to "validateProxy",
            "text" to text,
            "socksPort" to settings.getInt("socksPort"),
            "httpPort" to settings.getInt("httpPort"),
            "httpInboundEnabled" to settings.getBoolean("httpInboundEnabled"),
        ))
        if (reply.optBoolean("ok")) return null
        return when (reply.optString("problem")) {
            "scheme" -> ProxyProblem.Scheme
            "notLocal" -> ProxyProblem.NotOnDevice
            "noPort" -> ProxyProblem.NoPort
            "extra" -> ProxyProblem.NotOnlyAddress
            "ownPort" -> ProxyProblem.OwnPort
            else -> ProxyProblem.Scheme
        }
    }
    /** A proxy target's host and port, as the editor and Recent connections show it. */
    fun proxyAddress(text: String) = runCatching { java.net.URI(text).rawAuthority }.getOrNull() ?: text

    /**
     * The code saving refuses [settings]' per-app part with, once [clean] has dropped repeats and [self]; null when it is valid.
     * Input the app never sends is invalid_per_app: a wrong type, an unknown mode, a bad package name, a target for an app that
     * is not listed or of a bad form. A state the user reaches from the app says what it is, after any of those: more than
     * [LIMIT] apps, an active mode with System VPN off or with no app, an app's proxy on one of Elarni's own ports.
     */
    fun refusal(settings: JSONObject, self: String, domain: (String, JSONObject) -> JSONObject = Native::domain): String? {
        val mode = settings.opt("perAppMode") as? String ?: return "invalid_per_app"
        val input = settings.optJSONArray("perAppProcesses") ?: return "invalid_per_app"
        if ((0 until input.length()).any { input.get(it) !is String }) return "invalid_per_app"
        val targets = settings.opt("perAppTargets") as? JSONObject ?: return "invalid_per_app"
        if (targets.keys().asSequence().any { targets.opt(it) !is String }) return "invalid_per_app"
        val reply = domainCall(domain, obj(
            "op" to "validateSettings",
            "platform" to "android",
            "mode" to mode,
            "processes" to input,
            "targets" to targets,
            "xrayTunEnabled" to settings.getBoolean("xrayTunEnabled"),
            "socksPort" to settings.getInt("socksPort"),
            "httpPort" to settings.getInt("httpPort"),
            "httpInboundEnabled" to settings.getBoolean("httpInboundEnabled"),
            "selfPackage" to self,
            "clean" to true,
        ))
        // A stored list that repeats a package or names Elarni opens cleaned, and the next save stores it so.
        settings.put("perAppProcesses", reply.optJSONArray("cleanedProcesses") ?: JSONArray())
        (reply.opt("cleanedMode") as? String)?.takeIf { it.isNotEmpty() }?.let { settings.put("perAppMode", it) }
        settings.put("perAppTargets", reply.optJSONObject("cleanedTargets") ?: JSONObject())
        if (reply.optBoolean("ok")) return null
        return when (reply.optString("cause")) {
            "count" -> "per_app_too_many"
            "needsVpn" -> "per_app_needs_vpn"
            "empty", "needsApp" -> "per_app_needs_app"
            "ownPort" -> "per_app_proxy_own_port"
            else -> "invalid_per_app"
        }
    }
    /**
     * A per-app profile's [text], checked as loaded into [settings]: its proxy targets beside their listeners' ports, as saving
     * will check them. Throws per_app_proxy_own_port when a target uses one of those ports and invalid_per_app for any other
     * refusal. System VPN off refuses no load: the profile goes into the editor's draft, whose Save says so.
     */
    fun profile(text: String, settings: JSONObject, self: String, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject {
        if (text.toByteArray().size > PROFILE_BYTES) throw AppFailure("input_too_large")
        val reply = domainCall(domain, obj(
            "op" to "decodeProfile",
            "platform" to "android",
            "text" to text,
            "socksPort" to settings.getInt("socksPort"),
            "httpPort" to settings.getInt("httpPort"),
            "httpInboundEnabled" to settings.getBoolean("httpInboundEnabled"),
            "selfPackage" to self,
            "clean" to true,
        ))
        if (!reply.optBoolean("ok")) {
            when (reply.optString("cause")) {
                "tooLarge" -> throw AppFailure("input_too_large")
                "ownPort" -> throw AppFailure("per_app_proxy_own_port")
                else -> throw AppFailure("invalid_per_app")
            }
        }
        val version = reply.optInt("version", 1)
        val decoded = obj(
            "format" to "elarni-per-app",
            "version" to version,
            "platform" to reply.getString("platform"),
            "mode" to reply.getString("mode"),
            "processes" to reply.getJSONArray("processes"),
        )
        if (version == 2) decoded.put("targets", reply.optJSONObject("targets") ?: JSONObject())
        return decoded
    }
    /** Encodes an Android per-app profile via Rust `perAppRouting`, stripping device-local `node:*` targets. */
    fun encodeProfile(mode: String, processes: List<String>, targets: JSONObject, allowEmpty: Boolean = false,
        domain: (String, JSONObject) -> JSONObject = Native::domain): String {
        val reply = domainCall(domain, obj(
            "op" to "encodeProfile",
            "platform" to "android",
            "mode" to mode,
            "processes" to JSONArray(processes),
            "targets" to targets,
            "allowEmpty" to allowEmpty,
        ))
        if (!reply.optBoolean("ok")) throw AppFailure("invalid_per_app")
        return reply.getString("text")
    }

    /** A server an app's target can name, with its subscription's name and its protocol and address ([Catalog.endpoint]). */
    data class TargetServer(val id: String, val name: String, val subscription: String, val endpoint: String = "")
    /** Each server's label by its ID: [single] of its name, or, when two or more of [servers] share that name, [repeated] of
     *  its name and what tells it apart, so the target menu tells them apart: its subscription's name; with that the same too,
     *  its protocol and address; with those the same too, its place among them (#1, #2, ...), as the desktop editor does. */
    fun serverLabels(servers: List<TargetServer>, single: (String) -> String, repeated: (String, String) -> String): Map<String, String> {
        val byName = servers.groupBy { it.name }
        return servers.associate { server ->
            val named = byName.getValue(server.name)
            if (named.size == 1) return@associate server.id to single(server.name)
            val inSubscription = named.filter { it.subscription == server.subscription }
            val sameEndpoint = inSubscription.filter { it.endpoint == server.endpoint }
            val detail = listOfNotNull(server.subscription, server.endpoint.takeIf { inSubscription.size > 1 },
                "#${sameEndpoint.indexOfFirst { it.id == server.id } + 1}".takeIf { sameEndpoint.size > 1 })
            server.id to repeated(server.name, detail.filter(String::isNotEmpty).joinToString(", "))
        }
    }

    /** What a Recent connections entry went through when a listed app's own target took it. */
    sealed interface Through {
        data class Server(val id: String) : Through
        data class Proxy(val address: String) : Through
    }
    // elarni-app-0, ...; another instance's prefix carries a number. The selected server's outbound and the routing re-entry
    // (elarni-apps-0) are not an app's.
    private val appOutbound = Regex("^elarni\\d*-app-")
    /**
     * The app's own target that took a connection through [outbound], or null when the entry can say no more than "through a
     * server": the selected server's outbound, no app found, or an app's server that is not shown. As compiling does, the
     * first of the UID's [packages] in the saved list's order ([listed]) that has a saved target ([targets]) gives it; a
     * server target counts while it is one of the shown [servers].
     */
    fun connectionTarget(outbound: String, packages: Collection<String>, listed: List<String>, targets: Map<String, String>, servers: Set<String>): Through? {
        if (!appOutbound.containsMatchIn(outbound)) return null
        val target = listed.firstOrNull { it in packages && it in targets }?.let(targets::getValue) ?: return null
        return when {
            target.startsWith("node:") -> target.substring(5).takeIf { it in servers }?.let { Through.Server(it) }
            target.startsWith("proxy:") -> Through.Proxy(proxyAddress(target.substring(6)))
            else -> null
        }
    }
}

/**
 * Server-test settings normalization and validation shared by [Settings.normalize] and JVM unit tests.
 * Kept apart from [Settings], whose titles need the application, so unit tests can call it.
 */
object ProbeSettings {
    val modes = listOf("proxy", "tcp", "icmp")
    val methods = listOf("GET", "HEAD")
    val variants = listOf("default", "double", "keepalive")
    const val DEFAULT_URL = "https://www.gstatic.com/generate_204"
    fun normalizeMode(value: JSONObject) {
        // "Current rules / active tunnel" is no longer a choice; it was a proxy test of the selected server.
        if (value.opt("probeMode") == "activeProxy") value.put("probeMode", "proxy")
    }
    fun validate(value: JSONObject) {
        normalizeMode(value)
        val mode = value.opt("probeMode")
        val timeout = value.opt("probeTimeout")
        val method = value.opt("probeMethod")
        val variant = value.opt("probeVariant")
        val url = value.opt("probeURL")
        val status = value.opt("probeExpectedStatus")
        val body = value.opt("probeExpectedBody")
        if (mode !is String || mode !in modes ||
            timeout !is Int || timeout !in 1..15 ||
            method !is String || method !in methods ||
            variant !is String || variant !in variants ||
            url !is String ||
            status !is Int || status !in 200..299 ||
            body !is String) throw AppFailure("invalid_settings")
        val probeURI = runCatching { java.net.URI(url) }.getOrNull()
        if (Catalog.safeURL(url) == null || url.toByteArray().size > 4096 || url.any { it.code <= 32 || it.code == 127 } ||
            probeURI == null || probeURI.port != -1 && probeURI.port !in 1..65535 || body.toByteArray().size > 4096 ||
            method == "HEAD" && body.isNotEmpty()) throw AppFailure("invalid_settings")
    }
}

object Settings {
    const val DEFAULT_BOOTSTRAP_DNS = "1.1.1.1"
    val logLevels = listOf("none", "error", "warning", "info", "debug")
    /** A section's name in the interface language; [SettingField.section] stays the English key. */
    fun sectionTitle(section: String) = when (section) {
        "General" -> tr(R.string.section_general); "Appearance" -> tr(R.string.section_appearance)
        "Connection" -> tr(R.string.section_connection); "Apps & routes" -> tr(R.string.section_apps_routes)
        "Advanced" -> tr(R.string.section_advanced); "Server tests" -> tr(R.string.section_server_tests)
        else -> section
    }
    // A getter, so titles follow the current language.
    val fields get() = listOfNotNull(
        SettingField("theme", tr(R.string.theme), "system", "Appearance", listOf("system", "light", "dark")),
        SettingField("accent", tr(R.string.accent), "evergreen", "Appearance", listOf("evergreen", "blue", "teal", "purple", "orange")),
        SettingField("sort", tr(R.string.server_order), "provider", "General", listOf("provider", "alphabet", "latency")),
        SettingField("favoritesFirst", tr(R.string.favorites_first), true, "General"),
        SettingField("expiryReminders", tr(R.string.subscription_expiry_reminders), false, "General"),
        SettingField("xrayTunEnabled", tr(R.string.system_vpn), true, "Connection", detail = tr(R.string.route_device_traffic_through_android_vpn)),
        SettingField("onDemandEnabled", tr(R.string.reconnect_automatically), false, "General"),
        SettingField("launchAtBoot", tr(R.string.connect_after_device_restart), false, "Connection", detail = tr(R.string.requires_prior_vpn_consent_unlock_the)),
        SettingField("disconnectOnSleep", tr(R.string.pause_when_screen_turns_off), false, "General"),
        SettingField("connectOnUntrustedWiFi", tr(R.string.connect_on_untrusted_wi_fi), false, "General",
            detail = tr(R.string.joining_a_wi_fi_network_that)),
        SettingField("resolveServer", tr(R.string.resolve_server_before_connecting), false, "DNS"),
        SettingField("preferredIP", tr(R.string.preferred_ip), "ipv4", "Connection", listOf("automatic", "ipv4", "ipv6")),
        SettingField("profilePreferredIP", tr(R.string.profile_ip_override), "inherit", "Connection", listOf("inherit", "automatic", "ipv4", "ipv6")),
        SettingField("socksPort", tr(R.string.socks_port), 10890, "Connection"),
        SettingField("httpInboundEnabled", tr(R.string.http_proxy), false, "Connection"),
        SettingField("httpPort", tr(R.string.http_port), 10891, "Connection"),
        SettingField("allowLAN", tr(R.string.allow_lan_clients), false, "Connection", detail = tr(R.string.requires_inbound_authentication_hotspot_traffic_is)),
        SettingField("inboundAuthEnabled", tr(R.string.allow_apps_without_a_login_2), false, "Connection", detail = tr(R.string.in_local_proxy_mode_any_app_2)),
        SettingField("subscriptionAutoUpdateHours", tr(R.string.refresh_interval), 4, "General", detail = tr(R.string.t_1_168_hours_background_work_follows)),
        SettingField("updateFeedURL", tr(R.string.update_feed), if (BuildConfig.DEBUG) "" else UpdateCheck.ELARNI_RELEASES, "General", detail = tr(R.string.leave_empty_to_turn_the_check)),
        SettingField("autoUpdate", tr(R.string.install_updates_automatically), true, "General", detail = tr(R.string.elarni_downloads_a_new_release_on)),
        SettingField("allowExternalControl", tr(R.string.let_other_apps_control_the_connection), false, "General", detail = tr(R.string.automation_apps_such_as_tasker_can)),
        SettingField("profileDNSMode", tr(R.string.dns_override), "inherit", "DNS", listOf("inherit", "default", "routing", "custom")),
        SettingField("bootstrapDNS", tr(R.string.bootstrap_dns_server), DEFAULT_BOOTSTRAP_DNS, "DNS", detail = tr(R.string.numeric_ipv4_or_ipv6_address_used)),
        SettingField("sniffingEnabled", tr(R.string.traffic_sniffing), true, "Advanced"),
        SettingField("fragmentationEnabled", tr(R.string.tls_fragmentation), false, "Advanced"),
        SettingField("fragmentPackets", tr(R.string.packets_to_fragment), "tlshello", "Advanced"),
        SettingField("fragmentLength", tr(R.string.fragment_length), "100-200", "Advanced"),
        SettingField("fragmentInterval", tr(R.string.fragment_interval), "0-1", "Advanced"),
        SettingField("muxEnabled", tr(R.string.multiplexing), false, "Advanced"),
        SettingField("tlsFingerprint", tr(R.string.tls_fingerprint), "server", "Advanced",
            listOf("server", "chrome", "firefox", "safari", "random", "randomized"), detail = tr(R.string.which_browser_a_connection_to_a)),
        SettingField("memoryLimitMB", tr(R.string.memory_budget_mb_0_automatic), 0, "Advanced"),
        SettingField("idleTimeoutSeconds", tr(R.string.idle_timeout_seconds), 1800, "Advanced"),
        SettingField("tcpMaxConnections", tr(R.string.maximum_tcp_sessions), 2048, "Advanced"),
        SettingField("udpMaxConnections", tr(R.string.maximum_udp_sessions), 1024, "Advanced"),
        SettingField("monitoringEnabled", tr(R.string.live_traffic_monitoring), false, "Advanced"),
        if (BuildConfig.ELARNI_RECORDING) SettingField("recordDiagnostics", tr(R.string.record_connection_diagnostics), false, "Advanced", detail = tr(R.string.records_connection_timing_byte_counts_and)) else null,
        // Chosen on the Logs screen, not in a settings section.
        SettingField("logLevel", tr(R.string.log_level), "warning", "Logs", logLevels),
        SettingField("includeAllNetworks", tr(R.string.capture_all_ip_routes), false, "Apps & routes", detail = tr(R.string.overrides_the_included_route_list_excluded)),
        SettingField("probeMode", tr(R.string.test_type), "proxy", "Server tests", ProbeSettings.modes),
        SettingField("probeTimeout", tr(R.string.timeout_in_seconds_1_15), 5, "Server tests"),
        SettingField("probeMethod", tr(R.string.http_method), "GET", "Server tests", ProbeSettings.methods),
        SettingField("probeVariant", tr(R.string.test_mode), "default", "Server tests", ProbeSettings.variants),
        SettingField("probeURL", tr(R.string.test_url), ProbeSettings.DEFAULT_URL, "Server tests"),
        SettingField("probeExpectedStatus", tr(R.string.expected_http_status), 204, "Server tests"),
        SettingField("probeExpectedBody", tr(R.string.expected_response_body), "", "Server tests"),
    )
    /** The title of the setting that [ResetSettings] keeps by [name], and the page it is on with that page's ID; null for one of
     *  another version. */
    fun named(name: String): Pair<String, Pair<String, String>>? = when (name) {
        "customDNS" -> tr(R.string.custom_dns) to ("settingsEditor" to "DNS")
        "perAppMode" -> tr(R.string.per_app_routing) to ("perApp" to "")
        "trustedWiFiNetworks" -> tr(R.string.trusted_wi_fi_networks) to ("trustedWiFi" to "")
        "includedRoutes" -> tr(R.string.included_cidrs) to ("settingsEditor" to "Apps & routes")
        "excludedRoutes" -> tr(R.string.excluded_cidrs) to ("settingsEditor" to "Apps & routes")
        else -> fields.firstOrNull { it.key == name }?.let { it.title to if (it.section == "Logs") "logs" to "" else "settingsEditor" to it.section }
    }
    private val portableKeys = setOf(
        "schemaVersion", "socksPort", "httpPort", "httpInboundEnabled", "allowLAN", "inboundAuthEnabled",
        "subscriptionAutoUpdateHours", "preferredIP", "profilePreferredIP", "profileDNSMode", "useDNSFromJSON",
        "customDNS", "probeMode", "sniffingEnabled", "fragmentationEnabled", "fragmentPackets", "fragmentLength",
        "fragmentInterval", "muxEnabled", "tlsFingerprint", "memoryLimitMB", "idleTimeoutSeconds",
        "tcpMaxConnections", "udpMaxConnections", "logLevel", "includedRoutes", "excludedRoutes", "trustedWiFiNetworks",
    )
    private val localRuntimeKeys = setOf(
        "xrayTunEnabled", "resolveServer", "bootstrapDNS", "recordDiagnostics",
        "includeAllNetworks", "perAppMode", "perAppProcesses", "perAppTargets",
    )
    /** Extracts only the portable settings keys allowed to cross the Rust `settingsPlan` boundary. */
    fun portablePayload(value: JSONObject): JSONObject = JSONObject().apply {
        for (key in portableKeys) {
            if (value.has(key)) put(key, value.get(key))
        }
    }
    /** Calls the shared Rust `"settingsPlan"` operation and enforces `schemaVersion == 1`. */
    fun plan(payload: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject {
        val reply = domain("settingsPlan", payload)
        if (reply.opt("schemaVersion") != 1) throw AppFailure("invalid_settings")
        return reply
    }
    fun portableDefaults(domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject =
        plan(obj("op" to "defaults"), domain)
    /** Builds Android defaults by merging Rust's shared portable defaults over [localDefaults]. */
    fun buildDefaults(localDefaults: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject =
        localDefaults.copy().merge(portableDefaults(domain))
    fun runtimePlan(value: JSONObject, nodeIpPreference: String? = null, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject {
        val request = obj("op" to "runtime", "platform" to "android", "settings" to portablePayload(value))
        if (!nodeIpPreference.isNullOrEmpty()) request.put("nodeIpPreference", nodeIpPreference)
        return plan(request, domain)
    }
    fun runtime(value: JSONObject, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject =
        runtimePlan(value, domain = domain).getJSONObject("runtimeSettings").copy().apply {
            for (key in localRuntimeKeys) {
                if (value.has(key) && !value.isNull(key)) put(key, value.get(key))
            }
        }
    fun validatePortable(value: JSONObject, hasCredentials: Boolean, initialLoad: Boolean = false,
        domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject {
        val reply = plan(obj("op" to "validate", "platform" to "android", "settings" to portablePayload(value),
            "hasCredentials" to hasCredentials, "initialLoad" to initialLoad), domain)
        if (reply.opt("ok") != true) {
            val error = reply.string("error")
            throw AppFailure(when (error) {
                "inbound_credentials_required", "invalid_trusted_wifi" -> error
                else -> "invalid_settings"
            })
        }
        return reply.getJSONObject("normalized")
    }
    fun probeArgs(value: JSONObject, ids: List<String>) = obj("ids" to JSONArray(ids),
        "protocol" to value.string("probeMode", "proxy"), "timeout" to value.optInt("probeTimeout", 5),
        "url" to value.string("probeURL", "https://www.gstatic.com/generate_204"), "method" to value.string("probeMethod", "GET"),
        "mode" to value.string("probeVariant", "default"), "expectedStatus" to value.optInt("probeExpectedStatus", 204), "expectedBody" to value.string("probeExpectedBody"))
    const val EXIT_TRACE_URL = "https://cp.cloudflare.com/cdn-cgi/trace"
    /** Instrumentation points it at a local fixture. */
    @Volatile var exitTraceURL = EXIT_TRACE_URL
    // Check exit reads Cloudflare's trace through the server, on the host health checks already use.
    fun exitArgs(id: String) = obj("id" to id, "protocol" to "proxy", "timeout" to 5, "url" to exitTraceURL, "method" to "GET",
        "mode" to "default", "expectedStatus" to 200, "expectedBody" to "", "trace" to true)
    // [fields] reads every title from resources; the 2 s tick needs only these, which never change.
    private val initials by lazy { fields.map { it.key to it.initial } }
    fun defaults(domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject {
        val local = JSONObject().apply {
            put("schemaVersion", 1)
            initials.forEach { (key, value) -> put(key, value) }
            put("perAppMode", "off"); put("perAppProcesses", JSONArray()); put("perAppTargets", JSONObject())
            put("trustedWiFiNetworks", JSONArray())
        }
        return buildDefaults(local, domain)
    }
    fun normalize(raw: JSONObject, credentials: JSONObject?, domain: (String, JSONObject) -> JSONObject = Native::domain): JSONObject {
        val value = defaults(domain).merge(raw)
        listOf("policyGroupImportVersion", "allowBuiltinProbeSubstitution", "policyCapabilities").forEach(value::remove)
        val normalized = validatePortable(value, hasCredentials = credentials != null, domain = domain)
        value.merge(normalized)
        if (!normalized.has("customDNS")) value.remove("customDNS")
        fields.forEach { field ->
            val item = value.get(field.key)
            if (field.initial is Boolean && item !is Boolean || field.initial is Int && item !is Int ||
                field.initial is String && item !is String || field.choices.isNotEmpty() && item !in field.choices) throw AppFailure("invalid_settings")
        }
        ProbeSettings.validate(value)
        numericAddress(value.getString("bootstrapDNS"))
        value.getString("updateFeedURL").let { if (it.isNotEmpty() && !UpdateCheck.isHttps(it)) throw AppFailure("invalid_update_feed") }
        val (included, excluded) = RoutePlan.canonicalize(value, domain = domain)
        value.put("includedRoutes", JSONArray(included))
        value.put("excludedRoutes", JSONArray(excluded))
        // The per-app part, with the code that says what is wrong with it.
        PerAppList.refusal(value, ElarniApplication.instance.packageName)?.let { throw AppFailure(it) }
        return value
    }
    /** Why a per-app proxy target is refused, in words, or null ([PerAppList.proxyProblem]). */
    fun perAppProxyError(text: String, settings: JSONObject): String? = when (PerAppList.proxyProblem(text, settings)) {
        null -> null
        PerAppList.ProxyProblem.Scheme -> tr(R.string.use_a_socks5_or_http_address)
        PerAppList.ProxyProblem.NotOnDevice -> tr(R.string.use_a_proxy_on_this_device)
        PerAppList.ProxyProblem.NoPort -> tr(R.string.add_the_proxy_port_such_as)
        PerAppList.ProxyProblem.NotOnlyAddress -> tr(R.string.use_only_the_address_and_port)
        PerAppList.ProxyProblem.OwnPort -> tr(R.string.that_is_elarni_s_own_proxy)
    }
    /** A per-app profile, checked as loaded into [settings] ([PerAppList.profile]). */
    fun perAppProfile(text: String, settings: JSONObject): JSONObject = PerAppList.profile(text, settings, ElarniApplication.instance.packageName)
    fun numericAddress(text: String): InetAddress {
        if (text.isBlank() || !Regex("^[0-9a-fA-F:.]+$").matches(text)) throw AppFailure("invalid_settings")
        // Hex-only names such as abc.de pass the filter; getByName would resolve them instead of failing.
        return try { InetAddresses.parseNumericAddress(text) } catch (_: Exception) { throw AppFailure("invalid_settings") }
    }
}

/** A canonical IPv4 or IPv6 route prefix returned by Rust `routePlan` (`"addr/bits"`). */
data class RoutePrefix(val address: InetAddress, val bits: Int) {
    override fun toString() = "${address.hostAddress}/$bits"
}

/**
 * Typed bridge to Rust `elarni-domain`'s `routePlan` v1 operation (`native/elarni-domain/src/cidr.rs`).
 * Kept apart from [Settings], whose titles need the application, so JVM tests can call it with a
 * fixture-backed [domain] lambda without loading JNI.
 */
object RoutePlan {
    data class Plan(
        val ok: Boolean,
        val error: String?,
        val canonicalIncluded: List<String>,
        val canonicalExcluded: List<String>,
        val hasEffectiveRoutes: Boolean,
        val preview: JSONObject?,
        val installed: List<String>,
    )

    fun request(settings: JSONObject, keepDiscovery: Boolean = false): JSONObject {
        val included = settings.optJSONArray("includedRoutes") ?: throw AppFailure("invalid_settings")
        val excluded = settings.optJSONArray("excludedRoutes") ?: JSONArray()
        if ((0 until included.length()).any { included.get(it) !is String } ||
            (0 until excluded.length()).any { excluded.get(it) !is String }) {
            throw AppFailure("invalid_settings")
        }
        return obj(
            "platform" to "android",
            "includedRoutes" to included,
            "excludedRoutes" to excluded,
            "includeAllNetworks" to settings.optBoolean("includeAllNetworks", false),
            "keepDiscovery" to keepDiscovery,
        )
    }

    fun decode(reply: JSONObject): Plan {
        if (reply.opt("schemaVersion") != 1) throw AppFailure("invalid_settings")
        val ok = reply.opt("ok") as? Boolean ?: throw AppFailure("invalid_settings")
        val hasEffective = reply.opt("hasEffectiveRoutes") as? Boolean ?: throw AppFailure("invalid_settings")
        val error = if (reply.isNull("error")) null else reply.opt("error") as? String ?: throw AppFailure("invalid_settings")
        fun stringList(source: JSONObject, key: String): List<String> {
            val array = source.optJSONArray(key) ?: throw AppFailure("invalid_settings")
            return (0 until array.length()).map { array.get(it) as? String ?: throw AppFailure("invalid_settings") }
        }
        val rawPreview = reply.opt("preview")
        val preview = if (rawPreview == null || rawPreview == JSONObject.NULL) {
            null
        } else if (rawPreview is JSONObject) {
            val includeAll = rawPreview.opt("includeAll") as? Boolean ?: throw AppFailure("invalid_settings")
            val inc = stringList(rawPreview, "included")
            val exc = stringList(rawPreview, "excluded")
            obj("included" to JSONArray(inc), "excluded" to JSONArray(exc), "includeAll" to includeAll)
        } else {
            throw AppFailure("invalid_settings")
        }
        if (ok && preview == null) throw AppFailure("invalid_settings")
        return Plan(
            ok = ok,
            error = error,
            canonicalIncluded = stringList(reply, "canonicalIncluded"),
            canonicalExcluded = stringList(reply, "canonicalExcluded"),
            hasEffectiveRoutes = hasEffective,
            preview = preview,
            installed = stringList(reply, "installed"),
        )
    }

    fun plan(
        settings: JSONObject,
        keepDiscovery: Boolean = false,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): Plan {
        val payload = request(settings, keepDiscovery = keepDiscovery)
        val reply = try {
            domain("routePlan", payload)
        } catch (_: Exception) {
            throw AppFailure("invalid_settings")
        }
        return decode(reply)
    }

    /**
     * Validates CIDR syntax/counts and canonicalizes [settings]' `includedRoutes` and `excludedRoutes`
     * via Rust `routePlan`. Preserves the distinction between persistent normalization and tunnel
     * installation: `noEffectiveRoutes` and `tooManyExpandedRoutes` are enforced at [installedRoutes]
     * once actual lockdown/VPN state is known, so previously saved catalogs remain openable and editable.
     */
    fun canonicalize(
        settings: JSONObject,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): Pair<List<String>, List<String>> {
        val included = settings.optJSONArray("includedRoutes") ?: throw AppFailure("invalid_settings")
        val excluded = settings.optJSONArray("excludedRoutes") ?: throw AppFailure("invalid_settings")
        if (included.length() !in 1..64 || excluded.length() > 64) throw AppFailure("invalid_settings")
        val result = plan(settings, keepDiscovery = false, domain = domain)
        val installationOnlyError = result.error == "noEffectiveRoutes" || result.error == "tooManyExpandedRoutes"
        if (!result.ok && !installationOnlyError || result.canonicalIncluded.isEmpty()) {
            throw AppFailure("invalid_settings")
        }
        return result.canonicalIncluded to result.canonicalExcluded
    }

    private fun parseCanonicalPrefix(
        text: String,
        resolve: (String) -> InetAddress = Settings::numericAddress,
    ): RoutePrefix {
        val slash = text.indexOf('/')
        if (slash <= 0 || slash != text.lastIndexOf('/') || slash == text.lastIndex) {
            throw AppFailure("invalid_settings")
        }
        val bitsText = text.substring(slash + 1)
        if (!bitsText.all { it in '0'..'9' } || bitsText.length > 1 && bitsText.startsWith('0')) {
            throw AppFailure("invalid_settings")
        }
        val address = resolve(text.substring(0, slash))
        val bits = bitsText.toIntOrNull() ?: throw AppFailure("invalid_settings")
        if (bits !in 0..(address.address.size * 8)) throw AppFailure("invalid_settings")
        return RoutePrefix(address, bits)
    }

    /** Subtracted VPN routes to install on Android's `VpnService.Builder.addRoute`. */
    fun installedRoutes(
        settings: JSONObject,
        keepDiscovery: Boolean = false,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
        resolve: (String) -> InetAddress = Settings::numericAddress,
    ): List<RoutePrefix> {
        val result = plan(settings, keepDiscovery = keepDiscovery, domain = domain)
        if (!result.ok || !result.hasEffectiveRoutes || result.installed.isEmpty()) {
            throw AppFailure("invalid_settings")
        }
        return result.installed.map { parseCanonicalPrefix(it, resolve) }
    }

    /** Preview routes for `routingCheck`, or `null` outside System VPN or on invalid routes. */
    fun checkRoutes(
        settings: JSONObject,
        keepDiscovery: Boolean = false,
        domain: (String, JSONObject) -> JSONObject = Native::domain,
    ): JSONObject? {
        if (!settings.optBoolean("xrayTunEnabled", true)) return null
        val result = try {
            plan(settings, keepDiscovery = keepDiscovery, domain = domain)
        } catch (_: AppFailure) {
            return null
        }
        return if (result.ok) result.preview else null
    }
}
