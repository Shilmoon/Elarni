package com.elarni

import android.content.Context
import android.os.Build
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI

class ResourceReview(val catalog: Catalog, val routeID: String, val url: String, val warning: JSONObject) : Exception()

/** A backup to seal, and the subscriptions it left out: each a name and a reason, sharing_disabled or sharing_refresh_required. */
data class Backup(val document: JSONObject, val excluded: List<JSONObject>)

/** Value catalog: every editor works on a copy; only Repository publishes it.
 *  A [snapshot] is a published copy that nothing edits, such as the one the screens read many times in a frame:
 *  it reads its lists and settings once. */
class Catalog(val data: JSONObject, private val snapshot: Boolean = false) {
    private val read = if (snapshot) java.util.concurrent.ConcurrentHashMap<String, Any>() else null
    @Suppress("UNCHECKED_CAST")
    private fun <T : Any> once(name: String, value: () -> T): T = if (read == null) value() else read.getOrPut(name, value) as T
    val sources get() = once("sources") { data.objects("subscriptions") }
    val routes get() = once("routes") { data.objects("profiles") }
    val assignments get() = data.mapObject("assignments")
    val settings get() = once("settings") { Settings.defaults().merge(data.mapObject("settings")) }
    val selected get() = data.string("selectedNodeId")
    val nodes get() = once("nodes") { sources.flatMap { it.objects("nodes") } }
    val selectedName get() = nodes.firstOrNull { it.string("id") == selected }?.string("name")
    /** The servers a per-app target can name: the shown ones that a tunnel compiles. */
    val targetServers get() = once("targetServers") { nodes.filter { it.string("format") == "xrayProfile" }.map { it.string("id") }.toSet() }
    /** [targetServers] in catalog order, each with its name, its subscription's name and its [endpoint]: the per-app editor's
     *  target menu and its Recent connections name them so ([PerAppList.serverLabels]). */
    val targetServerList get() = once("targetServerList") {
        sources.flatMap { source -> source.objects("nodes").filter { it.string("format") == "xrayProfile" }
            .map { PerAppList.TargetServer(it.string("id"), it.string("name"), source.string("name"), endpoint(it)) } }
    }
    /** The listed apps whose server target is none of [targetServers]: compiling the tunnel fails for them. With [context],
     *  apps that share a UID take one rule, as compiling does ([Catalog.danglingTargets]). */
    fun danglingTargets(context: Context? = null) = Catalog.danglingTargets(settings, targetServers) { name ->
        context?.let { runCatching { it.packageManager.getApplicationInfo(name, 0).uid }.getOrNull() }
    }
    /** Gives the apps routed through [ids], servers that leave the shown ones, the routing rules instead ([Catalog.routeInstead]). */
    fun routeInstead(ids: Collection<String>) {
        val value = data.mapObject("settings")
        val moved = Catalog.routeInstead(value, ids)
        if (moved !== value) data.put("settings", moved)
    }
    fun copy() = Catalog(data.copy())
    fun source(id: String) = sources.firstOrNull { it.string("id") == id } ?: throw AppFailure("not_found")
    fun nodeOrNull(id: String): JSONObject? = if (read != null) once("nodeIndex") { nodes.associateBy { it.string("id") } }[id] else nodes.firstOrNull { it.string("id") == id }
    fun node(id: String) = nodeOrNull(id) ?: throw AppFailure("not_found")
    fun route(id: String) = routes.firstOrNull { it.string("id") == id } ?: throw AppFailure("not_found")
    fun sourceFor(id: String) = sources.firstOrNull { it.objects("nodes").any { node -> node.string("id") == id } } ?: throw AppFailure("not_found")
    fun routeFor(id: String): JSONObject? {
        val routeId = assignments.string(sourceFor(id).string("id"))
        return routes.firstOrNull { it.string("id") == routeId && it.optBoolean("enabled", true) }
    }
    private fun put(key: String, value: JSONObject) {
        val items = data.objects(key).toMutableList()
        val at = items.indexOfFirst { it.string("id") == value.string("id") }
        if (at < 0) items.add(value) else items[at] = value
        data.put(key, JSONArray(items))
    }
    fun putSource(value: JSONObject) = put("subscriptions", value)
    fun putRoute(value: JSONObject) = put("profiles", value)
    fun validate() {
        // Edits reach the limits; only an unreadable catalog is corrupt.
        if (sources.size > 1024 || routes.size > 256 || nodes.size > 4096) throw AppFailure("catalog_limit")
        if (data.optInt("version") != 1 || !installationPattern.matches(data.string("installationID"))) throw AppFailure("storage_corrupt")
        for (items in listOf(sources, routes, nodes)) {
            val ids = items.map { it.string("id") }
            if (ids.toSet().size != ids.size || ids.any { !idPattern.matches(it) }) throw AppFailure("storage_corrupt")
        }
        if ((sources + nodes).any { it.string("name").length > 1024 }) throw AppFailure("catalog_limit")
        sources.forEach { source ->
            if (source.has("url") && safeURL(source.string("url")) == null) throw AppFailure("storage_corrupt")
        }
        nodes.forEach {
            if (it.string("format") !in listOf("xrayProfile", "telegram") || it.optJSONObject("config") == null) throw AppFailure("storage_corrupt")
        }
        routes.forEach { if (it.optJSONObject("profile") == null || it.optJSONObject("routeModel") == null) throw AppFailure("storage_corrupt") }
        if (selected.isNotEmpty() && nodes.none { it.string("id") == selected && it.string("format") == "xrayProfile" }) throw AppFailure("storage_corrupt")
        assignments.keys().forEach { source(it); route(assignments.getString(it)) }
        data.put("settings", Settings.normalize(settings, data.optJSONObject("inboundCredentials")))
    }
    /** Raises the old 256 TCP / 128 UDP defaults once; they refuse new TUN flows under daily load. Later choices are kept. */
    fun migrateSessionLimits(): Boolean {
        if (data.optBoolean("sessionLimitsMigrated")) return false
        val value = settings
        if (value.getInt("tcpMaxConnections") == 256) value.put("tcpMaxConnections", 2048)
        if (value.getInt("udpMaxConnections") == 128) value.put("udpMaxConnections", 1024)
        data.put("settings", value).put("sessionLimitsMigrated", true)
        return true
    }
    /** Resolves a DNS pair saved while "Use profile DNS" was its own switch; see [DnsChoice.migrate]. Before [validate]. */
    fun migrateDNS(): Boolean {
        val value = settings
        if (!DnsChoice.migrate(value)) return false
        data.put("settings", value)
        return true
    }
    /** Allowing other apps makes the key their broadcasts carry, once: turning it off and on keeps the apps working. */
    fun ensureControlKey(): Boolean {
        if (!settings.optBoolean("allowExternalControl") || data.string("externalControlKey").isNotEmpty()) return false
        data.put("externalControlKey", RemoteControl.newKey())
        return true
    }
    fun parseNodes(imported: JSONObject, previous: List<JSONObject>): List<JSONObject> {
        val parsed = imported.objects("profiles").map { it.copy().apply {
            if (string("format") == "telegram" && has("url")) put("config", obj("url" to get("url")))
        } }
        if (parsed.isEmpty() || parsed.size > 4096) throw AppFailure("unsupported_profile")
        fun identity(node: JSONObject) = Native.domain("catalogIdentity", node.getJSONObject("config")).getString("identity")
        val available = previous.sortedBy { if (it.string("id") == selected) 0 else 1 }
        // Index each node's identity once; pairwise matching made O(n*m) native calls
        // and held the repository lock (and Disconnect) for large subscriptions.
        val formats = parsed.map { it.string("format") }.toSet()
        val byIdentity = HashMap<String, ArrayDeque<JSONObject>>()
        available.filter { it.string("format") in formats }.forEach {
            byIdentity.getOrPut(it.string("format") + "\n" + identity(it)) { ArrayDeque() }.add(it)
        }
        val claimed = java.util.Collections.newSetFromMap(java.util.IdentityHashMap<JSONObject, Boolean>())
        val matches = mutableMapOf<Int, JSONObject>()
        parsed.forEachIndexed { i, node ->
            val old = byIdentity[node.string("format") + "\n" + identity(node)]?.removeFirstOrNull()
            if (old != null) { matches[i] = old; claimed.add(old) }
        }
        // A server the user renamed keeps the provider's name for matching.
        fun providerName(node: JSONObject) = node.string("providerName", node.string("name"))
        // 3x-ui picks a REALITY server's shortId and serverName per fetch and writes the traffic left into the
        // remark, which defeats the stage before and the ones after this one. Without those values a still
        // unmatched identity that occurs as often on both sides pairs (see [pairByStableIdentity]).
        val unmatched = parsed.indices.filter { it !in matches }
        val unclaimed = previous.withIndex().filter { it.value !in claimed }
        if (unmatched.isNotEmpty() && unclaimed.isNotEmpty()) {
            fun stableKey(node: JSONObject) = node.string("format") + "\n" +
                Native.domain("catalogStableIdentity", node.getJSONObject("config")).getString("identity")
            pairByStableIdentity(unmatched.map { Pairing(it, stableKey(parsed[it]), parsed[it].string("name")) },
                // A server stored before feedIndex keeps its place in the list.
                unclaimed.map { (index, old) -> Pairing(old, stableKey(old), providerName(old), old.optInt("feedIndex", index)) })
                .forEach { (i, old) -> matches[i] = old; claimed.add(old) }
        }
        // Name, protocol, transport and security tell same-named servers apart when a provider rotates their keys.
        fun logicalKey(node: JSONObject): String {
            val outbounds = node.mapObject("config").objects("outbounds")
            val stream = outbounds.firstOrNull()?.mapObject("streamSettings")
            return listOf(node.string("format"), providerName(node), if (outbounds.size > 1) "profile" else outbounds.firstOrNull()?.string("protocol").orEmpty(),
                stream?.string("network").orEmpty(), stream?.string("security").orEmpty()).joinToString("\n")
        }
        val keys = parsed.map(::logicalKey)
        val parsedKeys = keys.groupingBy { it }.eachCount()
        val byKey = available.filter { it !in claimed }.groupBy(::logicalKey)
        val parsedNames = parsed.groupingBy { it.string("name") }.eachCount()
        val previousNames = previous.groupingBy(::providerName).eachCount()
        val byName = available.groupBy(::providerName)
        return parsed.mapIndexed { i, value ->
            if (value.string("format") !in listOf("xrayProfile", "telegram") || value.optJSONObject("config") == null) throw AppFailure("unsupported_profile")
            var old = matches[i]
            if (old == null && parsedKeys[keys[i]] == 1) {
                old = byKey[keys[i]]?.filter { it !in claimed }?.singleOrNull()
                if (old != null) claimed.add(old)
            }
            if (old == null && parsedNames[value.string("name")] == 1 && previousNames[value.string("name")] == 1) {
                old = byName[value.string("name")]?.firstOrNull { it !in claimed && it.string("format") == value.string("format") }
                if (old != null) claimed.add(old)
            }
            var config = value.getJSONObject("config")
            config.objects("elarniGroups").forEach { group ->
                val choice = old?.mapObject("groupOverrides")?.string(group.string("name"))
                if (choice in group.strings("options")) group.put("selected", choice)
            }
            val oldIdentity = old?.let { canonical(it.getJSONObject("config")) }
            var unchanged = oldIdentity == canonical(config)
            // 3x-ui sends one of a server's REALITY shortIds and serverNames at random per fetch; that alone must not restart the tunnel.
            if (old != null && !unchanged && old.has("lastSuccessAt")) {
                config = Native.domain("keepShortIds", obj("previous" to old.getJSONObject("config"), "config" to config, "lastSuccessAt" to old.getDouble("lastSuccessAt"), "now" to now())).getJSONObject("config")
                value.put("config", config)
                unchanged = oldIdentity == canonical(config)
            }
            value.put("id", old?.string("id") ?: newId())
                // Its place in this feed, the order the next refresh pairs in.
                .put("feedIndex", i)
                .put("favorite", old?.optBoolean("favorite") ?: false)
                .put("configurationRevision", if (old != null && unchanged) old.string("configurationRevision", old.string("id")) else newId())
            listOf("lastSuccessAt", "lastSuccessRevision", "groupOverrides", "ipPreference").forEach { key -> if (old?.has(key) == true) value.put(key, old.get(key)) }
            if (old?.has("providerName") == true) value.put("providerName", value.string("name")).put("name", old.string("name"))
            value
        }
    }
    fun importText(text: String): JSONObject? {
        if (text.toByteArray().size !in 1..4*1024*1024) throw AppFailure("input_too_large")
        val input = Native.call("normalizeClientInput", obj("text" to text))
        val content = input.getString("text")
        val decoded = runCatching { Native.domain("decodeRouting", obj("content" to content)) }.getOrNull()
        if (decoded != null) { importRouting(content); return null }
        // The core tells a subscription from a proxy link, as on every platform: an http(s) URL is an HTTP proxy at
        // a root path unless it is a panel's https://host/#Name.
        if (input.string("kind") == "subscription") return refresh(addSource(content.trim(), input))
        val imported = Native.call("importClientProfiles", obj("text" to content))
        // Local imports join one group and skip servers it already has. Hidden
        // imports keep their own group so their sharing limit doesn't spread.
        val hidden = imported.optBoolean("hideURL")
        val group = if (hidden) null else sources.firstOrNull { source -> !source.has("url") && source.objects("nodes").none { it.optBoolean("hideURL") } }
        val id = group?.string("id") ?: newId()
        val kept = group?.objects("nodes").orEmpty()
        fun key(node: JSONObject) = node.string("format") + "\n" + Native.domain("catalogIdentity", node.getJSONObject("config")).getString("identity")
        val known = kept.associateByTo(mutableMapOf(), ::key)
        val nodes = parseNodes(imported, emptyList()).filter { known.putIfAbsent(key(it), it) == null }.onEach { it.put("hideURL", hidden) }
        val source = (group ?: obj("id" to id, "name" to input.string("name", "Local profiles"), "format" to "source", "status" to "ready"))
            .put("nodes", JSONArray(kept + nodes))
        putSource(source)
        addressedRouting(imported.strings("directives").filter(::isRoutingLink)).forEach { importsRouting(it, id) }
        // The group's page counts what its latest import left out, as a subscription's does for its latest refresh.
        val metadata = source.mapObject("metadata").apply { remove("skippedServers"); remove("skippedKinds") }
        val added = leaveOutUnusable(source, nodes, imported, metadata)
        if (metadata.length() > 0) source.put("metadata", metadata)
        if (selected.isEmpty()) added.firstOrNull { it.string("format") == "xrayProfile" }?.let { data.put("selectedNodeId", it.string("id")) }
        return null
    }
    /** Counts in [metadata] the lines [imported] could not read, then leaves out of [source] the servers of [added], the ones a refresh or
     *  an import brings, that the compiler refuses, and counts them too. With none of [added] left the change fails; returns the rest. */
    private fun leaveOutUnusable(source: JSONObject, added: List<JSONObject>, imported: JSONObject, metadata: JSONObject): List<JSONObject> {
        // Lines the importer cannot read are left out; the subscription page says how many and of which kind.
        if (imported.optInt("skippedCount") > 0) metadata.put("skippedServers", imported.optInt("skippedCount").toString())
            .put("skippedKinds", imported.objects("skipped").map { it.string("kind") }.filter(String::isNotEmpty).distinct().take(5).joinToString(", "))
        // A server the compiler refuses is left out like a line the importer cannot read.
        val refused = mutableListOf<JSONObject>()
        try { validateNodes(only = source.string("id"), ids = added.map { it.string("id") }.toSet(), refused = refused) } catch (_: OutOfMemoryError) { throw AppFailure("input_too_large") }
        if (refused.isEmpty()) return added
        val gone = refused.map { it.string("id") }.toSet()
        val kept = added.filter { it.string("id") !in gone }
        if (kept.isEmpty()) throw AppFailure("unsupported_profile")
        val kinds = metadata.string("skippedKinds").split(", ") + refused.map { it.mapObject("config").objects("outbounds").firstOrNull()?.string("protocol").orEmpty() }
        metadata.put("skippedServers", ((metadata.string("skippedServers").toIntOrNull() ?: 0) + refused.size).toString())
            .put("skippedKinds", kinds.filter(String::isNotEmpty).distinct().take(5).joinToString(", "))
        source.put("nodes", JSONArray(source.objects("nodes").filter { it.string("id") !in gone }))
        return kept
    }
    /** Imports a provider's routing link. A link the decoder refuses is left out and reported as false:
     *  it must not cost the user the servers it came with. */
    private fun importsRouting(link: String, provider: String): Boolean {
        if (runCatching { Native.domain("decodeRouting", obj("content" to link)) }.isFailure) return false
        importRouting(link, provider = provider)
        return true
    }
    fun addSource(url: String, input: JSONObject = JSONObject()): String {
        if (safeURL(url) == null) throw AppFailure("invalid_target")
        sources.firstOrNull { it.string("url") == url }?.let { return it.string("id") }
        val id = newId()
        putSource(obj("id" to id, "url" to url, "name" to input.string("name", URI(url).host),
            "importedName" to input.opt("name"), "shareLink" to input.opt("shareLink"),
            "format" to "source", "status" to "pending", "nodes" to JSONArray(), "links" to obj("source" to url)))
        return id
    }
    private fun feedURL(source: JSONObject, format: String) = if (format == "source") source.getString("url") else source.mapObject("links").getString(format)
    /** The X-HWID the next refresh of this subscription sends, named by the same Go code. */
    fun deviceID(id: String): String {
        val source = source(id)
        if (!source.has("url")) throw AppFailure("invalid_input")
        return Native.call("subscriptionDeviceID", obj("url" to feedURL(source, source.string("format", "source")), "installationId" to data.getString("installationID"),
            "httpHost" to source.mapObject("fetchOptions").string("httpHost"), "deviceSalt" to source.string("deviceSalt"))).getString("deviceId")
    }
    fun refresh(id: String, approval: JSONArray? = null, format: String? = null): JSONObject? {
        val source = source(id)
        val targetFormat = format ?: source.string("format", "source")
        if (targetFormat !in listOf("source", "raw", "json", "clash")) throw AppFailure("invalid_input")
        val url = feedURL(source, targetFormat)
        val feed = Native.cancellable("fetchSubscription", obj("url" to url, "installationId" to data.getString("installationID"),
            "approvedChain" to (approval ?: if (targetFormat == source.string("format")) source.optJSONArray("approvedChain") ?: JSONArray() else JSONArray()),
            "fallbackHosts" to (source.optJSONArray("fallbackHosts") ?: JSONArray()), "deviceOS" to "Android", "deviceVersion" to Build.VERSION.RELEASE, "deviceModel" to Build.MODEL).merge(source.mapObject("fetchOptions").copy().apply { remove("refreshHours") })
            .put("proxy", Engine.fetchProxy ?: JSONObject.NULL)
            // The provider's backup URL stands in for its main URL, not for other formats.
            .apply { if (targetFormat == "source" && source.has("fallbackURL")) put("fallbackURL", source.getString("fallbackURL")) }
            .apply { if (source.has("deviceSalt")) put("deviceSalt", source.getString("deviceSalt")) })
        feed.optJSONObject("warning")?.let {
            source.put("status", "needsApproval").put("riskCodes", it.optJSONArray("riskCodes"))
            return it.copy().put("subscriptionId", id).put("format", targetFormat)
        }
        val body = feed.getString("body")
        val headers = feed.mapObject("headers")
        val migration = JSONObject().apply { listOf("new-url", "new-domain", "fallback-url").forEach { if (headers.has(it)) put(it, headers.get(it)) } }
        val imported = Native.call("importClientProfiles", obj("text" to body, "sourceURL" to url, "migrationHeaders" to migration))
        // The core takes a public feed's message lines ("📊 10GB left", "Device limit reached") out of its servers
        // and returns the ones to show.
        val profiles = imported.objects("profiles")
        val notices = imported.strings("notices")
        // Hidden servers are matched too, so that a refresh keeps them out.
        val hiddenIDs = source.objects("hiddenNodes").map { it.string("id") }.toSet()
        // A feed of messages alone leaves the subscription without servers.
        val (hidden, nodes) = (if (profiles.isEmpty() && notices.isNotEmpty()) emptyList()
            else parseNodes(imported, source.objects("nodes") + source.objects("hiddenNodes"))).partition { it.string("id") in hiddenIDs }
        val metadata = obj("hideURL" to (headers.string("hide-url").lowercase() in listOf("1", "true", "yes") || imported.optBoolean("hideURL")))
        val links = obj("source" to feed.getString("url"))
        readHeaders(headers, metadata, links)
        val info = runCatching { JSONObject(body).mapObject("info") }.getOrDefault(JSONObject())
        mapOf("enabled" to "enabled", "online" to "isOnline").forEach { (key, field) -> if (info.opt(field) is Boolean) metadata.put(key, info.get(field)) }
        if (!metadata.has("announcement")) display(info.string("announce"))?.let { metadata.put("announcement", it) }
        if (info.optBoolean("hide_url")) metadata.put("hideURL", true)
        listOf("upload", "download", "total").forEach { if (!metadata.has(it) && info.opt("${it}Byte") is Number && info.optLong("${it}Byte") >= 0) metadata.put(it, info.get("${it}Byte")) }
        mapOf("raw" to "subUrl", "json" to "subJsonUrl", "clash" to "subClashUrl", "support" to "subSupportUrl").forEach { (key, field) -> safeURL(info.string(field))?.let { links.put(key, it) } }
        // Only the default format's response names the other formats; a refresh in one of them keeps the names it has.
        if (targetFormat != "source") listOf("raw", "json", "clash").forEach { if (!links.has(it) && source.mapObject("links").has(it)) links.put(it, source.mapObject("links").getString(it)) }
        val migrated = imported.string("newSourceURL")
        if (migrated.isNotEmpty()) { source.put("url", migrated).put("shareLink", migrated); listOf("raw", "json", "clash").forEach(links::remove) }
        if (targetFormat == "source" && imported.string("fallbackURL").isNotEmpty()) source.put("fallbackURL", imported.getString("fallbackURL"))
        if (imported.strings("directives").any { !isRoutingLink(it) }) metadata.put("directiveNotice", "Unsupported provider directives")
        if (imported.optBoolean("systemResolverDNS")) metadata.put("dnsNotice", "The provider's DNS asks this device's resolver, outside the tunnel. Elarni uses its own DNS for these servers.")
        val title = display(headers.string("profile-title")) ?: source.string("importedName", source.string("providerName", URI(url).host))
        val hours = refreshHours(source, metadata)
        source.put("providerName", title).put("name", source.string("manualName", title))
            .put("nodes", JSONArray(nodes)).put("hiddenNodes", JSONArray(hidden)).put("metadata", metadata).put("links", links).put("status", "ready")
            .put("riskCodes", JSONArray()).put("refreshError", JSONObject.NULL).put("failures", 0)
            .put("format", if (migrated.isEmpty()) targetFormat else "source")
            .put("approvedChain", if (migrated.isEmpty()) feed.optJSONArray("approvedChain") ?: JSONArray() else JSONArray())
            .put("lastSuccessfulFetch", now()).put("refreshInterval", hours * 3600)
            .put("nextRefreshAt", now() + hours * 3600 * (0.9 + java.security.SecureRandom().nextDouble() * 0.2))
        // Each refresh replaces the messages; a feed without any leaves none.
        if (notices.isEmpty()) source.remove("notices") else source.put("notices", JSONArray(notices))
        if (metadata.opt("routingEnabled") != false) {
            // The header is the provider's routing in any form the decoder reads (a link, bare base64 or JSON, "off").
            addressedRouting(listOf(headers.string("routing")).filter(String::isNotEmpty) + imported.strings("directives").filter(::isRoutingLink))
                .forEach { if (!importsRouting(it, id)) metadata.put("directiveNotice", "Unsupported provider directives") }
        }
        // Lines and servers this app cannot use are left out; with no server left the refresh fails.
        val usable = leaveOutUnusable(source, nodes, imported, metadata)
        reconcileSelection()
        if (selected.isEmpty()) usable.firstOrNull { it.string("format") == "xrayProfile" }?.let { data.put("selectedNodeId", it.string("id")) }
        return null
    }
    fun refreshFailed(id: String, code: String) {
        val item = source(id)
        val failures = item.optInt("failures") + 1
        // A provider that wants this device registered, or has too many, is asked again at the regular interval:
        // the user may free a slot on its site or reset the device ID meanwhile.
        item.put("status", "failed").put("refreshError", code).put("failures", failures)
            .put("nextRefreshAt", if (code in deviceReplies) now() + refreshHours(item).coerceIn(1, 168) * 3600 else now() + retryDelay(failures))
    }
    fun nextRefresh(item: JSONObject): Double? {
        if (!item.has("url") || item.string("status") == "needsApproval") return null
        if (item.optInt("failures") > 0) return when {
            !item.isNull("nextRefreshAt") -> item.optDouble("nextRefreshAt")
            // Older versions saved no time after a device reply and never asked again.
            item.string("refreshError") in deviceReplies ->
                if (item.has("lastSuccessfulFetch")) item.getDouble("lastSuccessfulFetch") + refreshHours(item).coerceIn(1, 168) * 3600 else now()
            else -> null
        }
        val hours = refreshHours(item)
        if (item.has("lastSuccessfulFetch") && item.optInt("refreshInterval") != hours * 3600) return item.getDouble("lastSuccessfulFetch") + hours * 3600
        return if (item.isNull("nextRefreshAt")) null else item.optDouble("nextRefreshAt")
    }
    // The user's override, else the provider's Profile-Update-Interval, else the app setting.
    fun refreshHours(item: JSONObject, metadata: JSONObject = item.mapObject("metadata")) =
        item.mapObject("fetchOptions").string("refreshHours").toIntOrNull()
            ?: metadata.optInt("updateIntervalHours").takeIf { it > 0 } ?: settings.getInt("subscriptionAutoUpdateHours")
    fun reconcileSelection() {
        if (selected.isNotEmpty() && nodes.none { it.string("id") == selected }) data.put("selectedNodeId", JSONObject.NULL)
    }
    /** Whether the selection moved off [previous] because that server is gone. */
    fun replacedSelection(previous: String) =
        previous.isNotEmpty() && selected.isNotEmpty() && selected != previous && nodeOrNull(previous) == null
    fun selectGroup(nodeId: String, groupName: String, choice: String) {
        val node = node(nodeId)
        val group = node.mapObject("config").objects("elarniGroups").firstOrNull { it.string("name") == groupName } ?: throw AppFailure("invalid_input")
        if (choice !in group.strings("options")) throw AppFailure("invalid_input")
        group.put("selected", choice)
        node.put("groupOverrides", node.mapObject("groupOverrides").put(groupName, choice)).put("configurationRevision", newId())
    }
    /** Once the user assigns a subscription's routing, the provider's directives no longer change it; refreshes still update the provider's own profile. */
    fun assignRouting(sourceId: String, routeId: String?, byUser: Boolean = true) {
        val source = source(sourceId)
        if (!byUser && source.optBoolean("manualRouting")) return
        if (routeId == null) assignments.remove(sourceId) else assignments.put(sourceId, routeId)
        if (byUser) source.put("manualRouting", true)
    }
    fun importRouting(content: String, provider: String? = null, update: String? = null, forceNew: Boolean = false): String? {
        val parsed = Native.domain("decodeRouting", obj("content" to content)).getJSONObject("import")
        val target = provider ?: nodes.firstOrNull { it.string("id") == selected }?.let { sourceFor(selected).string("id") }
        if (parsed.string("action") == "off") {
            if (target == null) throw AppFailure("no_selection")
            assignRouting(target, null, byUser = provider == null); return null
        }
        val profile = parsed.getJSONObject("profile")
        var title = display(profile.string("Name")) ?: "Routing profile"
        if (forceNew) {
            // A new profile takes a name of its own; the same name is how a repeated import finds the profile to replace.
            val base = title; var suffix = 2
            while (routes.any { it.string("name") == title }) title = "$base ${suffix++}"
            profile.put("Name", title)
        }
        val previous = if (forceNew) null else if (update != null) route(update) else routes.firstOrNull {
            if (provider == null) it.string("providerSubscriptionId").isEmpty() && it.string("name") == title else it.string("providerSubscriptionId") == provider
        }
        val id = previous?.string("id") ?: newId()
        if (parsed.optBoolean("activate")) {
            if (target == null) throw AppFailure("no_selection")
            assignRouting(target, id, byUser = provider == null)
        }
        if (provider != null && previous?.optBoolean("edited") == true) { previous.put("original", profile); return id }
        val retained = JSONObject()
        profile.objects("ManagedSources").forEach { source ->
            val old = previous?.mapObject("profile")?.objects("ManagedSources")?.firstOrNull { old -> listOf("id", "url", "destination", "matchMode").all { old.opt(it) == source.opt(it) } }
            val values = previous?.mapObject("lists")?.opt(source.string("id"))
            if (old != null && values != null) retained.put(source.string("id"), values)
        }
        val value = previous?.copy() ?: JSONObject()
        value.put("id", id).put("name", title).put("source", if (provider != null) "provider" else previous?.string("source", "local") ?: "local")
            .put("providerSubscriptionId", provider ?: previous?.opt("providerSubscriptionId") ?: JSONObject.NULL)
            .put("edited", update != null).put("enabled", previous?.optBoolean("enabled", true) ?: true)
            .put("profile", profile).put("original", if (provider != null) profile else previous?.optJSONObject("original") ?: profile)
            .put("lists", retained).put("routeModel", Native.domain("mergeManagedRouting", obj("profile" to profile, "lists" to retained)).getJSONObject("routeModel"))
        if (previous == null || canonical(previous.mapObject("profile")) != canonical(profile)) {
            // A rule edit reduces the downloaded geofiles again; only new geofile links download them again.
            val kept = previous?.string("assetRevision").orEmpty().ifEmpty { previous?.string("originalAssetRevision").orEmpty() }
            if (kept.isNotEmpty() && listOf("Geoipurl", "Geositeurl").all { previous!!.mapObject("profile").string(it) == profile.string(it) }) value.put("originalAssetRevision", kept)
            else value.remove("originalAssetRevision")
            value.remove("assetRevision")
        }
        value.put("geofileStatus", if (listOf("Geoipurl", "Geositeurl").any { profile.string(it).isNotEmpty() }) "pending" else "ready")
        value.put("nextManagedRefreshAt", if (profile.objects("ManagedSources").isEmpty()) JSONObject.NULL else now())
        putRoute(value)
        return id
    }
    // A full refresh updates each list on its own: a failed one keeps its last download,
    // and the route records the first error and retries on the subscription schedule.
    fun refreshManaged(id: String, sourceId: String = "") {
        val route = route(id); val profile = route.getJSONObject("profile")
        val sources = profile.objects("ManagedSources").filter { sourceId.isEmpty() || it.string("id") == sourceId }
        if (sourceId.isNotEmpty() && sources.isEmpty()) throw AppFailure("not_found")
        val previous = route.mapObject("lists")
        val lists = if (sourceId.isEmpty()) JSONObject() else previous.copy()
        var error: String? = null
        sources.forEach { source ->
            try {
                val feed = resource(id, source.getString("url"), "domains")
                val text = String(Base64.decode(feed.getString("body"), Base64.DEFAULT), Charsets.UTF_8)
                lists.put(source.getString("id"), Native.domain("parseManagedDomains", obj("text" to text, "matchMode" to source.getString("matchMode"))).getJSONArray("domains"))
            } catch (failure: AppFailure) {
                if (sourceId.isNotEmpty() || failure.code in listOf("cancelled", "fetch_cancelled")) throw failure
                error = error ?: failure.code
                previous.optJSONArray(source.getString("id"))?.let { lists.put(source.getString("id"), it) }
            }
        }
        // Merged lists over the routing limits are unusable, so the route keeps its previous ones.
        val model = try { Native.domain("mergeManagedRouting", obj("profile" to profile, "lists" to lists)).getJSONObject("routeModel") }
            catch (failure: AppFailure) { if (sourceId.isNotEmpty()) throw failure; error = failure.code; null }
        if (model != null) route.put("lists", lists).put("routeModel", model)
        if (sourceId.isNotEmpty()) { route.put("managedError", JSONObject.NULL); return }
        val failures = if (error == null) 0 else route.optInt("managedFailures") + 1
        route.put("managedError", error ?: JSONObject.NULL).put("managedFailures", failures)
            .put("nextManagedRefreshAt", now() + if (error == null) 86400 else retryDelay(failures))
    }
    /** With a stored copy's [validators] (etag, lastModified) the reply may be notModified, with no body.
     *  A geofile goes to [destination] as it arrives, and the reply has its size instead of a body. */
    fun resource(routeID: String, url: String, kind: String, validators: JSONObject = JSONObject(), destination: java.io.File? = null): JSONObject {
        val feed = Native.cancellable("fetchResource", obj("url" to url, "resourceKind" to kind,
            "approvedChain" to (route(routeID).mapObject("approvedResources").optJSONArray(url) ?: JSONArray()),
            "etag" to validators.string("etag"), "lastModified" to validators.string("lastModified"))
            .put("proxy", Engine.fetchProxy ?: JSONObject.NULL).put("destination", destination?.absolutePath))
        feed.optJSONObject("warning")?.let { throw ResourceReview(this, routeID, url, it) }
        return feed
    }
    fun compile(id: String, context: Context? = null, vpn: Boolean = settings.getBoolean("xrayTunEnabled"), inboundAuth: JSONObject? = null): JSONObject =
        compileNode(node(id), routeFor(id), settings, context, vpn, inboundAuth)
    private fun compileNode(node: JSONObject, route: JSONObject?, setting: JSONObject, context: Context?, vpn: Boolean, inboundAuth: JSONObject? = null): JSONObject {
        if (node.string("format") != "xrayProfile") throw AppFailure("unsupported_profile")
        return compiled(compileRequest(node, route, setting, context, vpn, inboundAuth).put("profile", node.getJSONObject("config")))
    }
    /** The compile request of [node] without its profile: of the server it holds only the IP preference. */
    private fun compileRequest(node: JSONObject, route: JSONObject?, setting: JSONObject, context: Context?, vpn: Boolean, inboundAuth: JSONObject?): JSONObject {
        val preference = node.string("ipPreference", setting.string("profilePreferredIP", "inherit"))
        val perApp = context != null && setting.getString("perAppMode") != "off"
        // An uninstalled app has no UID. Its package name never matches one, so the rest of the list still applies.
        fun process(name: String) = context?.takeIf { perApp }?.let { runCatching { it.packageManager.getApplicationInfo(name, 0).uid.toString() }.getOrNull() } ?: name
        val runtime = obj("httpInboundEnabled" to setting.getBoolean("httpInboundEnabled"), "httpPort" to setting.getInt("httpPort"),
            "allowLan" to setting.getBoolean("allowLAN"), "fragmentationEnabled" to setting.getBoolean("fragmentationEnabled"),
            "fragmentPackets" to setting.getString("fragmentPackets"), "fragmentLength" to setting.getString("fragmentLength"), "fragmentInterval" to setting.getString("fragmentInterval"),
            "muxEnabled" to setting.getBoolean("muxEnabled"), "tlsFingerprint" to setting.getString("tlsFingerprint"), "preferredIp" to node.string("ipPreference", setting.getString("preferredIP")),
            "connectionIdleSeconds" to setting.getInt("idleTimeoutSeconds"), "sniffingEnabled" to setting.getBoolean("sniffingEnabled"),
            "useDnsFromJson" to setting.getBoolean("useDNSFromJSON"), "profileDnsMode" to setting.getString("profileDNSMode"),
            "perAppMode" to setting.getString("perAppMode"), "perAppProcesses" to JSONArray(setting.strings("perAppProcesses").map(::process)))
        // Validating every server leaves targets out: one deleted server must fail its app's connect, not every catalog change.
        if (perApp) runtime.put("perAppTargets", perAppTargets(setting, ::process))
        (if (setting.getBoolean("inboundAuthEnabled")) data.getJSONObject("inboundCredentials") else inboundAuth)?.let { runtime.put("inboundAuth", it) }
        val request = obj("socksPort" to setting.getInt("socksPort"), "packetBackend" to if (vpn) "xrayTun" else "nativeTun2Proxy", "tunMtu" to ElarniVpnService.MTU, "runtime" to runtime)
        route?.let { request.put("routes", it.getJSONObject("routeModel")) }
        if (preference != "inherit") request.put("preferredIp", preference)
        return request
    }
    /** The servers a core runs, each with the routing profile that is on for it ([Automation.coreRunnable]). */
    private fun coreRunnable() = once("coreRunnable") { Automation.coreRunnable(sources, routes, assignments) }
    /** The servers the tunnel's core may move to by itself when the selected one stops answering ([Automation.coreBackups]). */
    fun coreBackups(): List<String> {
        val config = data.optJSONObject("automation") ?: return emptyList()
        val runs = coreRunnable()
        if (!config.optBoolean("enabled") || selected !in runs) return emptyList()
        // A profile is written out once, whichever of the servers run under it.
        val sizes = java.util.IdentityHashMap<Any, Long>()
        fun size(value: Any?) = if (value == null) 0L else sizes.getOrPut(value) { value.toString().length.toLong() }
        return Automation.coreBackups(config, selected, runs::containsKey, { id -> runs.getValue(id).let { (node, route) -> size(node.opt("config")) + size(route?.opt("routeModel")) } })
    }
    /** Whether a tunnel whose core changes between the servers [running] starts again under this catalog
     *  ([Automation.coreServersChanged]); [revised] says which of them the change gave another config. */
    fun coreServersChanged(running: Collection<String>, revised: (String) -> Boolean): Boolean =
        Automation.coreServersChanged(running, data.optJSONObject("automation") ?: Automation.defaults(), selected, coreRunnable()::containsKey, revised)
    /** What a core that the server [started] started holds of its servers [running] besides their configs ([Automation.coreRules]). */
    fun coreRules(started: String, running: Collection<String>) = Automation.coreRules(sources, routes, assignments, settings, started, running)
    /** What the geofiles of routing profile [id] are reduced to ([Automation.assetSelectors]). */
    fun assetSelectors(id: String) = Automation.assetSelectors(sources, routes, assignments, id)
    /** Whether the reduced files of routing profile [id] were made for other lists ([Automation.assetsStale]). */
    fun assetsStale(id: String) = Automation.assetsStale(sources, routes, assignments, id)
    /** [compile] for the tunnel of server [id] whose core may move to [backups], each given as the tunnel its own start would
     *  compile ([Automation.coreCandidates]): its config, and the compiler's "failover", which names the outbounds of the
     *  ones it kept ([Automation.corePlan]); null without any. */
    fun compileTunnel(id: String, backups: List<String>, context: Context?, inboundAuth: JSONObject? = null): Pair<JSONObject, JSONObject?> {
        val node = node(id)
        if (node.string("format") != "xrayProfile") throw AppFailure("unsupported_profile")
        val request = compileRequest(node, routeFor(id), settings, context, settings.getBoolean("xrayTunEnabled"), inboundAuth).put("profile", node.getJSONObject("config"))
        if (backups.isNotEmpty()) request.getJSONObject("runtime").put("failoverCandidates", JSONArray(Automation.coreCandidates(sources, routes, assignments, settings, id, backups)))
        val reply = Native.domain("compileProfile", request)
        return tunnelConfig(reply) to reply.optJSONObject("failover")
    }
    private fun compiled(request: JSONObject) = tunnelConfig(Native.domain("compileProfile", request))
    private fun tunnelConfig(reply: JSONObject): JSONObject {
        val config = JSONObject(reply.getString("configUtf8"))
        config.put("log", obj("loglevel" to "none"))
        config.put("stats", JSONObject())
        config.put("policy", config.mapObject("policy").put("system", obj("statsInboundUplink" to true, "statsInboundDownlink" to true)))
        // Android owns routes and upstream selection; core owns the userspace stack.
        config.objects("inbounds").filter { it.string("protocol") == "tun" }.forEach { inbound ->
            val options = inbound.mapObject("settings")
            options.remove("autoSystemRoutingTable"); options.remove("autoOutboundsInterface")
            options.put("name", "elarni").put("mtu", ElarniVpnService.MTU)
            inbound.put("settings", options)
        }
        return config
    }
    // Apps sharing a UID share one rule, so the first listed app's target wins. The failure names every app whose server is
    // gone, as [danglingTargets] finds them.
    private fun perAppTargets(setting: JSONObject, process: (String) -> String): JSONArray {
        val targets = setting.mapObject("perAppTargets"); val seen = mutableSetOf<String>()
        val missing = mutableListOf<String>()
        val rules = JSONArray(setting.strings("perAppProcesses").filter(targets::has).mapNotNull { name ->
            val id = process(name).takeIf(seen::add) ?: return@mapNotNull null
            val target = targets.getString(name)
            when {
                target.startsWith("node:") -> nodes.firstOrNull { it.string("id") == target.substring(5) && it.string("format") == "xrayProfile" }
                    ?.let { obj("process" to id, "target" to "server", "server" to it.getJSONObject("config")) } ?: null.also { missing += name }
                target.startsWith("proxy:") -> obj("process" to id, "target" to "proxy", "proxy" to target.substring(6))
                else -> obj("process" to id, "target" to target)
            }
        })
        if (missing.isNotEmpty()) throw AppFailure("per_app_target_missing", apps = missing)
        return rules
    }
    /** Compiles each server in turn, which validates it: 4,096 compiled trees at once outgrew the API 30 heap.
     *  A request that compiled before is not compiled again, so an edit costs the servers it changes.
     *  With [refused], only the subscription [only] is compiled, or of it only the servers [ids], and a server the compiler refuses is collected, not thrown. */
    fun validateNodes(only: String? = null, ids: Set<String>? = null, refused: MutableList<JSONObject>? = null, valid: () -> Unit = {}) {
        // Resolve settings and each source's route once; per-node lookups were quadratic.
        val setting = settings
        val vpn = setting.getBoolean("xrayTunEnabled")
        val assigned = assignments
        val allRoutes = routes
        // Servers with one route and one IP preference differ only in their profile.
        val shared = HashMap<String, Pair<JSONObject, String>>()
        sources.forEach { source ->
            if (only != null && source.string("id") != only) return@forEach
            valid()
            val routeId = assigned.string(source.string("id"))
            val route = allRoutes.firstOrNull { it.string("id") == routeId && it.optBoolean("enabled", true) }
            source.objects("nodes").forEach { node ->
                if (node.getString("format") != "xrayProfile" || ids != null && node.string("id") !in ids) return@forEach
                val (request, context) = shared.getOrPut(route?.string("id").orEmpty() + "\n" + node.string("ipPreference")) {
                    compileRequest(node, route, setting, null, vpn, null).let { it to sha256(it.toString()) }
                }
                val profile = node.getJSONObject("config")
                val key = sha256(context + profile.toString())
                if (synchronized(validated) { validated[key] } != null) return@forEach
                try { compiled(request.put("profile", profile)) }
                catch (error: AppFailure) { if (refused == null || error.code != "unsupported_profile") throw error; refused.add(node); return@forEach }
                synchronized(validated) { validated[key] = true }
            }
        }
    }
    fun share(id: String, subscription: Boolean): JSONObject {
        val source = if (subscription) source(id) else sourceFor(id)
        if (source.mapObject("metadata").optBoolean("hideURL")) throw AppFailure("sharing_disabled")
        if (source.has("url") && !source.mapObject("metadata").has("hideURL")) throw AppFailure("sharing_refresh_required")
        val text = if (subscription) source.string("shareLink", source.string("url")) else {
            val node = node(id)
            if (node.optBoolean("hideURL")) throw AppFailure("sharing_disabled")
            if (node.string("format") == "telegram") node.mapObject("config").getString("url") else node.getJSONObject("config").copy().put("remarks", node.getString("name")).toString(2)
        }
        if (text.isEmpty()) throw AppFailure("unsupported_profile")
        return Native.call("clientQR", obj("text" to text)).put("text", text)
    }
    /** Why a server's stored configuration may not be shown, as sharing it may not; null when it may. */
    fun configRefusal(id: String): String? {
        val node = node(id); val source = sourceFor(id)
        return when {
            node.string("format") != "xrayProfile" -> "unsupported_profile"
            node.optBoolean("hideURL") || source.mapObject("metadata").optBoolean("hideURL") -> "sharing_disabled"
            source.has("url") && !source.mapObject("metadata").has("hideURL") -> "sharing_refresh_required"
            else -> null
        }
    }
    /** As on the desktop, a hand edit must still read as one Xray server; the provider's next refresh replaces it like any other change.
     *  Applying it compiles it, and a changed configuration is a new revision, whose tests and last success are not yet known. */
    fun replaceNodeConfig(id: String, text: String) {
        val node = node(id)
        if (node.optBoolean("hideURL") || sourceFor(id).mapObject("metadata").optBoolean("hideURL")) throw AppFailure("sharing_disabled")
        if (node.string("format") != "xrayProfile") throw AppFailure("unsupported_profile")
        if (text.toByteArray().size !in 1..4*1024*1024) throw AppFailure("input_too_large")
        val profile = Native.call("importClientProfiles", obj("text" to text)).objects("profiles").singleOrNull()
        val config = profile?.takeIf { it.string("format") == "xrayProfile" }?.optJSONObject("config") ?: throw AppFailure("unsupported_profile")
        if (canonical(config) != canonical(node.getJSONObject("config"))) node.put("config", config).put("configurationRevision", newId())
    }
    /** A profile with several outbounds has no share link; it is shared from its own page. */
    // Nor do the protocols libXray share/generate_share.go writes no link for, such as WireGuard and HTTP. For a server
    // whose link would lose settings, the converter returns no link either, but its JSON, which [shareLinks] refuses.
    fun linkable(node: JSONObject) = node.string("format") == "telegram" || node.mapObject("config").objects("outbounds").singleOrNull()
        ?.string("protocol") in setOf("vless", "vmess", "trojan", "shadowsocks", "socks", "hysteria", "tuic", "shadowquic")
    /** Servers of a local group, which has no subscription link, as share links in group order. */
    fun shareLinks(ids: List<String>): JSONObject {
        if (ids.isEmpty()) throw AppFailure("invalid_input")
        val text = ids.joinToString("\n") { id ->
            val node = node(id)
            if (node.optBoolean("hideURL") || sourceFor(id).mapObject("metadata").optBoolean("hideURL")) throw AppFailure("sharing_disabled")
            if (!linkable(node)) throw AppFailure("no_share_link")
            if (node.string("format") == "telegram") node.mapObject("config").getString("url")
            else {
                // The link takes its name from the outbound tag.
                val outbound = node.mapObject("config").objects("outbounds").single().copy().put("tag", node.getString("name"))
                Native.call("convertXrayJsonToShareLinks", obj("xrayJson" to obj("outbounds" to JSONArray(listOf(outbound))).toString())).getString("links")
                    .also { if (it.startsWith("{")) throw AppFailure("no_share_link") }
            }
        }
        return Native.call("clientQR", obj("text" to text)).put("text", text)
    }
    /** The backup [Backup.document], without the subscriptions a backup may not hold, which [Backup.excluded] names with the reason: their
     *  provider forbids sharing (sharing_disabled), or they were downloaded and never refreshed, so whether it allows it is unknown
     *  (sharing_refresh_required). Nothing of such a subscription is saved: not its servers, its provider's routing profiles, or the
     *  assignments and selection that point at them. As on the desktop, when that leaves nothing to save the first refusal stands. */
    fun backup(): Backup {
        val excluded = mutableListOf<JSONObject>(); val left = mutableSetOf<String>()
        val included = sources.filter { source ->
            val reason = when {
                source.mapObject("metadata").optBoolean("hideURL") || source.objects("nodes").any { it.optBoolean("hideURL") } -> "sharing_disabled"
                source.has("url") && !source.mapObject("metadata").has("hideURL") -> "sharing_refresh_required"
                else -> null
            }
            if (reason != null) { left.add(source.string("id")); excluded.add(obj("name" to source.string("name"), "reason" to reason)) }
            reason == null
        }
        val kept = routes.filter { it.string("providerSubscriptionId") !in left }
        if (included.isEmpty() && kept.isEmpty()) excluded.firstOrNull()?.let { throw AppFailure(it.getString("reason")) }
        val keptRoutes = kept.map { it.string("id") }.toSet()
        fun pick(source: JSONObject, keys: List<String>) = JSONObject().apply { keys.forEach { if (source.has(it) && !source.isNull(it)) put(it, source.get(it)) } }
        val nodeKeys = listOf("id", "name", "providerName", "format", "config", "groupOverrides", "ipPreference", "favorite")
        val selection = data.opt("selectedNodeId").takeIf { included.any { source -> source.objects("nodes").any { it.string("id") == selected } } }
        val document = obj("version" to 1, "selectedNodeId" to selection,
            "assignments" to JSONObject().apply { assignments.let { all -> all.keys().forEach { if (it !in left && all.getString(it) in keptRoutes) put(it, all.getString(it)) } } },
            "subscriptions" to JSONArray(included.map { source -> pick(source, listOf("id", "name", "url", "shareLink", "fallbackHosts", "fetchOptions", "manualRouting"))
                .put("nodes", JSONArray(source.objects("nodes").map { pick(it, nodeKeys) }))
                .apply { if (source.objects("hiddenNodes").isNotEmpty()) put("hiddenNodes", JSONArray(source.objects("hiddenNodes").map { pick(it, nodeKeys) })) } }),
            "routes" to JSONArray(kept.map { route -> pick(route, listOf("id", "profile", "providerSubscriptionId", "enabled", "edited")).apply {
                if (route.string("providerSubscriptionId").isNotEmpty()) put("providerProfile", route.getJSONObject("original"))
            } }))
        return Backup(document, excluded)
    }
    /** Returns the apps, listed ones in list order first, whose server target the backup does not have or hides: they follow the routing rules now. */
    fun restoreBackup(backup: JSONObject): List<String> {
        val sourceIDs = mutableMapOf<String, String>(); val nodeIDs = mutableMapOf<String, String>(); val routeIDs = mutableMapOf<String, String>()
        // A per-app target can name a server of this catalog that the backup holds under another ID; its configuration finds it again below.
        val previous = sources.flatMap { it.objects("nodes") + it.objects("hiddenNodes") }
        data.put("subscriptions", JSONArray()).put("profiles", JSONArray()).put("assignments", JSONObject()).put("selectedNodeId", JSONObject.NULL)
        backup.objects("subscriptions").forEach { raw ->
            val id = newId(); sourceIDs[raw.getString("id")] = id
            // Hidden servers are restored with the others, so that their overrides apply, and set aside after.
            val rawNodes = raw.objects("nodes") + raw.objects("hiddenNodes")
            val values = if (rawNodes.isEmpty()) emptyList() else parseNodes(obj("profiles" to JSONArray(rawNodes)), emptyList())
            values.forEachIndexed { index, node -> nodeIDs[rawNodes[index].getString("id")] = node.getString("id"); node.put("favorite", rawNodes[index].optBoolean("favorite")) }
            val value = raw.copy().put("id", id).put("nodes", JSONArray(values)).put("hiddenNodes", JSONArray()).put("manualName", raw.getString("name"))
                .put("format", "source").put("status", if (raw.string("url").isEmpty()) "ready" else "needsApproval")
                .put("metadata", if (raw.string("url").isEmpty()) obj("hideURL" to false) else JSONObject()).put("approvedChain", JSONArray())
                .put("links", obj("source" to raw.opt("url")))
            if (raw.string("url").isEmpty()) value.remove("url")
            putSource(value)
            // Overrides outlive provider group edits; as on desktop, a stale one must not make the whole backup unrestorable.
            values.forEachIndexed { index, node -> rawNodes[index].mapObject("groupOverrides").let { overrides -> overrides.keys().forEach {
                try { selectGroup(node.getString("id"), it, overrides.getString(it)) } catch (error: AppFailure) { if (error.code != "invalid_input") throw error }
            } } }
            val shown = values.size - raw.objects("hiddenNodes").size
            value.put("nodes", JSONArray(values.take(shown))).put("hiddenNodes", JSONArray(values.drop(shown)))
        }
        backup.objects("routes").forEach { raw ->
            val id = importRouting(raw.getJSONObject("profile").toString(), forceNew = true) ?: throw AppFailure("invalid_backup")
            routeIDs[raw.getString("id")] = id
            route(id).put("enabled", raw.optBoolean("enabled")).put("edited", raw.optBoolean("edited"))
            if (raw.has("providerProfile")) route(id).put("original", Native.domain("decodeRouting", obj("content" to raw.getJSONObject("providerProfile").toString())).getJSONObject("import").getJSONObject("profile"))
                .put("providerSubscriptionId", sourceIDs[raw.string("providerSubscriptionId")]).put("source", "provider")
        }
        backup.mapObject("assignments").let { it.keys().forEach { key -> assignments.put(sourceIDs[key] ?: throw AppFailure("invalid_backup"), routeIDs[it.getString(key)] ?: throw AppFailure("invalid_backup")) } }
        data.put("selectedNodeId", nodeIDs[backup.string("selectedNodeId")] ?: JSONObject.NULL)
            .put("connectionIntent", false).remove("automation")
        // Settings outlive a restore, but its servers have new IDs: each server target follows its server ([restoreTargets]).
        val targets = data.mapObject("settings").optJSONObject("perAppTargets") ?: return emptyList()
        // A server's configuration, or null where the core cannot read it: such a server matches none, and the restore goes on.
        fun identity(node: JSONObject) = try { node.string("format") + "\n" + Native.domain("catalogIdentity", node.getJSONObject("config")).getString("identity") }
            catch (_: Exception) { null }
        // The servers a target can name ([targetServers]): a hidden one carries no app.
        val moved = restoreTargets(targets, nodeIDs, previous, sources.flatMap { it.objects("nodes") }.filter { it.string("format") == "xrayProfile" }, ::identity)
        val listed = data.mapObject("settings").strings("perAppProcesses")
        return moved.sortedBy { app -> listed.indexOf(app).let { if (it < 0) Int.MAX_VALUE else it } }
    }
    /** One side of [pairByStableIdentity]: a refresh's position or a stored node, its key, its provider name and its place in the feed. */
    data class Pairing<T>(val value: T, val key: String, val name: String, val order: Int = 0)
    companion object {
        private val installationPattern = Regex("^[a-f0-9]{64}$")
        private val idPattern = Regex("^[A-Za-z0-9-]{1,128}$")
        // Compile requests that passed validateNodes, by digest; twice the server limit, least recently used first out.
        private val validated = object : LinkedHashMap<String, Boolean>(256, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Boolean>) = size > 8192
        }
        private fun sha256(text: String) = java.security.MessageDigest.getInstance("SHA-256").digest(text.toByteArray())
            .joinToString("") { "%02x".format(it.toInt() and 255) }
        /**
         * Pairs a refresh's unmatched positions with stored nodes by a key: a key that occurs as often on both sides
         * pairs, any other count is left to the later stages. Within a key, a name that occurs once on each side pairs
         * first: a provider that lists one server twice, with two SNIs, names the copies apart and may swap them. The
         * rest pair in feed order, the stored nodes in the order of the feed they came from ([Pairing.order]), not the
         * order of the visible and hidden lists.
         */
        fun <T> pairByStableIdentity(fresh: List<Pairing<Int>>, stale: List<Pairing<T>>): Map<Int, T> {
            // sortedBy is stable: the same place keeps the list order.
            val olds = stale.sortedBy { it.order }.groupBy { it.key }
            val matches = mutableMapOf<Int, T>()
            fresh.groupBy { it.key }.forEach { (key, items) ->
                val same = olds[key]?.takeIf { it.size == items.size } ?: return@forEach
                val newNames = items.groupingBy { it.name }.eachCount()
                val oldNames = same.groupingBy { it.name }.eachCount()
                val byName = same.indices.filter { oldNames[same[it].name] == 1 }.associateBy { same[it].name }
                val taken = BooleanArray(same.size)
                val rest = items.filter { item ->
                    val index = byName[item.name]?.takeIf { newNames[item.name] == 1 }
                    if (index != null) { matches[item.value] = same[index].value; taken[index] = true }
                    index == null
                }
                rest.zip(same.indices.filter { !taken[it] }).forEach { (item, index) -> matches[item.value] = same[index].value }
            }
            return matches
        }
        // The SNI a probe's handshake sends: bulk tests run at most two probes per SNI,
        // as TSPU counts handshakes per SNI. TLS without a name sends the address;
        // ShadowQUIC keeps its name in its own settings.
        fun probeKey(node: JSONObject): String? {
            for (outbound in node.mapObject("config").objects("outbounds")) {
                val stream = outbound.optJSONObject("streamSettings"); val settings = outbound.optJSONObject("settings")
                val server = (settings?.optJSONArray("vnext") ?: settings?.optJSONArray("servers"))?.optJSONObject(0)
                val key = listOf("realitySettings", "tlsSettings").firstNotNullOfOrNull { stream?.optJSONObject(it)?.optString("serverName")?.ifEmpty { null } }
                    ?: settings?.optString("serverName")?.ifEmpty { null }?.takeIf { outbound.optString("protocol") == "shadowquic" }
                    ?: (settings?.optString("address")?.ifEmpty { null } ?: server?.optString("address")?.ifEmpty { null })
                        ?.takeIf { stream?.optString("security") in listOf("tls", "reality") }
                if (key != null) return key.lowercase()
            }
            return null
        }
        /** A subscription response's provider headers, added to [metadata] and [links]. */
        fun readHeaders(headers: JSONObject, metadata: JSONObject, links: JSONObject) {
            val seen = mutableSetOf<String>()
            headers.string("subscription-userinfo").split(';').forEach {
                val parts = it.split('=').map(String::trim)
                if (parts.size == 2 && parts[0] in listOf("upload", "download", "total", "expire")) {
                    if (!seen.add(parts[0])) metadata.remove(parts[0])
                    else parts[1].toLongOrNull()?.takeIf { it >= 0 }?.let { number -> metadata.put(parts[0], number) }
                }
            }
            mapOf("announcement" to "announce", "bannerText" to "banner-text", "bannerButtonText" to "banner-button-text").forEach { (key, header) -> display(headers.string(header))?.let { metadata.put(key, it) } }
            mapOf("routingEnabled" to "routing-enable", "hideSettings" to "hide-settings", "deviceRegistered" to "x-hwid-active").forEach { (key, header) ->
                when (headers.string(header).lowercase()) { "1", "true" -> metadata.put(key, true); "0", "false" -> metadata.put(key, false) }
            }
            mapOf("support" to "support-url", "account" to "profile-web-page-url", "banner" to "banner-button-url").forEach { (key, header) -> safeURL(headers.string(header))?.let { links.put(key, it) } }
            safeURL(headers.string("premium-url"))?.let { links.put("banner", it) }
            Regex("\\d{1,6}").matchEntire(headers.string("profile-update-interval").trim())?.value?.toInt()?.takeIf { it > 0 }
                ?.let { metadata.put("updateIntervalHours", it.coerceAtMost(168)) }
        }
        /** Without lockdown, which blocks the apps a VPN leaves out, apps that need no tunnel stay out of the userspace stack:
         *  the VPN Builder's allowed (true) or disallowed (false) apps besides [self], or null when every app enters. Only
         *  listed apps with none of its apps installed, or none listed, allows none: no app enters, rather than every one
         *  going direct. */
        fun tunnelApps(settings: JSONObject, self: String, uid: (String) -> Int?): Pair<Boolean, List<String>>? {
            // An uninstalled app has no UID; Android would keep its name in a list and match no app.
            val installed = settings.strings("perAppProcesses").filter { it != self }.mapNotNull { name -> uid(name)?.let { name to it } }
            val targets = settings.mapObject("perAppTargets")
            return when (settings.string("perAppMode")) {
                // The core still routes each listed app, whatever its target.
                "proxyOnly" -> true to installed.map { it.first }
                "bypass" -> {
                    // Apps sharing a UID share one rule, set by the first listed app with a target, as in perAppTargets.
                    val shared = mutableMapOf<Int, String>()
                    installed.forEach { (name, id) -> if (targets.has(name)) shared.putIfAbsent(id, targets.getString(name)) }
                    false to installed.filter { (_, id) -> (shared[id] ?: "direct") == "direct" }.map { it.first }
                }
                else -> null
            }
        }
        /** Whether Only listed apps has no app installed besides [self] to let in, an empty list included: no app would then
         *  enter the tunnel ([tunnelApps]), and Connect says so. */
        fun noListedAppInstalled(settings: JSONObject, self: String, uid: (String) -> Int?) =
            settings.string("perAppMode") == "proxyOnly" && settings.strings("perAppProcesses").none { it != self && uid(it) != null }
        /** Whether [tunnelApps]' lists [apps] keep an app out of the tunnel: an allowed list always does, a disallowed one when
         *  it names an app. A disallowed list of none builds the tunnel every app enters; this app is left out either way. */
        fun keepsAppsOut(apps: Pair<Boolean, List<String>>?) = apps != null && (apps.first || apps.second.isNotEmpty())
        /**
         * Each listed app's UID, or null for one not installed. Android works out the tunnel's apps by UID when the VPN
         * starts, and so do the per-app rules, so an app installed, removed or reinstalled later needs a new start.
         */
        fun listedUids(settings: JSONObject, uid: (String) -> Int?): Map<String, Int?>? =
            if (settings.string("perAppMode") == "off") null else settings.strings("perAppProcesses").associateWith(uid)
        /** The listed apps, each once and in list order, whose target is one of the servers [ids]. With per-app routing off
         *  too: the targets wait for a mode that sends them. */
        fun appsRoutedThrough(settings: JSONObject, ids: Collection<String>): List<String> {
            val targets = settings.optJSONObject("perAppTargets") ?: return emptyList()
            val servers = ids.mapTo(HashSet()) { "node:$it" }
            return settings.strings("perAppProcesses").distinct().filter { targets.string(it) in servers }
        }
        /** [settings] with every target that names one of the servers [ids] following the routing rules, or [settings]
         *  itself when none names one. The entry stays: without one, Bypass would send its app around the VPN. */
        fun routeInstead(settings: JSONObject, ids: Collection<String>): JSONObject {
            val targets = settings.optJSONObject("perAppTargets") ?: return settings
            val servers = ids.mapTo(HashSet()) { "node:$it" }
            val moved = targets.keys().asSequence().filter { targets.string(it) in servers }.toList()
            if (moved.isEmpty()) return settings
            val value = settings.copy()
            value.getJSONObject("perAppTargets").let { next -> moved.forEach { next.put(it, "routing") } }
            return value
        }
        /** The listed apps, in list order, whose server target is none of [servers]: compiling the tunnel fails for them.
         *  Per-app routing off sends no target. Apps that share a UID ([uid], null for one not installed) share one rule, the
         *  first of them listed with a target gives it, as compiling does: a later one's target is not sent and fails nothing. */
        fun danglingTargets(settings: JSONObject, servers: Set<String>, uid: (String) -> Int? = { null }): List<String> {
            if (settings.string("perAppMode", "off") == "off") return emptyList()
            val targets = settings.optJSONObject("perAppTargets") ?: return emptyList()
            val seen = HashSet<String>()
            return settings.strings("perAppProcesses").filter { targets.has(it) && seen.add(uid(it)?.toString() ?: it) }
                .filter { app -> targets.string(app).let { it.startsWith("node:") && it.substring(5) !in servers } }
        }
        /** A server's protocol and address, such as "VLESS 203.0.113.1:443", from its first proxy outbound; "" without either.
         *  It tells apart servers whose names and subscriptions are the same ([PerAppList.serverLabels]). */
        fun endpoint(node: JSONObject): String {
            val outbound = node.mapObject("config").objects("outbounds").firstOrNull { it.string("protocol") !in listOf("freedom", "blackhole", "dns") } ?: return ""
            val settings = outbound.mapObject("settings")
            val server = (settings.optJSONArray("vnext") ?: settings.optJSONArray("servers"))?.optJSONObject(0)
            val host = settings.string("address").ifEmpty { server?.string("address").orEmpty() }
            val port = settings.optInt("port").takeIf { it > 0 } ?: server?.optInt("port")?.takeIf { it > 0 }
            val address = when {
                host.isEmpty() -> settings.optJSONArray("peers")?.optJSONObject(0)?.string("endpoint").orEmpty()
                port == null -> host
                ':' in host -> "[$host]:$port"
                else -> "$host:$port"
            }
            return listOf(outbound.string("protocol").uppercase(), address).filter(String::isNotEmpty).joinToString(" ")
        }
        /** The apps whose server target in [next] is new or changed from [saved] and is none of [servers]. One already saved
         *  stays: a refresh can take its server, which must not block a save of anything else. */
        fun newDanglingTargets(saved: JSONObject, next: JSONObject, servers: Set<String>): List<String> {
            val before = saved.optJSONObject("perAppTargets")
            val targets = next.optJSONObject("perAppTargets") ?: return emptyList()
            return targets.keys().asSequence().filter { app ->
                val target = targets.string(app)
                target.startsWith("node:") && target != before?.string(app) && target.substring(5) !in servers
            }.toList()
        }
        /**
         * Points each server target in [targets] at a restored [shown] server, as a target names only a shown one: the one the
         * backup's own ID names ([nodeIDs]), else the first with the configuration ([identity]) of the device's former server
         * it named ([previous]); a server whose configuration cannot be read matches none. A server the backup hides is none of
         * them, even where its ID names it. Any other target follows the routing rules, as after a delete or hide. Returns the
         * apps whose target that was.
         */
        fun restoreTargets(targets: JSONObject, nodeIDs: Map<String, String>, previous: List<JSONObject>, shown: List<JSONObject>,
            identity: (JSONObject) -> String?): List<String> {
            val shownIDs = shown.mapTo(HashSet()) { it.string("id") }
            // Built only when a target needs it.
            val restored by lazy { HashMap<String, String>().also { found -> shown.forEach { node -> identity(node)?.let { found.putIfAbsent(it, node.string("id")) } } } }
            val moved = mutableListOf<String>()
            targets.keys().asSequence().toList().forEach { app ->
                val target = targets.string(app)
                if (!target.startsWith("node:")) return@forEach
                val id = target.substring(5)
                val found = nodeIDs[id]?.takeIf { it in shownIDs } ?: previous.firstOrNull { it.string("id") == id }?.let(identity)?.let { restored[it] }
                if (found != null) targets.put(app, "node:$found") else { targets.put(app, "routing"); moved += app }
            }
            return moved
        }
        // Subscriptions, managed lists and geodata retry a failed refresh after 60, 300, then 1800 s.
        fun retryDelay(failures: Int) = listOf(60, 300, 1800)[(failures - 1).coerceIn(0, 2)]
        private val deviceReplies = setOf("hwid_required", "hwid_limit")
        /** Whether a refresh stored for [at] is due at [time]. [longest] is the furthest ahead its schedule writes a time; one further
         *  away than that, and an hour for a clock corrected by minutes, was written under a clock since set back and would take years. */
        fun refreshDue(at: Double, time: Double, longest: Double) = at <= time || at > time + longest + 3600
        // Whole hours from 1 to 168, without a leading zero.
        val validRefreshHours = Regex("[1-9]|[1-9][0-9]|1[0-5][0-9]|16[0-8]")
        // Other local apps must not reach a fresh install's listeners without a login (v2rayNG #5457).
        fun generatedLogin() = obj("username" to newId().take(32), "password" to newId().take(32))
        fun empty() = Catalog(obj("version" to 1, "installationID" to newId(), "settings" to Settings.defaults().put("inboundAuthEnabled", true),
            "inboundCredentials" to generatedLogin(),
            "sessionLimitsMigrated" to true, "subscriptions" to JSONArray(), "profiles" to JSONArray(), "assignments" to JSONObject()))
        fun safeURL(text: String): String? = try {
            val value = URI(text)
            if (text.isEmpty() || text.length > 16384 || text.any { it.code < 32 } || value.scheme?.lowercase() !in listOf("http", "https") || value.host.isNullOrEmpty() || value.userInfo != null || value.fragment != null) null else text
        } catch (_: Exception) { null }
        /** Whether [node]'s last success was with its current configuration, as desktop and iPhone tell. */
        fun successCurrent(node: JSONObject) = !node.isNull("lastSuccessAt") && node.string("lastSuccessRevision").isNotEmpty() &&
            node.string("lastSuccessRevision") == node.string("configurationRevision", node.string("id"))
        /** As on the iPhone: the server that last worked with its current configuration, offered unless it is [selected] already. */
        fun lastSuccessful(nodes: List<JSONObject>, selected: String) = nodes.filter { it.string("format") == "xrayProfile" && successCurrent(it) }
            .maxByOrNull { it.optDouble("lastSuccessAt", 0.0) }?.takeIf { it.string("id") != selected }
        /** Home's update line for the subscriptions with a link: when those whose last update worked were fetched, the oldest
         *  deciding (null while one still waits for its first download), and how many the last update left as they were. */
        fun freshness(remote: List<JSONObject>): Pair<Double?, Int> {
            val (stale, current) = remote.partition { it.string("status") in listOf("failed", "needsApproval") }
            // With nothing updated, the line says how old the lists in use are.
            val counted = current.ifEmpty { stale }
            return (if (counted.all { it.has("lastSuccessfulFetch") }) counted.minOfOrNull { it.optDouble("lastSuccessfulFetch") } else null) to stale.size
        }
        /** The closed server groups after [group] is opened or closed; what a removed subscription left is dropped. */
        fun toggledGroup(group: String, closed: Set<String>, sources: Collection<String>): Set<String> {
            val kept = closed.filter { it.startsWith(":") || it.substringBefore(":") in sources }.toSet()
            return (if (group in kept) kept - group else kept + group).sorted().take(256).toSet()
        }
        fun isRoutingLink(text: String) = listOf("happ://routing/", "elarni://routing/", "incy://routing/").any { text.startsWith(it) }
        // Panels such as 3x-ui send their Happ routing to every client (3x-ui #5999), so links addressed to Elarni win when a feed has any.
        fun addressedRouting(links: List<String>) = links.filter { it.startsWith("elarni://routing/") }.ifEmpty { links }
        fun display(text: String): String? {
            if (text.isBlank() || text.toByteArray().size > 16384) return null
            val decoded = if (text.startsWith("base64:", ignoreCase = true)) runCatching { Native.domain("decodeBase64Text", obj("text" to text.substring(7))).getString("text") }.getOrNull() ?: return null else text
            return decoded.filter { !it.isISOControl() }.trim().takeIf { it.isNotEmpty() }
        }
        fun canonical(value: Any?): String = when(value) {
            is JSONObject -> value.keys().asSequence().toList().sorted().joinToString(",", "{", "}") { JSONObject.quote(it) + ":" + canonical(value.get(it)) }
            is JSONArray -> (0 until value.length()).joinToString(",", "[", "]") { canonical(value.get(it)) }
            is String -> JSONObject.quote(value)
            else -> value.toString()
        }
    }
}
