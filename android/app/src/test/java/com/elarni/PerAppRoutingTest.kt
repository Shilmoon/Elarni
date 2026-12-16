package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.net.URI

/**
 * Pure-JVM (100% JNI-free) replay of `native/elarni-domain/tests/fixtures/per_app_routing.json`
 * through Android's [PerAppList], [Settings.perAppExport], [Catalog.routeInstead], and
 * [Catalog.restoreTargets] wrappers, plus strict `schemaVersion == 1` enforcement checks.
 */
class PerAppRoutingTest {
    private fun loadCases(): List<JSONObject> {
        val candidates = listOf(
            File("../native/elarni-domain/tests/fixtures/per_app_routing.json"),
            File("native/elarni-domain/tests/fixtures/per_app_routing.json"),
            File("../../native/elarni-domain/tests/fixtures/per_app_routing.json"),
        )
        val file = candidates.firstOrNull(File::isFile)
            ?: error("per_app_routing.json fixture not found from ${File(".").absolutePath}")
        val array = JSONObject(file.readText()).getJSONArray("cases")
        return List(array.length()) { array.getJSONObject(it) }
    }

    private fun settingsFor(payload: JSONObject) = JSONObject()
        .put("perAppMode", payload.optString("mode", "bypass"))
        .put("perAppProcesses", payload.optJSONArray("processes") ?: JSONArray())
        .put("perAppTargets", payload.optJSONObject("targets") ?: JSONObject())
        .put("xrayTunEnabled", payload.optBoolean("xrayTunEnabled", true))
        .put("socksPort", payload.optInt("socksPort", 10890))
        .put("httpPort", payload.optInt("httpPort", 10891))
        .put("httpInboundEnabled", payload.optBoolean("httpInboundEnabled", false))

    @Test fun fixtureCoversAllSixPerAppRoutingOperations() {
        val ops = loadCases().map { it.getJSONObject("payload").getString("op") }.toSet()
        assertEquals(
            setOf("validateProxy", "validateSettings", "encodeProfile", "decodeProfile", "deleteTargets", "remapTargets"),
            ops,
        )
    }

    @Test fun replaysValidateProxyFixtureCasesThroughPerAppList() {
        val cases = loadCases().filter { it.getJSONObject("payload").getString("op") == "validateProxy" }
        assertTrue(cases.isNotEmpty())
        for (entry in cases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val response = entry.getJSONObject("response")
            var sent: JSONObject? = null
            val actual = PerAppList.proxyProblem(payload.getString("text"), settingsFor(payload)) { op, req ->
                assertEquals(name, "perAppRouting", op)
                sent = req
                response
            }
            assertEquals(name, "validateProxy", sent?.getString("op"))
            assertEquals(name, payload.getString("text"), sent?.getString("text"))
            val expected = if (response.getBoolean("ok")) null else when (response.getString("problem")) {
                "scheme" -> PerAppList.ProxyProblem.Scheme
                "notLocal" -> PerAppList.ProxyProblem.NotOnDevice
                "noPort" -> PerAppList.ProxyProblem.NoPort
                "extra" -> PerAppList.ProxyProblem.NotOnlyAddress
                "ownPort" -> PerAppList.ProxyProblem.OwnPort
                else -> fail("unexpected problem in $name")
            }
            assertEquals(name, expected, actual)
        }
    }

    @Test fun replaysValidateSettingsFixtureCasesThroughPerAppList() {
        val cases = loadCases().filter {
            val p = it.getJSONObject("payload")
            p.getString("op") == "validateSettings" && p.getString("platform") == "android"
        }
        assertTrue(cases.isNotEmpty())
        for (entry in cases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val response = entry.getJSONObject("response")
            val self = payload.optString("selfPackage", "com.elarni.debug")
            if (payload.optBoolean("clean", false) || !payload.has("selfPackage")) {
                val settings = settingsFor(payload)
                val refusal = PerAppList.refusal(settings, self) { op, req ->
                    assertEquals(name, "perAppRouting", op)
                    assertEquals(name, "validateSettings", req.getString("op"))
                    response
                }
                val expected = if (response.getBoolean("ok")) null else when (response.getString("cause")) {
                    "count" -> "per_app_too_many"
                    "needsVpn" -> "per_app_needs_vpn"
                    "empty", "needsApp" -> "per_app_needs_app"
                    "ownPort" -> "per_app_proxy_own_port"
                    else -> "invalid_per_app"
                }
                assertEquals(name, expected, refusal)
                assertEquals(name, response.getString("cleanedMode"), settings.getString("perAppMode"))
                assertEquals(name, response.getJSONArray("cleanedProcesses").toString(), settings.getJSONArray("perAppProcesses").toString())
            } else {
                val problem = PerAppList.problem(payload.strings("processes"), self) { op, req ->
                    assertEquals(name, "perAppRouting", op)
                    assertEquals(name, "validateSettings", req.getString("op"))
                    response
                }
                val expected = if (response.getBoolean("ok")) null else when (response.getString("cause")) {
                    "ownApp" -> PerAppList.OwnApp
                    "count" -> PerAppList.TooMany
                    else -> PerAppList.NotAPackage(response.optString("rule"))
                }
                assertEquals(name, expected, problem)
            }
        }
    }

    @Test fun replaysDecodeAndEncodeProfileFixtureCasesThroughPerAppList() {
        val decodeCases = loadCases().filter { it.getJSONObject("payload").getString("op") == "decodeProfile" }
        assertTrue(decodeCases.isNotEmpty())
        for (entry in decodeCases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val response = entry.getJSONObject("response")
            val self = payload.optString("selfPackage", "com.elarni.debug")
            val settings = settingsFor(payload)
            if (response.getBoolean("ok")) {
                val decoded = PerAppList.profile(payload.getString("text"), settings, self) { op, req ->
                    assertEquals(name, "perAppRouting", op)
                    assertEquals(name, "decodeProfile", req.getString("op"))
                    response
                }
                assertEquals(name, response.getString("platform"), decoded.getString("platform"))
                assertEquals(name, response.getString("mode"), decoded.getString("mode"))
                assertEquals(name, response.getJSONArray("processes").toString(), decoded.getJSONArray("processes").toString())
            } else {
                val err = runCatching {
                    PerAppList.profile(payload.getString("text"), settings, self) { _, _ -> response }
                }.exceptionOrNull() as? AppFailure
                val expectedCode = when (response.getString("cause")) {
                    "tooLarge" -> "input_too_large"
                    "ownPort" -> "per_app_proxy_own_port"
                    else -> "invalid_per_app"
                }
                assertEquals(name, expectedCode, err?.code)
            }
        }

        val encodeCases = loadCases().filter { it.getJSONObject("payload").getString("op") == "encodeProfile" }
        assertTrue(encodeCases.isNotEmpty())
        for (entry in encodeCases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val response = entry.getJSONObject("response")
            val mode = payload.getString("mode")
            val processes = payload.strings("processes")
            val targets = payload.getJSONObject("targets")
            if (response.getBoolean("ok")) {
                val text = PerAppList.encodeProfile(mode, processes, targets) { op, req ->
                    assertEquals(name, "perAppRouting", op)
                    assertEquals(name, "encodeProfile", req.getString("op"))
                    response
                }
                assertEquals(name, response.getString("text"), text)
                val exported = PerAppList.encodeProfile(mode, processes, targets, allowEmpty = true) { _, req ->
                    assertEquals(name, true, req.getBoolean("allowEmpty"))
                    response
                }
                assertEquals(name, response.getString("text"), exported)
            } else {
                val err = runCatching {
                    PerAppList.encodeProfile(mode, processes, targets) { _, _ -> response }
                }.exceptionOrNull() as? AppFailure
                assertEquals(name, "invalid_per_app", err?.code)
            }
        }
    }

    @Test fun replaysDeleteAndRemapTargetsFixtureCasesThroughCatalogWithoutDroppingKeys() {
        for (entry in loadCases()) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val response = entry.getJSONObject("response")
            when (payload.getString("op")) {
                "deleteTargets" -> {
                    val originalTargets = JSONObject(payload.getJSONObject("targets").toString())
                    val settings = obj(
                        "perAppMode" to "bypass",
                        "perAppTargets" to originalTargets,
                    )
                    payload.optJSONArray("processes")?.let { settings.put("perAppProcesses", it) }
                    val deleted = payload.strings("deletedNodeIds")
                    val moved = Catalog.routeInstead(settings, deleted) { op, req ->
                        assertEquals(name, "perAppRouting", op)
                        assertEquals(name, "deleteTargets", req.getString("op"))
                        response
                    }
                    if (!response.getBoolean("changed")) {
                        assertSame(name, settings, moved)
                    } else {
                        val expectedTargets = response.getJSONObject("targets")
                        assertEquals(name, expectedTargets.keySet(), moved.getJSONObject("perAppTargets").keySet())
                        for (key in expectedTargets.keySet()) {
                            assertEquals("$name:$key", expectedTargets.getString(key), moved.getJSONObject("perAppTargets").getString(key))
                        }
                        assertEquals("$name never drops keys", originalTargets.keySet(), moved.getJSONObject("perAppTargets").keySet())
                    }
                }
                "remapTargets" -> {
                    val targets = JSONObject(payload.getJSONObject("targets").toString())
                    val originalKeys = targets.keySet()
                    val nodeIdMapObj = payload.getJSONObject("nodeIdMap")
                    val nodeIdMap = nodeIdMapObj.keys().asSequence().associateWith(nodeIdMapObj::getString)
                    val shown = payload.strings("shownNodeIds").map { obj("id" to it, "format" to "xrayProfile") }
                    val listed = payload.optJSONArray("processes")?.let { arr -> List(arr.length(), arr::getString) }
                    val moved = Catalog.restoreTargets(targets, nodeIdMap, emptyList(), shown, { null }, listed) { op, req ->
                        assertEquals(name, "perAppRouting", op)
                        assertEquals(name, "remapTargets", req.getString("op"))
                        response
                    }
                    assertEquals(name, response.strings("moved"), moved)
                    val expectedTargets = response.getJSONObject("targets")
                    assertEquals(name, expectedTargets.keySet(), targets.keySet())
                    assertEquals("$name never drops keys", originalKeys, targets.keySet())
                    for (key in expectedTargets.keySet()) {
                        assertEquals("$name:$key", expectedTargets.getString(key), targets.getString(key))
                    }
                }
            }
        }
    }

    @Test fun rejectsUnsupportedSchemaVersionAcrossAllKotlinWrappers() {
        val baseSettings = obj(
            "perAppMode" to "bypass",
            "perAppProcesses" to JSONArray(listOf("com.a.app")),
            "perAppTargets" to obj("com.a.app" to "node:s1"),
            "xrayTunEnabled" to true,
            "socksPort" to 10890,
            "httpPort" to 10891,
            "httpInboundEnabled" to false,
        )
        for (bad in listOf<Any?>(null, 0, 2, "1", true, 1.0, 1.5)) {
            val badDomain: (String, JSONObject) -> JSONObject = { _, _ ->
                JSONObject().apply {
                    if (bad != null) put("schemaVersion", bad)
                    put("ok", true)
                    put("changed", true)
                    put("targets", obj("com.a.app" to "routing"))
                    put("moved", JSONArray(listOf("com.a.app")))
                    put("text", "{}")
                    put("version", 1)
                    put("platform", "android")
                    put("mode", "bypass")
                    put("processes", JSONArray(listOf("com.a.app")))
                    put("cleanedMode", "bypass")
                    put("cleanedProcesses", JSONArray(listOf("com.a.app")))
                    put("cleanedTargets", obj("com.a.app" to "node:s1"))
                }
            }
            fun expectRejected(label: String, block: () -> Unit) {
                val err = runCatching(block).exceptionOrNull() as? AppFailure
                assertEquals("$label (schemaVersion=$bad)", "invalid_per_app", err?.code)
            }
            expectRejected("proxyProblem") { PerAppList.proxyProblem("socks5://127.0.0.1:1080", baseSettings, badDomain) }
            expectRejected("problem") { PerAppList.problem(listOf("com.a.app"), "com.elarni.debug", badDomain) }
            expectRejected("refusal") { PerAppList.refusal(JSONObject(baseSettings.toString()), "com.elarni.debug", badDomain) }
            expectRejected("profile") { PerAppList.profile("{}", baseSettings, "com.elarni.debug", badDomain) }
            expectRejected("encodeProfile") { PerAppList.encodeProfile("bypass", listOf("com.a.app"), JSONObject(), domain = badDomain) }
            expectRejected("routeInstead") { Catalog.routeInstead(JSONObject(baseSettings.toString()), listOf("s1"), badDomain) }
            expectRejected("restoreTargets") { Catalog.restoreTargets(obj("com.a.app" to "node:s1"), emptyMap(), emptyList(), emptyList(), { null }, domain = badDomain) }
        }
    }

    @Test fun exportDraftRejects257PackagesWithoutThrowingOrOpeningPicker() {
        val packages256 = (1..256).map { "com.example.app$it" }
        var pickerOpened = false
        val ok256 = PerAppList.exportDraft("bypass", packages256, emptyMap(), "com.elarni.debug", ::perAppTestDomain)
        assertTrue("256 packages should export cleanly", ok256 is PerAppList.DraftExport.Ready)

        // Adding a 257th package via installed apps or recent connections must refuse cleanly without throwing.
        val packages257 = packages256 + "com.example.app257"
        val refused257 = PerAppList.exportDraft("bypass", packages257, emptyMap(), "com.elarni.debug", ::perAppTestDomain)
        if (refused257 is PerAppList.DraftExport.Ready) pickerOpened = true
        assertFalse("Oversized 257-package draft must not open file picker", pickerOpened)
        assertEquals(PerAppList.DraftExport.Refused(PerAppList.TooMany, null), refused257)

        // Encoder-level refusal (e.g. invalid target) is also caught without throwing.
        val refusedTarget = PerAppList.exportDraft(
            "bypass",
            listOf("com.example.app1"),
            mapOf("com.example.app1" to "proxy:https://127.0.0.1:1080"),
            "com.elarni.debug",
            ::perAppTestDomain,
        )
        assertEquals(PerAppList.DraftExport.Refused(null, "invalid_per_app"), refusedTarget)

        // Domain failure during problem() validation is also caught inside exportDraft.
        val refusedDomain = PerAppList.exportDraft(
            "bypass",
            listOf("com.example.app1"),
            emptyMap(),
            "com.elarni.debug",
        ) { _, _ -> throw AppFailure("invalid_per_app") }
        assertEquals(PerAppList.DraftExport.Refused(null, "invalid_per_app"), refusedDomain)
    }

    @Test fun testStandInMatchesEveryGoldenFixtureCase() {
        for (entry in loadCases()) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val expected = entry.getJSONObject("response")
            val actual = perAppTestDomain("perAppRouting", payload)
            assertEquals(name, canonicalJson(expected), canonicalJson(actual))
        }
    }

    private fun JSONObject.keySet(): Set<String> = keys().asSequence().toSet()

    private fun canonicalJson(value: Any?): String = when (value) {
        is JSONObject -> value.keys().asSequence().sorted().joinToString(",", "{", "}") { k ->
            JSONObject.quote(k) + ":" + canonicalJson(value.get(k))
        }
        is JSONArray -> (0 until value.length()).joinToString(",", "[", "]") { canonicalJson(value.get(it)) }
        is String -> JSONObject.quote(value)
        else -> value.toString()
    }
}

/**
 * Pure-JVM stand-in for Rust `perAppRouting` used only by unit tests in this package
 * ([PerAppListTest], [CatalogTest]) and verified against every case in `per_app_routing.json`
 * by [PerAppRoutingTest.testStandInMatchesEveryGoldenFixtureCase].
 */
internal fun perAppTestDomain(operation: String, payload: JSONObject): JSONObject {
    require(operation == "perAppRouting") { "unexpected operation: $operation" }
    return when (val op = payload.getString("op")) {
        "validateProxy" -> testValidateProxy(payload)
        "validateSettings" -> testValidateSettings(payload)
        "encodeProfile" -> testEncodeProfile(payload)
        "decodeProfile" -> testDecodeProfile(payload)
        "deleteTargets" -> testDeleteTargets(payload)
        "remapTargets" -> testRemapTargets(payload)
        else -> error("unexpected perAppRouting op: $op")
    }
}

private val testAndroidPkg = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+$")
private val testWindowsDrive = Regex("^[A-Za-z]:[\\\\/]")
private val testIpv4Loopback = Regex("^127\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$")

private fun testIsLoopback(host: String): Boolean {
    if (host == "::1") return true
    val match = testIpv4Loopback.matchEntire(host) ?: return false
    return match.groupValues.drop(1).all { it.toIntOrNull() in 0..255 }
}

private fun testParseProxy(text: String): Triple<String?, Triple<String, String, Int>?, Boolean> {
    val trimmed = text.trim()
    if (trimmed.isEmpty() || trimmed.any { it.code < 0x20 || it.code == 0x7f || it.isWhitespace() || it == '\\' }) {
        return Triple("scheme", null, false)
    }
    val schemeSep = trimmed.indexOf("://")
    if (schemeSep < 0) return Triple("scheme", null, false)
    val rest = trimmed.substring(schemeSep + 3)
    val tailIdx = rest.indexOfFirst { it == '/' || it == '?' || it == '#' }
    val rawAuthority = if (tailIdx < 0) rest else rest.substring(0, tailIdx)
    val rawTail = if (tailIdx < 0) "" else rest.substring(tailIdx)
    val hostPort = rawAuthority.substringAfterLast('@')
    val portSep = if (hostPort.startsWith("[")) {
        hostPort.indexOf("]:").takeIf { it >= 0 }?.plus(1) ?: -1
    } else {
        hostPort.indexOf(':')
    }
    if (portSep >= 0) {
        val rawPort = hostPort.substring(portSep + 1)
        if (rawPort.isNotEmpty() && (!rawPort.all(Char::isDigit) || rawPort.toLongOrNull()?.let { it > 65535 } != false)) {
            return Triple("scheme", null, false)
        }
    }
    val uri = runCatching { URI(trimmed) }.getOrNull()
    val scheme = uri?.scheme?.lowercase()
    if (uri == null || scheme !in setOf("socks", "socks5", "http") || uri.port > 65535 || uri.host == null && !trimmed.contains("[::1]")) {
        return Triple("scheme", null, false)
    }
    val rawHost = uri.host?.lowercase()?.removeSurrounding("[", "]") ?: return Triple("scheme", null, false)
    val host = if (rawHost == "localhost") "127.0.0.1" else if (testIsLoopback(rawHost)) rawHost else return Triple("notLocal", null, false)
    val port = if (uri.port == -1 && scheme == "http") 80 else uri.port
    if (port !in 1..65535) return Triple("noPort", null, false)
    if (uri.rawUserInfo != null || rawAuthority.contains('@') || uri.rawPath !in setOf("", "/") || rawTail !in setOf("", "/") || uri.rawQuery != null || uri.rawFragment != null) {
        return Triple("extra", null, false)
    }
    val protocol = if (scheme == "http") "http" else "socks"
    return Triple(null, Triple(protocol, host, port), true)
}

private fun testValidateProxy(payload: JSONObject): JSONObject {
    val (problem, parsed, _) = testParseProxy(payload.getString("text"))
    if (problem != null || parsed == null) {
        return obj("schemaVersion" to 1, "ok" to false, "problem" to (problem ?: "scheme"), "ownPort" to false)
    }
    val (protocol, host, port) = parsed
    val socks = if (payload.has("socksPort") && !payload.isNull("socksPort")) payload.getInt("socksPort") else null
    val http = if (payload.optBoolean("httpInboundEnabled", false) && payload.has("httpPort") && !payload.isNull("httpPort")) payload.getInt("httpPort") else null
    if (port == socks || port == http) {
        return obj("schemaVersion" to 1, "ok" to false, "problem" to "ownPort", "protocol" to protocol, "host" to host, "port" to port, "ownPort" to true)
    }
    return obj("schemaVersion" to 1, "ok" to true, "protocol" to protocol, "host" to host, "port" to port, "ownPort" to false)
}

private fun testValidProcess(name: String): Boolean {
    if (name.isEmpty() || name.toByteArray(Charsets.UTF_8).size > 1024 || name != name.trim()) return false
    if (name.any { it.code < 0x20 || it.code in 0x7f..0x9f }) return false
    if (name.startsWith("children:")) {
        val inner = name.substring(9)
        if (inner.isEmpty() || inner == "-1" || inner.startsWith("children:")) return false
    }
    return name != "exact:" && name != "children:exact:"
}

private fun testRulePath(rule: String): String {
    val inner = rule.removePrefix("children:")
    return inner.removePrefix("exact:")
}

private fun testValidateSettings(payload: JSONObject): JSONObject {
    val platform = payload.getString("platform")
    val mode = payload.getString("mode")
    val processes = payload.strings("processes")
    val rawTargets = payload.optJSONObject("targets") ?: JSONObject()
    val self = if (payload.has("selfPackage") && !payload.isNull("selfPackage")) payload.getString("selfPackage") else null
    val clean = payload.optBoolean("clean", false)
    val xrayTun = payload.optBoolean("xrayTunEnabled", true)
    val edited = payload.optBoolean("edited", false)

    var cleanedProcesses = processes
    var cleanedMode = mode
    val cleanedTargets = JSONObject()
    rawTargets.keys().forEach { cleanedTargets.put(it, rawTargets.getString(it)) }

    if (clean && platform == "android") {
        val dedup = processes.distinct().filter { self == null || it != self }
        if (dedup.isEmpty() && processes.isNotEmpty() && mode in setOf("bypass", "proxyOnly")) cleanedMode = "off"
        cleanedProcesses = dedup
        if (self != null) cleanedTargets.remove(self)
    }

    fun fail(cause: String, rule: String? = null, ownPortRules: List<String> = emptyList()) = obj(
        "schemaVersion" to 1, "ok" to false, "cause" to cause,
        "ownPortRules" to JSONArray(ownPortRules), "cleanedMode" to cleanedMode,
        "cleanedProcesses" to JSONArray(cleanedProcesses), "cleanedTargets" to cleanedTargets,
    ).apply { if (rule != null) put("rule", rule) }

    if (platform !in setOf("windows", "linux", "macos", "android")) return fail("platform")
    if (cleanedMode !in setOf("off", "bypass", "proxyOnly")) return fail("mode")

    for (rule in cleanedProcesses) {
        if (!testValidProcess(rule)) return fail("rule", rule)
        if (platform == "android") {
            if (!clean && self != null && rule == self) return fail("ownApp", rule)
            if (!testAndroidPkg.matches(rule)) return fail("androidPackages", rule)
        } else {
            val path = testRulePath(rule)
            if (platform != "linux" && (path.startsWith("flatpak:") || path.startsWith("appimage:"))) return fail("linuxRule", rule)
            if (platform != "windows" && path.startsWith("service:")) return fail("serviceRule", rule)
            if (platform != "windows" && (testWindowsDrive.containsMatchIn(path) || path.startsWith("\\\\"))) return fail("windowsPath", rule)
            if (platform == "linux" && path.split('/').any { it.endsWith(".app") }) return fail("macBundle", rule)
            if (platform == "windows" && path.startsWith("/") && !path.startsWith("//")) return fail("unixPath", rule)
        }
    }

    val listed = cleanedProcesses.toSet()
    val ownPortSet = HashSet<String>()
    val socks = if (payload.has("socksPort") && !payload.isNull("socksPort")) payload.getInt("socksPort") else null
    val http = if (payload.optBoolean("httpInboundEnabled", false) && payload.has("httpPort") && !payload.isNull("httpPort")) payload.getInt("httpPort") else null

    for (rule in cleanedTargets.keys().asSequence().sorted()) {
        val target = cleanedTargets.getString(rule)
        if (rule !in listed) return fail("target", rule)
        when {
            target in setOf("direct", "routing", "block") -> {}
            target.startsWith("node:") -> {
                val idBytes = target.substring(5).toByteArray(Charsets.UTF_8).size
                if (idBytes !in 1..128) return fail("target", rule)
            }
            target.startsWith("proxy:") -> {
                val (problem, parsed, _) = testParseProxy(target.substring(6))
                if (problem != null || parsed == null) return fail("target", rule)
                val port = parsed.third
                if (port == socks || port == http) ownPortSet += rule
            }
            else -> return fail("target", rule)
        }
    }

    val ownPortRules = cleanedProcesses.distinct().filter { it in ownPortSet }
    if (cleanedProcesses.size > PerAppList.LIMIT) return fail("count", ownPortRules = ownPortRules)
    if (cleanedMode != "off" && !xrayTun) return fail("needsVpn", ownPortRules = ownPortRules)
    if (cleanedMode != "off" && cleanedProcesses.isEmpty()) return fail(if (edited) "needsApp" else "empty", ownPortRules = ownPortRules)
    if (ownPortRules.isNotEmpty()) return fail("ownPort", ownPortRules.first(), ownPortRules)

    return obj(
        "schemaVersion" to 1, "ok" to true, "ownPortRules" to JSONArray(),
        "cleanedMode" to cleanedMode, "cleanedProcesses" to JSONArray(cleanedProcesses), "cleanedTargets" to cleanedTargets,
    )
}

private fun testEncodeProfile(payload: JSONObject): JSONObject {
    val platform = payload.getString("platform")
    val mode = payload.getString("mode")
    val processes = payload.strings("processes")
    val targets = payload.optJSONObject("targets") ?: JSONObject()
    val allowEmpty = payload.optBoolean("allowEmpty", false)
    val check = testValidateSettings(obj(
        "platform" to platform, "mode" to if (allowEmpty && processes.isEmpty() && mode in setOf("bypass", "proxyOnly")) "off" else mode,
        "processes" to JSONArray(processes), "targets" to targets, "xrayTunEnabled" to true,
    ))
    if (!check.getBoolean("ok")) {
        return obj("schemaVersion" to 1, "ok" to false, "cause" to check.getString("cause"), "portableTargets" to JSONObject())
            .apply { if (check.has("rule")) put("rule", check.getString("rule")) }
    }
    val portable = linkedMapOf<String, String>()
    targets.keys().asSequence().sorted().forEach { k ->
        val v = targets.getString(k)
        if (!v.startsWith("node:")) portable[k] = v
    }
    val version = if (portable.isEmpty()) 1 else 2
    val sb = StringBuilder("{\n")
    sb.append("  \"format\": \"elarni-per-app\",\n")
    sb.append("  \"mode\": ").append(JSONObject.quote(mode)).append(",\n")
    sb.append("  \"platform\": ").append(JSONObject.quote(platform)).append(",\n")
    sb.append("  \"processes\": ")
    if (processes.isEmpty()) {
        sb.append("[],\n")
    } else {
        sb.append("[\n")
        processes.forEachIndexed { idx, p ->
            sb.append("    ").append(JSONObject.quote(p)).append(if (idx + 1 < processes.size) ",\n" else "\n")
        }
        sb.append("  ],\n")
    }
    if (portable.isNotEmpty()) {
        sb.append("  \"targets\": {\n")
        val entries = portable.entries.toList()
        entries.forEachIndexed { idx, (k, v) ->
            sb.append("    ").append(JSONObject.quote(k)).append(": ").append(JSONObject.quote(v))
                .append(if (idx + 1 < entries.size) ",\n" else "\n")
        }
        sb.append("  },\n")
    }
    sb.append("  \"version\": ").append(version).append("\n}")
    return obj("schemaVersion" to 1, "ok" to true, "version" to version, "text" to sb.toString(), "portableTargets" to JSONObject(portable))
}

private fun testDecodeProfile(payload: JSONObject): JSONObject {
    val targetPlatform = payload.getString("platform")
    val text = payload.getString("text")
    fun err(cause: String, profilePlatform: String? = null) = obj("schemaVersion" to 1, "ok" to false, "cause" to cause)
        .apply { if (profilePlatform != null) put("profilePlatform", profilePlatform) }
    if (targetPlatform !in setOf("windows", "linux", "macos", "android")) return err("platform")
    if (text.toByteArray(Charsets.UTF_8).size > PerAppList.PROFILE_BYTES) return err("tooLarge")
    val parsed = runCatching { JSONObject(text) }.getOrNull() ?: return err("unsupportedProfile")
    val version = parsed.opt("version")
    if (version != 1 && version != 2) return err("unsupportedProfile")
    val expectedKeys = if (version == 2) 6 else 5
    if (parsed.length() != expectedKeys || parsed.opt("format") != "elarni-per-app") return err("unsupportedProfile")
    val profilePlatform = parsed.opt("platform") as? String ?: return err("unsupportedProfile")
    val mode = parsed.opt("mode") as? String ?: return err("unsupportedProfile")
    val rawProcs = parsed.optJSONArray("processes") ?: return err("unsupportedProfile")
    val procs = mutableListOf<String>()
    for (i in 0 until rawProcs.length()) {
        val item = rawProcs.opt(i) as? String ?: return err("unsupportedProfile")
        procs += item
    }
    val targets = JSONObject()
    if (version == 2) {
        val rawTargets = parsed.opt("targets") as? JSONObject ?: return err("unsupportedProfile")
        for (k in rawTargets.keys()) {
            val v = rawTargets.opt(k) as? String ?: return err("unsupportedProfile")
            if (v.startsWith("node:")) return err("unsupportedProfile")
            targets.put(k, v)
        }
    }
    if (profilePlatform !in setOf("windows", "linux", "macos", "android")) return err("platform", profilePlatform)
    if (profilePlatform != targetPlatform) return err("otherPlatform", profilePlatform)
    val checkReq = obj(
        "platform" to profilePlatform, "mode" to mode, "processes" to JSONArray(procs), "targets" to targets,
        "xrayTunEnabled" to true, "clean" to payload.optBoolean("clean", false),
        "httpInboundEnabled" to payload.optBoolean("httpInboundEnabled", false),
    )
    if (payload.has("socksPort") && !payload.isNull("socksPort")) checkReq.put("socksPort", payload.getInt("socksPort"))
    if (payload.has("httpPort") && !payload.isNull("httpPort")) checkReq.put("httpPort", payload.getInt("httpPort"))
    if (payload.has("selfPackage") && !payload.isNull("selfPackage")) checkReq.put("selfPackage", payload.getString("selfPackage"))
    val check = testValidateSettings(checkReq)
    if (!check.getBoolean("ok")) {
        return obj("schemaVersion" to 1, "ok" to false, "cause" to check.getString("cause"), "profilePlatform" to profilePlatform).apply {
            if (check.has("rule")) put("rule", check.getString("rule"))
            val own = check.getJSONArray("ownPortRules")
            if (own.length() > 0) put("ownPortRules", own)
        }
    }
    return obj(
        "schemaVersion" to 1, "ok" to true, "version" to version, "platform" to profilePlatform, "mode" to mode,
        "processes" to JSONArray(procs), "targets" to targets,
        "cleanedMode" to check.getString("cleanedMode"),
        "cleanedProcesses" to check.getJSONArray("cleanedProcesses"),
        "cleanedTargets" to check.getJSONObject("cleanedTargets"),
    )
}

private fun testDeleteTargets(payload: JSONObject): JSONObject {
    val deleted = payload.strings("deletedNodeIds").toSet()
    val targets = payload.getJSONObject("targets")
    val updated = JSONObject()
    val movedSet = HashSet<String>()
    var changed = false
    for (k in targets.keys().asSequence().sorted()) {
        val v = targets.getString(k)
        if (v.startsWith("node:") && v.substring(5) in deleted) {
            updated.put(k, "routing")
            movedSet += k
            changed = true
        } else {
            updated.put(k, v)
        }
    }
    val moved = orderMoved(payload, movedSet)
    return obj("schemaVersion" to 1, "targets" to updated, "moved" to JSONArray(moved), "changed" to changed)
}

private fun testRemapTargets(payload: JSONObject): JSONObject {
    val targets = payload.getJSONObject("targets")
    val nodeIdMap = payload.getJSONObject("nodeIdMap")
    val hasShown = payload.has("shownNodeIds") && !payload.isNull("shownNodeIds")
    val shown = if (hasShown) payload.strings("shownNodeIds").toSet() else null
    val fallback = payload.optJSONObject("identityFallback")
    val updated = JSONObject()
    val movedSet = HashSet<String>()
    for (k in targets.keys().asSequence().sorted()) {
        val v = targets.getString(k)
        if (v.startsWith("node:")) {
            val id = v.substring(5)
            val direct = if (nodeIdMap.has(id) && !nodeIdMap.isNull(id)) nodeIdMap.getString(id) else null
            val validDirect = direct?.takeIf { shown == null || it in shown }
            val fb = if (fallback != null && fallback.has(id) && !fallback.isNull(id)) fallback.getString(id) else null
            val validFb = fb?.takeIf { shown == null || it in shown }
            val resolved = validDirect ?: validFb
            if (resolved != null) {
                updated.put(k, "node:$resolved")
            } else {
                updated.put(k, "routing")
                movedSet += k
            }
        } else {
            updated.put(k, v)
        }
    }
    val moved = orderMoved(payload, movedSet)
    return obj("schemaVersion" to 1, "targets" to updated, "moved" to JSONArray(moved))
}

private fun orderMoved(payload: JSONObject, movedSet: Set<String>): List<String> {
    val out = mutableListOf<String>()
    val seen = HashSet<String>()
    if (payload.has("processes") && !payload.isNull("processes")) {
        for (p in payload.strings("processes")) {
            if (p in movedSet && seen.add(p)) out += p
        }
    }
    for (k in movedSet.sorted()) {
        if (seen.add(k)) out += k
    }
    return out
}
