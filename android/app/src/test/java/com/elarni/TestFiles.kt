package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import java.io.File

/** [relativePath] from the repository root, found by walking up from the test's working directory. */
internal fun repoFile(relativePath: String): File =
    generateSequence(File(System.getProperty("user.dir") ?: ".").absoluteFile) { it.parentFile }
        .map { File(it, relativePath) }
        .firstOrNull { it.isFile }
        ?: error("Fixture not found: $relativePath from ${System.getProperty("user.dir")}")

/** `native/elarni-domain/tests/fixtures/[name]`, parsed. */
internal fun fixture(name: String) = JSONObject(repoFile("native/elarni-domain/tests/fixtures/$name").readText())

/** The `cases` of [fixture] [name]. */
internal fun fixtureCases(name: String): List<JSONObject> = fixture(name).getJSONArray("cases").objects()

/** A routing profile with [fields] as the app stores one: its DNS servers are filled in. */
internal fun storedProfile(vararg fields: Pair<String, Any?>) = obj("RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1",
    "DomesticDNSType" to "DoU", "DomesticDNSIP" to "1.1.1.1", *fields)

/** The settings a tunnel is compiled with; [fields] take the place of their defaults here. */
internal fun tunnelSettings(vararg fields: Pair<String, Any?>) = obj("socksPort" to 10808, "httpInboundEnabled" to false, "httpPort" to 10809, "allowLAN" to false,
    "fragmentationEnabled" to false, "fragmentPackets" to "tlshello", "fragmentLength" to "100-200", "fragmentInterval" to "10-20",
    "muxEnabled" to false, "tlsFingerprint" to "chrome", "preferredIP" to "automatic", "profilePreferredIP" to "inherit",
    "idleTimeoutSeconds" to 300, "sniffingEnabled" to true, "useDNSFromJSON" to true, "profileDNSMode" to "routing",
    "perAppMode" to "off", "perAppProcesses" to JSONArray(), "xrayTunEnabled" to true, "inboundAuthEnabled" to false, *fields)

/** A routing policy with [rules] between the built-in ones. */
internal fun policyOf(vararg rules: JSONObject) = obj("version" to 1, "rules" to JSONArray(listOf(
    obj("kind" to "builtin", "action" to "block"), *rules, obj("kind" to "builtin", "action" to "proxy"), obj("kind" to "builtin", "action" to "direct"))))

internal fun serverPolicy(subId: String, nodeId: String, ruleId: String = "custom-1") = policyOf(
    obj("kind" to "custom", "id" to ruleId, "domains" to JSONArray(listOf("geosite:netflix", "example.com")),
        "target" to obj("kind" to "server", "server" to obj("subscriptionId" to subId, "nodeId" to nodeId))),
)

internal fun groupPolicy(groupId: String, ruleId: String = "custom-g") = policyOf(
    obj("kind" to "custom", "id" to ruleId, "domains" to JSONArray(listOf("geosite:youtube")),
        "target" to obj("kind" to "group", "groupId" to groupId)),
)

internal fun xrayNode(id: String, host: String = "$id.example", chained: Boolean = false, groups: JSONArray? = null): JSONObject {
    val outbound = obj("protocol" to "vless",
        "settings" to obj("address" to host, "port" to 443, "id" to "11111111-1111-4111-8111-111111111111", "encryption" to "none"))
    if (chained) outbound.put("streamSettings", obj("sockopt" to obj("dialerProxy" to "hop")))
    val cfg = obj("outbounds" to JSONArray(listOf(outbound)))
    if (groups != null) cfg.put("elarniGroups", groups)
    return obj("id" to id, "name" to "Node $id", "format" to "xrayProfile", "config" to cfg, "configurationRevision" to "rev-$id")
}

/** [value] as JSON with sorted keys and every number a double: 60 and 60.0 are one request, 60.5 and 61 are two. */
internal fun requestKey(value: Any?): String = when (value) {
    null, JSONObject.NULL -> "null"
    is JSONObject -> value.keys().asSequence().sorted().joinToString(",", "{", "}") { JSONObject.quote(it) + ":" + requestKey(value.get(it)) }
    is JSONArray -> (0 until value.length()).joinToString(",", "[", "]") { requestKey(value.get(it)) }
    is Number -> value.toDouble().toString()
    is String -> JSONObject.quote(value)
    else -> value.toString()
}

/** The real library for a golden replay that drives app code. As the replays that answered from the fixture did, it fails
 *  a request whose payload ([key]) is none of [cases]'; [sent] keeps the requests made. */
internal class FixtureRequests(private val operation: String, cases: List<JSONObject>, private val key: (JSONObject) -> String = ::requestKey) {
    private val known = cases.map { key(it.getJSONObject("payload")) }.toSet()
    val sent = mutableSetOf<String>()
    val domain: (String, JSONObject) -> JSONObject = { op, payload ->
        assertEquals(operation, op)
        assertTrue("Not a fixture request: $op $payload", key(payload).also(sent::add) in known)
        Native.domain(op, payload)
    }
}
