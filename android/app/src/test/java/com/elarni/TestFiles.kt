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
