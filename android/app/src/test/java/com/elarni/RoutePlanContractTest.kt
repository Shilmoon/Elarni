package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.math.BigInteger
import java.net.InetAddress

/**
 * Shared JVM-only fixture replay for `native/elarni-domain/tests/fixtures/route_plans.json`.
 * Lets Android JVM tests exercise [RoutePlan], [Settings], and [RoutingExplain.routes]
 * with zero JNI calls.
 */
internal object RoutePlanFixture {
    val root: JSONObject by lazy {
        val start = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val file = generateSequence(start) { it.parentFile }
            .map { File(it, "native/elarni-domain/tests/fixtures/route_plans.json") }
            .first { it.isFile }
        JSONObject(file.readText())
    }

    private fun canonicalKey(payload: JSONObject): String {
        fun list(key: String): List<String> = payload.optJSONArray(key)?.let { arr ->
            (0 until arr.length()).map { arr.getString(it) }
        } ?: emptyList()
        return obj(
            "platform" to payload.getString("platform"),
            "includedRoutes" to JSONArray(list("includedRoutes")),
            "excludedRoutes" to JSONArray(list("excludedRoutes")),
            "includeAllNetworks" to payload.optBoolean("includeAllNetworks", false),
            "blockWithoutVpn" to payload.optBoolean("blockWithoutVpn", false),
            "hideVpnIcon" to payload.optBoolean("hideVpnIcon", false),
            "keepDiscovery" to payload.optBoolean("keepDiscovery", false),
            "enforceRoutes" to payload.optBoolean("enforceRoutes", false),
        ).toString()
    }

    private val responsesByKey: Map<String, JSONObject> by lazy {
        val cases = root.getJSONArray("cases")
        buildMap {
            for (i in 0 until cases.length()) {
                val entry = cases.getJSONObject(i)
                put(canonicalKey(entry.getJSONObject("payload")), entry.getJSONObject("response"))
            }
        }
    }

    fun domain(operation: String, payload: JSONObject): JSONObject {
        if (operation != "routePlan") {
            throw AssertionError("Unexpected domain operation in RoutePlanFixture: $operation")
        }
        val hit = responsesByKey[canonicalKey(payload)]
            ?: throw AssertionError("No route_plans.json fixture case for payload: $payload")
        return JSONObject(hit.toString())
    }

    private val numericRegex = Regex("^[0-9a-fA-F:.]+$")
    private val ipv4Regex = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    /** Mirrors `Settings.numericAddress` without Android framework stubs or DNS lookups. */
    fun jvmNumericAddress(text: String): InetAddress {
        if (text.isBlank() || !numericRegex.matches(text)) throw AppFailure("invalid_settings")
        if (!text.contains(':') && !ipv4Regex.matches(text)) throw AppFailure("invalid_settings")
        return try {
            InetAddress.getByName(text)
        } catch (_: Exception) {
            throw AppFailure("invalid_settings")
        }
    }

    /** Exact IP containment check on a canonical [RoutePrefix] for test assertions. */
    fun covers(prefix: RoutePrefix, ip: String): Boolean {
        val target = jvmNumericAddress(ip).address
        val base = prefix.address.address
        if (target.size != base.size) return false
        val width = base.size * 8
        val shift = width - prefix.bits
        return BigInteger(1, target).shiftRight(shift) == BigInteger(1, base).shiftRight(shift)
    }

    fun covers(prefixes: List<RoutePrefix>, ip: String): Boolean = prefixes.any { covers(it, ip) }

    fun prefixStringCovers(cidr: String, ip: String): Boolean {
        val slash = cidr.indexOf('/')
        val prefix = RoutePrefix(jvmNumericAddress(cidr.substring(0, slash)), cidr.substring(slash + 1).toInt())
        return covers(prefix, ip)
    }
}

/**
 * JVM-only contract test replaying `native/elarni-domain/tests/fixtures/route_plans.json`
 * through [RoutePlan] and [RoutingExplain.routes] without loading JNI.
 */
class RoutePlanContractTest {
    private fun JSONArray.toStringList(): List<String> = (0 until length()).map { getString(it) }

    @Test
    fun androidRoutePlanAndRoutingExplainReplayRoutePlansFixture() {
        val cases = RoutePlanFixture.root.getJSONArray("cases")
        var checked = 0

        for (i in 0 until cases.length()) {
            val entry = cases.getJSONObject(i)
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            if (payload.getString("platform") != "android") continue
            checked += 1

            val response = entry.getJSONObject("response")
            val ok = response.getBoolean("ok")
            val keepDiscovery = payload.optBoolean("keepDiscovery", false)
            val includeAllNetworks = payload.optBoolean("includeAllNetworks", false)
            val settings = JSONObject()
                .put("xrayTunEnabled", true)
                .put("includeAllNetworks", includeAllNetworks)
                .put("includedRoutes", payload.getJSONArray("includedRoutes"))
                .put("excludedRoutes", payload.optJSONArray("excludedRoutes") ?: JSONArray())

            // 1. Typed decode via RoutePlan.plan.
            val plan = RoutePlan.plan(settings, keepDiscovery = keepDiscovery, domain = RoutePlanFixture::domain)
            assertEquals("$name: ok", ok, plan.ok)
            assertEquals(
                "$name: error",
                if (response.isNull("error")) null else response.getString("error"),
                plan.error,
            )
            assertEquals("$name: canonicalIncluded", response.getJSONArray("canonicalIncluded").toStringList(), plan.canonicalIncluded)
            assertEquals("$name: canonicalExcluded", response.getJSONArray("canonicalExcluded").toStringList(), plan.canonicalExcluded)
            assertEquals("$name: hasEffectiveRoutes", response.getBoolean("hasEffectiveRoutes"), plan.hasEffectiveRoutes)
            assertEquals("$name: routesIpv6", response.getBoolean("routesIpv6"), plan.routesIpv6)
            assertEquals("$name: installed", response.getJSONArray("installed").toStringList(), plan.installed)

            if (!ok) {
                val installedFailure = runCatching {
                    RoutePlan.installedRoutes(
                        settings,
                        keepDiscovery = keepDiscovery,
                        domain = RoutePlanFixture::domain,
                        resolve = RoutePlanFixture::jvmNumericAddress,
                    )
                }.exceptionOrNull()
                assertTrue("$name: expected AppFailure, got $installedFailure", installedFailure is AppFailure)
                assertEquals("$name: expected invalid_settings", "invalid_settings", (installedFailure as AppFailure).code)

                assertNull("$name: RoutingExplain.routes should return null on ok=false",
                    RoutingExplain.routes(settings, lockdown = keepDiscovery, domain = RoutePlanFixture::domain))

                if (!keepDiscovery) {
                    val error = if (response.isNull("error")) null else response.getString("error")
                    if (error == "noEffectiveRoutes" || error == "tooManyExpandedRoutes") {
                        val (canonInc, canonExc) = RoutePlan.canonicalize(settings, domain = RoutePlanFixture::domain)
                        assertEquals("$name: canonicalize included", plan.canonicalIncluded, canonInc)
                        assertEquals("$name: canonicalize excluded", plan.canonicalExcluded, canonExc)
                    } else {
                        val canonFailure = runCatching {
                            RoutePlan.canonicalize(settings, domain = RoutePlanFixture::domain)
                        }.exceptionOrNull()
                        assertTrue("$name: canonicalize expected AppFailure", canonFailure is AppFailure)
                        assertEquals("$name: canonicalize code", "invalid_settings", (canonFailure as AppFailure).code)
                    }
                }
                continue
            }

            // 2. Installed routes parse cleanly and never cover loopback.
            val installed = RoutePlan.installedRoutes(
                settings,
                keepDiscovery = keepDiscovery,
                domain = RoutePlanFixture::domain,
                resolve = RoutePlanFixture::jvmNumericAddress,
            )
            assertEquals("$name: installed count", plan.installed.size, installed.size)
            assertFalse("$name: installed must not cover IPv4 loopback", RoutePlanFixture.covers(installed, "127.0.0.1"))
            assertFalse("$name: installed must not cover IPv6 loopback", RoutePlanFixture.covers(installed, "::1"))
            assertEquals("$name: routesIpv6", plan.routesIpv6, installed.any { it.address.address.size == 16 })

            // 3. Canonicalize matches Rust canonicalIncluded / canonicalExcluded (when keepDiscovery=false).
            if (!keepDiscovery) {
                val (canonInc, canonExc) = RoutePlan.canonicalize(settings, domain = RoutePlanFixture::domain)
                assertEquals("$name: canonicalize included", plan.canonicalIncluded, canonInc)
                assertEquals("$name: canonicalize excluded", plan.canonicalExcluded, canonExc)
            }

            // 4. Preview routes via RoutingExplain.routes match fixture preview verbatim.
            val preview = RoutingExplain.routes(settings, lockdown = keepDiscovery, domain = RoutePlanFixture::domain)
            assertNotNull("$name: RoutingExplain.routes returned null", preview)
            val wantPreview = response.getJSONObject("preview")
            assertEquals("$name: preview.includeAll", wantPreview.getBoolean("includeAll"), preview!!.getBoolean("includeAll"))
            assertEquals("$name: preview.included", wantPreview.getJSONArray("included").toStringList(), preview.strings("included"))
            assertEquals("$name: preview.excluded", wantPreview.getJSONArray("excluded").toStringList(), preview.strings("excluded"))
        }

        assertTrue("Expected >= 20 Android cases, saw $checked", checked >= 20)
    }

    @Test
    fun routePlanDecodeEnforcesSchemaVersionAndShape() {
        val valid = RoutePlanFixture.domain(
            "routePlan",
            obj("platform" to "android", "includedRoutes" to JSONArray(listOf("10.0.0.0/8")), "excludedRoutes" to JSONArray()),
        )
        assertTrue(RoutePlan.decode(valid).ok)

        val badReplies = listOf(
            JSONObject(valid.toString()).apply { remove("schemaVersion") },
            JSONObject(valid.toString()).put("schemaVersion", 2),
            JSONObject(valid.toString()).put("schemaVersion", "1"),
            JSONObject(valid.toString()).put("ok", "true"),
            JSONObject(valid.toString()).put("preview", JSONObject.NULL),
            JSONObject(valid.toString()).put("installed", "10.0.0.0/8"),
        )
        for (bad in badReplies) {
            val err = runCatching { RoutePlan.decode(bad) }.exceptionOrNull()
            assertEquals("invalid_settings", (err as? AppFailure)?.code)
        }

        // Domain failures surface as invalid_settings from plan/installedRoutes and null from checkRoutes.
        val settings = obj("xrayTunEnabled" to true, "includedRoutes" to JSONArray(listOf("10.0.0.0/8")), "excludedRoutes" to JSONArray())
        val throwing: (String, JSONObject) -> JSONObject = { _, _ -> throw AppFailure("invalid_input") }
        assertEquals(
            "invalid_settings",
            (runCatching { RoutePlan.installedRoutes(settings, domain = throwing, resolve = RoutePlanFixture::jvmNumericAddress) }.exceptionOrNull() as? AppFailure)?.code,
        )
        assertNull(RoutingExplain.routes(settings, domain = throwing))

        // Non-array or non-string inputs are refused before calling domain.
        val badSettings = listOf(
            obj("includedRoutes" to "0.0.0.0/0", "excludedRoutes" to JSONArray()),
            obj("includedRoutes" to JSONArray(listOf(123)), "excludedRoutes" to JSONArray()),
            obj("includedRoutes" to JSONArray(), "excludedRoutes" to JSONArray()),
            obj("includedRoutes" to JSONArray((0..64).map { "10.0.0.$it/32" }), "excludedRoutes" to JSONArray()),
        )
        for (bad in badSettings) {
            val err = runCatching {
                RoutePlan.canonicalize(bad) { _, _ -> throw AssertionError("domain should not run for $bad") }
            }.exceptionOrNull()
            assertEquals("invalid_settings", (err as? AppFailure)?.code)
        }
    }

    @Test
    fun canonicalizeAllowsReopeningAndRepairingPreviouslySavedFullyExcludedRoutes() {
        // Previously committed Android catalogs could save includedRoutes == excludedRoutes
        // (e.g. while disconnected or in local proxy mode) or discovery-only routes; normalization
        // must still open and canonicalize them so the user can edit them, while installation rejects.
        val savedFullyExcluded = obj(
            "xrayTunEnabled" to false,
            "includeAllNetworks" to false,
            "includedRoutes" to JSONArray(listOf("10.0.0.0/8")),
            "excludedRoutes" to JSONArray(listOf("10.0.0.0/8")),
        )
        val (canonInc, canonExc) = RoutePlan.canonicalize(savedFullyExcluded, domain = RoutePlanFixture::domain)
        assertEquals(listOf("10.0.0.0/8"), canonInc)
        assertEquals(listOf("10.0.0.0/8"), canonExc)
        assertEquals(
            "invalid_settings",
            (runCatching {
                RoutePlan.installedRoutes(
                    savedFullyExcluded,
                    keepDiscovery = false,
                    domain = RoutePlanFixture::domain,
                    resolve = RoutePlanFixture::jvmNumericAddress,
                )
            }.exceptionOrNull() as? AppFailure)?.code,
        )

        // Discovery-only include also remains openable during normalization even before lockdown is known.
        val savedDiscoveryOnly = obj(
            "xrayTunEnabled" to true,
            "includeAllNetworks" to false,
            "includedRoutes" to JSONArray(listOf("ff00::/8")),
            "excludedRoutes" to JSONArray(),
        )
        val (discInc, discExc) = RoutePlan.canonicalize(savedDiscoveryOnly, domain = RoutePlanFixture::domain)
        assertEquals(listOf("ff00::/8"), discInc)
        assertEquals(emptyList<String>(), discExc)
        assertEquals(
            "invalid_settings",
            (runCatching {
                RoutePlan.installedRoutes(
                    savedDiscoveryOnly,
                    keepDiscovery = false,
                    domain = RoutePlanFixture::domain,
                    resolve = RoutePlanFixture::jvmNumericAddress,
                )
            }.exceptionOrNull() as? AppFailure)?.code,
        )

        // Repairing the settings clears exclusions and installs cleanly.
        val repaired = obj(
            "xrayTunEnabled" to true,
            "includeAllNetworks" to false,
            "includedRoutes" to JSONArray(listOf("10.0.0.0/8")),
            "excludedRoutes" to JSONArray(),
        )
        val (repInc, repExc) = RoutePlan.canonicalize(repaired, domain = RoutePlanFixture::domain)
        assertEquals(listOf("10.0.0.0/8"), repInc)
        assertEquals(emptyList<String>(), repExc)
        val installed = RoutePlan.installedRoutes(
            repaired,
            keepDiscovery = false,
            domain = RoutePlanFixture::domain,
            resolve = RoutePlanFixture::jvmNumericAddress,
        )
        assertTrue(installed.isNotEmpty())
        assertTrue(RoutePlanFixture.covers(installed, "10.1.2.3"))
    }
}
