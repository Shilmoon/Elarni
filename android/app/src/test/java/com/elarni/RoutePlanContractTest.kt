package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.InetAddress

/**
 * JVM-only parity test replaying `native/elarni-domain/tests/fixtures/route_plans.json`
 * against Android's existing `Settings.Cidr` and `RoutingExplain.routes` implementations.
 */
class RoutePlanContractTest {
    private val numericRegex = Regex("^[0-9a-fA-F:.]+$")
    private val ipv4Regex = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    /** Mirrors `Settings.numericAddress` without Android framework stubs or DNS lookups. */
    private fun jvmNumericAddress(text: String): InetAddress {
        if (text.isBlank() || !numericRegex.matches(text)) throw AppFailure("invalid_settings")
        val hasColon = text.contains(':')
        if (!hasColon && !ipv4Regex.matches(text)) throw AppFailure("invalid_settings")
        return try {
            InetAddress.getByName(text)
        } catch (_: Exception) {
            throw AppFailure("invalid_settings")
        }
    }

    private fun parseCidrOrNull(text: String): Cidr? =
        runCatching { Cidr.parse(text, ::jvmNumericAddress) }.getOrNull()

    private fun loadFixture(): JSONObject {
        val start = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val file = generateSequence(start) { it.parentFile }
            .map { File(it, "native/elarni-domain/tests/fixtures/route_plans.json") }
            .first { it.isFile }
        return JSONObject(file.readText())
    }

    /** Exact IP address-set equivalence: A == B iff (A \ B) and (B \ A) are both empty. */
    private fun subtractAll(from: List<Cidr>, removed: List<Cidr>): List<Cidr> =
        removed.fold(from) { acc, ex -> acc.flatMap { it.subtract(ex) } }

    private fun sameAddressSet(a: List<Cidr>, b: List<Cidr>): Boolean =
        subtractAll(a, b).isEmpty() && subtractAll(b, a).isEmpty()

    private fun JSONArray.toStringList(): List<String> = (0 until length()).map { getString(it) }

    @Test
    fun cidrParseMatchesRoutePlansFixtureCidrChecks() {
        val checks = loadFixture().getJSONArray("cidrChecks")
        assertTrue(checks.length() >= 20)

        // Pre-existing Kotlin/JVM Cidr.parse divergences vs strict Rust:
        // - `text.trim()` accepts leading/trailing whitespace.
        // - `String.toIntOrNull()` accepts `+8` and leading zero `08`.
        // - `InetAddress.getByName("::ffff:192.0.2.1")` returns a 4-byte Inet4Address, so `/24` parses as IPv4.
        val kotlinPermissiveAccepted = mapOf(
            " 10.0.0.0/8 " to "10.0.0.0/8",
            "10.0.0.0/+8" to "10.0.0.0/8",
            "10.0.0.0/08" to "10.0.0.0/8",
            "::ffff:192.0.2.1/24" to "192.0.2.0/24",
        )

        for (i in 0 until checks.length()) {
            val item = checks.getJSONObject(i)
            val input = item.getString("input")
            val expected = if (item.isNull("canonical")) null else item.getString("canonical")
            val parsed = parseCidrOrNull(input)

            if (input in kotlinPermissiveAccepted) {
                assertNull("Rust rejects $input", expected)
                val wantPermissive = Cidr.parse(kotlinPermissiveAccepted.getValue(input), ::jvmNumericAddress)
                assertEquals("Pre-existing Kotlin permissive parse for '$input'", wantPermissive, parsed)
                continue
            }

            if (expected == null) {
                assertNull("Expected Kotlin Cidr.parse to reject '$input'", parsed)
            } else {
                assertNotNull("Expected Kotlin Cidr.parse to accept '$input'", parsed)
                val wantCidr = Cidr.parse(expected, ::jvmNumericAddress)
                assertEquals("Masked prefix mismatch for '$input'", wantCidr, parsed)
                // Java Inet6Address.hostAddress does not RFC-5952-compress IPv6; IPv4 strings match verbatim.
                if (parsed!!.width == 32) {
                    assertEquals("IPv4 canonical string mismatch for '$input'", expected, parsed.toString())
                }
            }
        }
    }

    @Test
    fun androidSettingsCidrRoutesAndRoutingPathMatchRoutePlansFixture() {
        val cases = loadFixture().getJSONArray("cases")
        var checked = 0

        // Pre-existing Android RoutingExplain.routes divergence: checks IPv6 survival only
        // against userExcluded (ignoring androidDiscovery), so discovery-only IPv6 ("ff00::/8")
        // erroneously adds IPv6 required ranges in preview while Cidr.routes omits them.
        val routingPathDiscoveryV6Divergence =
            "android: discovery-only ipv6 include drops ipv6 required ranges"

        // Pre-existing Android Settings.Cidr.routes divergence: filters only prefixes whose network
        // address is loopback, leaving loopback covered when a broader prefix (e.g. 0.0.0.0/1 or
        // ::/1) contains 127.0.0.0/8 or ::1/128, whereas Rust routePlan carves out both loopback
        // ranges from installed coverage to match preview.
        val loopbackV4 = Cidr.parse("127.0.0.0/8", ::jvmNumericAddress)
        val loopbackV6 = Cidr.parse("::1/128", ::jvmNumericAddress)
        val androidLoopback = listOf(loopbackV4, loopbackV6)
        val kotlinRetainsLoopback = mapOf(
            "android: default dual-stack excludes discovery" to listOf(loopbackV4, loopbackV6),
            "android: keepDiscovery lockdown keeps discovery while preview excludes loopback" to listOf(loopbackV4, loopbackV6),
            "android: includeAllNetworks expands to dual-stack" to listOf(loopbackV4, loopbackV6),
            "android: exclusions overlapping fakedns and tunnel dns protected" to listOf(loopbackV4, loopbackV6),
            "android: 0.0.0.0/0 excludes loopback in preview" to listOf(loopbackV4),
            "android: overlapping includes within 4096 before dedup accepted" to listOf(loopbackV6),
        )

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

            if (!ok) {
                val failure = runCatching {
                    Cidr.routes(settings, keepDiscovery = keepDiscovery, resolve = ::jvmNumericAddress)
                }.exceptionOrNull()
                assertTrue("$name: expected AppFailure, got $failure", failure is AppFailure)
                assertEquals("$name: expected invalid_settings", "invalid_settings", (failure as AppFailure).code)
                continue
            }

            // 1. Installed routes parity against Settings.Cidr.routes.
            val kotlinInstalled = Cidr.routes(settings, keepDiscovery = keepDiscovery, resolve = ::jvmNumericAddress)
            val rustInstalled = response.getJSONArray("installed").toStringList()
                .map { Cidr.parse(it, ::jvmNumericAddress) }
            // Rust installed routes must never cover either loopback family.
            assertEquals("$name: Rust installed routes must exclude 127.0.0.0/8", listOf(loopbackV4), subtractAll(listOf(loopbackV4), rustInstalled))
            assertEquals("$name: Rust installed routes must exclude ::1/128", listOf(loopbackV6), subtractAll(listOf(loopbackV6), rustInstalled))
            val retainedByKotlin = kotlinRetainsLoopback[name]
            if (retainedByKotlin != null) {
                for (lb in retainedByKotlin) {
                    assertTrue("$name: expected pre-existing Kotlin Settings.Cidr.routes to retain $lb", subtractAll(listOf(lb), kotlinInstalled).isEmpty())
                }
                assertTrue(
                    "$name: installed IP address set mismatch vs Settings.Cidr.routes after carving loopback",
                    sameAddressSet(subtractAll(kotlinInstalled, androidLoopback), rustInstalled),
                )
            } else {
                assertEquals(
                    "$name: installed prefix set mismatch vs Settings.Cidr.routes",
                    rustInstalled.toSet(),
                    kotlinInstalled.toSet(),
                )
                assertTrue(
                    "$name: installed IP address set mismatch vs Settings.Cidr.routes",
                    sameAddressSet(kotlinInstalled, rustInstalled),
                )
            }
            assertEquals(
                "$name: routesIpv6 mismatch vs Settings.Cidr.routes",
                response.getBoolean("routesIpv6"),
                kotlinInstalled.any { it.width == 128 },
            )

            // 2. Preview routes parity against RoutingExplain.routes.
            val preview = RoutingExplain.routes(settings, lockdown = keepDiscovery, resolve = ::jvmNumericAddress)
            assertNotNull("$name: RoutingExplain.routes returned null", preview)
            val wantPreview = response.getJSONObject("preview")
            assertEquals(
                "$name: preview.includeAll mismatch",
                wantPreview.getBoolean("includeAll"),
                preview!!.getBoolean("includeAll"),
            )

            val kotlinPreviewIncluded = preview.getJSONArray("included").toStringList()
                .map { Cidr.parse(it, ::jvmNumericAddress) }
            val rustPreviewIncluded = wantPreview.getJSONArray("included").toStringList()
                .map { Cidr.parse(it, ::jvmNumericAddress) }

            if (name == routingPathDiscoveryV6Divergence) {
                // Pin the pre-existing divergence explicitly: RoutingExplain.routes adds IPv6
                // required ranges even though Settings.Cidr.routes drops ff00::/8 as discovery.
                val extraV6 = listOf("fdfe:dcba:9876::/126", "fc00::/18")
                    .map { Cidr.parse(it, ::jvmNumericAddress) }
                assertEquals(
                    "$name: expected RoutingExplain.routes to append IPv6 required ranges",
                    rustPreviewIncluded + extraV6,
                    kotlinPreviewIncluded,
                )
            } else {
                assertEquals(
                    "$name: preview.included mismatch",
                    rustPreviewIncluded,
                    kotlinPreviewIncluded,
                )
            }

            // Preview excluded: compare as exact prefix sets and IP address sets
            // (Kotlin Cidr.subtract emits ascending address order; Rust emits bit-depth order).
            val kotlinPreviewExcluded = preview.getJSONArray("excluded").toStringList()
                .map { Cidr.parse(it, ::jvmNumericAddress) }
            val rustPreviewExcluded = wantPreview.getJSONArray("excluded").toStringList()
                .map { Cidr.parse(it, ::jvmNumericAddress) }
            assertEquals(
                "$name: preview.excluded prefix set mismatch",
                rustPreviewExcluded.toSet(),
                kotlinPreviewExcluded.toSet(),
            )
            assertTrue(
                "$name: preview.excluded address set mismatch",
                sameAddressSet(kotlinPreviewExcluded, rustPreviewExcluded),
            )
        }

        assertTrue("Expected >= 10 Android cases, saw $checked", checked >= 10)
    }
}
