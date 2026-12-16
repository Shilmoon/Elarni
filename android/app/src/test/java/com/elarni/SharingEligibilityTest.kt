package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

private fun loadSharingEligibilityFixture(): JSONObject {
    val file = generateSequence(File(System.getProperty("user.dir") ?: ".").absoluteFile) { it.parentFile }
        .map { File(it, "native/elarni-domain/tests/fixtures/sharing_eligibility.json") }
        .first { it.isFile }
    return JSONObject(file.readText())
}

// Derived from the Rust-pinned golden fixture so JVM tests never hardcode a duplicate protocol list.
private val fixtureLinkableProtocols: Set<String> by lazy {
    val cases = loadSharingEligibilityFixture().objects("cases")
    val protoCase = cases.first {
        it.getJSONObject("payload").string("action") == "linkableNodes" &&
            it.string("name").contains("all nine")
    }
    protoCase.getJSONObject("payload").objects("nodes")
        .mapNotNull { it.string("protocol").ifEmpty { null } }
        .toSet()
}

internal fun sharingEligibilityTestDomain(operation: String, payload: JSONObject): JSONObject {
    assertEquals("sharingEligibility", operation)
    fun isLinkable(node: JSONObject): Boolean =
        !node.optBoolean("hideUrl") && (
            node.string("format") == "telegram" || (
                !node.isNull("outboundCount") &&
                    node.optInt("outboundCount", -1) == 1 &&
                    node.string("protocol") in fixtureLinkableProtocols
                )
            )
    return when (payload.string("action")) {
        "shareSubscription" -> {
            val source = payload.getJSONObject("source")
            val hideUrl = if (source.isNull("metadataHideUrl")) null else source.optBoolean("metadataHideUrl")
            val reason = when {
                hideUrl == true -> "sharing_disabled"
                !source.optBoolean("isLocal") && hideUrl == null -> "sharing_refresh_required"
                source.optBoolean("isLocal") -> "invalid_profile"
                else -> null
            }
            obj("schemaVersion" to 1, "allowed" to (reason == null), "reason" to reason)
        }
        "shareNode" -> {
            val source = payload.getJSONObject("source")
            val node = payload.getJSONObject("node")
            val hideUrl = if (source.isNull("metadataHideUrl")) null else source.optBoolean("metadataHideUrl")
            val reason = when {
                hideUrl == true -> "sharing_disabled"
                !source.optBoolean("isLocal") && hideUrl == null -> "sharing_refresh_required"
                node.optBoolean("hideUrl") -> "sharing_disabled"
                else -> null
            }
            obj("schemaVersion" to 1, "allowed" to (reason == null), "reason" to reason)
        }
        "nodeConfig" -> {
            val source = payload.getJSONObject("source")
            val node = payload.getJSONObject("node")
            val formatFirst = payload.optBoolean("formatFirst")
            val hideUrl = if (source.isNull("metadataHideUrl")) null else source.optBoolean("metadataHideUrl")
            val reason = when {
                formatFirst && node.string("format") != "xrayProfile" -> "unsupported_profile"
                hideUrl == true || node.optBoolean("hideUrl") -> "sharing_disabled"
                !source.optBoolean("isLocal") && hideUrl == null -> "sharing_refresh_required"
                !formatFirst && node.string("format") != "xrayProfile" -> "unsupported_profile"
                else -> null
            }
            obj("schemaVersion" to 1, "allowed" to (reason == null), "reason" to reason)
        }
        "shareLinks" -> {
            val source = payload.getJSONObject("source")
            val nodes = payload.objects("nodes")
            val checkLinkable = payload.optBoolean("checkLinkable")
            val hideUrl = if (source.isNull("metadataHideUrl")) null else source.optBoolean("metadataHideUrl")
            if (!source.optBoolean("isLocal")) {
                return obj("schemaVersion" to 1, "allowed" to false, "reason" to "invalid_profile", "nodeId" to null, "nodeName" to null, "linkableIds" to JSONArray())
            }
            if (hideUrl == true) {
                return obj("schemaVersion" to 1, "allowed" to false, "reason" to "sharing_disabled", "nodeId" to null, "nodeName" to null, "linkableIds" to JSONArray())
            }
            val linkableIds = JSONArray(nodes.filter(::isLinkable).map { it.string("id") })
            if (nodes.isEmpty()) {
                return obj("schemaVersion" to 1, "allowed" to false, "reason" to "invalid_profile", "nodeId" to null, "nodeName" to null, "linkableIds" to JSONArray())
            }
            for (node in nodes) {
                if (node.optBoolean("hideUrl")) {
                    return obj("schemaVersion" to 1, "allowed" to false, "reason" to "sharing_disabled", "nodeId" to node.string("id"), "nodeName" to node.string("name"), "linkableIds" to linkableIds)
                }
                val singleOutbound = !node.isNull("outboundCount") && node.optInt("outboundCount", -1) == 1
                if (node.string("format") != "telegram" && (!singleOutbound || (checkLinkable && node.string("protocol") !in fixtureLinkableProtocols))) {
                    return obj("schemaVersion" to 1, "allowed" to false, "reason" to "no_share_link", "nodeId" to node.string("id"), "nodeName" to node.string("name"), "linkableIds" to linkableIds)
                }
            }
            obj("schemaVersion" to 1, "allowed" to true, "reason" to null, "nodeId" to null, "nodeName" to null, "linkableIds" to linkableIds)
        }
        "linkableNodes" -> {
            val ids = payload.objects("nodes").filter(::isLinkable).map { it.string("id") }
            obj("schemaVersion" to 1, "linkableIds" to JSONArray(ids))
        }
        "backup" -> {
            val includedIds = mutableListOf<String>()
            val excludedIds = mutableSetOf<String>()
            val excluded = mutableListOf<JSONObject>()
            for (source in payload.objects("sources")) {
                val hideUrl = if (source.isNull("metadataHideUrl")) null else source.optBoolean("metadataHideUrl")
                val reason = when {
                    hideUrl == true || source.optBoolean("hasHiddenNode") -> "sharing_disabled"
                    !source.optBoolean("isLocal") && hideUrl == null -> "sharing_refresh_required"
                    else -> null
                }
                if (reason != null) {
                    val id = source.string("id")
                    excludedIds.add(id)
                    excluded.add(obj("id" to id, "name" to source.string("name"), "reason" to reason))
                } else {
                    includedIds.add(source.string("id"))
                }
            }
            val routes = payload.optJSONArray("routeProviderIds") ?: JSONArray()
            var keptRoutes = 0
            for (i in 0 until routes.length()) {
                val providerId = if (routes.isNull(i)) "" else routes.optString(i, "")
                if (providerId.isEmpty() || providerId !in excludedIds) keptRoutes++
            }
            val emptyRefusal = if (excluded.isNotEmpty() && includedIds.isEmpty() && keptRoutes == 0) excluded.first().string("reason") else null
            obj(
                "schemaVersion" to 1,
                "allowed" to (emptyRefusal == null),
                "reason" to emptyRefusal,
                "includedIds" to JSONArray(includedIds),
                "excluded" to JSONArray(excluded),
            )
        }
        else -> throw IllegalArgumentException("unexpected action: ${payload.string("action")}")
    }
}

class SharingEligibilityTest {
    private val cases = loadSharingEligibilityFixture().objects("cases")
    private val byPayload = cases.associateBy { Catalog.canonical(it.getJSONObject("payload")) }

    private fun strictFixtureDomain(seen: MutableList<JSONObject>): (String, JSONObject) -> JSONObject = { op, payload ->
        assertEquals("sharingEligibility", op)
        seen.add(payload)
        val matched = byPayload[Catalog.canonical(payload)]
            ?: fail("Unexpected sharingEligibility payload not in golden fixture: $payload").let { throw AssertionError() }
        matched.getJSONObject("response").copy()
    }

    private fun nodeFromSummary(summary: JSONObject): JSONObject {
        val id = summary.string("id")
        val name = summary.string("name").ifEmpty { id }
        val format = summary.string("format")
        val hideUrl = summary.optBoolean("hideUrl")
        val node = if (format == "telegram") {
            obj("id" to id, "name" to name, "format" to "telegram",
                "config" to obj("url" to "tg://proxy?server=127.0.0.1&port=443&secret=0123456789abcdef0123456789abcdef"))
        } else if (summary.isNull("outboundCount")) {
            obj("id" to id, "name" to name, "format" to format)
        } else {
            val count = summary.getInt("outboundCount")
            val proto = summary.string("protocol").ifEmpty { null }
            val outbounds = (0 until count).map { idx ->
                obj("tag" to "p$idx", "settings" to obj("address" to "127.0.0.1", "port" to (1080 + idx))).apply {
                    if (count == 1 && proto != null) put("protocol", proto)
                    else if (count != 1) put("protocol", "socks")
                }
            }
            obj("id" to id, "name" to name, "format" to format, "config" to obj("outbounds" to JSONArray(outbounds)))
        }
        if (hideUrl) node.put("hideURL", true)
        return node
    }

    private fun sourceFromSummary(summary: JSONObject, nodes: List<JSONObject>? = null): JSONObject {
        val id = summary.string("id")
        val isLocal = summary.optBoolean("isLocal")
        val metadata = JSONObject().apply {
            if (!summary.isNull("metadataHideUrl")) put("hideURL", summary.getBoolean("metadataHideUrl"))
        }
        val resolvedNodes = nodes ?: listOf(
            nodeFromSummary(obj(
                "id" to "$id-node",
                "name" to "$id-node",
                "format" to "xrayProfile",
                "hideUrl" to summary.optBoolean("hasHiddenNode"),
                "outboundCount" to 1,
                "protocol" to "vless",
            )),
        )
        return obj("id" to id, "name" to summary.string("name"), "metadata" to metadata, "nodes" to JSONArray(resolvedNodes)).apply {
            if (!isLocal) put("url", "https://$id.example/sub")
        }
    }

    @Test fun goldenFixtureHasUniqueCasesAndStandInMatchesEveryCase() {
        assertEquals(44, cases.size)
        assertEquals("fixture payloads must be unique", cases.size, byPayload.size)
        for (entry in cases) {
            val name = entry.string("name")
            assertEquals(name, "sharingEligibility", entry.string("operation"))
            val actual = sharingEligibilityTestDomain("sharingEligibility", entry.getJSONObject("payload").copy())
            assertEquals(name, Catalog.canonical(entry.getJSONObject("response")), Catalog.canonical(actual))
        }
    }

    @Test fun replaysShareSubscriptionAndShareNodeThroughCatalog() {
        var replayed = 0
        for (entry in cases) {
            val payload = entry.getJSONObject("payload")
            val action = payload.string("action")
            if (action != "shareSubscription" && action != "shareNode") continue
            replayed++
            val name = entry.string("name")
            val sourceSummary = payload.getJSONObject("source")
            val nodeSummary = if (action == "shareNode") payload.getJSONObject("node") else null
            val source = sourceFromSummary(sourceSummary, nodeSummary?.let { listOf(nodeFromSummary(it)) })
            val seen = mutableListOf<JSONObject>()
            val catalog = Catalog(obj("subscriptions" to JSONArray(listOf(source))), domain = strictFixtureDomain(seen))
            val response = entry.getJSONObject("response")
            val allowed = response.getBoolean("allowed")
            val targetId = if (action == "shareSubscription") sourceSummary.string("id") else nodeSummary!!.string("id")
            if (allowed) {
                val result = catalog.share(targetId, subscription = action == "shareSubscription", qr = { obj("text" to it, "png" to "ok") })
                assertTrue(name, result.string("text").isNotEmpty())
                assertEquals(name, "ok", result.string("png"))
            } else {
                val expectedCode = response.string("reason").let { if (action == "shareSubscription" && it == "invalid_profile") "unsupported_profile" else it }
                val failure = runCatching {
                    catalog.share(targetId, subscription = action == "shareSubscription", qr = { obj("text" to it) })
                }.exceptionOrNull() as? AppFailure
                assertEquals(name, expectedCode, failure?.code)
            }
            assertEquals(name, 1, seen.size)
        }
        assertEquals(11, replayed)
    }

    @Test fun replaysAndroidNodeConfigThroughConfigRefusal() {
        var replayed = 0
        for (entry in cases) {
            val payload = entry.getJSONObject("payload")
            if (payload.string("action") != "nodeConfig" || !payload.optBoolean("formatFirst")) continue
            replayed++
            val name = entry.string("name")
            val sourceSummary = payload.getJSONObject("source")
            val nodeSummary = payload.getJSONObject("node")
            val source = sourceFromSummary(sourceSummary, listOf(nodeFromSummary(nodeSummary)))
            val seen = mutableListOf<JSONObject>()
            val catalog = Catalog(obj("subscriptions" to JSONArray(listOf(source))), domain = strictFixtureDomain(seen))
            val response = entry.getJSONObject("response")
            val refusal = catalog.configRefusal(nodeSummary.string("id"))
            if (response.getBoolean("allowed")) assertNull(name, refusal)
            else assertEquals(name, response.string("reason"), refusal)
            assertEquals(name, 1, seen.size)
        }
        assertEquals(6, replayed)
    }

    @Test fun replaysLinkableNodesThroughCatalogLinkableIdsAndLinkable() {
        var replayed = 0
        for (entry in cases) {
            val payload = entry.getJSONObject("payload")
            if (payload.string("action") != "linkableNodes") continue
            replayed++
            val name = entry.string("name")
            val nodes = payload.objects("nodes").map(::nodeFromSummary)
            val seen = mutableListOf<JSONObject>()
            val catalog = Catalog(obj("subscriptions" to JSONArray()), domain = strictFixtureDomain(seen))
            val expected = entry.getJSONObject("response").strings("linkableIds").toSet()
            assertEquals(name, expected, catalog.linkableIds(nodes))
            assertEquals(name, 1, seen.size)
            // Single-node linkable() agrees on every node in the batch.
            val singleCatalog = Catalog(obj("subscriptions" to JSONArray()), domain = ::sharingEligibilityTestDomain)
            for (node in nodes) {
                assertEquals("$name (${node.string("id")})", node.string("id") in expected, singleCatalog.linkable(node))
            }
        }
        assertEquals(3, replayed)
    }

    @Test fun replaysShareLinksThroughCatalog() {
        var replayed = 0
        for (entry in cases) {
            val payload = entry.getJSONObject("payload")
            if (payload.string("action") != "shareLinks" || !payload.optBoolean("checkLinkable")) continue
            val nodeSummaries = payload.objects("nodes")
            // Empty selection returns invalid_input before consulting domain; bare xrayOutbound is Apple-only.
            if (nodeSummaries.isEmpty() || nodeSummaries.any { it.string("format") == "xrayOutbound" }) continue
            replayed++
            val name = entry.string("name")
            val sourceSummary = payload.getJSONObject("source")
            val nodes = nodeSummaries.map(::nodeFromSummary)
            val source = sourceFromSummary(sourceSummary, nodes)
            val seen = mutableListOf<JSONObject>()
            val catalog = Catalog(obj("subscriptions" to JSONArray(listOf(source))), domain = strictFixtureDomain(seen))
            val ids = nodeSummaries.map { it.string("id") }
            val response = entry.getJSONObject("response")
            if (response.getBoolean("allowed")) {
                val result = catalog.shareLinks(
                    ids,
                    convert = { outbound -> "${outbound.string("protocol")}://127.0.0.1:1080#${outbound.string("tag")}" },
                    qr = { obj("text" to it, "png" to "ok") },
                )
                assertEquals(name, ids.size, result.string("text").split("\n").size)
            } else {
                val expectedCode = response.string("reason").let { if (it == "invalid_profile") "invalid_input" else it }
                val failure = runCatching {
                    catalog.shareLinks(
                        ids,
                        convert = { throw AssertionError("convert should not run when refused") },
                        qr = { throw AssertionError("qr should not run when refused") },
                    )
                }.exceptionOrNull() as? AppFailure
                assertEquals(name, expectedCode, failure?.code)
            }
            assertEquals(name, 1, seen.size)
        }
        assertEquals(7, replayed)

        // Empty selection still fails with invalid_input without calling domain.
        val emptyFailure = runCatching { Catalog(obj("subscriptions" to JSONArray())).shareLinks(emptyList()) }.exceptionOrNull() as? AppFailure
        assertEquals("invalid_input", emptyFailure?.code)
    }

    @Test fun replaysBackupThroughCatalogBackup() {
        var replayed = 0
        for (entry in cases) {
            val payload = entry.getJSONObject("payload")
            if (payload.string("action") != "backup") continue
            replayed++
            val name = entry.string("name")
            val sources = payload.objects("sources").map { sourceFromSummary(it) }
            val routeProviders = payload.getJSONArray("routeProviderIds")
            val routes = (0 until routeProviders.length()).map { i ->
                obj("id" to "route-$i", "profile" to obj("Name" to "route-$i"), "original" to obj("Name" to "route-$i"), "enabled" to true, "edited" to false).apply {
                    if (!routeProviders.isNull(i)) put("providerSubscriptionId", routeProviders.getString(i))
                }
            }
            val seen = mutableListOf<JSONObject>()
            val catalog = Catalog(
                obj("subscriptions" to JSONArray(sources), "profiles" to JSONArray(routes), "assignments" to JSONObject()),
                domain = strictFixtureDomain(seen),
            )
            val response = entry.getJSONObject("response")
            if (response.getBoolean("allowed")) {
                val (document, excluded) = catalog.backup()
                assertEquals(name, response.strings("includedIds"), document.objects("subscriptions").map { it.string("id") })
                assertEquals(
                    name,
                    response.objects("excluded").map { it.string("name") to it.string("reason") },
                    excluded.map { it.string("name") to it.string("reason") },
                )
                val excludedIds = response.objects("excluded").map { it.string("id") }.toSet()
                val expectedRoutes = routes.filter { it.string("providerSubscriptionId") !in excludedIds }.map { it.string("id") }
                assertEquals(name, expectedRoutes, document.objects("routes").map { it.string("id") })
            } else {
                val failure = runCatching { catalog.backup() }.exceptionOrNull() as? AppFailure
                assertEquals(name, response.string("reason"), failure?.code)
            }
            assertEquals(name, 1, seen.size)
        }
        assertEquals(7, replayed)
    }

    @Test fun linkableIdsHandlesEmptyListWithoutCallingDomain() {
        var calls = 0
        val catalog = Catalog(obj("subscriptions" to JSONArray()), domain = { _, _ -> calls++; JSONObject() })
        assertTrue(catalog.linkableIds(emptyList()).isEmpty())
        assertEquals(0, calls)
        assertFalse(Catalog.sharingSourceSummary(obj("id" to "s", "name" to "S", "url" to "https://s.example/sub")).getBoolean("isLocal"))
    }

    @Test fun shareServersNoticeShowsProviderDisabledForHiddenLocalImports() {
        val hiddenNode = nodeFromSummary(obj(
            "id" to "h1", "name" to "Hidden local", "format" to "xrayProfile",
            "hideUrl" to true, "outboundCount" to 1, "protocol" to "vless",
        ))
        val hiddenGroup = obj("id" to "local-hidden", "name" to "Local", "nodes" to JSONArray(listOf(hiddenNode)))
        val catalog = Catalog(obj("subscriptions" to JSONArray(listOf(hiddenGroup))), domain = ::sharingEligibilityTestDomain)
        val hiddenLinkable = catalog.linkableIds(hiddenGroup.objects("nodes"))
        assertTrue(hiddenLinkable.isEmpty())
        assertEquals(R.string.the_provider_disabled_sharing_for_this, shareServersNotice(hiddenGroup, hiddenLinkable))

        val chainNode = nodeFromSummary(obj(
            "id" to "c1", "name" to "Chain", "format" to "xrayProfile",
            "hideUrl" to false, "outboundCount" to 2, "protocol" to JSONObject.NULL,
        ))
        val okNode = nodeFromSummary(obj(
            "id" to "ok1", "name" to "OK", "format" to "xrayProfile",
            "hideUrl" to false, "outboundCount" to 1, "protocol" to "vless",
        ))
        val multiGroup = obj("id" to "local-multi", "name" to "Local", "nodes" to JSONArray(listOf(okNode, chainNode)))
        val multiLinkable = catalog.linkableIds(multiGroup.objects("nodes"))
        assertEquals(setOf("ok1"), multiLinkable)
        assertEquals(R.string.profiles_with_several_outbounds_are_shared, shareServersNotice(multiGroup, multiLinkable))

        val okGroup = obj("id" to "local-ok", "name" to "Local", "nodes" to JSONArray(listOf(okNode)))
        assertNull(shareServersNotice(okGroup, catalog.linkableIds(okGroup.objects("nodes"))))
    }
}
