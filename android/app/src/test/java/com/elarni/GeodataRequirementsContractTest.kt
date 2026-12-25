package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class GeodataRequirementsContractTest {
    private val links = obj("Geoipurl" to "https://fixture.invalid/geoip.dat", "Geositeurl" to "https://fixture.invalid/geosite.dat")
    private val otherLinks = obj("Geoipurl" to "https://other.invalid/geoip.dat", "Geositeurl" to "https://other.invalid/geosite.dat")
    private fun strs(a: JSONArray) = (0 until a.length()).map(a::getString)
    private fun scenario(p: JSONObject, enabled: Boolean = true): Triple<List<JSONObject>, List<JSONObject>, JSONObject> {
        fun nodes(id: String, a: JSONArray?) = JSONArray().apply {
            if (a != null) for (i in 0 until a.length()) put(obj("id" to "$id-$i", "format" to "xrayProfile", "config" to a.get(i)))
            // Non-xrayProfile nodes must never be sent to geodataRequirements.
            put(obj("id" to "$id-tg", "format" to "telegram", "config" to obj("url" to "https://t.me/proxy?server=geoip:ignored")))
        }
        val ownServers = if (enabled) p.optJSONArray("servers") else JSONArray(listOf("geoip:disabled-ignored"))
        val src = mutableListOf(obj("id" to "src-own", "nodes" to nodes("own", ownServers)))
        val rts = mutableListOf(
            obj("id" to "own", "enabled" to enabled, "profile" to links, "routeModel" to (p.optJSONObject("routeModel") ?: JSONObject())),
            // Unrelated and disabled profiles must be filtered out of relatedProfiles.
            obj("id" to "other-links", "enabled" to true, "profile" to otherLinks,
                "routeModel" to obj("rules" to JSONArray(listOf(obj("action" to "proxy", "ips" to JSONArray(listOf("geoip:other-links"))))))),
            obj("id" to "disabled-rel", "enabled" to false, "profile" to links,
                "routeModel" to obj("rules" to JSONArray(listOf(obj("action" to "proxy", "ips" to JSONArray(listOf("geoip:disabled-rel"))))))),
        )
        val asg = obj("src-own" to "own")
        p.optJSONArray("relatedProfiles")?.let { rels -> (0 until rels.length()).forEach { i ->
            val r = rels.getJSONObject(i)
            src += obj("id" to "src-rel-$i", "nodes" to nodes("rel-$i", r.optJSONArray("servers")))
            rts += obj("id" to "rel-$i", "enabled" to true, "profile" to links, "routeModel" to (r.optJSONObject("routeModel") ?: JSONObject()))
            asg.put("src-rel-$i", "rel-$i")
        } }
        return Triple(src, rts, asg)
    }

    @Test fun fixtureDrivesPayloadBuilderDecoderAndStaleness() {
        val cases = fixture("geodata_requirements.json").getJSONArray("cases")
        assertTrue(cases.length() >= 15)
        val payloads = mutableMapOf<String, JSONObject>()
        val responses = mutableMapOf<String, JSONObject>()
        for (i in 0 until cases.length()) {
            val tc = cases.getJSONObject(i); val name = tc.getString("name"); val p = tc.getJSONObject("payload"); val w = tc.getJSONObject("response")
            payloads[name] = p; responses[name] = w
            val wSel = strs(w.getJSONArray("selectors")); val wOpt = strs(w.getJSONArray("optional")); val wLists = strs(w.getJSONArray("lists"))
            val disabledCase = name.startsWith("disabled profile")
            val inc = p.optBoolean("includeRelated", true)
            val (src, rts, asg) = scenario(p, enabled = !disabledCase)
            val wantRelated = JSONArray().apply {
                if (!disabledCase && inc) p.optJSONArray("relatedProfiles")?.let { rels ->
                    for (j in 0 until rels.length()) {
                        val r = rels.getJSONObject(j)
                        put(obj("routeModel" to (r.optJSONObject("routeModel") ?: JSONObject()), "servers" to (r.optJSONArray("servers") ?: JSONArray())))
                    }
                }
            }
            var captured: JSONObject? = null
            val domain: (JSONObject) -> JSONObject = { req -> captured = req; w }
            val got = if (disabledCase || inc) Automation.assetSelectors(src, rts, asg, "own", domain = domain)
                else Automation.geodataRequirements(src, rts, asg, "own", includeRelated = false, domain = domain)
            val expectedPayload = obj("routeModel" to (p.optJSONObject("routeModel") ?: JSONObject()),
                "servers" to if (disabledCase) JSONArray() else (p.optJSONArray("servers") ?: JSONArray()),
                "relatedProfiles" to wantRelated, "includeRelated" to (!disabledCase && inc),
                "includeRelatedExternal" to true, "preserveExternalCase" to true)
            assertEquals("$name: payload", Catalog.canonical(expectedPayload), Catalog.canonical(captured!!))
            assertEquals("$name: selectors", wSel, got.selectors); assertEquals("$name: optional", wOpt, got.optional)
            assertEquals("$name: lists", wLists, got.lists); assertEquals("$name: hasExternal", w.getBoolean("hasExternal"), got.hasExternal)
            assertEquals("$name: digest", w.getString("digest"), got.digest)
        }

        // Digest-based staleness detection (including legacy empty and legacy pre-cutover hashes).
        val baseResp = responses.getValue("refresh invalidation: baseline")
        val addResp = responses.getValue("refresh invalidation: related profile adds list")
        val sameResp = responses.getValue("refresh invalidation: unrelated edit preserves digest")
        val ownOnlyResp = obj("schemaVersion" to 1, "selectors" to JSONArray(listOf("geoip:us")), "optional" to JSONArray(),
            "lists" to JSONArray(listOf("geoip:us")), "hasExternal" to false, "digest" to "own-only")
        fun staleDomain(resp: JSONObject): (JSONObject) -> JSONObject = { req -> if (req.optBoolean("includeRelated")) resp else ownOnlyResp }
        val (s0, r0, a0) = scenario(payloads.getValue("refresh invalidation: baseline"))
        val saved = Automation.assetSelectors(s0, r0, a0, "own", domain = staleDomain(baseResp)).digest
        assertEquals(baseResp.getString("digest"), saved)
        // Legacy pre-assetLists profile (empty assetLists) compares own-only digest vs with-related digest.
        assertTrue("empty assetLists with related profile is stale", Automation.assetsStale(s0, r0, a0, "own", domain = staleDomain(baseResp)))
        assertFalse("empty assetLists without related profile changes is fresh", Automation.assetsStale(s0, r0, a0, "own", domain = staleDomain(ownOnlyResp)))
        // Legacy pre-cutover assetLists hash triggers one local re-reduction to store Rust's digest.
        r0[0].put("assetLists", "legacy-hash")
        assertTrue("legacy assetLists hash triggers refresh", Automation.assetsStale(s0, r0, a0, "own", domain = staleDomain(baseResp)))
        for ((k, resp, wantStale) in listOf(
            Triple("refresh invalidation: baseline", baseResp, false),
            Triple("refresh invalidation: related profile adds list", addResp, true),
            Triple("refresh invalidation: unrelated edit preserves digest", sameResp, false),
        )) {
            val (s, r, a) = scenario(payloads.getValue(k)); r[0].put("assetLists", saved)
            assertEquals(k, wantStale, Automation.assetsStale(s, r, a, "own", domain = staleDomain(resp)))
        }
    }

    @Test fun decoderRejectsUnsupportedSchemaAndMalformedReplies() {
        fun valid() = obj("schemaVersion" to 1, "selectors" to JSONArray(listOf("geoip:us")), "optional" to JSONArray(),
            "lists" to JSONArray(listOf("geoip:us")), "hasExternal" to false, "digest" to "abc123")
        val broken = listOf(valid().put("schemaVersion", 2), valid().apply { remove("schemaVersion") },
            valid().put("selectors", JSONArray(listOf(1))), valid().put("optional", "geoip:us"),
            valid().put("lists", JSONObject.NULL), valid().put("hasExternal", "false"), valid().put("digest", ""))
        for (reply in broken) {
            assertEquals("invalid_input", assertThrows("$reply", AppFailure::class.java) { Automation.decodeGeodataRequirements(reply) }.code)
        }
    }
}
