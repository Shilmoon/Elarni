package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.security.MessageDigest

class GeodataRequirementsContractTest {
    private val links = obj("Geoipurl" to "https://fixture.invalid/geoip.dat", "Geositeurl" to "https://fixture.invalid/geosite.dat")
    private fun isExt(s: String) = listOf("ext:", "ext-ip:", "ext-site:", "ext-domain:").any { s.lowercase().trimStart('!').startsWith(it) }
    private fun isNeg(s: String) = s.startsWith("!") || listOf("geoip:!", "geosite:!").any { s.lowercase().startsWith(it) }
    private fun strs(a: JSONArray) = (0 until a.length()).map(a::getString)
    private fun sha256(sel: List<String>, opt: List<String>): String {
        val esc = { l: List<String> -> l.joinToString(",", "[", "]") { JSONObject.quote(it).replace("\\/", "/") } }
        return MessageDigest.getInstance("SHA-256").digest("""{"optional":${esc(opt)},"selectors":${esc(sel)}}""".toByteArray()).joinToString("") { "%02x".format(it) }
    }
    private fun scenario(p: JSONObject): Triple<List<JSONObject>, List<JSONObject>, JSONObject> {
        fun nodes(id: String, a: JSONArray?) = JSONArray().apply { if (a != null) for (i in 0 until a.length()) put(obj("id" to "$id-$i", "format" to "xrayProfile", "config" to a.get(i))) }
        val inc = p.optBoolean("includeRelated", true)
        val src = mutableListOf(obj("id" to "src-own", "nodes" to nodes("own", p.optJSONArray("servers"))))
        val rts = mutableListOf(obj("id" to "own", "enabled" to true, "profile" to links, "routeModel" to (p.optJSONObject("routeModel") ?: JSONObject())))
        val asg = obj("src-own" to "own")
        p.optJSONArray("relatedProfiles")?.let { rels -> (0 until rels.length()).forEach { i ->
            val r = rels.getJSONObject(i)
            src += obj("id" to "src-rel-$i", "nodes" to nodes("rel-$i", r.optJSONArray("servers")))
            rts += obj("id" to "rel-$i", "enabled" to inc, "profile" to links, "routeModel" to (r.optJSONObject("routeModel") ?: JSONObject()))
            asg.put("src-rel-$i", "rel-$i")
        } }
        return Triple(src, rts, asg)
    }

    @Test fun fixtureMatchesAutomationParityAndStaleness() {
        val file = generateSequence(File(System.getProperty("user.dir")!!).absoluteFile) { it.parentFile }
            .map { File(it, "native/elarni-domain/tests/fixtures/geodata_requirements.json") }.first { it.isFile }
        val cases = JSONObject(file.readText()).getJSONArray("cases")
        assertTrue(cases.length() >= 15)
        val payloads = mutableMapOf<String, JSONObject>(); val digests = mutableMapOf<String, String>()
        for (i in 0 until cases.length()) {
            val tc = cases.getJSONObject(i); val name = tc.getString("name"); val p = tc.getJSONObject("payload"); val w = tc.getJSONObject("response")
            payloads[name] = p; digests[name] = w.getString("digest")
            val wSel = strs(w.getJSONArray("selectors")); val wOpt = strs(w.getJSONArray("optional"))
            assertEquals("$name: digest", sha256(wSel, wOpt), w.getString("digest"))
            val (src, rts, asg) = scenario(p)
            val ownNodes = src[0].getJSONArray("nodes").let { a -> (0 until a.length()).map(a::getJSONObject) }
            val (ownNeeded, ownSkipped) = Automation.geodataNames(rts[0], ownNodes)
            val (rawSel, rawOpt) = Automation.assetSelectors(src, rts, asg, "own")
            assertEquals("$name: lists", strs(w.getJSONArray("lists")), (ownNeeded + ownSkipped).mapNotNull(Automation::geodataList).toSortedSet().toList())
            assertEquals("$name: hasExternal", w.getBoolean("hasExternal"), (ownNeeded + ownSkipped).any(::isExt))
            val incRelExt = p.optBoolean("includeRelatedExternal", true)
            val presExtCase = p.optBoolean("preserveExternalCase", false)
            val normExt = { s: String -> s.trimStart('!').let { if (presExtCase) it else it.lowercase() } }
            val req = sortedSetOf<String>(); val opt = sortedSetOf<String>()
            for (s in rawSel) if (isExt(s)) req.add(normExt(s)) else Automation.geodataList(s)?.let(req::add)
            for (s in rawOpt) if (isExt(s)) { if (s in ownSkipped) req.add(normExt(s)) else if (incRelExt) opt.add(normExt(s)) }
                else Automation.geodataList(s)?.let { (if (s in ownSkipped && isNeg(s)) req else opt).add(it) }
            opt.removeAll(req)
            assertEquals("$name: selectors", wSel, req.toList()); assertEquals("$name: optional", wOpt, opt.toList())
            if (name == "mixed-case external selectors normalize to lowercase for Go reducer") assertTrue("EXT:Custom.dat:Foo" in rawSel)
        }
        val (s0, r0, a0) = scenario(payloads.getValue("refresh invalidation: baseline"))
        val saved = Automation.assetLists(Automation.assetSelectors(s0, r0, a0, "own"))
        for ((k, wantStale) in listOf("refresh invalidation: baseline" to false, "refresh invalidation: related profile adds list" to true, "refresh invalidation: unrelated edit preserves digest" to false)) {
            val (s, r, a) = scenario(payloads.getValue(k)); r[0].put("assetLists", saved)
            assertEquals(k, wantStale, Automation.assetsStale(s, r, a, "own"))
        }
        assertEquals(digests["refresh invalidation: baseline"], digests["refresh invalidation: unrelated edit preserves digest"])
        assertNotEquals(digests["refresh invalidation: baseline"], digests["refresh invalidation: related profile adds list"])
        assertEquals(digests["related profiles included by default"], digests["related profiles include external selectors for Dart/Android"])
        assertNotEquals(digests["related profiles include external selectors for Dart/Android"], digests["related profiles exclude external selectors for macOS"])
        assertNotEquals(digests["mixed-case external selector with list preserves case for Dart/Android"], digests["mixed-case external selector with list lowercases for Apple"])
    }
}
