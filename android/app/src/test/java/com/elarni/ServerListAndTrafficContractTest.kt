package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class ServerListAndTrafficContractTest {
    private val clock = 1_700_000_000.0

    private fun loadFixture(): JSONObject {
        val file = generateSequence(File(System.getProperty("user.dir") ?: ".").canonicalFile) { it.parentFile }
            .map { File(it, "test/fixtures/server_list_and_traffic.json") }
            .first { it.isFile }
        return JSONObject(file.readText())
    }

    private fun fnv1a32(ids: List<String>): String {
        var hash = 0x811c9dc5L
        for (b in ids.joinToString(",").toByteArray(Charsets.UTF_8)) {
            hash = ((hash xor (b.toLong() and 0xffL)) * 0x01000193L) and 0xffffffffL
        }
        return "%08x".format(hash)
    }

    private fun kotlinSort(order: String) = if (order == "name") "alphabet" else order

    private fun visibleIds(filter: String, result: HomeList): List<String> = when (filter) {
        "favorites" -> result.rows.map { it.second.string("id") }
        "country" -> result.byCountry.flatMap { it.entries }.map { it.second.string("id") }
        else -> result.bySource.flatMap { it.countries }.flatMap { it.entries }.map { it.second.string("id") }
    }

    private fun JSONArray.stringList(): List<String> = List(length()) { getString(it) }

    @Test fun serverListCasesMatchSharedContract() {
        val fixture = loadFixture()
        val countryNames = fixture.getJSONObject("countryNames")
        val catalogs = fixture.getJSONObject("catalogs")
        val cases = fixture.getJSONArray("serverListCases")
        for (c in 0 until cases.length()) {
            val item = cases.getJSONObject(c)
            val caseName = item.getString("name")
            val catalog = catalogs.getJSONObject(item.getString("catalog"))
            val pinned = item.getJSONArray("pinned").stringList().toSet()
            val sources = mutableListOf<JSONObject>()
            val locations = mutableMapOf<String, ServerLocation>()
            val revisions = mutableMapOf<String, String>()
            val subs = catalog.getJSONArray("subscriptions")
            for (s in 0 until subs.length()) {
                val sub = subs.getJSONObject(s)
                val subId = sub.getString("id")
                val nodesArr = JSONArray()
                val rawNodes = sub.getJSONArray("nodes")
                for (n in 0 until rawNodes.length()) {
                    val raw = rawNodes.getJSONObject(n)
                    val id = raw.getString("id")
                    val name = raw.getString("name")
                    val node = obj("id" to id, "name" to name, "favorite" to raw.optBoolean("favorite"))
                    val rev = raw.optString("revision", "").ifEmpty { id }
                    if (raw.has("revision")) node.put("configurationRevision", rev)
                    revisions[id] = rev
                    if (!raw.optBoolean("omitLocation") && !raw.isNull("locationCode")) {
                        val code = raw.getString("locationCode")
                        locations[name] = ServerLocation(code, countryNames.getString(code))
                    }
                    nodesArr.put(node)
                }
                sources.add(obj("id" to subId, "name" to sub.getString("name"), "pinned" to (subId in pinned), "notices" to sub.getJSONArray("notices"), "nodes" to nodesArr))
            }
            val pings = mutableMapOf<String, JSONObject>()
            val rawProbes = catalog.getJSONObject("probes")
            for (nodeId in rawProbes.keys()) {
                val p = rawProbes.getJSONObject(nodeId)
                val ping = obj(
                    "status" to p.getString("status"),
                    "timestamp" to (clock - p.getDouble("ageSec")),
                    "configurationRevision" to p.optString("revision", revisions.getValue(nodeId)),
                )
                if (!p.isNull("latencyMs")) ping.put("latencyMs", p.getLong("latencyMs"))
                pings[nodeId] = ping
            }
            val filter = item.getString("filter")
            val result = buildHomeServerList(
                catalogSources = sources,
                locationByName = locations,
                pings = pings,
                clock = clock,
                filter = filter,
                sort = kotlinSort(item.getString("order")),
                favoritesFirst = item.getBoolean("favoritesFirst"),
            )
            val expected = item.getJSONObject("expected")
            val expectedSources = expected.optJSONObject("sourceIdsByHost")?.optJSONArray("kotlin") ?: expected.optJSONArray("sourceIds")
            if (expectedSources != null) {
                assertEquals(caseName, expectedSources.stringList(), result.bySource.map { it.source.string("id") })
            }
            expected.optJSONObject("sourceGroupKeys")?.let { map ->
                for (subId in map.keys()) {
                    val group = result.bySource.first { it.source.string("id") == subId }
                    assertEquals("$caseName/$subId", map.getJSONArray(subId).stringList(), group.countries.map { it.key })
                }
            }
            expected.optJSONArray("countryGroupKeys")?.let { keys ->
                assertEquals(caseName, keys.stringList(), result.byCountry.map { it.key })
            }
            val expectedVisible = expected.optJSONObject("visibleIdsByHost")?.optJSONArray("kotlin") ?: expected.getJSONArray("visibleIds")
            assertEquals(caseName, expectedVisible.stringList(), visibleIds(filter, result))
        }
    }

    @Test fun largeCatalogStabilityMatchesSharedContract() {
        val fixture = loadFixture()
        val countryNames = fixture.getJSONObject("countryNames")
        val spec = fixture.getJSONObject("largeCatalog")
        val subCount = spec.getInt("subscriptionCount")
        val perSub = spec.getInt("serversPerSubscription")
        val pinned = spec.getJSONArray("pinned").stringList().toSet()
        val countryCycle = spec.getJSONArray("countryCycle")
        val favEvery = spec.getInt("favoriteEvery")
        val latencyBuckets = spec.getJSONArray("latencyBucketsMs")
        val staleEvery = spec.getInt("staleEvery")
        val nameBuckets = spec.getJSONArray("nameBuckets").stringList()

        val sources = mutableListOf<JSONObject>()
        val locations = mutableMapOf<String, ServerLocation>()
        val pings = mutableMapOf<String, JSONObject>()
        for (s in 0 until subCount) {
            val sid = "sub-$s"
            val nodesArr = JSONArray()
            for (i in 0 until perSub) {
                val g = s * perSub + i
                val nid = String.format(java.util.Locale.ROOT, "s%d_n%02d", s, i)
                val code = if (countryCycle.isNull(g % countryCycle.length())) null else countryCycle.getString(g % countryCycle.length())
                val name = "${nameBuckets[g % nameBuckets.size]} ${code ?: "Other"}"
                nodesArr.put(obj("id" to nid, "name" to name, "favorite" to (g % favEvery == 0)))
                if (code != null) locations[name] = ServerLocation(code, countryNames.getString(code))
                val bIdx = g % latencyBuckets.length()
                if (!latencyBuckets.isNull(bIdx)) {
                    val ms = latencyBuckets.getLong(bIdx)
                    val ping = obj(
                        "status" to if (ms < 0) "failed" else "success",
                        "timestamp" to (clock - if (ms >= 0 && g % staleEvery == 0) 360.0 else 15.0),
                        "configurationRevision" to nid,
                    )
                    if (ms >= 0) ping.put("latencyMs", ms)
                    pings[nid] = ping
                }
            }
            sources.add(obj("id" to sid, "name" to "Sub $s", "pinned" to (sid in pinned), "notices" to JSONArray(), "nodes" to nodesArr))
        }

        val expectedSourceIds = spec.getJSONArray("expectedSourceIds").stringList()
        val expectedCountryKeys = spec.getJSONArray("expectedCountryKeys").stringList()
        val combos = spec.getJSONArray("combos")
        for (c in 0 until combos.length()) {
            val combo = combos.getJSONObject(c)
            val filter = combo.getString("filter")
            val order = combo.getString("order")
            val favFirst = combo.getBoolean("favoritesFirst")
            val label = "$filter/$order/fav=$favFirst"
            val result = buildHomeServerList(sources, locations, pings, clock, filter = filter, sort = kotlinSort(order), favoritesFirst = favFirst)
            val ids = visibleIds(filter, result)
            assertEquals(label, combo.getInt("count"), ids.size)
            assertEquals(label, ids.size, ids.toSet().size)
            val expectedHash = combo.optJSONObject("fnv1a32ByHost")?.optString("kotlin") ?: combo.getString("fnv1a32")
            assertEquals(label, expectedHash, fnv1a32(ids))
            assertEquals(label, combo.getJSONArray("firstIds").stringList(), ids.take(5))
            assertEquals(label, combo.getJSONArray("lastIds").stringList(), ids.takeLast(5))
            when (filter) {
                "all" -> {
                    assertEquals(label, expectedSourceIds, result.bySource.map { it.source.string("id") })
                    for (source in result.bySource) {
                        val sid = source.source.string("id")
                        assertEquals("$label/$sid", expectedCountryKeys.map { "$sid$it" }, source.countries.map { it.key })
                    }
                }
                "country" -> assertEquals(label, expectedCountryKeys, result.byCountry.map { it.key })
                else -> {
                    assertTrue(label, result.bySource.isEmpty())
                    assertTrue(label, result.byCountry.isEmpty())
                }
            }
        }
    }

    @Test fun trafficRateCasesMatchSharedContract() {
        val fixture = loadFixture()
        val cases = fixture.getJSONArray("trafficRateCases")
        for (c in 0 until cases.length()) {
            val item = cases.getJSONObject(c)
            val hosts = item.optJSONArray("hosts")?.stringList()
            if (hosts != null && "kotlin" !in hosts) continue
            val caseName = item.getString("name")
            val sampler = TrafficSampler()
            var priorAccepted: LongArray? = null
            val steps = item.getJSONArray("steps")
            for (i in 0 until steps.length()) {
                val step = steps.getJSONObject(i)
                if (step.optBoolean("reset")) {
                    val stale = sampler.begin()
                    sampler.reset()
                    assertEquals("$caseName/$i stale token", false to null, sampler.commit(stale, longArrayOf(step.getLong("atMs"), 999_999L, 999_999L)))
                    priorAccepted = null
                }
                val sample = longArrayOf(step.getLong("atMs"), step.getLong("down"), step.getLong("up"))
                val token = sampler.begin()
                val (accepted, rate) = sampler.commit(token, sample)
                val expectedAccepted = step.getBoolean("kotlinAccepted")
                val expected = step.optJSONObject("kotlin")?.let { TrafficRate(it.getLong("down"), it.getLong("up")) }
                assertEquals("$caseName/$i accepted", expectedAccepted, accepted)
                assertEquals("$caseName/$i sampler", expected, rate)
                if (priorAccepted != null) {
                    assertEquals("$caseName/$i between", expected, TrafficRate.between(priorAccepted, sample))
                }
                if (accepted) priorAccepted = sample
            }
        }
    }
}
