package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.util.Locale

class ServerLocationTest {
    private val stubResults = mapOf(
        "🇳🇱 Amsterdam 01" to obj("code" to "NL", "russianEntry" to false, "displayName" to "Amsterdam 01"),
        "🇪🇺" to obj("code" to "EU", "russianEntry" to false, "displayName" to null),
        "🇷🇺 → 🇩🇪" to obj("code" to null, "russianEntry" to true, "displayName" to "🇷🇺 → 🇩🇪"),
        "Private server" to obj("code" to null, "russianEntry" to false, "displayName" to "Private server"),
    )

    private fun fakeDomain(calls: MutableList<Pair<String, JSONObject>>): (String, JSONObject) -> JSONObject =
        { op, payload ->
            calls.add(op to payload)
            assertEquals("serverLocation", op)
            val reply = obj("schemaVersion" to 1)
            if (payload.optBoolean("listCodes")) {
                reply.put("codes", JSONArray(listOf("DE", "EU", "NL", "RU", "US")))
            }
            if (payload.has("name")) {
                val name = payload.getString("name")
                reply.put("location", stubResults[name] ?: obj("code" to null, "russianEntry" to false, "displayName" to name))
            }
            if (payload.has("names")) {
                val list = payload.strings("names").map { name ->
                    stubResults[name] ?: obj("code" to null, "russianEntry" to false, "displayName" to name)
                }
                reply.put("locations", JSONArray(list))
            }
            reply
        }

    @Test fun resolveBatchesUncachedNamesAndCachesHits() {
        val calls = mutableListOf<Pair<String, JSONObject>>()
        val locations = ServerLocations(null, { Locale.forLanguageTag("en") }, fakeDomain(calls))

        val first = locations.resolve(listOf("🇳🇱 Amsterdam 01", "🇪🇺", "🇳🇱 Amsterdam 01", "🇷🇺 → 🇩🇪"))
        assertEquals(1, calls.size)
        assertEquals(listOf("🇳🇱 Amsterdam 01", "🇪🇺", "🇷🇺 → 🇩🇪"), calls.single().second.strings("names"))
        assertEquals(ServerLocation("NL", "Netherlands"), first["🇳🇱 Amsterdam 01"])
        assertEquals(ServerLocation("EU", "European Union"), first["🇪🇺"])
        assertNull(first["🇷🇺 → 🇩🇪"])

        // Cached names require zero additional domain calls for fromName, displayName, or russianEntry.
        assertEquals("Amsterdam 01", locations.displayName("🇳🇱 Amsterdam 01"))
        assertEquals("European Union", locations.displayName("🇪🇺"))
        assertEquals("🇷🇺 → 🇩🇪", locations.displayName("🇷🇺 → 🇩🇪"))
        assertTrue(locations.russianEntry("🇷🇺 → 🇩🇪"))
        assertFalse(locations.russianEntry("🇳🇱 Amsterdam 01"))
        assertEquals(1, calls.size)

        // A second resolve with only already-cached names makes zero calls; an uncached name batches only itself.
        locations.resolve(listOf("🇳🇱 Amsterdam 01", "Private server"))
        assertEquals(2, calls.size)
        assertEquals(listOf("Private server"), calls.last().second.strings("names"))
    }

    @Test fun localizesCountryNamesForCurrentLocaleIncludingEU() {
        val calls = mutableListOf<Pair<String, JSONObject>>()
        var current = Locale.forLanguageTag("en")
        val locations = ServerLocations(null, { current }, fakeDomain(calls))

        assertEquals(ServerLocation("US", "United States"), locations.fromCode("US"))
        assertEquals(ServerLocation("EU", "European Union"), locations.fromCode("EU"))
        assertNull(locations.fromCode("XX"))
        assertNull(locations.fromCode("other"))
        assertEquals("European Union", locations.displayName("🇪🇺"))

        current = Locale.forLanguageTag("ru")
        assertEquals("Нидерланды", locations.fromCode("NL")?.name)
        assertEquals("Европейский союз", locations.fromCode("EU")?.name)
        assertEquals("Европейский союз", locations.displayName("🇪🇺"))
        assertEquals("Нидерланды", locations.fromName("🇳🇱 Amsterdam 01")?.name)
    }

    @Test fun resolvePastCacheCapRetainsEveryEntryWithoutSingleCallThrash() {
        val calls = mutableListOf<Pair<String, JSONObject>>()
        val domain: (String, JSONObject) -> JSONObject = { op, payload ->
            calls.add(op to payload)
            assertEquals("serverLocation", op)
            assertTrue("expected batched names call, got $payload", payload.has("names"))
            val rows = payload.strings("names").map { name ->
                if (name == "Türkiye Istanbul") obj("code" to "TR", "russianEntry" to false, "displayName" to name)
                else obj("code" to null, "russianEntry" to false, "displayName" to name)
            }
            obj("schemaVersion" to 1, "locations" to JSONArray(rows))
        }
        val locations = ServerLocations(null, { Locale.forLanguageTag("en") }, domain)
        val names = List(8193) { if (it == 0) "Türkiye Istanbul" else "Server $it" }

        val resolved = locations.resolve(names)
        assertEquals(listOf(4096, 4096, 1), calls.map { it.second.strings("names").size })
        assertEquals("TR", resolved["Türkiye Istanbul"]?.code)
        assertNull(resolved["Server 8192"])
    }
}
