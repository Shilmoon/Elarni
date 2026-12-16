package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.io.File

internal fun loadRoutingPresetsFixture(): JSONObject {
    val file = generateSequence(File(System.getProperty("user.dir") ?: ".").absoluteFile) { it.parentFile }
        .map { File(it, "native/elarni-domain/tests/fixtures/routing_presets.json") }
        .first { it.isFile }
    return JSONObject(file.readText())
}

class RoutingPresetTest {
    private fun JSONArray.toStringList(): List<String> = List(length()) { getString(it) }

    private fun JSONObject.toMap(): Map<String, Any?> = keys().asSequence().associateWith { get(it) }

    @Before fun installFixture() {
        RoutingPresets.setLoaderForTest(::loadRoutingPresetsFixture)
    }

    @After fun resetPresets() {
        RoutingPresets.resetForTest()
    }

    @Test fun russianSitesMatchTheDomainPreset() {
        val fixture = loadRoutingPresetsFixture()
        assertEquals(1, fixture.getInt("schemaVersion"))
        val expected = fixture.getJSONObject("presets").getJSONArray("russianSites").toStringList()
        assertEquals(38, expected.size)
        val loaded = RoutingPresets.load()
        assertEquals(expected, loaded.russianSites)
        assertEquals(expected, withSites("", loaded.russianSites).lines())
    }

    @Test fun defaultsMatchTheDomainFixtureAndDefensivelyCopy() {
        val defaults = loadRoutingPresetsFixture().getJSONObject("defaults")
        val loaded = RoutingPresets.load()
        assertEquals(defaults.getJSONObject("profile").toMap(), loaded.profileDefaults.toMap())
        assertEquals(defaults.getJSONArray("customDnsFields").toStringList(), loaded.customDnsFields)
        assertEquals(defaults.getJSONObject("customDns").toMap(), loaded.customDnsDefaults.toMap())

        // Mutating returned defaults must not corrupt the cached singleton.
        loaded.profileDefaults.put("Name", "Mutated")
        loaded.customDnsDefaults.put("RemoteDNSIP", "9.9.9.9")
        assertEquals("My routing", loaded.profileDefaults.getString("Name"))
        assertEquals("1.1.1.1", loaded.customDnsDefaults.getString("RemoteDNSIP"))
    }

    @Test fun theUsersLinesStayFirstAndEachSiteIsAddedOnce() {
        val sites = RoutingPresets.current().russianSites
        val input = " domain:example.test \n\n domain:vk.com\r\nfull:a.example"
        val expected = listOf("domain:example.test", "domain:vk.com", "full:a.example") + sites.filter { it != "domain:vk.com" }
        val once = withSites(input, sites)
        assertEquals(expected, once.lines())
        assertEquals("Applying it again adds nothing", once, withSites(once, sites))
        val applied = RoutingDraft.open(null, domain = DnsReplayFixture.routingDomain).text(PathAction.Direct, input, "").addRussianSites()
        assertEquals(expected, applied.list("DirectSites"))
        assertEquals(expected, applied.addRussianSites().list("DirectSites"))
    }

    @Test fun decodeRejectsUnsupportedSchemaAndMalformedResponses() {
        fun valid() = loadRoutingPresetsFixture()
        val cases = listOf(
            valid().put("schemaVersion", 2),
            valid().put("schemaVersion", "1"),
            valid().put("schemaVersion", true),
            valid().apply { remove("schemaVersion") },
            valid().apply { remove("presets") },
            valid().apply { getJSONObject("presets").put("russianSites", JSONArray()) },
            valid().apply { getJSONObject("presets").put("russianSites", JSONArray(listOf("domain:ru", ""))) },
            valid().apply { getJSONObject("presets").put("russianSites", JSONArray(listOf(42))) },
            valid().apply { remove("defaults") },
            valid().apply { getJSONObject("defaults").remove("profile") },
            valid().apply { getJSONObject("defaults").remove("customDns") },
            valid().apply { getJSONObject("defaults").put("customDnsFields", JSONArray()) },
            valid().apply { getJSONObject("defaults").put("customDnsFields", JSONArray(listOf("FakeDNS", ""))) },
            valid().apply { getJSONObject("defaults").put("profile", "not-an-object") },
            valid().apply { getJSONObject("defaults").put("customDns", 123) },
        )
        for (bad in cases) {
            val failure = assertThrows("Expected rejection for $bad", AppFailure::class.java) { RoutingPresets.decode(bad) }
            assertEquals("invalid_input", failure.code)
        }
    }

    @Test fun loadCachesSuccessesAndNeverCachesFailures() {
        var calls = 0
        var fail = true
        RoutingPresets.setLoaderForTest {
            calls++
            if (fail) throw AppFailure("invalid_input")
            loadRoutingPresetsFixture()
        }
        assertNull(RoutingPresets.peek())
        assertThrows(AppFailure::class.java) { RoutingPresets.load() }
        assertNull(RoutingPresets.peek())
        assertEquals(1, calls)

        fail = false
        val first = RoutingPresets.load()
        assertSame(first, RoutingPresets.peek())
        assertSame(first, RoutingPresets.load())
        assertEquals(2, calls)
    }
}
