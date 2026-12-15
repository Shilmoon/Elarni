package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class RoutingPresetTest {
    private fun presetsFixture(): JSONObject {
        val file = generateSequence(File(System.getProperty("user.dir") ?: ".").absoluteFile) { it.parentFile }
            .map { File(it, "native/elarni-domain/tests/fixtures/routing_presets.json") }
            .first { it.isFile }
        return JSONObject(file.readText())
    }

    private fun JSONArray.toStringList(): List<String> = List(length()) { getString(it) }

    private fun JSONObject.toMap(): Map<String, Any?> = keys().asSequence().associateWith { get(it) }

    @Test fun russianSitesMatchTheDomainPreset() {
        val fixture = presetsFixture()
        assertEquals(1, fixture.getInt("schemaVersion"))
        val expected = fixture.getJSONObject("presets").getJSONArray("russianSites").toStringList()
        assertEquals(38, expected.size)
        assertEquals(expected, RUSSIAN_SITES)
        assertEquals(expected, withSites("", RUSSIAN_SITES).lines())
    }

    @Test fun defaultsMatchTheDomainFixture() {
        val defaults = presetsFixture().getJSONObject("defaults")
        assertEquals(defaults.getJSONObject("profile").toMap(), RoutingDraft.DEFAULTS.toMap())
        assertEquals(defaults.getJSONArray("customDnsFields").toStringList(), DnsChoice.CUSTOM_FIELDS)
        assertEquals(defaults.getJSONObject("customDns").toMap(), DnsChoice.CUSTOM_DEFAULTS.toMap())
    }

    @Test fun theUsersLinesStayFirstAndEachSiteIsAddedOnce() {
        val input = " domain:example.test \n\n domain:vk.com\r\nfull:a.example"
        val expected = listOf("domain:example.test", "domain:vk.com", "full:a.example") + RUSSIAN_SITES.filter { it != "domain:vk.com" }
        val once = withSites(input, RUSSIAN_SITES)
        assertEquals(expected, once.lines())
        assertEquals("Applying it again adds nothing", once, withSites(once, RUSSIAN_SITES))
        val applied = RoutingDraft.open(null).text(PathAction.Direct, input, "").addRussianSites()
        assertEquals(expected, applied.list("DirectSites"))
        assertEquals(expected, applied.addRussianSites().list("DirectSites"))
    }
}
