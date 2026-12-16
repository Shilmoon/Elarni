package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ComposeServerContractTest {
    private fun loadFixture(): JSONObject {
        val file = generateSequence(File(System.getProperty("user.dir") ?: ".").absoluteFile) { it.parentFile }
            .map { File(it, "Vendor/libXray/share/testdata/compose_server_cases.json") }
            .first { it.isFile }
        return JSONObject(file.readText())
    }

    private fun JSONArray.toStringList(): List<String> = List(length()) { getString(it) }

    private fun JSONObject.toValueMap(): Map<String, Any?> = buildMap {
        val iter = keys()
        while (iter.hasNext()) {
            val key = iter.next()
            put(key, this@toValueMap.get(key))
        }
    }

    @Test fun formSchemaMatchesSharedContract() {
        val fixture = loadFixture()
        assertEquals(1, fixture.getInt("schemaVersion"))
        val protocols = fixture.getJSONArray("protocols").toStringList()
        assertEquals(protocols, newServerProtocols)
        assertEquals(fixture.getJSONArray("transports").toStringList(), newServerTransports)
        assertEquals(fixture.getJSONArray("shadowsocksMethods").toStringList(), newServerCiphers)

        val securities = fixture.getJSONObject("securities")
        assertEquals(protocols.toSet(), securities.toValueMap().keys)
        for (protocol in protocols) {
            assertEquals(protocol, securities.getJSONArray(protocol).toStringList(), newServerSecurities(protocol))
        }
        assertEquals(emptyList<String>(), newServerSecurities("unknown"))

        val flows = fixture.getJSONObject("flows")
        for (protocol in protocols) {
            val want = if (flows.has(protocol)) flows.getJSONArray(protocol).toStringList() else emptyList()
            assertEquals(protocol, want, newServerFlows(protocol))
        }
    }

    @Test fun newServerFieldsMatchesFixturePayloadsAndCoversAllFieldIds() {
        val fixture = loadFixture()
        val fieldIds = fixture.getJSONArray("fieldIds").toStringList().toSet()
        val cases = fixture.getJSONArray("cases")
        val seenKeys = mutableSetOf<String>()

        for (i in 0 until cases.length()) {
            val tc = cases.getJSONObject(i)
            val name = tc.getString("name")
            if (!tc.has("fields") || tc.isNull("fields")) continue
            val expected = tc.getJSONObject("fields")
            if (tc.has("draft") && !tc.isNull("draft")) {
                val draftObj = tc.getJSONObject("draft")
                val draft = buildMap {
                    val iter = draftObj.keys()
                    while (iter.hasNext()) {
                        val key = iter.next()
                        put(key, draftObj.getString(key))
                    }
                }
                val actual = newServerFields(draft)
                val actualMap = actual.toValueMap()
                assertTrue("$name produced only null values", actualMap.values.any { it != null })
                assertTrue("$name emitted unknown keys: ${actualMap.keys - fieldIds}", actualMap.keys.all { it in fieldIds })
                assertEquals(name, expected.toValueMap(), actualMap)
                seenKeys.addAll(actualMap.keys)
            } else {
                val draft = expected.toValueMap().mapValues { (_, v) -> v?.toString().orEmpty() }
                val actualKeys = newServerFields(draft).toValueMap().keys
                assertTrue("$name emitted unknown keys: ${actualKeys - fieldIds}", actualKeys.all { it in fieldIds })
            }
        }

        assertEquals(fieldIds, seenKeys)
    }
}
