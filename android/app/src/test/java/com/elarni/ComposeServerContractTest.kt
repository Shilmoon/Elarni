package com.elarni

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ComposeServerContractTest {
    private fun loadFixture() = JSONObject(repoFile("Vendor/libXray/share/testdata/compose_server_cases.json").readText())

    private fun JSONObject.toValueMap(): Map<String, Any?> = keys().asSequence().associateWith { get(it) }

    @Test fun formSchemaMatchesSharedContract() {
        val fixture = loadFixture()
        assertEquals(1, fixture.getInt("schemaVersion"))
        val protocols = fixture.getJSONArray("protocols").strings()
        assertEquals(protocols, newServerProtocols)
        assertEquals(fixture.getJSONArray("transports").strings(), newServerTransports)
        assertEquals(fixture.getJSONArray("shadowsocksMethods").strings(), newServerCiphers)

        val securities = fixture.getJSONObject("securities")
        assertEquals(protocols.toSet(), securities.toValueMap().keys)
        for (protocol in protocols) {
            assertEquals(protocol, securities.getJSONArray(protocol).strings(), newServerSecurities(protocol))
        }
        assertEquals(emptyList<String>(), newServerSecurities("unknown"))

        val flows = fixture.getJSONObject("flows")
        for (protocol in protocols) {
            val want = if (flows.has(protocol)) flows.getJSONArray(protocol).strings() else emptyList()
            assertEquals(protocol, want, newServerFlows(protocol))
        }
    }

    @Test fun newServerFieldsMatchesFixturePayloadsAndCoversAllFieldIds() {
        val fixture = loadFixture()
        val fieldIds = fixture.getJSONArray("fieldIds").strings().toSet()
        val cases = fixture.getJSONArray("cases")
        val seenKeys = mutableSetOf<String>()

        for (i in 0 until cases.length()) {
            val tc = cases.getJSONObject(i)
            val name = tc.getString("name")
            if (!tc.has("fields") || tc.isNull("fields")) continue
            val expected = tc.getJSONObject("fields")
            if (tc.has("draft") && !tc.isNull("draft")) {
                val actual = newServerFields(tc.strictStringMap("draft"))
                val actualMap = actual.toValueMap()
                assertTrue("$name produced only null values", actualMap.values.any { it != null })
                assertTrue("$name emitted unknown keys: ${actualMap.keys - fieldIds}", actualMap.keys.all { it in fieldIds })
                assertEquals(name, expected.toValueMap(), actualMap)
                seenKeys.addAll(actualMap.keys)
            }
        }

        assertEquals(fieldIds, seenKeys)
    }
}
