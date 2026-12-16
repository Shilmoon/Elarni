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
                val expectedMap = expected.toValueMap()
                val draft = expectedMap.mapValues { (_, v) -> v?.toString().orEmpty() }
                val actualMap = newServerFields(draft).toValueMap()
                assertTrue("$name emitted unknown keys: ${actualMap.keys - fieldIds}", actualMap.keys.all { it in fieldIds })
                val protocol = draft["protocol"].orEmpty()
                val transport = draft["transport"].orEmpty()
                val security = draft["security"].orEmpty()
                val want = buildMap<String, Any?> {
                    put("protocol", protocol)
                    put("name", draft["name"].orEmpty().trim())
                    put("host", draft["host"].orEmpty().trim())
                    put("port", draft["port"].orEmpty().trim().toIntOrNull() ?: 0)
                    if (protocol in listOf("socks", "http", "https")) {
                        put("username", draft["username"].orEmpty())
                        put("password", draft["password"].orEmpty())
                    }
                    if (protocol in listOf("trojan", "shadowsocks")) put("password", draft["password"].orEmpty())
                    if (protocol == "shadowsocks") put("method", draft["method"].orEmpty())
                    if (protocol in listOf("vless", "vmess")) put("id", draft["id"].orEmpty().trim())
                    if (protocol == "vless" && draft["flow"].orEmpty().isNotEmpty()) put("flow", draft["flow"].orEmpty())
                    if (protocol in listOf("vless", "vmess", "trojan")) {
                        put("transport", transport)
                        put("security", security)
                        if (transport == "ws") {
                            put("path", draft["path"].orEmpty().trim())
                            put("hostHeader", draft["hostHeader"].orEmpty().trim())
                        }
                        if (transport == "grpc") put("serviceName", draft["serviceName"].orEmpty().trim())
                        if (security != "none") {
                            put("sni", draft["sni"].orEmpty().trim())
                            put("fingerprint", draft["fingerprint"].orEmpty().trim())
                        }
                        if (security == "reality") {
                            put("publicKey", draft["publicKey"].orEmpty().trim())
                            put("shortId", draft["shortId"].orEmpty().trim())
                        }
                    }
                }
                assertEquals(name, want, actualMap)
            }
        }

        assertEquals(fieldIds, seenKeys)
    }
}
