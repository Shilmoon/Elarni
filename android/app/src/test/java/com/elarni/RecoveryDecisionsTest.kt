package com.elarni

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress

class RecoveryDecisionsTest {
    @Test fun allGoldenFixtureCasesReplayThroughAutomation() {
        val root = fixture("recovery_decisions.json")
        assertEquals(1, root.getInt("schemaVersion"))
        val cases = root.objects("cases")
        assertTrue("Expected at least 60 golden cases", cases.size >= 60)
        assertEquals("Duplicate fixture payloads", cases.size, cases.map { requestKey(it.getJSONObject("payload")) }.toSet().size)
        val requests = FixtureRequests("recoveryDecision", cases)
        val opCounts = HashMap<String, Int>()
        var chooseReplayed = 0

        for (case in cases) {
            val name = case.getString("name")
            val payload = case.getJSONObject("payload")
            val expected = case.getJSONObject("response")
            val op = payload.getString("op")
            opCounts[op] = (opCounts[op] ?: 0) + 1

            // 1. Automation.recoveryDecision asks the library (enforcing schemaVersion == 1); every request Automation sends must be a
            //    fixture payload.
            val replayed = Automation.recoveryDecision(payload, requests.domain)
            assertEquals(name, Catalog.canonical(expected), Catalog.canonical(replayed))

            // 2. Verify Automation public methods wire payloads & decode replies cleanly.
            when (op) {
                "tcp443" -> assertEquals(
                    name,
                    expected.getBoolean("tcp443"),
                    Automation.tcp443(payload.getJSONObject("config"), requests.domain),
                )
                "recoveryOrder" -> {
                    val automation = Automation(JSONObject(), requests.domain).apply {
                        whitelist = payload.getBoolean("whitelist")
                    }
                    assertEquals(
                        name,
                        expected.strings("ordered"),
                        automation.recoveryOrder(
                            payload.strings("order"),
                            payload.getString("current"),
                            payload.strings("tcp443").toSet(),
                            payload.strings("russianEntry").toSet(),
                        ),
                    )
                }
                "observe" -> if (payload.strings("foreignFailures").isEmpty()) {
                    val automation = Automation(JSONObject(), requests.domain).apply {
                        whitelist = payload.getBoolean("whitelist")
                    }
                    automation.observe(
                        payload.getString("nodeId"),
                        payload.getBoolean("passed"),
                        payload.getBoolean("russianEntry"),
                    )
                    assertEquals(name, expected.getBoolean("whitelist"), automation.whitelist)
                }
                "choose" -> if (payload.optBoolean("requireHealthyCurrentScore") &&
                    payload.optBoolean("excludeUnhealthyCurrent") &&
                    !payload.isNull("current") &&
                    payload.has("lastSwitch")
                ) {
                    chooseReplayed++
                    val automation = Automation(JSONObject(), requests.domain).apply {
                        lastSwitch = payload.getDouble("lastSwitch")
                    }
                    val scores = HashMap<String, Double>()
                    val rawScores = payload.getJSONObject("scores")
                    rawScores.keys().forEach { k -> scores[k] = rawScores.getDouble(k) }
                    val expectedChosen = if (expected.isNull("chosen")) null else expected.getString("chosen")
                    assertEquals(
                        name,
                        expectedChosen,
                        automation.choose(
                            payload.getString("policy"),
                            payload.strings("order"),
                            payload.getString("current"),
                            scores,
                            payload.getBoolean("healthy"),
                            payload.getDouble("now"),
                        ),
                    )
                }
            }
        }

        for (op in listOf("round", "observe", "recoveryOrder", "recoveryCandidates", "choose", "tcp443", "planEditor", "failoverPlan")) {
            assertTrue("Expected >= 3 cases for $op", (opCounts[op] ?: 0) >= 3)
        }
        assertTrue("Expected at least one Android Automation.choose replay case", chooseReplayed > 0)
    }

    @Test fun hostDecoderRejectsUnsupportedSchemaVersion() {
        for (bad in listOf(
            obj("schemaVersion" to 2, "tcp443" to true),
            obj("schemaVersion" to 0, "tcp443" to true),
            obj("schemaVersion" to 1.5, "tcp443" to true),
            obj("schemaVersion" to "1", "tcp443" to true),
            obj("schemaVersion" to true, "tcp443" to true),
            obj("tcp443" to true),
        )) {
            val error = runCatching { Automation.tcp443(JSONObject()) { _, _ -> bad } }.exceptionOrNull()
            assertEquals("invalid_automation", (error as? AppFailure)?.code)
        }
    }

    @Test fun addressPreferenceSelectionMatchesAppleEndpointAddressesParity() {
        val v4a = InetAddress.getByName("192.0.2.1")
        val v4b = InetAddress.getByName("192.0.2.2")
        val v6a = InetAddress.getByName("2001:db8::1")
        val mixed = listOf(v6a, v4a, v4b)
        val v6Only = listOf(v6a)
        val v4Only = listOf(v4a)

        assertEquals(listOf(v4a, v4b), Engine.select(mixed, "ipv4", "AsIs"))
        assertEquals(listOf(v6a), Engine.select(mixed, "ipv6", "ForceIPv4"))
        assertEquals(listOf(v4a, v4b), Engine.select(mixed, "automatic", "ForceIPv4"))
        assertEquals(emptyList<InetAddress>(), Engine.select(v6Only, "automatic", "ForceIPv4"))
        assertEquals(listOf(v6a), Engine.select(mixed, "automatic", "ForceIPv6"))
        assertEquals(emptyList<InetAddress>(), Engine.select(v4Only, "automatic", "ForceIPv6"))
        assertEquals(listOf(v4a, v4b), Engine.select(mixed, "automatic", "UseIPv4"))
        assertEquals(listOf(v6a), Engine.select(v6Only, "automatic", "UseIPv4"))
        assertEquals(listOf(v6a), Engine.select(mixed, "automatic", "UseIPv6"))
        assertEquals(listOf(v4a), Engine.select(v4Only, "automatic", "UseIPv6"))
        assertEquals(listOf(v4a, v4b, v6a), Engine.select(mixed, "automatic", "UseIPv4v6"))
        assertEquals(listOf(v6a, v4a, v4b), Engine.select(mixed, "automatic", "UseIPv6v4"))
        assertEquals(mixed, Engine.select(mixed, "automatic", "AsIs"))
    }
}
