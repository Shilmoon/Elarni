package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class RecoveryLifecycleTest {
    private fun fixtureFile(): File {
        var dir = File(".").canonicalFile
        repeat(5) {
            val candidate = File(dir, "native/elarni-domain/tests/fixtures/recovery_lifecycle.json")
            if (candidate.isFile) return candidate
            dir = dir.parentFile ?: return@repeat
        }
        throw IllegalStateException("Could not locate native/elarni-domain/tests/fixtures/recovery_lifecycle.json")
    }

    private fun canonicalNumber(value: Any?): Any? = when (value) {
        is JSONObject -> JSONObject().apply {
            value.keys().asSequence().sorted().forEach { k -> put(k, canonicalNumber(value.get(k))) }
        }
        is JSONArray -> JSONArray().apply {
            for (i in 0 until value.length()) put(canonicalNumber(value.get(i)))
        }
        is Int -> value.toDouble()
        is Long -> value.toDouble()
        else -> value
    }

    private fun canonicalKey(op: String, payload: JSONObject): String =
        op + ":" + Catalog.canonical(canonicalNumber(payload) as JSONObject)

    private fun loadFixture(): Pair<List<JSONObject>, Map<String, JSONObject>> {
        val root = JSONObject(fixtureFile().readText())
        assertEquals(1, root.getInt("schemaVersion"))
        val cases = root.objects("cases")
        assertTrue("Expected at least 35 golden lifecycle cases", cases.size >= 35)
        val byKey = HashMap<String, JSONObject>()
        for (case in cases) {
            val key = canonicalKey(case.getString("operation"), case.getJSONObject("payload"))
            assertFalse("Duplicate fixture key: ${case.getString("name")}", byKey.containsKey(key))
            byKey[key] = case.getJSONObject("response")
        }
        return cases to byKey
    }

    @Test fun allGoldenLifecycleCasesReplayWithoutJniAndPinStandIn() {
        val (cases, byKey) = loadFixture()
        val exactFixture: (String, JSONObject) -> JSONObject = { op, payload ->
            byKey[canonicalKey(op, payload)]
                ?: throw AssertionError("Unexpected recoveryLifecycle request: $op $payload")
        }
        val opCounts = HashMap<String, Int>()
        for (case in cases) {
            val name = case.getString("name")
            val payload = case.getJSONObject("payload")
            val expected = case.getJSONObject("response")
            val op = payload.getString("op")
            opCounts[op] = (opCounts[op] ?: 0) + 1

            val replayed = Automation.recoveryLifecycle(payload, exactFixture)
            assertEquals(name, Catalog.canonical(canonicalNumber(expected) as JSONObject), Catalog.canonical(canonicalNumber(replayed) as JSONObject))

            val standIn = RecoveryTestDomain("recoveryLifecycle", payload)
            assertEquals("stand-in drift on $name", Catalog.canonical(canonicalNumber(expected) as JSONObject), Catalog.canonical(canonicalNumber(standIn) as JSONObject))
        }
        for (op in listOf("scheduleRetry", "beginRetry", "classifyHealth", "transition")) {
            assertTrue("Expected >= 5 cases for $op", (opCounts[op] ?: 0) >= 5)
        }
    }

    @Test fun hostDecoderRejectsUnsupportedSchemaVersion() {
        for (bad in listOf(
            obj("schemaVersion" to 2, "state" to JSONObject()),
            obj("schemaVersion" to 0, "state" to JSONObject()),
            obj("schemaVersion" to 1.5, "state" to JSONObject()),
            obj("schemaVersion" to "1", "state" to JSONObject()),
            obj("schemaVersion" to true, "state" to JSONObject()),
            obj("state" to JSONObject()),
        )) {
            val error = runCatching { Automation(JSONObject()) { _, _ -> bad }.stop() }.exceptionOrNull()
            assertEquals("invalid_automation", (error as? AppFailure)?.code)
        }
    }

    @Test fun automationReplaysStopAtExhaustionStopStaleCoreSwitchSleepWakeAndOffline() {
        val automation = Automation(JSONObject(), RecoveryTestDomain::invoke)
        automation.connect(0.0)
        automation.path("wifi", available = true, time = 0.0)

        // 3 consecutive endpoint failures / stalls trigger recovery; otherFailure resets count.
        assertFalse(automation.failedHealth(10.0, "stall"))
        assertFalse(automation.failedHealth(20.0, "stall"))
        assertFalse(automation.failedHealth(25.0, "otherFailure"))
        assertEquals(0, automation.failures)
        assertFalse(automation.failedHealth(30.0, "endpointFailure"))
        assertFalse(automation.failedHealth(40.0, "endpointFailure"))
        assertTrue(automation.failedHealth(50.0, "endpointFailure"))

        // Android stopAtExhaustion exhausts cleanly after 6 attempts with exact [1,2,4,8,16,30] delays.
        var t = 100.0
        val delays = mutableListOf<Double>()
        while (true) {
            automation.schedule(t)
            if (automation.exhausted) break
            val due = automation.retryAt!!
            delays.add(due - t)
            t = due
            assertTrue(automation.begin(t))
        }
        assertEquals(listOf(1.0, 2.0, 4.0, 8.0, 16.0, 30.0), delays)
        assertTrue(automation.exhausted)
        assertNull(automation.retryAt)
        assertNull(automation.healthAt)

        // Offline -> online resets exhausted episode.
        automation.path("", available = false, time = 200.0)
        assertFalse(automation.online)
        automation.path("cell", available = true, time = 300.0)
        assertTrue(automation.online)
        assertFalse(automation.exhausted)
        assertEquals(0, automation.attempts)
        assertEquals(300.0, automation.healthAt!!, 0.0)

        // Stop during reconnect invalidates in-flight completion with older epoch.
        automation.schedule(305.0)
        val inFlightEpoch = automation.epoch
        automation.stop()
        assertFalse(automation.intent)
        assertNull(automation.retryAt)
        assertTrue(automation.epoch > inFlightEpoch)
        assertEquals(false to false, automation.acceptCompletion(inFlightEpoch, 306.0))

        // Reconnect, coreSwitch invalidation & at-most-one-switch.
        automation.connect(310.0)
        val beforeCore = automation.epoch
        assertTrue(automation.coreSwitch(315.0, switchCountInEvent = 0))
        assertFalse(automation.coreSwitch(315.0, switchCountInEvent = 1))
        assertEquals(false to false, automation.acceptCompletion(beforeCore, 316.0))
        assertEquals(true to true, automation.acceptCompletion(automation.epoch, 316.0, switchCountInEvent = 0))
        assertEquals(true to false, automation.acceptCompletion(automation.epoch, 316.0, switchCountInEvent = 1))

        // Sleep / wake cycle pauses retries and resumes cleanly.
        automation.schedule(320.0)
        automation.sleepChanged(true, 320.0)
        assertTrue(automation.sleeping)
        assertNull(automation.retryAt)
        assertFalse(automation.begin(350.0))
        automation.sleepChanged(false, 360.0)
        assertFalse(automation.sleeping)
    }

    @Test fun outOfRangeSavedAttemptsSanitizedAndStopStillClearsStateWhenBridgeRejects() {
        val negative = Automation(obj("attempts" to -1, "exhausted" to true, "interrupted" to true), RecoveryTestDomain::invoke)
        assertEquals(0, negative.attempts)
        assertFalse(negative.exhausted)
        assertEquals(0, negative.episode().getInt("attempts"))
        assertFalse(negative.episode().getBoolean("interrupted"))
        negative.connect(0.0)
        negative.stop()
        assertFalse(negative.intent)

        val aboveSix = Automation(obj("attempts" to 7, "exhausted" to true, "interrupted" to true), RecoveryTestDomain::invoke)
        assertEquals(0, aboveSix.attempts)
        assertFalse(aboveSix.exhausted)
        assertEquals(0, aboveSix.episode().getInt("attempts"))
        assertFalse(aboveSix.episode().getBoolean("interrupted"))

        val atSix = Automation(obj("attempts" to 6), RecoveryTestDomain::invoke)
        assertEquals(6, atSix.attempts)
        assertTrue(atSix.exhausted)

        // When the lifecycle bridge rejects, stop() still clears intent, bumps epoch, and clears timers before throwing.
        var failStop = false
        val guarded = Automation(JSONObject()) { op, payload ->
            if (failStop) obj("schemaVersion" to 99, "state" to JSONObject())
            else RecoveryTestDomain(op, payload)
        }
        guarded.connect(0.0)
        guarded.path("wifi", available = true, time = 0.0)
        guarded.schedule(5.0)
        val priorEpoch = guarded.epoch
        assertTrue(guarded.intent)
        assertNotNull(guarded.retryAt)
        failStop = true
        val err = runCatching { guarded.stop() }.exceptionOrNull()
        assertEquals("invalid_automation", (err as? AppFailure)?.code)
        assertFalse(guarded.intent)
        assertTrue(guarded.epoch > priorEpoch)
        assertNull(guarded.retryAt)
        assertNull(guarded.healthAt)
        assertEquals("stopped", guarded.status)
    }

    @Test fun mobileExpiryClearsLingeringHealthAtAndProductionEventsRecordLifecycleOps() {
        val recorded = mutableListOf<String>()
        val recordingDomain: (String, JSONObject) -> JSONObject = { op, payload ->
            if (op == "recoveryLifecycle") {
                val subOp = payload.getString("op")
                val detail = when (subOp) {
                    "classifyHealth" -> "$subOp:${payload.getString("failureKind")}"
                    "transition" -> "$subOp:${payload.getString("event")}"
                    else -> subOp
                }
                recorded.add(detail)
            }
            RecoveryTestDomain(op, payload)
        }
        val automation = Automation(JSONObject(), recordingDomain)
        automation.connect(0.0)
        automation.path("wifi", available = true, time = 0.0)
        // Consume 1 attempt, schedule retry, move path (sets immediate healthAt while keeping retry), then hit 120 s deadline.
        automation.schedule(0.0)
        assertTrue(automation.begin(1.0))
        automation.schedule(2.0)
        automation.path("wifi-b", available = true, time = 10.0)
        assertNotNull(automation.healthAt)
        assertNotNull(automation.retryAt)
        assertFalse(automation.begin(120.0))
        assertTrue(automation.exhausted)
        assertNull(automation.retryAt)
        assertNull(automation.healthAt)

        // Production-path sequence: rearm -> stall failures -> sleep -> wake -> coreSwitch -> completion guard.
        automation.rearm(200.0)
        val tickEpoch = automation.epoch
        assertFalse(automation.failedHealth(210.0, failureKind = "stall"))
        assertFalse(automation.failedHealth(220.0, failureKind = "stall"))
        assertTrue(automation.failedHealth(230.0, failureKind = "stall"))
        assertEquals(true to true, automation.acceptCompletion(tickEpoch, 231.0, switchCountInEvent = 0))
        assertTrue(automation.coreSwitch(231.0, switchCountInEvent = 0))
        assertEquals(231.0, automation.lastSwitch, 0.0)
        automation.sleepChanged(true, 240.0)
        automation.sleepChanged(false, 250.0)
        assertTrue(recorded.containsAll(listOf(
            "classifyHealth:stall",
            "transition:staleCompletion",
            "transition:coreSwitch",
            "transition:sleep",
            "transition:wake",
        )))
    }
}
