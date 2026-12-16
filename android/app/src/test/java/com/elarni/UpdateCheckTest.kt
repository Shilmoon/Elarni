package com.elarni

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.io.FileNotFoundException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class UpdateCheckTest {
    private fun releaseReply(version: String, newer: Boolean = true) =
        JSONObject("""{"version":"$version","url":"https://mirror.example/elarni/$version","newer":$newer,"assets":[{"name":"Elarni-$version-1-android-arm64.apk","url":"https://mirror.example/elarni/Elarni-$version-1-android-arm64.apk"}]}""")

    @Test fun transientRefreshFailureOnSameFeedPreservesReadyStagedRelease() = runBlocking {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "elarni-update-test-${System.nanoTime()}").apply { mkdirs() }
        val origCheck = UpdateCheck.check
        val origDir = UpdateCheck.directoryOverride
        val origFailed = UpdateCheck.readFailedVersion
        try {
            val now = AtomicLong(1_700_000_000_000L)
            UpdateCheck.resetForTest()
            UpdateCheck.clock = { now.get() }
            UpdateCheck.directoryOverride = tempDir
            UpdateCheck.readFailedVersion = { "" }
            UpdateCheck.check = { releaseReply("999.1.0") }

            val feedA = "https://mirror.example/feed-a.json"
            UpdateCheck.refresh(feedA)
            assertEquals("999.1.0" to "https://mirror.example/elarni/999.1.0", UpdateCheck.available.value)
            assertTrue(UpdateCheck.installable.value)

            val apk = File(tempDir, "Elarni-999.1.0-1-android-arm64.apk").apply { writeText("apk-bytes") }
            UpdateCheck.setStagedForTest(apk)
            assertEquals("ready", UpdateCheck.stage.value)

            // Advance past the 24 h cache window on the SAME feed URL: transient failure must preserve ready state.
            now.addAndGet(90_000_000L)
            UpdateCheck.check = { throw RuntimeException("offline") }
            UpdateCheck.refresh(feedA)
            assertEquals("999.1.0" to "https://mirror.example/elarni/999.1.0", UpdateCheck.available.value)
            assertEquals("ready", UpdateCheck.stage.value)
            assertTrue(UpdateCheck.installable.value)
            assertTrue(apk.exists())

            // Explicit feed removal clears available/stage/installable and removes staged APK.
            UpdateCheck.refresh("")
            assertNull(UpdateCheck.available.value)
            assertEquals("none", UpdateCheck.stage.value)
            assertFalse(UpdateCheck.installable.value)
            assertFalse(apk.exists())
        } finally {
            UpdateCheck.check = origCheck
            UpdateCheck.directoryOverride = origDir
            UpdateCheck.readFailedVersion = origFailed
            UpdateCheck.resetForTest()
            tempDir.deleteRecursively()
        }
    }

    @Test fun switchingFeedURLClearsPreviousFeedStagedReleaseEvenWhenNewFeedFails() = runBlocking {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "elarni-update-switch-${System.nanoTime()}").apply { mkdirs() }
        val origCheck = UpdateCheck.check
        val origDir = UpdateCheck.directoryOverride
        val origFailed = UpdateCheck.readFailedVersion
        try {
            UpdateCheck.resetForTest()
            UpdateCheck.directoryOverride = tempDir
            UpdateCheck.readFailedVersion = { "" }
            UpdateCheck.check = { releaseReply("999.1.0") }

            UpdateCheck.refresh("https://mirror.example/feed-a.json")
            val apk = File(tempDir, "Elarni-999.1.0-1-android-arm64.apk").apply { writeText("apk-bytes") }
            UpdateCheck.setStagedForTest(apk)
            assertEquals("ready", UpdateCheck.stage.value)
            assertTrue(UpdateCheck.installable.value)

            // Switching to a different feed URL whose first fetch fails must NOT retain feed A's release or staged APK.
            UpdateCheck.check = { throw RuntimeException("feed B unreachable") }
            UpdateCheck.refresh("https://mirror.example/feed-b.json")
            assertNull("Replaced feed's release must be cleared", UpdateCheck.available.value)
            assertEquals("none", UpdateCheck.stage.value)
            assertFalse("Replaced feed's APK must not remain installable", UpdateCheck.installable.value)
            assertFalse("Replaced feed's staged APK must be deleted", apk.exists())
        } finally {
            UpdateCheck.check = origCheck
            UpdateCheck.directoryOverride = origDir
            UpdateCheck.readFailedVersion = origFailed
            UpdateCheck.resetForTest()
            tempDir.deleteRecursively()
        }
    }

    @Test fun reconnectMarkerSurvivesBroadcastTimeoutUntilDurableHandoffCompletes() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val mutex = Mutex()
        val markerPresent = AtomicBoolean(true)
        val connectCalls = AtomicInteger(0)
        val durableScheduled = AtomicBoolean(false)
        val finished = CountDownLatch(1)

        mutex.lock()
        val inlineJob = dispatchBounded(
            scope,
            maxWaitMs = 120L,
            finish = { finished.countDown() },
            handoff = { durableScheduled.set(true); true }
        ) {
            UpdateCheck.reconnectPending(
                hasMarker = { markerPresent.get() },
                consumeMarker = { markerPresent.set(false) },
                connect = { mutex.withLock { connectCalls.incrementAndGet() } },
                onError = { fail("Unexpected error: $it") }
            )
        }

        assertTrue(finished.await(2, TimeUnit.SECONDS))
        inlineJob.join()
        assertTrue("Durable job must be scheduled on broadcast timeout", durableScheduled.get())
        assertTrue("Inline attempt must be cancelled once handed off", inlineJob.isCancelled)
        assertTrue("Reconnect marker must NOT be consumed when inline attempt was cancelled for handoff", markerPresent.get())
        assertEquals(0, connectCalls.get())

        // Durable JobService now executes after mutex frees and consumes the marker ONLY after connect succeeds.
        mutex.unlock()
        UpdateCheck.reconnectPending(
            hasMarker = { markerPresent.get() },
            consumeMarker = { markerPresent.set(false) },
            connect = { mutex.withLock { connectCalls.incrementAndGet() } },
            onError = { fail("Unexpected error: $it") }
        )
        assertEquals(1, connectCalls.get())
        assertFalse("Reconnect marker must be consumed once durable connect succeeds", markerPresent.get())
    }

    @Test fun missingStagedFileResetsToNoneWithoutPoisoningRelease() = runBlocking {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "elarni-update-missing-${System.nanoTime()}").apply { mkdirs() }
        val origCheck = UpdateCheck.check
        val origRunner = UpdateCheck.installRunner
        val origDir = UpdateCheck.directoryOverride
        val origFailed = UpdateCheck.readFailedVersion
        try {
            UpdateCheck.resetForTest()
            UpdateCheck.directoryOverride = tempDir
            UpdateCheck.readFailedVersion = { "" }
            UpdateCheck.check = { releaseReply("999.2.0") }

            UpdateCheck.refresh("https://mirror.example/feed-c.json")
            assertTrue(UpdateCheck.installable.value)

            // Case 1: staged file deleted before start() is called.
            val missing = File(tempDir, "evicted.apk")
            UpdateCheck.setStagedForTest(missing)
            UpdateCheck.start(null, quiet = false, reconnect = false)
            assertEquals("none", UpdateCheck.stage.value)
            assertTrue("Missing staged APK must stay re-downloadable, not permanently failed", UpdateCheck.installable.value)

            // Case 2: file vanishes mid-install (FileNotFoundException from installer).
            val vanished = File(tempDir, "vanished.apk").apply { writeText("apk") }
            UpdateCheck.setStagedForTest(vanished)
            UpdateCheck.installRunner = { _, _, _ -> throw FileNotFoundException("gone") }
            UpdateCheck.start(null, quiet = false, reconnect = false)
            assertEquals("none", UpdateCheck.stage.value)
            assertTrue("FileNotFoundException must stay re-downloadable, not permanently failed", UpdateCheck.installable.value)
        } finally {
            UpdateCheck.check = origCheck
            UpdateCheck.installRunner = origRunner
            UpdateCheck.directoryOverride = origDir
            UpdateCheck.readFailedVersion = origFailed
            UpdateCheck.resetForTest()
            tempDir.deleteRecursively()
        }
    }

    @Test fun cleanupLegacyCacheDeletesOldCacheUpdateDirectoryOnce() = runBlocking {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "elarni-update-new-${System.nanoTime()}").apply { mkdirs() }
        val legacyDir = File(System.getProperty("java.io.tmpdir"), "elarni-update-legacy-${System.nanoTime()}").apply { mkdirs() }
        val origDir = UpdateCheck.directoryOverride
        val origLegacy = UpdateCheck.legacyDirectoryOverride
        try {
            UpdateCheck.resetForTest()
            UpdateCheck.directoryOverride = tempDir
            UpdateCheck.legacyDirectoryOverride = legacyDir
            val staleApk = File(legacyDir, "Elarni-old.apk").apply { writeText("stale-apk") }
            assertTrue(staleApk.exists())

            UpdateCheck.refresh("")
            assertFalse("Legacy cacheDir/update APK must be deleted on first refresh", staleApk.exists())
            assertFalse("Legacy cacheDir/update directory must be removed", legacyDir.exists())

            // Cleanup runs once per process until reset.
            legacyDir.mkdirs()
            val later = File(legacyDir, "marker.txt").apply { writeText("keep") }
            UpdateCheck.cleanupLegacyCache()
            assertTrue("Cleanup must be a one-shot no-op after first run", later.exists())
        } finally {
            UpdateCheck.directoryOverride = origDir
            UpdateCheck.legacyDirectoryOverride = origLegacy
            UpdateCheck.resetForTest()
            tempDir.deleteRecursively()
            legacyDir.deleteRecursively()
        }
    }

    private fun loadSharedUpdateFixture(): JSONObject {
        var dir = File(System.getProperty("user.dir") ?: ".").canonicalFile
        repeat(5) {
            val candidate = File(dir, "native/elarni-domain/tests/fixtures/update_and_url_checks.json")
            if (candidate.isFile) return JSONObject(candidate.readText(Charsets.UTF_8))
            dir = dir.parentFile ?: return@repeat
        }
        error("Could not locate native/elarni-domain/tests/fixtures/update_and_url_checks.json")
    }

    private fun resolveFixtureUrl(item: JSONObject): String {
        val spec = item.optJSONObject("urlSpec")
        return if (spec != null) {
            spec.getString("prefix") + spec.getString("repeat").repeat(spec.getInt("count"))
        } else {
            item.getString("url")
        }
    }

    @Test fun sharedFixturePolicyAndUrlCasesReplayAgainstAndroidValidators() {
        val fixture = loadSharedUpdateFixture()
        val policy = fixture.getJSONObject("policy")
        assertEquals(policy.getLong("checkIntervalSeconds") * 1000L, UpdateCheck.CHECK_INTERVAL_MS)
        assertEquals(policy.getLong("retryIntervalSeconds") * 1000L, UpdateCheck.RETRY_INTERVAL_MS)

        val cases = fixture.getJSONArray("urlCases")
        assertTrue(cases.length() > 0)
        for (i in 0 until cases.length()) {
            val tc = cases.getJSONObject(i)
            val name = tc.getString("name")
            val url = resolveFixtureUrl(tc)
            assertEquals("updateFeedAndroid [$name]", tc.getBoolean("updateFeedAndroid"), UpdateCheck.isHttps(url))
            if (tc.has("browserOpenProvider")) {
                assertEquals(
                    "browserOpenProvider [$name]",
                    tc.getBoolean("browserOpenProvider"),
                    Catalog.safeURL(url, fragment = true) != null
                )
            }
            if (tc.has("browserOpenTelegram")) {
                val openOnlyWithTelegram = UpdateCheck.canOpenBrowserUrl(url, telegram = true) &&
                    !UpdateCheck.canOpenBrowserUrl(url, telegram = false)
                assertEquals("browserOpenTelegram [$name]", tc.getBoolean("browserOpenTelegram"), openOnlyWithTelegram)
            }
        }
    }

    @Test fun legacyPersistedUpdateFeedsMigrateCleanlyWithoutLockingCatalog() {
        val multibyteFeed = "https://mirror.example/" + "\u044f".repeat(1020)
        assertTrue(multibyteFeed.length <= 2048)
        assertTrue(multibyteFeed.toByteArray(Charsets.UTF_8).size > 2048)
        fun catalogWithSettings(settings: JSONObject) = Catalog(
            obj(
                "version" to 1,
                "installationID" to "inst-1",
                "settings" to settings,
                "subscriptions" to JSONArray(),
                "profiles" to JSONArray(),
                "assignments" to JSONObject(),
            ),
        )
        for (legacyFeed in listOf("https://mirror.example:65536/feed.json", multibyteFeed)) {
            assertFalse("strict validator must reject $legacyFeed", UpdateCheck.isHttps(legacyFeed))
            assertTrue("legacy detector must match $legacyFeed", UpdateCheck.isLegacyPersistedFeed(legacyFeed))
            val catalog = catalogWithSettings(
                obj(
                    "socksPort" to 10905,
                    "theme" to "dark",
                    "updateFeedURL" to legacyFeed,
                ),
            )
            assertTrue("migrateUpdateFeed must clear legacy feed", catalog.migrateUpdateFeed())
            val migratedSettings = catalog.data.getJSONObject("settings")
            assertEquals("", migratedSettings.string("updateFeedURL"))
            assertEquals(10905, migratedSettings.getInt("socksPort"))
            assertEquals("dark", migratedSettings.string("theme"))
            // Second run is a no-op once cleared.
            assertFalse(catalog.migrateUpdateFeed())
        }
        // Truly non-legacy feeds (e.g. http://) are not silently cleared so validate() still rejects them.
        val bad = catalogWithSettings(
            obj("updateFeedURL" to "http://mirror.example/feed.json"),
        )
        assertFalse(bad.migrateUpdateFeed())
        assertEquals("http://mirror.example/feed.json", bad.data.getJSONObject("settings").string("updateFeedURL"))
    }

    @Test fun sharedFixtureUpdateScheduleCasesReplayAgainstUpdateCheck() = runBlocking {
        val fixture = loadSharedUpdateFixture()
        val cases = fixture.getJSONArray("updateScheduleCases")
        assertTrue(cases.length() > 0)

        val origCheck = UpdateCheck.check
        val origDir = UpdateCheck.directoryOverride
        val origFailed = UpdateCheck.readFailedVersion
        try {
            for (i in 0 until cases.length()) {
                val tc = cases.getJSONObject(i)
                val name = tc.getString("name")
                val tempDir = File(System.getProperty("java.io.tmpdir"), "elarni-sched-$i-${System.nanoTime()}").apply { mkdirs() }
                try {
                    val now = AtomicLong(1_700_000_000_000L)
                    val fetches = AtomicInteger(0)
                    var nextReply: JSONObject? = null
                    var nextFail = false

                    UpdateCheck.resetForTest()
                    UpdateCheck.clock = { now.get() }
                    UpdateCheck.directoryOverride = tempDir
                    val failedVersion = tc.optString("failedVersion", "")
                    UpdateCheck.readFailedVersion = { failedVersion }
                    UpdateCheck.check = {
                        fetches.incrementAndGet()
                        if (nextFail) throw RuntimeException("offline")
                        nextReply ?: JSONObject()
                    }

                    val steps = tc.getJSONArray("steps")
                    for (s in 0 until steps.length()) {
                        val step = steps.getJSONObject(s)
                        now.set(1_700_000_000_000L + step.getLong("atSeconds") * 1000L)
                        nextFail = step.optBoolean("fail", false)
                        nextReply = step.optJSONObject("reply")
                        UpdateCheck.refresh(step.getString("feed"))

                        assertEquals("$name step $s fetches", step.getInt("expectFetches"), fetches.get())
                        val expectedAvailable = if (step.isNull("expectAvailable")) null else step.getString("expectAvailable")
                        assertEquals("$name step $s available", expectedAvailable, UpdateCheck.available.value?.first)
                        assertEquals("$name step $s installable", step.getBoolean("expectInstallable"), UpdateCheck.installable.value)
                    }
                } finally {
                    UpdateCheck.resetForTest()
                    tempDir.deleteRecursively()
                }
            }
        } finally {
            UpdateCheck.check = origCheck
            UpdateCheck.directoryOverride = origDir
            UpdateCheck.readFailedVersion = origFailed
            UpdateCheck.resetForTest()
        }
    }
}
