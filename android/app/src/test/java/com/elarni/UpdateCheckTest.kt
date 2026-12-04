package com.elarni

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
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
    private fun releaseFeed(version: String) =
        """{"version":"$version","url":"https://mirror.example/elarni/$version","assets":[{"name":"Elarni-$version-1-android-arm64.apk","url":"https://mirror.example/elarni/Elarni-$version-1-android-arm64.apk"}]}"""

    @Test fun transientRefreshFailureOnSameFeedPreservesReadyStagedRelease() = runBlocking {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "elarni-update-test-${System.nanoTime()}").apply { mkdirs() }
        val origFetch = UpdateCheck.fetch
        val origDir = UpdateCheck.directoryOverride
        val origFailed = UpdateCheck.readFailedVersion
        try {
            val now = AtomicLong(1_700_000_000_000L)
            UpdateCheck.resetForTest()
            UpdateCheck.clock = { now.get() }
            UpdateCheck.directoryOverride = tempDir
            UpdateCheck.readFailedVersion = { "" }
            UpdateCheck.fetch = { releaseFeed("999.1.0") }

            val feedA = "https://mirror.example/feed-a.json"
            UpdateCheck.refresh(feedA, version = "1.0.0")
            assertEquals("999.1.0" to "https://mirror.example/elarni/999.1.0", UpdateCheck.available.value)
            assertTrue(UpdateCheck.installable.value)

            val apk = File(tempDir, "Elarni-999.1.0-1-android-arm64.apk").apply { writeText("apk-bytes") }
            UpdateCheck.setStagedForTest(apk)
            assertEquals("ready", UpdateCheck.stage.value)

            // Advance past the 24 h cache window on the SAME feed URL: transient failure must preserve ready state.
            now.addAndGet(90_000_000L)
            UpdateCheck.fetch = { throw RuntimeException("offline") }
            UpdateCheck.refresh(feedA, version = "1.0.0")
            assertEquals("999.1.0" to "https://mirror.example/elarni/999.1.0", UpdateCheck.available.value)
            assertEquals("ready", UpdateCheck.stage.value)
            assertTrue(UpdateCheck.installable.value)
            assertTrue(apk.exists())

            // Explicit feed removal clears available/stage/installable and removes staged APK.
            UpdateCheck.refresh("", version = "1.0.0")
            assertNull(UpdateCheck.available.value)
            assertEquals("none", UpdateCheck.stage.value)
            assertFalse(UpdateCheck.installable.value)
            assertFalse(apk.exists())
        } finally {
            UpdateCheck.fetch = origFetch
            UpdateCheck.directoryOverride = origDir
            UpdateCheck.readFailedVersion = origFailed
            UpdateCheck.resetForTest()
            tempDir.deleteRecursively()
        }
    }

    @Test fun switchingFeedURLClearsPreviousFeedStagedReleaseEvenWhenNewFeedFails() = runBlocking {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "elarni-update-switch-${System.nanoTime()}").apply { mkdirs() }
        val origFetch = UpdateCheck.fetch
        val origDir = UpdateCheck.directoryOverride
        val origFailed = UpdateCheck.readFailedVersion
        try {
            UpdateCheck.resetForTest()
            UpdateCheck.directoryOverride = tempDir
            UpdateCheck.readFailedVersion = { "" }
            UpdateCheck.fetch = { releaseFeed("999.1.0") }

            UpdateCheck.refresh("https://mirror.example/feed-a.json", version = "1.0.0")
            val apk = File(tempDir, "Elarni-999.1.0-1-android-arm64.apk").apply { writeText("apk-bytes") }
            UpdateCheck.setStagedForTest(apk)
            assertEquals("ready", UpdateCheck.stage.value)
            assertTrue(UpdateCheck.installable.value)

            // Switching to a different feed URL whose first fetch fails must NOT retain feed A's release or staged APK.
            UpdateCheck.fetch = { throw RuntimeException("feed B unreachable") }
            UpdateCheck.refresh("https://mirror.example/feed-b.json", version = "1.0.0")
            assertNull("Replaced feed's release must be cleared", UpdateCheck.available.value)
            assertEquals("none", UpdateCheck.stage.value)
            assertFalse("Replaced feed's APK must not remain installable", UpdateCheck.installable.value)
            assertFalse("Replaced feed's staged APK must be deleted", apk.exists())
        } finally {
            UpdateCheck.fetch = origFetch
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
        val origFetch = UpdateCheck.fetch
        val origRunner = UpdateCheck.installRunner
        val origDir = UpdateCheck.directoryOverride
        val origFailed = UpdateCheck.readFailedVersion
        try {
            UpdateCheck.resetForTest()
            UpdateCheck.directoryOverride = tempDir
            UpdateCheck.readFailedVersion = { "" }
            UpdateCheck.fetch = { releaseFeed("999.2.0") }

            UpdateCheck.refresh("https://mirror.example/feed-c.json", version = "1.0.0")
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
            UpdateCheck.fetch = origFetch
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

            UpdateCheck.refresh("", version = "1.0.0")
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
}
