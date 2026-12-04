package com.elarni

import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.io.FileNotFoundException

class UpdateCheckTest {
    private fun releaseFeed(version: String) =
        """{"version":"$version","url":"https://mirror.example/elarni/$version","assets":[{"name":"Elarni-$version-1-android-arm64.apk","url":"https://mirror.example/elarni/Elarni-$version-1-android-arm64.apk"}]}"""

    @Test fun transientRefreshFailurePreservesReadyStagedRelease() = runBlocking {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "elarni-update-test-${System.nanoTime()}").apply { mkdirs() }
        val origFetch = UpdateCheck.fetch
        val origDir = UpdateCheck.directoryOverride
        val origFailed = UpdateCheck.readFailedVersion
        try {
            UpdateCheck.resetForTest()
            UpdateCheck.directoryOverride = tempDir
            UpdateCheck.readFailedVersion = { "" }
            UpdateCheck.fetch = { releaseFeed("999.1.0") }

            UpdateCheck.refresh("https://mirror.example/feed-a.json", version = "1.0.0")
            assertEquals("999.1.0" to "https://mirror.example/elarni/999.1.0", UpdateCheck.available.value)
            assertTrue(UpdateCheck.installable.value)

            val apk = File(tempDir, "Elarni-999.1.0-1-android-arm64.apk").apply { writeText("apk-bytes") }
            UpdateCheck.setStagedForTest(apk)
            assertEquals("ready", UpdateCheck.stage.value)

            // Transient fetch failure against a different feed URL (bypassing 24h cache) must keep ready state intact.
            UpdateCheck.fetch = { throw RuntimeException("offline") }
            UpdateCheck.refresh("https://mirror.example/feed-b.json", version = "1.0.0")
            assertEquals("999.1.0" to "https://mirror.example/elarni/999.1.0", UpdateCheck.available.value)
            assertEquals("ready", UpdateCheck.stage.value)
            assertTrue(UpdateCheck.installable.value)
            assertTrue(apk.exists())

            // Explicit feed removal still clears available/stage/installable.
            UpdateCheck.refresh("", version = "1.0.0")
            assertNull(UpdateCheck.available.value)
            assertEquals("none", UpdateCheck.stage.value)
            assertFalse(UpdateCheck.installable.value)
        } finally {
            UpdateCheck.fetch = origFetch
            UpdateCheck.directoryOverride = origDir
            UpdateCheck.readFailedVersion = origFailed
            UpdateCheck.resetForTest()
            tempDir.deleteRecursively()
        }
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
}
