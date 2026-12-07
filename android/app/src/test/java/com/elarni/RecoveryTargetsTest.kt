package com.elarni

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class RecoveryTargetsTest {
    private fun target(id: String, url: String, status: Any = 204, body: String = "") =
        obj("id" to id, "url" to url, "expectedStatus" to status, "expectedBody" to body)

    @Test fun automaticWithoutBackupsSavesOnlyDefaultPrimary() {
        val planned = Automation.planTargets(automatic = true, hasBackups = false)
        assertEquals(1, planned.targets.size)
        assertEquals("gstatic", planned.targets[0].string("id"))
        assertEquals("https://www.gstatic.com/generate_204", planned.targets[0].string("url"))
        assertEquals(204, planned.targets[0].getInt("expectedStatus"))
        assertEquals("", planned.targets[0].string("expectedBody"))
        assertNull(planned.secondHost)
        assertFalse(planned.secondAutomatic)
    }

    @Test fun automaticWithBackupsSavesBothDefaults() {
        val planned = Automation.planTargets(automatic = true, hasBackups = true)
        assertEquals(listOf("gstatic", "cloudflare"), planned.targets.map { it.string("id") })
        assertEquals(
            listOf("https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204"),
            planned.targets.map { it.string("url") },
        )
        assertNull(planned.secondHost)
    }

    @Test fun ownAddressWithBackupsAddsCloudflareSecond() {
        val primary = target("saved-id", "https://check.example.org/ping", 200, "ok")
        val planned = Automation.planTargets(automatic = false, hasBackups = true, primary = primary, nextId = { "generated" })
        assertEquals(listOf("saved-id", "cloudflare"), planned.targets.map { it.string("id") })
        assertEquals("https://check.example.org/ping", planned.targets[0].string("url"))
        assertEquals(200, planned.targets[0].getInt("expectedStatus"))
        assertEquals("ok", planned.targets[0].string("expectedBody"))
        assertEquals("https://cp.cloudflare.com/generate_204", planned.targets[1].string("url"))
        assertEquals("cp.cloudflare.com", planned.secondHost)
        assertTrue(planned.secondAutomatic)

        // Without backups and no kept second, only the typed target is saved.
        val alone = Automation.planTargets(automatic = false, hasBackups = false, primary = primary, nextId = { "generated" })
        assertEquals(listOf("saved-id"), alone.targets.map { it.string("id") })
        assertNull(alone.secondHost)
        assertFalse(alone.secondAutomatic)
    }

    @Test fun ownAddressOnCloudflareAddsGstaticSecond() {
        val primary = target("", "https://CP.CLOUDFLARE.COM./generate_204", 204, "")
        val planned = Automation.planTargets(automatic = false, hasBackups = true, primary = primary, nextId = { "generated" })
        assertEquals(listOf("generated", "gstatic"), planned.targets.map { it.string("id") })
        assertEquals("https://www.gstatic.com/generate_204", planned.targets[1].string("url"))
        assertEquals("www.gstatic.com", planned.secondHost)
        assertTrue(planned.secondAutomatic)
    }

    @Test fun keptSavedSecondIsPreservedWhenHostDiffers() {
        val primary = target("own-1", "https://one.example/check", 204, "")
        val kept = target("own-2", "https://two.example/health", 200, "up")
        for (hasBackups in listOf(false, true)) {
            val planned = Automation.planTargets(automatic = false, hasBackups = hasBackups, primary = primary, keptSecond = kept)
            assertEquals(listOf("own-1", "own-2"), planned.targets.map { it.string("id") })
            assertEquals("https://two.example/health", planned.targets[1].string("url"))
            assertEquals(200, planned.targets[1].getInt("expectedStatus"))
            assertEquals("up", planned.targets[1].string("expectedBody"))
            assertEquals("two.example", planned.secondHost)
            assertFalse(planned.secondAutomatic)
        }
    }

    @Test fun keptSecondIsDroppedWhenHostMatchesTypedHost() {
        val primary = target("own-1", "https://TWO.EXAMPLE./other", 204, "")
        val kept = target("own-2", "https://two.example/health", 200, "up")
        val noBackups = Automation.planTargets(automatic = false, hasBackups = false, primary = primary, keptSecond = kept)
        assertEquals(listOf("own-1"), noBackups.targets.map { it.string("id") })
        assertNull(noBackups.secondHost)

        // With backups, dropping the colliding kept second falls through to the automatic second check.
        val withBackups = Automation.planTargets(automatic = false, hasBackups = true, primary = primary, keptSecond = kept)
        assertEquals(listOf("own-1", "cloudflare"), withBackups.targets.map { it.string("id") })
        assertEquals("cp.cloudflare.com", withBackups.secondHost)
        assertTrue(withBackups.secondAutomatic)
    }

    @Test fun collidingOwnTargetIdGetsFreshIdSoIdsStayUnique() {
        val primary = target("cloudflare", "https://check.example.org/204")
        val planned = Automation.planTargets(automatic = false, hasBackups = true, primary = primary, nextId = { "fresh-id" })
        assertEquals(listOf("fresh-id", "cloudflare"), planned.targets.map { it.string("id") })
    }

    @Test fun loadingOpensDefaultsAsAutomaticAndCustomAsOwnAddress() {
        val defaults = Automation.defaultTargets.objects()
        assertTrue(Automation.targetsAreAutomatic(emptyList()))
        assertTrue(Automation.targetsAreAutomatic(listOf(defaults[0])))
        assertTrue(Automation.targetsAreAutomatic(defaults))
        assertTrue("Default URL/status/body matches regardless of id",
            Automation.targetsAreAutomatic(listOf(target("custom-id", "https://www.gstatic.com/generate_204"))))
        assertFalse(Automation.targetsAreAutomatic(listOf(target("gstatic", "https://www.gstatic.com/generate_204", 200))))
        assertFalse(Automation.targetsAreAutomatic(listOf(target("gstatic", "https://www.gstatic.com/generate_204", 204, "ok"))))
        assertFalse(Automation.targetsAreAutomatic(listOf(defaults[0], target("other", "https://other.example/204"))))
        assertFalse(Automation.targetsAreAutomatic(listOf(defaults[1])))
        assertFalse(Automation.targetsAreAutomatic(listOf(target("custom", "https://check.example/204"))))
    }
}
