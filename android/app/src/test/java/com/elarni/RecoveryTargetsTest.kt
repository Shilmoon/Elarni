package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

class RecoveryTargetsTest {
    @Before fun setUpDomain() { Automation.defaultDomain = RecoveryTestDomain::invoke }
    @After fun tearDownDomain() { Automation.defaultDomain = Native::domain }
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

    @Test fun selectionChangeWhileEditorIsOpenKeepsOpeningPrimaryAsBackup() {
        val available = setOf("a", "b")
        val defaults = Automation.defaultTargets.objects()
        val saved = Automation.defaults().put("enabled", true).put("policy", "orderedFallback")
            .put("nodeIDs", JSONArray(listOf("a", "b"))).put("targets", JSONArray(defaults))
        val draftNodes = Automation.planDraftNodes(saved, available)
        assertEquals(listOf("b"), Automation.planBackups(draftNodes, "a", available))
        // The running core moves to b while the editor is open: a stays in the draft as the visible backup.
        val backupsAfterMove = Automation.planBackups(draftNodes, "b", available)
        assertEquals(listOf("a"), backupsAfterMove)
        val planned = Automation.planTargets(automatic = true, hasBackups = backupsAfterMove.isNotEmpty())
        val result = Automation.planSave(saved, enabled = true, fastest = false, draftNodes = draftNodes,
            selected = "b", available = available, plannedTargets = planned.targets, planEdited = false)
        assertEquals(listOf("b", "a"), result.nodeIDs)
        assertEquals("orderedFallback", result.policy)
        assertEquals(listOf("gstatic", "cloudflare"), result.targets.map { it.string("id") })
    }

    @Test fun disabledSaveAfterDraftEditWritesDraftValues() {
        val available = setOf("a", "b")
        val oldTarget = target("own-1", "https://old.example/204")
        val saved = Automation.defaults().put("enabled", true).put("policy", "fixed")
            .put("nodeIDs", JSONArray(listOf("a"))).put("targets", JSONArray(listOf(oldTarget)))
        val editedPrimary = target("own-1", "https://new.example/204", 200, "ok")
        val planned = Automation.planTargets(automatic = false, hasBackups = false, primary = editedPrimary)
        val targetEdit = Automation.planSave(saved, enabled = false, fastest = false, draftNodes = listOf("a"),
            selected = "a", available = available, plannedTargets = planned.targets, planEdited = true)
        assertEquals(listOf("a"), targetEdit.nodeIDs)
        assertEquals("fixed", targetEdit.policy)
        assertEquals(listOf("https://new.example/204"), targetEdit.targets.map { it.string("url") })

        // Editing backups or the fastest switch before turning recovery off also saves the draft values.
        val plannedWithBackup = Automation.planTargets(automatic = false, hasBackups = true, primary = editedPrimary)
        val listEdit = Automation.planSave(saved, enabled = false, fastest = true, draftNodes = listOf("a", "b"),
            selected = "a", available = available, plannedTargets = plannedWithBackup.targets, planEdited = true)
        assertEquals(listOf("a", "b"), listEdit.nodeIDs)
        assertEquals("lowestLatency", listEdit.policy)
        assertEquals(listOf("https://new.example/204", "https://cp.cloudflare.com/generate_204"),
            listEdit.targets.map { it.string("url") })
    }

    @Test fun disabledSaveWithoutDraftEditsKeepsSavedPlan() {
        val available = setOf("a", "b")
        val savedTarget = target("own-1", "https://saved.example/204")
        val saved = Automation.defaults().put("enabled", false).put("policy", "fixed")
            .put("nodeIDs", JSONArray(listOf("a", "removed"))).put("targets", JSONArray(listOf(savedTarget)))
        val draftNodes = Automation.planDraftNodes(saved, available)
        val planned = Automation.planTargets(automatic = false, hasBackups = Automation.planBackups(draftNodes, "b", available).isNotEmpty(), primary = savedTarget)
        // User selected b elsewhere, opened the editor and pressed Save without editing.
        val result = Automation.planSave(saved, enabled = false, fastest = false, draftNodes = draftNodes,
            selected = "b", available = available, plannedTargets = planned.targets, planEdited = false)
        assertEquals(listOf("a"), result.nodeIDs)
        assertEquals("fixed", result.policy)
        assertEquals(listOf("https://saved.example/204"), result.targets.map { it.string("url") })
    }

    @Test fun savedFixedPlanDoesNotTurnOldServerIntoBackupWhenEnabled() {
        val available = setOf("a", "b", "c")
        val defaults = Automation.defaultTargets.objects()
        val fixedSaved = Automation.defaults().put("enabled", false).put("policy", "fixed")
            .put("nodeIDs", JSONArray(listOf("a"))).put("targets", JSONArray(listOf(defaults[0])))
        val fixedDraft = Automation.planDraftNodes(fixedSaved, available)
        val fixedBackups = Automation.planBackups(fixedDraft, "b", available)
        assertEquals(emptyList<String>(), fixedBackups)
        val fixedTargets = Automation.planTargets(automatic = true, hasBackups = fixedBackups.isNotEmpty())
        val fixedResult = Automation.planSave(fixedSaved, enabled = true, fastest = false, draftNodes = fixedDraft,
            selected = "b", available = available, plannedTargets = fixedTargets.targets, planEdited = false)
        assertEquals(listOf("b"), fixedResult.nodeIDs)
        assertEquals("fixed", fixedResult.policy)
        assertEquals(listOf("gstatic"), fixedResult.targets.map { it.string("id") })

        val fallbackSaved = Automation.defaults().put("enabled", false).put("policy", "orderedFallback")
            .put("nodeIDs", JSONArray(listOf("a", "c"))).put("targets", JSONArray(defaults))
        val fallbackDraft = Automation.planDraftNodes(fallbackSaved, available)
        val fallbackBackups = Automation.planBackups(fallbackDraft, "b", available)
        assertEquals(listOf("a", "c"), fallbackBackups)
        val fallbackTargets = Automation.planTargets(automatic = true, hasBackups = fallbackBackups.isNotEmpty())
        val fallbackResult = Automation.planSave(fallbackSaved, enabled = true, fastest = false, draftNodes = fallbackDraft,
            selected = "b", available = available, plannedTargets = fallbackTargets.targets, planEdited = false)
        assertEquals(listOf("b", "a", "c"), fallbackResult.nodeIDs)
        assertEquals("orderedFallback", fallbackResult.policy)
        assertEquals(listOf("gstatic", "cloudflare"), fallbackResult.targets.map { it.string("id") })
    }

    @Test fun disabledSaveWithInvalidOwnAddressKeepsSavedTargetsAndValidates() {
        val available = setOf("a", "b")
        val catalog = Catalog(obj("selectedNodeId" to "a", "subscriptions" to JSONArray(listOf(
            obj("id" to "s", "nodes" to JSONArray(listOf(
                obj("id" to "a", "format" to "xrayProfile"),
                obj("id" to "b", "format" to "xrayProfile"),
            ))),
        ))))
        val savedTarget = target("own-1", "https://saved.example/204")
        val saved = Automation.defaults().put("enabled", true).put("policy", "fixed")
            .put("subscriptionID", "s").put("nodeIDs", JSONArray(listOf("a")))
            .put("targets", JSONArray(listOf(savedTarget)))

        for (invalidPrimary in listOf(
            target("own-1", "", 204, ""),
            target("own-1", "https://new.example/204", "abc", ""),
            target("own-1", "https:/example.com/", 204, ""),
        )) {
            val planned = Automation.planTargets(automatic = false, hasBackups = false, primary = invalidPrimary)
            val result = Automation.planSave(saved, enabled = false, fastest = false, draftNodes = emptyList(),
                selected = "a", available = available, plannedTargets = planned.targets, planEdited = true)
            assertEquals(listOf("https://saved.example/204"), result.targets.map { it.string("url") })
            val config = obj("schemaVersion" to 1, "enabled" to false, "policy" to result.policy, "subscriptionID" to "s",
                "nodeIDs" to JSONArray(result.nodeIDs), "targets" to JSONArray(result.targets))
            Automation.validate(config, catalog)
        }

        // While enabled, an invalid own address is still passed through so validation refuses it.
        val invalidWhileEnabled = Automation.planTargets(automatic = false, hasBackups = false, primary = target("own-1", "", 204, ""))
        val enabledResult = Automation.planSave(saved, enabled = true, fastest = false, draftNodes = emptyList(),
            selected = "a", available = available, plannedTargets = invalidWhileEnabled.targets, planEdited = true)
        assertEquals(listOf(""), enabledResult.targets.map { it.string("url") })
        val enabledConfig = obj("schemaVersion" to 1, "enabled" to true, "policy" to enabledResult.policy, "subscriptionID" to "s",
            "nodeIDs" to JSONArray(enabledResult.nodeIDs), "targets" to JSONArray(enabledResult.targets))
        assertEquals("invalid_automation", (runCatching { Automation.validate(enabledConfig, catalog) }.exceptionOrNull() as? AppFailure)?.code)
    }
}
