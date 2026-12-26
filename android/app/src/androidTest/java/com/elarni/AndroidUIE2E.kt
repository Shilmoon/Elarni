package com.elarni

import android.content.Intent
import android.net.Uri
import android.view.accessibility.AccessibilityNodeInfo
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.junit4.accessibility.disableAccessibilityChecks
import androidx.compose.ui.test.junit4.accessibility.enableAccessibilityChecks
import com.google.android.apps.common.testing.accessibility.framework.AccessibilityCheckResult
import com.google.android.apps.common.testing.accessibility.framework.integrations.AccessibilityViewCheckException
import com.google.android.apps.common.testing.accessibility.framework.integrations.espresso.AccessibilityValidator
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.height
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.*
import org.junit.Assert.*
import java.io.File
import kotlin.math.abs

/** Form/save/review behavior through the production Compose and catalog boundaries. */
class AndroidUIE2E {
    @get:Rule(order = 0) val battery = BatteryExemption()
    @get:Rule(order = 1) val ui = createAndroidComposeRule<MainActivity>()
    private lateinit var launchIntent: Intent
    private val repo get() = ui.activity.repository
    private fun call(command: String, args: JSONObject = JSONObject()) = runBlocking { repo.execute(command, args) }
    private fun snapshot() = Catalog(call("read"))
    private fun dismissKeyboard() {
        // Dismiss the native IME before scrolling to a button; inset animation
        // after text input/recreation otherwise moves its touch coordinates.
        // Compose dialogs own a separate window, so the Activity token cannot
        // dismiss their IME. Native Back dismisses it without closing the dialog.
        fun imeVisible() = ui.activity.window.decorView.rootWindowInsets?.isVisible(android.view.WindowInsets.Type.ime()) == true
        ui.runOnUiThread {
            val focus = ui.activity.currentFocus ?: ui.activity.window.decorView
            ui.activity.getSystemService(android.view.inputmethod.InputMethodManager::class.java)
                .hideSoftInputFromWindow(focus.windowToken, 0)
            focus.clearFocus()
        }
        // A dialog's IME can still be animating in when this starts, so Back goes out whenever it shows.
        // Its hide animation is far shorter than a second; one Back per second never closes the dialog.
        var back = 0L
        ui.waitUntil(5000) {
            val visible = imeVisible()
            if (visible && android.os.SystemClock.uptimeMillis() - back >= 1000 && ui.onAllNodes(isDialog()).fetchSemanticsNodes().isNotEmpty()) {
                back = android.os.SystemClock.uptimeMillis()
                InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK)
            }
            !visible
        }
    }
    private fun click(text: String) {
        dismissKeyboard()
        // A disabled control keeps its click action but ignores the tap: editors disable theirs while the
        // repository is busy, as it is while a command or a subscription refresh runs.
        val match = hasText(text) and hasClickAction() and isEnabled()
        // A menu composes its items a frame or more after the click that opened it: look again before
        // scrolling the list for a node that is not there yet.
        try {
            ui.waitUntil(5000) {
                ui.onAllNodes(match).fetchSemanticsNodes().isNotEmpty() ||
                    runCatching { ui.onNode(hasScrollToIndexAction()).performScrollToNode(match) }.isSuccess
            }
        } catch (error: ComposeTimeoutException) { throw AssertionError("No enabled clickable \"$text\" on screen or in its list", error) }
        if (ui.onAllNodes(match and hasAnyAncestor(hasScrollAction())).fetchSemanticsNodes().isNotEmpty()) ui.onNode(match).performScrollTo()
        ui.waitForIdle()
        ui.onNode(match).assertIsDisplayed().performClick()
    }
    // On a phone-width screen New profile is an icon button with a content description; on wider screens it keeps its text.
    private fun clickNewProfile() {
        dismissKeyboard()
        val match = (hasText("New profile") or hasContentDescription("New profile")) and hasClickAction() and isEnabled()
        ui.waitUntil(5000) { ui.onAllNodes(match).fetchSemanticsNodes().isNotEmpty() }
        ui.onNode(match).assertIsDisplayed().performClick()
    }
    /** New profile's dialog, which asks only for a name: types [name] when given, then Create. No editor opens. */
    private fun createProfile(name: String? = null) {
        ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-new-profile-name").fetchSemanticsNodes().isNotEmpty() }
        if (name != null) ui.onNodeWithTag("routing-new-profile-name").performTextReplacement(name)
        ui.onNodeWithTag("routing-new-profile-create").performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-new-profile-name").fetchSemanticsNodes().isEmpty() }
        ui.onNodeWithTag("routing-editor").assertDoesNotExist()
    }
    /** Shows the routing profile [name] on the Routing tab, picked from its sheet; [line] is what the sheet says under the name. */
    private fun viewRouting(name: String, line: String? = null) {
        ui.onNode(hasText("Routing") and hasClickAction()).performClick()
        ui.onNode(hasScrollToIndexAction()).performScrollToIndex(0)
        ui.onNodeWithTag("routing-profile-picker").performClick()
        val item = hasText(name) and hasAnyAncestor(hasTestTag("routing-picker-sheet")) and hasClickAction()
        ui.waitUntil(5000) { ui.onAllNodes(item).fetchSemanticsNodes().isNotEmpty() }
        if (line != null) ui.waitUntil(5000) { ui.onAllNodes(item and hasText(line)).fetchSemanticsNodes().isNotEmpty() }
        ui.onNode(item).performScrollTo().performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-picker-sheet").fetchSemanticsNodes().isEmpty() }
    }
    /** Opens [item] in the Routing tab's menu of the profile it shows. */
    private fun routingMenu(item: String) {
        ui.onNodeWithTag("routing-actions").performClick()
        click(item)
    }
    // The routing editor saves from its top bar and closes once the profile is stored.
    private fun saveRoutingEditor() {
        dismissKeyboard()
        ui.onNodeWithTag("routing-editor-save").performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-editor").fetchSemanticsNodes().isEmpty() }
    }
    // Adds [rule] to [group]'s rules with the group's "+ Add"; the sheet explains it before it is added.
    private fun addRule(group: String, rule: String) {
        ui.onNode(hasScrollToIndexAction() and hasAnyAncestor(hasTestTag("routing-editor"))).performScrollToNode(hasTestTag("routing-editor-add:$group"))
        ui.onNodeWithTag("routing-editor-add:$group").performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-add-field").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithTag("routing-add-field").performTextInput(rule)
        ui.waitUntil(10_000) { ui.onAllNodesWithTag("routing-add-explain").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithTag("routing-add-confirm").performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-add-sheet").fetchSemanticsNodes().isEmpty() }
    }
    // A setting shows its value on a row; the row's dialog edits it.
    private fun editSetting(title: String, value: String) {
        click(title)
        ui.onNode(hasSetTextAction() and hasAnyAncestor(isDialog())).performTextReplacement(value)
        click("OK")
    }
    private fun systemClick(text: String) {
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        try {
            ui.waitUntil(10_000) {
                // A title can repeat the text of the item to click (DocumentsUI's "Downloads"), so try each match.
                automation.rootInActiveWindow?.findAccessibilityNodeInfosByText(text).orEmpty().filter {
                    it.text?.toString().equals(text, ignoreCase = true) || it.contentDescription?.toString().equals(text, ignoreCase = true)
                }.any { node ->
                    // DocumentsUI's accessibility delegate exposes ACTION_CLICK even
                    // when the underlying document row has isClickable=false (API 30).
                    generateSequence(node) { it.parent }.firstOrNull { target ->
                        target.actionList.any { it.id == AccessibilityNodeInfo.ACTION_CLICK }
                    }?.performAction(AccessibilityNodeInfo.ACTION_CLICK) == true
                }
            }
        } catch (error: androidx.compose.ui.test.ComposeTimeoutException) {
            // Name what the system window showed instead.
            fun texts(node: AccessibilityNodeInfo?): List<String> = if (node == null) emptyList() else
                listOfNotNull(node.text?.toString(), node.contentDescription?.toString()).filter(String::isNotBlank) +
                    (0 until node.childCount).flatMap { texts(node.getChild(it)) }
            val root = automation.rootInActiveWindow
            throw AssertionError("\"$text\" was not clickable in ${root?.packageName}: ${texts(root).take(40)}", error)
        }
    }
    @Before fun prepare() {
        launchIntent = Intent(ui.activity.intent)
        assertTrue(BuildConfig.DEBUG && android.os.Build.MODEL.contains("sdk_gphone"))
        ui.waitUntil(10_000) { !repo.state.value.loading }
        repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
        call("reject")
        snapshot().routes.forEach { call("deleteRouting", obj("id" to it.getString("id"))) }
        snapshot().policyGroups.forEach { call("deletePolicyGroup", obj("id" to it.getString("id"))) }
        snapshot().sources.forEach { call("deleteSource", obj("id" to it.getString("id"))) }
        // Defaults hold no Custom DNS; a draft one test saved would outlive the merge.
        call("settings", obj("settings" to Settings.defaults().put("customDNS", JSONObject.NULL)))
        // Home remembers its closed groups; each test starts with all of them open.
        ui.activity.getSharedPreferences("ui", android.content.Context.MODE_PRIVATE).edit().remove("closedGroups").commit()
        // The QR screen's live scanner needs the camera. A grant leaves the app running; a revoke would end it.
        InstrumentationRegistry.getInstrumentation().uiAutomation.grantRuntimePermission(ui.activity.packageName, android.Manifest.permission.CAMERA)
        if (ui.onAllNodesWithText("Country").fetchSemanticsNodes().isNotEmpty() && ui.onAllNodesWithText("Sort").fetchSemanticsNodes().isNotEmpty())
            ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        listOf("Home", "Subscriptions", "Routing", "Settings").forEach { tab ->
            ui.onNode(hasText(tab) and hasClickAction()).performClick()
            repeat(8) { if (ui.onAllNodesWithContentDescription("Back").fetchSemanticsNodes().isNotEmpty()) ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() } }
        }
        ui.onNode(hasText("Home") and hasClickAction()).performClick()
        ui.onAllNodesWithContentDescription("Dismiss").fetchSemanticsNodes().takeIf { it.isNotEmpty() }?.let { ui.onNodeWithContentDescription("Dismiss").performClick() }
        // The transfer check's targets are public CDNs; no test here checks transfers.
        TransferCheck.targets = JSONArray()
    }
    @After fun cleanup() {
        TransferCheck.targets = TransferCheck.defaultTargets
        ui.runOnUiThread { ui.activity.intent = launchIntent }
        repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
    }

    @Test fun routingDraftSurvivesRotationAndDuplicate() {
        call("import", obj("text" to "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:18080?encryption=none#UI%20fixture"))
        call("select", obj("id" to snapshot().nodes.single().getString("id")))
        call("saveRouting", obj("text" to obj("Name" to "Editor fixture", "RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1", "DomesticDNSType" to "DoU", "DomesticDNSIP" to "8.8.8.8").toString()))
        val id = snapshot().routes.single().getString("id")
        val source = snapshot().sources.single()
        assertEquals(0, snapshot().assignments.length())
        ui.onNode(hasText("Routing") and hasClickAction()).performClick()
        // The chosen server's subscription runs no profile; the sheet lists the one there is.
        ui.onNode(hasTestTag("routing-profile-picker") and hasText("No custom routing")).assertExists()
        viewRouting("Editor fixture", "Custom · no rules · not used")
        ui.onNodeWithTag("routing-viewing").assertExists()
        routingMenu("Profile details")
        ui.onNodeWithText("Not assigned").assertExists()
        click("Assign to subscription")
        ui.onNodeWithText(source.getString("name")).performClick()
        ui.waitUntil(5000) { snapshot().assignments.string(source.getString("id")) == id }
        ui.onNodeWithText("Assigned to ${source.getString("name")}").assertExists()
        click("Edit routing and DNS")
        click("DNS")
        click("Add address")
        ui.onNodeWithText("Hostname").performScrollTo().performTextInput("fixture.test")
        ui.onNodeWithText("IPv4 or IPv6 address").performScrollTo().performTextInput("192.0.2.81")
        ui.activityRule.scenario.recreate()
        ui.onNodeWithText("Hostname").performScrollTo().assertTextContains("fixture.test")
        ui.onNodeWithText("IPv4 or IPv6 address").performScrollTo().assertTextContains("192.0.2.81")
        assertFalse(snapshot().route(id).mapObject("profile").mapObject("DnsHosts").has("fixture.test"))
        saveRoutingEditor()
        ui.waitUntil(5000) { snapshot().route(id).mapObject("profile").mapObject("DnsHosts").string("fixture.test") == "192.0.2.81" }
        click("Duplicate")
        ui.waitUntil(5000) { snapshot().routes.size == 2 }
        val copy = snapshot().routes.single { it.string("id") != id }
        assertEquals("Editor fixture copy", copy.string("name"))
        assertEquals("192.0.2.81", copy.mapObject("profile").mapObject("DnsHosts").string("fixture.test"))
        assertEquals(id, snapshot().assignments.getString(snapshot().sources.single().getString("id")))
    }

    // With no routing profile yet, a subscription's routing choice and Settings > DNS offer New profile. Each adds one
    // more profile and assigns none; the subscription asks only for its name, Settings opens it on its DNS.
    @Test fun emptyRoutingChoicesOfferNewProfile() {
        call("import", obj("text" to "socks://127.0.0.1:1080#Fixture"))
        val source = snapshot().sources.single()
        ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
        click(source.string("name"))
        click("New profile")
        createProfile()
        ui.waitUntil(5000) { snapshot().routes.size == 1 }
        assertEquals("My routing", snapshot().routes.single().string("name"))
        assertEquals("", snapshot().assignments.string(source.string("id")))
        // Once there is one, the choice offers it instead.
        ui.onNode(hasText("New profile") and hasClickAction()).assertDoesNotExist()
        // The Routing tab shows it, though no subscription runs it.
        ui.onNode(hasText("Routing") and hasClickAction()).performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-actions").fetchSemanticsNodes().isNotEmpty() }
        ui.onNode(hasTestTag("routing-profile-picker") and (hasText("My routing") or hasAnyDescendant(hasText("My routing")))).assertExists()

        call("deleteRouting", obj("id" to snapshot().routes.single().string("id")))
        call("settings", obj("settings" to obj("profileDNSMode" to "routing")))
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("DNS")
        click("New profile")
        ui.onNodeWithTag("routing-editor").assertExists()
        ui.onNodeWithText("Add address").assertExists()
        saveRoutingEditor()
        ui.waitUntil(5000) { snapshot().routes.size == 1 }
        assertEquals("", snapshot().assignments.string(source.string("id")))
    }

    // Custom DNS needs no server or profile: Settings > DNS's tile and the Routing tab's DNS card open one editor. Back drops
    // its draft, a draft the tunnel could not read is refused with nothing saved, and Save stores it and chooses it.
    @Test fun customDnsWorksWithoutAServerOrProfile() {
        fun customDns() = snapshot().settings.optJSONObject("customDNS")
        fun leaveEditor() {
            dismissKeyboard()
            ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
            click("Discard")
            ui.waitUntil(5000) { ui.onAllNodesWithTag("custom-dns-editor").fetchSemanticsNodes().isEmpty() }
        }
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("DNS")
        ui.onNodeWithTag("settings-custom-dns").performScrollTo().assert(hasText("Not set up yet", substring = true))
        ui.onNodeWithTag("settings-custom-dns").performClick()
        ui.onNodeWithTag("custom-dns-scope").assertExists()
        ui.onNodeWithTag("routing-dns-ip:0").performTextReplacement("203.0.113.53")
        leaveEditor()
        assertNull(customDns())
        assertEquals("inherit", snapshot().settings.string("profileDNSMode"))

        ui.onNodeWithTag("settings-custom-dns").performScrollTo().performClick()
        ui.onNodeWithTag("routing-dns-ip:0").assertTextContains("1.1.1.1")
        ui.onNodeWithTag("routing-host-add").performScrollTo().performClick()
        ui.onNodeWithTag("routing-host:0").performTextInput("fixture.test")
        ui.onNodeWithTag("routing-host-address:0").performTextInput("not-an-address")
        dismissKeyboard()
        ui.onNodeWithTag("routing-editor-save").performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-editor-error").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithTag("custom-dns-editor").assertExists()
        assertNull(customDns())
        assertEquals("inherit", snapshot().settings.string("profileDNSMode"))

        ui.onNodeWithTag("routing-host-remove:0").performScrollTo().performClick()
        ui.onNodeWithTag("routing-dns-ip:0").performScrollTo().performTextReplacement("203.0.113.53")
        dismissKeyboard()
        ui.onNodeWithTag("routing-editor-save").performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithTag("custom-dns-editor").fetchSemanticsNodes().isEmpty() }
        assertEquals("custom", snapshot().settings.string("profileDNSMode"))
        assertEquals("203.0.113.53", customDns()?.string("RemoteDNSIP"))
        assertTrue(snapshot().routes.isEmpty())
        ui.onNodeWithTag("settings-custom-dns").performScrollTo().assert(hasText("203.0.113.53 · UDP, 1.1.1.1 · UDP", substring = true))

        // Back on Settings > DNS, the previous source is one pick away, and the resolvers stay as a draft.
        click("DNS override")
        click("Provider profile")
        click("Save")
        ui.waitUntil(5000) { snapshot().settings.string("profileDNSMode") == "inherit" }
        assertEquals("203.0.113.53", customDns()?.string("RemoteDNSIP"))
        // The Routing tab says which DNS is in force and opens the same editor.
        call("settings", obj("settings" to obj("profileDNSMode" to "custom")))
        ui.onNode(hasText("Routing") and hasClickAction()).performClick()
        ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasTestTag("routing-dns"))
        ui.onNodeWithTag("routing-dns-custom-summary", useUnmergedTree = true).assertTextContains("203.0.113.53 · UDP, 1.1.1.1 · UDP")
        ui.onNodeWithTag("routing-dns-edit-profile").assertDoesNotExist()
        ui.onNodeWithTag("routing-dns-custom").performClick()
        ui.onNodeWithTag("routing-dns-ip:0").assertTextContains("203.0.113.53")
        ui.onNodeWithTag("routing-dns-ip:0").performTextReplacement("203.0.113.54")
        dismissKeyboard()
        ui.onNodeWithTag("routing-editor-save").performClick()
        ui.waitUntil(5000) { customDns()?.string("RemoteDNSIP") == "203.0.113.54" }
        ui.onNodeWithTag("routing-dns").assertExists()
    }

    @Test fun rawRoutingSaveUsesVisibleTextAndRefreshesForm() {
        ui.onNode(hasText("Routing") and hasClickAction()).performClick()
        clickNewProfile()
        // Without a name there is nothing to create.
        ui.onNodeWithTag("routing-new-profile-name").performTextReplacement(" ")
        ui.onNodeWithTag("routing-new-profile-create").assertIsNotEnabled()
        createProfile("JSON fixture")
        ui.waitUntil(5000) { snapshot().routes.isNotEmpty() }
        // The Routing tab stays, showing the profile just made.
        ui.waitUntil(5000) { ui.onAllNodes(hasText("JSON fixture")).fetchSemanticsNodes().isNotEmpty() }
        viewRouting("JSON fixture"); routingMenu("Edit JSON")
        val jsonField = ui.onNode(hasText("Routing JSON") and hasSetTextAction())
        val defaults = JSONObject(jsonField.fetchSemanticsNode().config[androidx.compose.ui.semantics.SemanticsProperties.EditableText].text)
        assertEquals("block-direct-proxy", defaults.string("RouteOrder"))
        assertEquals("AsIs", defaults.string("DomainStrategy"))
        assertEquals("1.1.1.1", defaults.string("DomesticDNSIP"))
        val profile = obj("Name" to "JSON fixture", "RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1", "DomesticDNSType" to "DoU", "DomesticDNSIP" to "8.8.8.8", "DirectSites" to JSONArray(listOf("domain:example.test")))
        profile.put("Name", "Saved raw fixture")
        jsonField.performTextReplacement(profile.toString())
        click("Save")
        ui.waitUntil(5000) { snapshot().routes.singleOrNull()?.string("name") == "Saved raw fixture" }
        // The Rules card opens the editor of the profile shown.
        ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasTestTag("routing-step-rules"))
        ui.onNodeWithTag("routing-step-rules").performClick()
        ui.waitUntil(5000) { ui.onAllNodes(hasTestTag("routing-editor-chip:direct:domain:example.test") and hasAnyAncestor(hasTestTag("routing-editor-group:direct"))).fetchSemanticsNodes().isNotEmpty() }
        click("Advanced")
        ui.onNodeWithText("Profile name").assertTextContains("Saved raw fixture")
    }

    @Test fun controlLinksAndDiagnosticScreens() {
        val launch = Intent(ui.activity.intent)
        fun send(value: String) { ui.runOnUiThread { ui.activity.startActivity(Intent(ui.activity, MainActivity::class.java).setAction(Intent.ACTION_VIEW).setData(Uri.parse(value))) } }
        send("elarni://status")
        ui.waitUntil(5000) { ui.activity.intent.dataString == "elarni://status" }
        ui.waitUntil(5000) { ui.onAllNodesWithText("Connection: disconnected").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithText("Connection: disconnected").assertExists()
        ui.onNodeWithContentDescription("Dismiss").performClick()
        assertNull(ui.activity.interaction.incoming)
        // The snackbar relaunches only when its notice key changes; let the UI see the dismissal first.
        ui.waitUntil(5000) { ui.activity.interaction.notice == null && ui.onAllNodesWithText("Connection: disconnected").fetchSemanticsNodes().isEmpty() }
        val primary = Intent(Intent.ACTION_VIEW, Uri.parse("elarni://status")).addCategory(Intent.CATEGORY_BROWSABLE)
        assertTrue(ui.activity.packageManager.queryIntentActivities(primary, 0).any { it.activityInfo.packageName == ui.activity.packageName })
        send("elarni://status")
        ui.waitUntil(5000) { ui.activity.intent.dataString == "elarni://status" }
        ui.waitUntil(5000) { ui.onAllNodesWithText("Connection: disconnected").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithContentDescription("Dismiss").performClick()
        assertNull(ui.activity.interaction.incoming)
        send("happ://close/")
        ui.waitUntil(5000) { ui.activity.intent.dataString == "happ://close/" }
        assertNull(ui.activity.interaction.incoming)
        // Links ask before stopping or importing; Cancel leaves everything alone.
        ui.waitUntil(5000) { ui.onAllNodesWithText("A link asks Elarni to disconnect.").fetchSemanticsNodes().isNotEmpty() }
        ui.onNode(hasText("Cancel") and hasAnyAncestor(isDialog())).performClick()
        assertFalse(ui.activity.interaction.linkStop)
        // A link that adds nothing is refused without a question.
        send("elarni://connect?unexpected=1")
        ui.waitUntil(5000) { repo.state.value.error == "unsupported_profile" }
        assertNull(ui.activity.interaction.linkImport)
        assertNull(ui.activity.interaction.incoming)
        assertTrue(snapshot().nodes.isEmpty())
        ui.onNodeWithText("Link or configuration").assertDoesNotExist()
        ui.onNodeWithContentDescription("Dismiss").performClick()
        ui.runOnUiThread { ui.activity.intent = launch }
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        // The system pages read outside the repository's lock, so nothing marks them busy: wait for what they show.
        click("System info")
        ui.waitUntil(5000) { ui.onAllNodesWithText(BuildConfig.VERSION_NAME).fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithText("Elarni").assertExists()
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        click("Route table")
        val network = call("routeTable").objects("networks").first()
        val label = "${network.string("interface")} · ${if (network.optBoolean("vpn")) "VPN" else "Physical network"}"
        ui.waitUntil(5000) { ui.onAllNodesWithText(label).fetchSemanticsNodes().isNotEmpty() }
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        click("Backup and repair"); click("Troubleshooting")
        click("Reset connection")
        ui.onNodeWithText("Reset connection?").assertExists()
        ui.onNodeWithText("Connection reset. Tap Connect when you are ready.").assertDoesNotExist()
        ui.onNode(hasText("Reset") and hasAnyAncestor(isDialog())).performClick()
        ui.waitUntil(5000) { !repo.state.value.busy }
        assertEquals("disconnected", repo.state.value.connection)
        ui.onAllNodesWithContentDescription("Dismiss").fetchSemanticsNodes().takeIf { it.isNotEmpty() }?.let { ui.onNodeWithContentDescription("Dismiss").performClick() }
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        ui.onNodeWithText("Create encrypted backup").assertExists()
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        click("General")
        click("Licenses and notices")
        ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasText("Copyright 2026 Elarni contributors", substring = true))
        click("Android components")
        ui.waitUntil(5000) { ui.onAllNodesWithText("Android runtime components", substring = true).fetchSemanticsNodes().isNotEmpty() }
        val notices = ui.activity.assets.open("OPEN_SOURCE_NOTICES").bufferedReader().use { it.readText() }
        assertTrue(notices.contains("Stephen Colebourne & Michael Nascimento Santos"))
        assertTrue(notices.contains("Boost Software License - Version 1.0"))
    }

    // The core runs in this process: the screen shows its redacted lines at the saved level and shares them as a file.
    @Test fun aLinkIsAskedAboutByWhatItAddsAndFromWhere() {
        val launch = Intent(ui.activity.intent)
        fun shows(text: String) = ui.waitUntil(5000) { ui.onAllNodes(hasText(text) and hasAnyAncestor(isDialog())).fetchSemanticsNodes().isNotEmpty() }
        fun ask(link: String, title: String) {
            ui.runOnUiThread { ui.activity.startActivity(Intent(ui.activity, MainActivity::class.java).setAction(Intent.ACTION_VIEW).setData(Uri.parse(link))) }
            shows(title)
        }
        fun answer(button: String) {
            ui.onNode(hasText(button) and hasAnyAncestor(isDialog())).performClick()
            ui.waitUntil(5000) { ui.onAllNodes(isDialog()).fetchSemanticsNodes().isEmpty() }
        }
        HTTPFixture().use { feed ->
            val address = feed.url.removeSuffix("/feed")
            ask("happ://add/${feed.url}#Official", "Add this subscription?")
            shows(address)
            ui.onAllNodesWithText("Official", substring = true).assertCountEquals(0)
            answer("Cancel")
            assertTrue(snapshot().sources.isEmpty())
            assertEquals("Nothing is downloaded before the answer", 0, feed.requests.get())
        }
        ask("happ://add/https://b%D0%BEvpn.example/feed", "Add this subscription?")
        shows("xn--bvpn-55d.example"); shows("Lookalike address")
        shows("Looks like “bоvpn.example” but is a different address.")
        answer("Cancel")
        val server = "vless://00000000-0000-4000-8000-000000000001@de1.bovpn.example:443?encryption=none&security=tls&sni=front.example#DE%20Frankfurt"
        ask(server, "Add this server?")
        shows("de1.bovpn.example"); shows("VLESS · DE Frankfurt")
        answer("Cancel")
        assertTrue(snapshot().nodes.isEmpty())
        ask("happ://routing/off", "Turn off the routing profile?")
        shows("Turn off")
        answer("Cancel")
        ask(server, "Add this server?")
        answer("Add")
        ui.waitUntil(10_000) { snapshot().nodes.map { it.string("name") } == listOf("DE Frankfurt") }
        assertNull(ui.activity.interaction.linkImport)
        assertNull(ui.activity.interaction.incoming)
        ui.runOnUiThread { ui.activity.intent = launch }
    }

    @Test fun coreLogFollowsTheChosenLevelAndShares() {
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("Backup and repair"); click("Logs")
        click("Level"); click("Debug")
        ui.waitUntil(5000) { snapshot().settings.getString("logLevel") == "debug" && Native.call("readLogs").getString("level") == "debug" }
        assertFalse("The running core does not read the log level", Settings.runtime(snapshot().settings).has("logLevel"))
        val before = Native.call("readLogs").getLong("last")
        Native.call("runXrayFromJson", obj("configJSON" to obj("outbounds" to JSONArray(listOf(obj("protocol" to "freedom")))).toString()))
        try {
            ui.waitUntil(5000) { Native.call("readLogs", obj("after" to before)).objects("entries").any { it.string("text").endsWith(" started") } }
        } finally { Native.call("stopXray") }
        val shared = java.io.File(ui.activity.cacheDir, "shared/elarni-log.txt").apply { delete() }
        ui.waitUntil(5000) { ui.onAllNodesWithText(" started", substring = true).fetchSemanticsNodes().isNotEmpty() }
        click("Share")
        ui.waitUntil(5000) { shared.exists() }
        val text = shared.readText()
        assertTrue(text, text.startsWith("Elarni log, level debug\n") && text.lines().any { it.endsWith(" started") })
        // The file is written before the chooser opens; Back must reach the chooser, not this screen.
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        ui.waitUntil(10_000) { automation.rootInActiveWindow?.packageName.let { it != null && it != ui.activity.packageName } }
        automation.performGlobalAction(android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_BACK)
        ui.waitUntil(10_000) { automation.rootInActiveWindow?.packageName == ui.activity.packageName && ui.activity.hasWindowFocus() }
        click("Level"); click("Off")
        ui.waitUntil(5000) { Native.call("readLogs").getString("level") == "none" }
        assertEquals("none", snapshot().settings.getString("logLevel"))
        ui.onNodeWithText("Logging is off. Choose a level to record the core log.").assertIsDisplayed()
    }

    // The feed is the user's: off by default in debug builds (release builds read Elarni's releases) and https only. Its notice installs nothing, and Not now hides that version.
    @Test fun updateNoticeFollowsTheFeedTheUserSets() {
        val fetched = java.util.concurrent.CopyOnWriteArrayList<String>()
        val network = UpdateCheck.check
        // The real check reaches checkUpdate in the core, which refuses a loopback feed instead of reading it.
        val reply = runCatching { network("https://127.0.0.1:9/feed.json") }.exceptionOrNull()
        assertTrue("$reply", reply is AppFailure)
        UpdateCheck.check = { url ->
            fetched.add(url)
            obj("version" to "999.0.0", "url" to "https://mirror.example/elarni/", "newer" to true)
        }
        val prefs = ui.activity.getSharedPreferences("ui", android.content.Context.MODE_PRIVATE)
        prefs.edit().remove("dismissedUpdate").commit()
        try {
            ui.waitForIdle()
            assertTrue(fetched.isEmpty())
            ui.onNode(hasText("Settings") and hasClickAction()).performClick()
            click("General")
            editSetting("Update feed", "http://mirror.example/feed.json")
            click("Save")
            ui.waitUntil(5000) { ui.onAllNodesWithText("Use an https:// address for the update feed, or leave it empty.").fetchSemanticsNodes().isNotEmpty() }
            assertEquals("", snapshot().settings.getString("updateFeedURL"))
            // The error stays until dismissed and covers Save.
            ui.onNodeWithContentDescription("Dismiss").performClick()
            editSetting("Update feed", "https://mirror.example/feed.json")
            click("Save")
            ui.waitUntil(5000) { snapshot().settings.getString("updateFeedURL") == "https://mirror.example/feed.json" }
            assertFalse("The running core does not read the feed", Settings.runtime(snapshot().settings).has("updateFeedURL"))
            ui.onNode(hasText("Home") and hasClickAction()).performClick()
            ui.waitUntil(5000) { ui.onAllNodesWithText("Elarni 999.0.0 is available").fetchSemanticsNodes().isNotEmpty() }
            assertEquals(listOf("https://mirror.example/feed.json"), fetched.toList())
            ui.onNodeWithText("You have ${BuildConfig.VERSION_NAME}", substring = true).assertExists()
            ui.onNode(hasText("Download") and hasClickAction()).assertExists()
            click("Not now")
            ui.onNodeWithText("Elarni 999.0.0 is available").assertDoesNotExist()
            assertEquals("999.0.0", prefs.getString("dismissedUpdate", ""))
            // A new activity keeps that version hidden and does not read the feed again within the day.
            ui.activityRule.scenario.recreate()
            ui.waitForIdle()
            ui.onNodeWithText("Elarni 999.0.0 is available").assertDoesNotExist()
            assertEquals(1, fetched.size)
        } finally { UpdateCheck.check = network }
    }

    // A feed that lists the release's files lets Elarni install it: by itself only with no screen of the app showing, on Install otherwise.
    // A release the core refuses, or Android does, keeps the link to its page.
    @Test fun updateInstallsTheReleaseItsFeedLists() {
        fun reply(version: String) = obj(
            "version" to version,
            "url" to "https://github.com/o/elarni/releases/tag/v$version",
            "newer" to true,
            "assets" to JSONArray().put(obj(
                "name" to "Elarni-$version-1-android-arm64.apk",
                "url" to "https://github.com/o/elarni/releases/download/v$version/Elarni-$version-1-android-arm64.apk"
            ))
        )
        val app = ui.activity.application as ElarniApplication
        val prefs = ui.activity.getSharedPreferences("ui", android.content.Context.MODE_PRIVATE)
        // The mark that brings the connection back counts once, and only for the update it was set for.
        prefs.edit().putLong("reconnectAfterUpdate", System.currentTimeMillis()).commit()
        assertTrue(UpdateCheck.reconnects(app)); assertFalse(UpdateCheck.reconnects(app))
        prefs.edit().putLong("reconnectAfterUpdate", System.currentTimeMillis() - 3_600_000).commit()
        assertFalse(UpdateCheck.reconnects(app))
        prefs.edit().remove("dismissedUpdate").remove("failedUpdate").commit()
        val (network, download, install) = Triple(UpdateCheck.check, UpdateCheck.download, UpdateCheck.install)
        val (allowed, unmetered) = UpdateCheck.allowed to UpdateCheck.unmetered
        // The real downloadUpdate reports a permanent refusal as {"refused": ...} so Native.call does not mask it.
        val probeDirectory = File(app.cacheDir, "update-refusal-check")
        try { assertEquals("update_unsigned", download(JSONArray(), probeDirectory).string("refused")) }
        finally { probeDirectory.deleteRecursively() }
        val downloads = java.util.concurrent.CopyOnWriteArrayList<String>()
        val installs = java.util.concurrent.CopyOnWriteArrayList<Boolean>()
        val version = java.util.concurrent.atomic.AtomicReference("998.0.0")
        UpdateCheck.check = { reply(version.get()) }
        UpdateCheck.download = { assets, directory ->
            val name = assets.getJSONObject(0).getString("name")
            downloads.add(name)
            if (version.get() != "998.0.0") obj("refused" to "update_signature_invalid")
            else {
                directory.mkdirs(); File(directory, name).writeText("apk")
                obj("version" to version.get(), "name" to name)
            }
        }
        UpdateCheck.install = { _, apk, quiet -> assertEquals("apk", apk.readText()); installs.add(quiet) }
        UpdateCheck.allowed = { true }; UpdateCheck.unmetered = { false }
        try {
            call("settings", obj("settings" to obj("updateFeedURL" to "https://mirror.example/releases.json")))
            ui.waitUntil(5000) { ui.onAllNodesWithText("Elarni 998.0.0 is available").fetchSemanticsNodes().isNotEmpty() }
            // Automatic updates are on, but nothing is downloaded over a metered network.
            ui.waitForIdle()
            assertTrue(snapshot().settings.getBoolean("autoUpdate")); assertTrue(downloads.isEmpty())
            ui.onNodeWithText("Installing restarts Elarni", substring = true).assertExists()
            click("Install")
            ui.waitUntil(5000) { installs.toList() == listOf(false) }
            assertEquals(listOf("Elarni-998.0.0-1-android-arm64.apk"), downloads.toList())
            ui.waitUntil(5000) { ui.onAllNodesWithText("Installing the update…").fetchSemanticsNodes().isNotEmpty() }
            // No tunnel ran, so none comes back.
            assertFalse(prefs.contains("reconnectAfterUpdate"))
            // Android asked and its user said no: Install is back, and the download is kept.
            UpdateCheck.waiting(app, false)
            ui.waitUntil(5000) { ui.onAllNodes(hasText("Install") and hasClickAction()).fetchSemanticsNodes().isNotEmpty() }
            // By itself Elarni installs only while none of its screens shows, and never with automatic updates off.
            runBlocking { UpdateCheck.prepare(app, true) }
            assertEquals(1, installs.size)
            UpdateCheck.foreground = false
            runBlocking { UpdateCheck.prepare(app, false) }
            assertEquals(1, installs.size)
            runBlocking { UpdateCheck.prepare(app, true) }
            // Before Android 12 every install asks its user, so there Elarni starts none by itself.
            assertEquals(if (android.os.Build.VERSION.SDK_INT >= 31) listOf(false, true) else listOf(false), installs.toList())
            assertEquals(1, downloads.size)
            val started = installs.size
            // Android refused the package: that release goes back to its page, in a later process too.
            UpdateCheck.failed(app)
            ui.waitUntil(5000) { ui.onAllNodesWithText("Android did not install the update. Download it from the release page.").fetchSemanticsNodes().isNotEmpty() }
            ui.onNode(hasText("Download") and hasClickAction()).assertExists()
            assertEquals("998.0.0", prefs.getString("failedUpdate", ""))
            // The answer names its release itself: it may come to a later process, which has read no feed yet.
            UpdateReceiver().onReceive(app, Intent().putExtra(UpdateCheck.VERSION, "998.5.0"))
            assertEquals("998.5.0", prefs.getString("failedUpdate", ""))
            // A release the core refuses is downloaded once, on an unmetered network by itself, clears installable, and keeps the link.
            UpdateCheck.foreground = true; UpdateCheck.unmetered = { true }; version.set("999.5.0")
            call("settings", obj("settings" to obj("updateFeedURL" to "https://mirror.example/other.json")))
            ui.waitUntil(5000) { ui.onAllNodesWithText("Elarni 999.5.0 is available").fetchSemanticsNodes().isNotEmpty() }
            ui.waitUntil(5000) { downloads.size == 2 && ui.onAllNodes(hasText("Download") and hasClickAction()).fetchSemanticsNodes().isNotEmpty() }
            assertFalse(UpdateCheck.installable.value)
            ui.onNode(hasText("Install") and hasClickAction()).assertDoesNotExist()
            runBlocking {
                UpdateCheck.refresh("https://mirror.example/other-again.json")
                UpdateCheck.prepare(app, true)
                UpdateCheck.installNow(app)
            }
            assertFalse(UpdateCheck.installable.value)
            assertEquals(2, downloads.size); assertEquals(started, installs.size)
        } finally {
            UpdateCheck.check = network; UpdateCheck.download = download; UpdateCheck.install = install
            UpdateCheck.allowed = allowed; UpdateCheck.unmetered = unmetered; UpdateCheck.foreground = true
            prefs.edit().remove("failedUpdate").commit()
            java.io.File(app.filesDir, "update").deleteRecursively()
        }
    }

    // Elarni ships no servers, so an empty Home says where one comes from and adds it from there.
    @Test fun emptyHomeWalksThroughTheFirstServer() {
        val steps = hasText("Get connected in three steps")
        ui.onNode(hasScrollToIndexAction()).performScrollToNode(steps)
        ui.onNodeWithText("Elarni has no servers of its own", substring = true).assertExists()
        ui.onNodeWithText("Android asks once to allow the VPN connection", substring = true).assertExists()
        call("settings", obj("settings" to obj("xrayTunEnabled" to false)))
        ui.onNodeWithText("turn on System VPN in Settings", substring = true).assertExists()
        ui.onNode(hasText("Open file") and hasClickAction()).assertExists()
        click("Scan QR code")
        ui.onNodeWithText("Scan a connection QR code").assertExists()
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        ui.runOnIdle { ui.activity.copy("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:18080?encryption=none#Onboarding%20fixture") }
        click("Paste from clipboard")
        ui.waitUntil(10_000) { snapshot().nodes.size == 1 }
        ui.onNode(steps).assertDoesNotExist()
    }

    // The QR screen reads the live camera through the photo decoder, and lets the camera go when it closes.
    @Test fun liveScannerReadsCameraFramesAndImports() {
        val link = "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:18080?encryption=none#Live%20QR"
        val png = android.util.Base64.decode(Native.call("clientQR", obj("text" to link)).getString("png"), android.util.Base64.DEFAULT)
        val code = android.graphics.BitmapFactory.decodeByteArray(png, 0, png.size)
        // A camera frame's luminance plane: rows padded past the width, the code off-center on a gray scene.
        val width = 640; val height = 480; val stride = 704
        fun plane() = ByteArray(stride * (height - 1) + width) { 90 }
        val frame = plane()
        for (y in 0 until code.height) for (x in 0 until code.width)
            frame[(y + 60) * stride + x + 200] = (if (android.graphics.Color.red(code.getPixel(x, y)) > 127) 230 else 20).toByte()
        assertEquals(link, QRFrames.decode(java.nio.ByteBuffer.wrap(frame), stride, width, height))
        assertNull(QRFrames.decode(java.nio.ByteBuffer.wrap(plane()), stride, width, height))
        // The emulated camera shows no code, so the decoder stands in once the screen has been checked.
        val sizes = java.util.concurrent.CopyOnWriteArrayList<Pair<Int, Int>>()
        val accept = java.util.concurrent.atomic.AtomicBoolean(false)
        val decoder = QRFrames.read
        QRFrames.read = { _, _, w, h -> sizes.add(w to h); if (accept.get()) link else null }
        val cameras = ui.activity.getSystemService(android.hardware.camera2.CameraManager::class.java)
        val busy = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        val opened = java.util.concurrent.atomic.AtomicBoolean(false)
        val availability = object : android.hardware.camera2.CameraManager.AvailabilityCallback() {
            override fun onCameraAvailable(id: String) { busy.remove(id) }
            override fun onCameraUnavailable(id: String) { busy.add(id); opened.set(true) }
        }
        cameras.registerAvailabilityCallback(availability, android.os.Handler(android.os.Looper.getMainLooper()))
        try {
            ui.waitForIdle()
            assertTrue("No camera is open before the screen", busy.isEmpty())
            ui.onNodeWithContentDescription("Import profiles").performClick()
            ui.onNode(hasText("Scan QR code") and hasAnyAncestor(isPopup())).performClick()
            ui.waitUntil(15_000) { sizes.size >= 3 }
            assertTrue(sizes.all { (w, h) -> w in 1..1280 && h in 1..960 })
            assertTrue(opened.get())
            ui.onNodeWithContentDescription("Camera preview").assertExists()
            ui.onNodeWithText("Photograph QR").assertExists()
            ui.onNodeWithContentDescription("Choose QR image").assertExists()
            accept.set(true)
            ui.waitUntil(10_000) { snapshot().nodes.size == 1 }
            assertEquals("Live QR", snapshot().nodes.single().string("name"))
            ui.onNodeWithText("Scan a connection QR code").assertDoesNotExist()
            ui.waitUntil(5000) { busy.isEmpty() }
        } finally {
            QRFrames.read = decoder
            cameras.unregisterAvailabilityCallback(availability)
        }
    }

    @Test fun nativeDocumentImportExportAndDraftRotation() {
        val link = "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:18080?encryption=none#Document%20fixture"
        ui.runOnIdle { ui.activity.copy("") }
        ui.onNodeWithContentDescription("Import profiles").performClick()
        // The first-run button behind the menu has the same text.
        ui.onNode(hasText("Paste from clipboard") and hasAnyAncestor(isPopup())).performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithText("The clipboard is empty. Copy a link or configuration first.").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithText("The clipboard is empty. Copy a link or configuration first.").assertExists()
        ui.onNodeWithContentDescription("Dismiss").performClick()
        ui.runOnIdle { ui.activity.copy(link) }
        ui.onNodeWithContentDescription("Import profiles").performClick()
        // The first-run button behind the menu has the same text.
        ui.onNode(hasText("Paste from clipboard") and hasAnyAncestor(isPopup())).performClick()
        ui.waitUntil(10_000) { snapshot().nodes.size == 1 }
        ui.onNodeWithText("Link or configuration").assertDoesNotExist()
        ui.activityRule.scenario.recreate()
        assertEquals("Document fixture", snapshot().nodes.single().string("name"))
        // Another server: a local import skips a server it already has, whatever its name.
        val fileLink = link.replace(":18080?", ":18081?").replace("Document%20fixture", "File%20fixture")
        val name = "elarni-${newId().take(12)}.txt"
        // Create the fixture through the actual document provider. Android 11's
        // Downloads provider does not expose an arbitrary MediaStore insertion in
        // the same way as newer Android releases.
        ui.runOnIdle { ui.activity.save(fileLink, name) }
        systemClick("Save")
        ui.waitUntil(10_000) { ui.activity.interaction.notice == "File saved." }
        ui.onNodeWithContentDescription("Dismiss").performClick()
        ui.onNodeWithContentDescription("Import profiles").performClick()
        click("Open file")
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        ui.waitUntil(5000) { automation.rootInActiveWindow?.packageName?.toString()?.contains("documentsui") == true }
        // The picker shows its window before its list; give the list time before looking elsewhere.
        val listed = runCatching {
            ui.waitUntil(5000) { !automation.rootInActiveWindow?.findAccessibilityNodeInfosByText(name).isNullOrEmpty() }
        }.isSuccess
        if (!listed) {
            systemClick("Show roots")
            systemClick("Downloads")
        }
        systemClick(name)
        ui.waitUntil(10_000) { snapshot().nodes.any { it.string("name") == "File fixture" } }
        ui.onNodeWithText("Link or configuration").assertDoesNotExist()
        val share = call("share", obj("id" to snapshot().nodes.first().getString("id"))).getString("text")
        ui.runOnIdle { ui.activity.save(share, "elarni-export-${newId().take(12)}.txt") }
        systemClick("Save")
        ui.waitUntil(10_000) { ui.activity.interaction.notice == "File saved." }
    }

    // Touch and hold on a subscription, on Home and on Subscriptions, offers the actions of its page; a tap acts as before.
    @Test fun subscriptionMenuOnLongPress() {
        call("import", obj("text" to "socks://127.0.0.1:18120#Menu%20server"))
        val source = snapshot().sources.single().getString("id")
        val inMenu = hasAnyAncestor(hasTestTag("source-menu"))
        ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasTestTag("source-$source"))
        ui.onNodeWithTag("source-$source").performTouchInput { longClick() }
        // A local group has no feed to refresh.
        ui.onNode(hasText("Refresh") and inMenu).assertDoesNotExist()
        listOf("Pin", "Rename", "Share", "Delete group").forEach { ui.onNode(hasText(it) and inMenu).assertExists() }
        ui.onNode(hasText("Pin") and inMenu).performClick()
        ui.waitUntil(5000) { snapshot().source(source).optBoolean("pinned") }
        // The long press did not fold the group: the connection panel names the server, and so does its row.
        ui.onAllNodesWithText("Menu server").assertCountEquals(2)
        ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
        val row = hasText(snapshot().source(source).string("name")) and hasClickAction()
        ui.onNode(row).performTouchInput { longClick() }
        ui.onNode(hasText("Unpin") and inMenu).assertExists()
        ui.onNode(hasText("Rename") and inMenu).performClick()
        ui.onNodeWithText("Name").performTextReplacement("Held group")
        click("Save")
        ui.waitUntil(5000) { snapshot().source(source).string("name") == "Held group" }
        // An app routed through one of its servers follows the routing rules once it is gone, and the dialog says so.
        val app = call("apps").objects("apps").first()
        call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(app.string("package"))),
            "perAppTargets" to obj(app.string("package") to "node:${snapshot().nodes.single().string("id")}"))))
        ui.onNode(hasText("Held group") and hasClickAction()).performTouchInput { longClick() }
        ui.onNode(hasText("Delete group") and inMenu).performClick()
        ui.onNodeWithText("Delete this group and its servers?").assertExists()
        ui.onNode(hasText("Per-app routing sends 1 app through it (${app.string("name")}). That app will follow the routing rules.", substring = true) and hasAnyAncestor(isDialog())).assertExists()
        ui.onNode(hasText("Delete") and hasAnyAncestor(isDialog())).performClick()
        ui.waitUntil(5000) { snapshot().sources.isEmpty() }
        assertEquals("routing", snapshot().settings.getJSONObject("perAppTargets").getString(app.string("package")))
    }

    @Test fun countryGroupsAndServerFilters() {
        val names = listOf("[DE] Frankfurt", "Германия Berlin", "🇳🇱 Amsterdam", "France via Germany", "Stay in touch", "🇪🇺 Europe")
        val links = names.mapIndexed { index, name -> "socks://127.0.0.1:${18100 + index}#${java.net.URLEncoder.encode(name, "UTF-8").replace("+", "%20")}" }
        call("import", obj("text" to links.joinToString("\n")))
        val german = snapshot().nodes.first { it.string("name") == "[DE] Frankfurt" }
        call("favorite", obj("id" to german.getString("id"), "value" to true))
        call("select", obj("id" to snapshot().nodes.first { it.string("name") == "🇳🇱 Amsterdam" }.string("id")))
        val list = ui.onNode(hasScrollToIndexAction())
        // Every subscription and country starts open: a server shows without opening its group.
        val source = snapshot().sources.single().getString("id")
        list.performScrollToNode(hasTestTag("source-$source"))
        list.performScrollToNode(hasText("Germany"))
        list.performScrollToNode(hasText("[DE] Frankfurt"))
        ui.onNodeWithText("[DE] Frankfurt").assertExists()
        list.performScrollToNode(hasText("Германия Berlin"))
        ui.onNodeWithText("Германия Berlin").assertExists()
        list.performScrollToNode(hasText("European Union"))
        list.performScrollToNode(hasText("Europe"))
        ui.onNodeWithText("Europe").assertExists()
        list.performScrollToNode(hasText("Other locations"))
        list.performScrollToNode(hasText("France via Germany"))
        ui.onNodeWithText("France via Germany").assertExists()
        list.performScrollToNode(hasText("Stay in touch"))
        ui.onNodeWithText("Stay in touch").assertExists()
        // Home has no search field or server options; a subscription's server list keeps them.
        ui.onNodeWithText("Search servers").assertDoesNotExist()
        ui.onNodeWithContentDescription("Server options").assertDoesNotExist()
        // A closed country hides its servers and stays closed when the screen is built again.
        list.performScrollToNode(hasText("Netherlands"))
        click("Netherlands")
        ui.onNodeWithText("Amsterdam").assertDoesNotExist()
        ui.activityRule.scenario.recreate()
        ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasText("Netherlands"))
        ui.onNodeWithText("Amsterdam").assertDoesNotExist()
        assertEquals(setOf("$source:NL"), ui.activity.getSharedPreferences("ui", android.content.Context.MODE_PRIVATE).getStringSet("closedGroups", null))
        // By country lists the servers of every subscription under their country, with its own closed groups.
        click("By country")
        ui.onNodeWithTag("source-$source").assertDoesNotExist()
        ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasText("Amsterdam"))
        ui.onNodeWithText("Amsterdam").assertExists()
        click("All")
        // A closed subscription hides its countries.
        ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasTestTag("source-$source"))
        ui.onNodeWithTag("source-$source").performClick()
        ui.onNodeWithText("Germany").assertDoesNotExist()
        ui.onNodeWithTag("source-$source").performClick()
        ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasText("Germany"))
        // Favorites are one list: no subscription or country above a server, which shows its flag itself.
        click("Favorites")
        ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasText("[DE] Frankfurt"))
        ui.onNodeWithText("[DE] Frankfurt").assertExists()
        ui.onNodeWithText("Other locations").assertDoesNotExist()
        ui.onNodeWithText("Germany").assertDoesNotExist()
        ui.onNodeWithTag("source-$source").assertDoesNotExist()
        ui.onNodeWithTag("server-flag-DE", useUnmergedTree = true).assertExists()
        ui.onNodeWithText("Recent").assertDoesNotExist()
        // A subscription's server list keeps the search, which finds a country by its name.
        call("renameSource", obj("id" to source, "name" to "Filter group"))
        ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
        click("Filter group"); click("Browse servers")
        ui.onNodeWithText("By country").assertDoesNotExist()
        ui.onNodeWithText("Search servers").performTextInput("Netherlands")
        // The country closed on Home is the same group here; a search shows what it found in it.
        // The keyboard opens after the input and its inset animation, which the test cannot wait for, shrinks the list
        // under a row scrolled to the bottom edge: scroll again until the row stays shown.
        ui.waitUntil(5000) {
            ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasText("Amsterdam"))
            ui.onAllNodesWithText("Amsterdam").fetchSemanticsNodes().isNotEmpty()
        }
        ui.onNodeWithText("[DE] Frankfurt").assertDoesNotExist()
    }

    @Test fun localProxyLoginShowsCopiesAndNeedsAWarningToDrop() {
        call("credentials", obj("username" to "proxyuser", "password" to "synthetic proxy password"))
        call("settings", obj("settings" to obj("xrayTunEnabled" to false, "inboundAuthEnabled" to true)))
        val prefs = ui.activity.getSharedPreferences("ui", android.content.Context.MODE_PRIVATE)
        prefs.edit().remove("loginWarningDismissed").commit()
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("Connection")
        // Settings shows the login that apps sign in with.
        ui.onNode(hasText("proxyuser · ••••••••••••")).performScrollTo()
        click("Show")
        ui.onNodeWithText("proxyuser · synthetic proxy password").assertExists()
        click("Copy")
        ui.runOnIdle {
            val clip = ui.activity.getSystemService(android.content.ClipboardManager::class.java).primaryClip!!
            assertEquals("synthetic proxy password", clip.getItemAt(0).text.toString())
            assertTrue(clip.description.extras!!.getBoolean("android.content.extra.IS_SENSITIVE"))
        }
        // The Proxy login editor opens with the saved username rather than empty.
        click("Proxy login")
        ui.waitUntil(5000) { ui.onAllNodesWithText("Username").fetchSemanticsNodes().isNotEmpty() }
        ui.onNode(hasText("Username") and hasSetTextAction()).assertTextContains("proxyuser")
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        ui.waitUntil(5000) { ui.onAllNodesWithText("Allow apps without a login").fetchSemanticsNodes().isNotEmpty() }
        // Dropping the login needs a warning.
        click("Allow apps without a login")
        ui.onNodeWithText("Allow apps without a login?").assertExists()
        ui.onNode(hasText("Cancel") and hasAnyAncestor(isDialog())).performClick()
        ui.onNode(hasText("Allow apps without a login") and hasClickAction()).assertIsOff()
        click("Allow apps without a login")
        click("Allow without login")
        ui.waitUntil(5000) { !snapshot().settings.getBoolean("inboundAuthEnabled") }
        // Home warns, and can require the login again or wait.
        ui.onNode(hasText("Home") and hasClickAction()).performClick()
        val warning = "Your local proxy accepts apps without a login"
        ui.waitUntil(5000) { ui.onAllNodesWithText(warning).fetchSemanticsNodes().isNotEmpty() }
        click("Require a login")
        ui.waitUntil(5000) { snapshot().settings.getBoolean("inboundAuthEnabled") }
        ui.waitUntil(5000) { ui.onAllNodesWithText(warning).fetchSemanticsNodes().isEmpty() }
        call("settings", obj("settings" to obj("inboundAuthEnabled" to false)))
        ui.waitUntil(5000) { ui.onAllNodesWithText(warning).fetchSemanticsNodes().isNotEmpty() }
        click("Not now")
        ui.onNodeWithText(warning).assertDoesNotExist()
        ui.activityRule.scenario.recreate()
        ui.waitForIdle()
        ui.onNodeWithText(warning).assertDoesNotExist()
        assertTrue(prefs.getBoolean("loginWarningDismissed", false))
    }
    // Doze may cut the tunnel of an app that is not exempt from battery optimization; with System VPN on, Home says so until answered.
    @Test fun homeAsksToRunInTheBackgroundUntilDismissed() {
        val prefs = ui.activity.getSharedPreferences("ui", android.content.Context.MODE_PRIVATE)
        prefs.edit().remove("batteryNoticeDismissed").commit()
        BatteryExemption.set(false)
        try {
            assertFalse(ui.activity.batteryExempt())
            call("settings", obj("settings" to obj("xrayTunEnabled" to true)))
            // Home reads the exemption as it opens, as it does on each return to the app.
            ui.onNode(hasText("Settings") and hasClickAction()).performClick()
            ui.onNode(hasText("Home") and hasClickAction()).performClick()
            val notice = "Android may stop the VPN while the phone sleeps"
            ui.waitUntil(5000) { ui.onAllNodesWithText(notice).fetchSemanticsNodes().isNotEmpty() }
            ui.onNode(hasText("Allow") and hasClickAction()).assertExists()
            click("Not now")
            ui.onNodeWithText(notice).assertDoesNotExist()
            assertTrue(prefs.getBoolean("batteryNoticeDismissed", false))
            ui.activityRule.scenario.recreate()
            // Under load the recreated Activity can be idle before its content is set; Home's state comes first.
            ui.waitUntil(10_000) { runCatching { ui.onAllNodesWithText("Disconnected").fetchSemanticsNodes().isNotEmpty() }.getOrDefault(false) }
            ui.onNodeWithText(notice).assertDoesNotExist()
        } finally { BatteryExemption.set(true) }
    }
    @Test fun killSwitchOpensAndroidVpnSettings() {
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("Connection")
        // Android owns the block; the row says so and opens its settings.
        ui.onNode(hasText("Android manages this: turn on Always-on VPN and Block connections without VPN.")).performScrollTo()
        assertTrue("The row is not named Kill switch", ui.onAllNodes(hasText("Kill switch")).fetchSemanticsNodes().isNotEmpty())
        click("Open")
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        ui.waitUntil(10_000) { automation.rootInActiveWindow?.packageName == "com.android.settings" }
        automation.performGlobalAction(android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_BACK)
        ui.waitUntil(10_000) { automation.rootInActiveWindow?.packageName == ui.activity.packageName }
    }
    @Test fun settingsCategoriesAndVisibleServerTestsMatchIOS() {
        java.net.ServerSocket(0, 4, java.net.InetAddress.getByName("127.0.0.1")).use { endpoint ->
            call("import", obj("text" to "socks://127.0.0.1:${endpoint.localPort}#Germany%20Visible\nsocks://127.0.0.1:1#Netherlands%20Hidden"))
            ui.onNode(hasText("Settings") and hasClickAction()).performClick()
            val categories = listOf("General", "Appearance", "Connection", "DNS", "Apps & routes", "Advanced", "Server tests", "Backup and repair", "System info", "Route table")
            categories.forEach { title ->
                click(title)
                ui.onNodeWithContentDescription("Back").assertExists()
                ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
            }
            click("Connection")
            editSetting("SOCKS port", "12345")
            // Opening a page from this one leaves it, which saves what was typed here.
            click("Proxy login")
            ui.waitUntil(5000) { ui.onAllNodesWithText("Username").fetchSemanticsNodes().isNotEmpty() }
            assertEquals(12345, snapshot().settings.getInt("socksPort"))
            ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
            ui.onNodeWithText("SOCKS port").assertTextContains("12345")
            editSetting("SOCKS port", "12346")
            ui.activityRule.scenario.recreate()
            ui.onNodeWithText("SOCKS port").assertTextContains("12346")
            // Cancel drops what is not saved yet.
            click("Cancel")
            assertEquals(12345, snapshot().settings.getInt("socksPort"))
            click("Server tests")
            click("Proxy"); click("Direct TCP")
            editSetting("Timeout", "7")
            click("Save")
            ui.waitUntil(5000) { snapshot().settings.optInt("probeTimeout") == 7 }
            ui.onNodeWithContentDescription("Back").assertExists()
            ui.activityRule.scenario.recreate()
            ui.onNodeWithText("Timeout").assertTextContains("7 s")
            editSetting("Timeout", "0")
            click("Save")
            ui.waitUntil(5000) { repo.state.value.error == "invalid_settings" }
            assertEquals(7, snapshot().settings.getInt("probeTimeout"))
            ui.onNodeWithContentDescription("Dismiss").performClick()
            ui.activityRule.scenario.recreate()
            ui.onNodeWithContentDescription("Dismiss").assertDoesNotExist()
            // Leaving would save the rejected draft, so the page stays open with the error until the value is corrected.
            val rejected = repo.state.value.event
            click("Open server list")
            ui.waitUntil(5000) { repo.state.value.event != rejected }
            ui.onNodeWithText("Timeout").assertTextContains("0 s")
            assertEquals(7, snapshot().settings.getInt("probeTimeout"))
            ui.onNodeWithContentDescription("Dismiss").performClick()
            editSetting("Timeout", "7")
            click("Open server list")
            // The servers on screen are those of the open groups: a closed country is not tested.
            ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasText("Netherlands"))
            click("Netherlands")
            ui.onNodeWithText("Netherlands Hidden").assertDoesNotExist()
            ui.onNodeWithContentDescription("Test visible servers").performClick()
            val visible = snapshot().nodes.single { it.string("name") == "Germany Visible" }.string("id")
            val hidden = snapshot().nodes.single { it.string("name") == "Netherlands Hidden" }.string("id")
            ui.waitUntil(10_000) { repo.state.value.pings[visible]?.string("status") == "success" }
            assertEquals("tcp", repo.state.value.pings.getValue(visible).string("protocol"))
            assertFalse(repo.state.value.pings.containsKey(hidden))
            ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasText("Germany"))
            ui.onNodeWithTag("country-ping-DE", useUnmergedTree = true).assertExists()
            ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasContentDescription("Server actions"))
            ui.onNodeWithContentDescription("Server actions").performClick()
            ui.onNode(hasText("Favorite") and hasAnyAncestor(isPopup())).performClick()
            ui.waitUntil(5000) { snapshot().node(visible).optBoolean("favorite") }
            val group = snapshot().sourceFor(visible).string("id")
            call("automation", obj("configuration" to Automation.defaults().put("enabled", true).put("policy", "orderedFallback")
                .put("subscriptionID", group).put("nodeIDs", JSONArray(listOf(visible, hidden)))
                .put("targets", JSONArray(listOf(obj("id" to "ui-health", "url" to "http://127.0.0.1:${endpoint.localPort}/health", "expectedStatus" to 200, "expectedBody" to ""))))))
            ui.onNodeWithContentDescription("Server actions").performClick()
            ui.onNodeWithText("Server details").performClick()
            if (snapshot().selected == visible) {
                ui.onNodeWithText("Selected").assertExists()
                ui.onNodeWithContentDescription("Back").performClick()
            } else click("Use server")
            ui.onNodeWithContentDescription("Test visible servers").assertExists()
            assertEquals(visible, snapshot().selected)
            val recovery = snapshot().data.mapObject("automation")
            // The picked server becomes the primary; the allowed backups stay.
            assertTrue(recovery.optBoolean("enabled"))
            assertEquals("orderedFallback", recovery.string("policy"))
            assertEquals(group, recovery.string("subscriptionID"))
            assertEquals(listOf(visible, hidden), recovery.strings("nodeIDs"))
            call("settings", obj("settings" to obj("sort" to "alphabet")))
            ui.waitUntil(5000) { snapshot().settings.string("sort") == "alphabet" }
            assertEquals("success", repo.state.value.pings.getValue(visible).string("status"))
            assertFalse(repo.state.value.pings.containsKey(hidden))
            try {
                call("ping", Settings.probeArgs(snapshot().settings, listOf(visible)).put("sourceId", "missing-source"))
                fail("A probe must not escape its subscription scope")
            } catch (_: AppFailure) { }
            capture("home-country-options")
        }
    }

    @Test fun manualProbesRunTogetherAndPublishCountryAndRowBadges() {
        val pool = java.util.concurrent.Executors.newCachedThreadPool()
        val ready = java.util.concurrent.CountDownLatch(26)
        val sequence = java.util.concurrent.atomic.AtomicInteger()
        val stalled = java.util.concurrent.CountDownLatch(26)
        java.net.ServerSocket(0, 64, java.net.InetAddress.getByName("127.0.0.1")).use { origin ->
            pool.execute {
                while (!origin.isClosed) {
                    val peer = runCatching { origin.accept() }.getOrNull() ?: break
                    pool.submit respond@{
                        peer.use {
                            it.soTimeout = 5000
                            val input = it.getInputStream().bufferedReader()
                            val request = input.readLine().orEmpty()
                            while (!input.readLine().isNullOrEmpty()) { }
                            if (request.contains("/stall")) {
                                stalled.countDown()
                                // Held past the arrival window below, so no stalled probe ends before Cancel.
                                it.soTimeout = 20_000
                                it.getInputStream().read()
                                return@respond
                            }
                            val index = sequence.getAndIncrement()
                            ready.countDown()
                            if (!ready.await(4, java.util.concurrent.TimeUnit.SECONDS)) return@respond
                            Thread.sleep(if (index == 25) 1000 else 200)
                            it.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nelarniOK".toByteArray())
                        }
                    }
                }
            }
            // Distinct loopback addresses so ProbeLanes (which intentionally caps concurrent probes to 2 per host/SNI)
            // runs all 26 test servers in parallel; one port per server also keeps local import deduplication distinct.
            val hosts = List(26) { index -> "127.0.0.${index + 1}" }
            val reserved = hosts.map { host -> java.net.ServerSocket(0, 1, java.net.InetAddress.getByName(host)) }
            val upstreams = hosts.zip(reserved.map { it.localPort }).also { reserved.forEach(java.net.ServerSocket::close) }
            Native.call("runXrayFromJson", obj("configJSON" to obj("log" to obj("loglevel" to "none"),
                "inbounds" to JSONArray(upstreams.map { (host, port) -> obj("listen" to host, "port" to port, "protocol" to "socks", "settings" to obj("auth" to "noauth")) }),
                "outbounds" to JSONArray(listOf(obj("protocol" to "freedom")))).toString()))
            try {
                call("import", obj("text" to upstreams.withIndex().joinToString("\n") { (index, target) -> "socks://${target.first}:${target.second}#Germany%20Parallel%20$index" }))
                call("settings", obj("settings" to obj("probeMode" to "proxy", "probeURL" to "http://127.0.0.1:${origin.localPort}/parallel",
                    "probeExpectedStatus" to 200, "probeExpectedBody" to "elarniOK")))
                val started = System.nanoTime()
                ui.onNodeWithContentDescription("Test visible servers").performClick()
                try { ui.waitUntil(3000) { repo.state.value.pings.size == 25 } }
                catch (error: Throwable) {
                    throw AssertionError("Parallel arrivals=${sequence.get()}, nodes=${repo.state.value.catalog.objects("subscriptions").sumOf { it.objects("nodes").size }}, busy=${repo.state.value.busy}, results=${repo.state.value.pings.values.map { it.string("status") to it.string("error") }}", error)
                }
                assertTrue(repo.state.value.busy)
                ui.onNode(hasScrollToIndexAction(), useUnmergedTree = true).performScrollToNode(hasTestTag("country-ping-DE"))
                ui.onNodeWithTag("country-ping-DE", useUnmergedTree = true).assertExists()
                ui.waitUntil(5000) { !repo.state.value.busy }
                val elapsed = (System.nanoTime() - started) / 1_000_000
                println("Android 26 manual proxy probes: $elapsed ms")
                assertEquals(26, sequence.get())
                assertEquals(26, repo.state.value.pings.size)
                assertTrue(repo.state.value.pings.values.all { it.string("status") == "success" })
                assertTrue("26 probes should complete in one delayed response round: $elapsed ms", elapsed < 3500)
                val selected = snapshot().selected
                ui.onNode(hasScrollToIndexAction(), useUnmergedTree = true).performScrollToNode(hasTestTag("server-ping-$selected"))
                ui.onNodeWithTag("server-ping-$selected", useUnmergedTree = true).assertExists()
                capture("parallel-ping-light")
                call("settings", obj("settings" to obj("theme" to "dark")))
                capture("parallel-ping-dark")
                call("settings", obj("settings" to obj("probeURL" to "http://127.0.0.1:${origin.localPort}/stall", "probeTimeout" to 15)))
                val completed = repo.state.value.pings.mapValues { it.value.toString() }
                ui.runOnUiThread { ui.activity.testServers(snapshot().nodes.map { it.string("id") }) }
                // Stalled probes end only at their 15 s timeout, so all 26 arriving within 10 s proves they
                // run together; the loaded CI emulator took over 3 s to start them.
                assertTrue("All stalled probes must start together: ${26 - stalled.count} arrived", stalled.await(10, java.util.concurrent.TimeUnit.SECONDS))
                val cancelledAt = System.nanoTime()
                repo.cancel()
                ui.waitUntil(2000) { !repo.state.value.busy }
                assertTrue((System.nanoTime() - cancelledAt) / 1_000_000 < 2000)
                assertEquals(completed, repo.state.value.pings.mapValues { it.value.toString() })
            } finally { Native.call("stopXray"); pool.shutdownNow() }
        }
    }

    @Test fun perAppIconsSelectionPagingAndPinnedSave() {
        val apps = call("apps").objects("apps")
        assertTrue("The emulator must expose enough real apps to exercise scrolling", apps.size > 16)
        val selected = apps.last()
        val available = apps.dropLast(1)
        val next = available.last()
        call("settings", obj("settings" to obj("perAppProcesses" to JSONArray(listOf(selected.string("package"))))))
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("Apps & routes")
        ui.onNode(hasText("Per-app routing") and hasClickAction()).assertHeightIsAtLeast(56.dp).assertWidthIsAtLeast(240.dp)
        click("Per-app routing")
        val list = ui.onNodeWithTag("per-app-list")
        ui.waitUntil(10_000) { ui.onAllNodesWithText("Listed apps · 1").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithText("Save").assertDoesNotExist()
        ui.onNode(hasText("Off. Every app follows your routing rules.") and hasAnyAncestor(hasTestTag("per-app-summary"))).assertExists()
        ui.onNode(hasText("Your list is kept for when you turn this on.") and hasAnyAncestor(hasTestTag("per-app-summary"))).assertExists()
        list.performScrollToNode(hasTestTag("per-app-${selected.string("package")}"))
        ui.onNodeWithContentDescription("${selected.string("name")} icon").assertExists()
        capture("per-app-initial")
        // Ticking inside "Add apps" and dismissing the sheet discards the ticks without changing the draft.
        ui.onNodeWithTag("per-app-add").performClick()
        ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isNotEmpty() }
        val installedList = ui.onNodeWithTag("per-app-installed-list")
        installedList.performScrollToNode(hasTestTag("per-app-${next.string("package")}"))
        ui.onNodeWithTag("per-app-${next.string("package")}").performClick()
        ui.onNodeWithTag("per-app-add-confirm").assertIsEnabled()
        ui.onNodeWithContentDescription("Close").performClick()
        ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isEmpty() }
        ui.onNodeWithText("Listed apps · 1").assertExists()
        ui.onNodeWithText("Save").assertDoesNotExist()
        // Reopening "Add apps" starts clean; search filters immediately above the keyboard, and Add confirms the ticks.
        ui.onNodeWithTag("per-app-add").performClick()
        ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithTag("per-app-add-confirm").assertIsNotEnabled()
        capture("per-app-more")
        val search = hasContentDescription("Search installed apps") and hasSetTextAction()
        ui.onNode(search).performTextReplacement(next.string("package"))
        ui.waitUntil(5_000) { runCatching { ui.onNodeWithTag("per-app-${next.string("package")}").assertIsDisplayed() }.isSuccess }
        dismissKeyboard()
        ui.onNodeWithTag("per-app-${next.string("package")}").performClick()
        ui.onNodeWithTag("per-app-add-confirm").assert(hasText("Add 1 app")).performClick()
        ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isEmpty() }
        list.performScrollToNode(hasText("Listed apps · 2"))
        list.performScrollToNode(hasTestTag("per-app-${selected.string("package")}"))
        ui.onNodeWithTag("per-app-${selected.string("package")}").assertIsDisplayed()
        ui.onNodeWithText("Save").assertIsDisplayed()
        ui.activityRule.scenario.recreate()
        ui.onNodeWithText("Save").assertIsDisplayed()
        // The recreated editor lists the draft only after it reloads the installed apps.
        ui.waitUntil(10_000) { runCatching { list.performScrollToNode(hasText("Listed apps · 2")) }.isSuccess }
        capture("per-app-selected")
        ui.onNodeWithTag("per-app-mode:bypass").performClick()
        ui.onNode(hasText("Listed apps connect directly, outside the VPN.") and hasAnyAncestor(hasTestTag("per-app-summary"))).assertExists()
        ui.onNode(hasText("All other apps follow your routing rules.") and hasAnyAncestor(hasTestTag("per-app-summary"))).assertExists()
        ui.onNodeWithTag("per-app-mode:proxyOnly").performClick()
        ui.onNode(hasText("Only listed apps use the VPN and follow your routing rules.") and hasAnyAncestor(hasTestTag("per-app-summary"))).assertExists()
        ui.onNode(hasText("All other apps connect directly.") and hasAnyAncestor(hasTestTag("per-app-summary"))).assertExists()
        click("Save")
        ui.waitUntil(10_000) { snapshot().settings.string("perAppMode") == "proxyOnly" }
        assertEquals(setOf(selected.string("package"), next.string("package")), snapshot().settings.strings("perAppProcesses").toSet())
        click("Per-app routing")
        ui.onNodeWithTag("per-app-mode:off").performClick()
        click("Cancel")
        assertEquals("proxyOnly", snapshot().settings.string("perAppMode"))
    }

    // A listed package that is not installed matched nothing and was hidden; it is listed so it can be removed.
    @Test fun perAppListsSavedPackagesThatAreNotInstalled() {
        val installed = call("apps").objects("apps").first().string("package")
        val missing = "com.example.elarni.notinstalled"
        call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(installed, missing)), "xrayTunEnabled" to true)))
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("Apps & routes")
        click("Per-app routing")
        val list = ui.onNodeWithTag("per-app-list")
        ui.waitUntil(10_000) { ui.onAllNodesWithText("Listed apps · 2").fetchSemanticsNodes().isNotEmpty() }
        list.performScrollToNode(hasTestTag("per-app-missing-$missing"))
        ui.onNodeWithText("Not installed on this device, so this rule matches nothing.").assertIsDisplayed()
        ui.onNodeWithTag("per-app-missing-$missing").performClick()
        ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-remove-$missing").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithTag("per-app-remove-$missing").performClick()
        ui.waitUntil(10_000) { ui.onAllNodesWithText("Listed apps · 1").fetchSemanticsNodes().isNotEmpty() }
        click("Save")
        ui.waitUntil(10_000) { snapshot().settings.strings("perAppProcesses") == listOf(installed) }
        // Its target, perhaps a server that is gone, could be changed only by removing it; a row without one stays as it was.
        val bare = "com.example.elarni.notinstalled.bare"
        call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(installed, missing, bare)), "perAppTargets" to obj(missing to "block"))))
        click("Per-app routing")
        ui.waitUntil(10_000) { ui.onAllNodesWithText("Listed apps · 3").fetchSemanticsNodes().isNotEmpty() }
        fun missingTarget() = hasAnyAncestor(hasTestTag("per-app-target-$missing"))
        list.performScrollToNode(hasTestTag("per-app-missing-$missing"))
        ui.onNode(hasText("Block") and missingTarget(), useUnmergedTree = true).assertExists()
        ui.onNodeWithTag("per-app-missing-$missing").performClick()
        ui.waitUntil(5_000) { ui.onAllNodes(hasText("Follow routing rules") and hasAnyAncestor(isPopup())).fetchSemanticsNodes().isNotEmpty() }
        ui.onNode(hasText("Follow routing rules") and hasAnyAncestor(isPopup())).performClick()
        ui.onNode(hasText("Follow routing rules") and missingTarget(), useUnmergedTree = true).assertExists()
        // Bypass's own target takes the app out of the targets; its picker stays, so it can be changed again.
        ui.onNodeWithTag("per-app-missing-$missing").performClick()
        // The installed app's picker also says Direct: the menu's item is the one in the popup.
        ui.waitUntil(5_000) { ui.onAllNodes(hasText("Direct") and hasAnyAncestor(isPopup())).fetchSemanticsNodes().isNotEmpty() }
        ui.onNode(hasText("Direct") and hasAnyAncestor(isPopup())).performClick()
        ui.onNode(hasText("Direct") and missingTarget(), useUnmergedTree = true).assertExists()
        ui.onNodeWithTag("per-app-missing-$missing").performClick()
        ui.waitUntil(5_000) { ui.onAllNodes(hasText("Follow routing rules") and hasAnyAncestor(isPopup())).fetchSemanticsNodes().isNotEmpty() }
        ui.onNode(hasText("Follow routing rules") and hasAnyAncestor(isPopup())).performClick()
        ui.onNode(hasText("Follow routing rules") and missingTarget(), useUnmergedTree = true).assertExists()
        list.performScrollToNode(hasTestTag("per-app-missing-$bare"))
        ui.onAllNodesWithTag("per-app-target-$bare", useUnmergedTree = true).assertCountEquals(0)
        click("Save")
        ui.waitUntil(10_000) { snapshot().settings.getJSONObject("perAppTargets").let { it.length() == 1 && it.optString(missing) == "routing" } }
        assertEquals(listOf(installed, missing, bare), snapshot().settings.strings("perAppProcesses"))
    }

    // Packages that share a UID share one rule, and the editor showed each as an app of its own.
    @Test fun perAppNamesTheAppsThatShareAListedAppsRule() {
        val apps = call("apps").objects("apps")
        val self = ui.activity.packageName
        fun listable(app: JSONObject) = PerAppList.problem(listOf(app.string("package")), self) == null
        val byUid = apps.groupBy { it.getInt("uid") }
        // The emulator's system apps share UIDs, such as the download and media providers. Two of them can be listed.
        val shared = apps.first { app -> listable(app) && byUid.getValue(app.getInt("uid")).count { listable(it) } > 1 }
        val sibling = byUid.getValue(shared.getInt("uid")).first { listable(it) && it.string("package") != shared.string("package") }.string("package")
        val alone = apps.first { listable(it) && byUid.getValue(it.getInt("uid")).size == 1 }
        fun names(of: String) = PerAppList.fewNames(byUid.getValue(shared.getInt("uid")).filter { it.string("package") != of }.map { it.string("name") }) { shown, more -> "$shown and $more more" }
        val list = ui.onNodeWithTag("per-app-list")
        val search = hasContentDescription("Search installed apps") and hasSetTextAction()
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("Apps & routes")
        // The note on work profiles was shown only under listed apps with a mode on; with per-app routing off, nothing
        // listed or a search that finds nothing, the user looking for such an app saw none.
        click("Per-app routing")
        ui.waitUntil(10_000) { ui.onAllNodes(hasTestTag("per-app-add") and isEnabled()).fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithTag("per-app-empty").assertIsDisplayed()
        ui.onNode(hasText("Off. Every app follows your routing rules.") and hasAnyAncestor(hasTestTag("per-app-summary"))).assertExists()
        ui.onAllNodes(hasText("Your list is kept for when you turn this on.")).assertCountEquals(0)
        ui.onNodeWithTag("per-app-add").performClick()
        ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isNotEmpty() }
        val installedList = ui.onNodeWithTag("per-app-installed-list")
        val note = hasTestTag("per-app-profiles-note") and hasText("Apps in a work profile or Private Space are outside this VPN: Android gives each profile its own.")
        installedList.performScrollToNode(note)
        ui.onNode(note).assertIsDisplayed()
        ui.onNode(search).performTextReplacement("com.example.elarni.nothing.matches")
        // Under the keyboard of a small screen the line below the results is not composed until the list scrolls to it.
        dismissKeyboard()
        val noMatch = hasText("No apps match your search.")
        ui.waitUntil(5_000) { runCatching { installedList.performScrollToNode(noMatch) }.isSuccess }
        ui.onNode(noMatch).assertIsDisplayed()
        installedList.performScrollToNode(note)
        ui.onNode(note).assertIsDisplayed()
        ui.onNodeWithContentDescription("Close").performClick()
        ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isEmpty() }
        ui.onNodeWithContentDescription("Back").performClick()
        call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(shared.string("package"), alone.string("package"))), "xrayTunEnabled" to true)))
        click("Per-app routing")
        ui.waitUntil(10_000) { ui.onAllNodesWithText("Listed apps · 2").fetchSemanticsNodes().isNotEmpty() }
        val sharedRow = hasTestTag("per-app-${shared.string("package")}")
        list.performScrollToNode(sharedRow)
        ui.onNode(sharedRow and hasText("Shares one rule with ${names(shared.string("package"))}: Android runs them as one app.")).assertIsDisplayed()
        capture("per-app-shared-uid")
        val aloneRow = hasTestTag("per-app-${alone.string("package")}")
        list.performScrollToNode(aloneRow)
        ui.onNode(aloneRow).assertIsDisplayed()
        ui.onNode(aloneRow and hasText("Shares one rule with", substring = true)).assertDoesNotExist()
        // An app not listed yet says so too: the listed app of its UID takes it in already.
        ui.onNodeWithTag("per-app-add").performClick()
        ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isNotEmpty() }
        ui.onNode(search).performTextReplacement(sibling)
        val siblingRow = hasTestTag("per-app-$sibling")
        ui.waitUntil(5_000) { ui.onAllNodes(siblingRow).fetchSemanticsNodes().isNotEmpty() }
        installedList.performScrollToNode(siblingRow)
        ui.onNode(siblingRow and hasText("Shares one rule with ${names(sibling)}: Android runs them as one app.")).assertIsDisplayed()
        dismissKeyboard()
        ui.onNode(siblingRow).performClick()
        ui.onNodeWithTag("per-app-add-confirm").performClick()
        ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isEmpty() }
        ui.waitUntil(10_000) { ui.onAllNodesWithText("Listed apps · 3").fetchSemanticsNodes().isNotEmpty() }
        // Listed after it, the app takes the target of the first listed app of its UID that has one; its own picker did nothing.
        list.performScrollToNode(sharedRow)
        ui.onNode(sharedRow).performClick()
        ui.waitUntil(5_000) { ui.onAllNodes(hasText("Block") and hasAnyAncestor(isPopup())).fetchSemanticsNodes().isNotEmpty() }
        ui.onNode(hasText("Block") and hasAnyAncestor(isPopup())).performClick()
        list.performScrollToNode(siblingRow)
        ui.onNodeWithTag("per-app-target-from-$sibling", useUnmergedTree = true).assertTextEquals("Traffic: Block, as set for ${shared.string("name")}.")
        ui.onAllNodesWithTag("per-app-target-$sibling", useUnmergedTree = true).assertCountEquals(0)
        click("Cancel")
    }

    // A package listed twice gave two rows one key, and the editor crashed the app each time it opened.
    @Test fun perAppListsARepeatedPackageOnceAndItsToolsKeepTheDraft() {
        val installed = call("apps").objects("apps").first().string("package")
        val gone = "com.example.elarni.gone"
        call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(gone, gone)), "xrayTunEnabled" to true)))
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("Apps & routes")
        click("Per-app routing")
        val list = ui.onNodeWithTag("per-app-list")
        // Only a node not found is waited out: a crash of the list, as a repeated key gave, fails the test as itself.
        fun found(check: () -> Unit) = try { check(); true } catch (_: AssertionError) { false }
        fun listed(count: Int) = ui.waitUntil(10_000) { found { list.performScrollToNode(hasText("Listed apps · $count")) } }
        fun removeRow(tag: String, pkg: String) {
            list.performScrollToNode(hasTestTag(tag))
            ui.onNodeWithTag(tag).performClick()
            ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-remove-$pkg").fetchSemanticsNodes().isNotEmpty() }
            ui.onNodeWithTag("per-app-remove-$pkg").performClick()
        }
        fun openTools() {
            ui.onNodeWithTag("per-app-menu").performClick()
            ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-tools").fetchSemanticsNodes().isNotEmpty() }
            ui.onNodeWithTag("per-app-tools").performClick()
            ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-tools-sheet").fetchSemanticsNodes().isNotEmpty() }
        }
        fun closeTools() {
            dismissKeyboard()
            ui.onNodeWithContentDescription("Close").performClick()
            ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-tools-sheet").fetchSemanticsNodes().isEmpty() }
        }
        listed(1)
        list.performScrollToNode(hasTestTag("per-app-missing-$gone"))
        ui.onAllNodesWithTag("per-app-missing-$gone").assertCountEquals(1)
        // A search ending in a space finds the app.
        ui.onNodeWithTag("per-app-add").performClick()
        ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isNotEmpty() }
        val search = hasContentDescription("Search installed apps") and hasSetTextAction()
        ui.onNode(search).performTextReplacement("$installed ")
        ui.waitUntil(5_000) { found { ui.onNodeWithTag("per-app-$installed").assertIsDisplayed() } }
        dismissKeyboard()
        ui.onNodeWithTag("per-app-$installed").performClick()
        ui.onNodeWithTag("per-app-add-confirm").performClick()
        ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isEmpty() }
        listed(2)
        // The package field shows the app added since the editor opened, and its list keeps it.
        openTools()
        val packages = hasText("Android packages · one per line") and hasSetTextAction()
        ui.onNode(packages).performScrollTo().assert(hasText("$gone\n$installed"))
        click("Use package list")
        ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-tools-sheet").fetchSemanticsNodes().isEmpty() }
        listed(2)
        // A list the settings would refuse leaves the draft as it is.
        openTools()
        ui.onNode(packages).performScrollTo().performTextReplacement("$installed\nbad name")
        click("Use package list")
        ui.waitUntil(5_000) { ui.onAllNodes(hasText("Not an Android package name: bad name", substring = true)).fetchSemanticsNodes().isNotEmpty() }
        closeTools()
        listed(2)
        // A loaded profile that repeats packages lists each once, and removing either drops it.
        removeRow("per-app-$installed", installed)
        listed(1)
        openTools()
        val profile = hasText("Android per-app profile JSON") and hasSetTextAction()
        ui.onNode(profile).performScrollTo().performTextReplacement(obj("format" to "elarni-per-app", "version" to 1, "platform" to "android", "mode" to "bypass",
            "processes" to JSONArray(listOf(gone, gone, installed, installed))).toString())
        click("Load into draft")
        ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-tools-sheet").fetchSemanticsNodes().isEmpty() }
        listed(2)
        // Loaded, the package field shows the loaded list: the text typed before stayed, and "Use package list" would undo the load.
        openTools()
        ui.onNode(packages).performScrollTo().assert(hasText("$gone\n$installed"))
        // A profile of Elarni alone says why, as the package list does, not that the profile is invalid.
        ui.onNode(profile).performScrollTo().performTextReplacement(obj("format" to "elarni-per-app", "version" to 1, "platform" to "android", "mode" to "bypass",
            "processes" to JSONArray(listOf(ui.activity.packageName))).toString())
        click("Load into draft")
        ui.waitUntil(5_000) { ui.onAllNodes(hasText("Elarni itself cannot be listed. Remove ${ui.activity.packageName}.")).fetchSemanticsNodes().isNotEmpty() }
        closeTools()
        listed(2)
        list.performScrollToNode(hasTestTag("per-app-missing-$gone"))
        ui.onAllNodesWithTag("per-app-missing-$gone").assertCountEquals(1)
        removeRow("per-app-$installed", installed)
        listed(1)
        removeRow("per-app-missing-$gone", gone)
        listed(0)
        ui.onNodeWithTag("per-app-empty").assertIsDisplayed()
        click("Cancel")
        // The settings stored the list without its repeat.
        assertEquals(listOf(gone), snapshot().settings.strings("perAppProcesses"))
    }

    // The list reads this process's core; without the VPN its lookup names no owner ("-1").
    @Test fun perAppConnectionsListTheCoresRecentConnections() {
        call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(call("apps").objects("apps").first().string("package"))), "xrayTunEnabled" to true)))
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("Apps & routes")
        click("Per-app routing")
        fun openConnections() {
            ui.waitUntil(10_000) { ui.onAllNodesWithText("Listed apps · 1").fetchSemanticsNodes().isNotEmpty() }
            ui.onNodeWithTag("per-app-menu").performClick()
            ui.waitUntil(5_000) { ui.onAllNodes(hasTestTag("per-app-connections") and isEnabled()).fetchSemanticsNodes().isNotEmpty() }
            ui.onNodeWithTag("per-app-connections").performClick()
            ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isNotEmpty() }
        }
        fun closeConnections() {
            ui.onNodeWithContentDescription("Close").performClick()
            ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isEmpty() }
        }
        openConnections()
        ui.waitUntil(10_000) { ui.onAllNodesWithTag("per-app-connections-disconnected").fetchSemanticsNodes().isNotEmpty() }
        closeConnections()
        java.net.ServerSocket(0, 50, java.net.InetAddress.getByName("127.0.0.1")).use { echo ->
            kotlin.concurrent.thread { runCatching { echo.accept().use { it.getOutputStream().write(it.getInputStream().read()) } } }
            val inbound = java.net.ServerSocket(0, 50, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
            val config = obj(
                "inbounds" to JSONArray(listOf(obj("tag" to "elarni-tun", "listen" to "127.0.0.1", "port" to inbound, "protocol" to "dokodemo-door", "settings" to obj("network" to "tcp")))),
                "outbounds" to JSONArray(listOf(obj("tag" to "elarni-direct", "protocol" to "freedom", "settings" to obj("redirect" to "127.0.0.1:${echo.localPort}")))),
                "routing" to obj("rules" to JSONArray(listOf(obj("type" to "field", "inboundTag" to JSONArray(listOf("elarni-tun")), "process" to JSONArray(listOf("-1")),
                    "outboundTag" to "elarni-direct", "ruleTag" to "elarni-per-app-listed-0")))))
            Native.call("runXrayFromJson", obj("configJSON" to config.toString()))
            try {
                java.net.Socket("127.0.0.1", inbound).use { client ->
                    client.soTimeout = 5000
                    client.getOutputStream().write(7)
                    assertEquals(7, client.getInputStream().read())
                }
                openConnections()
                ui.waitUntil(10_000) { ui.onAllNodesWithTag("per-app-connections-list").fetchSemanticsNodes().isNotEmpty() }
                ui.onNodeWithText("Unidentified traffic").assertIsDisplayed()
                ui.onNodeWithText("Direct · Per-app rule").assertIsDisplayed()
                ui.onNodeWithText("127.0.0.1:$inbound · TCP", substring = true).assertIsDisplayed()
                closeConnections()
            } finally { Native.call("stopXray") }
        }
    }

    @Test fun perAppEachAppTakesItsOwnTargetAndOtherAppsKeepTheMode() {
        call("import", obj("text" to "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:18080?encryption=none#Target%20server"))
        val (first, second) = call("apps").objects("apps").distinctBy { it.getInt("uid") }.take(2).map { it.string("package") }
        call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(first, second)), "xrayTunEnabled" to true)))
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("Apps & routes")
        click("Per-app routing")
        ui.waitUntil(10_000) { ui.onAllNodesWithText("Listed apps · 2").fetchSemanticsNodes().isNotEmpty() }
        val list = ui.onNodeWithTag("per-app-list")
        fun target(app: String) = hasAnyAncestor(hasTestTag("per-app-target-$app"))
        fun choose(app: String, label: String) {
            list.performScrollToNode(hasTestTag("per-app-$app"))
            ui.onNodeWithTag("per-app-$app").performClick()
            ui.waitUntil(5_000) { ui.onAllNodes(hasText(label) and hasAnyAncestor(isPopup())).fetchSemanticsNodes().isNotEmpty() }
            ui.onNode(hasText(label) and hasAnyAncestor(isPopup())).performClick()
        }
        list.performScrollToNode(hasTestTag("per-app-other-apps"))
        ui.onNode(hasText("Follow routing rules") and hasAnyAncestor(hasTestTag("per-app-other-apps"))).assertExists()
        list.performScrollToNode(hasTestTag("per-app-$first"))
        ui.onNode(hasText("Direct") and target(first), useUnmergedTree = true).assertExists()
        choose(first, "Server · Target server")
        ui.onNode(hasText("Server · Target server") and target(first), useUnmergedTree = true).assertExists()
        choose(first, "Block")
        choose(second, "Local proxy…")
        val address = hasSetTextAction() and hasAnyAncestor(isDialog())
        ui.onNode(address).performTextReplacement("socks5://10.0.2.2:1080")
        ui.onNodeWithText("Use a proxy on this device, such as 127.0.0.1.").assertExists()
        ui.onNode(hasText("Use proxy") and hasClickAction()).assertIsNotEnabled()
        ui.onNode(address).performTextReplacement("socks5://127.0.0.1:1080")
        click("Use proxy")
        ui.onNode(hasText("Local proxy · 127.0.0.1:1080") and target(second), useUnmergedTree = true).assertExists()
        capture("per-app-targets")
        click("Save")
        ui.waitUntil(10_000) { snapshot().settings.mapObject("perAppTargets").length() == 2 }
        assertEquals(obj(first to "block", second to "proxy:socks5://127.0.0.1:1080").toString(), snapshot().settings.getJSONObject("perAppTargets").toString())
        // Only listed apps sends the other apps directly; an app that goes back to the mode's target keeps no entry.
        click("Per-app routing")
        // The reopened editor reads the installed apps again: the mode and other-apps rows come before the listed apps' rows.
        ui.waitUntil(10_000) { ui.onAllNodesWithText("Listed apps · 2").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithTag("per-app-mode:proxyOnly").performClick()
        list.performScrollToNode(hasTestTag("per-app-other-apps"))
        ui.onNode(hasText("Direct") and hasAnyAncestor(hasTestTag("per-app-other-apps"))).assertExists()
        choose(first, "Follow routing rules")
        click("Save")
        ui.waitUntil(10_000) { snapshot().settings.string("perAppMode") == "proxyOnly" }
        assertEquals(obj(second to "proxy:socks5://127.0.0.1:1080").toString(), snapshot().settings.getJSONObject("perAppTargets").toString())
    }

    // Two subscriptions' "Germany 1" read the same in the target menu.
    @Test fun perAppTargetMenuNamesTheSubscriptionOfARepeatedServerName() {
        HTTPFixture().use { north -> HTTPFixture().use { south ->
            north.body = "socks://127.0.0.1:18100#Germany%201\nsocks://127.0.0.1:18101#Paris"
            north.headers = mapOf("profile-title" to "Northwind")
            south.body = "socks://127.0.0.1:18102#Germany%201"
            south.headers = mapOf("profile-title" to "Southwind")
            for (feed in listOf(north, south)) call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            val southern = snapshot().sources.single { it.string("name") == "Southwind" }.objects("nodes").single().string("id")
            val app = call("apps").objects("apps").first().string("package")
            call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(app)), "xrayTunEnabled" to true)))
            ui.onNode(hasText("Settings") and hasClickAction()).performClick()
            click("Apps & routes")
            click("Per-app routing")
            ui.waitUntil(10_000) { ui.onAllNodesWithText("Listed apps · 1").fetchSemanticsNodes().isNotEmpty() }
            val target = hasAnyAncestor(hasTestTag("per-app-target-$app"))
            ui.onNodeWithTag("per-app-list").performScrollToNode(hasTestTag("per-app-$app"))
            ui.onNodeWithTag("per-app-$app").performClick()
            for (label in listOf("Server · Germany 1 (Northwind)", "Server · Germany 1 (Southwind)", "Server · Paris"))
                ui.waitUntil(5000) { ui.onAllNodes(hasText(label) and hasAnyAncestor(isPopup())).fetchSemanticsNodes().isNotEmpty() }
            ui.onAllNodesWithText("Server · Germany 1").assertCountEquals(0)
            ui.onNode(hasText("Server · Germany 1 (Southwind)") and hasAnyAncestor(isPopup())).performClick()
            ui.onNode(hasText("Server · Germany 1 (Southwind)") and target, useUnmergedTree = true).assertExists()
            click("Save")
            ui.waitUntil(10_000) { snapshot().settings.mapObject("perAppTargets").length() == 1 }
            assertEquals("What is saved names the server", "node:$southern", snapshot().settings.getJSONObject("perAppTargets").getString(app))
        } }
    }

    // Turning System VPN off with per-app routing on was refused with "Select installed Android apps and a valid routing mode".
    @Test fun systemVpnSwitchRefusedWhilePerAppRoutingIsOnSaysWhy() {
        val app = call("apps").objects("apps").first().string("package")
        call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(app)), "xrayTunEnabled" to true)))
        autoApplyMillis = 100
        try {
            ui.onNode(hasText("Settings") and hasClickAction()).performClick()
            click("Connection")
            click("System VPN")
            val message = "Per-app routing works only with System VPN on. Set Per-app routing to Off before you turn System VPN off."
            ui.waitUntil(10_000) { ui.onAllNodesWithText(message).fetchSemanticsNodes().isNotEmpty() }
            // The refused switch goes back.
            ui.waitUntil(5000) { runCatching { ui.onNode(hasText("System VPN") and hasClickAction()).assertIsOn() }.isSuccess }
            assertTrue(snapshot().settings.getBoolean("xrayTunEnabled"))
            assertEquals("bypass", snapshot().settings.getString("perAppMode"))
        } finally { autoApplyMillis = 1000 }
    }

    // The snackbar read the state's error when it came to show it: a command that worked first, as this test's read does,
    // cleared that error and the refusal's message never showed. Troubleshooting kept a refusal's error after later commands.
    @Test fun aRefusalsMessageShowsOnceAndLeavesTroubleshootingWithTheNextCommand() {
        val app = call("apps").objects("apps").first().string("package")
        call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(app)), "xrayTunEnabled" to true)))
        val message = "Per-app routing works only with System VPN on. Set Per-app routing to Off before you turn System VPN off."
        fun refuse() = assertEquals("per_app_needs_vpn", (runCatching { call("settings", obj("settings" to obj("xrayTunEnabled" to false))) }.exceptionOrNull() as? AppFailure)?.code)
        refuse()
        // A command that works before the app has shown the refusal.
        snapshot()
        assertNull("The command that worked cleared the refusal's error", repo.state.value.error)
        ui.waitUntil(10_000) { ui.onAllNodesWithText(message).fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithContentDescription("Dismiss").performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithText(message).fetchSemanticsNodes().isEmpty() }
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("Backup and repair"); click("Troubleshooting")
        ui.waitUntil(5000) { ui.onAllNodesWithText("Connection recovery").fetchSemanticsNodes().isNotEmpty() }
        // Recent issues keeps each refusal with its message; the state's error, listed above them, is one tile more.
        fun shown() = ui.onAllNodesWithText(message).fetchSemanticsNodes().size
        fun recorded() = repo.state.value.issues.count { it.string("code") == "per_app_needs_vpn" }
        assertTrue(recorded() > 0)
        assertEquals("Only Recent issues name the refusal", recorded(), shown())
        // Refused while Troubleshooting is open, it is the state's error until a command works.
        refuse()
        ui.waitUntil(10_000) { ui.onAllNodesWithContentDescription("Dismiss").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithContentDescription("Dismiss").performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithContentDescription("Dismiss").fetchSemanticsNodes().isEmpty() }
        ui.waitUntil(5000) { shown() == recorded() + 1 }
        snapshot()
        ui.waitUntil(5000) { shown() == recorded() }
        assertTrue(snapshot().settings.getBoolean("xrayTunEnabled"))
    }

    // Saving per-app routing while System VPN was off turned System VPN on without a word.
    @Test fun perAppEditorLeavesSystemVpnOffAndSaysWhy() {
        val listed = call("apps").objects("apps").map { it.string("package") }.filter { PerAppList.problem(listOf(it), ui.activity.packageName) == null }.take(16)
        call("settings", obj("settings" to obj("perAppMode" to "off", "perAppProcesses" to JSONArray(listed), "xrayTunEnabled" to false)))
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("Apps & routes")
        click("Per-app routing")
        ui.waitUntil(10_000) { ui.onAllNodes(hasTestTag("per-app-add") and isEnabled()).fetchSemanticsNodes().isNotEmpty() }
        val line = "Per-app routing works only with System VPN on. Turn it on in Settings > Connection first."
        ui.onNodeWithText(line).assertDoesNotExist()
        ui.onNodeWithTag("per-app-mode:bypass").performClick()
        ui.onNodeWithText(line).assertIsDisplayed()
        // Saved from further down the list, the refusal brings the line into view.
        val list = ui.onNodeWithTag("per-app-list")
        list.performScrollToNode(hasTestTag("per-app-other-apps"))
        click("Save")
        ui.waitUntil(5000) { runCatching { ui.onNodeWithText(line).assertIsDisplayed() }.isSuccess }
        ui.waitForIdle()
        assertEquals("Nothing was sent", "off", snapshot().settings.getString("perAppMode"))
        assertFalse(snapshot().settings.getBoolean("xrayTunEnabled"))
        ui.onNodeWithTag("per-app-list").assertExists()
        // Off saves as before, and leaves System VPN alone.
        ui.onNodeWithTag("per-app-mode:off").performClick()
        ui.onNodeWithText(line).assertDoesNotExist()
        list.performScrollToNode(hasTestTag("per-app-${listed.first()}"))
        ui.onNodeWithTag("per-app-${listed.first()}").performClick()
        ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-remove-${listed.first()}").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithTag("per-app-remove-${listed.first()}").performClick()
        click("Save")
        ui.waitUntil(10_000) { ui.onAllNodesWithTag("per-app-list").fetchSemanticsNodes().isEmpty() }
        assertEquals(listed.drop(1), snapshot().settings.strings("perAppProcesses"))
        assertFalse(snapshot().settings.getBoolean("xrayTunEnabled"))
    }

    // With such a draft, Back, a tab and the top bar's back did nothing: the save each started was refused, so only Cancel
    // left the editor, and following its line to Settings cost the draft. Each now asks what to do with the draft.
    @Test fun perAppEditorAsksWhenLeftWithADraftThatNeedsSystemVpn() {
        val app = call("apps").objects("apps").first().string("package")
        call("settings", obj("settings" to obj("perAppMode" to "off", "perAppProcesses" to JSONArray(listOf(app)), "xrayTunEnabled" to false)))
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("Apps & routes")
        fun draft() {
            click("Per-app routing")
            ui.waitUntil(10_000) { ui.onAllNodesWithText("Listed apps · 1").fetchSemanticsNodes().isNotEmpty() }
            // The saved mode, not a draft left from before.
            ui.onNodeWithTag("per-app-mode:bypass").performClick()
        }
        fun asked() {
            ui.waitUntil(5000) { ui.onAllNodesWithTag("per-app-leave-keep").fetchSemanticsNodes().isNotEmpty() }
            ui.onNodeWithText("Turn on System VPN?").assertExists()
        }
        fun closed() = ui.waitUntil(5000) { ui.onAllNodesWithTag("per-app-list").fetchSemanticsNodes().isEmpty() }
        draft()
        // The system's Back: Keep editing stays with the draft, and nothing is saved.
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        asked()
        ui.onNodeWithTag("per-app-leave-keep").performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithTag("per-app-leave-keep").fetchSemanticsNodes().isEmpty() }
        ui.onNodeWithTag("per-app-list").assertExists()
        ui.onNodeWithTag("per-app-mode:bypass").assertIsSelected()
        assertEquals("off", snapshot().settings.getString("perAppMode"))
        // A tab: Discard changes drops the draft and makes the move.
        ui.onNode(hasText("Home") and hasClickAction()).performClick()
        asked()
        ui.onNodeWithTag("per-app-leave-discard").performClick()
        closed()
        assertEquals("off", snapshot().settings.getString("perAppMode"))
        assertFalse(snapshot().settings.getBoolean("xrayTunEnabled"))
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        if (ui.onAllNodes(hasText("Per-app routing") and hasClickAction()).fetchSemanticsNodes().isEmpty()) click("Apps & routes")
        draft()
        // The top bar's back: Turn System VPN on and save saves the draft with System VPN on, and leaves.
        ui.onNodeWithContentDescription("Back").performClick()
        asked()
        ui.onNodeWithTag("per-app-leave-turn-on").performClick()
        ui.waitUntil(10_000) { snapshot().settings.getString("perAppMode") == "bypass" }
        assertTrue(snapshot().settings.getBoolean("xrayTunEnabled"))
        assertEquals(listOf(app), snapshot().settings.strings("perAppProcesses"))
        closed()
    }

    // The per-app editor read the installed apps under the repository's lock: opened during a subscription refresh, it said
    // "Loading app list…" until the refresh ended, and a Connect or Stop waited behind its scan of every app's label.
    @Test fun perAppEditorListsTheAppsWhileARefreshHoldsTheRepository() {
        HTTPFixture().use { feed ->
            feed.body = "socks://127.0.0.1:18100#Fixture"
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            val source = snapshot().sources.single()
            val app = call("apps").objects("apps").first().string("package")
            // Without System VPN a Connect needs no consent, only the local proxy; its server is never reached here.
            call("settings", obj("settings" to obj("perAppMode" to "off", "perAppProcesses" to JSONArray(listOf(app)), "xrayTunEnabled" to false)))
            call("select", obj("id" to source.objects("nodes").single().string("id")))
            runBlocking { repo.requestConnect() }
            runCatching { ui.waitUntil(15_000) { repo.state.value.connection == "connected" } }
            assertEquals("Connection error: ${repo.state.value.error}", "connected", repo.state.value.connection)
            // The feed holds its answer past the download's own limit, so only Stop ends this refresh.
            feed.stall = 60_000
            val requests = feed.requests.get()
            val refresh = java.util.concurrent.Executors.newSingleThreadExecutor().submit<String> {
                try { call("refresh", obj("id" to source.string("id"))); "completed" } catch (error: AppFailure) { error.code }
            }
            ui.waitUntil(10_000) { feed.requests.get() > requests }
            ui.onNode(hasText("Settings") and hasClickAction()).performClick()
            click("Apps & routes")
            click("Per-app routing")
            fun listed() = ui.onAllNodesWithText("Listed apps · 1").fetchSemanticsNodes().isNotEmpty()
            runCatching { ui.waitUntil(10_000) { listed() } }
            assertTrue("The editor listed no installed app while the refresh held the repository", listed())
            ui.onNodeWithText("Loading app list…").assertDoesNotExist()
            assertFalse("The refresh ended before the list showed: ${if (refresh.isDone) refresh.get() else ""}", refresh.isDone)
            assertTrue("The refresh holds the repository", repo.state.value.working)
            // Stop, with the editor open, ends the refresh's download and then the connection.
            repo.requestStop()
            assertEquals("cancelled", refresh.get(15, java.util.concurrent.TimeUnit.SECONDS))
            runCatching { ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" } }
            assertEquals("disconnected", repo.state.value.connection)
            assertFalse(Native.call("getXrayState").getBoolean("running"))
            ui.onNodeWithTag("per-app-list").assertExists()
        }
    }

    @Test fun perAppRussianAppsPresetAddsInstalledAppsToBypass() {
        val apps = call("apps").objects("apps").map { it.string("package") }
        // Installed apps stand in for the Russian ones, which the emulator lacks.
        russianApps = listOf(apps[0] to "Preset one", "ru.example.missing" to "Preset missing", apps[1] to "Preset listed", apps[2] to "Preset three")
        try {
            call("settings", obj("settings" to obj("perAppMode" to "off", "perAppProcesses" to JSONArray(listOf(apps[1])))))
            ui.onNode(hasText("Settings") and hasClickAction()).performClick()
            click("Apps & routes")
            click("Per-app routing")
            ui.waitUntil(10_000) { ui.onAllNodesWithText("Listed apps · 1").fetchSemanticsNodes().isNotEmpty() }
            ui.onNodeWithTag("per-app-add").performClick()
            ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isNotEmpty() }
            ui.onNodeWithTag("per-app-preset-russian").assert(hasText("Russian apps 2")).performClick()
            ui.onNodeWithTag("per-app-preset-russian").assertIsSelected()
            ui.onNodeWithTag("per-app-russian-note").assert(hasText("These apps connect directly but can still see that a VPN is on."))
            val installedList = ui.onNodeWithTag("per-app-installed-list")
            installedList.performScrollToNode(hasTestTag("per-app-${apps[0]}"))
            ui.onNodeWithTag("per-app-${apps[0]}").assertIsOn()
            ui.onAllNodes(hasTestTag("per-app-ru.example.missing") and hasAnyAncestor(hasTestTag("per-app-installed-list"))).assertCountEquals(0)
            ui.onAllNodes(hasTestTag("per-app-${apps[1]}") and hasAnyAncestor(hasTestTag("per-app-installed-list"))).assertCountEquals(0)
            installedList.performScrollToNode(hasTestTag("per-app-${apps[2]}"))
            ui.onNodeWithTag("per-app-${apps[2]}").assertIsOn().performClick()
            ui.onNodeWithTag("per-app-add-confirm").assert(hasText("Add 1 app")).performClick()
            ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isEmpty() }
            ui.onNodeWithTag("per-app-mode:bypass").assertIsSelected()
            click("Save")
            ui.waitUntil(10_000) { snapshot().settings.string("perAppMode") == "bypass" }
            assertEquals(setOf(apps[0], apps[1]), snapshot().settings.strings("perAppProcesses").toSet())
            // Only listed apps already sends unlisted apps directly, so it offers no Russian preset.
            click("Per-app routing")
            ui.waitUntil(10_000) { ui.onAllNodes(hasTestTag("per-app-add") and isEnabled()).fetchSemanticsNodes().isNotEmpty() }
            ui.onNodeWithTag("per-app-mode:proxyOnly").performClick()
            ui.onNodeWithTag("per-app-add").performClick()
            ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isNotEmpty() }
            ui.onAllNodesWithTag("per-app-preset-russian").assertCountEquals(0)
            ui.onNodeWithContentDescription("Close").performClick()
            ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isEmpty() }
            click("Cancel")
        } finally { russianApps = RUSSIAN_APPS }
    }

    @Test fun perAppOtherPresetsAddInstalledAppsAndKeepTheMode() {
        val apps = call("apps").objects("apps").map { it.string("package") }
        // Installed apps stand in for the browsers, which the emulator may lack.
        appPresets = listOf("browsers" to listOf(apps[0] to "Preset one", "com.example.missing" to "Preset missing", apps[1] to "Preset listed"))
        try {
            call("settings", obj("settings" to obj("xrayTunEnabled" to true, "perAppMode" to "proxyOnly", "perAppProcesses" to JSONArray(listOf(apps[1])))))
            ui.onNode(hasText("Settings") and hasClickAction()).performClick()
            click("Apps & routes")
            click("Per-app routing")
            ui.waitUntil(10_000) { ui.onAllNodesWithText("Listed apps · 1").fetchSemanticsNodes().isNotEmpty() }
            ui.onNodeWithTag("per-app-add").performClick()
            ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isNotEmpty() }
            // Only listed apps offers no Russian apps, but the presets of apps to send through the tunnel.
            ui.onAllNodesWithTag("per-app-preset-russian").assertCountEquals(0)
            ui.onNodeWithTag("per-app-preset-browsers").assert(hasText("Browsers")).performClick()
            val installedList = ui.onNodeWithTag("per-app-installed-list")
            installedList.performScrollToNode(hasTestTag("per-app-${apps[0]}"))
            ui.onNodeWithTag("per-app-${apps[0]}").assertIsOn()
            ui.onAllNodes(hasTestTag("per-app-com.example.missing") and hasAnyAncestor(hasTestTag("per-app-installed-list"))).assertCountEquals(0)
            ui.onAllNodes(hasTestTag("per-app-${apps[1]}") and hasAnyAncestor(hasTestTag("per-app-installed-list"))).assertCountEquals(0)
            ui.onAllNodesWithTag("per-app-russian-note").assertCountEquals(0)
            ui.onNodeWithTag("per-app-add-confirm").assert(hasText("Add 1 app")).performClick()
            ui.waitUntil(5_000) { ui.onAllNodesWithTag("per-app-add-sheet").fetchSemanticsNodes().isEmpty() }
            ui.onNodeWithTag("per-app-mode:proxyOnly").assertIsSelected()
            click("Save")
            ui.waitUntil(10_000) { snapshot().settings.strings("perAppProcesses").toSet() == setOf(apps[0], apps[1]) }
            assertEquals("proxyOnly", snapshot().settings.string("perAppMode"))
        } finally { appPresets = APP_PRESETS }
    }

    @Test fun pullToRefreshKeepsTheFirstReview() {
        HTTPFixture().use { one -> HTTPFixture().use { two -> HTTPFixture().use { moved ->
            one.body = "socks://127.0.0.1:18100#One"; two.body = "socks://127.0.0.1:18101#Two"; moved.body = "socks://127.0.0.1:18102#Moved"
            for (feed in listOf(one, two)) call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            val first = snapshot().sources.first().string("id")
            // The first provider now redirects to a destination nobody approved; refreshing the second would clear that review unseen.
            one.redirect = moved.url
            val requests = two.requests.get()
            ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
            ui.onNode(hasScrollToIndexAction()).performTouchInput { swipeDown() }
            ui.waitUntil(10_000) { repo.state.value.approval != null }
            ui.waitUntil(10_000) { !repo.state.value.busy }
            Thread.sleep(2000)
            assertEquals(first, repo.state.value.approval?.string("subscriptionId"))
            assertEquals(requests, two.requests.get())
        } } }
    }
    @Test fun recoveryEditorDropsAServerTheProviderRemoved() {
        HTTPFixture().use { feed ->
            feed.body = "socks://127.0.0.1:18100#Kept\nsocks://127.0.0.1:18101#Removed"
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            val source = snapshot().sources.single().string("id")
            val kept = snapshot().nodes.single { it.string("name") == "Kept" }.string("id")
            val removed = snapshot().nodes.single { it.string("name") == "Removed" }.string("id")
            call("select", obj("id" to kept))
            call("automation", obj("configuration" to Automation.defaults().put("enabled", true).put("policy", "orderedFallback").put("subscriptionID", source)
                .put("nodeIDs", JSONArray(listOf(removed, kept))).put("targets", JSONArray(listOf(obj("id" to "ui-health", "url" to "http://127.0.0.1:9/health", "expectedStatus" to 204, "expectedBody" to ""))))))
            // Removing one backup while another chosen server survives prunes the removed server and keeps recovery active.
            feed.body = "socks://127.0.0.1:18100#Kept"
            call("refresh", obj("id" to source))
            assertTrue(snapshot().data.mapObject("automation").optBoolean("enabled"))
            assertEquals(listOf(kept), snapshot().data.mapObject("automation").strings("nodeIDs"))
            // Replacing every chosen server turns recovery off; the editor re-enables it cleanly on the surviving server.
            feed.body = "socks://127.0.0.1:18102#Replacement"
            call("refresh", obj("id" to source))
            val replacement = snapshot().nodes.single { it.string("name") == "Replacement" }.string("id")
            assertFalse(snapshot().data.mapObject("automation").optBoolean("enabled"))
            assertEquals(emptyList<String>(), snapshot().data.mapObject("automation").strings("nodeIDs"))
            ui.onNode(hasText("Settings") and hasClickAction()).performClick()
            click("General"); click("Connection recovery")
            // The last error stays in the state across tests; only a new report counts.
            val reported = repo.state.value.event
            // The switch saves at once: no Save bar follows it.
            click("Restore the connection automatically")
            ui.waitUntil(5000) { snapshot().data.mapObject("automation").optBoolean("enabled") || repo.state.value.event != reported }
            assertEquals("The save reported ${repo.state.value.error}", reported, repo.state.value.event)
            assertEquals(listOf(replacement), snapshot().data.mapObject("automation").strings("nodeIDs"))
        }
    }
    // Recovery offers the servers of every subscription under its name, and saves which ones enter through Russia.
    @Test fun recoveryEditorOffersServersOfEverySubscription() {
        HTTPFixture().use { feed ->
            call("import", obj("text" to "socks://127.0.0.1:18100#Span%20A"))
            feed.body = "socks://127.0.0.1:18101#%F0%9F%87%B7%F0%9F%87%BA%20Span%20B"
            feed.headers = mapOf("profile-title" to "Second provider")
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            val a = snapshot().nodes.single { it.string("name") == "Span A" }.string("id")
            val b = snapshot().nodes.single { it.string("name").endsWith("Span B") }
            call("select", obj("id" to a))
            call("automation", obj("configuration" to Automation.defaults().put("enabled", true).put("policy", "orderedFallback")
                .put("subscriptionID", snapshot().sourceFor(a).string("id")).put("nodeIDs", JSONArray(listOf(a)))
                .put("targets", JSONArray(listOf(obj("id" to "ui-health", "url" to "http://127.0.0.1:9/health", "expectedStatus" to 204, "expectedBody" to ""))))))
            ui.onNode(hasText("Settings") and hasClickAction()).performClick()
            click("General"); click("Connection recovery")
            click("Add a backup server")
            ui.onNode(hasText("Add a backup server") and hasAnyAncestor(isDialog())).assertIsDisplayed()
            ui.onNode(hasText("Second provider") and hasAnyAncestor(isDialog())).performScrollTo().assertIsDisplayed()
            ui.onNode(hasText(b.string("name")) and hasAnyAncestor(isDialog()) and hasClickAction()).performScrollTo().performClick()
            ui.onNodeWithText("Then try ${b.string("name")}").performScrollTo().assertIsDisplayed()
            ui.onNodeWithContentDescription("Remove").performScrollTo().performClick()
            ui.onAllNodesWithText("Then try ${b.string("name")}").assertCountEquals(0)
            click("Add a backup server")
            ui.onNode(hasText(b.string("name")) and hasAnyAncestor(isDialog()) and hasClickAction()).performScrollTo().performClick()
            val reported = repo.state.value.event
            click("Save")
            ui.waitUntil(5000) { snapshot().data.mapObject("automation").strings("nodeIDs").size == 2 || repo.state.value.event != reported }
            assertEquals("The save reported ${repo.state.value.error}", reported, repo.state.value.event)
            val saved = snapshot().data.mapObject("automation")
            assertEquals(listOf(a, b.string("id")), saved.strings("nodeIDs"))
            assertEquals(listOf(b.string("id")), saved.strings("russianEntryNodeIDs"))
        }
    }
    @Test fun failedRefreshNamesTheProviderTheCauseAndItsSupportLink() {
        HTTPFixture().use { feed ->
            feed.body = "socks://127.0.0.1:18100#Provider%20server"
            feed.headers = mapOf("profile-title" to "Northwind", "support-url" to "https://provider.example/support")
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
            click("Northwind")
            feed.status = 503
            click("Refresh")
            val cause = "Northwind's server reported an error. Nothing is wrong with Elarni or this device; retry later."
            ui.waitUntil(10_000) { ui.onAllNodes(hasText("$cause The last working servers were kept.")).fetchSemanticsNodes().isNotEmpty() }
            // The toast and the error on the subscription screen each offer the provider's support link.
            ui.onAllNodes(hasText("Contact provider") and hasClickAction()).assertCountEquals(2)
            ui.onNodeWithText("Refresh: $cause").assertExists()
            ui.onNodeWithContentDescription("Back").performClick()
            ui.onNode(hasText("Provider error", substring = true)).assertExists()
        }
    }
    // A new subscription whose first download fails opens with its error, Download options and Refresh; it had no servers to keep.
    @Test fun failedFirstDownloadOpensTheSubscriptionToRetry() {
        ui.runOnIdle { ui.activity.copy("https://first-download.invalid/feed") }
        click("Paste from clipboard")
        ui.waitUntil(15_000) { ui.onAllNodes(hasText("Refresh: ", substring = true)).fetchSemanticsNodes().isNotEmpty() }
        val source = snapshot().sources.single()
        assertEquals(listOf("failed", "dns_failed"), listOf(source.string("status"), source.string("refreshError")))
        ui.onNode(hasText("Refresh") and hasClickAction()).assertExists()
        ui.onAllNodes(hasText("The last working servers were kept", substring = true)).assertCountEquals(0)
        click("Download options")
        ui.waitUntil(5000) { ui.onAllNodes(hasText("Download options")).fetchSemanticsNodes().isNotEmpty() }
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
        ui.onNode(hasText("first-download.invalid")).assertExists()
    }
    // Enter subscription URL leaves the clipboard alone, keeps the draft under a refusal, and adds the typed link as a subscription.
    @Test fun enterSubscriptionURLKeepsTheDraftAndAddsOnlyASubscription() {
        ui.runOnIdle { ui.activity.copy("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:18080?encryption=none#Clipboard%20server") }
        click("Enter subscription URL")
        ui.onNodeWithTag("subscription-url-field").performTextInput("http://127.0.0.1:8080")
        click("Add")
        ui.waitUntil(10_000) { ui.onAllNodes(hasText("This is not a subscription link", substring = true)).fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithTag("subscription-url-field").assert(hasText("http://127.0.0.1:8080"))
        assertTrue(snapshot().sources.isEmpty())
        ui.onNodeWithTag("subscription-url-field").performTextReplacement("https://typed-link.invalid/feed")
        click("Add")
        // Its first download fails: the dialog closes and the subscription it kept opens.
        ui.waitUntil(15_000) { ui.onAllNodes(hasText("Refresh: ", substring = true)).fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithTag("subscription-url-field").assertDoesNotExist()
        assertEquals(listOf("https://typed-link.invalid/feed"), snapshot().sources.map { it.string("url") })
        assertTrue(snapshot().nodes.isEmpty())
        assertNull(ui.activity.interaction.subscriptionURL)
        // Cancel leaves nothing behind.
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        ui.onNode(hasText("Home") and hasClickAction()).performClick()
        // The import menu offers it beside Home's own button for a catalog with no servers.
        ui.onNodeWithContentDescription("Import profiles").performClick()
        ui.onNode(hasText("Enter subscription URL") and hasAnyAncestor(isPopup())).performClick()
        ui.onNodeWithTag("subscription-url-field").performTextInput("https://another.invalid/feed")
        click("Cancel")
        ui.onNodeWithTag("subscription-url-field").assertDoesNotExist()
        assertNull(ui.activity.interaction.subscriptionURL)
        assertEquals(1, snapshot().sources.size)
    }
    // The typed link's add outlives a recreated activity, as after a rotation: the dialog keeps its draft with Add disabled
    // until the add ends, so a second tap cannot start a second download.
    @Test fun enterSubscriptionURLStaysPendingAcrossRecreation() {
        HTTPFixture().use { feed ->
            feed.body = "socks://127.0.0.1:18100#Provider%20server"
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            val requests = feed.requests.get()
            // The subscription's approved download holds its answer while the activity is recreated.
            feed.stall = 8000
            ui.onNodeWithContentDescription("Import profiles").performClick()
            ui.onNode(hasText("Enter subscription URL") and hasAnyAncestor(isPopup())).performClick()
            ui.onNodeWithTag("subscription-url-field").performTextInput(feed.url)
            click("Add")
            ui.waitUntil(10_000) { feed.requests.get() > requests }
            ui.activityRule.scenario.recreate()
            ui.onNodeWithTag("subscription-url-field").assert(hasText(feed.url))
            ui.onNode(hasText("Add") and hasClickAction() and hasAnyAncestor(isDialog())).assertIsNotEnabled().performClick()
            ui.waitUntil(20_000) { ui.onAllNodesWithTag("subscription-url-field").fetchSemanticsNodes().isEmpty() }
            assertEquals(requests + 1, feed.requests.get())
            assertEquals(1, snapshot().sources.size)
        }
    }
    // New server adds the one server typed into its form through the import a pasted link takes, with nothing downloaded.
    // A field the core refuses stays named with the draft, also in an activity recreated as after a rotation.
    @Test fun newServerAddsOneTypedServer() {
        click("New server")
        ui.onNodeWithTag("new-server-add").performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithText("Required").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithTag("new-server-name").performTextInput("Typed server")
        ui.activityRule.scenario.recreate()
        ui.onNodeWithText("Required").assertExists()
        ui.onNodeWithTag("new-server-name").assert(hasText("Typed server"))
        ui.onNodeWithTag("new-server-host").performTextInput("127.0.0.1")
        ui.onNodeWithText("Required").assertDoesNotExist()
        ui.onNodeWithTag("new-server-port").performTextInput("8443")
        ui.onNodeWithTag("new-server-id").performTextInput("00000000-0000-4000-8000-000000000001")
        ui.onNodeWithTag("new-server-add").performClick()
        ui.waitUntil(10_000) { ui.onAllNodesWithTag("new-server-add").fetchSemanticsNodes().isEmpty() }
        val source = snapshot().sources.single()
        assertFalse(source.has("url"))
        assertEquals(listOf("Typed server"), snapshot().nodes.map { it.string("name") })
        assertNull(ui.activity.interaction.newServer)
    }
    @Test fun providerRoutingNoteSitsInsideItsAssignment() {
        HTTPFixture().use { feed ->
            val profile = obj("Name" to "Provider routing", "RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1", "DomesticDNSType" to "DoU", "DomesticDNSIP" to "8.8.8.8")
            feed.body = "socks://127.0.0.1:18100#Provider%20server"
            feed.headers = mapOf("profile-title" to "Northwind",
                "routing" to "happ://routing/onadd/" + android.util.Base64.encodeToString(profile.toString().toByteArray(), android.util.Base64.NO_WRAP))
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            // The Routing tab shows the profile the chosen server's subscription runs.
            ui.onNode(hasText("Routing") and hasClickAction()).performClick()
            ui.waitUntil(5000) { ui.onAllNodes(hasTestTag("routing-profile-picker") and hasText("Provider routing") and hasText("In use")).fetchSemanticsNodes().isNotEmpty() }
            ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
            click("Northwind")
            // Below the tile, the group's rounded clip cut the note's end; inside, it is part of the tile.
            val tile = hasText("Routing profile") and hasText("Set by your provider") and hasClickAction()
            ui.waitUntil(5000) { runCatching { ui.onNode(hasScrollToIndexAction()).performScrollToNode(tile) }.isSuccess }
            ui.onNode(tile).assertExists()
        }
    }
    @Test fun refreshOverrideFieldAndTheIntervalThatApplies() {
        HTTPFixture().use { feed ->
            feed.body = "socks://127.0.0.1:18100#Provider%20server"
            feed.headers = mapOf("profile-title" to "Northwind", "profile-update-interval" to "6")
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            val id = snapshot().sources.single().string("id")
            ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
            click("Northwind")
            ui.onNodeWithText("Every 6 h").assertExists()
            ui.onNodeWithText("Set by your provider").assertExists()
            click("Change")
            ui.onNode(hasText("Provider's schedule") and hasText("Every 6 h") and isSelected()).assertExists()
            ui.onNode(hasTestTag("source-advanced") and hasText("None set") and hasStateDescription("Collapsed")).assertExists()
            ui.onAllNodesWithText("User agent").assertCountEquals(0)
            click("My own")
            ui.onNodeWithText("Hours (1–168)").performScrollTo().performTextInput("2")
            click("Save")
            ui.waitUntil(5000) { snapshot().source(id).mapObject("fetchOptions").string("refreshHours") == "2" }
            ui.waitUntil(5000) { ui.onAllNodesWithText("Every 2 h").fetchSemanticsNodes().isNotEmpty() }
            ui.onNodeWithText("Your override").assertExists()
            click("Change")
            ui.onNode(hasText("My own") and isSelected()).assertExists()
            click("Provider's schedule")
            click("Save")
            ui.waitUntil(5000) { !snapshot().source(id).mapObject("fetchOptions").has("refreshHours") }
            ui.waitUntil(5000) { ui.onAllNodesWithText("Every 6 h").fetchSemanticsNodes().isNotEmpty() }
            ui.onNodeWithText("Set by your provider").assertExists()
        }
    }
    @Test fun deviceIDIsCopiedAndResetForOneSubscription() {
        HTTPFixture().use { feed ->
            feed.body = "socks://127.0.0.1:18100#Provider%20server"
            feed.headers = mapOf("profile-title" to "Northwind", "x-hwid-active" to "1")
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            val id = snapshot().sources.single().string("id")
            fun shown() = call("deviceID", obj("id" to id)).getString("deviceId")
            fun short(value: String) = "${value.take(8)}…${value.takeLast(4)}"
            val sent = feed.hwids.getValue("/feed")
            ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
            click("Northwind")
            ui.onNodeWithText(short(sent)).assertExists()
            ui.onNodeWithText("Registered · set by your provider").assertExists()
            ui.onNode(hasText("Each provider gets its own device ID", substring = true)).assertExists()
            click("Copy")
            ui.runOnIdle { assertEquals(sent, ui.activity.getSystemService(android.content.ClipboardManager::class.java).primaryClip!!.getItemAt(0).text.toString()) }
            click("Reset")
            ui.onNodeWithText("Reset device ID for Northwind?").assertExists()
            ui.onNode(hasText("Northwind will see this device as new.", substring = true)).assertExists()
            click("Cancel")
            assertEquals(sent, shown())
            click("Reset")
            ui.onNode(hasText("Reset") and hasAnyAncestor(isDialog())).performClick()
            ui.waitUntil(5000) { shown() != sent }
            val reset = shown()
            ui.waitUntil(5000) { ui.onAllNodesWithText(short(reset)).fetchSemanticsNodes().isNotEmpty() }
            click("Refresh")
            ui.waitUntil(10_000) { feed.hwids["/feed"] == reset && !repo.state.value.busy }
        }
    }
    @Test fun providerServerIsHiddenAndShownAgain() {
        HTTPFixture().use { feed ->
            feed.body = "socks://127.0.0.1:18100#Kept%20server\nsocks://127.0.0.1:18101#Unwanted%20server"
            feed.headers = mapOf("profile-title" to "Northwind")
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            // An app routed through the server follows the routing rules once it is hidden, and the dialog says so.
            val app = call("apps").objects("apps").first()
            val listed = app.string("package")
            fun target() = snapshot().settings.getJSONObject("perAppTargets").getString(listed)
            call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(listed)),
                "perAppTargets" to obj(listed to "node:${snapshot().nodes.single { it.string("name") == "Unwanted server" }.string("id")}"))))
            ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
            click("Northwind")
            click("Unwanted server")
            ui.onAllNodesWithText("Delete server").assertCountEquals(0)
            click("Hide server")
            ui.onNodeWithText("Unwanted server stays hidden after refreshes. Show it again from Hidden servers. " +
                "Per-app routing sends 1 app through it (${app.string("name")}). That app will follow the routing rules.").assertExists()
            click("Hide")
            ui.waitUntil(5000) { snapshot().nodes.map { it.string("name") } == listOf("Kept server") }
            assertEquals("routing", target())
            click("Northwind")
            val before = feed.requests.get()
            click("Refresh")
            ui.waitUntil(10_000) { feed.requests.get() > before && !repo.state.value.busy }
            assertEquals(listOf("Kept server"), snapshot().nodes.map { it.string("name") })
            ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasText("Hidden servers · 1"))
            click("Show again")
            ui.onNode(hasText("Show again") and hasAnySibling(hasText("Unwanted server"))).performClick()
            ui.waitUntil(5000) { snapshot().nodes.map { it.string("name") } == listOf("Kept server", "Unwanted server") }
            ui.onAllNodesWithText("Hidden servers", substring = true).assertCountEquals(0)
            assertEquals("Showing the server again gives it no app back", "routing", target())
        }
    }
    // A refresh that took an app's server said nothing, and Connect then failed naming no app.
    @Test fun perAppTargetWhoseServerLeftIsNamedByTheRefreshAndByConnect() {
        fun shell(command: String) = android.os.ParcelFileDescriptor.AutoCloseInputStream(InstrumentationRegistry.getInstrumentation().uiAutomation
            .executeShellCommand(command)).bufferedReader().use { it.readText() }
        HTTPFixture().use { feed ->
            feed.body = "socks://127.0.0.1:18100#Feed%20selected\nsocks://127.0.0.1:18101#Feed%20app%20server"
            feed.headers = mapOf("profile-title" to "Northwind")
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            fun fed(name: String) = snapshot().nodes.single { it.string("name") == name }.string("id")
            call("select", obj("id" to fed("Feed selected")))
            val app = call("apps").objects("apps").first()
            val label = app.string("name")
            call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(app.string("package"))),
                "perAppTargets" to obj(app.string("package") to "node:${fed("Feed app server")}"), "xrayTunEnabled" to true)))
            // The refresh takes the selected server too: both notices are one message, so neither replaces the other.
            feed.body = "socks://127.0.0.1:18102#Feed%20replacement"
            ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
            click("Northwind")
            click("Refresh")
            val notice = "The server you had selected is gone from its subscription. Elarni selected another server. " +
                "1 app in Per-app routing ($label) lost its server, which left the subscription. Choose another target for it in Per-app routing."
            ui.waitUntil(10_000) { ui.onAllNodesWithText(notice).fetchSemanticsNodes().isNotEmpty() }
            assertEquals(listOf("Feed replacement"), snapshot().nodes.map { it.string("name") })
            ui.onAllNodesWithContentDescription("Dismiss").fetchSemanticsNodes().takeIf { it.isNotEmpty() }?.let { ui.onNodeWithContentDescription("Dismiss").performClick() }
            // Connect fails, and says which app's target to change.
            shell("appops set ${ui.activity.packageName} ACTIVATE_VPN allow")
            // Android 13 added the permission; an older system knows none of that name.
            if (android.os.Build.VERSION.SDK_INT >= 33) InstrumentationRegistry.getInstrumentation().uiAutomation.grantRuntimePermission(ui.activity.packageName, android.Manifest.permission.POST_NOTIFICATIONS)
            ui.onNode(hasText("Home") and hasClickAction()).performClick()
            click("Connect")
            val message = "1 app in Per-app routing ($label) uses a server that no longer exists. Choose another target for it in Per-app routing."
            ui.waitUntil(20_000) { ui.onAllNodesWithText(message).fetchSemanticsNodes().isNotEmpty() }
            assertEquals("per_app_target_missing", repo.state.value.error)
            ui.onNode(hasText("Settings") and hasClickAction()).performClick()
            click("Backup and repair"); click("Troubleshooting")
            ui.waitUntil(5000) { ui.onAllNodesWithText(message).fetchSemanticsNodes().isNotEmpty() }
        }
    }
    @Test fun homePullDownRefreshesSubscriptions() {
        HTTPFixture().use { feed ->
            feed.body = "socks://127.0.0.1:18100#Germany%20Demo"
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            ui.onNode(hasText("Home") and hasClickAction()).performClick()
            ui.waitForIdle()
            feed.body = "socks://127.0.0.1:18100#Germany%20Demo\nsocks://127.0.0.1:18101#Germany%20Pulled"
            val before = feed.requests.get()
            ui.onNode(hasScrollToIndexAction()).performTouchInput { swipeDown() }
            ui.waitUntil(10_000) { snapshot().nodes.any { it.string("name") == "Germany Pulled" } }
            assertTrue(feed.requests.get() > before)
        }
    }
    // Nothing else on Home says that a pull updates subscriptions, and TalkBack cannot pull: a line above the connection
    // says how old the servers are, offers the gesture until it is used once, and refreshes when tapped.
    @Test fun homeFreshnessLineTeachesThePullAndRefreshesOnTap() {
        val prefs = ui.activity.getSharedPreferences("ui", android.content.Context.MODE_PRIVATE)
        prefs.edit().remove("pulledToRefresh").commit()
        HTTPFixture().use { feed ->
            feed.body = "socks://127.0.0.1:18100#Germany%20Demo"
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            // Home reads the flag when it is composed: leave and come back.
            ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
            ui.onNode(hasText("Home") and hasClickAction()).performClick()
            val list = ui.onNode(hasScrollToIndexAction())
            val line = hasTestTag("subscription-freshness")
            list.performScrollToNode(line)
            ui.onNode(line).assert(hasText("Updated just now", substring = true)).assert(hasText("Pull down to update", substring = true)).assertHasClickAction()
            assertTrue("First on Home, above the connection", ui.onNode(line).fetchSemanticsNode().boundsInRoot.bottom <= ui.onAllNodesWithText("Disconnected").onFirst().fetchSemanticsNode().boundsInRoot.top)
            feed.body = "socks://127.0.0.1:18100#Germany%20Demo\nsocks://127.0.0.1:18101#Germany%20Tapped"
            ui.onNode(line).performClick()
            ui.waitUntil(10_000) { snapshot().nodes.any { it.string("name") == "Germany Tapped" } }
            // A tap is not the gesture: once the refresh ends, the line still teaches it.
            ui.waitUntil(10_000) { ui.onAllNodes(line and hasText("Pull down to update", substring = true)).fetchSemanticsNodes().isNotEmpty() }
            list.performScrollToIndex(0)
            list.performTouchInput { swipeDown() }
            ui.waitUntil(10_000) { prefs.getBoolean("pulledToRefresh", false) }
            ui.waitUntil(10_000) { !repo.state.value.busy }
            list.performScrollToNode(line)
            ui.waitUntil(10_000) { ui.onAllNodes(line and hasText("Updated just now", substring = true)).fetchSemanticsNodes().isNotEmpty() }
            ui.onNode(line).assert(hasText("Pull down to update", substring = true).not())
            // A provider that fails is counted and does not hold the line at its own older time.
            HTTPFixture().use { broken ->
                broken.body = "socks://127.0.0.1:18102#Germany%20Broken"
                call("approveSource", obj("token" to call("import", obj("text" to broken.url)).getJSONObject("warning").getString("token")))
                broken.status = 503
                ui.onNode(line).performClick()
                ui.waitUntil(10_000) { ui.onAllNodes(line and hasText("1 not updated", substring = true)).fetchSemanticsNodes().isNotEmpty() }
                ui.onNode(line).assert(hasText("Updated just now", substring = true))
            }
        }
    }
    // Home's top bar has a button for every subscription with a link, beside Import, as on the iPhone; a list of
    // the user's own servers has nothing to refresh.
    @Test fun homeTopBarButtonRefreshesEverySubscription() {
        val button = hasTestTag("refresh-all-subscriptions")
        call("import", obj("text" to "socks://127.0.0.1:18103#Own%20server"))
        ui.onNode(hasText("Home") and hasClickAction()).performClick()
        ui.waitForIdle()
        ui.onNode(button).assertDoesNotExist()
        HTTPFixture().use { first -> HTTPFixture().use { second ->
            first.body = "socks://127.0.0.1:18100#Germany%20Demo"
            second.body = "socks://127.0.0.1:18101#Sweden%20Demo"
            for (feed in listOf(first, second)) call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            ui.waitUntil(5000) { ui.onAllNodes(button).fetchSemanticsNodes().isNotEmpty() }
            ui.onNode(button).assert(hasContentDescription("Refresh all subscriptions")).assertIsEnabled()
            capture("home-refresh-all")
            first.body += "\nsocks://127.0.0.1:18102#Germany%20Tapped"
            second.body += "\nsocks://127.0.0.1:18104#Sweden%20Tapped"
            // A held download keeps the update up while the test looks at the button.
            first.stall = 2000
            ui.onNode(button).performClick()
            ui.waitUntil(5000) { ui.onAllNodes(button and isNotEnabled()).fetchSemanticsNodes().isNotEmpty() }
            ui.waitUntil(15_000) { snapshot().nodes.map { it.string("name") }.containsAll(listOf("Germany Tapped", "Sweden Tapped")) }
            ui.waitUntil(5000) { !repo.state.value.busy }
            ui.onNode(button).assertIsEnabled()
            // Two presses in one frame, before the button turns off, start one pass: one download per subscription.
            val ids = snapshot().sources.filter { it.has("url") }.map { it.string("id") }
            val before = first.requests.get() to second.requests.get()
            first.stall = 1000
            ui.runOnUiThread { repeat(2) { ui.activity.refreshAll(ids) } }
            ui.waitUntil(15_000) { !repo.state.value.busy }
            assertEquals(before.first + 1 to before.second + 1, first.requests.get() to second.requests.get())
        } }
    }
    // A strip with Cancel used to come up at the bottom over the last servers, once for each subscription, while the
    // spinner at the top showed the same update. The update line at the top of Home and Subscriptions carries the
    // progress and the Cancel, Cancel ends the whole update, and a page without the line keeps the strip.
    @Test fun subscriptionUpdateShowsItsCancelAtTheTopAndEndsWhole() {
        HTTPFixture().use { first -> HTTPFixture().use { second ->
            first.body = "socks://127.0.0.1:18100#Germany%20Demo"; first.headers = mapOf("profile-title" to "Northwind")
            second.body = "socks://127.0.0.1:18101#Sweden%20Demo"; second.headers = mapOf("profile-title" to "Southwind")
            for (feed in listOf(first, second)) call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            call("select", obj("id" to snapshot().nodes.first().string("id")))
            val ids = snapshot().sources.map { it.string("id") }
            val requests = { first.requests.get() + second.requests.get() }
            ui.onNode(hasText("Home") and hasClickAction()).performClick()
            ui.waitForIdle()
            // One update from the first subscription to the last, though each is its own command.
            val seen = java.util.concurrent.CopyOnWriteArrayList<AppState>()
            val watch = repo.scope.launch(Dispatchers.Unconfined) { repo.state.collect { seen += it } }
            var before = requests()
            runBlocking { ui.activity.refreshAll(ids).join() }
            ui.waitUntil(5000) { !repo.state.value.busy }
            watch.cancel()
            assertEquals(before + 2, requests())
            val update = seen.dropWhile { !it.refreshing }.dropLastWhile { !it.refreshing }
            assertTrue("The update shows without a gap between its subscriptions: ${seen.map { it.working to it.updates }}", update.isNotEmpty() && update.all { it.refreshing && it.busy })
            assertTrue("Each subscription is its own command", update.any { !it.working })

            val strip = hasTestTag("busy-strip"); val cancel = hasTestTag("cancel-update")
            val updating = hasTestTag("subscription-freshness") and hasText("Updating subscriptions…", substring = true)
            val connect = hasText("Connect") and hasClickAction()
            ui.onNode(connect).assertIsEnabled()
            // Held downloads keep the update up while the test looks at it.
            first.stall = 4000; second.stall = 4000
            before = requests()
            val importMenu = ui.onNodeWithContentDescription("Import profiles")
            val importInk = ink(importMenu.assertIsEnabled())
            ui.onNode(hasScrollToIndexAction()).performTouchInput { swipeDown() }
            ui.waitUntil(5000) { ui.onAllNodes(updating).fetchSemanticsNodes().isNotEmpty() }
            // Import waits for the update, and its icon and label dim with it.
            val busyInk = ink(importMenu.assertIsNotEnabled())
            assertTrue("Disabled Import $busyInk is not lighter than enabled $importInk", busyInk.luminance() > importInk.luminance() + 0.1f)
            ui.onNode(strip).assertDoesNotExist()
            // Connect waits for the update; it used to turn into a second Stop.
            ui.onNode(hasText("Stop") and hasClickAction()).assertDoesNotExist()
            ui.onNode(connect).assertIsNotEnabled()
            // The line shows before the first download is asked for; Cancel is for one that is held.
            ui.waitUntil(5000) { requests() == before + 1 }
            ui.onNode(cancel).performClick()
            ui.waitUntil(3000) { !repo.state.value.busy }
            assertEquals("Cancel ends the update, not only the download it interrupted", before + 1, requests())
            ui.waitUntil(3000) { ui.onAllNodes(updating).fetchSemanticsNodes().isEmpty() }
            ui.onNode(cancel).assertDoesNotExist()
            ui.onNode(connect).assertIsEnabled()

            ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
            ui.waitForIdle()
            ui.onNode(updating).assertDoesNotExist()
            before = requests()
            ui.onNode(hasScrollToIndexAction()).performTouchInput { swipeDown() }
            ui.waitUntil(5000) { ui.onAllNodes(updating).fetchSemanticsNodes().isNotEmpty() }
            ui.onNode(strip).assertDoesNotExist()
            // The line shows before the first download is asked for; Cancel is for one that is held.
            ui.waitUntil(5000) { requests() == before + 1 }
            ui.onNode(cancel).performClick()
            ui.waitUntil(3000) { !repo.state.value.busy }
            assertEquals(before + 1, requests())
            ui.waitUntil(3000) { ui.onAllNodes(updating).fetchSemanticsNodes().isEmpty() }

            // A subscription's own page has no update line, so the strip and its Cancel stay there. The notice of the
            // cancelled update would cover Refresh at the foot of the page.
            ui.onNodeWithContentDescription("Dismiss").performClick()
            ui.waitUntil(3000) { ui.onAllNodesWithContentDescription("Dismiss").fetchSemanticsNodes().isEmpty() }
            val beforeOpen = requests()
            click("Northwind")
            // Opening a remote subscription's details page queries its live account info (?format=info); wait for it
            // before baselining the Refresh request count.
            ui.waitUntil(5000) { requests() == beforeOpen + 1 }
            before = requests()
            click("Refresh")
            ui.waitUntil(5000) { ui.onAllNodes(strip).fetchSemanticsNodes().isNotEmpty() && requests() == before + 1 }
            ui.onNode(cancel).assertDoesNotExist()
            ui.onNode(hasText("Cancel") and hasClickAction() and hasAnyAncestor(strip)).performClick()
            ui.waitUntil(3000) { !repo.state.value.busy }
            assertEquals(before + 1, requests())
            ui.waitUntil(3000) { ui.onAllNodes(strip).fetchSemanticsNodes().isEmpty() }

            // A Connect from elsewhere (the tile, an automation) interrupts the download in progress as it always
            // did; only the update's own Cancel ends the update, which would skip the other subscriptions unseen.
            before = requests()
            val interrupted = ui.activity.refreshAll(ids)
            ui.waitUntil(5000) { requests() == before + 1 }
            repo.cancel()
            runBlocking { interrupted.join() }
            assertEquals(before + 2, requests())
        } }
    }
    // A tap during the app's own work, a recovery round or a scheduled refresh, changed nothing on the screen until that work
    // ended. The strip now says that the change waits; the work alone shows none, and a wait has nothing to cancel.
    @Test fun aChangeThatWaitsForItsTurnShowsInTheStrip() {
        HTTPFixture().use { feed ->
            feed.body = "socks://127.0.0.1:18100#Germany%20Demo"
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            val node = snapshot().nodes.single().string("id")
            val strip = hasTestTag("busy-strip"); val words = hasText("Waiting…") and hasAnyAncestor(strip)
            val requests = feed.requests.get()
            feed.stall = 6000
            val refresh = repo.scope.launch { repo.maintenance(snapshot().sources.single().getDouble("nextRefreshAt"), wait = true) }
            ui.waitUntil(5000) { feed.requests.get() == requests + 1 }
            Thread.sleep(1500)
            ui.onNode(strip).assertDoesNotExist()
            val change = repo.scope.launch { repo.execute("favorite", obj("id" to node, "value" to true)) }
            ui.waitUntil(3000) { ui.onAllNodes(words).fetchSemanticsNodes().isNotEmpty() }
            assertTrue(repo.state.value.waiting && !repo.state.value.busy)
            ui.onNode(hasText("Cancel") and hasAnyAncestor(strip)).assertDoesNotExist()
            capture("waiting-strip")
            runBlocking { change.join(); refresh.join() }
            assertTrue(snapshot().nodes.single().getBoolean("favorite"))
            ui.waitUntil(3000) { ui.onAllNodes(strip).fetchSemanticsNodes().isEmpty() }
        }
    }
    @Test fun subscriptionsAndRoutingUseIPhoneSections() {
        HTTPFixture().use { feed ->
            feed.body = "socks://127.0.0.1:18100#Provider%20server"
            feed.headers = mapOf("profile-title" to "Parity provider", "subscription-userinfo" to "upload=10; download=20; total=1000; expire=2000000000")
            val warning = call("import", obj("text" to feed.url)).getJSONObject("warning")
            call("approveSource", obj("token" to warning.getString("token")))
            val provider = snapshot().sources.single()
            call("import", obj("text" to "socks://127.0.0.1:18101#Local%20server"))
            val local = snapshot().sources.single { it.string("id") != provider.string("id") }
            call("renameSource", obj("id" to local.string("id"), "name" to "Pinned local"))
            call("saveRouting", obj("text" to obj("Name" to "Parity routing", "GlobalProxy" to "true", "RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1", "DomesticDNSType" to "DoU", "DomesticDNSIP" to "1.1.1.1").toString()))
            val route = snapshot().routes.single()
            ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
            ui.onNodeWithText("970 B left").assertExists()
            ui.onNodeWithContentDescription("Data remaining").assertExists()
            capture("subscriptions-parity")
            click("Pinned local")
            click("Pin group")
            ui.waitUntil(5000) { snapshot().source(local.string("id")).optBoolean("pinned") }
            click("Rename")
            ui.onNodeWithText("Name").performTextReplacement("Renamed local")
            click("Save")
            ui.waitUntil(5000) { snapshot().source(local.string("id")).string("name") == "Renamed local" }
            ui.onNodeWithContentDescription("Back").performClick()
            assertTrue(ui.onNodeWithText("Renamed local").fetchSemanticsNode().boundsInRoot.top < ui.onNodeWithText("Parity provider").fetchSemanticsNode().boundsInRoot.top)
            click("Parity provider")
            click("Provider defaults"); click("Parity routing")
            ui.waitUntil(5000) { snapshot().assignments.string(provider.string("id")) == route.string("id") }
            ui.onNodeWithText("Provider").performScrollTo().assertExists()
            capture("subscription-detail-parity")
            // Its servers take two lines, as on Home.
            val server = hasText("Provider server") and hasClickAction()
            ui.onNode(hasScrollToIndexAction()).performScrollToNode(server)
            val height = ui.onNode(server).getBoundsInRoot().height
            assertTrue("Server row is $height tall", height <= 72.dp)
            ui.onNode(hasText("Routing") and hasClickAction()).performClick()
            // The selected server's subscription runs it: the tab shows it in use, and its details list where it is used.
            ui.waitUntil(5000) { ui.onAllNodes(hasTestTag("routing-profile-picker") and hasText("Parity routing") and hasText("In use")).fetchSemanticsNodes().isNotEmpty() }
            routingMenu("Profile details")
            ui.onNodeWithText("Assignments").performScrollTo()
            ui.onNodeWithText("Assigned to Parity provider").assertExists()
            ui.onNodeWithText("Edit routing and DNS").assertExists()
            ui.onNodeWithText("Edit JSON").assertExists()
            ui.onNodeWithText("Duplicate").assertExists()
            ui.onNodeWithText("Routing data").performScrollTo()
            capture("routing-detail-parity")
            click("Edit routing and DNS")
            capture("routing-rules-parity")
            click("DNS")
            ui.onNodeWithTag("routing-fake-dns").performScrollTo().assertExists()
            capture("routing-dns-parity")
            click("Advanced")
            ui.onNodeWithText("Profile name").assertExists()
            capture("routing-advanced-parity")
            // Unchanged, the editor's Back leaves without asking, and the details' Back returns to the tab.
            ui.onNodeWithContentDescription("Back").performClick()
            ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-editor").fetchSemanticsNodes().isEmpty() }
            ui.onNodeWithContentDescription("Back").performClick()
            capture("routing-parity")
            ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
            feed.headers = mapOf("profile-title" to "Parity provider", "subscription-userinfo" to "upload=9223372036854775807; download=9223372036854775807; total=1000; expire=0")
            call("refresh", obj("id" to provider.string("id")))
            ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasText("Data exhausted"))
            ui.onNodeWithText("No expiry").assertExists()
        }
    }

    @Test fun homeOrdersFavoritesFirstChecksExitAndHidesServersTogether() {
        HTTPFixture().use { trace ->
            trace.body = "fl=29f\nip=203.0.113.7\nloc=DE\n"
            // An import keeps one server per endpoint, so each working server has its own SOCKS port.
            val (a, b, d) = List(3) { java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort } }
            Native.call("runXrayFromJson", obj("configJSON" to obj("log" to obj("loglevel" to "none"),
                "inbounds" to JSONArray(listOf(a, b, d).map { obj("listen" to "127.0.0.1", "port" to it, "protocol" to "socks", "settings" to obj("auth" to "noauth")) }),
                "outbounds" to JSONArray(listOf(obj("protocol" to "freedom")))).toString()))
            Settings.exitTraceURL = trace.url
            try {
                // The latency test reads the same fixture and compares its whole body, so only the server on port 9 fails it.
                call("settings", obj("settings" to obj("probeURL" to trace.url, "probeExpectedStatus" to 200, "probeExpectedBody" to trace.body)))
                call("import", obj("text" to listOf("A" to a, "B" to b, "C" to 9, "D" to d).joinToString("\n") { (name, port) -> "socks://127.0.0.1:$port#Netherlands%20$name" }))
                fun id(name: String) = snapshot().nodes.single { it.string("name") == name }.getString("id")
                call("select", obj("id" to id("Netherlands D")))
                call("favorite", obj("id" to id("Netherlands B"), "value" to true))
                fun top(name: String) = ui.onNodeWithText(name).fetchSemanticsNode().positionInRoot.y
                ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasText("Netherlands C"))
                assertTrue("A favorite leads its country", top("Netherlands B") < top("Netherlands A"))
                call("settings", obj("settings" to obj("favoritesFirst" to false)))
                ui.waitUntil(5000) { !snapshot().settings.optBoolean("favoritesFirst", true) }
                ui.waitForIdle()
                assertTrue("Provider order without favorites first", top("Netherlands A") < top("Netherlands B"))
                // Check exit reads the trace through the server and says when its name disagrees.
                ui.onNode(hasContentDescription("Server actions") and hasAnyAncestor(hasText("Netherlands A"))).performClick()
                ui.onNode(hasText("Check exit") and hasAnyAncestor(isPopup())).performClick()
                ui.waitUntil(15_000) { ui.onAllNodesWithText("Exit: Germany · 203.0.113.7").fetchSemanticsNodes().isNotEmpty() }
                ui.onNodeWithText("Netherlands A's name says Netherlands, but its exit is in Germany.").assertExists()
                ui.onNodeWithContentDescription("Test visible servers").performClick()
                ui.waitUntil(20_000) { repo.state.value.pings.size == 4 && !repo.state.value.busy }
                val pings = listOf("A", "B", "C", "D").map { repo.state.value.pings.getValue(id("Netherlands $it")) }
                assertEquals(pings.map { it.string("error") }.toString(),
                    listOf("success", "success", "failed", "success"), pings.map { it.string("status") })
                // Select mode keeps the selected server and hides or deletes the others together.
                ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
                click(snapshot().sources.single().string("name"))
                click("Select servers")
                // Delete waits for a choice: until then it dims like any disabled button.
                val delete = ui.onNode(hasText("Delete") and hasClickAction()).assertIsNotEnabled()
                val idle = ink(delete)
                click("Select unreachable")
                assertTrue("Disabled Delete $idle is not lighter than enabled ${ink(delete)}", idle.luminance() > ink(delete).luminance() + 0.1f)
                ui.onNodeWithText("1 selected").assertExists()
                ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasText("Netherlands D"))
                ui.onNodeWithTag("select-node-${id("Netherlands D")}", useUnmergedTree = true).assertIsNotEnabled()
                ui.onNodeWithTag("select-node-${id("Netherlands B")}", useUnmergedTree = true).performClick()
                ui.onNodeWithText("2 selected").assertExists()
                click("Delete")
                ui.onNodeWithText("Delete 2 servers?").assertExists()
                ui.onNode(hasText("Delete") and hasAnyAncestor(isDialog())).performClick()
                ui.waitUntil(5000) { snapshot().nodes.size == 2 }
                assertEquals(listOf("Netherlands A", "Netherlands D"), snapshot().nodes.map { it.string("name") })
                ui.onNodeWithText("Select unreachable").assertDoesNotExist()
            } finally { Settings.exitTraceURL = Settings.EXIT_TRACE_URL; Native.call("stopXray") }
        }
    }

    @Test fun subscriptionBrowserAndProbeStayWithinTheirGroup() {
        HTTPFixture().use { origin ->
            // A real SOCKS server, so the editor's proxy test reaches the core's response contract.
            val upstream = java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
            Native.call("runXrayFromJson", obj("configJSON" to obj("log" to obj("loglevel" to "none"),
                "inbounds" to JSONArray(listOf(obj("listen" to "127.0.0.1", "port" to upstream, "protocol" to "socks", "settings" to obj("auth" to "noauth")))),
                "outbounds" to JSONArray(listOf(obj("protocol" to "freedom")))).toString()))
            try {
                call("import", obj("text" to "socks://127.0.0.1:$upstream#Scoped%20server"))
                val source = snapshot().sources.single(); val id = source.getString("id")
                call("renameSource", obj("id" to id, "name" to "Scoped group"))
                // Local imports share one group, so the other group is a provider.
                HTTPFixture().use { feed ->
                    feed.body = "socks://127.0.0.1:1#Other%20group%20server"
                    call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
                }
                val other = snapshot().sources.first { it.string("id") != id }
                call("renameSource", obj("id" to other.getString("id"), "name" to "Other group"))
                call("settings", obj("settings" to obj("probeURL" to origin.url, "probeExpectedStatus" to 200)))
                ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
                click("Scoped group"); click("Browse servers")
                ui.onNodeWithText("Scoped server").assertExists()
                ui.onNodeWithText("Other group server").assertDoesNotExist()
                click("Test servers")
                click("Proxy"); ui.onNodeWithText("Direct TCP").performClick()
                click("Run test")
                ui.waitUntil(10_000) { repo.state.value.pings.values.any { it.string("status") == "success" } }
                val nodeId = source.objects("nodes").single().getString("id")
                assertEquals("success", repo.state.value.pings.getValue(nodeId).string("status"))
                assertFalse(repo.state.value.pings.containsKey(other.objects("nodes").single().getString("id")))
                // The saved defaults expect an empty body; the editor must send it.
                ui.waitUntil(5000) { !repo.state.value.busy }
                click("Direct TCP"); ui.onNodeWithText("Proxy").performClick()
                click("Run test")
                ui.waitUntil(10_000) { !repo.state.value.busy && repo.state.value.pings[nodeId]?.string("protocol") == "proxy" }
                assertEquals("success", repo.state.value.pings.getValue(nodeId).string("status"))
                // The core accepts at most 15 s.
                val tested = repo.state.value.pings.getValue(nodeId).getDouble("timestamp")
                editSetting("Timeout, 1–15 s", "30")
                click("Run test")
                ui.waitUntil(20_000) { !repo.state.value.busy && repo.state.value.pings.getValue(nodeId).getDouble("timestamp") > tested }
                assertEquals("success", repo.state.value.pings.getValue(nodeId).string("status"))
                val direct = call("ping", Settings.probeArgs(snapshot().settings, listOf(nodeId)).put("timeout", 16))
                assertEquals("invalid_input", direct.objects("results").single().string("error"))
            } finally { Native.call("stopXray") }
        }
    }

    @Test fun iosHierarchyKeepsAndroidNavigationAndAppearance() {
        val links = listOf("socks://127.0.0.1:18100#Germany%20Demo", "socks://127.0.0.1:18101#Netherlands%20Demo")
        call("import", obj("text" to links.joinToString("\n")))
        call("select", obj("id" to snapshot().nodes.first().getString("id")))
        assertEquals("evergreen", snapshot().settings.getString("accent"))
        ui.onNodeWithContentDescription("Elarni").assertExists()
        ui.onNodeWithContentDescription("Import profiles").assertHasClickAction().assertHeightIsAtLeast(48.dp)
        ui.onNode(hasText("Connect") and hasClickAction()).assertHeightIsAtLeast(48.dp)
        ui.onNodeWithText("Disconnected").assertExists()
        capture("home-light")
        // Home leaves room for servers; Troubleshooting and recovery are in Settings.
        ui.onAllNodesWithText("Troubleshoot").assertCountEquals(0)
        ui.onAllNodesWithText("Recovery settings").assertCountEquals(0)
        // A server takes two lines, so more of them fit on the first screen.
        val server = hasText("Germany Demo") and isSelected()
        ui.onNode(hasScrollToIndexAction()).performScrollToNode(server)
        val height = ui.onNode(server).getBoundsInRoot().height
        assertTrue("Server row is $height tall", height <= 72.dp)
        ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
        capture("subscriptions-light")
        ui.onNode(hasText("Routing") and hasClickAction()).performClick()
        capture("routing-light")
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        capture("settings-light")
        click("Appearance")
        click("Evergreen"); click("Blue")
        click("Follow system"); click("Dark")
        click("Save")
        ui.waitUntil(5000) { snapshot().settings.string("accent") == "blue" && snapshot().settings.string("theme") == "dark" }
        ui.activityRule.scenario.recreate()
        assertEquals("blue", snapshot().settings.getString("accent"))
        ui.onNode(hasText("Home") and hasClickAction()).performClick()
        capture("home-dark-blue")
        call("settings", obj("settings" to obj("accent" to "evergreen")))
        capture("home-dark")
        ui.onNodeWithContentDescription("Import profiles").performClick()
        ui.onNodeWithText("Paste from clipboard").assertExists()
        capture("import-dark")
        click("Scan QR code")
        ui.onNodeWithContentDescription("Choose QR image").assertExists()
        ui.onNodeWithText("Photograph QR").assertExists()
        capture("qr-dark")
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        ui.onNodeWithText("Appearance").assertExists()
        ui.onNodeWithContentDescription("Back").performClick()
        ui.onNodeWithText("General").assertExists()
        capture("settings-dark")
    }

    // A rotation must not stack a second Restore screen behind the first.
    @Test fun rotationOnRestoreKeepsOneScreen() {
        ui.runOnUiThread { ui.activity.interaction.restore = "{}" }
        ui.waitUntil(5000) { ui.onAllNodesWithText("Replaces subscriptions and routing", substring = true).fetchSemanticsNodes().isNotEmpty() }
        ui.activityRule.scenario.recreate()
        ui.onNodeWithText("Replaces subscriptions and routing", substring = true).assertExists()
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        ui.waitForIdle()
        ui.onAllNodesWithText("Replaces subscriptions and routing", substring = true).assertCountEquals(0)
    }
    // An import whose destination review vanished unanswered must not move a later, unrelated save.
    @Test fun abandonedImportDoesNotMoveALaterSave() {
        HTTPFixture().use { feed ->
            feed.body = "socks://127.0.0.1:18100#Abandoned"
            ui.onNode(hasText("Settings") and hasClickAction()).performClick()
            click("Server tests")
            ui.runOnUiThread { ui.activity.run("import", obj("text" to feed.url)) }
            ui.waitUntil(10_000) { repo.state.value.approval != null }
            // D-2: an applied change no longer clears a subscription's review. It ends unanswered here by a reject from outside
            // the screen, as its expiry or a Disconnect would end it.
            call("settings", obj("settings" to obj("probeMethod" to "HEAD")))
            assertNotNull(repo.state.value.approval)
            call("reject")
            ui.waitUntil(5000) { repo.state.value.approval == null }
            editSetting("Timeout", "7")
            click("Save")
            ui.waitUntil(5000) { snapshot().settings.optInt("probeTimeout") == 7 }
            Thread.sleep(1000); ui.waitForIdle()
            ui.onNodeWithText("Timeout").assertExists()
        }
    }
    // A General draft left open must not revert a sort chosen on a server list since.
    @Test fun openGeneralDraftKeepsASortChosenOnAServerList() {
        call("import", obj("text" to "socks://127.0.0.1:18100#Sort%20fixture"))
        call("renameSource", obj("id" to snapshot().sources.single().getString("id"), "name" to "Sort group"))
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("General")
        ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
        click("Sort group"); click("Browse servers")
        ui.onNodeWithContentDescription("Server options").performClick()
        ui.onNode(hasText("Lowest latency") and hasAnyAncestor(isPopup())).performClick()
        ui.waitUntil(5000) { snapshot().settings.string("sort") == "latency" }
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        val hours = snapshot().settings.getInt("subscriptionAutoUpdateHours")
        editSetting("Refresh interval", "${hours + 1}")
        click("Save")
        ui.waitUntil(5000) { snapshot().settings.getInt("subscriptionAutoUpdateHours") == hours + 1 }
        assertEquals("latency", snapshot().settings.string("sort"))
    }
    // Leaving a server test drops its unsent expected body, as it drops the other fields there.
    @Test fun serverTestDropsAnUnsentBodyOnBack() {
        call("import", obj("text" to "socks://127.0.0.1:18100#Body%20fixture"))
        call("renameSource", obj("id" to snapshot().sources.single().getString("id"), "name" to "Body group"))
        ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
        click("Body group")
        click("Test servers")
        editSetting("Expected response body", "stale")
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        click("Test servers")
        ui.onNodeWithText("Expected response body").performScrollTo().assert(!hasText("stale", substring = true))
    }
    // The compiler falls back to a legacy bootstrap key, which must not bring back an IP the form cleared.
    @Test fun aClearedLegacyBootstrapIPStaysCleared() {
        call("saveRouting", obj("text" to obj("Name" to "Legacy DNS", "RemoteDNSType" to "DoH", "RemoteDNSDomain" to "https://dns.google/dns-query",
            "RemoteDns" to "8.8.8.8", "DomesticDNSType" to "DoU", "DomesticDNSIP" to "1.1.1.1").toString()))
        val id = snapshot().routes.single().getString("id")
        viewRouting("Legacy DNS")
        routingMenu("Edit routing and DNS")
        click("DNS")
        // A DoH resolver's own address is its bootstrap IP.
        ui.onNodeWithText("Bootstrap IP").assertExists()
        ui.onNodeWithTag("routing-dns-ip:0").performScrollTo().performTextClearance()
        saveRoutingEditor()
        ui.waitUntil(5000) { snapshot().route(id).mapObject("profile").let { it.string("RemoteDNSIP").isEmpty() && it.string("RemoteDns").isEmpty() } }
    }
    // The Routing tab draws the checks a connection passes, in the order Elarni makes them; a check of a site or an app
    // stops on one of them with one answer and dims the rest, and clearing it shows the whole path again.
    @Test fun routingTabDrawsThePathAndOneCheckAnswer() {
        call("import", obj("text" to "vless://00000000-0000-4000-8000-000000000003@127.0.0.1:18080?encryption=none#Path%20server"))
        val source = snapshot().sources.single().string("id")
        fun node(tag: String) = ui.onNodeWithTag(tag)
        // A step's card opens its editor, so TalkBack reads it as one control: its lanes and chips are in the unmerged tree.
        fun inner(tag: String) = ui.onNodeWithTag(tag, useUnmergedTree = true)
        fun scroll(tag: String) {
            val item = when { tag.startsWith("routing-chip:app:") || tag.startsWith("routing-lane-apps-") -> "routing-step-apps"; tag.startsWith("routing-lane-") || tag.startsWith("routing-chip:") -> "routing-step-rules"; else -> tag }
            ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasTestTag(item))
        }
        fun flag(key: androidx.compose.ui.semantics.SemanticsPropertyKey<Boolean>, tag: String): Boolean {
            scroll(tag); return inner(tag).fetchSemanticsNode().config.getOrNull(key) == true
        }
        fun dimmed(tag: String) = flag(RoutingDimmed, tag)
        fun top() = ui.onNode(hasScrollToIndexAction()).performScrollToIndex(0)
        val steps = listOf("routing-step-network", "routing-step-apps", "routing-step-rules", "routing-step-other")
        // With no routing profiles, every step under the empty card dims, while Network routes and Apps stay clickable.
        ui.onNode(hasText("Routing") and hasClickAction()).performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-no-profiles").fetchSemanticsNodes().isNotEmpty() }
        assertTrue((steps + "routing-dns").all(::dimmed))
        scroll("routing-step-apps")
        node("routing-step-apps").performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithTag("per-app-list").fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithContentDescription("Back").performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-no-profiles").fetchSemanticsNodes().isNotEmpty() }
        fun profile(name: String) = obj("Name" to name, "RouteOrder" to "block-direct-proxy", "GlobalProxy" to "true", "DomainStrategy" to "AsIs",
            "RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1", "DomesticDNSType" to "DoU", "DomesticDNSIP" to "8.8.8.8")
        call("saveRouting", obj("text" to profile("Path fixture").put("BlockSites", JSONArray(listOf("domain:ads.example")))
            .put("DirectSites", JSONArray(listOf("domain:example.ru", "full:bank.example"))).put("DirectIp", JSONArray(listOf("192.0.2.0/24")))
            .put("ProxySites", JSONArray(listOf("domain:video.example"))).toString()))
        val id = snapshot().routes.single().string("id")
        // A save that makes a profile names it, whatever else the catalog holds; a save over one names none.
        val other = call("saveRouting", obj("text" to profile("Other fixture").toString())).getString("routeId")
        assertEquals(snapshot().routes.single { it.string("id") != id }.string("id"), other)
        assertFalse(call("saveRouting", obj("id" to other, "text" to profile("Other fixture").toString())).has("routeId"))
        call("assignRouting", obj("id" to source, "routeId" to id))
        // Settings is in the Apps list with its own route: direct, as the list's Bypass mode sends it.
        call("settings", obj("settings" to Settings.defaults().put("perAppMode", "bypass").put("perAppProcesses", JSONArray(listOf("com.android.settings")))))
        fun check(text: String) {
            top(); node("routing-check").performTextReplacement(text)
            ui.waitUntil(10_000) { ui.onAllNodesWithTag("routing-check-result").fetchSemanticsNodes().isNotEmpty() }
            dismissKeyboard()
        }
        // The subscription's profile is shown, in use: its groups in run order, each rule a chip in the profile's order.
        ui.waitUntil(5000) { ui.onAllNodes(hasTestTag("routing-profile-picker") and hasText("Path fixture") and hasText("In use")).fetchSemanticsNodes().isNotEmpty() }
        // The domain library reads the profile off the main thread.
        scroll("routing-step-rules")
        ui.waitUntil(10_000) { ui.onAllNodesWithTag("routing-chip:domain:video.example", useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }
        val lanes = listOf("block", "direct", "proxy").map { inner("routing-lane-$it").fetchSemanticsNode().boundsInRoot.top }
        assertEquals(lanes.sorted(), lanes)
        ui.onNode(hasTestTag("routing-chip:domain:ads.example") and hasAnyAncestor(hasTestTag("routing-lane-block")), useUnmergedTree = true).assertExists()
        val direct = listOf("domain:example.ru", "full:bank.example", "192.0.2.0/24").map { rule ->
            ui.onNode(hasTestTag("routing-chip:$rule") and hasAnyAncestor(hasTestTag("routing-lane-direct")), useUnmergedTree = true).fetchSemanticsNode().boundsInRoot
        }
        assertTrue("Direct chips out of order: $direct", direct.zipWithNext().all { (a, b) -> a.top < b.top || a.top == b.top && a.left < b.left })
        // Everything else goes to the server, as GlobalProxy says.
        scroll("routing-step-other")
        // The step names no destination before the profile is read.
        val rest = hasText("Proxy") and hasAnyAncestor(hasTestTag("routing-step-other"))
        ui.waitUntil(10_000) { ui.onAllNodes(rest, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }
        assertFalse(steps.any(::dimmed))
        // Bypass selected sends Settings directly: every other app goes on to the rules. The app names load off the main thread.
        scroll("routing-apps-fork")
        ui.waitUntil(10_000) { ui.onAllNodes(hasTestTag("routing-apps-fork") and hasText("All apps go on, except Settings.")).fetchSemanticsNodes().isNotEmpty() }
        node("routing-apps-fork").assertExists().assert(hasText("All apps go on, except Settings."))
        // The step's badge is read whole, the number of apps at its end: beside the title, or below it when the screen is narrow.
        scroll("routing-step-apps")
        val badge = mutableListOf<androidx.compose.ui.text.TextLayoutResult>()
        ui.onNode(hasText("Bypass selected · 1") and hasAnyAncestor(hasTestTag("routing-apps-mode")), useUnmergedTree = true)
            .fetchSemanticsNode().config[SemanticsActions.GetTextLayoutResult].action!!(badge)
        assertFalse("The badge is cut short", badge.single().isLineEllipsized(0))
        top(); capture("routing-path-en")
        // The top bar's actions share one ink: Import, refresh and the profile menu.
        val inks = listOf(ui.onNodeWithContentDescription("Import profiles"), ui.onNodeWithContentDescription("Refresh routing data"), node("routing-actions")).map(::ink)
        assertTrue("Top bar inks differ: $inks", inks.all { ink -> listOf(ink.red - inks[0].red, ink.green - inks[0].green, ink.blue - inks[0].blue).all { abs(it) < 0.12f } })

        // A site the Direct group takes: one answer, at step 3, by its rule; the rule is ringed, the rest of the path dims.
        check("music.example.ru")
        ui.onAllNodesWithTag("routing-check-result").assertCountEquals(1)
        node("routing-check-result").assert(hasText("Stops at step 3:")).assert(hasText("example.ru", substring = true))
        capture("routing-check-site-en")
        assertEquals(listOf(true, true, false, true), steps.map(::dimmed))
        assertEquals(listOf(true, false, true), listOf("block", "direct", "proxy").map { dimmed("routing-lane-$it") })
        assertTrue(flag(RoutingRinged, "routing-chip:domain:example.ru"))
        assertTrue(dimmed("routing-chip:full:bank.example"))
        // A listed app with its own route stops at step 2, where it is ringed.
        check("settings")
        ui.onAllNodesWithTag("routing-check-result").assertCountEquals(1)
        node("routing-check-result").assert(hasText("Stops at step 2:")).assert(hasText("Settings is in the Apps list."))
        capture("routing-check-app-en")
        assertEquals(listOf(true, false, true, true), steps.map(::dimmed))
        assertTrue(flag(RoutingRinged, "routing-chip:app:com.android.settings"))
        // Cleared, the whole path shows again.
        top(); inner("routing-check-clear").performClick()
        ui.onAllNodesWithTag("routing-check-result").assertCountEquals(0)
        assertFalse(steps.any(::dimmed))
        assertFalse(listOf("block", "direct", "proxy").any { dimmed("routing-lane-$it") })
        assertFalse(flag(RoutingRinged, "routing-chip:domain:example.ru"))

        // The other screens of the tab, in English and then in Russian (the app language needs API 33).
        fun tour(language: String) {
            top(); node("routing-profile-picker").performClick()
            ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-picker-item:$other").fetchSemanticsNodes().isNotEmpty() }
            capture("routing-picker-$language")
            node("routing-picker-item:$other").performScrollTo().performClick()
            ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-viewing").fetchSemanticsNodes().isNotEmpty() }
            capture("routing-viewing-$language")
            node("routing-view-current").performClick()
            ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-viewing").fetchSemanticsNodes().isEmpty() }
            node("routing-actions").performClick()
            ui.waitUntil(5000) { ui.onAllNodes(hasText(tr(R.string.profile_details)) and hasClickAction()).fetchSemanticsNodes().isNotEmpty() }
            capture("routing-menu-$language")
            InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK)
            ui.waitUntil(5000) { ui.onAllNodes(hasText(tr(R.string.profile_details))).fetchSemanticsNodes().isEmpty() }
            node("routing-profile-enabled").performClick()
            ui.waitUntil(5000) { !snapshot().route(id).optBoolean("enabled", true) }
            ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-profile-off-tag", useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }
            if (language == "en") {
                assertTrue(dimmed("routing-step-rules"))
                assertTrue(dimmed("routing-step-other"))
                assertTrue(dimmed("routing-dns"))
            }
            capture("routing-off-$language")
            node("routing-profile-enabled").performClick()
            ui.waitUntil(5000) { snapshot().route(id).optBoolean("enabled", true) }
        }
        tour("en")
        // Off, the profile's rules apply nowhere: the Rules step said so; on again, they are back.
        ui.waitUntil(5000) { ui.onAllNodesWithTag("routing-profile-off-tag", useUnmergedTree = true).fetchSemanticsNodes().isEmpty() }
        if (android.os.Build.VERSION.SDK_INT < 33) return
        try {
            language("ru")
            ui.waitUntil(10_000) { shows("Главная") }
            ui.onNode(hasText(tr(R.string.routing)) and hasClickAction()).performClick()
            ui.waitUntil(10_000) { ui.onAllNodes(hasTestTag("routing-profile-picker") and hasText("Используется")).fetchSemanticsNodes().isNotEmpty() }
            capture("routing-path-ru")
            check("music.example.ru")
            node("routing-check-result").assert(hasText("example.ru", substring = true))
            capture("routing-check-site-ru")
            check("settings")
            capture("routing-check-app-ru")
            top(); inner("routing-check-clear").performClick()
            tour("ru")
        } finally {
            language("")
            ui.waitUntil(10_000) { shows("Home") }
        }
    }
    // The Rules card opens the rules editor: a typed rule is explained before it is added, each change is undone on its own,
    // Save brings the rule to the path, a chip's sheet moves it to another group, and Back with changes asks first.
    @Test fun routingEditorExplainsAddsMovesAndAsksBeforeLeaving() {
        HTTPFixture().use { feed ->
            feed.binary = site("YOUTUBE", "youtube.com") + site("CATEGORY-ADS", "ads.example") + site("TEST", "example.test")
            call("import", obj("text" to "vless://00000000-0000-4000-8000-000000000004@127.0.0.1:18080?encryption=none#Editor%20server"))
            val source = snapshot().sources.single().string("id")
            call("select", obj("id" to snapshot().nodes.single().string("id")))
            call("saveRouting", obj("text" to obj("Name" to "Editor rules", "RouteOrder" to "block-direct-proxy", "GlobalProxy" to "true", "DomainStrategy" to "AsIs",
                "RemoteDNSType" to "DoH", "RemoteDNSDomain" to "https://dns.example/dns-query", "RemoteDNSIP" to "1.1.1.1", "DomesticDNSType" to "DoU", "DomesticDNSIP" to "8.8.8.8",
                "Geositeurl" to feed.url, "UseChunkFiles" to "true", "BlockSites" to JSONArray(listOf("geosite:category-ads")), "DirectSites" to JSONArray(listOf("domain:example.ru")),
                "ProxySites" to JSONArray(listOf("geosite:youtube", "domain:video.example")), "DnsHosts" to obj("router.lan" to "192.168.1.1")).toString()))
            val id = snapshot().routes.single().string("id")
            call("approveResource", obj("token" to call("refreshGeofiles", obj("id" to id)).getJSONObject("warning").getString("token")))
            ui.waitUntil(10_000) { snapshot().route(id).string("assetRevision").isNotEmpty() }
            call("assignRouting", obj("id" to source, "routeId" to id))
            fun node(tag: String) = ui.onNodeWithTag(tag)
            fun has(tag: String) = ui.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()
            fun list() = ui.onNode(hasScrollToIndexAction() and hasAnyAncestor(hasTestTag("routing-editor")))
            fun back() = InstrumentationRegistry.getInstrumentation().sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK)
            fun openEditor() {
                ui.onNode(hasText(tr(R.string.routing)) and hasClickAction()).performClick()
                ui.waitUntil(5000) { ui.onAllNodes(hasTestTag("routing-profile-picker") and hasText("Editor rules")).fetchSemanticsNodes().isNotEmpty() }
                ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasTestTag("routing-step-rules"))
                node("routing-step-rules").performClick()
                ui.waitUntil(5000) { has("routing-editor") }
                // The library names and sizes the chips off the main thread.
                ui.waitUntil(10_000) { ui.onAllNodes(hasTestTag("routing-editor-chip:proxy:geosite:youtube") and hasText(" · ", substring = true)).fetchSemanticsNodes().isNotEmpty() }
            }
            fun typeInAdd(text: String) {
                node("routing-add-field").performTextReplacement(text)
                ui.waitUntil(10_000) { has("routing-add-explain") }
            }
            // The other screens of the editor, for the design record.
            fun tour(language: String) {
                openEditor()
                capture("editor-rules-$language")
                node("routing-editor-chip:proxy:geosite:youtube").performClick()
                ui.waitUntil(10_000) { has("routing-chip-examples") && has("routing-chip-describe") }
                node("routing-chip-examples").assert(hasText("youtube.com", substring = true))
                capture("editor-chip-$language")
                back(); ui.waitUntil(5000) { !has("routing-chip-sheet") }
                list().performScrollToNode(hasTestTag("routing-editor-add:direct"))
                node("routing-editor-add:direct").performClick()
                typeInAdd("youtube")
                // The list the typed name finds is in Proxy already, so it cannot be added again.
                ui.waitUntil(10_000) { has("routing-add-list:geosite:youtube") }
                node("routing-add-list:geosite:youtube").assertIsNotEnabled()
                node("routing-add-suggestion").assertExists()
                dismissKeyboard()
                capture("editor-add-$language")
                typeInAdd("domain:example.net")
                node("routing-add-confirm").performClick()
                ui.waitUntil(5000) { !has("routing-add-sheet") && has("routing-changes-bar") }
                node("routing-changes-bar").performClick()
                ui.waitUntil(5000) { has("routing-changes-sheet") }
                capture("editor-changes-$language")
                node("routing-changes-discard").performClick()
                ui.waitUntil(5000) { !has("routing-changes-bar") }
                node("routing-editor-section:dns").performClick()
                ui.waitUntil(5000) { has("routing-dns:0") }
                capture("editor-dns-$language")
                // Add lookup › System DNS: a name list first, then the resolvers; removing it leaves the draft unchanged.
                node("routing-dns-add-lookup").performScrollTo().performClick()
                ui.waitUntil(5000) { has("routing-dns-add-system") }
                node("routing-dns-add-system").performClick()
                ui.waitUntil(5000) { has("routing-dns-system") }
                node("routing-dns-system-add-field").performScrollTo().performTextReplacement("*.internal.lan")
                node("routing-dns-system-add").performClick()
                ui.waitUntil(5000) { has("routing-dns-system:*.internal.lan") }
                dismissKeyboard()
                node("routing-dns-system").performScrollTo()
                capture("editor-dns-system-$language")
                node("routing-dns-system-remove").performClick()
                ui.waitUntil(5000) { !has("routing-dns-system") && !has("routing-changes-bar") }
                node("routing-editor-section:advanced").performClick()
                ui.waitUntil(5000) { has("routing-name") }
                capture("editor-advanced-$language")
                node("routing-editor-section:rules").performClick()
                // Unchanged, Back leaves without asking.
                back(); ui.waitUntil(5000) { !has("routing-editor") }
            }

            openEditor()
            // All three groups in the order they are checked, empty or not.
            val groups = listOf("block", "direct", "proxy").map { node("routing-editor-group:$it").fetchSemanticsNode().boundsInRoot.top }
            assertEquals(groups.sorted(), groups)
            // "+ Add" in Direct: the rule is explained before it is added.
            list().performScrollToNode(hasTestTag("routing-editor-add:direct"))
            node("routing-editor-add:direct").performClick()
            typeInAdd("domain:example.org")
            node("routing-add-explain").assert(hasAnyDescendant(hasText("example.org", substring = true)))
            node("routing-add-confirm").performClick()
            ui.waitUntil(5000) { !has("routing-add-sheet") }
            node("routing-editor-chip:direct:domain:example.org").assertExists()
            node("routing-changes-bar").assert(hasText("1 change"))
            // Undone from the change list, the rule and the bar are gone.
            node("routing-changes-bar").performClick()
            ui.waitUntil(5000) { has("routing-changes-sheet") }
            node("routing-change:0").assert(hasAnyDescendant(hasText("example.org", substring = true)))
            node("routing-undo:0").performClick()
            ui.waitUntil(5000) { !has("routing-changes-bar") && !has("routing-changes-sheet") }
            assertFalse(has("routing-editor-chip:direct:domain:example.org"))
            addRule("direct", "domain:example.org")
            node("routing-changes-bar").assert(hasText("1 change"))
            saveRoutingEditor()
            ui.waitUntil(5000) { snapshot().route(id).mapObject("profile").strings("DirectSites") == listOf("domain:example.ru", "domain:example.org") }
            // Back on the path, the new chip is in Direct.
            ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasTestTag("routing-step-rules"))
            ui.waitUntil(10_000) { ui.onAllNodes(hasTestTag("routing-chip:domain:example.org") and hasAnyAncestor(hasTestTag("routing-lane-direct")), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }
            // Its sheet moves it to Proxy.
            node("routing-step-rules").performClick()
            ui.waitUntil(5000) { has("routing-editor") }
            list().performScrollToNode(hasTestTag("routing-editor-chip:direct:domain:example.org"))
            node("routing-editor-chip:direct:domain:example.org").performClick()
            ui.waitUntil(10_000) { has("routing-chip-describe") }
            node("routing-chip-move:Proxy").performClick()
            ui.waitUntil(5000) { has("routing-editor-chip:proxy:domain:example.org") }
            back(); ui.waitUntil(5000) { !has("routing-chip-sheet") }
            assertFalse(has("routing-editor-chip:direct:domain:example.org"))
            node("routing-changes-bar").assert(hasText("1 change"))
            // Back with a change asks; Keep editing stays, Discard leaves without saving.
            back()
            ui.waitUntil(5000) { ui.onAllNodesWithText("Discard changes?").fetchSemanticsNodes().isNotEmpty() }
            click("Keep editing")
            ui.waitUntil(5000) { ui.onAllNodesWithText("Discard changes?").fetchSemanticsNodes().isEmpty() }
            node("routing-editor-chip:proxy:domain:example.org").assertExists()
            back()
            ui.waitUntil(5000) { ui.onAllNodesWithText("Discard changes?").fetchSemanticsNodes().isNotEmpty() }
            click("Discard")
            ui.waitUntil(5000) { !has("routing-editor") }
            assertEquals(listOf("domain:example.ru", "domain:example.org"), snapshot().route(id).mapObject("profile").strings("DirectSites"))
            assertEquals(listOf("geosite:youtube", "domain:video.example"), snapshot().route(id).mapObject("profile").strings("ProxySites"))

            tour("en")
            if (android.os.Build.VERSION.SDK_INT < 33) return
            try {
                language("ru")
                ui.waitUntil(10_000) { shows("Главная") }
                tour("ru")
            } finally {
                language("")
                ui.waitUntil(10_000) { shows("Home") }
            }
        }
    }
    // A save leaves the editor open; setting a field back to the value it opened with is still an edit.
    @Test fun otherAppsControlTheConnectionOnlyWhenAllowed() {
        assertFalse(snapshot().settings.getBoolean("allowExternalControl"))
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("General")
        click("Let other apps control the connection")
        ui.waitUntil(5000) { snapshot().settings.getBoolean("allowExternalControl") }
        assertFalse("The running core does not read it", Settings.runtime(snapshot().settings).has("allowExternalControl"))
        // Their broadcasts carry the key masked under the switch until revealed; New key replaces it.
        val key = snapshot().data.string("externalControlKey")
        assertTrue(key.isNotEmpty())
        ui.onNodeWithText(key).assertDoesNotExist()
        click("Show")
        ui.onNodeWithText(key).assertExists()
        click("New key")
        ui.waitUntil(5000) { snapshot().data.string("externalControlKey").let { it.isNotEmpty() && it != key } }
        ui.onNodeWithText(snapshot().data.string("externalControlKey")).assertExists()
        click("Hide")
        ui.onNodeWithText(snapshot().data.string("externalControlKey")).assertDoesNotExist()
        // Shortcuts names what an automation app sends, including the masked control key while on.
        click("Shortcuts")
        ui.onNodeWithText(ui.activity.packageName).assertExists()
        ui.onNodeWithText("com.elarni.action.CONNECT").assertExists()
        ui.onNode(hasText("Control key") and hasText("••••••••")).assertExists()
        ui.onNodeWithText(snapshot().data.string("externalControlKey")).assertDoesNotExist()
    }

    @Test fun untrustedWiFiKeepsTrustedNamesAndAsksForLocation() {
        fun shell(command: String) = android.os.ParcelFileDescriptor.AutoCloseInputStream(InstrumentationRegistry.getInstrumentation().uiAutomation
            .executeShellCommand(command)).bufferedReader().use { it.readText() }
        val name = ui.activity.packageName
        listOf("ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION").forEach { shell("pm grant $name android.permission.$it") }
        shell("cmd location set-location-enabled true")
        try {
            ui.onNode(hasText("Settings") and hasClickAction()).performClick()
            click("General")
            ui.onNodeWithText("Trusted Wi-Fi networks").assertDoesNotExist()
            click("Connect on untrusted Wi-Fi")
            ui.waitUntil(5000) { snapshot().settings.getBoolean("connectOnUntrustedWiFi") }
            assertFalse("The running core does not read it", Settings.runtime(snapshot().settings).has("connectOnUntrustedWiFi"))
            ui.onNodeWithText("Allow location all the time").assertDoesNotExist()
            fun trusted() = snapshot().settings.strings("trustedWiFiNetworks")
            // The emulator's access point: its page offers the joined network, so its name is not typed.
            fun joined() = Regex("connected to \"(.+?)\"").find(shell("cmd wifi status"))?.groupValues?.get(1)
            ui.waitUntil(30_000) { joined() != null }
            val ssid = joined()!!
            click("Trusted Wi-Fi networks")
            ui.waitUntil(10_000) { ui.onAllNodesWithText(ssid).fetchSemanticsNodes().isNotEmpty() }
            ui.onNodeWithText("Not trusted. The VPN connects here.").assertExists()
            ui.onNodeWithText("None. Every Wi-Fi network connects.").assertExists()
            click("Trust")
            ui.waitUntil(5000) { trusted() == listOf(ssid) }
            ui.waitUntil(5000) { ui.onAllNodesWithText("Trust").fetchSemanticsNodes().isEmpty() }
            ui.onNodeWithText("Trusted. The VPN stays as it is here.").assertExists()
            ui.onNodeWithContentDescription("Remove $ssid").performClick()
            ui.waitUntil(5000) { trusted().isEmpty() }
            ui.waitUntil(5000) { ui.onAllNodesWithText("Trust").fetchSemanticsNodes().isNotEmpty() }
            // A name typed for a network that is out of range is trimmed, and one already listed is not added again.
            editSetting("Add by name", " Office 5G ")
            ui.waitUntil(5000) { trusted() == listOf("Office 5G") }
            editSetting("Add by name", "Office 5G")
            editSetting("Add by name", "Home")
            ui.waitUntil(5000) { trusted() == listOf("Office 5G", "Home") }
            editSetting("Add by name", "x".repeat(33))
            ui.waitUntil(5000) { ui.onAllNodesWithText("Use up to 64 Wi-Fi names of at most 32 bytes each, without tabs.").fetchSemanticsNodes().isNotEmpty() }
            assertEquals(listOf("Office 5G", "Home"), trusted())
            ui.onNodeWithContentDescription("Dismiss").performClick()
            ui.onNodeWithContentDescription("Back").performClick()
            ui.waitUntil(5000) { ui.onAllNodesWithText("Office 5G, Home").fetchSemanticsNodes().isNotEmpty() }
            // With location off, Settings says what to allow and the button opens Android's location settings.
            shell("cmd location set-location-enabled false")
            // On a fresh Google APIs image Play services covers the app with its own location-off warning; close it.
            fun warning() = shell("dumpsys window").lineSequence().any { "mCurrentFocus" in it && "LocationOffWarningActivity" in it }
            val deadline = android.os.SystemClock.uptimeMillis() + 3000
            while (android.os.SystemClock.uptimeMillis() < deadline && !warning()) Thread.sleep(200)
            if (warning()) {
                shell("input keyevent KEYCODE_BACK")
                ui.waitUntil(10_000) { !warning() }
            }
            ui.activityRule.scenario.recreate()
            // Under load the recreated Activity can be idle before its content is set ("No compose hierarchies found").
            ui.waitUntil(10_000) { runCatching { ui.onAllNodesWithText("Allow").fetchSemanticsNodes().isNotEmpty() }.getOrDefault(false) }
            click("Allow")
            ui.waitUntil(10_000) { ui.activityRule.scenario.state != androidx.lifecycle.Lifecycle.State.RESUMED }
            shell("cmd location set-location-enabled true")
            // Android's location settings open in Elarni's task, so Back returns to Settings.
            shell("input keyevent KEYCODE_BACK")
            ui.waitUntil(10_000) { ui.activityRule.scenario.state == androidx.lifecycle.Lifecycle.State.RESUMED }
            ui.waitUntil(5000) { ui.onAllNodesWithText("Allow location all the time").fetchSemanticsNodes().isEmpty() }
        } finally {
            shell("cmd location set-location-enabled true")
            call("settings", obj("settings" to obj("connectOnUntrustedWiFi" to false, "trustedWiFiNetworks" to JSONArray())))
        }
    }

    @Test fun settingSavedThenSetBackSavesAgain() {
        val field = "Refresh interval"
        val opened = snapshot().settings.getInt("subscriptionAutoUpdateHours")
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("General")
        ui.onNodeWithText("Save").assertDoesNotExist()
        editSetting(field, "${opened + 4}")
        ui.onNodeWithText("Save").assertIsDisplayed()
        click("Save")
        ui.waitUntil(5000) { snapshot().settings.getInt("subscriptionAutoUpdateHours") == opened + 4 }
        editSetting(field, "$opened")
        click("Save")
        Thread.sleep(1000); ui.waitUntil(5000) { !repo.state.value.busy }
        assertEquals(opened, snapshot().settings.getInt("subscriptionAutoUpdateHours"))
    }
    // A switch saves itself after a short pause; what is typed on its page still waits for Save or for leaving.
    @Test fun switchesSaveThemselvesAndTypedValuesWait() {
        call("saveRouting", obj("text" to obj("Name" to "Switch fixture", "GlobalProxy" to "true", "RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1", "DomesticDNSType" to "DoU", "DomesticDNSIP" to "8.8.8.8").toString()))
        val id = snapshot().routes.single().getString("id")
        val idle = snapshot().settings.getInt("idleTimeoutSeconds")
        assertFalse(snapshot().settings.getBoolean("muxEnabled"))
        autoApplyMillis = 100
        try {
            ui.onNode(hasText("Settings") and hasClickAction()).performClick()
            click("Advanced")
            // A flipped switch alone shows no Save bar while it waits to save itself.
            autoApplyMillis = 60_000
            click("Multiplexing"); ui.waitForIdle()
            ui.onNodeWithText("Save").assertDoesNotExist()
            click("Multiplexing")
            autoApplyMillis = 100
            editSetting("Idle timeout", "${idle + 60}")
            click("Multiplexing")
            ui.waitUntil(5000) { snapshot().settings.getBoolean("muxEnabled") }
            ui.waitUntil(5000) { ui.onAllNodesWithText("Saved").fetchSemanticsNodes().isNotEmpty() }
            assertEquals(idle, snapshot().settings.getInt("idleTimeoutSeconds"))
            // Cancel drops the typed value; the switch is already saved.
            click("Cancel")
            ui.waitUntil(5000) { ui.onAllNodesWithText("Appearance").fetchSemanticsNodes().isNotEmpty() }
            assertEquals(idle, snapshot().settings.getInt("idleTimeoutSeconds"))
            assertTrue(snapshot().settings.getBoolean("muxEnabled"))
            // A saved routing profile's switch goes onto the stored profile without the rules typed beside it.
            viewRouting("Switch fixture"); routingMenu("Edit routing and DNS")
            addRule("direct", "domain:typed.test")
            ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasTestTag("routing-fallback"))
            click("Everything else"); click("Connect directly")
            ui.waitUntil(5000) { snapshot().route(id).mapObject("profile").string("GlobalProxy") == "false" }
            assertEquals(emptyList<String>(), snapshot().route(id).mapObject("profile").strings("DirectSites"))
            // The switch saved is no change left to save; the typed rule is.
            ui.onNodeWithTag("routing-changes-bar").assert(hasText("1 change"))
            saveRoutingEditor()
            ui.waitUntil(5000) { snapshot().route(id).mapObject("profile").strings("DirectSites") == listOf("domain:typed.test") }
            assertEquals("false", snapshot().route(id).mapObject("profile").string("GlobalProxy"))
        } finally { autoApplyMillis = 1000 }
    }
    // Back, another tab and a page opened from this one all save what was typed or picked; only Cancel drops it.
    @Test fun leavingAPageSavesItsDraftAndARejectedDraftStays() {
        call("import", obj("text" to "socks://127.0.0.1:18100#Leave%20A\nsocks://127.0.0.1:18101#Leave%20B"))
        val first = snapshot().nodes.single { it.string("name") == "Leave A" }.string("id")
        val second = snapshot().nodes.single { it.string("name") == "Leave B" }.string("id")
        call("select", obj("id" to first))
        // prepare() keeps the recovery an earlier test saved, and its servers are gone.
        call("automation", obj("configuration" to Automation.defaults()))
        val hours = snapshot().settings.getInt("subscriptionAutoUpdateHours")
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        click("General")
        editSetting("Refresh interval", "${hours + 4}")
        ui.onNodeWithContentDescription("Back").performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithText("Appearance").fetchSemanticsNodes().isNotEmpty() }
        assertEquals(hours + 4, snapshot().settings.getInt("subscriptionAutoUpdateHours"))
        click("Server tests")
        editSetting("Timeout", "7")
        ui.onNode(hasText("Home") and hasClickAction()).performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithContentDescription("Test visible servers").fetchSemanticsNodes().isNotEmpty() }
        assertEquals(7, snapshot().settings.getInt("probeTimeout"))
        // A value the app rejects keeps its page open with the error; Cancel is the way out without it.
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        editSetting("Timeout", "0")
        val rejected = repo.state.value.event
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        ui.waitUntil(5000) { repo.state.value.event != rejected }
        assertEquals("invalid_settings", repo.state.value.error)
        ui.onNodeWithText("Timeout").assertTextContains("0 s")
        ui.onNodeWithContentDescription("Dismiss").performClick()
        click("Cancel")
        ui.waitUntil(5000) { ui.onAllNodesWithText("Appearance").fetchSemanticsNodes().isNotEmpty() }
        assertEquals(7, snapshot().settings.getInt("probeTimeout"))
        // An editor that closes on Save closes the same way when left.
        click("General"); click("Connection recovery")
        click("Restore the connection automatically")
        click("Add a backup server")
        ui.onNode(hasText("Leave B") and hasAnyAncestor(isDialog()) and hasClickAction()).performScrollTo().performClick()
        ui.onNodeWithContentDescription("Back").performClick()
        ui.waitUntil(5000) { ui.onAllNodesWithText("Refresh interval").fetchSemanticsNodes().isNotEmpty() }
        assertEquals(listOf(first, second), snapshot().data.mapObject("automation").strings("nodeIDs"))
    }

    // Russian comes from res/values-ru; on Android 13+ the app's own language setting reaches every screen through tr().
    @Test fun russianStringsFollowTheAppLanguage() {
        val app = ui.activity.application
        val russian = app.createConfigurationContext(android.content.res.Configuration(app.resources.configuration)
            .apply { setLocale(java.util.Locale.forLanguageTag("ru")) }).resources
        assertEquals("Подключить", russian.getString(R.string.connect))
        assertEquals(listOf("1 сервер", "2 сервера", "5 серверов", "21 сервер"), listOf(1, 2, 5, 21).map { russian.getQuantityString(R.plurals.server_count, it, it) })
        assertEquals("21 миллисекунда, прокси", russian.getQuantityString(R.plurals.latency_with_scope, 21, 21, "прокси"))
        // A message about the apps whose server is gone agrees with how many there are, in both languages.
        assertEquals(listOf("1 приложение", "2 приложения", "5 приложений", "21 приложение"),
            listOf(1, 2, 5, 21).map { russian.getQuantityString(R.plurals.per_app_target_missing_named, it, it, "A").substringBefore(" в ") })
        val english = app.createConfigurationContext(android.content.res.Configuration(app.resources.configuration)
            .apply { setLocale(java.util.Locale.ENGLISH) }).resources
        assertEquals("2 apps in Per-app routing (Chrome, Firefox) use servers that no longer exist. Choose another target for each of them in Per-app routing.",
            english.getQuantityString(R.plurals.per_app_target_missing_named, 2, 2, "Chrome, Firefox"))
        assertEquals("Per-app routing sends 2 apps through them (Chrome, Firefox). Those apps will follow the routing rules.",
            english.getQuantityString(R.plurals.per_app_apps_follow_routing_servers, 2, 2, "Chrome, Firefox"))
        if (android.os.Build.VERSION.SDK_INT < 33) return
        try {
            language("ru")
            ui.waitUntil(10_000) { shows("Главная") }
            assertEquals("Отключено", statusLabel("disconnected", null))
            assertEquals("Сервер не используется", statusLabel("connected", "serverUnused"))
            ui.onNode(hasText("Настройки") and hasClickAction()).performClick()
            ui.onNodeWithText("Общие").assertExists()
        } finally {
            language("")
            ui.waitUntil(10_000) { shows("Home") }
        }
    }
    private fun shows(text: String) = runCatching { ui.onAllNodes(hasText(text) and hasClickAction()).fetchSemanticsNodes().isNotEmpty() }.getOrDefault(false)
    private fun resumed(): android.app.Activity? {
        var activity: android.app.Activity? = null
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            activity = androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry.getInstance()
                .getActivitiesInStage(androidx.test.runner.lifecycle.Stage.RESUMED).firstOrNull()
        }
        return activity
    }
    // The activity restarts in the new language (API 33+). Compose is queried only once the new one is resumed: a root
    // detached while Compose waits for its next frame leaves that wait looping forever, past waitUntil's timeout.
    private fun language(tags: String) {
        val locales = ui.activity.application.getSystemService(android.app.LocaleManager::class.java)
        val target = android.os.LocaleList.forLanguageTags(tags)
        if (locales.applicationLocales == target) return
        val before = resumed()
        locales.applicationLocales = target
        val deadline = android.os.SystemClock.uptimeMillis() + 10_000
        while (resumed().let { it == null || it === before }) {
            assertTrue("The activity did not restart for language '$tags'", android.os.SystemClock.uptimeMillis() < deadline)
            Thread.sleep(50)
        }
    }
    // TalkBack's view of each screen: every control and field speaks a name, and the
    // connection state is announced when it changes. From API 34 the Accessibility
    // Test Framework (Accessibility Scanner's engine) checks each window too; its
    // visual findings (contrast, target and text size) are logged, not failed, and so
    // are repeated names: each one found sits under its own heading (Remote and Direct
    // DNS, rule groups) or names a tab and a row of the same thing.
    @OptIn(ExperimentalTestApi::class)
    @Test fun screenReaderNamesEveryControlAndHearsTheConnectionState() {
        val atf = android.os.Build.VERSION.SDK_INT >= 34
        val logged = setOf("TextContrastCheck", "ImageContrastCheck", "TouchTargetSizeCheck", "TextSizeCheck", "DuplicateSpeakableTextCheck")
        val problems = mutableListOf<String>()
        fun SemanticsNode.spoken() = (config.getOrNull(SemanticsProperties.ContentDescription).orEmpty() +
            config.getOrNull(SemanticsProperties.Text).orEmpty().map { it.text }).any { it.isNotBlank() }
        fun audit(screen: String) {
            ui.waitForIdle()
            ui.onAllNodes(SemanticsMatcher("an unnamed control") {
                (SemanticsActions.OnClick in it.config || SemanticsActions.SetText in it.config) && !it.spoken()
            }).fetchSemanticsNodes().forEach { problems += "$screen: unnamed ${it.config.getOrNull(SemanticsProperties.Role) ?: "control"} at ${it.boundsInRoot}" }
            if (!atf) return
            // Only here: enabled, the checks would also run (and throw) inside every click.
            ui.enableAccessibilityChecks(AccessibilityValidator().setRunChecksFromRootView(true)
                .setThrowExceptionFor(AccessibilityCheckResult.AccessibilityCheckResultType.WARNING))
            val roots = ui.onAllNodes(isRoot())
            repeat(roots.fetchSemanticsNodes().size) { index ->
                try { roots[index].tryPerformAccessibilityChecks() } catch (e: AccessibilityViewCheckException) {
                    e.results.forEach { result ->
                        val check = result.sourceCheckClass.simpleName
                        val line = "$screen: $check ${result.type} ${result.getMessage(java.util.Locale.ENGLISH)}"
                        if (check in logged) android.util.Log.w("ElarniA11y", line) else problems += line
                    }
                } catch (e: Throwable) { problems += "$screen: ${e.message}" }
            }
            ui.disableAccessibilityChecks()
        }
        fun back() = ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }

        audit("empty Home")
        call("import", obj("text" to "socks://127.0.0.1:1#Germany%20Visible\nsocks://127.0.0.1:2#Netherlands%20Hidden"))
        call("renameSource", obj("id" to snapshot().sources.single().string("id"), "name" to "Audit local"))
        ui.waitUntil(5000) { ui.onAllNodesWithText("Germany Visible").fetchSemanticsNodes().isNotEmpty() }
        audit("Home")
        // The state line speaks for the connection artwork, which stays decorative as on iPhone and desktop.
        ui.onNode(hasText("Disconnected") and SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite)).assertExists()
        ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasContentDescription("Server actions"))
        ui.onAllNodesWithContentDescription("Server actions").onFirst().performClick()
        audit("server actions")
        ui.onNode(hasText("Server details") and hasAnyAncestor(isPopup())).performClick()
        audit("server details")
        back()
        ui.onNode(hasText("Subscriptions") and hasClickAction()).performClick()
        audit("Subscriptions")
        click("Audit local")
        audit("subscription")
        ui.onNodeWithContentDescription("Back").performClick()
        ui.onNode(hasText("Routing") and hasClickAction()).performClick()
        audit("Routing")
        clickNewProfile()
        audit("new profile")
        createProfile()
        routingMenu("Edit routing and DNS")
        audit("routing editor")
        click("DNS")
        audit("routing editor DNS")
        click("Advanced")
        audit("routing editor Advanced")
        repeat(3) { if (ui.onAllNodesWithContentDescription("Back").fetchSemanticsNodes().isNotEmpty()) back() }
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        audit("Settings")
        listOf("General", "Appearance", "Connection", "DNS", "Apps & routes", "Advanced", "Server tests", "Backup and repair", "System info", "Route table").forEach { title ->
            click(title)
            audit("Settings $title")
            back()
        }
        click("Backup and repair"); click("Troubleshooting")
        audit("Troubleshooting")
        back()
        click("Logs")
        audit("Logs")
        assertTrue(problems.joinToString("\n"), problems.isEmpty())
    }
    @Test fun auditSettingsAndTroubleshootingDisableInactiveControls() {
        ui.onNode(hasText("Settings") and hasClickAction()).performClick()
        // Troubleshooting disables selected-server actions when no server is selected.
        click("Backup and repair"); click("Troubleshooting")
        ui.onNode(hasText("Retry selected server") and hasClickAction()).assertIsNotEnabled()
        ui.onNode(hasText("Test selected server") and hasClickAction()).assertIsNotEnabled()
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        // General: Connection recovery explains and disables toggle with no server selected; Updates disables auto-update when feed is off.
        click("General")
        click("Connection recovery")
        ui.onNode(hasText("Restore the connection automatically") and hasClickAction()).assertIsNotEnabled()
        ui.onNodeWithText("Select a server on Home before turning on connection recovery.").assertIsDisplayed()
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        ui.onNode(hasText("Install updates automatically") and hasClickAction()).performScrollTo().assertIsNotEnabled()
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        // Connection: starts with System VPN on and saved inboundAuthEnabled off (Settings.defaults()).
        // Allow apps without a login stays disabled, while Allow LAN clients stays enabled and restores login when turned on.
        click("Connection")
        ui.onNode(hasText("Allow apps without a login") and hasClickAction()).performScrollTo().assertIsNotEnabled()
        ui.onNode(hasText("Allow LAN clients") and hasClickAction()).performScrollTo().assertIsEnabled().performClick()
        ui.waitUntil(5000) {
            val s = snapshot().settings
            s.getBoolean("allowLAN") && s.getBoolean("inboundAuthEnabled") && s.getBoolean("xrayTunEnabled")
        }
        // Turning System VPN off enables Allow apps without a login and disables Kill switch.
        ui.onNode(hasText("System VPN") and hasClickAction()).performScrollTo().performClick()
        ui.waitUntil(5000) { !snapshot().settings.getBoolean("xrayTunEnabled") }
        ui.onNode(hasText("Allow apps without a login") and hasClickAction()).performScrollTo().assertIsEnabled()
        ui.onNode(hasText("Open") and hasClickAction()).performScrollTo().assertIsNotEnabled()
        // Dropping login in local proxy mode disables Allow LAN clients until System VPN or login is turned back on.
        click("Allow apps without a login")
        click("Allow without login")
        ui.waitUntil(5000) { !snapshot().settings.getBoolean("inboundAuthEnabled") && !snapshot().settings.getBoolean("allowLAN") }
        ui.onNode(hasText("Allow LAN clients") and hasClickAction()).performScrollTo().assertIsNotEnabled()
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        // Apps & routes: shows System VPN notice while off, and disables Included CIDRs when Capture all IP routes is on.
        click("Apps & routes")
        ui.onNodeWithText("Turn on System VPN in Settings > Connection to use these settings.").assertIsDisplayed()
        click("Advanced network routes")
        click("Capture all IP routes")
        ui.onNode(hasText("Included CIDRs") and hasClickAction()).performScrollTo().assertIsNotEnabled()
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
        // Server tests: HEAD disables Expected response body.
        click("Server tests")
        click("HTTP method"); click("HEAD")
        ui.onNode(hasText("Expected response body") and hasClickAction()).performScrollTo().assertIsNotEnabled()
    }
    @Test fun policyEditingPickerGroupsUndoTalkBackAndRotation() {
        if (!PolicyRouting.RELEASE_POLICY_GROUPS_ENABLED) return
        fun node(tag: String) = ui.onNodeWithTag(tag)
        fun has(tag: String) = ui.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()
        fun list() = ui.onNode(hasScrollToIndexAction() and hasAnyAncestor(hasTestTag("routing-editor")))
        // Once idle: a Back sent before the frame that follows typing finds an editor that does not know of the edit yet.
        fun back() = ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }

        call("import", obj("text" to "vless://00000000-0000-4000-8000-000000000011@198.51.100.1:443?encryption=none&security=tls&sni=a.example#Tokyo"))
        val localId = snapshot().sources.single().string("id")
        call("renameSource", obj("id" to localId, "name" to "Alpha"))
        val chainedJson = obj(
            "remarks" to "Chained hop",
            "outbounds" to JSONArray(listOf(
                obj("tag" to "proxy", "protocol" to "vless",
                    "settings" to obj("vnext" to JSONArray(listOf(obj("address" to "198.51.100.9", "port" to 443,
                        "users" to JSONArray(listOf(obj("id" to "00000000-0000-4000-8000-000000000019", "encryption" to "none"))))))),
                    "streamSettings" to obj("security" to "tls", "sockopt" to obj("dialerProxy" to "hop"))),
                obj("tag" to "hop", "protocol" to "socks",
                    "settings" to obj("servers" to JSONArray(listOf(obj("address" to "198.51.100.8", "port" to 1080))))),
            )),
        ).toString()
        call("import", obj("text" to chainedJson))
        HTTPFixture().use { feed ->
            feed.body = "vless://00000000-0000-4000-8000-000000000012@203.0.113.5:8443?encryption=none&security=tls&sni=b.example#Tokyo"
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
        }
        val remoteId = snapshot().sources.single { it.string("id") != localId }.string("id")
        call("renameSource", obj("id" to remoteId, "name" to "Beta"))
        val alphaTokyo = snapshot().source(localId).objects("nodes").first { it.string("name") == "Tokyo" }.string("id")
        val chainedId = snapshot().source(localId).objects("nodes").first { it.string("name") == "Chained hop" }.string("id")
        val betaTokyo = snapshot().source(remoteId).objects("nodes").single().string("id")
        call("select", obj("id" to alphaTokyo))
        call("saveRouting", obj("text" to obj(
            "Name" to "Policy E2E", "RouteOrder" to "block-direct-proxy", "GlobalProxy" to "true",
            "RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1", "DomesticDNSType" to "DoU", "DomesticDNSIP" to "8.8.8.8",
        ).toString()))
        val routeId = snapshot().routes.single().string("id")
        call("assignRouting", obj("id" to localId, "routeId" to routeId))

        // 1. Opening and dismissing a legacy v1 profile never materializes a local policy.
        ui.onNode(hasText("Routing") and hasClickAction()).performClick()
        ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasTestTag("routing-step-rules"))
        node("routing-step-rules").performClick()
        ui.waitUntil(5000) { has("routing-editor") }
        back(); ui.waitUntil(5000) { !has("routing-editor") }
        assertNull("Dismissing unchanged v1 profile must keep policy absent", snapshot().route(routeId).optJSONObject("policy"))

        // 2. Destination picker order + disambiguated searchable server picker + disabled chained node + TalkBack.
        node("routing-step-rules").performClick()
        ui.waitUntil(5000) { has("routing-editor") }
        list().performScrollToNode(hasTestTag("routing-editor-add-custom"))
        node("routing-editor-add-custom").performClick()
        ui.waitUntil(5000) { has("routing-custom-rule-sheet") }
        node("routing-custom-rule-dest").performClick()
        ui.waitUntil(5000) { has("policy-destination-picker") }
        val orderTops = listOf("policy-dest-block", "policy-dest-direct", "policy-dest-proxy", "policy-dest-server", "policy-dest-group")
            .map { node(it).fetchSemanticsNode().boundsInRoot.top }
        assertEquals("Destination picker must order Block, Direct, Default proxy before Server and Server group", orderTops.sorted(), orderTops)

        node("policy-dest-server").performClick()
        ui.waitUntil(5000) { has("policy-server-picker") }
        node("policy-server-option:$localId:$alphaTokyo").assert(hasText("Tokyo (Alpha)", substring = true)).assertIsEnabled()
        node("policy-server-option:$remoteId:$betaTokyo").assert(hasText("Tokyo (Beta)", substring = true)).assertIsEnabled()
        val chainedNode = node("policy-server-option:$localId:$chainedId")
        chainedNode.assertIsNotEnabled()
        val chainedDesc = chainedNode.fetchSemanticsNode().config.getOrNull(SemanticsProperties.ContentDescription).orEmpty().joinToString(" ")
        assertTrue("TalkBack label must explain chained node", chainedDesc.contains("Chained", ignoreCase = true))

        node("policy-server-search").performTextInput("beta")
        ui.waitUntil(5000) { !has("policy-server-option:$localId:$alphaTokyo") && has("policy-server-option:$remoteId:$betaTokyo") }
        node("policy-server-option:$remoteId:$betaTokyo").performClick()
        ui.waitUntil(5000) { !has("policy-server-picker") && has("routing-custom-rule-sheet") }
        node("routing-custom-rule-domains").performTextInput("domain:stream.example")
        dismissKeyboard()
        node("routing-custom-rule-save").performClick()
        ui.waitUntil(5000) { !has("routing-custom-rule-sheet") && has("routing-undo-step") }

        // 3. Undo / Redo + Activity recreation survival + Save.
        node("routing-undo-step").assertIsEnabled().performClick()
        ui.waitUntil(5000) { !has("routing-changes-bar") }
        node("routing-redo-step").assertIsEnabled().performClick()
        ui.waitUntil(5000) { has("routing-changes-bar") }
        ui.activityRule.scenario.recreate()
        ui.waitUntil(10_000) { has("routing-editor") && has("routing-changes-bar") }
        saveRoutingEditor()
        ui.waitUntil(5000) { snapshot().route(routeId).optJSONObject("policy") != null }
        val customRule = snapshot().route(routeId).getJSONObject("policy").objects("rules").single { it.string("kind") == "custom" }
        assertEquals(betaTokyo, customRule.getJSONObject("target").getJSONObject("server").string("nodeId"))

        // 4. Shared Server Groups inside Rules: create, reorder, save, and discard on cancel.
        ui.onNode(hasScrollToIndexAction()).performScrollToNode(hasTestTag("routing-step-rules"))
        node("routing-step-rules").performClick()
        ui.waitUntil(5000) { has("routing-editor") }
        list().performScrollToNode(hasTestTag("routing-editor-server-groups"))
        node("routing-editor-server-groups").performClick()
        ui.waitUntil(5000) { has("policy-groups-screen") }
        node("policy-group-add").performClick()
        ui.waitUntil(5000) { has("policy-group-editor") }
        node("policy-group-name").performTextInput("Streaming")
        dismissKeyboard()
        node("policy-group-strategy:fallback").performClick()
        node("policy-group-add-member").performScrollTo().performClick()
        ui.waitUntil(5000) { has("policy-server-picker") }
        node("policy-server-option:$localId:$alphaTokyo").performClick()
        ui.waitUntil(5000) { !has("policy-server-picker") }
        node("policy-group-add-member").performScrollTo().performClick()
        ui.waitUntil(5000) { has("policy-server-picker") }
        node("policy-server-option:$remoteId:$betaTokyo").performClick()
        ui.waitUntil(5000) { !has("policy-server-picker") }
        node("policy-group-member-up:1").performScrollTo().performClick()
        dismissKeyboard()
        node("routing-editor-save").performClick()
        ui.waitUntil(5000) { snapshot().policyGroups.size == 1 }
        val savedGroup = snapshot().policyGroups.single()
        assertEquals("Streaming", savedGroup.string("name"))
        assertEquals("fallback", savedGroup.string("strategy"))
        assertEquals(listOf(betaTokyo, alphaTokyo), savedGroup.objects("members").map { it.getJSONObject("server").string("nodeId") })

        // Re-open group, make an unsaved edit, press Back, and discard cleanly without leaking partial edits.
        ui.waitUntil(5000) { has("policy-group-row:${savedGroup.string("id")}") }
        node("policy-group-row:${savedGroup.string("id")}").performClick()
        ui.waitUntil(5000) { has("policy-group-editor") }
        node("policy-group-name").performTextReplacement("Should Not Save")
        dismissKeyboard()
        back()
        ui.waitUntil(5000) { ui.onAllNodesWithText("Discard changes?").fetchSemanticsNodes().isNotEmpty() }
        click("Discard")
        ui.waitUntil(5000) { !has("policy-group-editor") }
        assertEquals("Streaming", snapshot().policyGroups.single().string("name"))
    }
    // A control's darkest pixel on the light theme is its ink: the icon's or the label's color.
    private fun ink(node: SemanticsNodeInteraction): androidx.compose.ui.graphics.Color {
        ui.waitForIdle()
        val pixels = node.captureToImage().toPixelMap()
        return (0 until pixels.width).flatMap { x -> (0 until pixels.height).map { y -> pixels[x, y] } }.minBy { it.luminance() }
    }
    private fun capture(name: String) {
        ui.waitForIdle()
        // Let native drawing and Material press feedback settle before capture.
        android.os.SystemClock.sleep(500)
        ui.waitForIdle()
        val bitmap = InstrumentationRegistry.getInstrumentation().uiAutomation.takeScreenshot()
        val file = File(ui.activity.getExternalFilesDir(null), "design-$name.png")
        file.outputStream().use { assertTrue(bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it)) }
        bitmap.recycle()
    }
}
