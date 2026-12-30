package com.elarni

import android.content.Intent
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.core.content.FileProvider
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.*
import org.junit.Assert.*
import org.junit.runners.MethodSorters
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import java.util.concurrent.Executors

// The empty catalog's backup, taken by the first test's setup; tests share one process.
private var emptyBackup: String? = null
private const val EMPTY_BACKUP_PASSWORD = "synthetic empty catalog"

/** Reading the output to its end waits for the command; closing the stream closes the descriptor. */
internal fun shell(command: String): String = android.os.ParcelFileDescriptor.AutoCloseInputStream(
    InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command)).bufferedReader().use { it.readText() }

/** The IDs, names and endpoints of [catalog]'s servers and groups, none of which may be in an export. */
internal fun privateNames(catalog: Catalog): List<String> = (catalog.sources.flatMap { source ->
    source.objects("nodes").flatMap { listOf(it.string("id"), it.string("name"), Catalog.endpoint(it)) } + source.string("id")
} + catalog.policyGroups.flatMap { group ->
    group.objects("members").map { it.string("id") } + group.string("id") + group.string("name")
}).filter { it.length >= 4 }

/** Runs the production UI, Rust/Go APIs, Keystore and catalog on an isolated emulator. */
@FixMethodOrder(MethodSorters.NAME_ASCENDING)
class AndroidE2E {
    @get:Rule(order = 0) val battery = BatteryExemption()
    @get:Rule(order = 1) val ui = createAndroidComposeRule<MainActivity>()
    private val repo get() = ui.activity.repository
    /** Runs [command]. The catalog published before it, which shares its servers' `config` objects with the edited copy, reads
     *  the same after it; the text of a large one would take longer than the command. */
    private fun call(command: String, args: JSONObject = JSONObject()): JSONObject {
        val published = repo.state.value.catalog.takeIf { data -> data.objects("subscriptions").sumOf { it.objects("nodes").size + it.objects("hiddenNodes").size } <= 64 }
        val before = published?.toString()
        try { return runBlocking { repo.execute(command, args) } }
        finally { assertEquals("$command changed the catalog published before it", before, published?.toString()) }
    }
    private fun snapshot() = Catalog(call("read"))
    /** A routing profile with [fields] and DNS servers. */
    private fun storedProfile(vararg fields: Pair<String, Any?>) = obj("RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1",
        "DomesticDNSType" to "DoU", "DomesticDNSIP" to "8.8.8.8", *fields)
    private fun base64(profile: JSONObject) = Base64.encodeToString(profile.toString().toByteArray(), Base64.NO_WRAP)
    /** Loads a per-app profile as the editor does: the text is checked first, then the settings are saved. */
    private fun importPerApp(text: String) {
        val profile = Settings.perAppProfile(text, snapshot().settings)
        call("settings", obj("settings" to obj("perAppMode" to profile.getString("mode"), "perAppProcesses" to profile.getJSONArray("processes"), "perAppTargets" to profile.mapObject("targets"))))
    }
    private fun exportPerApp() = snapshot().settings.let { PerAppList.encodeProfile(it.getString("perAppMode"), it.strings("perAppProcesses"), it.mapObject("perAppTargets"), allowEmpty = true) }
    private fun link(name: String = "Synthetic Android server", port: Int = 18080) = "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:$port?encryption=none&security=none&type=tcp#${name.replace(" ", "%20")}"
    @Before fun isolate() {
        assertTrue("Only the task's debug application may be tested", BuildConfig.DEBUG && ui.activity.packageName == "com.elarni.debug")
        assertTrue("Live tests require an emulator", android.os.Build.FINGERPRINT.contains("generic") || android.os.Build.MODEL.contains("sdk_gphone"))
        ui.waitUntil(10_000) { !repo.state.value.loading }
        repo.requestStop()
        ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
        call("reject")
        // Each delete rewrites the whole catalog: the hundreds of profiles a limit test leaves took the next test's setup
        // a minute or two. Restoring the empty catalog's backup clears them in one change.
        val left = snapshot().let { it.sources.size + it.routes.size + it.policyGroups.size }
        emptyBackup?.let { if (left > 8) call("restore", obj("text" to it, "password" to EMPTY_BACKUP_PASSWORD)) }
        // Remove routes and policy groups before deleting sources so no policy reference lingers across tests.
        snapshot().routes.forEach { call("deleteRouting", obj("id" to it.getString("id"))) }
        snapshot().policyGroups.forEach { call("deletePolicyGroup", obj("id" to it.getString("id"))) }
        snapshot().sources.forEach { call("deleteSource", obj("id" to it.getString("id"))) }
        // Defaults hold no Custom DNS; a draft one test saved would outlive the merge.
        call("settings", obj("settings" to Settings.defaults().put("customDNS", JSONObject.NULL)))
        if (emptyBackup == null) emptyBackup = call("backup", obj("password" to EMPTY_BACKUP_PASSWORD)).getString("text")
        // The transfer check's targets are public CDNs; no test here checks transfers.
        TransferCheck.targets = JSONArray()
    }
    @After fun stop() {
        TransferCheck.targets = TransferCheck.defaultTargets
        repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
    }

    @Test fun a_uiImportQRAndEncryptedRestart() {
        ui.runOnIdle { ui.activity.copy(link()) }
        ui.onNodeWithContentDescription("Import profiles").performClick()
        // The first-run button behind the menu has the same text.
        ui.onNode(hasText("Paste from clipboard") and hasAnyAncestor(isPopup())).performClick()
        ui.waitUntil(10_000) { snapshot().nodes.size == 1 }
        ui.waitUntil(5000) { ui.onAllNodes(hasScrollToIndexAction()).fetchSemanticsNodes().isNotEmpty() }
        ui.waitUntil(5000) { snapshot().selected.isNotEmpty() }
        val catalog = snapshot(); val node = catalog.nodes.single()
        call("favorite", obj("id" to node.getString("id"), "value" to true))
        val share = call("share", obj("id" to node.getString("id")))
        val png = Base64.decode(share.getString("png"), Base64.DEFAULT)
        assertEquals(share.getString("text"), Native.qr(png))
        val privateFile = File(ui.activity.noBackupFilesDir, "catalog.v1.enc").readBytes()
        assertFalse(String(privateFile, Charsets.ISO_8859_1).contains("00000000-0000-4000-8000-000000000001"))
        assertFalse(String(privateFile, Charsets.ISO_8859_1).contains("Synthetic Android"))
        val saved = Catalog(EncryptedStore(ui.activity).load()!!.getJSONObject("committed"))
        assertEquals(node.getString("id"), saved.selected)
        assertTrue(saved.node(saved.selected).getBoolean("favorite"))
        ui.activityRule.scenario.recreate()
        ui.waitUntil(5000) { !repo.state.value.loading }
        ui.onAllNodesWithText("Synthetic Android server").assertAny(hasText("Synthetic Android server"))
        val file = File(ui.activity.cacheDir, "shared").apply { mkdirs() }.resolve("e2e-qr.png").apply { writeBytes(png) }
        val uri = FileProvider.getUriForFile(ui.activity, "com.elarni.debug.files", file)
        val launchIntent = Intent(ui.activity.intent)
        // A local import skips a server it already has, so the shared QR goes into an empty catalog.
        call("deleteSource", obj("id" to catalog.sources.single().getString("id")))
        ui.activity.runOnUiThread { ui.activity.startActivity(Intent(ui.activity, MainActivity::class.java).setAction(Intent.ACTION_SEND).setType("image/png").putExtra(Intent.EXTRA_STREAM, uri)) }
        // External ACTION_SEND payloads wait behind confirmation before importing.
        ui.waitUntil(5000) { ui.activity.interaction.linkImport != null }
        assertTrue(snapshot().nodes.isEmpty())
        // Home has an Add button too: confirm in the dialog.
        ui.onNode(hasText("Add") and hasAnyAncestor(isDialog())).performClick()
        ui.waitUntil(10_000) { snapshot().nodes.map { it.string("name") } == listOf("Synthetic Android server") }
        assertNull(ui.activity.interaction.incoming)
        assertNull(ui.activity.interaction.linkImport)
        ui.onNodeWithText("Link or configuration").assertDoesNotExist()
        // ActivityScenario filters teardown callbacks by the launch Intent. The real
        // share intent was handled and asserted above; restore only its test identity.
        ui.runOnUiThread { ui.activity.intent = launchIntent }
        ui.runOnIdle { ui.activity.onBackPressedDispatcher.onBackPressed() }
    }

    @Test fun b_subscriptionRefreshesAndAtomicValidation() {
        HTTPFixture().use { feed ->
            feed.body = link("Provider one")
            feed.headers = mapOf("profile-title" to "Synthetic provider", "subscription-userinfo" to "upload=10; download=20; total=1000; expire=2000000000")
            val warning = call("import", obj("text" to feed.url)).getJSONObject("warning")
            // The review names the address; the chain beside it is fingerprints.
            assertEquals(listOf(feed.url.removeSuffix("/feed")), warning.strings("destinations"))
            assertEquals(0, snapshot().sources.size)
            call("approveSource", obj("token" to warning.getString("token")))
            val original = snapshot(); val source = original.sources.single(); val id = source.getString("id")
            assertEquals("The user's import selects its first server (D-6)", original.nodes.single().getString("id"), original.selected)
            assertEquals("Synthetic provider", source.getString("name"))
            assertEquals(20, source.getJSONObject("metadata").getInt("download"))
            call("select", obj("id" to original.nodes.single().getString("id")))
            // Manual and background refreshes apply the provider's change at once.
            feed.body = link("Provider one", 18082)
            call("refresh", obj("id" to id))
            assertEquals(18082, endpointPort(snapshot()))
            val due = snapshot().source(id).getDouble("nextRefreshAt")
            val requests = feed.requests.get()
            feed.body = link("Provider one", 18083)
            ui.waitUntil(10_000) { runBlocking { repo.maintenance(due) }; feed.requests.get() > requests }
            assertEquals(18083, endpointPort(snapshot()))
            // A time the schedule wrote waits out its interval; one written under a clock that was ahead is due once the clock is set back.
            val fetched = snapshot().source(id).getDouble("lastSuccessfulFetch")
            val waiting = feed.requests.get()
            feed.body = link("Provider one", 18085)
            runBlocking { repo.maintenance(fetched, wait = true) }
            assertEquals(waiting, feed.requests.get())
            runBlocking { repo.maintenance(fetched - 365 * 86400, wait = true) }
            assertEquals(18085, endpointPort(snapshot()))
            feed.body = link("Provider one", 18081)
            call("refresh", obj("id" to id))
            assertEquals(18081, endpointPort(snapshot()))
            // A server the importer reads but the compiler refuses (two outbounds under one tag) is left out and counted too.
            fun member(name: String, twice: Boolean) = obj("remarks" to name, "outbounds" to JSONArray(listOfNotNull(
                obj("tag" to "proxy", "protocol" to "vless", "settings" to obj("vnext" to JSONArray(listOf(obj("address" to "127.0.0.1", "port" to 18084,
                    "users" to JSONArray(listOf(obj("id" to "00000000-0000-4000-8000-000000000001", "encryption" to "none")))))))),
                if (twice) obj("tag" to "proxy", "protocol" to "freedom") else null)))
            feed.body = JSONArray(listOf(member("Kept", false), member("Refused", true))).toString()
            call("refresh", obj("id" to id))
            assertEquals("Kept", snapshot().nodes.single().string("name"))
            assertEquals(18084, endpointPort(snapshot()))
            assertEquals("1", snapshot().source(id).mapObject("metadata").string("skippedServers"))
            assertEquals("vless", snapshot().source(id).mapObject("metadata").string("skippedKinds"))
            feed.body = JSONArray(listOf(member("Refused", true))).toString()
            assertEquals("unsupported_profile", expectFailure { call("refresh", obj("id" to id)) })
            assertEquals(18084, endpointPort(snapshot()))
            // Pasted, the same list adds the server the compiler takes to the local group and counts the other.
            call("import", obj("text" to JSONArray(listOf(member("Pasted", false), member("Pasted refused", true))).toString()))
            val local = snapshot().sources.single { !it.has("url") }.getString("id")
            fun pasted() = snapshot().source(local)
            assertEquals(listOf("Pasted"), pasted().objects("nodes").map { it.string("name") })
            assertEquals("1", pasted().mapObject("metadata").string("skippedServers"))
            assertEquals("vless", pasted().mapObject("metadata").string("skippedKinds"))
            assertEquals("unsupported_profile", expectFailure { call("import", obj("text" to JSONArray(listOf(member("Refused alone", true))).toString())) })
            assertEquals(listOf("Pasted"), pasted().objects("nodes").map { it.string("name") })
            assertEquals("1", pasted().mapObject("metadata").string("skippedServers"))
            // The count is the latest import's; the servers the group had stay.
            call("import", obj("text" to link("Pasted clean", 18086)))
            assertEquals(listOf("Pasted", "Pasted clean"), pasted().objects("nodes").map { it.string("name") })
            assertFalse(pasted().mapObject("metadata").has("skippedServers"))
            assertFalse(pasted().mapObject("metadata").has("skippedKinds"))
            call("deleteSource", obj("id" to local))
            // A server without encryption on a public address is refused with its own reason.
            feed.body = "vless://00000000-0000-4000-8000-000000000001@8.8.8.8:443?encryption=none&type=tcp&security=none#Plain"
            assertEquals("unencrypted_server", expectFailure { call("refresh", obj("id" to id)) })
            assertEquals(18084, endpointPort(snapshot()))
            // A line the importer cannot read is left out and counted; the server beside it still updates.
            feed.body = link("Valid") + "\nnot-a-supported-profile"
            call("refresh", obj("id" to id))
            assertEquals(1, snapshot().nodes.size)
            assertEquals(18080, endpointPort(snapshot()))
            assertEquals("1", snapshot().source(id).mapObject("metadata").string("skippedServers"))
            // A body with nothing to add fails and keeps the servers.
            feed.body = "not-a-supported-profile"
            expectFailure { call("refresh", obj("id" to id)) }
            assertEquals(1, snapshot().nodes.size)
            assertEquals(18080, endpointPort(snapshot()))
            call("renameSource", obj("id" to id, "name" to "Custom name"))
            feed.body = link("Provider one", 18081)
            feed.headers = mapOf("profile-title" to "New provider title")
            call("refresh", obj("id" to id))
            assertEquals("Custom name", snapshot().source(id).string("name"))
            call("renameSource", obj("id" to id, "name" to ""))
            assertEquals("New provider title", snapshot().source(id).string("name"))
            assertFalse(snapshot().source(id).has("manualName"))
            feed.headers = mapOf("profile-title" to "Following provider title")
            call("refresh", obj("id" to id))
            assertEquals("Following provider title", snapshot().source(id).string("name"))
            feed.body = link("Provider one", 18081); feed.headers = mapOf("hide-url" to "true")
            call("refresh", obj("id" to id))
            assertEquals("sharing_disabled", expectFailure { call("share", obj("id" to id, "subscription" to true)) })
            // D-9b: a known restriction stays when a later answer leaves it out.
            feed.headers = emptyMap()
            call("refresh", obj("id" to id))
            assertEquals("sharing_disabled", expectFailure { call("share", obj("id" to id, "subscription" to true)) })
            // D-6: a refresh leaves an empty selection empty; only the user's import selects a server.
            call("import", obj("text" to link("Local", 18090)))
            val alone = snapshot().sources.single { !it.has("url") }
            call("select", obj("id" to alone.objects("nodes").single().getString("id")))
            call("deleteSource", obj("id" to alone.getString("id")))
            assertTrue(snapshot().selected.isEmpty())
            call("refresh", obj("id" to id))
            assertTrue("A refresh selected a server", snapshot().selected.isEmpty())
        }
    }

    @Test fun c_routingGroupsBackupsAndWrongPassword() {
        call("import", obj("text" to link()))
        val id = snapshot().nodes.single().getString("id")
        call("select", obj("id" to id))
        val profile = storedProfile("Name" to "Synthetic routing", "DomainStrategy" to "IPOnDemand", "DirectSites" to JSONArray(listOf("domain:example.test")), "BlockIp" to JSONArray(listOf("192.0.2.0/24")))
        val encoded = base64(profile)
        call("import", obj("text" to "elarni://routing/add/$encoded"))
        val route = snapshot().routes.single().getString("id")
        assertEquals(0, snapshot().assignments.length())
        call("assignRouting", obj("id" to snapshot().sources.single().getString("id"), "routeId" to route))
        val compiled = snapshot().compile(id, ui.activity)
        assertEquals("IPOnDemand", compiled.getJSONObject("routing").getString("domainStrategy"))
        assertTrue(compiled.getJSONObject("routing").getJSONArray("rules").toString().contains("example.test"))
        val backup = call("backup", obj("password" to "synthetic password only")).getString("text")
        assertFalse(backup.contains("example.test"))
        assertEquals("invalid_backup", expectFailure { call("restore", obj("text" to backup, "password" to "wrong password only")) })
        val before = snapshot().selected
        call("restore", obj("text" to backup, "password" to "synthetic password only"))
        assertNotEquals(before, snapshot().selected)
        assertEquals(1, snapshot().sources.size); assertEquals(1, snapshot().routes.size)
        assertEquals(1, snapshot().assignments.length())
        assertFalse(snapshot().data.optBoolean("connectionIntent"))
        val export = call("exportRoutingProfile", obj("id" to snapshot().routes.single().getString("id"))).getJSONObject("exported").getString("content")
        assertEquals("Synthetic routing", JSONObject(export).getString("Name"))
    }

    // The fingerprint chosen in Settings replaces the one a TLS server's link names; the default keeps the link's.
    @Test fun e_tlsFingerprintSettingReachesTheCompiledServer() {
        call("import", obj("text" to "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:18080?encryption=none&security=tls&sni=fixture.test&fp=chrome&type=tcp#TLS%20fixture"))
        val id = snapshot().nodes.single().getString("id")
        call("select", obj("id" to id))
        fun hello() = snapshot().compile(id, ui.activity).objects("outbounds").first { it.getString("protocol") == "vless" }
            .getJSONObject("streamSettings").getJSONObject("tlsSettings").getString("fingerprint")
        assertEquals("chrome", hello())
        call("settings", obj("settings" to obj("tlsFingerprint" to "firefox")))
        assertEquals("firefox", hello())
        assertEquals("invalid_settings", expectFailure { call("settings", obj("settings" to obj("tlsFingerprint" to "edge"))) })
        assertEquals("firefox", snapshot().settings.getString("tlsFingerprint"))
    }

    // Custom DNS replaces only the resolvers, and only while it is chosen: as a draft under another choice it changes nothing,
    // the assigned profile's rules stay, a draft the tunnel could not read is refused with the saved one kept, and it is stored.
    @Test fun e_customDnsReachesTheCompiledServerOnlyWhileChosen() {
        call("import", obj("text" to link()))
        val id = snapshot().nodes.single().getString("id")
        call("select", obj("id" to id))
        fun dns() = snapshot().compile(id, ui.activity).getJSONObject("dns").toString()
        fun rules() = snapshot().compile(id, ui.activity).getJSONObject("routing")
        val custom = obj("RemoteDNSType" to "DoU", "RemoteDNSIP" to "203.0.113.53", "DomesticDNSType" to "DoU", "DomesticDNSIP" to "203.0.113.54", "FakeDNS" to "false")
        call("settings", obj("settings" to obj("customDNS" to custom)))
        assertEquals("inherit", snapshot().settings.string("profileDNSMode"))
        assertFalse(dns().contains("203.0.113.53"))

        val profile = storedProfile("Name" to "Synthetic routing", "DomainStrategy" to "IPOnDemand", "DirectSites" to JSONArray(listOf("domain:example.test")))
        call("import", obj("text" to "elarni://routing/add/" + base64(profile)))
        val route = snapshot().routes.single().getString("id")
        call("assignRouting", obj("id" to snapshot().sources.single().getString("id"), "routeId" to route))
        call("settings", obj("settings" to obj("profileDNSMode" to "routing")))
        assertTrue(dns().contains("8.8.8.8")); assertFalse(dns().contains("203.0.113.53"))
        val assignments = snapshot().assignments.toString()

        call("settings", obj("settings" to obj("profileDNSMode" to "custom")))
        assertTrue(dns().contains("203.0.113.53")); assertTrue(dns().contains("203.0.113.54")); assertFalse(dns().contains("8.8.8.8"))
        assertEquals("IPOnDemand", rules().getString("domainStrategy"))
        assertTrue(rules().getJSONArray("rules").toString().contains("example.test"))
        assertEquals(assignments, snapshot().assignments.toString())

        val refused = JSONObject(custom.toString()).put("DomesticDNSDomains", JSONArray(listOf("geosite:cn")))
        assertEquals("invalid_settings", expectFailure { call("settings", obj("settings" to obj("customDNS" to refused))) })
        assertEquals("invalid_settings", expectFailure { call("settings", obj("settings" to obj("customDNS" to JSONObject(custom.toString()).put("RemoteDNSType", "DoH").put("RemoteDNSDomain", "not a url")))) })
        assertEquals(Catalog.canonical(custom), Catalog.canonical(snapshot().settings.getJSONObject("customDNS")))
        assertTrue(dns().contains("203.0.113.53"))

        // Another choice keeps it as a draft, and choosing it again brings it back.
        call("settings", obj("settings" to obj("profileDNSMode" to "default")))
        assertFalse(dns().contains("203.0.113.53")); assertTrue(dns().contains("1.1.1.1"))
        call("settings", obj("settings" to obj("profileDNSMode" to "custom")))
        assertTrue(dns().contains("203.0.113.53"))
        val saved = Catalog(EncryptedStore(ui.activity).load()!!.getJSONObject("committed"))
        assertEquals("custom", saved.settings.getString("profileDNSMode"))
        assertEquals(Catalog.canonical(custom), Catalog.canonical(saved.settings.getJSONObject("customDNS")))
    }

    // As on the desktop, a server's stored Xray JSON can be replaced by one that still reads as one server.
    @Test fun e_serverConfigEditReplacesTheStoredServer() {
        call("import", obj("text" to link()))
        val id = snapshot().nodes.single().getString("id")
        call("select", obj("id" to id))
        call("renameNode", obj("id" to id, "name" to "Renamed server")); call("favorite", obj("id" to id, "value" to true))
        val before = snapshot().node(id)
        assertNull(snapshot().configRefusal(id))
        val text = before.getJSONObject("config").toString(2)
        // The shown text saved as it is is no new configuration.
        call("updateNodeConfig", obj("id" to id, "text" to text))
        assertEquals(before.getString("configurationRevision"), snapshot().node(id).getString("configurationRevision"))
        val edited = text.replace("18080", "18089")
        assertTrue(call("updateNodeConfig", obj("id" to id, "text" to edited)).optBoolean("saved"))
        val after = snapshot().node(id)
        assertEquals(Catalog.canonical(JSONObject(edited)), Catalog.canonical(after.getJSONObject("config")))
        assertNotEquals("Tests and successes of the old configuration no longer count", before.getString("configurationRevision"), after.getString("configurationRevision"))
        for (key in listOf("id", "name", "providerName", "favorite", "format")) assertEquals(key, before.opt(key), after.opt(key))
        assertEquals(id, snapshot().selected)
        assertEquals("The server still compiles, with the edit", 18089, endpointPort(snapshot()))
        val saved = Catalog(EncryptedStore(ui.activity).load()!!.getJSONObject("committed"))
        assertEquals(Catalog.canonical(after.getJSONObject("config")), Catalog.canonical(saved.node(id).getJSONObject("config")))
    }

    @Test fun e_serverConfigEditThatIsNotOneServerChangesNothing() {
        call("import", obj("text" to link()))
        val id = snapshot().nodes.single().getString("id")
        val before = snapshot().node(id)
        val config = before.getJSONObject("config")
        // Broken JSON, no server, two servers, nothing, and a server Xray refuses: a public address without encryption.
        for (edit in listOf("{", """{"outbounds": []}""", JSONArray(listOf(config, config)).toString(), "", config.toString(2).replace("127.0.0.1", "8.8.8.8")))
            expectFailure { call("updateNodeConfig", obj("id" to id, "text" to edit)) }
        assertEquals(Catalog.canonical(before), Catalog.canonical(snapshot().node(id)))
        assertEquals(18080, endpointPort(snapshot()))
    }

    @Test fun e_serverConfigIsRefusedWhereTheProviderHidesIt() {
        call("import", obj("text" to "#hide-url: yes\n" + link("Hidden local", 18081)))
        HTTPFixture().use { feed ->
            feed.body = link("Hidden provider", 18082); feed.headers = mapOf("hide-url" to "true")
            subscribe(feed)
            for (name in listOf("Hidden local", "Hidden provider")) {
                val node = snapshot().nodes.single { it.string("name") == name }
                val id = node.getString("id")
                assertEquals(name, "sharing_disabled", snapshot().configRefusal(id))
                val edit = node.getJSONObject("config").toString(2).replace(Regex("1808[12]"), "18089")
                assertEquals(name, "sharing_disabled", expectFailure { call("updateNodeConfig", obj("id" to id, "text" to edit)) })
                assertEquals(name, Catalog.canonical(node), Catalog.canonical(snapshot().node(id)))
            }
        }
    }

    @Test fun e_tuicCatalogShareBackupAndAtomicRestore() {
        val link = "tuic://00000000-0000-4000-8000-000000000001:p%40ss%3A%E2%9C%93@[::1]:443?sni=tuic.example&udp_relay_mode=quic#TUIC%20fixture"
        call("import", obj("text" to link))
        val id = snapshot().nodes.single().getString("id")
        call("select", obj("id" to id))
        val compiled = snapshot().compile(id, ui.activity)
        assertTrue(compiled.getJSONArray("outbounds").toString().contains("tuic"))
        val share = call("share", obj("id" to id))
        assertEquals(share.getString("text"), Native.qr(Base64.decode(share.getString("png"), Base64.DEFAULT)))
        assertEquals("p@ss:✓", snapshot().node(id).getJSONObject("config").objects("outbounds").first().getJSONObject("settings").getString("password"))
        val revision = snapshot().node(id).string("configurationRevision")
        ui.activityRule.scenario.recreate()
        ui.waitUntil(5000) { !repo.state.value.loading }
        assertEquals(id, snapshot().selected)
        assertEquals(revision, snapshot().node(id).string("configurationRevision"))
        val backup = call("backup", obj("password" to "synthetic backup password")).getString("text")
        assertFalse(backup.contains("p@ss"))
        call("restore", obj("text" to backup, "password" to "synthetic backup password"))
        val before = snapshot().data.toString()
        val invalid = snapshot().backup().document
        invalid.objects("subscriptions").single().objects("nodes").single().getJSONObject("config").objects("outbounds").first().getJSONObject("settings").remove("uuid")
        val sealed = sealByHand(invalid, "synthetic backup password")
        assertEquals("invalid_backup", expectFailure { call("restore", obj("text" to sealed, "password" to "synthetic backup password")) })
        assertEquals(before, snapshot().data.toString())
    }

    @Test fun d_settingsPerAppAndDiagnostics() {
        call("import", obj("text" to link()))
        call("select", obj("id" to snapshot().nodes.single().getString("id")))
        val apps = call("apps").objects("apps")
        assertTrue(apps.isNotEmpty())
        val selected = apps.first().getString("package")
        call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(selected)))))
        val export = JSONObject(exportPerApp())
        assertEquals("android", export.getString("platform"))
        for (bad in listOf(export.copy().put("version", 1.5), export.copy().put("version", "1"), export.copy().put("processes", JSONArray(listOf(42))), export.copy().put("extra", true))) {
            assertEquals("invalid_per_app", expectFailure { importPerApp(bad.toString()) })
        }
        assertEquals("invalid_settings", expectFailure { call("settings", obj("settings" to obj("schemaVersion" to 1.5))) })
        assertEquals("invalid_settings", expectFailure { call("settings", obj("settings" to obj("includedRoutes" to "0.0.0.0/0"))) })
        export.put("platform", "windows")
        assertEquals("invalid_per_app", expectFailure { importPerApp(export.toString()) })
        assertEquals("bypass", snapshot().settings.getString("perAppMode"))
        // A profile turned System VPN on without a word; with it off, an active mode is refused, as the editor's save is.
        call("settings", obj("settings" to obj("perAppMode" to "off", "xrayTunEnabled" to false)))
        assertEquals("per_app_needs_vpn", expectFailure { importPerApp(export.put("platform", "android").toString()) })
        assertEquals("off", snapshot().settings.getString("perAppMode"))
        assertFalse(snapshot().settings.getBoolean("xrayTunEnabled"))
        call("settings", obj("settings" to obj("perAppMode" to "bypass", "xrayTunEnabled" to true)))
        val routes = snapshot().settings.put("includedRoutes", JSONArray(listOf("0.0.0.0/0", "::/0"))).put("excludedRoutes", JSONArray(listOf("10.0.0.0/8", "fc00::/7")))
        call("settings", obj("settings" to routes))
        assertFalse(RoutePlan.installedRoutes(snapshot().settings).any { it.toString() == "0.0.0.0/0" })
        val diagnostic = call("diagnostics").getString("text")
        assertFalse(diagnostic.contains("127.0.0.1")); assertFalse(diagnostic.contains("00000000-0000-4000-8000-000000000001")); assertFalse(diagnostic.contains(selected))
        call("settings", obj("settings" to obj("perAppMode" to "off")))
        assertEquals("inbound_credentials_required", expectFailure { call("settings", obj("settings" to obj("allowLAN" to true))) })
    }

    @Test fun e_keystoreTamperAndKeyLoss() {
        val context = ui.activity
        val name = "e2e-${System.nanoTime()}"
        val store = EncryptedStore(context, name)
        val original = obj("secret" to "synthetic storage marker")
        store.save(original)
        assertEquals(original.toString(), store.load().toString())
        val file = File(context.noBackupFilesDir, "$name.v1.enc")
        val good = file.readBytes(); val bad = good.clone(); bad[bad.lastIndex] = (bad.last().toInt() xor 1).toByte()
        file.writeBytes(bad)
        assertEquals("storage_corrupt", expectFailure { store.load() })
        file.writeBytes(good)
        val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        keys.deleteEntry("${context.packageName}.$name.v1")
        assertEquals("storage_locked", expectFailure { store.load() })
        assertTrue(file.readBytes().contentEquals(good))
        // The key is gone for good, so a save reports it as a load does.
        assertEquals("A save keeps a file whose key is gone", "storage_locked", expectFailure { store.save(obj("secret" to "replacement")) })
        assertTrue(file.readBytes().contentEquals(good))
        // Reset puts the file aside, byte for byte, and starts over under a new key.
        store.startOver(original)
        assertEquals(original.toString(), store.load().toString())
        val kept = setAside(file)
        assertTrue(kept.single().readBytes().contentEquals(good))
        kept.forEach(File::delete)
        file.delete()
        keys.deleteEntry("${context.packageName}.$name.v1")
    }
    /** The Keystore's own cipher takes a large catalog in pieces; the version before gave it the whole one in one call. */
    @Test fun e_aLargeCatalogOpensInTheVersionBeforeAndBack() {
        val context = ui.activity; val name = "e2e-${System.nanoTime()}"; val alias = "${context.packageName}.$name.v1"; val aad = alias.toByteArray()
        val store = EncryptedStore(context, name); val file = File(context.noBackupFilesDir, "$name.v1.enc")
        fun cipher(mode: Int, sealed: ByteArray? = null) = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding").apply {
            val key = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(alias, null)
            if (sealed == null) init(mode, key) else init(mode, key, javax.crypto.spec.GCMParameterSpec(128, sealed.copyOfRange(5, 17)))
            updateAAD(aad)
        }
        try {
            // {"text":"..."} takes 11 bytes: catalogs at the edges of a piece and one of 1.5 MB.
            for (size in listOf(11, 65_535, 65_536, 65_537, 1_500_000)) {
                val value = obj("text" to "a".repeat(size - 11)); val plain = value.toString().toByteArray()
                assertEquals(size, plain.size)
                store.save(value)
                assertEquals("$size bytes", value.toString(), store.load().toString())
                val sealed = file.readBytes()
                assertArrayEquals("$size bytes in the version before", plain, cipher(javax.crypto.Cipher.DECRYPT_MODE, sealed).doFinal(sealed.copyOfRange(17, sealed.size)))
                val before = cipher(javax.crypto.Cipher.ENCRYPT_MODE)
                file.writeBytes("RVAD1".toByteArray() + before.iv + before.doFinal(plain))
                assertEquals("$size bytes from the version before", value.toString(), store.load().toString())
            }
            val good = file.readBytes()
            for (bad in listOf(good.clone().also { it[17 + 65_536] = (it[17 + 65_536].toInt() xor 1).toByte() }, good.copyOf(good.size - 1), good.copyOf(17 + 2 * 65_536))) {
                file.writeBytes(bad)
                assertEquals("${bad.size} bytes", "storage_corrupt", expectFailure { store.load() })
            }
        } finally {
            file.delete()
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)
        }
    }
    private fun setAside(file: File) = file.parentFile!!.listFiles { it: File -> it.name.startsWith("${file.nameWithoutExtension}.unreadable-") }!!.toList()
    @Test fun e_aRefusedSettingCostsOnlyItself() {
        val store = EncryptedStore(ui.activity)
        val file = File(ui.activity.noBackupFilesDir, "catalog.v1.enc")
        val original = store.load()!!
        val before = setAside(file)
        // The two ports trade the defaults' places, so each is refused without the other.
        val valid = obj("httpInboundEnabled" to true, "socksPort" to 10891, "httpPort" to 10890, "inboundAuthEnabled" to true, "allowLAN" to true,
            "includeAllNetworks" to true, "trustedWiFiNetworks" to JSONArray(listOf("Home")), "perAppMode" to "bypass",
            "perAppProcesses" to JSONArray(listOf("com.example.first")))
        fun open(settings: JSONObject, check: suspend (Repository, Catalog) -> Unit) {
            val changed = JSONObject(original.getJSONObject("committed").toString())
            changed.getJSONObject("settings").merge(valid).merge(settings)
            store.save(obj("journalVersion" to 1, "committed" to changed))
            val saved = file.readBytes()
            val opened = Repository(ui.activity.application as ElarniApplication)
            try {
                runBlocking {
                    opened.awaitReady()
                    assertNull(opened.state.value.error)
                    assertTrue("Opening changed the saved catalog", file.readBytes().contentEquals(saved))
                    check(opened, Catalog(opened.execute("read")))
                    assertEquals("Opening kept a copy before anything replaced the original", before.toSet(), setAside(file).toSet())
                    repeat(2) { opened.execute("settings", obj("settings" to obj("idleTimeoutSeconds" to 600 + it))) }
                }
                val kept = setAside(file) - before.toSet()
                assertTrue("The refused catalog was not kept once", kept.single().readBytes().contentEquals(saved))
                kept.forEach(File::delete)
            } finally { opened.scope.cancel() }
        }
        try {
            open(obj("tcpMaxConnections" to "many", "bootstrapDNS" to "dns.example")) { _, catalog ->
                for (key in valid.keys()) assertEquals(key, valid.get(key).toString(), catalog.settings.get(key).toString())
                assertEquals(2048, catalog.settings.getInt("tcpMaxConnections"))
                assertEquals(Settings.DEFAULT_BOOTSTRAP_DNS, catalog.settings.getString("bootstrapDNS"))
            }
            // The login is asked for as in a new install, although the choice itself could not be read.
            val credentials = original.getJSONObject("committed").getJSONObject("inboundCredentials").toString()
            open(obj("inboundAuthEnabled" to "on")) { _, catalog ->
                assertTrue(catalog.settings.getBoolean("inboundAuthEnabled"))
                assertFalse(catalog.settings.getBoolean("allowLAN"))
                assertEquals(credentials, catalog.data.getJSONObject("inboundCredentials").toString())
                assertEquals(10891, catalog.settings.getInt("socksPort"))
            }
        } finally { store.save(original) }
    }
    /** The checks an earlier process saved spare the next one the same work, and never a server they were not made of. */
    @Test fun e_savedChecksHoldOnlyForTheServersTheyWereMadeOf() {
        val store = EncryptedStore(ui.activity); val file = File(ui.activity.noBackupFilesDir, "catalog.v1.enc")
        call("import", obj("text" to (0 until 3).joinToString("\n") { link("Checked $it", 18081 + it) }))
        val id = snapshot().nodes.first().getString("id"); val broken = snapshot().nodes.last().getString("id")
        val original = store.load()!!; val saved = file.readBytes(); val keys = original.getString(PolicyRouting.CHECKED).chunked(43)
        assertEquals(3, keys.size)
        fun kept(name: String) = Catalog::class.java.getDeclaredField(name).apply { isAccessible = true }.get(null) as MutableMap<*, *>
        /** Opens [bytes] as a new process does; [check] gets the repository and the checks it took from the file. */
        fun open(bytes: ByteArray, check: suspend (Repository, Set<Any?>) -> Unit) {
            file.writeBytes(bytes)
            kept("validated").clear(); kept("checked").clear()
            val opened = Repository(ui.activity.application as ElarniApplication)
            try { runBlocking { opened.awaitReady(); check(opened, kept("validated").keys.toSet()) } } finally { opened.scope.cancel() }
        }
        fun sealed(checked: String, change: (Catalog) -> Unit = {}): ByteArray {
            store.save(PolicyRouting.journalEnvelope(JSONObject(original.getJSONObject("committed").toString()).also { change(Catalog(it)) }, checked))
            return file.readBytes()
        }
        suspend fun Repository.change() = execute("favorite", obj("id" to id, "value" to true))
        val other = "e2e-${System.nanoTime()}"; val foreign = EncryptedStore(ui.activity, other); val foreignFile = File(ui.activity.noBackupFilesDir, "$other.v1.enc")
        try {
            open(saved) { opened, known ->
                assertNull(opened.state.value.error); assertEquals(keys.toSet(), known)
                opened.change()
                assertEquals(keys.toSet(), kept("validated").keys.toSet())
                assertEquals(keys.joinToString(""), store.load()!!.getString(PolicyRouting.CHECKED))
            }
            // A server the core refuses is refused whatever the file says of the others, or of the one it replaced.
            for (checked in listOf("", keys.joinToString(""), keys.reversed().joinToString(""), List(3) { keys[0] }.joinToString("")))
                open(sealed(checked) { it.node(broken).getJSONObject("config").getJSONArray("outbounds").getJSONObject(0).put("protocol", "nope") }) { opened, _ ->
                    assertEquals("unsupported_profile", try { opened.change(); "accepted" } catch (failure: AppFailure) { failure.code })
                }
            // The checks of another version of the app or the core are none: all are made again.
            Catalog.compiler = "another"; kept("validated").clear(); kept("checked").clear()
            val older = Catalog(JSONObject(original.getJSONObject("committed").toString())).let { it.validateNodes(); Catalog.passed(it)!! }
            assertTrue(older.chunked(43).none(keys::contains))
            open(sealed(older)) { opened, known ->
                assertTrue(known.none(keys::contains))
                opened.change()
                assertEquals(keys.joinToString(""), store.load()!!.getString(PolicyRouting.CHECKED))
            }
            // A damaged file, and one of another store, open to nothing.
            foreign.save(original)
            for (bad in listOf(saved.clone().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }, foreignFile.readBytes()))
                open(bad) { opened, known -> assertEquals("storage_corrupt", opened.state.value.error); assertEquals(emptySet<Any?>(), known) }
            // A catalog that fits alone is saved without them; one that does not is refused as before.
            fun large(size: Int) = PolicyRouting.journalEnvelope(obj("text" to "a".repeat(size)), keys[0].repeat(100))
            foreign.save(large(EncryptedStore.MAX_BYTES - 1000))
            assertFalse(foreign.load()!!.has(PolicyRouting.CHECKED))
            assertEquals("input_too_large", expectFailure { foreign.save(large(EncryptedStore.MAX_BYTES)) })
        } finally {
            store.save(original); foreignFile.delete()
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry("${ui.activity.packageName}.$other.v1")
        }
    }
    @Test fun e_resetKeepsTheDamagedCatalogBesideTheNewOne() {
        val store = EncryptedStore(ui.activity)
        val file = File(ui.activity.noBackupFilesDir, "catalog.v1.enc")
        val original = store.load()!!
        val before = setAside(file).toSet()
        val damaged = file.readBytes().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        file.writeBytes(damaged)
        val failed = Repository(ui.activity.application as ElarniApplication)
        try {
            runBlocking {
                failed.awaitReady()
                assertEquals("storage_corrupt", failed.state.value.error)
                // A Reset that fails leaves the file in its place, and its error goes with the one that works.
                val folder = ui.activity.noBackupFilesDir
                assertTrue(folder.setWritable(false))
                try { failed.reset() } finally { assertTrue(folder.setWritable(true)) }
                assertEquals("storage_unavailable", failed.state.value.error)
                assertTrue(file.readBytes().contentEquals(damaged))
                failed.reset()
                assertNull(failed.state.value.error)
                assertFalse(failed.catalogUnreadable)
                assertTrue(Catalog(failed.execute("read")).sources.isEmpty())
                // A catalog that opens is never replaced.
                val installed = store.load()!!.toString()
                failed.reset()
                assertEquals(installed, store.load()!!.toString())
            }
            val kept = setAside(file) - before
            assertTrue(kept.single().readBytes().contentEquals(damaged))
            kept.forEach(File::delete)
        } finally {
            failed.scope.cancel()
            store.save(original)
        }
    }
    @Test fun e_resetKeepsACatalogThatOpensByNow() {
        val file = File(ui.activity.noBackupFilesDir, "catalog.v1.enc")
        val before = setAside(file).toSet()
        val saved = file.readBytes()
        assertTrue(file.setReadable(false))
        val failed = Repository(ui.activity.application as ElarniApplication)
        try {
            runBlocking {
                failed.awaitReady()
                assertEquals("storage_unavailable", failed.state.value.error)
                assertTrue(file.setReadable(true))
                failed.reset()
                assertNull(failed.state.value.error)
                assertFalse(failed.catalogUnavailable)
            }
            assertTrue("Reset replaced a catalog that opens", file.readBytes().contentEquals(saved))
            assertEquals(before, setAside(file).toSet())
        } finally {
            file.setReadable(true)
            failed.scope.cancel()
        }
    }
    @Test fun e_stopAfterFailedLoadKeepsStoredData() {
        val store = EncryptedStore(ui.activity)
        val original = store.load()!!
        store.save(obj("journalVersion" to 2, "committed" to original.getJSONObject("committed")))
        val failed = Repository(ui.activity.application as ElarniApplication)
        try {
            runBlocking { failed.awaitReady() }
            assertEquals("storage_corrupt", failed.state.value.error)
            failed.requestStop()
            // Stop publishes the cleared intent once its save has run.
            ui.waitUntil(10_000) { failed.state.value.catalog.has("connectionIntent") }
            assertEquals("Stop replaced data that failed to load", 2, store.load()!!.optInt("journalVersion"))
        } finally {
            failed.scope.cancel()
            store.save(original)
        }
    }
    @Test fun e_systemPagesAnswerWhileACommandHoldsTheLock() {
        // A recovery round, a refresh or a Connect holds the catalog lock for up to a minute; neither page reads the catalog.
        val held = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        val holder = Executors.newSingleThreadExecutor()
        val command = holder.submit { runCatching { runBlocking { repo.execute("read", unless = { held.countDown(); release.await(); true }) } } }
        try {
            assertTrue("The command never took the lock", held.await(10, java.util.concurrent.TimeUnit.SECONDS))
            val info = runBlocking { kotlinx.coroutines.withTimeoutOrNull(3000) { repo.execute("systemInfo") } }
            assertTrue("System info waited for a command that holds the lock", info?.has("platform") == true)
            val routes = runBlocking { kotlinx.coroutines.withTimeoutOrNull(3000) { repo.execute("routeTable") } }
            assertTrue("The route table waited for a command that holds the lock", routes?.has("networks") == true)
        } finally { release.countDown(); command.get(); holder.shutdown() }
    }
    @Test fun e_disconnectBeforeServiceStartEndsTheService() {
        HTTPFixture().use { feed ->
            feed.body = link()
            val id = subscribe(feed)
            val manager = allowNotifications()
            // A stalled refresh holds the catalog lock, so Disconnect arrives before the service's start runs.
            feed.stall = 10_000
            val requests = feed.requests.get()
            val refresh = Executors.newSingleThreadExecutor().submit<String> {
                try { call("refresh", obj("id" to id)); "completed" } catch (error: AppFailure) { error.code }
            }
            ui.waitUntil(10_000) { feed.requests.get() > requests }
            ui.runOnUiThread {
                ui.activity.startForegroundService(Intent(ui.activity, ElarniVpnService::class.java).setAction(ElarniVpnService.CONNECT))
                ui.activity.startService(Intent(ui.activity, ElarniVpnService::class.java).setAction(ElarniVpnService.DISCONNECT))
            }
            // The system shows the service's notification on its own thread, for a millisecond or so (0.2 to 11 ms in 40
            // runs) and in one run of five only after the refresh has ended. Waiting while it shows and then reading it
            // again saw it missing and then shown, with no service left: the failures in CI. So the end is one
            // condition: the service has gone and no notification is shown.
            val services = ui.activity.getSystemService(android.app.ActivityManager::class.java)
            @Suppress("DEPRECATION") fun running() = services.getRunningServices(Int.MAX_VALUE).any { it.service.className == ElarniVpnService::class.java.name }
            refresh.get(15, java.util.concurrent.TimeUnit.SECONDS)
            val deadline = System.currentTimeMillis() + 10_000
            var ended = false
            while (!ended && System.currentTimeMillis() < deadline) {
                ended = !running() && manager.activeNotifications.none { it.id == 1 }
                if (!ended) Thread.sleep(50)
            }
            if (!ended) fail("Disconnect left the VPN service or its notification: connection=${repo.state.value.connection} error=${repo.state.value.error} " +
                "refresh=${refresh.get()} notification=${manager.activeNotifications.any { it.id == 1 }}\n" + shell("dumpsys activity services ${ui.activity.packageName}"))
            // The service's start may end the service, and with it the notification, before Stop has published its last state.
            val settled = System.currentTimeMillis() + 10_000
            while (repo.state.value.connection != "disconnected" && System.currentTimeMillis() < settled) Thread.sleep(50)
            assertEquals("disconnected", repo.state.value.connection)
        }
    }
    @Test fun e_resourceDestinationReview() {
        HTTPFixture().use { feed -> HTTPFixture().use { other ->
            feed.body = "example.test\nsub.example.test\n"
            other.body = "other.test\n"
            val profile = storedProfile("Name" to "Managed fixture",
                "ManagedSources" to JSONArray(listOf(obj("id" to "fixture-domains", "url" to feed.url, "destination" to "block", "matchMode" to "subdomains"),
                    obj("id" to "other-domains", "url" to other.url, "destination" to "direct", "matchMode" to "exact"))))
            call("saveRouting", obj("text" to profile.toString()))
            val id = snapshot().routes.single().getString("id")
            val warning = call("refreshManaged", obj("id" to id)).getJSONObject("warning")
            assertTrue(snapshot().route(id).mapObject("lists").length() == 0)
            approvingAll(call("approveResource", obj("token" to warning.getString("token"))), "approveResource")
            assertEquals(2, snapshot().route(id).mapObject("lists").getJSONArray("fixture-domains").length())
            assertEquals(listOf("full:other.test"), snapshot().route(id).mapObject("lists").strings("other-domains"))
            val scheduled = snapshot().route(id).getDouble("nextManagedRefreshAt")
            feed.body = "fresh.test\n"; other.body = "invalid domain with spaces"
            val otherRequests = other.requests.get()
            call("refreshManaged", obj("id" to id, "sourceId" to "fixture-domains"))
            assertEquals(listOf("domain:fresh.test"), snapshot().route(id).mapObject("lists").strings("fixture-domains"))
            assertEquals(listOf("full:other.test"), snapshot().route(id).mapObject("lists").strings("other-domains"))
            assertEquals(otherRequests, other.requests.get())
            assertEquals(scheduled, snapshot().route(id).getDouble("nextManagedRefreshAt"), 0.0)
            expectFailure { call("refreshManaged", obj("id" to id, "sourceId" to "unknown")) }
            feed.body = "invalid managed domain with spaces"
            assertEquals("invalid_input", expectFailure { call("refreshManaged", obj("id" to id, "sourceId" to "fixture-domains")) })
            // A full refresh updates each list on its own; a failed one keeps its last download.
            other.body = "another.test\n"
            call("refreshManaged", obj("id" to id))
            fun route() = snapshot().route(id)
            assertEquals(listOf("domain:fresh.test"), route().mapObject("lists").strings("fixture-domains"))
            assertEquals(listOf("full:another.test"), route().mapObject("lists").strings("other-domains"))
            assertEquals("invalid_input", route().string("managedError"))
            // Failures retry after 60, then 300 s, as subscriptions do; a success resets the schedule.
            assertEquals(now() + 60, route().getDouble("nextManagedRefreshAt"), 10.0)
            call("refreshManaged", obj("id" to id))
            assertEquals(now() + 300, route().getDouble("nextManagedRefreshAt"), 10.0)
            feed.body = "restored.test\n"
            call("refreshManaged", obj("id" to id))
            assertEquals(listOf("domain:restored.test"), route().mapObject("lists").strings("fixture-domains"))
            assertTrue(route().isNull("managedError"))
            assertEquals(now() + 86400, route().getDouble("nextManagedRefreshAt"), 10.0)
        } }
    }
    @Test fun f_leaveEncryptedCatalogForProcessRestart() {
        call("import", obj("text" to link("Restart fixture")))
        val id = snapshot().nodes.single().getString("id")
        call("select", obj("id" to id))
        call("favorite", obj("id" to id, "value" to true))
    }
    @Test fun e_geodataRefreshRetainsLastGoodAssets() {
        HTTPFixture().use { feed ->
            feed.binary = site("TEST", "example.test") + site("OTHER", "unused.test")
            val profile = storedProfile("Name" to "Geodata fixture", "Geositeurl" to feed.url, "UseChunkFiles" to "true", "BlockSites" to JSONArray(listOf("geosite:test")))
            call("saveRouting", obj("text" to profile.toString()))
            val id = snapshot().routes.single().getString("id")
            val warning = call("refreshGeofiles", obj("id" to id)).getJSONObject("warning")
            call("approveResource", obj("token" to warning.getString("token")))
            val revision = snapshot().route(id).getString("assetRevision")
            val directory = File(RoutingAssets(ui.activity).directory(revision))
            val reduced = directory.resolve("geosite.dat").readBytes()
            assertTrue(reduced.size < feed.binary!!.size)
            val count = JSONObject(directory.resolve("geosite.json").readText())
            assertEquals(1, count.getInt("categoryCount")); assertEquals(1, count.getInt("ruleCount"))
            assertEquals("TEST", count.getJSONArray("codes").getJSONObject(0).getString("code"))
            call("refreshGeofiles", obj("id" to id))
            assertEquals(revision, snapshot().route(id).getString("assetRevision"))
            feed.binary = "broken geodata".toByteArray()
            assertEquals("invalid_geodata", expectFailure { call("refreshGeofiles", obj("id" to id)) })
            assertEquals(revision, snapshot().route(id).getString("assetRevision"))
            assertArrayEquals(reduced, directory.resolve("geosite.dat").readBytes())
            assertEquals(1, directory.parentFile!!.listFiles()!!.count { it.isDirectory })
            // Scheduled failures retry after 60, then 300 s, as subscriptions do; a success resets the schedule.
            fun route() = snapshot().route(id)
            fun maintain() { val requests = feed.requests.get(); ui.waitUntil(10_000) { runBlocking { repo.maintenance(route().getDouble("nextGeoRefreshAt")) }; feed.requests.get() > requests } }
            maintain()
            assertEquals("invalid_geodata", route().string("geofileError"))
            assertEquals(now() + 60, route().getDouble("nextGeoRefreshAt"), 10.0)
            maintain()
            assertEquals(now() + 300, route().getDouble("nextGeoRefreshAt"), 10.0)
            feed.binary = site("TEST", "example.test") + site("OTHER", "unused.test")
            maintain()
            assertTrue(route().isNull("geofileError"))
            // Geofiles refresh weekly, as on desktop and macOS.
            assertEquals(now() + 7 * 86400, route().getDouble("nextGeoRefreshAt"), 10.0)
            // A Block rule skips a code the geofile lacks, as an empty category; a Proxy rule needs it.
            call("saveRouting", obj("id" to id, "text" to profile.put("BlockSites", JSONArray(listOf("geosite:test", "geosite:missing"))).toString()))
            call("refreshGeofiles", obj("id" to id))
            assertEquals("[\"geosite:missing\"]", route().getJSONArray("skippedGeodata").toString())
            val skipped = JSONObject(File(RoutingAssets(ui.activity).directory(route().getString("assetRevision"))).resolve("geosite.json").readText())
            assertEquals(2, skipped.getInt("categoryCount")); assertEquals(1, skipped.getInt("ruleCount"))
            call("saveRouting", obj("id" to id, "text" to profile.put("ProxySites", JSONArray(listOf("geosite:missing"))).toString()))
            assertEquals("missing_geodata:geosite:missing", expectFailure { call("refreshGeofiles", obj("id" to id)) })
        }
    }
    @Test fun e_refusedProviderRoutingKeepsTheNewServers() {
        HTTPFixture().use { feed ->
            feed.body = link("Provider one")
            val id = subscribe(feed)
            // A routing profile this app refuses is left out and noted; the servers it came with still update.
            feed.body = link("Provider one", 18081); feed.headers = mapOf("routing" to "happ://routing/add/not-a-routing-profile")
            call("refresh", obj("id" to id))
            assertEquals(18081, endpointPort(snapshot()))
            assertEquals("ready", snapshot().source(id).string("status"))
            assertTrue(snapshot().source(id).mapObject("metadata").string("directiveNotice").isNotEmpty())
            // The header may also carry the profile bare, without a link around it.
            feed.headers = mapOf("routing" to base64(storedProfile("Name" to "Bare")))
            call("refresh", obj("id" to id))
            assertEquals("Bare", snapshot().routes.single().string("name"))
            assertTrue(snapshot().source(id).mapObject("metadata").string("directiveNotice").isEmpty())
            // N-4: every directive is decoded, so a refused one before the last, which applies, is noted too.
            feed.headers = mapOf("routing" to "happ://routing/add/not-a-routing-profile")
            feed.body = link("Provider one", 18081) + "\nhapp://routing/onadd/" + base64(storedProfile("Name" to "Last"))
            call("refresh", obj("id" to id))
            assertEquals("Last", snapshot().routes.single().string("name"))
            assertTrue(snapshot().source(id).mapObject("metadata").string("directiveNotice").isNotEmpty())
        }
    }
    @Test fun e_providerRoutingKeepsTheUsersAssignment() {
        HTTPFixture().use { feed ->
            fun profile(name: String) = storedProfile("Name" to name)
            fun routing(name: String) = "happ://routing/onadd/" + base64(profile(name))
            feed.body = link("Provider one"); feed.headers = mapOf("routing" to routing("Provider routing"))
            val id = subscribe(feed)
            // Adding the subscription applies the provider's profile.
            val provider = snapshot().routes.single().getString("id")
            assertEquals(provider, snapshot().assignments.string(id))
            call("saveRouting", obj("text" to profile("My routing").toString()))
            val mine = snapshot().routes.single { it.string("name") == "My routing" }.getString("id")
            call("assignRouting", obj("id" to id, "routeId" to mine))
            feed.headers = mapOf("routing" to routing("Updated provider routing"))
            call("refresh", obj("id" to id))
            assertEquals(mine, snapshot().assignments.string(id))
            assertEquals("Updated provider routing", snapshot().route(provider).string("name"))
            // No profile is a choice too.
            call("assignRouting", obj("id" to id, "routeId" to ""))
            call("refresh", obj("id" to id))
            assertFalse(snapshot().assignments.has(id))
            // A restored backup keeps the choice.
            call("assignRouting", obj("id" to id, "routeId" to mine))
            val backup = call("backup", obj("password" to "synthetic backup password")).getString("text")
            call("restore", obj("text" to backup, "password" to "synthetic backup password"))
            val restored = snapshot().sources.single().getString("id")
            call("approveSource", obj("token" to call("refresh", obj("id" to restored)).getJSONObject("warning").getString("token")))
            val after = snapshot()
            assertEquals("My routing", after.route(after.assignments.string(restored)).string("name"))
        }
    }
    @Test fun e_newRoutingProfileKeepsTheOneThatHasItsName() {
        // "New profile" offers every profile the name "My routing".
        fun profile(blocked: String) = storedProfile("Name" to "My routing", "BlockSites" to JSONArray(listOf(blocked)))
        call("saveRouting", obj("id" to "", "text" to profile("first.example").toString()))
        call("saveRouting", obj("id" to "", "text" to profile("second.example").toString()))
        val routes = snapshot().routes.sortedBy { it.string("name") }
        assertEquals(listOf("My routing", "My routing 2"), routes.map { it.string("name") })
        assertEquals(listOf("first.example"), routes[0].getJSONObject("profile").strings("BlockSites"))
        assertEquals(listOf("second.example"), routes[1].getJSONObject("profile").strings("BlockSites"))
        assertEquals("My routing 2", routes[1].getJSONObject("profile").getString("Name"))
        // An edit keeps its profile, and a copy still takes a free name.
        call("saveRouting", obj("id" to routes[0].getString("id"), "text" to profile("third.example").toString()))
        call("duplicateRouting", obj("id" to routes[0].getString("id")))
        val after = snapshot().routes
        assertEquals(setOf("My routing", "My routing 2", "My routing copy"), after.map { it.string("name") }.toSet())
        assertEquals(listOf("third.example"), after.single { it.string("id") == routes[0].getString("id") }.getJSONObject("profile").strings("BlockSites"))
    }
    @Test fun e_base64ProviderTitleDecodesInTheURLSafeAlphabet() {
        HTTPFixture().use { feed ->
            // Unpadded base64url, which Happ-style panels also send.
            val title = "Провайдер ✓?>!"
            feed.body = link("Provider one")
            feed.headers = mapOf("profile-title" to "base64:" + Base64.encodeToString(title.toByteArray(), Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP))
            val id = subscribe(feed)
            assertEquals(title, snapshot().source(id).string("name"))
        }
    }
    @Test fun e_routingAddressedToElarniWinsOverOtherClients() {
        HTTPFixture().use { feed ->
            fun routing(scheme: String, name: String) = "$scheme://routing/onadd/" + base64(storedProfile("Name" to name))
            fun applied(id: String) = snapshot().let { it.route(it.assignments.string(id)).string("name") }
            // 3x-ui sends its Happ routing header to every client (3x-ui #5999).
            feed.body = link("Provider one") + "\n" + routing("happ", "Happ"); feed.headers = mapOf("routing" to routing("elarni", "Elarni"))
            val id = subscribe(feed)
            assertEquals("Elarni", applied(id))
            feed.body = link("Provider one") + "\n" + routing("elarni", "Elarni body"); feed.headers = mapOf("routing" to routing("happ", "Happ"))
            call("refresh", obj("id" to id))
            assertEquals("Elarni body", applied(id))
            // With nothing addressed to Elarni, Happ's routing still applies.
            feed.body = link("Provider one")
            call("refresh", obj("id" to id))
            assertEquals("Happ", applied(id))
        }
    }
    // A new subscription whose first download fails stays with its link and the failure, so Download options and Refresh reach
    // it; nothing the download or its review brought stays. Re-entering the link or Refresh updates that one record. A rejected,
    // expired or cancelled import stores nothing, and the selection stays throughout.
    @Test fun e_failedFirstDownloadKeepsTheSubscriptionToRetry() {
        HTTPFixture().use { feed ->
            call("import", obj("text" to link("Kept selection", 18090)))
            val selected = snapshot().selected
            fun remote() = snapshot().sources.filter { it.has("url") }
            feed.status = 503
            // Rejected, then too late to approve: nothing is stored.
            val rejected = call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")
            call("reject")
            assertEquals("approval_expired", expectFailure { call("approveSource", obj("token" to rejected)) })
            assertTrue(remote().isEmpty())
            // Cancelled while the approved first download runs: nothing is stored either.
            feed.stall = 10_000
            val cancelled = call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")
            val requests = feed.requests.get()
            val approving = Executors.newSingleThreadExecutor().submit<String> {
                try { call("approveSource", obj("token" to cancelled)); "completed" } catch (error: AppFailure) { error.code }
            }
            ui.waitUntil(10_000) { feed.requests.get() > requests }
            repo.cancel()
            assertEquals("cancelled", approving.get(15, java.util.concurrent.TimeUnit.SECONDS))
            assertTrue(remote().isEmpty())
            feed.stall = 0
            // Approved, the first download fails: the subscription stays with its link and the failure alone, and the failure names it.
            val token = call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")
            assertEquals("provider_error", expectFailure { call("approveSource", obj("token" to token)) })
            val kept = remote().single(); val id = kept.getString("id")
            assertEquals(listOf("failed", "provider_error", feed.url), listOf(kept.string("status"), kept.string("refreshError"), kept.string("url")))
            assertTrue(kept.objects("nodes").isEmpty())
            assertFalse(kept.has("approvedChain")); assertFalse(kept.has("riskCodes"))
            assertEquals(id, repo.state.value.eventSource)
            assertEquals(selected, snapshot().selected)
            assertEquals(now() + 60, kept.getDouble("nextRefreshAt"), 30.0)
            // Stored: a restart reads it.
            assertEquals(feed.url, Catalog(EncryptedStore(ui.activity).load()!!.getJSONObject("committed")).source(id).string("url"))
            // Its download options save, and a failed retry stays on the same record.
            call("sourceOptions", obj("id" to id, "options" to obj("userAgent" to "Synthetic agent"), "fallbackHosts" to JSONArray()))
            assertEquals("provider_error", expectFailure { approvingAll(call("refresh", obj("id" to id))) })
            assertEquals(listOf(id), remote().map { it.string("id") })
            assertEquals("Synthetic agent", snapshot().source(id).mapObject("fetchOptions").string("userAgent"))
            // Refresh, then the same link entered again, update that one record.
            feed.status = 200; feed.body = link("Provider one", 18081)
            approvingAll(call("refresh", obj("id" to id)))
            assertEquals(listOf("Provider one"), remote().single().objects("nodes").map { it.string("name") })
            feed.body = link("Provider two", 18082)
            approvingAll(call("import", obj("text" to " ${feed.url} ")))
            assertEquals(listOf(id), remote().map { it.string("id") })
            assertEquals(listOf("Provider two"), snapshot().source(id).objects("nodes").map { it.string("name") })
            assertEquals(selected, snapshot().selected)
            // A link whose name never resolves fails before any review, and stays the same way.
            call("deleteSource", obj("id" to id))
            assertEquals("dns_failed", expectFailure { call("import", obj("text" to "https://first-download.invalid/feed")) })
            val unresolved = remote().single()
            assertEquals(listOf("failed", "dns_failed"), listOf(unresolved.string("status"), unresolved.string("refreshError")))
            assertEquals(unresolved.string("id"), repo.state.value.eventSource)
            // Text that is no subscription link adds nothing.
            val before = snapshot().sources.map { it.string("id") }
            expectFailure { call("import", obj("text" to "https:// first-download.invalid/feed")) }
            assertEquals(before, snapshot().sources.map { it.string("id") })
        }
    }
    // Enter subscription URL: a typed link comes in only as a subscription, through the import's review, refresh and selection;
    // the same link again refreshes that one; a server's link, an HTTP proxy or a routing link entered there adds nothing.
    @Test fun e_typedSubscriptionURLAddsOnlyASubscription() {
        HTTPFixture().use { feed ->
            feed.body = link("Typed provider")
            val warning = call("addSubscription", obj("url" to "  ${feed.url}\n")).getJSONObject("warning")
            assertTrue(snapshot().sources.isEmpty())
            approvingAll(call("approveSource", obj("token" to warning.getString("token"))))
            val source = snapshot().sources.single(); val id = source.getString("id")
            assertEquals(feed.url, source.string("url"))
            assertEquals("The user's typed link selects its first server (D-6)", snapshot().nodes.single().getString("id"), snapshot().selected)
            feed.body = link("Typed provider", 18081)
            approvingAll(call("addSubscription", obj("url" to feed.url)))
            assertEquals(listOf(id), snapshot().sources.map { it.string("id") })
            assertEquals(18081, endpointPort(snapshot()))
            val before = snapshot().data.toString()
            val routing = "happ://routing/add/" + base64(storedProfile("Name" to "Typed routing"))
            // An HTTP proxy at a root path, a server's link, a routing link and plain text.
            for (text in listOf("http://127.0.0.1:8080", link("Typed server"), routing, "not a link"))
                assertEquals(text.take(24), "not_subscription_url", expectFailure { call("addSubscription", obj("url" to text)) })
            assertEquals(before, snapshot().data.toString())
            assertTrue(snapshot().routes.isEmpty())
        }
    }
    @Test fun e_scheduledRefreshThatCannotApplyBacksOff() {
        HTTPFixture().use { feed ->
            feed.body = link("Provider one")
            val id = subscribe(feed)
            val due = snapshot().source(id).getDouble("nextRefreshAt")
            fun profile(name: String) = storedProfile("Name" to name)
            repeat(256) { call("saveRouting", obj("text" to profile("Local $it").toString())) }
            // The refresh itself succeeds; the provider's own routing profile fails only when the catalog is applied.
            feed.headers = mapOf("routing" to "happ://routing/add/" + Base64.encodeToString(profile("Provider routing").toString().toByteArray(), Base64.NO_WRAP))
            runBlocking { repo.maintenance(due) }
            val source = snapshot().source(id)
            assertEquals("catalog_limit", source.string("refreshError"))
            assertEquals(now() + 60, source.getDouble("nextRefreshAt"), 10.0)
            assertEquals(256, snapshot().routes.size)
        }
    }
    @Test fun e_failedRefreshSaysWhoseFaultItIs() {
        HTTPFixture().use { feed ->
            feed.body = link("Provider one")
            val id = subscribe(feed)
            for ((status, code) in listOf(404 to "subscription_unavailable", 403 to "subscription_denied", 429 to "rate_limited", 503 to "provider_error")) {
                feed.status = status
                assertEquals("HTTP $status", code, expectFailure { call("refresh", obj("id" to id)) })
                assertEquals(code, snapshot().source(id).string("refreshError"))
            }
        }
    }
    // Backups may come from another subscription; choosing a server by hand makes it the primary and keeps them.
    @Test fun e_recoveryBackupsSpanSubscriptionsAndSurviveAManualChoice() {
        call("import", obj("text" to link("Span A")))
        call("import", obj("text" to "#hide-url: yes\n" + link("%F0%9F%87%B7%F0%9F%87%BA Span B", 18081)))
        val catalog = snapshot()
        assertEquals(2, catalog.sources.size)
        val a = catalog.nodes.single { it.string("name") == "Span A" }.string("id")
        val b = catalog.nodes.single { it.string("name").endsWith("Span B") }.string("id")
        val locations = ServerLocations(ui.activity)
        assertTrue(locations.russianEntry(catalog.node(b).string("name")))
        assertFalse(locations.russianEntry(catalog.node(a).string("name")))
        call("select", obj("id" to a))
        fun recovery(russian: List<String>) = obj("configuration" to Automation.defaults().put("enabled", true).put("policy", "orderedFallback")
            .put("subscriptionID", catalog.sourceFor(a).string("id")).put("nodeIDs", JSONArray(listOf(a, b))).put("russianEntryNodeIDs", JSONArray(russian))
            .put("targets", JSONArray(listOf(obj("id" to "span", "url" to "http://127.0.0.1:9/health", "expectedStatus" to 204, "expectedBody" to "")))))
        assertEquals("invalid_automation", expectFailure { call("automation", recovery(listOf("missing"))) })
        call("automation", recovery(listOf(b)))
        call("select", obj("id" to b))
        val saved = snapshot().data.mapObject("automation")
        assertTrue(saved.optBoolean("enabled"))
        assertEquals("orderedFallback", saved.string("policy"))
        assertEquals(catalog.sourceFor(b).string("id"), saved.string("subscriptionID"))
        assertEquals(listOf(b, a), saved.strings("nodeIDs"))
        assertEquals(listOf(b), saved.strings("russianEntryNodeIDs"))
    }
    // Happ's fallback-url: a provider's backup URL serves the subscription while its main URL fails.
    @Test fun e_providerFallbackURLServesWhileTheMainURLFails() {
        HTTPFixture().use { feed -> HTTPFixture().use { backup ->
            backup.body = link("Backup")
            feed.body = link("Provider one")
            feed.headers = mapOf("fallback-url" to backup.url + "?token=b")
            val id = subscribe(feed)
            feed.status = 503
            approvingAll(call("refresh", obj("id" to id)))
            assertEquals(1, backup.requests.get())
            assertEquals(listOf("Backup"), snapshot().source(id).objects("nodes").map { it.string("name") })
        } }
    }
    // The provider's Profile-Update-Interval is each subscription's default; the user's refreshHours option wins.
    @Test fun e_refreshFollowsTheProviderIntervalUnlessTheUserSetsOne() {
        HTTPFixture().use { feed ->
            feed.body = link("Provider one")
            feed.headers = mapOf("Profile-Update-Interval" to "12")
            val id = subscribe(feed)
            fun hours(): Double {
                val catalog = snapshot(); val source = catalog.source(id)
                return ((catalog.nextRefresh(source) ?: 0.0) - source.getDouble("lastSuccessfulFetch")) / 3600
            }
            assertTrue("provider interval: ${hours()} h", hours() in 10.8..13.2)
            call("sourceOptions", obj("id" to id, "options" to obj("refreshHours" to "2"), "fallbackHosts" to JSONArray()))
            call("refresh", obj("id" to id))
            assertTrue("override: ${hours()} h", hours() in 1.8..2.2)
            for (bad in listOf("0", "169", "1.5", "soon"))
                assertEquals(bad, "invalid_settings", expectFailure { call("sourceOptions", obj("id" to id, "options" to obj("refreshHours" to bad), "fallbackHosts" to JSONArray())) })
            assertEquals("2", snapshot().source(id).mapObject("fetchOptions").string("refreshHours"))
            // Without an override or a usable provider value, the app setting applies.
            call("sourceOptions", obj("id" to id, "options" to JSONObject(), "fallbackHosts" to JSONArray()))
            feed.headers = mapOf("Profile-Update-Interval" to "soon")
            call("refresh", obj("id" to id))
            assertTrue("app setting: ${hours()} h", hours() in 3.6..4.4)
        }
    }
    @Test fun e_backupRefusesWhatRestoreRejects() {
        call("import", obj("text" to link()))
        // 600 characters are 1,200 bytes: the catalog keeps the name, a restore would not.
        call("renameNode", obj("id" to snapshot().nodes.single().getString("id"), "name" to "é".repeat(600)))
        assertEquals("backup_unsupported", expectFailure { call("backup", obj("password" to "synthetic password only")) })
    }
    @Test fun e_cancelledServerTestSaysCancelled() {
        // The server accepts and never answers, so the test runs until Cancel.
        ServerSocket(0, 4, InetAddress.getByName("127.0.0.1")).use { server ->
            val held = java.util.Collections.synchronizedList(mutableListOf<Socket>())
            Executors.newSingleThreadExecutor().submit { runCatching { while (true) held.add(server.accept()) } }
            call("import", obj("text" to "socks://127.0.0.1:${server.localPort}#Silent%20server"))
            val id = snapshot().nodes.single().getString("id")
            val test = Executors.newSingleThreadExecutor().submit<String> {
                // A numeric target needs no lookup; proxied or direct, the request reaches the silent server.
                // The core refuses a test without the response it expects, as the app's own settings give.
                try { repo.engine.probe(snapshot(), id, obj("protocol" to "proxy", "url" to "http://127.0.0.1:${server.localPort}/", "timeout" to 10, "expectedStatus" to 204, "expectedBody" to "")); "succeeded" }
                catch (error: AppFailure) { error.code }
            }
            ui.waitUntil(10_000) { held.isNotEmpty() || test.isDone }
            assertFalse("The server test ended before Cancel: ${if (test.isDone) test.get() else ""}", test.isDone)
            Native.cancelOperations()
            assertEquals("probe_cancelled", test.get(10, java.util.concurrent.TimeUnit.SECONDS))
            held.forEach { it.close() }
        }
    }
    @Test fun e_cancelDuringServerTestSetupEndsTheTest() {
        // The server accepts and never answers, so an uncancelled test runs its whole 15 s.
        ServerSocket(0, 64, InetAddress.getByName("127.0.0.1")).use { server ->
            val held = java.util.Collections.synchronizedList(mutableListOf<Socket>())
            Executors.newSingleThreadExecutor().submit { runCatching { while (true) held.add(server.accept()) } }
            // Each test copies the catalog before it starts; a large one widens the window a cancel must not miss.
            call("import", obj("text" to (0 until 1000).joinToString("\n") { "socks://127.0.0.1:${server.localPort}#Silent%20$it" }))
            val id = snapshot().nodes.first().getString("id")
            val pool = Executors.newSingleThreadExecutor()
            try {
                repeat(40) { round ->
                    val started = android.os.SystemClock.elapsedRealtime()
                    val test = pool.submit { runCatching { call("ping", obj("id" to id, "protocol" to "proxy", "url" to "http://127.0.0.1:${server.localPort}/",
                        "timeout" to 15, "expectedStatus" to 204, "expectedBody" to "")) } }
                    // Busy rises once the test holds its generation; spin, as waitUntil returns after the few-millisecond setup has passed.
                    val deadline = System.nanoTime() + 5_000_000_000L
                    while (!repo.state.value.busy) { assertTrue("Round $round: the test never started", System.nanoTime() < deadline); Thread.yield() }
                    val cancelAt = System.nanoTime() + round * 1_000_000L
                    while (System.nanoTime() < cancelAt) Thread.yield()
                    repo.cancel()
                    test.get(30, java.util.concurrent.TimeUnit.SECONDS)
                    val elapsed = android.os.SystemClock.elapsedRealtime() - started
                    assertTrue("Round $round: a test cancelled during its setup ran for $elapsed ms", elapsed < 5000)
                    ui.waitUntil(5000) { !repo.state.value.busy }
                }
            } finally { pool.shutdownNow(); held.forEach { it.close() } }
        }
    }
    @Test fun e_cancelStopsTheRemainingListDownloads() {
        HTTPFixture().use { slow -> HTTPFixture().use { other ->
            slow.body = "slow.test\n"; other.body = "other.test\n"
            val profile = storedProfile("Name" to "Cancel fixture",
                "ManagedSources" to JSONArray(listOf(obj("id" to "slow-domains", "url" to slow.url, "destination" to "block", "matchMode" to "exact"),
                    obj("id" to "other-domains", "url" to other.url, "destination" to "direct", "matchMode" to "exact"))))
            call("saveRouting", obj("text" to profile.toString()))
            val id = snapshot().routes.single().getString("id")
            approvingAll(call("refreshManaged", obj("id" to id)), "approveResource")
            slow.stall = 10_000
            val requests = slow.requests.get(); val otherRequests = other.requests.get()
            val refresh = Executors.newSingleThreadExecutor().submit<String> {
                try { call("refreshManaged", obj("id" to id)); "completed" } catch (error: AppFailure) { error.code }
            }
            ui.waitUntil(10_000) { slow.requests.get() > requests }
            // A subscription update's Cancel is not for it: a start of the connection waits for such a download too.
            repo.cancelUpdate()
            val ended = try { refresh.get(1, java.util.concurrent.TimeUnit.SECONDS) } catch (_: java.util.concurrent.TimeoutException) { "running" }
            assertEquals("After the Cancel of a subscription update", "running", ended)
            repo.cancel()
            assertEquals("fetch_cancelled", refresh.get(15, java.util.concurrent.TimeUnit.SECONDS))
            assertEquals(otherRequests, other.requests.get())
        } }
    }
    // A 3x-ui panel picks each REALITY server's sid and sni per fetch and writes the traffic left into its remark;
    // a refresh that changed both made every server new and lost what the user set on them (N10-06).
    @Test fun e_remarkChangedWithRealityValuesKeepsServers() {
        HTTPFixture().use { feed ->
            fun servers(sid: String, sni: String, left: String) = listOf("DE-1", "DE-2", "NL-1").mapIndexed { i, name ->
                "vless://00000000-0000-4000-8000-00000000001$i@127.0.0.1:${18080 + i}?encryption=none&flow=xtls-rprx-vision" +
                    "&security=reality&type=tcp&fp=chrome&pbk=FCNsCTRerqst97Y-_Pc32LnnBu0g_hw-LhJYlaeiEVs&sni=$sni&sid=$sid$i#$name%20$left"
            }.joinToString("\n")
            feed.body = servers("a1b2c3d", "www.example.com", "9.52GB")
            val id = subscribe(feed)
            val ids = snapshot().nodes.map { it.getString("id") }
            assertEquals(3, ids.size)
            call("favorite", obj("id" to ids[0], "value" to true))
            call("renameNode", obj("id" to ids[0], "name" to "My Frankfurt"))
            call("select", obj("id" to ids[2]))
            call("deleteNode", obj("id" to ids[1]))
            call("automation", obj("configuration" to Automation.defaults().put("enabled", true).put("policy", "orderedFallback")
                .put("subscriptionID", id).put("nodeIDs", JSONArray(listOf(ids[2], ids[0])))
                .put("targets", JSONArray(listOf(obj("id" to "fixture", "url" to "http://127.0.0.1:9/health", "expectedStatus" to 204, "expectedBody" to ""))))))
            for ((sid, sni, left) in listOf(Triple("e5f6a7b", "www.example.com", "9.47GB"), Triple("e5f6a7b", "cdn.example.org", "9.41GB"),
                    Triple("0c1d2e3", "www.example.net", "9.30GB"))) {
                feed.body = servers(sid, sni, left)
                call("refresh", obj("id" to id))
                val catalog = snapshot()
                assertEquals(left, listOf(ids[0], ids[2]), catalog.nodes.map { it.getString("id") })
                assertEquals(left, listOf(ids[1]), catalog.sources.single().objects("hiddenNodes").map { it.getString("id") })
                assertTrue(catalog.node(ids[0]).getBoolean("favorite"))
                assertEquals("My Frankfurt", catalog.node(ids[0]).string("name"))
                assertEquals("NL-1 $left", catalog.node(ids[2]).string("name"))
                assertEquals(ids[2], catalog.selected)
                val automation = catalog.data.mapObject("automation")
                assertTrue(automation.optBoolean("enabled"))
                assertEquals(listOf(ids[2], ids[0]), automation.strings("nodeIDs"))
            }
        }
    }
    // Providers write a message into the remark of a line no server answers (N10-07). The real importer returns a public
    // feed's message lines as notices and never servers, a host with "_" included (156.3); a feed served from this device
    // keeps all five as servers.
    @Test fun e_providerMessageLinesAreNoticesOnlyInAPublicFeed() {
        val messages = listOf("socks://127.0.0.1:1080#📊 10GB left", "socks://192.0.2.1:1#Device limit reached", "trojan://1@1.1.1.1#✖ Package Ended")
        val servers = listOf("vless://00000000-0000-4000-8000-000000000001@de.example:443?encryption=none&security=reality&type=tcp&fp=chrome" +
            "&pbk=FCNsCTRerqst97Y-_Pc32LnnBu0g_hw-LhJYlaeiEVs&sni=www.example.com&sid=0a1b#DE-1", "trojan://fixture@nl.example:443?security=tls&sni=nl.example#NL-1")
        val mixed = listOf(messages[0], servers[0], messages[1], servers[1], messages[2]).joinToString("\n")
        HTTPFixture().use { feed ->
            feed.body = mixed
            subscribe(feed)
            val catalog = snapshot()
            assertEquals(5, catalog.nodes.size)
            assertFalse(catalog.sources.single().has("notices"))
        }
    }
    @Test fun e_renamedServerKeepsItsNameAcrossRefresh() {
        HTTPFixture().use { feed ->
            fun servers(key: Int) = listOf("tcp", "ws").joinToString("\n") { "vless://00000000-0000-4000-8000-00000000000$key@127.0.0.1:18080?encryption=none&security=none&type=$it#Same%20name" }
            fun network(node: JSONObject) = node.getJSONObject("config").objects("outbounds").first().mapObject("streamSettings").string("network")
            feed.body = servers(1)
            val id = subscribe(feed)
            val ids = snapshot().nodes.map { it.getString("id") }.toSet()
            val renamed = snapshot().nodes.first().getString("id")
            call("renameNode", obj("id" to renamed, "name" to "Home"))
            val ws = snapshot().nodes.single { network(it) == "ws" }.getString("id")
            call("favorite", obj("id" to ws, "value" to true))
            // As on desktop; with rotated keys the provider's name must still match the server, and protocol, transport and security tell same-named ones apart.
            for (key in listOf(1, 2)) {
                feed.body = servers(key)
                call("refresh", obj("id" to id))
                assertEquals(ids, snapshot().nodes.map { it.getString("id") }.toSet())
                assertEquals("Home", snapshot().node(renamed).getString("name"))
                assertEquals("ws", network(snapshot().node(ws)))
                assertTrue(snapshot().node(ws).getBoolean("favorite"))
            }
        }
    }
    @Test fun e_restoreKeepsTheProviderNameOfARenamedServer() {
        call("import", obj("text" to link()))
        call("renameNode", obj("id" to snapshot().nodes.single().getString("id"), "name" to "Home"))
        val password = "synthetic password only"
        call("restore", obj("text" to call("backup", obj("password" to password)).getString("text"), "password" to password))
        // Refresh matches a renamed server on the provider's name; without it a restored rename is lost again.
        val node = snapshot().nodes.single()
        assertEquals(listOf("Home", "Synthetic Android server"), listOf(node.getString("name"), node.string("providerName")))
    }
    @Test fun e_hiddenProviderServerStaysHiddenAcrossRefreshAndRestore() {
        HTTPFixture().use { feed ->
            feed.body = listOf("First", "Second", "Third").mapIndexed { i, name -> link(name, 18081 + i) }.joinToString("\n")
            val id = subscribe(feed)
            fun named(name: String) = snapshot().nodes.single { it.string("name") == name }.getString("id")
            val second = named("Second"); val third = named("Third")
            call("renameNode", obj("id" to second, "name" to "Mine"))
            call("favorite", obj("id" to second, "value" to true))
            call("deleteNode", obj("id" to third))
            call("refresh", obj("id" to id))
            // A provider's server the user removed stays out; a refresh must not add it back.
            assertEquals(listOf("First", "Mine"), snapshot().nodes.map { it.string("name") })
            assertEquals(listOf(third to "Third"), snapshot().sources.single().objects("hiddenNodes").map { it.string("id") to it.string("name") })
            // N-7: a server the compiler refuses (two outbounds under one tag) takes no hidden server's place either. Named as the
            // hidden one, it is the feed's only server, so the refresh fails and the last published feed stays.
            val served = feed.body
            feed.body = JSONArray(listOf(obj("remarks" to "Third", "outbounds" to JSONArray(listOf(
                obj("tag" to "proxy", "protocol" to "vless", "settings" to obj("vnext" to JSONArray(listOf(obj("address" to "127.0.0.1", "port" to 18083,
                    "users" to JSONArray(listOf(obj("id" to "00000000-0000-4000-8000-000000000001", "encryption" to "none")))))))),
                obj("tag" to "proxy", "protocol" to "freedom")))))).toString()
            assertEquals("unsupported_profile", expectFailure { call("refresh", obj("id" to id)) })
            assertEquals(listOf("First", "Mine"), snapshot().nodes.map { it.string("name") })
            assertEquals(listOf(third to "Third"), snapshot().sources.single().objects("hiddenNodes").map { it.string("id") to it.string("name") })
            feed.body = served
            call("refresh", obj("id" to id))
            val password = "synthetic password only"
            call("restore", obj("text" to call("backup", obj("password" to password)).getString("text"), "password" to password))
            val restored = snapshot()
            val mine = restored.nodes.single { it.string("name") == "Mine" }
            assertEquals("Second", mine.string("providerName"))
            assertTrue(mine.getBoolean("favorite"))
            val hidden = restored.sources.single().objects("hiddenNodes").single()
            assertEquals("Third", hidden.string("name"))
            call("showNode", obj("id" to hidden.getString("id")))
            assertEquals(listOf("First", "Mine", "Third"), snapshot().nodes.map { it.string("name") })
            assertTrue(snapshot().sources.single().objects("hiddenNodes").isEmpty())
        }
        // A local group has no refresh to add a server back, so its servers are deleted, while its last server stays.
        call("import", obj("text" to "${link("Local 1", 18090)}\n${link("Local 2", 18091)}"))
        val local = snapshot().sources.single { !it.has("url") }
        val localNodes = local.objects("nodes").map { it.getString("id") }
        call("deleteNode", obj("id" to localNodes[1]))
        assertTrue(snapshot().sources.none { it.objects("hiddenNodes").isNotEmpty() })
        assertEquals("invalid_input", expectFailure { call("deleteNode", obj("id" to localNodes[0])) })
    }
    @Test fun e_serversHideTogetherAndCheckExitReadsTheTrace() {
        HTTPFixture().use { trace ->
            trace.body = "fl=29f\nip=203.0.113.7\nloc=DE\n"
            // Real SOCKS servers, so the check crosses the core's trace contract. An import keeps one server per endpoint.
            val ports = List(3) { ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort } }
            Native.call("runXrayFromJson", obj("configJSON" to obj("log" to obj("loglevel" to "none"),
                "inbounds" to JSONArray(ports.map { obj("listen" to "127.0.0.1", "port" to it, "protocol" to "socks", "settings" to obj("auth" to "noauth")) }),
                "outbounds" to JSONArray(listOf(obj("protocol" to "freedom")))).toString()))
            try {
                call("import", obj("text" to listOf("A", "B", "C").zip(ports).joinToString("\n") { (name, port) -> "socks://127.0.0.1:$port#Batch%20$name" }))
                val nodes = snapshot().nodes.map { it.getString("id") }
                call("select", obj("id" to nodes[0]))
                val result = call("ping", obj("id" to nodes[1], "protocol" to "proxy", "url" to trace.url, "method" to "GET", "timeout" to 5,
                    "expectedStatus" to 200, "expectedBody" to "", "trace" to true)).objects("results").single()
                assertEquals(result.toString(), "success", result.string("status"))
                assertEquals(listOf("203.0.113.7", "DE"), result.mapObject("exit").let { listOf(it.string("ip"), it.string("country")) })
                // An exit check is kept apart from latency results, which follow the configured test.
                assertEquals("DE", repo.state.value.exits.getValue(nodes[1]).mapObject("exit").string("country"))
                assertFalse(repo.state.value.pings.containsKey(nodes[1]))
                // The selected server stays, so a batch that includes it removes none.
                val refused = try { call("deleteNodes", obj("ids" to JSONArray(listOf(nodes[1], nodes[0])))); "completed" } catch (error: AppFailure) { error.code }
                assertEquals("invalid_input", refused)
                assertEquals(nodes, snapshot().nodes.map { it.getString("id") })
                call("deleteNodes", obj("ids" to JSONArray(listOf(nodes[1], nodes[2]))))
                assertEquals(listOf(nodes[0]), snapshot().nodes.map { it.getString("id") })
                assertFalse(repo.state.value.exits.containsKey(nodes[1]))
            } finally { Native.call("stopXray") }
        }
    }
    @Test fun e_deviceIDIsTheOneSentAndResetsOnlyItsSubscription() {
        HTTPFixture().use { feed ->
            feed.body = link()
            val first = subscribe(feed)
            val other = "${feed.url}?second"
            call("approveSource", obj("token" to call("import", obj("text" to other)).getJSONObject("warning").getString("token")))
            val second = snapshot().sources.single { it.string("url") == other }.getString("id")
            fun shown(id: String) = snapshot().deviceID(id)
            // The ID shown is the X-HWID the provider got; one origin gets one ID.
            assertEquals(feed.hwids.getValue("/feed"), shown(first))
            assertEquals(shown(first), shown(second))
            call("resetDeviceID", obj("id" to first))
            assertNotEquals(feed.hwids.getValue("/feed"), shown(first))
            assertEquals(feed.hwids.getValue("/feed?second"), shown(second))
            call("refresh", obj("id" to first))
            call("refresh", obj("id" to second))
            assertEquals(shown(first), feed.hwids.getValue("/feed"))
            assertEquals(shown(second), feed.hwids.getValue("/feed?second"))
            assertNotEquals(shown(first), shown(second))
            HTTPFixture().use { raw ->
                // In another format a refresh fetches that format's link, here on another host; the ID shown follows it.
                // D-4: a 3x-ui account page names the formats, not a body's info member; the core follows the page to the feed it
                // names, on that other host, which takes its own review.
                raw.body = link("Raw server")
                feed.body = accountPage(raw.url)
                approvingAll(call("refresh", obj("id" to second)))
                assertEquals(raw.url, snapshot().source(second).mapObject("links").string("raw"))
                approvingAll(call("refresh", obj("id" to second, "format" to "raw")))
                assertEquals("raw", snapshot().source(second).string("format"))
                assertEquals(raw.hwids.getValue("/feed"), shown(second))
            }
        }
        call("import", obj("text" to link("Local", 18090)))
        val local = snapshot().sources.single { !it.has("url") }.getString("id")
        assertEquals("invalid_input", expectFailure { snapshot().deviceID(local) })
        assertEquals("invalid_input", expectFailure { call("resetDeviceID", obj("id" to local)) })
    }
    @Test fun e_freshInstallRequiresALoginOnItsLocalListeners() {
        // Other local apps must not reach a fresh install's listeners without a login (v2rayNG #5457).
        val fresh = Catalog.empty()
        assertTrue(fresh.settings.getBoolean("inboundAuthEnabled"))
        val login = fresh.data.getJSONObject("inboundCredentials")
        assertTrue(listOf("username", "password").all { Regex("^[0-9a-f]{32}$").matches(login.getString(it)) })
        assertNotEquals(login.toString(), Catalog.empty().data.getJSONObject("inboundCredentials").toString())
        call("import", obj("text" to link()))
        val proxyMode = Catalog(snapshot().data.put("settings", fresh.settings.put("xrayTunEnabled", false)).put("inboundCredentials", login))
        val socks = proxyMode.compile(proxyMode.nodes.single().getString("id"), vpn = false).getJSONArray("inbounds").let { inbounds ->
            (0 until inbounds.length()).map(inbounds::getJSONObject).single { it.getString("protocol") == "socks" }
        }
        assertEquals("password", socks.getJSONObject("settings").getString("auth"))
    }
    @Test fun e_providerDNSThatAsksTheSystemResolverIsNoted() {
        HTTPFixture().use { feed ->
            feed.body = """[{"remarks":"DNS fixture","dns":{"servers":["localhost"]},"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}}]}]"""
            val id = subscribe(feed)
            val metadata = snapshot().sources.single { it.string("id") == id }.mapObject("metadata")
            assertTrue(metadata.string("dnsNotice").startsWith("The provider's DNS asks this device's resolver"))
        }
    }
    @Test fun e_requiringALoginWithoutASavedOneGeneratesIt() {
        // Installs from 0.3.6 and earlier may have no login saved; requiring one then generates it.
        val store = EncryptedStore(ui.activity)
        val original = store.load()!!
        val old = JSONObject(original.getJSONObject("committed").toString())
        old.remove("inboundCredentials")
        old.getJSONObject("settings").put("inboundAuthEnabled", false).put("allowLAN", false)
        store.save(obj("journalVersion" to 1, "committed" to old))
        val upgraded = Repository(ui.activity.application as ElarniApplication)
        try {
            val saved = runBlocking {
                upgraded.awaitReady()
                upgraded.execute("settings", obj("settings" to obj("inboundAuthEnabled" to true)))
                Catalog(upgraded.execute("read"))
            }
            assertTrue(saved.settings.getBoolean("inboundAuthEnabled"))
            val login = saved.data.getJSONObject("inboundCredentials")
            assertTrue(listOf("username", "password").all { Regex("^[0-9a-f]{32}$").matches(login.getString(it)) })
        } finally {
            upgraded.scope.cancel()
            store.save(original)
        }
    }
    @Test fun e_unresolvableServerIsAConnectionFailure() {
        call("import", obj("text" to "vless://00000000-0000-4000-8000-000000000001@nonexistent.invalid:443?encryption=none&security=none&type=tcp#Gone"))
        val id = snapshot().nodes.single().getString("id")
        // Resolution fails at connect; the import message sent users to re-add a link that was fine.
        assertEquals("connection_failed", expectFailure { repo.engine.prepare(snapshot(), id) })
    }
    @Test fun e_pickerActionSurvivesProcessDeath() {
        ui.activityRule.scenario.onActivity { it.interaction.fileAction = "restore"; it.interaction.camera = android.net.Uri.parse("content://com.elarni.debug.files/shared/camera-qr.jpg") }
        // A process death keeps the saved state but not the ViewModel; a picked backup then arrived as an import.
        ui.activityRule.scenario.onActivity { it.viewModelStore.clear() }
        ui.activityRule.scenario.recreate()
        ui.activityRule.scenario.onActivity {
            assertEquals("restore", it.interaction.fileAction)
            assertEquals("content://com.elarni.debug.files/shared/camera-qr.jpg", it.interaction.camera.toString())
        }
    }
    @Test fun e_shareSheetOffersOnlyServersWithLinks() {
        val key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
        call("import", obj("text" to link() + "\nwireguard://$key@127.0.0.1:51820?publickey=${key.replace("=", "%3D")}&address=10.0.0.2%2F32#WG"))
        val catalog = snapshot()
        assertEquals(2, catalog.nodes.size)
        // The share code writes no WireGuard links; offering one failed the whole batch.
        val offered = catalog.nodes.filter(catalog::linkable)
        assertEquals(listOf("Synthetic Android server"), offered.map { it.getString("name") })
        assertTrue(call("shareLinks", obj("ids" to JSONArray(offered.map { it.getString("id") }))).getString("text").startsWith("vless://"))
    }
    @Test fun e_uninstalledAppInPerAppListStillCompiles() {
        call("import", obj("text" to link()))
        val id = snapshot().nodes.single().getString("id")
        call("select", obj("id" to id))
        val installed = call("apps").objects("apps").first()
        call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(installed.getString("package"), "com.elarni.uninstalled.fixture")))))
        // While connected every change compiles this, so an uninstalled app must not fail it.
        val rules = snapshot().compile(id, ui.activity).getJSONObject("routing").getJSONArray("rules").toString()
        assertTrue(rules.contains("\"${installed.getInt("uid")}\""))
    }
    @Test fun e_perAppTargetsCompileExportAndFollowTheirServerThroughARestore() {
        call("import", obj("text" to link()))
        call("import", obj("text" to link("Second Android server", 18081)))
        val (first, second) = snapshot().nodes.map { it.getString("id") }
        call("select", obj("id" to first))
        val apps = call("apps").objects("apps").distinctBy { it.getInt("uid") }.take(3)
        val (blocked, served, proxied) = apps.map { it.getString("package") }
        fun save(targets: JSONObject) = call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(blocked, served, proxied)), "perAppTargets" to targets)))
        // A state the user reaches says what it is.
        val socks = snapshot().settings.getInt("socksPort")
        assertEquals("per_app_proxy_own_port", expectFailure { save(obj(blocked to "proxy:socks5://127.0.0.1:$socks")) })
        save(obj(blocked to "block", served to "node:$second", proxied to "proxy:socks5://127.0.0.1:1080"))
        assertEquals("Elarni's SOCKS port onto the app's proxy", "per_app_proxy_own_port", expectFailure { call("settings", obj("settings" to obj("socksPort" to 1080))) })
        assertEquals("per_app_proxy_own_port", expectFailure { call("settings", obj("settings" to obj("httpInboundEnabled" to true, "httpPort" to 1080))) })
        assertEquals("per_app_needs_vpn", expectFailure { call("settings", obj("settings" to obj("xrayTunEnabled" to false))) })
        assertEquals("per_app_needs_app", expectFailure { call("settings", obj("settings" to obj("perAppProcesses" to JSONArray(), "perAppTargets" to JSONObject()))) })
        assertEquals(socks, snapshot().settings.getInt("socksPort"))
        assertTrue(snapshot().settings.getBoolean("xrayTunEnabled"))
        // A profile is loaded into these settings, with their ports: with SOCKS moved, its old port is free and the new one is Elarni's.
        call("settings", obj("settings" to obj("socksPort" to socks + 60)))
        fun profile(port: Int) = obj("format" to "elarni-per-app", "version" to 2, "platform" to "android", "mode" to "bypass",
            "processes" to JSONArray(listOf(blocked, served, proxied)), "targets" to obj(proxied to "proxy:socks5://127.0.0.1:$port")).toString()
        assertEquals("per_app_proxy_own_port", expectFailure { importPerApp(profile(socks + 60)) })
        importPerApp(profile(socks))
        assertEquals(obj(proxied to "proxy:socks5://127.0.0.1:$socks").toString(), snapshot().settings.getJSONObject("perAppTargets").toString())
        save(obj(blocked to "block", served to "node:$second", proxied to "proxy:socks5://127.0.0.1:1080"))
        call("settings", obj("settings" to obj("socksPort" to socks)))
        fun outbound(catalog: Catalog, app: JSONObject): JSONObject {
            val config = catalog.compile(catalog.selected, ui.activity)
            val uid = app.getInt("uid").toString()
            val tag = config.getJSONObject("routing").objects("rules").first { uid in (it.optJSONArray("process")?.strings() ?: emptyList()) }.getString("outboundTag")
            return config.objects("outbounds").first { it.string("tag") == tag }
        }
        assertEquals("blackhole", outbound(snapshot(), apps[0]).getString("protocol"))
        assertTrue(outbound(snapshot(), apps[1]).let { it.getString("protocol") == "vless" && it.toString().contains("18081") })
        assertEquals(obj("address" to "127.0.0.1", "port" to 1080).toString(), outbound(snapshot(), apps[2]).getJSONObject("settings").getJSONArray("servers").getJSONObject(0).toString())
        // Server IDs belong to this device, so a profile carries every other target.
        val export = JSONObject(exportPerApp())
        assertEquals(2, export.getInt("version"))
        assertEquals(
            mapOf(blocked to "block", proxied to "proxy:socks5://127.0.0.1:1080"),
            export.getJSONObject("targets").let { targets -> targets.keys().asSequence().associateWith { targets.getString(it) } },
        )
        save(JSONObject())
        importPerApp(export.toString())
        assertEquals(setOf(blocked, proxied), snapshot().settings.getJSONObject("perAppTargets").keys().asSequence().toSet())
        assertEquals("invalid_per_app", expectFailure { importPerApp(export.copy().apply { getJSONObject("targets").put(served, "node:$second") }.toString()) })
        // A restore gives every server a new ID; the app's target follows its server.
        save(obj(served to "node:$second"))
        val backup = call("backup", obj("password" to "synthetic password only")).getString("text")
        call("restore", obj("text" to backup, "password" to "synthetic password only"))
        val restored = snapshot().settings.getJSONObject("perAppTargets").getString(served).removePrefix("node:")
        assertNotEquals(second, restored)
        assertEquals("Second Android server", snapshot().node(restored).getString("name"))
        assertTrue(outbound(snapshot(), apps[1]).toString().contains("18081"))
        // A backup made on another device names its servers by IDs that this device's targets do not use: restored again,
        // this backup is one. A target finds the restored server with its server's configuration; one whose server the
        // backup lacks follows the routing rules, and the message after the restore names its app.
        call("import", obj("text" to link("Third Android server", 18082)))
        val third = snapshot().nodes.single { it.getString("name") == "Third Android server" }.getString("id")
        save(obj(served to "node:$restored", proxied to "node:$third"))
        val done = java.util.concurrent.CompletableFuture<JSONObject>()
        ui.runOnUiThread { ui.activity.run("restore", obj("text" to backup, "password" to "synthetic password only"), { done.completeExceptionally(AssertionError("The restore failed: ${repo.state.value.error}")) }) { done.complete(it) } }
        val result = done.get(30, java.util.concurrent.TimeUnit.SECONDS)
        assertEquals("The restore names the app it gave the routing rules", listOf(proxied), result.strings("perAppTargetsRouted"))
        val targets = snapshot().settings.getJSONObject("perAppTargets")
        val found = targets.getString(served).removePrefix("node:")
        assertNotEquals("A server of the restored catalog", restored, found)
        assertEquals("Second Android server", snapshot().node(found).getString("name"))
        assertTrue(outbound(snapshot(), apps[1]).toString().contains("18081"))
        assertEquals("routing", targets.getString(proxied))
        val message = "1 app (${apps[2].getString("name")}) was routed through a server that is missing or hidden in the backup. It follows the routing rules now."
        runCatching { ui.waitUntil(10_000) { ui.onAllNodesWithText(message).fetchSemanticsNodes().isNotEmpty() } }
        assertTrue("The message after the restore names the app", ui.onAllNodesWithText(message).fetchSemanticsNodes().isNotEmpty())
        // Without its server the app follows the routing rules from the same change on, so Connect still works; the entry
        // stays, or Bypass would send the app around the VPN.
        call("deleteNode", obj("id" to found))
        assertEquals("routing", snapshot().settings.getJSONObject("perAppTargets").getString(served))
        snapshot().let { it.compile(it.selected, ui.activity) }
    }
    // Deleting several servers or a subscription, or hiding a server, left an app routed through one of them naming nothing,
    // and every Connect failed. A save takes only a server that is shown; one a refresh took meanwhile blocks nothing else.
    @Test fun e_perAppTargetWhoseServerGoesFollowsTheRoutingRules() {
        HTTPFixture().use { feed ->
            call("import", obj("text" to link()))
            call("import", obj("text" to link("Bulk target", 18081)))
            val local = snapshot().nodes.associate { it.getString("name") to it.getString("id") }
            call("select", obj("id" to local.getValue("Synthetic Android server")))
            feed.body = listOf(link("Feed target", 18082), link("Feed hidden", 18083), link("Feed kept", 18084)).joinToString("\n")
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            val subscription = snapshot().sources.single { it.string("url") == feed.url }.getString("id")
            fun fed(name: String) = snapshot().source(subscription).objects("nodes").single { it.getString("name") == name }.getString("id")
            val app = call("apps").objects("apps").first().getString("package")
            fun target(value: String) = call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf(app)), "perAppTargets" to obj(app to value))))
            fun saved() = snapshot().settings.getJSONObject("perAppTargets").getString(app)
            fun compiles() = snapshot().let { it.compile(it.selected, ui.activity) }
            assertEquals("A server that does not exist", "per_app_target_missing", expectFailure { target("node:not-a-server") })
            assertFalse(snapshot().settings.getJSONObject("perAppTargets").has(app))
            target("node:${local.getValue("Bulk target")}")
            call("deleteNodes", obj("ids" to JSONArray(listOf(local.getValue("Bulk target")))))
            assertEquals("routing", saved())
            compiles()
            val hidden = fed("Feed hidden")
            target("node:$hidden")
            call("deleteNode", obj("id" to hidden))
            assertEquals("A hidden server carries no app", "routing", saved())
            compiles()
            assertEquals("A hidden server cannot be chosen", "per_app_target_missing", expectFailure { target("node:$hidden") })
            call("showNode", obj("id" to hidden))
            assertEquals("Showing the server again gives it no app back", "routing", saved())
            // A refresh that takes the server keeps the target, as it keeps a running tunnel, and names the app.
            target("node:${fed("Feed target")}")
            val gone = saved()
            feed.body = listOf(link("Feed hidden", 18083), link("Feed kept", 18084)).joinToString("\n")
            val refreshed = call("refresh", obj("id" to subscription))
            assertEquals("The refresh names the app it left without its server", listOf(app), refreshed.strings("perAppTargetsLeft"))
            assertFalse(refreshed.optBoolean("selectedServerReplaced"))
            assertEquals(gone, saved())
            assertEquals("per_app_target_missing", expectFailure { compiles() })
            assertFalse("A target that already had no server is not named again", call("refresh", obj("id" to subscription)).has("perAppTargetsLeft"))
            // The target whose server left blocks no other save while disconnected, nor the editor's save of the same list.
            call("settings", obj("settings" to obj("sniffingEnabled" to false)))
            assertFalse(snapshot().settings.getBoolean("sniffingEnabled"))
            call("settings", obj("settings" to obj("perAppMode" to "proxyOnly", "perAppProcesses" to JSONArray(listOf(app)), "perAppTargets" to obj(app to gone))))
            assertEquals("proxyOnly", snapshot().settings.getString("perAppMode"))
            assertEquals(gone, saved())
            assertEquals("Another server that is gone", "per_app_target_missing", expectFailure { target("node:not-a-server") })
            assertEquals(gone, saved())
            target("node:${fed("Feed kept")}")
            compiles()
            call("deleteSource", obj("id" to subscription))
            assertEquals("routing", saved())
            compiles()
        }
    }
    @Test fun e_routingEditKeepsDownloadedGeofiles() {
        HTTPFixture().use { feed ->
            feed.binary = site("TEST", "example.test") + site("OTHER", "unused.test")
            call("import", obj("text" to link()))
            call("select", obj("id" to snapshot().nodes.single().getString("id")))
            call("settings", obj("settings" to obj("xrayTunEnabled" to false)))
            val profile = storedProfile("Name" to "Geodata fixture", "Geositeurl" to feed.url, "UseChunkFiles" to "true", "BlockSites" to JSONArray(listOf("geosite:test")))
            call("saveRouting", obj("text" to profile.toString()))
            val id = snapshot().routes.single().getString("id")
            call("assignRouting", obj("id" to snapshot().sources.single().getString("id"), "routeId" to id))
            call("approveResource", obj("token" to call("refreshGeofiles", obj("id" to id)).getJSONObject("warning").getString("token")))
            val requests = feed.requests.get()
            // The edit names a code the reduced file lacks; Connect reduces the earlier download again.
            call("saveRouting", obj("id" to id, "text" to profile.put("BlockSites", JSONArray(listOf("geosite:test", "geosite:other"))).toString()))
            runBlocking { repo.requestConnect() }
            ui.waitUntil(15_000) { repo.state.value.connection in listOf("connected", "failed") }
            assertEquals("Connection error: ${repo.state.value.error}", "connected", repo.state.value.connection)
            assertEquals(requests, feed.requests.get())
            val counts = JSONObject(File(RoutingAssets(ui.activity).directory(snapshot().route(id).getString("assetRevision"))).resolve("geosite.json").readText())
            assertEquals(2, counts.getInt("ruleCount"))
        }
    }
    @Test fun e_dismissedExpiryReminderStaysDismissed() {
        val manager = allowNotifications()
        call("settings", obj("settings" to obj("expiryReminders" to true)))
        HTTPFixture().use { feed ->
            feed.body = link("Provider one"); feed.headers = mapOf("subscription-userinfo" to "expire=${(now() + 86400).toLong()}")
            subscribe(feed)
            runBlocking { repo.maintenance() }
            ui.waitUntil(5000) { manager.activeNotifications.any { it.id == 4 } }
            manager.cancel(4)
            // Maintenance runs every 30 s; the same expiring set reminds once a day.
            runBlocking { repo.maintenance() }
            Thread.sleep(1000)
            assertTrue(manager.activeNotifications.none { it.id == 4 })
        }
    }
    @Test fun e_refreshJobWaitsForTheCatalog() {
        val manager = allowNotifications()
        call("settings", obj("settings" to obj("expiryReminders" to true)))
        val job = "${ui.activity.packageName} ${ElarniApplication.REFRESH_JOB}"
        ServerSocket(0, 4, InetAddress.getByName("127.0.0.1")).use { silent ->
            val held = java.util.Collections.synchronizedList(mutableListOf<Socket>())
            Executors.newSingleThreadExecutor().submit { runCatching { while (true) held.add(silent.accept()) } }
            HTTPFixture().use { feed ->
                feed.body = "socks://127.0.0.1:${silent.localPort}#Silent%20server"
                feed.headers = mapOf("subscription-userinfo" to "expire=${(now() + 86400).toLong()}")
                subscribe(feed)
                // A run the change started must end first; only the forced run below may remind.
                ui.waitUntil(10_000) { !shell("cmd jobscheduler get-job-state $job").contains("active") }
                // The first subscription schedules the job, which then runs at once; its reminder would hold the
                // forced run's back for the day.
                manager.cancel(4)
                ui.activity.getSharedPreferences("reminders", android.content.Context.MODE_PRIVATE).edit().remove("expiry").commit()
                // Testing a server that never answers holds the catalog, as start-up does when the job starts the app.
                // Unlike a change, a test schedules nothing that could run the job again afterwards.
                val id = snapshot().nodes.single().getString("id")
                val test = Executors.newSingleThreadExecutor().submit<JSONObject> {
                    call("ping", obj("id" to id, "protocol" to "proxy", "url" to "http://127.0.0.1:${silent.localPort}/", "timeout" to 3, "expectedStatus" to 204, "expectedBody" to ""))
                }
                ui.waitUntil(10_000) { held.isNotEmpty() }
                shell("cmd jobscheduler run -f $job")
                test.get(15, java.util.concurrent.TimeUnit.SECONDS)
                // The job's pass waits for the test, then reminds of the expiring subscription.
                ui.waitUntil(10_000) { manager.activeNotifications.any { it.id == 4 } }
                // A subscription to refresh keeps an hourly job across reboots; with nothing left to refresh there is none.
                val scheduler = ui.activity.getSystemService(android.app.job.JobScheduler::class.java)
                val pending = scheduler.getPendingJob(ElarniApplication.REFRESH_JOB)!!
                assertTrue(pending.isPersisted && pending.isPeriodic)
                assertEquals(60 * 60 * 1000L, pending.intervalMillis)
                call("deleteSource", obj("id" to snapshot().sources.single().getString("id")))
                assertNull(scheduler.getPendingJob(ElarniApplication.REFRESH_JOB))
            }
            held.forEach { it.close() }
        }
    }
    @Test fun e_errorOutsideAnActionIsReportedNotFatal() {
        // An error that escapes background work must not end the process, and with it the VPN.
        repo.scope.launch { throw AppFailure("synthetic_failure") }
        ui.waitUntil(5000) { repo.state.value.error == "synthetic_failure" }
        assertEquals("synthetic_failure", repo.state.value.issues.first().string("code"))
    }
    @Test fun e_largeRoutingListSavesWithManyJsonServers() {
        val sites = (0 until 15000).map { "full:${"x".repeat(48)}-$it.example" }
        fun route(direct: List<String>) = storedProfile("Name" to "Large route", "DirectSites" to JSONArray(direct))
        call("import", obj("text" to JSONArray((0 until 40).map {
            obj("remarks" to "JSON $it", "outbounds" to JSONArray(listOf(obj("protocol" to "vless", "settings" to obj("address" to "127.0.0.1", "port" to 1000 + it, "id" to "00000000-0000-4000-8000-000000000001", "encryption" to "none")))))
        }).toString()))
        call("saveRouting", obj("text" to route(sites).toString()))
        val id = snapshot().routes.single().getString("id")
        call("assignRouting", obj("id" to snapshot().sources.single().getString("id"), "routeId" to id))
        // Every JSON server compiles the 15,000-domain list when the edit is validated.
        call("saveRouting", obj("id" to id, "text" to route(sites.drop(1) + "full:added.example").toString()))
        assertTrue("full:added.example" in snapshot().route(id).getJSONObject("profile").strings("DirectSites"))
    }
    @Test fun e_catalogOverItsLimitsSaysSo() {
        for ((key, count) in listOf("subscriptions" to 1025, "profiles" to 257)) {
            val catalog = Catalog.empty().apply { data.put(key, JSONArray((0 until count).map { obj("id" to "$it") })) }
            assertEquals(key, "catalog_limit", expectFailure { catalog.validate() })
        }
    }
    @Test fun e_changesAtTheServerLimit() {
        // A feed holds at most 1,024 profiles; four reach the catalog's 4,096-server limit.
        fun servers(feed: Int, skip: Int = -1, moved: Int = -1) = (0 until 1024).filter { it != skip }
            .joinToString("\n") { link("Server $feed-$it", if (it == moved) 9000 else 10000 + feed * 1024 + it) }
        val feeds = List(4) { HTTPFixture() }
        try {
            val ids = feeds.mapIndexed { index, feed -> feed.body = servers(index); subscribe(feed) }
            assertEquals(4096, snapshot().nodes.size)
            call("select", obj("id" to snapshot().source(ids[0]).objects("nodes").first().getString("id")))
            // Applying a change compiles every server to validate it; all of them at once ran out of memory on API 30.
            feeds[3].body = servers(3, skip = 0, moved = 1) + "\n" + link("Server 3-new", 9001)
            call("refresh", obj("id" to ids[3]))
            assertEquals(4096, snapshot().nodes.size)
            assertTrue(snapshot().nodes.any { it.string("name") == "Server 3-new" })
            // Editing a routing profile that every feed uses changes every server's compiled routing.
            val profile = storedProfile("Name" to "Limit routing", "DirectSites" to JSONArray(listOf("domain:one.test")))
            call("saveRouting", obj("text" to profile.toString()))
            val route = snapshot().routes.single().getString("id")
            ids.forEach { call("assignRouting", obj("id" to it, "routeId" to route)) }
            call("saveRouting", obj("id" to route, "text" to profile.put("DirectSites", JSONArray(listOf("domain:one.test", "domain:two.test"))).toString()))
            assertEquals(listOf("domain:one.test", "domain:two.test"), snapshot().route(route).getJSONObject("profile").strings("DirectSites"))
        } finally { feeds.forEach { it.close() } }
    }
    @Test fun e_extSiteRuleKeepsTheWholeGeofile() {
        HTTPFixture().use { feed ->
            feed.binary = site("TEST", "example.test") + site("OTHER", "other.test")
            // Xray reads ext-site: from the named file as it does ext:, so reduction must keep the file whole.
            val profile = storedProfile("Name" to "External fixture",
                "Geositeurl" to feed.url, "UseChunkFiles" to "true", "ProxySites" to JSONArray(listOf("geosite:test", "ext-site:geosite.dat:other")))
            call("saveRouting", obj("text" to profile.toString()))
            val id = snapshot().routes.single().getString("id")
            refreshGeofiles(id)
            assertEquals("fullFileFallback", snapshot().route(id).string("reductionStatus"))
            assertArrayEquals(feed.binary, File(RoutingAssets(ui.activity).directory(snapshot().route(id).getString("assetRevision"))).resolve("geosite.dat").readBytes())
        }
    }
    @Test fun e_shortBackupPasswordSaysSo() {
        call("import", obj("text" to link()))
        assertEquals("invalid_backup_password", expectFailure { call("backup", obj("password" to "too short")) })
    }
    // TSPU freezes an SNI after more than 3 handshakes under ~50 ms apart.
    @Test fun e_bulkTestsRunTwoProbesPerSNIAtOnce() {
        ServerSocket(0, 50, InetAddress.getByName("127.0.0.1")).use { server ->
            val arrivals = java.util.Collections.synchronizedList(mutableListOf<Long>())
            val pool = Executors.newCachedThreadPool()
            // The server never answers the ClientHello, so each probe dials once and waits out its timeout.
            pool.submit { while (!server.isClosed) { val socket = runCatching { server.accept() }.getOrNull() ?: break
                arrivals.add(System.nanoTime() / 1_000_000)
                pool.submit { socket.use { it.soTimeout = 10_000; runCatching { while (it.getInputStream().read(ByteArray(4096)) >= 0) { } } } } } }
            try {
                HTTPFixture().use { feed ->
                    feed.body = (1..6).joinToString("\n") { "vless://00000000-0000-4000-8000-00000000000$it@127.0.0.1:${server.localPort}?encryption=none&security=tls&sni=shared.example&type=tcp#Shared%20$it" }
                    val id = subscribe(feed)
                    call("ping", obj("sourceId" to id, "protocol" to "proxy", "url" to "http://127.0.0.1:9/", "timeout" to 3, "expectedStatus" to 204, "expectedBody" to ""))
                }
            } finally { pool.shutdownNow() }
            val times = synchronized(arrivals) { arrivals.sorted() }
            assertTrue("arrivals $times", times.size >= 6 && times.indices.drop(2).all { times[it] - times[it - 2] >= 50 })
        }
    }
    /** Connected without a tunnel, with a subscription of [count] servers that never answer, the last [shared] of which move to
     *  one address when [move] refreshes it; each test of them takes a second. */
    private fun whileConnected(count: Int, shared: Int, test: (feed: HTTPFixture, source: String, move: () -> Unit) -> Unit) {
        HTTPFixture().use { feed -> ServerSocket(0, 128, InetAddress.getByName("0.0.0.0")).use { silent ->
            fun servers(moved: Boolean) = (1..count).joinToString("\n") { link("Silent $it", silent.localPort).replace("@127.0.0.1:", if (moved && it > count - shared) "@127.2.0.1:" else "@127.1.0.$it:") }
            feed.body = servers(moved = false)
            val source = subscribe(feed)
            call("settings", obj("settings" to obj("xrayTunEnabled" to false)))
            call("select", obj("id" to snapshot().nodes.first().getString("id")))
            runBlocking { repo.requestConnect() }
            ui.waitUntil(15_000) { repo.state.value.connection in listOf("connected", "failed") }
            assertEquals("Connection error: ${repo.state.value.error}", "connected", repo.state.value.connection)
            test(feed, source) { feed.body = servers(moved = true); call("refresh", obj("id" to source)) }
        } }
    }
    private fun testing(pool: java.util.concurrent.ExecutorService, source: String, ids: List<String>?) = pool.submit<JSONObject> {
        runBlocking { repo.ping(obj("sourceId" to source, "protocol" to "proxy", "url" to "http://127.0.0.1:9/", "timeout" to 1, "expectedStatus" to 204, "expectedBody" to "").apply { ids?.let { put("ids", JSONArray(it)) } }) }
    }
    // A test holds the lock that failover needs, so while connected it lets go of it after each part.
    @Test fun e_aTestWhileConnectedGoesInPartsOfTheServersAsTheyAreThen() {
        val pool = Executors.newSingleThreadExecutor()
        try { whileConnected(count = 80, shared = 16) { _, source, move ->
            /** How many servers had their result each time another command got its turn. The first one moves the last 16. */
            fun turns(ids: List<String>?): List<Int> {
                val before = repo.state.value.pings
                fun done() = repo.state.value.pings.count { (id, result) -> before[id] !== result }
                val test = testing(pool, source, ids)
                ui.waitUntil(10_000) { repo.state.value.busy }
                move()
                val turns = mutableListOf(done())
                while (!test.isDone) { call("read"); turns += done() }
                assertEquals(80, test.get().getJSONArray("results").length())
                return turns.distinct()
            }
            val named = turns(snapshot().nodes.map { it.getString("id") })
            val whole = turns(null)
            // 64 with an address each, then no more than eight that share one: two of those run at a time.
            assertEquals(mapOf("named" to listOf(64, 72, 80), "whole" to listOf(64, 72, 80)), mapOf("named" to named, "whole" to whole))
        } } finally { pool.shutdownNow() }
    }
    @Test fun e_aCancelBetweenTwoPartsOfATestEndsIt() {
        val pool = Executors.newFixedThreadPool(2)
        try { whileConnected(count = 80, shared = 0) { feed, source, move ->
            val test = testing(pool, source, snapshot().nodes.map { it.getString("id") })
            ui.waitUntil(10_000) { repo.state.value.busy }
            // The refresh waits for the first part, and its slow download keeps the second waiting while Cancel comes.
            feed.stall = 1500; val requests = feed.requests.get()
            val refresh = pool.submit { runCatching(move) }
            ui.waitUntil(10_000) { feed.requests.get() > requests }
            assertEquals(64, repo.state.value.pings.size)
            repo.cancel()
            refresh.get(15, java.util.concurrent.TimeUnit.SECONDS)
            assertEquals("cancelled", expectFailure { try { test.get(30, java.util.concurrent.TimeUnit.SECONDS) } catch (error: java.util.concurrent.ExecutionException) { throw error.cause!! } })
            assertEquals("No server of the next part starts", 64, repo.state.value.pings.size)
        } } finally { pool.shutdownNow() }
    }
    @Test fun e_testingEveryServerOfAFullCatalog() {
        // Four feeds of 1,024 servers reach the 4,096-server limit; every test worker copied all of them.
        // Each server has its own loopback address: servers that share one start 500 ms apart, two at a time, so the
        // workers never ran together and the test took nine minutes.
        val feeds = List(4) { HTTPFixture() }
        try {
            val ids = feeds.mapIndexed { index, feed ->
                feed.body = (0 until 1024).joinToString("\n") { link("Server $index-$it", 10000 + index * 1024 + it).replace("@127.0.0.1:", "@127.${index + 1}.${it / 256}.${it % 256}:") }
                subscribe(feed)
            }
            val results = call("ping", obj("sourceId" to ids[0], "protocol" to "proxy", "url" to "http://127.0.0.1:9/", "timeout" to 1, "expectedStatus" to 204, "expectedBody" to ""))
            assertEquals(1024, results.getJSONArray("results").length())
        } finally { feeds.forEach { it.close() } }
    }
    @Test fun e_geofileRefreshDownloadsOnlyAChangedFile() {
        HTTPFixture().use { feed ->
            feed.binary = site("TEST", "example.test"); feed.etag = "\"v1\""
            val id = geodataRoute("Conditional geofile", feed).also(::refreshGeofiles)
            val revision = snapshot().route(id).getString("assetRevision")
            refreshGeofiles(id)
            assertEquals("the stored ETag was not sent", 1, feed.notModified.get())
            assertEquals(revision, snapshot().route(id).getString("assetRevision"))
            feed.binary = site("TEST", "changed.test"); feed.etag = "\"v2\""
            refreshGeofiles(id)
            assertNotEquals(revision, snapshot().route(id).getString("assetRevision"))
            refreshGeofiles(id)
            assertEquals("the new ETag was not stored", 2, feed.notModified.get())
        }
    }
    @Test fun e_legacyAssetRevisionIsReusedWithoutDownload() {
        HTTPFixture().use { feed ->
            val full = site("TEST", "example.test") + site("OTHER", "unused.test")
            val reduced = site("TEST", "example.test")
            feed.binary = full; feed.etag = "\"legacy-v1\""
            val profile = storedProfile("Name" to "Legacy upgrade fixture", "Geositeurl" to feed.url, "UseChunkFiles" to "true", "BlockSites" to JSONArray(listOf("geosite:test")))
            call("saveRouting", obj("text" to profile.toString()))
            val catalog = snapshot()
            val id = catalog.routes.single().getString("id")
            val route = catalog.route(id)
            // Seed a revision directory in the exact pre-core Android layout: <hex>/{name.dat, name.original.dat, name.source.json, name.json}.
            val legacy = "1".repeat(64)
            val assets = RoutingAssets(ui.activity)
            val legacyDir = File(File(ui.activity.noBackupFilesDir, "routing-assets").apply { mkdirs() }, legacy).apply { mkdirs() }
            try {
                legacyDir.resolve("geosite.dat").writeBytes(reduced)
                legacyDir.resolve("geosite.original.dat").writeBytes(full)
                legacyDir.resolve("geosite.source.json").writeText(obj("url" to feed.url, "etag" to "\"legacy-v1\"", "lastModified" to "").toString())
                Native.call("countGeoData", obj("name" to "geosite", "geoType" to "domain", "datDir" to legacyDir.absolutePath))
                route.put("assetRevision", legacy)
                // Re-preparing without refresh reuses <legacy> in place with no download and keeps assetRevision == legacy.
                assets.prepare(catalog, id, refresh = false)
                assertEquals("legacy revision should be reused without downloading", 0, feed.requests.get())
                assertEquals("ready", route.getString("geofileStatus"))
                assertEquals("ready", route.getString("reductionStatus"))
                assertEquals("intact legacy revision should be kept in place", legacy, route.getString("assetRevision"))
                assertArrayEquals(reduced, legacyDir.resolve("geosite.dat").readBytes())
                assertArrayEquals(full, legacyDir.resolve("geosite.original.dat").readBytes())
                assertEquals(1, JSONObject(legacyDir.resolve("geosite.json").readText()).getInt("ruleCount"))
                // Refreshing conditionally sends the ETag read from the legacy .source.json and gets 304 Not Modified.
                val review = try { assets.prepare(catalog, id, refresh = true); fail("Expected review"); null } catch (r: ResourceReview) { r }!!
                assertEquals(feed.url, review.url)
                route.put("approvedResources", route.mapObject("approvedResources").put(review.url, review.warning.getJSONArray("chain")))
                assets.prepare(catalog, id, refresh = true)
                assertEquals("legacy ETag was not sent", 1, feed.notModified.get())
                assertEquals(legacy, route.getString("assetRevision"))
            } finally {
                assets.retire(emptySet())
            }
        }
    }
    @Test fun e_undeletableObsoleteAssetDoesNotBlockSaveOrReopen() {
        val root = File(ui.activity.noBackupFilesDir, "routing-assets").apply { mkdirs() }
        val obsolete = File(root, "2".repeat(64)).apply { mkdirs() }
        val child = obsolete.resolve("stuck.dat").apply { writeText("locked") }
        assertTrue(obsolete.setWritable(false, false))
        val assets = RoutingAssets(ui.activity)
        try {
            // Confirm our fixture genuinely causes retireRoutingAssets to fail with assets_unavailable.
            assertEquals("assets_unavailable", expectFailure { assets.retire(emptySet()) })
            val profile = storedProfile("Name" to "Survives stuck cleanup")
            assertTrue(call("saveRouting", obj("text" to profile.toString())).optBoolean("saved"))
            assertEquals("Survives stuck cleanup", snapshot().routes.single().string("name"))
            assertNull(repo.catalogError)
            // Reopening the saved catalog with the undeletable obsolete directory still present succeeds.
            val reopened = Repository(ui.activity.application as ElarniApplication)
            try {
                val loaded = runBlocking { reopened.awaitReady(); Catalog(reopened.execute("read")) }
                assertNull(reopened.catalogError)
                assertEquals("Survives stuck cleanup", loaded.routes.single().string("name"))
            } finally {
                reopened.scope.cancel()
            }
        } finally {
            obsolete.setWritable(true, false)
            child.delete()
            obsolete.deleteRecursively()
        }
    }
    @Test fun e_geofileOverTheCoreLimitIsReducedOrRefused() {
        HTTPFixture().use { feed ->
            // A runetfreedom geosite.dat is 85 MB, most of it categories few profiles name; the app streams it to disk.
            feed.binary = largeSite("TEST", "example.test", 70 * 1024 * 1024)
            val reduced = geodataRoute("Reduced large geofile", feed, chunked = true).also(::refreshGeofiles)
            val route = snapshot().route(reduced)
            val file = route.getJSONArray("geofiles").getJSONObject(0)
            assertEquals("ready", route.getString("geofileStatus"))
            assertTrue(file.toString(), file.getLong("originalBytes") > 70L * 1024 * 1024 && file.getLong("bytes") < 1024)
            // The core would load a complete file whole.
            val complete = geodataRoute("Complete large geofile", feed)
            val code = try { refreshGeofiles(complete); "ready" } catch (error: AppFailure) { error.code }
            assertEquals("input_too_large", code)
        }
    }
    @Test fun e_routeFailureAfterAnotherRouteAppliesIsRecorded() {
        HTTPFixture().use { one -> HTTPFixture().use { two ->
            one.binary = site("TEST", "one.test"); two.binary = site("TEST", "two.test")
            geodataRoute("Route one", one).let(::refreshGeofiles)
            val failing = geodataRoute("Route two", two).also(::refreshGeofiles)
            two.binary = "broken geodata".toByteArray()
            // The first route's refresh applies and replaces the catalog; the second one's failure must still count.
            runBlocking { repo.maintenance(snapshot().routes.maxOf { it.getDouble("nextGeoRefreshAt") } + 1) }
            assertEquals("invalid_geodata", snapshot().route(failing).string("geofileError"))
            assertEquals(now() + 60, snapshot().route(failing).getDouble("nextGeoRefreshAt"), 10.0)
        } }
    }
    @Test fun e_routeReviewIsNotDroppedByALaterRoute() {
        HTTPFixture().use { managed -> HTTPFixture().use { two ->
            managed.body = "example.test\n"; two.binary = site("TEST", "two.test")
            // A managed list is due at once and its first download needs approval; this route is refreshed first.
            call("saveRouting", obj("text" to storedProfile("Name" to "Managed first",
                "ManagedSources" to JSONArray(listOf(obj("id" to "fixture-domains", "url" to managed.url, "destination" to "block", "matchMode" to "subdomains")))).toString()))
            val second = geodataRoute("Route two", two).also(::refreshGeofiles)
            two.binary = site("TEST", "changed.test")
            val requests = two.requests.get()
            runBlocking { repo.maintenance(snapshot().route(second).getDouble("nextGeoRefreshAt") + 1) }
            // Refreshing on would stack a second review or apply a change, and applying either clears this one unseen.
            assertNotNull("the managed list review was dropped", repo.state.value.approval)
            assertEquals("another route refreshed while a review waited", requests, two.requests.get())
        } }
    }
    @Test fun e_negatedServerRuleKeepsItsCode() {
        HTTPFixture().use { feed ->
            feed.binary = ip("US", 198) + ip("OTHER", 203)
            call("saveRouting", obj("text" to storedProfile("Name" to "Negated fixture", "Geoipurl" to feed.url, "UseChunkFiles" to "true", "ProxyIp" to JSONArray(listOf("geoip:us"))).toString()))
            val id = snapshot().routes.single().getString("id")
            refreshGeofiles(id)
            call("import", obj("text" to JSONArray(listOf(obj("remarks" to "Negated rule", "outbounds" to JSONArray(listOf(
                obj("tag" to "proxy", "protocol" to "vless", "settings" to obj("address" to "127.0.0.1", "port" to 18080, "id" to "00000000-0000-4000-8000-000000000001", "encryption" to "none")),
                obj("tag" to "direct", "protocol" to "freedom"))),
                "routing" to obj("rules" to JSONArray(listOf(obj("type" to "field", "ip" to JSONArray(listOf("!geoip:ru")), "outboundTag" to "direct"))))))).toString()))
            // Xray reads a leading ! like one before the code and cannot start without that code.
            val code = expectFailure { call("assignRouting", obj("id" to snapshot().sources.single().getString("id"), "routeId" to id)); refreshGeofiles(id) }
            assertEquals("missing_geodata:geoip:ru", code)
        }
    }
    @Test fun e_localImportsJoinOneGroupAndSkipKnownServers() {
        call("import", obj("text" to link()))
        val first = snapshot().sources.single()
        call("renameSource", obj("id" to first.getString("id"), "name" to "My servers"))
        // A renamed copy is the same server; another port is not.
        call("import", obj("text" to link("Copy") + "\n" + link("Other", 18081)))
        val joined = snapshot().sources.single()
        assertEquals("My servers", joined.string("name"))
        assertEquals(listOf("Synthetic Android server", "Other"), joined.objects("nodes").map { it.string("name") })
        assertEquals(first.objects("nodes").single().getString("id"), joined.objects("nodes").first().getString("id"))
    }
    @Test fun e_aCheckedServerIsCheckedAgainOnlyWhenWhatItCompilesChanges() {
        val port = 20000 + (System.nanoTime() % 20000).toInt(); val ports = List(3) { port + it }
        call("import", obj("text" to ports.joinToString("\n") { link("Server $it", it) }))
        call("saveRouting", obj("text" to storedProfile("Name" to "Checked", "DirectSites" to JSONArray(listOf("domain:one.test"))).toString()))
        var compiled = 0
        val catalog = Catalog(snapshot().data, domain = { operation, request ->
            when (operation) { "compileProfile" -> compiled++; "compileDigests" -> compiled += request.getJSONArray("profiles").length() }
            Native.domain(operation, request)
        })
        val source = catalog.sources.single().getString("id")
        fun checks(of: Catalog) = run { compiled = 0; of.validateNodes(); compiled }
        assertEquals("The import checked them", 0, checks(catalog))
        fun changed(change: (Catalog) -> Unit) = catalog.copy().also(change)
        fun JSONObject.moved(port: Int) = put("config", JSONObject(getJSONObject("config").toString().replace(string("name").removePrefix("Server "), "$port")))
        assertEquals(0, checks(catalog.copy()))
        val one = changed { it.nodes.first().moved(ports.last() + 1) }
        assertEquals("A new configuration", 1, checks(one)); assertEquals(0, checks(one)); assertEquals(0, checks(one.copy()))
        assertEquals("An IP preference", 1, checks(changed { it.nodes.first().put("ipPreference", "ipv6") }))
        assertEquals("The settings", 3, checks(changed { it.data.getJSONObject("settings").put("socksPort", ports.first()) }))
        val routed = changed { it.assignRouting(source, it.routes.single().getString("id")) }
        assertEquals("A route", 3, checks(routed)); assertEquals(0, checks(routed.copy()))
        assertEquals("Its rules", 3, checks(routed.copy().also { it.importRouting(storedProfile("Name" to "Checked", "DirectSites" to JSONArray(listOf("domain:two.test"))).toString(), update = it.routes.single().getString("id"), own = true) }))
        // Refused is never remembered, neither for the object nor for its copy's.
        val refused = changed { it.nodes.first().put("config", obj("outbounds" to JSONArray(listOf(obj("protocol" to "unknown"))))) }
        repeat(2) { assertEquals("unsupported_profile", expectFailure { refused.validateNodes() }) }
        assertEquals("unsupported_profile", expectFailure { refused.copy().validateNodes() })
        assertEquals("The first catalog still passes", 0, checks(catalog))
    }
    @Test fun e_aChangeThatRunsOutOfMemoryLeavesTheConnectionAndTheSavedCatalog() {
        call("import", obj("text" to link("First", 18080) + "\n" + link("Second", 18081)))
        val (first, second) = snapshot().nodes.map { it.getString("id") }
        call("settings", obj("settings" to obj("xrayTunEnabled" to false)))
        call("select", obj("id" to first))
        runBlocking { repo.requestConnect() }
        ui.waitUntil(15_000) { repo.state.value.connection in listOf("connected", "failed") }
        assertEquals("Connection error: ${repo.state.value.error}", "connected", repo.state.value.connection)
        val store = EncryptedStore(ui.activity); val saved = store.load().toString(); val data = snapshot().data
        val field = Repository::class.java.getDeclaredField("catalog").apply { isAccessible = true }
        fun refused(where: String, catalog: JSONObject) {
            field.set(repo, Catalog(catalog))
            assertEquals(where, "input_too_large", expectFailure { call("select", obj("id" to second)) })
            assertEquals(where, "connected", repo.state.value.connection)
            assertEquals(where, first, snapshot().selected)
            assertEquals(where, saved, store.load().toString()); assertFalse(where, store.hasPending())
            java.net.Socket().use { it.connect(java.net.InetSocketAddress("127.0.0.1", snapshot().settings.getInt("socksPort")), 1500) }
        }
        refused("In the copy", object : JSONObject(data.toString()) { override fun keys(): MutableIterator<String> = throw OutOfMemoryError("test") })
        // The second server's port, which fails the [failing]th time the store writes it: the staged change, then the saved one.
        class Port(private val failing: Int) : Number() {
            private var written = 0
            override fun toDouble(): Double {
                if (Throwable().stackTrace.any { "EncryptedStore" in it.className } && ++written == failing) throw OutOfMemoryError("test")
                return 18081.0
            }
            override fun toLong() = 18081L
            override fun toInt() = 18081
            override fun toFloat() = 18081f
            override fun toShort() = 18081.toShort()
            override fun toByte() = 18081.toByte()
        }
        for ((failing, where) in listOf(1 to "In the staged save", 2 to "In the save, after the core restarted")) refused(where, data.copy().also { copy ->
            Catalog(copy).node(second).getJSONObject("config").getJSONArray("outbounds").getJSONObject(0).getJSONObject("settings").put("port", Port(failing))
        })
        field.set(repo, Catalog(data))
        call("select", obj("id" to second))
        assertEquals(second, snapshot().selected); assertEquals("connected", repo.state.value.connection)
    }
    @Test fun e_overlongNameSaysWhichLimit() {
        // N-5: the core cleans every imported server's name once; one over 256 code points takes the generated
        // "protocol · transport · security" label, so an import no longer reaches the catalog's 1,024-character limit.
        call("import", obj("text" to link("x".repeat(1025))))
        val name = snapshot().nodes.single().string("name")
        assertTrue(name, name.startsWith("VLESS") && name.codePointCount(0, name.length) <= 256)
        // A rename still says which limit it breaks.
        assertEquals("invalid_input", expectFailure { call("renameNode", obj("id" to snapshot().nodes.single().getString("id"), "name" to "x".repeat(1025))) })
    }
    @Test fun e_shareWithoutAFileIsIgnored() {
        val launchIntent = Intent(ui.activity.intent)
        // Any app may send this; an extra that is no Uri must not crash the app.
        ui.activity.runOnUiThread { ui.activity.startActivity(Intent(ui.activity, MainActivity::class.java).setAction(Intent.ACTION_SEND).setType("image/png").putExtra(Intent.EXTRA_STREAM, android.os.Bundle())) }
        ui.waitUntil(5000) { ui.activity.intent.action == Intent.ACTION_SEND }
        ui.waitForIdle()
        assertTrue(snapshot().nodes.isEmpty())
        ui.runOnUiThread { ui.activity.intent = launchIntent }
    }
    @Test fun e_shareOfAnUnknownParcelableIsIgnored() {
        // Another app's Parcelable class is unknown here; renaming this one inside the parcel makes reading the extras throw.
        val parcel = android.os.Parcel.obtain()
        android.os.Bundle().apply { putParcelable(Intent.EXTRA_STREAM, ForeignParcelable()) }.writeToParcel(parcel, 0)
        val bytes = parcel.marshall(); parcel.recycle()
        val name = ForeignParcelable::class.java.name.toByteArray(Charsets.UTF_16LE)
        val at = (0..bytes.size - name.size).first { bytes.copyOfRange(it, it + name.size).contentEquals(name) }
        bytes[at + name.size - 2] = '_'.code.toByte()
        val extras = android.os.Parcel.obtain().run { unmarshall(bytes, 0, bytes.size); setDataPosition(0); android.os.Bundle.CREATOR.createFromParcel(this).also { recycle() } }
        val launchIntent = Intent(ui.activity.intent)
        ui.activity.runOnUiThread { ui.activity.startActivity(Intent(ui.activity, MainActivity::class.java).setAction(Intent.ACTION_SEND).setType("text/plain").replaceExtras(extras)) }
        ui.waitUntil(5000) { ui.activity.intent.action == Intent.ACTION_SEND }
        ui.waitForIdle()
        assertTrue(snapshot().nodes.isEmpty())
        ui.runOnUiThread { ui.activity.intent = launchIntent }
    }
    @Test fun e_linkReplayedFromRecentsIsIgnored() {
        call("import", obj("text" to link()))
        call("select", obj("id" to snapshot().nodes.single().getString("id")))
        shell("appops set ${ui.activity.packageName} ACTIVATE_VPN allow"); allowNotifications()
        val launchIntent = Intent(ui.activity.intent)
        // Recents can reopen a task with the link that first opened it, which is no new request to connect.
        ui.activity.runOnUiThread { ui.activity.startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse("elarni://connect"), ui.activity, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY)) }
        try {
            ui.waitUntil(5000) { ui.activity.intent.dataString == "elarni://connect" }
            ui.waitForIdle()
            assertFalse(ui.activity.interaction.linkConnect)
            ui.onNodeWithText("A link asks Elarni to connect.").assertDoesNotExist()
            assertEquals("disconnected", repo.state.value.connection)
        } finally { ui.runOnUiThread { ui.activity.intent = launchIntent } }
    }
    @Test fun e_assignedRouteKeepsItsSkippedCodes() {
        HTTPFixture().use { feed ->
            feed.binary = ip("US", 198) + ip("OTHER", 203)
            call("saveRouting", obj("text" to storedProfile("Name" to "Assigned fixture",
                "Geoipurl" to feed.url, "UseChunkFiles" to "true", "ProxyIp" to JSONArray(listOf("geoip:us")), "DirectIp" to JSONArray(listOf("geoip:ru"))).toString()))
            val id = snapshot().routes.single().getString("id")
            refreshGeofiles(id)
            call("import", obj("text" to JSONArray(listOf(obj("remarks" to "Assigned server", "outbounds" to JSONArray(listOf(
                obj("tag" to "proxy", "protocol" to "vless", "settings" to obj("address" to "127.0.0.1", "port" to 18080, "id" to "00000000-0000-4000-8000-000000000001", "encryption" to "none"))))))).toString()))
            // The route's Direct rule skips a code the geofile lacks for the servers it is assigned to as well.
            call("assignRouting", obj("id" to snapshot().sources.single().getString("id"), "routeId" to id))
            refreshGeofiles(id)
            assertEquals("[\"geoip:ru\"]", snapshot().route(id).getJSONArray("skippedGeodata").toString())
        }
    }
    @Test fun e_formatRefreshKeepsTheOtherFormats() {
        HTTPFixture().use { feed -> HTTPFixture().use { raw ->
            // Only a 3x-ui account page names the provider's other formats (D-4: a body's info member is no longer read); the
            // core follows it to the feed it names, here on another host.
            raw.body = link("Raw server")
            feed.body = accountPage(raw.url)
            val id = subscribe(feed)
            assertEquals(raw.url, snapshot().source(id).mapObject("links").string("raw"))
            // D-4: no refresh stores whether the account is enabled or online; the details ask the page live. The feed's
            // same-origin approval covers its ?format=info request, so the live ask reaches the server and returns its status.
            assertFalse(snapshot().source(id).mapObject("metadata").let { it.has("enabled") || it.has("online") })
            val asked = feed.requests.get()
            val live = runBlocking { repo.accountInfo(id) }
            assertNotNull(live)
            assertEquals(true, live!!.optBoolean("enabled"))
            assertEquals(asked + 1, feed.requests.get())
            assertNull(repo.state.value.approval)
            assertFalse(snapshot().source(id).mapObject("metadata").let { it.has("enabled") || it.has("online") })
            fun refresh(format: String = "") = approvingAll(call("refresh", obj("id" to id, "format" to format)))
            refresh("raw")
            refresh()
            assertEquals("raw", snapshot().source(id).string("format"))
            assertEquals(raw.url, snapshot().source(id).mapObject("links").string("raw"))
        } }
    }
    @Test fun e_sourceReviewLetsTheOthersRefresh() {
        HTTPFixture().use { one -> HTTPFixture().use { two -> HTTPFixture().use { moved ->
            one.body = link("Provider one"); two.body = link("Provider two", 18081); moved.body = link("Provider moved", 18082)
            val first = subscribe(one); val second = subscribe(two)
            assertEquals(listOf(first, second), snapshot().sources.map { it.getString("id") })
            // The first provider now redirects to a destination nobody approved; its review must not hold back the second.
            one.redirect = moved.url
            val time = snapshot().sources.maxOf { it.getDouble("nextRefreshAt") } + 1
            val requests = two.requests.get()
            runBlocking { repo.maintenance(time) }
            assertNotNull(repo.state.value.approval)
            // D-2: the review is stored with its own subscription and holds back no other, in the same pass.
            assertTrue("the second provider never refreshed", two.requests.get() > requests)
            val waiting = snapshot().source(first)
            assertEquals("needsApproval", waiting.string("status"))
            assertEquals(now() + minOf(7200, snapshot().settings.getInt("subscriptionAutoUpdateHours") * 3600), waiting.getDouble("nextRefreshAt"), 60.0)
            // Rejected, it waits out that time, a restart included, instead of asking again at the next pass.
            call("reject")
            val asked = one.requests.get()
            runBlocking { repo.maintenance(now(), wait = true) }
            assertEquals(asked, one.requests.get())
            // D-3: an approved answer that then fails is the refresh's own failure, a manual one, which retries soon instead of
            // waiting out the review's time.
            moved.status = 503
            assertEquals("provider_error", expectFailure { approvingAll(call("refresh", obj("id" to first))) })
            val failed = snapshot().source(first)
            assertEquals(listOf("failed", "provider_error"), listOf(failed.string("status"), failed.string("refreshError")))
            assertEquals(now() + 60, failed.getDouble("nextRefreshAt"), 30.0)
            // The review of a stored subscription that is gone since, deleted here, does not bring it back.
            moved.status = 200
            val token = call("refresh", obj("id" to first)).getJSONObject("warning").getString("token")
            call("deleteSource", obj("id" to first))
            assertEquals("approval_expired", expectFailure { call("approveSource", obj("token" to token)) })
            assertEquals(listOf(second), snapshot().sources.map { it.getString("id") })
            // A background refresh that hits an approval warning records its wait without replacing an active pending import.
            // Make `second` due now (resetDeviceID sets nextRefreshAt = now()) so `maintenance` runs while pendingImport is fresh.
            two.redirect = moved.url
            call("resetDeviceID", obj("id" to second))
            val pendingImport = call("import", obj("text" to one.url)).getJSONObject("warning")
            val importToken = pendingImport.getString("token")
            runBlocking { repo.maintenance(now() + 1, wait = true) }
            assertEquals("pending import challenge stayed active", importToken, repo.state.value.approval?.string("token"))
            assertEquals("needsApproval", snapshot().source(second).string("status"))
            call("reject")
        } } }
    }
    @Test fun e_scheduledDownloadsHoldNoChangeBack() {
        HTTPFixture().use { feed -> HTTPFixture().use { lists -> HTTPFixture().use { geo ->
            feed.body = link("Provider one", 18081) + "\n" + link("Provider two", 18082)
            lists.body = "slow.test\n"; geo.binary = site("TEST", "example.test")
            val id = subscribe(feed)
            call("saveRouting", obj("text" to storedProfile("Name" to "Scheduled", "Geositeurl" to geo.url, "BlockSites" to JSONArray(listOf("geosite:test")),
                "ManagedSources" to JSONArray(listOf(obj("id" to "slow-domains", "url" to lists.url, "destination" to "block", "matchMode" to "exact")))).toString()))
            val routeId = snapshot().routes.single().getString("id")
            approvingAll(call("refreshManaged", obj("id" to routeId)), "approveResource")
            refreshGeofiles(routeId)
            val nodes = snapshot().nodes.map { it.getString("id") }
            val waits = mutableListOf<String>()
            /** Runs [change] while the scheduled download of [slow] is held, and gives how long it took. */
            fun during(what: String, slow: HTTPFixture, time: Double, change: () -> Unit) {
                slow.stall = 5000
                val requests = slow.requests.get()
                val pass = Executors.newSingleThreadExecutor().submit { runBlocking { repo.maintenance(time, wait = true) } }
                ui.waitUntil(10_000) { slow.requests.get() > requests }
                slow.stall = 0
                val from = android.os.SystemClock.elapsedRealtime()
                change()
                waits += "$what ${android.os.SystemClock.elapsedRealtime() - from} ms"
                pass.get(30, java.util.concurrent.TimeUnit.SECONDS)
            }
            fun source() = snapshot().source(id)
            fun sourceDue() = source().getDouble("nextRefreshAt") + 1
            during("select", feed, sourceDue()) { call("select", obj("id" to nodes[1])) }
            assertEquals("the refresh applies beside the change", nodes[1], snapshot().selected)
            assertEquals("ready", source().string("status", "ready"))
            during("setting", feed, sourceDue()) { call("settings", obj("settings" to obj("expiryReminders" to false))) }
            // A server's configuration saved meanwhile stays: the answer asked for before is dropped, and the subscription stays due.
            val due = source().getDouble("nextRefreshAt")
            during("configuration", feed, sourceDue()) {
                call("updateNodeConfig", obj("id" to nodes[1], "text" to snapshot().node(nodes[1]).getJSONObject("config").toString(2).replace("18082", "18089")))
            }
            assertTrue(snapshot().node(nodes[1]).getJSONObject("config").toString().contains("18089"))
            assertEquals(due, source().getDouble("nextRefreshAt"), 0.0)
            // The user's own refresh takes the place of the app's, which then applies and records nothing.
            feed.body = link("Provider one", 18081)
            val asked = feed.requests.get()
            during("refresh", feed, sourceDue()) { call("refresh", obj("id" to id)) }
            assertEquals(asked + 2, feed.requests.get())
            assertEquals(1, snapshot().nodes.size)
            during("setting beside a list", lists, snapshot().route(routeId).getDouble("nextManagedRefreshAt") + 1) { call("settings", obj("settings" to obj("expiryReminders" to true))) }
            geo.binary = site("TEST", "changed.test")
            during("setting beside a geofile", geo, snapshot().route(routeId).getDouble("nextGeoRefreshAt") + 1) { call("settings", obj("settings" to obj("expiryReminders" to false))) }
            // The sweep the setting asked for left the arriving files alone.
            assertTrue(File(RoutingAssets(ui.activity).directory(snapshot().route(routeId).getString("assetRevision"))).resolve("geosite.dat").isFile)
            assertEquals(0, snapshot().route(routeId).optInt("managedFailures")); assertEquals(0, snapshot().route(routeId).optInt("geoFailures"))
            // One deleted meanwhile stays gone.
            during("delete", feed, sourceDue()) { call("deleteSource", obj("id" to id)) }
            assertTrue(snapshot().sources.isEmpty())
            android.util.Log.i("ElarniE2E", "scheduled waits: $waits")
            assertTrue("a change waited for a scheduled download: $waits", waits.all { it.substringBeforeLast(" ms").substringAfterLast(' ').toLong() < 2500 })
        } } }
    }
    @Test fun e_cancelEndsTheBackgroundPass() {
        HTTPFixture().use { slow -> HTTPFixture().use { geo ->
            slow.body = "slow.test\n"; geo.binary = site("TEST", "example.test")
            call("saveRouting", obj("text" to storedProfile("Name" to "Background cancel", "Geositeurl" to geo.url, "BlockSites" to JSONArray(listOf("geosite:test")),
                "ManagedSources" to JSONArray(listOf(obj("id" to "slow-domains", "url" to slow.url, "destination" to "block", "matchMode" to "exact")))).toString()))
            val id = snapshot().routes.single().getString("id")
            approvingAll(call("refreshManaged", obj("id" to id)), "approveResource")
            refreshGeofiles(id)
            fun route() = snapshot().route(id)
            slow.stall = 10_000
            val requests = slow.requests.get(); val geoRequests = geo.requests.get()
            val time = maxOf(route().getDouble("nextManagedRefreshAt"), route().getDouble("nextGeoRefreshAt")) + 1
            val pass = Executors.newSingleThreadExecutor().submit { runBlocking { repo.maintenance(time) } }
            ui.waitUntil(10_000) { slow.requests.get() > requests }
            repo.cancel()
            pass.get(15, java.util.concurrent.TimeUnit.SECONDS)
            // A cancelled download is no failure to retry later, and the pass ends with it.
            assertEquals(0, route().optInt("managedFailures"))
            assertEquals(geoRequests, geo.requests.get())
        } }
    }
    @Test fun e_serverLocationsMatchTheDesktop() {
        val locations = ServerLocations(ui.activity)
        // Home draws every location's flag; scripts/export-android-flags exports them.
        assertEquals(250, locations.codes.size)
        locations.codes.forEach { assertNotNull(it, locations.flagImage(it)) }
    }
    @Test fun e_hexOnlyHostnamesAreNamesNotAddresses() {
        // These resolve; taken as addresses they skipped the physical network's resolver and lost an address family.
        for (name in listOf("abc.de", "fab.de")) assertEquals(name, "invalid_settings", expectFailure { Settings.numericAddress(name) })
        assertEquals(InetAddress.getByAddress(byteArrayOf(192.toByte(), 0, 2, 1)), Settings.numericAddress("192.0.2.1"))
        assertTrue(Settings.numericAddress("2001:db8::1") is java.net.Inet6Address)
    }
    @Test fun e_restoreSkipsAGroupChoiceTheProviderDropped() {
        call("import", obj("text" to link()))
        val password = "synthetic password only"
        val catalog = Native.call("openCatalogBackup", obj("text" to call("backup", obj("password" to password)).getString("text"), "password" to password)).getJSONObject("catalog")
        // Refreshes keep a choice for a group the provider renamed or removed.
        catalog.objects("subscriptions").single().objects("nodes").single().put("groupOverrides", obj("Auto" to "DE"))
        call("restore", obj("text" to sealByHand(catalog, password), "password" to password))
        assertEquals(1, snapshot().nodes.size)
    }
    @Test fun e_trustedWiFiNamesKeepToWiFiLimits() {
        for (bad in listOf(listOf("x".repeat(33)), listOf("\u00e9".repeat(17)), listOf("tab\there"), listOf(""), (0..64).map { "n$it" }, listOf(42))) {
            assertEquals("$bad", "invalid_trusted_wifi", expectFailure { call("settings", obj("settings" to obj("trustedWiFiNetworks" to JSONArray(bad)))) })
        }
        assertEquals("invalid_trusted_wifi", expectFailure { call("settings", obj("settings" to obj("trustedWiFiNetworks" to "Home"))) })
        val names = listOf("x".repeat(32), "Caf\u00e9 5G") + (0 until 62).map { "n$it" }
        call("settings", obj("settings" to obj("connectOnUntrustedWiFi" to true, "trustedWiFiNetworks" to JSONArray(names))))
        assertEquals(names, snapshot().settings.strings("trustedWiFiNetworks"))
        assertTrue(snapshot().settings.getBoolean("connectOnUntrustedWiFi"))
        // The running core reads neither, so changing them keeps every connection.
        val runtime = Settings.runtime(snapshot().settings)
        assertFalse(runtime.has("trustedWiFiNetworks") || runtime.has("connectOnUntrustedWiFi"))
        call("settings", obj("settings" to obj("connectOnUntrustedWiFi" to false, "trustedWiFiNetworks" to JSONArray())))
    }

    @Test fun e_fallbackHostsKeepTheCoreLimit() {
        HTTPFixture().use { feed ->
            feed.body = link("Provider one")
            val id = subscribe(feed)
            fun hosts(count: Int) = JSONArray((1..count).map { "fallback$it.example" })
            // The core fetches with at most 8 fallback hosts; a 9th made every refresh and backup fail.
            assertEquals("invalid_target", expectFailure { call("sourceOptions", obj("id" to id, "options" to JSONObject(), "fallbackHosts" to hosts(9))) })
            call("sourceOptions", obj("id" to id, "options" to JSONObject(), "fallbackHosts" to hosts(8)))
            call("refresh", obj("id" to id))
        }
    }

    @Test fun e_v2OverviewCheckAppPrecedenceRecreationAndSafeRedaction() {
        if (!PolicyRouting.RELEASE_CHECKPOINT.policyGroupsEnabled) return
        fun vlessServer(name: String, port: Int, idSuffix: String) =
            "vless://00000000-0000-4000-8000-0000000000$idSuffix@127.0.0.1:$port?encryption=none&security=none&type=tcp#${name.replace(" ", "%20")}"
            call("import", obj("text" to vlessServer("SENTINEL_OFFICE_E2E", 18101, "01") + "\n" + vlessServer("SENTINEL_MEDIA_E2E", 18102, "02")))
            val cat0 = snapshot()
            val subId = cat0.sources.single().getString("id")
            val officeId = cat0.nodes.first { it.string("name") == "SENTINEL_OFFICE_E2E" }.getString("id")
            val mediaId = cat0.nodes.first { it.string("name") == "SENTINEL_MEDIA_E2E" }.getString("id")
            call("select", obj("id" to officeId))
            call("upsertPolicyGroup", obj("group" to obj(
                "id" to "g-e2e-media", "name" to "SENTINEL_GROUP_E2E", "strategy" to "select", "selectedMemberId" to "m-e2e-1",
                "members" to JSONArray(listOf(
                    obj("id" to "m-e2e-1", "server" to obj("subscriptionId" to subId, "nodeId" to mediaId)),
                    obj("id" to "m-e2e-2", "server" to obj("subscriptionId" to subId, "nodeId" to officeId)),
                )),
            )))
            val profileJson = obj(
                "Name" to "PolicyDisplayE2E", "GlobalProxy" to "true", "RouteOrder" to "block-proxy-direct",
                "DirectSites" to JSONArray(listOf("domain:direct.test")),
            ).toString()
            call("saveRouting", obj("text" to profileJson))
            val routeId = snapshot().routes.single().getString("id")
            call("assignRouting", obj("id" to subId, "routeId" to routeId, "enable" to true))
            call("updateRoutingPolicy", obj("id" to routeId, "policy" to obj("version" to 1, "rules" to JSONArray(listOf(
                obj("kind" to "builtin", "action" to "block"),
                obj("kind" to "custom", "id" to "r-media-e2e", "domains" to JSONArray(listOf("domain:media.test")), "ips" to JSONArray(),
                    "target" to obj("kind" to "group", "groupId" to "g-e2e-media")),
                obj("kind" to "custom", "id" to "r-office-e2e", "domains" to JSONArray(listOf("domain:office.test")), "ips" to JSONArray(),
                    "target" to obj("kind" to "server", "server" to obj("subscriptionId" to subId, "nodeId" to officeId))),
                obj("kind" to "builtin", "action" to "proxy"),
                obj("kind" to "builtin", "action" to "direct"),
            )))))

            // 1. Real Rust JNI v2 routingOverview + routingCheck + directSources verification
            val cat1 = snapshot()
            val route1 = cat1.route(routeId)
            val node1 = cat1.node(officeId)
            val ovReq = RoutingExplain.policyOverviewRequest(cat1, route1, JSONObject(), node1, serverRouting = false, serverCarriesUdp = true)
            val ovRes = RoutingExplain.policyOverviewResult(ovReq) { Native.domain("routingOverview", it) }
            assertTrue("Expected real Rust v2 routingOverview Ok: $ovRes", ovRes is RoutingExplainResult.Ok)
            val ov = (ovRes as RoutingExplainResult.Ok).value
            assertTrue(ov.rules.any { it.id == "r-media-e2e" && it.target is PolicyExplainTarget.Group })
            assertTrue(ov.rules.any { it.id == "r-office-e2e" && it.target is PolicyExplainTarget.Server })

            val chkReq = RoutingExplain.policyCheckRequest(cat1, route1, JSONObject(), "watch.media.test", null, node1, false, true)
            val chkRes = RoutingExplain.policyCheckResult(chkReq) { Native.domain("routingCheck", it) }
            assertTrue("Expected real Rust v2 routingCheck Ok: $chkRes", chkRes is RoutingExplainResult.Ok)
            val chk = (chkRes as RoutingExplainResult.Ok).value
            assertEquals("r-media-e2e", chk.hit?.ruleId)
            assertTrue(chk.decision?.target is PolicyExplainTarget.Group)

            val ds = runBlocking { repo.directSources() }
            assertTrue("Expected real Rust directSources Ok: $ds", ds is RoutingExplainResult.Ok)
            assertTrue((ds as RoutingExplainResult.Ok).value.any { it.id == "rules" })

            // 4. Activity/process recreation keeps Routing tab query and live group UI intact
            ui.onNodeWithText("Routing").performClick()
            ui.waitUntil(10_000) { ui.onAllNodesWithTag("routing-live-groups").fetchSemanticsNodes().isNotEmpty() }
            ui.onNodeWithTag("routing-check").performTextInput("watch.media.test")
            ui.waitUntil(10_000) { ui.onAllNodesWithTag("routing-check-result").fetchSemanticsNodes().isNotEmpty() }
            ui.activityRule.scenario.onActivity { it.viewModelStore.clear() }
            ui.activityRule.scenario.recreate()
            ui.waitUntil(10_000) { ui.onAllNodesWithTag("routing-check").fetchSemanticsNodes().isNotEmpty() }
            ui.onNodeWithTag("routing-check").assertTextContains("watch.media.test")

            // 5. Safe share export (exportRoutingProfile), encrypted backup v2, and diagnostics redaction leak ZERO sentinels
            val exportPreview = call("exportRoutingProfile", obj("id" to routeId, "mode" to "preview", "format" to "json"))
            assertTrue(exportPreview.getBoolean("representable"))
            val exported = call("exportRoutingProfile", obj("id" to routeId, "mode" to "export", "format" to "json", "acceptLoss" to true))
            val exportedContent = exported.getJSONObject("exported").getString("content")
            val secrets = privateNames(cat1) + "00000000-0000-4000-8000-000000000001"
            assertEquals(emptyList<String>(), secrets.filter { it in exportedContent })
            val backupReply = call("backup", obj("password" to "synthetic-35d-password"))
            assertEquals(PolicyRouting.BACKUP_VERSION_V2, backupReply.getInt("version"))
            val backupText = backupReply.getString("text")
            assertFalse(backupText.contains("SENTINEL_OFFICE_E2E"))
            assertFalse(backupText.contains("SENTINEL_GROUP_E2E"))
            val diagText = call("diagnostics").getString("text")
            assertEquals("Diagnostics leaked target metadata", emptyList<String>(), (secrets + "media.test" + "office.test").filter { it in diagText })
    }
    private fun geodataRoute(name: String, feed: HTTPFixture, chunked: Boolean = false): String {
        call("saveRouting", obj("text" to storedProfile("Name" to name, "Geositeurl" to feed.url, "BlockSites" to JSONArray(listOf("geosite:test")), "UseChunkFiles" to chunked.toString()).toString()))
        return snapshot().routes.single { it.string("name") == name }.getString("id")
    }
    private fun refreshGeofiles(id: String) { approvingAll(call("refreshGeofiles", obj("id" to id)), "approveResource") }
    private fun subscribe(feed: HTTPFixture): String {
        // A feed an account page names on another host takes a review of its own (D-4).
        approvingAll(call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token"))))
        return snapshot().sources.single { it.string("url") == feed.url }.getString("id")
    }
    /** Approves each review a subscription's refresh raises in turn, as the user would. */
    private fun approvingAll(result: JSONObject, approval: String = "approveSource"): JSONObject {
        var value = result
        while (value.has("warning")) value = call(approval, obj("token" to value.getJSONObject("warning").getString("token")))
        return value
    }
    /** 3x-ui's account page, which names the subscription's feed in raw format (D-4). */
    private fun accountPage(raw: String) = obj("sId" to "synthetic-account", "enabled" to true, "subUrl" to raw).toString()
    private fun allowNotifications(): android.app.NotificationManager {
        if (android.os.Build.VERSION.SDK_INT >= 33) InstrumentationRegistry.getInstrumentation().uiAutomation.grantRuntimePermission(ui.activity.packageName, android.Manifest.permission.POST_NOTIFICATIONS)
        return ui.activity.getSystemService(android.app.NotificationManager::class.java)
    }
    // Sealing refuses a catalog that restore rejects; seal one by hand, as an altered backup would be.
    private fun sealByHand(catalog: JSONObject, password: String): String {
        val random = java.security.SecureRandom()
        val salt = ByteArray(16).also(random::nextBytes); val nonce = ByteArray(12).also(random::nextBytes)
        val key = javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(javax.crypto.spec.PBEKeySpec(password.toCharArray(), salt, 600000, 256)).encoded
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(key, "AES"), javax.crypto.spec.GCMParameterSpec(128, nonce))
            updateAAD("elarni.backup.v1".toByteArray())
        }
        fun encode(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)
        return obj("format" to "elarni-backup", "version" to 1, "salt" to encode(salt), "nonce" to encode(nonce), "data" to encode(cipher.doFinal(catalog.toString().toByteArray()))).toString()
    }
    private fun endpointPort(catalog: Catalog) = Native.domain("profileEndpoints", obj("config" to catalog.compile(catalog.nodes.single().getString("id")))).objects("endpoints").first().getInt("port")
    private fun expectFailure(action: () -> Any?): String {
        try { action(); fail("Expected operation to fail") } catch (error: AppFailure) { return error.code }
        throw AssertionError("No failure")
    }
}

class AndroidRestartE2E {
    @get:Rule(order = 0) val battery = BatteryExemption()
    @get:Rule(order = 1) val ui = createAndroidComposeRule<MainActivity>()
    @Test fun committedCatalogSurvivesProcessRestart() {
        val repository = ui.activity.repository
        ui.waitUntil(10_000) { !repository.state.value.loading }
        val catalog = Catalog(runBlocking { repository.execute("read") })
        assertEquals("Restart fixture", catalog.node(catalog.selected).getString("name"))
        assertTrue(catalog.node(catalog.selected).getBoolean("favorite"))
        assertEquals("disconnected", repository.state.value.connection)
        assertFalse(EncryptedStore(ui.activity).load()!!.has("pending"))
        ui.onAllNodesWithText("Restart fixture").assertAny(hasText("Restart fixture"))
    }
}

/** Process death immediately after the real encrypted journal write, before commit. */
class AndroidJournalSeedE2E {
    @get:Rule(order = 0) val battery = BatteryExemption()
    @get:Rule(order = 1) val ui = createAndroidComposeRule<MainActivity>()
    @Test fun leaveInterruptedEncryptedTransaction() {
        assertTrue(BuildConfig.DEBUG && android.os.Build.MODEL.contains("sdk_gphone"))
        ui.waitUntil(10_000) { !ui.activity.repository.state.value.loading }
        val committed = Catalog(runBlocking { ui.activity.repository.execute("read") })
        val candidate = committed.copy()
        candidate.node(candidate.selected).put("name", "Uncommitted candidate")
        val store = EncryptedStore(ui.activity)
        store.save(obj("journalVersion" to 1, "committed" to committed.data, "pending" to candidate.data))
        assertTrue(store.load()!!.has("pending"))
        assertEquals("Restart fixture", Catalog(ui.activity.repository.state.value.catalog).node(committed.selected).getString("name"))
    }
}

// Minimal entries encoded from common/geodata/geodat.proto. Two categories
// make reduction observable independently of the reducer implementation.
private fun field(tag: Int, bytes: ByteArray) = byteArrayOf(tag.toByte(), bytes.size.toByte()) + bytes
internal fun site(code: String, domain: String): ByteArray {
    val value = byteArrayOf(8, 3) + field(18, domain.toByteArray())
    return field(10, field(10, code.toByteArray()) + field(18, value))
}
private fun varint(value: Int): ByteArray {
    val out = java.io.ByteArrayOutputStream(); var rest = value
    while (rest >= 0x80) { out.write(rest and 0x7f or 0x80); rest = rest ushr 7 }
    out.write(rest); return out.toByteArray()
}
/** [code]'s record, then an unused record of [filler] zero bytes, built in one array. */
internal fun largeSite(code: String, domain: String, filler: Int): ByteArray {
    val head = field(10, "BIG".toByteArray()) + byteArrayOf(122) + varint(filler) // 122: field 15, length-delimited
    val prefix = site(code, domain) + byteArrayOf(10) + varint(head.size + filler) + head
    return prefix.copyOf(prefix.size + filler)
}
internal fun ip(code: String, first: Int, second: Int = 0, third: Int = 2) =
    field(10, field(10, code.toByteArray()) + field(18, field(10, byteArrayOf(first.toByte(), second.toByte(), third.toByte(), 0)) + byteArrayOf(0x10, 24)))

/** Stands in for another app's Parcelable class; the share test renames it inside the parcel. */
private class ForeignParcelable : android.os.Parcelable {
    override fun describeContents() = 0
    override fun writeToParcel(dest: android.os.Parcel, flags: Int) = Unit
}

/** Exempts the app from battery optimization before the test's activity starts, so Home's battery notice stays out of
 *  tests about something else. Android's default comes back after it: the VPN suite, later on the same emulator, sleeps
 *  in Doze as an app nobody exempted. */
class BatteryExemption : org.junit.rules.ExternalResource() {
    private var was = true
    override fun before() { was = exempt(); if (!was) set(true) }
    override fun after() { if (!was) set(false) }
    companion object {
        private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
        fun exempt() = context.getSystemService(android.os.PowerManager::class.java).isIgnoringBatteryOptimizations(context.packageName)
        fun set(on: Boolean) { shell("cmd deviceidle whitelist ${if (on) "+" else "-"}${context.packageName}") }
    }
}

/** Minimal synthetic local feed; no request leaves the emulator. */
internal class HTTPFixture : AutoCloseable {
    private val server = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
    private val pool = Executors.newCachedThreadPool()
    @Volatile var body = ""
    @Volatile var binary: ByteArray? = null
    @Volatile var headers = emptyMap<String, String>()
    /** Answers with a redirect there instead of the body. */
    @Volatile var redirect: String? = null
    /** Milliseconds to hold each response, so a test can act while a download runs. */
    @Volatile var stall = 0L
    /** The HTTP status of every answer; an error status sends no body. */
    @Volatile var status = 200
    /** Sent as the ETag; a request naming it in If-None-Match gets 304 Not Modified, counted in [notModified]. */
    @Volatile var etag: String? = null
    val notModified = java.util.concurrent.atomic.AtomicInteger()
    val requests = java.util.concurrent.atomic.AtomicInteger()
    /** The X-HWID of the latest request, by path and query. */
    val hwids = java.util.concurrent.ConcurrentHashMap<String, String>()
    val url = "http://127.0.0.1:${server.localPort}/feed"
    init { pool.submit { while (!server.isClosed) { val socket = runCatching { server.accept() }.getOrNull() ?: break; pool.submit { respond(socket) } } } }
    private fun respond(socket: Socket) = socket.use {
        requests.incrementAndGet()
        it.soTimeout = 5000
        val input = it.getInputStream().bufferedReader()
        val target = input.readLine().orEmpty().split(" ").getOrElse(1) { "" }
        var match = ""
        while (true) {
            val line = input.readLine()
            if (line.isNullOrEmpty()) break
            if (line.startsWith("x-hwid:", ignoreCase = true)) hwids[target] = line.substringAfter(':').trim()
            if (line.startsWith("if-none-match:", ignoreCase = true)) match = line.substringAfter(':').trim()
        }
        if (stall > 0) Thread.sleep(stall)
        val tag = etag
        if (tag != null && match == tag) {
            notModified.incrementAndGet()
            it.getOutputStream().write("HTTP/1.1 304 Not Modified\r\nETag: $tag\r\nConnection: close\r\n\r\n".toByteArray()); return@use
        }
        redirect?.let { target -> it.getOutputStream().write("HTTP/1.1 302 Found\r\nLocation: $target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray()); return@use }
        val bytes = if (status != 200) ByteArray(0) else binary ?: body.toByteArray()
        val header = "HTTP/1.1 $status ${if (status == 200) "OK" else "Error"}\r\nContent-Type: text/plain\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n" +
            (headers + listOfNotNull(tag?.let { "ETag" to it })).entries.joinToString("") { entry -> "${entry.key}: ${entry.value}\r\n" } + "\r\n"
        it.getOutputStream().write(header.toByteArray()); it.getOutputStream().write(bytes)
    }
    override fun close() { server.close(); pool.shutdownNow() }
}
